//! Linux probe sockets share binding, nonblocking I/O and cancellation deadlines.
use std::ffi::CString;
use std::io::{self, Read, Write};
use std::mem::{size_of, size_of_val};
use std::net::{Ipv4Addr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

use crate::config::{ProbeMode, Sentinel, WanConfig};

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        let word = u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        sum = sum.wrapping_add(word);
        i += 2;
    }
    if i < data.len() {
        sum = sum.wrapping_add((data[i] as u32) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn parse_ip_port(target: &str, default_port: u16) -> Option<(Ipv4Addr, u16)> {
    let trimmed = target.trim();
    if let Some((ip_s, port_s)) = trimmed.rsplit_once(':') {
        let ip: Ipv4Addr = ip_s.parse().ok()?;
        let port: u16 = port_s.parse().ok()?;
        (port != 0).then_some((ip, port))
    } else {
        let ip: Ipv4Addr = trimmed.parse().ok()?;
        Some((ip, default_port))
    }
}

fn parse_http_target(target: &str) -> Option<(Ipv4Addr, u16, String)> {
    let stripped = target
        .trim()
        .strip_prefix("http://")
        .unwrap_or(target.trim());
    let (authority, path) = match stripped.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (stripped, "/".to_string()),
    };
    let (ip, port) = parse_ip_port(authority, 80)?;
    Some((ip, port, path))
}

fn open_socket(wan: &WanConfig, kind: i32, protocol: i32) -> io::Result<OwnedFd> {
    // SAFETY: These Linux socket constants require no pointers. A negative result owns no fd.
    let raw = unsafe {
        libc::socket(
            libc::AF_INET,
            kind | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            protocol,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: socket returned a fresh, nonnegative fd. Ownership transfers exactly once.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let dev = CString::new(wan.dev.as_str())?;
    // SAFETY: The live CString includes the terminating NUL in the length passed to the kernel.
    if unsafe {
        libc::setsockopt(
            raw,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            dev.as_ptr().cast(),
            dev.as_bytes_with_nul().len() as _,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: SO_MARK reads one initialized 32-bit mark while wan is borrowed.
    if unsafe {
        libc::setsockopt(
            raw,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&wan.fwmark as *const u32).cast(),
            size_of_val(&wan.fwmark) as _,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn address(ip: Ipv4Addr, port: u16) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::AF_INET as _,
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        },
        sin_zero: [0; 8],
    }
}

fn connect(fd: OwnedFd, addr: &libc::sockaddr_in) -> Option<TcpStream> {
    let raw = fd.as_raw_fd();
    // SAFETY: addr is a complete AF_INET address, borrowed for the exact sockaddr_in byte count.
    let rc = unsafe {
        libc::connect(
            raw,
            (addr as *const libc::sockaddr_in).cast(),
            size_of_val(addr) as _,
        )
    };
    if rc < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINPROGRESS) {
        return None;
    }
    Some(TcpStream::from(fd))
}

fn http_success(line: &[u8]) -> bool {
    matches!(line.get(..9), Some(b"HTTP/1.0 " | b"HTTP/1.1 "))
        && matches!(
            line.get(9..13),
            Some([b'2' | b'3', b'0'..=b'9', b'0'..=b'9', b' ' | b'\r' | b'\n'])
        )
}

fn is_echo_reply(packet: &[u8], ip: Ipv4Addr, ident: u16, seq: u16) -> bool {
    if packet.len() < 20 || packet[0] >> 4 != 4 || packet[12..16] != ip.octets() {
        return false;
    }
    let ihl = usize::from(packet[0] & 15) * 4;
    if ihl < 20 || packet.len() != ihl + 16 {
        return false;
    }
    let reply = &packet[ihl..];
    reply[..2] == [0, 0]
        && reply[4..6] == ident.to_be_bytes()
        && reply[6..8] == seq.to_be_bytes()
        && &reply[8..] == b"CMWAN001"
        && internet_checksum(reply) == 0
}

fn send_echo(fd: RawFd, ip: Ipv4Addr, ident: u16, seq: u16) -> Option<()> {
    const ICMP_FILTER: libc::c_int = 1;
    let filter_mask = !1u32; // Deliver only echo replies to this raw socket.
                             // SAFETY: The Linux ICMP_FILTER option reads exactly one initialized u32 from filter_mask.
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_RAW,
            ICMP_FILTER,
            (&filter_mask as *const u32).cast(),
            size_of::<u32>() as _,
        )
    } < 0
    {
        return None;
    }
    let mut pkt = [0u8; 16];
    pkt[0] = 8;
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..].copy_from_slice(b"CMWAN001");
    let csum = internet_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    let addr = address(ip, 0);
    // SAFETY: Both the initialized ICMP bytes and destination address live through sendto.
    let sent = unsafe {
        libc::sendto(
            fd,
            pkt.as_ptr().cast(),
            pkt.len(),
            0,
            (&addr as *const libc::sockaddr_in).cast(),
            size_of_val(&addr) as _,
        )
    };
    (sent == pkt.len() as isize).then_some(())
}

#[derive(Debug, Eq, PartialEq)]
enum Reply {
    More,
    Match,
    Portal,
    Outage,
}

fn classify(data: &[u8], expected: &Sentinel, received: usize) -> Reply {
    let eof = received == 0;
    let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if eof || data.len() >= 2048 {
            Reply::Outage
        } else {
            Reply::More
        };
    };
    let Ok(headers) = std::str::from_utf8(&data[..end]) else {
        return Reply::Outage;
    };
    let mut lines = headers.split("\r\n");
    let mut status = lines.next().unwrap_or("").split(' ');
    if !matches!(status.next(), Some("HTTP/1.1" | "HTTP/1.0")) {
        return Reply::Outage;
    }
    let code = status.next();
    if matches!(code, Some("301" | "302" | "303" | "307" | "308")) {
        return Reply::Portal;
    }
    let mut length = None;
    for line in lines {
        let Some((key, val)) = line.split_once(':') else {
            return Reply::Outage;
        };
        if key.eq_ignore_ascii_case("transfer-encoding") {
            return Reply::Outage;
        }
        if key.eq_ignore_ascii_case("content-length") {
            let Ok(n) = val.trim().parse::<usize>() else {
                return Reply::Outage;
            };
            if length.replace(n).is_some() {
                return Reply::Outage;
            }
        }
    }
    let body = &data[end + 4..];
    match (code, expected) {
        (Some("204"), Sentinel::NoContent) if body.is_empty() && length.unwrap_or(0) == 0 => {
            Reply::Match
        }
        (Some("200"), Sentinel::Body(value)) => {
            if length.is_some_and(|n| n != value.len()) || !value.as_bytes().starts_with(body) {
                Reply::Portal
            } else if !eof && length != Some(body.len()) && data.len() < 2048 {
                Reply::More
            } else if body == value.as_bytes() {
                Reply::Match
            } else {
                Reply::Portal
            }
        }
        (Some("200" | "204"), _) => Reply::Portal,
        _ => Reply::Outage,
    }
}

enum Attempt {
    Echo {
        fd: OwnedFd,
        ip: Ipv4Addr,
    },
    Tcp {
        stream: TcpStream,
        request: Vec<u8>,
        written: usize,
        prefix: Vec<u8>,
        used: usize,
    },
}

impl Attempt {
    fn start(wan: &WanConfig, target: &str, ident: u16, seq: u16) -> Option<Self> {
        let (kind, protocol) = match wan.probe_mode {
            ProbeMode::Icmp => (libc::SOCK_RAW, libc::IPPROTO_ICMP),
            ProbeMode::Tcp | ProbeMode::Http => (libc::SOCK_STREAM, 0),
            ProbeMode::None => return None,
        };
        let fd = open_socket(wan, kind, protocol)
            .inspect_err(|e| {
                eprintln!(
                    "campus-mwan: cannot open or bind probe socket for {}: {e}",
                    wan.dev
                );
            })
            .ok()?;
        if wan.probe_mode == ProbeMode::Icmp {
            let (ip, _) = parse_ip_port(target, 0)?;
            send_echo(fd.as_raw_fd(), ip, ident, seq)?;
            return Some(Self::Echo { fd, ip });
        }
        let (ip, port, request) = if wan.probe_mode == ProbeMode::Http {
            let (ip, port, path) = parse_http_target(target)?;
            let method = if wan.sentinel.is_some() {
                "GET"
            } else {
                "HEAD"
            };
            let head = format!("{method} {path} HTTP/1.1\r\nHost: {ip}:{port}\r\nUser-Agent: campus-mwan/0.1\r\nConnection: close\r\n\r\n");
            (ip, port, head.into_bytes())
        } else {
            let (ip, port) = parse_ip_port(target, 80)?;
            (ip, port, Vec::new())
        };
        let stream = connect(fd, &address(ip, port))?;
        Some(Self::Tcp {
            stream,
            request,
            written: 0,
            prefix: vec![0; if wan.sentinel.is_some() { 2048 } else { 13 }],
            used: 0,
        })
    }

    fn pollfd(&self) -> libc::pollfd {
        let (fd, events) = match self {
            Self::Echo { fd, .. } => (fd.as_raw_fd(), libc::POLLIN),
            Self::Tcp {
                stream,
                request,
                written,
                ..
            } => {
                let reading = !request.is_empty() && *written == request.len();
                (
                    stream.as_raw_fd(),
                    if reading { libc::POLLIN } else { libc::POLLOUT },
                )
            }
        };
        libc::pollfd {
            fd,
            events,
            revents: 0,
        }
    }

    // Do only one nonblocking operation per socket so a split HTTP response
    // or unrelated ICMP traffic never stalls another target.
    fn advance(
        &mut self,
        ident: u16,
        seq: u16,
        expect: Option<&Sentinel>,
        transport: &mut bool,
    ) -> io::Result<bool> {
        match self {
            Self::Echo { fd, ip } => {
                let mut buf = [0u8; 256];
                let raw = fd.as_raw_fd();
                // SAFETY: recv writes at most buf.len() bytes to the live array.
                let n = unsafe { libc::recv(raw, buf.as_mut_ptr().cast(), buf.len(), 0) };
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(is_echo_reply(&buf[..n as usize], *ip, ident, seq))
            }
            Self::Tcp {
                stream,
                request,
                written,
                prefix,
                used,
            } => {
                if *written == 0 {
                    if let Some(e) = stream.take_error()? {
                        return Err(e);
                    }
                    *transport = true;
                    if request.is_empty() {
                        return Ok(true);
                    }
                }
                if *written < request.len() {
                    let n = stream.write(&request[*written..])?;
                    if n == 0 {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                    *written += n;
                    return Ok(false);
                }
                let n = stream.read(&mut prefix[*used..])?;
                *used += n;
                if let Some(expected) = expect {
                    return match classify(&prefix[..*used], expected, n) {
                        Reply::More => Ok(false),
                        Reply::Match => Ok(true),
                        Reply::Portal => Err(io::ErrorKind::InvalidData.into()),
                        Reply::Outage => Err(io::ErrorKind::UnexpectedEof.into()),
                    };
                }
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                if *used != prefix.len() {
                    return Ok(false);
                }
                if !http_success(prefix) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                Ok(true)
            }
        }
    }
}

// Count only successfully opened, still-owned sockets. The count is
// decremented before each descriptor closes, so overlap checks stay conservative.
static OPEN: std::sync::Mutex<usize> = std::sync::Mutex::new(0);
struct Token;
impl Token {
    fn acquire() -> Self {
        *OPEN.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        Self
    }
}
impl Drop for Token {
    fn drop(&mut self) {
        *OPEN.lock().unwrap_or_else(|e| e.into_inner()) -= 1;
    }
}
pub(super) fn nonprobe_fds() -> io::Result<usize> {
    let active = OPEN.lock().unwrap_or_else(|e| e.into_inner());
    let count =
        std::fs::read_dir("/proc/self/fd")?.try_fold(0usize, |n, item| item.map(|_| n + 1))?;
    Ok(count.saturating_sub(*active + 1))
}

pub(super) struct Round<'a> {
    wan: &'a WanConfig,
    pub transport: bool,
    pub portals: usize,
    pub local_error: bool,
    pub launched: usize,
    ident: u16,
    seq: u16,
    start: Instant,
    winner: Option<u8>,
    active: Vec<(Token, Attempt, Instant, u8)>,
    polls: Vec<libc::pollfd>,
}

impl<'a> Round<'a> {
    pub(super) fn positive(
        &self,
        collected: Instant,
        generation: u32,
        raw_us: u32,
    ) -> Option<super::Sample> {
        self.winner.map(|target| super::Sample {
            raw_us,
            collected,
            generation,
            target,
        })
    }
    pub fn active_count(&self) -> usize {
        self.active.len()
    }
    pub fn new(wan: &'a WanConfig, ident: u16, seq: u16, start: Instant) -> Self {
        Self {
            wan,
            ident,
            seq,
            start,
            winner: None,
            active: Vec::new(),
            transport: false,
            portals: 0,
            local_error: false,
            launched: 0,
            polls: Vec::new(),
        }
    }
}

impl super::ProbeRound for Round<'_> {
    fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }
    fn pending(&self) -> bool {
        !self.active.is_empty()
    }
    fn launch(&mut self, index: usize, target: &str) {
        let started = Instant::now();
        if let Some(attempt) = Attempt::start(self.wan, target, self.ident, self.seq) {
            // Bound descriptors even for a hand-written, oversized target list.
            // Keep the rotating primary and retire the oldest alternate first.
            const MAX_ACTIVE: usize = 16;
            if self.active.len() == MAX_ACTIVE {
                self.active.remove(1);
            }
            self.active
                .push((Token::acquire(), attempt, started, index as u8));
            self.launched += 1;
        } else {
            self.local_error = true
        }
    }
    fn wait(&mut self, timeout: Duration) -> Option<u32> {
        self.polls.clear();
        self.polls
            .extend(self.active.iter().map(|(_, a, ..)| a.pollfd()));
        // SAFETY: polls owns exactly len initialized writable pollfd entries;
        // all referenced descriptors remain live until poll returns.
        let ready = unsafe {
            libc::poll(
                self.polls.as_mut_ptr(),
                self.polls.len() as _,
                timeout.as_millis().max(1) as i32,
            )
        };
        if ready < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            self.local_error = true;
            self.active.clear();
        }
        if ready <= 0 {
            return None;
        }
        let mut result = None;
        let mut events = self.polls.iter();
        self.active.retain_mut(|(_, attempt, started, index)| {
            let Some(pfd) = events.next() else {
                return false;
            };
            if result.is_some() || pfd.revents == 0 {
                return true;
            }
            if pfd.revents & pfd.events == 0 {
                return false;
            }
            match attempt.advance(
                self.ident,
                self.seq,
                self.wan.sentinel.as_ref(),
                &mut self.transport,
            ) {
                Ok(true) => {
                    self.winner = Some(*index);
                    result = Some(started.elapsed().as_micros().max(1) as u32);
                    false
                }
                Ok(false) => true,
                Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                    self.portals += 1;
                    false
                }
                Err(e) => matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ),
            }
        });
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_service_never_accepts_portals() {
        let ok = b"HTTP/1.1 204 No Content\r\n\r\n";
        let redirect = b"HTTP/1.1 302 Found\r\n\r\n";
        let wrong = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nlogin";
        for response in [ok.as_slice(), redirect, wrong] {
            assert!(http_success(response));
        }
        assert_eq!(classify(ok, &Sentinel::NoContent, 1), Reply::Match);
        for response in [redirect.as_slice(), wrong] {
            assert_eq!(classify(response, &Sentinel::NoContent, 0), Reply::Portal);
        }
        let body = Sentinel::Body("alive".into());
        assert_eq!(classify(wrong, &body, 0), Reply::Portal);
        assert_eq!(
            classify(b"HTTP/1.1 200 OK\r\n\r\nali", &body, 1),
            Reply::More
        );
        assert_eq!(
            classify(b"HTTP/1.1 200 OK\r\n\r\nalive", &body, 0),
            Reply::Match
        );
        assert_eq!(
            classify(b"HTTP/1.1 503 Error\r\n\r\n", &body, 0),
            Reply::Outage
        );
    }

    #[test]
    fn icmp_checksum_validates_rfc1071() {
        let mut pkt = [0u8; 16];
        pkt[0] = 8;
        pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        pkt[6..8].copy_from_slice(&0x0001u16.to_be_bytes());
        pkt[8..16].copy_from_slice(b"CMWAN001");
        let csum = internet_checksum(&pkt);
        pkt[2..4].copy_from_slice(&csum.to_be_bytes());
        // Checksum over packet including valid checksum yields 0
        assert_eq!(internet_checksum(&pkt), 0);
    }

    #[test]
    fn parses_http_targets() {
        assert_eq!(
            parse_http_target("http://203.0.113.50:8080/health"),
            Some((Ipv4Addr::new(203, 0, 113, 50), 8080, "/health".to_string()))
        );
        assert_eq!(
            parse_http_target("203.0.113.50"),
            Some((Ipv4Addr::new(203, 0, 113, 50), 80, "/".to_string()))
        );
    }

    #[test]
    fn accepts_only_successful_http_status_prefixes() {
        assert!(http_success(b"HTTP/1.1 204 No Content\r\n"));
        assert!(http_success(b"HTTP/1.0 302 Found"));
        assert!(!http_success(b"HTTP/1.1 500 Error"));
        assert!(!http_success(b"HTTP/1.1 2000"));
        assert!(!http_success(b"garbage 200 OK"));
        assert!(!http_success(b"HTTP/1.1 20"));
        assert!(parse_http_target("203.0.113.50:0").is_none());
    }

    #[test]
    fn echo_reply_must_match_request_and_checksum() {
        let ip = Ipv4Addr::new(203, 0, 113, 5);
        let mut packet = [0; 36];
        packet[0] = 0x45;
        packet[12..16].copy_from_slice(&ip.octets());
        packet[25] = 1;
        packet[27] = 2;
        packet[28..].copy_from_slice(b"CMWAN001");
        let checksum = internet_checksum(&packet[20..]);
        packet[22..24].copy_from_slice(&checksum.to_be_bytes());
        assert!(is_echo_reply(&packet, ip, 1, 2));
        assert!(!is_echo_reply(&packet, ip, 1, 3));
        assert!(!is_echo_reply(&packet[..35], ip, 1, 2));
        assert!(!is_echo_reply(&packet, Ipv4Addr::LOCALHOST, 1, 2));
        packet[22] ^= 1;
        assert!(!is_echo_reply(&packet, ip, 1, 2));
    }
}
