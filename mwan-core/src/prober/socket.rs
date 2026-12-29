//! Linux probe sockets share binding, nonblocking I/O and cancellation deadlines.
use std::ffi::CString;
use std::io::{self, Read, Write};
use std::mem::{size_of, size_of_val};
use std::net::{Ipv4Addr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::config::{ProbeMode, WanConfig};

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

fn wait(fd: RawFd, events: i16, deadline: Instant, stop: &AtomicBool) -> Option<()> {
    let mut pfd = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    while !stop.load(Ordering::Relaxed) {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        let timeout = remaining.as_millis().clamp(1, 100) as i32;
        // SAFETY: poll has one initialized writable pollfd and the caller owns fd until return.
        let ready = unsafe { libc::poll(&mut pfd, 1, timeout) };
        if ready > 0 {
            return (pfd.revents & events != 0).then_some(());
        }
        if ready < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            break;
        }
    }
    None
}

fn connect(
    fd: OwnedFd,
    addr: &libc::sockaddr_in,
    deadline: Instant,
    stop: &AtomicBool,
) -> Option<TcpStream> {
    let raw = fd.as_raw_fd();
    // SAFETY: addr is a complete AF_INET address, borrowed for the exact sockaddr_in byte count.
    let rc = unsafe {
        libc::connect(
            raw,
            (addr as *const libc::sockaddr_in).cast(),
            size_of_val(addr) as _,
        )
    };
    let stream = TcpStream::from(fd);
    if rc < 0 {
        if io::Error::last_os_error().raw_os_error() != Some(libc::EINPROGRESS) {
            return None;
        }
        wait(raw, libc::POLLOUT, deadline, stop)?;
        if stream.take_error().ok()?.is_some() {
            return None;
        }
    }
    Some(stream)
}

fn http_success(line: &[u8]) -> bool {
    matches!(line.get(..9), Some(b"HTTP/1.0 " | b"HTTP/1.1 "))
        && matches!(
            line.get(9..13),
            Some([b'2' | b'3', b'0'..=b'9', b'0'..=b'9', b' ' | b'\r' | b'\n'])
        )
}

fn http_head(
    mut stream: TcpStream,
    request: &str,
    deadline: Instant,
    stop: &AtomicBool,
) -> Option<()> {
    let fd = stream.as_raw_fd();
    let mut bytes = request.as_bytes();
    while !bytes.is_empty() {
        wait(fd, libc::POLLOUT, deadline, stop)?;
        match stream.write(bytes) {
            Ok(0) => return None,
            Ok(n) => bytes = &bytes[n..],
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                continue
            }
            Err(_) => return None,
        }
    }
    // The status prefix can span TCP segments. Ignore unrelated header bytes and encodings.
    let mut prefix = [0u8; 13];
    let mut used = 0;
    while used < prefix.len() {
        wait(fd, libc::POLLIN, deadline, stop)?;
        match stream.read(&mut prefix[used..]) {
            Ok(0) => return None,
            Ok(n) => used += n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                continue
            }
            Err(_) => return None,
        }
    }
    http_success(&prefix).then_some(())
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

fn echo(
    fd: RawFd,
    ip: Ipv4Addr,
    ident: u16,
    seq: u16,
    deadline: Instant,
    stop: &AtomicBool,
) -> Option<()> {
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
    if sent != pkt.len() as isize {
        return None;
    }
    let mut buf = [0u8; 256];
    loop {
        wait(fd, libc::POLLIN, deadline, stop)?;
        // SAFETY: recv writes at most buf.len() bytes. Only the returned prefix is inspected.
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            if matches!(
                io::Error::last_os_error().kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) {
                continue;
            }
            return None;
        }
        if is_echo_reply(&buf[..n as usize], ip, ident, seq) {
            return Some(());
        }
    }
}

pub(super) fn probe(
    wan: &WanConfig,
    target: &str,
    ident: u16,
    seq: u16,
    stop: &AtomicBool,
) -> Option<u32> {
    let (kind, protocol) = match wan.probe_mode {
        ProbeMode::Icmp => (libc::SOCK_RAW, libc::IPPROTO_ICMP),
        ProbeMode::Tcp | ProbeMode::Http => (libc::SOCK_STREAM, 0),
        ProbeMode::None => return Some(0),
    };
    let fd = open_socket(wan, kind, protocol)
        .map_err(|e| {
            eprintln!(
                "campus-mwan: cannot open or bind probe socket for {}: {e}",
                wan.dev
            );
        })
        .ok()?;
    let start = Instant::now();
    let deadline = start + Duration::from_millis(wan.timeout_ms);
    match wan.probe_mode {
        ProbeMode::Icmp => {
            let (ip, _) = parse_ip_port(target, 0)?;
            echo(fd.as_raw_fd(), ip, ident, seq, deadline, stop)?;
        }
        ProbeMode::Tcp => {
            let (ip, port) = parse_ip_port(target, 80)?;
            connect(fd, &address(ip, port), deadline, stop)?;
        }
        ProbeMode::Http => {
            let (ip, port, path) = parse_http_target(target)?;
            let stream = connect(fd, &address(ip, port), deadline, stop)?;
            let req = format!("HEAD {path} HTTP/1.1\r\nHost: {ip}:{port}\r\nUser-Agent: campus-mwan/0.1\r\nConnection: close\r\n\r\n");
            http_head(stream, &req, deadline, stop)?;
        }
        ProbeMode::None => return Some(0),
    }
    Some(start.elapsed().as_micros().max(1) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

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
