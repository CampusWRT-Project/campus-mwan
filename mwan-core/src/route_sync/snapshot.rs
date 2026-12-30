//! One preflight per generation. The main table supplies DHCP and connected
//! routes, while numeric iproute2 output also includes policy tables.
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::net::Ipv4Addr;
use std::process::Command;

use super::command::bounded_output;

pub(super) fn field<'a>(line: &'a str, field: &str) -> Option<&'a str> {
    let mut words = line.split_whitespace();
    words.find(|&word| word == field)?;
    words.next()
}

// Tag our routes independently of table ownership. Never flush other protocols.
pub(super) const PROTOCOL: &str = "242";

#[derive(Default)]
pub(super) struct Interface {
    pub ip: Option<Ipv4Addr>,
    gateway: Option<(u32, Ipv4Addr)>,
    pub networks: Vec<(Ipv4Addr, u32)>,
}

impl Interface {
    pub fn gateway(&self) -> Option<Ipv4Addr> {
        self.gateway.map(|(_, ip)| ip)
    }
}

#[derive(Default)]
pub(super) struct Snapshot {
    pub rules: String,
    pub interfaces: BTreeMap<String, Interface>,
    pub tables: BTreeMap<u32, Vec<Route>>,
    // Separate from owned entries so disposal cannot mutate foreign routes.
    pub(super) foreign: BTreeMap<u32, Vec<(String, u32)>>,
}

impl Snapshot {
    pub fn read() -> Result<Self, String> {
        let rules = read_ip(&["rule", "show"])?;
        let routes = read_ip(&["route", "show", "table", "all"])?;
        let mut main = String::new();
        fs::File::open("/proc/net/route")
            .and_then(|f| f.take(131073).read_to_string(&mut main))
            .map_err(|e| format!("read /proc/net/route: {e}"))?;
        if rules.is_empty()
            || main.len() > 131072
            || !main.ends_with('\n')
            || !main.starts_with("Iface")
        {
            return Err("invalid /proc/net/route header".into());
        }
        let mut snapshot = Self::parse(rules, &routes, &main);
        for (dev, ip) in addresses()? {
            snapshot.interfaces.entry(dev).or_default().ip = Some(ip);
        }
        Ok(snapshot)
    }

    pub fn parse(rules: String, routes: &str, main: &str) -> Self {
        let mut snapshot = Self {
            rules,
            ..Self::default()
        };
        for line in routes.lines() {
            if let Some((table, route)) = Route::parse(line) {
                snapshot.tables.entry(table).or_default().push(route);
            } else if let Some(table) = field(line, "table").and_then(|t| t.parse().ok()) {
                let mut words = line.split_whitespace();
                let Some(mut prefix) = words.next() else {
                    continue;
                };
                if !matches!(prefix, "default" | "0.0.0.0/0") && !prefix.contains('.') {
                    let Some(dest) = words.next() else { continue };
                    prefix = dest;
                }
                let prefix = match prefix {
                    "default" | "0.0.0.0/0" => "default".into(),
                    host if !host.contains('/') => format!("{host}/32"),
                    cidr => cidr.to_owned(),
                };
                let metric = field(line, "metric")
                    .and_then(|m| m.parse().ok())
                    .unwrap_or(0);
                snapshot
                    .foreign
                    .entry(table)
                    .or_default()
                    .push((prefix, metric));
            }
        }
        for line in main.lines().skip(1) {
            let cols: Vec<_> = line.split_whitespace().collect();
            if cols.len() < 8 {
                continue;
            }
            let Ok(flags) = u32::from_str_radix(cols[3], 16) else {
                continue;
            };
            let address = |s: &str| {
                u32::from_str_radix(s, 16)
                    .ok()
                    .map(|n| Ipv4Addr::from(n.to_ne_bytes()))
            };
            let (Some(dst), Some(mask)) = (address(cols[1]), address(cols[7])) else {
                continue;
            };
            let iface = snapshot.interfaces.entry(cols[0].to_owned()).or_default();
            if flags & 3 == 3 && dst.is_unspecified() && mask.is_unspecified() {
                let (Some(ip), Ok(metric)) = (address(cols[2]), cols[6].parse()) else {
                    continue;
                };
                if iface.gateway.is_none_or(|(old, _)| metric < old) {
                    iface.gateway = Some((metric, ip));
                }
            } else if flags & 3 == 1 {
                let bits = u32::from(mask);
                let prefix = bits.leading_ones();
                if prefix > 0
                    && prefix == bits.count_ones()
                    && !iface.networks.contains(&(dst, prefix))
                {
                    iface.networks.push((dst, prefix));
                }
            }
        }
        snapshot
    }

    pub fn interface(&self, dev: &str) -> Option<&Interface> {
        self.interfaces.get(dev)
    }

    pub fn owned_routes(&self, table: u32) -> &[Route] {
        self.tables
            .get(&table)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    pub fn install(
        &self,
        table: u32,
        route: &Route,
        conflict: &mut Option<String>,
        run: &mut impl FnMut(&[&str]) -> bool,
    ) -> bool {
        if let Some(reason) = self.conflict(table, route) {
            conflict.get_or_insert(reason);
            return false;
        }
        let observed = self.owned_routes(table);
        if observed.contains(route) {
            return true;
        }
        // Exclusive add also protects missing keys against a foreign writer
        // racing our snapshot. Replace only previously owned keys.
        let op = if observed.iter().any(|old| old.same_key(route)) {
            "replace"
        } else {
            "add"
        };
        route.apply(table, op, run)
    }

    fn conflict(&self, table: u32, route: &Route) -> Option<String> {
        let (dest, metric) = match route {
            Route::Connected(prefix, ..) | Route::Probe(prefix, ..) => (prefix.as_str(), 0),
            Route::Default(..) => ("default", 0),
            Route::Unreachable => ("default", 65535),
        };
        self.foreign
            .get(&table)?
            .iter()
            .find(|(p, m)| p == dest && *m == metric)?;
        Some(format!(
            "foreign route conflict in table {table}: {dest} metric {metric}"
        ))
    }
}

pub(super) fn read_ip(args: &[&str]) -> Result<String, String> {
    let out = bounded_output(Command::new("ip").args(["-4", "-N"]).args(args))
        .map_err(|e| format!("ip {}: {e}", args.join(" ")))?;
    if !out.status.success() || !out.stderr.is_empty() {
        return Err(format!(
            "ip {}: {} {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    if !out.stdout.is_empty() && !out.stdout.ends_with(b"\n") {
        return Err("truncated ip output".into());
    }
    String::from_utf8(out.stdout).map_err(|e| e.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Route {
    Connected(String, String, Option<Ipv4Addr>),
    Default(String, Option<Ipv4Addr>, Option<Ipv4Addr>),
    Probe(String, String, Ipv4Addr, Option<Ipv4Addr>),
    Unreachable,
}

impl Route {
    pub(super) fn parse(line: &str) -> Option<(u32, Self)> {
        let table = field(line, "table")?.parse().ok()?;
        if field(line, "proto")? != PROTOCOL {
            return None;
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut words = line.split_whitespace();
        let first = words.next()?;
        let guard = matches!(first, "unreachable" | "7");
        if guard {
            words.next()?;
        }
        while let Some(key) = words.next() {
            if !seen.insert(key) {
                return None;
            }
            match key {
                "table" | "proto" | "metric" => {
                    words.next()?;
                }
                "src" | "via" if !guard => {
                    words.next()?.parse::<Ipv4Addr>().ok()?;
                }
                "dev" if !guard => {
                    words.next()?;
                }
                "scope" if !guard && matches!(words.next()?, "253" | "link") => {}
                "onlink" if !guard => {}
                _ => return None,
            }
        }
        if (first == "default" && seen.contains("via") && seen.contains("scope"))
            || (first != "default" && seen.contains("onlink") && seen.contains("scope"))
        {
            return None;
        }
        if seen.contains("via") != seen.contains("onlink") && !guard {
            return None;
        }
        let mut fields = line.split_whitespace();
        let dest = fields.next()?;
        if matches!(dest, "unreachable" | "7")
            && fields.next() == Some("default")
            && field(line, "metric") == Some("65535")
        {
            return Some((table, Self::Unreachable));
        }
        if field(line, "metric").is_some_and(|m| m != "0") {
            return None;
        }
        let dev = field(line, "dev")?.to_owned();
        let src = field(line, "src").and_then(|s| s.parse().ok());
        if dest == "default" {
            let gateway = field(line, "via").and_then(|s| s.parse().ok());
            return Some((table, Self::Default(dev, gateway, src)));
        }
        if let Some(via) = field(line, "via") {
            let ip = dest.trim_end_matches("/32").parse::<Ipv4Addr>().ok()?;
            return Some((
                table,
                Self::Probe(format!("{ip}/32"), dev, via.parse().ok()?, src),
            ));
        }
        if !matches!(field(line, "scope"), Some("253" | "link")) || field(line, "via").is_some() {
            return None;
        }
        let cidr = if dest.contains('/') {
            dest.to_owned()
        } else {
            format!("{dest}/32")
        };
        Some((table, Self::Connected(cidr, dev, src)))
    }

    pub fn same_key(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Connected(a, ..) | Self::Probe(a, ..),
                Self::Connected(b, ..) | Self::Probe(b, ..),
            ) => a == b,
            (Self::Default(..), Self::Default(..)) | (Self::Unreachable, Self::Unreachable) => true,
            _ => false,
        }
    }

    pub fn apply(
        &self,
        table: u32,
        operation: &str,
        run: &mut impl FnMut(&[&str]) -> bool,
    ) -> bool {
        let table = table.to_string();
        let mut args = vec!["route", operation];
        let via;
        let source;
        match self {
            Self::Connected(prefix, dev, src) => {
                args.extend([prefix.as_str(), "dev", dev, "scope", "link"]);
                if let Some(ip) = src {
                    source = ip.to_string();
                    args.extend(["src", &source]);
                }
            }
            Self::Probe(prefix, dev, gw, src) => {
                via = gw.to_string();
                args.extend([prefix.as_str(), "via", &via, "dev", dev, "onlink"]);
                if let Some(ip) = src {
                    source = ip.to_string();
                    args.extend(["src", &source]);
                }
            }
            Self::Default(dev, gw, src) => {
                args.push("default");
                if let Some(ip) = gw {
                    via = ip.to_string();
                    args.extend(["via", &via]);
                }
                args.extend(["dev", dev]);
                if let Some(ip) = src {
                    source = ip.to_string();
                    args.extend(["src", &source]);
                }
                if gw.is_some() {
                    args.push("onlink");
                }
            }
            Self::Unreachable => args.extend(["unreachable", "default", "metric", "65535"]),
        }
        args.extend(["table", &table, "proto", PROTOCOL]);
        run(&args)
    }
}

#[cfg(target_os = "linux")]
pub(super) fn addresses() -> Result<BTreeMap<String, Ipv4Addr>, String> {
    let mut head = std::ptr::null_mut();
    // SAFETY: head is a writable out-pointer and the list is freed once below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(format!("getifaddrs: {}", std::io::Error::last_os_error()));
    }
    let mut found = BTreeMap::new();
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: cur points to a live node in the owned address list.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            // SAFETY: A non-null address has at least the common sockaddr family field.
            let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
            if family == libc::AF_INET {
                // SAFETY: getifaddrs provides a live NUL-terminated interface name.
                let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) };
                // SAFETY: AF_INET identifies a sockaddr_in with an initialized sin_addr.
                let addr = unsafe { (*ifa.ifa_addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr };
                found
                    .entry(name.to_string_lossy().into_owned())
                    .or_insert(Ipv4Addr::from(addr.to_ne_bytes()));
            }
        }
        cur = ifa.ifa_next;
    }
    // SAFETY: The original list head has not been freed and no references escape.
    unsafe { libc::freeifaddrs(head) };
    Ok(found)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn addresses() -> Result<BTreeMap<String, Ipv4Addr>, String> {
    Err("getifaddrs requires Linux".into())
}
