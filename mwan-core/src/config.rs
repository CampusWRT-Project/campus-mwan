use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::Path;

mod budget;
mod image;
pub use image::RuleImage;
mod coverage;
pub use budget::{check_budget, probe_limit};

use mwan_common::{
    wan_slot_mark, GlobalConfig, PolicyRule, CFG_FLAG_PRESERVE_MARK, MAX_WANS, MODE_FAILOVER,
    MODE_LOWEST_RTT, MODE_WEIGHTED, RULE_ACTION_MODE, RULE_ACTION_PIN, STICKY_DST, STICKY_FLOW,
    STICKY_NONE, STICKY_SRC,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeMode {
    Tcp,
    Icmp,
    Http,
    None,
}

impl ProbeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ProbeMode::Tcp => "tcp",
            ProbeMode::Icmp => "icmp",
            ProbeMode::Http => "http",
            ProbeMode::None => "none",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "tcp" => ProbeMode::Tcp,
            "icmp" | "ping" => ProbeMode::Icmp,
            "http" => ProbeMode::Http,
            "none" | "off" | "disabled" => ProbeMode::None,
            _ => return Err("unknown probe mode".into()),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capacity {
    pub group: String,
    pub down: u64,
    pub up: u64,
    pub ceiling: (u64, u64),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sentinel {
    NoContent,
    Body(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WanConfig {
    pub line_id: String,
    pub requested_slot: Option<u32>,
    pub auto_table: bool,
    pub capacity: Option<Capacity>,
    pub sentinel: Option<Sentinel>,
    pub path_epoch: u32,
    pub ifindex: Option<u32>,
    pub resolved: Option<(Option<Ipv4Addr>, Option<Ipv4Addr>)>,
    pub slot: u32,
    pub name: String,
    pub dev: String,
    pub enabled: bool,
    pub weight: u32,
    pub metric: u32,
    pub table_id: u32,
    pub fwmark: u32,
    pub gateway: Option<Ipv4Addr>,
    pub probe_mode: ProbeMode,
    pub targets: Vec<String>,
    pub interval_ms: u64,
    pub timeout_ms: u64,
    pub down_count: u32,
    pub up_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LpmPolicyEntry {
    pub net_host: u32,
    pub prefix_len: u32,
    pub cidr_str: String,
    pub rule: PolicyRule,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientPolicyEntry {
    pub ip_host: u32,
    pub rule: PolicyRule,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedConfig {
    pub managed: bool,
    pub surplus_trim: bool,
    pub request: Option<String>,
    pub global: GlobalConfig,
    pub manage_routes: bool,
    pub symmetric_return: bool,
    pub flush_ct_on_fail: bool,
    pub wans: Vec<WanConfig>,
    pub rules: std::sync::Arc<RuleImage>,
}

impl std::ops::Deref for LoadedConfig {
    type Target = RuleImage;
    fn deref(&self) -> &RuleImage {
        &self.rules
    }
}

impl Default for LoadedConfig {
    fn default() -> Self {
        Self {
            managed: false,
            surplus_trim: false,
            request: None,
            global: GlobalConfig::default(),
            manage_routes: true,
            symmetric_return: false,
            flush_ct_on_fail: false,
            wans: Vec::new(),
            rules: Default::default(),
        }
    }
}

pub fn parse_ipv4_host(s: &str) -> Option<u32> {
    let addr: Ipv4Addr = s.trim().parse().ok()?;
    Some(u32::from(addr))
}

pub fn format_ipv4_host(ip_host: u32) -> String {
    Ipv4Addr::from(ip_host).to_string()
}

pub fn parse_cidr_host(s: &str) -> Option<(u32, u32)> {
    let trimmed = s.trim();
    if let Some((ip_s, plen_s)) = trimmed.split_once('/') {
        let ip = parse_ipv4_host(ip_s)?;
        let plen: u32 = number(plen_s, 0, 32).ok()?;

        let mask = if plen == 0 {
            0u32
        } else {
            !0u32 << (32 - plen)
        };
        Some((ip & mask, plen))
    } else {
        let ip = parse_ipv4_host(trimmed)?;
        Some((ip, 32))
    }
}

fn parse_mode(s: &str) -> Result<u32, String> {
    Ok(match s.trim().to_ascii_lowercase().as_str() {
        "weighted" | "balance" | "balanced" | "lb" => MODE_WEIGHTED,
        "lowest_rtt" | "rtt" | "latency" => MODE_LOWEST_RTT,
        "failover" => MODE_FAILOVER,
        _ => return Err("unknown routing mode".into()),
    })
}

pub fn mode_name(mode: u32) -> &'static str {
    match mode {
        MODE_WEIGHTED => "weighted",
        MODE_LOWEST_RTT => "lowest_rtt",
        _ => "failover",
    }
}

fn parse_sticky_mode(s: &str) -> Result<u32, String> {
    Ok(match s.trim().to_ascii_lowercase().as_str() {
        "none" | "off" | "0" => STICKY_NONE,
        "flow" | "5tuple" => STICKY_FLOW,
        "src" | "client" => STICKY_SRC,
        "dst" => STICKY_DST,
        _ => return Err("unknown sticky mode".into()),
    })
}

pub fn sticky_name(mode: u32) -> &'static str {
    match mode {
        STICKY_NONE => "none",
        STICKY_FLOW => "flow",
        STICKY_SRC => "src",
        _ => "dst",
    }
}

fn parse_bool(s: &str) -> Result<bool, String> {
    match s.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err("invalid boolean".into()),
    }
}

fn number<T: std::str::FromStr + PartialOrd>(s: &str, min: T, max: T) -> Result<T, String> {
    s.parse::<T>()
        .ok()
        .filter(|n| s.bytes().all(|b| b.is_ascii_digit()) && n >= &min && n <= &max)
        .ok_or("invalid or out-of-range number".into())
}

fn identifier(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn extension(wans: &mut [WanConfig], parts: &[&str]) -> Result<(), String> {
    let name = parts.get(1).ok_or("missing WAN")?;
    let idx = wans
        .iter()
        .position(|w| w.name == *name)
        .ok_or("unresolved WAN")?;
    match parts {
        ["slot", _, slot] if wans[idx].requested_slot.is_none() => {
            let slot = number(slot, 0, MAX_WANS as u32 - 1)?;
            if wans[idx].preferred_slot().is_some_and(|s| s != slot) {
                return Err("slot does not match routing table".into());
            }
            wans[idx].requested_slot = Some(slot);
        }
        ["capacity", _, group, d, u, gd, gu]
            if identifier(group) && wans[idx].capacity.is_none() =>
        {
            let bps = |s: &str| number(s, 1u64, (1u64 << 53) - 1);
            let ceiling = (bps(gd)?, bps(gu)?);
            if wans
                .iter()
                .filter_map(|w| w.capacity.as_ref())
                .any(|c| c.group == *group && c.ceiling != ceiling)
            {
                return Err("conflicting group ceilings".into());
            }
            wans[idx].capacity = Some(Capacity {
                group: group.to_string(),
                down: bps(d)?,
                up: bps(u)?,
                ceiling,
            })
        }
        ["service", _, expect]
            if wans[idx].probe_mode == ProbeMode::Http && wans[idx].sentinel.is_none() =>
        {
            let w = &mut wans[idx];
            let endpoints = w
                .targets
                .iter()
                .filter_map(|t| {
                    t.strip_prefix("http://")
                        .unwrap_or(t)
                        .split(['/', ':'])
                        .next()
                })
                .collect::<HashSet<_>>();
            if endpoints.len() != 2 || w.targets.len() != 2 {
                return Err("service requires two independent IPv4 targets".into());
            }
            w.sentinel = Some(if *expect == "204" {
                Sentinel::NoContent
            } else {
                Sentinel::Body(
                    expect
                        .strip_prefix("200:")
                        .filter(|body| identifier(body))
                        .ok_or("invalid service sentinel")?
                        .into(),
                )
            })
        }
        _ => return Err("invalid or duplicate WAN extension".into()),
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct RawRule {
    is_lpm: bool,
    selector: String,
    action_kind: String,
    target: String,
    fallback: u32,
}

pub fn is_safe_iface_name(dev: &str) -> bool {
    !dev.is_empty()
        && dev.len() < libc::IFNAMSIZ
        && !matches!(dev, "." | "all" | "default")
        && !dev.starts_with('-')
        && !dev.contains("..")
        && dev
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
}

pub fn valid_table_id(id: u32) -> bool {
    (100..=65_000).contains(&id) && !matches!(id, 253..=255 | 1240 | 1241)
}

fn valid_target(s: &str, mode: ProbeMode) -> bool {
    let endpoint = if mode == ProbeMode::Http {
        s.strip_prefix("http://")
            .unwrap_or(s)
            .split('/')
            .next()
            .unwrap_or("")
    } else {
        s
    };
    let ip = if let Some((addr, port)) = endpoint.split_once(':') {
        if number(port, 1u16, u16::MAX).is_err() {
            return false;
        }
        addr
    } else {
        endpoint
    };
    ip.parse::<Ipv4Addr>().is_ok()
}

pub fn parse_config_str(text: &str) -> Result<LoadedConfig, String> {
    if text.len() > 65536 || text.contains('\0') {
        return Err("invalid or oversized policy".into());
    }
    let mut keys = HashSet::new();
    let mut cfg = LoadedConfig::default();
    let mut image = RuleImage::default();
    let mut raw_rules: Vec<RawRule> = Vec::new();
    let mut preserve_mark = false;

    for (line_no, raw_line) in text.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }

        if let Some((k, v)) = line
            .split_once('=')
            .filter(|(k, _)| !k.trim().contains(char::is_whitespace))
        {
            let key = k.trim();
            let val = v.trim();
            if !keys.insert(if key == "default_mode" { "mode" } else { key }) {
                return Err("duplicate setting".into());
            }
            match key {
                "request_id"
                    if val.len() == 32
                        && val
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) =>
                {
                    cfg.request = Some(val.to_owned())
                }
                "enabled" => cfg.global.enabled = u32::from(parse_bool(val)?),
                "mode" | "default_mode" => cfg.global.default_mode = parse_mode(val)?,
                "sticky_mode" => cfg.global.sticky_mode = parse_sticky_mode(val)?,
                "sticky_timeout_s" => {
                    cfg.global.sticky_timeout_s = number(val, 0, 86400)?;
                }
                "lan_ip" => {
                    cfg.global.lan_ip_host = parse_ipv4_host(val).ok_or("invalid LAN IPv4")?
                }
                "lan_mask" => {
                    cfg.global.lan_mask_host = parse_ipv4_host(val)
                        .filter(|m| m.leading_ones() == m.count_ones())
                        .ok_or("invalid netmask")?
                }
                "family" if matches!(val, "4" | "ipv4") => {}
                "preserve_mark" => preserve_mark = parse_bool(val)?,
                "symmetric_return" => cfg.symmetric_return = parse_bool(val)?,
                "surplus_trim" => cfg.surplus_trim = parse_bool(val)?,
                "manage_routes" => cfg.manage_routes = parse_bool(val)?,
                "flush_ct_on_fail" => cfg.flush_ct_on_fail = parse_bool(val)?,
                _ => return Err("unsupported setting or family (IPv4 only)".into()),
            }
            continue;
        }

        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }

        match parts[0] {
            "wan" => {
                // wan <name> <dev> <weight> <metric> <table_id> <probe_mode> <targets_csv> <interval_ms> <timeout_ms> <down_count> <up_count> [gateway] [line_id=<id>]
                if !(12..=14).contains(&parts.len()) {
                    return Err(format!(
                        "line {}: wan directive expects 12 to 14 fields, got {}",
                        line_no + 1,
                        parts.len()
                    ));
                }
                if cfg.wans.len() >= MAX_WANS {
                    return Err(format!(
                        "budget_exceeded: line {}: maximum of {} WAN interfaces exceeded",
                        line_no + 1,
                        MAX_WANS
                    ));
                }
                let slot = cfg.wans.len() as u32;
                let name = parts[1].to_string();
                let dev = parts[2].to_string();
                if !is_safe_iface_name(&dev) {
                    return Err(format!("line {}: invalid WAN device", line_no + 1));
                }
                if !identifier(&name)
                    || cfg
                        .wans
                        .iter()
                        .any(|w| w.name == name || w.name == dev || w.dev == name)
                {
                    return Err(format!("line {}: duplicate WAN name", line_no + 1));
                }
                let weight = number(parts[3], 1, 100)?;
                let metric = number(parts[4], 0, u32::MAX)?;
                let auto_table = parts[5] == "auto";
                let table_id = if auto_table {
                    1000 + slot
                } else {
                    number(parts[5], 100, 65000)?
                };
                if !valid_table_id(table_id) {
                    return Err("reserved table ID".into());
                }
                let probe_mode = ProbeMode::parse(parts[6])?;
                let targets: Vec<String> = if parts[7] == "-" {
                    Vec::new()
                } else {
                    parts[7]
                        .split(',')
                        .map(str::trim)
                        .map(ToString::to_string)
                        .collect()
                };
                if targets.len() > 16
                    || targets.iter().any(|t| {
                        t.len() > 256
                            || t.is_empty()
                            || t.contains(char::is_control)
                            || !valid_target(t, probe_mode)
                    })
                {
                    return Err("invalid probe target".into());
                }
                let interval_ms = number(parts[8], 200, 60_000)?;
                let timeout_ms = number(parts[9], 100, 15_000)?;
                let down_count = number(parts[10], 1, 20)?;
                let up_count = number(parts[11], 1, 20)?;
                let inline = parts.get(12).and_then(|v| v.strip_prefix("line_id="));
                if inline.is_some() && parts.len() == 14 {
                    return Err("duplicate line_id".into());
                }
                let gateway = parts
                    .get(12)
                    .filter(|s| **s != "-" && inline.is_none())
                    .map(|s| s.parse::<Ipv4Addr>().map_err(|_| "invalid gateway"))
                    .transpose()?;
                let line_id = parts.get(13).map_or(inline.unwrap_or(name.as_str()), |v| {
                    v.strip_prefix("line_id=").unwrap_or(v)
                });
                if !identifier(line_id) || cfg.wans.iter().any(|w| w.line_id == line_id) {
                    return Err("invalid or duplicate line_id".into());
                }
                cfg.wans.push(WanConfig {
                    line_id: line_id.to_owned(),
                    requested_slot: None,
                    auto_table,
                    capacity: None,
                    sentinel: None,
                    path_epoch: 0,
                    ifindex: None,
                    resolved: None,
                    slot,
                    name,
                    dev,
                    enabled: true,
                    weight,
                    metric,
                    table_id,
                    fwmark: wan_slot_mark(slot),
                    gateway,
                    probe_mode,
                    targets,
                    interval_ms,
                    timeout_ms,
                    down_count,
                    up_count,
                });
            }
            "slot" | "service" | "capacity" => extension(&mut cfg.wans, &parts)?,
            "lpm" | "cidr" | "client" => {
                // lpm <cidr> <pin|mode> <target> [fallback]
                // client <ipv4> <pin|mode> <target> [fallback]
                if !(4..=5).contains(&parts.len()) {
                    return Err(format!("line {}: invalid policy rule", line_no + 1));
                }
                let fallback = u32::from(parse_bool(parts.get(4).unwrap_or(&"1"))?);
                raw_rules.push(RawRule {
                    is_lpm: parts[0] != "client",
                    selector: parts[1].to_string(),
                    action_kind: parts[2].to_ascii_lowercase(),
                    target: parts[3].to_string(),
                    fallback,
                });
            }
            _ => return Err("unknown policy directive".into()),
        }
    }

    if cfg.symmetric_return
        && (!cfg.manage_routes
            || cfg
                .wans
                .iter()
                .any(|w| w.dev == "lo" || cfg.wans.iter().filter(|p| p.dev == w.dev).count() != 1))
    {
        return Err("symmetric_return requires unique managed WAN devices".into());
    }
    validate_bindings(&cfg.wans)?;
    cfg.global.wan_count = cfg.wans.len() as u32;
    cfg.global.flags = if preserve_mark {
        CFG_FLAG_PRESERVE_MARK
    } else {
        0
    };

    let mut name_to_slot: HashMap<String, u32> = HashMap::new();
    for w in &cfg.wans {
        name_to_slot.insert(w.name.clone(), w.slot);

        name_to_slot.entry(w.dev.clone()).or_insert(w.slot);
    }

    for rr in raw_rules {
        let rule = match rr.action_kind.as_str() {
            "pin" => {
                if cfg.wans.iter().filter(|w| w.dev == rr.target).count() > 1
                    || (rr.fallback == 0 && !cfg.manage_routes)
                {
                    return Err("ambiguous or externally managed strict pin".into());
                }
                if let (Some(a), Ok(b)) = (name_to_slot.get(&rr.target), rr.target.parse::<u32>()) {
                    if *a != b && (b as usize) < cfg.wans.len() {
                        return Err("ambiguous numeric alias".into());
                    }
                }
                let slot = name_to_slot.get(&rr.target).copied().or_else(|| {
                    rr.target
                        .parse::<u32>()
                        .ok()
                        .filter(|&i| (i as usize) < cfg.wans.len())
                });
                let wan_idx = slot.ok_or_else(|| {
                    format!(
                        "unresolved WAN pin target '{}' for {}",
                        rr.target, rr.selector
                    )
                })?;
                PolicyRule {
                    policy_id: 0,
                    action: RULE_ACTION_PIN,
                    wan_idx,
                    mode: 0,
                    fallback: rr.fallback,
                }
            }
            "mode" => PolicyRule {
                policy_id: 0,
                action: RULE_ACTION_MODE,
                wan_idx: 0,
                mode: parse_mode(&rr.target)?,
                fallback: 1,
            },
            _ => return Err(format!("invalid policy action '{}'", rr.action_kind)),
        };

        if rr.is_lpm {
            if image.lpm_rules.len() >= 1024 {
                return Err("too many CIDR rules (maximum 1024)".into());
            }
            let (net_host, prefix_len) = parse_cidr_host(&rr.selector)
                .ok_or_else(|| format!("invalid CIDR selector '{}'", rr.selector))?;
            image.lpm_rules.push(LpmPolicyEntry {
                net_host,
                prefix_len,
                cidr_str: format!("{}/{}", format_ipv4_host(net_host), prefix_len),
                rule,
            });
        } else {
            if image.client_rules.len() >= 256 {
                return Err("too many client rules (maximum 256)".into());
            }
            let ip_host = parse_ipv4_host(&rr.selector)
                .ok_or_else(|| format!("invalid client selector '{}'", rr.selector))?;
            image.client_rules.push(ClientPolicyEntry { ip_host, rule });
        }
    }

    if cfg.wans.is_empty() {
        return Err("empty WAN plan".into());
    }
    image.index()?;
    cfg.rules = std::sync::Arc::new(image);
    Ok(cfg)
}

pub fn load_config_file(path: &Path) -> Result<LoadedConfig, String> {
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(65537).read_to_string(&mut text))
        .map_err(|e| format!("failed to read config {}: {e}", path.display()))?;
    parse_config_str(&text)
}

#[cfg(test)]
mod tests;

// Explicit slots take priority. For legacy policies check implicit table
// reservations in declaration order before consulting the boot journal.
fn validate_bindings(wans: &[WanConfig]) -> Result<(), String> {
    let mut tables = HashSet::new();
    let mut slots = HashSet::new();
    for w in wans
        .iter()
        .filter(|w| w.requested_slot.is_some())
        .chain(wans.iter().filter(|w| w.requested_slot.is_none()))
    {
        let slot = if w.auto_table && w.requested_slot.is_none() {
            (0..MAX_WANS as u32).find(|s| !slots.contains(s))
        } else {
            w.preferred_slot()
        };
        if slot.is_some_and(|s| !slots.insert(s)) {
            return Err("duplicate slot assignment".into());
        }
        if !w.auto_table && !tables.insert(w.table_id) {
            return Err("duplicate table ID".into());
        }
    }
    Ok(())
}

impl WanConfig {
    pub fn preferred_slot(&self) -> Option<u32> {
        self.requested_slot.or_else(|| {
            self.table_id
                .checked_sub(1000)
                .filter(|&s| !self.auto_table && s < MAX_WANS as u32)
        })
    }

    pub fn probe_addresses(&self) -> std::collections::BTreeSet<Ipv4Addr> {
        self.targets
            .iter()
            .filter_map(|t| {
                t.trim_start_matches("http://")
                    .split([':', '/'])
                    .next()?
                    .parse()
                    .ok()
            })
            .collect()
    }
}
