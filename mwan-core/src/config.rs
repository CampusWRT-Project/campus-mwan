use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::Ipv4Addr;
use std::path::Path;

mod budget;
pub use budget::check_budget;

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
    pub request: Option<String>,
    pub global: GlobalConfig,
    pub manage_routes: bool,
    pub flush_ct_on_fail: bool,
    pub wans: Vec<WanConfig>,
    pub lpm_rules: Vec<LpmPolicyEntry>,
    pub client_rules: Vec<ClientPolicyEntry>,
}

impl Default for LoadedConfig {
    fn default() -> Self {
        Self {
            request: None,
            global: GlobalConfig::default(),
            manage_routes: true,
            flush_ct_on_fail: false,
            wans: Vec::new(),
            lpm_rules: Vec::new(),
            client_rules: Vec::new(),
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
    let mut raw_rules: Vec<RawRule> = Vec::new();
    let mut used_tables: HashSet<u32> = HashSet::new();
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
                // wan <name> <dev> <weight> <metric> <table_id> <probe_mode> <targets_csv> <interval_ms> <timeout_ms> <down_count> <up_count> [gateway]
                if !(12..=13).contains(&parts.len()) {
                    return Err(format!(
                        "line {}: wan directive expects 12 or 13 fields, got {}",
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
                let table_id = number(parts[5], 100, 65000)?;
                if !valid_table_id(table_id) || !used_tables.insert(table_id) {
                    return Err("reserved or duplicate table ID".into());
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
                let gateway = parts
                    .get(12)
                    .filter(|s| **s != "-")
                    .map(|s| s.parse::<Ipv4Addr>().map_err(|_| "invalid gateway"))
                    .transpose()?;
                cfg.wans.push(WanConfig {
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
            "service" | "capacity" => extension(&mut cfg.wans, &parts)?,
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
                    action: RULE_ACTION_PIN,
                    wan_idx,
                    mode: 0,
                    fallback: rr.fallback,
                }
            }
            "mode" => PolicyRule {
                action: RULE_ACTION_MODE,
                wan_idx: 0,
                mode: parse_mode(&rr.target)?,
                fallback: 1,
            },
            _ => return Err(format!("invalid policy action '{}'", rr.action_kind)),
        };

        if rr.is_lpm {
            if cfg.lpm_rules.len() >= 1024 {
                return Err("too many CIDR rules (maximum 1024)".into());
            }
            let (net_host, prefix_len) = parse_cidr_host(&rr.selector)
                .ok_or_else(|| format!("invalid CIDR selector '{}'", rr.selector))?;
            if cfg
                .lpm_rules
                .iter()
                .any(|r| r.net_host == net_host && r.prefix_len == prefix_len)
            {
                return Err("duplicate CIDR".into());
            }
            cfg.lpm_rules.push(LpmPolicyEntry {
                net_host,
                prefix_len,
                cidr_str: format!("{}/{}", format_ipv4_host(net_host), prefix_len),
                rule,
            });
        } else {
            if cfg.client_rules.len() >= 256 {
                return Err("too many client rules (maximum 256)".into());
            }
            let ip_host = parse_ipv4_host(&rr.selector)
                .ok_or_else(|| format!("invalid client selector '{}'", rr.selector))?;
            if cfg.client_rules.iter().any(|r| r.ip_host == ip_host) {
                return Err("duplicate client".into());
            }
            cfg.client_rules.push(ClientPolicyEntry { ip_host, rule });
        }
    }

    if cfg.wans.is_empty() {
        return Err("empty WAN plan".into());
    }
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
mod tests {
    use super::*;

    #[test]
    fn parses_full_policy_config_and_resolves_wan_names() {
        let sample = r#"
# Campus-MWAN test policy
enabled=1
mode=weighted
sticky_mode=flow
sticky_timeout_s=300
lan_ip=192.168.100.1
lan_mask=255.255.255.0
preserve_mark=1
manage_routes=1
flush_ct_on_fail=1

lpm 10.88.5.7/16 pin wan2 0
client 192.168.100.55 mode lowest_rtt

wan wan1 eth1 3 10 1000 tcp 223.5.5.5:53,119.29.29.29:53 1500 800 3 2 10.0.1.1
wan wan2 eth2 1 20 1001 icmp 114.114.114.114 2000 1000 2 2 -
"#;
        let cfg = parse_config_str(sample).expect("parse should succeed");
        assert_eq!(cfg.global.enabled, 1);
        assert_eq!(cfg.global.default_mode, MODE_WEIGHTED);
        assert_eq!(cfg.global.sticky_mode, STICKY_FLOW);
        assert_eq!(cfg.global.sticky_timeout_s, 300);
        assert_eq!(
            cfg.global.lan_ip_host,
            u32::from(Ipv4Addr::new(192, 168, 100, 1))
        );
        assert_eq!(
            cfg.global.lan_mask_host,
            u32::from(Ipv4Addr::new(255, 255, 255, 0))
        );
        assert_eq!(cfg.global.flags, CFG_FLAG_PRESERVE_MARK);
        assert_eq!(cfg.global.wan_count, 2);
        assert!(cfg.manage_routes);
        assert!(cfg.flush_ct_on_fail);

        assert_eq!(cfg.wans[0].name, "wan1");
        assert_eq!(cfg.wans[0].fwmark, 0x0400_0000);
        assert_eq!(cfg.wans[0].gateway, Some(Ipv4Addr::new(10, 0, 1, 1)));
        assert_eq!(cfg.wans[0].targets.len(), 2);

        assert_eq!(cfg.wans[1].name, "wan2");
        assert_eq!(cfg.wans[1].fwmark, 0x0800_0000);
        assert_eq!(cfg.wans[1].gateway, None);
        assert_eq!(cfg.wans[1].probe_mode, ProbeMode::Icmp);

        // Two-pass rule resolution works even when rules appear before wan definitions
        assert_eq!(cfg.lpm_rules.len(), 1);
        assert_eq!(cfg.lpm_rules[0].cidr_str, "10.88.0.0/16");
        assert_eq!(cfg.lpm_rules[0].rule.action, RULE_ACTION_PIN);
        assert_eq!(cfg.lpm_rules[0].rule.wan_idx, 1);
        assert_eq!(cfg.lpm_rules[0].rule.fallback, 0);

        assert_eq!(cfg.client_rules.len(), 1);
        assert_eq!(cfg.client_rules[0].rule.action, RULE_ACTION_MODE);
        assert_eq!(cfg.client_rules[0].rule.mode, MODE_LOWEST_RTT);
    }

    #[test]
    fn rejects_invalid_cidrs_silently_and_enforces_max_wans() {
        assert_eq!(parse_cidr_host("192.168.1.1/33"), None);
        assert_eq!(parse_cidr_host("not-an-ip/24"), None);
        assert_eq!(
            parse_cidr_host("203.0.113.99"),
            Some((u32::from(Ipv4Addr::new(203, 0, 113, 99)), 32))
        );

        let mut text = String::new();
        for i in 0..=MAX_WANS {
            text.push_str(&format!(
                "wan w{i} eth{i} 1 10 {} none - 1000 500 3 2 -\n",
                1000 + i
            ));
        }
        assert!(parse_config_str(&text)
            .unwrap_err()
            .starts_with("budget_exceeded"));
    }

    #[test]
    fn rejects_conflicting_table_ids_across_multiple_wans() {
        let sample = "\
enabled=1
mode=weighted
sticky_mode=flow
wan wan1 eth1 1 10 1000 tcp 223.5.5.5:53 2000 1000 3 2 -
wan wan2 eth2 1 20 1001 tcp 223.5.5.5:53 2000 1000 3 2 -
wan wan3 eth3 1 30 1000 tcp 223.5.5.5:53 2000 1000 3 2 -
wan wan4 eth4 1 40 1000 tcp 223.5.5.5:53 2000 1000 3 2 -
";
        assert!(parse_config_str(sample).unwrap_err().contains("duplicate"));
    }

    #[test]
    fn rejects_reserved_tables_and_invalid_devices() {
        for table in [99, 253, 254, 255, 1240, 1241, 65001] {
            assert!(
                parse_config_str(&format!("wan w eth1 1 10 {table} none - 1000 500 3 2 -"))
                    .is_err()
            );
        }
        for dev in ["all", "default", ".", "-test", "bad/name", "bad\0name"] {
            assert!(
                parse_config_str(&format!("wan w {dev} 1 10 1000 none - 1000 500 3 2 -")).is_err()
            );
        }
    }

    #[test]
    fn rejects_missing_pins_and_overflow_and_rebinds_names_on_reorder() {
        let primary = "wan primary eth1 1 10 1000 none - 1000 500 3 2 -\n";
        let backup = "wan backup pppoe-2 1 20 1001 none - 1000 500 3 2 -\n";
        let pin = "client 192.0.2.1 pin backup 0\n";
        assert!(parse_config_str(&format!("{primary}{pin}"))
            .unwrap_err()
            .contains("backup"));
        for (first, second, slot) in [(primary, backup, 1), (backup, primary, 0)] {
            let cfg = parse_config_str(&format!("{pin}{first}{second}")).unwrap();
            assert_eq!(cfg.client_rules[0].rule.wan_idx, slot);
            assert_eq!(cfg.client_rules[0].rule.fallback, 0);
        }
        for (rule, limit) in [(pin, 256), ("lpm 10.0.0.0/8 pin backup 0\n", 1024)] {
            let mut full = backup.to_owned();
            for i in 0..limit {
                full.push_str(&format!(
                    "{} 10.0.{}.{} pin backup 0\n",
                    if limit == 256 { "client" } else { "lpm" },
                    i / 256,
                    i % 256
                ));
            }
            assert!(parse_config_str(&full).is_ok());
            assert!(parse_config_str(&format!("{full}{rule}"))
                .unwrap_err()
                .contains("maximum"));
        }
    }

    #[test]
    fn preserves_http_queries_and_rejects_alias_conflicts() {
        let sample = "wan uplink eth0 1 10 1000 http http://192.0.2.1/check?a=1 1000 500 3 2 -\n\
                      wan backup uplink 1 20 1001 none - 1000 500 3 2 -\n\
                      client 192.0.2.3 pin uplink";
        assert!(parse_config_str(sample).is_err());
        let cfg = parse_config_str(&sample.replace("backup uplink", "backup eth2")).unwrap();
        assert_eq!(cfg.wans[0].targets[0], "http://192.0.2.1/check?a=1");
        assert_eq!(cfg.client_rules[0].rule.wan_idx, 0);
        assert!(parse_config_str(&sample.replace("wan backup", "wan uplink")).is_err());
    }

    #[test]
    fn strict_policy_rejections() {
        let base = "wan p eth1 1 10 1000 none - 2000 1000 3 2 -\n";
        for bad in [
            "mode=typo",
            "sticky_mode=bad",
            "enabled=2",
            "family=dual",
            "client 2001:db8::1 pin p 0",
            "client 10.0.0.1 mode typo",
            "client 10.0.0.1 pin missing 0",
            "lpm 10.0.1.1/24 pin p\nlpm 10.0.1.2/24 pin p",
            "wan y eth2 1 1 1000 none - 2000 1000 3 2",
        ] {
            assert!(parse_config_str(&format!("{base}{bad}")).is_err(), "{bad}");
        }
        for invalid in ["abc", "0", "101", "-1", "4294967296"] {
            assert!(parse_config_str(&base.replace(" 1 10", &format!(" {invalid} 10"))).is_err());
        }
    }

    #[test]
    fn service_and_capacity_require_complete_consistent_metadata() {
        let base = "wan a eth1 1 10 1000 http 192.0.2.1,192.0.2.2 1000 500 3 2\nwan b eth2 1 20 1001 none - 1000 500 3 2\n";
        let plan = format!(
            "{base}capacity a shared 12500000 2500000 12500000 2500000\nservice a 200:alive\n"
        );
        assert!(parse_config_str(&plan).is_ok());
        for invalid in [
            "capacity b shared 6250000 1250000 999 2500000",
            "capacity b group 0 1 1 1",
            "service b 204",
            "service a 302",
        ] {
            assert!(parse_config_str(&format!("{plan}{invalid}")).is_err());
        }
        assert!(parse_config_str(&plan.replace("192.0.2.2", "192.0.2.1")).is_err());
    }
}
