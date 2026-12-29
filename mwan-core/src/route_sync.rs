use std::collections::BTreeMap;
use std::fs;
use std::net::Ipv4Addr;
use std::process::Command;

use mwan_common::MWAN_MARK_MASK;

use crate::config::{is_safe_iface_name, LoadedConfig, WanConfig};
use crate::prober::LinkState;

mod rules;
use rules::*;

const SUPPRESS_RULE_PREF: u32 = 900;
const WAN_RULE_PREF_BASE: u32 = 1000;
const WAN_SRC_RULE_PREF_BASE: u32 = 1100;
const LOCAL_OUT_RULE_PREF: u32 = 1150;

#[derive(Clone, Debug, PartialEq, Eq)]
struct ManagedSlot {
    dev: String,
    table_id: u32,
    gateway: Option<Ipv4Addr>,
    wan_ip: Option<Ipv4Addr>,
    ready: bool,
}

pub struct RouteManager {
    installed_suppress: bool,
    global_arp_configured: bool,
    /// slot -> synced routing state
    managed_slots: BTreeMap<u32, ManagedSlot>,
    /// Currently installed router-local output table (`pref 1150 iif lo lookup <tbl>`)
    local_out_table: Option<u32>,
}

impl Default for RouteManager {
    fn default() -> Self {
        Self::new()
    }
}

impl RouteManager {
    pub fn new() -> Self {
        Self {
            installed_suppress: false,
            global_arp_configured: false,
            managed_slots: BTreeMap::new(),
            local_out_table: None,
        }
    }

    pub fn resolved_gateway(&self, slot: u32) -> Option<Ipv4Addr> {
        self.managed_slots.get(&slot).and_then(|s| s.gateway)
    }

    /// Retry DHCP discovery and failed route installation at the faster interval.
    pub fn has_unresolved_gateway(&self, wans: &[WanConfig]) -> bool {
        wans.iter()
            .any(|wan| wan.enabled && !self.has_route(wan.slot))
    }

    pub fn has_route(&self, slot: u32) -> bool {
        self.managed_slots.get(&slot).is_some_and(|s| s.ready)
    }

    /// Synchronizes Linux per-WAN routing tables, `ip rule fwmark`
    /// and `from <wan_ip>` source rules, connected subnet routes, loose `rp_filter=2`, and
    /// same-subnet `macvlan` ARP isolation (`arp_ignore=1`, `arp_announce=2`, `arp_filter=1`).
    pub fn sync_routes(&mut self, cfg: &LoadedConfig) {
        let wans = &cfg.wans;
        if !cfg.manage_routes {
            if !self.managed_slots.is_empty()
                || self.installed_suppress
                || self.local_out_table.is_some()
            {
                self.cleanup();
            }
            return;
        }

        if !self.global_arp_configured {
            set_global_multiwan_arp_sysctls();
            self.global_arp_configured = true;
        }
        // Keep Qualcomm NSS/ECM policy-routing offload synchronized even if ecm.ko
        // loads asynchronously 20-60s after boot (e.g. IPQ50xx nss-dwmac-up).
        sync_ecm_mwan3_compat();

        let Some(existing_rules) = read_ip_rules() else {
            return;
        };
        // Retire only tables identified by our slot, mark and mask, or tracked
        // in memory. Remove them before a reload can reuse the same table.
        let mut previous = managed_rules(&existing_rules);
        if !previous.is_empty() && has_suppress_rule(&existing_rules, SUPPRESS_RULE_PREF) {
            self.installed_suppress = true;
        }
        previous.extend(
            self.managed_slots
                .iter()
                .map(|(&slot, w)| (slot, w.table_id)),
        );
        for (slot, table) in previous {
            let next = wans.iter().find(|w| w.enabled && w.slot == slot);
            if next.is_some_and(|w| w.table_id == table) {
                if let Some(old) = self.managed_slots.get(&slot) {
                    if next.is_some_and(|w| old.dev != w.dev) {
                        self.defunct_ecm_for_wan(&old.dev);
                        run_ip(&["route", "flush", "table", &table.to_string()]);
                    }
                }
                continue;
            }
            if let Some(old) = self.managed_slots.remove(&slot) {
                self.defunct_ecm_for_wan(&old.dev);
            }
            remove_slot_rules(&existing_rules, slot, table);
            run_ip(&["route", "flush", "table", &table.to_string()]);
        }

        // Ensure connected/static routes in `main` win over fwmark policy rules, while
        // default route (prefix length 0) falls through to per-WAN fwmark tables.
        if !has_suppress_rule(&existing_rules, SUPPRESS_RULE_PREF) {
            let pref_s = SUPPRESS_RULE_PREF.to_string();
            if run_ip(&[
                "rule",
                "add",
                "pref",
                &pref_s,
                "lookup",
                "main",
                "suppress_prefixlength",
                "0",
            ]) {
                self.installed_suppress = true;
            }
        }

        let proc_route = match fs::read_to_string("/proc/net/route") {
            Ok(routes) => routes,
            Err(e) => {
                eprintln!("campus-mwan: read /proc/net/route failed: {e}");
                return;
            }
        };

        for wan in wans {
            if !wan.enabled {
                continue;
            }
            set_wan_iface_sysctls(&wan.dev);

            let gw = wan
                .gateway
                .or_else(|| parse_gateway_from_proc_route(&proc_route, &wan.dev));
            let wan_ip = discover_iface_ipv4(&wan.dev);
            let tbl = wan.table_id.to_string();

            // Populate connected subnet routes in the per-WAN table so same-subnet macvlan
            // nexthop/source lookups never depend exclusively on `main`.
            for (net_ip, plen) in parse_connected_routes_from_proc_route(&proc_route, &wan.dev) {
                let cidr = format!("{net_ip}/{plen}");
                if let Some(ip) = wan_ip {
                    let ip_s = ip.to_string();
                    if !run_ip(&[
                        "route", "replace", &cidr, "dev", &wan.dev, "scope", "link", "src", &ip_s,
                        "table", &tbl,
                    ]) {
                        run_ip(&[
                            "route", "replace", &cidr, "dev", &wan.dev, "scope", "link", "table",
                            &tbl,
                        ]);
                    }
                } else {
                    run_ip(&[
                        "route", "replace", &cidr, "dev", &wan.dev, "scope", "link", "table", &tbl,
                    ]);
                }
            }

            let ready = if let Some(gw_ip) = gw {
                let gw_s = gw_ip.to_string();
                let mut ok = false;
                if let Some(ip) = wan_ip {
                    let ip_s = ip.to_string();
                    ok = run_ip(&[
                        "route", "replace", "default", "via", &gw_s, "dev", &wan.dev, "src", &ip_s,
                        "onlink", "table", &tbl,
                    ]);
                }
                if !ok {
                    ok = run_ip(&[
                        "route", "replace", "default", "via", &gw_s, "dev", &wan.dev, "onlink",
                        "table", &tbl,
                    ]);
                }
                ok || run_ip(&[
                    "route", "replace", "default", "via", &gw_s, "dev", &wan.dev, "table", &tbl,
                ])
            } else if is_p2p_dev(&wan.dev) {
                run_ip(&[
                    "route", "replace", "default", "dev", &wan.dev, "table", &tbl,
                ])
            } else {
                false
            };
            if ready {
                run_ip(&[
                    "route",
                    "del",
                    "unreachable",
                    "default",
                    "metric",
                    "65535",
                    "table",
                    &tbl,
                ]);
            } else {
                // Prevent fwmark lookups for an unresolved/down non-P2P WAN table from
                // falling through to `main` (which would leak pinned traffic onto another WAN).
                run_ip(&[
                    "route",
                    "replace",
                    "unreachable",
                    "default",
                    "metric",
                    "65535",
                    "table",
                    &tbl,
                ]);
                run_ip(&["route", "del", "default", "metric", "0", "table", &tbl]);
            }

            let fw_pref_u32 = WAN_RULE_PREF_BASE + wan.slot;
            let fw_rule_ok =
                has_fwmark_rule(&existing_rules, fw_pref_u32, wan.fwmark, wan.table_id)
                    || run_ip(&[
                        "rule",
                        "add",
                        "pref",
                        &fw_pref_u32.to_string(),
                        "fwmark",
                        &format!("{:#x}/{:#x}", wan.fwmark, MWAN_MARK_MASK),
                        "lookup",
                        &tbl,
                    ]);
            let src_pref = WAN_SRC_RULE_PREF_BASE + wan.slot;
            sync_source_rule(&existing_rules, src_pref, wan.table_id, wan_ip);

            self.managed_slots.insert(
                wan.slot,
                ManagedSlot {
                    dev: wan.dev.clone(),
                    table_id: wan.table_id,
                    gateway: gw.filter(|_| ready && fw_rule_ok),
                    wan_ip,
                    ready: ready && fw_rule_ok,
                },
            );
        }
    }

    /// Routes router-originated internet traffic (sysntpd NTP, QoS latency prober, opkg/curl)
    /// through the lowest-metric healthy managed WAN (`pref 1150 iif lo lookup <tbl>`).
    /// Runs AFTER `pref 900` (connected subnets), `1000+slot` (fwmark auth), and `1100+slot`
    /// (`from <wan_ip>` health prober), and BEFORE `main` (which may have an unauthenticated
    /// parent `wan` default route in single-line macvlan multi-dial setups).
    pub fn sync_local_out_rule(&mut self, cfg: &LoadedConfig, runtime_up: &[LinkState]) {
        if !cfg.manage_routes {
            return;
        }
        let target = pick_local_out_table(&cfg.wans, runtime_up, &self.managed_slots);
        let Some(existing) = read_ip_rules() else {
            return;
        };
        let pref = LOCAL_OUT_RULE_PREF.to_string();
        // Recover a stale local-output rule left by a previous instance even
        // when the new target is None. Restrict removal to our own tables.
        for slot in self.managed_slots.values() {
            if target != Some(slot.table_id)
                && has_local_out_rule(&existing, LOCAL_OUT_RULE_PREF, slot.table_id)
            {
                remove_local_rule(slot.table_id);
            }
        }
        self.local_out_table = None;
        if let Some(table) = target {
            if has_local_out_rule(&existing, LOCAL_OUT_RULE_PREF, table)
                || run_ip(&[
                    "rule",
                    "add",
                    "pref",
                    &pref,
                    "iif",
                    "lo",
                    "lookup",
                    &table.to_string(),
                ])
            {
                self.local_out_table = Some(table);
            }
        }
    }

    /// Surgically evicts Qualcomm NSS/ECM hardware-accelerated flows bound to a failed
    /// or removed WAN interface so failover redirects immediately instead of black-holing
    /// existing connections inside NSS firmware. Safe no-op on non-ECM systems.
    pub fn defunct_ecm_for_wan(&self, dev: &str) {
        if !is_safe_iface_name(dev) {
            return;
        }
        let by_iface = std::path::Path::new("/proc/sys/net/ecm/defunct_by_iface");
        if by_iface.exists() && fs::write(by_iface, format!("{dev}\n")).is_ok() {
            eprintln!("campus-mwan: defuncted NSS/ECM hardware flows on {dev} (defunct_by_iface)");
            return;
        }
        let by_mac = std::path::Path::new("/proc/sys/net/ecm/defunct_by_mac");
        if by_mac.exists() {
            if let Ok(raw_mac) = fs::read_to_string(format!("/sys/class/net/{dev}/address")) {
                let mac = raw_mac.trim();
                if is_valid_mac_str(mac) && fs::write(by_mac, format!("{mac}\n")).is_ok() {
                    eprintln!(
                        "campus-mwan: defuncted NSS/ECM hardware flows on {dev} via MAC {mac}"
                    );
                    return;
                }
            }
        }
        let defunct_all = std::path::Path::new("/sys/kernel/debug/ecm/ecm_db/defunct_all");
        if defunct_all.exists() && fs::write(defunct_all, b"1\n").is_ok() {
            eprintln!("campus-mwan: defuncted all NSS/ECM flows after {dev} state change");
        }
    }

    /// Optional targeted conntrack flush ONLY for the failed WAN's IP (never global flush).
    pub fn flush_conntrack_for_wan(&self, dev: &str) {
        if let Some(wan_ip) = discover_iface_ipv4(dev) {
            let ip_s = wan_ip.to_string();
            match Command::new("conntrack")
                .args(["-D", "--reply-dst", &ip_s])
                .output()
            {
                Ok(out) if out.status.success() => {}
                Ok(out) => eprintln!(
                    "campus-mwan: conntrack for {dev} exited with {}",
                    out.status
                ),
                Err(e) => eprintln!("campus-mwan: conntrack for {dev} failed: {e}"),
            }
        }
    }

    /// Cleanly removes all `campus-mwan`-managed `ip rule` and routing table entries.
    pub fn cleanup(&mut self) {
        if let Some(table) = self.local_out_table.take() {
            remove_local_rule(table);
        }
        if self.installed_suppress {
            run_ip(&[
                "rule",
                "del",
                "pref",
                &SUPPRESS_RULE_PREF.to_string(),
                "lookup",
                "main",
                "suppress_prefixlength",
                "0",
            ]);
            self.installed_suppress = false;
        }
        for (slot, wan) in std::mem::take(&mut self.managed_slots) {
            self.defunct_ecm_for_wan(&wan.dev);
            remove_mark_rule(slot, wan.table_id);
            if let Some(ip) = wan.wan_ip {
                remove_source_rule(WAN_SRC_RULE_PREF_BASE + slot, wan.table_id, ip);
            }
            run_ip(&["route", "flush", "table", &wan.table_id.to_string()]);
        }
    }
}

fn run_ip(args: &[&str]) -> bool {
    match Command::new("ip").arg("-4").args(args).output() {
        Ok(out) if out.status.success() => return true,
        // Deleting a route that has already disappeared is normal during DHCP changes.
        Ok(out)
            if args.get(1) == Some(&"del")
                && String::from_utf8_lossy(&out.stderr).contains("No such") => {}
        Ok(out) => eprintln!(
            "campus-mwan: ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ),
        Err(e) => eprintln!("campus-mwan: cannot run ip {}: {e}", args.join(" ")),
    }
    false
}

pub fn is_p2p_dev(dev: &str) -> bool {
    dev.starts_with("ppp")
        || dev.starts_with("l2tp-")
        || dev.starts_with("wg")
        || dev.starts_with("tun")
        || dev.starts_with("tap")
        || dev.starts_with("utun")
        || dev.starts_with("singtun")
}

fn pick_local_out_table(
    wans: &[WanConfig],
    runtime_up: &[LinkState],
    managed_slots: &BTreeMap<u32, ManagedSlot>,
) -> Option<u32> {
    let mut best: Option<(u32, u32, u32)> = None; // (metric, slot, table_id)
    for (idx, wan) in wans.iter().enumerate() {
        if !wan.enabled {
            continue;
        }
        let is_up = runtime_up.get(idx).is_some_and(|s| s.is_up());
        if !is_up {
            continue;
        }
        let has_route = managed_slots.get(&wan.slot).map_or_else(
            || is_p2p_dev(&wan.dev) || wan.gateway.is_some(),
            |slot| slot.ready,
        );
        if !has_route {
            continue;
        }
        let key = (wan.metric, wan.slot, wan.table_id);
        if best.is_none_or(|b| (key.0, key.1) < (b.0, b.1)) {
            best = Some(key);
        }
    }
    best.map(|(_, _, tbl)| tbl)
}

fn set_global_multiwan_arp_sysctls() {
    // Prevent ARP flux on same-subnet macvlan / multi-WAN setups so upstream switches
    // and campus BRAS gateways never bind WAN3+'s IP to WAN1's MAC address.
    for scope in ["all", "default"] {
        set_arp_sysctls(scope);
    }
}

fn write_sysctl(scope: &str, key: &str, value: &[u8]) {
    let path = format!("/proc/sys/net/ipv4/conf/{scope}/{key}");
    if let Err(e) = fs::write(&path, value) {
        eprintln!("campus-mwan: write {path} failed: {e}");
    }
}

fn set_arp_sysctls(scope: &str) {
    write_sysctl(scope, "arp_ignore", b"1\n");
    write_sysctl(scope, "arp_announce", b"2\n");
    write_sysctl(scope, "arp_filter", b"1\n");
}

/// Ensures Qualcomm NSS/ECM respects `skb->mark` + source IP during route lookup so
/// `campus-mwan` fwmark policy tables (`table 1000+slot`) accelerate cleanly on NSS.
fn sync_ecm_mwan3_compat() {
    let path = std::path::Path::new("/proc/sys/net/ecm/mwan3_enable");
    if let Ok(cur) = fs::read_to_string(path) {
        if cur.trim() != "1" && fs::write(path, b"1\n").is_ok() {
            eprintln!("campus-mwan: enabled net.ecm.mwan3_enable=1 for NSS/ECM policy routing");
        }
    }
}

fn is_valid_mac_str(mac: &str) -> bool {
    let bytes = mac.as_bytes();
    if bytes.len() != 17 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if i % 3 == 2 {
            if b != b':' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    !mac.eq_ignore_ascii_case("00:00:00:00:00:00")
}

fn set_wan_iface_sysctls(dev: &str) {
    if is_safe_iface_name(dev) {
        write_sysctl(dev, "rp_filter", b"2\n");
        set_arp_sysctls(dev);
    }
}

pub fn parse_gateway_from_proc_route(content: &str, dev: &str) -> Option<Ipv4Addr> {
    let mut best: Option<(u32, Ipv4Addr)> = None;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 || cols[7] != "00000000" {
            continue;
        }
        if cols[0] != dev {
            continue;
        }
        // Destination == 00000000 (default route)
        if cols[1] != "00000000" {
            continue;
        }
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        // RTF_UP (0x1) | RTF_GATEWAY (0x2)
        if (flags & 0x3) != 0x3 {
            continue;
        }
        let (Ok(gw_raw), Ok(metric)) = (u32::from_str_radix(cols[2], 16), cols[6].parse::<u32>())
        else {
            continue;
        };
        let gw = Ipv4Addr::from(gw_raw.to_ne_bytes());
        if best.is_none_or(|(bm, _)| metric < bm) {
            best = Some((metric, gw));
        }
    }
    best.map(|(_, ip)| ip)
}

/// Parses direct connected subnet routes (`RTF_UP` without `RTF_GATEWAY`) for `dev`.
pub fn parse_connected_routes_from_proc_route(content: &str, dev: &str) -> Vec<(Ipv4Addr, u32)> {
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 || cols[0] != dev {
            continue;
        }
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        // RTF_UP (0x1) and NOT RTF_GATEWAY (0x2)
        if (flags & 0x3) != 0x1 {
            continue;
        }
        let Ok(dst_raw) = u32::from_str_radix(cols[1], 16) else {
            continue;
        };
        let Ok(mask_raw) = u32::from_str_radix(cols[7], 16) else {
            continue;
        };
        let mask_host = u32::from_be_bytes(mask_raw.to_ne_bytes());
        if mask_host == 0 {
            continue;
        }
        let plen = mask_host.leading_ones();
        // Skip non-contiguous masks (including /32 host routes is valid)
        if plen == 0 || plen > 32 || (plen < 32 && (mask_host << plen) != 0) {
            continue;
        }
        let net_ip = Ipv4Addr::from(dst_raw.to_ne_bytes());
        if !out.contains(&(net_ip, plen)) {
            out.push((net_ip, plen));
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn discover_iface_ipv4(dev: &str) -> Option<Ipv4Addr> {
    use std::ffi::CString;

    let cdev = CString::new(dev).ok()?;
    let mut ifaddrs: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: ifaddrs is a writable out-pointer, freed once below only on success.
    if unsafe { libc::getifaddrs(&mut ifaddrs) } != 0 || ifaddrs.is_null() {
        return None;
    }

    let mut found = None;
    let mut cur = ifaddrs;
    while !cur.is_null() {
        // SAFETY: cur is a non-null node of the still-owned getifaddrs list.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            // SAFETY: Both non-null names are NUL-terminated and alive through strcmp.
            let name_match = unsafe { libc::strcmp(ifa.ifa_name, cdev.as_ptr()) == 0 };
            // SAFETY: The non-null address contains at least the common sockaddr family field.
            let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
            if name_match && family == libc::AF_INET {
                // SAFETY: AF_INET selects sockaddr_in. Read only the initialized address field.
                let addr = unsafe { (*ifa.ifa_addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr };
                found = Some(Ipv4Addr::from(u32::from_be(addr)));
                break;
            }
        }
        cur = ifa.ifa_next;
    }
    // SAFETY: This is the original successful list head and no node is accessed after free.
    unsafe {
        libc::freeifaddrs(ifaddrs);
    }
    found
}

#[cfg(not(target_os = "linux"))]
fn discover_iface_ipv4(_dev: &str) -> Option<Ipv4Addr> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lowest_metric_default_gateway_from_proc_net_route() {
        let sample = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth1\t00000000\t0101630A\t0003\t0\t0\t10\t00000000\t0\t0\t0
eth2\t00000000\t0102630A\t0003\t0\t0\t20\t00000000\t0\t0\t0
eth2\t0002630A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
        assert_eq!(
            parse_gateway_from_proc_route(sample, "eth1"),
            Some(Ipv4Addr::new(10, 99, 1, 1))
        );
        assert_eq!(
            parse_gateway_from_proc_route(sample, "eth2"),
            Some(Ipv4Addr::new(10, 99, 2, 1))
        );
        assert_eq!(parse_gateway_from_proc_route(sample, "eth3"), None);
    }

    #[test]
    fn parses_connected_subnets_and_matches_existing_ip_rules() {
        let sample = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
mdw1\t00000000\tFED4090A\t0003\t0\t0\t100\t00000000\t0\t0\t0
mdw1\t00D4090A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
mdm2\t00D4090A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
        assert_eq!(
            parse_connected_routes_from_proc_route(sample, "mdw1"),
            vec![(Ipv4Addr::new(10, 9, 212, 0), 24)]
        );
        assert_eq!(
            parse_connected_routes_from_proc_route(sample, "mdm2"),
            vec![(Ipv4Addr::new(10, 9, 212, 0), 24)]
        );
        assert!(is_p2p_dev("pppoe-wan"));
        assert!(is_p2p_dev("wg0"));
        assert!(!is_p2p_dev("mdw1"));
        assert!(!is_p2p_dev("eth1"));

        let rules = "\
0:\tfrom all lookup local
900:\tfrom all lookup main suppress_prefixlength 0
1000:\tfrom all fwmark 0x4000000/0xfc000000 lookup 1000
1002:\tfrom all fwmark 0xc000000/0xfc000000 lookup 1002
1102:\tfrom 10.9.212.155 lookup 1002
";
        assert!(has_suppress_rule(rules, 900));
        assert!(has_fwmark_rule(rules, 1000, 0x0400_0000, 1000));
        assert!(has_fwmark_rule(rules, 1002, 0x0c00_0000, 1002));
        assert!(!has_fwmark_rule(rules, 1001, 0x0800_0000, 1001));
        assert!(has_src_rule(
            rules,
            1102,
            Ipv4Addr::new(10, 9, 212, 155),
            1002
        ));
        assert!(!has_src_rule(
            rules,
            1102,
            Ipv4Addr::new(10, 9, 212, 156),
            1002
        ));

        let local_rules = "1150:\tfrom all iif lo lookup 1001\n";
        assert!(has_local_out_rule(local_rules, 1150, 1001));
        assert!(!has_local_out_rule(local_rules, 1150, 1000));
    }

    #[test]
    fn picks_lowest_metric_healthy_wan_for_local_out_rule() {
        let make_wan = |slot: u32, dev: &str, metric: u32, gw: Option<Ipv4Addr>| WanConfig {
            slot,
            name: format!("md_{slot}"),
            dev: dev.to_string(),
            enabled: true,
            weight: 1,
            metric,
            table_id: 1000 + slot,
            fwmark: (slot + 1) << 26,
            gateway: gw,
            probe_mode: crate::config::ProbeMode::Tcp,
            targets: vec![],
            interval_ms: 3000,
            timeout_ms: 1500,
            down_count: 5,
            up_count: 2,
        };
        let wans = vec![
            make_wan(0, "mdw1", 100, Some(Ipv4Addr::new(10, 9, 212, 254))),
            make_wan(1, "mdm2", 110, Some(Ipv4Addr::new(10, 9, 212, 254))),
        ];
        let slots = BTreeMap::new();
        assert_eq!(
            pick_local_out_table(&wans, &[LinkState::Up, LinkState::Up], &slots),
            Some(1000)
        );
        // Fails over router-local NTP/prober traffic to mdm2 when mdw1 is down
        assert_eq!(
            pick_local_out_table(&wans, &[LinkState::Down, LinkState::Up], &slots),
            Some(1001)
        );
        // Returns None when all WANs are down
        assert_eq!(
            pick_local_out_table(&wans, &[LinkState::Down, LinkState::Down], &slots),
            None
        );
    }

    #[test]
    fn validates_iface_names_and_mac_strings_for_ecm_defunct() {
        assert!(is_safe_iface_name("mdw1"));
        assert!(is_safe_iface_name("eth0.35"));
        assert!(is_safe_iface_name("pppoe-wan"));
        assert!(!is_safe_iface_name(""));
        assert!(!is_safe_iface_name("../eth0"));
        assert!(!is_safe_iface_name("this_interface_name_is_too_long"));

        assert!(is_valid_mac_str("00:e0:4c:6a:ad:b1"));
        assert!(is_valid_mac_str("50:EC:50:7B:8C:DF"));
        assert!(!is_valid_mac_str("00:00:00:00:00:00"));
        assert!(!is_valid_mac_str("00:e0:4c:6a:ad"));
        assert!(!is_valid_mac_str("00-e0-4c-6a-ad-b1"));
    }

    #[test]
    fn ignores_invalid_rows_and_nondefault_zero_prefix_routes() {
        let routes = "header\n\
            eth1 00000000 invalid 0003 0 0 1 00000000\n\
            eth1 00000000 0201630A 0003 0 0 2 00000080\n\
            eth1 00000000 0101630A 0003 0 0 3 00000000\n";
        assert_eq!(
            parse_gateway_from_proc_route(routes, "eth1"),
            Some(Ipv4Addr::new(10, 99, 1, 1))
        );
    }
}
