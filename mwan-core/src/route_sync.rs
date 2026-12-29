use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::Ipv4Addr;
use std::process::Command;

use crate::config::{is_safe_iface_name, LoadedConfig, WanConfig};
use crate::prober::LinkState;

mod command;
#[cfg(test)]
mod guard_tests;
mod rules;
mod snapshot;
use rules::{
    mark_conflict, parse_rules,
    Presence::{Absent, Present},
    Rule, Rules,
};
use snapshot::{addresses, read_ip, Route, Snapshot};

#[derive(Debug, PartialEq, Eq)]
pub enum RouteSyncResult {
    Ready,
    Unresolved,
    SnapshotFailed(String),
    ApplyFailed,
    Conflict(String),
}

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
    retiring: BTreeSet<(u32, u32)>,
    rule_snapshot: Option<Rules>,
    /// slot -> synced routing state
    managed_slots: BTreeMap<u32, ManagedSlot>,
    /// dev -> last observed IPv4 address (survives link-down for targeted conntrack flush)
    last_wan_ips: BTreeMap<String, Ipv4Addr>,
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
            retiring: BTreeSet::new(),
            rule_snapshot: None,
            managed_slots: BTreeMap::new(),
            last_wan_ips: BTreeMap::new(),
            local_out_table: None,
        }
    }

    pub fn cached_wan_ip(&self, dev: &str) -> Option<Ipv4Addr> {
        self.managed_slots
            .values()
            .find(|s| s.dev == dev)
            .and_then(|s| s.wan_ip)
            .or_else(|| self.last_wan_ips.get(dev).copied())
    }

    pub fn snapshot_wan_ips(&self) -> BTreeMap<String, Ipv4Addr> {
        let mut map = self.last_wan_ips.clone();
        for s in self.managed_slots.values() {
            if let Some(ip) = s.wan_ip {
                map.insert(s.dev.clone(), ip);
            }
        }
        map
    }

    pub fn resolved_gateway(&self, wan: &WanConfig) -> Option<Ipv4Addr> {
        self.managed_slots
            .get(&wan.slot)
            .filter(|s| s.dev == wan.dev && s.table_id == wan.table_id)
            .and_then(|s| s.gateway)
    }

    /// Retry DHCP discovery and failed route installation at the faster interval.
    pub fn has_unresolved_gateway(&self, wans: &[WanConfig]) -> bool {
        wans.iter().any(|wan| wan.enabled && !self.has_route(wan))
    }

    pub fn has_route(&self, wan: &WanConfig) -> bool {
        self.managed_slots
            .get(&wan.slot)
            .is_some_and(|s| s.ready && s.dev == wan.dev && s.table_id == wan.table_id)
    }

    pub fn sync_routes(&mut self, cfg: &LoadedConfig) -> RouteSyncResult {
        if !cfg.manage_routes
            && self.managed_slots.is_empty()
            && self.retiring.is_empty()
            && !self.installed_suppress
            && self.local_out_table.is_none()
        {
            return RouteSyncResult::Ready;
        }
        let snapshot = Snapshot::read();
        if snapshot.is_ok() {
            if cfg.manage_routes {
                set_global_multiwan_arp_sysctls();
                sync_ecm_mwan3_compat();
                for wan in cfg.wans.iter().filter(|w| w.enabled) {
                    set_wan_iface_sysctls(&wan.dev);
                }
            }
            for (&slot, old) in &self.managed_slots {
                if !cfg.manage_routes
                    || !cfg.wans.get(slot as usize).is_some_and(|s| {
                        s.enabled && s.dev == old.dev && s.table_id == old.table_id
                    })
                {
                    self.defunct_ecm_for_wan(&old.dev);
                }
            }
        }
        let prev_slot_ips: Vec<(u32, String, Ipv4Addr)> = self
            .managed_slots
            .iter()
            .filter_map(|(&slot, s)| s.wan_ip.map(|ip| (slot, s.dev.clone(), ip)))
            .collect();
        let mut run_ip = command::ip_batch();
        let mut changed = false;
        let result = self.reconcile(cfg, snapshot, &mut |args| {
            changed = true;
            run_ip(args)
        });
        let final_result =
            if !changed || !matches!(result, RouteSyncResult::Ready | RouteSyncResult::Unresolved) {
                result
            } else {
                // A successful command is not proof the kernel now has our desired
                // state. Require a read-only reconciliation after writes.
                match Snapshot::read() {
                    Ok(snapshot) => self.reconcile(cfg, Ok(snapshot), &mut |_| false),
                    Err(e) => {
                        eprintln!("campus-mwan: route readback failed: {e}");
                        for slot in self.managed_slots.values_mut() {
                            slot.ready = false;
                        }
                        RouteSyncResult::ApplyFailed
                    }
                }
            };
        if matches!(
            final_result,
            RouteSyncResult::Ready | RouteSyncResult::Unresolved
        ) {
            for (slot, dev, old_ip) in prev_slot_ips {
                let changed_ip = self
                    .managed_slots
                    .get(&slot)
                    .is_some_and(|s| s.dev == dev && s.wan_ip.is_some_and(|ip| ip != old_ip));
                if changed_ip {
                    self.evict_offloaded_flows_for_ip(&dev, old_ip, cfg.flush_ct_on_fail);
                }
            }
        }
        final_result
    }

    fn reconcile(
        &mut self,
        cfg: &LoadedConfig,
        snapshot: Result<Snapshot, String>,
        run: &mut impl FnMut(&[&str]) -> bool,
    ) -> RouteSyncResult {
        let snapshot = match snapshot {
            Ok(snapshot) => snapshot,
            Err(e) => return RouteSyncResult::SnapshotFailed(e),
        };
        let mut rules = parse_rules(&snapshot.rules);
        let mut previous: BTreeSet<_> = self
            .managed_slots
            .iter()
            .map(|(&slot, s)| (slot, s.table_id))
            .collect();
        // Never infer ownership of a different table from a mark alone.
        previous.append(&mut self.retiring);
        let mut conflict = None;
        let mut ok = true;
        let mut desired = BTreeMap::new();
        let suppress = Rule::Suppress.set(
            &mut rules,
            if cfg.manage_routes { Present } else { Absent },
            run,
        );
        ok &= suppress;
        self.installed_suppress = rules.contains(&Rule::Suppress);
        for wan in cfg.wans.iter().filter(|w| cfg.manage_routes && w.enabled) {
            let iface = snapshot.interface(&wan.dev);
            let gw = wan.gateway.or_else(|| iface.and_then(|i| i.gateway()));
            let ip = iface.and_then(|i| i.ip);
            let observed = snapshot.owned_routes(wan.table_id);
            let mut routes = vec![Route::Unreachable];
            if let Some(iface) = iface {
                for (net, bits) in &iface.networks {
                    routes.push(Route::Connected(
                        format!("{net}/{bits}"),
                        wan.dev.clone(),
                        ip,
                    ));
                }
            }
            let resolved = gw.is_some() || is_p2p_dev(&wan.dev);
            if resolved {
                routes.push(Route::Default(wan.dev.clone(), gw, gw.and(ip)));
            }
            let mut applied = true;
            let mut guarded = false;
            for route in &routes {
                let installed = snapshot.install(wan.table_id, route, &mut conflict, run);
                if *route == Route::Unreachable {
                    guarded = installed;
                }
                applied &= installed;
            }
            if guarded {
                for stale in observed
                    .iter()
                    .filter(|old| !routes.iter().any(|new| old.same_key(new)))
                {
                    applied &= stale.apply(wan.table_id, "del", run);
                }
                // Existing rules from the previous generation are retired
                // below. The post-write readback checks the resulting order.
                let moving = previous
                    .iter()
                    .any(|&(slot, id)| slot == wan.slot && id != wan.table_id);
                let competing = mark_conflict(&snapshot.rules, wan.slot, wan.table_id);
                if let Some(reason) = competing.filter(|_| !moving) {
                    conflict.get_or_insert(reason);
                    applied = false;
                } else {
                    applied &= Rule::Mark(wan.slot, wan.table_id).set(&mut rules, Present, run);
                }
                if let Some(addr) = ip {
                    applied &=
                        Rule::Source(wan.slot, wan.table_id, addr).set(&mut rules, Present, run);
                }
            }
            ok &= applied;
            let ready = resolved && applied && suppress;
            if let Some(addr) = ip {
                self.last_wan_ips.insert(wan.dev.clone(), addr);
            }
            desired.insert(
                wan.slot,
                ManagedSlot {
                    dev: wan.dev.clone(),
                    table_id: wan.table_id,
                    gateway: gw,
                    wan_ip: ip,
                    ready,
                },
            );
        }

        // Preserve the accepted generation's mark and guard when installing
        // a replacement failed. Rollback can then retire only the new slots.
        if ok {
            ok = rules::retire(&previous, &desired, &snapshot, &mut rules, run);
        }
        if !ok {
            self.retiring = previous
                .into_iter()
                .filter(|(slot, id)| !desired.get(slot).is_some_and(|w| w.table_id == *id))
                .collect();
        }
        self.managed_slots = desired;
        self.rule_snapshot = Some(rules);
        if !cfg.manage_routes {
            self.local_out_table = None;
        }
        if let Some(reason) = conflict {
            eprintln!("campus-mwan: {reason}");
            RouteSyncResult::Conflict(reason)
        } else if !ok {
            RouteSyncResult::ApplyFailed
        } else if cfg.manage_routes && self.has_unresolved_gateway(&cfg.wans) {
            RouteSyncResult::Unresolved
        } else {
            RouteSyncResult::Ready
        }
    }

    pub fn sync_local_out_rule(&mut self, cfg: &LoadedConfig, runtime_up: &[LinkState]) -> bool {
        if !cfg.manage_routes {
            return true;
        }
        let rules = match self.rule_snapshot.take() {
            Some(snapshot) => snapshot,
            None => match read_ip(&["rule", "show"]) {
                Ok(text) => parse_rules(&text),
                Err(e) => {
                    eprintln!("campus-mwan: local output: {e}");
                    return false;
                }
            },
        };
        self.sync_local(cfg, runtime_up, rules, &mut command::ip_batch())
    }

    fn sync_local(
        &mut self,
        cfg: &LoadedConfig,
        runtime_up: &[LinkState],
        mut rules: Rules,
        run: &mut impl FnMut(&[&str]) -> bool,
    ) -> bool {
        let mut ok = true;
        let target = pick_local_out_table(&cfg.wans, runtime_up, &self.managed_slots);
        for slot in self.managed_slots.values() {
            if Some(slot.table_id) != target
                && !Rule::Local(slot.table_id).set(&mut rules, Absent, run)
            {
                ok = false;
                eprintln!(
                    "campus-mwan: failed to retire local output table {}",
                    slot.table_id
                );
            }
        }
        self.local_out_table = target.filter(|&id| Rule::Local(id).set(&mut rules, Present, run));
        ok && self.local_out_table == target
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

    /// Returns true when CampusGuard or nftables currently has a flowtable active
    /// (software or hardware PPE offload), meaning stale conntrack entries must be
    /// evicted on WAN failover/reload so offloaded flows do not black-hole.
    pub fn flowtable_offload_active() -> bool {
        if let Ok(raw) = fs::read_to_string("/tmp/campusguard/effective_offload") {
            if parse_effective_offload(&raw) {
                return true;
            }
        }
        match command::bounded_output(Command::new("nft").args(["list", "flowtables"])) {
            Ok(out) if out.status.success() => {
                nft_output_has_flowtable(&String::from_utf8_lossy(&out.stdout))
            }
            _ => false,
        }
    }

    /// Evicts both legacy NSS/ECM flows and (when `flush_ct_on_fail` is set or an
    /// nftables flowtable is active) conntrack entries bound to the WAN IP so
    /// kernel/PPE flowtables tear down stale offloaded flows immediately.
    pub fn evict_offloaded_flows_for_wan(
        &self,
        dev: &str,
        cached_ip: Option<Ipv4Addr>,
        flush_ct_on_fail: bool,
    ) {
        self.defunct_ecm_for_wan(dev);
        if should_flush_conntrack(flush_ct_on_fail, Self::flowtable_offload_active()) {
            let live_ip = addresses().ok().and_then(|map| map.get(dev).copied());
            for ip in candidate_flush_ips(live_ip, cached_ip) {
                self.flush_conntrack_for_ip(dev, ip);
            }
        }
    }

    fn evict_offloaded_flows_for_ip(&self, dev: &str, old_ip: Ipv4Addr, flush_ct_on_fail: bool) {
        self.defunct_ecm_for_wan(dev);
        if should_flush_conntrack(flush_ct_on_fail, Self::flowtable_offload_active()) {
            self.flush_conntrack_for_ip(dev, old_ip);
        }
    }

    fn flush_conntrack_for_ip(&self, dev: &str, wan_ip: Ipv4Addr) {
        let ip_s = wan_ip.to_string();
        match command::bounded_output(Command::new("conntrack").args([
            "-D",
            "--reply-dst",
            &ip_s,
        ])) {
            Ok(out) if out.status.success() => {
                eprintln!("campus-mwan: evicted conntrack/offloaded flows for {dev} ({ip_s})");
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                if !is_benign_conntrack_miss(&stderr) {
                    eprintln!(
                        "campus-mwan: conntrack for {dev} ({ip_s}) exited with {}: {}",
                        out.status,
                        stderr.trim()
                    );
                }
            }
            Err(e) => eprintln!("campus-mwan: conntrack for {dev} ({ip_s}) failed: {e}"),
        }
    }

    /// Optional targeted conntrack flush ONLY for the failed WAN's IP (never global flush).
    pub fn flush_conntrack_for_wan(&self, dev: &str) {
        let live_ip = addresses().ok().and_then(|map| map.get(dev).copied());
        for ip in candidate_flush_ips(live_ip, self.cached_wan_ip(dev)) {
            self.flush_conntrack_for_ip(dev, ip);
        }
    }

    /// Cleanly removes all `campus-mwan`-managed `ip rule` and routing table entries.
    pub fn cleanup(&mut self) {
        if self.managed_slots.is_empty() && self.retiring.is_empty() && !self.installed_suppress {
            return;
        }
        // Use live selectors on shutdown too. A failed mark deletion must
        // leave the protection in place, even when the daemon is exiting.
        let disabled = LoadedConfig {
            manage_routes: false,
            ..Default::default()
        };
        let to_evict: Vec<(String, Option<Ipv4Addr>)> = self
            .managed_slots
            .values()
            .map(|slot| {
                let ip = slot
                    .wan_ip
                    .or_else(|| self.last_wan_ips.get(&slot.dev).copied());
                (slot.dev.clone(), ip)
            })
            .collect();
        for (dev, ip) in to_evict {
            self.evict_offloaded_flows_for_wan(&dev, ip, false);
        }
        if !matches!(
            self.reconcile(&disabled, Snapshot::read(), &mut command::ip_batch()),
            RouteSyncResult::Ready
        ) {
            eprintln!("campus-mwan: route cleanup incomplete");
        }
    }
}

pub(crate) fn parse_effective_offload(raw: &str) -> bool {
    matches!(raw.trim(), "selective_hw" | "selective_sw")
}

pub(crate) fn nft_output_has_flowtable(raw: &str) -> bool {
    raw.lines()
        .any(|line| line.trim_start().starts_with("flowtable "))
}

pub(crate) fn should_flush_conntrack(flush_ct_on_fail: bool, flowtable_active: bool) -> bool {
    flush_ct_on_fail || flowtable_active
}

pub(crate) fn candidate_flush_ips(
    live_ip: Option<Ipv4Addr>,
    cached_ip: Option<Ipv4Addr>,
) -> Vec<Ipv4Addr> {
    let mut ips = Vec::with_capacity(2);
    if let Some(ip) = live_ip {
        ips.push(ip);
    }
    if let Some(ip) = cached_ip {
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    ips
}

pub(crate) fn is_benign_conntrack_miss(stderr: &str) -> bool {
    stderr.to_ascii_lowercase().contains("0 flow entries")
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
        let has_route = managed_slots
            .get(&wan.slot)
            .is_some_and(|s| s.ready && s.dev == wan.dev && s.table_id == wan.table_id);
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
    if fs::read(&path).is_ok_and(|v| v == value) {
        return;
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_gateway_from_proc_route(main: &str, dev: &str) -> Option<Ipv4Addr> {
        Snapshot::parse(String::new(), "", main)
            .interfaces
            .get(dev)?
            .gateway()
    }

    fn parse_connected_routes_from_proc_route(main: &str, dev: &str) -> Vec<(Ipv4Addr, u32)> {
        Snapshot::parse(String::new(), "", main)
            .interfaces
            .remove(dev)
            .unwrap_or_default()
            .networks
    }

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
        let rules = parse_rules(rules);
        assert!(rules.contains(&Rule::Suppress));
        assert!(rules.contains(&Rule::Mark(0, 1000)));
        assert!(rules.contains(&Rule::Mark(2, 1002)));
        assert!(!rules.contains(&Rule::Mark(1, 1001)));
        assert!(rules.contains(&Rule::Source(2, 1002, Ipv4Addr::new(10, 9, 212, 155))));
        assert!(!rules.contains(&Rule::Source(2, 1002, Ipv4Addr::new(10, 9, 212, 156))));
        let local = parse_rules("1150: from all iif lo lookup 1001");
        assert!(local.contains(&Rule::Local(1001)));
        assert!(!local.contains(&Rule::Local(1000)));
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
        let slots = wans
            .iter()
            .map(|w| {
                (
                    w.slot,
                    ManagedSlot {
                        dev: w.dev.clone(),
                        table_id: w.table_id,
                        gateway: w.gateway,
                        wan_ip: None,
                        ready: true,
                    },
                )
            })
            .collect();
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

    fn steady(n: usize) -> (LoadedConfig, Snapshot) {
        use std::fmt::Write;
        let mut config = String::new();
        let mut rules = String::from(
            "900: from all lookup 254 suppress_prefixlength 0\n1150: from all iif lo lookup 1000\n",
        );
        let mut main = String::from("Iface\n");
        let mut tables = String::new();
        for i in 0..n {
            let table = 1000 + i;
            let dev = format!("mw{i}");
            writeln!(
                config,
                "wan w{i} {dev} 1 {i} {table} none - 2000 1000 3 2 -"
            )
            .unwrap();
            writeln!(main,"{dev} 00000000 0101630A 0003 0 0 10 00000000\n{dev} 0001630A 00000000 0001 0 0 0 00FFFFFF").unwrap();
            writeln!(rules,"{table}: from all fwmark {:#x}/0xfc000000 lookup {table}\n{}: from 10.99.1.2 lookup {table}",mwan_common::wan_slot_mark(i as u32),1100+i).unwrap();
            writeln!(tables,"10.99.1.0/24 dev {dev} table {table} proto 242 scope 253 src 10.99.1.2\ndefault via 10.99.1.1 dev {dev} table {table} proto 242 src 10.99.1.2 onlink\nunreachable default table {table} proto 242 metric 65535").unwrap();
        }
        let mut snapshot = Snapshot::parse(rules, &tables, &main);
        for dev in snapshot.interfaces.values_mut() {
            dev.ip = Some(Ipv4Addr::new(10, 99, 1, 2));
        }
        (crate::config::parse_config_str(&config).unwrap(), snapshot)
    }

    #[test]
    fn ten_steady_passes_need_only_two_snapshot_reads_each() {
        for n in [4, 8, 24] {
            let mut manager = RouteManager::new();
            let mut mutations = Vec::new();
            let mut record = |args: &[&str]| {
                mutations.push(args.join(" "));
                true
            };
            for _ in 0..10 {
                let (cfg, snapshot) = steady(n);
                assert_eq!(
                    manager.reconcile(&cfg, Ok(snapshot), &mut record),
                    RouteSyncResult::Ready
                );
                let rules = manager.rule_snapshot.take().unwrap();
                manager.sync_local(&cfg, &vec![LinkState::Up; n], rules, &mut record);
                assert_eq!(manager.local_out_table, Some(1000));
            }
            assert!(mutations.is_empty(), "{mutations:?}");
            println!(
                "W9 {n} WANs x10: old {} calls/pass ({} writes) -> 2 reads, {} writes total",
                2 + 3 * n,
                3 * n,
                mutations.len()
            );
        }
    }

    #[test]
    fn preflight_failure_preserves_identity_and_install_failure_is_not_ready() {
        let (cfg, snapshot) = steady(1);
        let mut manager = RouteManager::new();
        assert_eq!(
            manager.reconcile(&cfg, Ok(snapshot), &mut |_| true),
            RouteSyncResult::Ready
        );
        let mut replacement = cfg.clone();
        replacement.wans[0].dev = "mw_new".into();
        replacement.wans[0].table_id = 1200;
        replacement.wans[0].gateway = Some(Ipv4Addr::new(10, 99, 1, 1));
        for failure in ["rules", "route tables", "/proc/net/route", "getifaddrs"] {
            let result = manager.reconcile(&replacement, Err(failure.into()), &mut |_| {
                panic!("mutated after failed preflight")
            });
            assert_eq!(result, RouteSyncResult::SnapshotFailed(failure.into()));
            assert!(manager.has_route(&cfg.wans[0]));
            assert!(!manager.has_route(&replacement.wans[0]));
        }
        assert_eq!(
            manager.reconcile(&replacement, Ok(steady(1).1), &mut |args| !args
                .starts_with(&["route", "add", "default"])),
            RouteSyncResult::ApplyFailed
        );
        assert!(!manager.has_route(&replacement.wans[0]));
        assert_eq!(
            manager.reconcile(&replacement, Ok(Snapshot::default()), &mut |_| true),
            RouteSyncResult::Ready
        );
        assert!(manager.has_route(&replacement.wans[0]));
        replacement.wans[0].gateway = None;
        assert_eq!(
            manager.reconcile(&replacement, Ok(Snapshot::default()), &mut |_| true),
            RouteSyncResult::Unresolved
        );
        assert!(!manager.has_route(&replacement.wans[0]));
        println!(
            "W7 four failed preflights: 0 retirements, stale readiness rejected, install retried"
        );
    }

    #[test]
    fn repairs_only_missing_rule_changed_gateway_and_retired_owned_prefix() {
        let (mut cfg, mut snapshot) = steady(4);
        cfg.wans[2].gateway = Some(Ipv4Addr::new(10, 99, 1, 254));
        snapshot.rules = snapshot
            .rules
            .replace("1002: from all fwmark", "1234: from all fwmark");
        snapshot
            .tables
            .get_mut(&1002)
            .unwrap()
            .push(Route::Connected("10.98.1.0/24".into(), "mw2".into(), None));
        let foreign = Snapshot::parse(
            String::new(),
            "10.98.1.0/24 dev mw2 table 1002 proto 99 scope link",
            "",
        );
        assert!(foreign.tables.is_empty());
        let mut manager = RouteManager::new();
        let mut calls = Vec::new();
        assert_eq!(
            manager.reconcile(&cfg, Ok(snapshot), &mut |args| {
                calls.push(args.join(" "));
                true
            }),
            RouteSyncResult::Ready
        );
        assert_eq!(calls.len(), 3);
        assert!(calls[0].contains("default via 10.99.1.254 dev mw2"));
        assert!(calls[1].contains("route del 10.98.1.0/24 dev mw2"));
        assert!(calls[2].contains("rule add pref 1002"));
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
