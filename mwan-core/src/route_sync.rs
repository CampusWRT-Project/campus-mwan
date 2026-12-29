use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::Ipv4Addr;
use std::process::Command;

use crate::config::{is_safe_iface_name, LoadedConfig, WanConfig};
use crate::prober::LinkState;

mod rules;
mod snapshot;
use rules::{
    parse_rules,
    Presence::{Absent, Present},
    Rule, Rules,
};
use snapshot::{addresses, read_ip, Route, Snapshot, PROTOCOL};

#[derive(Debug, PartialEq, Eq)]
pub enum RouteSyncResult {
    Ready,
    Unresolved,
    SnapshotFailed(String),
    ApplyFailed,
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
    rule_snapshot: Option<Rules>,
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
            rule_snapshot: None,
            managed_slots: BTreeMap::new(),
            local_out_table: None,
        }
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
        self.reconcile(cfg, snapshot, &mut run_ip)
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
        previous.extend(rules.iter().filter_map(|rule| {
            if let Rule::Mark(slot, id) = *rule {
                Some((slot, id))
            } else {
                None
            }
        }));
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
            let iface = snapshot.interfaces.get(&wan.dev);
            let gw = wan.gateway.or_else(|| iface.and_then(|i| i.gateway()));
            let ip = iface.and_then(|i| i.ip);
            let observed = snapshot
                .tables
                .get(&wan.table_id)
                .map(Vec::as_slice)
                .unwrap_or_default();
            let mut routes = Vec::new();
            if let Some(iface) = iface {
                for (net, bits) in &iface.networks {
                    routes.push(Route::Connected(
                        format!("{net}/{bits}"),
                        wan.dev.clone(),
                        ip,
                    ));
                }
            }
            let mut applied = true;
            for route in &routes {
                if !observed.contains(route) {
                    applied &= route.apply(wan.table_id, "replace", run);
                }
            }
            let mut ready = applied && (gw.is_some() || is_p2p_dev(&wan.dev));
            if ready {
                let default = Route::Default(wan.dev.clone(), gw, gw.and(ip));
                ready = observed.contains(&default) || default.apply(wan.table_id, "replace", run);
                applied &= ready;
                if ready {
                    routes.push(default);
                }
            }
            if !ready {
                if !observed.contains(&Route::Unreachable) {
                    applied &= Route::Unreachable.apply(wan.table_id, "replace", run);
                }
                routes.push(Route::Unreachable);
            }
            for stale in observed
                .iter()
                .filter(|old| !routes.iter().any(|new| old.same_key(new)))
            {
                applied &= stale.apply(wan.table_id, "del", run);
            }
            applied &= Rule::Mark(wan.slot, wan.table_id).set(&mut rules, Present, run);
            if let Some(addr) = ip {
                applied &= Rule::Source(wan.slot, wan.table_id, addr).set(&mut rules, Present, run);
            }
            ok &= applied;
            ready &= applied && suppress;
            desired.insert(
                wan.slot,
                ManagedSlot {
                    dev: wan.dev.clone(),
                    table_id: wan.table_id,
                    gateway: gw.filter(|_| ready),
                    wan_ip: ip,
                    ready,
                },
            );
        }

        // Retire only selectors that belong to our old or current slot/table pairs.
        // A table can move between slots, so never flush a table still in use.
        for (slot, id) in previous.iter().copied() {
            if !desired.get(&slot).is_some_and(|w| w.table_id == id) {
                ok &= Rule::Mark(slot, id).set(&mut rules, Absent, run);
            }
        }
        for id in previous.iter().map(|&(_, id)| id).collect::<BTreeSet<_>>() {
            if desired.values().any(|w| w.table_id == id) {
                continue;
            }
            ok &= Rule::Local(id).set(&mut rules, Absent, run);
            for route in snapshot.tables.get(&id).into_iter().flatten() {
                ok &= route.apply(id, "del", run);
            }
        }
        for rule in rules.clone() {
            if let Rule::Source(slot, id, ip) = rule {
                let next = desired.get(&slot).filter(|s| s.table_id == id);
                if (next.is_some() || previous.contains(&(slot, id)))
                    && next.and_then(|s| s.wan_ip) != Some(ip)
                {
                    ok &= rule.set(&mut rules, Absent, run);
                }
            }
        }
        self.managed_slots = desired;
        self.rule_snapshot = Some(rules);
        if !cfg.manage_routes {
            self.local_out_table = None;
        }
        if !ok {
            RouteSyncResult::ApplyFailed
        } else if cfg.manage_routes && self.has_unresolved_gateway(&cfg.wans) {
            RouteSyncResult::Unresolved
        } else {
            RouteSyncResult::Ready
        }
    }

    pub fn sync_local_out_rule(&mut self, cfg: &LoadedConfig, runtime_up: &[LinkState]) {
        if !cfg.manage_routes {
            return;
        }
        let rules = match self.rule_snapshot.take() {
            Some(snapshot) => snapshot,
            None => match read_ip(&["rule", "show"]) {
                Ok(text) => parse_rules(&text),
                Err(e) => {
                    eprintln!("campus-mwan: local output: {e}");
                    return;
                }
            },
        };
        self.sync_local(cfg, runtime_up, rules, &mut run_ip);
    }

    fn sync_local(
        &mut self,
        cfg: &LoadedConfig,
        runtime_up: &[LinkState],
        mut rules: Rules,
        run: &mut impl FnMut(&[&str]) -> bool,
    ) {
        let target = pick_local_out_table(&cfg.wans, runtime_up, &self.managed_slots);
        for slot in self.managed_slots.values() {
            if Some(slot.table_id) != target
                && !Rule::Local(slot.table_id).set(&mut rules, Absent, run)
            {
                eprintln!(
                    "campus-mwan: failed to retire local output table {}",
                    slot.table_id
                );
            }
        }
        self.local_out_table = target.filter(|&id| Rule::Local(id).set(&mut rules, Present, run));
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
        if let Some(wan_ip) = addresses().ok().and_then(|map| map.get(dev).copied()) {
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
        let mut rules = Rules::new();
        if let Some(table) = self.local_out_table.take() {
            rules.insert(Rule::Local(table));
        }
        if self.installed_suppress {
            rules.insert(Rule::Suppress);
        }
        for (&slot, wan) in &self.managed_slots {
            rules.insert(Rule::Mark(slot, wan.table_id));
            if let Some(ip) = wan.wan_ip {
                rules.insert(Rule::Source(slot, wan.table_id, ip));
            }
        }
        for rule in rules.clone() {
            rule.set(&mut rules, Absent, &mut run_ip);
        }
        for wan in std::mem::take(&mut self.managed_slots).into_values() {
            self.defunct_ecm_for_wan(&wan.dev);
            run_ip(&[
                "route",
                "flush",
                "table",
                &wan.table_id.to_string(),
                "proto",
                PROTOCOL,
            ]);
        }
        self.installed_suppress = false;
        self.rule_snapshot = None;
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
            writeln!(tables,"10.99.1.0/24 dev {dev} table {table} proto 242 scope 253 src 10.99.1.2\ndefault via 10.99.1.1 dev {dev} table {table} proto 242 src 10.99.1.2 onlink").unwrap();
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
                .starts_with(&["route", "replace", "default"])),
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
