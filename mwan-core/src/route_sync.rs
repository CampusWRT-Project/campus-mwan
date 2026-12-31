use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::Ipv4Addr;

use crate::config::{is_safe_iface_name, LoadedConfig, WanConfig};
use crate::prober::LinkState;
use crate::receipt::ReadbackError;

mod command;
#[cfg(test)]
mod guard_tests;
mod lease;
mod lock;
mod nft;
mod withdrawal;
pub use lock::RouteLock;
mod offload;
mod preflight;
mod retirement;
pub use retirement::Retirements;
mod rules;
mod snapshot;
use rules::{
    parse_rules,
    Presence::{Absent, Present},
    Rule, Rules,
};
use snapshot::{Route, Snapshot};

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
    journal: preflight::Journal,
    protection: withdrawal::Protection,
    local_verified: Option<serde_json::Value>,
    installed_suppress: bool,
    retiring: BTreeSet<(u32, u32)>,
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
            journal: preflight::Journal::default(),
            protection: Default::default(),
            local_verified: None,
            installed_suppress: false,
            retiring: BTreeSet::new(),
            rule_snapshot: None,
            managed_slots: BTreeMap::new(),
            local_out_table: None,
        }
    }

    pub fn resolve(
        &self,
        cfg: &mut LoadedConfig,
        old: &[WanConfig],
        generation: u32,
    ) -> Result<(), String> {
        for w in &mut cfg.wans {
            let previous = old.iter().find(|p| p.line_id == w.line_id).unwrap_or(w);
            let index = ifindex(&w.dev);
            let resolved = Some((self.source(w), self.resolved_gateway(w).or(w.gateway)));
            let epoch = if previous.path_epoch == 0 {
                generation
            } else if previous.dev == w.dev
                && previous.table_id == w.table_id
                && previous.resolved == resolved
                && previous.ifindex == index
            {
                previous.path_epoch
            } else {
                previous
                    .path_epoch
                    .checked_add(1)
                    .ok_or("path epoch exhausted")?
            };
            w.path_epoch = epoch;
            w.ifindex = index;
            w.resolved = resolved;
        }
        Ok(())
    }

    pub fn local_verified(&self) -> Option<&serde_json::Value> {
        let record = self.local_verified.as_ref()?;
        let slot = record["slot"].as_u64()? as u32;
        let live = self.managed_slots.get(&slot)?;
        (live.ready
            && !self.protection.down(slot)
            && ifindex(&live.dev).is_some_and(|i| record["ifindex"] == i))
        .then_some(record)
    }

    pub fn source(&self, wan: &WanConfig) -> Option<Ipv4Addr> {
        self.managed_slots
            .get(&wan.slot)
            .filter(|s| s.dev == wan.dev && s.table_id == wan.table_id)
            .and_then(|s| s.wan_ip)
    }
    pub fn local_table(&self) -> Option<u32> {
        self.local_out_table
    }

    fn lookup(&self, w: &WanConfig, witness: Ipv4Addr, args: &[&str]) -> Result<(), String> {
        let src = self.source(w).ok_or("missing WAN source")?;
        let gw = self.resolved_gateway(w);
        let table = w.table_id;
        let dest = witness.to_string();
        let mut cmd = vec!["route", "get", &dest];
        cmd.extend_from_slice(args);
        let out = snapshot::read_ip(&cmd)?;
        if snapshot::field(&out, "table").and_then(|s| s.parse().ok()) != Some(table)
            || snapshot::field(&out, "dev") != Some(w.dev.as_str())
            || snapshot::field(&out, "via").and_then(|s| s.parse().ok()) != gw
            || snapshot::field(&out, "src")
                .or_else(|| snapshot::field(&out, "from"))
                .and_then(|s| s.parse().ok())
                != Some(src)
        {
            return Err(format!("lookup mismatch for table {table}"));
        }
        Ok(())
    }

    pub fn verify(
        &self,
        _lock: &RouteLock,
        cfg: &LoadedConfig,
        health: &[LinkState],
    ) -> Result<(), ReadbackError> {
        if !cfg.manage_routes || health.len() != cfg.wans.len() {
            return Err(ReadbackError(
                "routes",
                "incomplete managed WAN plan".into(),
            ));
        }
        if self.local_out_table != pick_local_out_table(&cfg.wans, health, &self.managed_slots) {
            return Err(ReadbackError(
                "local_out",
                "local selection mismatch".into(),
            ));
        }
        self.protection
            .verify()
            .map_err(|e| ReadbackError("guard", e))?;
        let route_error = |e| ReadbackError("routes", e);
        let snap = Snapshot::read().map_err(route_error)?;
        self.verify_snapshot(cfg, health, &snap)
    }

    fn verify_snapshot(
        &self,
        cfg: &LoadedConfig,
        health: &[LinkState],
        snap: &Snapshot,
    ) -> Result<(), ReadbackError> {
        let route_error = |e| ReadbackError("routes", e);
        let witness = rules::witness(snap.witnesses, cfg);
        let rules = parse_rules(&snap.rules);
        if !rules.contains(&Rule::Suppress) {
            return Err(ReadbackError("rules", "missing suppression".into()));
        }
        for (w, state) in cfg.wans.iter().zip(health) {
            let src = self
                .source(w)
                .ok_or_else(|| route_error("missing WAN source".into()))?;
            let gw = self.resolved_gateway(w);
            let table = w.table_id;
            if !rules.contains(&Rule::Mark(w.slot, table))
                || !rules.contains(&Rule::Source(w.slot, table, src))
            {
                return Err(ReadbackError("rules", "missing WAN rule".into()));
            }
            let live_index = ifindex(&w.dev);
            if !self.has_route(w)
                || snap.interface(&w.dev).and_then(|i| i.ip) != Some(src)
                || w.resolved != Some((Some(src), gw))
                || live_index.is_none()
                || live_index != w.ifindex
                || !snap.owned_routes(table).contains(&Route::Unreachable)
            {
                return Err(route_error("incomplete route readback".into()));
            }
            if state.is_up() == self.protection.down(w.slot) {
                return Err(ReadbackError("guard", "WAN protection mismatch".into()));
            }
            let defaults = snap
                .owned_routes(table)
                .iter()
                .filter(|r| matches!(r, Route::Default(..)))
                .count();
            if self.protection.down(w.slot) {
                if defaults != 0 {
                    return Err(route_error("withdrawn WAN has a default".into()));
                }
                continue;
            }
            if !snap.owned_routes(table).contains(&Route::Default(
                w.dev.clone(),
                gw,
                gw.and(Some(src)),
            )) {
                return Err(route_error("missing default".into()));
            }
            let witness = *witness.as_ref().map_err(|e| route_error(e.clone()))?;
            self.lookup(w, witness, &["mark", &w.fwmark.to_string()])
                .map_err(route_error)?;
            self.lookup(w, witness, &["from", &src.to_string()])
                .map_err(route_error)?;
            if self.local_out_table == Some(table) {
                if !rules.contains(&Rule::Local(table)) {
                    return Err(ReadbackError("local_out", "local rule missing".into()));
                }
                self.lookup(w, witness, &[])
                    .map_err(|e| ReadbackError("local_out", e))?;
            }
        }
        self.journal.verify(cfg, snap).map_err(route_error)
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

    // Health changes, retirement retries and shutdown can precede or skip
    // normal reconciliation. Check the active selectors before any of them.
    pub fn check_active(
        &self,
        _lock: &RouteLock,
        cfg: &LoadedConfig,
        candidate: Option<&mut LoadedConfig>,
    ) -> Result<(), &'static str> {
        let snap = Snapshot::read().map_err(|_| "route_snapshot_failed")?;
        self.journal.validate_selectors(cfg, &snap).map_err(|e| {
            eprintln!("campus-mwan: active route conflict: {e}");
            "route_preflight"
        })?;
        // Do not count a worker as retained just because the boot journal
        // still has yesterday's address or gateway. This snapshot is read
        // before the first mutation and resolution checks it again later.
        if let Some(next) = candidate {
            for w in &mut next.wans {
                let iface = snap.interface(&w.dev);
                let observed = (
                    iface.and_then(|i| i.ip),
                    w.gateway.or_else(|| iface.and_then(|i| i.gateway())),
                );
                if w.ifindex != ifindex(&w.dev) || w.resolved != Some(observed) {
                    w.resolved = None;
                }
            }
        }
        Ok(())
    }

    pub fn sync_routes(&mut self, _lock: &RouteLock, cfg: &LoadedConfig) -> RouteSyncResult {
        if !cfg.manage_routes
            && self.managed_slots.is_empty()
            && self.retiring.is_empty()
            && !self.installed_suppress
            && self.local_out_table.is_none()
        {
            // External management has no route lease. Audit the mark space
            // without adopting any of the external manager's tuples.
            let snapshot = match Snapshot::read() {
                Ok(s) => s,
                Err(e) => return RouteSyncResult::SnapshotFailed(e),
            };
            return match self.journal.validate(cfg, &snapshot) {
                Ok(()) => RouteSyncResult::Ready,
                Err(e) => RouteSyncResult::Conflict(e),
            };
        }
        let snapshot = match Snapshot::read() {
            Ok(s) => s,
            Err(e) => return RouteSyncResult::SnapshotFailed(e),
        };
        self.apply_snapshot(cfg, snapshot, &mut command::ip_batch(), || {
            if cfg.manage_routes {
                set_global_multiwan_arp_sysctls();
                sync_ecm_mwan3_compat();
                for wan in cfg.wans.iter().filter(|w| w.enabled) {
                    set_wan_iface_sysctls(&wan.dev);
                }
            }
        })
    }

    fn apply_snapshot(
        &mut self,
        cfg: &LoadedConfig,
        snapshot: Snapshot,
        run_ip: &mut impl FnMut(&[&str]) -> bool,
        setup: impl FnOnce(),
    ) -> RouteSyncResult {
        if let Err(e) = self.journal.validate(cfg, &snapshot) {
            return RouteSyncResult::Conflict(e);
        }
        self.journal.observed(&snapshot);
        setup();
        let mut journal = std::mem::take(&mut self.journal);
        let mut changed = false;
        let result = self.reconcile(cfg, Ok(snapshot), &mut |args| {
            if !run_ip(args) {
                return false;
            }
            changed = true;
            journal.record(args);
            true
        });
        self.journal = journal;
        if !changed || !matches!(result, RouteSyncResult::Ready | RouteSyncResult::Unresolved) {
            return result;
        }
        // A successful command is not proof the kernel now has our desired
        // state. Require a read-only reconciliation after writes.
        let snapshot = match Snapshot::read() {
            Ok(snapshot) => snapshot,
            Err(e) => {
                eprintln!("campus-mwan: route readback failed: {e}");
                for slot in self.managed_slots.values_mut() {
                    slot.ready = false;
                }
                return RouteSyncResult::ApplyFailed;
            }
        };
        if self.journal.verify(cfg, &snapshot).is_err() {
            return RouteSyncResult::ApplyFailed;
        }
        self.reconcile(cfg, Ok(snapshot), &mut |_| false)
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
            let withdrawn = self.protection.down(wan.slot);
            if withdrawn {
                routes.extend(withdrawal::probe_routes(wan, gw, ip));
            } else if let Some(iface) = iface {
                for (net, bits) in &iface.networks {
                    routes.push(Route::Connected(
                        format!("{net}/{bits}"),
                        wan.dev.clone(),
                        ip,
                    ));
                }
            }
            let resolved = gw.is_some() || is_p2p_dev(&wan.dev);
            if resolved && !withdrawn {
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
                applied &= Rule::Mark(wan.slot, wan.table_id).set(&mut rules, Present, run);
                if let Some(addr) = ip {
                    applied &=
                        Rule::Source(wan.slot, wan.table_id, addr).set(&mut rules, Present, run);
                }
            }
            ok &= applied;
            let ready = resolved && applied && suppress;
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

    pub fn sync_local_out_rule(
        &mut self,
        _lock: &RouteLock,
        cfg: &LoadedConfig,
        runtime_up: &[LinkState],
    ) -> bool {
        self.local_verified = None;
        if !cfg.manage_routes {
            return true;
        }
        let Ok(snap) = Snapshot::read() else {
            return false;
        };
        if self.journal.validate(cfg, &snap).is_err() {
            return false;
        }
        let rules = parse_rules(&snap.rules);
        let mut journal = std::mem::take(&mut self.journal);
        let mut run = command::ip_batch();
        let result = self.sync_local(cfg, runtime_up, rules, &mut |args| {
            if !run(args) {
                return false;
            }
            journal.record(args);
            true
        });
        self.journal = journal;
        let Ok(live) = Snapshot::read() else {
            return false;
        };
        if !result || self.journal.verify(cfg, &live).is_err() {
            return false;
        }
        let Some(target) = self.local_out_table else {
            return true;
        };
        let Some(w) = cfg.wans.iter().find(|w| w.table_id == target) else {
            return false;
        };
        let witness = match rules::witness(live.witnesses, cfg) {
            Ok(ip) => ip,
            Err(e) => {
                eprintln!("campus-mwan: {e}");
                return false;
            }
        };
        if self.lookup(w, witness, &[]).is_err()
            || w.ifindex.is_none()
            || ifindex(&w.dev) != w.ifindex
        {
            return false;
        }
        if direct_uplink(&w.dev)
            && cfg.wans.iter().filter(|p| p.ifindex == w.ifindex).count() == 1
            && w.resolved == Some((self.source(w), self.resolved_gateway(w)))
        {
            self.local_verified = Some(
                serde_json::json!({"slot":w.slot,"table":target,"ifindex":w.ifindex,
                "source":self.source(w),"gateway":self.resolved_gateway(w),"path_epoch":w.path_epoch}),
            );
        }
        true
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

    /// Cleanly removes all `campus-mwan`-managed `ip rule` and routing table entries.
    pub fn cleanup(&mut self, lock: &RouteLock) {
        if self.managed_slots.is_empty() && self.retiring.is_empty() && !self.installed_suppress {
            return;
        }
        // Use live selectors on shutdown too. A failed mark deletion must
        // leave the protection in place, even when the daemon is exiting.
        let disabled = LoadedConfig {
            manage_routes: false,
            ..Default::default()
        };
        if !matches!(self.sync_routes(lock, &disabled), RouteSyncResult::Ready) {
            eprintln!("campus-mwan: route cleanup incomplete");
        } else {
            if let Err(e) = self.protection.cleanup() {
                eprintln!("campus-mwan: nft cleanup: {e}");
            }
        }
    }
}

pub fn ifindex(dev: &str) -> Option<u32> {
    let name = std::ffi::CString::new(dev).ok()?;
    // SAFETY: name is a valid, terminated interface name through this call.
    let idx = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (idx != 0).then_some(idx)
}

pub fn classic_ingress(dev: &str, id: u32, priority: u16, handle: u32) -> bool {
    let Ok(out) = command::bounded_output(
        std::process::Command::new("tc").args(["filter", "show", "dev", dev, "ingress"]),
    ) else {
        return false;
    };
    out.status.success()
        && out.stderr.is_empty()
        && String::from_utf8_lossy(&out.stdout).lines().any(|line| {
            line.split_whitespace().any(|w| w == "bpf")
                && snapshot::field(line, "pref").and_then(|v| v.parse().ok()) == Some(priority)
                && snapshot::field(line, "handle")
                    .and_then(|v| u32::from_str_radix(v.trim_start_matches("0x"), 16).ok())
                    == Some(handle)
                && snapshot::field(line, "id").and_then(|s| s.parse().ok()) == Some(id)
        })
}

// A WireGuard interface may have an arbitrary name. Inspect the kernel
// link kind as well as reserved tunnel prefixes before exporting local_out.
fn direct_uplink(dev: &str) -> bool {
    if ["wg", "tun", "tap", "utun", "singtun", "l2tp-"]
        .iter()
        .any(|p| dev.starts_with(p))
    {
        return false;
    }
    let Ok(out) = command::bounded_output(
        std::process::Command::new("ip").args(["-j", "-d", "link", "show", "dev", dev]),
    ) else {
        return false;
    };
    if !out.status.success() || !out.stderr.is_empty() {
        return false;
    }
    let Ok(links) = serde_json::from_slice::<Vec<serde_json::Value>>(&out.stdout) else {
        return false;
    };
    let [entry] = links.as_slice() else {
        return false;
    };
    entry["ifname"] == dev
        && !matches!(
            entry["linkinfo"]["info_kind"].as_str(),
            Some(
                "wireguard"
                    | "tun"
                    | "gre"
                    | "gretap"
                    | "ip6gre"
                    | "ipip"
                    | "sit"
                    | "vti"
                    | "vti6"
                    | "vxlan"
                    | "geneve"
                    | "ip6tnl"
            )
        )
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

fn set_wan_iface_sysctls(dev: &str) {
    if is_safe_iface_name(dev) {
        write_sysctl(dev, "rp_filter", b"2\n");
        set_arp_sysctls(dev);
    }
}

#[cfg(test)]
mod tests;
