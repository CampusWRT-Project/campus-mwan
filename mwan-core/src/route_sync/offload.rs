//! Compare accepted managed paths, never intermediate reload or rollback state.
use super::{command, ifindex, snapshot, LoadedConfig, RouteLock, RouteManager, WanConfig};
use std::{collections::BTreeMap, fs, net::Ipv4Addr, process::Command};

#[derive(Default)]
pub(super) struct Paths(BTreeMap<u32, Path>);

struct Path {
    dev: String,
    table: u32,
    ifindex: Option<u32>,
    ip: Option<Ipv4Addr>,
    up: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Scope {
    Wan,
    OldIp(Ipv4Addr),
}

impl Paths {
    fn capture(
        cfg: &LoadedConfig,
        health: impl Iterator<Item = bool>,
        source: impl Fn(&WanConfig) -> Option<Ipv4Addr>,
    ) -> Self {
        let mut paths = BTreeMap::new();
        for (wan, up) in cfg.wans.iter().zip(health) {
            if cfg.manage_routes && wan.enabled {
                paths.insert(
                    wan.slot,
                    Path {
                        dev: wan.dev.clone(),
                        table: wan.table_id,
                        ifindex: wan.ifindex,
                        ip: source(wan),
                        up,
                    },
                );
            }
        }
        Self(paths)
    }

    // A shutdown retires even previously down slots. An IP-only change must
    // never flush connections already using the replacement address.
    fn evictions<'a>(&'a self, next: Option<&Self>) -> Vec<(&'a Path, Scope)> {
        let mut targets = Vec::new();
        for (slot, old) in &self.0 {
            let same = next
                .and_then(|n| n.0.get(slot))
                .filter(|n| n.dev == old.dev && n.table == old.table);
            if next.is_none() || (old.up && !same.is_some_and(|n| n.up)) {
                targets.push((old, Scope::Wan));
            } else if let (Some(ip), Some(new)) = (old.ip, same.and_then(|n| n.ip)) {
                if new != ip {
                    targets.push((old, Scope::OldIp(ip)));
                }
            }
        }
        targets
    }

    fn evict(&self, _lock: &RouteLock, next: Option<(&Self, &LoadedConfig)>) {
        let targets = self.evictions(next.map(|(paths, _)| paths));
        if targets.is_empty() {
            return;
        }
        let flush = should_flush_conntrack(next.map(|(_, cfg)| cfg), flowtable_offload_active);
        let live = flush.then(snapshot::addresses).and_then(|result| {
            result
                .inspect_err(|e| eprintln!("campus-mwan: offload address lookup: {e}"))
                .ok()
        });
        for (old, scope) in targets {
            let current = ifindex(&old.dev);
            if old.ifindex.is_some() && old.ifindex == current {
                // Never fall back to a shared MAC or the global ECM switch.
                super::retirement::defunct_by_iface(&old.dev);
            }
            let Some(addresses) = &live else {
                continue;
            };
            for ip in old.candidates(scope, current, addresses) {
                flush_conntrack_for_ip(&old.dev, ip);
            }
        }
    }

    pub(super) fn shutdown(&self, lock: &RouteLock) {
        self.evict(lock, None);
    }
}

impl Path {
    fn candidates(
        &self,
        scope: Scope,
        current: Option<u32>,
        live: &BTreeMap<String, Ipv4Addr>,
    ) -> Vec<Ipv4Addr> {
        let same = self.ifindex.is_some() && self.ifindex == current;
        let mut ips = match scope {
            Scope::Wan => {
                candidate_flush_ips(live.get(&self.dev).copied().filter(|_| same), self.ip)
            }
            Scope::OldIp(ip) => vec![ip],
        };
        // A disappeared interface can still have stale NAT entries. An address
        // since assigned to another device or a reused name is out of scope.
        ips.retain(|ip| {
            !live
                .iter()
                .any(|(dev, addr)| addr == ip && (dev != &self.dev || !same))
        });
        ips
    }
}

impl RouteManager {
    pub fn commit_offloads(
        &mut self,
        lock: &RouteLock,
        cfg: &LoadedConfig,
        health: impl Iterator<Item = bool>,
    ) {
        let mut next = Paths::capture(cfg, health, |wan| self.source(wan));
        for (slot, path) in &mut next.0 {
            if let Some(old) = self.offloads.0.get(slot).filter(|old| old.dev == path.dev) {
                path.ip = path.ip.or(old.ip);
            }
        }
        self.offloads.evict(lock, Some((&next, cfg)));
        self.offloads = next;
    }
}

/// Returns true when CampusGuard or nftables currently has a flowtable active
/// (software or hardware PPE offload), meaning stale conntrack entries must be
/// evicted on WAN failover/reload so offloaded flows do not black-hole.
fn flowtable_offload_active() -> bool {
    match fs::read_to_string("/tmp/campusguard/effective_offload") {
        Ok(raw) if parse_effective_offload(&raw) => return true,
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            eprintln!("campus-mwan: cannot read CampusGuard offload mode: {e}");
        }
        _ => {}
    }
    match command::bounded_output(Command::new("nft").args(["list", "flowtables"])) {
        Ok(out) if out.status.success() => {
            nft_output_has_flowtable(&String::from_utf8_lossy(&out.stdout))
        }
        Ok(out) => {
            eprintln!(
                "campus-mwan: nft list flowtables exited with {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            );
            false
        }
        Err(e) => {
            eprintln!("campus-mwan: cannot list nft flowtables: {e}");
            false
        }
    }
}

fn flush_conntrack_for_ip(dev: &str, wan_ip: Ipv4Addr) {
    let ip_s = wan_ip.to_string();
    match command::bounded_output(Command::new("conntrack").args(["-D", "--reply-dst", &ip_s])) {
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

pub(super) fn parse_effective_offload(raw: &str) -> bool {
    matches!(raw.trim(), "selective_hw" | "selective_sw")
}

pub(super) fn nft_output_has_flowtable(raw: &str) -> bool {
    raw.lines()
        .any(|line| line.trim_start().starts_with("flowtable "))
}

pub(super) fn should_flush_conntrack(
    cfg: Option<&LoadedConfig>,
    flowtable_active: impl FnOnce() -> bool,
) -> bool {
    cfg.is_some_and(|c| c.flush_ct_on_fail) || flowtable_active()
}

pub(super) fn candidate_flush_ips(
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

pub(super) fn is_benign_conntrack_miss(stderr: &str) -> bool {
    stderr.trim().rsplit(':').next().is_some_and(|summary| {
        summary
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("0 flow entries")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config, prober::LinkState, stats_export::WanRuntimeState};

    fn collect_reload_evictions(
        old_cfg: &LoadedConfig,
        old_runtime: &[WanRuntimeState],
        new_cfg: &LoadedConfig,
        new_runtime: &[WanRuntimeState],
    ) -> Vec<String> {
        let paths = |cfg: &LoadedConfig, states: &[WanRuntimeState]| {
            Paths::capture(cfg, states.iter().map(|r| r.state.is_up()), |_| None)
        };
        let old = paths(old_cfg, old_runtime);
        let next = paths(new_cfg, new_runtime);
        old.evictions(Some(&next))
            .iter()
            .map(|(w, _)| w.dev.clone())
            .collect()
    }

    #[test]
    fn address_change_and_shutdown_have_different_scopes() {
        let mut cfg =
            config::parse_config_str("wan a eth1 1 10 1000 none - 2000 1000 3 2").unwrap();
        cfg.wans[0].slot = 19;
        let ip = Ipv4Addr::new(192, 0, 2, 7);
        let new = Ipv4Addr::new(192, 0, 2, 8);
        let old = Paths::capture(&cfg, [true].into_iter(), |_| Some(ip));
        let next = Paths::capture(&cfg, [true].into_iter(), |_| Some(new));
        let down = Paths::capture(&cfg, [false].into_iter(), |_| Some(new));
        assert!(matches!(old.evictions(Some(&next)).as_slice(),
            [(_, Scope::OldIp(addr))] if *addr == ip));
        assert!(matches!(
            old.evictions(Some(&down)).as_slice(),
            [(_, Scope::Wan)]
        ));
        assert!(down.evictions(Some(&down)).is_empty());
        assert!(matches!(down.evictions(None).as_slice(), [(_, Scope::Wan)]));
        cfg.manage_routes = false;
        let external = Paths::capture(&cfg, [true].into_iter(), |_| Some(new));
        assert!(external.evictions(None).is_empty());
    }

    #[test]
    fn cache_survives_link_loss_but_does_not_authorize_reassigned_addresses() {
        let ip = Ipv4Addr::new(192, 0, 2, 7);
        let new = Ipv4Addr::new(192, 0, 2, 8);
        let path = Path {
            dev: "eth1".into(),
            table: 1000,
            ifindex: Some(5),
            ip: Some(ip),
            up: true,
        };
        let mut live = BTreeMap::new();
        assert_eq!(path.candidates(Scope::Wan, None, &live), vec![ip]);
        live.insert("eth1".into(), new);
        assert_eq!(path.candidates(Scope::Wan, Some(5), &live), vec![new, ip]);
        assert_eq!(path.candidates(Scope::OldIp(ip), Some(5), &live), vec![ip]);
        assert_eq!(path.candidates(Scope::Wan, Some(7), &live), vec![ip]);
        live.insert("eth2".into(), ip);
        assert!(path.candidates(Scope::OldIp(ip), Some(5), &live).is_empty());
        assert!(path.candidates(Scope::Wan, None, &live).is_empty());
        live.insert("eth1".into(), ip);
        assert!(path.candidates(Scope::Wan, Some(5), &live).is_empty());
    }

    #[test]
    fn reload_evictions_cover_removed_disabled_switched_down_and_route_disable() {
        let two_wans = concat!(
            "wan w1 eth1 1 10 1000 none - 2000 1000 3 2 192.0.2.1\n",
            "wan w2 eth2 1 20 1001 none - 2000 1000 3 2 192.0.2.2\n"
        );
        let old_cfg = config::parse_config_str(two_wans).unwrap();
        let old_up = vec![
            WanRuntimeState::new(LinkState::Up),
            WanRuntimeState::new(LinkState::Up),
        ];

        // Steady UP WANs are never evicted.
        assert!(collect_reload_evictions(&old_cfg, &old_up, &old_cfg, &old_up).is_empty());

        // Already-DOWN WANs are skipped.
        let old_mixed = vec![
            WanRuntimeState::new(LinkState::Up),
            WanRuntimeState::new(LinkState::Down),
        ];
        let only_w1 =
            config::parse_config_str("wan w1 eth1 1 10 1000 none - 2000 1000 3 2 192.0.2.1")
                .unwrap();
        let one_up = vec![WanRuntimeState::new(LinkState::Up)];
        assert!(collect_reload_evictions(&old_cfg, &old_mixed, &only_w1, &one_up).is_empty());

        // Removed WAN is evicted.
        assert_eq!(
            collect_reload_evictions(&old_cfg, &old_up, &only_w1, &one_up),
            vec!["eth2".to_string()]
        );

        // Disabled WAN is evicted.
        let mut disabled_w2 = old_cfg.clone();
        disabled_w2.wans[1].enabled = false;
        assert_eq!(
            collect_reload_evictions(&old_cfg, &old_up, &disabled_w2, &old_up),
            vec!["eth2".to_string()]
        );

        // Device switch evicts old dev.
        let mut switched_w2 = old_cfg.clone();
        switched_w2.wans[1].dev = "eth3".to_string();
        assert_eq!(
            collect_reload_evictions(&old_cfg, &old_up, &switched_w2, &old_up),
            vec!["eth2".to_string()]
        );

        // UP -> DOWN transition on reload evicts that WAN.
        let new_mixed = vec![
            WanRuntimeState::new(LinkState::Up),
            WanRuntimeState::new(LinkState::Down),
        ];
        assert_eq!(
            collect_reload_evictions(&old_cfg, &old_up, &old_cfg, &new_mixed),
            vec!["eth2".to_string()]
        );

        // manage_routes true -> false evicts all previously UP WANs.
        let mut no_routes = old_cfg.clone();
        no_routes.manage_routes = false;
        assert_eq!(
            collect_reload_evictions(&old_cfg, &old_up, &no_routes, &old_up),
            vec!["eth1".to_string(), "eth2".to_string()]
        );
    }
}
