//! Compare accepted managed paths, never intermediate reload or rollback state.
use super::{command, ifindex, snapshot, LoadedConfig, WanConfig};
use std::{collections::BTreeMap, net::Ipv4Addr, process::Command, time::Instant};

#[derive(Default)]
pub(super) struct Paths(BTreeMap<u32, Path>);

#[derive(serde::Serialize, Clone)]
pub(super) struct Path {
    pub slot: u32,
    #[serde(rename = "line_id")]
    pub line: String,
    #[serde(rename = "path_epoch")]
    pub epoch: u32,
    #[serde(skip)]
    pub shared: bool,
    #[serde(skip)]
    pub dev: String,
    pub table: u32,
    #[serde(rename = "old_ifindex")]
    pub ifindex: Option<u32>,
    #[serde(skip)]
    pub ip: Option<Ipv4Addr>,
    #[serde(skip)]
    pub up: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Scope {
    Wan,
    OldIp(Ipv4Addr),
}

impl Paths {
    pub(super) fn capture(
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
                        slot: wan.slot,
                        line: wan.line_id.clone(),
                        epoch: wan.path_epoch,
                        shared: cfg.wans.iter().any(|p| {
                            p.slot != wan.slot
                                && (p.dev == wan.dev
                                    || p.ifindex == wan.ifindex
                                    || source(wan).is_some_and(|a| source(p) == Some(a)))
                        }),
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
    pub(super) fn evictions<'a>(&'a self, next: Option<&Self>) -> Vec<(&'a Path, Scope)> {
        let mut targets = Vec::new();
        for (slot, old) in &self.0 {
            let same = next.and_then(|n| n.0.get(slot)).filter(|n| {
                n.dev == old.dev
                    && n.table == old.table
                    && n.line == old.line
                    && n.ifindex == old.ifindex
            });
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
}

#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Discovery {
    Disabled,
    Unsent,
    ScopeUnknown,
    ScopedMiss,
    TupleOwnershipUnknown,
    Inconclusive,
}

impl Discovery {
    pub(super) fn pending(self) -> bool {
        matches!(
            self,
            Self::Unsent | Self::Inconclusive | Self::TupleOwnershipUnknown
        )
    }
}

impl Path {
    pub(super) fn exclusive(&self, live: &snapshot::Addresses, current: Option<u32>) -> bool {
        !self.shared
            && self.epoch != 0
            && self.ifindex == current
            && self
                .ifindex
                .zip(self.ip)
                .is_some_and(|(i, ip)| live.exclusive(i, ip))
    }
    pub(super) fn owned(&self) -> bool {
        let index = ifindex(&self.dev);
        index.is_some()
            && snapshot::addresses().is_ok_and(|live| self.exclusive(&live, index))
            && ifindex(&self.dev) == index
    }

    // ABI v3 provides no authenticated per-flow tuple/zone ownership. Even an
    // exclusive address permits only read-only discovery. Never promote a
    // match (or a flowtable hint) to authority for a reply-wide delete.
    pub(super) fn discover(&self, deadline: Instant) -> Discovery {
        let Some(ip) = self.ip else {
            return Discovery::ScopeUnknown;
        };
        let result = command::until(
            Command::new("conntrack").args(["-L", "-f", "ipv4", "--reply-dst", &ip.to_string()]),
            deadline,
        );
        match result {
            Ok(out) if out.status.success() && out.stdout.is_empty() => Discovery::ScopedMiss,
            Ok(out) if out.status.success() => Discovery::TupleOwnershipUnknown,
            _ => Discovery::Inconclusive,
        }
    }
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
    fn exclusive_owner_requires_complete_unshared_identity() {
        let ip = Ipv4Addr::new(192, 0, 2, 7);
        let other = Ipv4Addr::new(192, 0, 2, 8);
        let path = Path {
            slot: 0,
            line: "w".into(),
            epoch: 2,
            shared: false,
            dev: "eth1".into(),
            table: 1000,
            ifindex: Some(5),
            ip: Some(ip),
            up: true,
        };
        let mut live = snapshot::Addresses::default();
        assert!(!path.exclusive(&live, None));
        live.observe("eth1", Some(5), ip);
        assert!(path.exclusive(&live, Some(5)));
        assert!(!path.exclusive(&live, Some(7)));
        live.observe("eth2", Some(8), other);
        live.observe("eth2", Some(8), ip);
        assert!(!path.exclusive(&live, Some(5)));
        let mut truncated = snapshot::Addresses::default();
        truncated.observe("eth1", Some(5), ip);
        for _ in 0..128 {
            truncated.observe("eth2", Some(8), other);
        }
        assert!(!path.exclusive(&truncated, Some(5)));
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
