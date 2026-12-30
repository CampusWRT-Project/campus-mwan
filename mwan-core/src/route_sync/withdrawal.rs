use super::{
    nft::Table, LinkState, LoadedConfig, Route, RouteLock, RouteManager, RouteSyncResult, Snapshot,
    WanConfig,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

#[derive(Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Stage {
    #[default]
    Active,
    Fenced,
    Withdrawn,
    Retiring,
    ProbeOnly,
    Recovering,
}

#[derive(Default)]
pub(super) struct Protection {
    fence: Table,
    symmetry: Table,
    stages: BTreeMap<u32, Stage>,
    lan: String,
}

pub(super) fn probe_routes(
    w: &WanConfig,
    gw: Option<Ipv4Addr>,
    source: Option<Ipv4Addr>,
) -> Vec<Route> {
    w.probe_addresses()
        .into_iter()
        .filter_map(|ip| {
            let host = format!("{ip}/32");
            match gw {
                Some(via) if via != ip => Some(Route::Probe(host, w.dev.clone(), via, source)),
                Some(_) => Some(Route::Connected(host, w.dev.clone(), source)),
                None if super::is_p2p_dev(&w.dev) => {
                    Some(Route::Connected(host, w.dev.clone(), source))
                }
                None => None,
            }
        })
        .collect()
}

impl Protection {
    pub fn down(&self, slot: u32) -> bool {
        !matches!(
            self.stages.get(&slot),
            None | Some(Stage::Active | Stage::Recovering)
        )
    }
    pub fn verify(&self) -> Result<(), String> {
        self.fence.verify()?;
        self.symmetry.verify()
    }
    pub fn cleanup(&mut self) -> Result<(), String> {
        self.symmetry.remove()?;
        self.fence.remove()
    }
}

impl RouteManager {
    pub fn set_lan(&mut self, lan: &str) {
        self.protection.lan = lan.into();
    }
    pub fn withdrawal(&self, slot: u32) -> Stage {
        self.protection
            .stages
            .get(&slot)
            .copied()
            .unwrap_or_default()
    }
    pub fn active(&self, w: &WanConfig) -> bool {
        self.has_route(w) && self.withdrawal(w.slot) == Stage::Active
    }

    pub fn protect(
        &mut self,
        lock: &RouteLock,
        cfg: &LoadedConfig,
        health: &[LinkState],
    ) -> Result<(), String> {
        if !cfg.manage_routes {
            return Ok(());
        }
        let down: BTreeSet<_> = cfg
            .wans
            .iter()
            .zip(health)
            .filter_map(|(w, h)| (!h.is_up()).then_some(w.slot))
            .collect();
        let mut fenced = down.clone();
        fenced.extend(
            self.protection
                .stages
                .iter()
                .filter_map(|(&slot, s)| (*s != Stage::Active).then_some(slot)),
        );
        let p = &mut self.protection;
        p.fence.fence(cfg, &fenced, &p.lan)?;
        p.symmetry.symmetry(cfg, &p.lan)?;
        p.stages
            .retain(|slot, _| cfg.wans.iter().any(|w| w.slot == *slot));
        for w in &cfg.wans {
            let s = p.stages.entry(w.slot).or_default();
            if down.contains(&w.slot) {
                if *s != Stage::ProbeOnly {
                    *s = Stage::Fenced;
                }
            } else if *s != Stage::Active {
                *s = Stage::Recovering;
            }
        }
        if !fenced.is_empty() {
            if !matches!(
                self.sync_routes(lock, cfg),
                RouteSyncResult::Ready | RouteSyncResult::Unresolved
            ) {
                return Err("withdrawal reconciliation failed".into());
            }
            let snap = Snapshot::read()?;
            self.journal.verify(cfg, &snap)?;
            for w in &cfg.wans {
                let routes = snap.owned_routes(w.table_id);
                let default = routes.iter().any(|r| matches!(r, Route::Default(..)));
                let stage = self
                    .protection
                    .stages
                    .get_mut(&w.slot)
                    .ok_or("missing lifecycle")?;
                if down.contains(&w.slot) {
                    if default || !routes.contains(&Route::Unreachable) {
                        return Err("withdrawal readback failed".into());
                    }
                    *stage = Stage::Withdrawn;
                    // No CT or hardware deletion by mark alone. Wait for the
                    // old default and all non-probe paths to leave this table.
                    *stage = Stage::Retiring;
                    if routes
                        .iter()
                        .any(|r| matches!(r,Route::Connected(net,..) if !net.ends_with("/32")))
                    {
                        return Err("retirement incomplete".into());
                    }
                    *stage = Stage::ProbeOnly;
                } else if !default {
                    return Err("recovery readback failed".into());
                }
            }
            self.protection
                .fence
                .fence(cfg, &down, &self.protection.lan)?;
            for (slot, stage) in &mut self.protection.stages {
                if !down.contains(slot) {
                    *stage = Stage::Active;
                }
            }
        }
        Ok(())
    }
}
