use crate::prober::{HealthUpdate, LinkState, ProberManager};
use crate::route_sync::{RouteLock, RouteManager, RouteSyncResult};
use crate::stats_export::WanRuntimeState;
use crate::{config, prober, route_sync};
use std::{
    sync::mpsc,
    time::{Duration, Instant},
};

pub(super) fn initial_state(
    routes: &RouteManager,
    cfg: &config::LoadedConfig,
    wan: &config::WanConfig,
) -> LinkState {
    if !cfg.manage_routes || routes.has_route(wan) {
        LinkState::Up
    } else {
        LinkState::Down
    }
}

pub(super) fn prepare_probes(
    previous: (&ProberManager, &[config::WanConfig], &[WanRuntimeState]),
    routes: &RouteManager,
    cfg: &config::LoadedConfig,
    tx: &mpsc::SyncSender<()>,
    now: Duration,
) -> (ProberManager, Vec<WanRuntimeState>) {
    let (old, wans, states) = previous;
    let reuse = prober::Reuse::new(wans);
    let mut runtime: Vec<_> = cfg
        .wans
        .iter()
        .map(|wan| {
            let state = initial_state(routes, cfg, wan);
            if let Some(i) = reuse.index(wans, wan) {
                if states[i].state == state || (state.is_up() && prober::needs_probe(wan)) {
                    let mut retained = states[i].clone();
                    retained.expire(wan, Instant::now());
                    return retained;
                }
            }
            WanRuntimeState::new(state)
        })
        .collect();
    let initial: Vec<_> = runtime.iter().map(|rt| rt.state).collect();
    let next = old.prepare((wans, reuse), &cfg.wans, &initial, tx, now);
    for (i, rt) in runtime.iter_mut().enumerate() {
        rt.probe_failed = next.failed(i);
        if rt.probe_failed {
            rt.state = LinkState::Down;
            rt.loss_pct = 100.0;
        }
    }
    (next, runtime)
}

#[derive(Default)]
pub(super) struct ReloadState {
    pub(super) retry_at: Option<Duration>,
    pub(super) backoff_s: u64,
    pub(super) request_error: Option<String>,
    pub(super) repair: Option<String>,
    pub(super) retirements: route_sync::Retirements,
    pub(super) health_seq: u32,
}

impl ReloadState {
    pub(super) fn request(&mut self, now: Duration) {
        self.backoff_s = 0;
        self.retry_at = Some(now);
    }

    pub(super) fn due(&mut self, now: Duration) -> bool {
        self.retry_at.take_if(|at| now >= *at).is_some()
    }

    pub(super) fn retry(&mut self, error: String, now: Duration) {
        self.backoff_s = (2 * self.backoff_s).clamp(1, 30);
        self.retry_at = Some(now + Duration::from_secs(self.backoff_s));
        eprintln!("campus-mwan: {error}, retrying in {}s", self.backoff_s);
        self.request_error = Some(format!("reload pending: {error}"));
    }

    pub(super) fn reject(&mut self, error: String) {
        self.retry_at = None;
        self.request_error = Some(format!("reload rejected: {error}"));
    }

    pub(super) fn needs_repair(&self) -> bool {
        self.repair.is_some()
    }

    pub(super) fn degraded(&mut self, reason: String) {
        if self.repair.as_ref() != Some(&reason) {
            eprintln!("campus-mwan: degraded: {reason}");
            self.repair = Some(reason);
        }
    }

    pub(super) fn finish_repair(&mut self, publication: Result<(), String>) {
        self.repair = publication.err();
    }

    pub(super) fn reason(&self) -> Option<String> {
        match (&self.request_error, &self.repair) {
            (Some(a), Some(b)) if a != b => Some(format!("{a}, {b}")),
            (Some(a), _) => Some(a.clone()),
            (_, other) => other.clone(),
        }
    }
}

pub(super) fn health_snapshot(runtime: &[WanRuntimeState]) -> Vec<(bool, u32)> {
    runtime
        .iter()
        .map(|r| (r.state.is_up(), r.rtt_us))
        .collect()
}

pub(super) fn route_error(result: RouteSyncResult) -> Option<String> {
    match result {
        RouteSyncResult::SnapshotFailed(e) => Some(format!("route preflight failed: {e}")),
        RouteSyncResult::ApplyFailed => Some("route installation or readback failed".into()),
        RouteSyncResult::Conflict(reason) => Some(reason),
        RouteSyncResult::Ready | RouteSyncResult::Unresolved => None,
    }
}

pub(super) fn sync_local(
    lock: &RouteLock,
    routes: &mut RouteManager,
    cfg: &config::LoadedConfig,
    runtime: &[WanRuntimeState],
) -> bool {
    let states: Vec<_> = runtime.iter().map(|r| r.state).collect();
    if let Err(e) = routes.protect(lock, cfg, &states) {
        eprintln!("campus-mwan: protection: {e}");
        return false;
    }
    routes.sync_local_out_rule(lock, cfg, &states)
}

pub(super) fn wait_health(
    rx: &mpsc::Receiver<()>,
    runtime: &[WanRuntimeState],
    wans: &[config::WanConfig],
    max_wait: Duration,
) -> bool {
    let deadline = runtime
        .iter()
        .zip(wans)
        .filter_map(|(r, w)| r.expiry(w))
        .min();
    let wait = deadline.map_or(max_wait, |at| {
        at.saturating_duration_since(Instant::now()).min(max_wait)
    });
    rx.recv_timeout(wait).is_ok() || deadline.is_some_and(|at| Instant::now() >= at)
}

pub(super) fn current_health(
    runtime: &mut [WanRuntimeState],
    wans: &[config::WanConfig],
    now: Instant,
) -> Vec<(bool, u32)> {
    for (rt, w) in runtime.iter_mut().zip(wans) {
        rt.expire(w, now);
    }
    health_snapshot(runtime)
}

pub(super) fn drain_health(
    prober: &ProberManager,
    routes: &RouteManager,
    cfg: &config::LoadedConfig,
    runtime: &mut [WanRuntimeState],
    reload: &mut ReloadState,
    operation: &str,
) -> bool {
    let batch = prober.drain();
    // Classify the complete batch before folding repeats. Even a
    // queued rise with a different RTT cannot erase a fall.
    let falls = batch
        .iter()
        .filter(|u| {
            !u.state.is_up()
                && cfg.manage_routes
                && cfg
                    .wans
                    .iter()
                    .zip(&*runtime)
                    .any(|(w, r)| w.slot == u.slot && r.state.is_up())
        })
        .fold(0u32, |mask, u| mask | 1 << u.slot);
    let mut changed = false;
    for upd in batch {
        if upd.state.is_up() && falls & (1 << upd.slot) != 0 {
            continue;
        }
        apply_health_update(routes, cfg, runtime, upd, &mut changed, (reload, operation));
    }
    changed
}

pub(super) fn commit_health(
    prober: &ProberManager,
    cfg: &config::LoadedConfig,
    runtime: &mut [WanRuntimeState],
    operation: &str,
    publish: impl FnOnce(&[WanRuntimeState]) -> Result<(), String>,
) -> Result<(), String> {
    publish(runtime)?;
    for (idx, rt) in runtime.iter_mut().enumerate() {
        if rt.acknowledge(&cfg.wans[idx], operation) {
            prober.acknowledge(idx);
            eprintln!(
                "campus-mwan: withdrawal verified slot {}",
                cfg.wans[idx].slot
            );
        }
    }
    Ok(())
}

pub(super) fn apply_health_update(
    route_mgr: &RouteManager,
    cfg: &config::LoadedConfig,
    runtime: &mut [WanRuntimeState],
    upd: HealthUpdate,
    force_stats: &mut bool,
    (reload, op): (&mut ReloadState, &str),
) {
    let Some(idx) = cfg.wans.iter().position(|w| w.slot == upd.slot) else {
        return;
    };
    let state = if cfg.manage_routes && !cfg.wans.get(idx).is_some_and(|w| route_mgr.has_route(w)) {
        LinkState::Down
    } else {
        upd.state
    };
    if let Some(rt) = runtime.get_mut(idx) {
        if rt.barrier.is_some() {
            return;
        }
        let was_up = rt.state.is_up();
        if was_up && !state.is_up() && cfg.manage_routes && prober::needs_probe(&cfg.wans[idx]) {
            // This runtime belongs to exactly one bound path. A later event
            // in this drain cannot clear the latch, even when RTT changed.
            rt.latch(&cfg.wans[idx], op);
        }
        if rt.probe_failed && cfg.wans.get(idx).is_some_and(prober::needs_probe) {
            rt.probe_failed = false;
            *force_stats = true;
        }
        reload.health_seq = reload.health_seq.saturating_add(1);
        rt.link = upd.link;
        rt.service = upd.service;
        rt.cancelled = upd.cancelled;
        rt.state = state;
        rt.positive = upd
            .positive
            .filter(|s| s.generation == upd.generation && rt.barrier.is_none());
        rt.rtt_us = if rt.positive.is_some() { upd.rtt_us } else { 0 };
        rt.expire(&cfg.wans[idx], Instant::now());
        rt.loss_pct = upd.loss_pct;
        if was_up != state.is_up() {
            rt.last_change = Instant::now();
            *force_stats = true;
            if let Some(w) = cfg.wans.get(idx) {
                eprintln!(
                    "campus-mwan: WAN {} ({}) -> {} (rtt={:.1}ms, loss={:.0}%)",
                    w.name,
                    w.dev,
                    if state.is_up() { "UP" } else { "DOWN" },
                    upd.rtt_us as f64 / 1000.0,
                    upd.loss_pct
                );
            }
        }
    }
}

#[inline]
pub(super) fn unprobed_wan_changed(cur_up: Option<LinkState>, link_up: LinkState) -> bool {
    cur_up.is_some() && cur_up != Some(link_up)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_wans_require_an_installed_route_even_with_static_gateways() {
        let mut cfg =
            config::parse_config_str("wan w eth1 1 10 1000 none - 2000 1000 3 2 192.0.2.1")
                .unwrap();
        let routes = RouteManager::new();
        assert_eq!(initial_state(&routes, &cfg, &cfg.wans[0]), LinkState::Down);
        assert!(routes.has_unresolved_gateway(&cfg.wans));
        cfg.manage_routes = false;
        assert_eq!(initial_state(&routes, &cfg, &cfg.wans[0]), LinkState::Up);
    }

    #[test]
    fn newest_hup_supersedes_capped_retries() {
        let mut now = Duration::ZERO;
        let mut reload = ReloadState::default();
        assert!(!reload.due(now));
        for seconds in [1, 2, 4, 8, 16, 30, 30] {
            reload.retry("missing pppoe-wan".into(), now);
            assert!(!reload.due(now));
            now += Duration::from_secs(seconds);
            assert!(reload.due(now));
        }
        reload.request(now);
        assert!(reload.due(now));
        assert!(!reload.due(now));
        reload.retry("new intent".into(), now);
        assert_eq!(reload.backoff_s, 1);
        assert_eq!(
            reload.reason().as_deref(),
            Some("reload pending: new intent")
        );
    }

    #[test]
    fn unprobed_wan_transitions_when_dhcp_gateway_resolves() {
        assert!(unprobed_wan_changed(Some(LinkState::Down), LinkState::Up));
        assert!(unprobed_wan_changed(Some(LinkState::Up), LinkState::Down));
        assert!(!unprobed_wan_changed(Some(LinkState::Up), LinkState::Up));
        assert!(!unprobed_wan_changed(
            Some(LinkState::Down),
            LinkState::Down
        ));
        assert!(!unprobed_wan_changed(None, LinkState::Up));
    }
}
