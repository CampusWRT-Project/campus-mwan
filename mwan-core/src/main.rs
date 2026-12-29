mod config;
mod ebpf_loader;
mod prober;
mod route_sync;
mod stats_export;

use std::path::PathBuf;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use config::{load_config_file, mode_name};
use ebpf_loader::MwanEbpfEngine;
use prober::{HealthUpdate, LinkState, ProberManager};
use route_sync::{RouteManager, RouteSyncResult};
use stats_export::{StatsExporter, WanRuntimeState};

static STOP_FLAG: AtomicBool = AtomicBool::new(false);
static RELOAD_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_stop(_sig: libc::c_int) {
    STOP_FLAG.store(true, Ordering::Relaxed);
}

#[cfg(unix)]
extern "C" fn handle_reload(_sig: libc::c_int) {
    RELOAD_FLAG.store(true, Ordering::Relaxed);
}

fn install_signal_handlers() -> std::io::Result<()> {
    for (signal, handler) in [
        (libc::SIGINT, handle_stop as *const ()),
        (libc::SIGTERM, handle_stop as *const ()),
        (libc::SIGHUP, handle_reload as *const ()),
    ] {
        // SAFETY: Each handler is a static extern "C" fn(c_int) doing only a lock-free atomic store.
        if unsafe { libc::signal(signal, handler as libc::sighandler_t) } == libc::SIG_ERR {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

struct CliArgs {
    ebpf_path: PathBuf,
    iface: String,
    config_path: PathBuf,
    stats_file: PathBuf,
    stats_interval_ms: u64,
    no_route_sync: bool,
}

fn parse_args() -> CliArgs {
    let mut args = CliArgs {
        ebpf_path: PathBuf::from("/usr/lib/campus-mwan/mwan-ebpf"),
        iface: "br-lan".to_string(),
        config_path: PathBuf::from("/tmp/campus-mwan/policy.conf"),
        stats_file: PathBuf::from("/tmp/campus-mwan/mwan_stats.json"),
        stats_interval_ms: 1000,
        no_route_sync: false,
    };

    let argv: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < argv.len() {
        match argv[i].as_str() {
            "--ebpf" if i + 1 < argv.len() => {
                args.ebpf_path = PathBuf::from(&argv[i + 1]);
                i += 2;
            }
            "--iface" if i + 1 < argv.len() => {
                args.iface = argv[i + 1].clone();
                i += 2;
            }
            "--config" | "--policy" if i + 1 < argv.len() => {
                args.config_path = PathBuf::from(&argv[i + 1]);
                i += 2;
            }
            "--stats-file" if i + 1 < argv.len() => {
                args.stats_file = PathBuf::from(&argv[i + 1]);
                i += 2;
            }
            "--stats-interval-ms" if i + 1 < argv.len() => {
                args.stats_interval_ms = argv[i + 1]
                    .parse::<u64>()
                    .unwrap_or(1000)
                    .clamp(200, 60_000);
                i += 2;
            }
            "--no-route-sync" => {
                args.no_route_sync = true;
                i += 1;
            }
            "-h" | "--help" => {
                eprintln!(
                    "Usage: mwan-core [--ebpf PATH] [--iface br-lan] [--config PATH] [--stats-file PATH] [--stats-interval-ms MS] [--no-route-sync]"
                );
                process::exit(0);
            }
            _ => {
                i += 1;
            }
        }
    }
    args
}

fn initial_state(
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

fn prepare_probes(
    previous: (&ProberManager, &[config::WanConfig], &[WanRuntimeState]),
    routes: &RouteManager,
    cfg: &config::LoadedConfig,
    tx: &mpsc::SyncSender<()>,
    now: Duration,
) -> (ProberManager, Vec<WanRuntimeState>) {
    let (old, wans, states) = previous;
    let mut runtime: Vec<_> = cfg
        .wans
        .iter()
        .enumerate()
        .map(|(i, wan)| {
            let state = initial_state(routes, cfg, wan);
            if wans
                .get(i)
                .is_some_and(|prev| prober::same_probe(prev, wan))
                && (states[i].state == state || (state.is_up() && prober::needs_probe(wan)))
            {
                return states[i].clone();
            }
            WanRuntimeState::new(state)
        })
        .collect();
    let initial: Vec<_> = runtime.iter().map(|rt| rt.state).collect();
    let next = old.prepare(wans, &cfg.wans, &initial, tx, now);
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
struct ReloadState {
    retry_at: Option<Duration>,
    backoff_s: u64,
    request_error: Option<String>,
    repair: Option<String>,
}

impl ReloadState {
    fn request(&mut self, now: Duration) {
        self.backoff_s = 0;
        self.retry_at = Some(now);
    }

    fn due(&mut self, now: Duration) -> bool {
        self.retry_at.take_if(|at| now >= *at).is_some()
    }

    fn retry(&mut self, error: String, now: Duration) {
        self.backoff_s = (2 * self.backoff_s).clamp(1, 30);
        self.retry_at = Some(now + Duration::from_secs(self.backoff_s));
        eprintln!("campus-mwan: {error}, retrying in {}s", self.backoff_s);
        self.request_error = Some(format!("reload pending: {error}"));
    }

    fn reject(&mut self, error: String) {
        self.retry_at = None;
        self.request_error = Some(format!("reload rejected: {error}"));
    }

    fn needs_repair(&self) -> bool {
        self.repair.is_some()
    }

    fn degraded(&mut self, reason: String) {
        if self.repair.as_ref() != Some(&reason) {
            eprintln!("campus-mwan: degraded: {reason}");
            self.repair = Some(reason);
        }
    }

    fn finish_repair(&mut self, publication: Result<(), String>) {
        self.repair = publication.err();
    }

    fn reason(&self) -> Option<String> {
        match (&self.request_error, &self.repair) {
            (Some(a), Some(b)) if a != b => Some(format!("{a}, {b}")),
            (Some(a), _) => Some(a.clone()),
            (_, other) => other.clone(),
        }
    }
}

fn health_snapshot(runtime: &[WanRuntimeState]) -> Vec<(bool, u32)> {
    runtime
        .iter()
        .map(|r| (r.state.is_up(), r.rtt_us))
        .collect()
}

fn route_error(result: RouteSyncResult) -> Option<String> {
    match result {
        RouteSyncResult::SnapshotFailed(e) => Some(format!("route preflight failed: {e}")),
        RouteSyncResult::ApplyFailed => Some("route installation or readback failed".into()),
        RouteSyncResult::Conflict(reason) => Some(reason),
        RouteSyncResult::Ready | RouteSyncResult::Unresolved => None,
    }
}

fn sync_local(
    routes: &mut RouteManager,
    cfg: &config::LoadedConfig,
    runtime: &[WanRuntimeState],
) -> bool {
    let states: Vec<_> = runtime.iter().map(|r| r.state).collect();
    routes.sync_local_out_rule(cfg, &states)
}

fn stage_reload(
    active: (&ProberManager, &config::LoadedConfig, &[WanRuntimeState]),
    next: &config::LoadedConfig,
    routes: &mut RouteManager,
    engine: &mut MwanEbpfEngine,
    tx: &mpsc::SyncSender<()>,
    now: Duration,
    reload: &ReloadState,
) -> Result<(ProberManager, Vec<WanRuntimeState>), String> {
    let (prober, cfg, runtime) = active;
    let result = routes.sync_routes(next);
    let preflight = matches!(result, RouteSyncResult::SnapshotFailed(_));
    if let Some(error) = route_error(result) {
        if preflight {
            return Err(error);
        }
        return Err(restore_routes(routes, cfg, runtime, error));
    }
    let (workers, states) = prepare_probes((prober, &cfg.wans, runtime), routes, next, tx, now);
    if !sync_local(routes, next, &states) {
        return Err(restore_routes(
            routes,
            cfg,
            runtime,
            "local output rule failed".into(),
        ));
    }
    let snap = health_snapshot(&states);
    let previous = health_snapshot(runtime);
    if reload.needs_repair() || cfg != next || snap != previous {
        if let Err(e) = engine.apply_config(next, &snap) {
            let mut error = restore_routes(routes, cfg, runtime, format!("BPF apply failed: {e}"));
            if let Err(err) = engine.apply_config(cfg, &previous) {
                error.push_str(&format!(", BPF rollback failed: {err}"));
            }
            return Err(error);
        }
    }
    Ok((workers, states))
}

fn restore_routes(
    routes: &mut RouteManager,
    cfg: &config::LoadedConfig,
    runtime: &[WanRuntimeState],
    mut error: String,
) -> String {
    if let Some(reason) = route_error(routes.sync_routes(cfg)) {
        error.push_str(&format!(", route rollback failed: {reason}"));
    } else if !sync_local(routes, cfg, runtime) {
        error.push_str(", local output rollback failed");
    }
    error
}

fn main() {
    let cli = parse_args();
    if let Err(e) = install_signal_handlers() {
        eprintln!("campus-mwan: signal registration failed: {e}");
        process::exit(1);
    }

    let mut cfg = match load_config_file(&cli.config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("campus-mwan: {e}");
            process::exit(1);
        }
    };
    if cli.no_route_sync {
        cfg.manage_routes = false;
    }

    let mut route_mgr = RouteManager::new();
    let startup = route_mgr.sync_routes(&cfg);
    if let RouteSyncResult::SnapshotFailed(reason) = startup {
        eprintln!("campus-mwan: route preflight failed: {reason}");
        process::exit(1);
    }
    let mut reload = ReloadState {
        repair: route_error(startup),
        ..Default::default()
    };
    let epoch = Instant::now();
    let (tx, rx) = mpsc::sync_channel(1);
    let (mut prober, mut runtime) = prepare_probes(
        (&ProberManager::default(), &[], &[]),
        &route_mgr,
        &cfg,
        &tx,
        epoch.elapsed(),
    );
    let initial_snap = health_snapshot(&runtime);

    let mut engine =
        match MwanEbpfEngine::load_and_attach(&cli.ebpf_path, &cli.iface, &cfg, &initial_snap) {
            Ok(eng) => eng,
            Err(e) => {
                eprintln!("campus-mwan: {e}");
                route_mgr.cleanup();
                process::exit(1);
            }
        };

    eprintln!(
        "campus-mwan: attached mwan_lan_ingress to {} (clsact ingress, {} WANs, mode={})",
        engine.iface(),
        cfg.wans.len(),
        mode_name(cfg.global.default_mode)
    );

    if !sync_local(&mut route_mgr, &cfg, &runtime) {
        reload.degraded("local output rule failed".into());
    }
    let mut exporter = StatsExporter::new();

    let stats_interval = Duration::from_millis(cli.stats_interval_ms);
    let route_fast_interval = Duration::from_secs(2);
    let route_refresh_interval = Duration::from_secs(15);
    let mut last_stats_write = Instant::now() - stats_interval;
    let mut last_route_sync = Instant::now();
    while !STOP_FLAG.load(Ordering::Relaxed) {
        let mut force_stats = false;
        if RELOAD_FLAG.swap(false, Ordering::Relaxed) {
            reload.request(epoch.elapsed());
        }
        if reload.due(epoch.elapsed()) {
            // Reopen the atomic policy path on every attempt. Never replay a
            // cached candidate after a newer HUP or an invalid replacement.
            force_stats = true;
            match std::fs::read_to_string(&cli.config_path) {
                Err(e) => reload.retry(format!("cannot read policy: {e}"), epoch.elapsed()),
                Ok(text) => match config::parse_config_str(&text) {
                    Err(e) => {
                        eprintln!("campus-mwan: reload rejected, retaining previous policy: {e}");
                        reload.reject(e);
                    }
                    Ok(mut next) => {
                        next.manage_routes &= !cli.no_route_sync;
                        let prev_wan_ips = route_mgr.snapshot_wan_ips();
                        match stage_reload(
                            (&prober, &cfg, &runtime),
                            &next,
                            &mut route_mgr,
                            &mut engine,
                            &tx,
                            epoch.elapsed(),
                            &reload,
                        ) {
                            Err(error) => {
                                reload.degraded("policy synchronization incomplete".into());
                                reload.retry(error, epoch.elapsed());
                                // Withdraw unhealthy slots immediately if rollback
                                // also encountered a conflict in the active policy.
                                if cfg.manage_routes && route_mgr.has_unresolved_gateway(&cfg.wans)
                                {
                                    last_route_sync = Instant::now() - route_fast_interval;
                                }
                            }
                            Ok((workers, states)) => {
                                let evicted =
                                    collect_reload_evictions(&cfg, &runtime, &next, &states);
                                prober = workers;
                                runtime = states;
                                cfg = next;
                                reload = ReloadState::default();
                                last_route_sync = Instant::now();
                                for dev in evicted {
                                    route_mgr.evict_offloaded_flows_for_wan(
                                        &dev,
                                        prev_wan_ips.get(&dev).copied(),
                                        cfg.flush_ct_on_fail,
                                    );
                                }
                                eprintln!(
                                    "campus-mwan: hot-reloaded policy ({} WANs, mode={}, lpm={}, clients={})",
                                    cfg.wans.len(),
                                    mode_name(cfg.global.default_mode),
                                    cfg.lpm_rules.len(),
                                    cfg.client_rules.len()
                                );
                            }
                        }
                    }
                },
            }
        }
        let wait_ms = stats_interval
            .saturating_sub(last_stats_write.elapsed())
            .min(Duration::from_millis(100));

        prober.retry(&cfg.wans, &tx, epoch.elapsed());
        if rx.recv_timeout(wait_ms).is_ok() {
            for upd in prober.drain() {
                apply_health_update(
                    &mut engine,
                    &mut route_mgr,
                    &cfg,
                    &mut runtime,
                    upd,
                    &mut force_stats,
                    &mut reload,
                );
            }
        }

        let cur_route_interval =
            if reload.needs_repair() || route_mgr.has_unresolved_gateway(&cfg.wans) {
                route_fast_interval
            } else {
                route_refresh_interval
            };
        let mut refreshed = false;
        if (cfg.manage_routes || reload.needs_repair())
            && last_route_sync.elapsed() >= cur_route_interval
        {
            let result = route_mgr.sync_routes(&cfg);
            let preflight = matches!(result, RouteSyncResult::SnapshotFailed(_));
            let error = route_error(result);
            let repairing = reload.needs_repair();
            if let Some(reason) = error {
                reload.degraded(reason);
                force_stats = true;
            } else if repairing {
                // A failed schedule write or rollback invalidates the cache
                // shortcut. Republish and verify even an unchanged policy.
                reload.finish_repair(engine.apply_config(&cfg, &health_snapshot(&runtime)));
                force_stats = true;
            }
            if !preflight {
                refreshed = true;
                for w in &cfg.wans {
                    if !prober::needs_probe(w) || (cfg.manage_routes && !route_mgr.has_route(w)) {
                        let link_up = initial_state(&route_mgr, &cfg, w);
                        if unprobed_wan_changed(
                            runtime.get(w.slot as usize).map(|r| r.state),
                            link_up,
                        ) {
                            apply_health_update(
                                &mut engine,
                                &mut route_mgr,
                                &cfg,
                                &mut runtime,
                                HealthUpdate {
                                    slot: w.slot,
                                    state: link_up,
                                    rtt_us: 0,
                                    loss_pct: if link_up.is_up() { 0.0 } else { 100.0 },
                                },
                                &mut force_stats,
                                &mut reload,
                            );
                        }
                    }
                }
            }
            last_route_sync = Instant::now();
        }
        if (force_stats || refreshed) && !sync_local(&mut route_mgr, &cfg, &runtime) {
            if !reload.needs_repair() {
                reload.degraded("local output rule failed".into());
            }
            force_stats = true;
        }

        if force_stats || last_stats_write.elapsed() >= stats_interval {
            if !reload.needs_repair() {
                if let Err(e) = engine.verify_schedule() {
                    reload.degraded(e);
                }
            }
            let (g_stats, w_stats) = engine.read_stats(cfg.wans.len());
            let gateways: Vec<_> = cfg
                .wans
                .iter()
                .map(|w| route_mgr.resolved_gateway(w).or(w.gateway))
                .collect();
            if let Err(e) = exporter.write_atomic(
                &cli.stats_file,
                (engine.iface(), reload.reason()),
                &cfg,
                &runtime,
                &gateways,
                (g_stats, &w_stats),
            ) {
                eprintln!("campus-mwan: {e}");
            }
            last_stats_write = Instant::now();
        }
    }

    eprintln!("campus-mwan: shutting down cleanly...");
    // Run route/ECM cleanup and detach eBPF BEFORE waiting on prober threads so procd's
    // SIGTERM grace window never kills mwan-core with stale ip rules left behind.
    route_mgr.cleanup();
    drop(engine);
    if let Err(e) = stats_export::remove_if_present(&cli.stats_file) {
        eprintln!(
            "campus-mwan: remove {} failed: {e}",
            cli.stats_file.display()
        );
    }
    drop(prober);
}

fn apply_health_update(
    engine: &mut MwanEbpfEngine,
    route_mgr: &mut RouteManager,
    cfg: &config::LoadedConfig,
    runtime: &mut [WanRuntimeState],
    upd: HealthUpdate,
    force_stats: &mut bool,
    reload: &mut ReloadState,
) {
    let idx = upd.slot as usize;
    let state = if cfg.manage_routes && !cfg.wans.get(idx).is_some_and(|w| route_mgr.has_route(w)) {
        LinkState::Down
    } else {
        upd.state
    };
    // Keep runtime at the last published state when a map write fails, so
    // even unprobed WANs retry their transition on the next route refresh.
    if let Err(e) = engine.update_wan_health(upd.slot, state, upd.rtt_us) {
        eprintln!(
            "campus-mwan: update_wan_health slot {} failed: {e}",
            upd.slot
        );
        reload.degraded(format!(
            "health publication failed for slot {}: {e}",
            upd.slot
        ));
        *force_stats = true;
        return;
    }
    if let Some(rt) = runtime.get_mut(idx) {
        let was_up = rt.state.is_up();
        if rt.probe_failed && cfg.wans.get(idx).is_some_and(prober::needs_probe) {
            rt.probe_failed = false;
            *force_stats = true;
        }
        rt.state = state;
        rt.rtt_us = upd.rtt_us;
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
                if was_up {
                    // Always evict NSS/ECM hardware flows and (when flowtable offload is active
                    // or flush_ct_on_fail is enabled) targeted conntrack entries bound to the
                    // failed WAN so traffic reroutes immediately instead of black-holing.
                    route_mgr.evict_offloaded_flows_for_wan(
                        &w.dev,
                        route_mgr.cached_wan_ip(&w.dev),
                        cfg.flush_ct_on_fail,
                    );
                }
            }
        }
    }
}

fn collect_reload_evictions(
    old_cfg: &config::LoadedConfig,
    old_runtime: &[WanRuntimeState],
    new_cfg: &config::LoadedConfig,
    new_runtime: &[WanRuntimeState],
) -> Vec<String> {
    let mut evicted = Vec::new();
    let disable_routes = old_cfg.manage_routes && !new_cfg.manage_routes;
    for (idx, old_wan) in old_cfg.wans.iter().enumerate() {
        let was_up = old_runtime.get(idx).is_some_and(|r| r.state.is_up());
        if !was_up {
            continue;
        }
        let still_active = !disable_routes
            && new_cfg.wans.iter().enumerate().any(|(new_idx, new_wan)| {
                new_wan.enabled
                    && new_wan.slot == old_wan.slot
                    && new_wan.dev == old_wan.dev
                    && new_wan.table_id == old_wan.table_id
                    && new_runtime.get(new_idx).is_some_and(|r| r.state.is_up())
            });
        if !still_active && !evicted.contains(&old_wan.dev) {
            evicted.push(old_wan.dev.clone());
        }
    }
    evicted
}

#[inline]
fn unprobed_wan_changed(cur_up: Option<LinkState>, link_up: LinkState) -> bool {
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
