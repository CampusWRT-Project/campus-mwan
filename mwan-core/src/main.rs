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
    if let RouteSyncResult::SnapshotFailed(reason) = route_mgr.sync_routes(&cfg) {
        eprintln!("campus-mwan: route preflight failed: {reason}");
        process::exit(1);
    }
    let epoch = Instant::now();
    let (tx, rx) = mpsc::sync_channel(1);
    let (mut prober, mut runtime) = prepare_probes(
        (&ProberManager::default(), &[], &[]),
        &route_mgr,
        &cfg,
        &tx,
        epoch.elapsed(),
    );
    let initial_snap: Vec<(bool, u32)> = runtime
        .iter()
        .map(|r| (r.state.is_up(), r.rtt_us))
        .collect();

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

    let initial_up: Vec<LinkState> = runtime.iter().map(|r| r.state).collect();
    route_mgr.sync_local_out_rule(&cfg, &initial_up);
    let mut exporter = StatsExporter::new();

    let stats_interval = Duration::from_millis(cli.stats_interval_ms);
    let route_fast_interval = Duration::from_secs(2);
    let route_refresh_interval = Duration::from_secs(15);
    let mut last_stats_write = Instant::now() - stats_interval;
    let mut last_route_sync = Instant::now();
    let mut fatal_error = false;

    while !STOP_FLAG.load(Ordering::Relaxed) {
        if RELOAD_FLAG.swap(false, Ordering::Relaxed) {
            match load_config_file(&cli.config_path) {
                Ok(mut new_cfg) => {
                    if cli.no_route_sync {
                        new_cfg.manage_routes = false;
                    }
                    match route_mgr.sync_routes(&new_cfg) {
                        RouteSyncResult::SnapshotFailed(reason) => {
                            eprintln!("campus-mwan: reload preflight failed: {reason}, keeping previous generation");
                            continue;
                        }
                        RouteSyncResult::ApplyFailed => {
                            eprintln!(
                                "campus-mwan: route installation failed, restoring previous policy"
                            );
                            restore_routes(&mut route_mgr, &cfg, &runtime);
                            continue;
                        }
                        RouteSyncResult::Ready | RouteSyncResult::Unresolved => {}
                    }
                    let (new_prober, new_runtime) = prepare_probes(
                        (&prober, &cfg.wans, &runtime),
                        &route_mgr,
                        &new_cfg,
                        &tx,
                        epoch.elapsed(),
                    );
                    let snap: Vec<(bool, u32)> = new_runtime
                        .iter()
                        .map(|r| (r.state.is_up(), r.rtt_us))
                        .collect();

                    // Validate and apply BPF state BEFORE stopping the old prober or replacing active config.
                    let unchanged = cfg == new_cfg
                        && runtime
                            .iter()
                            .map(|r| (r.state.is_up(), r.rtt_us))
                            .eq(snap.iter().copied());
                    let publication = if unchanged {
                        Ok(())
                    } else {
                        engine.apply_config(&new_cfg, &snap)
                    };
                    if let Err(e) = publication {
                        eprintln!("campus-mwan: reload failed: {e}, restoring previous config");
                        restore_routes(&mut route_mgr, &cfg, &runtime);
                        let previous: Vec<_> = runtime
                            .iter()
                            .map(|r| (r.state.is_up(), r.rtt_us))
                            .collect();
                        if let Err(err) = engine.apply_config(&cfg, &previous) {
                            eprintln!("campus-mwan: BPF rollback failed: {err}, shutting down");
                            fatal_error = true;
                            break;
                        }
                    } else {
                        last_route_sync = Instant::now();
                        prober = new_prober;
                        cfg = new_cfg;
                        runtime = new_runtime;
                        let up_vec: Vec<LinkState> = runtime.iter().map(|r| r.state).collect();
                        route_mgr.sync_local_out_rule(&cfg, &up_vec);
                        eprintln!(
                            "campus-mwan: hot-reloaded policy ({} WANs, mode={}, lpm={}, clients={})",
                            cfg.wans.len(),
                            mode_name(cfg.global.default_mode),
                            cfg.lpm_rules.len(),
                            cfg.client_rules.len()
                        );
                        last_stats_write = Instant::now() - stats_interval;
                    }
                }
                Err(e) => eprintln!("campus-mwan: reload config parse failed: {e}"),
            }
        }

        let wait_ms = stats_interval
            .saturating_sub(last_stats_write.elapsed())
            .min(Duration::from_millis(100));

        let mut force_stats = false;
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
                );
            }
        }

        let cur_route_interval = if route_mgr.has_unresolved_gateway(&cfg.wans) {
            route_fast_interval
        } else {
            route_refresh_interval
        };
        let mut sync_local = false;
        if cfg.manage_routes && last_route_sync.elapsed() >= cur_route_interval {
            if let RouteSyncResult::SnapshotFailed(reason) = route_mgr.sync_routes(&cfg) {
                eprintln!("campus-mwan: route refresh skipped: {reason}");
            } else {
                sync_local = true;
                for w in &cfg.wans {
                    if !prober::needs_probe(w) || !route_mgr.has_route(w) {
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
                            );
                        }
                    }
                }
            }
            last_route_sync = Instant::now();
        }
        if force_stats || sync_local {
            let states: Vec<_> = runtime.iter().map(|r| r.state).collect();
            route_mgr.sync_local_out_rule(&cfg, &states);
        }

        if force_stats || last_stats_write.elapsed() >= stats_interval {
            let (g_stats, w_stats) = engine.read_stats(cfg.wans.len());
            let gateways: Vec<_> = cfg
                .wans
                .iter()
                .map(|w| route_mgr.resolved_gateway(w).or(w.gateway))
                .collect();
            if let Err(e) = exporter.write_atomic(
                &cli.stats_file,
                engine.iface(),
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
    if fatal_error {
        process::exit(1);
    }
}

fn restore_routes(
    routes: &mut RouteManager,
    cfg: &config::LoadedConfig,
    runtime: &[WanRuntimeState],
) {
    match routes.sync_routes(cfg) {
        RouteSyncResult::SnapshotFailed(e) => {
            eprintln!("campus-mwan: route rollback preflight failed: {e}")
        }
        RouteSyncResult::ApplyFailed => {
            eprintln!("campus-mwan: route rollback incomplete, retrying on refresh")
        }
        _ => {}
    }
    let states: Vec<_> = runtime.iter().map(|r| r.state).collect();
    routes.sync_local_out_rule(cfg, &states);
}

fn apply_health_update(
    engine: &mut MwanEbpfEngine,
    route_mgr: &mut RouteManager,
    cfg: &config::LoadedConfig,
    runtime: &mut [WanRuntimeState],
    upd: HealthUpdate,
    force_stats: &mut bool,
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
                    // Always evict NSS/ECM hardware flows bound to the failed WAN so
                    // traffic reroutes immediately instead of stalling inside NSS firmware.
                    route_mgr.defunct_ecm_for_wan(&w.dev);
                    if cfg.flush_ct_on_fail {
                        route_mgr.flush_conntrack_for_wan(&w.dev);
                    }
                }
            }
        }
    }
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
