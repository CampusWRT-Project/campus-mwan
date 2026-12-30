mod config;
mod ebpf_loader;
mod explain;
mod prober;
mod receipt;
mod route_sync;
mod stats_export;

mod cli;
use cli::parse_args;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use config::{load_config_file, mode_name};
use ebpf_loader::MwanEbpfEngine;
use prober::{HealthUpdate, ProberManager};
use route_sync::{RouteLock, RouteManager, RouteSyncResult};
use stats_export::{StatsExporter, WanRuntimeState};

static STOP_FLAG: AtomicBool = AtomicBool::new(false);
static RELOAD_FLAG: AtomicBool = AtomicBool::new(false);
// Leave headroom for the two-second route lock deadline and the ten-second
// consumer timeout. This clock is independent of stats and route writes.
const RECEIPT_INTERVAL_MS: u64 = 4_000;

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

mod control;
use control::{
    apply_health_update, health_snapshot, initial_state, prepare_probes, route_error, sync_local,
    unprobed_wan_changed, ReloadState,
};

fn stage_reload(
    active: (&ProberManager, &config::LoadedConfig, &[WanRuntimeState]),
    next: &mut config::LoadedConfig,
    (lock, routes): (&RouteLock, &mut RouteManager),
    engine: &mut MwanEbpfEngine,
    tx: &mpsc::SyncSender<()>,
    now: Duration,
    op: &mut receipt::Operations,
) -> Result<(ProberManager, Vec<WanRuntimeState>), String> {
    let (prober, cfg, runtime) = active;
    if next.manage_routes != cfg.manage_routes || !next.manage_routes {
        return Err("route owner handover unsupported".into());
    }
    // A candidate can omit a conflicting old selector. Validate both plans
    // before retiring any path, even when its slot disappears on reload.
    routes.check_active(lock, cfg)?;
    op.bind(next)?;
    let result = routes.sync_routes(lock, next);
    let preflight = matches!(
        result,
        RouteSyncResult::SnapshotFailed(_) | RouteSyncResult::Conflict(_)
    );
    if let Some(error) = route_error(result) {
        if preflight {
            return Err(error);
        }
        return Err(restore_routes(lock, routes, cfg, runtime, error));
    }
    if let Err(e) = routes.resolve(next, &cfg.wans, op.generation) {
        return Err(restore_routes(lock, routes, cfg, runtime, e));
    }
    let (workers, states) = prepare_probes((prober, &cfg.wans, runtime), routes, next, tx, now);
    if !sync_local(lock, routes, next, &states) {
        return Err(restore_routes(
            lock,
            routes,
            cfg,
            runtime,
            "local output rule failed".into(),
        ));
    }
    let snap = health_snapshot(&states);
    let previous = health_snapshot(runtime);
    let before = engine.generation();
    {
        if let Err(e) = engine
            .apply_config(next, &snap)
            .and_then(|()| confirm(lock, routes, engine, next, &states, op))
        {
            let mut error =
                restore_routes(lock, routes, cfg, runtime, format!("BPF apply failed: {e}"));
            if before != engine.generation() {
                if let Err(err) = engine.apply_config(cfg, &previous) {
                    error.push_str(&format!(", BPF rollback failed: {err}"));
                }
            }
            return Err(error);
        }
    }
    Ok((workers, states))
}

fn restore_routes(
    lock: &RouteLock,
    routes: &mut RouteManager,
    cfg: &config::LoadedConfig,
    runtime: &[WanRuntimeState],
    mut error: String,
) -> String {
    if let Some(reason) = route_error(routes.sync_routes(lock, cfg)) {
        error.push_str(&format!(", route rollback failed: {reason}"));
    } else if !sync_local(lock, routes, cfg, runtime) {
        error.push_str(", local output rollback failed");
    }
    error
}

fn confirm(
    lock: &RouteLock,
    routes: &RouteManager,
    engine: &MwanEbpfEngine,
    cfg: &config::LoadedConfig,
    runtime: &[WanRuntimeState],
    op: &mut receipt::Operations,
) -> Result<(), String> {
    let states = runtime.iter().map(|rt| rt.state).collect::<Vec<_>>();
    let link = routes
        .verify(lock, cfg, &states)
        .and_then(|()| engine.verify())
        .map_err(|error| op.readback_failure(error))?;
    op.finish(cfg, engine.iface(), routes.local_table(), link)
}

fn startup_error(error: impl std::fmt::Display) -> ! {
    eprintln!("campus-mwan: {error}");
    process::exit(1)
}

fn main() {
    let cli = parse_args();
    let Some(dir) = cli.stats_file.parent() else {
        process::exit(2)
    };
    if let Some(request) = &cli.ack {
        process::exit(i32::from(
            !receipt::acknowledged(dir, request).unwrap_or(false),
        ))
    }
    if let Some(query) = &cli.explain {
        if let Err(e) = explain::client(dir, query) {
            eprintln!("campus-mwan: {e}");
            process::exit(1)
        }
        return;
    }
    if let Err(e) = install_signal_handlers() {
        startup_error(format_args!("signal registration failed: {e}"));
    }

    let mut cfg = load_config_file(&cli.config_path).unwrap_or_else(|e| startup_error(e));
    if cli.no_route_sync {
        cfg.manage_routes = false;
    }

    if !config::is_safe_iface_name(&cli.iface) || cfg.wans.is_empty() {
        startup_error("invalid interface or empty plan")
    }
    if cli.check {
        let boot = receipt::boot().unwrap_or_else(|e| startup_error(format_args!("boot ID: {e}")));
        config::check_budget(&cfg, &boot).unwrap_or_else(|code| startup_error(code));
        println!(
            "IPv4 only. Non-initial fragments lack ports. {} WANs, {} clients, {} prefixes.",
            cfg.wans.len(),
            cfg.client_rules.len(),
            cfg.lpm_rules.len()
        );
        return;
    }
    let mut op = receipt::Operations::new(dir)
        .unwrap_or_else(|e| startup_error(format_args!("operation directory: {e}")));
    op.begin(cfg.request.as_deref(), 0)
        .unwrap_or_else(|e| startup_error(format_args!("receipt: {e}")));
    let lock = RouteLock::admit(&cfg, &mut op).unwrap_or_else(|code| startup_error(code));
    if let Err(e) = op.bind(&mut cfg) {
        op.fail("rejected", "slot_binding");
        startup_error(e);
    }
    let listener =
        explain::listen(dir).unwrap_or_else(|e| startup_error(format_args!("explain socket: {e}")));
    let mut route_mgr = RouteManager::new();
    route_mgr.set_lan(&cli.iface);
    let startup = route_mgr.sync_routes(&lock, &cfg);
    if let Some(reason) = route_error(startup) {
        op.fail("rejected", "route_preflight");
        route_mgr.cleanup(&lock);
        startup_error(format_args!("route preflight failed: {reason}"));
    }
    if let Err(e) = route_mgr.resolve(&mut cfg, &[], op.generation) {
        op.fail("failed", "slot_identity");
        route_mgr.cleanup(&lock);
        startup_error(e);
    }
    let mut reload = ReloadState::default();
    let epoch = Instant::now();
    let (tx, rx) = mpsc::sync_channel(1);
    let (mut prober, mut runtime) = prepare_probes(
        (&ProberManager::default(), &[], &[]),
        &route_mgr,
        &cfg,
        &tx,
        epoch.elapsed(),
    );
    if !sync_local(&lock, &mut route_mgr, &cfg, &runtime) {
        op.fail("failed", "route_protection");
        route_mgr.cleanup(&lock);
        startup_error("initial route protection failed");
    }
    let initial_snap = health_snapshot(&runtime);

    let mut engine =
        match MwanEbpfEngine::load_and_attach(&cli.ebpf_path, &cli.iface, &cfg, &initial_snap) {
            Ok(eng) => eng,
            Err(e) => {
                eprintln!("campus-mwan: {e}");
                op.fail("failed", "attach_failed");
                route_mgr.cleanup(&lock);
                process::exit(1);
            }
        };

    eprintln!(
        "campus-mwan: attached mwan_lan_ingress to {} (clsact ingress, {} WANs, mode={})",
        engine.iface(),
        cfg.wans.len(),
        mode_name(cfg.global.default_mode)
    );

    if !cfg.manage_routes {
        op.fail("saved_unverified", "external_routing");
    } else if let Err(e) = confirm(&lock, &route_mgr, &engine, &cfg, &runtime, &mut op) {
        reload.degraded(e);
    }
    route_mgr.commit_offloads(&lock, &cfg, runtime.iter().map(|r| r.state.is_up()));
    drop(lock);
    reload.active_id = op
        .active()
        .map_or_else(String::new, |(id, _, _)| id.to_owned());
    let mut exporter = StatsExporter::new();

    let stats_interval = Duration::from_millis(cli.stats_interval_ms);
    let route_fast_interval = Duration::from_secs(2);
    let route_refresh_interval = Duration::from_secs(15);
    let mut last_stats_write = Instant::now() - stats_interval;
    let mut last_route_sync = Instant::now();
    let mut last_hook_check = Instant::now();
    let mut health_pending = false;
    let mut resume_at = Instant::now();
    while !STOP_FLAG.load(Ordering::Relaxed) {
        let mut force_stats = false;
        let verified = op.revision().is_some() && !reload.needs_repair() && !op.pending;
        if let Err(e) = explain::serve(
            &listener,
            &cfg,
            &runtime,
            engine.schedule(),
            op.revision().filter(|_| verified),
        ) {
            eprintln!("campus-mwan: explain: {e}")
        }
        if RELOAD_FLAG.swap(false, Ordering::Relaxed) {
            reload.request(epoch.elapsed());
        }
        if reload.due(epoch.elapsed()) {
            // Reopen the atomic policy path on every attempt. Never replay a
            // cached candidate after a newer HUP or an invalid replacement.
            force_stats = true;
            match load_config_file(&cli.config_path) {
                Err(e) if e.starts_with("failed to read") => reload.retry(e, epoch.elapsed()),
                Err(e) => {
                    eprintln!("campus-mwan: reload rejected, retaining previous policy: {e}");
                    if op.begin(None, 0).is_ok() {
                        op.fail("rejected", "invalid_policy")
                    }
                    reload.reject(e);
                }
                Ok(mut next) => {
                    next.manage_routes &= !cli.no_route_sync;
                    if let Err(e) = op.begin(next.request.as_deref(), reload.backoff_s) {
                        reload.reject(e.to_string());
                        continue;
                    }
                    let lock = match RouteLock::admit(&next, &mut op) {
                        Ok(lock) => lock,
                        Err(code @ ("lock_busy" | "lock_error")) => {
                            reload.retry(code.into(), epoch.elapsed());
                            resume_at = Instant::now() + Duration::from_secs(1);
                            continue;
                        }
                        Err(code) => {
                            if code.starts_with("owner_") {
                                engine.suspend();
                                reload.degraded(code.into());
                            }
                            eprintln!("campus-mwan: reload rejected: {code}");
                            reload.reject(code.into());
                            continue;
                        }
                    };
                    match stage_reload(
                        (&prober, &cfg, &runtime),
                        &mut next,
                        (&lock, &mut route_mgr),
                        &mut engine,
                        &tx,
                        epoch.elapsed(),
                        &mut op,
                    ) {
                        Err(error) => {
                            op.fail(
                                if error.contains("rollback failed") {
                                    "repair_required"
                                } else {
                                    "failed"
                                },
                                "readback_failed",
                            );
                            reload.degraded("policy synchronization incomplete".into());
                            reload.retry(error, epoch.elapsed());
                            // Withdraw unhealthy slots immediately if rollback
                            // also encountered a conflict in the active policy.
                            if cfg.manage_routes && route_mgr.has_unresolved_gateway(&cfg.wans) {
                                last_route_sync = Instant::now() - route_fast_interval;
                            }
                        }
                        Ok((workers, states)) => {
                            route_mgr.commit_offloads(
                                &lock,
                                &next,
                                states.iter().map(|r| r.state.is_up()),
                            );
                            drop(lock);
                            prober = workers;
                            runtime = states;
                            let active_id = op
                                .active()
                                .map_or_else(String::new, |(id, _, _)| id.to_owned());
                            let mut retirements = std::mem::take(&mut reload.retirements);
                            if let Ok(now) = receipt::now() {
                                retirements.removed(&cfg, &next, &active_id, now)
                            }
                            cfg = next;
                            reload = ReloadState {
                                active_id,
                                retirements,
                                health_seq: reload.health_seq,
                                ..Default::default()
                            };
                            last_route_sync = Instant::now();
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
            }
        }
        let wait_ms = stats_interval
            .saturating_sub(last_stats_write.elapsed())
            .min(Duration::from_millis(100));

        prober.retry(&cfg.wans, &tx, epoch.elapsed());
        health_pending |= rx.recv_timeout(wait_ms).is_ok();
        let cur_route_interval =
            if reload.needs_repair() || route_mgr.has_unresolved_gateway(&cfg.wans) {
                route_fast_interval
            } else {
                route_refresh_interval
            };
        let refresh_due = (cfg.manage_routes || reload.needs_repair())
            && last_route_sync.elapsed() >= cur_route_interval;
        let now_ms = receipt::now().ok();
        let renewal_due = now_ms.is_some_and(|now| op.renewal_due(now, RECEIPT_INTERVAL_MS));
        let retirement = now_ms.filter(|&now| {
            op.revision().is_some()
                && !op.pending
                && !reload.needs_repair()
                && reload.retirements.due(&cfg, &reload.active_id, now)
        });
        // Wait outside the shared locks. Leave probe samples queued on contention.
        let hook_due = last_hook_check.elapsed() >= Duration::from_secs(1);
        let cycle = (Instant::now() >= resume_at
            && (refresh_due || hook_due || renewal_due || health_pending || retirement.is_some()))
        .then(|| {
            let lock = RouteLock::acquire(&cfg, &mut op)?;
            if health_pending || retirement.is_some() {
                route_mgr.check_active(&lock, &cfg)?;
            }
            Ok::<_, &'static str>(lock)
        });
        if let Some(Err(code)) = cycle {
            if code.starts_with("owner_") {
                engine.suspend();
            }
            op.defer_refresh(code, "guard");
            reload.degraded(code.into());
            resume_at = Instant::now() + Duration::from_secs(1);
            last_route_sync = Instant::now() - route_fast_interval;
            force_stats = true;
        }
        if let Some(Ok(lock)) = cycle {
            // Read back before any periodic repair can hide a failed check.
            // The lease check may have invalidated the proof while acquiring the locks.
            if renewal_due && !op.pending && !reload.needs_repair() {
                last_hook_check = Instant::now();
                if let Err(e) = confirm(&lock, &route_mgr, &engine, &cfg, &runtime, &mut op) {
                    reload.degraded(e);
                    force_stats = true;
                }
            } else if hook_due {
                last_hook_check = Instant::now();
                if engine.link().is_err() {
                    op.defer_refresh("hook_detached", "links");
                    reload.degraded(
                        engine
                            .repair_hook()
                            .err()
                            .unwrap_or_else(|| "hook reattached, awaiting readback".into()),
                    );
                    force_stats = true;
                }
            }
            if let Some(now) = retirement.filter(|_| !reload.needs_repair() && !op.pending) {
                reload
                    .retirements
                    .retry(&lock, &cfg, &reload.active_id, now);
            }
            let previous = health_snapshot(&runtime);
            let mut health_changed = false;
            // Leave events arriving during a hook-only cycle queued until
            // the next cycle has validated the active selectors.
            if health_pending {
                health_pending = false;
                for upd in prober.drain() {
                    apply_health_update(
                        &route_mgr,
                        &cfg,
                        &mut runtime,
                        upd,
                        &mut health_changed,
                        &mut reload,
                    );
                }
            }
            force_stats |= health_changed;
            let mut refreshed = false;
            if refresh_due {
                let result = route_mgr.sync_routes(&lock, &cfg);
                let preflight = matches!(
                    result,
                    RouteSyncResult::SnapshotFailed(_) | RouteSyncResult::Conflict(_)
                );
                let error = route_error(result);
                let repairing = reload.needs_repair();
                if let Some(reason) = error {
                    op.defer_refresh("route_sync_failed", "routes");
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
                    for (idx, w) in cfg.wans.iter().enumerate() {
                        if !prober::needs_probe(w) || (cfg.manage_routes && !route_mgr.has_route(w))
                        {
                            let link_up = initial_state(&route_mgr, &cfg, w);
                            if unprobed_wan_changed(runtime.get(idx).map(|r| r.state), link_up) {
                                apply_health_update(
                                    &route_mgr,
                                    &cfg,
                                    &mut runtime,
                                    HealthUpdate {
                                        link: "unknown",
                                        service: "unmeasured",
                                        cancelled: 0,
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
            if (health_changed || refreshed) && !sync_local(&lock, &mut route_mgr, &cfg, &runtime) {
                if !reload.needs_repair() {
                    op.defer_refresh("route_protection", "local_out");
                    reload.degraded("local output rule failed".into());
                }
                force_stats = true;
            }

            let current = health_snapshot(&runtime);
            if current != previous {
                if let Err(e) = engine.apply_config(&cfg, &current) {
                    op.defer_refresh("health_update_failed", "maps");
                    reload.degraded(e);
                    force_stats = true;
                }
            }
            if (health_changed || refreshed) && !reload.needs_repair() {
                route_mgr.commit_offloads(&lock, &cfg, runtime.iter().map(|r| r.state.is_up()));
            }
            if refreshed && cfg.manage_routes && reload.request_error.is_none() {
                let mut next = cfg.clone();
                if let Err(e) = route_mgr.resolve(&mut next, &cfg.wans, op.generation) {
                    op.defer_refresh("slot_identity", "routes");
                    reload.degraded(e);
                } else if next != cfg {
                    op.defer_refresh("path_identity_changed", "routes");
                    reload.request(epoch.elapsed());
                    reload.degraded("path identity changed".into());
                } else if op.pending && !reload.needs_repair() {
                    if let Err(e) = confirm(&lock, &route_mgr, &engine, &cfg, &runtime, &mut op) {
                        reload.degraded(e)
                    } else {
                        reload.active_id = op
                            .active()
                            .map_or_else(String::new, |(id, _, _)| id.to_owned());
                    }
                }
            }
        }
        if force_stats || last_stats_write.elapsed() >= stats_interval {
            if !reload.needs_repair() {
                if let Err(e) = engine.verify_schedule() {
                    reload.degraded(op.readback_failure(e));
                }
            }
            let (g_stats, w_stats) = engine.read_stats(cfg.global.wan_count as usize);
            if let Err(e) = exporter.write_atomic(
                &cli.stats_file,
                (engine.iface(), reload.reason()),
                &cfg,
                &runtime,
                stats_export::Observation {
                    op: &op,
                    routes: &route_mgr,
                    retirement: &reload.retirements,
                    health_seq: reload.health_seq,
                    interval: cli.stats_interval_ms,
                },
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
    match RouteLock::acquire(&cfg, &mut op).and_then(|lock| {
        route_mgr.check_active(&lock, &cfg)?;
        Ok(lock)
    }) {
        Ok(lock) => {
            op.fail("saved_unverified", "stopped");
            route_mgr.cleanup(&lock);
            drop(engine);
        }
        Err(code) => {
            op.fail("failed", code);
            eprintln!("campus-mwan: cleanup skipped: {code}");
            process::exit(1);
        }
    }
    if let Err(e) = stats_export::remove_if_present(&cli.stats_file) {
        eprintln!(
            "campus-mwan: remove {} failed: {e}",
            cli.stats_file.display()
        );
    }
    drop(prober);
}
