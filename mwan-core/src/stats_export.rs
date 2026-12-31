use crate::receipt::{self, Operations};
use crate::route_sync::{Retirements, RouteManager};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::net::Ipv4Addr;

use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mwan_common::{GlobalCounters, WanCounters, MWAN_EBPF_ABI_VERSION};

use crate::config::{mode_name, sticky_name, LoadedConfig};
use crate::prober::LinkState;

#[derive(Clone, Debug)]
pub struct WanRuntimeState {
    pub state: LinkState,
    pub barrier: Option<Fall>,
    pub positive: Option<crate::prober::Sample>,
    pub rtt_us: u32,
    pub loss_pct: f64,
    pub last_change: Instant,
    pub probe_failed: bool,
    pub link: &'static str,
    pub service: &'static str,
    pub cancelled: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fall {
    line: Box<str>,
    slot: u32,
    epoch: u32,
    index: Option<u32>,
    operation: Box<str>,
}
impl Fall {
    fn capture(w: &crate::config::WanConfig, operation: &str) -> Self {
        Self {
            line: w.line_id.as_str().into(),
            slot: w.slot,
            epoch: w.path_epoch,
            index: w.ifindex,
            operation: operation.into(),
        }
    }
}

impl WanRuntimeState {
    pub fn latch(&mut self, w: &crate::config::WanConfig, op: &str) {
        self.barrier = Some(Fall::capture(w, op));
    }
    pub fn acknowledge(&mut self, w: &crate::config::WanConfig, op: &str) -> bool {
        if self
            .barrier
            .as_ref()
            .is_some_and(|old| *old == Fall::capture(w, op))
        {
            self.barrier = None;
            return true;
        }
        false
    }
    pub fn expire(&mut self, w: &crate::config::WanConfig, now: Instant) {
        if self.expiry(w).is_some_and(|at| now >= at) {
            self.positive = None;
            self.rtt_us = 0;
        }
    }
    pub fn expiry(&self, w: &crate::config::WanConfig) -> Option<Instant> {
        self.positive
            .map(|s| s.collected + crate::prober::freshness(w))
    }
    pub fn new(state: LinkState) -> Self {
        Self {
            state,
            barrier: None,
            positive: None,
            rtt_us: 0,
            loss_pct: 0.0,
            last_change: Instant::now(),
            probe_failed: false,
            link: "unmeasured",
            service: "unmeasured",
            cancelled: 0,
        }
    }
}

#[derive(Default)]
struct Rate {
    baseline: Option<(u64, Duration)>,
}

impl Rate {
    fn sample(&mut self, value: Option<u64>, now: Duration) -> u64 {
        let Some(current) = value else {
            self.baseline = None;
            return 0;
        };
        let (previous, at) = *self.baseline.get_or_insert((current, now));
        let dt = now.saturating_sub(at);
        if dt < Duration::from_millis(50) {
            return 0;
        }
        self.baseline = Some((current, now));
        (current.saturating_sub(previous) as f64 / dt.as_secs_f64()) as u64
    }
}

#[derive(Default)]
struct SlotStats {
    name: String,
    dev: String,
    totals: WanCounters,
    bytes: Rate,
    packets: Rate,
}

#[derive(Default)]
struct DeviceStats {
    rx: Rate,
    tx: Rate,
    rx_bytes: Option<u64>,
    tx_bytes: Option<u64>,
    rx_bps: u64,
    tx_bps: u64,
}

fn sample_devices(
    devices: &mut BTreeMap<String, DeviceStats>,
    cfg: &LoadedConfig,
    elapsed: Duration,
    mut read: impl FnMut(&str, &str) -> Option<u64>,
) -> (u64, u64) {
    let names: BTreeSet<_> = cfg.wans.iter().map(|wan| wan.dev.as_str()).collect();
    devices.retain(|name, _| names.contains(name.as_str()));
    let mut rx = 0u64;
    let mut tx = 0u64;
    for name in names {
        let dev = devices.entry(name.to_owned()).or_default();
        dev.rx_bytes = read(name, "rx_bytes");
        dev.tx_bytes = read(name, "tx_bytes");
        dev.rx_bps = dev.rx.sample(dev.rx_bytes, elapsed);
        dev.tx_bps = dev.tx.sample(dev.tx_bytes, elapsed);
        rx = rx.saturating_add(dev.rx_bps);
        tx = tx.saturating_add(dev.tx_bps);
    }
    (rx, tx)
}

fn effective_paths(
    cfg: &LoadedConfig,
    gateways: &[Option<Ipv4Addr>],
    include: impl Fn(usize) -> bool,
) -> usize {
    let mut paths = BTreeMap::<&str, BTreeSet<Ipv4Addr>>::new();
    for (i, wan) in cfg
        .wans
        .iter()
        .enumerate()
        .filter(|(i, w)| w.enabled && include(*i))
    {
        let known = paths.entry(&wan.dev).or_default();
        if let Some(gw) = gateways.get(i).copied().flatten().or(wan.gateway) {
            known.insert(gw);
        }
    }
    // An unknown gateway does not prove another path on the same device.
    paths.values().map(|known| known.len().max(1)).sum()
}

pub struct Observation<'a> {
    pub op: &'a Operations,
    pub routes: &'a RouteManager,
    pub retirement: &'a Retirements,
    pub health_seq: u32,
    pub interval: u64,
}

pub struct StatsExporter {
    seq: u32,
    errors: u64,
    previous: Option<(u32, u64)>,
    start: Instant,
    global: GlobalCounters,
    bytes: Rate,
    packets: Rate,
    slots: Vec<SlotStats>,
    devices: BTreeMap<String, DeviceStats>,
    degraded_reason: Option<String>,
}

impl StatsExporter {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
            seq: 0,
            errors: 0,
            previous: None,
            global: GlobalCounters::default(),
            bytes: Rate::default(),
            packets: Rate::default(),
            slots: Vec::new(),
            devices: BTreeMap::new(),
            degraded_reason: None,
        }
    }

    pub fn write_atomic(
        &mut self,
        path: &Path,
        (iface, reason): (&str, Option<String>),
        cfg: &LoadedConfig,
        runtime: &[WanRuntimeState],
        obs: Observation<'_>,
        (global, wans): (Option<GlobalCounters>, &[Option<WanCounters>]),
    ) -> Result<(), String> {
        let sample = receipt::now().map_err(|e| e.to_string())?;
        let op = obs.op;
        let seq = self.seq.checked_add(1).ok_or("sequence exhausted")?;
        let gateways: Vec<_> = cfg
            .wans
            .iter()
            .map(|w| obs.routes.resolved_gateway(w).or(w.gateway))
            .collect();
        self.degraded_reason = reason.map(|_| "policy_unverified".into());
        let generation = op.revision().unwrap_or_default();
        if self.previous.is_some_and(|(g, t)| {
            g != generation
                || !(obs.interval / 2..=obs.interval * 2).contains(&sample.saturating_sub(t))
        }) {
            self.devices.clear();
            self.slots.clear();
            self.bytes = Rate::default();
            self.packets = Rate::default();
        }
        self.previous = Some((generation, sample));
        let raw = self.render(iface, cfg, runtime, &gateways, (global, wans));
        let mut value: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        let verified = op.revision().is_some()
            && !op.pending
            && self.degraded_reason.is_none()
            && cfg.manage_routes;
        let mut groups = BTreeMap::new();
        let local = obs.routes.local_verified().filter(|_| verified);
        let mut distinct = BTreeSet::new();
        let mut complete = verified && !cfg.wans.is_empty();
        for (i, w) in cfg.wans.iter().enumerate() {
            let row = &mut value["wans"][i];
            let rt = &runtime[i];
            let route = obs.routes.active(w)
                && w.ifindex.is_some()
                && w.ifindex == crate::route_sync::ifindex(&w.dev);
            let admitted = verified && route && rt.state.is_up();
            let c = w.capacity.as_ref();
            if let Some(c) = c {
                groups.insert(
                    &c.group,
                    json!({"group_id":c.group,"dl_Bps":c.ceiling.0,"ul_Bps":c.ceiling.1}),
                );
            }
            complete &= c.is_some() && route && distinct.insert((w.ifindex, gateways[i]));
            let source = obs.routes.source(w);
            let info = json!({"line_id":w.line_id,"withdrawal":obs.routes.withdrawal(w.slot),"ifindex":w.ifindex,"path_epoch":w.path_epoch,"source":source,"route_ready":route,
                "link":if route{rt.link}else{"no_route"},"service":if route{rt.service}else{"no_route"},"quality":"unscored","cancelled_alternates":rt.cancelled,
                "accept_new":admitted,"retain_existing":admitted,"maturity":if admitted{"mature"}else{"unknown"},
                "group_id":c.map(|c|&c.group),"dl_Bps":c.map(|c|c.down),"ul_Bps":c.map(|c|c.up),
                "counter_id":w.ifindex.map(|i|format!("driver:{i}")),"layer":"driver"});
            merge(row, info)?;
            row["withdrawal_pending"] = json!(rt.barrier.is_some());
            if let Some(s) = rt.positive {
                row["rtt_sample"] = json!({"age_ms":s.collected.elapsed().as_millis() as u64,"worker_generation":s.generation,"target_index":s.target,"raw_us":s.raw_us});
            }
            counters(row, &["pkts", "bytes", "sticky_hits", "failover_reroutes"]);
            for (key, valid) in [("dev_rx_bytes", "rx_valid"), ("dev_tx_bytes", "tx_valid")] {
                row["counters_u64"][key] = json!(row[key]
                    .as_u64()
                    .filter(|_| row[valid] == true)
                    .map(|n| n.to_string()));
            }
        }
        counters(
            &mut value["global"],
            &[
                "total_pkts",
                "total_bytes",
                "bypassed_local",
                "client_hits",
                "lpm_hits",
                "sticky_hits",
                "sticky_misses",
                "failover_reroutes",
                "no_wan_up",
                "selector_mismatches",
                "sticky_write_errors",
            ],
        );
        let published = receipt::now().map_err(|e| e.to_string())?;
        let topology = verified
            && cfg.wans.iter().all(|w| {
                obs.routes.has_route(w)
                    && w.ifindex.is_some()
                    && w.ifindex == crate::route_sync::ifindex(&w.dev)
            });
        let active = op.revision();
        let metadata = json!({"schema_version":2,"producer":"campus-mwan","role":"main","boot_id":op.boot,"instance_id":op.instance,"instance_start_ms":op.start,
            "seq":seq,"monotonic_ms":sample,"published_ms":published,"interval_ms":obs.interval,"valid_for_ms":10000,
            "operation_id":op.active().map(|(id,_,_)|id),"applied_generation":active,"owner_generation":op.active().map(|(_,_,owner)|owner),"topology_generation":active,"degraded":!topology,
            "reason":if topology{"ok"}else{"unverified"},"coverage_state":"partial","counter_source":"mixed",
            "validity":{"links":topology,"topology":topology,"capacity":complete,"counters":false},
            "counters_u64":{"export_errors":self.errors.to_string()},"omitted":0,"health_seq":obs.health_seq,"local_out":local,
            "withdrawal":cfg.wans.iter().map(|w|json!({"slot":w.slot,"state":obs.routes.withdrawal(w.slot)})).collect::<Vec<_>>(),"retirement":obs.retirement.results(),"groups":groups.into_values().collect::<Vec<_>>(),
            "classifier_family":"ipv4","non_initial_fragment_ports":false});
        merge(&mut value, metadata)?;
        if let Err(e) = publish_stats(path, &mut value) {
            self.errors = self.errors.saturating_add(1);
            return Err(format!("publish stats: {e}"));
        }
        self.seq = seq;
        Ok(())
    }

    fn render(
        &mut self,
        iface: &str,
        cfg: &LoadedConfig,
        runtime: &[WanRuntimeState],
        gateways: &[Option<Ipv4Addr>],
        (global, wans): (Option<GlobalCounters>, &[Option<WanCounters>]),
    ) -> String {
        let now = Instant::now();
        let elapsed = now.duration_since(self.start);
        let total_bps = self.bytes.sample(global.map(|g| g.total_bytes), elapsed);
        let total_pps = self.packets.sample(global.map(|g| g.total_pkts), elapsed);
        if let Some(sample) = global {
            self.global = sample;
        }
        let g = self.global;
        self.slots.resize_with(cfg.wans.len(), SlotStats::default);
        let (total_dev_rx_bps, total_dev_tx_bps) =
            sample_devices(&mut self.devices, cfg, elapsed, read_dev_stat_bytes);
        for (wc, slot) in cfg.wans.iter().zip(&mut self.slots) {
            if slot.name != wc.name || slot.dev != wc.dev {
                *slot = SlotStats {
                    name: wc.name.clone(),
                    dev: wc.dev.clone(),
                    ..Default::default()
                };
            }
        }

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let uptime_s = now.duration_since(self.start).as_secs();
        let healthy_wans = cfg
            .wans
            .iter()
            .enumerate()
            .filter(|(i, w)| w.enabled && runtime.get(*i).is_some_and(|r| r.state.is_up()))
            .count();

        let effective_configured_wans = effective_paths(cfg, gateways, |_| true);
        let effective_healthy_wans = effective_paths(cfg, gateways, |i| {
            runtime.get(i).is_some_and(|r| r.state.is_up())
        });
        let mut json = String::with_capacity(2048);
        json.push('{');
        json.push_str(&format!("\"ts\":{ts},"));
        json.push_str(&format!("\"uptime_s\":{uptime_s},"));
        json.push_str(&format!("\"abi_version\":{MWAN_EBPF_ABI_VERSION},"));
        json.push_str(&format!("\"iface\":\"{}\",", escape_json(iface)));
        json.push_str(&format!("\"enabled\":{},", cfg.global.enabled != 0));
        json.push_str(&format!(
            "\"mode\":\"{}\",",
            mode_name(cfg.global.default_mode)
        ));
        json.push_str(&format!(
            "\"sticky_mode\":\"{}\",",
            sticky_name(cfg.global.sticky_mode)
        ));
        json.push_str(&format!(
            "\"sticky_timeout_s\":{},",
            cfg.global.sticky_timeout_s
        ));
        json.push_str(&format!("\"manage_routes\":{},", cfg.manage_routes));
        json.push_str(&format!("\"flush_ct_on_fail\":{},", cfg.flush_ct_on_fail));

        json.push_str(&format!("\"effective_configured_wans\":{effective_configured_wans},\"effective_healthy_wans\":{effective_healthy_wans},"));
        json.push_str(&format!(
            "\"degraded\":{},\"degraded_reason\":\"{}\",",
            self.degraded_reason.is_some(),
            escape_json(self.degraded_reason.as_deref().unwrap_or_default())
        ));
        json.push_str("\"global\":{");
        json.push_str(&format!("\"total_pkts\":{},", g.total_pkts));
        json.push_str(&format!("\"total_bytes\":{},", g.total_bytes));
        json.push_str(&format!("\"total_bps\":{total_bps},"));
        json.push_str(&format!("\"total_pps\":{total_pps},"));
        json.push_str(&format!("\"total_dev_rx_bps\":{total_dev_rx_bps},"));
        json.push_str(&format!("\"total_dev_tx_bps\":{total_dev_tx_bps},"));
        json.push_str(&format!("\"bypassed_local\":{},", g.bypassed_local));
        json.push_str(&format!("\"client_hits\":{},", g.client_hits));
        json.push_str(&format!("\"lpm_hits\":{},", g.lpm_hits));
        json.push_str(&format!("\"sticky_hits\":{},", g.sticky_hits));
        json.push_str(&format!("\"sticky_misses\":{},", g.sticky_misses));
        json.push_str(&format!("\"failover_reroutes\":{},", g.failover_reroutes));
        json.push_str(&format!(
            "\"selector_mismatches\":{},",
            g.selector_mismatches
        ));
        json.push_str(&format!(
            "\"sticky_write_errors\":{},",
            g.sticky_write_errors
        ));
        json.push_str(&format!("\"no_wan_up\":{},", g.no_wan_up));
        json.push_str(&format!("\"stats_valid\":{},", global.is_some()));
        json.push_str(&format!("\"healthy_wans\":{healthy_wans},"));
        json.push_str(&format!("\"configured_wans\":{}", cfg.wans.len()));
        json.push_str("},");

        json.push_str(&format!(
            "\"rules\":{{\"client_count\":{},\"lpm_count\":{}}},",
            cfg.client_rules.len(),
            cfg.lpm_rules.len()
        ));

        json.push_str("\"wans\":[");
        for (i, wc) in cfg.wans.iter().enumerate() {
            if i > 0 {
                json.push(',');
            }
            let rt = runtime.get(i);
            let slot = &mut self.slots[i];
            let sample = wans.get(wc.slot as usize).copied().flatten();
            let bps = slot.bytes.sample(sample.map(|s| s.bytes), elapsed);
            let pps = slot.packets.sample(sample.map(|s| s.pkts), elapsed);
            if let Some(value) = sample {
                slot.totals = value;
            }
            let cnt = slot.totals;
            let dev = &self.devices[&wc.dev];
            let (rx, tx) = (dev.rx_bytes, dev.tx_bytes);
            let (dev_rx_bps, dev_tx_bps) = (dev.rx_bps, dev.tx_bps);
            let dev_rx_bytes = rx
                .or_else(|| dev.rx.baseline.map(|b| b.0))
                .unwrap_or_default();
            let dev_tx_bytes = tx
                .or_else(|| dev.tx.baseline.map(|b| b.0))
                .unwrap_or_default();
            let gw_str = gateways
                .get(i)
                .and_then(|g| *g)
                .or(wc.gateway)
                .map(|ip| ip.to_string())
                .unwrap_or_default();
            let up = rt.is_some_and(|r| r.state.is_up());
            let rtt_ms = rt.map(|r| r.rtt_us as f64 / 1000.0).unwrap_or(0.0);
            let loss_pct = rt.map(|r| r.loss_pct).unwrap_or(0.0);
            let ago_s = rt
                .map(|r| now.duration_since(r.last_change).as_secs())
                .unwrap_or(0);

            json.push('{');
            json.push_str(&format!("\"slot\":{},", wc.slot));
            json.push_str(&format!("\"name\":\"{}\",", escape_json(&wc.name)));
            json.push_str(&format!("\"dev\":\"{}\",", escape_json(&wc.dev)));
            json.push_str(&format!("\"enabled\":{},", wc.enabled));
            json.push_str(&format!("\"up\":{up},"));
            json.push_str(&format!("\"weight\":{},", wc.weight));
            json.push_str(&format!("\"metric\":{},", wc.metric));
            json.push_str(&format!("\"table_id\":{},", wc.table_id));
            json.push_str(&format!("\"fwmark\":\"{:#x}\",", wc.fwmark));
            json.push_str(&format!("\"gateway\":\"{}\",", escape_json(&gw_str)));
            json.push_str(&format!("\"probe_mode\":\"{}\",", wc.probe_mode.as_str()));
            json.push_str(&format!("\"rtt_ms\":{rtt_ms:.2},"));
            json.push_str(&format!("\"loss_pct\":{loss_pct:.1},"));
            json.push_str(&format!("\"pkts\":{},", cnt.pkts));
            json.push_str(&format!("\"bytes\":{},", cnt.bytes));
            json.push_str(&format!("\"bps\":{bps},"));
            json.push_str(&format!("\"pps\":{pps},"));
            json.push_str(&format!("\"dev_rx_bytes\":{dev_rx_bytes},"));
            json.push_str(&format!("\"dev_tx_bytes\":{dev_tx_bytes},"));
            json.push_str(&format!("\"dev_rx_bps\":{dev_rx_bps},"));
            json.push_str(&format!("\"dev_tx_bps\":{dev_tx_bps},"));
            json.push_str(&format!("\"sticky_hits\":{},", cnt.sticky_hits));
            json.push_str(&format!("\"failover_reroutes\":{},", cnt.failover_reroutes));
            json.push_str(&format!(
                "\"stats_valid\":{},\"rx_valid\":{},\"tx_valid\":{},",
                sample.is_some(),
                rx.is_some(),
                tx.is_some()
            ));
            if rt.is_some_and(|r| r.probe_failed) {
                json.push_str("\"reason\":\"probe_spawn_failed\",");
            }
            json.push_str(&format!("\"last_change_ago_s\":{ago_s}"));
            json.push('}');
        }
        json.push_str("]}\n");

        json
    }
}

fn publish_stats(path: &Path, value: &mut Value) -> io::Result<()> {
    const LIMIT: usize = 65536;
    let detail = serde_json::to_vec(value)?;
    // Keep identity, path, local-out and consumer validity fields. Statistics
    // can omit duplicate numeric counters and presentation-only detail.
    let mut omitted = 0;
    if let Some(rows) = value["wans"].as_array_mut() {
        for row in rows.iter_mut().filter_map(Value::as_object_mut) {
            for key in [
                "last_change_ago_s",
                "pkts",
                "bytes",
                "bps",
                "pps",
                "dev_rx_bytes",
                "dev_tx_bytes",
                "dev_rx_bps",
                "dev_tx_bps",
                "sticky_hits",
                "failover_reroutes",
                "cancelled_alternates",
                "quality",
            ] {
                omitted += usize::from(row.remove(key).is_some());
            }
        }
    }
    if let Some(records) = value["retirement"].as_array_mut() {
        for record in records.iter_mut().filter_map(Value::as_object_mut) {
            record.retain(|k, _| {
                matches!(
                    k.as_str(),
                    "slot" | "path_epoch" | "reason" | "scope" | "ct" | "confirmed"
                )
            });
        }
    }
    value["omitted"] = json!(omitted);
    let required = serde_json::to_vec(value)?;
    if detail.len() <= LIMIT && receipt::detail_space(path, required.len(), detail.len()) {
        match receipt::publish_bytes(path, &detail, LIMIT) {
            // A concurrent writer can consume the sampled space. Retry only
            // the compact form of this same observation, with unchanged timestamps.
            Err(e) if e.raw_os_error() == Some(libc::ENOSPC) => {}
            result => return result,
        }
    }
    receipt::publish_bytes(path, &required, LIMIT)
}

fn merge(row: &mut Value, extra: Value) -> Result<(), String> {
    let Value::Object(fields) = extra else {
        return Err("invalid section".into());
    };
    row.as_object_mut().ok_or("invalid row")?.extend(fields);
    Ok(())
}

fn counters(section: &mut Value, keys: &[&str]) {
    for &key in keys {
        section["counters_u64"][key] = json!(section[key]
            .as_u64()
            .filter(|_| section["stats_valid"] == true)
            .map(|n| n.to_string()));
    }
}

pub fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn read_dev_stat_bytes(dev: &str, stat_name: &str) -> Option<u64> {
    if dev.is_empty() || dev.contains('/') || dev.contains("..") {
        return None;
    }
    let path = format!("/sys/class/net/{dev}/statistics/{stat_name}");
    fs::read_to_string(&path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_sample_restarts_baseline() {
        let mut rate = Rate::default();
        let mut old = 0u64;
        let mut peak = 0;
        for (second, sample) in [
            Some(1_000_000u64),
            None,
            Some(1_002_000),
            Some(1_003_000),
            Some(100),
        ]
        .into_iter()
        .enumerate()
        {
            let bytes = sample.unwrap_or_default();
            if second > 0 {
                peak = peak.max(bytes.saturating_sub(old));
            }
            old = bytes;
            let actual = rate.sample(sample, Duration::from_secs(second as u64));
            assert_eq!(actual, [0, 0, 0, 1000, 0][second]);
        }
        assert_eq!(peak, 1_002_000);
        println!("W3 gap peak: {peak} -> 1000 B/s");
    }

    #[test]
    fn compact_snapshot_keeps_last_good_counters_and_marks_partial_reads() {
        let mut cfg=crate::config::parse_config_str("enabled=1\nmode=weighted\nsticky_timeout_s=0\nwan a mwtest0 1 10 1000 none - 2000 1000 3 2 -\nwan b mwtest1 1 20 1001 tcp 192.0.2.1 2000 1000 3 2 -").unwrap();
        let mut runtime = [
            WanRuntimeState::new(LinkState::Up),
            WanRuntimeState::new(LinkState::Down),
        ];
        runtime[1].probe_failed = true;
        let mut exporter = StatsExporter::new();
        let global = GlobalCounters {
            total_bytes: 3000,
            ..Default::default()
        };
        let wan = |bytes| {
            Some(WanCounters {
                bytes,
                ..Default::default()
            })
        };
        exporter.render(
            "br-lan",
            &cfg,
            &runtime,
            &[],
            (Some(global), &[wan(1000), wan(2000)]),
        );
        let json = exporter.render("br-lan", &cfg, &runtime, &[], (None, &[None, wan(2400)]));
        let (header, rows) = json.split_once("\"wans\":[").unwrap();
        assert!(header.contains("\"enabled\":true,\"mode\":\"weighted\""));
        assert!(header.contains("\"sticky_timeout_s\":0,"));
        assert!(header.contains("\"total_bytes\":3000,\"total_bps\":0"));
        assert!(header.contains("\"stats_valid\":false,\"healthy_wans\":1,\"configured_wans\":2"));
        assert!(rows.contains("\"name\":\"a\",\"dev\":\"mwtest0\",\"enabled\":true,\"up\":true"));
        assert!(rows.contains("\"bytes\":1000,\"bps\":0"));
        assert!(rows.contains("\"bytes\":2400,"));
        assert!(rows.contains("\"reason\":\"probe_spawn_failed\""));
        cfg.wans[0].name = "replacement".into();
        let replaced = exporter.render("br-lan", &cfg, &runtime, &[], (None, &[None, wan(2500)]));
        assert!(!replaced.contains("\"bytes\":1000,"));
    }

    #[test]
    fn capacity_counts_paths_but_traffic_counts_devices_once() {
        let mut cfg = crate::config::parse_config_str("wan a mdw1 1 10 1000 none - 1000 500 3 2 -\nwan b mdw1 1 20 1001 none - 1000 500 3 2 -").unwrap();
        let runtime = vec![WanRuntimeState::new(LinkState::Up); 2];
        let mut exporter = StatsExporter::new();
        let gw = Some(Ipv4Addr::new(10, 0, 0, 1));
        let other = Some(Ipv4Addr::new(10, 0, 0, 2));
        let mut reads = 0;
        for second in 0..2 {
            let rates = sample_devices(
                &mut exporter.devices,
                &cfg,
                Duration::from_secs(second),
                |dev, stat| {
                    assert_eq!(dev, "mdw1");
                    reads += 1;
                    Some(second * if stat == "rx_bytes" { 123 } else { 456 })
                },
            );
            assert_eq!(rates, (123 * second, 456 * second));
        }
        assert_eq!(reads, 4);
        for gateways in [[gw, gw], [None, None], [None, gw]] {
            let json = exporter.render("br-lan", &cfg, &runtime, &gateways, (None, &[]));
            assert!(json.contains("\"healthy_wans\":2,\"configured_wans\":2"));
            assert!(json.contains("\"effective_configured_wans\":1,\"effective_healthy_wans\":1"));
            if gateways == [gw, gw] {
                assert_eq!(json.matches("\"gateway\":\"10.0.0.1\"").count(), 2);
            }
        }
        assert_eq!(effective_paths(&cfg, &[gw, other], |_| true), 2);
        for (a, b) in [("mdw1", "mdw2"), ("pppoe-w1", "pppoe-w2")] {
            cfg.wans[0].dev = a.into();
            cfg.wans[1].dev = b.into();
            let json = exporter.render("br-lan", &cfg, &runtime, &[], (None, &[]));
            assert!(json.contains("\"effective_configured_wans\":2,\"effective_healthy_wans\":2"));
            assert_eq!(effective_paths(&cfg, &[], |i| i == 1), 1);
        }
    }

    #[test]
    fn alias_snapshot_retains_every_legacy_field() {
        let cfg = crate::config::parse_config_str("manage_routes=0\nwan first mw-fixture 1 10 1000 none - 1000 500 3 2 192.0.2.1\nwan alias mw-fixture 1 20 1001 none - 1000 500 3 2 192.0.2.1").unwrap();
        let runtime = vec![WanRuntimeState::new(LinkState::Up); 2];
        let mut exporter = StatsExporter::new();
        let json = exporter.render(
            "lan",
            &cfg,
            &runtime,
            &[],
            (
                Some(GlobalCounters::default()),
                &[Some(WanCounters::default()); 2],
            ),
        );
        // Captured from the old and new daemons with only wall time normalized.
        let normalized = format!("{{\"ts\":0,{}", json.split_once(',').unwrap().1);
        assert_eq!(
            normalized,
            include_str!("../tests/fixtures/alias-capacity.json")
        );
        let legacy = normalized.replace("\"abi_version\":3","\"abi_version\":2").replace("\"selector_mismatches\":0,\"sticky_write_errors\":0,","").replace("\"effective_configured_wans\":1,\"effective_healthy_wans\":1,\"degraded\":false,\"degraded_reason\":\"\",","");
        assert_eq!(legacy, include_str!("../tests/fixtures/alias-legacy.json"));
    }

    #[test]
    fn stats_publication_reports_an_unusable_parent() {
        // A regular file cannot be used as a directory. This fails before any write.
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml/stats.json");
        assert!(publish_stats(&path, &mut json!({})).is_err());
    }
    #[test]
    fn decimal_u64_preserves_boundaries_and_null() {
        let mut section = json!({"stats_valid":true,"bytes":u64::MAX});
        counters(&mut section, &["bytes"]);
        assert_eq!(section["counters_u64"]["bytes"], "18446744073709551615");
        section["stats_valid"] = json!(false);
        counters(&mut section, &["bytes"]);
        assert!(section["counters_u64"]["bytes"].is_null());
    }
}
