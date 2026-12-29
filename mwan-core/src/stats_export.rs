use std::fs;
use std::io::{self, Write as _};
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mwan_common::{GlobalCounters, WanCounters, MWAN_EBPF_ABI_VERSION};

use crate::config::{mode_name, sticky_name, LoadedConfig};
use crate::prober::LinkState;

#[derive(Clone, Debug)]
pub struct WanRuntimeState {
    pub state: LinkState,
    pub rtt_us: u32,
    pub loss_pct: f64,
    pub last_change: Instant,
    pub probe_failed: bool,
}

impl WanRuntimeState {
    pub fn new(state: LinkState) -> Self {
        Self {
            state,
            rtt_us: 0,
            loss_pct: 0.0,
            last_change: Instant::now(),
            probe_failed: false,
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
    rx: Rate,
    tx: Rate,
}

pub struct StatsExporter {
    start: Instant,
    global: GlobalCounters,
    bytes: Rate,
    packets: Rate,
    slots: Vec<SlotStats>,
}

impl StatsExporter {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
            global: GlobalCounters::default(),
            bytes: Rate::default(),
            packets: Rate::default(),
            slots: Vec::new(),
        }
    }

    pub fn write_atomic(
        &mut self,
        path: &Path,
        iface: &str,
        cfg: &LoadedConfig,
        runtime: &[WanRuntimeState],
        gateways: &[Option<Ipv4Addr>],
        (global, wans): (Option<GlobalCounters>, &[Option<WanCounters>]),
    ) -> Result<(), String> {
        let json = self.render(iface, cfg, runtime, gateways, (global, wans));
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create stats directory {} failed: {e}", parent.display()))?;
        }
        let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
        remove_if_present(&tmp)
            .map_err(|e| format!("remove stale stats {} failed: {e}", tmp.display()))?;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("open stats tmp {} failed: {e}", tmp.display()))?;
        let result = f
            .write_all(json.as_bytes())
            .and_then(|_| fs::rename(&tmp, path));
        if let Err(err) = result {
            if let Err(e) = remove_if_present(&tmp) {
                eprintln!("campus-mwan: remove {} failed: {e}", tmp.display());
            }
            return Err(format!("publish stats {} failed: {err}", path.display()));
        }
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
        let mut total_dev_rx_bps: u64 = 0;
        let mut total_dev_tx_bps: u64 = 0;
        let mut dev_stats = Vec::with_capacity(cfg.wans.len());
        for (wc, slot) in cfg.wans.iter().zip(&mut self.slots) {
            if slot.name != wc.name || slot.dev != wc.dev {
                *slot = SlotStats {
                    name: wc.name.clone(),
                    dev: wc.dev.clone(),
                    ..Default::default()
                };
            }
            let rx = read_dev_stat_bytes(&wc.dev, "rx_bytes");
            let tx = read_dev_stat_bytes(&wc.dev, "tx_bytes");
            let rx_bps = slot.rx.sample(rx, elapsed);
            let tx_bps = slot.tx.sample(tx, elapsed);
            total_dev_rx_bps = total_dev_rx_bps.saturating_add(rx_bps);
            total_dev_tx_bps = total_dev_tx_bps.saturating_add(tx_bps);
            dev_stats.push((rx, tx, rx_bps, tx_bps));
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
            let sample = wans.get(i).copied().flatten();
            let bps = slot.bytes.sample(sample.map(|s| s.bytes), elapsed);
            let pps = slot.packets.sample(sample.map(|s| s.pkts), elapsed);
            if let Some(value) = sample {
                slot.totals = value;
            }
            let cnt = slot.totals;
            let (rx, tx, dev_rx_bps, dev_tx_bps) = dev_stats[i];
            let dev_rx_bytes = rx
                .or_else(|| slot.rx.baseline.map(|b| b.0))
                .unwrap_or_default();
            let dev_tx_bytes = tx
                .or_else(|| slot.tx.baseline.map(|b| b.0))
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
    fn missing_sample_preserves_baseline_and_elapsed_time() {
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
            assert_eq!(actual, [0, 0, 1000, 1000, 0][second]);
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
    fn stats_publication_reports_an_unusable_parent() {
        // A regular file cannot be used as a directory. This fails before any write.
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml/stats.json");
        let mut exporter = StatsExporter::new();
        let result = exporter.write_atomic(
            &path,
            "br-lan",
            &LoadedConfig::default(),
            &[],
            &[],
            (Some(GlobalCounters::default()), &[]),
        );
        assert!(result.unwrap_err().contains("create stats directory"));
    }
}
