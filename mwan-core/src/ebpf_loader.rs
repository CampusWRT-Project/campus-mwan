mod hook;
mod policy;
use hook::Hook;
use policy::Bank;
use std::fs;
use std::path::Path;

use crate::config::LoadedConfig;
use crate::receipt::ReadbackError;
use aya::maps::{Array, HashMap as BpfHashMap, PerCpuArray};
use aya::programs::SchedClassifier;
use aya::{Ebpf, EbpfLoader};
use mwan_common::{GlobalCounters, WanCounters, WanSchedule, MAX_WANS, MWAN_EBPF_ABI_VERSION};

const _: () = assert!(MWAN_EBPF_ABI_VERSION == 3);

pub struct MwanEbpfEngine {
    bpf: Ebpf,
    iface: String,
    hook: Option<Hook>,
    active: Bank,
    selector: u64,
    slot_devices: Vec<(String, String)>,
    offsets: [Option<WanCounters>; MAX_WANS],
}

impl MwanEbpfEngine {
    /// Loads `mwan-ebpf` and attaches `mwan_lan_ingress` to `iface` (`br-lan`)
    /// via Aya `SchedClassifier::attach` (TCX link on Linux >= 6.6 with automatic
    /// fallback to `clsact` netlink filter on older kernels). Returning `-1`
    /// (`TCX_NEXT` / `TC_ACT_UNSPEC`) chains cleanly with `ua2f-rs` and `campus-qos`.
    pub fn load_and_attach(
        obj_path: &Path,
        iface: &str,
        cfg: &LoadedConfig,
        health_snapshot: &[(bool, u32)],
    ) -> Result<Self, String> {
        let bytes = fs::read(obj_path)
            .map_err(|e| format!("failed to read eBPF object {}: {e}", obj_path.display()))?;
        if crate::receipt::digest(&bytes)
            != "40adb0e5d70c938a87683b57ec867e3e55ef5dd0e2aa48bb9d88968dbbc1b52f"
        {
            return Err("untrusted classifier identity".into());
        }
        if cfg!(target_endian = "big") {
            return Err("classifier requires little-endian execution".into());
        }
        let mut loader = EbpfLoader::new();
        loader.btf(None);
        let mut bpf = loader
            .load(&bytes)
            .map_err(|e| format!("failed to load mwan-ebpf ELF: {e}"))?;
        drop(loader);
        drop(bytes);

        {
            let prog: &mut SchedClassifier = bpf
                .program_mut("mwan_lan_ingress")
                .ok_or_else(|| "program mwan_lan_ingress not found".to_string())?
                .try_into()
                .map_err(|e| format!("cast mwan_lan_ingress failed: {e}"))?;
            prog.load()
                .map_err(|e| format!("verifier rejected mwan_lan_ingress: {e}"))?;
        }
        let mut engine = Self {
            bpf,
            iface: iface.into(),
            hook: None,
            active: Bank::default(),
            selector: 0,
            slot_devices: Vec::new(),
            offsets: [Some(WanCounters::default()); MAX_WANS],
        };
        engine.apply_config(cfg, health_snapshot)?;
        engine.repair_hook()?;
        Ok(engine)
    }

    pub fn suspend(&mut self) {
        self.hook = None;
    }
    pub fn repair_hook(&mut self) -> Result<(), String> {
        if self.link().is_ok() {
            return Ok(());
        }
        self.hook = None;
        let prog: &mut SchedClassifier = self
            .bpf
            .program_mut("mwan_lan_ingress")
            .ok_or("missing program")?
            .try_into()
            .map_err(|_| "not a classifier")?;
        self.hook = Some(Hook::attach(prog, &self.iface)?);
        self.link().map(|_| ())
    }
    pub fn link(&self) -> Result<serde_json::Value, String> {
        self.hook
            .as_ref()
            .ok_or("missing hook")?
            .verify(&self.iface)
    }

    /// Serialized by the control loop. Health and configuration take the same
    /// path. No live cache or selector changes until the entire bank verifies.
    pub fn apply_config(
        &mut self,
        cfg: &LoadedConfig,
        health_snapshot: &[(bool, u32)],
    ) -> Result<(), String> {
        let mut devices = vec![(String::new(), String::new()); cfg.global.wan_count as usize];
        for w in &cfg.wans {
            devices[w.slot as usize] = (w.line_id.clone(), w.dev.clone());
        }
        let mut previous = *self.active.schedule();
        let mut offsets = self.offsets;
        if self.selector != 0 && devices != self.slot_devices {
            // A numeric slot can now mean a different device. Capture the old
            // total before publishing the replacement, or warm up on its first read.
            let totals = self.wan_totals(devices.len());
            for (i, device) in devices.iter().enumerate() {
                if self.slot_devices.get(i) != Some(device) {
                    offsets[i] = totals[i];
                }
            }
            for entry in &mut previous.weighted_ring {
                *entry = self
                    .slot_devices
                    .get(usize::from(*entry))
                    .and_then(|old| devices.iter().position(|new| new == old))
                    .map_or(u8::MAX, |i| i as u8);
            }
        }

        let next = policy::next_selector(self.selector)?;
        let bank = next as u32;
        let pending = self
            .active
            .prepare(cfg, health_snapshot, previous, (next >> 32) as u32)?;
        if self.selector != 0 {
            self.check_selector()?;
        }
        let readers =
            Array::<_, u64>::try_from(self.bpf.map("BANK_READERS").ok_or("missing readers")?)
                .map_err(policy::error)?;
        if readers.get(&bank, 0).map_err(policy::error)? != 0 {
            return Err("retired bank still has readers".into());
        }
        pending.stage(&mut self.bpf, bank)?;
        pending.verify_schedule(&self.bpf, bank)?;
        pending.verify_maps(&self.bpf, bank)?;
        let mut selector = BpfHashMap::<_, u32, u64>::try_from(
            self.bpf
                .map_mut("POLICY_SELECTOR")
                .ok_or("missing selector")?,
        )
        .map_err(policy::error)?;
        selector.insert(0, next, 0).map_err(policy::error)?;
        // Successful replacement consumes the generation even if confirmation
        // fails. Never retry a publication under a previously visible number.
        self.selector = next;
        self.active = pending;
        self.offsets = offsets;
        self.slot_devices = devices;
        self.check_selector()
    }

    fn check_selector(&self) -> Result<(), String> {
        let selector = BpfHashMap::<_, u32, u64>::try_from(
            self.bpf.map("POLICY_SELECTOR").ok_or("missing selector")?,
        )
        .map_err(policy::error)?;
        if selector.get(&0, 0).map_err(policy::error)? != self.selector {
            return Err("policy selector mismatch".into());
        }
        Ok(())
    }

    pub fn generation(&self) -> u32 {
        (self.selector >> 32) as u32
    }
    pub fn schedule(&self) -> &WanSchedule {
        self.active.schedule()
    }
    pub fn verify_schedule(&self) -> Result<(), ReadbackError> {
        self.check_selector()
            .map_err(|e| ReadbackError("maps", e))?;
        self.active
            .verify_schedule(&self.bpf, self.selector as u32)
            .map_err(|e| ReadbackError("schedule", e))
    }
    pub fn verify(&self) -> Result<serde_json::Value, ReadbackError> {
        self.verify_schedule()?;
        self.active
            .verify_maps(&self.bpf, self.selector as u32)
            .and_then(|()| self.check_selector())
            .map_err(|e| ReadbackError("maps", e))?;
        self.link().map_err(|e| ReadbackError("links", e))
    }
    fn global_totals(&self) -> Option<GlobalCounters> {
        let arr = PerCpuArray::<_, GlobalCounters>::try_from(self.bpf.map("GLOBAL_STATS")?).ok()?;
        let per_cpu = arr.get(&0, 0).ok()?;
        let mut g_agg = GlobalCounters::default();
        for s in per_cpu.iter() {
            g_agg.total_pkts = g_agg.total_pkts.saturating_add(s.total_pkts);
            g_agg.total_bytes = g_agg.total_bytes.saturating_add(s.total_bytes);
            g_agg.bypassed_local = g_agg.bypassed_local.saturating_add(s.bypassed_local);
            g_agg.client_hits = g_agg.client_hits.saturating_add(s.client_hits);
            g_agg.lpm_hits = g_agg.lpm_hits.saturating_add(s.lpm_hits);
            g_agg.sticky_hits = g_agg.sticky_hits.saturating_add(s.sticky_hits);
            g_agg.sticky_misses = g_agg.sticky_misses.saturating_add(s.sticky_misses);
            g_agg.failover_reroutes = g_agg.failover_reroutes.saturating_add(s.failover_reroutes);
            g_agg.selector_mismatches = g_agg
                .selector_mismatches
                .saturating_add(s.selector_mismatches);
            g_agg.sticky_write_errors = g_agg
                .sticky_write_errors
                .saturating_add(s.sticky_write_errors);
            g_agg.no_wan_up = g_agg.no_wan_up.saturating_add(s.no_wan_up);
        }
        Some(g_agg)
    }

    fn wan_totals(&self, count: usize) -> Vec<Option<WanCounters>> {
        let arr = self
            .bpf
            .map("WAN_STATS")
            .and_then(|map| PerCpuArray::<_, WanCounters>::try_from(map).ok());
        (0..count.min(MAX_WANS))
            .map(|idx| {
                let per_cpu = arr.as_ref()?.get(&(idx as u32), 0).ok()?;
                let mut dst = WanCounters::default();
                for s in per_cpu.iter() {
                    dst.pkts = dst.pkts.saturating_add(s.pkts);
                    dst.bytes = dst.bytes.saturating_add(s.bytes);
                    dst.sticky_hits = dst.sticky_hits.saturating_add(s.sticky_hits);
                    dst.failover_reroutes =
                        dst.failover_reroutes.saturating_add(s.failover_reroutes);
                }
                Some(dst)
            })
            .collect()
    }

    pub fn read_stats(
        &mut self,
        count: usize,
    ) -> (Option<GlobalCounters>, Vec<Option<WanCounters>>) {
        let mut totals = self.wan_totals(count);
        for (total, offset) in totals.iter_mut().zip(&mut self.offsets) {
            *total = total.map(|value| relative_totals(value, offset));
        }
        (self.global_totals(), totals)
    }

    pub fn iface(&self) -> &str {
        &self.iface
    }
}

fn relative_totals(raw: WanCounters, offset: &mut Option<WanCounters>) -> WanCounters {
    let base = offset.get_or_insert(raw);
    if raw.bytes < base.bytes || raw.pkts < base.pkts {
        *base = WanCounters::default();
    }
    WanCounters {
        bytes: raw.bytes.saturating_sub(base.bytes),
        pkts: raw.pkts.saturating_sub(base.pkts),
        sticky_hits: raw.sticky_hits.saturating_sub(base.sticky_hits),
        failover_reroutes: raw.failover_reroutes.saturating_sub(base.failover_reroutes),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacement_slot_excludes_old_bytes_even_after_missing_boundary_read() {
        let old = WanCounters {
            bytes: 1_000_000,
            pkts: 500,
            ..Default::default()
        };
        let new = WanCounters {
            bytes: 1_002_000,
            pkts: 501,
            ..Default::default()
        };
        let mut base = Some(old);
        let counters = relative_totals(new, &mut base);
        assert_eq!((counters.bytes, counters.pkts), (2000, 1));
        let mut missing = None;
        assert_eq!(relative_totals(old, &mut missing).bytes, 0);
        assert_eq!(relative_totals(new, &mut missing).bytes, 2000);
        println!("W3 replacement bytes: {} -> {}", new.bytes, counters.bytes);
    }
}
