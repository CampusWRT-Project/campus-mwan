use std::collections::HashSet;
use std::fs;
use std::path::Path;

use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use aya::maps::{Array, HashMap as BpfHashMap, PerCpuArray};
use aya::programs::{tc, SchedClassifier, TcAttachType};
use aya::{Ebpf, EbpfLoader};
use mwan_common::{
    ipv4_to_lpm_key, update_wan_schedule, GlobalConfig, GlobalCounters, PolicyRule, StickyEntry,
    WanCounters, WanSchedule, WanState, CFG_FLAG_HAS_CLIENT_RULES, CFG_FLAG_HAS_LPM_RULES,
    MAX_WANS,
};

use crate::config::LoadedConfig;
use crate::prober::LinkState;

pub struct MwanEbpfEngine {
    bpf: Ebpf,
    iface: String,
    ifindex: u32,
    last_mode: Option<u32>,
    slot_devices: Vec<(String, String)>,
    last_sticky_mode: Option<u32>,
    wan_cache: [WanState; MAX_WANS],
    wan_count: u32,
    schedule: WanSchedule,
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
            != "d2c8a60b409010e0908b8d5ec294cf5fc1460a60eb5c3ee89b3b872e75f788eb"
        {
            return Err("untrusted classifier identity".into());
        }
        let ifindex = crate::route_sync::ifindex(iface).ok_or("missing ingress device")?;
        let mut loader = EbpfLoader::new();
        loader.btf(None);
        let mut bpf = loader
            .load(&bytes)
            .map_err(|e| format!("failed to load mwan-ebpf ELF: {e}"))?;
        drop(loader);
        drop(bytes);

        if let Err(e) = tc::qdisc_add_clsact(iface) {
            if e.kind() != std::io::ErrorKind::AlreadyExists {
                eprintln!("campus-mwan: clsact setup on {iface} failed: {e}, trying attach");
            }
        }

        {
            let prog: &mut SchedClassifier = bpf
                .program_mut("mwan_lan_ingress")
                .ok_or_else(|| "program mwan_lan_ingress not found".to_string())?
                .try_into()
                .map_err(|e| format!("cast mwan_lan_ingress failed: {e}"))?;
            prog.load()
                .map_err(|e| format!("verifier rejected mwan_lan_ingress: {e}"))?;
            prog.attach(iface, TcAttachType::Ingress)
                .map_err(|e| format!("attach clsact ingress on {iface} failed: {e}"))?;
        }

        let mut engine = Self {
            bpf,
            iface: iface.to_string(),
            ifindex,
            last_mode: None,
            slot_devices: Vec::new(),
            last_sticky_mode: None,
            wan_cache: [WanState::default(); MAX_WANS],
            wan_count: 0,
            schedule: WanSchedule::default(),
            offsets: [Some(WanCounters::default()); MAX_WANS],
        };
        engine.apply_config(cfg, health_snapshot)?;
        Ok(engine)
    }

    /// Hot-updates GLOBAL_CFG, WAN_TABLE, CLIENT_POLICY, and POLICY_LPM in place. The caller restores the previous policy on failure.
    pub fn apply_config(
        &mut self,
        cfg: &LoadedConfig,
        health_snapshot: &[(bool, u32)],
    ) -> Result<(), String> {
        let mode_changed = self.last_mode.is_some_and(|m| m != cfg.global.default_mode)
            || self
                .last_sticky_mode
                .is_some_and(|m| m != cfg.global.sticky_mode);

        let devices: Vec<_> = cfg
            .wans
            .iter()
            .map(|w| (w.name.clone(), w.dev.clone()))
            .collect();
        let slots_changed = self.last_mode.is_some() && self.slot_devices != devices;

        let mut previous = self.schedule;
        let mut offsets = self.offsets;
        if slots_changed {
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

        // 1. Update WAN_TABLE first so GLOBAL_CFG.wan_count always points to initialized slots
        {
            let mut wmap: Array<_, WanState> = self
                .bpf
                .map_mut("WAN_TABLE")
                .ok_or_else(|| "WAN_TABLE map missing".to_string())?
                .try_into()
                .map_err(|e| format!("WAN_TABLE cast failed: {e}"))?;

            for (slot, cached) in self.wan_cache.iter_mut().enumerate() {
                let state = if let Some(w) = cfg.wans.get(slot) {
                    let (up, rtt_us) = health_snapshot.get(slot).copied().unwrap_or((true, 0));
                    WanState {
                        enabled: u32::from(w.enabled),
                        up: u32::from(up),
                        weight: w.weight,
                        metric: w.metric,
                        rtt_us,
                        fwmark: w.fwmark,
                        table_id: w.table_id,
                        pad: 0,
                    }
                } else {
                    WanState::default()
                };
                wmap.set(slot as u32, state, 0)
                    .map_err(|e| format!("WAN_TABLE[{slot}] set failed: {e}"))?;
                let actual = wmap
                    .get(&(slot as u32), 0)
                    .map_err(|e| format!("WAN_TABLE[{slot}] readback failed: {e}"))?;
                if !same_state(&actual, &state) {
                    return Err(format!("WAN_TABLE[{slot}] readback mismatch"));
                }
                *cached = state;
            }
            self.wan_count = cfg.global.wan_count;
        }
        let schedule = update_wan_schedule(&self.wan_cache, self.wan_count, &previous);
        self.push_schedule(schedule)?;

        // 2. Sync CLIENT_POLICY
        {
            let mut cmap: BpfHashMap<_, u32, PolicyRule> = self
                .bpf
                .map_mut("CLIENT_POLICY")
                .ok_or_else(|| "CLIENT_POLICY map missing".to_string())?
                .try_into()
                .map_err(|e| format!("CLIENT_POLICY cast failed: {e}"))?;

            let new_keys: HashSet<u32> = cfg.client_rules.iter().map(|r| r.ip_host).collect();
            // Read actual keys so rollback also removes inserts from a partially applied reload.
            let existing = cmap
                .keys()
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("CLIENT_POLICY keys failed: {e}"))?;
            for key in existing {
                if !new_keys.contains(&key) {
                    cmap.remove(&key)
                        .map_err(|e| format!("CLIENT_POLICY remove failed: {e}"))?;
                }
            }
            for entry in &cfg.client_rules {
                cmap.insert(entry.ip_host, entry.rule, 0)
                    .map_err(|e| format!("CLIENT_POLICY insert failed: {e}"))?;
                if cmap.get(&entry.ip_host, 0).ok() != Some(entry.rule) {
                    return Err("CLIENT_POLICY readback mismatch".into());
                }
            }
        }

        // 3. Sync POLICY_LPM
        {
            let mut lmap: LpmTrie<_, u32, PolicyRule> = self
                .bpf
                .map_mut("POLICY_LPM")
                .ok_or_else(|| "POLICY_LPM map missing".to_string())?
                .try_into()
                .map_err(|e| format!("POLICY_LPM cast failed: {e}"))?;

            let mut new_keys: HashSet<(u32, u32)> = HashSet::new();
            for entry in &cfg.lpm_rules {
                new_keys.insert((entry.prefix_len, ipv4_to_lpm_key(entry.net_host)));
            }
            let existing = lmap
                .keys()
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("POLICY_LPM keys failed: {e}"))?;
            for key in existing {
                if !new_keys.contains(&(key.prefix_len(), key.data())) {
                    lmap.remove(&key)
                        .map_err(|e| format!("POLICY_LPM remove failed: {e}"))?;
                }
            }
            for entry in &cfg.lpm_rules {
                let key = LpmKey::new(entry.prefix_len, ipv4_to_lpm_key(entry.net_host));
                lmap.insert(&key, entry.rule, 0)
                    .map_err(|e| format!("POLICY_LPM insert {} failed: {e}", entry.cidr_str))?;
                if lmap.get(&key, 0).ok() != Some(entry.rule) {
                    return Err("POLICY_LPM readback mismatch".into());
                }
            }
        }

        // 4. Update GLOBAL_CFG (stamp rule-presence bits so eBPF skips empty maps on hot path)
        {
            let mut gmap: Array<_, GlobalConfig> = self
                .bpf
                .map_mut("GLOBAL_CFG")
                .ok_or_else(|| "GLOBAL_CFG map missing".to_string())?
                .try_into()
                .map_err(|e| format!("GLOBAL_CFG cast failed: {e}"))?;
            let mut gcfg = cfg.global;
            gcfg.flags &= !(CFG_FLAG_HAS_CLIENT_RULES | CFG_FLAG_HAS_LPM_RULES);
            if !cfg.client_rules.is_empty() {
                gcfg.flags |= CFG_FLAG_HAS_CLIENT_RULES;
            }
            if !cfg.lpm_rules.is_empty() {
                gcfg.flags |= CFG_FLAG_HAS_LPM_RULES;
            }
            gmap.set(0, gcfg, 0)
                .map_err(|e| format!("GLOBAL_CFG set failed: {e}"))?;
            if gmap.get(&0, 0).ok() != Some(gcfg) {
                return Err("GLOBAL_CFG readback mismatch".into());
            }
        }

        if mode_changed || slots_changed {
            self.flush_sticky();
        }
        self.schedule = schedule;
        self.offsets = offsets;
        self.slot_devices = devices;
        self.last_mode = Some(cfg.global.default_mode);
        self.last_sticky_mode = Some(cfg.global.sticky_mode);
        Ok(())
    }

    /// Recomputes and writes O(1) `WAN_SCHED` lookup table into kernel BPF map.
    fn push_schedule(&mut self, sched: WanSchedule) -> Result<(), String> {
        let mut smap: Array<_, WanSchedule> = self
            .bpf
            .map_mut("WAN_SCHED")
            .ok_or_else(|| "WAN_SCHED map missing".to_string())?
            .try_into()
            .map_err(|e| format!("WAN_SCHED cast failed: {e}"))?;
        smap.set(0, sched, 0)
            .map_err(|e| format!("WAN_SCHED set failed: {e}"))?;
        if smap.get(&0, 0).ok() != Some(sched) {
            return Err("WAN_SCHED readback mismatch".into());
        }
        Ok(())
    }

    pub fn schedule(&self) -> &WanSchedule {
        &self.schedule
    }

    pub fn verify(&self, cfg: &LoadedConfig) -> Result<(), String> {
        self.verify_schedule()?;
        let map = |key: &str| self.bpf.map(key).ok_or("missing map");
        let cast = |e: aya::maps::MapError| e.to_string();
        let wans = Array::<_, WanState>::try_from(map("WAN_TABLE")?).map_err(cast)?;
        for (index, expected) in self.wan_cache.iter().enumerate() {
            if !wans
                .get(&(index as u32), 0)
                .is_ok_and(|s| same_state(&s, expected))
            {
                return Err("WAN readback mismatch".into());
            }
        }
        let global = Array::<_, GlobalConfig>::try_from(map("GLOBAL_CFG")?).map_err(cast)?;
        let mut expected = cfg.global;
        if !cfg.client_rules.is_empty() {
            expected.flags |= CFG_FLAG_HAS_CLIENT_RULES
        }
        if !cfg.lpm_rules.is_empty() {
            expected.flags |= CFG_FLAG_HAS_LPM_RULES
        }
        if global.get(&0, 0).ok() != Some(expected) {
            return Err("global readback mismatch".into());
        }
        let clients =
            BpfHashMap::<_, u32, PolicyRule>::try_from(map("CLIENT_POLICY")?).map_err(cast)?;
        let actual = clients
            .keys()
            .take(257)
            .collect::<Result<HashSet<_>, _>>()
            .map_err(cast)?;
        if actual.len() != cfg.client_rules.len()
            || cfg.client_rules.iter().any(|r| {
                !actual.contains(&r.ip_host) || clients.get(&r.ip_host, 0).ok() != Some(r.rule)
            })
        {
            return Err("client keyset mismatch".into());
        }
        let lpm = LpmTrie::<_, u32, PolicyRule>::try_from(map("POLICY_LPM")?).map_err(cast)?;
        let keys = lpm
            .keys()
            .take(1025)
            .map(|k| k.map(|k| (k.prefix_len(), k.data())))
            .collect::<Result<HashSet<_>, _>>()
            .map_err(cast)?;
        if keys.len() != cfg.lpm_rules.len()
            || cfg.lpm_rules.iter().any(|r| {
                let net = ipv4_to_lpm_key(r.net_host);
                !keys.contains(&(r.prefix_len, net))
                    || lpm.get(&LpmKey::new(r.prefix_len, net), 0).ok() != Some(r.rule)
            })
        {
            return Err("LPM keyset mismatch".into());
        }
        let prog: &SchedClassifier = self
            .bpf
            .program("mwan_lan_ingress")
            .ok_or("missing classifier")?
            .try_into()
            .map_err(|_| "wrong classifier type")?;
        let id = prog.info().map_err(|e| e.to_string())?.id();
        if crate::route_sync::ifindex(&self.iface) != Some(self.ifindex)
            || !(SchedClassifier::query_tcx(&self.iface, TcAttachType::Ingress)
                .is_ok_and(|(_, progs)| progs.iter().any(|p| p.id() == id))
                || crate::route_sync::classic_ingress(&self.iface, id))
        {
            return Err("unverified ingress attachment".into());
        }
        Ok(())
    }

    pub fn verify_schedule(&self) -> Result<(), String> {
        let map: Array<_, WanSchedule> = self
            .bpf
            .map("WAN_SCHED")
            .ok_or_else(|| "WAN_SCHED map missing".to_string())?
            .try_into()
            .map_err(|e| format!("WAN_SCHED cast failed: {e}"))?;
        let actual = map
            .get(&0, 0)
            .map_err(|e| format!("WAN_SCHED readback failed: {e}"))?;
        if actual != self.schedule {
            return Err("WAN_SCHED readback mismatch".into());
        }
        Ok(())
    }

    /// Single-slot health and RTT update into kernel `WAN_TABLE` and `WAN_SCHED`.
    pub fn update_wan_health(
        &mut self,
        slot: u32,
        state: LinkState,
        rtt_us: u32,
    ) -> Result<(), String> {
        if slot >= MAX_WANS as u32 {
            return Err(format!("invalid WAN slot {slot}"));
        }
        let previous = self.wan_cache[slot as usize];
        let mut cur = previous;
        cur.up = u32::from(state.is_up());
        cur.rtt_us = rtt_us;
        self.set_wan(slot, cur)?;
        self.wan_cache[slot as usize] = cur;
        let schedule = update_wan_schedule(&self.wan_cache, self.wan_count, &self.schedule);
        if schedule != self.schedule {
            if let Err(e) = self.push_schedule(schedule) {
                self.wan_cache[slot as usize] = previous;
                let restored = self.set_wan(slot, previous);
                let scheduled = self.push_schedule(self.schedule);
                if let Err(rollback) = restored.and(scheduled) {
                    return Err(format!("{e}, health rollback failed: {rollback}"));
                }
                return Err(e);
            }
            self.schedule = schedule;
        }
        Ok(())
    }

    fn set_wan(&mut self, slot: u32, value: WanState) -> Result<(), String> {
        let mut wmap: Array<_, WanState> = self
            .bpf
            .map_mut("WAN_TABLE")
            .ok_or_else(|| "WAN_TABLE map missing".to_string())?
            .try_into()
            .map_err(|e| format!("WAN_TABLE cast failed: {e}"))?;
        wmap.set(slot, value, 0)
            .map_err(|e| format!("WAN_TABLE[{slot}] set failed: {e}"))?;
        if !wmap.get(&slot, 0).is_ok_and(|s| same_state(&s, &value)) {
            return Err("health readback failed".into());
        }
        Ok(())
    }

    /// Clears `STICKY_FLOW` entries when routing mode changes so new selection takes effect immediately.
    pub fn flush_sticky(&mut self) {
        if let Some(raw) = self.bpf.map_mut("STICKY_FLOW") {
            if let Ok(mut hm) = BpfHashMap::<_, u32, StickyEntry>::try_from(raw) {
                // Concurrent LRU eviction can restart iteration, so bound the snapshot by map capacity.
                let keys: Vec<_> = hm.keys().take(16_384).collect();
                let failures = keys
                    .into_iter()
                    .filter(|k| match k {
                        Ok(key) => hm.remove(key).is_err(),
                        Err(_) => true,
                    })
                    .count();
                if failures > 0 {
                    eprintln!("campus-mwan: {failures} sticky keys changed or failed during flush");
                }
            }
        }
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

fn same_state(a: &WanState, b: &WanState) -> bool {
    a.enabled == b.enabled
        && a.up == b.up
        && a.weight == b.weight
        && a.metric == b.metric
        && a.rtt_us == b.rtt_us
        && a.fwmark == b.fwmark
        && a.table_id == b.table_id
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
