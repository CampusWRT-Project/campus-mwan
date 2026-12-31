use crate::config::LoadedConfig;
use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use aya::maps::{Array, HashMap as BpfHashMap, MapError};
use aya::Ebpf;
use mwan_common::{
    update_wan_schedule, GlobalConfig, PolicyRule, WanSchedule, WanState,
    CFG_FLAG_HAS_CLIENT_RULES, CFG_FLAG_HAS_LPM_RULES, MAX_WANS,
};
use std::collections::HashSet;

pub(super) fn error(e: MapError) -> String {
    e.to_string()
}

/// The high word is never reused while this selector or its sticky map lives.
pub(super) fn next_selector(current: u64) -> Result<u64, String> {
    let generation = ((current >> 32) as u32)
        .checked_add(1)
        .ok_or("selector generation exhausted")?;
    Ok(((generation as u64) << 32) | ((current ^ 1) & 1))
}

#[derive(Default)]
pub(super) struct Bank {
    cfg: GlobalConfig,
    wans: [WanState; MAX_WANS],
    schedule: WanSchedule,
    rules: std::sync::Arc<crate::config::RuleImage>,
    last_id: u32,
}

// When minimum-one overflows, feed exact integer quotas to the unchanged
// placement routine. The original weights remain in the published WAN bank.
fn schedule(
    wans: &[WanState; MAX_WANS],
    count: u32,
    previous: &WanSchedule,
    trim: bool,
) -> WanSchedule {
    if !trim {
        return update_wan_schedule(wans, count, previous);
    }
    let active = |w: &WanState| w.enabled != 0 && w.up != 0;
    let total: i64 = wans
        .iter()
        .filter(|w| active(w))
        .map(|w| i64::from(w.weight))
        .sum();
    if total == 0 {
        return update_wan_schedule(wans, count, previous);
    }
    let mut quotas = *wans;
    let mut sum = 0;
    for w in quotas.iter_mut().filter(|w| active(w)) {
        w.weight = (128 * i64::from(w.weight) / total).max(1) as u32;
        sum += w.weight;
    }
    if sum <= 128 {
        return update_wan_schedule(wans, count, previous);
    }
    while sum > 128 {
        let Some((_, winner)) = quotas
            .iter_mut()
            .enumerate()
            .rev()
            .filter(|(_, w)| active(w) && w.weight > 1)
            .max_by_key(|(i, w)| i64::from(w.weight) * total - 128 * i64::from(wans[*i].weight))
        else {
            break;
        };
        winner.weight -= 1;
        sum -= 1;
    }
    update_wan_schedule(&quotas, count, previous)
}

impl Bank {
    pub fn schedule(&self) -> &WanSchedule {
        &self.schedule
    }
    /// Intern the canonical policy, never a lossy hash. Renew the whole ID
    /// range when precedence changes, including a rule disappearing and later
    /// reappearing. Soft scheduling inputs are outside this identity.
    pub fn prepare(
        &self,
        cfg: &LoadedConfig,
        health: &[(bool, u32)],
        previous: WanSchedule,
        generation: u32,
    ) -> Result<Self, String> {
        if cfg.wans.len() != health.len() || cfg.wans.len() > MAX_WANS {
            return Err("invalid health snapshot".into());
        }
        // wan_count spans the highest slot. Holes must be zeroed even when
        // reusing a bank that previously held a live path there.
        if cfg
            .wans
            .iter()
            .map(|w| w.slot.saturating_add(1))
            .max()
            .unwrap_or(0)
            != cfg.global.wan_count
        {
            return Err("invalid WAN slot span".into());
        }
        let mut next = Self {
            cfg: cfg.global,
            last_id: self.last_id,
            rules: std::sync::Arc::clone(&cfg.rules),
            schedule: WanSchedule::default(),
            wans: [WanState::default(); MAX_WANS],
        };
        next.cfg.generation = generation;
        for (w, &(up, rtt_us)) in cfg.wans.iter().zip(health) {
            let state = next
                .wans
                .get_mut(w.slot as usize)
                .ok_or("slot out of bounds")?;
            let admitted = u32::from(w.enabled && up);
            *state = WanState {
                enabled: w.enabled.into(),
                up: admitted,
                weight: w.weight,
                metric: w.metric,
                rtt_us,
                fwmark: w.fwmark,
                table_id: w.table_id,
                path_epoch: w.path_epoch,
                accept_new: admitted,
                retain_existing: admitted,
            };
        }
        next.schedule = schedule(&next.wans, next.cfg.wan_count, &previous, cfg.surplus_trim);
        if !cfg.client_rules.is_empty() {
            next.cfg.flags |= CFG_FLAG_HAS_CLIENT_RULES;
        }
        if !cfg.lpm_rules.is_empty() {
            next.cfg.flags |= CFG_FLAG_HAS_LPM_RULES;
        }
        let same = self.last_id != 0
            && self.cfg.default_mode == next.cfg.default_mode
            && self.cfg.sticky_mode == next.cfg.sticky_mode
            && (std::sync::Arc::ptr_eq(&self.rules, &cfg.rules)
                || (self.rules.clients().eq(cfg.clients())
                    && self.rules.prefixes().eq(cfg.prefixes())));
        if same {
            next.cfg.policy_id = self.cfg.policy_id;
        } else {
            let span = 1 + (cfg.client_rules.len() + cfg.lpm_rules.len()) as u32;
            next.last_id = self
                .last_id
                .checked_add(span)
                .ok_or("policy identity exhausted")?;
            next.cfg.policy_id = self.last_id + 1;
        }
        Ok(next)
    }

    fn clients(&self) -> impl Iterator<Item = (u32, PolicyRule)> + '_ {
        self.rules.clients().enumerate().map(|(i, (key, mut r))| {
            r.policy_id = self.cfg.policy_id + 1 + i as u32;
            (key, r)
        })
    }
    fn prefixes(&self) -> impl Iterator<Item = (u32, u32, PolicyRule)> + '_ {
        self.rules
            .prefixes()
            .enumerate()
            .map(|(i, (len, key, mut r))| {
                r.policy_id = self.cfg.policy_id + 1 + self.rules.clients().len() as u32 + i as u32;
                (len, key, r)
            })
    }
    pub fn stage(&self, bpf: &mut Ebpf, bank: u32) -> Result<(), String> {
        let mut wans = Array::<_, WanState>::try_from(
            bpf.map_mut(&format!("WAN_TABLE{bank}"))
                .ok_or("missing WAN bank")?,
        )
        .map_err(error)?;
        for (slot, state) in self.wans.iter().enumerate() {
            wans.set(slot as u32, state, 0).map_err(error)?;
        }
        Array::<_, WanSchedule>::try_from(
            bpf.map_mut(&format!("SCHEDULE{bank}"))
                .ok_or("missing schedule")?,
        )
        .map_err(error)?
        .set(0, self.schedule, 0)
        .map_err(error)?;
        let mut clients = BpfHashMap::<_, u32, PolicyRule>::try_from(
            bpf.map_mut(&format!("CLIENT_POLICY{bank}"))
                .ok_or("missing clients")?,
        )
        .map_err(error)?;
        for key in clients
            .keys()
            .take(257)
            .collect::<Result<Vec<_>, _>>()
            .map_err(error)?
        {
            if self.rules.client(key).is_none() {
                clients.remove(&key).map_err(error)?;
            }
        }
        for (key, value) in self.clients() {
            if clients.get(&key, 0).ok() != Some(value) {
                clients.insert(key, value, 0).map_err(error)?;
            }
        }
        let mut lpm = LpmTrie::<_, u32, PolicyRule>::try_from(
            bpf.map_mut(&format!("DST_POLICY{bank}"))
                .ok_or("missing prefixes")?,
        )
        .map_err(error)?;
        let mut existing = HashSet::new();
        for key in lpm
            .keys()
            .take(1025)
            .collect::<Result<Vec<_>, _>>()
            .map_err(error)?
        {
            let pair = (key.prefix_len(), key.data());
            if self.rules.exact(pair.0, pair.1).is_none() {
                lpm.remove(&key).map_err(error)?;
            } else {
                existing.insert(pair);
            }
        }
        for (len, ip, rule) in self.prefixes() {
            let key = LpmKey::new(len, ip);
            if !existing.contains(&(len, ip)) || lpm.get(&key, 0).ok() != Some(rule) {
                lpm.insert(&key, rule, 0).map_err(error)?;
            }
        }
        Array::<_, GlobalConfig>::try_from(
            bpf.map_mut(&format!("GLOBAL_CFG{bank}"))
                .ok_or("missing config")?,
        )
        .map_err(error)?
        .set(0, self.cfg, 0)
        .map_err(error)
    }
    pub fn verify_schedule(&self, bpf: &Ebpf, bank: u32) -> Result<(), String> {
        let map = Array::<_, WanSchedule>::try_from(
            bpf.map(&format!("SCHEDULE{bank}"))
                .ok_or("missing schedule")?,
        )
        .map_err(error)?;
        if map.get(&0, 0).map_err(error)? != self.schedule {
            return Err("schedule readback mismatch".into());
        }
        Ok(())
    }
    pub fn verify_maps(&self, bpf: &Ebpf, bank: u32) -> Result<(), String> {
        let map = |name: &str| {
            bpf.map(&format!("{name}{bank}"))
                .ok_or("missing policy map")
        };
        let wans = Array::<_, WanState>::try_from(map("WAN_TABLE")?).map_err(error)?;
        for (index, expected) in self.wans.iter().enumerate() {
            if wans.get(&(index as u32), 0).map_err(error)? != *expected {
                return Err("WAN readback mismatch".into());
            }
        }
        let global = Array::<_, GlobalConfig>::try_from(map("GLOBAL_CFG")?).map_err(error)?;
        if global.get(&0, 0).map_err(error)? != self.cfg {
            return Err("config readback mismatch".into());
        }
        let clients =
            BpfHashMap::<_, u32, PolicyRule>::try_from(map("CLIENT_POLICY")?).map_err(error)?;
        let keys = clients
            .keys()
            .take(257)
            .collect::<Result<HashSet<_>, _>>()
            .map_err(error)?;
        if keys.len() != self.rules.clients().len()
            || self
                .clients()
                .any(|(k, r)| !keys.contains(&k) || clients.get(&k, 0).ok() != Some(r))
        {
            return Err("client keyset mismatch".into());
        }
        let lpm = LpmTrie::<_, u32, PolicyRule>::try_from(map("DST_POLICY")?).map_err(error)?;
        let keys = lpm
            .keys()
            .take(1025)
            .map(|k| k.map(|k| (k.prefix_len(), k.data())))
            .collect::<Result<HashSet<_>, _>>()
            .map_err(error)?;
        if keys.len() != self.rules.prefixes().len()
            || self.prefixes().any(|(len, ip, r)| {
                !keys.contains(&(len, ip)) || lpm.get(&LpmKey::new(len, ip), 0).ok() != Some(r)
            })
        {
            return Err("prefix keyset mismatch".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selector_cannot_repeat_or_wrap() {
        let a = next_selector(0).unwrap();
        let b = next_selector(a).unwrap();
        let c = next_selector(b).unwrap();
        assert_eq!(a as u32, c as u32);
        assert!(a < b && b < c);
        assert!(next_selector(u64::MAX - 1).is_err());
    }
    #[test]
    fn soft_changes_preserve_identity_and_hard_policy_transitions_never_alias() {
        let mut cfg = crate::config::parse_config_str(
            "wan internet eth1 1 10 1000 none - 2000 1000 3 2 -\nclient 192.0.2.4 mode weighted",
        )
        .unwrap();
        let start = Bank::default()
            .prepare(&cfg, &[(true, 15)], WanSchedule::default(), 1)
            .unwrap();
        cfg.wans[0].weight = 9;
        let soft = start
            .prepare(&cfg, &[(true, 45)], start.schedule, 2)
            .unwrap();
        assert!(std::sync::Arc::ptr_eq(&start.rules, &soft.rules));
        assert_eq!(start.cfg.policy_id, soft.cfg.policy_id);
        cfg.global.default_mode = mwan_common::MODE_WEIGHTED;
        let hard = soft
            .prepare(&cfg, &[(false, 45)], soft.schedule, 3)
            .unwrap();
        assert!(hard.cfg.policy_id > soft.last_id);
        assert_eq!(hard.wans[0].accept_new, 0);
        assert_eq!(hard.schedule.best_failover, -1);
        let full = Bank {
            last_id: u32::MAX,
            ..Default::default()
        };
        assert!(full.prepare(&cfg, &[(true, 0)], full.schedule, 4).is_err());
    }

    #[test]
    fn surplus_is_opt_in_and_preserves_placement() {
        let mut wans = [WanState {
            enabled: 1,
            up: 1,
            weight: 1,
            ..Default::default()
        }; MAX_WANS];
        wans[0].weight = 85;
        wans[1].weight = 98;
        let old = schedule(&wans, 24, &WanSchedule::default(), false);
        let new = schedule(&wans, 24, &old, true);
        let quota = |s: &WanSchedule| {
            let mut q = [0; MAX_WANS];
            for k in s.weighted_ring {
                q[k as usize] += 1;
            }
            q
        };
        assert_eq!(quota(&old)[..2], [53, 53]);
        let mut expected = [1; MAX_WANS];
        expected[0] = 49;
        expected[1] = 57;
        assert_eq!(quota(&new), expected);
        assert_eq!(
            old.weighted_ring
                .iter()
                .zip(new.weighted_ring)
                .filter(|(a, b)| **a != *b)
                .count(),
            4
        );
        assert_eq!(schedule(&wans, 24, &new, true), new);
    }

    #[test]
    fn health_updates_share_all_rule_payloads_and_indices() {
        for size in [0, 16, 256, 1024] {
            let mut text = String::from("wan a eth1 1 10 auto none - 1000 500 3 2\n");
            for n in (0..size).rev() {
                text.push_str(&format!(
                    "lpm 10.{}.{}.1/24 mode weighted\n",
                    n / 256,
                    n % 256
                ));
            }
            for n in (0..256).rev() {
                text.push_str(&format!("client 10.0.1.{n} mode failover\n"));
            }
            let cfg = crate::config::parse_config_str(&text).unwrap();
            let mut bank = Bank::default();
            for generation in 1..=100 {
                bank = bank
                    .prepare(&cfg, &[(true, generation)], bank.schedule, generation)
                    .unwrap();
                assert!(std::sync::Arc::ptr_eq(&bank.rules, &cfg.rules));
                assert_eq!(bank.cfg.policy_id, 1);
            }
            text.push_str("client 10.0.1.255 mode weighted\n");
            assert!(crate::config::parse_config_str(&text).is_err());
        }
    }
}
