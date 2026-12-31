//! Stable boot-local identity. Removed line IDs keep a reservation so that
//! old conntrack marks cannot silently become a different line.
use super::{publish, read, state::SLOT_LIMIT, Operations};
use crate::config::{LoadedConfig, WanConfig};
use mwan_common::{wan_slot_mark, MAX_WANS, RULE_ACTION_PIN};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::Ipv4Addr};

#[derive(Serialize, Deserialize)]
struct Binding {
    line_id: String,
    slot: u32,
    path_epoch: u32,
    dev: String,
    table: u32,
    ifindex: Option<u32>,
    resolved: Option<(Option<Ipv4Addr>, Option<Ipv4Addr>)>,
}

impl Binding {
    fn capture(w: &WanConfig) -> Self {
        Self {
            line_id: w.line_id.clone(),
            slot: w.slot,
            path_epoch: w.path_epoch,
            dev: w.dev.clone(),
            table: w.table_id,
            ifindex: w.ifindex,
            resolved: w.resolved,
        }
    }
    fn restore(&self, w: &mut WanConfig) {
        w.path_epoch = self.path_epoch;
        w.ifindex = self.ifindex;
        w.resolved = self.resolved;
        if self.dev != w.dev || self.table != w.table_id {
            w.resolved = None;
        }
    }
    fn validate(records: &[Self]) -> Result<(), String> {
        let mut ids = HashSet::new();
        let mut slots = HashSet::new();
        for r in records {
            if !crate::config::valid_table_id(r.table)
                || !crate::config::is_safe_iface_name(&r.dev)
                || r.slot >= MAX_WANS as u32
                || !slots.insert(r.slot)
                || r.path_epoch == 0
                || !ids.insert(&r.line_id)
            {
                return Err("invalid slot reservation".into());
            }
        }

        Ok(())
    }
}

impl Operations {
    fn bindings(&self) -> Result<Vec<Binding>, String> {
        Self::read_bindings(&self.path.with_file_name("line-slots.json"), &self.boot)
    }

    pub fn preview(
        cfg: &mut LoadedConfig,
        dir: &std::path::Path,
        boot: &str,
    ) -> Result<(), String> {
        let path = dir.join("line-slots.json");
        let bindings = match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Ok(m) if m.is_file() => Self::read_bindings(&path, boot)?,
            _ => return Err("invalid slot journal".into()),
        };
        let pins: Vec<_> = cfg
            .client_rules
            .iter()
            .map(|r| r.rule)
            .chain(cfg.lpm_rules.iter().map(|r| r.rule))
            .filter(|r| r.action == RULE_ACTION_PIN)
            .map(|r| r.wan_idx)
            .collect();
        Self::assign(cfg, &bindings)?;
        let bound = cfg
            .client_rules
            .iter()
            .map(|r| r.rule)
            .chain(cfg.lpm_rules.iter().map(|r| r.rule))
            .filter(|r| r.action == RULE_ACTION_PIN)
            .map(|r| r.wan_idx);
        if pins.into_iter().ne(bound) {
            eprintln!("campus-mwan: pin declaration index remapped to boot slot");
        }
        Ok(())
    }
    fn read_bindings(path: &std::path::Path, boot: &str) -> Result<Vec<Binding>, String> {
        let value = match read(path, SLOT_LIMIT as u64) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.to_string()),
        };
        if value["schema_version"] != 1 || !value["boot_id"].is_string() {
            return Err("invalid slot data".into());
        }
        if value["boot_id"] != boot {
            return Ok(Vec::new());
        }
        let records: Vec<Binding> =
            serde_json::from_value(value["slots"].clone()).map_err(|e| e.to_string())?;
        Binding::validate(&records)?;
        Ok(records)
    }

    pub fn bind(&self, cfg: &mut LoadedConfig) -> Result<(), String> {
        Self::assign(cfg, &self.bindings()?)
    }

    fn assign(cfg: &mut LoadedConfig, records: &[Binding]) -> Result<(), String> {
        // Keep tombstones, and reserve fixed slots before allocating any auto
        // lines. A conflicting request cannot move a live conntrack mark.
        let mut taken: HashSet<_> = records.iter().map(|b| b.slot).collect();
        let saved = |w: &WanConfig| records.iter().find(|b| b.line_id == w.line_id);
        for w in &cfg.wans {
            if let Some(slot) = w.preferred_slot() {
                if saved(w).map_or_else(|| !taken.insert(slot), |b| b.slot != slot) {
                    return Err(format!("slot {slot} conflicts with boot reservation"));
                }
            }
        }
        let mut free = (0..MAX_WANS as u32).filter(|s| !taken.contains(s));
        let mut remap = Vec::new();
        let mut tables = HashSet::new();
        for w in &mut cfg.wans {
            let saved = saved(w);
            w.slot = saved
                .map(|b| b.slot)
                .or_else(|| w.preferred_slot())
                .or_else(|| free.next())
                .ok_or("boot slot capacity exhausted")?;
            if w.auto_table {
                w.table_id = 1000 + w.slot;
            }
            if cfg.managed && w.table_id != 1000 + w.slot {
                return Err("managed table must equal 1000 + slot".into());
            }
            if !tables.insert(w.table_id) {
                return Err("duplicate bound table".into());
            }
            w.fwmark = wan_slot_mark(w.slot);
            remap.push(w.slot);
            if let Some(b) = saved {
                b.restore(w);
            }
        }
        let rules = std::sync::Arc::make_mut(&mut cfg.rules);
        for r in rules
            .client_rules
            .iter_mut()
            .map(|v| &mut v.rule)
            .chain(rules.lpm_rules.iter_mut().map(|v| &mut v.rule))
        {
            if r.action == RULE_ACTION_PIN {
                let bound = remap[r.wan_idx as usize];
                r.wan_idx = bound;
            }
        }
        cfg.wans.sort_by_key(|w| w.slot);
        cfg.global.wan_count = cfg.wans.last().map_or(0, |w| w.slot + 1);
        Ok(())
    }

    pub(super) fn save_slots(&self, cfg: &LoadedConfig) -> Result<(), String> {
        let mut slots = self.bindings()?;
        for w in &cfg.wans {
            let record = Binding::capture(w);
            if let Some(b) = slots.iter_mut().find(|b| b.slot == w.slot) {
                if b.line_id != w.line_id {
                    return Err("slot changed during staging".into());
                }
                *b = record;
            } else {
                slots.push(record);
            }
        }
        slots.sort_by_key(|b| b.slot);
        Binding::validate(&slots)?;
        publish(
            &self.path.with_file_name("line-slots.json"),
            &serde_json::json!({"schema_version":1,"boot_id":self.boot,"slots":slots}),
            SLOT_LIMIT,
        )
        .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_config_str;

    fn bind(text: &str, records: &[Binding]) -> Result<LoadedConfig, String> {
        let mut cfg = parse_config_str(text)?;
        Operations::assign(&mut cfg, records)?;
        Ok(cfg)
    }

    const BLUE: &str = "wan blue eth2 1 20 1001 none - 1000 500 3 2\n";
    const AUTO: &str = "wan red eth1 1 10 auto none - 1000 500 3 2\n";

    #[test]
    fn sparse_table_and_explicit_slot_agree_even_after_reorder() {
        let pin = "client 192.0.2.1 pin blue\nlpm 198.51.100.0/24 pin blue 0";
        for slot in ["", "slot blue 1\n"] {
            let mut initial = bind(&format!("{BLUE}{slot}{pin}"), &[]).unwrap();
            let w = &mut initial.wans[0];
            assert_eq!((w.slot, w.table_id, w.fwmark), (1, 1001, 0x0800_0000));
            assert_eq!(initial.global.wan_count, 2);
            assert_eq!(initial.rules.client_rules[0].rule.wan_idx, 1);
            assert_eq!(initial.rules.lpm_rules[0].rule.wan_idx, 1);
            w.path_epoch = 7;
            let saved = [Binding::capture(w)];
            Binding::validate(&saved).unwrap();
            for order in [format!("{AUTO}{BLUE}{slot}"), format!("{BLUE}{slot}{AUTO}")] {
                let cfg = bind(&format!("{order}{pin}"), &saved).unwrap();
                assert_eq!((cfg.wans[0].slot, cfg.wans[0].table_id), (0, 1000));
                assert_eq!((cfg.wans[1].slot, cfg.wans[1].path_epoch), (1, 7));
                assert_eq!(cfg.client_rules[0].rule.wan_idx, 1);
                assert_eq!(cfg.lpm_rules[0].rule.wan_idx, 1);
            }
        }
    }

    #[test]
    fn reservations_cannot_be_reassigned_or_exceed_capacity() {
        let mut cfg = bind(&format!("{AUTO}slot red 23"), &[]).unwrap();
        assert_eq!(cfg.global.wan_count, 24);
        assert_eq!(cfg.wans[0].table_id, 1023);
        cfg.wans[0].path_epoch = 1;
        let saved = [Binding::capture(&cfg.wans[0])];
        assert!(bind(&format!("{AUTO}slot red 0"), &saved).is_err());
        assert!(bind(&BLUE.replace("1001", "1023"), &saved).is_err());
        assert_eq!(bind(AUTO, &saved).unwrap().wans[0].slot, 23);
        for bad in [
            format!("{BLUE}slot blue 0"),
            format!("{BLUE}slot blue 1\nslot blue 1"),
            format!("{BLUE}{AUTO}slot red 1"),
            format!("{AUTO}slot red 24"),
            format!("{AUTO}slot red -1"),
            format!("{AUTO}slot unknown 2"),
        ] {
            assert!(parse_config_str(&bad).is_err(), "{bad}");
        }
        let custom = BLUE.replace("1001", "1500");
        let mixed = bind(&format!("{AUTO}{custom}slot blue 0"), &[]).unwrap();
        assert_eq!(mixed.wans[0].name, "blue");
        assert_eq!(mixed.wans[1].table_id, 1001);
    }

    #[test]
    fn all_boot_slots_reserved_and_managed_custom_table_are_refused() {
        let records: Vec<_> = (0..MAX_WANS as u32)
            .map(|slot| Binding {
                slot,
                line_id: format!("retired{slot}"),
                path_epoch: 5,
                dev: format!("eth{slot}"),
                table: 1000 + slot,
                ifindex: None,
                resolved: None,
            })
            .collect();
        assert_eq!(
            bind(AUTO, &records).unwrap_err(),
            "boot slot capacity exhausted"
        );
        let custom = BLUE.replace("1001", "1500");
        let mut cfg = parse_config_str(&custom).unwrap();
        cfg.managed = true;
        assert!(Operations::assign(&mut cfg, &[]).is_err());
        assert_eq!(bind(&custom, &[]).unwrap().wans[0].table_id, 1500);
    }
}
