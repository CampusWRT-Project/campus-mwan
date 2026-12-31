//! Only complete selectors identify owned rules. Keep the snapshot current
//! after successful mutations so local output can share it with route sync.
use super::snapshot::field;
use super::{LOCAL_OUT_RULE_PREF, SUPPRESS_RULE_PREF, WAN_RULE_PREF_BASE, WAN_SRC_RULE_PREF_BASE};
use crate::config::valid_table_id;
use mwan_common::{wan_slot_mark, MAX_WANS, MWAN_MARK_MASK};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Rule {
    Suppress,
    Mark(u32, u32),
    Source(u32, u32, Ipv4Addr),
    Local(u32),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Presence {
    Present,
    Absent,
}

pub(super) type Rules = BTreeSet<Rule>;

pub(super) fn integer(s: &str) -> Option<u32> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse().ok()
    }
}

pub(super) fn mark(s: &str) -> Option<(u32, u32)> {
    let (v, m) = s.split_once('/').unwrap_or((s, "0xffffffff"));
    Some((integer(v)?, integer(m)?))
}

fn mark_spec(slot: u32) -> String {
    format!("{:#x}/{MWAN_MARK_MASK:#x}", wan_slot_mark(slot))
}

pub(super) fn retire(
    previous: &BTreeSet<(u32, u32)>,
    desired: &BTreeMap<u32, super::ManagedSlot>,
    snapshot: &super::Snapshot,
    rules: &mut Rules,
    run: &mut impl FnMut(&[&str]) -> bool,
) -> bool {
    retire_with(previous, desired, snapshot, rules, run, || {
        super::snapshot::read_ip(&["rule", "show"])
    })
}

pub(super) fn retire_with(
    previous: &BTreeSet<(u32, u32)>,
    desired: &BTreeMap<u32, super::ManagedSlot>,
    snapshot: &super::Snapshot,
    rules: &mut Rules,
    run: &mut impl FnMut(&[&str]) -> bool,
    read: impl FnOnce() -> Result<String, String>,
) -> bool {
    let retiring: BTreeSet<_> = previous
        .iter()
        .map(|&(_, id)| id)
        .filter(|id| !desired.values().any(|w| w.table_id == *id))
        .collect();
    let mut failed = BTreeSet::new();
    // Count duplicates in the actual dump. A presence set loses multiplicity.
    for rule in snapshot.rules.lines().filter_map(Rule::parse) {
        let id = match rule {
            Rule::Mark(s, id)
                if previous.contains(&(s, id))
                    && !desired.get(&s).is_some_and(|w| w.table_id == id) =>
            {
                id
            }
            Rule::Source(s, id, ip) => {
                let next = desired.get(&s).filter(|w| w.table_id == id);
                if (!previous.contains(&(s, id)) && next.is_none())
                    || next.and_then(|w| w.wan_ip) == Some(ip)
                {
                    continue;
                }
                id
            }
            Rule::Local(id) if retiring.contains(&id) => id,
            _ => continue,
        };
        rules.insert(rule);
        if !rule.set(rules, Presence::Absent, run) {
            failed.insert(id);
        }
    }
    if retiring.is_empty() {
        return failed.is_empty();
    }
    let Ok(text) = read() else {
        return false;
    };
    if text.trim().is_empty() {
        return false;
    }
    for line in text.lines() {
        if let Some(table) = field(line, "lookup").or_else(|| field(line, "table")) {
            let Some(id) = integer(table) else {
                return false;
            };
            if retiring.contains(&id) {
                failed.insert(id);
            }
        }
    }
    for id in retiring {
        if failed.contains(&id) {
            continue;
        }
        let routes = snapshot.owned_routes(id);
        if !routes
            .iter()
            .filter(|r| **r != super::Route::Unreachable)
            .all(|r| r.apply(id, "del", run))
            || (routes.contains(&super::Route::Unreachable)
                && !super::Route::Unreachable.apply(id, "del", run))
        {
            failed.insert(id);
        }
    }
    failed.is_empty()
}

pub(super) fn witness(mask: u8, cfg: &super::LoadedConfig) -> Result<Ipv4Addr, String> {
    let targets: BTreeSet<_> = cfg.wans.iter().flat_map(|w| w.probe_addresses()).collect();
    super::snapshot::WITNESSES
        .into_iter()
        .enumerate()
        .find_map(|(i, ip)| (mask & (1 << i) != 0 && !targets.contains(&ip)).then_some(ip))
        .ok_or_else(|| "no_default_witness".into())
}

impl Rule {
    pub fn parse(line: &str) -> Option<Self> {
        let mut fields = line.split_whitespace();
        let pref: u32 = fields.next()?.strip_suffix(':')?.parse().ok()?;
        let tokens: Vec<_> = fields.collect();
        let id = || {
            field(line, "lookup")?
                .parse()
                .ok()
                .filter(|id| valid_table_id(*id))
        };
        match tokens.as_slice() {
            ["from", "all", "lookup", "main" | "254", "suppress_prefixlength", "0"]
                if pref == SUPPRESS_RULE_PREF =>
            {
                Some(Self::Suppress)
            }
            ["from", "all", "iif", "lo", "lookup", _] if pref == LOCAL_OUT_RULE_PREF => {
                Some(Self::Local(id()?))
            }
            ["from", "all", "fwmark", mark, "lookup", _] => {
                let slot = pref.checked_sub(WAN_RULE_PREF_BASE)?;
                if slot >= MAX_WANS as u32
                    || self::mark(mark) != Some((wan_slot_mark(slot), MWAN_MARK_MASK))
                {
                    return None;
                }
                Some(Self::Mark(slot, id()?))
            }
            ["from", addr, "lookup", _] => {
                let slot = pref.checked_sub(WAN_SRC_RULE_PREF_BASE)?;
                if slot >= MAX_WANS as u32 {
                    return None;
                }
                Some(Self::Source(
                    slot,
                    id()?,
                    addr.strip_suffix("/32").unwrap_or(addr).parse().ok()?,
                ))
            }
            _ => None,
        }
    }

    pub fn set(
        self,
        rules: &mut Rules,
        presence: Presence,
        run: &mut impl FnMut(&[&str]) -> bool,
    ) -> bool {
        let wanted = presence == Presence::Present;
        if rules.contains(&self) == wanted {
            return true;
        }
        let (pref, selector) = match self {
            Self::Suppress => (
                SUPPRESS_RULE_PREF,
                "lookup main suppress_prefixlength 0".to_owned(),
            ),
            Self::Mark(slot, id) => (
                WAN_RULE_PREF_BASE + slot,
                format!("fwmark {} lookup {id}", mark_spec(slot)),
            ),
            Self::Source(slot, id, ip) => (
                WAN_SRC_RULE_PREF_BASE + slot,
                format!("from {ip} lookup {id}"),
            ),
            Self::Local(id) => (LOCAL_OUT_RULE_PREF, format!("iif lo lookup {id}")),
        };
        let pref = pref.to_string();
        let mut args = vec!["rule", if wanted { "add" } else { "del" }, "pref", &pref];
        args.extend(selector.split_whitespace());
        if !run(&args) {
            return false;
        }
        if wanted {
            rules.insert(self);
        } else {
            rules.remove(&self);
        }
        true
    }
}

pub(super) fn parse_rules(text: &str) -> Rules {
    text.lines().filter_map(Rule::parse).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_recognizes_our_slot_mask_and_nonreserved_table() {
        let rules = "1000: from all fwmark 0x4000000/0xfc000000 lookup 10000\n\
                     1001: from all fwmark 0x4000000/0xfc000000 lookup 1001\n\
                     1002: from all fwmark 0xc000000/0xfc000000 lookup 254\n\
                     1003: from all fwmark 0x10000000/0xff000000 lookup 1003\n\
                     1100: from 192.0.2.5/32 lookup 10000\n\
                     1150: from all iif lo lookup 10000";
        let rules = parse_rules(rules);
        assert_eq!(rules.len(), 3);
        assert!(rules.contains(&Rule::Mark(0, 10000)));
        assert!(!rules.contains(&Rule::Mark(0, 1000)));
        assert!(!rules.contains(&Rule::Local(1000)));
        let ip = Ipv4Addr::new(192, 0, 2, 5);
        assert!(rules.contains(&Rule::Source(0, 10000, ip)));
        assert!(!rules.contains(&Rule::Source(0, 1000, ip)));
        assert!(Rule::parse("1150: from all to 10.0.0.0/8 iif lo lookup 10000").is_none());
    }
}
