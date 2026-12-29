//! Compare the complete numeric snapshot with the journal of successful writes.
//! A matching protocol or preference by itself never confers ownership.
use super::{
    rules::Rule, snapshot::Route, LoadedConfig, Snapshot, LOCAL_OUT_RULE_PREF, WAN_RULE_PREF_BASE,
    WAN_SRC_RULE_PREF_BASE,
};
use crate::config::{is_safe_iface_name, parse_cidr_host};
use mwan_common::{wan_slot_mark, MWAN_MARK_MASK};
use std::collections::{BTreeMap, BTreeSet};

type Prefix = (u32, u32);

#[derive(Debug, Default, Eq, PartialEq)]
struct Selector<'a> {
    family: u8,
    pref: u32,
    value: u32,
    mask: u32,
    src: Prefix,
    dst: Prefix,
    iif: Option<&'a str>,
    oif: Option<&'a str>,
    table: Option<u32>,
    action: &'a str,
    owner: Option<Rule>,
}

use super::rules::{integer, mark};
fn prefix(s: &str) -> Option<Prefix> {
    if s == "all" {
        Some((0, 0))
    } else {
        parse_cidr_host(s)
    }
}

fn meets(a: Prefix, b: Prefix) -> bool {
    (a.0 ^ b.0).leading_zeros() >= a.1.min(b.1)
}

impl<'a> Selector<'a> {
    fn identify(&mut self, line: &str, rules: &BTreeSet<Rule>) -> Option<Rule> {
        self.owner = Rule::parse(line).filter(|r| rules.contains(r));
        self.owner
    }
    fn uses(&self, tables: &BTreeSet<u32>) -> bool {
        self.table.is_some_and(|id| tables.contains(&id))
    }
    fn parse(line: &'a str) -> Option<Self> {
        let mut words = line.split_whitespace();
        let mut s = Self {
            family: 4,
            pref: words.next()?.strip_suffix(':')?.parse().ok()?,
            ..Self::default()
        };
        let mut seen = BTreeSet::new();
        while let Some(key) = words.next() {
            if !seen.insert(key) {
                return None;
            }
            match key {
                "from" => s.src = prefix(words.next()?)?,
                "to" => s.dst = prefix(words.next()?)?,
                "iif" | "oif" => {
                    let dev = words.next()?;
                    if !is_safe_iface_name(dev) {
                        return None;
                    }
                    if key == "iif" {
                        s.iif = Some(dev)
                    } else {
                        s.oif = Some(dev)
                    }
                }
                "fwmark" => (s.value, s.mask) = mark(words.next()?)?,
                "lookup" | "table" if s.action.is_empty() => {
                    s.action = "lookup";
                    s.table = Some(match words.next()? {
                        "local" => 255,
                        "main" => 254,
                        "default" => 253,
                        id => integer(id)?,
                    });
                }
                "blackhole" | "prohibit" | "unreachable" if s.action.is_empty() => s.action = key,
                "suppress_prefixlength" if s.action == "lookup" && words.next()? == "0" => {
                    s.action = "suppress"
                }
                _ => return None,
            }
        }
        (!s.action.is_empty()).then_some(s)
    }

    fn intersects(&self, b: &Self) -> bool {
        let device = |x: Option<&str>, y: Option<&str>| x.is_none() || y.is_none() || x == y;
        self.family == b.family
            && self.pref <= b.pref
            && ((self.value ^ b.value) & self.mask & b.mask) == 0
            && meets(self.src, b.src)
            && meets(self.dst, b.dst)
            && device(self.iif, b.iif)
            && device(self.oif, b.oif)
    }
}

#[derive(Default)]
pub(super) struct Journal {
    rules: BTreeSet<Rule>,
    routes: BTreeMap<u32, Vec<Route>>,
}

impl Journal {
    // Parse only our own fixed argv grammar, after a successful write. Retain
    // partial successes so compensation can distinguish them from a peer.
    pub fn record(&mut self, args: &[&str]) {
        match args {
            ["rule", op, "pref", pref, tail @ ..] => {
                let from = if tail.first() == Some(&"from") {
                    ""
                } else {
                    "from all "
                };
                if let Some(rule) = Rule::parse(&format!("{pref}: {from}{}", tail.join(" "))) {
                    if *op == "del" {
                        self.rules.remove(&rule);
                    } else {
                        self.rules.insert(rule);
                    }
                }
            }
            ["route", op, tail @ ..] => {
                if let Some((table, r)) = Route::parse(&tail.join(" ")) {
                    let set = self.routes.entry(table).or_default();
                    set.retain(|old| !old.same_key(&r));
                    if *op != "del" {
                        set.push(r)
                    }
                }
            }
            _ => {}
        }
    }

    pub fn observed(&mut self, snap: &Snapshot) {
        let actual = super::rules::parse_rules(&snap.rules);
        self.rules.retain(|r| actual.contains(r));
        self.routes.retain(|id, routes| {
            routes.retain(|r| snap.owned_routes(*id).contains(r));
            !routes.is_empty()
        });
    }
    pub fn verify(&self, cfg: &LoadedConfig, snap: &Snapshot) -> Result<(), String> {
        self.validate(cfg, snap)?;
        let actual = super::rules::parse_rules(&snap.rules);
        if !self.rules.is_subset(&actual)
            || self
                .routes
                .iter()
                .any(|(id, rs)| rs.iter().any(|r| !snap.owned_routes(*id).contains(r)))
        {
            return Err("missing owned route or rule".into());
        }
        Ok(())
    }

    pub fn validate(&self, cfg: &LoadedConfig, snap: &Snapshot) -> Result<(), String> {
        self.validate_selectors(cfg, snap)?;
        for rule in cfg
            .client_rules
            .iter()
            .map(|r| r.rule)
            .chain(cfg.lpm_rules.iter().map(|r| r.rule))
        {
            if rule.action != mwan_common::RULE_ACTION_PIN || rule.fallback != 0 {
                continue;
            }
            let w = cfg
                .wans
                .iter()
                .find(|w| w.slot == rule.wan_idx)
                .ok_or("unresolved strict pin")?;
            let iface = snap
                .interface(&w.dev)
                .ok_or("unresolved strict interface")?;
            if !cfg.manage_routes
                || iface.ip.is_none()
                || (w.gateway.or_else(|| iface.gateway()).is_none() && !super::is_p2p_dev(&w.dev))
            {
                return Err("unresolved strict IPv4 path".into());
            }
        }
        Ok(())
    }

    // A previously accepted strict WAN can lose its address. Its selectors
    // must remain uncontested, but retiring it must not require a live path.
    pub fn validate_selectors(&self, cfg: &LoadedConfig, snap: &Snapshot) -> Result<(), String> {
        let mut desired = Vec::new();
        let mut tables: BTreeSet<_> = self.routes.keys().copied().collect();
        if cfg.manage_routes && cfg.wans.is_empty() {
            return Err("empty managed WAN plan".into());
        }
        let mut sources = BTreeSet::new();
        for w in cfg.wans.iter().filter(|w| w.enabled) {
            if cfg.manage_routes {
                tables.insert(w.table_id);
            }
            let base = || Selector {
                family: 4,
                table: Some(w.table_id),
                mask: MWAN_MARK_MASK,
                action: "lookup",
                ..Selector::default()
            };
            desired.push(Selector {
                pref: WAN_RULE_PREF_BASE + w.slot,
                value: wan_slot_mark(w.slot),
                ..base()
            });
            if !cfg.manage_routes {
                continue;
            }
            if let Some(ip) = snap.interface(&w.dev).and_then(|i| i.ip) {
                if !sources.insert(ip) {
                    return Err("ambiguous source policy".into());
                }
                desired.push(Selector {
                    pref: WAN_SRC_RULE_PREF_BASE + w.slot,
                    src: (ip.into(), 32),
                    ..base()
                });
            }
            desired.push(Selector {
                pref: LOCAL_OUT_RULE_PREF,
                iif: Some("lo"),
                ..base()
            });
        }
        for id in &tables {
            if snap.foreign.contains_key(id) {
                return Err(format!("foreign route in dedicated table {id}"));
            }
            let routes = snap.owned_routes(*id);
            for (n, r) in routes.iter().enumerate() {
                if !self.routes.get(id).is_some_and(|owned| owned.contains(r))
                    || routes[..n].iter().any(|prev| prev.same_key(r))
                {
                    return Err(format!("unowned or duplicate route in table {id}"));
                }
            }
        }
        let mut found = BTreeSet::new();
        for line in snap.rules.lines() {
            let mut existing = Selector::parse(line).ok_or("unsupported routing predicate")?;
            if matches!(
                line.split_whitespace().collect::<Vec<_>>().as_slice(),
                ["0:", "from", "all", "lookup", "local" | "255"]
            ) {
                continue;
            }
            if let Some(rule) = existing.identify(line, &self.rules) {
                if !found.insert(rule) {
                    return Err("duplicate owned selector".into());
                }
                continue;
            }
            if !cfg.manage_routes
                && cfg
                    .wans
                    .iter()
                    .any(|w| Rule::parse(line) == Some(Rule::Mark(w.slot, w.table_id)))
            {
                continue;
            }
            if existing.uses(&tables) {
                return Err(format!("foreign table reference {existing:?}"));
            }
            if let Some(wanted) = desired.iter().find(|w| existing.intersects(w)) {
                return Err(format!("routing conflict {existing:?} vs {wanted:?}"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_config_str;

    #[test]
    fn all_slots_against_legacy_guard() {
        let mut overlaps = Vec::new();
        for slot in 0..24 {
            let mut cfg = parse_config_str("wan w eth1 1 10 1000 none - 2000 1000 3 2 -").unwrap();
            cfg.wans[0].slot = slot;
            let snap=Snapshot::parse("100: from all fwmark 0x10000000/0xf0000000 lookup 1240\n101: from all fwmark 536870912/4026531840 lookup 1241".into(),"","");
            if Journal::default().validate(&cfg, &snap).is_err() {
                let result = super::super::RouteManager::new().apply_snapshot(
                    &cfg,
                    snap,
                    &mut |_| panic!("ip mutation"),
                    || panic!("sysctl or ECM mutation"),
                );
                assert!(matches!(result, super::super::RouteSyncResult::Conflict(_)));
                overlaps.push(slot)
            }
        }
        println!(
            "Guard overlaps {overlaps:?}, disjoint {}, ip/sysctl/ECM writes=0/0/0",
            24 - overlaps.len()
        );
        assert_eq!(overlaps, (3..=10).collect::<Vec<_>>());
    }

    #[test]
    fn equal_preference_conflict_rejected_in_both_orders() {
        let cfg = parse_config_str("wan w eth1 1 10 1000 none - 2000 1000 3 2 -").unwrap();
        let owned = "1000: from all fwmark 0x4000000/0xfc000000 lookup 1000";
        let foreign = "1000: from all fwmark 0x4000001 lookup 12";
        let mut journal = Journal::default();
        journal.rules.insert(Rule::Mark(0, 1000));
        let a = Selector::parse(owned).unwrap();
        let b = Selector::parse(foreign).unwrap();
        assert!(a.intersects(&b) && b.intersects(&a));
        for rules in [format!("{owned}\n{foreign}"), format!("{foreign}\n{owned}")] {
            let snap = Snapshot::parse(rules, "", "");
            let reason = journal.validate(&cfg, &snap).unwrap_err();
            assert!(reason.starts_with("routing conflict"), "{reason}");
        }
    }

    #[test]
    fn device_prefix_priority_and_implicit_mask() {
        let a = Selector::parse(
            "999: from 10.1.0.0/16 iif br-lan to 203.0.113.1 fwmark 67108865 lookup 2",
        )
        .unwrap();
        let b = Selector::parse("1000: from 10.1.1.2 fwmark 0x04000000/0xfc000000 lookup 1000")
            .unwrap();
        assert_eq!(a.mask, u32::MAX);
        assert!(a.intersects(&b));
        assert!(!b.intersects(&a));
        for spec in ["from 10.2.1.2", "iif eth1", "to 192.0.2.0/24"] {
            assert!(!a.intersects(&Selector::parse(&format!("1000: {spec} lookup 1")).unwrap()))
        }
    }
    #[test]
    fn move_only_exempts_recorded_tuple() {
        let mut journal = Journal::default();
        journal.record(&[
            "rule",
            "add",
            "pref",
            "1000",
            "fwmark",
            "0x4000000/0xfc000000",
            "lookup",
            "1000",
        ]);
        let cfg = parse_config_str("wan w eth1 1 10 1200 none - 2000 1000 3 2 -").unwrap();
        let mut snap = Snapshot::parse(
            "1000: from all fwmark 67108864/4227858432 lookup 1000".into(),
            "",
            "",
        );
        assert!(journal.validate(&cfg, &snap).is_ok());
        snap.rules
            .push_str("\n1000: from all fwmark 0x4000000 lookup 12");
        assert!(journal.validate(&cfg, &snap).is_err());
        for route in [
            "default dev eth1 table 1200 metric 10",
            "192.0.2.0/24 dev eth1 table 1200 proto 242 scope link",
        ] {
            assert!(journal
                .validate(&cfg, &Snapshot::parse(String::new(), route, ""))
                .is_err())
        }
    }
}
