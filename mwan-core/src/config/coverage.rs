//! Offline only. Intervals use an exclusive end, including 2^32.
use super::{LoadedConfig, LpmPolicyEntry};
use std::collections::BTreeMap;

#[derive(Default)]
struct Union(BTreeMap<u64, u64>);

impl Union {
    fn covers(&self, start: u64, end: u64) -> bool {
        self.0
            .range(..=start)
            .next_back()
            .is_some_and(|(_, e)| *e >= end)
    }
    fn add(&mut self, mut start: u64, mut end: u64) {
        if let Some((&a, &b)) = self.0.range(..=start).next_back() {
            if b >= start {
                start = a;
                end = end.max(b);
            }
        }
        while let Some((&a, &b)) = self.0.range(start..=end).next() {
            end = end.max(b);
            self.0.remove(&a);
        }
        self.0.insert(start, end);
    }
}

impl LoadedConfig {
    fn exclusions(&self) -> Union {
        let mut covered = Union::default();
        covered.add(0, 1 << 24);
        covered.add(127 << 24, 128 << 24);
        covered.add(224 << 24, 1 << 32);
        let g = self.global;
        let ip = u64::from(g.lan_ip_host);
        if ip != 0 {
            covered.add(ip, ip + 1);
            if g.lan_mask_host != 0 {
                let start = u64::from(g.lan_ip_host & g.lan_mask_host);
                let end = start + u64::from(!g.lan_mask_host) + 1;
                // A soft pin failure falls through to global, never to LPM.
                let mut sources = covered;
                for (addr, _) in self.clients() {
                    sources.add(addr.into(), u64::from(addr) + 1);
                }
                if sources.covers(start, end) {
                    sources.add(0, 1 << 32);
                    return sources;
                }
                let mut bypass = Union::default();
                bypass.add(0, 1 << 24);
                bypass.add(127 << 24, 128 << 24);
                bypass.add(224 << 24, 1 << 32);
                bypass.add(start, end);
                return bypass;
            }
        }
        covered
    }

    pub(super) fn coverage(&self, mut warn: impl FnMut(&LpmPolicyEntry, &str)) -> usize {
        let mut covered = self.exclusions();
        let mut count = 0;
        for r in self.lpm_rules_by_specificity() {
            let start = u64::from(r.net_host);
            let end = start + (1u64 << (32 - r.prefix_len));
            if covered.covers(start, end) {
                warn(r, "fully_covered");
                count += 1;
            } else if let Some(parent) = (0..r.prefix_len).rev().find_map(|len| {
                let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
                self.exact(len, mwan_common::ipv4_to_lpm_key(r.net_host & mask))
            }) {
                warn(
                    r,
                    if parent.rule == r.rule {
                        "equivalent_overlap"
                    } else {
                        "different_action"
                    },
                );
            }
            covered.add(start, end);
        }
        count
    }

    pub fn coverage_warnings(&self) {
        let mut total = 0;
        let full = self.coverage(|r, kind| {
            if total < 8 {
                eprintln!("campus-mwan: warning {kind} {}", r.cidr_str);
            }
            total += 1;
        });
        if total > 0 {
            eprintln!("campus-mwan: {full} fully covered CIDRs, {total} warnings");
        }
    }
}
