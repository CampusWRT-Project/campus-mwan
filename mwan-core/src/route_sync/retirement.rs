//! One bounded result per old slot. A successful request never confirms eviction.
use super::{ifindex, LoadedConfig, WanConfig};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;

pub(super) fn defunct_by_iface(dev: &str) -> Option<bool> {
    let p = std::path::Path::new("/proc/sys/net/ecm/defunct_by_iface");
    match fs::write(p, format!("{dev}\n")) {
        Ok(()) => Some(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            eprintln!("campus-mwan: ECM retirement for {dev} failed: {e}");
            Some(false)
        }
    }
}

#[derive(Serialize)]
pub struct Retirement {
    operation_id: String,
    line_id: String,
    path_epoch: u32,
    old_ifindex: Option<u32>,
    table: u32,
    reason: &'static str,
    scope: &'static str,
    requested: bool,
    write_ok: bool,
    confirmed: Option<bool>,
    retry_at_ms: Option<u64>,
    #[serde(skip)]
    dev: String,
    #[serde(skip)]
    attempts: usize,
}

impl Retirement {
    fn new(w: &WanConfig, operation_id: &str, reason: &'static str) -> Self {
        Self {
            operation_id: operation_id.into(),
            line_id: w.name.clone(),
            path_epoch: w.path_epoch,
            old_ifindex: w.ifindex,
            table: w.table_id,
            reason,
            scope: "scope_unknown",
            requested: false,
            write_ok: false,
            confirmed: None,
            retry_at_ms: None,
            dev: w.dev.clone(),
            attempts: 0,
        }
    }

    fn attempt(
        &mut self,
        now: u64,
        current: Option<u32>,
        mut send: impl FnMut(&str) -> Option<bool>,
    ) {
        self.retry_at_ms = None;
        if self.old_ifindex.is_none() || self.old_ifindex != current {
            self.scope = "scope_unknown";
            return;
        }
        if let Some(ok) = send(&self.dev) {
            self.scope = "interface";
            self.requested = true;
            self.write_ok = ok;
        } else {
            self.scope = "scope_unknown"
        }
        if !self.write_ok {
            self.retry_at_ms = [1000, 5000, 30000].get(self.attempts).map(|d| now + d);
        }
        self.attempts += 1;
    }
}

#[derive(Default)]
pub struct Retirements(BTreeMap<u32, Retirement>);

impl Retirements {
    pub fn falling(&mut self, w: &WanConfig, id: &str) {
        // ABI v2 still allows strict pins through the old default. Health
        // readback alone does not prove a withdrawal or authorize eviction.
        self.0
            .insert(w.slot, Retirement::new(w, id, "withdrawal_unverified"));
    }

    pub fn removed(&mut self, old: &LoadedConfig, next: &LoadedConfig, id: &str, now: u64) {
        for w in &old.wans {
            if next
                .wans
                .iter()
                .any(|n| n.name == w.name && n.path_epoch == w.path_epoch)
            {
                continue;
            }
            let r = Retirement::removed(w, old, next, id, now);
            self.0.insert(w.slot, r);
        }
    }

    pub fn due(&mut self, cfg: &LoadedConfig, id: &str, now: u64) -> bool {
        self.0.values_mut().any(|r| r.due(cfg, id, now))
    }

    pub fn retry(&mut self, _lock: &super::RouteLock, cfg: &LoadedConfig, id: &str, now: u64) {
        for r in self.0.values_mut() {
            if !r.due(cfg, id, now) {
                continue;
            }
            r.attempt(now, ifindex(&r.dev), defunct_by_iface);
        }
    }
    pub fn results(&self) -> Vec<&Retirement> {
        self.0.values().collect()
    }
}

impl Retirement {
    fn removed(w: &WanConfig, old: &LoadedConfig, next: &LoadedConfig, id: &str, now: u64) -> Self {
        let mut r = Retirement::new(w, id, "path_removed");
        if old.wans.iter().filter(|p| p.dev == w.dev).count() == 1 && r.unused(next) {
            r.retry_at_ms = Some(now);
        }
        r
    }
    fn due(&mut self, cfg: &LoadedConfig, id: &str, now: u64) -> bool {
        if self.operation_id != id || !self.unused(cfg) {
            self.retry_at_ms = None;
        }
        self.retry_at_ms.is_some_and(|at| at <= now)
    }
    fn unused(&self, cfg: &LoadedConfig) -> bool {
        !cfg.wans.iter().any(|w| {
            w.dev == self.dev
                || w.name == self.line_id
                || w.table_id == self.table
                || w.ifindex == self.old_ifindex
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unknown_scope_never_broadens_or_confirms() {
        let mut c =
            crate::config::parse_config_str("wan a eth1 1 10 1000 none - 2000 1000 3 2").unwrap();
        c.wans[0].ifindex = Some(5);
        let mut r = Retirement::new(&c.wans[0], "test", "path_removed");
        for (time, retry) in [
            (0, Some(1000)),
            (1000, Some(6000)),
            (6000, Some(36000)),
            (36000, None),
        ] {
            r.attempt(time, Some(5), |_| None);
            assert_eq!(r.retry_at_ms, retry);
            assert_eq!(r.scope, "scope_unknown");
            assert!(!r.requested);
        }
        r.attempt(36001, Some(6), |_| panic!("reused interface"));
        let mut scoped = Retirement::new(&c.wans[0], "test", "path_removed");
        scoped.attempt(0, Some(5), |dev| {
            assert_eq!(dev, "eth1");
            Some(true)
        });
        assert!(scoped.write_ok);
        assert_eq!(scoped.confirmed, None);
    }
}
