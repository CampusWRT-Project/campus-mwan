//! One fair, bounded optional pass. The route lock and the accepted path
//! record are both necessary. Neither establishes per-flow CT ownership.
use super::{
    offload::{Discovery, Path, Paths, Scope},
    LoadedConfig, RouteLock,
};
use serde::Serialize;
use std::{
    collections::VecDeque,
    fs,
    time::{Duration, Instant},
};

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

#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Reason {
    OldIp,
    OffloadUnverified,
    Superseded,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Authority {
    ScopeUnknown,
    OwnershipUnknown,
    Interface,
}

#[derive(Serialize)]
pub struct Retirement {
    operation_id: Box<str>,
    #[serde(flatten)]
    old: Box<Path>,
    reason: Reason,
    scope: Authority,
    ct: Discovery,
    requested: bool,
    write_ok: bool,
    confirmed: Option<bool>,
    retry_at_ms: Option<u64>,
    #[serde(skip)]
    grant: Option<u32>,
    #[serde(skip)]
    attempts: u8,
}

impl Retirement {
    fn new(
        old: &Path,
        scope: Scope,
        id: &str,
        grant: Option<u32>,
        now: u64,
        cfg: &LoadedConfig,
    ) -> Self {
        let rollover = matches!(scope, Scope::OldIp(_));
        Self {
            operation_id: id.into(),
            old: Box::new(old.clone()),
            grant,
            attempts: 0,
            reason: if rollover {
                Reason::OldIp
            } else {
                Reason::OffloadUnverified
            },
            scope: Authority::ScopeUnknown,
            ct: if !cfg.flush_ct_on_fail {
                Discovery::Disabled
            } else if rollover {
                Discovery::ScopeUnknown
            } else {
                Discovery::Unsent
            },
            requested: false,
            write_ok: false,
            confirmed: None,
            retry_at_ms: (!rollover).then_some(now),
        }
    }
    fn cancel(&mut self) {
        self.reason = Reason::Superseded;
        self.retry_at_ms = None;
    }
    fn due(&self, now: u64) -> bool {
        self.retry_at_ms.is_some_and(|at| at <= now)
    }
    fn finished(&self) -> bool {
        self.retry_at_ms.is_none()
    }
    fn eligible(&self, cfg: &LoadedConfig, up: &[(bool, u32)]) -> bool {
        !cfg.wans.iter().zip(up).any(|(w, (healthy, _))| {
            let same = self.old.slot == w.slot
                && self.old.line == w.line_id
                && self.old.epoch == w.path_epoch
                && w.dev == self.old.dev
                && w.ifindex == self.old.ifindex
                && w.table_id == self.old.table
                && w.resolved.and_then(|r| r.0) == self.old.ip;
            if same {
                return *healthy;
            }
            w.slot == self.old.slot
                || w.dev == self.old.dev
                || w.ifindex == self.old.ifindex
                || w.table_id == self.old.table
                || w.line_id == self.old.line
                || w.resolved.is_some_and(|r| r.0 == self.old.ip)
        })
    }

    fn attempt(
        &mut self,
        now: u64,
        deadline: Instant,
        owned: impl FnOnce(&Path) -> bool,
        write: impl FnOnce(&str) -> Option<bool>,
        discover: impl FnOnce(&Path, Instant) -> Discovery,
    ) {
        self.retry_at_ms = None;
        if !owned(&self.old) {
            self.scope = Authority::OwnershipUnknown;
            self.ct = Discovery::ScopeUnknown;
            return;
        }
        if Instant::now() >= deadline {
            self.retry_at_ms = Some(now);
            return;
        }
        if !self.requested {
            if let Some(ok) = write(&self.old.dev) {
                self.scope = Authority::Interface;
                self.requested = true;
                self.write_ok = ok;
            }
        }
        if self.ct.pending() && Instant::now() < deadline {
            self.ct = discover(&self.old, deadline);
        }
        if !self.requested || self.ct.pending() {
            self.retry_at_ms = [1000, 5000, 30000]
                .get(usize::from(self.attempts))
                .map(|d| now + d);
        }
        self.attempts += 1;
    }
}

const _: () = assert!(std::mem::size_of::<Retirement>() <= 64);
pub struct Retirements {
    accepted: Paths,
    queue: VecDeque<Retirement>,
}

impl Default for Retirements {
    fn default() -> Self {
        Self {
            accepted: Paths::default(),
            queue: VecDeque::with_capacity(48),
        }
    }
}

impl Retirements {
    pub fn accept(
        &mut self,
        cfg: &LoadedConfig,
        up: &[(bool, u32)],
        op: &crate::receipt::Operations,
    ) {
        let next = Paths::capture(cfg, up.iter().map(|r| r.0), |w| {
            w.resolved.and_then(|r| r.0)
        });
        if let Some((id, _, _)) = op.active() {
            for r in &mut self.queue {
                if !r.finished() && (r.operation_id.as_ref() != id || !r.eligible(cfg, up)) {
                    r.cancel();
                }
            }
            if let Ok(now) = crate::receipt::now() {
                for (old, scope) in self.accepted.evictions(Some(&next)) {
                    self.queue
                        .retain(|r| r.old.slot != old.slot || r.old.epoch != old.epoch);
                    if self.queue.len() >= 48 {
                        if let Some(i) = self.queue.iter().position(|r| r.finished()) {
                            self.queue.remove(i);
                        } else {
                            eprintln!("campus-mwan: retirement queue full");
                            break;
                        }
                    }
                    let mut r = Retirement::new(old, scope, id, op.grant(), now, cfg);
                    if r.due(now) && !r.eligible(cfg, up) {
                        r.cancel();
                    }
                    self.queue.push_back(r);
                }
            }
        }
        self.accepted = next;
    }

    pub fn due(&self, now: u64) -> bool {
        self.queue.iter().any(|r| r.due(now))
    }
    pub fn retry(
        &mut self,
        lock: &RouteLock,
        cfg: &LoadedConfig,
        up: &[(bool, u32)],
        op: &crate::receipt::Operations,
        now: u64,
    ) {
        let Some((id, _, _)) = op.active() else {
            return;
        };
        self.retry_with(
            cfg,
            up,
            id,
            now,
            || lock.revalidate_grant(&op.boot),
            |r, deadline| r.attempt(now, deadline, Path::owned, defunct_by_iface, Path::discover),
        );
    }

    fn retry_with(
        &mut self,
        cfg: &LoadedConfig,
        up: &[(bool, u32)],
        id: &str,
        now: u64,
        mut grant: impl FnMut() -> Result<Option<u32>, &'static str>,
        mut attempt: impl FnMut(&mut Retirement, Instant),
    ) {
        let deadline = Instant::now() + Duration::from_millis(250);
        for _ in 0..self.queue.len() {
            if Instant::now() >= deadline {
                break;
            }
            let Some(mut r) = self.queue.pop_front() else {
                break;
            };
            if r.due(now) {
                if r.operation_id.as_ref() != id || !r.eligible(cfg, up) || grant() != Ok(r.grant) {
                    r.cancel();
                } else {
                    attempt(&mut r, deadline);
                }
            }
            // A timeout spends the pass but never monopolizes its next turn.
            self.queue.push_back(r);
        }
        if let Some(over) = Instant::now().checked_duration_since(deadline) {
            eprintln!("campus-mwan: retirement budget exhausted, overrun {over:?}");
        }
    }
    pub fn results(&self) -> &VecDeque<Retirement> {
        &self.queue
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route_sync::command;
    use std::{io::ErrorKind, process::Command};

    fn pending(count: usize, discover: bool) -> (LoadedConfig, Retirements) {
        let mut cfg = crate::config::parse_config_str(concat!(
            "wan a eth1 1 10 1000 none - 2000 1000 3 2\n",
            "wan b eth2 1 20 1001 none - 2000 1000 3 2",
        ))
        .unwrap();
        cfg.flush_ct_on_fail = discover;
        cfg.wans.truncate(count);
        for (i, w) in cfg.wans.iter_mut().enumerate() {
            w.ifindex = Some(5 + i as u32);
            w.path_epoch = 1;
            w.resolved = Some((Some([192, 0, 2, 7 + i as u8].into()), None));
        }
        let paths = |up| Paths::capture(&cfg, std::iter::repeat(up), |w| w.resolved.unwrap().0);
        let mut pending = Retirements::default();
        for (old, scope) in paths(true).evictions(Some(&paths(false))) {
            pending
                .queue
                .push_back(Retirement::new(old, scope, "op", Some(7), 0, &cfg));
        }
        assert_eq!(pending.queue.len(), count);
        (cfg, pending)
    }

    #[test]
    fn unknown_scope_never_broadens_or_confirms() {
        let (cfg, mut pending) = pending(1, false);
        let mut writes = Vec::new();
        for (now, retry) in [
            (0, Some(1000)),
            (1000, Some(6000)),
            (6000, Some(36000)),
            (36000, None),
        ] {
            assert!(pending.due(now));
            pending.retry_with(
                &cfg,
                &[(false, 0)],
                "op",
                now,
                || Ok(Some(7)),
                |r, end| {
                    r.attempt(
                        now,
                        end,
                        |_| true,
                        |dev| {
                            assert_eq!(dev, "eth1");
                            writes.push(now);
                            None
                        },
                        |_, _| panic!("CT disabled"),
                    );
                },
            );
            let r = &pending.results()[0];
            assert_eq!(r.retry_at_ms, retry);
            assert!(matches!(r.scope, Authority::ScopeUnknown));
            assert!(!r.requested && !r.write_ok);
            assert_eq!(r.confirmed, None);
            let early = retry.unwrap_or(u64::MAX) - 1;
            assert!(!pending.due(early));
            pending.retry_with(
                &cfg,
                &[(false, 0)],
                "op",
                early,
                || panic!("early grant check"),
                |_, _| panic!("early retry"),
            );
        }
        assert_eq!(writes, [0, 1000, 6000, 36000]);
    }

    #[test]
    fn retries_recheck_address_device_epoch_health_operation_and_lease() {
        for conflict in [
            "address",
            "device",
            "epoch",
            "up",
            "operation",
            "lease",
            "fenced",
            "withdrawn",
        ] {
            let (mut cfg, mut queue) = pending(1, true);
            queue.retry_with(
                &cfg,
                &[(false, 0)],
                "op",
                0,
                || Ok(Some(7)),
                |r, end| {
                    r.attempt(0, end, |_| true, |_| None, |_, _| Discovery::Inconclusive);
                },
            );
            assert!(queue.due(1000));
            let wan = &mut cfg.wans[0];
            if matches!(conflict, "address" | "device") {
                // Isolate one reused resource. All other identities are new.
                wan.slot = 2;
                wan.line_id = "replacement".into();
                wan.ifindex = Some(8);
                wan.table_id = 1002;
                if conflict == "address" {
                    wan.dev = "eth3".into();
                } else {
                    wan.resolved = Some((Some([192, 0, 2, 9].into()), None));
                }
            } else if conflict == "epoch" {
                wan.path_epoch += 1;
            }
            let id = if conflict == "operation" { "new" } else { "op" };
            let live = match conflict {
                "lease" => Ok(Some(8)),
                "fenced" => Err("owner_fenced"),
                "withdrawn" => Ok(None),
                _ => Ok(Some(7)),
            };
            queue.retry_with(
                &cfg,
                &[(conflict == "up", 0)],
                id,
                1000,
                || live,
                |_, _| panic!("replayed after {conflict} changed"),
            );
            let r = &queue.results()[0];
            assert_eq!(r.reason, Reason::Superseded, "{conflict}");
            assert!(r.finished() && !r.requested);
            assert_eq!(r.confirmed, None);
        }
    }

    #[test]
    fn stalled_helpers_rotate_even_when_the_first_key_is_due_again() {
        let (cfg, mut queue) = pending(2, true);
        let launches = std::env::temp_dir().join(format!("mwan-helpers-{}", std::process::id()));
        fs::File::create_new(&launches).unwrap();
        let mut writes = Vec::new();
        let down = [(false, 0); 2];
        for (now, expected) in [(0, "eth1"), (1000, "eth2")] {
            assert!(queue.results()[0].due(now));
            queue.retry_with(
                &cfg,
                &down,
                "op",
                now,
                || Ok(Some(7)),
                |r, end| {
                    r.attempt(
                        now,
                        end,
                        |_| true,
                        |dev| {
                            writes.push(dev.to_owned());
                            Some(true)
                        },
                        |path, deadline| {
                            assert_eq!(path.dev, expected);
                            let mut helper = Command::new("sh");
                            helper
                                .args([
                                    "-c",
                                    r#"echo "$1" >> "$2"; exec sleep 10"#,
                                    "helper",
                                    &path.dev,
                                ])
                                .arg(&launches);
                            let err = command::until(&mut helper, deadline).unwrap_err();
                            assert_eq!(err.kind(), ErrorKind::TimedOut);
                            Discovery::Inconclusive
                        },
                    );
                },
            );
            let r = queue.results().back().unwrap();
            assert_eq!(r.old.dev, expected);
            assert!(r.requested && r.write_ok);
            assert_eq!(r.retry_at_ms, Some(now + 1000));
            assert_eq!(r.confirmed, None);
        }
        let log = fs::read_to_string(&launches).unwrap();
        fs::remove_file(launches).unwrap();
        assert_eq!(log, "eth1\neth2\n");
        assert_eq!(writes, ["eth1", "eth2"]);
        queue.retry_with(
            &cfg,
            &down,
            "op",
            2000,
            || Ok(Some(7)),
            |r, end| {
                r.attempt(
                    2000,
                    end,
                    |_| true,
                    |_| panic!("replayed successful write"),
                    |_, _| Discovery::ScopedMiss,
                );
            },
        );
        for r in queue.results() {
            assert!(r.finished() && r.write_ok && matches!(r.scope, Authority::Interface));
            assert!(matches!(r.ct, Discovery::ScopedMiss));
            assert_eq!(r.confirmed, None);
        }
    }

    #[test]
    fn ownership_loss_and_expired_deadline_prevent_launch() {
        let (cfg, mut queue) = pending(1, true);
        queue.retry_with(
            &cfg,
            &[(false, 0)],
            "op",
            123,
            || Ok(Some(7)),
            |r, end| {
                let cutoff = end - Duration::from_secs(1);
                r.attempt(
                    123,
                    cutoff,
                    |_| true,
                    |_| panic!("late write"),
                    |_, _| panic!("late CT"),
                );
                // If spawn ran, the nonexistent executable would return NotFound.
                let err = command::until(&mut Command::new("/nonexistent/mwan-late"), cutoff)
                    .unwrap_err();
                assert_eq!(err.kind(), ErrorKind::TimedOut);
            },
        );
        let r = &queue.results()[0];
        assert_eq!((r.attempts, r.retry_at_ms), (0, Some(123)));
        queue.retry_with(
            &cfg,
            &[(false, 0)],
            "op",
            124,
            || Ok(Some(7)),
            |r, end| {
                r.attempt(
                    124,
                    end,
                    |_| false,
                    |_| panic!("reused interface"),
                    |_, _| panic!("foreign CT"),
                );
            },
        );
        let r = &queue.results()[0];
        assert!(r.finished() && !r.requested && matches!(r.scope, Authority::OwnershipUnknown));
        assert_eq!(r.confirmed, None);
    }

    #[test]
    fn rollover_and_reuse_cannot_invalidate_a_device() {
        let mut cfg =
            crate::config::parse_config_str("wan a eth1 1 10 1000 none - 2000 1000 3 2").unwrap();
        let w = &mut cfg.wans[0];
        w.ifindex = Some(5);
        w.path_epoch = 1;
        w.resolved = Some((Some("192.0.2.7".parse().unwrap()), None));
        let old = Paths::capture(&cfg, [true].into_iter(), |w| w.resolved.unwrap().0);
        cfg.wans[0].path_epoch = 2;
        cfg.wans[0].resolved = Some((Some("192.0.2.8".parse().unwrap()), None));
        let new = Paths::capture(&cfg, [true].into_iter(), |w| w.resolved.unwrap().0);
        let evictions = old.evictions(Some(&new));
        assert_eq!(evictions.len(), 1);
        for (old, scope) in evictions {
            let r = Retirement::new(old, scope, "test", None, 0, &cfg);
            assert_eq!(r.reason, Reason::OldIp);
            assert!(!r.eligible(&cfg, &[(false, 0)]));
            assert_eq!(r.retry_at_ms, None);
            assert_eq!(r.confirmed, None);
            assert!(!r.requested);
        }
    }
}
