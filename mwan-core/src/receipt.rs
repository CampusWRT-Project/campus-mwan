//! Boot-scoped standalone operation identity. Applied state survives failed attempts.
mod slots;
mod state;
use serde_json::{json, Value};
pub use state::{boot, detail_space, digest, now, publish_bytes};
use state::{nonce, private, publish, read, ticks, RECEIPT_LIMIT};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const CHECKS: [&str; 7] = [
    "routes",
    "rules",
    "guard",
    "schedule",
    "maps",
    "links",
    "local_out",
];

pub struct ReadbackError(pub &'static str, pub String);

struct Proof {
    verified_ms: u64,
    digest: String,
}

impl Proof {
    fn due(&self, now_ms: u64, interval_ms: u64) -> bool {
        now_ms.saturating_sub(self.verified_ms) >= interval_ms
    }
}

fn plan(cfg: &crate::config::LoadedConfig, iface: &str, local: Option<u32>) -> Value {
    let rule = |r: &mwan_common::PolicyRule| [r.action, r.wan_idx, r.mode, r.fallback];
    let paths=cfg.wans.iter().map(|w|json!({"line_id":w.line_id,"dev":w.dev,"ifindex":w.ifindex,"path_epoch":w.path_epoch,
        "slot":w.slot,"table":w.table_id,"mark":w.fwmark,"resolved":w.resolved,"weight":w.weight,"metric":w.metric,
        "endpoints":w.targets.iter().map(|t|t.split('?').next().unwrap_or_default()).collect::<Vec<_>>(),
        "service":w.sentinel.as_ref().map(|s| match s {
            crate::config::Sentinel::NoContent=>json!([204]),
            crate::config::Sentinel::Body(text)=>json!([200,text])
        }),
        "probe":w.probe_mode.as_str(),"interval":w.interval_ms,"timeout":w.timeout_ms,"down":w.down_count,"up":w.up_count,
        "capacity":w.capacity.as_ref().map(|c|(&c.group,c.down,c.up,c.ceiling))})).collect::<Vec<_>>();
    let g = cfg.global;
    let mut value = json!({"iface":iface,"local_out":local,"paths":paths,"mode":g.default_mode,"sticky":g.sticky_mode,"timeout":g.sticky_timeout_s,
        "enabled":g.enabled,"manage_routes":cfg.manage_routes,"symmetric_return":cfg.symmetric_return,"flags":g.flags,"lan":[g.lan_ip_host,g.lan_mask_host],
        "clients":cfg.client_rules.iter().map(|c|(c.ip_host,rule(&c.rule))).collect::<Vec<_>>(),
        "prefixes":cfg.lpm_rules.iter().map(|r|(r.net_host,r.prefix_len,rule(&r.rule))).collect::<Vec<_>>()});
    if cfg.surplus_trim {
        value["surplus_trim"] = json!(true);
    }
    value
}

fn prior(path: &Path, boot: &str) -> io::Result<(u32, Option<u32>)> {
    let old = match read(path, RECEIPT_LIMIT as u64) {
        Ok(v) => v,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Value::Null,
        Err(e) => return Err(e),
    };
    let (generation, applied) = if old["boot_id"] == boot {
        (
            serde_json::from_value(old["desired_generation"].clone())?,
            serde_json::from_value::<Option<u32>>(old["applied_generation"].clone())?,
        )
    } else {
        (0, None)
    };

    if applied.is_some_and(|n| n > generation) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((generation, applied))
}

pub struct Operations {
    pub boot: String,
    proof: Option<Proof>,
    owner_generation: Option<u32>,
    link: Option<Value>,
    pub instance: String,
    pub start: u64,
    applied: Option<u32>,
    active_id: Option<String>,
    pub generation: u32,
    pub pending: bool,
    path: PathBuf,
    request: String,
    id: String,
    base: u32,
    _lock: fs::File,
}

impl Operations {
    pub fn grant(&self) -> Option<u32> {
        self.owner_generation
    }
    pub fn active(&self) -> Option<(&str, u32, u32)> {
        let applied = self.applied?;
        Some((
            self.active_id.as_deref()?,
            applied,
            self.owner_generation.unwrap_or(applied),
        ))
    }
    pub fn revision(&self) -> Option<u32> {
        self.active().map(|(_, g, _)| g)
    }
    pub fn active_id(&self) -> &str {
        self.active().map_or("", |a| a.0)
    }
    pub fn new(dir: &Path) -> io::Result<Self> {
        if !dir.exists() {
            fs::DirBuilder::new().mode(0o700).create(dir)?
        }
        private(dir)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join("writer.lock"))?;
        use std::os::fd::AsRawFd;
        // SAFETY: lock owns this fd for the lifetime of the writer.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let path = dir.join("receipt.json");
        let boot = boot()?;
        let instance = nonce()?;
        let start = now()?;
        let (generation, applied) = prior(&path, &boot)?;
        let pid = std::process::id();
        publish(
            &dir.join("instance.json"),
            &json!({"boot_id":boot,"instance_id":instance,"instance_start_ms":start,"pid":pid,"start_ticks":ticks(pid)?}),
            512,
        )?;
        Ok(Self {
            boot,
            proof: None,
            owner_generation: None,
            link: None,
            instance,
            start,
            path,
            generation,
            applied,
            active_id: None,
            request: String::new(),
            id: String::new(),
            pending: false,
            base: 0,
            _lock: lock,
        })
    }
    fn same_request(&self, request: Option<&str>) -> bool {
        request.is_none_or(|s| s == self.request)
    }
    pub fn begin(&mut self, request: Option<&str>, retry_delay_s: u64) -> io::Result<()> {
        if retry_delay_s != 0
            && self.same_request(request)
            && self.revision() != Some(self.generation)
        {
            return Ok(());
        }
        self.base = self.applied.unwrap_or_default();
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(io::ErrorKind::InvalidData)?;
        self.id = nonce()?;
        self.request = match request {
            Some(s) if valid_id(s) => s.into(),
            Some(_) => return Err(io::ErrorKind::InvalidInput.into()),
            None => nonce()?,
        };
        self.pending = true;
        self.proof = None;
        self.write("verifying", "pending_readback", None, None)
            .map(|_| ())
    }

    fn write(
        &self,
        phase: &str,
        code: &str,
        verified: Option<&str>,
        failed: Option<&str>,
    ) -> io::Result<u64> {
        let time = now()?;
        let ready = verified.is_some();
        let checks = readback_checks(verified, failed);
        let retry = !ready && phase != "rejected";
        let record = json!({"schema_version":1,"owner":"campus-mwan","role":"main","boot_id":self.boot,"instance_id":self.instance,
            "operation_id":self.id,"request_id":self.request,"base_generation":self.base,"desired_generation":self.generation,
            "applied_generation":if ready{Some(self.generation)}else{self.applied},"owner_generation":self.owner_generation.unwrap_or(self.generation),"link":self.link,
            "topology_generation":self.generation,"phase":phase,"accepted":phase!="rejected","ready":ready,
            "degraded":!ready && phase!="verifying","effective_digest":verified,"monotonic_ms":time,"verified_ms":ready.then_some(time),
            "checks":checks,"traffic_verified":false,"traffic_evidence_id":null,"code":code,"field":null,"retryable":retry,"retry_after_s":retry.then_some(1)});
        publish(&self.path, &record, RECEIPT_LIMIT)?;
        Ok(time)
    }

    pub fn fail(&mut self, phase: &str, code: &str) {
        self.invalidate(phase, code, None);
    }

    fn invalidate(&mut self, phase: &str, code: &str, failed: Option<&str>) {
        self.proof = None;
        self.pending = false;
        if let Err(e) = self.write(phase, code, None, failed) {
            eprintln!("campus-mwan: failed to publish failure: {e}")
        }
    }

    pub fn renewal_due(&self, now_ms: u64, interval_ms: u64) -> bool {
        !self.pending
            && self
                .proof
                .as_ref()
                .is_some_and(|p| p.due(now_ms, interval_ms))
    }

    pub fn readback_failure(&mut self, ReadbackError(check, detail): ReadbackError) -> String {
        if self.proof.is_some() {
            self.defer_refresh(&format!("{check}_readback_failed"), check);
        }
        detail
    }

    /// A blocked refresh must be reverified, without reviving a rejected HUP.
    pub fn defer_refresh(&mut self, code: &str, check: &'static str) {
        if check == "links" {
            self.link = None;
        }
        if self.pending || self.revision() == Some(self.generation) {
            self.invalidate("failed", code, Some(check));
            self.pending = true;
        }
    }

    pub fn check_grant(
        &mut self,
        check: impl FnOnce(&str, &mut Option<u32>) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        let previous = self.owner_generation;
        let result = check(&self.boot, &mut self.owner_generation);
        if previous != self.owner_generation && self.proof.is_some() && result.is_ok() {
            self.defer_refresh("owner_changed", "guard");
        }
        if result.is_err() {
            self.link = None;
        }
        result
    }
    pub fn finish(
        &mut self,
        cfg: &crate::config::LoadedConfig,
        iface: &str,
        local: Option<u32>,
        link: Value,
    ) -> Result<(), String> {
        self.pending = true;
        self.link = Some(link);
        // Only a successful publication creates a renewable proof. Reuse the
        // accepted operation's digest across soft health and schedule changes.
        let digest = if let Some(proof) = self.proof.take() {
            proof.digest
        } else {
            self.save_slots(cfg)?;
            digest(plan(cfg, iface, local).to_string().as_bytes())
        };
        // A failed atomic write must retry through confirmation, even when
        // the previous publication was already applied.
        let verified_ms = self
            .write("applied", "ok", Some(&digest), None)
            .map_err(|e| e.to_string())?;
        self.proof = Some(Proof {
            verified_ms,
            digest,
        });
        if self.applied != Some(self.generation) || self.active_id.is_none() {
            self.active_id = Some(self.id.clone());
        }
        self.applied = Some(self.generation);
        self.pending = false;
        Ok(())
    }
}

fn readback_checks(verified: Option<&str>, failed: Option<&str>) -> serde_json::Map<String, Value> {
    CHECKS
        .into_iter()
        .map(|k| {
            let status = verified
                .map(|_| true)
                .or_else(|| (failed == Some(k)).then_some(false));
            (k.into(), json!(status))
        })
        .collect()
}

fn valid_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn verified(v: &Value, registration: &Value, request: &str, time: u64) -> bool {
    valid_id(request)
        && v["request_id"] == request
        && v["schema_version"] == 1
        && v["owner"] == "campus-mwan"
        && v["role"] == "main"
        && v["boot_id"] == registration["boot_id"]
        && v["instance_id"] == registration["instance_id"]
        && v["instance_id"].as_str().is_some_and(valid_id)
        && v["operation_id"].as_str().is_some_and(valid_id)
        && v["ready"] == true
        && v["accepted"] == true
        && v["phase"] == "applied"
        && v["degraded"] == false
        && v["desired_generation"]
            .as_u64()
            .is_some_and(|n| n > 0 && n <= u32::MAX.into())
        && v["applied_generation"] == v["desired_generation"]
        && v["effective_digest"].as_str().is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
        && v["verified_ms"]
            .as_u64()
            .and_then(|t| time.checked_sub(t))
            .is_some_and(|age| age < 10000)
        && CHECKS.iter().all(|k| v["checks"][*k] == true)
}

pub fn acknowledged(dir: &Path, request: &str) -> io::Result<bool> {
    let reg = read(&dir.join("instance.json"), 512)?;
    let pid = serde_json::from_value(reg["pid"].clone())?;
    Ok(reg["boot_id"] == boot()?
        && reg["start_ticks"] == ticks(pid)?
        && verified(
            &read(&dir.join("receipt.json"), RECEIPT_LIMIT as u64)?,
            &reg,
            request,
            now()?,
        ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn renewal_uses_verification_time_and_reports_only_the_failed_check() {
        let proof = Proof {
            verified_ms: 200,
            digest: String::new(),
        };
        assert!(!proof.due(199, 4000));
        assert!(!proof.due(4199, 4000));
        assert!(proof.due(4200, 4000));
        assert!(proof.due(350, 150));
        for failed in CHECKS {
            let checks = readback_checks(None, Some(failed));
            assert_eq!(checks[failed], false);
            assert!(checks.values().all(|v| *v != true));
        }
    }

    #[test]
    fn only_complete_matching_readback_can_ack() {
        let id = "a".repeat(32);
        let reg = json!({"boot_id":"boot","instance_id":id});
        let mut v = json!({"request_id":id,"instance_id":id,"operation_id":id,"schema_version":1,"owner":"campus-mwan","role":"main","boot_id":"boot","phase":"applied","desired_generation":4,"applied_generation":4,"ready":true,"accepted":true,"degraded":false,"effective_digest":"a".repeat(64),"verified_ms":100});
        for key in CHECKS {
            v["checks"][key] = json!(true);
        }
        assert!(verified(&v, &reg, &id, 100));
        for key in CHECKS {
            v["checks"][key] = Value::Null;
            assert!(!verified(&v, &reg, &id, 100));
            v["checks"][key] = json!(true);
        }
        assert!(!verified(&v, &reg, &id, 10100));
        assert!(!verified(&v, &reg, &"b".repeat(32), 100));
        v["applied_generation"] = json!(3);
        assert!(!verified(&v, &reg, &id, 100));
    }
}
