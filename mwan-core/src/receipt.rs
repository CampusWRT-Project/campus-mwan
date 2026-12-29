//! Boot-scoped standalone operation identity. Applied state survives failed attempts.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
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

pub fn now() -> io::Result<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is an initialized timespec and lives through clock_gettime.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000)
}

pub fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn nonce() -> io::Result<String> {
    let mut bytes = [0; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

pub fn boot() -> io::Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .into())
}

fn ticks(pid: u32) -> io::Result<u64> {
    fs::read_to_string(format!("/proc/{pid}/stat"))?
        .rsplit_once(')')
        .and_then(|(_, s)| s.split_whitespace().nth(19)?.parse().ok())
        .ok_or(io::ErrorKind::InvalidData.into())
}

fn private(dir: &Path) -> io::Result<()> {
    let m = fs::symlink_metadata(dir)?;
    if !m.is_dir() || m.uid() != 0 || m.mode() & 0o7777 != 0o700 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

pub fn read(path: &Path, limit: u64) -> io::Result<Value> {
    private(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o7777 != 0o600 || m.len() > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut buf = Vec::new();
    f.take(limit + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 != m.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(serde_json::from_slice(&buf)?)
}

pub fn publish(path: &Path, value: &Value, limit: usize) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    private(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    if fs::symlink_metadata(path)
        .is_ok_and(|m| !m.is_file() || m.uid() != 0 || m.mode() & 0o7777 != 0o600)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let tmp = path.with_extension(nonce()?);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    if let Err(e) = f.write_all(&bytes).and_then(|()| fs::rename(&tmp, path)) {
        if let Err(err) = fs::remove_file(&tmp) {
            eprintln!("campus-mwan: tmp cleanup failed: {err}")
        }
        return Err(e);
    }
    Ok(())
}

pub fn plan(cfg: &crate::config::LoadedConfig, iface: &str, local: Option<u32>) -> Value {
    let rule = |r: &mwan_common::PolicyRule| [r.action, r.wan_idx, r.mode, r.fallback];
    let paths=cfg.wans.iter().map(|w|json!({"line_id":w.name,"dev":w.dev,"ifindex":w.ifindex,"path_epoch":w.path_epoch,
        "slot":w.slot,"table":w.table_id,"mark":w.fwmark,"resolved":w.resolved,"weight":w.weight,"metric":w.metric,
        "endpoints":w.targets.iter().map(|t|t.split('?').next().unwrap_or_default()).collect::<Vec<_>>(),
        "service":w.sentinel.as_ref().map(|s| match s {
            crate::config::Sentinel::NoContent=>json!([204]),
            crate::config::Sentinel::Body(text)=>json!([200,text])
        }),
        "probe":w.probe_mode.as_str(),"interval":w.interval_ms,"timeout":w.timeout_ms,"down":w.down_count,"up":w.up_count,
        "capacity":w.capacity.as_ref().map(|c|(&c.group,c.down,c.up,c.ceiling))})).collect::<Vec<_>>();
    let g = cfg.global;
    json!({"iface":iface,"local_out":local,"paths":paths,"mode":g.default_mode,"sticky":g.sticky_mode,"timeout":g.sticky_timeout_s,
        "enabled":g.enabled,"manage_routes":cfg.manage_routes,"flags":g.flags,"lan":[g.lan_ip_host,g.lan_mask_host],
        "clients":cfg.client_rules.iter().map(|c|(c.ip_host,rule(&c.rule))).collect::<Vec<_>>(),
        "prefixes":cfg.lpm_rules.iter().map(|r|(r.net_host,r.prefix_len,rule(&r.rule))).collect::<Vec<_>>()})
}

pub struct Operations {
    pub boot: String,
    pub instance: String,
    pub start: u64,
    pub applied: Option<u32>,
    pub active_id: Option<String>,
    pub generation: u32,
    pub pending: bool,
    pub path: PathBuf,
    request: String,
    id: String,
    base: u32,
    _lock: fs::File,
}

impl Operations {
    pub fn active(&self) -> Option<(&str, u32)> {
        self.active_id.as_deref().zip(self.applied)
    }
    pub fn active_id(&self) -> &str {
        self.active().map_or("", |(id, _)| id)
    }
    pub fn revision(&self) -> Option<u32> {
        self.active().map(|(_, g)| g)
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
        let old = match read(&path, 4096) {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Value::Null,
            Err(e) => return Err(e),
        };
        let (generation, applied) = if old["boot_id"] == boot {
            (
                serde_json::from_value(old["desired_generation"].clone())?,
                serde_json::from_value(old["applied_generation"].clone())?,
            )
        } else {
            (0, None)
        };
        let pid = std::process::id();
        publish(
            &dir.join("instance.json"),
            &json!({"boot_id":boot,"instance_id":instance,"instance_start_ms":start,"pid":pid,"start_ticks":ticks(pid)?}),
            512,
        )?;
        Ok(Self {
            boot,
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
    pub fn same_request(&self, request: Option<&str>) -> bool {
        request.is_none_or(|s| s == self.request)
    }
    pub fn begin(&mut self, request: Option<&str>) -> io::Result<()> {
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
        self.write("verifying", "pending_readback", None)
    }

    fn write(&self, phase: &str, code: &str, verified: Option<&str>) -> io::Result<()> {
        let time = now()?;
        let ready = verified.is_some();
        let checks: serde_json::Map<_, _> = CHECKS
            .into_iter()
            .map(|k| (k.into(), json!(verified.map(|_| true))))
            .collect();
        let retry = !ready && phase != "rejected";
        let record = json!({"schema_version":1,"owner":"campus-mwan","role":"main","boot_id":self.boot,"instance_id":self.instance,
            "operation_id":self.id,"request_id":self.request,"base_generation":self.base,"desired_generation":self.generation,
            "applied_generation":if ready{Some(self.generation)}else{self.applied},"owner_generation":self.generation,
            "topology_generation":self.generation,"phase":phase,"accepted":phase!="rejected","ready":ready,
            "degraded":!ready && phase!="verifying","effective_digest":verified,"monotonic_ms":time,"verified_ms":ready.then_some(time),
            "checks":checks,"traffic_verified":false,"traffic_evidence_id":null,"code":code,"field":null,"retryable":retry,"retry_after_s":retry.then_some(1)});
        publish(&self.path, &record, 4096)
    }

    pub fn fail(&mut self, phase: &str, code: &str) {
        self.pending = false;
        if let Err(e) = self.write(phase, code, None) {
            eprintln!("campus-mwan: failed to publish failure: {e}")
        }
    }

    /// A blocked refresh must be reverified, without reviving a rejected HUP.
    pub fn defer_refresh(&mut self, code: &str) {
        if self.pending || self.revision() == Some(self.generation) {
            self.fail("failed", code);
            self.pending = true;
        }
    }

    pub fn finish(&mut self, plan: &Value) -> Result<(), String> {
        let hash = digest(plan.to_string().as_bytes());
        self.write("applied", "ok", Some(&hash))
            .map_err(|e| e.to_string())?;
        self.applied = Some(self.generation);
        self.active_id = Some(self.id.clone());
        self.pending = false;
        Ok(())
    }
}

fn valid_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn verified(v: &Value, registration: &Value, request: &str, time: u64) -> bool {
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
            &read(&dir.join("receipt.json"), 4096)?,
            &reg,
            request,
            now()?,
        ))
}

#[cfg(test)]
mod tests {
    use super::*;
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
