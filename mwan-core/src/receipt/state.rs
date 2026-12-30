//! Shared boot identity, monotonic time and atomic root-private JSON storage.
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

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

pub fn nonce() -> io::Result<String> {
    let mut bytes = [0; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

pub fn boot() -> io::Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .into())
}

pub fn ticks(pid: u32) -> io::Result<u64> {
    fs::read_to_string(format!("/proc/{pid}/stat"))?
        .rsplit_once(')')
        .and_then(|(_, s)| s.split_whitespace().nth(19)?.parse().ok())
        .ok_or(io::ErrorKind::InvalidData.into())
}

pub fn private(dir: &Path) -> io::Result<()> {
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
