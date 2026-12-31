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
    publish_bytes(path, &serde_json::to_vec(value)?, limit)
}

pub fn publish_bytes(path: &Path, bytes: &[u8], limit: usize) -> io::Result<()> {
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
    if let Err(e) = f.write_all(bytes).and_then(|()| fs::rename(&tmp, path)) {
        if let Err(err) = fs::remove_file(&tmp) {
            eprintln!("campus-mwan: tmp cleanup failed: {err}")
        }
        return Err(e);
    }
    Ok(())
}

pub(super) const RECEIPT_LIMIT: usize = 4096;
pub(super) const SLOT_LIMIT: usize = 16384;

// All three files are siblings of --stats-file. Existing files already
// consume space. Budget the new detailed file in addition to the next
// mandatory replacements, without assuming any old inode is freed on rename.
fn fits(block: u128, available: u128, inodes: u128, required: usize, detail: usize) -> bool {
    let files = [RECEIPT_LIMIT, SLOT_LIMIT, required, detail];
    if block == 0 || inodes < files.len() as u128 {
        return false;
    }
    // Allow one additional block per temporary file for metadata.
    let needed = files
        .into_iter()
        .map(|n| (n as u128).div_ceil(block) + 1)
        .sum::<u128>();
    available >= needed
}

pub fn detail_space(path: &Path, required: usize, detail: usize) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Some(parent) = path.parent() else {
        return false;
    };
    let Ok(name) = std::ffi::CString::new(parent.as_os_str().as_bytes()) else {
        return false;
    };
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: name is terminated and stat points to storage for one statvfs.
    if unsafe { libc::statvfs(name.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: statvfs succeeded and initialized the entire output structure.
    let stat = unsafe { stat.assume_init() };
    fits(
        stat.f_frsize.into(),
        stat.f_bavail.into(),
        stat.f_favail.into(),
        required,
        detail,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_reserves_each_replacement_rounded_on_the_destination() {
        // 8 KiB blocks: receipt 1, slots 2, compact 2, full 3, metadata 4.
        assert!(fits(8192, 12, 4, 8193, 16385));
        assert!(!fits(8192, 11, 4, 8193, 16385));
        assert!(!fits(8192, 12, 3, 8193, 16385));
        assert!(!fits(0, u128::MAX, 4, 1, 1));
        assert!(!detail_space(Path::new("/"), 1, 1));
        // A small snapshot can fit below 84 KiB. A large pair may not
        // fit even above that cutoff.
        assert!(fits(4096, 11, 4, 4096, 4096));
        assert!(!fits(4096, 22, 4, 32768, 65536));
    }
}
