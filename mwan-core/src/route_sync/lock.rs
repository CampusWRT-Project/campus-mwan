//! Contract 1. The private receipt writer lock never substitutes for these locks.
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// A route transaction owns both descriptors, released in reverse order.
pub struct RouteLock {
    _route: File,
    generation: Option<u32>,
    _owner: File,
}

fn exclusive(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    file.try_lock()?;
    Ok(file)
}

impl RouteLock {
    fn attempt(dir: &Path) -> io::Result<Self> {
        // Never retain the owner lock while waiting for a route writer.
        let owner = exclusive(&dir.join("campuswrt-owner.lock"))?;
        let route = exclusive(&dir.join("campusmwan-route.lock"))?;
        Ok(Self {
            _route: route,
            generation: None,
            _owner: owner,
        })
    }

    pub fn admit(
        cfg: &super::LoadedConfig,
        op: &mut crate::receipt::Operations,
    ) -> Result<Self, &'static str> {
        Self::acquire(cfg, op).inspect_err(|code| {
            op.fail(
                if code.starts_with("lock_") {
                    "failed"
                } else {
                    "rejected"
                },
                code,
            )
        })
    }

    // No caller gets a usable transaction until lease and budget pass
    // with both shared locks held, including shutdown and retry paths.
    pub fn acquire(
        cfg: &super::LoadedConfig,
        op: &mut crate::receipt::Operations,
    ) -> Result<Self, &'static str> {
        let mut lock = Self::lock_pair()?;
        op.check_grant(super::lease::check)?;
        lock.generation = op.grant();
        crate::config::check_budget(cfg, &op.boot)?;
        Ok(lock)
    }

    pub(super) fn revalidate_grant(&self, boot: &str) -> Result<Option<u32>, &'static str> {
        let mut generation = self.generation;
        super::lease::check(boot, &mut generation)?;
        if generation != self.generation {
            return Err("owner_changed");
        }
        Ok(generation)
    }

    fn lock_pair() -> Result<Self, &'static str> {
        let dir = std::env::var_os("CAMPUSWRT_LOCK_DIR")
            .filter(|s| !s.is_empty())
            .map_or_else(|| PathBuf::from("/var/lock"), PathBuf::from);
        let deadline = Instant::now() + Duration::from_secs(2);
        if !dir.is_dir() {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .or_else(|e| if dir.is_dir() { Ok(()) } else { Err(e) })
                .map_err(|e| {
                    eprintln!("campus-mwan: lock directory {}: {e}", dir.display());
                    "lock_error"
                })?;
        }
        while Instant::now() < deadline {
            match Self::attempt(&dir) {
                Ok(guard) => return Ok(guard),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    std::thread::sleep(remaining.min(Duration::from_millis(25)));
                }
                Err(e) => {
                    eprintln!("campus-mwan: route locking in {}: {e}", dir.display());
                    return Err("lock_error");
                }
            }
        }
        Err("lock_busy")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contention_on_either_lock_prevents_transaction_and_releases_owner() {
        let dir = std::env::temp_dir().join(format!("mwan-lock-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let owner = dir.join("campuswrt-owner.lock");
        let route = dir.join("campusmwan-route.lock");
        for path in [&owner, &route] {
            let held = exclusive(path).unwrap();
            assert!(
                matches!(RouteLock::attempt(&dir), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
            );
            if path == &route {
                drop(exclusive(&owner).unwrap());
            }
            drop(held);
        }
        drop(RouteLock::attempt(&dir).unwrap());
        std::fs::remove_file(owner).unwrap();
        std::fs::remove_file(route).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
