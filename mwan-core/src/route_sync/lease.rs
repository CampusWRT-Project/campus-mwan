//! Boot-scoped routing grant. Read while holding the shared owner lock.
use serde::Deserialize;
use std::{
    fs::OpenOptions,
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};

#[derive(Deserialize)]
struct Lease {
    schema_version: u32,
    boot_id: String,
    owner_generation: u32,
    owner: String,
    phase: String,
}

fn read() -> io::Result<Option<Lease>> {
    let path = std::env::var_os("CAMPUSWRT_OWNER_LEASE")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "/tmp/campuswrt/owner-lease.json".into());
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let m = file.metadata()?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.len() > 65536 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut buf = Vec::new();
    file.take(65537).read_to_end(&mut buf)?;
    if buf.len() as u64 != m.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(serde_json::from_slice(&buf)?))
}

pub(super) fn check(boot: &str, generation: &mut Option<u32>) -> Result<(), &'static str> {
    validate(read().map_err(|_| "owner_not_granted")?, boot, generation)
}

fn validate(
    lease: Option<Lease>,
    boot: &str,
    generation: &mut Option<u32>,
) -> Result<(), &'static str> {
    let Some(lease) = lease else {
        return if generation.is_none() {
            Ok(())
        } else {
            Err("owner_not_granted")
        };
    };
    if lease.schema_version != 1
        || lease.boot_id != boot
        || lease.owner_generation == 0
        || generation.is_some_and(|n| n > lease.owner_generation)
    {
        return Err("owner_not_granted");
    }
    *generation = Some(lease.owner_generation);
    if !matches!(lease.phase.as_str(), "active" | "activating") {
        return Err("owner_fenced");
    }
    if lease.owner != "mwan" {
        return Err("owner_not_granted");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fenced_foreign_or_withdrawn_grant_cannot_resume_a_transaction() {
        let lease = |id, owner: &str, phase: &str| {
            Some(Lease {
                schema_version: 1,
                boot_id: "boot".into(),
                owner_generation: id,
                owner: owner.into(),
                phase: phase.into(),
            })
        };
        let mut generation = None;
        let mut check = |lease| validate(lease, "boot", &mut generation);
        assert_eq!(check(None), Ok(()));
        assert_eq!(check(lease(1, "mwan", "active")), Ok(()));
        assert_eq!(check(lease(2, "mwan", "fenced")), Err("owner_fenced"));
        assert_eq!(check(lease(3, "guard", "active")), Err("owner_not_granted"));
        assert_eq!(check(lease(1, "mwan", "active")), Err("owner_not_granted"));
        assert_eq!(check(None), Err("owner_not_granted"));
        assert_eq!(check(lease(4, "mwan", "activating")), Ok(()));
    }
}
