//! Guard publishes at most 4096 bytes by atomic rename. A grant is boot-local.
use super::LoadedConfig;
use serde_json::Value;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;

fn read_budget() -> io::Result<Option<Value>> {
    let path = std::env::var_os("CAMPUSWRT_BUDGET_FILE")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/tmp/campuswrt/budget.json".into());
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut buf = Vec::new();
    file.take(4097).read_to_end(&mut buf)?;
    if buf.len() > 4096 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(serde_json::from_slice(&buf)?))
}

fn enforce(cfg: &LoadedConfig, grant: &Value, boot: &str) -> Result<(), &'static str> {
    if grant["schema_version"] != 1 || grant["boot_id"] != boot {
        return Ok(());
    }
    let limit = grant["limits"]["mwan_lines"]
        .as_u64()
        .ok_or("invalid_budget")?;
    if cfg.wans.len() as u64 > limit {
        return Err("budget_exceeded");
    }
    Ok(())
}

pub fn check_budget(cfg: &LoadedConfig, boot: &str) -> Result<(), &'static str> {
    if let Some(grant) = read_budget().map_err(|e| {
        eprintln!("campus-mwan: cannot read board budget: {e}");
        "invalid_budget"
    })? {
        enforce(cfg, &grant, boot)?;
    }
    Ok(())
}

pub fn probe_limit(boot: &str) -> Result<usize, &'static str> {
    let Some(grant) = read_budget().map_err(|_| "invalid_budget")? else {
        return Ok(48);
    };
    if grant["schema_version"] != 1 || grant["boot_id"] != boot {
        return Ok(48);
    }
    match grant["limits"]["mwan_lines"]
        .as_u64()
        .ok_or("invalid_budget")?
    {
        0..=4 => Ok(8),
        5..=12 => Ok(24),
        _ => Ok(48),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_current_v1_grant_limits_the_plan() {
        let mut policy = String::new();
        for n in 1..=24 {
            policy.push_str(&format!(
                "wan w{n} eth{n} 1 10 {} none - 1000 500 3 2 -\n",
                999 + n
            ));
            let cfg = crate::config::parse_config_str(&policy).unwrap();
            for limit in [4, 12, 24] {
                let mut grant =
                    json!({"schema_version":1,"boot_id":"current","limits":{"mwan_lines":limit}});
                let expected = if n > limit {
                    Err("budget_exceeded")
                } else {
                    Ok(())
                };
                assert_eq!(enforce(&cfg, &grant, "current"), expected);
                assert_eq!(enforce(&cfg, &grant, "other"), Ok(()));
                grant["schema_version"] = json!(2);
                assert_eq!(enforce(&cfg, &grant, "current"), Ok(()));
            }
        }
    }
}
