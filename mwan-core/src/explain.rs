//! Private synthetic cold election. There is deliberately no map handle here.
use crate::config::{mode_name, LoadedConfig};
use crate::stats_export::WanRuntimeState;
use mwan_common::{
    WanSchedule, CFG_FLAG_PRESERVE_MARK, MODE_LOWEST_RTT, MODE_WEIGHTED, MWAN_MARK_MASK,
    RULE_ACTION_MODE, RULE_ACTION_PIN, STICKY_DST, STICKY_NONE, STICKY_SRC,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    generation: u32,
    family: u8,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    sport: Option<u16>,
    dport: Option<u16>,
    fragment: Option<bool>,
    mark: Option<u32>,
}

fn mix(mut h: u32) -> u32 {
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^ (h >> 16)
}

fn election(
    cfg: &LoadedConfig,
    rt: &[WanRuntimeState],
    sched: &WanSchedule,
    generation: u32,
    q: Query,
) -> Result<Value, &'static str> {
    if q.generation != generation || q.family != 4 || q.sport.is_some() != q.dport.is_some() {
        return Err("invalid_query");
    }
    let src = u32::from(q.src);
    let dst = u32::from(q.dst);
    let g = cfg.global;
    let local = |ip: u32| matches!(ip >> 24, 0 | 127 | 224..=255);
    let mark = q.mark.unwrap_or_default() & MWAN_MARK_MASK;
    let code = mark >> 26;
    let preserved = g.flags & CFG_FLAG_PRESERVE_MARK != 0
        && code > 0
        && code <= g.wan_count
        && cfg
            .wans
            .iter()
            .any(|w| w.enabled && w.slot == code - 1 && w.fwmark == mark);
    let bypass = g.enabled == 0
        || g.wan_count == 0
        || local(src)
        || local(dst)
        || preserved
        || (g.lan_ip_host != 0 && (src == g.lan_ip_host || dst == g.lan_ip_host))
        || (g.lan_mask_host != 0
            && ((src ^ dst) & g.lan_mask_host == 0
                || (g.lan_ip_host != 0 && (src ^ g.lan_ip_host) & g.lan_mask_host != 0)));
    if bypass {
        return Ok(
            json!({"basis":"synthetic","gen":generation,"coverage":"bypass","preserved_mark":preserved,"simulated_slot":null,"actual_sticky":"unknown"}),
        );
    }
    let client = cfg.client(src);
    let prefix = if client.is_none() {
        cfg.longest(dst)
    } else {
        None
    };
    let rule = client
        .map(|c| c.rule)
        .or_else(|| prefix.map(|p| p.rule))
        .unwrap_or_default();
    let mode = if rule.action == RULE_ACTION_MODE {
        rule.mode
    } else {
        g.default_mode
    };
    let pin = (rule.action == RULE_ACTION_PIN).then_some(rule.wan_idx);
    let pinned = pin.filter(|i| {
        rule.fallback == 0
            || cfg
                .wans
                .iter()
                .position(|w| w.slot == *i)
                .and_then(|n| rt.get(n))
                .is_some_and(|r| r.state.is_up())
    });
    let ports = matches!(q.protocol, 6 | 17) && !q.fragment.unwrap_or(false) && q.sport.is_some();
    let flow_valid = !q.fragment.unwrap_or(false) && (!matches!(q.protocol, 6 | 17) || ports);
    let sticky_valid = matches!(g.sticky_mode, STICKY_SRC | STICKY_DST) || flow_valid;
    let mut h = src ^ 0x9e37_79b9;
    if g.sticky_mode != STICKY_SRC {
        h = mix(h) ^ dst;
        if g.sticky_mode != STICKY_DST {
            let pair = if ports {
                u32::from(q.sport.unwrap_or(0)) << 16 | u32::from(q.dport.unwrap_or(0))
            } else {
                0
            };
            h = mix(h ^ u32::from(q.protocol)) ^ pair;
        }
    }
    let bucket = (mix(h).max(1) as usize) & 127;
    let slot = pinned
        .or_else(|| match mode {
            MODE_WEIGHTED => {
                (sched.weighted_valid != 0).then_some(u32::from(sched.weighted_ring[bucket]))
            }
            MODE_LOWEST_RTT => sched.best_lowest_rtt.try_into().ok(),
            _ => sched.best_failover.try_into().ok(),
        })
        .and_then(|i| cfg.wans.iter().find(|w| w.slot == i));
    Ok(
        json!({"basis":"synthetic_miss","gen":generation,"rule_id":if client.is_some(){"client"}else if prefix.is_some(){"lpm"}else{"global"},
        "matched_prefix":prefix.filter(|_|client.is_none()).map(|p|&p.cidr_str),"mode":mode_name(mode),"pin":pin,"fallback":pin.map(|_|rule.fallback!=0),
        "sticky_possible":pinned.is_none()&&g.sticky_mode!=STICKY_NONE&&sticky_valid,"actual_sticky":"unknown","bucket":bucket,
        "conditional":!flow_valid && matches!(q.protocol,6|17) && !q.fragment.unwrap_or(false),
        "fallback_used":pin.is_some()&&pinned.is_none(),"mark_only":pinned.is_some() && rule.fallback==0,
        "reachable":slot.and_then(|w|cfg.wans.iter().position(|p|p.slot==w.slot)).and_then(|i|rt.get(i)).map(|r|r.state.is_up()),
        "simulated_slot":slot.map(|w|w.slot),"table":slot.map(|w|w.table_id),"guard":cfg.manage_routes,
        "coverage":if ports{"ipv4"}else{"ipv4_ports_unavailable"},"traffic_verified":false}),
    )
}

pub fn listen(dir: &Path) -> io::Result<UnixListener> {
    let path = dir.join("explain.sock");
    crate::stats_export::remove_if_present(&path)?;
    let listener = UnixListener::bind(path)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

pub fn serve(
    listener: &UnixListener,
    cfg: &LoadedConfig,
    rt: &[WanRuntimeState],
    sched: &WanSchedule,
    generation: Option<u32>,
) -> io::Result<()> {
    let mut stream = match listener.accept() {
        Ok((s, _)) => s,
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
        Err(e) => return Err(e),
    };
    let timeout = Some(Duration::from_millis(20));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    let mut buf = [0; 1025];
    let n = stream.read(&mut buf)?;
    let result = if n <= 1024 {
        generation
            .zip(serde_json::from_slice(&buf[..n]).ok())
            .and_then(|(g, q)| election(cfg, rt, sched, g, q).ok())
    } else {
        None
    };
    stream.write_all(
        result
            .unwrap_or_else(|| json!({"error":"invalid_or_unverified"}))
            .to_string()
            .as_bytes(),
    )
}

pub fn client(dir: &Path, query: &str) -> io::Result<()> {
    if query.len() > 1024 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut stream = UnixStream::connect(dir.join("explain.sock"))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(query.as_bytes())?;
    let mut reply = String::new();
    stream.take(8193).read_to_string(&mut reply)?;
    let value: Value = serde_json::from_str(&reply)?;
    println!("{value}");
    if !value["error"].is_null() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prober::LinkState;
    #[test]
    fn client_over_prefix_strict_fallback_and_ring() {
        let mut c=crate::config::parse_config_str("mode=weighted\nwan a eth1 1 1 1000 none - 2000 1000 3 2\nwan b eth2 1 2 1001 none - 2000 1000 3 2\nclient 192.168.1.5 pin b 0\nlpm 203.0.113.0/24 pin a 0").unwrap();
        let rt = [
            WanRuntimeState::new(LinkState::Up),
            WanRuntimeState::new(LinkState::Down),
        ];
        let schedule = WanSchedule {
            weighted_valid: 1,
            ..Default::default()
        };
        let query = || Query {
            generation: 1,
            family: 4,
            src: "192.168.1.5".parse().unwrap(),
            dst: "203.0.113.9".parse().unwrap(),
            protocol: 6,
            sport: Some(1234),
            dport: Some(80),
            mark: None,
            fragment: None,
        };
        let choose = |c: &LoadedConfig| election(c, &rt, &schedule, 1, query()).unwrap();
        assert_eq!(choose(&c)["simulated_slot"], 1);
        std::sync::Arc::make_mut(&mut c.rules).client_rules[0]
            .rule
            .fallback = 1;
        assert_eq!(choose(&c)["simulated_slot"], 0);
        c = crate::config::parse_config_str(
            "wan a eth1 1 1 1000 none - 2000 1000 3 2\nlpm 203.0.113.0/24 pin a 0",
        )
        .unwrap();
        assert_eq!(choose(&c)["matched_prefix"], "203.0.113.0/24");
        c.rules = Default::default();
        assert_eq!(choose(&c)["actual_sticky"], "unknown");
        assert!(election(&c, &rt, &schedule, 2, query()).is_err());
    }

    #[test]
    fn sparse_preservation_includes_down_and_normalizes_fragments() {
        let mut cfg = crate::config::parse_config_str(
            "preserve_mark=1\nwan a eth1 1 1 1001 none - 2000 1000 3 2",
        )
        .unwrap();
        cfg.global.wan_count = 2;
        cfg.wans[0].slot = 1;
        cfg.wans[0].fwmark = mwan_common::wan_slot_mark(1);
        let rt = [WanRuntimeState::new(LinkState::Down)];
        for mode in [
            STICKY_SRC,
            STICKY_DST,
            mwan_common::STICKY_FLOW,
            STICKY_NONE,
        ] {
            cfg.global.sticky_mode = mode;
            for code in 0..64 {
                let q = Query {
                    generation: 1,
                    family: 4,
                    src: "10.0.0.3".parse().unwrap(),
                    dst: "203.0.113.9".parse().unwrap(),
                    protocol: 6,
                    sport: None,
                    dport: None,
                    mark: Some((code << 26) | 0x123),
                    fragment: Some(true),
                };
                let result = election(&cfg, &rt, &WanSchedule::default(), 1, q).unwrap();
                assert_eq!(result["coverage"] == "bypass", code == 2);
                if code != 2 {
                    assert_eq!(
                        result["sticky_possible"],
                        matches!(mode, STICKY_SRC | STICKY_DST)
                    );
                }
            }
        }
    }
}
