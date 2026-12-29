//! Match complete iproute2 fields. A priority alone does not identify a managed rule.
use super::{run_ip, LOCAL_OUT_RULE_PREF, WAN_RULE_PREF_BASE, WAN_SRC_RULE_PREF_BASE};
use crate::config::valid_table_id;
use mwan_common::{wan_slot_mark, MAX_WANS, MWAN_MARK_MASK};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::process::Command;

pub(super) fn read_ip_rules() -> Option<String> {
    match Command::new("ip")
        .args(["-4", "-N", "rule", "show"])
        .output()
    {
        Ok(out) if out.status.success() => Some(String::from_utf8_lossy(&out.stdout).into_owned()),
        Ok(out) => {
            eprintln!(
                "campus-mwan: ip rule show failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            None
        }
        Err(e) => {
            eprintln!("campus-mwan: ip rule show failed: {e}");
            None
        }
    }
}

fn field<'a>(line: &'a str, field: &str) -> Option<&'a str> {
    let mut words = line.split_whitespace();
    words.find(|&word| word == field)?;
    words.next()
}

fn priority(line: &str) -> Option<u32> {
    line.split_whitespace()
        .next()?
        .strip_suffix(':')?
        .parse()
        .ok()
}

fn table(line: &str) -> Option<u32> {
    field(line, "lookup")?.parse().ok()
}

fn mark_spec(mark: u32) -> String {
    format!("{mark:#x}/{MWAN_MARK_MASK:#x}")
}

pub(super) fn managed_rules(rules: &str) -> BTreeMap<u32, u32> {
    rules
        .lines()
        .filter_map(|line| {
            let slot = priority(line)?.checked_sub(WAN_RULE_PREF_BASE)?;
            let id = table(line)?;
            if slot >= MAX_WANS as u32
                || !valid_table_id(id)
                || field(line, "from") != Some("all")
                || field(line, "fwmark")? != mark_spec(wan_slot_mark(slot))
            {
                return None;
            }
            Some((slot, id))
        })
        .collect()
}

pub(super) fn has_suppress_rule(rules: &str, pref: u32) -> bool {
    rules.lines().any(|line| {
        priority(line) == Some(pref)
            && field(line, "from") == Some("all")
            && matches!(field(line, "lookup"), Some("main" | "254"))
            && field(line, "suppress_prefixlength") == Some("0")
    })
}

pub(super) fn has_fwmark_rule(rules: &str, pref: u32, fwmark: u32, id: u32) -> bool {
    let mark = mark_spec(fwmark);
    rules.lines().any(|line| {
        priority(line) == Some(pref)
            && field(line, "from") == Some("all")
            && field(line, "fwmark") == Some(&mark)
            && table(line) == Some(id)
    })
}

fn source_rules(rules: &str, pref: u32, id: u32) -> impl Iterator<Item = Ipv4Addr> + '_ {
    rules.lines().filter_map(move |line| {
        if priority(line) != Some(pref) || table(line) != Some(id) {
            return None;
        }
        let addr = field(line, "from")?;
        addr.strip_suffix("/32").unwrap_or(addr).parse().ok()
    })
}

pub(super) fn has_src_rule(rules: &str, pref: u32, ip: Ipv4Addr, id: u32) -> bool {
    source_rules(rules, pref, id).any(|addr| addr == ip)
}

pub(super) fn has_local_out_rule(rules: &str, pref: u32, id: u32) -> bool {
    rules.lines().any(|line| {
        priority(line) == Some(pref)
            && field(line, "from") == Some("all")
            && field(line, "iif") == Some("lo")
            && table(line) == Some(id)
    })
}

pub(super) fn remove_local_rule(id: u32) {
    run_ip(&[
        "rule",
        "del",
        "pref",
        &LOCAL_OUT_RULE_PREF.to_string(),
        "iif",
        "lo",
        "lookup",
        &id.to_string(),
    ]);
}

pub(super) fn remove_mark_rule(slot: u32, id: u32) {
    run_ip(&[
        "rule",
        "del",
        "pref",
        &(WAN_RULE_PREF_BASE + slot).to_string(),
        "fwmark",
        &mark_spec(wan_slot_mark(slot)),
        "lookup",
        &id.to_string(),
    ]);
}

pub(super) fn remove_source_rule(pref: u32, id: u32, ip: Ipv4Addr) {
    run_ip(&[
        "rule",
        "del",
        "pref",
        &pref.to_string(),
        "from",
        &ip.to_string(),
        "lookup",
        &id.to_string(),
    ]);
}

pub(super) fn sync_source_rule(rules: &str, pref: u32, id: u32, current: Option<Ipv4Addr>) {
    for ip in source_rules(rules, pref, id) {
        if Some(ip) != current {
            remove_source_rule(pref, id, ip);
        }
    }
    if let Some(ip) = current {
        if !has_src_rule(rules, pref, ip, id) {
            run_ip(&[
                "rule",
                "add",
                "pref",
                &pref.to_string(),
                "from",
                &ip.to_string(),
                "lookup",
                &id.to_string(),
            ]);
        }
    }
}

pub(super) fn remove_slot_rules(rules: &str, slot: u32, id: u32) {
    remove_mark_rule(slot, id);
    sync_source_rule(rules, WAN_SRC_RULE_PREF_BASE + slot, id, None);
    if has_local_out_rule(rules, LOCAL_OUT_RULE_PREF, id) {
        remove_local_rule(id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_recognizes_our_slot_mask_and_nonreserved_table() {
        let rules = "1000: from all fwmark 0x4000000/0xfc000000 lookup 10000\n\
                     1001: from all fwmark 0x4000000/0xfc000000 lookup 1001\n\
                     1002: from all fwmark 0xc000000/0xfc000000 lookup 254\n\
                     1003: from all fwmark 0x10000000/0xff000000 lookup 1003\n\
                     1100: from 192.0.2.5/32 lookup 10000\n\
                     1150: from all iif lo lookup 10000";
        assert_eq!(managed_rules(rules), BTreeMap::from([(0, 10000)]));
        assert!(!has_fwmark_rule(rules, 1000, wan_slot_mark(0), 1000));
        assert!(!has_local_out_rule(rules, 1150, 1000));
        let ip = Ipv4Addr::new(192, 0, 2, 5);
        assert!(has_src_rule(rules, 1100, ip, 10000));
        assert!(!has_src_rule(rules, 1100, ip, 1000));
    }
}
