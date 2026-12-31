//! Submit one atomic batch per private table. Check complete stateless
//! readback, including hook order and every predicate, before proceeding.
use super::{command::bounded_output, LoadedConfig};
use std::{collections::BTreeSet, net::Ipv4Addr, process::Command};

fn nft(args: &[&str]) -> Result<String, String> {
    let out = bounded_output(Command::new("nft").args(args)).map_err(|e| e.to_string())?;
    if !out.status.success() || !out.stderr.is_empty() {
        return Err(format!("nft: {}", String::from_utf8_lossy(&out.stderr)));
    }
    String::from_utf8(out.stdout).map_err(|e| e.to_string())
}

#[derive(Default)]
pub(super) struct Table {
    name: &'static str,
    expected: String,
}

fn normalize(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl Table {
    pub fn verify(&self) -> Result<(), String> {
        if !self.expected.is_empty() {
            let actual = normalize(&nft(&["-s", "-y", "list", "table", "inet", self.name])?);
            if actual != self.expected {
                return Err(format!("nft {} readback mismatch: {actual}", self.name));
            }
        }
        Ok(())
    }
    pub fn remove(&mut self) -> Result<(), String> {
        if !self.expected.is_empty() {
            self.verify()?;
            nft(&["delete", "table", "inet", self.name])?;
            let tables = nft(&["list", "tables"])?;
            if tables
                .lines()
                .any(|line| line.split_whitespace().eq(["table", "inet", self.name]))
            {
                return Err("nft fence removal not confirmed".into());
            }
            self.expected.clear();
        }
        Ok(())
    }
    fn replace(
        &mut self,
        name: &'static str,
        chains: [(&str, &str, Vec<String>); 2],
    ) -> Result<(), String> {
        let mut commands = format!("create table inet {name}\n");
        let mut expected = format!("table inet {name} {{ ");
        for (chain, hook, rules) in chains {
            let attrs = format!("type {hook}; policy accept;");
            commands.push_str(&format!("add chain inet {name} {chain} {{ {attrs} }}\n"));
            expected.push_str(&format!("chain {chain} {{ {attrs} "));
            for rule in rules {
                commands.push_str(&format!("add rule inet {name} {chain} {rule}\n"));
                // nft folds the assigned scalar into the AND mask. Both forms
                // clear every other routing bit and keep all low bits.
                let mut rendered = rule.clone();
                if let Some((_, bits)) = rule.rsplit_once(" | 0x") {
                    let mark = u32::from_str_radix(bits, 16).map_err(|e| e.to_string())?;
                    rendered = rule
                        .replace("(ct mark", "ct mark")
                        .replace("(meta mark", "meta mark")
                        .replace("0x03ffffff)", &format!("{:#010x}", 0x03ffffff | mark));
                }
                expected.push_str(&rendered);
                expected.push(' ');
            }
            expected.push_str("} ");
        }
        expected.push('}');
        self.verify()?;
        if self.expected == expected {
            return Ok(());
        }
        if !self.expected.is_empty() {
            commands.insert_str(0, &format!("delete table inet {name}\n"));
        }
        nft(&[&commands])?;
        self.name = name;
        self.expected = expected;
        self.verify()
    }

    pub fn symmetry(&mut self, cfg: &LoadedConfig, lan: &str) -> Result<(), String> {
        if !cfg.symmetric_return {
            return self.remove();
        }
        let mut ingress = Vec::new();
        let mut local = Vec::new();
        for w in &cfg.wans {
            if w.dev == lan || w.dev == "lo" {
                return Err("ambiguous WAN for symmetric return".into());
            }
            let mark = w.fwmark;
            let mask = cfg.global.lan_mask_host;
            let net = Ipv4Addr::from(cfg.global.lan_ip_host & mask);
            let (filter, exclude) = if mask != 0 && !net.is_unspecified() {
                let cidr = if mask == u32::MAX {
                    net.to_string()
                } else {
                    format!("{net}/{}", mask.count_ones())
                };
                (
                    format!("ip saddr != {cidr}"),
                    format!("ct original ip saddr != {cidr} "),
                )
            } else {
                ("meta nfproto ipv4".into(), String::new())
            };
            ingress.push(format!("iifname \"{}\" ct zone 0 ct direction original ct state new {filter} counter ct mark set (ct mark & 0x03ffffff) | {mark:#010x}",w.dev));
            let restore=format!("ct zone 0 ct direction reply {exclude}ct mark & 0xfc000000 == {mark:#010x} counter meta mark set (meta mark & 0x03ffffff) | {mark:#010x}");
            ingress.push(format!("meta nfproto ipv4 iifname \"{lan}\" {restore}"));
            local.push(format!("meta nfproto ipv4 {restore}"));
        }
        self.replace(
            "campusmwan_sym",
            [
                (
                    "ingress_route",
                    "filter hook prerouting priority -160",
                    ingress,
                ),
                ("out_route", "route hook output priority -160", local),
            ],
        )
    }

    pub fn fence(
        &mut self,
        cfg: &LoadedConfig,
        down: &BTreeSet<u32>,
        lan: &str,
    ) -> Result<(), String> {
        if down.is_empty() {
            return self.remove();
        }
        let mut forward = Vec::new();
        let mut output = Vec::new();
        for w in cfg.wans.iter().filter(|w| down.contains(&w.slot)) {
            let matcher = format!("meta mark & 0xfc000000 == {:#010x}", w.fwmark);
            let drop = format!("meta nfproto ipv4 {matcher} counter drop");
            forward.push(drop.clone());
            for ip in w.probe_addresses() {
                output.push(format!(
                    "{matcher} oifname \"{}\" ip daddr {ip} counter return",
                    w.dev
                ));
            }
            output.push(drop);
        }
        if cfg.wans.iter().all(|w| down.contains(&w.slot)) {
            forward.push(format!("meta nfproto ipv4 iifname \"{lan}\" counter drop"));
        }
        self.replace(
            "campusmwan_fence",
            [
                (
                    "forward_guard",
                    "filter hook forward priority -190",
                    forward,
                ),
                ("local_guard", "filter hook output priority -140", output),
            ],
        )
    }
}
