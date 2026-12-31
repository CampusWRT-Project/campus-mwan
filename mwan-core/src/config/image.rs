//! Keep declaration order for receipts and canonical numeric order for map keys.
use super::{ClientPolicyEntry, LpmPolicyEntry};
use mwan_common::{ipv4_to_lpm_key, PolicyRule};

#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct RuleImage {
    pub lpm_rules: Vec<LpmPolicyEntry>,
    pub client_rules: Vec<ClientPolicyEntry>,
    clients: Vec<u16>,
    prefixes: Vec<u16>,
}

impl RuleImage {
    pub(super) fn index(&mut self) -> Result<(), String> {
        self.clients = (0..self.client_rules.len() as u16).collect();
        let client = |i: &u16| self.client_rules[*i as usize].ip_host;
        self.clients.sort_unstable_by_key(client);
        if self
            .clients
            .windows(2)
            .any(|w| client(&w[0]) == client(&w[1]))
        {
            return Err("duplicate client".into());
        }
        self.prefixes = (0..self.lpm_rules.len() as u16).collect();
        let key = |i: &u16| {
            let r = &self.lpm_rules[*i as usize];
            (r.prefix_len, ipv4_to_lpm_key(r.net_host))
        };
        self.prefixes.sort_unstable_by_key(key);
        if self.prefixes.windows(2).any(|w| key(&w[0]) == key(&w[1])) {
            return Err("duplicate CIDR".into());
        }
        Ok(())
    }
    pub(super) fn lpm_rules_by_specificity(&self) -> impl Iterator<Item = &LpmPolicyEntry> {
        self.prefixes
            .iter()
            .rev()
            .map(|i| &self.lpm_rules[*i as usize])
    }
    pub fn clients(&self) -> impl ExactSizeIterator<Item = (u32, PolicyRule)> + '_ {
        self.clients.iter().map(|&i| {
            let r = &self.client_rules[i as usize];
            (r.ip_host, r.rule)
        })
    }
    pub fn prefixes(&self) -> impl ExactSizeIterator<Item = (u32, u32, PolicyRule)> + '_ {
        self.prefixes.iter().map(|&i| {
            let r = &self.lpm_rules[i as usize];
            (r.prefix_len, ipv4_to_lpm_key(r.net_host), r.rule)
        })
    }
    pub fn client(&self, ip: u32) -> Option<&ClientPolicyEntry> {
        let at = self
            .clients
            .binary_search_by_key(&ip, |&i| self.client_rules[i as usize].ip_host)
            .ok()?;
        self.client_rules.get(self.clients[at] as usize)
    }
    pub fn exact(&self, len: u32, key: u32) -> Option<&LpmPolicyEntry> {
        let at = self
            .prefixes
            .binary_search_by_key(&(len, key), |&i| {
                let r = &self.lpm_rules[i as usize];
                (r.prefix_len, ipv4_to_lpm_key(r.net_host))
            })
            .ok()?;
        self.lpm_rules.get(self.prefixes[at] as usize)
    }
    pub fn longest(&self, ip: u32) -> Option<&LpmPolicyEntry> {
        (0..=32).rev().find_map(|len| {
            let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
            self.exact(len, ipv4_to_lpm_key(ip & mask))
        })
    }
}
