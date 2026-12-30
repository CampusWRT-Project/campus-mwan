//! The selector is a non-preallocated hash element, atomically replaced by
//! the kernel under RCU. A fresh lookup is required at each generation fence.
use aya_ebpf::{
    macros::map,
    maps::{lpm_trie::Key, Array, HashMap, LpmTrie},
};
use mwan_common::{ipv4_to_lpm_key, GlobalConfig, PolicyRule, WanSchedule, WanState, MAX_WANS};

#[map]
static POLICY_SELECTOR: HashMap<u32, u64> = HashMap::with_max_entries(1, 1);
#[map]
pub static BANK_READERS: Array<u64> = Array::with_max_entries(2, 0);

#[inline(always)]
pub fn selector() -> u64 {
    match POLICY_SELECTOR.get_ptr(&0) {
        // SAFETY: RCU protects the aligned immutable element for this invocation.
        Some(p) => unsafe { core::ptr::read_volatile(p) },
        None => 0,
    }
}

#[map]
static GLOBAL_CFG0: Array<GlobalConfig> = Array::with_max_entries(1, 0);
#[map]
static WAN_TABLE0: Array<WanState> = Array::with_max_entries(MAX_WANS as u32, 0);
#[map]
static SCHEDULE0: Array<WanSchedule> = Array::with_max_entries(1, 0);
#[map]
static CLIENT_POLICY0: HashMap<u32, PolicyRule> = HashMap::with_max_entries(256, 0);
#[map]
static DST_POLICY0: LpmTrie<u32, PolicyRule> = LpmTrie::with_max_entries(1024, 1);

#[map]
static GLOBAL_CFG1: Array<GlobalConfig> = Array::with_max_entries(1, 0);
#[map]
static WAN_TABLE1: Array<WanState> = Array::with_max_entries(MAX_WANS as u32, 0);
#[map]
static SCHEDULE1: Array<WanSchedule> = Array::with_max_entries(1, 0);
#[map]
static CLIENT_POLICY1: HashMap<u32, PolicyRule> = HashMap::with_max_entries(256, 0);
#[map]
static DST_POLICY1: LpmTrie<u32, PolicyRule> = LpmTrie::with_max_entries(1024, 1);

#[inline(always)]
pub fn config(bank: u32) -> Option<GlobalConfig> {
    if bank == 0 {
        GLOBAL_CFG0.get(0)
    } else {
        GLOBAL_CFG1.get(0)
    }
    .copied()
}

#[inline(always)]
pub fn wan(bank: u32, slot: u32) -> Option<WanState> {
    if bank == 0 {
        WAN_TABLE0.get(slot)
    } else {
        WAN_TABLE1.get(slot)
    }
    .copied()
}

#[inline(always)]
pub fn schedule(bank: u32) -> Option<&'static WanSchedule> {
    if bank == 0 {
        SCHEDULE0.get(0)
    } else {
        SCHEDULE1.get(0)
    }
}

#[inline(always)]
pub fn client(bank: u32, src: u32) -> Option<PolicyRule> {
    let ptr = if bank == 0 {
        CLIENT_POLICY0.get_ptr(&src)
    } else {
        CLIENT_POLICY1.get_ptr(&src)
    }?;
    // SAFETY: The pinned bank cannot be reused until this invocation releases it.
    Some(unsafe { *ptr })
}

#[inline(always)]
pub fn prefix(bank: u32, dst: u32) -> Option<PolicyRule> {
    let key = Key::new(32, ipv4_to_lpm_key(dst));
    if bank == 0 {
        DST_POLICY0.get(&key)
    } else {
        DST_POLICY1.get(&key)
    }
    .copied()
}
