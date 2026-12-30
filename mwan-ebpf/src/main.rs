#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![allow(
    internal_features,
    reason = "BPF lacks core AtomicU64, use the pinned nightly atomic add intrinsic for reader references"
)]

mod banks;
mod packet;

use aya_ebpf::{
    helpers::bpf_ktime_get_ns,
    macros::{classifier, map},
    maps::{LruHashMap, PerCpuArray},
    programs::TcContext,
};
use core::intrinsics::{atomic_xadd, AtomicOrdering};
use mwan_common::{
    wan_slot_mark, Affinity4, GlobalCounters, StickyEntry, WanCounters, WanState,
    CFG_FLAG_HAS_CLIENT_RULES, CFG_FLAG_HAS_LPM_RULES, CFG_FLAG_PRESERVE_MARK, MAX_WANS,
    MODE_LOWEST_RTT, MODE_WEIGHTED, MWAN_MARK_MASK, RULE_ACTION_MODE, RULE_ACTION_PIN, STICKY_DST,
    STICKY_NONE, STICKY_SRC, WEIGHT_TABLE_LEN,
};

const _: () = assert!(mwan_common::MWAN_EBPF_ABI_VERSION == 3);
// Continue the shared TCX / classic classifier chain.
const NEXT: i32 = -1;
#[map]
static STICKY_FLOW: LruHashMap<Affinity4, StickyEntry> = LruHashMap::with_max_entries(16384, 0);
#[map]
static GLOBAL_STATS: PerCpuArray<GlobalCounters> = PerCpuArray::with_max_entries(1, 0);
#[map]
static WAN_STATS: PerCpuArray<WanCounters> = PerCpuArray::with_max_entries(MAX_WANS as u32, 0);

#[inline(always)]
fn fmix32(mut h: u32) -> u32 {
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h
}

/// Pure-register Murmur3 fmix32 placement hash (
/// full bit-0..31 avalanche even under Linux >=5.19 even-step ephemeral ports).
#[inline(always)]
fn compute_sticky_hash(
    sticky_mode: u32,
    proto: u8,
    src_ip: u32,
    dst_ip: u32,
    sport_dport: u32,
) -> u32 {
    let mut h = src_ip ^ 0x9e37_79b9;
    if sticky_mode != STICKY_SRC {
        h = fmix32(h) ^ dst_ip;
        if sticky_mode != STICKY_DST {
            h = fmix32(h ^ (proto as u32)) ^ sport_dport;
        }
    }
    let out = fmix32(h);
    if out == 0 {
        1
    } else {
        out
    }
}

#[derive(Default)]
struct Decision {
    key: Affinity4,
    entry: StickyEntry,
    mark: u32,
    client: bool,
    prefix: bool,
    hit: bool,
    rerouted: bool,
    bypass: bool,
    elected: bool,
}

#[inline(always)]
fn available(bank: u32, slot: u32, count: u32) -> Option<WanState> {
    if slot >= count || count > MAX_WANS as u32 {
        return None;
    }
    banks::wan(bank, slot)
        .filter(|w| w.enabled != 0 && w.up != 0 && w.fwmark == wan_slot_mark(slot))
}

#[inline(always)]
fn choose(bank: u32, mode: u32, key: &Affinity4) -> Option<u32> {
    let s = banks::schedule(bank)?;
    Some(match mode {
        MODE_WEIGHTED if s.weighted_valid != 0 => {
            let ports = ((key.sport as u32) << 16) | key.dport as u32;
            let hash = compute_sticky_hash(key.mode as u32, key.proto, key.src, key.dst, ports);
            s.weighted_ring[hash as usize & (WEIGHT_TABLE_LEN - 1)] as u32
        }
        MODE_WEIGHTED => return None,
        MODE_LOWEST_RTT => s.best_lowest_rtt as u32,
        _ => s.best_failover as u32,
    })
}

#[inline(always)]
fn decide(sel: u64, p: &Affinity4, mark: u32, d: &mut Decision) -> Option<()> {
    let bank = sel as u32;
    let c = banks::config(bank)?;
    let count = c.wan_count;
    if c.generation != (sel >> 32) as u32 || c.enabled == 0 || count == 0 || count > MAX_WANS as u32
    {
        return None;
    }
    let code = (mark & MWAN_MARK_MASK) >> 26;
    if c.flags & CFG_FLAG_PRESERVE_MARK != 0
        && code > 0
        && code <= count
        && banks::wan(bank, code - 1)
            .is_some_and(|w| w.enabled != 0 && w.fwmark == (mark & MWAN_MARK_MASK))
    {
        return None;
    }
    let lan = c.lan_ip_host;
    let mask = c.lan_mask_host;
    if packet::is_local_or_multicast(p.src)
        || packet::is_local_or_multicast(p.dst)
        || (lan != 0 && (p.src == lan || p.dst == lan))
        || (mask != 0 && ((p.src ^ p.dst) & mask == 0 || (lan != 0 && (p.src ^ lan) & mask != 0)))
    {
        d.bypass = true;
        return None;
    }

    let mut policy_id = c.policy_id;
    let mut mode = c.default_mode;
    let mut rule = None;
    if c.flags & CFG_FLAG_HAS_CLIENT_RULES != 0 {
        rule = banks::client(bank, p.src);
        d.client = rule.is_some();
    }
    if rule.is_none() && c.flags & CFG_FLAG_HAS_LPM_RULES != 0 {
        rule = banks::prefix(bank, p.dst);
        d.prefix = rule.is_some();
    }
    if let Some(r) = rule {
        policy_id = r.policy_id;
        if r.action == RULE_ACTION_MODE {
            mode = r.mode;
        }
        if r.action == RULE_ACTION_PIN && r.wan_idx < count {
            if r.fallback == 0 || available(bank, r.wan_idx, count).is_some() {
                d.mark = wan_slot_mark(r.wan_idx);
                return Some(());
            }
            d.rerouted = true;
        }
    }
    d.elected = true;
    let key = p.normalized(c.sticky_mode, policy_id);
    if c.sticky_mode != STICKY_NONE && key.valid != 0 {
        d.key = key;
        // SAFETY: The monotonic clock helper takes no arguments and is available in TC.
        let now = unsafe { bpf_ktime_get_ns() };
        d.entry.last_seen_ns = now;
        d.entry.policy_id = policy_id;
        if let Some(ptr) = STICKY_FLOW.get_ptr(&key) {
            // SAFETY: Copy the complete value on lookup, before any other map operation.
            let prev = unsafe { *ptr };
            let age = now.saturating_sub(prev.last_seen_ns);
            if prev.policy_id == policy_id
                && prev.last_seen_ns <= now
                && (c.sticky_timeout_s == 0 || age <= c.sticky_timeout_s as u64 * 1_000_000_000)
            {
                if let Some(w) = available(bank, prev.slot, count) {
                    if w.path_epoch == prev.path_epoch && w.retain_existing != 0 {
                        d.hit = true;
                        d.mark = w.fwmark;
                        d.entry.slot = prev.slot;
                        d.entry.path_epoch = w.path_epoch;
                        return Some(());
                    }
                }
                d.rerouted = true;
            }
        }
    }
    let slot = choose(bank, mode, &key)?;
    let w = available(bank, slot, count)?;
    if w.accept_new == 0 {
        return None;
    }
    d.mark = w.fwmark;
    d.entry.slot = slot;
    d.entry.path_epoch = w.path_epoch;
    Some(())
}

#[inline(always)]
fn commit(ctx: &TcContext, d: &Decision) {
    let Some(ptr) = GLOBAL_STATS.get_ptr_mut(0) else {
        return;
    };
    // SAFETY: Per-CPU array storage is exclusive to this non-sleeping TC invocation.
    let g = unsafe { &mut *ptr };
    g.bypassed_local += d.bypass as u64;
    g.client_hits += d.client as u64;
    g.lpm_hits += d.prefix as u64;
    g.sticky_hits += d.hit as u64;
    g.sticky_misses += (d.elected && !d.hit) as u64;
    g.failover_reroutes += d.rerouted as u64;
    if d.mark == 0 {
        g.no_wan_up += d.elected as u64;
        return;
    }
    if d.key.valid != 0 && STICKY_FLOW.insert(&d.key, &d.entry, 0).is_err() {
        g.sticky_write_errors += 1;
    }
    let len = ctx.len() as u64;
    // SAFETY: TC owns a live writable skb mark. Replace only the route scalar.
    unsafe {
        (*ctx.skb.skb).mark = ((*ctx.skb.skb).mark & !MWAN_MARK_MASK) | (d.mark & MWAN_MARK_MASK);
    }
    g.total_pkts += 1;
    g.total_bytes += len;
    if let Some(ws) = WAN_STATS.get_ptr_mut((d.mark >> 26).wrapping_sub(1)) {
        // SAFETY: The per-CPU lookup verified this slot, which is never replaced.
        unsafe {
            (*ws).pkts += 1;
            (*ws).bytes += len;
            (*ws).sticky_hits += d.hit as u64;
            (*ws).failover_reroutes += d.rerouted as u64;
        }
    }
}

#[inline(always)]
fn attempt(ctx: &TcContext, p: &Affinity4) -> bool {
    let sel = banks::selector();
    let Some(readers) = banks::BANK_READERS.get_ptr_mut(sel as u32) else {
        return false;
    };
    // SAFETY: The aligned u64 is shared only through atomic additions. A late
    // acquisition must recheck the full generation before touching the bank.
    unsafe {
        atomic_xadd::<u64, u64, { AtomicOrdering::SeqCst }>(readers, 1);
    }
    let mut coherent = false;
    if sel != 0 && banks::selector() == sel {
        let mut d = Decision::default();
        // SAFETY: The TC skb is live for the duration of this invocation.
        let mark = unsafe { (*ctx.skb.skb).mark };
        decide(sel, p, mark, &mut d);
        if banks::selector() == sel {
            commit(ctx, &d);
            coherent = true;
        }
    }
    // SAFETY: The fixed array entry remains valid. Balance the single acquire on all paths.
    unsafe {
        atomic_xadd::<u64, u64, { AtomicOrdering::SeqCst }>(readers, u64::MAX);
    }
    coherent
}

#[classifier]
pub fn mwan_lan_ingress(ctx: TcContext) -> i32 {
    if let Some(p) = packet::parse(&ctx) {
        if !attempt(&ctx, &p) && !attempt(&ctx, &p) {
            if let Some(g) = GLOBAL_STATS.get_ptr_mut(0) {
                // SAFETY: Checked per-CPU storage outlives this counter update.
                unsafe {
                    (*g).selector_mismatches += 1;
                }
            }
        }
    }
    NEXT
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
