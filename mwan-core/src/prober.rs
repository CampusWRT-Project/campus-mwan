mod socket;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::config::{ProbeMode, WanConfig};

const LOSS_WINDOW_SIZE: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkState {
    Up,
    Down,
}

impl LinkState {
    pub fn is_up(self) -> bool {
        self == Self::Up
    }
}

static NEXT_GENERATION: AtomicU32 = AtomicU32::new(1);

#[derive(Clone, Copy, Debug)]
pub struct Sample {
    pub collected: Instant,
    pub generation: u32,
    pub target: u8,
    pub raw_us: u32,
}

pub fn freshness(w: &WanConfig) -> Duration {
    Duration::from_millis(3 * w.interval_ms + w.timeout_ms)
}

#[derive(Clone, Debug)]
pub struct HealthUpdate {
    pub generation: u32,
    pub positive: Option<Sample>,
    pub service: &'static str,
    pub cancelled: usize,
    pub link: &'static str,
    pub slot: u32,
    pub state: LinkState,
    pub rtt_us: u32,
    pub loss_pct: f64,
}

#[derive(Clone, Debug)]
pub struct HealthStateMachine {
    state: LinkState,
    consec_fail: u32,
    consec_ok: u32,
    down_count: u32,
    up_count: u32,
    ewma_rtt_us: u32,
    window: [bool; LOSS_WINDOW_SIZE],
    window_idx: usize,
    window_len: usize,
}

impl HealthStateMachine {
    pub fn new(state: LinkState, down_count: u32, up_count: u32) -> Self {
        Self {
            state,
            consec_fail: 0,
            consec_ok: 0,
            down_count: down_count.max(1),
            up_count: up_count.max(1),
            ewma_rtt_us: 0,
            window: [true; LOSS_WINDOW_SIZE],
            window_idx: 0,
            window_len: 0,
        }
    }

    fn begin_round(&mut self, generation: &mut u32, current: u32, positive: &mut Option<Sample>) {
        if *generation != current {
            *generation = current;
            self.state = LinkState::Down;
            self.consec_ok = 0;
            self.ewma_rtt_us = 0;
            *positive = None;
        }
    }

    fn expire(&mut self, last: &mut Option<Sample>, now: Instant, age: Duration) {
        if last.is_some_and(|s| now.saturating_duration_since(s.collected) >= age) {
            self.ewma_rtt_us = 0;
            *last = None;
        }
    }

    /// Records one probe outcome; returns `true` if `is_up` transitioned.
    pub fn record(&mut self, sample: Option<u32>) -> bool {
        self.window[self.window_idx] = sample.is_some();
        self.window_idx = (self.window_idx + 1) % LOSS_WINDOW_SIZE;
        if self.window_len < LOSS_WINDOW_SIZE {
            self.window_len += 1;
        }

        let prev = self.state;
        if let Some(rtt_us) = sample {
            self.consec_fail = 0;
            self.consec_ok = self.consec_ok.saturating_add(1);
            if rtt_us > 0 {
                if self.ewma_rtt_us == 0 {
                    self.ewma_rtt_us = rtt_us;
                } else {
                    // alpha = 0.25 EWMA smoothing
                    self.ewma_rtt_us = ((self.ewma_rtt_us as u64 * 3 + rtt_us as u64) / 4) as u32;
                }
            }
            if !self.state.is_up() && self.consec_ok >= self.up_count {
                self.state = LinkState::Up;
            }
        } else {
            self.consec_ok = 0;
            self.consec_fail = self.consec_fail.saturating_add(1);
            if self.state.is_up() && self.consec_fail >= self.down_count {
                self.state = LinkState::Down;
            }
        }

        self.state != prev
    }

    pub fn rtt_us(&self) -> u32 {
        self.ewma_rtt_us
    }

    pub fn loss_pct(&self) -> f64 {
        if self.window_len == 0 {
            return 0.0;
        }
        let fails = self.window[..self.window_len]
            .iter()
            .filter(|&&ok| !ok)
            .count();
        (fails as f64) * 100.0 / (self.window_len as f64)
    }
}

#[derive(Default)]
struct Service {
    adverse: u8,
    good: u8,
    quarantined: Option<&'static str>,
}

enum Window {
    Exact,
    Incomplete,
    Adverse(usize),
}
impl Service {
    fn observe(&mut self, observation: Window) -> &'static str {
        if matches!(observation, Window::Exact) {
            self.adverse = 0;
            self.good = self.good.saturating_add(1);
            if self.good >= 2 {
                self.quarantined = None;
            }
            return self.quarantined.unwrap_or("usable");
        }
        self.good = 0;
        let Window::Adverse(portals) = observation else {
            self.adverse = 0;
            return self.quarantined.unwrap_or("unmeasured");
        };
        self.adverse = self.adverse.saturating_add(1);
        if self.adverse >= 3 {
            self.quarantined = Some(if portals >= 2 {
                "captive_suspected"
            } else {
                "unavailable"
            })
        }
        self.quarantined.unwrap_or("suspect")
    }
}

trait ProbeRound {
    fn elapsed(&self) -> Duration;
    fn pending(&self) -> bool;
    fn launch(&mut self, index: usize, target: &str);
    fn wait(&mut self, timeout: Duration) -> Option<u32>;
}

fn probe_wan_once(
    wan: &WanConfig,
    seq: u16,
    state: LinkState,
    stop: &AtomicBool,
    round: &mut impl ProbeRound,
) -> Option<u32> {
    let count = wan.targets.len();
    if wan.probe_mode == ProbeMode::None || count == 0 {
        return Some(0);
    }
    let budget = Duration::from_millis(wan.timeout_ms);
    // Recovery needs consecutive successes. Give every in-flight alternate
    // the full round budget, even when the rotating primary stays silent.
    let stagger = if state.is_up() {
        (budget / 2 / count as u32).min(Duration::from_millis(100))
    } else {
        Duration::ZERO
    };
    let mut launched = 0;
    while !stop.load(Ordering::Relaxed) {
        let now = round.elapsed();
        if now >= budget {
            break;
        }
        let mut until = budget;
        if launched < count {
            let next = stagger * launched as u32;
            if now >= next || !round.pending() {
                let index = (usize::from(seq) + launched) % count;
                round.launch(index, &wan.targets[index]);
                launched += 1;
                continue;
            }
            until = next;
        } else if !round.pending() {
            break;
        }
        if let Some(rtt) = round.wait((until - now).min(Duration::from_millis(100))) {
            return (round.elapsed() <= budget && !stop.load(Ordering::Relaxed)).then_some(rtt);
        }
    }
    None
}

type Pending = Mutex<VecDeque<HealthUpdate>>;

// Two pending states per worker keep the original 2 * MAX_WANS bound.
// A repeat can replace only the tail. A new edge waits for space or retirement.
fn publish(
    queue: &Pending,
    tx: &mpsc::SyncSender<()>,
    update: HealthUpdate,
    stop: &AtomicBool,
) -> bool {
    loop {
        let mut pending = queue.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(last) = pending.back_mut().filter(|last| last.state == update.state) {
            *last = update;
        } else if pending.len() < 2 {
            pending.push_back(update);
        } else {
            drop(pending);
            if stop.load(Ordering::Relaxed) {
                return false;
            }
            thread::park_timeout(Duration::from_millis(50));
            continue;
        }
        drop(pending);
        return !matches!(tx.try_send(()), Err(mpsc::TrySendError::Disconnected(())));
    }
}

pub fn needs_probe(w: &WanConfig) -> bool {
    w.enabled && w.probe_mode != ProbeMode::None && !w.targets.is_empty()
}

pub fn same_probe(a: &WanConfig, b: &WanConfig) -> bool {
    a.slot == b.slot
        && a.line_id == b.line_id
        && a.ifindex == b.ifindex
        && a.resolved == b.resolved
        && a.name == b.name
        && a.dev == b.dev
        && a.enabled == b.enabled
        && a.fwmark == b.fwmark
        && a.table_id == b.table_id
        && a.path_epoch == b.path_epoch
        && a.sentinel == b.sentinel
        && a.gateway == b.gateway
        && a.probe_mode == b.probe_mode
        && a.targets == b.targets
        && a.interval_ms == b.interval_ms
        && a.timeout_ms == b.timeout_ms
        && a.down_count == b.down_count
        && a.up_count == b.up_count
}

pub struct Reuse([u8; mwan_common::MAX_WANS]);
impl Reuse {
    pub fn new(old: &[WanConfig]) -> Self {
        let mut slots = [u8::MAX; mwan_common::MAX_WANS];
        for (i, w) in old.iter().enumerate() {
            slots[w.slot as usize] = i as u8;
        }
        Self(slots)
    }
    pub fn index(&self, old: &[WanConfig], w: &WanConfig) -> Option<usize> {
        let at = usize::from(*self.0.get(w.slot as usize)?);
        old.get(at).filter(|p| same_probe(p, w)).map(|_| at)
    }
}

fn peak(old: &[WanConfig], new: &[WanConfig]) -> usize {
    let reuse = Reuse::new(old);
    let demand = |w: &WanConfig| if needs_probe(w) { w.targets.len() } else { 0 };
    old.iter().map(demand).sum::<usize>()
        + new
            .iter()
            .filter(|w| reuse.index(old, w).is_none())
            .map(demand)
            .sum::<usize>()
}

pub fn preflight(old: &[WanConfig], new: &[WanConfig], boot: &str) -> Result<(), String> {
    let demand = peak(old, new);
    if demand == 0 {
        return Ok(());
    }
    let tier = crate::config::probe_limit(boot)?;
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: limit is a writable rlimit and the kernel only initializes that object.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return Err("probe_fd_limit_unknown".into());
    }
    // Initial checks run before the 15 map FDs, program and link exist.
    // Allow the four capture endpoints during helper setup in either phase.
    let planned = if old.is_empty() { 17 } else { 0 };
    let used =
        socket::nonprobe_fds().map_err(|e| format!("probe_fd_inventory: {e}"))? + planned + 4;
    if demand > tier || (used + demand + 32) as libc::rlim_t > limit.rlim_cur {
        return Err(format!(
            "probe_fd_budget: used={used} peak={demand} tier={tier} reserve=32 limit={}",
            limit.rlim_cur
        ));
    }
    Ok(())
}

struct Worker {
    launch: Arc<AtomicU32>,
    stop: Arc<AtomicBool>,
    pending: Arc<Pending>,
    handle: Option<JoinHandle<()>>,
}

impl Worker {
    fn cancel(&self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = &self.handle {
            handle.thread().unpark();
        }
    }

    fn pending_fall(&self) -> bool {
        let generation = self.launch.load(Ordering::Acquire);
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|u| u.generation == generation && !u.state.is_up())
    }
    fn drain_into(&self, batch: &mut Vec<HealthUpdate>) {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let generation = self.launch.load(Ordering::Acquire);
        batch.extend(pending.drain(..).filter(|u| u.generation == generation));
    }

    fn spawn(
        wan: &WanConfig,
        initial: LinkState,
        tx: &mpsc::SyncSender<()>,
    ) -> std::io::Result<Self> {
        let launch = Arc::new(AtomicU32::new(
            NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
        ));
        let birth = launch.load(Ordering::Relaxed);
        let clock = Arc::clone(&launch);
        let stop = Arc::new(AtomicBool::new(false));
        let pending = Arc::new(Pending::default());
        let cancelled = Arc::clone(&stop);
        let queue = Arc::clone(&pending);
        let tx = tx.clone();
        let wan = wan.clone();
        let ident = ((std::process::id() as u16) << 5) | wan.slot as u16;
        let handle = thread::Builder::new()
            .name(format!("mwan-probe-{}", wan.slot))
            .stack_size(128 * 1024)
            .spawn(move || {
                let mut generation = birth;
                let mut positive = None;
                let mut sm = HealthStateMachine::new(initial, wan.down_count, wan.up_count);
                let mut service = Service::default();
                let mut seq = 1u16;
                let interval = Duration::from_millis(wan.interval_ms);
                while !cancelled.load(Ordering::Relaxed) {
                    let current = clock.load(Ordering::Acquire);
                    sm.begin_round(&mut generation, current, &mut positive);
                    let tick = Instant::now();
                    let mut round = socket::Round::new(&wan, ident, seq, tick);
                    let sample = probe_wan_once(&wan, seq, sm.state, &cancelled, &mut round);
                    if cancelled.load(Ordering::Relaxed) {
                        break;
                    }
                    seq = seq.wrapping_add(1);
                    if generation != clock.load(Ordering::Acquire) {
                        continue;
                    }
                    let collected = Instant::now();
                    sm.expire(&mut positive, collected, freshness(&wan));
                    if let Some(raw) = sample.filter(|rtt| *rtt > 0) {
                        positive = round.positive(collected, generation, raw);
                    }
                    let strict = wan.sentinel.is_some();
                    let connected = sample.is_some() || round.transport;
                    let cancelled_count = if sample.is_some() {
                        round.active_count()
                    } else {
                        0
                    };
                    let observation = if strict {
                        service.observe(if sample.is_some() {
                            Window::Exact
                        } else if !round.local_error && round.launched == 2 {
                            Window::Adverse(round.portals)
                        } else {
                            Window::Incomplete
                        })
                    } else if connected {
                        "transport_only"
                    } else {
                        "unmeasured"
                    };
                    if sample.is_some() || !round.local_error {
                        sm.record(if strict && connected {
                            Some(sample.unwrap_or_default())
                        } else {
                            sample
                        });
                    }
                    let update = HealthUpdate {
                        generation,
                        positive,
                        service: observation,
                        cancelled: cancelled_count,
                        link: if connected {
                            "up"
                        } else if round.local_error {
                            "unknown"
                        } else {
                            "down"
                        },
                        slot: wan.slot,
                        state: sm.state,
                        rtt_us: sm.rtt_us(),
                        loss_pct: sm.loss_pct(),
                    };
                    drop(round);
                    if !publish(&queue, &tx, update, &cancelled) {
                        break;
                    }
                    while !cancelled.load(Ordering::Relaxed) {
                        let Some(rem) = interval.checked_sub(tick.elapsed()) else {
                            break;
                        };
                        thread::park_timeout(rem);
                    }
                }
            })?;
        Ok(Self {
            launch,
            stop,
            pending,
            handle: Some(handle),
        })
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.cancel();
        if let Some(handle) = self.handle.take() {
            if handle.join().is_err() {
                eprintln!("campus-mwan: prober thread panicked");
            }
        }
    }
}

#[derive(Clone)]
enum Slot {
    Unprobed,
    Running(Arc<Worker>),
    Failed { retry_at: Duration, delay: Duration },
}

impl Slot {
    fn start(
        wan: &WanConfig,
        initial: LinkState,
        now: Duration,
        delay: Duration,
        spawn: impl FnOnce(&WanConfig, LinkState) -> std::io::Result<Worker>,
    ) -> Self {
        if !needs_probe(wan) {
            return Self::Unprobed;
        }
        match spawn(wan, initial) {
            Ok(worker) => Self::Running(Arc::new(worker)),
            Err(e) => {
                eprintln!(
                    "campus-mwan: probe_spawn_failed slot {} ({}): {e}, retry in {delay:?}",
                    wan.slot, wan.dev
                );
                Self::Failed {
                    retry_at: now + delay,
                    delay,
                }
            }
        }
    }
}

#[derive(Default)]
pub struct ProberManager {
    slots: Vec<Slot>,
}

impl Drop for ProberManager {
    fn drop(&mut self) {
        // Interrupt all retiring polls together before joining any of them.
        for slot in &mut self.slots {
            if let Slot::Running(worker) = slot {
                if let Some(retiring) = Arc::get_mut(worker) {
                    retiring.cancel();
                }
            }
        }
    }
}

impl ProberManager {
    // Stage replacements while old workers remain live until BPF publication succeeds.
    // Each worker owns its own queue, so retired generations cannot send stale samples.
    pub fn prepare(
        &self,
        old: (&[WanConfig], Reuse),
        wans: &[WanConfig],
        initial: &[LinkState],
        tx: &mpsc::SyncSender<()>,
        now: Duration,
    ) -> Self {
        self.prepare_with(old, wans, initial, now, |w, state| {
            Worker::spawn(w, state, tx)
        })
    }

    fn prepare_with(
        &self,
        (old, reuse): (&[WanConfig], Reuse),
        wans: &[WanConfig],
        initial: &[LinkState],
        now: Duration,
        mut spawn: impl FnMut(&WanConfig, LinkState) -> std::io::Result<Worker>,
    ) -> Self {
        let slots = wans
            .iter()
            .enumerate()
            .map(|(i, w)| {
                if let Some(previous) = reuse.index(old, w).and_then(|idx| self.slots.get(idx)) {
                    return previous.clone();
                }
                Slot::start(w, initial[i], now, Duration::from_secs(1), &mut spawn)
            })
            .collect();
        Self { slots }
    }

    pub fn pending_fall(&self, up: &[(bool, u32)]) -> bool {
        self.slots.iter().zip(up).any(|(s, (active, _))| {
            *active && matches!(s,Slot::Running(worker) if worker.pending_fall())
        })
    }

    pub fn acknowledge(&self, idx: usize) {
        if let Some(Slot::Running(worker)) = self.slots.get(idx) {
            let next = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
            worker.launch.store(next, Ordering::Release);
        }
    }
    pub fn failed(&self, idx: usize) -> bool {
        matches!(self.slots.get(idx), Some(Slot::Failed { .. }))
    }

    pub fn retry(&mut self, wans: &[WanConfig], tx: &mpsc::SyncSender<()>, now: Duration) {
        self.retry_with(wans, now, |w, state| Worker::spawn(w, state, tx));
    }

    fn retry_with(
        &mut self,
        wans: &[WanConfig],
        now: Duration,
        mut spawn: impl FnMut(&WanConfig, LinkState) -> std::io::Result<Worker>,
    ) {
        for (slot, wan) in self.slots.iter_mut().zip(wans) {
            if let Slot::Failed { retry_at, delay } = slot {
                if now >= *retry_at {
                    let next = (*delay * 2).min(Duration::from_secs(30));
                    *slot = Slot::start(wan, LinkState::Down, now, next, &mut spawn);
                }
            }
        }
    }

    pub fn drain(&self) -> Vec<HealthUpdate> {
        let mut batch = Vec::new();
        for slot in &self.slots {
            if let Slot::Running(worker) = slot {
                worker.drain_into(&mut batch);
            }
        }
        batch
    }
}

#[cfg(test)]
mod tests;
