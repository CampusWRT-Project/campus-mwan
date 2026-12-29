mod socket;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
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

#[derive(Clone, Debug)]
pub struct HealthUpdate {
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
    fn launch(&mut self, target: &str);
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
                round.launch(&wan.targets[(usize::from(seq) + launched) % count]);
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

struct Worker {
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

    fn drain_into(&self, batch: &mut Vec<HealthUpdate>) {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        batch.extend(pending.drain(..));
    }

    fn spawn(
        wan: &WanConfig,
        initial: LinkState,
        tx: &mpsc::SyncSender<()>,
    ) -> std::io::Result<Self> {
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
                let mut sm = HealthStateMachine::new(initial, wan.down_count, wan.up_count);
                let mut service = Service::default();
                let mut seq = 1u16;
                let interval = Duration::from_millis(wan.interval_ms);
                while !cancelled.load(Ordering::Relaxed) {
                    let tick = Instant::now();
                    let mut round = socket::Round::new(&wan, ident, seq, tick);
                    let sample = probe_wan_once(&wan, seq, sm.state, &cancelled, &mut round);
                    if cancelled.load(Ordering::Relaxed) {
                        break;
                    }
                    seq = seq.wrapping_add(1);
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
        old: &[WanConfig],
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
        old: &[WanConfig],
        wans: &[WanConfig],
        initial: &[LinkState],
        now: Duration,
        mut spawn: impl FnMut(&WanConfig, LinkState) -> std::io::Result<Worker>,
    ) -> Self {
        let slots = wans
            .iter()
            .enumerate()
            .map(|(i, w)| {
                if let Some(previous) = self
                    .slots
                    .get(i)
                    .filter(|_| old.get(i).is_some_and(|o| same_probe(o, w)))
                {
                    return previous.clone();
                }
                Slot::start(w, initial[i], now, Duration::from_secs(1), &mut spawn)
            })
            .collect();
        Self { slots }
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
