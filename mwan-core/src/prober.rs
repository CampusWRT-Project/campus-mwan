mod socket;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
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

fn probe_wan_once(
    wan: &WanConfig,
    seq: u16,
    stop: &AtomicBool,
    mut probe: impl FnMut(&str) -> Option<u32>,
) -> Option<u32> {
    if wan.probe_mode == ProbeMode::None || wan.targets.is_empty() {
        return Some(0);
    }
    let n = wan.targets.len();
    let start_idx = usize::from(seq) % n;
    for offset in 0..n {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if let Some(rtt) = probe(&wan.targets[(start_idx + offset) % n]) {
            return Some(rtt);
        }
    }
    None
}

// Never discard a transition on saturation. A blocking send would deadlock reload,
// where the receiver joins the old workers before starting the next generation.
fn publish(
    tx: &mpsc::SyncSender<HealthUpdate>,
    mut update: HealthUpdate,
    stop: &AtomicBool,
) -> bool {
    let mut warned = false;
    loop {
        match tx.try_send(update) {
            Ok(()) => return true,
            Err(mpsc::TrySendError::Disconnected(_)) => {
                eprintln!("campus-mwan: health receiver disconnected, stopping prober");
                return false;
            }
            Err(mpsc::TrySendError::Full(pending)) => {
                if stop.load(Ordering::Relaxed) {
                    return false;
                }
                if !warned {
                    eprintln!(
                        "campus-mwan: health queue full, retrying slot {}",
                        pending.slot
                    );
                    warned = true;
                }
                update = pending;
                thread::park_timeout(Duration::from_millis(50));
            }
        }
    }
}

pub struct ProberManager {
    stop: Arc<AtomicBool>,
    handles: Vec<JoinHandle<()>>,
}

impl ProberManager {
    pub fn start(
        wans: &[WanConfig],
        initial_up: &[LinkState],
        tx: &mpsc::SyncSender<HealthUpdate>,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        let pid_base = (std::process::id() & 0x07FF) as u16;

        for (idx, wan) in wans.iter().cloned().enumerate() {
            if !wan.enabled || wan.probe_mode == ProbeMode::None || wan.targets.is_empty() {
                continue;
            }
            let init_up = initial_up.get(idx).copied().unwrap_or(LinkState::Down);
            let stop_c = Arc::clone(&stop);
            let tx_c = tx.clone();
            let ident = (pid_base << 5) | ((wan.slot as u16) & 0x1F);
            let wan_dev = wan.dev.clone();

            let spawned = thread::Builder::new()
                .name(format!("mwan-probe-{}", wan.slot))
                .stack_size(128 * 1024)
                .spawn(move || {
                    let mut sm = HealthStateMachine::new(init_up, wan.down_count, wan.up_count);
                    let mut seq: u16 = 1;
                    let interval = Duration::from_millis(wan.interval_ms);

                    while !stop_c.load(Ordering::Relaxed) {
                        let tick_start = Instant::now();
                        let sample = probe_wan_once(&wan, seq, &stop_c, |target| {
                            socket::probe(&wan, target, ident, seq, &stop_c)
                        });
                        if stop_c.load(Ordering::Relaxed) {
                            break;
                        }
                        seq = seq.wrapping_add(1);
                        sm.record(sample);

                        if !publish(
                            &tx_c,
                            HealthUpdate {
                                slot: wan.slot,
                                state: sm.state,
                                rtt_us: sm.rtt_us(),
                                loss_pct: sm.loss_pct(),
                            },
                            &stop_c,
                        ) {
                            break;
                        }

                        while !stop_c.load(Ordering::Relaxed) {
                            let Some(rem) = interval.checked_sub(tick_start.elapsed()) else {
                                break;
                            };
                            thread::park_timeout(rem);
                        }
                    }
                });
            match spawned {
                Ok(handle) => handles.push(handle),
                Err(e) => {
                    eprintln!("campus-mwan: failed to spawn prober thread for {wan_dev}: {e}");
                }
            }
        }

        Self { stop, handles }
    }
}

impl Drop for ProberManager {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for handle in &self.handles {
            handle.thread().unpark();
        }
        for handle in self.handles.drain(..) {
            if handle.join().is_err() {
                eprintln!("campus-mwan: prober thread panicked");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_hysteresis_prevents_flapping() {
        let mut sm = HealthStateMachine::new(LinkState::Up, 3, 2);
        assert!(sm.state.is_up());

        // 2 consecutive failures must NOT trigger DOWN when down_count=3
        assert!(!sm.record(None));
        assert!(sm.state.is_up());
        assert!(!sm.record(None));
        assert!(sm.state.is_up());

        // Single success resets consecutive failure counter
        assert!(!sm.record(Some(10_000)));
        assert!(sm.state.is_up());
        assert_eq!(sm.rtt_us(), 10_000);

        // 3 consecutive failures -> DOWN
        assert!(!sm.record(None));
        assert!(!sm.record(None));
        assert!(sm.record(None));
        assert!(!sm.state.is_up());

        // 1 success must NOT trigger UP when up_count=2
        assert!(!sm.record(Some(20_000)));
        assert!(!sm.state.is_up());

        // 2nd consecutive success -> UP
        assert!(sm.record(Some(20_000)));
        assert!(sm.state.is_up());
    }

    #[test]
    fn sliding_window_loss_and_ewma_rtt() {
        let mut sm = HealthStateMachine::new(LinkState::Up, 5, 2);
        sm.record(Some(10_000));
        assert_eq!(sm.rtt_us(), 10_000);
        sm.record(Some(14_000));
        // (10000*3 + 14000) / 4 = 11000
        assert_eq!(sm.rtt_us(), 11_000);
        sm.record(None);
        sm.record(None);
        assert!((sm.loss_pct() - 50.0).abs() < 0.01);
    }

    #[test]
    fn probe_wan_once_honors_stop_immediately() {
        let stop = AtomicBool::new(true);
        let wan = WanConfig {
            slot: 0,
            name: "wan1".to_string(),
            dev: "lo".to_string(),
            enabled: true,
            weight: 1,
            metric: 10,
            table_id: 1000,
            fwmark: 0x0400_0000,
            gateway: None,
            probe_mode: ProbeMode::Tcp,
            targets: vec!["203.0.113.1:443".to_string(), "203.0.113.2:443".to_string()],
            interval_ms: 5000,
            timeout_ms: 5000,
            down_count: 3,
            up_count: 2,
        };
        let result = probe_wan_once(&wan, 1, &stop, |_| panic!("cancelled probe attempted I/O"));
        assert_eq!(result, None);

        stop.store(false, Ordering::Relaxed);
        let mut attempts = 0;
        let result = probe_wan_once(&wan, 1, &stop, |target| {
            attempts += 1;
            assert_eq!(target, wan.targets[1]);
            stop.store(true, Ordering::Relaxed);
            None
        });
        assert_eq!(result, None);
        assert_eq!(attempts, 1);

        stop.store(false, Ordering::Relaxed);
        assert_eq!(
            probe_wan_once(&wan, 1, &stop, |target| (target == wan.targets[0])
                .then_some(42)),
            Some(42)
        );
    }

    #[test]
    fn saturated_queue_can_stop_and_preserves_queued_transition() {
        let (tx, rx) = mpsc::sync_channel(1);
        let stop = AtomicBool::new(false);
        let update = HealthUpdate {
            slot: 1,
            state: LinkState::Down,
            rtt_us: 0,
            loss_pct: 100.0,
        };
        assert!(publish(&tx, update.clone(), &stop));
        stop.store(true, Ordering::Relaxed);
        assert!(!publish(
            &tx,
            HealthUpdate {
                state: LinkState::Up,
                ..update.clone()
            },
            &stop
        ));
        assert_eq!(rx.try_recv().unwrap().state, LinkState::Down);
        drop(rx);
        assert!(!publish(&tx, update, &stop));
    }
}
