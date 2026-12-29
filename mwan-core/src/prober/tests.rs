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

#[derive(Default)]
struct FakeRound<'a> {
    elapsed: Duration,
    attempts: Vec<String>,
    responds: Option<&'a str>,
    delay_ms: Option<u64>,
    due: Option<Duration>,
    stop: Option<&'a AtomicBool>,
}

impl ProbeRound for FakeRound<'_> {
    fn elapsed(&self) -> Duration {
        self.elapsed
    }
    fn pending(&self) -> bool {
        !self.attempts.is_empty()
    }
    fn launch(&mut self, target: &str) {
        self.attempts.push(target.to_owned());
        if self.responds == Some(target) {
            self.due = Some(self.elapsed + Duration::from_millis(self.delay_ms.unwrap_or(20)));
        }
        if let Some(stop) = self.stop {
            stop.store(true, Ordering::Relaxed);
        }
    }
    fn wait(&mut self, timeout: Duration) -> Option<u32> {
        assert!(timeout <= Duration::from_millis(100));
        if let Some(due) = self.due.filter(|due| *due <= self.elapsed + timeout) {
            self.elapsed = due;
            return Some(self.delay_ms.unwrap_or(20) as u32 * 1000);
        }
        self.elapsed += timeout;
        None
    }
}

fn test_wan() -> WanConfig {
    crate::config::parse_config_str(
        "wan w eth0 1 10 1000 tcp 203.0.113.1,203.0.113.2 2000 1000 3 2 -",
    )
    .unwrap()
    .wans
    .remove(0)
}

#[test]
fn probe_wan_once_honors_stop_immediately() {
    let stop = AtomicBool::new(true);
    let wan = test_wan();
    let mut round = FakeRound {
        stop: Some(&stop),
        ..Default::default()
    };
    assert_eq!(
        probe_wan_once(&wan, 1, LinkState::Up, &stop, &mut round),
        None
    );
    assert!(round.attempts.is_empty());
    stop.store(false, Ordering::Relaxed);
    assert_eq!(
        probe_wan_once(&wan, 1, LinkState::Up, &stop, &mut round),
        None
    );
    assert_eq!(round.attempts, [wan.targets[1].as_str()]);
    stop.store(false, Ordering::Relaxed);
    let mut round = FakeRound {
        responds: Some(&wan.targets[0]),
        ..Default::default()
    };
    assert_eq!(
        probe_wan_once(&wan, 1, LinkState::Up, &stop, &mut round),
        Some(20_000)
    );
    assert_eq!(round.elapsed.as_millis(), 120);
}

#[test]
fn silent_rounds_share_one_deadline_and_recover_on_two_successes() {
    let stop = AtomicBool::new(false);
    let mut wan = test_wan();
    for (expected_old, expected_new) in [(6, 5), (72, 24)] {
        if expected_old == 72 {
            wan.targets.push("203.0.113.3".into());
            wan.timeout_ms = 3000;
            wan.interval_ms = 3000;
            wan.down_count = 8;
        }
        let interval = Duration::from_millis(wan.interval_ms);
        let mut sm = HealthStateMachine::new(LinkState::Up, wan.down_count, wan.up_count);
        let mut now = Duration::ZERO;
        let mut serial = Duration::ZERO;
        for i in 0..wan.down_count {
            let mut round = FakeRound::default();
            let sample = probe_wan_once(&wan, i as u16, sm.state, &stop, &mut round);
            assert_eq!(round.attempts.len(), wan.targets.len());
            let last = i + 1 == wan.down_count;
            assert_eq!(sm.record(sample), last);
            let old = Duration::from_millis(wan.timeout_ms) * round.attempts.len() as u32;
            serial += if last { old } else { interval.max(old) };
            now += if last {
                round.elapsed
            } else {
                interval.max(round.elapsed)
            };
        }
        assert_eq!(serial, Duration::from_secs(expected_old));
        assert_eq!(now, Duration::from_secs(expected_new));
        println!(
            "W6 {} targets x {} failures: {serial:?} -> {now:?}",
            wan.targets.len(),
            wan.down_count
        );
        for i in 0..10 {
            let mut round = FakeRound {
                responds: Some(&wan.targets[0]),
                ..Default::default()
            };
            let sample = probe_wan_once(&wan, i, sm.state, &stop, &mut round);
            assert_eq!(sample, Some(20_000));
            assert_eq!(sm.record(sample), i == 1);
        }
        assert!(sm.state.is_up());
    }
}

#[test]
fn recovery_gives_slow_alternates_the_full_deadline_in_either_order() {
    let stop = AtomicBool::new(false);
    let mut wan = test_wan();
    for budget in [100, 150] {
        wan.timeout_ms = budget;
        for peer in &wan.targets {
            let mut sm = HealthStateMachine::new(LinkState::Down, 3, 2);
            for seq in 0..2 {
                let mut round = FakeRound {
                    responds: Some(peer),
                    delay_ms: Some(87),
                    ..Default::default()
                };
                let sample = probe_wan_once(&wan, seq, sm.state, &stop, &mut round);
                assert_eq!(sample, Some(87_000));
                assert_eq!(round.elapsed.as_millis(), 87);
                assert_eq!(sm.record(sample), seq == 1);
            }
            assert_eq!(sm.state, LinkState::Up);
            let mut round = FakeRound::default();
            assert_eq!(
                probe_wan_once(&wan, 0, LinkState::Down, &stop, &mut round),
                None
            );
            assert_eq!(round.elapsed, Duration::from_millis(budget));
            println!(
                "recovery peer {peer}: Up in 2 x 87 ms, silent {:?}",
                round.elapsed
            );
        }
    }
}

fn idle_worker() -> Worker {
    Worker {
        stop: Arc::new(AtomicBool::new(false)),
        pending: Arc::new(Pending::default()),
        handle: None,
    }
}

#[test]
fn spawn_failure_excludes_only_failed_slot_and_retries_from_down() {
    use mwan_common::{compute_wan_schedule, WanState, MAX_WANS};
    let mut wans: Vec<_> = (0..4)
        .map(|i| WanConfig {
            slot: i,
            ..test_wan()
        })
        .collect();
    wans[3].probe_mode = ProbeMode::None;
    let mut manager = ProberManager::default().prepare_with(
        &[],
        &wans,
        &[LinkState::Up; 4],
        Duration::ZERO,
        |w, _| {
            assert_ne!(w.slot, 3);
            if w.slot == 1 {
                Err(std::io::ErrorKind::ResourceBusy.into())
            } else {
                Ok(idle_worker())
            }
        },
    );
    let mut states = [WanState::default(); MAX_WANS];
    for (i, w) in states.iter_mut().take(4).enumerate() {
        w.enabled = 1;
        w.up = u32::from(!manager.failed(i));
    }
    assert_eq!(states.iter().filter(|w| w.up == 1).count(), 3);
    assert_eq!(states[3].up, 1);
    let ring = compute_wan_schedule(&states, 4);
    assert!(!ring.weighted_ring.contains(&1));
    let mut attempts = Vec::new();
    for t in 0..=92 {
        manager.retry_with(&wans, Duration::from_secs(t), |wan, state| {
            attempts.push(t);
            assert_eq!((wan.slot, state), (1, LinkState::Down));
            if t < 91 {
                return Err(std::io::ErrorKind::ResourceBusy.into());
            }
            let mut sm = HealthStateMachine::new(state, wan.down_count, wan.up_count);
            assert!(!sm.record(Some(10)));
            assert!(sm.record(Some(10)));
            states[1].up = u32::from(sm.state.is_up());
            Ok(idle_worker())
        });
    }
    assert_eq!(attempts, [1, 3, 7, 15, 31, 61, 91]);
    assert!(!manager.failed(1));
    assert!(compute_wan_schedule(&states, 4).weighted_ring.contains(&1));
    println!("W2 eligible 4 -> 3 -> 4, failed slot 0/128 buckets, retry seconds {attempts:?}");
}

#[test]
fn unchanged_reload_keeps_worker_history_and_pending_edges() {
    let (tx, rx) = mpsc::sync_channel(1);
    let (feed, commands) = mpsc::channel();
    let original = [test_wan()];
    let mut replay = original.clone();
    replay[0].weight = 3;
    let mut worker = idle_worker();
    let queue = Arc::clone(&worker.pending);
    let stopped = Arc::clone(&worker.stop);
    worker.handle = Some(thread::spawn(move || {
        let mut sm = HealthStateMachine::new(LinkState::Up, 3, 2);
        for sample in commands {
            sm.record(sample);
            let update = HealthUpdate {
                service: "unmeasured",
                link: "unknown",
                cancelled: 0,
                slot: 0,
                state: sm.state,
                rtt_us: sm.rtt_us(),
                loss_pct: sm.loss_pct(),
            };
            if !publish(&queue, &tx, update, &stopped) {
                break;
            }
        }
    }));
    let old = ProberManager {
        slots: vec![Slot::Running(Arc::new(worker))],
    };
    for sample in [Some(10_000), None, None] {
        feed.send(sample).unwrap();
        rx.recv().unwrap();
    }
    let new = old.prepare_with(
        &original,
        &replay,
        &[LinkState::Up],
        Duration::ZERO,
        |_, _| panic!("unexpected respawn"),
    );
    drop(old);
    feed.send(None).unwrap();
    drop(feed);
    rx.recv().unwrap();
    let batch = new.drain();
    assert_eq!(batch.len(), 2);
    assert_eq!(batch[0].state, LinkState::Up);
    assert_eq!(batch[1].state, LinkState::Down);
    assert_eq!(batch[1].rtt_us, 10_000);
    assert_eq!(batch[1].loss_pct, 75.0);
    let mut reset = HealthStateMachine::new(LinkState::Up, 3, 2);
    reset.record(None);
    assert_eq!(reset.state, LinkState::Up);
    println!(
        "W5 failure #3 after HUP: {:?} -> {:?}, EWMA {} us, loss {}%",
        reset.state, batch[1].state, batch[1].rtt_us, batch[1].loss_pct
    );
    replay[0].timeout_ms += 1;
    assert!(!same_probe(&original[0], &replay[0]));
}

#[test]
fn saturated_queue_can_stop_and_preserves_queued_transition() {
    let (tx, rx) = mpsc::sync_channel(1);
    let queue = Pending::default();
    let stop = AtomicBool::new(false);
    let update = HealthUpdate {
        service: "unmeasured",
        link: "unknown",
        cancelled: 0,
        slot: 1,
        state: LinkState::Down,
        rtt_us: 0,
        loss_pct: 100.0,
    };
    assert!(publish(&queue, &tx, update.clone(), &stop));
    for rtt_us in 1..=100 {
        assert!(publish(
            &queue,
            &tx,
            HealthUpdate {
                state: LinkState::Up,
                rtt_us,
                ..update.clone()
            },
            &stop
        ));
    }
    stop.store(true, Ordering::Relaxed);
    assert!(!publish(&queue, &tx, update.clone(), &stop));
    let mut q = queue.lock().unwrap();
    assert_eq!(q.pop_front().unwrap().state, LinkState::Down);
    let last = q.pop_front().unwrap();
    assert_eq!((last.state, last.rtt_us), (LinkState::Up, 100));
    drop(q);
    drop(rx);
    assert!(!publish(&queue, &tx, update, &stop));
    println!("W10 101 samples -> 2 ordered states, latest RTT 100");
}

#[test]
fn service_windows_ignore_cancellation_and_recover() {
    let mut s = Service::default();
    assert_eq!(s.observe(Window::Incomplete), "unmeasured");
    for _ in 0..2 {
        assert_eq!(s.observe(Window::Adverse(2)), "suspect");
    }
    assert_eq!(s.observe(Window::Adverse(2)), "captive_suspected");
    assert_eq!(s.observe(Window::Exact), "captive_suspected");
    assert_eq!(s.observe(Window::Exact), "usable");
    for _ in 0..3 {
        s.observe(Window::Adverse(0));
    }
    assert_eq!(s.quarantined, Some("unavailable"));
}
