use super::*;

// Two workers stay blocked in sync pauses (mid_init and the paused sample) while
// `stop_listeners` runs its commit task on a third.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn stop_listeners_revokes_before_false_blocks_open_window_and_clears_before_b_sample() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    let home_dir = fx.dir.path().to_str().unwrap().to_string();
    let src = ControllableSource::new(AvailableSupport::Unsupported, sample(92 * MIB, None));
    let mut receipts = fx.engine.watchdog.subscribe_receipts();
    fx.engine.set_watchdog_source(src.clone());
    fx.engine.set_pressure_hold(Duration::from_millis(20));
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_limit: Some(100 * MIB),
            ..Default::default()
        },
    )
    .await;
    fx.engine.start_listeners().await;

    fx.engine.watchdog.notify_external_pressure();
    tokio::time::timeout(GATE_TIMEOUT, async {
        loop {
            let r = receipts.recv().await.expect("receipt channel open");
            if matches!(r.outcome, SampleOutcome::Applied { .. })
                && concord_common::pressure::memory_pressure() == MemoryPressure::Warning
            {
                break;
            }
        }
    })
    .await
    .expect("A armed Warning");
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 2);

    // Part A: mid_init + A paused in sample() + stop_listeners + Open before resync.
    let (mid_tx, mid_rx) = std::sync::mpsc::channel();
    let (mid_res_tx, mid_res_rx) = std::sync::mpsc::channel();
    let (pre_resync_tx, pre_resync_rx) = std::sync::mpsc::channel();
    let (pre_resync_res_tx, pre_resync_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.test_hooks.init_before_config) = Some((mid_tx, mid_res_rx));
    *lock(&fx.engine.test_hooks.before_resync) = Some((pre_resync_tx, pre_resync_res_rx));
    let reinit = tokio::spawn({
        let e = fx.engine.clone();
        let h = home_dir.clone();
        async move { e.init_async(&h, 7).await }
    });
    assert!(
        tokio::task::spawn_blocking(move || mid_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap()
    );

    src.set_sample(sample(98 * MIB, None));
    let (sample_entered, sample_resume) = src.arm_pause();
    fx.engine.watchdog.notify_external_pressure();
    assert!(
        tokio::task::spawn_blocking(move || sample_entered.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap()
    );

    let exited = fx.engine.watchdog.exited_notify();
    let wait_exit = exited.notified();
    tokio::pin!(wait_exit);
    wait_exit.as_mut().enable();

    fx.engine.stop_listeners().await;
    assert!(!fx.engine.is_running());
    assert!(fx.engine.watchdog_config().is_none());

    let _ = mid_res_tx.send(());
    assert!(
        tokio::task::spawn_blocking(move || pre_resync_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap()
    );
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));

    let (conn, _conn_reg) = fx.register_conn();
    let _ = sample_resume.send(());
    tokio::time::timeout(GATE_TIMEOUT, wait_exit)
        .await
        .expect("revoked A exited after sample returned");
    assert!(
        !conn.is_closed(),
        "revoked A must not execute Critical action in Open before resync"
    );

    let _ = pre_resync_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reinit)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 0);
    assert!(fx.engine.watchdog_config().is_none());

    // Part B (T3): write B during mid_init deferred window (running=false -> stays PendingClear),
    // verify pool & MITM stay Warning before start_listeners, then start_listeners(B) consumes
    // PendingClear and clears pool & MITM before B's first sample writes pressure.
    src.set_sample(sample(92 * MIB, None));
    fx.engine.start_listeners().await;
    fx.engine.watchdog.notify_external_pressure();
    tokio::time::timeout(GATE_TIMEOUT, async {
        loop {
            let r = receipts.recv().await.expect("receipt channel open");
            if matches!(r.outcome, SampleOutcome::Applied { .. })
                && concord_common::pressure::memory_pressure() == MemoryPressure::Warning
            {
                break;
            }
        }
    })
    .await
    .expect("restarted A armed Warning");
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 2);

    let (mid2_tx, mid2_rx) = std::sync::mpsc::channel();
    let (mid2_res_tx, mid2_res_rx) = std::sync::mpsc::channel();
    let (pre2_tx, pre2_rx) = std::sync::mpsc::channel();
    let (pre2_res_tx, pre2_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.test_hooks.init_before_config) = Some((mid2_tx, mid2_res_rx));
    *lock(&fx.engine.test_hooks.before_resync) = Some((pre2_tx, pre2_res_rx));
    let reinit2 = tokio::spawn({
        let e = fx.engine.clone();
        let h = home_dir.clone();
        async move { e.init_async(&h, 7).await }
    });
    assert!(
        tokio::task::spawn_blocking(move || mid2_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap()
    );
    fx.engine.stop_listeners().await;
    // Write B while still inside the deferred mid_init window (running == false).
    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_limit: Some(130 * MIB),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    let _ = mid2_res_tx.send(());
    assert!(
        tokio::task::spawn_blocking(move || pre2_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap()
    );
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning,
        "deferred update(B) with running=false must leave PendingClear unconsumed until start_listeners"
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 2);

    src.set_sample(sample(20 * MIB, None));
    let (b_entered, b_resume) = src.arm_pause();
    let gen_before_start = fx.engine.watchdog.current_generation();
    fx.engine.start_listeners().await;
    fx.engine.watchdog.notify_external_pressure();
    assert!(
        tokio::task::spawn_blocking(move || b_entered.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "B must actually enter its first sample"
    );
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None,
        "start_listeners(B) consuming PendingClear must clear pool pressure before B's first sample"
    );
    #[cfg(feature = "mitm")]
    assert_eq!(
        fx.engine.mitm().pressure(),
        0,
        "start_listeners(B) consuming PendingClear must clear MITM pressure before B's first sample"
    );
    assert_eq!(
        fx.engine.watchdog_config().map(|c| c.memory_limit),
        Some(130 * MIB)
    );
    assert!(fx.engine.watchdog.current_generation() > gen_before_start);
    let _ = pre2_res_tx.send(());
    let _ = b_resume.send(());
    tokio::time::timeout(GATE_TIMEOUT, reinit2)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    fx.engine.shutdown().await;

    // Part C (T4): real authority lock-contention handshake (zero sleep) + sequence ordering
    // + cross-drop idempotent generation check when no live sampler remains.
    let fx3 = EngineFixture::new();
    let src3 = ControllableSource::new(AvailableSupport::Unsupported, sample(98 * MIB, None));
    fx3.engine.set_watchdog_source(src3.clone());
    fx3.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_limit: Some(100 * MIB),
            ..Default::default()
        },
    )
    .await;
    fx3.engine.start_listeners().await;
    let (conn3, _conn3_reg) = fx3.register_conn();

    let (perm_tx, perm_rx) = std::sync::mpsc::channel();
    let (perm_res_tx, perm_res_rx) = std::sync::mpsc::channel();
    *lock(&fx3.engine.watchdog.hooks.pause_after_action_permit) = Some((perm_tx, perm_res_rx));
    let apply_count = Arc::new(AtomicUsize::new(0));
    let seq = Arc::new(AtomicUsize::new(0));
    let action_done_seq = Arc::new(AtomicUsize::new(0));
    let running_false_seq = Arc::new(AtomicUsize::new(0));
    let count_at_false = Arc::new(AtomicUsize::new(usize::MAX));
    {
        let count = apply_count.clone();
        let seq = seq.clone();
        let done_seq = action_done_seq.clone();
        *lock(&fx3.engine.watchdog.hooks.on_after_apply_outcome) = Some(Arc::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
            done_seq.store(seq.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
        }));
    }
    {
        let count = apply_count.clone();
        let seq = seq.clone();
        let false_seq = running_false_seq.clone();
        let at_false = count_at_false.clone();
        *lock(&fx3.engine.test_hooks.on_running_change) = Some(Arc::new(move |running| {
            if !running {
                at_false.store(count.load(Ordering::SeqCst), Ordering::SeqCst);
                false_seq.store(seq.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            }
        }));
    }
    let (contend_tx, contend_rx) = std::sync::mpsc::channel();
    *lock(&fx3.engine.watchdog.hooks.on_authority_contended) = Some(Arc::new(move || {
        let _ = contend_tx.send(());
    }));
    let gen_obs = fx3.engine.watchdog.observe_generations();
    let exited = fx3.engine.watchdog.exited_notify();
    let loop_exit = exited.notified();
    tokio::pin!(loop_exit);

    fx3.engine.watchdog.notify_external_pressure();
    assert!(
        tokio::task::spawn_blocking(move || perm_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap()
    );
    assert_eq!(fx3.engine.pressure.phase_kind(), PhaseKind::Open(1));

    // A stop admitted before the seal is the one that still runs once Draining refuses
    // new tickets, so it holds Engine.state across the seal.
    let (admitted_tx, admitted_rx) = tokio::sync::oneshot::channel();
    let (go_tx, go_rx) = tokio::sync::oneshot::channel();
    *lock(&fx3.engine.test_hooks.after_admit) = Some((admitted_tx, go_rx));
    let stop_task = tokio::spawn({
        let e = fx3.engine.clone();
        async move { e.stop_listeners().await }
    });
    tokio::time::timeout(GATE_TIMEOUT, admitted_rx)
        .await
        .unwrap()
        .unwrap();
    let sd_guard = fx3.engine.pressure.begin_shutdown().await.expect(
        "enter Draining(1) before seal_discard so stop_listeners hits Rejected with live A",
    );
    assert_eq!(fx3.engine.pressure.phase_kind(), PhaseKind::Draining(1));
    go_tx.send(()).unwrap();
    assert!(
        tokio::task::spawn_blocking(move || contend_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "stop_listeners Rejected branch must genuinely contend on authority held by A"
    );
    assert!(
        fx3.engine.is_running(),
        "stop_listeners must not publish running=false while A still holds authority under Draining"
    );
    assert_eq!(apply_count.load(Ordering::SeqCst), 0);

    let _ = perm_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, stop_task)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(GATE_TIMEOUT, &mut loop_exit)
        .await
        .expect("revoked watchdog sampler loop must exit promptly");
    let snapshot_at_false = count_at_false.load(Ordering::SeqCst);
    assert_eq!(action_done_seq.load(Ordering::SeqCst), 1);
    assert_eq!(running_false_seq.load(Ordering::SeqCst), 2);
    assert_eq!(snapshot_at_false, 1);
    assert!(!fx3.engine.is_running());
    assert!(conn3.is_closed());
    fx3.engine.pressure.wait_drained().await;
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    sd_guard.finish();
    assert_eq!(
        apply_count.load(Ordering::SeqCst),
        snapshot_at_false,
        "cumulative action count must stay unchanged after running=false through old loop exit"
    );
    let gen_after_stop = gen_obs.load(Ordering::SeqCst);
    fx3.engine.watchdog.seal_discard();
    assert_eq!(
        gen_obs.load(Ordering::SeqCst),
        gen_after_stop,
        "redundant seal_discard with no live sampler must not advance generation"
    );
    drop(fx3);
    assert_eq!(
        gen_obs.load(Ordering::SeqCst),
        gen_after_stop,
        "Engine::drop and MemoryWatchdog::drop with no live sampler must not advance generation"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_handover_isolates_blocked_sample_preserves_proven_and_publishes_applied_unlocked() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;

    struct AppliedConfigSink {
        engine: Mutex<Option<std::sync::Weak<Engine>>>,
        observed: Mutex<Vec<Option<WatchdogConfig>>>,
    }

    impl EventSink for AppliedConfigSink {
        fn enabled(&self) -> bool {
            true
        }
        fn publish(&self, event: concord_common::CoreEvent) {
            if let concord_common::CoreEvent::State(change) = event
                && change.change == concord_common::Change::Applied
                && let Some(engine) = lock(&self.engine).as_ref().and_then(|w| w.upgrade())
            {
                lock(&self.observed).push(engine.watchdog_config());
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let home_dir = dir.path().to_str().unwrap().to_string();
    let sink = Arc::new(AppliedConfigSink {
        engine: Mutex::new(None),
        observed: Mutex::new(Vec::new()),
    });
    let engine = Engine::new(EngineConfig {
        android: false,
        platform: Arc::new(concord_platform::NativePlatform::default()) as Arc<dyn Platform>,
        sink: sink.clone() as Arc<dyn EventSink>,
    });
    *lock(&sink.engine) = Some(Arc::downgrade(&engine));
    engine.init(&home_dir, 0).unwrap();

    let src = ControllableSource::new(
        AvailableSupport::Supported,
        sample(20 * MIB, Some(40 * MIB)),
    );
    let mut receipts = engine.watchdog.subscribe_receipts();
    engine.set_watchdog_source(src.clone());
    engine.set_pressure_hold(Duration::from_millis(20));

    std::fs::write(dir.path().join("config.yaml"), "mixed-port: 0\n").unwrap();
    engine
        .setup(SetupRequest {
            source: crate::ProfileSource::Working,
            selected: Default::default(),
            options: CoreOptions {
                memory_watchdog: Some(true),
                ..Default::default()
            },
        })
        .await
        .unwrap();
    engine.start_listeners().await;
    let orig_cfg = engine.watchdog_config().expect("Available active");
    assert!(orig_cfg.enabled && orig_cfg.memory_limit == 0);
    let probes_initial = src.probes.load(Ordering::Relaxed);
    assert_eq!(probes_initial, 1);

    // Arm Warning in Available mode (40 MiB available <= 2 * 32 MiB = 64 MiB).
    engine.watchdog.notify_external_pressure();
    tokio::time::timeout(GATE_TIMEOUT, async {
        loop {
            let r = receipts.recv().await.expect("receipt channel open");
            if matches!(r.outcome, SampleOutcome::Applied { .. })
                && concord_common::pressure::memory_pressure() == MemoryPressure::Warning
            {
                break;
            }
        }
    })
    .await
    .expect("Available watchdog armed Warning");
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning
    );

    // Sub-scenario A: mid_init + A blocked in sample() + consecutive reloads & interleaved
    // Unknown update preserve `PendingClear.proven` and publish Applied outside slot lock.
    let (mid_tx, mid_rx) = std::sync::mpsc::channel();
    let (mid_res_tx, mid_res_rx) = std::sync::mpsc::channel();
    *lock(&engine.test_hooks.init_before_config) = Some((mid_tx, mid_res_rx));
    let reinit = tokio::spawn({
        let e = engine.clone();
        let h = home_dir.clone();
        async move { e.init_async(&h, 7).await }
    });
    assert!(
        tokio::task::spawn_blocking(move || mid_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap()
    );

    src.set_sample(sample(20 * MIB, Some(10 * MIB)));
    let (sample_entered, sample_resume) = src.arm_pause();
    engine.watchdog.notify_external_pressure();
    assert!(
        tokio::task::spawn_blocking(move || sample_entered.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap()
    );

    let exited = engine.watchdog.exited_notify();
    let wait_exit = exited.notified();
    tokio::pin!(wait_exit);
    wait_exit.as_mut().enable();

    // Drain the initial setup's async OrderedEvents Applied delivery before Reload #1.
    tokio::time::timeout(GATE_TIMEOUT, async {
        while lock(&sink.observed).is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("OrderedEvents delivered initial Applied to sink");

    // Reload #1 with identical Available config: zero probe, does not block on A's sample().
    lock(&sink.observed).clear();
    engine
        .setup(SetupRequest {
            source: crate::ProfileSource::Working,
            selected: Default::default(),
            options: CoreOptions {
                memory_watchdog: Some(true),
                ..Default::default()
            },
        })
        .await
        .unwrap();
    assert_eq!(
        src.probes.load(Ordering::Relaxed),
        probes_initial,
        "same-config reload must reuse proven Available policy without re-probing"
    );
    tokio::time::timeout(GATE_TIMEOUT, async {
        while lock(&sink.observed).is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("OrderedEvents delivered Applied to sink");
    assert_eq!(
        *lock(&sink.observed),
        vec![None],
        "Applied sink must read watchdog_config() outside slot lock without self-deadlock"
    );

    // Unblock A's Critical sample: A must observe revocation and exit without affecting new runtime.
    let _ = sample_resume.send(());
    tokio::time::timeout(GATE_TIMEOUT, wait_exit)
        .await
        .expect("blocked old sampler exited on revocation");

    // Now probe fails (Unknown): interleaved update + Reload #2 must both keep `proven`.
    src.set_support(AvailableSupport::Unknown);
    engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_safety_margin: Some(16 * MIB),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    engine
        .setup(SetupRequest {
            source: crate::ProfileSource::Working,
            selected: Default::default(),
            options: CoreOptions {
                memory_safety_margin: Some(24 * MIB),
                ..Default::default()
            },
        })
        .await
        .unwrap();

    let _ = mid_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reinit)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        engine.watchdog_config(),
        Some(orig_cfg),
        "consecutive reloads + Unknown update must preserve proven Available policy"
    );

    // Verify live Open reload publishes committed config to Applied sink outside slot lock.
    lock(&sink.observed).clear();
    src.set_support(AvailableSupport::Supported);
    engine
        .setup(SetupRequest {
            source: crate::ProfileSource::Working,
            selected: Default::default(),
            options: CoreOptions {
                memory_limit: Some(100 * MIB),
                memory_safety_margin: Some(0),
                ..Default::default()
            },
        })
        .await
        .unwrap();
    tokio::time::timeout(GATE_TIMEOUT, async {
        while lock(&sink.observed).is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("OrderedEvents delivered Open reload Applied to sink");
    assert_eq!(
        lock(&sink.observed)
            .last()
            .and_then(|c| c.map(|x| x.memory_limit)),
        Some(100 * MIB),
        "Open reload Applied sink must observe post-commit watchdog config"
    );

    // Sub-scenario B (T6): Warning -> block Critical sample on A -> mid_init -> disable reload
    // -> register new-runtime connection -> Unknown update C -> Open before resync: release A,
    // verify old generation exits and new connection stays open, then resync clears pressure
    // and keeps disabled, then C re-probes and starts.
    src.set_sample(sample(92 * MIB, None));
    engine.watchdog.notify_external_pressure();
    tokio::time::timeout(GATE_TIMEOUT, async {
        loop {
            let r = receipts.recv().await.expect("receipt channel open");
            if matches!(r.outcome, SampleOutcome::Applied { .. })
                && concord_common::pressure::memory_pressure() == MemoryPressure::Warning
            {
                break;
            }
        }
    })
    .await
    .expect("100 MiB watchdog armed Warning");
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning
    );

    src.set_sample(sample(98 * MIB, None));
    let (crit_entered, crit_resume) = src.arm_pause();
    engine.watchdog.notify_external_pressure();
    assert!(
        tokio::task::spawn_blocking(move || crit_entered.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap()
    );
    let exited_b = engine.watchdog.exited_notify();
    let wait_exit_b = exited_b.notified();
    tokio::pin!(wait_exit_b);
    wait_exit_b.as_mut().enable();

    let (mid2_tx, mid2_rx) = std::sync::mpsc::channel();
    let (mid2_res_tx, mid2_res_rx) = std::sync::mpsc::channel();
    let (pre_resync_b_tx, pre_resync_b_rx) = std::sync::mpsc::channel();
    let (pre_resync_b_res_tx, pre_resync_b_res_rx) = std::sync::mpsc::channel();
    *lock(&engine.test_hooks.init_before_config) = Some((mid2_tx, mid2_res_rx));
    *lock(&engine.test_hooks.before_resync) = Some((pre_resync_b_tx, pre_resync_b_res_rx));
    let reinit2 = tokio::spawn({
        let e = engine.clone();
        let h = home_dir.clone();
        async move { e.init_async(&h, 7).await }
    });
    assert!(
        tokio::task::spawn_blocking(move || mid2_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap()
    );

    // Reload to explicit disabled -> PendingClear { proven: None, next: Disable(Explicit) }.
    engine
        .setup(SetupRequest {
            source: crate::ProfileSource::Working,
            selected: Default::default(),
            options: CoreOptions {
                memory_watchdog: Some(false),
                memory_limit: Some(0),
                memory_safety_margin: Some(0),
                memory_report_only: Some(false),
                ..Default::default()
            },
        })
        .await
        .unwrap();
    let (conn_new, _conn_new_reg) = EngineFixture::register_conn_on(&engine.table);

    // Update C requiring probe, probe returns Unknown: must keep outer PendingClear!
    src.set_support(AvailableSupport::Unknown);
    engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_watchdog: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();

    let _ = mid2_res_tx.send(());
    assert!(
        tokio::task::spawn_blocking(move || pre_resync_b_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap()
    );
    assert_eq!(engine.pressure.phase_kind(), PhaseKind::Open(0));
    let _ = crit_resume.send(());
    tokio::time::timeout(GATE_TIMEOUT, wait_exit_b)
        .await
        .expect("revoked A exited during disable reload");
    assert!(
        !conn_new.is_closed(),
        "revoked A must not close new runtime connection after Open transition"
    );

    let _ = pre_resync_b_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reinit2)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None,
        "PendingClear with proven=None followed by Unknown update must still clear old Warning"
    );
    #[cfg(feature = "mitm")]
    assert_eq!(engine.mitm().pressure(), 0);
    assert!(
        engine.watchdog_config().is_none(),
        "C must not start while probe was Unknown"
    );

    // Retry same C after probe recovers: must re-probe and start C.
    src.set_support(AvailableSupport::Supported);
    let probes_before_retry = src.probes.load(Ordering::Relaxed);
    engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_watchdog: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(src.probes.load(Ordering::Relaxed), probes_before_retry + 1);
    assert!(engine.watchdog_config().is_some());
    engine.shutdown().await;
}
