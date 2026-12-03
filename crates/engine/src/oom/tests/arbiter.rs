use super::*;

#[tokio::test(start_paused = true)]
async fn arbiter_separates_host_hold_and_watchdog_continuous_state() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;

    fx.engine.pressure.set_watchdog(MemoryPressure::Warning);
    tokio::time::advance(Duration::from_secs(120)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning
    );

    fx.engine.set_pressure(3);
    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Critical
    );
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning
    );

    fx.engine.pressure.set_watchdog(MemoryPressure::None);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    fx.engine.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn host_pressure_hold_expires_without_watchdog_and_renews_monotonically() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    fx.setup_yaml("mixed-port: 0\n", CoreOptions::default())
        .await;
    assert!(fx.engine.watchdog_config().is_none());

    // Pure state-boundary check for monotonic non-shortening under out-of-order timestamps.
    let t0 = Instant::now();
    let hold = Duration::from_secs(60);
    let mut state = ArbiterState::default();
    state.apply_host(2, t0 + Duration::from_secs(30), hold);
    state.apply_host(2, t0 + Duration::from_secs(10), hold);
    state.expire_host(t0 + Duration::from_secs(85));
    assert_eq!(state.effective_pool(), MemoryPressure::Warning);
    state.expire_host(t0 + Duration::from_secs(91));
    assert_eq!(state.effective_pool(), MemoryPressure::None);
    state.apply_host(2, t0 + Duration::from_secs(130), hold);
    state.apply_host(3, t0 + Duration::from_secs(110), hold);
    state.expire_host(t0 + Duration::from_secs(185));
    assert_eq!(state.effective_pool(), MemoryPressure::Critical);
    state.expire_host(t0 + Duration::from_secs(191));
    assert_eq!(state.effective_pool(), MemoryPressure::None);

    fx.engine.set_pressure(2);
    assert_eq!(fx.engine.pressure.timer_spawns(), 1);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 2);

    tokio::time::advance(Duration::from_secs(50)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning
    );

    fx.engine.set_pressure(2);
    assert_eq!(fx.engine.pressure.timer_spawns(), 1);
    tokio::time::advance(Duration::from_secs(55)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 2);

    fx.engine.set_pressure(3);
    assert_eq!(fx.engine.pressure.timer_spawns(), 1);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Critical
    );
    tokio::time::advance(Duration::from_secs(55)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Critical
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 3);

    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 0);
    fx.engine.shutdown().await;
}

async fn run_direct_drop_check(hold_strong_across_select: bool) {
    let fx_drop = EngineFixture::new_async().await;
    assert!(fx_drop.engine.watchdog_config().is_none());
    fx_drop
        .engine
        .pressure
        .hooks
        .hold_strong_across_select
        .store(hold_strong_across_select, Ordering::Relaxed);
    let waiting = Arc::clone(&fx_drop.engine.pressure.hooks.timer_waiting);
    let is_waiting = waiting.notified();
    tokio::pin!(is_waiting);
    is_waiting.as_mut().enable();
    fx_drop.engine.set_pressure(3);
    tokio::time::timeout(GATE_TIMEOUT, is_waiting)
        .await
        .expect("host hold timer entered wait loop");
    let exited = Arc::clone(&fx_drop.engine.pressure.hooks.timer_exited);
    let is_exited = exited.notified();
    tokio::pin!(is_exited);
    is_exited.as_mut().enable();
    let weak_arbiter = Arc::downgrade(&fx_drop.engine.pressure);
    drop(fx_drop);
    // Assert Weak synchronously BEFORE the first await so a timer holding a strong Arc across
    // `select!` cannot hide behind cancellation during the exit await.
    assert_eq!(
        weak_arbiter.upgrade().is_none(),
        !hold_strong_across_select,
        "direct Engine drop weak reclamation check before first await (hold_strong={hold_strong_across_select})"
    );
    tokio::time::timeout(GATE_TIMEOUT, is_exited)
        .await
        .expect("host hold timer exited on direct Engine drop");
    assert!(weak_arbiter.upgrade().is_none());
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
}

#[tokio::test]
async fn shutdown_closes_arbiter_against_late_host_pressure_and_drop_reclaims_arbiter() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    fx.setup_yaml("mixed-port: 0\n", CoreOptions::default())
        .await;
    fx.engine.set_pressure(3);
    assert_eq!(fx.engine.pressure.timer_spawns(), 1);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Critical
    );

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
    *lock(&fx.engine.test_hooks.after_pressure_clear) = Some((entered_tx, resume_rx));
    let started = std::time::Instant::now();
    let shutdown_engine = fx.engine.clone();
    let shutdown_task = tokio::spawn(async move { shutdown_engine.shutdown().await });
    tokio::time::timeout(GATE_TIMEOUT, entered_rx)
        .await
        .expect("shutdown reached post-close sync point")
        .unwrap();

    fx.engine.set_pressure(2);
    fx.engine.set_pressure(3);
    assert_eq!(fx.engine.pressure.timer_spawns(), 1);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 0);

    let _ = resume_tx.send(());
    tokio::time::timeout(Duration::from_secs(1), shutdown_task)
        .await
        .expect("shutdown must finish quickly without waiting SHUTDOWN_GRACE")
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(fx.engine.task_count(), 0);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 0);

    fx.engine
        .init_async(fx.dir.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    fx.engine.set_pressure(2);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 2);
    fx.engine.shutdown().await;

    run_direct_drop_check(false).await;
    run_direct_drop_check(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_waits_for_admitted_host_signal_and_serializes_concurrent_init() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    let tun_pool = concord_tun::testing::registered_chunk_pool();
    let source = CountingSource::new(false, sample(40 * MIB, None));
    fx.engine.set_watchdog_source(source.clone());
    fx.setup_yaml(
        &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
        CoreOptions::default(),
    )
    .await;
    fx.engine.start_listeners().await;
    tokio::time::timeout(GATE_TIMEOUT, async {
        while source.samples.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("watchdog started before host signal");
    let samples_before_host = source.samples.load(Ordering::SeqCst);

    seed_all_pools(&tun_pool);
    let (alloc_tx, alloc_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.test_hooks.on_host_allocator_release) = Some(Arc::new(move || {
        let _ = alloc_tx.send(());
    }));
    let (mid_entered_tx, mid_entered_rx) = std::sync::mpsc::channel();
    let (mid_resume_tx, mid_resume_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.pressure.hooks.before_tail_end) = Some((mid_entered_tx, mid_resume_rx));
    let timer_waiting = Arc::clone(&fx.engine.pressure.hooks.timer_waiting);
    let wait_timer = timer_waiting.notified();
    tokio::pin!(wait_timer);
    wait_timer.as_mut().enable();
    let timer_exited = Arc::clone(&fx.engine.pressure.hooks.timer_exited);
    let exited = timer_exited.notified();
    tokio::pin!(exited);
    exited.as_mut().enable();

    let signal_engine = fx.engine.clone();
    let signal_thread = std::thread::spawn(move || {
        signal_engine.set_pressure(3);
    });
    assert!(
        tokio::task::spawn_blocking(move || mid_entered_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "admitted host signal reached end-of-tail pause"
    );
    assert_eq!(fx.engine.pressure.timer_spawns(), 1);
    tokio::time::timeout(GATE_TIMEOUT, wait_timer)
        .await
        .expect("hold timer entered select before shutdown");
    assert_all_pools_drained(&tun_pool);
    assert!(
        tokio::task::spawn_blocking(move || alloc_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "host allocator release ran before tail end"
    );
    tokio::time::timeout(GATE_TIMEOUT, async {
        while source.samples.load(Ordering::SeqCst) <= samples_before_host {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("watchdog woke on external pressure before tail end");

    let (post_close_entered_tx, mut post_close_entered_rx) = tokio::sync::oneshot::channel();
    let (post_close_resume_tx, post_close_resume_rx) = tokio::sync::oneshot::channel();
    *lock(&fx.engine.test_hooks.after_pressure_clear) =
        Some((post_close_entered_tx, post_close_resume_rx));
    let drain_wait = fx.engine.pressure.hooks.drain_waiting.notified();
    tokio::pin!(drain_wait);
    drain_wait.as_mut().enable();
    let shutdown_engine = fx.engine.clone();
    let shutdown_task = tokio::spawn(async move { shutdown_engine.shutdown().await });

    tokio::time::timeout(GATE_TIMEOUT, drain_wait)
        .await
        .expect("shutdown entered drain wait while tail-end guard held");
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Draining(1));
    assert_eq!(fx.engine.pressure.clear_count(), 0);
    assert!(post_close_entered_rx.try_recv().is_err());
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Critical
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 3);

    let _ = mid_resume_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, &mut post_close_entered_rx)
        .await
        .expect("shutdown passed wait_drained once admitted signal tail finished")
        .unwrap();
    tokio::time::timeout(GATE_TIMEOUT, exited)
        .await
        .expect("hold timer exited via stop.cancelled once drain completed");
    tokio::task::spawn_blocking(move || signal_thread.join().unwrap())
        .await
        .unwrap();
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TearingDown);
    assert_eq!(fx.engine.pressure.clear_count(), 1);
    let publishes_after_drain = fx.engine.pressure.publish_count();
    assert_eq!(fx.engine.pressure.timer_spawns(), 1);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 0);

    let home_dir = fx.dir.path().to_str().unwrap().to_string();
    let sync_err = fx
        .engine
        .init(&home_dir, 0)
        .expect_err("sync init must return busy error while shutdown is in progress");
    assert!(
        matches!(sync_err, crate::Failure::EngineBusy("shutting_down")),
        "{sync_err:?}"
    );
    #[cfg(unix)]
    {
        let bad_home = concord_platform::HomeDir::with_owner(
            "/nonexistent/concord-oom-busy-before-validate",
            u32::MAX - 1,
            u32::MAX - 1,
        );
        let bad_err = fx
            .engine
            .init_with_home(bad_home, 0)
            .expect_err("busy check must precede home.validate_root");
        assert!(
            matches!(bad_err, crate::Failure::EngineBusy("shutting_down")),
            "{bad_err:?}"
        );
    }

    let init_wait = fx.engine.pressure.hooks.init_waiting.notified();
    tokio::pin!(init_wait);
    init_wait.as_mut().enable();
    let init_engine = fx.engine.clone();
    let home_async = home_dir.clone();
    let mut init_task = tokio::spawn(async move { init_engine.init_async(&home_async, 0).await });
    tokio::time::timeout(GATE_TIMEOUT, init_wait)
        .await
        .expect("init_async entered observable wait");
    assert!(!init_task.is_finished());

    fx.engine.set_pressure(3);
    assert_eq!(fx.engine.pressure.timer_spawns(), 1);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 0);

    let _ = post_close_resume_tx.send(());
    tokio::time::timeout(Duration::from_secs(1), shutdown_task)
        .await
        .expect("shutdown finished cleanly after draining admitted host signal tasks")
        .unwrap();
    assert_eq!(fx.engine.pressure.clear_count(), 1);
    assert_eq!(fx.engine.pressure.publish_count(), publishes_after_drain);
    assert_eq!(fx.engine.task_count(), 0);

    tokio::time::timeout(GATE_TIMEOUT, &mut init_task)
        .await
        .expect("waiting init_async unblocked once shutdown finished")
        .unwrap()
        .expect("re-init succeeded after shutdown");
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 0);

    let wait_timer2 = fx.engine.pressure.hooks.timer_waiting.notified();
    tokio::pin!(wait_timer2);
    wait_timer2.as_mut().enable();
    fx.engine.set_pressure(2);
    tokio::time::timeout(GATE_TIMEOUT, wait_timer2)
        .await
        .expect("second hold timer parked in select before shutdown");
    let clears_before = fx.engine.pressure.clear_count();
    let publishes_before = fx.engine.pressure.publish_count();
    fx.engine.shutdown().await;
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
    assert_eq!(fx.engine.pressure.clear_count(), clears_before + 1);
    assert_eq!(fx.engine.pressure.publish_count(), publishes_before + 1);
    assert_eq!(fx.engine.task_count(), 0);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 0);
}

fn free_loopback_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_cancel_at_all_three_points_marks_teardown_owed_and_retry_completes() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    let home_dir = fx.dir.path().to_str().unwrap().to_string();

    // Point 1: cancel while actually queued on an occupied Engine::state lock.
    let port1 = free_loopback_port();
    let (blocking1, gate1) = BlockingSource::new(sample(98 * MIB, None));
    let mut receipts = fx.engine.watchdog.subscribe_receipts();
    fx.engine.set_watchdog_source(blocking1);
    fx.setup_yaml(
        &format!("mixed-port: {port1}\nmemory-limit: {}\n", 100 * MIB),
        CoreOptions::default(),
    )
    .await;
    fx.engine.start_listeners().await;
    assert!(std::net::TcpListener::bind(("127.0.0.1", port1)).is_err());
    let (record1, _reg1) = fx.register_conn();
    gate1.wait_entered().await;

    let clears_before1 = fx.engine.pressure.clear_count();
    let publishes_before1 = fx.engine.pressure.publish_count();
    let state_guard = fx.engine.lock_state_for_test().await;
    let sd1 = tokio::spawn({
        let e = fx.engine.clone();
        async move { e.shutdown().await }
    });
    tokio::time::timeout(GATE_TIMEOUT, async {
        while fx.engine.pressure.phase_kind() != PhaseKind::TearingDown
            || fx.engine.watchdog.active_config().is_some()
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("shutdown sealed, stopped watchdog, and queued on Engine::state");
    assert!(!sd1.is_finished());
    assert_eq!(fx.engine.pressure.clear_count(), clears_before1 + 1);
    assert_eq!(fx.engine.pressure.publish_count(), publishes_before1 + 1);
    fx.engine.test_hooks.abort_teardown();
    let _ = sd1.await;
    drop(state_guard);

    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TeardownOwed(0));
    gate1.release();
    let receipt1 = tokio::time::timeout(GATE_TIMEOUT, receipts.recv())
        .await
        .expect("revoked sample receipt arrived")
        .expect("channel open");
    assert_eq!(receipt1.outcome, SampleOutcome::Revoked);
    gate1.assert_explicitly_released();
    assert!(!record1.is_closed());
    assert!(matches!(
        fx.engine.init(&home_dir, 0),
        Err(crate::Failure::EngineBusy("teardown_owed"))
    ));
    assert!(matches!(
        fx.engine.init_async(&home_dir, 0).await,
        Err(crate::Failure::TeardownOwed)
    ));

    fx.engine.shutdown().await;
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
    assert_eq!(fx.engine.pressure.clear_count(), clears_before1 + 1);
    assert_eq!(fx.engine.pressure.publish_count(), publishes_before1 + 1);
    assert!(record1.is_closed());
    assert!(!fx.engine.is_initialized());
    assert_eq!(fx.engine.task_count(), 0);
    drop(std::net::TcpListener::bind(("127.0.0.1", port1)).expect("port1 released"));
    fx.engine.init_async(&home_dir, 0).await.unwrap();
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));

    // Point 2: cancel while actually waiting in wait_drained; verify revoked sample, rejected
    // level=3 signal, timer suspended in select!, and single clear/publish.
    let port2 = free_loopback_port();
    let (blocking2, gate2) = BlockingSource::new(sample(98 * MIB, None));
    let mut receipts2 = fx.engine.watchdog.subscribe_receipts();
    fx.engine.set_watchdog_source(blocking2);
    fx.setup_yaml(
        &format!("mixed-port: {port2}\nmemory-limit: {}\n", 100 * MIB),
        CoreOptions::default(),
    )
    .await;
    fx.engine.start_listeners().await;
    let (record2, _reg2) = fx.register_conn();
    gate2.wait_entered().await;

    let (mid_tx, mid_rx) = std::sync::mpsc::channel();
    let (res_tx, res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.pressure.hooks.before_tail_end) = Some((mid_tx, res_rx));
    let timer_waiting = Arc::clone(&fx.engine.pressure.hooks.timer_waiting);
    let wait_timer = timer_waiting.notified();
    tokio::pin!(wait_timer);
    wait_timer.as_mut().enable();
    let timer_exited = Arc::clone(&fx.engine.pressure.hooks.timer_exited);
    let exited = timer_exited.notified();
    tokio::pin!(exited);
    exited.as_mut().enable();

    let sig_engine = fx.engine.clone();
    let sig_thread = std::thread::spawn(move || sig_engine.set_pressure(1));
    assert!(
        tokio::task::spawn_blocking(move || mid_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap()
    );
    tokio::time::timeout(GATE_TIMEOUT, wait_timer)
        .await
        .expect("hold timer suspended in select before shutdown");

    let drain_wait = fx.engine.pressure.hooks.drain_waiting.notified();
    tokio::pin!(drain_wait);
    drain_wait.as_mut().enable();
    let sd2 = tokio::spawn({
        let e = fx.engine.clone();
        async move { e.shutdown().await }
    });
    tokio::time::timeout(GATE_TIMEOUT, drain_wait)
        .await
        .expect("shutdown entered wait_drained");
    let clears_before_drain_drop = fx.engine.pressure.clear_count();
    let publishes_before_drain_drop = fx.engine.pressure.publish_count();
    fx.engine.test_hooks.abort_teardown();
    let _ = sd2.await;

    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TeardownOwed(1));
    gate2.release();
    let receipt2 = tokio::time::timeout(GATE_TIMEOUT, receipts2.recv())
        .await
        .expect("point-2 revoked receipt arrived")
        .expect("channel open");
    assert_eq!(receipt2.outcome, SampleOutcome::Revoked);
    gate2.assert_explicitly_released();
    assert!(!record2.is_closed());

    fx.engine.set_pressure(3);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 1);
    assert!(matches!(
        fx.engine.init(&home_dir, 0),
        Err(crate::Failure::EngineBusy("teardown_owed"))
    ));
    assert!(matches!(
        fx.engine.init_async(&home_dir, 0).await,
        Err(crate::Failure::TeardownOwed)
    ));

    let _ = res_tx.send(());
    tokio::task::spawn_blocking(move || sig_thread.join().unwrap())
        .await
        .unwrap();
    tokio::time::timeout(GATE_TIMEOUT, exited)
        .await
        .expect("last in-flight guard drop cancelled hold timer in select");
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TeardownOwed(0));
    assert_eq!(
        fx.engine.pressure.clear_count(),
        clears_before_drain_drop + 1
    );
    assert_eq!(
        fx.engine.pressure.publish_count(),
        publishes_before_drain_drop + 1
    );
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 0);
    assert!(matches!(
        fx.engine.init(&home_dir, 0),
        Err(crate::Failure::EngineBusy("teardown_owed"))
    ));
    assert!(matches!(
        fx.engine.init_async(&home_dir, 0).await,
        Err(crate::Failure::TeardownOwed)
    ));

    fx.engine.shutdown().await;
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
    assert_eq!(
        fx.engine.pressure.clear_count(),
        clears_before_drain_drop + 1
    );
    assert_eq!(
        fx.engine.pressure.publish_count(),
        publishes_before_drain_drop + 1
    );
    assert!(record2.is_closed());
    assert!(!fx.engine.is_initialized());
    drop(std::net::TcpListener::bind(("127.0.0.1", port2)).expect("port2 released"));
    fx.engine.init_async(&home_dir, 0).await.unwrap();

    // Point 3: cancel mid-teardown AFTER mitm.shutdown and listeners.stop_all have already
    // executed, while genuinely blocked on Engine::tun lock.
    let port3 = free_loopback_port();
    let (blocking3, gate3) = BlockingSource::new(sample(98 * MIB, None));
    let mut receipts3 = fx.engine.watchdog.subscribe_receipts();
    fx.engine.set_watchdog_source(blocking3);
    fx.setup_yaml(
        &format!("mixed-port: {port3}\nmemory-limit: {}\n", 100 * MIB),
        CoreOptions::default(),
    )
    .await;
    fx.engine.start_listeners().await;
    assert!(std::net::TcpListener::bind(("127.0.0.1", port3)).is_err());
    let (record3, _reg3) = fx.register_conn();
    gate3.wait_entered().await;

    let clears_before3 = fx.engine.pressure.clear_count();
    let publishes_before3 = fx.engine.pressure.publish_count();
    fx.engine
        .test_hooks
        .reached_tun_lock
        .store(false, Ordering::SeqCst);
    let tun_guard = fx.engine.lock_tun_for_test().await;
    let mut sd3 = Box::pin(fx.engine.shutdown());
    let deadline = tokio::time::Instant::now() + GATE_TIMEOUT;
    let mut reached_tun = false;
    while tokio::time::Instant::now() < deadline {
        let polled = poll_once(&mut sd3).await;
        assert!(
            polled.is_pending(),
            "sd3 must stay Pending while Engine.tun lock is held"
        );
        if fx.engine.test_hooks.reached_tun_lock.load(Ordering::SeqCst) {
            reached_tun = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        reached_tun,
        "sd3 must finish listeners.stop_all() and suspend directly on Engine.tun.lock()"
    );
    let rebound = std::net::TcpListener::bind(("127.0.0.1", port3))
        .expect("listeners.stop_all() must have released port3 before Engine.tun.lock()");
    drop(rebound);
    assert!(fx.engine.is_initialized());
    assert!(!record3.is_closed());
    assert_eq!(fx.engine.pressure.clear_count(), clears_before3 + 1);
    assert_eq!(fx.engine.pressure.publish_count(), publishes_before3 + 1);
    fx.engine.test_hooks.abort_teardown();
    sd3.await;
    drop(tun_guard);

    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TeardownOwed(0));
    gate3.release();
    let receipt3 = tokio::time::timeout(GATE_TIMEOUT, receipts3.recv())
        .await
        .expect("point-3 revoked receipt arrived")
        .expect("channel open");
    assert_eq!(receipt3.outcome, SampleOutcome::Revoked);
    gate3.assert_explicitly_released();
    assert!(!record3.is_closed());
    assert!(matches!(
        fx.engine.init(&home_dir, 0),
        Err(crate::Failure::EngineBusy("teardown_owed"))
    ));
    assert!(matches!(
        fx.engine.init_async(&home_dir, 0).await,
        Err(crate::Failure::TeardownOwed)
    ));

    fx.engine.shutdown().await;
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
    assert_eq!(fx.engine.pressure.clear_count(), clears_before3 + 1);
    assert_eq!(fx.engine.pressure.publish_count(), publishes_before3 + 1);
    assert!(record3.is_closed());
    assert!(!fx.engine.is_initialized());
    fx.engine.init_async(&home_dir, 0).await.unwrap();
    fx.engine.shutdown().await;
}
