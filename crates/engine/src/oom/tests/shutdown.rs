use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_receipt_binds_lifecycle_and_rejects_stale_or_premature_end() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    let home_dir = fx.dir.path().to_str().unwrap().to_string();
    fx.setup_yaml("mixed-port: 0\n", CoreOptions::default())
        .await;

    // 1. Late-waking Cancelled waiter: A cancelled, B takes over and finishes, new init opens
    //    Open(0); C wakes late from A's Cancelled receipt and must NOT shut down the new engine.
    let (a_tx, a_rx) = tokio::sync::oneshot::channel();
    let (_a_res_tx, a_res_rx) = tokio::sync::oneshot::channel();
    *lock(&fx.engine.test_hooks.after_pressure_clear) = Some((a_tx, a_res_rx));
    let owner_a = tokio::spawn({
        let e = fx.engine.clone();
        async move { e.shutdown().await }
    });
    tokio::time::timeout(GATE_TIMEOUT, a_rx)
        .await
        .unwrap()
        .unwrap();

    let (c_wait_tx, c_wait_rx) = tokio::sync::oneshot::channel();
    let (c_res_tx, c_res_rx) = tokio::sync::oneshot::channel();
    *lock(&fx.engine.pressure.hooks.after_receipt_wait) = Some((c_wait_tx, c_res_rx));
    let joined_c = fx.engine.pressure.hooks.shutdown_joined.notified();
    tokio::pin!(joined_c);
    joined_c.as_mut().enable();
    let waiter_c = tokio::spawn({
        let e = fx.engine.clone();
        async move { e.shutdown().await }
    });
    tokio::time::timeout(GATE_TIMEOUT, joined_c)
        .await
        .expect("C joined A's receipt");

    fx.engine.test_hooks.abort_teardown();
    let _ = owner_a.await;
    tokio::time::timeout(GATE_TIMEOUT, c_wait_rx)
        .await
        .expect("C observed Cancelled and paused before takeover")
        .unwrap();
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TeardownOwed(0));
    let epoch_a = fx.engine.pressure.current_epoch().unwrap();

    // B completes teardown, re-initializes, and a NEXT lifecycle shutdown ALSO cancels into
    // TeardownOwed with a DIFFERENT epoch while C is still paused. Releasing old C must not
    // touch the newer TeardownOwed phase, epoch, pressure, or teardown count.
    fx.engine.shutdown().await;
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
    fx.engine.init_async(&home_dir, 9).await.unwrap();
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));

    let (next_tx, next_rx) = tokio::sync::oneshot::channel();
    let (_next_res_tx, next_res_rx) = tokio::sync::oneshot::channel();
    *lock(&fx.engine.test_hooks.after_pressure_clear) = Some((next_tx, next_res_rx));
    let owner_next = tokio::spawn({
        let e = fx.engine.clone();
        async move { e.shutdown().await }
    });
    tokio::time::timeout(GATE_TIMEOUT, next_rx)
        .await
        .unwrap()
        .unwrap();
    fx.engine.test_hooks.abort_teardown();
    let _ = owner_next.await;
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TeardownOwed(0));
    let epoch_next = fx.engine.pressure.current_epoch().unwrap();
    assert_ne!(epoch_next, epoch_a);
    let clears_before_c = fx.engine.pressure.clear_count();
    let publishes_before_c = fx.engine.pressure.publish_count();
    let teardowns_before_c = fx.engine.test_hooks.teardown_count.load(Ordering::SeqCst);

    let _ = c_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, waiter_c)
        .await
        .expect("late-waking C returned cleanly")
        .unwrap();
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TeardownOwed(0));
    assert_eq!(fx.engine.pressure.current_epoch(), Some(epoch_next));
    assert_eq!(fx.engine.pressure.clear_count(), clears_before_c);
    assert_eq!(fx.engine.pressure.publish_count(), publishes_before_c);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    assert_eq!(
        fx.engine.test_hooks.teardown_count.load(Ordering::SeqCst),
        teardowns_before_c
    );

    // A legitimate fresh shutdown still takes over the newer TeardownOwed and finishes cleanly.
    fx.engine.shutdown().await;
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
    fx.engine.init_async(&home_dir, 9).await.unwrap();
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));

    // 2. Late-waking Completed waiter after re-init returns without touching new Open(0).
    let (a2_tx, a2_rx) = tokio::sync::oneshot::channel();
    let (a2_res_tx, a2_res_rx) = tokio::sync::oneshot::channel();
    *lock(&fx.engine.test_hooks.after_pressure_clear) = Some((a2_tx, a2_res_rx));
    let owner_a2 = tokio::spawn({
        let e = fx.engine.clone();
        async move { e.shutdown().await }
    });
    tokio::time::timeout(GATE_TIMEOUT, a2_rx)
        .await
        .unwrap()
        .unwrap();
    let (c2_wait_tx, c2_wait_rx) = tokio::sync::oneshot::channel();
    let (c2_res_tx, c2_res_rx) = tokio::sync::oneshot::channel();
    *lock(&fx.engine.pressure.hooks.after_receipt_wait) = Some((c2_wait_tx, c2_res_rx));
    let joined_c2 = fx.engine.pressure.hooks.shutdown_joined.notified();
    tokio::pin!(joined_c2);
    joined_c2.as_mut().enable();
    let waiter_c2 = tokio::spawn({
        let e = fx.engine.clone();
        async move { e.shutdown().await }
    });
    tokio::time::timeout(GATE_TIMEOUT, joined_c2).await.unwrap();
    let _ = a2_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, owner_a2)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(GATE_TIMEOUT, c2_wait_rx)
        .await
        .expect("C2 observed Completed and paused")
        .unwrap();

    fx.engine.init_async(&home_dir, 10).await.unwrap();
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));
    let _ = c2_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, waiter_c2)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));
    assert!(fx.engine.is_initialized());

    // 3. Stale-epoch end_shutdown and premature Draining + Completed are rejected in release
    //    and leave the active receipt InProgress until the legitimate guard finishes.
    let hold = Duration::from_secs(60);
    let (g, _) = fx.engine.pressure.admit_host_signal(2, hold).unwrap();
    let sg = fx.engine.pressure.begin_shutdown().await.unwrap();
    let epoch = fx.engine.pressure.current_epoch().unwrap();
    let (sub_epoch, active_rx) = fx.engine.pressure.subscribe_active_receipt().unwrap();
    assert_eq!(sub_epoch, epoch);
    let joined_waiter = fx.engine.pressure.hooks.shutdown_joined.notified();
    tokio::pin!(joined_waiter);
    joined_waiter.as_mut().enable();
    let active_waiter = tokio::spawn({
        let p = Arc::clone(&fx.engine.pressure);
        async move { p.begin_shutdown().await.is_some() }
    });
    tokio::time::timeout(GATE_TIMEOUT, joined_waiter)
        .await
        .expect("active waiter joined receipt");
    let clears_draining = fx.engine.pressure.clear_count();
    let publishes_draining = fx.engine.pressure.publish_count();

    fx.engine
        .pressure
        .end_shutdown_for_test(epoch, ShutdownEnd::Completed);
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Draining(1));
    assert_eq!(*active_rx.borrow(), ShutdownStatus::InProgress);
    assert!(!active_waiter.is_finished());
    assert_eq!(fx.engine.pressure.clear_count(), clears_draining);
    assert_eq!(fx.engine.pressure.publish_count(), publishes_draining);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning
    );

    fx.engine
        .pressure
        .end_shutdown_for_test(epoch + 1, ShutdownEnd::Cancelled);
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Draining(1));
    assert_eq!(*active_rx.borrow(), ShutdownStatus::InProgress);
    assert!(!active_waiter.is_finished());

    drop(g);
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TearingDown);
    assert_eq!(fx.engine.pressure.clear_count(), clears_draining + 1);
    fx.engine
        .pressure
        .end_shutdown_for_test(epoch.saturating_sub(1), ShutdownEnd::Completed);
    fx.engine
        .pressure
        .end_shutdown_for_test(epoch.saturating_sub(1), ShutdownEnd::Cancelled);
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TearingDown);
    assert_eq!(*active_rx.borrow(), ShutdownStatus::InProgress);
    assert!(!active_waiter.is_finished());
    assert_eq!(fx.engine.pressure.clear_count(), clears_draining + 1);

    sg.finish();
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
    assert_eq!(*active_rx.borrow(), ShutdownStatus::Completed);
    assert!(
        !tokio::time::timeout(GATE_TIMEOUT, active_waiter)
            .await
            .expect("legitimate finish unblocked active receipt waiter")
            .unwrap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn engine_drop_with_active_watchdog_publishes_clear_once() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;

    // Case A: Open(0) drop with an active watchdog deterministically idle between samples.
    let fx = EngineFixture::new();
    let (source, gate2) = BlockingSource::block_on_second(sample(92 * MIB, None));
    let mut receipts = fx.engine.watchdog.subscribe_receipts();
    fx.engine.set_watchdog_source(source);
    fx.setup_yaml(
        &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
        CoreOptions::default(),
    )
    .await;
    fx.engine.start_listeners().await;
    let r1 = tokio::time::timeout(GATE_TIMEOUT, receipts.recv())
        .await
        .expect("first watchdog sample completed")
        .expect("channel open");
    assert_eq!(r1.outcome, SampleOutcome::Applied { triggered: false });
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning
    );
    gate2.wait_entered().await;
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));

    let pressure = Arc::clone(&fx.engine.pressure);
    let clears_before = pressure.clear_count();
    let publishes_before = pressure.publish_count();
    drop(fx);

    assert_eq!(pressure.phase_kind(), PhaseKind::Closed);
    assert_eq!(pressure.clear_count(), clears_before + 1);
    assert_eq!(pressure.publish_count(), publishes_before + 1);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    gate2.release();
    let r2 = tokio::time::timeout(GATE_TIMEOUT, receipts.recv())
        .await
        .expect("second sample revoked after Engine::drop")
        .expect("channel open");
    assert_eq!(r2.outcome, SampleOutcome::Revoked);
    gate2.assert_explicitly_released();

    // Case B: Open(1) drop while sampler holds a live ActionGuard transitions to
    // TeardownOwed(1) without premature clear, and dropping the last permit clears once.
    let fx2 = EngineFixture::new();
    let (src2, gate_b) = BlockingSource::new(sample(92 * MIB, None));
    fx2.engine.set_watchdog_source(src2);
    let (perm_tx, perm_rx) = std::sync::mpsc::channel();
    let (perm_res_tx, perm_res_rx) = std::sync::mpsc::channel();
    *lock(&fx2.engine.watchdog.hooks.pause_after_action_permit) = Some((perm_tx, perm_res_rx));
    fx2.setup_yaml(
        &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
        CoreOptions::default(),
    )
    .await;
    fx2.engine.start_listeners().await;
    gate_b.wait_entered().await;
    gate_b.release();
    assert!(
        tokio::task::spawn_blocking(move || perm_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "sampler paused while holding live ActionGuard"
    );
    let pressure2 = Arc::clone(&fx2.engine.pressure);
    assert_eq!(Arc::strong_count(&fx2.engine), 1);
    assert_eq!(pressure2.phase_kind(), PhaseKind::Open(1));
    let clears2 = pressure2.clear_count();
    let publishes2 = pressure2.publish_count();
    // Run Engine::drop on an OS thread because watchdog.stop() serializes behind the sampler's
    // authority lock while close_on_drop() runs first and transitions Open(1) -> TeardownOwed(1).
    let drop_thread = std::thread::spawn(move || drop(fx2));
    wait_for_phase(
        &pressure2,
        PhaseKind::TeardownOwed(1),
        "Engine::drop did not transition Open(1) -> TeardownOwed(1)",
    )
    .await;
    assert_eq!(pressure2.clear_count(), clears2);
    assert_eq!(pressure2.publish_count(), publishes2);

    let _ = perm_res_tx.send(());
    tokio::time::timeout(
        GATE_TIMEOUT,
        tokio::task::spawn_blocking(move || drop_thread.join().unwrap()),
    )
    .await
    .expect("Engine::drop finished once sampler released authority and ActionGuard")
    .unwrap();
    assert_eq!(pressure2.phase_kind(), PhaseKind::TeardownOwed(0));
    assert_eq!(pressure2.clear_count(), clears2 + 1);
    assert_eq!(pressure2.publish_count(), publishes2 + 1);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    gate_b.assert_explicitly_released();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_shutdown_joins_same_receipt_and_tears_down_once() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    fx.setup_yaml("mixed-port: 0\n", CoreOptions::default())
        .await;

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
    *lock(&fx.engine.test_hooks.after_pressure_clear) = Some((entered_tx, resume_rx));
    let first = tokio::spawn({
        let e = fx.engine.clone();
        async move { e.shutdown().await }
    });
    tokio::time::timeout(GATE_TIMEOUT, entered_rx)
        .await
        .expect("first shutdown paused in teardown")
        .unwrap();

    let joined = fx.engine.pressure.hooks.shutdown_joined.notified();
    tokio::pin!(joined);
    joined.as_mut().enable();
    let second = tokio::spawn({
        let e = fx.engine.clone();
        async move { e.shutdown().await }
    });
    tokio::time::timeout(GATE_TIMEOUT, joined)
        .await
        .expect("second shutdown joined first shutdown's receipt");
    assert!(!second.is_finished());

    let _ = resume_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, first)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(GATE_TIMEOUT, second)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        fx.engine.test_hooks.teardown_count.load(Ordering::SeqCst),
        1
    );
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);

    let home_dir = fx.dir.path().to_str().unwrap().to_string();
    fx.engine.init_async(&home_dir, 0).await.unwrap();
    let (entered2_tx, entered2_rx) = tokio::sync::oneshot::channel();
    let (_resume2_tx, resume2_rx) = tokio::sync::oneshot::channel();
    *lock(&fx.engine.test_hooks.after_pressure_clear) = Some((entered2_tx, resume2_rx));
    let owner = tokio::spawn({
        let e = fx.engine.clone();
        async move { e.shutdown().await }
    });
    tokio::time::timeout(GATE_TIMEOUT, entered2_rx)
        .await
        .unwrap()
        .unwrap();
    let joined2 = fx.engine.pressure.hooks.shutdown_joined.notified();
    tokio::pin!(joined2);
    joined2.as_mut().enable();
    let takeover = tokio::spawn({
        let e = fx.engine.clone();
        async move { e.shutdown().await }
    });
    tokio::time::timeout(GATE_TIMEOUT, joined2)
        .await
        .expect("takeover caller joined owner's receipt");
    fx.engine.test_hooks.abort_teardown();
    let _ = owner.await;
    tokio::time::timeout(GATE_TIMEOUT, takeover)
        .await
        .expect("joined waiter took over cancelled shutdown and finished teardown")
        .unwrap();
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
    assert_eq!(fx.engine.task_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_init_is_exclusive_and_never_mixes_home_and_sdk() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let home_a = dir_a.path().to_str().unwrap().to_string();
    let home_b = dir_b.path().to_str().unwrap().to_string();

    let (mid_tx, mid_rx) = std::sync::mpsc::channel();
    let (res_tx, res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.test_hooks.init_before_config) = Some((mid_tx, res_rx));

    let init_a = tokio::spawn({
        let e = fx.engine.clone();
        let h = home_a.clone();
        async move { e.init_async(&h, 11).await }
    });
    assert!(
        tokio::task::spawn_blocking(move || mid_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "init A paused mid-commit under Initializing"
    );
    assert_eq!(
        fx.engine.pressure.phase_kind(),
        PhaseKind::Initializing(0, InitRollback::Open)
    );

    fx.engine.set_pressure(3);
    assert_eq!(fx.engine.pressure.timer_spawns(), 0);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 0);

    assert!(matches!(
        fx.engine.init(&home_b, 22),
        Err(crate::Failure::EngineBusy("initializing"))
    ));
    #[cfg(unix)]
    {
        let bad = concord_platform::HomeDir::with_owner(
            "/nonexistent/concord-oom-init-busy",
            u32::MAX - 1,
            u32::MAX - 1,
        );
        assert!(matches!(
            fx.engine.init_with_home(bad, 22),
            Err(crate::Failure::EngineBusy("initializing"))
        ));
    }

    let init_wait = fx.engine.pressure.hooks.init_waiting.notified();
    tokio::pin!(init_wait);
    init_wait.as_mut().enable();
    let init_b = tokio::spawn({
        let e = fx.engine.clone();
        let h = home_b.clone();
        async move { e.init_async(&h, 22).await }
    });
    tokio::time::timeout(GATE_TIMEOUT, init_wait)
        .await
        .expect("init B waited for init A's Initializing phase");
    assert!(!init_b.is_finished());

    let _ = res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, init_a)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::time::timeout(GATE_TIMEOUT, init_b)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));
    assert_eq!(fx.engine.sdk_version(), 22);
    let expected_b = std::fs::canonicalize(dir_b.path()).unwrap();
    let committed_home = std::fs::canonicalize(fx.engine.home().unwrap().root()).unwrap();
    assert_eq!(committed_home, expected_b);

    fx.engine.set_pressure(2);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning
    );
    fx.engine.shutdown().await;
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);

    #[cfg(unix)]
    {
        let bad = concord_platform::HomeDir::with_owner(
            "/nonexistent/concord-oom-closed-rollback",
            u32::MAX - 1,
            u32::MAX - 1,
        );
        let err = fx
            .engine
            .init_with_home(bad, 33)
            .expect_err("invalid home must fail validate_root");
        assert!(matches!(err, crate::Failure::Io(_)), "{err:?}");
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
    }
}
