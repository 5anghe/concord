use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn watchdog_seal_configure_and_initializing_interleavings() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    let home_dir = fx.dir.path().to_str().unwrap().to_string();

    // Interleaving 1: sampler passed generation check, pauses before enter_action; shutdown
    // seals meanwhile; released sampler gets Revoked and cannot close active connection.
    let critical = CountingSource::new(false, sample(98 * MIB, None));
    let mut receipts = fx.engine.watchdog.subscribe_receipts();
    fx.engine.set_watchdog_source(critical);
    let (auth_tx, auth_rx) = std::sync::mpsc::channel();
    let (auth_res_tx, auth_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.watchdog.hooks.pause_after_auth) = Some((auth_tx, auth_res_rx));
    fx.setup_yaml(
        &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
        CoreOptions::default(),
    )
    .await;
    fx.engine.start_listeners().await;
    let (record, _reg) = fx.register_conn();

    assert!(
        tokio::task::spawn_blocking(move || auth_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "sampler passed generation check and paused before enter_action"
    );
    let state_guard = fx.engine.lock_state_for_test().await;
    let sd1 = tokio::spawn({
        let e = fx.engine.clone();
        async move { e.shutdown().await }
    });
    wait_for_phase(
        &fx.engine.pressure,
        PhaseKind::TearingDown,
        "shutdown sealed phase while sampler held authority",
    )
    .await;

    let _ = auth_res_tx.send(());
    let receipt = tokio::time::timeout(GATE_TIMEOUT, receipts.recv())
        .await
        .expect("post-auth sampler receipt arrived")
        .expect("channel open");
    assert_eq!(receipt.outcome, SampleOutcome::Revoked);
    assert!(
        !record.is_closed(),
        "sampler past generation check must not close connections after seal"
    );
    drop(state_guard);
    tokio::time::timeout(GATE_TIMEOUT, sd1)
        .await
        .unwrap()
        .unwrap();
    assert!(record.is_closed());
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);

    // Interleaving 2: update holds Engine.state and pauses right before watchdog.configure
    // acquires slot; shutdown seals the arbiter, completes watchdog.stop(), and queues on
    // Engine.state; configure must then refuse to start an orphan watchdog task.
    fx.engine.init_async(&home_dir, 0).await.unwrap();
    let quiet = CountingSource::new(false, sample(20 * MIB, None));
    fx.engine.set_watchdog_source(quiet.clone());
    fx.setup_yaml("mixed-port: 0\n", CoreOptions::default())
        .await;
    fx.engine.start_listeners().await;

    let gen_before_sd2 = fx.engine.watchdog.current_generation();
    let epoch_before_sd2 = fx.engine.watchdog.slot_epoch();
    let (cfg_tx, cfg_rx) = std::sync::mpsc::channel();
    let (cfg_res_tx, cfg_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.watchdog.hooks.pause_before_configure_enter) = Some((cfg_tx, cfg_res_rx));
    let upd = tokio::spawn({
        let e = fx.engine.clone();
        async move {
            e.update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(100 * MIB),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
        }
    });
    assert!(
        tokio::task::spawn_blocking(move || cfg_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "configure paused holding Engine.state before acquiring watchdog slot"
    );
    let sd2 = tokio::spawn({
        let e = fx.engine.clone();
        async move { e.shutdown().await }
    });
    tokio::time::timeout(GATE_TIMEOUT, async {
        while fx.engine.pressure.phase_kind() != PhaseKind::TearingDown
            || fx.engine.watchdog.slot_epoch() <= epoch_before_sd2
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("shutdown sealed phase and finished watchdog.stop() while update held Engine.state");
    assert_eq!(fx.engine.watchdog.current_generation(), gen_before_sd2);
    let _ = cfg_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, upd)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::time::timeout(GATE_TIMEOUT, sd2)
        .await
        .unwrap()
        .unwrap();
    assert!(
        fx.engine.watchdog_config().is_none(),
        "configure after shutdown seal and watchdog.stop() must not spawn an orphan watchdog"
    );
    assert_eq!(fx.engine.task_count(), 0);
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);

    // Bare init_async BEFORE touching watchdog source or setup_yaml must NOT resurrect the
    // rejected post-seal 100 MiB configuration.
    let quiet_samples_before_reinit = quiet.samples.load(Ordering::SeqCst);
    fx.engine.init_async(&home_dir, 0).await.unwrap();
    assert!(
        fx.engine.watchdog_config().is_none(),
        "bare init_async after shutdown must not resurrect a rejected post-seal configure"
    );
    assert_eq!(
        fx.engine.task_count(),
        0,
        "bare init_async after shutdown must not spawn any watchdog sampler task"
    );
    assert_eq!(
        quiet.samples.load(Ordering::SeqCst),
        quiet_samples_before_reinit
    );

    // Interleaving 3: an update holding Engine.state configures while an init waits for that
    // state in Initializing; configure defers without premature revoke, and the init, once it
    // commits back to Open, applies the deferred config under permit.
    let live_src = CountingSource::new(false, sample(20 * MIB, None));
    fx.engine.set_watchdog_source(live_src.clone());
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_limit: Some(100 * MIB),
            ..Default::default()
        },
    )
    .await;
    fx.engine.start_listeners().await;
    assert_eq!(
        fx.engine.watchdog_config().map(|c| c.memory_limit),
        Some(100 * MIB)
    );
    let gen_before_reinit = fx.engine.watchdog.current_generation();

    let (cfg_tx, cfg_rx) = std::sync::mpsc::channel();
    let (cfg_res_tx, cfg_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.watchdog.hooks.pause_before_configure_enter) = Some((cfg_tx, cfg_res_rx));
    let (pre_tx, pre_rx) = std::sync::mpsc::channel();
    let (pre_res_tx, pre_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.test_hooks.before_resync) = Some((pre_tx, pre_res_rx));
    let update = tokio::spawn({
        let e = fx.engine.clone();
        async move {
            e.update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(120 * MIB),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
        }
    });
    assert!(
        tokio::task::spawn_blocking(move || cfg_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "the update holds Engine.state at the watchdog configure"
    );
    let reinit = crate::engine::commit_tests::init_behind_commit(
        &fx.engine,
        std::path::Path::new(&home_dir),
        7,
    )
    .await;
    assert_eq!(
        fx.engine.pressure.phase_kind(),
        PhaseKind::Initializing(0, InitRollback::Open)
    );
    let _ = cfg_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, update)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        tokio::task::spawn_blocking(move || pre_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "the init commits once the update releases Engine.state and stops before resync"
    );
    assert_eq!(
        fx.engine.watchdog_config().map(|c| c.memory_limit),
        Some(100 * MIB),
        "configure during Initializing must defer rather than revoke prematurely"
    );
    assert_eq!(fx.engine.watchdog.current_generation(), gen_before_reinit);
    let samples_before_resync = live_src.samples.load(Ordering::SeqCst);
    let _ = pre_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reinit)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        fx.engine.watchdog_config().map(|c| c.memory_limit),
        Some(120 * MIB),
        "finish_init must resync deferred watchdog config once back in Open"
    );
    assert!(fx.engine.watchdog.current_generation() > gen_before_reinit);
    tokio::time::timeout(GATE_TIMEOUT, async {
        while live_src.samples.load(Ordering::SeqCst) <= samples_before_resync {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("resynced watchdog resumed sampling after init commit");

    // Interleaving 4a: both `enabled == false` and enabled-with-no-runnable-policy take permit.
    for (label, disable_opts) in [
        (
            "disabled",
            CoreOptions {
                memory_limit: Some(0),
                ..Default::default()
            },
        ),
        (
            "enabled_policy_none",
            CoreOptions {
                memory_watchdog: Some(true),
                memory_limit: Some(0),
                ..Default::default()
            },
        ),
    ] {
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(120 * MIB),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(
            fx.engine.watchdog_config().map(|c| c.memory_limit),
            Some(120 * MIB),
            "{label}: active before disable"
        );
        let (dis_tx, dis_rx) = std::sync::mpsc::channel();
        let (dis_res_tx, dis_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.watchdog.hooks.pause_configure_with_permit) = Some((dis_tx, dis_res_rx));
        let disable_upd = tokio::spawn({
            let e = fx.engine.clone();
            async move {
                e.update(UpdateRequest {
                    options: Some(disable_opts),
                    ..Default::default()
                })
                .await
            }
        });
        assert!(
            tokio::task::spawn_blocking(move || dis_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap(),
            "{label}: disable configure paused inside slot while holding action permit"
        );
        assert_eq!(
            fx.engine.pressure.phase_kind(),
            PhaseKind::Open(1),
            "{label}"
        );
        let _ = dis_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, disable_upd)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(fx.engine.watchdog_config().is_none(), "{label}");
    }

    // Interleaving 4b: permit stays held through the single real commit boundary.
    let (perm_tx, perm_rx) = std::sync::mpsc::channel();
    let (perm_res_tx, perm_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.watchdog.hooks.pause_configure_with_permit) = Some((perm_tx, perm_res_rx));
    let commit_observations = Arc::new(Mutex::new(Vec::new()));
    {
        let obs = commit_observations.clone();
        let pressure = fx.engine.pressure.clone();
        *lock(&fx.engine.watchdog.hooks.on_commit_boundary) = Some(Arc::new(move || {
            lock(&obs).push((pressure.phase_kind(), pressure.clear_count()));
        }));
    }
    let enable_upd = tokio::spawn({
        let e = fx.engine.clone();
        async move {
            e.update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(110 * MIB),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
        }
    });
    assert!(
        tokio::task::spawn_blocking(move || perm_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "enable configure paused inside slot while holding action permit before commit"
    );
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(1));
    let clears_before4 = fx.engine.pressure.clear_count();
    let publishes_before4 = fx.engine.pressure.publish_count();
    let sd4 = tokio::spawn({
        let e = fx.engine.clone();
        async move { e.shutdown().await }
    });
    wait_for_phase(
        &fx.engine.pressure,
        PhaseKind::Draining(1),
        "shutdown saw in-flight configure permit and entered Draining(1)",
    )
    .await;
    assert_eq!(
        fx.engine.pressure.clear_count(),
        clears_before4,
        "pressure clear must wait while configure holds its action permit"
    );
    assert_eq!(fx.engine.pressure.publish_count(), publishes_before4);

    let _ = perm_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, enable_upd)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::time::timeout(GATE_TIMEOUT, sd4)
        .await
        .unwrap()
        .unwrap();
    *lock(&fx.engine.watchdog.hooks.on_commit_boundary) = None;
    assert_eq!(
        *lock(&commit_observations),
        vec![(PhaseKind::Draining(1), clears_before4)],
        "action permit must stay held through the single real commit boundary before draining"
    );
    assert_eq!(fx.engine.pressure.clear_count(), clears_before4 + 1);
    assert_eq!(fx.engine.pressure.publish_count(), publishes_before4 + 1);
    assert!(fx.engine.watchdog_config().is_none());
    assert_eq!(fx.engine.task_count(), 0);
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bare_reinit_preserves_running_watchdog_generation_wake_and_clean_stop() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    let home_dir = fx.dir.path().to_str().unwrap().to_string();
    let src = CountingSource::new(false, sample(20 * MIB, None));
    let mut receipts = fx.engine.watchdog.subscribe_receipts();
    fx.engine.set_watchdog_source(src.clone());
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_limit: Some(100 * MIB),
            ..Default::default()
        },
    )
    .await;
    fx.engine.start_listeners().await;

    let gen0 = fx.engine.watchdog.current_generation();
    let first = tokio::time::timeout(GATE_TIMEOUT, receipts.recv())
        .await
        .expect("initial watchdog sample ran")
        .unwrap();
    assert_eq!(first.generation, gen0);
    assert_eq!(first.outcome, SampleOutcome::Applied { triggered: false });

    // Bare init and init_async must preserve the running watchdog generation and handles.
    fx.engine.init(&home_dir, 0).unwrap();
    fx.engine.init_async(&home_dir, 0).await.unwrap();
    assert_eq!(
        fx.engine.watchdog_config().map(|c| c.memory_limit),
        Some(100 * MIB),
        "bare re-init must keep running watchdog config intact"
    );
    assert_eq!(
        fx.engine.watchdog.current_generation(),
        gen0,
        "bare re-init must preserve the exact running generation"
    );

    // Host pressure (level 2) wakes gen0; after short host hold expires, gen0 holds Warning.
    fx.engine.set_pressure_hold(Duration::from_millis(30));
    while receipts.try_recv().is_ok() {}
    *lock(&src.current) = sample(92 * MIB, None);
    fx.engine.set_pressure(2);
    tokio::time::timeout(GATE_TIMEOUT, async {
        loop {
            let r = receipts.recv().await.unwrap();
            if r.generation == gen0
                && matches!(r.outcome, SampleOutcome::Applied { triggered: false })
            {
                break;
            }
        }
    })
    .await
    .expect("same running watchdog generation woke on host pressure");
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning,
        "running watchdog generation must hold Warning pressure after host hold expires"
    );

    // Disabling the watchdog must cancel the running loop immediately and clear Warning.
    let exited = fx.engine.watchdog.exited_notify();
    let wait_exit = exited.notified();
    tokio::pin!(wait_exit);
    wait_exit.as_mut().enable();
    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_limit: Some(0),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    tokio::time::timeout(GATE_TIMEOUT, wait_exit)
        .await
        .expect("disabling running watchdog cancelled loop immediately");
    assert!(fx.engine.watchdog_config().is_none());
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None,
        "disabling active watchdog must clear published Warning pressure"
    );
    fx.engine.shutdown().await;
    assert_eq!(fx.engine.task_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deferred_disable_and_policy_none_during_reinit_clear_active_watchdog_pressure() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    for (label, disable_opts) in [
        (
            "disabled",
            CoreOptions {
                memory_limit: Some(0),
                ..Default::default()
            },
        ),
        (
            "enabled_policy_none",
            CoreOptions {
                memory_watchdog: Some(true),
                memory_limit: Some(0),
                ..Default::default()
            },
        ),
    ] {
        let fx = EngineFixture::new();
        let home_dir = fx.dir.path().to_str().unwrap().to_string();
        let src = CountingSource::new(false, sample(92 * MIB, None));
        let mut receipts = fx.engine.watchdog.subscribe_receipts();
        fx.engine.set_watchdog_source(src);
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_limit: Some(100 * MIB),
                ..Default::default()
            },
        )
        .await;
        fx.engine.start_listeners().await;

        // Wait for the running sampler to publish Warning pressure into the arbiter.
        tokio::time::timeout(GATE_TIMEOUT, async {
            loop {
                let r = receipts.recv().await.unwrap();
                if matches!(r.outcome, SampleOutcome::Applied { triggered: false })
                    && concord_common::pressure::memory_pressure() == MemoryPressure::Warning
                {
                    break;
                }
            }
        })
        .await
        .expect("active watchdog armed Warning before re-init");
        let gen0 = fx.engine.watchdog.current_generation();

        let (mid_tx, mid_rx) = std::sync::mpsc::channel();
        let (mid_res_tx, mid_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.test_hooks.init_before_config) = Some((mid_tx, mid_res_rx));
        let reinit = tokio::spawn({
            let e = fx.engine.clone();
            let h = home_dir.clone();
            async move { e.init_async(&h, 7).await }
        });
        assert!(
            tokio::task::spawn_blocking(move || mid_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap(),
            "{label}: reinit paused mid-init"
        );
        assert_eq!(
            fx.engine.pressure.phase_kind(),
            PhaseKind::Initializing(0, InitRollback::Open),
            "{label}"
        );

        // Configure disable / enabled-with-no-runnable-policy during Initializing: must record
        // intent without premature revocation.
        fx.engine
            .update(UpdateRequest {
                options: Some(disable_opts),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(
            fx.engine.watchdog.current_generation(),
            gen0,
            "{label}: deferred disable must not revoke before leaving Initializing"
        );

        let commit_phases = Arc::new(Mutex::new(Vec::new()));
        {
            let obs = commit_phases.clone();
            let pressure = fx.engine.pressure.clone();
            *lock(&fx.engine.watchdog.hooks.on_commit_boundary) = Some(Arc::new(move || {
                lock(&obs).push(pressure.phase_kind());
            }));
        }
        let exited = fx.engine.watchdog.exited_notify();
        let wait_exit = exited.notified();
        tokio::pin!(wait_exit);
        wait_exit.as_mut().enable();

        let _ = mid_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, reinit)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        *lock(&fx.engine.watchdog.hooks.on_commit_boundary) = None;

        tokio::time::timeout(GATE_TIMEOUT, wait_exit)
            .await
            .expect("deferred disable cancelled running watchdog on commit");
        assert_eq!(
            *lock(&commit_phases),
            vec![PhaseKind::Open(1)],
            "{label}: deferred disable must commit exactly once under permit after returning to Open"
        );
        assert!(fx.engine.watchdog_config().is_none(), "{label}");
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None,
            "{label}: stale Warning pressure must be cleared by the permitted commit in Open"
        );
        fx.engine.shutdown().await;
        assert_eq!(fx.engine.task_count(), 0, "{label}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reinit_a_b_a_keeps_running_a_and_never_starts_b() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    let home_dir = fx.dir.path().to_str().unwrap().to_string();
    let src = CountingSource::new(false, sample(20 * MIB, None));
    let mut receipts = fx.engine.watchdog.subscribe_receipts();
    fx.engine.set_watchdog_source(src.clone());
    fx.setup_yaml("mixed-port: 0\n", CoreOptions::default())
        .await;
    fx.engine.start_listeners().await;

    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_limit: Some(100 * MIB),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        fx.engine.watchdog_config().map(|c| c.memory_limit),
        Some(100 * MIB)
    );
    let gen_a = fx.engine.watchdog.current_generation();

    let commit_count = Arc::new(AtomicUsize::new(0));
    {
        let count = commit_count.clone();
        *lock(&fx.engine.watchdog.hooks.on_commit_boundary) = Some(Arc::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
        }));
    }

    let (mid_tx, mid_rx) = std::sync::mpsc::channel();
    let (mid_res_tx, mid_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.test_hooks.init_before_config) = Some((mid_tx, mid_res_rx));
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
    assert_eq!(
        fx.engine.pressure.phase_kind(),
        PhaseKind::Initializing(0, InitRollback::Open)
    );

    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_limit: Some(150 * MIB),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        fx.engine.watchdog_config().map(|c| c.memory_limit),
        Some(100 * MIB)
    );
    assert_eq!(fx.engine.watchdog.current_generation(), gen_a);

    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_limit: Some(100 * MIB),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        fx.engine.watchdog_config().map(|c| c.memory_limit),
        Some(100 * MIB)
    );
    assert_eq!(fx.engine.watchdog.current_generation(), gen_a);

    let _ = mid_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reinit)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    *lock(&fx.engine.watchdog.hooks.on_commit_boundary) = None;

    assert_eq!(
        fx.engine.watchdog_config().map(|c| c.memory_limit),
        Some(100 * MIB),
        "returning to Open after A -> B -> A must keep A active"
    );
    assert_eq!(
        fx.engine.watchdog.current_generation(),
        gen_a,
        "B must never start and A must continue on the same generation"
    );
    assert_eq!(
        commit_count.load(Ordering::SeqCst),
        0,
        "no stale B commit may execute"
    );

    fx.engine.set_pressure(2);
    let receipt = tokio::time::timeout(GATE_TIMEOUT, receipts.recv())
        .await
        .expect("original A sampler remains responsive after returning to Open")
        .unwrap();
    assert_eq!(receipt.generation, gen_a);
    fx.engine.shutdown().await;
    assert_eq!(fx.engine.task_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn permitted_deferred_disable_clears_warning_across_overlapping_second_reinit() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    let home_dir = fx.dir.path().to_str().unwrap().to_string();
    let src = CountingSource::new(false, sample(92 * MIB, None));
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

    fx.engine.set_pressure(2);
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
    .expect("active watchdog armed Warning before re-init #1");
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning,
        "Warning is held by watchdog after short host hold expires"
    );

    let (mid1_tx, mid1_rx) = std::sync::mpsc::channel();
    let (mid1_res_tx, mid1_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.test_hooks.init_before_config) = Some((mid1_tx, mid1_res_rx));
    let reinit1 = tokio::spawn({
        let e = fx.engine.clone();
        let h = home_dir.clone();
        async move { e.init_async(&h, 7).await }
    });
    assert!(
        tokio::task::spawn_blocking(move || mid1_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap()
    );
    assert_eq!(
        fx.engine.pressure.phase_kind(),
        PhaseKind::Initializing(0, InitRollback::Open)
    );

    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_limit: Some(0),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        fx.engine.watchdog_config().map(|c| c.memory_limit),
        Some(100 * MIB)
    );

    let (perm_tx, perm_rx) = std::sync::mpsc::channel();
    let (perm_res_tx, perm_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.watchdog.hooks.pause_configure_with_permit) = Some((perm_tx, perm_res_rx));

    let _ = mid1_res_tx.send(());
    assert!(
        tokio::task::spawn_blocking(move || perm_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "resync acquired ActionGuard and paused before commit"
    );
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(1));

    let (mid2_tx, mid2_rx) = std::sync::mpsc::channel();
    let (mid2_res_tx, mid2_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.test_hooks.init_before_config) = Some((mid2_tx, mid2_res_rx));
    let reinit2 = tokio::spawn({
        let e = fx.engine.clone();
        let h = home_dir.clone();
        async move { e.init_async(&h, 7).await }
    });
    assert!(
        tokio::task::spawn_blocking(move || mid2_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "second production re-init entered Initializing(1, Open) while resync held ActionGuard"
    );
    assert_eq!(
        fx.engine.pressure.phase_kind(),
        PhaseKind::Initializing(1, InitRollback::Open)
    );

    let exited = fx.engine.watchdog.exited_notify();
    let wait_exit = exited.notified();
    tokio::pin!(wait_exit);
    wait_exit.as_mut().enable();

    let _ = perm_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reinit1)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let _ = mid2_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reinit2)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    tokio::time::timeout(GATE_TIMEOUT, wait_exit)
        .await
        .expect("revoked watchdog sampler exited after permitted disable");
    assert!(fx.engine.watchdog_config().is_none());
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None,
        "permitted disable commit must clear Warning even when overlapped by a second re-init"
    );
    fx.engine.shutdown().await;
    assert_eq!(fx.engine.task_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reload_keeps_the_proof_it_planned_with_when_an_init_resync_replaces_the_slot() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    let home_dir = fx.dir.path().to_str().unwrap().to_string();
    let source = CountingSource::new(true, sample(20 * MIB, Some(500 * MIB)));
    fx.engine.set_watchdog_source(source.clone());
    let available = CoreOptions {
        memory_watchdog: Some(true),
        memory_limit: Some(0),
        ..Default::default()
    };
    fx.setup_yaml("mixed-port: 0\n", available.clone()).await;
    fx.engine.start_listeners().await;
    let running_a = fx
        .engine
        .watchdog_config()
        .expect("A runs on the available policy");

    // An update disables the watchdog while an init waits in Initializing, so the disable is
    // deferred to the init's resync.
    let (cfg_tx, cfg_rx) = std::sync::mpsc::channel();
    let (cfg_res_tx, cfg_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.watchdog.hooks.pause_before_configure_enter) = Some((cfg_tx, cfg_res_rx));
    let (pre_tx, pre_rx) = std::sync::mpsc::channel();
    let (pre_res_tx, pre_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.test_hooks.before_resync) = Some((pre_tx, pre_res_rx));
    let update = tokio::spawn({
        let e = fx.engine.clone();
        async move {
            e.update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_watchdog: Some(false),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
        }
    });
    assert!(
        tokio::task::spawn_blocking(move || cfg_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap()
    );
    let reinit = crate::engine::commit_tests::init_behind_commit(
        &fx.engine,
        std::path::Path::new(&home_dir),
        7,
    )
    .await;
    let _ = cfg_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, update)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        tokio::task::spawn_blocking(move || pre_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "the init released the config and stopped before its resync"
    );

    // A reload that enables A again plans while A still runs, then the resync disables it.
    let (planned, planned_rx, resume_reload) = {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        ((entered_tx, resume_rx), entered_rx, resume_tx)
    };
    *lock(&fx.engine.test_hooks.after_reload_plan) = Some(planned);
    let reload = tokio::spawn({
        let e = fx.engine.clone();
        async move {
            e.setup(SetupRequest {
                source: crate::ProfileSource::Working,
                selected: Default::default(),
                options: available,
            })
            .await
        }
    });
    tokio::time::timeout(GATE_TIMEOUT, planned_rx)
        .await
        .unwrap()
        .unwrap();
    let probes = source.probes.load(Ordering::SeqCst);
    let _ = pre_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reinit)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        fx.engine.watchdog_config().is_none(),
        "the resync ran the deferred disable"
    );

    let _ = resume_reload.send(());
    tokio::time::timeout(GATE_TIMEOUT, reload)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        fx.engine.watchdog_config(),
        Some(running_a),
        "the reload enabled A on the proof it planned with"
    );
    assert_eq!(
        source.probes.load(Ordering::SeqCst),
        probes,
        "the handover read the platform"
    );
    fx.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sync_init_refused_for_a_busy_config_never_holds_back_a_watchdog_change() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    let home_dir = fx.dir.path().to_str().unwrap().to_string();
    fx.engine
        .set_watchdog_source(CountingSource::new(false, sample(20 * MIB, None)));
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_limit: Some(100 * MIB),
            ..Default::default()
        },
    )
    .await;
    fx.engine.start_listeners().await;

    let (cfg_tx, cfg_rx) = std::sync::mpsc::channel();
    let (cfg_res_tx, cfg_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.watchdog.hooks.pause_before_configure_enter) = Some((cfg_tx, cfg_res_rx));
    let update = tokio::spawn({
        let e = fx.engine.clone();
        async move {
            e.update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(120 * MIB),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
        }
    });
    assert!(
        tokio::task::spawn_blocking(move || cfg_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "the update holds the config at the watchdog configure"
    );

    // The sync init reaches the point where it tries the config while the update holds it.
    let (try_tx, try_rx) = std::sync::mpsc::channel();
    let (try_res_tx, try_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.test_hooks.sync_init_before_config) = Some((try_tx, try_res_rx));
    let init = std::thread::spawn({
        let e = fx.engine.clone();
        move || e.init(&home_dir, 7)
    });
    assert!(
        tokio::task::spawn_blocking(move || try_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap()
    );

    let (configured_hook, configured, resume_update) = {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        ((entered_tx, resume_rx), entered_rx, resume_tx)
    };
    *lock(&fx.engine.test_hooks.after_sync_watchdog) = Some(configured_hook);
    let _ = cfg_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, configured)
        .await
        .unwrap()
        .unwrap();

    let _ = try_res_tx.send(());
    let refused = tokio::task::spawn_blocking(move || init.join().unwrap())
        .await
        .unwrap();
    assert!(
        matches!(refused, Err(crate::Failure::EngineBusy("config_apply"))),
        "{refused:?}"
    );
    let _ = resume_update.send(());
    tokio::time::timeout(GATE_TIMEOUT, update)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));
    assert_eq!(
        fx.engine.watchdog_config().map(|c| c.memory_limit),
        Some(120 * MIB),
        "the update's watchdog change waits for no resync"
    );
    fx.engine.shutdown().await;
}
