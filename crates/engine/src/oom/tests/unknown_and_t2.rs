use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_unknown_preserves_available_cancels_pending_start_and_dedups_unsupported_and_repeat_b()
 {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    let home_dir = fx.dir.path().to_str().unwrap().to_string();
    let src = ControllableSource::new(
        AvailableSupport::Supported,
        sample(20 * MIB, Some(200 * MIB)),
    );
    fx.engine.set_watchdog_source(src.clone());
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_watchdog: Some(true),
            ..Default::default()
        },
    )
    .await;
    fx.engine.start_listeners().await;
    let gen_avail = fx.engine.watchdog.current_generation();
    let cfg_avail = fx.engine.watchdog_config().unwrap();
    assert_eq!(src.probes.load(Ordering::Relaxed), 1);

    // 1. Live Available + Unknown: unchanged update skips probe; changed update keeps gen.
    src.set_support(AvailableSupport::Unknown);
    fx.engine
        .update(UpdateRequest {
            log_level: Some(concord_common::LogLevel::Warning),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(src.probes.load(Ordering::Relaxed), 1);
    assert_eq!(fx.engine.watchdog.current_generation(), gen_avail);

    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_safety_margin: Some(16 * MIB),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(src.probes.load(Ordering::Relaxed), 2);
    assert_eq!(fx.engine.watchdog.current_generation(), gen_avail);
    assert_eq!(fx.engine.watchdog_config(), Some(cfg_avail));

    // 2. Disable -> Stopped -> PendingStart(B) + C(Unknown) cancels B, next C retries.
    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_watchdog: Some(false),
                memory_safety_margin: Some(0),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(fx.engine.watchdog_config().is_none());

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
    src.set_support(AvailableSupport::Unknown);
    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_limit: Some(0),
                memory_watchdog: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    let _ = mid_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reinit)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        fx.engine.watchdog_config().is_none(),
        "superseded PendingStart(B) must be cancelled on Unknown C"
    );

    // 3. Definitive Unsupported(cfg): repeating identical cfg must NOT re-probe.
    src.set_support(AvailableSupport::Unsupported);
    let probes_before_unsup = src.probes.load(Ordering::Relaxed);
    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_watchdog: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(src.probes.load(Ordering::Relaxed), probes_before_unsup + 1);
    assert!(fx.engine.watchdog_config().is_none());
    fx.engine
        .update(UpdateRequest {
            log_level: Some(concord_common::LogLevel::Info),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        src.probes.load(Ordering::Relaxed),
        probes_before_unsup + 1,
        "repeated identical Unsupported config must not re-probe"
    );

    // 4. mid_init repeated B skips re-probe; Open-before-resync update(A) restores A same gen,
    // while resync-first commits B and subsequent update(A) switches back cleanly.
    src.set_support(AvailableSupport::Supported);
    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_limit: Some(100 * MIB),
                memory_watchdog: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    let gen_a = fx.engine.watchdog.current_generation();

    let (m2_tx, m2_rx) = std::sync::mpsc::channel();
    let (m2_res_tx, m2_res_rx) = std::sync::mpsc::channel();
    let (pr_tx, pr_rx) = std::sync::mpsc::channel();
    let (pr_res_tx, pr_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.test_hooks.init_before_config) = Some((m2_tx, m2_res_rx));
    *lock(&fx.engine.test_hooks.before_resync) = Some((pr_tx, pr_res_rx));
    let reinit2 = tokio::spawn({
        let e = fx.engine.clone();
        let h = home_dir.clone();
        async move { e.init_async(&h, 7).await }
    });
    assert!(
        tokio::task::spawn_blocking(move || m2_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap()
    );
    let probes_before_b = src.probes.load(Ordering::Relaxed);
    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_limit: Some(0),
                memory_watchdog: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(src.probes.load(Ordering::Relaxed), probes_before_b + 1);
    fx.engine
        .update(UpdateRequest {
            log_level: Some(concord_common::LogLevel::Debug),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        src.probes.load(Ordering::Relaxed),
        probes_before_b + 1,
        "repeating identical pending B must not re-probe"
    );

    let _ = m2_res_tx.send(());
    assert!(
        tokio::task::spawn_blocking(move || pr_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap()
    );
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));
    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_limit: Some(100 * MIB),
                memory_watchdog: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(fx.engine.watchdog.current_generation(), gen_a);
    assert_eq!(
        fx.engine.watchdog_config().map(|c| c.memory_limit),
        Some(100 * MIB)
    );
    let _ = pr_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reinit2)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(fx.engine.watchdog.current_generation(), gen_a);

    // Opposite order: resync wins first (commits B), then update(A) commits new generation.
    let (m3_tx, m3_rx) = std::sync::mpsc::channel();
    let (m3_res_tx, m3_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.test_hooks.init_before_config) = Some((m3_tx, m3_res_rx));
    let reinit3 = tokio::spawn({
        let e = fx.engine.clone();
        let h = home_dir.clone();
        async move { e.init_async(&h, 7).await }
    });
    assert!(
        tokio::task::spawn_blocking(move || m3_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap()
    );
    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_limit: Some(0),
                memory_watchdog: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    let _ = m3_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reinit3)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let gen_b = fx.engine.watchdog.current_generation();
    assert!(gen_b > gen_a);
    assert_eq!(fx.engine.watchdog_config().map(|c| c.memory_limit), Some(0));
    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_limit: Some(100 * MIB),
                memory_watchdog: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(fx.engine.watchdog.current_generation() > gen_b);
    assert_eq!(
        fx.engine.watchdog_config().map(|c| c.memory_limit),
        Some(100 * MIB)
    );
    fx.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_open_reload_from_warning_clears_pressure_once_before_successor_writes() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    let src = ControllableSource::new(AvailableSupport::Unsupported, sample(92 * MIB, None));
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

    let pub_before = fx.engine.pressure.publish_count();
    src.set_sample(sample(20 * MIB, None));
    let (b_entered, b_resume) = src.arm_pause();
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_limit: Some(140 * MIB),
            ..Default::default()
        },
    )
    .await;
    fx.engine.watchdog.notify_external_pressure();
    assert!(
        tokio::task::spawn_blocking(move || b_entered.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "successor B must enter its first sample"
    );
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None,
        "Open reload must clear pool Warning before B writes pressure"
    );
    #[cfg(feature = "mitm")]
    assert_eq!(
        fx.engine.mitm().pressure(),
        0,
        "Open reload must clear MITM pressure before B writes pressure"
    );
    assert_eq!(
        fx.engine.pressure.publish_count(),
        pub_before + 1,
        "Open reload must publish pressure clear exactly once"
    );
    assert_eq!(
        fx.engine.watchdog_config().map(|c| c.memory_limit),
        Some(140 * MIB)
    );
    let _ = b_resume.send(());
    fx.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2a_consecutive_reload_keeps_proven_over_uncommissioned_b_and_dedups_b() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    let home_dir = fx.dir.path().to_str().unwrap().to_string();
    let src = ControllableSource::new(
        AvailableSupport::Supported,
        sample(20 * MIB, Some(200 * MIB)),
    );
    fx.engine.set_watchdog_source(src.clone());
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_watchdog: Some(true),
            ..Default::default()
        },
    )
    .await;
    fx.engine.start_listeners().await;
    let cfg_a = fx.engine.watchdog_config().expect("A active");
    assert_eq!(src.probes.load(Ordering::Relaxed), 1);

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

    // Reload to runnable candidate B (not commissioned yet): probes once.
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_watchdog: Some(true),
            memory_safety_margin: Some(16 * MIB),
            ..Default::default()
        },
    )
    .await;
    let probes_after_b = src.probes.load(Ordering::Relaxed);
    assert_eq!(probes_after_b, 2);

    // Repeat B via both production setup and update: zero extra probes.
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_watchdog: Some(true),
            memory_safety_margin: Some(16 * MIB),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(src.probes.load(Ordering::Relaxed), probes_after_b);
    fx.engine
        .update(UpdateRequest {
            log_level: Some(concord_common::LogLevel::Debug),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(src.probes.load(Ordering::Relaxed), probes_after_b);

    // Now C probes Unknown via both update and setup: must fall back to proven A, not B.
    src.set_support(AvailableSupport::Unknown);
    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_safety_margin: Some(24 * MIB),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_watchdog: Some(true),
            memory_safety_margin: Some(28 * MIB),
            ..Default::default()
        },
    )
    .await;

    let _ = mid_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reinit)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        fx.engine.watchdog_config(),
        Some(cfg_a),
        "uncommissioned candidate B must not replace proven A when C probes Unknown"
    );
    fx.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2b_staged_unsupported_b_dedups_and_preserves_proven_across_setup_and_update() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    let home_dir = fx.dir.path().to_str().unwrap().to_string();
    let src = ControllableSource::new(
        AvailableSupport::Supported,
        sample(20 * MIB, Some(200 * MIB)),
    );
    fx.engine.set_watchdog_source(src.clone());
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_watchdog: Some(true),
            ..Default::default()
        },
    )
    .await;
    fx.engine.start_listeners().await;
    let cfg_a = fx.engine.watchdog_config().expect("A active");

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

    src.set_support(AvailableSupport::Unsupported);
    let probes_before_b = src.probes.load(Ordering::Relaxed);
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_watchdog: Some(true),
            memory_safety_margin: Some(16 * MIB),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(src.probes.load(Ordering::Relaxed), probes_before_b + 1);

    // Repeat staged Unsupported(B) via both setup and update: zero extra probes.
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_watchdog: Some(true),
            memory_safety_margin: Some(16 * MIB),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(src.probes.load(Ordering::Relaxed), probes_before_b + 1);
    fx.engine
        .update(UpdateRequest {
            log_level: Some(concord_common::LogLevel::Warning),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(src.probes.load(Ordering::Relaxed), probes_before_b + 1);

    // Unknown C via setup and update must still restore proven A.
    src.set_support(AvailableSupport::Unknown);
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_watchdog: Some(true),
            memory_safety_margin: Some(24 * MIB),
            ..Default::default()
        },
    )
    .await;
    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_safety_margin: Some(28 * MIB),
                ..Default::default()
            }),
            ..Default::default()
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
        fx.engine.watchdog_config(),
        Some(cfg_a),
        "staged Unsupported(B) must not clear proven A"
    );
    fx.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2c_deferred_update_preserves_proven_and_pending_start_dedups_repeat_b() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    let home_dir = fx.dir.path().to_str().unwrap().to_string();
    let src = ControllableSource::new(
        AvailableSupport::Supported,
        sample(20 * MIB, Some(200 * MIB)),
    );
    fx.engine.set_watchdog_source(src.clone());
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_watchdog: Some(true),
            ..Default::default()
        },
    )
    .await;
    fx.engine.start_listeners().await;
    let cfg_a = fx.engine.watchdog_config().expect("A active");

    // (i) PendingClear { proven: Some(A) } -> ordinary update(Unsupported B) -> update(Unknown C) -> A.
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
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_watchdog: Some(true),
            ..Default::default()
        },
    )
    .await;
    src.set_support(AvailableSupport::Unsupported);
    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_safety_margin: Some(16 * MIB),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    src.set_support(AvailableSupport::Unknown);
    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_safety_margin: Some(24 * MIB),
                ..Default::default()
            }),
            ..Default::default()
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
        fx.engine.watchdog_config(),
        Some(cfg_a),
        "ordinary deferred update(Unsupported B) must preserve proven A"
    );

    // (ii) PendingStart(B) repeated via setup and update: zero extra probes.
    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_watchdog: Some(false),
                memory_safety_margin: Some(0),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(fx.engine.watchdog_config().is_none());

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
            .unwrap()
    );
    src.set_support(AvailableSupport::Supported);
    let probes_before_ps = src.probes.load(Ordering::Relaxed);
    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_watchdog: Some(true),
                memory_safety_margin: Some(16 * MIB),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(src.probes.load(Ordering::Relaxed), probes_before_ps + 1);
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_watchdog: Some(true),
            memory_safety_margin: Some(16 * MIB),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(src.probes.load(Ordering::Relaxed), probes_before_ps + 1);
    fx.engine
        .update(UpdateRequest {
            log_level: Some(concord_common::LogLevel::Info),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(src.probes.load(Ordering::Relaxed), probes_before_ps + 1);

    let _ = mid2_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reinit2)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        fx.engine.watchdog_config().map(|c| c.safety_margin),
        Some(16 * MIB)
    );
    fx.engine.shutdown().await;
}
