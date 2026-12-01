use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t5_draining_rejects_permitted_clear_and_clears_once_on_final_guard_drop() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    let home_dir = fx.dir.path().to_str().unwrap().to_string();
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

    let (mid_tx, mid_rx) = std::sync::mpsc::channel();
    let (mid_res_tx, mid_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.test_hooks.mid_init) = Some((mid_tx, mid_res_rx));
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
    // Defer explicit disable onto live Warning watchdog.
    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_limit: Some(0),
                memory_watchdog: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();

    let (perm_tx, perm_rx) = std::sync::mpsc::channel();
    let (perm_res_tx, perm_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.watchdog.hooks.pause_configure_with_permit) = Some((perm_tx, perm_res_rx));
    let _ = mid_res_tx.send(());
    assert!(
        tokio::task::spawn_blocking(move || perm_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap()
    );
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(1));

    let pub_before = fx.engine.pressure.publish_count();
    let clear_before = fx.engine.pressure.clear_count();
    let observed = Arc::new(Mutex::new(
        None::<(PhaseKind, MemoryPressure, i32, usize, usize)>,
    ));
    {
        let obs = observed.clone();
        let engine = fx.engine.clone();
        *lock(&fx.engine.watchdog.hooks.on_commit_boundary) = Some(Arc::new(move || {
            #[cfg(feature = "mitm")]
            let mitm = engine.mitm().pressure();
            #[cfg(not(feature = "mitm"))]
            let mitm = 0;
            *lock(&obs) = Some((
                engine.pressure.phase_kind(),
                concord_common::pressure::memory_pressure(),
                mitm,
                engine.pressure.publish_count(),
                engine.pressure.clear_count(),
            ));
        }));
    }

    let sd_guard = fx
        .engine
        .pressure
        .begin_shutdown()
        .await
        .expect("seal into Draining(1)");
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Draining(1));

    let _ = perm_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reinit)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    *lock(&fx.engine.watchdog.hooks.on_commit_boundary) = None;

    let (phase_mid, pool_mid, mitm_mid, pub_mid, clear_mid) =
        lock(&observed).expect("on_commit_boundary ran after clear_watchdog_with_permit");
    assert_eq!(phase_mid, PhaseKind::Draining(1));
    assert_eq!(
        pool_mid,
        MemoryPressure::Warning,
        "clear_watchdog_with_permit must NOT write pressure while Draining"
    );
    #[cfg(feature = "mitm")]
    assert_eq!(mitm_mid, 2);
    let _ = mitm_mid;
    assert_eq!(pub_mid, pub_before);
    assert_eq!(clear_mid, clear_before);

    fx.engine.pressure.wait_drained().await;
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 0);
    assert_eq!(fx.engine.pressure.clear_count(), clear_before + 1);
    assert_eq!(fx.engine.pressure.publish_count(), pub_before + 1);
    sd_guard.finish();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t7_off_lock_probe_discards_stale_result_on_concurrent_slot_epoch_change() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;

    struct StagedProbeSource {
        answers: Mutex<std::collections::VecDeque<AvailableSupport>>,
        pause_first: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
        probes: AtomicUsize,
    }

    impl MemorySource for StagedProbeSource {
        fn available_support(&self) -> AvailableSupport {
            self.probes.fetch_add(1, Ordering::SeqCst);
            let answer = lock(&self.answers)
                .pop_front()
                .unwrap_or(AvailableSupport::Unsupported);
            let hook = lock(&self.pause_first).take();
            if let Some((entered, resume)) = hook {
                let _ = entered.send(());
                assert!(
                    resume.recv_timeout(GATE_TIMEOUT).is_ok(),
                    "staged probe pause timed out waiting for test resume"
                );
            }
            answer
        }

        fn sample(&self) -> MemorySample {
            sample(20 * MIB, Some(200 * MIB))
        }
    }

    // Sub-case A: configure(C) pauses off-lock with stale Supported while another thread
    // mutates slot_epoch; upon resume, stale Supported is discarded and fresh Unsupported wins.
    let fx = EngineFixture::new();
    let (p_tx, p_rx) = std::sync::mpsc::channel();
    let (p_res_tx, p_res_rx) = std::sync::mpsc::channel();
    let src = Arc::new(StagedProbeSource {
        answers: Mutex::new(std::collections::VecDeque::from([
            AvailableSupport::Supported,
            AvailableSupport::Unsupported,
            AvailableSupport::Unsupported,
        ])),
        pause_first: Mutex::new(Some((p_tx, p_res_rx))),
        probes: AtomicUsize::new(0),
    });
    fx.engine.set_watchdog_source(src.clone());
    fx.setup_yaml(
        "mixed-port: 0\nproxy-groups:\n  - {name: G, type: select, proxies: [DIRECT, REJECT]}\nrules:\n  - MATCH,G\n",
        CoreOptions::default(),
    )
    .await;
    fx.engine.start_listeners().await;

    let cfg_c = WatchdogConfig {
        enabled: true,
        memory_limit: 0,
        safety_margin: 16 * MIB,
        report_only: false,
    };
    let cfg_d = WatchdogConfig {
        enabled: true,
        memory_limit: 0,
        safety_margin: 24 * MIB,
        report_only: false,
    };
    let t1 = std::thread::spawn({
        let e = fx.engine.clone();
        move || e.watchdog.configure(cfg_c)
    });
    assert!(
        tokio::task::spawn_blocking(move || p_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "t1 must pause inside off-lock probe"
    );
    // Slot lock is NOT held while probing: concurrent configure(D) advances slot_epoch immediately.
    fx.engine.watchdog.configure(cfg_d);
    assert!(fx.engine.watchdog_config().is_none());

    let _ = p_res_tx.send(());
    tokio::task::spawn_blocking(move || t1.join().unwrap())
        .await
        .unwrap();
    assert!(
        fx.engine.watchdog_config().is_none(),
        "stale Supported probe from superseded slot_epoch must be discarded"
    );
    assert_eq!(src.probes.load(Ordering::SeqCst), 3);

    // Sub-case B: real setup reload pauses off-lock in Open phase with stale Supported;
    // peer acquires Engine.intent and mutates slot_epoch while remaining Open; reload must
    // discard stale Supported, re-probe fresh Unsupported, and install Stopped(Unsupported).
    let cfg_e = WatchdogConfig {
        enabled: true,
        memory_limit: 0,
        safety_margin: 40 * MIB,
        report_only: false,
    };
    let probes_before_b = src.probes.load(Ordering::SeqCst);
    let (rp_tx, rp_rx) = std::sync::mpsc::channel();
    let (rp_res_tx, rp_res_rx) = std::sync::mpsc::channel();
    *lock(&src.answers) = std::collections::VecDeque::from([
        AvailableSupport::Supported,
        AvailableSupport::Unsupported,
        AvailableSupport::Unsupported,
    ]);
    *lock(&src.pause_first) = Some((rp_tx, rp_res_rx));
    let reload_open = tokio::spawn({
        let e = fx.engine.clone();
        async move {
            e.setup(SetupRequest {
                base: None,
                selected: Default::default(),
                options: CoreOptions {
                    memory_watchdog: Some(true),
                    memory_safety_margin: Some(32 * MIB),
                    ..Default::default()
                },
            })
            .await
        }
    });
    assert!(
        tokio::task::spawn_blocking(move || rp_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "setup reload must pause inside off-lock probe before Engine.intent"
    );
    // Peer actually acquires Engine.intent via real Engine::select (proving intent is unlocked
    // during probe) and mutates slot_epoch while arbiter stays Open.
    tokio::time::timeout(GATE_TIMEOUT, fx.engine.select("G", "REJECT"))
        .await
        .expect("Engine::select (Engine.intent) must not block during reload off-lock probe")
        .unwrap();
    fx.engine.watchdog.configure(cfg_e);
    assert!(fx.engine.watchdog_config().is_none());

    let _ = rp_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reload_open)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        fx.engine.watchdog_config().is_none(),
        "reload must discard stale Supported from superseded epoch in Open phase"
    );
    assert_eq!(
        src.probes.load(Ordering::SeqCst),
        probes_before_b + 3,
        "reload stale probe + peer configure + reload fresh re-probe = +3 probes"
    );

    // Sub-case C: once shutdown seals arbiter to Rejected during reload's off-lock probe,
    // reload and subsequent configure must seal immediately with ZERO additional probes.
    let (seal_tx, seal_rx) = std::sync::mpsc::channel();
    let (seal_res_tx, seal_res_rx) = std::sync::mpsc::channel();
    *lock(&src.answers) = std::collections::VecDeque::from([
        AvailableSupport::Supported,
        AvailableSupport::Supported,
    ]);
    *lock(&src.pause_first) = Some((seal_tx, seal_res_rx));
    let reload_sealed = tokio::spawn({
        let e = fx.engine.clone();
        async move {
            e.setup(SetupRequest {
                base: None,
                selected: Default::default(),
                options: CoreOptions {
                    memory_watchdog: Some(true),
                    memory_safety_margin: Some(48 * MIB),
                    ..Default::default()
                },
            })
            .await
        }
    });
    assert!(
        tokio::task::spawn_blocking(move || seal_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "sealed reload must pause inside off-lock probe"
    );
    let probes_at_seal = src.probes.load(Ordering::SeqCst);
    let sd_guard = fx
        .engine
        .pressure
        .begin_shutdown()
        .await
        .expect("shutdown sealing must not block on reload probe");
    fx.engine.watchdog.seal_discard();
    let _ = seal_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reload_sealed)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(fx.engine.watchdog_config().is_none());
    assert_eq!(
        src.probes.load(Ordering::SeqCst),
        probes_at_seal,
        "sealed reload must NOT re-probe after Rejected"
    );
    fx.engine.watchdog.configure(WatchdogConfig {
        enabled: true,
        memory_limit: 0,
        safety_margin: 56 * MIB,
        report_only: false,
    });
    assert_eq!(
        src.probes.load(Ordering::SeqCst),
        probes_at_seal,
        "sealed configure must NOT probe after Rejected"
    );
    fx.engine.pressure.wait_drained().await;
    sd_guard.finish();
}
