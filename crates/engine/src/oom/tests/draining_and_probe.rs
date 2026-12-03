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

    // Sub-case B: real setup reload pauses in its off-lock probe in Open phase; a peer acquires
    // Engine.intent and moves slot_epoch while remaining Open. The reload's probe is a platform
    // reading, not slot state, so the reload installs the policy it read without probing again.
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
                source: crate::ProfileSource::Working,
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
    assert_eq!(
        fx.engine.watchdog_config().map(|c| c.safety_margin),
        Some(32 * MIB),
        "reload installs its own config with the support it read before the commit"
    );
    assert_eq!(
        src.probes.load(Ordering::SeqCst),
        probes_before_b + 2,
        "reload probe + peer configure = +2 probes; the handover never probes"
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
                source: crate::ProfileSource::Working,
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

#[tokio::test(flavor = "current_thread")]
async fn watchdog_logs_emit_outside_authority_permit_slot_and_intent_locks() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;

    #[derive(Default)]
    struct LockCheckRecords {
        enforce_error: usize,
        report_warn: usize,
        warning_warn: usize,
        eased_info: usize,
        probe_unknown_warn: usize,
        violations: Vec<String>,
    }

    struct MessageVisitor(String);
    impl tracing::field::Visit for MessageVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0 = format!("{value:?}");
            }
        }
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if field.name() == "message" {
                self.0 = value.to_string();
            }
        }
    }

    struct LockCheckingSubscriber {
        engine: Arc<Engine>,
        records: Arc<Mutex<LockCheckRecords>>,
    }

    impl tracing::Subscriber for LockCheckingSubscriber {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut visitor = MessageVisitor(String::new());
            event.record(&mut visitor);
            let msg = &visitor.0;
            if !msg.contains("[OOM]") {
                return;
            }
            let auth_ok = self.engine.watchdog.authority_is_unlocked();
            let slot_ok = self.engine.watchdog.slot_is_unlocked();
            let intent_ok = self.engine.intent_is_unlocked();
            let phase = self.engine.pressure.phase_kind();
            let permit_ok = matches!(phase, PhaseKind::Open(0));

            let mut rec = lock(&self.records);
            if !auth_ok || !slot_ok || !intent_ok || !permit_ok {
                rec.violations.push(format!(
                    "locked log `{msg}`: auth_ok={auth_ok} slot_ok={slot_ok} intent_ok={intent_ok} phase={phase:?}"
                ));
            }
            if msg.contains("memory watchdog triggered; closed connections") {
                rec.enforce_error += 1;
            } else if msg.contains("memory limit triggered (report-only)") {
                rec.report_warn += 1;
            } else if msg.contains("memory pressure armed") {
                rec.warning_warn += 1;
            } else if msg.contains("memory pressure eased") {
                rec.eased_info += 1;
            } else if msg.contains("available memory capability probe failed") {
                rec.probe_unknown_warn += 1;
            }
        }
        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
    }

    let fx = EngineFixture::new_async().await;
    let records = Arc::new(Mutex::new(LockCheckRecords::default()));
    let _sub = tracing::subscriber::set_default(LockCheckingSubscriber {
        engine: fx.engine.clone(),
        records: records.clone(),
    });

    let src = ControllableSource::new(AvailableSupport::Supported, sample(40 * MIB, None));
    let mut receipts = fx.engine.watchdog.subscribe_receipts();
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

    // 1. ProbeUnknown via configure() (Engine::update) with a live watchdog (KeepLive branch):
    //    slot and ActionPermit must both be released before tracing::warn! fires.
    src.set_support(AvailableSupport::Unknown);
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
    assert_eq!(lock(&records).probe_unknown_warn, 1);

    // 2. ProbeUnknown via reload_watchdog_and_install() (Engine::setup):
    //    slot, Engine.intent, and ActionPermit must all be released before tracing::warn! fires.
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_watchdog: Some(true),
            memory_safety_margin: Some(24 * MIB),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(lock(&records).probe_unknown_warn, 2);

    // 3. Sampler ticks: Warning -> Eased (None) -> Enforce (ERROR) -> Report (WARN).
    //    authority, slot, Engine.intent, and ActionPermit must all be released before each log.
    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_limit: Some(100 * MIB),
            memory_safety_margin: Some(0),
            memory_report_only: Some(false),
            ..Default::default()
        },
    )
    .await;
    while receipts.try_recv().is_ok() {}

    for mem in [92 * MIB, 40 * MIB, 98 * MIB] {
        src.set_sample(sample(mem, None));
        fx.engine.watchdog.notify_external_pressure();
        tokio::time::timeout(GATE_TIMEOUT, async {
            loop {
                let r = receipts.recv().await.expect("receipt channel open");
                if matches!(r.outcome, SampleOutcome::Applied { .. }) {
                    break;
                }
            }
        })
        .await
        .expect("sampler tick applied");
    }

    fx.setup_yaml(
        "mixed-port: 0\n",
        CoreOptions {
            memory_limit: Some(100 * MIB),
            memory_safety_margin: Some(0),
            memory_report_only: Some(true),
            ..Default::default()
        },
    )
    .await;
    while receipts.try_recv().is_ok() {}
    src.set_sample(sample(98 * MIB, None));
    fx.engine.watchdog.notify_external_pressure();
    tokio::time::timeout(GATE_TIMEOUT, async {
        loop {
            let r = receipts.recv().await.expect("receipt channel open");
            if matches!(r.outcome, SampleOutcome::Applied { triggered: true }) {
                break;
            }
        }
    })
    .await
    .expect("report-only tick applied");

    {
        let snap = lock(&records);
        assert!(
            snap.violations.is_empty(),
            "OOM logs fired while holding locks/permits: {:?}",
            snap.violations
        );
        assert!(snap.warning_warn >= 1, "Warning log must have fired");
        assert!(snap.eased_info >= 1, "Eased log must have fired");
        assert!(snap.enforce_error >= 1, "Enforce ERROR log must have fired");
        assert!(
            snap.report_warn >= 1,
            "Report-only WARN log must have fired"
        );
        assert_eq!(
            snap.probe_unknown_warn, 2,
            "both ProbeUnknown WARNs must have fired"
        );
    }
    fx.engine.shutdown().await;
}

#[cfg(feature = "mitm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_reload_probes_the_platform_before_its_mitm_index_lands() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    let src = ControllableSource::new(AvailableSupport::Supported, sample(20 * MIB, None));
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
    assert_eq!(
        fx.engine.watchdog_config().map(|c| c.memory_limit),
        Some(100 * MIB)
    );

    let url = "https://probe-order.test/b.js";
    std::fs::create_dir_all(fx.dir.path().join("mitm/resources")).unwrap();
    std::fs::write(fx.dir.path().join("mitm/resources/b.js"), "$done({});").unwrap();
    fx.write_yaml(&format!(
        "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: m-b\n      adopt-resources:\n        '{url}': b.js\n      text: \"[Script]\\nB = type=generic, script-path={url}\\n\"\nrules:\n  - MATCH,DIRECT\n"
    ));
    let index = fx.dir.path().join("mitm/module-resources.json");
    let names_b = |index: &std::path::Path| {
        std::fs::read_to_string(index).is_ok_and(|text| text.contains("probe-order.test"))
    };
    let (probe_tx, probe_rx) = std::sync::mpsc::channel();
    let (probe_res_tx, probe_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.watchdog.hooks.pause_in_probe) = Some((probe_tx, probe_res_rx));
    let generation = fx.engine.watchdog.current_generation();
    let reload = tokio::spawn({
        let e = fx.engine.clone();
        async move {
            e.setup(SetupRequest {
                source: crate::ProfileSource::Working,
                selected: Default::default(),
                options: CoreOptions {
                    memory_watchdog: Some(true),
                    memory_limit: Some(0),
                    ..Default::default()
                },
            })
            .await
        }
    });
    assert!(
        tokio::task::spawn_blocking(move || probe_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "the reload's watchdog config needs a probe"
    );
    assert_eq!(
        fx.engine.watchdog_config().map(|c| c.memory_limit),
        Some(100 * MIB),
        "A's watchdog stays in force while the probe hangs"
    );
    assert_eq!(
        fx.engine.watchdog.current_generation(),
        generation,
        "A's watchdog is not revoked while the probe hangs"
    );
    assert!(
        !names_b(&index),
        "B's MITM index must not land before the probe returns"
    );
    let _ = probe_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reload)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(names_b(&index), "B's MITM index lands with the commit");
    fx.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_sealed_before_it_plans_reads_no_platform_support() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new();
    let src = ControllableSource::new(AvailableSupport::Supported, sample(20 * MIB, None));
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
    let probes = src.probes.load(Ordering::SeqCst);

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (go_tx, go_rx) = tokio::sync::oneshot::channel();
    *lock(&fx.engine.test_hooks.before_commit) = Some((entered_tx, go_rx));
    let reload = tokio::spawn({
        let e = fx.engine.clone();
        async move {
            e.setup(SetupRequest {
                source: crate::ProfileSource::Working,
                selected: Default::default(),
                options: CoreOptions {
                    memory_watchdog: Some(true),
                    memory_limit: Some(0),
                    ..Default::default()
                },
            })
            .await
        }
    });
    tokio::time::timeout(GATE_TIMEOUT, entered_rx)
        .await
        .unwrap()
        .unwrap();
    let sealed = fx
        .engine
        .pressure
        .begin_shutdown()
        .await
        .expect("the shutdown seals while the reload holds the config");
    let _ = go_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reload)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        src.probes.load(Ordering::SeqCst),
        probes,
        "a reload of a sealed lifetime has nothing to install, so it reads nothing"
    );
    assert!(fx.engine.watchdog_config().is_none());
    fx.engine.pressure.wait_drained().await;
    sealed.finish();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_reload_probes_the_platform_before_it_revokes_the_mesh_node_in_force() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let (open_b, b_opened) = tokio::sync::watch::channel(false);
    let starter: concord_mesh::test_support::TestNodeStarter =
        Arc::new(move |start, tasks, _cancel| {
            let mut b_opened = b_opened.clone();
            Box::pin(async move {
                if start.config().contains("ts-b") {
                    let _ = b_opened.wait_for(|open| *open).await;
                }
                let (node, _bridge) =
                    concord_mesh::test_support::spawn_stub(start, &tasks, None, None, Box::new(()));
                Ok(node)
            })
        });
    let dir = tempfile::tempdir().unwrap();
    let engine = Engine::build_with(
        EngineConfig {
            android: false,
            platform: Arc::new(concord_platform::NativePlatform::default()) as Arc<dyn Platform>,
            sink: Arc::new(QuietSink) as Arc<dyn EventSink>,
        },
        true,
        None,
        move |platform, tasks| {
            concord_mesh::test_support::mesh_with_starter(platform, tasks, starter)
        },
    );
    engine.init(dir.path().to_str().unwrap(), 0).unwrap();
    engine.set_watchdog_source(ControllableSource::new(
        AvailableSupport::Supported,
        sample(20 * MIB, None),
    ));
    let with_node = |state_dir: &str| {
        std::fs::write(
            dir.path().join("config.yaml"),
            format!(
                "mixed-port: 0\nmesh:\n  tailscale:\n    enable: true\n    state-dir: {state_dir}\nrules:\n  - MATCH,DIRECT\n"
            ),
        )
        .unwrap();
    };
    let setup = |memory_limit| SetupRequest {
        source: crate::ProfileSource::Working,
        selected: Default::default(),
        options: CoreOptions {
            memory_watchdog: Some(true),
            memory_limit: Some(memory_limit),
            ..Default::default()
        },
    };
    with_node("ts-a");
    engine.setup(setup(100 * MIB)).await.unwrap();
    engine.start_listeners().await;
    let mut changes = engine.shared.mesh.watch();
    tokio::time::timeout(GATE_TIMEOUT, async {
        while !engine.shared.mesh.running()
            || engine.shared.mesh.active_starting_receipt().is_some()
        {
            changes.changed().await.unwrap();
        }
    })
    .await
    .expect("A's node runs");
    changes.borrow_and_update();

    with_node("ts-b");
    let (probe_tx, probe_rx) = std::sync::mpsc::channel();
    let (probe_res_tx, probe_res_rx) = std::sync::mpsc::channel();
    *lock(&engine.watchdog.hooks.pause_in_probe) = Some((probe_tx, probe_res_rx));
    let reload = tokio::spawn({
        let engine = engine.clone();
        async move { engine.setup(setup(0)).await }
    });
    assert!(
        tokio::task::spawn_blocking(move || probe_rx.recv_timeout(GATE_TIMEOUT).is_ok())
            .await
            .unwrap(),
        "the reload's watchdog config needs a probe"
    );
    assert!(
        changes.has_changed().is_ok_and(|changed| !changed),
        "A's node keeps its rights while the probe hangs"
    );
    let _ = probe_res_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reload)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        !changes.has_changed().is_ok_and(|changed| !changed),
        "the commit after the probe revokes A's node"
    );
    let _ = open_b.send(true);
    engine.shutdown().await;
}
