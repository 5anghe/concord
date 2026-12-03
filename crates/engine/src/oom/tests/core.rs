use super::*;

#[test]
fn default_config_is_disabled_and_policy_selection_matches_upstream() {
    let yaml = concord_config::general::General::default();
    let cfg = WatchdogConfig::from_sources(&CoreOptions::default(), &CoreOptions::default(), &yaml);
    assert!(!cfg.enabled);
    let mut probed = false;
    assert_eq!(
        ActivePolicy::select(cfg, || {
            probed = true;
            AvailableSupport::Supported
        }),
        PolicyResolution::Disable(StoppedCause::Explicit)
    );
    assert!(!probed, "disabled config must not probe available_support");

    let yaml_set = concord_config::general::General {
        memory_limit: 512 * MIB,
        memory_safety_margin: 8 * MIB,
        memory_report_only: true,
        ..Default::default()
    };
    let cli = CoreOptions {
        memory_limit: Some(256 * MIB),
        memory_safety_margin: Some(16 * MIB),
        ..Default::default()
    };
    let host = CoreOptions {
        memory_limit: Some(128 * MIB),
        memory_watchdog: Some(false),
        ..Default::default()
    };
    let resolved = WatchdogConfig::from_sources(&host, &cli, &yaml_set);
    assert!(resolved.enabled);
    assert_eq!(resolved.memory_limit, 128 * MIB);
    assert_eq!(resolved.safety_margin, 16 * MIB);
    assert!(resolved.report_only);
    let cleared = WatchdogConfig::from_sources(
        &CoreOptions {
            memory_limit: Some(0),
            ..Default::default()
        },
        &cli,
        &yaml_set,
    );
    assert_eq!(cleared.memory_limit, 256 * MIB);

    let enabled_no_limit = WatchdogConfig {
        enabled: true,
        ..Default::default()
    };
    assert_eq!(
        ActivePolicy::select(enabled_no_limit, || AvailableSupport::Supported),
        PolicyResolution::Run(ActivePolicy::Available)
    );
    assert_eq!(
        ActivePolicy::select(enabled_no_limit, || AvailableSupport::Unsupported),
        PolicyResolution::Disable(StoppedCause::Unsupported(enabled_no_limit))
    );
    assert_eq!(
        ActivePolicy::select(enabled_no_limit, || AvailableSupport::Unknown),
        PolicyResolution::ProbeUnknown
    );

    let with_limit = WatchdogConfig {
        enabled: true,
        memory_limit: 200 * MIB,
        ..Default::default()
    };
    let mut probed_limit = false;
    assert_eq!(
        ActivePolicy::select(with_limit, || {
            probed_limit = true;
            AvailableSupport::Unsupported
        }),
        PolicyResolution::Run(ActivePolicy::MemoryLimit(200 * MIB))
    );
    assert!(
        !probed_limit,
        "positive memory_limit must not probe available_support"
    );
}

#[test]
fn continuous_above_trigger_fires_only_on_edge_and_holds_critical() {
    let cfg = WatchdogConfig {
        enabled: true,
        memory_limit: 100 * MIB,
        ..Default::default()
    };
    let mut core = WatchdogCore::new(cfg, false);
    let t0 = Instant::now();

    let armed = core.tick(t0, sample(90 * MIB, None), 10);
    assert_eq!(armed.pressure, MemoryPressure::Warning);
    assert_eq!(armed.trigger, None);
    assert_eq!(armed.next_interval, MIN_INTERVAL);

    let edge = core.tick(t0 + Duration::from_millis(100), sample(95 * MIB, None), 10);
    assert_eq!(
        edge.trigger,
        Some(TriggerAction::Enforce(TriggerReason::Threshold))
    );
    assert_eq!(edge.pressure, MemoryPressure::Critical);
    assert_eq!(core.state(), WatchdogState::Triggered);

    for step in 2..=5 {
        let sustained = core.tick(
            t0 + Duration::from_millis(100 * step),
            sample(98 * MIB, None),
            10,
        );
        assert_eq!(sustained.trigger, None);
        assert_eq!(sustained.pressure, MemoryPressure::Critical);
        assert_eq!(sustained.next_interval, MIN_INTERVAL);
    }

    let eased = core.tick(t0 + Duration::from_millis(600), sample(85 * MIB, None), 10);
    assert_eq!(eased.pressure, MemoryPressure::None);
    assert_eq!(eased.trigger, None);
    assert_eq!(core.state(), WatchdogState::Normal);
}

#[test]
fn external_baseline_survives_in_normal_expires_after_max_interval_and_triggers_rate() {
    let cfg = WatchdogConfig {
        enabled: true,
        memory_limit: 100 * MIB,
        ..Default::default()
    };
    let mut core = WatchdogCore::new(cfg, false);
    let t0 = Instant::now();

    core.tick(t0, sample(90 * MIB, None), 5);
    let no_ext = core.tick(t0 + Duration::from_millis(100), sample(94 * MIB, None), 5);
    assert_eq!(no_ext.trigger, None);

    core.tick(t0 + Duration::from_millis(200), sample(60 * MIB, None), 5);
    core.notify_external_pressure();
    let base_tick = core.tick(t0 + Duration::from_millis(300), sample(60 * MIB, None), 5);
    assert_eq!(base_tick.pressure, MemoryPressure::None);
    assert_eq!(base_tick.next_interval, MIN_INTERVAL);

    let spike = core.tick(t0 + Duration::from_millis(400), sample(92 * MIB, None), 5);
    assert_eq!(
        spike.trigger,
        Some(TriggerAction::Enforce(TriggerReason::Rate))
    );
    assert_eq!(spike.pressure, MemoryPressure::Critical);

    let cool = core.tick(t0 + Duration::from_secs(12), sample(50 * MIB, None), 5);
    assert_eq!(cool.pressure, MemoryPressure::None);
    assert_eq!(cool.next_interval, Duration::from_millis(200));
    let backoff = core.tick(t0 + Duration::from_secs(13), sample(50 * MIB, None), 5);
    assert_eq!(backoff.next_interval, Duration::from_millis(400));
}

#[test]
fn interval_switches_match_upstream_backoff() {
    let cfg = WatchdogConfig {
        enabled: true,
        memory_limit: 100 * MIB,
        ..Default::default()
    };
    let mut core = WatchdogCore::new(cfg, false);
    let t0 = Instant::now();

    assert_eq!(
        core.tick(t0, sample(50 * MIB, None), 0).next_interval,
        MAX_INTERVAL
    );
    assert_eq!(
        core.tick(t0 + Duration::from_secs(10), sample(91 * MIB, None), 0)
            .next_interval,
        MIN_INTERVAL
    );
    assert_eq!(
        core.tick(t0 + Duration::from_secs(11), sample(50 * MIB, None), 0)
            .next_interval,
        Duration::from_millis(200)
    );
    assert_eq!(
        core.tick(t0 + Duration::from_secs(12), sample(50 * MIB, None), 0)
            .next_interval,
        Duration::from_millis(400)
    );
}

#[test]
fn idle_release_runs_on_non_triggered_transitions_and_trigger_skips_accounting() {
    let cfg = WatchdogConfig {
        enabled: true,
        memory_limit: 100 * MIB,
        ..Default::default()
    };
    let mut core = WatchdogCore::new(cfg, false);
    let t0 = Instant::now();

    assert!(!core.tick(t0, sample(82 * MIB, None), 200).idle_release);
    let trig = core.tick(t0 + Duration::from_millis(100), sample(96 * MIB, None), 50);
    assert!(trig.trigger.is_some());
    assert!(!trig.idle_release);

    let back = core.tick(t0 + Duration::from_millis(200), sample(82 * MIB, None), 50);
    assert_eq!(back.pressure, MemoryPressure::None);
    assert!(back.idle_release);

    let throttled = core.tick(t0 + Duration::from_millis(500), sample(82 * MIB, None), 10);
    assert!(!throttled.idle_release);

    core.tick(t0 + Duration::from_millis(900), sample(82 * MIB, None), 200);
    let again = core.tick(
        t0 + Duration::from_millis(1300),
        sample(82 * MIB, None),
        100,
    );
    assert!(again.idle_release);
}

#[test]
fn available_mode_hysteresis_zero_and_transient_read_failure() {
    let cfg = WatchdogConfig {
        enabled: true,
        ..Default::default()
    };
    let mut core = WatchdogCore::new(cfg, true);
    assert_eq!(core.policy(), ActivePolicy::Available);
    let t0 = Instant::now();

    let miss = core.tick(t0, sample(100 * MIB, None), 0);
    assert_eq!(miss.pressure, MemoryPressure::None);
    assert_eq!(core.policy(), ActivePolicy::Available);

    let armed = core.tick(
        t0 + Duration::from_millis(100),
        sample(100 * MIB, Some(50 * MIB)),
        0,
    );
    assert_eq!(armed.pressure, MemoryPressure::Warning);
    assert_eq!(armed.trigger, None);

    let armed_miss = core.tick(t0 + Duration::from_millis(200), sample(100 * MIB, None), 0);
    assert_eq!(armed_miss.pressure, MemoryPressure::Warning);
    assert_eq!(armed_miss.next_interval, MIN_INTERVAL);

    let trig = core.tick(
        t0 + Duration::from_millis(300),
        sample(100 * MIB, Some(20 * MIB)),
        0,
    );
    assert_eq!(
        trig.trigger,
        Some(TriggerAction::Enforce(TriggerReason::Threshold))
    );
    assert_eq!(trig.pressure, MemoryPressure::Critical);

    let crit_miss = core.tick(t0 + Duration::from_millis(400), sample(100 * MIB, None), 0);
    assert_eq!(crit_miss.pressure, MemoryPressure::Critical);
    assert_eq!(crit_miss.trigger, None);
    assert_eq!(crit_miss.next_interval, MIN_INTERVAL);

    let still_low = core.tick(
        t0 + Duration::from_millis(500),
        sample(100 * MIB, Some(20 * MIB)),
        0,
    );
    assert_eq!(still_low.pressure, MemoryPressure::Critical);
    assert_eq!(still_low.trigger, None);

    let mid = core.tick(
        t0 + Duration::from_millis(600),
        sample(100 * MIB, Some(50 * MIB)),
        0,
    );
    assert_eq!(mid.pressure, MemoryPressure::Critical);
    assert_eq!(mid.trigger, None);

    let ok = core.tick(
        t0 + Duration::from_millis(700),
        sample(100 * MIB, Some(70 * MIB)),
        0,
    );
    assert_eq!(ok.pressure, MemoryPressure::None);
    assert_eq!(ok.trigger, None);

    let zero = core.tick(t0 + Duration::from_secs(2), sample(100 * MIB, Some(0)), 0);
    assert_eq!(
        zero.trigger,
        Some(TriggerAction::Enforce(TriggerReason::Threshold))
    );
    assert_eq!(zero.pressure, MemoryPressure::Critical);
}

#[test]
fn active_and_report_only_actions_are_observable_through_spy() {
    let active_cfg = WatchdogConfig {
        enabled: true,
        memory_limit: 100 * MIB,
        report_only: false,
        ..Default::default()
    };
    let mut active_core = WatchdogCore::new(active_cfg, false);
    let active_spy = SpyHost::new(12);
    let t0 = Instant::now();
    let outcome = active_core.tick(t0, sample(96 * MIB, None), 12);
    apply_outcome(
        &*active_spy,
        &active_core,
        sample(96 * MIB, None),
        12,
        outcome,
    );
    assert_eq!(active_spy.last_pressure(), Some(MemoryPressure::Critical));
    assert_eq!(active_spy.closed.load(Ordering::Relaxed), 1);
    assert_eq!(active_spy.reset_outbounds.load(Ordering::Relaxed), 1);
    assert_eq!(active_spy.cleared_dns.load(Ordering::Relaxed), 1);
    assert_eq!(active_spy.released_pools.load(Ordering::Relaxed), 1);
    assert_eq!(active_spy.purged_alloc.load(Ordering::Relaxed), 1);

    let report_cfg = WatchdogConfig {
        enabled: true,
        memory_limit: 100 * MIB,
        report_only: true,
        ..Default::default()
    };
    let mut report_core = WatchdogCore::new(report_cfg, false);
    let report_spy = SpyHost::new(12);
    let outcome = report_core.tick(t0, sample(96 * MIB, None), 12);
    apply_outcome(
        &*report_spy,
        &report_core,
        sample(96 * MIB, None),
        12,
        outcome,
    );
    assert_eq!(report_spy.last_pressure(), Some(MemoryPressure::Critical));
    assert_eq!(report_spy.closed.load(Ordering::Relaxed), 0);
    assert_eq!(report_spy.reset_outbounds.load(Ordering::Relaxed), 0);
    assert_eq!(report_spy.cleared_dns.load(Ordering::Relaxed), 0);
    assert_eq!(report_spy.released_pools.load(Ordering::Relaxed), 1);
    assert_eq!(report_spy.purged_alloc.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn disabled_samples_zero_and_lifecycle_follows_start_stop_start_and_patch() {
    let fx = EngineFixture::new_async().await;
    let source = CountingSource::new(true, sample(96 * MIB, Some(256 * MIB)));
    let spy = SpyHost::new(5);
    fx.engine.set_watchdog_source(source.clone());
    fx.engine.set_watchdog_host(spy.clone());

    fx.setup_yaml("mixed-port: 0\n", CoreOptions::default())
        .await;
    fx.engine.start_listeners().await;
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(source.probes.load(Ordering::Relaxed), 0);
    assert_eq!(source.samples.load(Ordering::Relaxed), 0);

    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_limit: Some(100 * MIB),
                memory_report_only: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while spy.last_pressure() != Some(MemoryPressure::Critical) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("patch enabled watchdog and reached Critical");
    assert_eq!(spy.closed.load(Ordering::Relaxed), 0);

    let before_cfg = fx.engine.watchdog_config();
    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                test_url: "https://example.test".into(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(fx.engine.watchdog_config(), before_cfg);

    fx.engine.stop_listeners().await;
    assert_eq!(spy.last_pressure(), Some(MemoryPressure::None));
    let count_at_stop = source.samples.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(source.samples.load(Ordering::Relaxed), count_at_stop);

    fx.engine.start_listeners().await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while source.samples.load(Ordering::Relaxed) <= count_at_stop {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("start_listeners restarted watchdog");

    fx.engine.shutdown().await;
}

#[tokio::test]
async fn same_runtime_patch_and_repeated_start_preserve_watchdog_state() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    let source = CountingSource::new(false, sample(99 * MIB, None));
    fx.engine.set_watchdog_source(source.clone());
    fx.setup_yaml(
        &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
        CoreOptions::default(),
    )
    .await;
    fx.engine.start_listeners().await;

    let (conn1, _reg1) = fx.register_conn();
    tokio::time::timeout(Duration::from_secs(2), async {
        while !conn1.is_closed() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("first active crossing closed conn1");
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Critical
    );

    let (conn2, _reg2) = fx.register_conn();
    fx.engine
        .update(UpdateRequest {
            log_level: Some(concord_common::LogLevel::Debug),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Critical
    );
    fx.engine.start_listeners().await;
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Critical
    );

    let samples_after = source.samples.load(Ordering::Relaxed);
    tokio::time::timeout(Duration::from_secs(2), async {
        while source.samples.load(Ordering::Relaxed) < samples_after + 3 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("watchdog kept sampling on same runtime");
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Critical
    );
    assert!(
        !conn2.is_closed(),
        "unrelated patch and repeated start must not reset hysteresis or kill conn2"
    );
    fx.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_sample_after_stop_or_reload_cannot_overwrite_or_close() {
    let tasks = Tasks::current(
        tokio_util::task::TaskTracker::new(),
        CancellationToken::new(),
    );
    let (blocking, gate1) = BlockingSource::new(sample(99 * MIB, None));
    let spy = SpyHost::new(8);
    let watchdog = MemoryWatchdog::new(spy.clone(), blocking, tasks);
    let mut receipt_rx = watchdog.subscribe_receipts();

    watchdog.configure(WatchdogConfig {
        enabled: true,
        memory_limit: 100 * MIB,
        report_only: false,
        ..Default::default()
    });
    gate1.wait_entered().await;
    let gen1 = watchdog.current_generation();

    let gen2_source = CountingSource::new(false, sample(90 * MIB, None));
    watchdog.replace_source_without_stop(gen2_source);
    let gen1_exit = watchdog.exited_notify();
    let gen1_exited = gen1_exit.notified();
    tokio::pin!(gen1_exited);
    gen1_exited.as_mut().enable();
    watchdog.configure(WatchdogConfig {
        enabled: true,
        memory_limit: 100 * MIB,
        report_only: true,
        ..Default::default()
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        while spy.last_pressure() != Some(MemoryPressure::Warning) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("gen 2 reached Warning");

    gate1.assert_explicitly_released();
    gate1.release();
    tokio::time::timeout(Duration::from_secs(2), gen1_exited)
        .await
        .expect("revoked gen 1 exited after sample");
    gate1.assert_explicitly_released();
    let mut gen1_revoked = false;
    while let Ok(r) = receipt_rx.try_recv() {
        if r.generation == gen1 {
            assert_eq!(r.outcome, SampleOutcome::Revoked);
            gen1_revoked = true;
        }
    }
    assert!(gen1_revoked, "revoked gen 1 must emit Revoked receipt");
    assert_eq!(spy.closed.load(Ordering::Relaxed), 0);
    assert_eq!(spy.last_pressure(), Some(MemoryPressure::Warning));

    watchdog.stop_for_listeners();
    assert_eq!(spy.last_pressure(), Some(MemoryPressure::None));

    let (blocking2, gate2) = BlockingSource::new(sample(99 * MIB, None));
    watchdog.replace_source_without_stop(blocking2);
    watchdog.configure(WatchdogConfig {
        enabled: true,
        memory_limit: 100 * MIB,
        report_only: false,
        ..Default::default()
    });
    gate2.wait_entered().await;
    let gen3 = watchdog.current_generation();
    let stop_exited = gen1_exit.notified();
    tokio::pin!(stop_exited);
    stop_exited.as_mut().enable();
    watchdog.stop_for_listeners();
    gate2.assert_explicitly_released();
    gate2.release();
    tokio::time::timeout(Duration::from_secs(2), stop_exited)
        .await
        .expect("stopped loop exited after sample");
    gate2.assert_explicitly_released();
    let mut gen3_revoked = false;
    while let Ok(r) = receipt_rx.try_recv() {
        if r.generation == gen3 {
            assert_eq!(r.outcome, SampleOutcome::Revoked);
            gen3_revoked = true;
        }
    }
    assert!(gen3_revoked, "stopped gen must emit Revoked receipt");
    assert_eq!(spy.closed.load(Ordering::Relaxed), 0);
    assert_eq!(spy.last_pressure(), Some(MemoryPressure::None));
}

#[tokio::test]
async fn report_only_keeps_live_connection_and_active_mode_closes_it() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    fx.engine
        .set_watchdog_source(CountingSource::new(false, sample(96 * MIB, None)));
    fx.setup_yaml(
        &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
        CoreOptions {
            memory_report_only: Some(true),
            ..Default::default()
        },
    )
    .await;
    fx.engine.start_listeners().await;

    let (record, _reg) = fx.register_conn();
    let closing = fx.engine.table.closing();

    tokio::time::timeout(Duration::from_secs(2), async {
        while concord_common::pressure::memory_pressure() != MemoryPressure::Critical {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("report-only reached Critical");
    assert!(!closing.is_cancelled());
    assert!(!record.is_closed());

    fx.engine
        .update(UpdateRequest {
            options: Some(CoreOptions {
                memory_report_only: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), closing.cancelled())
        .await
        .expect("active watchdog closed the live connection");
    assert!(record.is_closed());
    fx.engine.shutdown().await;
}

#[tokio::test]
async fn concurrent_engine_without_watchdog_shutdown_does_not_clear_other_engine_pressure() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx_a = EngineFixture::new_async().await;
    let fx_b = EngineFixture::new_async().await;
    fx_a.engine
        .set_watchdog_source(CountingSource::new(false, sample(91 * MIB, None)));
    fx_a.setup_yaml(
        &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
        CoreOptions::default(),
    )
    .await;
    fx_a.engine.start_listeners().await;
    fx_b.setup_yaml("mixed-port: 0\n", CoreOptions::default())
        .await;
    fx_b.engine.start_listeners().await;

    tokio::time::timeout(Duration::from_secs(2), async {
        while concord_common::pressure::memory_pressure() != MemoryPressure::Warning {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("engine A published Warning");

    fx_b.engine.shutdown().await;
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning
    );

    fx_a.engine.shutdown().await;
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
}
