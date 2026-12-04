use super::*;

#[test]
fn desktop_defaults_follow_combo_1_budget_and_formulas() {
    let limits = RawLimits::default()
        .resolve_for(LimitsProfile::Desktop)
        .unwrap();
    assert_eq!(limits.max_body_size, 10 << 20);
    assert_eq!(limits.script_concurrency, 2);
    assert_eq!(limits.body_buffer, 40 << 20);
    assert_eq!(limits.script_memory, 240 << 20);
    assert_eq!(limits.script_memory_per_slot(), 120 << 20);
    assert_eq!(limits.certificate_cache, 1024);
    assert_eq!(limits.capture_entries, 2000);
    assert_eq!(limits.max_sessions, 0);
    assert_eq!(limits.capture_bytes, 43_928_576);
}

#[test]
fn android_defaults_follow_combo_1_and_keep_16_mib_capture() {
    let limits = RawLimits::default()
        .resolve_for(LimitsProfile::Android)
        .unwrap();
    assert_eq!(limits.max_body_size, 1 << 20);
    assert_eq!(limits.script_concurrency, 2);
    assert_eq!(limits.body_buffer, 4 << 20);
    assert_eq!(limits.script_memory, 24 << 20);
    assert_eq!(limits.script_memory_per_slot(), 12 << 20);
    assert_eq!(limits.certificate_cache, 256);
    assert_eq!(limits.max_sessions, 256);
    assert_eq!(limits.capture_entries, 500);
    assert_eq!(limits.capture_bytes, 16 << 20);
}

#[test]
fn capture_residual_uses_effective_overrides_and_rejects_invalid_or_insufficient_budget() {
    for budget in [None, Some(ANDROID_MEMORY_BUDGET)] {
        let limits = RawLimits {
            memory_budget: budget,
            body_buffer: 8 << 20,
            ..RawLimits::default()
        }
        .resolve_for(LimitsProfile::Android)
        .unwrap();
        assert_eq!(limits.body_buffer, 8 << 20);
        assert_eq!(limits.capture_bytes, 4 << 20);
    }

    let err = RawLimits {
        memory_budget: Some(ANDROID_MEMORY_BUDGET),
        body_buffer: 16 << 20,
        ..RawLimits::default()
    }
    .resolve_for(LimitsProfile::Android)
    .unwrap_err();
    assert!(matches!(err, LimitError::BudgetExceeded { .. }));

    // Real YAML distinguishes omitted key (legacy host path) from explicit 0, negative,
    // and positive-but-insufficient memory-budget values.
    let parse_limits = |yaml: &str| -> RawLimits {
        let raw = concord_config::parse_raw_str(yaml).unwrap();
        let section: concord_config::mitm::MitmSection =
            serde_json::from_value(serde_json::Value::Object(raw.mitm)).unwrap();
        concord_config::mitm::MitmDef::read(&section).limits
    };

    let legacy_yaml = parse_limits(
        "mitm:\n  enable: true\n  limits:\n    max-body-size: 2097152\n    body-buffer: 8388608\n    script-memory: 67108864\n    capture-bytes: 16777216\n",
    );
    assert_eq!(legacy_yaml.memory_budget, None);
    let legacy_resolved = legacy_yaml.resolve_for(LimitsProfile::Android).unwrap();
    assert_eq!(legacy_resolved.body_buffer, 8 << 20);
    assert_eq!(legacy_resolved.script_memory, 64 << 20);
    assert_eq!(legacy_resolved.capture_bytes, 16 << 20);

    let zero_yaml = parse_limits(
        "mitm:\n  enable: true\n  limits:\n    memory-budget: 0\n    capture-bytes: 16777216\n",
    );
    assert_eq!(zero_yaml.memory_budget, Some(0));
    assert!(matches!(
        zero_yaml.resolve_for(LimitsProfile::Android).unwrap_err(),
        LimitError::OutOfRange {
            field: "memory-budget",
            value: 0,
            ..
        }
    ));

    let neg_yaml = parse_limits(
        "mitm:\n  enable: true\n  limits:\n    memory-budget: -1\n    capture-bytes: 16777216\n",
    );
    assert_eq!(neg_yaml.memory_budget, Some(-1));
    assert!(matches!(
        neg_yaml.resolve_for(LimitsProfile::Android).unwrap_err(),
        LimitError::OutOfRange {
            field: "memory-budget",
            value: -1,
            ..
        }
    ));

    let small_yaml = parse_limits(
        "mitm:\n  enable: true\n  limits:\n    memory-budget: 1024\n    capture-bytes: 16777216\n",
    );
    assert_eq!(small_yaml.memory_budget, Some(1024));
    assert!(matches!(
        small_yaml.resolve_for(LimitsProfile::Android).unwrap_err(),
        LimitError::BudgetExceeded { budget: 1024, .. }
    ));
}

#[test]
fn rejects_armv7_usize_overflow_semaphore_overflow_and_small_script_pool() {
    let armv7_max = u32::MAX as usize;
    let armv7_sem_max = armv7_max >> 3;

    let err = resolve_checked_with(
        RawLimits {
            max_sessions: 1i64 << 32,
            ..RawLimits::default()
        },
        LimitsProfile::Android,
        armv7_max,
        armv7_sem_max,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        LimitError::OutOfRange {
            field: "max-sessions",
            ..
        }
    ));

    let err = resolve_checked_with(
        RawLimits {
            body_buffer: 600 << 20,
            capture_bytes: 1 << 20,
            ..RawLimits::default()
        },
        LimitsProfile::Android,
        armv7_max,
        armv7_sem_max,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        LimitError::OutOfRange {
            field: "body-buffer",
            ..
        }
    ));

    let err = resolve_checked_with(
        RawLimits {
            script_memory: 1i64 << 32,
            capture_bytes: 1 << 20,
            ..RawLimits::default()
        },
        LimitsProfile::Android,
        armv7_max,
        armv7_sem_max,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        LimitError::OutOfRange {
            field: "script-memory",
            ..
        }
    ));

    let err = resolve_checked_with(
        RawLimits {
            body_buffer: i64::from(u32::MAX) + 1,
            capture_bytes: 1 << 20,
            ..RawLimits::default()
        },
        LimitsProfile::Desktop,
        usize::MAX,
        Semaphore::MAX_PERMITS,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        LimitError::OutOfRange {
            field: "body-buffer",
            ..
        }
    ));

    let err = resolve_checked_with(
        RawLimits {
            memory_budget: Some(8i64 << 30),
            ..RawLimits::default()
        },
        LimitsProfile::Android,
        armv7_max,
        armv7_sem_max,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        LimitError::OutOfRange {
            field: "capture-bytes",
            ..
        }
    ));

    let err = RawLimits {
        script_concurrency: 4,
        script_memory: 2,
        ..RawLimits::default()
    }
    .resolve_for(LimitsProfile::Desktop)
    .unwrap_err();
    assert!(matches!(
        err,
        LimitError::ScriptPoolTooSmall {
            script_memory: 2,
            concurrency: 4
        }
    ));

    let err = RawLimits {
        script_concurrency: i64::MAX,
        ..RawLimits::default()
    }
    .resolve_for(LimitsProfile::Desktop)
    .unwrap_err();
    assert!(matches!(
        err,
        LimitError::OutOfRange {
            field: "script-concurrency",
            ..
        }
    ));
}

#[test]
fn pressure_tracks_effective_level_and_reports_body_shed_crossing() {
    let pressure = Pressure::default();
    assert_eq!(pressure.level(), PRESSURE_NONE);
    assert!(!pressure.set(PRESSURE_NO_SCRIPTS));
    assert_eq!(pressure.level(), PRESSURE_NO_SCRIPTS);
    assert!(pressure.set(PRESSURE_NO_BODIES));
    assert!(!pressure.set(PRESSURE_RELAY));
    assert_eq!(pressure.level(), PRESSURE_RELAY);
    assert!(!pressure.set(PRESSURE_NO_SCRIPTS));
    assert_eq!(pressure.level(), PRESSURE_NO_SCRIPTS);
    assert!(!pressure.set(PRESSURE_NONE));
    assert_eq!(pressure.level(), PRESSURE_NONE);
}

#[tokio::test]
async fn script_pool_enforces_bytes_concurrency_shrink_reconfigure_and_cancellation() {
    // Indivisible pool / C (5 / 3 -> slot = 1) still enforces C = 3 concurrency cap.
    let indiv = ScriptPool::new(5, 3);
    let i1 = indiv.try_enter().unwrap();
    let i2 = indiv.try_enter().unwrap();
    let i3 = indiv.try_enter().unwrap();
    assert_eq!(indiv.active_count(), 3);
    assert_eq!(indiv.in_flight_bytes(), 3);
    assert!(indiv.try_enter().is_none());
    drop((i1, i2, i3));
    assert_eq!(indiv.active_count(), 0);
    assert_eq!(indiv.in_flight_bytes(), 0);

    // Shrink with a queued waiter that gets cancelled (no partial-permit leak):
    // 64 MiB/C=2 (p1=32 MiB) -> 48 MiB/C=2 (w1 queues for 24 MiB) -> 16 MiB/C=2 -> cancel w1.
    let pool = ScriptPool::new(64 << 20, 2);
    let p1 = pool.enter(Duration::from_millis(50)).await.unwrap();
    assert_eq!(p1.memory_limit(), 32 << 20);
    pool.configure(48 << 20, 2);
    let w_cancel = tokio::spawn({
        let pool = pool.clone();
        async move { pool.enter(Duration::from_secs(5)).await }
    });
    while pool.queued_waiters() < 1 {
        tokio::task::yield_now().await;
    }
    pool.configure(16 << 20, 2);
    w_cancel.abort();
    let _ = w_cancel.await;
    assert!(pool.try_enter().is_none());
    assert_eq!(pool.in_flight_bytes(), 32 << 20);

    drop(p1);
    assert_eq!(pool.in_flight_bytes(), 0);
    let g2_a = pool.enter(Duration::from_millis(50)).await.unwrap();
    let g2_b = pool.enter(Duration::from_millis(50)).await.unwrap();
    assert_eq!(g2_a.memory_limit(), 8 << 20);
    assert_eq!(g2_b.memory_limit(), 8 << 20);
    assert_eq!(pool.in_flight_bytes(), 16 << 20);

    // Dual waiters + dual release wake both deterministically.
    let w1 = tokio::spawn({
        let pool = pool.clone();
        async move { pool.enter(Duration::from_secs(1)).await }
    });
    let w2 = tokio::spawn({
        let pool = pool.clone();
        async move { pool.enter(Duration::from_secs(1)).await }
    });
    while pool.queued_waiters() < 2 {
        tokio::task::yield_now().await;
    }
    drop(g2_a);
    drop(g2_b);
    let r1 = w1.await.unwrap().expect("waiter 1 woken");
    let r2 = w2.await.unwrap().expect("waiter 2 woken");
    assert_eq!(r1.memory_limit(), 8 << 20);
    assert_eq!(r2.memory_limit(), 8 << 20);
    drop((r1, r2));

    // Simultaneous pool + C change while old runtimes and a queued waiter are active:
    // 64 MiB/C=2 (a=32, b=32), w_grow queues, reconfigure to 48 MiB/C=4 (slot=12).
    pool.configure(64 << 20, 2);
    let old_a = pool.try_enter().unwrap();
    let old_b = pool.try_enter().unwrap();
    let w_grow = tokio::spawn({
        let pool = pool.clone();
        async move { pool.enter(Duration::from_secs(1)).await }
    });
    while pool.queued_waiters() < 1 {
        tokio::task::yield_now().await;
    }
    pool.configure(48 << 20, 4);
    assert!(!w_grow.is_finished());
    drop(old_a);
    let new_1 = w_grow
        .await
        .unwrap()
        .expect("waiter woke with new 12 MiB slot");
    assert_eq!(new_1.memory_limit(), 12 << 20);
    assert_eq!(pool.in_flight_bytes(), 44 << 20);
    assert!(pool.try_enter().is_none());
    drop(old_b);
    let new_2 = pool.try_enter().unwrap();
    let new_3 = pool.try_enter().unwrap();
    let new_4 = pool.try_enter().unwrap();
    assert_eq!(pool.active_count(), 4);
    assert_eq!(pool.in_flight_bytes(), 48 << 20);
    assert!(pool.try_enter().is_none());

    // Reconfigure (shrink then expand) before/around waiter registration wakes queued waiter.
    let w_expand = tokio::spawn({
        let pool = pool.clone();
        async move { pool.enter(Duration::from_secs(1)).await }
    });
    while pool.queued_waiters() < 1 {
        tokio::task::yield_now().await;
    }
    pool.configure(80 << 20, 5);
    let new_5 = w_expand
        .await
        .unwrap()
        .expect("configure immediately woke waiter");
    assert_eq!(new_5.memory_limit(), 16 << 20);
    drop((new_1, new_2, new_3, new_4, new_5));
    assert_eq!(pool.active_count(), 0);
    assert_eq!(pool.in_flight_bytes(), 0);
}

#[tokio::test]
async fn script_pool_checked_add_rejects_usize_max_overflow_and_cancel_head_advances_fifo() {
    let max_pool = ScriptPool::new(usize::MAX, 1);
    let p1 = max_pool.try_enter().expect("single usize::MAX slot");
    assert_eq!(p1.memory_limit(), usize::MAX as u64);
    max_pool.configure(usize::MAX, 2);
    assert!(
        max_pool.try_enter().is_none(),
        "used_bytes + slot_bytes overflow must be rejected instead of wrapping"
    );
    drop(p1);
    let a = max_pool.try_enter().unwrap();
    let b = max_pool.try_enter().unwrap();
    assert!(max_pool.try_enter().is_none());
    drop((a, b));

    // Cancelling the head waiter must advance the FIFO queue to the second waiter cleanly.
    let pool = ScriptPool::new(16 << 20, 1);
    let held = pool.try_enter().unwrap();
    let w1 = tokio::spawn({
        let pool = pool.clone();
        async move { pool.enter(Duration::from_secs(5)).await }
    });
    while pool.queued_waiters() < 1 {
        tokio::task::yield_now().await;
    }
    let w2 = tokio::spawn({
        let pool = pool.clone();
        async move { pool.enter(Duration::from_secs(5)).await }
    });
    while pool.queued_waiters() < 2 {
        tokio::task::yield_now().await;
    }
    w1.abort();
    let _ = w1.await;
    drop(held);
    let p2 = tokio::time::timeout(Duration::from_secs(2), w2)
        .await
        .expect("second FIFO waiter woke after head cancelled")
        .unwrap()
        .expect("second FIFO waiter got permit");
    assert_eq!(p2.memory_limit(), 16 << 20);
    drop(p2);
    assert_eq!(pool.active_count(), 0);
    assert_eq!(pool.in_flight_bytes(), 0);
}
