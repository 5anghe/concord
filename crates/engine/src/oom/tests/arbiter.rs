use super::*;

#[tokio::test(start_paused = true)]
async fn arbiter_separates_host_hold_and_watchdog_continuous_state() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    let source = ControllableSource::new(AvailableSupport::Unsupported, sample(91 * MIB, None));
    let (watchdog, tracker) = fx.watchdog(source);
    watchdog.configure(limit(100 * MIB));
    wait_for_pressure(MemoryPressure::Warning).await;

    fx.engine.set_pressure(3);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Critical
    );
    tokio::time::advance(Duration::from_secs(61)).await;
    wait_for_pressure(MemoryPressure::Warning).await;

    fx.engine.set_pressure(3);
    watchdog.stop_for_listeners();
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Critical
    );
    finish_tasks(tracker).await;
    fx.engine.shutdown().await;
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
}

#[tokio::test(start_paused = true)]
async fn host_pressure_hold_expires_without_watchdog_and_renews_monotonically() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    assert!(fx.engine.watchdog_config().is_none());

    fx.engine.set_pressure(2);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning
    );
    tokio::time::advance(Duration::from_secs(50)).await;
    fx.engine.set_pressure(2);
    tokio::time::advance(Duration::from_secs(55)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning
    );
    tokio::time::advance(Duration::from_secs(6)).await;
    wait_for_pressure(MemoryPressure::None).await;
    fx.engine.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn host_pressure_renewal_extends_hold_to_exactly_sixty_seconds_after_signal() {
    let mut state = crate::oom::phase::ArbiterState::default();
    assert!(state.apply_host(2, tokio::time::Instant::now()).is_some());
    tokio::time::advance(Duration::from_secs(50)).await;

    let renewal = tokio::time::Instant::now();
    assert!(
        state.apply_host(2, renewal).is_none(),
        "reuse the pending timer"
    );
    assert_eq!(
        state.host_hold.unwrap().until - renewal,
        Duration::from_secs(60)
    );
}
