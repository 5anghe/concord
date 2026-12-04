use super::*;

#[tokio::test]
async fn draining_clears_pressure_when_the_admitted_host_signal_finishes() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    let pressure = &fx.engine.pressure;
    let admit = pressure.enter_host_with_timer(3).unwrap();
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Critical
    );

    let teardown = pressure
        .shutdown_of(pressure.request_shutdown())
        .await
        .unwrap();
    let mut drained = Box::pin(pressure.wait_drained());
    assert!(poll_once(&mut drained).await.is_pending());
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Critical
    );
    fx.engine.set_pressure(2);
    assert!(fx.engine.life_ticket().is_err());
    drop(admit);
    tokio::time::timeout(PATIENCE, drained).await.unwrap();
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    teardown.finish();
}
