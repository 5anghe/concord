use super::*;

#[tokio::test]
async fn unknown_at_start_leaves_the_slot_stopped_and_later_configuration_can_start_it() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    let source = ControllableSource::new(AvailableSupport::Unknown, sample(10 * MIB, None));
    let (watchdog, tracker) = fx.watchdog(source.clone());
    let config = WatchdogConfig {
        enabled: true,
        ..Default::default()
    };

    let notice = watchdog.reload_handover(
        watchdog.prepare_reload(Some(config)),
        CommitSteps {
            mesh: || {},
            install: || {},
        },
    );
    assert!(notice.is_some());
    assert_eq!(watchdog.active_config(), None);
    *lock(&source.support) = AvailableSupport::Supported;
    watchdog.configure(config);
    assert_eq!(watchdog.active_config(), Some(config));

    let changed = WatchdogConfig {
        safety_margin: MIB,
        ..config
    };
    *lock(&source.support) = AvailableSupport::Unknown;
    watchdog.configure(changed);
    assert_eq!(watchdog.active_config(), Some(config));

    *lock(&source.support) = AvailableSupport::Unsupported;
    watchdog.configure(config);
    assert_eq!(watchdog.active_config(), None);

    *lock(&source.support) = AvailableSupport::Supported;
    watchdog.configure(config);
    assert_eq!(watchdog.active_config(), Some(config));

    watchdog.stop_for_listeners();
    finish_tasks(tracker).await;
    fx.engine.shutdown().await;
}

#[tokio::test]
async fn unknown_for_the_same_config_does_not_start_a_pending_watchdog() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    for replacing in [false, true] {
        let fx = EngineFixture::new_async().await;
        let source = ControllableSource::new(AvailableSupport::Supported, sample(91 * MIB, None));
        let (watchdog, tracker) = fx.watchdog(source.clone());
        if replacing {
            watchdog.configure(limit(100 * MIB));
            wait_for_pressure(MemoryPressure::Warning).await;
        }

        let init = fx.engine.pressure.try_begin_init().unwrap();
        let pending = WatchdogConfig {
            enabled: true,
            ..Default::default()
        };
        watchdog.reload_handover(
            watchdog.prepare_reload(Some(pending)),
            CommitSteps {
                mesh: || {},
                install: || {},
            },
        );
        assert_eq!(watchdog.active_config(), None);

        *lock(&source.support) = AvailableSupport::Unknown;
        watchdog.configure(pending);
        init.commit();
        watchdog.resync();

        assert_eq!(watchdog.active_config(), None);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        finish_tasks(tracker).await;
        fx.engine.shutdown().await;
    }
}

#[tokio::test]
async fn unknown_for_a_pending_config_keeps_the_actual_running_watchdog() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    let source = ControllableSource::new(AvailableSupport::Supported, sample(91 * MIB, None));
    let (watchdog, tracker) = fx.watchdog(source.clone());
    let running = limit(100 * MIB);
    watchdog.configure(running);
    wait_for_pressure(MemoryPressure::Warning).await;

    let init = fx.engine.pressure.try_begin_init().unwrap();
    let pending = WatchdogConfig {
        enabled: true,
        ..Default::default()
    };
    watchdog.configure(pending);
    assert_eq!(watchdog.active_config(), Some(running));

    *lock(&source.support) = AvailableSupport::Unknown;
    watchdog.configure(pending);
    init.commit();
    watchdog.resync();

    assert_eq!(watchdog.active_config(), Some(running));
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Warning
    );
    watchdog.stop_for_listeners();
    finish_tasks(tracker).await;
    fx.engine.shutdown().await;
}
