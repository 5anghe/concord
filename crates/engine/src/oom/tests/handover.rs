use super::*;

struct BlockedSample {
    entered: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
    sampled_again: tokio::sync::Notify,
}

impl MemorySource for BlockedSample {
    fn available_support(&self) -> AvailableSupport {
        AvailableSupport::Supported
    }

    fn sample(&self) -> MemorySample {
        if let Some(entered) = lock(&self.entered).take() {
            let _ = entered.send(());
            lock(&self.release).recv_timeout(PATIENCE).unwrap();
        } else {
            self.sampled_again.notify_one();
        }
        sample(96 * MIB, None)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_sample_after_stop_or_reload_cannot_overwrite_or_close() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    for reload in [false, true] {
        let fx = EngineFixture::new_async().await;
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let source = Arc::new(BlockedSample {
            entered: Mutex::new(Some(entered_tx)),
            release: Mutex::new(release_rx),
            sampled_again: tokio::sync::Notify::new(),
        });
        let (watchdog, tracker) = fx.watchdog(source);
        watchdog.configure(limit(100 * MIB));
        tokio::time::timeout(PATIENCE, entered_rx)
            .await
            .unwrap()
            .unwrap();

        if reload {
            watchdog.reload_handover(
                watchdog.prepare_reload(None),
                CommitSteps {
                    mesh: || {},
                    install: || {},
                },
            );
        } else {
            watchdog.stop_for_listeners();
        }
        let (record, _registration) = fx.register_conn();
        let closing = fx.engine.table.closing();
        release_tx.send(()).unwrap();
        finish_tasks(tracker).await;
        assert_eq!(watchdog.active_config(), None);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        assert!(!closing.is_cancelled());
        assert!(!record.is_closed());
        fx.engine.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_seal_rejects_a_late_sample_before_the_token_is_cancelled() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let source = Arc::new(BlockedSample {
        entered: Mutex::new(Some(entered_tx)),
        release: Mutex::new(release_rx),
        sampled_again: tokio::sync::Notify::new(),
    });
    let (watchdog, tracker) = fx.watchdog(source.clone());
    watchdog.configure(limit(100 * MIB));
    tokio::time::timeout(PATIENCE, entered_rx)
        .await
        .unwrap()
        .unwrap();

    let pressure = &fx.engine.pressure;
    let shutdown = pressure.request_shutdown();
    let teardown = pressure.shutdown_of(shutdown).await.unwrap();
    let (record, _registration) = fx.register_conn();
    let closing = fx.engine.table.closing();
    release_tx.send(()).unwrap();

    // A second read proves the first returned and passed through the sampler's admission point.
    tokio::time::timeout(PATIENCE, source.sampled_again.notified())
        .await
        .unwrap();
    assert_eq!(watchdog.active_config(), Some(limit(100 * MIB)));
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    assert!(!closing.is_cancelled());
    assert!(!record.is_closed());

    watchdog.stop_for_listeners();
    finish_tasks(tracker).await;
    teardown.finish();
}

#[tokio::test]
async fn open_reload_clears_pressure_before_installing_the_replacement() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    let source = ControllableSource::new(AvailableSupport::Unsupported, sample(91 * MIB, None));
    let (watchdog, tracker) = fx.watchdog(source.clone());
    watchdog.configure(limit(100 * MIB));
    wait_for_pressure(MemoryPressure::Warning).await;

    let replacement = limit(200 * MIB);
    assert!(
        watchdog
            .reload_handover(
                watchdog.prepare_reload(Some(replacement)),
                CommitSteps {
                    mesh: || {},
                    install: || {
                        assert_eq!(
                            concord_common::pressure::memory_pressure(),
                            MemoryPressure::None
                        );
                    },
                },
            )
            .is_none()
    );
    assert_eq!(watchdog.active_config(), Some(replacement));
    *lock(&source.current) = sample(197 * MIB, None);
    watchdog.notify_external_pressure();
    wait_for_pressure(MemoryPressure::Critical).await;
    watchdog.stop_for_listeners();
    finish_tasks(tracker).await;
    fx.engine.shutdown().await;
}
