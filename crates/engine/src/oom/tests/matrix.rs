use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn arbiter_phase_transition_matrix() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let hold = Duration::from_secs(60);

    #[derive(Clone, Copy, Debug)]
    enum CellPhase {
        Open0,
        Open1,
        Init0Open,
        Init1Open,
        Init0Closed,
        Draining1,
        TearingDown,
        Owed0,
        Owed1,
        Closed,
    }

    #[derive(Clone, Copy, Debug)]
    enum CellEvent {
        SetHost,
        EnterAction,
        SetWatchdog,
        SyncInit,
        AsyncInit,
        BeginShutdown,
        LastInFlightDrop,
        CloseOnDrop,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Outcome {
        None,
        HostSpawn,
        HostWake,
        HostRejected,
        ActionAdmitted,
        ActionDefer,
        ActionRejected,
        InitAcquired,
        InitBusy(&'static str),
        InitWaits,
        InitTeardownOwed,
        ShutdownAcquired,
        ShutdownAlreadyClosed,
        ShutdownWaitsInit,
        ShutdownJoinsReceipt,
    }

    #[derive(Clone, Copy, Debug)]
    struct Expected {
        next: PhaseKind,
        clear_delta: usize,
        publish_delta: usize,
        pressure: MemoryPressure,
        outcome: Outcome,
    }

    const fn exp(
        next: PhaseKind,
        clear_delta: usize,
        publish_delta: usize,
        pressure: MemoryPressure,
        outcome: Outcome,
    ) -> Expected {
        Expected {
            next,
            clear_delta,
            publish_delta,
            pressure,
            outcome,
        }
    }

    use CellEvent::*;
    use CellPhase::*;
    use MemoryPressure as MP;
    use Outcome as O;
    use PhaseKind as PK;

    // Complete reachable 74-cell (Phase, Event) matrix matching DESIGN-ARC-OOM-WATCHDOG.md §9.2.
    let table: &[(CellPhase, CellEvent, Expected)] = &[
        // Open(0)
        (
            Open0,
            SetHost,
            exp(PK::Open(1), 0, 2, MP::Warning, O::HostSpawn),
        ),
        (
            Open0,
            EnterAction,
            exp(PK::Open(1), 0, 0, MP::None, O::ActionAdmitted),
        ),
        (
            Open0,
            SetWatchdog,
            exp(PK::Open(0), 0, 1, MP::Critical, O::None),
        ),
        (
            Open0,
            SyncInit,
            exp(
                PK::Initializing(0, InitRollback::Open),
                0,
                0,
                MP::None,
                O::InitAcquired,
            ),
        ),
        (
            Open0,
            AsyncInit,
            exp(
                PK::Initializing(0, InitRollback::Open),
                0,
                0,
                MP::None,
                O::InitAcquired,
            ),
        ),
        (
            Open0,
            BeginShutdown,
            exp(PK::TearingDown, 1, 1, MP::None, O::ShutdownAcquired),
        ),
        (Open0, CloseOnDrop, exp(PK::Closed, 1, 1, MP::None, O::None)),
        // Open(1) (seeded with host level 1 -> MP::None and parked hold timer)
        (
            Open1,
            SetHost,
            exp(PK::Open(2), 0, 2, MP::Warning, O::HostWake),
        ),
        (
            Open1,
            EnterAction,
            exp(PK::Open(2), 0, 0, MP::None, O::ActionAdmitted),
        ),
        (
            Open1,
            SetWatchdog,
            exp(PK::Open(1), 0, 1, MP::Critical, O::None),
        ),
        (
            Open1,
            SyncInit,
            exp(
                PK::Initializing(1, InitRollback::Open),
                0,
                0,
                MP::None,
                O::InitAcquired,
            ),
        ),
        (
            Open1,
            AsyncInit,
            exp(
                PK::Initializing(1, InitRollback::Open),
                0,
                0,
                MP::None,
                O::InitAcquired,
            ),
        ),
        (
            Open1,
            BeginShutdown,
            exp(PK::Draining(1), 0, 0, MP::None, O::ShutdownAcquired),
        ),
        (
            Open1,
            LastInFlightDrop,
            exp(PK::Open(0), 0, 0, MP::None, O::None),
        ),
        (
            Open1,
            CloseOnDrop,
            exp(PK::TeardownOwed(1), 0, 0, MP::None, O::None),
        ),
        // Initializing(0, Open)
        (
            Init0Open,
            SetHost,
            exp(
                PK::Initializing(0, InitRollback::Open),
                0,
                0,
                MP::None,
                O::HostRejected,
            ),
        ),
        (
            Init0Open,
            EnterAction,
            exp(
                PK::Initializing(0, InitRollback::Open),
                0,
                0,
                MP::None,
                O::ActionDefer,
            ),
        ),
        (
            Init0Open,
            SetWatchdog,
            exp(
                PK::Initializing(0, InitRollback::Open),
                0,
                0,
                MP::None,
                O::None,
            ),
        ),
        (
            Init0Open,
            SyncInit,
            exp(
                PK::Initializing(0, InitRollback::Open),
                0,
                0,
                MP::None,
                O::InitBusy("initializing"),
            ),
        ),
        (
            Init0Open,
            AsyncInit,
            exp(
                PK::Initializing(0, InitRollback::Open),
                0,
                0,
                MP::None,
                O::InitWaits,
            ),
        ),
        (
            Init0Open,
            BeginShutdown,
            exp(
                PK::Initializing(0, InitRollback::Open),
                0,
                0,
                MP::None,
                O::ShutdownWaitsInit,
            ),
        ),
        (
            Init0Open,
            CloseOnDrop,
            exp(PK::Closed, 1, 1, MP::None, O::None),
        ),
        // Initializing(1, Open)
        (
            Init1Open,
            SetHost,
            exp(
                PK::Initializing(1, InitRollback::Open),
                0,
                0,
                MP::None,
                O::HostRejected,
            ),
        ),
        (
            Init1Open,
            EnterAction,
            exp(
                PK::Initializing(1, InitRollback::Open),
                0,
                0,
                MP::None,
                O::ActionDefer,
            ),
        ),
        (
            Init1Open,
            SetWatchdog,
            exp(
                PK::Initializing(1, InitRollback::Open),
                0,
                0,
                MP::None,
                O::None,
            ),
        ),
        (
            Init1Open,
            SyncInit,
            exp(
                PK::Initializing(1, InitRollback::Open),
                0,
                0,
                MP::None,
                O::InitBusy("initializing"),
            ),
        ),
        (
            Init1Open,
            AsyncInit,
            exp(
                PK::Initializing(1, InitRollback::Open),
                0,
                0,
                MP::None,
                O::InitWaits,
            ),
        ),
        (
            Init1Open,
            BeginShutdown,
            exp(
                PK::Initializing(1, InitRollback::Open),
                0,
                0,
                MP::None,
                O::ShutdownWaitsInit,
            ),
        ),
        (
            Init1Open,
            LastInFlightDrop,
            exp(
                PK::Initializing(0, InitRollback::Open),
                0,
                0,
                MP::None,
                O::None,
            ),
        ),
        (
            Init1Open,
            CloseOnDrop,
            exp(PK::TeardownOwed(1), 0, 0, MP::None, O::None),
        ),
        // Initializing(0, Closed)
        (
            Init0Closed,
            SetHost,
            exp(
                PK::Initializing(0, InitRollback::Closed),
                0,
                0,
                MP::None,
                O::HostRejected,
            ),
        ),
        (
            Init0Closed,
            EnterAction,
            exp(
                PK::Initializing(0, InitRollback::Closed),
                0,
                0,
                MP::None,
                O::ActionRejected,
            ),
        ),
        (
            Init0Closed,
            SetWatchdog,
            exp(
                PK::Initializing(0, InitRollback::Closed),
                0,
                0,
                MP::None,
                O::None,
            ),
        ),
        (
            Init0Closed,
            SyncInit,
            exp(
                PK::Initializing(0, InitRollback::Closed),
                0,
                0,
                MP::None,
                O::InitBusy("initializing"),
            ),
        ),
        (
            Init0Closed,
            AsyncInit,
            exp(
                PK::Initializing(0, InitRollback::Closed),
                0,
                0,
                MP::None,
                O::InitWaits,
            ),
        ),
        (
            Init0Closed,
            BeginShutdown,
            exp(
                PK::Initializing(0, InitRollback::Closed),
                0,
                0,
                MP::None,
                O::ShutdownWaitsInit,
            ),
        ),
        (
            Init0Closed,
            CloseOnDrop,
            exp(PK::Closed, 0, 0, MP::None, O::None),
        ),
        // Draining(1)
        (
            Draining1,
            SetHost,
            exp(PK::Draining(1), 0, 0, MP::None, O::HostRejected),
        ),
        (
            Draining1,
            EnterAction,
            exp(PK::Draining(1), 0, 0, MP::None, O::ActionRejected),
        ),
        (
            Draining1,
            SetWatchdog,
            exp(PK::Draining(1), 0, 0, MP::None, O::None),
        ),
        (
            Draining1,
            SyncInit,
            exp(
                PK::Draining(1),
                0,
                0,
                MP::None,
                O::InitBusy("shutting_down"),
            ),
        ),
        (
            Draining1,
            AsyncInit,
            exp(PK::Draining(1), 0, 0, MP::None, O::InitWaits),
        ),
        (
            Draining1,
            BeginShutdown,
            exp(PK::Draining(1), 0, 0, MP::None, O::ShutdownJoinsReceipt),
        ),
        (
            Draining1,
            LastInFlightDrop,
            exp(PK::TearingDown, 1, 1, MP::None, O::None),
        ),
        (
            Draining1,
            CloseOnDrop,
            exp(PK::Draining(1), 0, 0, MP::None, O::None),
        ),
        // TearingDown
        (
            TearingDown,
            SetHost,
            exp(PK::TearingDown, 0, 0, MP::None, O::HostRejected),
        ),
        (
            TearingDown,
            EnterAction,
            exp(PK::TearingDown, 0, 0, MP::None, O::ActionRejected),
        ),
        (
            TearingDown,
            SetWatchdog,
            exp(PK::TearingDown, 0, 0, MP::None, O::None),
        ),
        (
            TearingDown,
            SyncInit,
            exp(
                PK::TearingDown,
                0,
                0,
                MP::None,
                O::InitBusy("shutting_down"),
            ),
        ),
        (
            TearingDown,
            AsyncInit,
            exp(PK::TearingDown, 0, 0, MP::None, O::InitWaits),
        ),
        (
            TearingDown,
            BeginShutdown,
            exp(PK::TearingDown, 0, 0, MP::None, O::ShutdownJoinsReceipt),
        ),
        (
            TearingDown,
            CloseOnDrop,
            exp(PK::TearingDown, 0, 0, MP::None, O::None),
        ),
        // TeardownOwed(0)
        (
            Owed0,
            SetHost,
            exp(PK::TeardownOwed(0), 0, 0, MP::None, O::HostRejected),
        ),
        (
            Owed0,
            EnterAction,
            exp(PK::TeardownOwed(0), 0, 0, MP::None, O::ActionRejected),
        ),
        (
            Owed0,
            SetWatchdog,
            exp(PK::TeardownOwed(0), 0, 0, MP::None, O::None),
        ),
        (
            Owed0,
            SyncInit,
            exp(
                PK::TeardownOwed(0),
                0,
                0,
                MP::None,
                O::InitBusy("teardown_owed"),
            ),
        ),
        (
            Owed0,
            AsyncInit,
            exp(PK::TeardownOwed(0), 0, 0, MP::None, O::InitTeardownOwed),
        ),
        (
            Owed0,
            BeginShutdown,
            exp(PK::TearingDown, 0, 0, MP::None, O::ShutdownAcquired),
        ),
        (Owed0, CloseOnDrop, exp(PK::Closed, 0, 0, MP::None, O::None)),
        // TeardownOwed(1)
        (
            Owed1,
            SetHost,
            exp(PK::TeardownOwed(1), 0, 0, MP::None, O::HostRejected),
        ),
        (
            Owed1,
            EnterAction,
            exp(PK::TeardownOwed(1), 0, 0, MP::None, O::ActionRejected),
        ),
        (
            Owed1,
            SetWatchdog,
            exp(PK::TeardownOwed(1), 0, 0, MP::None, O::None),
        ),
        (
            Owed1,
            SyncInit,
            exp(
                PK::TeardownOwed(1),
                0,
                0,
                MP::None,
                O::InitBusy("teardown_owed"),
            ),
        ),
        (
            Owed1,
            AsyncInit,
            exp(PK::TeardownOwed(1), 0, 0, MP::None, O::InitTeardownOwed),
        ),
        (
            Owed1,
            BeginShutdown,
            exp(PK::Draining(1), 0, 0, MP::None, O::ShutdownAcquired),
        ),
        (
            Owed1,
            LastInFlightDrop,
            exp(PK::TeardownOwed(0), 1, 1, MP::None, O::None),
        ),
        (
            Owed1,
            CloseOnDrop,
            exp(PK::TeardownOwed(1), 0, 0, MP::None, O::None),
        ),
        // Closed
        (
            Closed,
            SetHost,
            exp(PK::Closed, 0, 0, MP::None, O::HostRejected),
        ),
        (
            Closed,
            EnterAction,
            exp(PK::Closed, 0, 0, MP::None, O::ActionRejected),
        ),
        (
            Closed,
            SetWatchdog,
            exp(PK::Closed, 0, 0, MP::None, O::None),
        ),
        (
            Closed,
            SyncInit,
            exp(
                PK::Initializing(0, InitRollback::Closed),
                0,
                0,
                MP::None,
                O::InitAcquired,
            ),
        ),
        (
            Closed,
            AsyncInit,
            exp(
                PK::Initializing(0, InitRollback::Closed),
                0,
                0,
                MP::None,
                O::InitAcquired,
            ),
        ),
        (
            Closed,
            BeginShutdown,
            exp(PK::Closed, 0, 0, MP::None, O::ShutdownAlreadyClosed),
        ),
        (
            Closed,
            CloseOnDrop,
            exp(PK::Closed, 0, 0, MP::None, O::None),
        ),
    ];
    assert_eq!(table.len(), 74);

    for &(phase, event, exp) in table {
        let fx = EngineFixture::new();
        let a = Arc::clone(&fx.engine.pressure);
        let mut held_in_flight = None;
        let mut held_init = None;
        let mut held_shutdown = None;
        match phase {
            Open0 => {}
            Open1 => {
                let waiting = a.hooks.timer_waiting.notified();
                tokio::pin!(waiting);
                waiting.as_mut().enable();
                held_in_flight = Some(a.enter_host_with_timer(1, hold).unwrap());
                tokio::time::timeout(GATE_TIMEOUT, waiting)
                    .await
                    .expect("Open1 hold timer parked");
            }
            Init0Open => {
                held_init = Some(a.try_begin_init().unwrap());
            }
            Init1Open => {
                held_in_flight = Some(a.admit_host_signal(1, hold).unwrap().0);
                held_init = Some(a.try_begin_init().unwrap());
            }
            Init0Closed => {
                a.begin_shutdown().await.unwrap().finish();
                held_init = Some(a.try_begin_init().unwrap());
            }
            Draining1 => {
                held_in_flight = Some(a.admit_host_signal(1, hold).unwrap().0);
                held_shutdown = Some(a.begin_shutdown().await.unwrap());
            }
            TearingDown => {
                held_shutdown = Some(a.begin_shutdown().await.unwrap());
            }
            Owed0 => {
                drop(a.begin_shutdown().await.unwrap());
            }
            Owed1 => {
                held_in_flight = Some(a.admit_host_signal(1, hold).unwrap().0);
                drop(a.begin_shutdown().await.unwrap());
            }
            Closed => {
                a.begin_shutdown().await.unwrap().finish();
            }
        }

        let clears0 = a.clear_count();
        let publishes0 = a.publish_count();
        let spawns0 = a.timer_spawns();
        let wakes0 = a.timer_wakes();
        let mut spawned_guard_host = None;
        let mut spawned_guard_action = None;
        let mut spawned_guard_init = None;
        let mut spawned_guard_sd = None;
        let mut pending_init = None;
        let mut pending_sd = None;
        let mut joined_receipt_fut = None;

        let got_outcome = match event {
            SetHost => {
                let timer_wait = a.hooks.timer_waiting.notified();
                let wake_seen = a.hooks.timer_wake_seen.notified();
                tokio::pin!(timer_wait);
                tokio::pin!(wake_seen);
                timer_wait.as_mut().enable();
                wake_seen.as_mut().enable();
                match a.enter_host_with_timer(2, hold) {
                    Some(g) => {
                        spawned_guard_host = Some(g);
                        if a.timer_spawns() == spawns0 + 1 {
                            tokio::time::timeout(GATE_TIMEOUT, timer_wait)
                                .await
                                .expect("spawned host timer reached wait");
                            assert_eq!(a.timer_wakes(), wakes0);
                            O::HostSpawn
                        } else {
                            tokio::time::timeout(GATE_TIMEOUT, wake_seen)
                                .await
                                .expect("existing host timer observed Wake");
                            tokio::time::timeout(GATE_TIMEOUT, timer_wait)
                                .await
                                .expect("woken host timer re-parked");
                            assert_eq!(a.timer_wakes(), wakes0 + 1);
                            O::HostWake
                        }
                    }
                    None => {
                        assert_eq!(a.timer_spawns(), spawns0);
                        assert_eq!(a.timer_wakes(), wakes0);
                        O::HostRejected
                    }
                }
            }
            EnterAction => match a.enter_action() {
                ActionAdmission::Admitted(g) => {
                    spawned_guard_action = Some(g);
                    O::ActionAdmitted
                }
                ActionAdmission::DeferForOpenInit => O::ActionDefer,
                ActionAdmission::Rejected => O::ActionRejected,
            },
            SetWatchdog => {
                a.set_watchdog(MemoryPressure::Critical);
                O::None
            }
            SyncInit => match a.try_begin_init() {
                Ok(g) => {
                    spawned_guard_init = Some(g);
                    O::InitAcquired
                }
                Err(crate::Failure::EngineBusy(reason)) => O::InitBusy(reason),
                Err(other) => panic!("unexpected err {other:?} for ({phase:?}, {event:?})"),
            },
            AsyncInit => {
                let mut fut = Box::pin(a.begin_init_async());
                match poll_once(&mut fut).await {
                    std::task::Poll::Ready(Ok(g)) => {
                        spawned_guard_init = Some(g);
                        O::InitAcquired
                    }
                    std::task::Poll::Ready(Err(crate::Failure::TeardownOwed)) => {
                        O::InitTeardownOwed
                    }
                    std::task::Poll::Ready(Err(other)) => {
                        panic!("unexpected async init err {other:?} for ({phase:?}, {event:?})")
                    }
                    std::task::Poll::Pending => {
                        pending_init = Some(fut);
                        O::InitWaits
                    }
                }
            }
            BeginShutdown => {
                let active_epoch = a.current_epoch();
                let mut fut = Box::pin(a.begin_shutdown());
                match poll_once(&mut fut).await {
                    std::task::Poll::Ready(Some(g)) => {
                        spawned_guard_sd = Some(g);
                        O::ShutdownAcquired
                    }
                    std::task::Poll::Ready(None) => O::ShutdownAlreadyClosed,
                    std::task::Poll::Pending => {
                        if let Some(ep) = active_epoch {
                            assert_eq!(
                                a.hooks.last_joined_epoch.load(Ordering::SeqCst),
                                ep,
                                "JoinsReceipt must subscribe active epoch for ({phase:?}, {event:?})"
                            );
                            joined_receipt_fut = Some(fut);
                            O::ShutdownJoinsReceipt
                        } else {
                            pending_sd = Some(fut);
                            O::ShutdownWaitsInit
                        }
                    }
                }
            }
            LastInFlightDrop => {
                drop(held_in_flight.take().unwrap());
                O::None
            }
            CloseOnDrop => {
                a.close_on_drop();
                O::None
            }
        };

        // Unified assertions executed for EVERY cell (zero early `continue`) while phase is stable.
        assert_eq!(
            got_outcome, exp.outcome,
            "outcome mismatch for ({phase:?}, {event:?})"
        );
        assert_eq!(
            a.phase_kind(),
            exp.next,
            "phase mismatch for ({phase:?}, {event:?})"
        );
        assert_eq!(
            a.clear_count() - clears0,
            exp.clear_delta,
            "clear_delta mismatch for ({phase:?}, {event:?})"
        );
        assert_eq!(
            a.publish_count() - publishes0,
            exp.publish_delta,
            "publish_delta mismatch for ({phase:?}, {event:?})"
        );
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            exp.pressure,
            "pressure mismatch for ({phase:?}, {event:?})"
        );

        // Post-assertion unblocking proof for ALL waiting futures (AsyncInit, WaitsInit, JoinsReceipt).
        if let Some(mut fut) = pending_init.take() {
            let expected_init_phase = match phase {
                Init0Open => {
                    held_init.take().unwrap().commit();
                    PhaseKind::Initializing(0, InitRollback::Open)
                }
                Init1Open => {
                    held_init.take().unwrap().commit();
                    PhaseKind::Initializing(1, InitRollback::Open)
                }
                Init0Closed => {
                    drop(held_init.take().unwrap());
                    PhaseKind::Initializing(0, InitRollback::Closed)
                }
                Draining1 => {
                    drop(held_in_flight.take());
                    held_shutdown.take().unwrap().finish();
                    PhaseKind::Initializing(0, InitRollback::Closed)
                }
                TearingDown => {
                    held_shutdown.take().unwrap().finish();
                    PhaseKind::Initializing(0, InitRollback::Closed)
                }
                other => panic!("unexpected AsyncInit::Waits phase {other:?}"),
            };
            let init_guard = tokio::time::timeout(GATE_TIMEOUT, &mut fut)
                .await
                .expect("AsyncInit waiter unblocked once blocker completed")
                .expect("unblocked AsyncInit acquired InitGuard");
            assert_eq!(
                a.phase_kind(),
                expected_init_phase,
                "unblocked AsyncInit phase mismatch for {phase:?}"
            );
            init_guard.commit();
            assert_eq!(
                a.phase_kind(),
                if held_in_flight.is_some() {
                    PhaseKind::Open(1)
                } else {
                    PhaseKind::Open(0)
                },
                "committed AsyncInit must return to Open for {phase:?}"
            );
        }
        if let Some(mut fut) = pending_sd.take() {
            held_init.take().unwrap().commit();
            drop(held_in_flight.take());
            let guard = tokio::time::timeout(GATE_TIMEOUT, &mut fut)
                .await
                .expect("WaitsInit shutdown unblocked once Initializing committed")
                .expect("unblocked shutdown acquired guard");
            guard.finish();
            assert_eq!(a.phase_kind(), PhaseKind::Closed);
        }
        if let Some(mut fut) = joined_receipt_fut.take() {
            drop(held_in_flight.take());
            held_shutdown.take().unwrap().finish();
            let res = tokio::time::timeout(GATE_TIMEOUT, &mut fut)
                .await
                .expect("JoinsReceipt waiter unblocked after legitimate finish");
            assert!(res.is_none());
        }
        drop((
            pending_init,
            spawned_guard_host,
            spawned_guard_action,
            spawned_guard_init,
            spawned_guard_sd,
            held_shutdown,
            held_init,
            held_in_flight,
        ));
    }
}
