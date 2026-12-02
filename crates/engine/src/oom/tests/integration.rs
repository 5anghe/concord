use super::*;

#[tokio::test(flavor = "current_thread")]
async fn watchdog_critical_resets_production_smux_under_permit_and_keeps_post_reset_session() {
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};
    use tokio::io::ReadBuf;

    let _guard = PROCESS_PRESSURE_LOCK.lock().await;

    let accepted = Arc::new(AtomicUsize::new(0));
    let closed = Arc::new(AtomicUsize::new(0));
    let conn2_rx = Arc::new(Mutex::new(Vec::<u8>::new()));
    let (dial1_entered_tx, dial1_entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (dial1_release_tx, dial1_release_rx) = tokio::sync::oneshot::channel::<()>();
    let (conn0_cleanup_tx, conn0_cleanup_rx) = tokio::sync::oneshot::channel::<()>();
    let dial1_entered = Arc::new(Mutex::new(Some(dial1_entered_tx)));
    let dial1_release = Arc::new(Mutex::new(Some(dial1_release_rx)));
    let conn0_cleanup = Arc::new(Mutex::new(Some(conn0_cleanup_rx)));

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let socks_port = listener.local_addr().unwrap().port();
    let server_task = tokio::spawn({
        let accepted = accepted.clone();
        let closed = closed.clone();
        let conn2_rx = conn2_rx.clone();
        let dial1_entered = dial1_entered.clone();
        let dial1_release = dial1_release.clone();
        let conn0_cleanup = conn0_cleanup.clone();
        async move {
            for _ in 0..3 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let idx = accepted.fetch_add(1, Ordering::SeqCst);
                let closed = closed.clone();
                let conn2_rx = conn2_rx.clone();
                let dial1_entered = dial1_entered.clone();
                let dial1_release = dial1_release.clone();
                let conn0_cleanup = conn0_cleanup.clone();
                tokio::spawn(async move {
                    if idx == 1 {
                        let tx = lock(&dial1_entered).take();
                        if let Some(tx) = tx {
                            let _ = tx.send(());
                        }
                        let rx = lock(&dial1_release).take();
                        if let Some(rx) = rx {
                            let _ = rx.await;
                        }
                    }
                    let mut greet = [0u8; 3];
                    if sock.read_exact(&mut greet).await.is_err() {
                        closed.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                    if sock.write_all(&[0x05, 0x00]).await.is_err() {
                        closed.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                    let mut hdr = [0u8; 5];
                    if sock.read_exact(&mut hdr).await.is_err() {
                        closed.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                    let rest = match hdr[3] {
                        0x01 => 4 + 2 - 1,
                        0x03 => usize::from(hdr[4]) + 2,
                        0x04 => 16 + 2 - 1,
                        _ => 0,
                    };
                    let mut tail = vec![0u8; rest];
                    if sock.read_exact(&mut tail).await.is_err() {
                        closed.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                    let reply = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0];
                    if sock.write_all(&reply).await.is_err() {
                        closed.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                    let mut sink = [0u8; 256];
                    while let Ok(n) = sock.read(&mut sink).await {
                        if n == 0 {
                            break;
                        }
                        if idx == 2 {
                            lock(&conn2_rx).extend_from_slice(&sink[..n]);
                        }
                    }
                    if idx == 0 {
                        // Delay server-side resource cleanup of evicted session #0 until
                        // after post-reset session #2 is established and verified live.
                        let rx = lock(&conn0_cleanup).take();
                        if let Some(rx) = rx {
                            let _ = rx.await;
                        }
                    }
                    closed.fetch_add(1, Ordering::SeqCst);
                });
            }
        }
    });

    let fx = EngineFixture::new_async().await;
    let src = CountingSource::new(false, sample(20 * MIB, None));
    let mut receipts = fx.engine.watchdog.subscribe_receipts();
    fx.engine.set_watchdog_source(src.clone());
    fx.setup_yaml(
        &format!(
            "mixed-port: 0\nmemory-limit: {}\nproxies:\n  - name: muxnode\n    type: socks5\n    server: 127.0.0.1\n    port: {socks_port}\n    smux:\n      enabled: true\n      protocol: smux\n      max-streams: 1\nrules:\n  - MATCH,muxnode\n",
            100 * MIB
        ),
        CoreOptions::default(),
    )
    .await;
    fx.engine.start_listeners().await;

    let tunnel = fx.engine.shared.tunnel.clone();
    let runtime = tunnel.runtime().unwrap();
    let mux_outbound = match runtime.outbounds.node("muxnode").unwrap() {
        concord_group::Node::Leaf(leaf) => leaf.outbound().clone(),
        concord_group::Node::Group(_) => panic!("muxnode must be a leaf"),
    };
    let dial_env = runtime.outbounds.env();
    let dst = Address::new("1.2.3.4", 80);

    // Open raw production smux stream #0 directly on `Muxed` (outside ConnTable so
    // `close_all_connections` cannot mask whether `SingMuxClient::reset` evicted session #0).
    let mut stream0 = mux_outbound
        .connect(
            &DialCx::new(&dial_env, concord_common::Initiator::Proxy, None),
            &dst,
        )
        .await
        .unwrap();
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    assert_eq!(closed.load(Ordering::SeqCst), 0);
    assert_eq!(mux_outbound.pooled_sessions(), Some(1));
    {
        let mut probe = [0u8; 1];
        let mut read_buf = ReadBuf::new(&mut probe);
        let mut poll_cx = Context::from_waker(Waker::noop());
        assert!(
            Pin::new(stream0.as_mut())
                .poll_read(&mut poll_cx, &mut read_buf)
                .is_pending(),
            "stream0 must be live (Pending) before watchdog Critical reset"
        );
    }
    let stream0_slot = Arc::new(Mutex::new(Some(stream0)));

    // Start second connect (max-streams=1 forces dial #1) which pauses on our SOCKS5 server.
    let second_connect = tokio::spawn({
        let tunnel = tunnel.clone();
        let dst = dst.clone();
        async move { tunnel.dial_inner(&dst, Some("muxnode")).await }
    });
    tokio::time::timeout(GATE_TIMEOUT, dial1_entered_rx)
        .await
        .expect("second smux dial entered SOCKS5 server")
        .unwrap();

    // Pause shutdown after pressure clear before tunnel teardown to verify post-reset session #2.
    let (sd_teardown_tx, sd_teardown_rx) = tokio::sync::oneshot::channel();
    let (sd_resume_tx, sd_resume_rx) = tokio::sync::oneshot::channel();
    *lock(&fx.engine.test_hooks.after_pressure_clear) = Some((sd_teardown_tx, sd_resume_rx));

    let (perm_tx, perm_rx) = std::sync::mpsc::channel();
    let (perm_res_tx, perm_res_rx) = std::sync::mpsc::channel();
    *lock(&fx.engine.watchdog.hooks.pause_after_action_permit) = Some((perm_tx, perm_res_rx));

    let clears_before = fx.engine.pressure.clear_count();
    let evicted_under_permit = Arc::new(AtomicBool::new(false));
    {
        let engine = fx.engine.clone();
        let mux_outbound = mux_outbound.clone();
        let stream0_slot = stream0_slot.clone();
        let evicted_under_permit = evicted_under_permit.clone();
        let closed = closed.clone();
        *lock(&fx.engine.watchdog.hooks.on_after_apply_outcome) = Some(Arc::new(move || {
            assert_eq!(
                engine.pressure.phase_kind(),
                PhaseKind::Draining(1),
                "shutdown seal must overlap the admitted reset before ActionGuard drops"
            );
            assert_eq!(
                engine.pressure.clear_count(),
                clears_before,
                "pressure clear must wait until ActionGuard drops after reset"
            );
            assert_eq!(
                closed.load(Ordering::SeqCst),
                0,
                "server-side cleanup of connection #0 is still delayed"
            );
            assert_eq!(
                mux_outbound.pooled_sessions(),
                Some(0),
                "smux session #0 must be evicted from pool synchronously before ActionGuard drops"
            );
            let mut guard = lock(&stream0_slot);
            let s0 = guard.as_mut().expect("stream0 present");
            let mut probe = [0u8; 1];
            let mut read_buf = ReadBuf::new(&mut probe);
            let mut cx = Context::from_waker(Waker::noop());
            let poll = Pin::new(s0.as_mut()).poll_read(&mut cx, &mut read_buf);
            assert!(
                matches!(poll, Poll::Ready(Ok(())) if read_buf.filled().is_empty())
                    || matches!(poll, Poll::Ready(Err(_))),
                "smux pool eviction and stream #0 close must commit synchronously under ActionGuard (background task reset would leave stream0 Pending): {poll:?}"
            );
            evicted_under_permit.store(true, Ordering::SeqCst);
        }));
    }

    let sd_thread = std::thread::spawn({
        let engine = fx.engine.clone();
        move || {
            assert!(
                perm_rx.recv_timeout(GATE_TIMEOUT).is_ok(),
                "watchdog acquired ActionGuard and paused"
            );
            let watcher = std::thread::spawn({
                let pressure = engine.pressure.clone();
                move || {
                    let deadline = std::time::Instant::now() + GATE_TIMEOUT;
                    while pressure.phase_kind() != PhaseKind::Draining(1) {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "shutdown failed to seal into Draining(1) while ActionGuard was held"
                        );
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    let _ = perm_res_tx.send(());
                }
            });
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(engine.shutdown());
            watcher.join().unwrap();
        }
    });

    // Trigger Critical sample immediately via external wake.
    *lock(&src.current) = sample(98 * MIB, None);
    fx.engine.watchdog.notify_external_pressure();

    let receipt = tokio::time::timeout(GATE_TIMEOUT, async {
        loop {
            let r = receipts.recv().await.expect("receipt channel open");
            if matches!(r.outcome, SampleOutcome::Applied { triggered: true }) {
                break r;
            }
        }
    })
    .await
    .expect("watchdog Critical sample completed synchronously despite paused smux dial");
    *lock(&fx.engine.watchdog.hooks.on_after_apply_outcome) = None;
    assert_eq!(receipt.outcome, SampleOutcome::Applied { triggered: true });
    assert!(
        evicted_under_permit.load(Ordering::SeqCst),
        "synchronous pool eviction must have completed under ActionGuard before release"
    );

    // Shutdown has now drained the permit, cleared pressure once, and paused before teardown.
    tokio::time::timeout(GATE_TIMEOUT, sd_teardown_rx)
        .await
        .expect("shutdown entered TearingDown after ActionGuard dropped")
        .unwrap();
    assert_eq!(fx.engine.pressure.clear_count(), clears_before + 1);

    // Release paused pre-reset dial #1 while connection #0's server cleanup is STILL delayed:
    // stale session #1 sees mismatched epoch and closes without installing; retry dials
    // post-reset session #2 (`accepted == 3`) and carries real traffic.
    let _ = dial1_release_tx.send(());
    let mut stream2 = tokio::time::timeout(GATE_TIMEOUT, second_connect)
        .await
        .expect("post-reset retry dial succeeded")
        .unwrap()
        .unwrap();
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
    assert_eq!(mux_outbound.pooled_sessions(), Some(1));
    let pre_cleanup_payload = b"post-reset-pre-cleanup-marker";
    stream2.write_all(pre_cleanup_payload).await.unwrap();
    stream2.flush().await.unwrap();
    tokio::time::timeout(GATE_TIMEOUT, async {
        while !lock(&conn2_rx)
            .windows(pre_cleanup_payload.len())
            .any(|w| w == pre_cleanup_payload)
            || closed.load(Ordering::SeqCst) < 1
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("stale #1 closed and post-reset session #2 delivered pre-cleanup payload");
    assert_eq!(
        closed.load(Ordering::SeqCst),
        1,
        "connection #0 delayed cleanup has not finished yet while #2 is already live"
    );

    let _ = conn0_cleanup_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, async {
        while closed.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("delayed cleanup of pre-reset smux connection #0 completed");
    let post_cleanup_payload = b"post-cleanup-distinct-payload";
    stream2.write_all(post_cleanup_payload).await.unwrap();
    stream2.flush().await.unwrap();
    tokio::time::timeout(GATE_TIMEOUT, async {
        while !lock(&conn2_rx)
            .windows(post_cleanup_payload.len())
            .any(|w| w == post_cleanup_payload)
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("post-reset session #2 delivered distinct post-cleanup payload to peer");
    assert_eq!(
        closed.load(Ordering::SeqCst),
        2,
        "post-reset smux connection #2 must remain open"
    );

    drop(lock(&stream0_slot).take());
    drop(stream2);
    let _ = sd_resume_tx.send(());
    tokio::time::timeout(
        GATE_TIMEOUT,
        tokio::task::spawn_blocking(move || sd_thread.join().unwrap()),
    )
    .await
    .expect("overlapping shutdown completed")
    .unwrap();
    assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
    assert_eq!(fx.engine.pressure.clear_count(), clears_before + 1);
    server_task.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn single_thread_sync_init_returns_busy_while_init_async_progresses_with_shutdown() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    fx.setup_yaml("mixed-port: 0\n", CoreOptions::default())
        .await;

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
    *lock(&fx.engine.test_hooks.after_pressure_clear) = Some((entered_tx, resume_rx));

    let sd_task = tokio::spawn({
        let e = fx.engine.clone();
        async move { e.shutdown().await }
    });
    tokio::time::timeout(GATE_TIMEOUT, entered_rx)
        .await
        .expect("shutdown paused on single-thread runtime")
        .unwrap();

    // Sync init on a current_thread runtime fails immediately before any side effects and directs
    // callers to init_async; sync init from an off-runtime thread still sees EngineBusy immediately.
    let home_dir = fx.dir.path().to_str().unwrap().to_string();
    let ct_err = fx
        .engine
        .init(&home_dir, 0)
        .expect_err("sync init on current_thread runtime must fail immediately");
    assert!(
        ct_err.to_string().contains("init_async"),
        "expected current_thread init error to advise init_async, got: {ct_err}"
    );
    let busy_res = {
        let e = fx.engine.clone();
        let h = home_dir.clone();
        std::thread::spawn(move || e.init(&h, 0)).join().unwrap()
    };
    assert!(matches!(
        busy_res,
        Err(crate::Failure::EngineBusy("shutting_down"))
    ));

    // Async init on the SAME single-thread executor waits cooperatively and succeeds once
    // shutdown finishes.
    let init_wait = fx.engine.pressure.hooks.init_waiting.notified();
    tokio::pin!(init_wait);
    init_wait.as_mut().enable();
    let init_task = tokio::spawn({
        let e = fx.engine.clone();
        let h = home_dir.clone();
        async move { e.init_async(&h, 0).await }
    });
    tokio::time::timeout(GATE_TIMEOUT, init_wait)
        .await
        .expect("init_async waited cooperatively on single-thread runtime");
    let _ = resume_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, sd_task)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(GATE_TIMEOUT, init_task)
        .await
        .unwrap()
        .unwrap()
        .expect("init_async succeeded on single-thread runtime");
    fx.engine.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn first_poll_waits_min_interval_and_set_pressure_wakes_and_drains_all_pools() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    let tun_pool = concord_tun::testing::registered_chunk_pool();
    let source = CountingSource::new(false, sample(40 * MIB, None));
    fx.engine.set_watchdog_source(source.clone());
    fx.setup_yaml(
        &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
        CoreOptions::default(),
    )
    .await;
    fx.engine.start_listeners().await;
    tokio::task::yield_now().await;

    tokio::time::advance(Duration::from_millis(99)).await;
    tokio::task::yield_now().await;
    assert_eq!(source.samples.load(Ordering::Relaxed), 0);
    tokio::time::advance(Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(source.samples.load(Ordering::Relaxed), 1);

    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    let before_wake = source.samples.load(Ordering::Relaxed);

    // core.releaseMemory keeps outbound + allocator release without draining shared/TUN pools.
    seed_all_pools(&tun_pool);
    fx.engine.release_memory();
    assert!(concord_common::PacketBuf::shared_cached() > 0);
    assert!(concord_common::stream_buffer::StreamBuffer::shared_cached() > 0);
    assert!(tun_pool.cached() > 0);

    fx.engine.set_pressure(2);
    assert_all_pools_drained(&tun_pool);
    tokio::time::advance(Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    assert!(source.samples.load(Ordering::Relaxed) > before_wake);

    fx.engine.shutdown().await;
}

async fn run_reload_window(
    skip_reload_handover: bool,
) -> (EngineFixture, BlockHandle, SampleOutcome, bool, usize) {
    let fx = EngineFixture::new_async().await;
    let mut receipt_rx = fx.engine.watchdog.subscribe_receipts();
    let (blocking1, gate1) = BlockingSource::new(sample(99 * MIB, None));
    fx.engine.set_watchdog_source(blocking1);
    fx.setup_yaml(
        &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
        CoreOptions::default(),
    )
    .await;
    fx.engine.start_listeners().await;
    gate1.wait_entered().await;
    let gen1 = fx.engine.watchdog.current_generation();
    assert!(
        receipt_rx.try_recv().is_err(),
        "blocked gen 1 sample must not produce a receipt before release"
    );

    let (blocking2, gate2) = BlockingSource::new(sample(99 * MIB, None));
    fx.engine.watchdog.replace_source_without_stop(blocking2);
    fx.write_yaml(&format!(
        "mixed-port: 0\nmemory-limit: {}\nmemory-report-only: true\n",
        100 * MIB
    ));
    let (hook_entered_tx, hook_entered_rx) = tokio::sync::oneshot::channel();
    let (hook_resume_tx, hook_resume_rx) = tokio::sync::oneshot::channel();
    fx.engine
        .test_hooks
        .skip_reload_handover
        .store(skip_reload_handover, Ordering::Relaxed);
    *lock(&fx.engine.test_hooks.after_install) = Some((hook_entered_tx, hook_resume_rx));

    let reload_engine = fx.engine.clone();
    let reload = tokio::spawn(async move { reload_engine.setup(empty_setup()).await });
    tokio::time::timeout(GATE_TIMEOUT, hook_entered_rx)
        .await
        .expect("setup_as reached post-install sync point")
        .unwrap();

    let new_resets = fx.install_spy_outbounds();
    let (new_record, _new_reg) = fx.register_conn();
    gate1.assert_explicitly_released();
    assert!(
        receipt_rx.try_recv().is_err(),
        "gen 1 sample must still be blocked when entering post-install window"
    );
    gate1.release();
    let receipt = tokio::time::timeout(GATE_TIMEOUT, receipt_rx.recv())
        .await
        .expect("gen 1 sample produced explicit verdict receipt")
        .expect("receipt channel stayed open");
    gate1.assert_explicitly_released();
    assert_eq!(receipt.generation, gen1);
    assert_eq!(receipt.sample_seq, 1);
    let closed = new_record.is_closed();
    let resets = new_resets.load(Ordering::SeqCst);

    let _ = hook_resume_tx.send(());
    tokio::time::timeout(GATE_TIMEOUT, reload)
        .await
        .expect("reload finished after releasing post-install sync point")
        .unwrap()
        .unwrap();
    fx.engine
        .test_hooks
        .skip_reload_handover
        .store(false, Ordering::Relaxed);
    (fx, gate2, receipt.outcome, closed, resets)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setup_as_reload_revokes_old_watchdog_before_install_and_drop_stops_task() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let (fx, gate2, outcome, closed, resets) = run_reload_window(false).await;
    assert_eq!(outcome, SampleOutcome::Revoked);
    assert!(!closed && resets == 0);

    gate2.wait_entered().await;
    let gen3_source = CountingSource::new(false, sample(40 * MIB, None));
    fx.engine
        .watchdog
        .replace_source_without_stop(gen3_source.clone());
    let gen_exit = fx.engine.watchdog.exited_notify();
    let gen2_exited = gen_exit.notified();
    tokio::pin!(gen2_exited);
    gen2_exited.as_mut().enable();
    fx.engine.setup(empty_setup()).await.unwrap();
    gate2.assert_explicitly_released();
    gate2.release();
    tokio::time::timeout(GATE_TIMEOUT, gen2_exited)
        .await
        .expect("same-config reload revoked gen 2");
    gate2.assert_explicitly_released();
    tokio::time::timeout(GATE_TIMEOUT, async {
        while gen3_source.samples.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("same-config reload started gen 3");
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    fx.engine.shutdown().await;

    let fx_drop = EngineFixture::new();
    let warn_source = CountingSource::new(false, sample(91 * MIB, None));
    fx_drop.engine.set_watchdog_source(warn_source.clone());
    fx_drop
        .setup_yaml(
            &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
            CoreOptions::default(),
        )
        .await;
    fx_drop.engine.start_listeners().await;
    tokio::time::timeout(GATE_TIMEOUT, async {
        while concord_common::pressure::memory_pressure() != MemoryPressure::Warning {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("temp engine published Warning");

    drop(fx_drop);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    let at_drop = warn_source.samples.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(warn_source.samples.load(Ordering::Relaxed), at_drop);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setup_as_reload_negative_control_fails_within_timeout_without_pre_install_stop() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let (fx, gate2, outcome, closed, resets) = run_reload_window(true).await;
    assert_eq!(outcome, SampleOutcome::Applied { triggered: true });
    let positive_invariant = !closed && resets == 0;
    assert!(
        !positive_invariant && closed && resets > 0,
        "without pre-install stop, stale gen 1 must break (!closed && resets == 0); got closed={closed}, resets={resets}"
    );
    gate2.release();
    gate2.assert_explicitly_released();
    fx.engine.shutdown().await;
    gate2.assert_explicitly_released();
}

#[cfg(feature = "mitm")]
#[tokio::test]
async fn mitm_rebuild_inherits_arbiter_pressure_without_resurrecting_or_downgrading() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let dir2 = tempfile::tempdir().unwrap();
    let dir3 = tempfile::tempdir().unwrap();
    let fx = EngineFixture::new_async().await;
    fx.engine.set_pressure_hold(Duration::from_millis(80));

    fx.engine.set_pressure(3);
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 3);

    fx.engine.set_pressure(1);
    fx.engine
        .init_async(dir2.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 3);

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 0);
    fx.engine
        .init_async(dir3.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    #[cfg(feature = "mitm")]
    assert_eq!(fx.engine.mitm().pressure(), 0);

    fx.engine.shutdown().await;
}

#[tokio::test]
async fn production_host_actions_close_reset_clear_dns_drain_pools_and_schedule_allocator() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let dns_queries = Arc::new(AtomicUsize::new(0));
    let dns_closes = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dns_port = listener.local_addr().unwrap().port();
    let q_clone = dns_queries.clone();
    let c_clone = dns_closes.clone();
    let dns_srv = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let q = q_clone.clone();
            let c = c_clone.clone();
            tokio::spawn(async move {
                let mut len = [0u8; 2];
                while stream.read_exact(&mut len).await.is_ok() {
                    let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
                    if stream.read_exact(&mut query).await.is_err() {
                        break;
                    }
                    q.fetch_add(1, Ordering::SeqCst);
                    let end = 12 + query[12..].iter().position(|b| *b == 0).unwrap() + 5;
                    let mut answer = query[..end].to_vec();
                    answer[2..4].copy_from_slice(&[0x81, 0x80]);
                    answer[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
                    answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4]);
                    answer.extend_from_slice(&[10, 0, 0, 42]);
                    let framed = [&(answer.len() as u16).to_be_bytes()[..], &answer].concat();
                    if stream.write_all(&framed).await.is_err() {
                        break;
                    }
                }
                c.fetch_add(1, Ordering::SeqCst);
            });
        }
    });

    let fx = EngineFixture::new_async().await;
    fx.setup_yaml(
        &format!(
            "mixed-port: 0\ndns:\n  enable: true\n  nameserver:\n    - tcp://127.0.0.1:{dns_port}\n"
        ),
        CoreOptions::default(),
    )
    .await;

    let runtime = fx.engine.shared.tunnel.runtime().unwrap();
    let ips1 = runtime
        .dns
        .lookup(
            "cached.example",
            IpVersion::Ipv4,
            concord_common::Initiator::Rule,
        )
        .await
        .unwrap();
    assert_eq!(
        ips1.first(IpVersion::Ipv4).unwrap().to_string(),
        "10.0.0.42"
    );
    assert_eq!(dns_queries.load(Ordering::SeqCst), 1);
    let _ = runtime
        .dns
        .lookup(
            "cached.example",
            IpVersion::Ipv4,
            concord_common::Initiator::Rule,
        )
        .await
        .unwrap();
    assert_eq!(dns_queries.load(Ordering::SeqCst), 1);

    let resets = fx.install_spy_outbounds();
    let tun_pool = concord_tun::testing::registered_chunk_pool();
    let caller_tid = std::thread::current().id();
    let alloc_runs = Arc::new(AtomicUsize::new(0));
    let alloc_tids = Arc::new(Mutex::new(Vec::<ThreadId>::new()));
    let tracker = tokio_util::task::TaskTracker::new();
    let host = EngineWatchdogHost {
        table: fx.engine.table.clone(),
        tunnel: fx.engine.shared.tunnel.clone(),
        pressure: fx.engine.pressure.clone(),
        tasks: Tasks::current(tracker.clone(), CancellationToken::new()),
        on_allocator_release: Some(Arc::new({
            let alloc_runs = alloc_runs.clone();
            let alloc_tids = alloc_tids.clone();
            move |tid| {
                alloc_runs.fetch_add(1, Ordering::SeqCst);
                lock(&alloc_tids).push(tid);
            }
        })),
    };

    let cfg = WatchdogConfig {
        enabled: true,
        memory_limit: 100 * MIB,
        ..Default::default()
    };
    let mut core = WatchdogCore::new(cfg, false);
    let t0 = Instant::now();

    seed_all_pools(&tun_pool);
    let warn = core.tick(t0, sample(91 * MIB, None), 0);
    apply_outcome(&host, &core, sample(91 * MIB, None), 0, warn);
    assert_all_pools_drained(&tun_pool);
    assert_eq!(alloc_runs.load(Ordering::SeqCst), 0);

    let eased = core.tick(t0 + Duration::from_millis(100), sample(82 * MIB, None), 200);
    apply_outcome(&host, &core, sample(82 * MIB, None), 200, eased);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
    seed_all_pools(&tun_pool);
    let idle = core.tick(t0 + Duration::from_millis(200), sample(82 * MIB, None), 50);
    assert!(idle.idle_release);
    apply_outcome(&host, &core, sample(82 * MIB, None), 50, idle);
    assert_all_pools_drained(&tun_pool);

    let (record, _reg) = fx.register_conn();
    seed_all_pools(&tun_pool);
    let trig = core.tick(t0 + Duration::from_millis(300), sample(96 * MIB, None), 1);
    assert!(trig.trigger.is_some());
    apply_outcome(&host, &core, sample(96 * MIB, None), 1, trig);
    assert!(record.is_closed());
    assert!(resets.load(Ordering::SeqCst) > 0);
    assert_all_pools_drained(&tun_pool);

    tokio::time::timeout(Duration::from_secs(2), async {
        while dns_closes.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("DNS TCP upstream connection must be reset");
    let _ = runtime
        .dns
        .lookup(
            "cached.example",
            IpVersion::Ipv4,
            concord_common::Initiator::Rule,
        )
        .await
        .unwrap();
    assert_eq!(dns_queries.load(Ordering::SeqCst), 2);

    tracker.close();
    tracker.wait().await;
    assert_eq!(alloc_runs.load(Ordering::SeqCst), 2);
    {
        let tids = lock(&alloc_tids);
        assert_eq!(tids.len(), 2);
        assert!(
            tids.iter().all(|&tid| tid != caller_tid),
            "allocator release must execute on the Tokio blocking pool"
        );
    }

    dns_srv.abort();
    fx.engine.shutdown().await;
}

#[test]
fn apply_outcome_releases_shared_pools_once_when_warning_and_idle_release_coincide() {
    let spy = SpyHost::new(10);
    let core = WatchdogCore::new(
        WatchdogConfig {
            enabled: true,
            memory_limit: 100 * MIB,
            ..Default::default()
        },
        false,
    );
    let outcome = TickOutcome {
        prev_pressure: MemoryPressure::None,
        pressure: MemoryPressure::Warning,
        trigger: None,
        idle_release: true,
        next_interval: MIN_INTERVAL,
    };
    apply_outcome(&*spy, &core, sample(92 * MIB, None), 10, outcome);
    assert_eq!(spy.released_pools.load(Ordering::Relaxed), 1);
    assert_eq!(spy.purged_alloc.load(Ordering::Relaxed), 1);
}
