use std::os::fd::OwnedFd;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use concord_tun::route::Op;
use concord_tun::route::fake::{Gate, Recorder};
use concord_tun::testing::start_fake;
use concord_tun::{Prefix, Starting, TunOptions};
use futures_util::FutureExt;

use super::tests::bare_engine;
use super::tun::TunSlot;
use crate::tun::{InheritedTun, TunStartError};

fn gated(op: Op, at: usize) -> (Starting, Arc<Gate>) {
    let gate = Gate::new(op, at);
    let recorder = Recorder {
        gate: Some(Arc::clone(&gate)),
        ..Recorder::default()
    };
    let options = TunOptions {
        auto_route: true,
        inet4_address: vec![Prefix::parse("198.18.0.1/30").unwrap()],
        ..TunOptions::default()
    };
    (start_fake(&options, recorder).unwrap(), gate)
}

/// With the clock paused, this elapses only once every task waits on something other than
/// time.
async fn stuck<F: Future + Unpin>(future: &mut F) -> bool {
    tokio::time::timeout(Duration::from_secs(60), future)
        .await
        .is_err()
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_admit_is_waited_by_the_next_close() {
    let mut slot = TunSlot::default();
    let (starting, gate) = gated(Op::Add, 1);
    let finished = starting.finished();
    tokio::select! {
        biased;
        () = gate.reached.notified() => {}
        _ = slot.admit(starting) => panic!("the start finished past the gate"),
    }
    let mut close = pin!(slot.close());
    assert!(stuck(&mut close).await);
    gate.release.notify_one();
    close.await;
    assert!(finished.wait().now_or_never().is_some());
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_close_is_waited_by_the_next_close() {
    let mut slot = TunSlot::default();
    let (starting, gate) = gated(Op::Delete, 1);
    let finished = starting.finished();
    slot.admit(starting).await.unwrap();
    tokio::select! {
        biased;
        () = gate.reached.notified() => {}
        () = slot.close() => panic!("the close finished past the gate"),
    }
    let mut next = pin!(slot.close());
    assert!(stuck(&mut next).await);
    gate.release.notify_one();
    next.await;
    assert!(finished.wait().now_or_never().is_some());
}

/// `/dev/null` is no TUN device, so an admitted start fails on the device; a refused one
/// never gets there.
async fn admitted(engine: &Arc<super::Engine>) -> bool {
    let fd: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
    let tun = InheritedTun {
        mtu: None,
        address: vec!["172.19.0.1/30".into()],
        dns: Vec::new(),
        congestion_controller: None,
    };
    let result = engine.start_inherited_tun(fd, tun).await;
    engine.stop_vpn_tun().await;
    !matches!(result, Err(TunStartError::Unavailable(_)))
}

#[tokio::test(start_paused = true)]
async fn an_inherited_start_waits_for_state_before_it_touches_the_slot() {
    let engine = bare_engine();
    let state = engine.state.lock().await;
    let fd: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
    let tun = InheritedTun {
        mtu: None,
        address: vec!["172.19.0.1/30".into()],
        dns: Vec::new(),
        congestion_controller: None,
    };
    let mut start = pin!(engine.start_inherited_tun(fd, tun));
    assert!(stuck(&mut start).await);
    assert!(engine.tun.try_lock().is_ok());
    drop(state);
    assert!(start.await.is_err());
}

#[tokio::test(start_paused = true)]
async fn a_vpn_stop_waits_for_state_before_it_touches_the_slot() {
    let engine = bare_engine();
    let state = engine.state.lock().await;
    let mut stop = pin!(engine.stop_vpn_tun());
    assert!(stuck(&mut stop).await);
    assert!(engine.tun.try_lock().is_ok());
    drop(state);
    stop.await;
}

#[tokio::test]
async fn an_inherited_start_before_init_is_admitted() {
    assert!(admitted(&bare_engine()).await);
}

#[tokio::test]
async fn shutdown_closes_admission_and_init_opens_it() {
    let engine = bare_engine();
    engine.shutdown().await;
    assert!(!admitted(&engine).await);
    let home = tempfile::tempdir().unwrap();
    engine
        .init_async(home.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    assert!(admitted(&engine).await);
}
