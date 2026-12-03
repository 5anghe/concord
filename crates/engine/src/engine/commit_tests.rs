//! The commit a config change makes: which lifetime of the engine admits it, and what still
//! happens once the caller has gone.

use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::timeout;

use super::tests::{running, setup_request};
use super::*;

const PATIENCE: Duration = Duration::from_secs(10);

type Hook = (oneshot::Sender<()>, oneshot::Receiver<()>);

/// Starts an init to `home` while a commit holds the config guard, and returns once the init
/// waits for that guard. An init that switches home without waiting fails the test here.
pub(crate) async fn init_behind_commit(
    engine: &Arc<Engine>,
    home: &std::path::Path,
    sdk: i32,
) -> tokio::task::JoinHandle<Result<(), Failure>> {
    let queued = engine.test_hooks.init_queued.notified();
    tokio::pin!(queued);
    queued.as_mut().enable();
    let mut init = tokio::spawn({
        let engine = engine.clone();
        let home = home.to_str().unwrap().to_string();
        async move { engine.init_async(&home, sdk).await }
    });
    tokio::select! {
        () = &mut queued => {}
        done = &mut init => panic!("the init switched home while a commit held the config: {done:?}"),
        () = tokio::time::sleep(PATIENCE) => panic!("the init neither queued for the config nor finished"),
    }
    init
}

fn pause_hook() -> (Hook, oneshot::Receiver<()>, oneshot::Sender<()>) {
    let (entered_tx, entered_rx) = oneshot::channel();
    let (resume_tx, resume_rx) = oneshot::channel();
    ((entered_tx, resume_rx), entered_rx, resume_tx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_asked_for_while_shutdown_tears_down_is_refused_at_once_and_after_reinit() {
    let (engine, _, home) = running("rules:\n  - MATCH,DIRECT\n").await;
    engine.stop_listeners().await;
    let (hook, entered, resume) = pause_hook();
    *lock(&engine.test_hooks.after_pressure_clear) = Some(hook);
    let shutdown = tokio::spawn({
        let engine = engine.clone();
        async move { engine.shutdown().await }
    });
    entered.await.unwrap();

    let start = tokio::spawn({
        let engine = engine.clone();
        async move {
            let ticket = engine.life_ticket()?;
            engine.start_listeners_with(ticket).await
        }
    });
    let started = timeout(PATIENCE, start)
        .await
        .expect("a start during teardown waited for the teardown")
        .unwrap();
    assert!(
        matches!(started, Err(Failure::EngineBusy("shutting_down"))),
        "{started:?}"
    );

    resume.send(()).unwrap();
    shutdown.await.unwrap();
    engine
        .init_async(home.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    assert!(!engine.is_running());
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_setup_queued_before_a_restart_is_refused_after_it() {
    let (engine, _, home) = running("rules:\n  - MATCH,DIRECT\n").await;
    engine.stop_listeners().await;
    let (hook, entered, resume) = pause_hook();
    *lock(&engine.test_hooks.after_ticket) = Some(hook);
    let setup = tokio::spawn({
        let engine = engine.clone();
        async move { engine.setup(setup_request()).await }
    });
    entered.await.unwrap();

    engine.shutdown().await;
    engine
        .init_async(home.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    resume.send(()).unwrap();

    let applied = timeout(PATIENCE, setup).await.unwrap().unwrap();
    assert!(
        matches!(applied, Err(Failure::EngineBusy("shutting_down"))),
        "{applied:?}"
    );
    assert!(
        engine.general().await.is_none(),
        "the queued setup applied in the next lifetime"
    );
    engine.shutdown().await;
}

#[tokio::test]
async fn a_ticket_from_another_engine_at_the_same_epoch_is_refused() {
    let (engine, _, _home) = running("rules:\n  - MATCH,DIRECT\n").await;
    let (other, _, _other_home) = running("rules:\n  - MATCH,DIRECT\n").await;
    let foreign = other.life_ticket().unwrap();
    assert_eq!(foreign, other.life_ticket().unwrap());

    let applied = engine
        .setup_with(foreign, Origin::Host, setup_request())
        .await;
    assert!(
        format!("{applied:?}").contains("another engine"),
        "{applied:?}"
    );
    engine.shutdown().await;
    other.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shutdown_dropped_while_an_init_waits_still_ends_that_lifetime() {
    let (engine, port, home) = running("rules:\n  - MATCH,DIRECT\n").await;
    let (hook, entered, resume) = pause_hook();
    *lock(&engine.test_hooks.after_install) = Some(hook);
    let setup = tokio::spawn({
        let engine = engine.clone();
        async move { engine.setup(setup_request()).await }
    });
    entered.await.unwrap();
    let init = init_behind_commit(&engine, home.path(), 0).await;

    let mut shutdown = Box::pin(engine.shutdown());
    let first_poll = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::future::Future::poll(shutdown.as_mut(), cx))
    })
    .await;
    assert!(first_poll.is_pending(), "the shutdown waits for the init");
    drop(shutdown);

    resume.send(()).unwrap();
    timeout(PATIENCE, setup).await.unwrap().unwrap().unwrap();
    timeout(PATIENCE, init).await.unwrap().unwrap().unwrap();
    timeout(PATIENCE, engine.pressure.wait_closed())
        .await
        .expect("the dropped shutdown ended the lifetime once the init settled");
    assert_eq!(engine.test_hooks.teardown_count.load(Ordering::SeqCst), 1);
    drop(std::net::TcpListener::bind(("127.0.0.1", port)).expect("the listener was closed"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shutdown_whose_caller_goes_away_still_tears_down() {
    let (engine, port, _home) = running("rules:\n  - MATCH,DIRECT\n").await;
    let (hook, entered, resume) = pause_hook();
    *lock(&engine.test_hooks.after_pressure_clear) = Some(hook);
    let caller = tokio::spawn({
        let engine = engine.clone();
        async move { engine.shutdown().await }
    });
    entered.await.unwrap();
    caller.abort();
    let _ = caller.await;
    assert_eq!(
        engine.pressure.phase_kind(),
        crate::oom::PhaseKind::TearingDown,
        "the teardown went with its caller"
    );

    resume.send(()).unwrap();
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
    assert_eq!(engine.pressure.phase_kind(), crate::oom::PhaseKind::Closed);
    assert_eq!(engine.test_hooks.teardown_count.load(Ordering::SeqCst), 1);
    assert!(!engine.is_initialized());
    drop(std::net::TcpListener::bind(("127.0.0.1", port)).expect("the listener was closed"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_init_waits_for_the_commit_holding_the_config_and_then_switches_home() {
    let (engine, _, home_a) = running("rules:\n  - MATCH,DIRECT\n").await;
    let home_b = tempfile::tempdir().unwrap();
    let (hook, entered, resume) = pause_hook();
    *lock(&engine.test_hooks.after_install) = Some(hook);
    let setup = tokio::spawn({
        let engine = engine.clone();
        async move { engine.setup(setup_request()).await }
    });
    entered.await.unwrap();

    let busy = engine.init(home_b.path().to_str().unwrap(), 1);
    assert!(
        matches!(busy, Err(Failure::EngineBusy("config_apply"))),
        "a sync init must refuse while a commit holds the config: {busy:?}"
    );
    let init = init_behind_commit(&engine, home_b.path(), 1).await;
    assert_eq!(engine.home().unwrap().root(), home_a.path());

    resume.send(()).unwrap();
    timeout(PATIENCE, setup).await.unwrap().unwrap().unwrap();
    timeout(PATIENCE, init).await.unwrap().unwrap().unwrap();
    assert_eq!(engine.home().unwrap().root(), home_b.path());
    assert_eq!(engine.sdk_version(), 1);
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shutdown_that_joined_a_teardown_leaves_the_lifetime_after_it_open() {
    let (engine, _, home) = running("rules:\n  - MATCH,DIRECT\n").await;
    let (hook, entered, resume) = pause_hook();
    *lock(&engine.test_hooks.after_pressure_clear) = Some(hook);
    let first = tokio::spawn({
        let engine = engine.clone();
        async move { engine.shutdown().await }
    });
    entered.await.unwrap();

    let (hook, joined, resume_joined) = pause_hook();
    *lock(&engine.test_hooks.before_shutdown_wait) = Some(hook);
    let second = tokio::spawn({
        let engine = engine.clone();
        async move { engine.shutdown().await }
    });
    joined.await.unwrap();
    resume.send(()).unwrap();
    timeout(PATIENCE, first).await.unwrap().unwrap();
    engine
        .init_async(home.path().to_str().unwrap(), 0)
        .await
        .unwrap();

    resume_joined.send(()).unwrap();
    timeout(PATIENCE, second).await.unwrap().unwrap();
    assert!(
        engine.is_initialized(),
        "the joined shutdown ended the next lifetime"
    );
    assert_eq!(engine.test_hooks.teardown_count.load(Ordering::SeqCst), 1);
    engine.shutdown().await;
}
