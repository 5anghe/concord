//! Background tasks of the crates below the engine (nodes, the resolver, groups, the tunnel), owned
//! by the engine: every one is registered with the engine's tracker, so shutdown can stop them and
//! wait until they are gone.

use std::future::Future;

use tokio::runtime::{EnterGuard, Handle};
use tokio::task::JoinHandle;
use tokio_util::sync::{CancellationToken, WaitForCancellationFuture};
use tokio_util::task::TaskTracker;
use tokio_util::task::task_tracker::TaskTrackerToken;

/// Guarantees the parent tracker token drops strictly BEFORE outer and inner child scope
/// tokens on completion, cancellation, panic, or pre-poll drop (Rust drops struct fields in
/// declaration order and `Vec` elements front-to-back).
struct ScopedTokens {
    _parent: TaskTrackerToken,
    _scopes: Vec<TaskTrackerToken>,
}

#[derive(Clone)]
pub struct Tasks {
    tracker: TaskTracker,
    scopes: Vec<TaskTracker>,
    stop: CancellationToken,
    handle: Handle,
}

impl std::fmt::Debug for Tasks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tasks")
            .field("running", &self.tracker.len())
            .finish_non_exhaustive()
    }
}

impl Tasks {
    /// Tasks spawned through this run on `handle`, also when spawned from a `Drop` outside it.
    pub fn new(tracker: TaskTracker, stop: CancellationToken, handle: Handle) -> Self {
        Tasks {
            tracker,
            scopes: Vec::new(),
            stop,
            handle,
        }
    }

    /// On the runtime this is called from. Panics outside one, like `Handle::current`.
    pub fn current(tracker: TaskTracker, stop: CancellationToken) -> Self {
        Self::new(tracker, stop, Handle::current())
    }

    /// The same tracker and runtime, watching `stop` instead.
    pub fn with_stop(&self, stop: CancellationToken) -> Self {
        Tasks {
            tracker: self.tracker.clone(),
            scopes: self.scopes.clone(),
            stop,
            handle: self.handle.clone(),
        }
    }

    /// Creates a child `Tasks` watching `stop` whose tasks are tracked by the parent
    /// `TaskTracker`, any existing outer child scopes, and the returned per-scope `TaskTracker`.
    pub fn child_scope(&self, stop: CancellationToken) -> (Self, TaskTracker) {
        let scope = TaskTracker::new();
        let mut scopes = self.scopes.clone();
        scopes.push(scope.clone());
        let child = Tasks {
            tracker: self.tracker.clone(),
            scopes,
            stop,
            handle: self.handle.clone(),
        };
        (child, scope)
    }

    fn tokens(&self) -> ScopedTokens {
        ScopedTokens {
            _parent: self.tracker.token(),
            _scopes: self.scopes.iter().map(TaskTracker::token).collect(),
        }
    }

    /// Enters the runtime the tasks run on, for building what needs one (a socket taken from
    /// std) where the caller may be off it.
    pub fn enter(&self) -> EnterGuard<'_> {
        self.handle.enter()
    }

    /// Runs `work` on the blocking pool, tracked like the rest. The stop cannot cancel it, so a
    /// long one holds shutdown up to its grace.
    pub fn spawn_blocking<F, R>(&self, work: F) -> JoinHandle<R>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let tokens = self.tokens();
        self.handle.spawn_blocking(move || {
            let _tokens = tokens;
            work()
        })
    }

    /// Runs `task` until it ends or the owner stops.
    pub fn spawn<F>(&self, task: F) -> JoinHandle<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let tokens = self.tokens();
        let fut = self.until_stopped(task);
        self.handle.spawn(async move {
            let _tokens = tokens;
            fut.await;
        })
    }

    /// Like `spawn`, for a caller that awaits the output: `None` when the owner stopped first.
    pub fn spawn_returning<F>(&self, task: F) -> JoinHandle<Option<F::Output>>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let stop = self.stop.clone();
        let tokens = self.tokens();
        self.handle.spawn(async move {
            let _tokens = tokens;
            stop.run_until_cancelled_owned(task).await
        })
    }

    /// A teardown nothing waits for, started on the owner's runtime even from a `Drop` off it.
    /// Ends when the owner stops, like `spawn`.
    pub fn spawn_detached<F>(&self, task: F) -> bool
    where
        F: Future<Output = ()> + Send + 'static,
    {
        drop(self.spawn(task));
        true
    }

    /// Runs `task` to its end even after the owner stops, on the owner's runtime. Only for a
    /// task something else bounds: a QUIC connection draining after its close, a device that
    /// aborts and joins its own tasks, a flow the connection table closes.
    pub fn spawn_to_end<F>(&self, task: F) -> bool
    where
        F: Future<Output = ()> + Send + 'static,
    {
        drop(self.spawn_to_end_join(task));
        true
    }

    /// Like `spawn_to_end`, with a handle for a caller that needs the result.
    pub fn spawn_to_end_join<F>(&self, task: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let tokens = self.tokens();
        self.handle.spawn(async move {
            let _tokens = tokens;
            task.await
        })
    }

    /// Spawns a task on this runtime handle without registering it on `self.tracker`, for
    /// lifecycle switches already serialized by an external guard (such as `InitGuard`).
    pub fn spawn_independent<F>(&self, task: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.handle.spawn(task)
    }

    /// Runs blocking work on this runtime's blocking pool without registering it on `self.tracker`,
    /// for lifecycle switches already serialized by an external guard (such as `InitGuard`).
    pub fn spawn_blocking_independent<F, R>(&self, work: F) -> JoinHandle<R>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        self.handle.spawn_blocking(work)
    }

    /// Returns whether the calling thread is currently running on a `current_thread` Tokio runtime.
    pub fn is_current_thread() -> bool {
        Handle::try_current().is_ok_and(|handle| {
            handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread
        })
    }

    /// Runs `future` to completion synchronously on this handle's runtime: directly via
    /// `Handle::block_on` off a worker, or via `block_in_place` on a multi-thread worker.
    /// Panics on a `current_thread` runtime; callers must check [`Self::is_current_thread`] and
    /// direct callers to async entry points instead.
    pub fn block_on<F>(&self, future: F) -> F::Output
    where
        F: Future + Send,
        F::Output: Send,
    {
        match Handle::try_current() {
            Err(_) => self.handle.block_on(future),
            Ok(current)
                if current.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread =>
            {
                tokio::task::block_in_place(|| self.handle.block_on(future))
            }
            Ok(_) => panic!(
                "Tasks::block_on cannot run on a current_thread runtime; use an async entry point"
            ),
        }
    }

    pub fn stopped(&self) -> WaitForCancellationFuture<'_> {
        self.stop.cancelled()
    }

    pub fn child_token(&self) -> CancellationToken {
        self.stop.child_token()
    }

    fn until_stopped<F>(&self, task: F) -> impl Future<Output = ()> + Send + 'static
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let stop = self.stop.clone();
        async move {
            let _ = stop.run_until_cancelled_owned(task).await;
        }
    }
}

/// Polls `cancel.cancelled()` strictly before `fut` on every poll (including resumes from
/// `Pending`), unlike `CancellationToken::run_until_cancelled` which polls `fut` first.
pub async fn until_cancelled<F: Future>(cancel: &CancellationToken, fut: F) -> Option<F::Output> {
    let cancelled = cancel.cancelled();
    tokio::pin!(cancelled);
    tokio::pin!(fut);
    std::future::poll_fn(|cx| {
        if cancelled.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(None);
        }
        fut.as_mut().poll(cx).map(Some)
    })
    .await
}

/// Whether this thread is in a runtime, for code that may not wait and must not start one.
pub fn in_runtime() -> bool {
    Handle::try_current().is_ok()
}

/// The worker threads of the runtime this thread is in, if it is in one.
pub fn runtime_workers() -> Option<usize> {
    Handle::try_current()
        .ok()
        .map(|runtime| runtime.metrics().num_workers())
}

/// hyper's HTTP/2 connections start a task per request body through their executor.
#[cfg(feature = "hyper")]
impl<F> hyper::rt::Executor<F> for Tasks
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, future: F) {
        self.spawn(async move {
            future.await;
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    fn tasks() -> (Tasks, TaskTracker, CancellationToken) {
        let tracker = TaskTracker::new();
        let stop = CancellationToken::new();
        let tasks = Tasks::new(tracker.clone(), stop.clone(), Handle::current());
        (tasks, tracker, stop)
    }

    #[tokio::test]
    async fn stopping_ends_spawned_and_detached_tasks_but_not_one_run_to_its_end() {
        let (tasks, tracker, stop) = tasks();
        let (finish, finished) = tokio::sync::oneshot::channel::<()>();
        let ended = Arc::new(AtomicBool::new(false));
        tasks.spawn(std::future::pending());
        tasks.spawn_detached(std::future::pending());
        tasks.spawn_to_end({
            let ended = ended.clone();
            async move {
                let _ = finished.await;
                ended.store(true, Ordering::SeqCst);
            }
        });
        assert_eq!(tracker.len(), 3);
        stop.cancel();
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert_eq!(tracker.len(), 1);
        finish.send(()).unwrap();
        tracker.close();
        tracker.wait().await;
        assert!(ended.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spawn_to_end_runs_from_drop_outside_runtime_on_owner_handle() {
        let (tasks, tracker, _stop) = tasks();
        let ran = Arc::new(AtomicBool::new(false));
        let ran_bg = ran.clone();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                assert!(tasks.spawn_to_end(async move {
                    ran_bg.store(true, Ordering::SeqCst);
                }));
            });
        });
        tracker.close();
        tracker.wait().await;
        assert!(ran.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn until_cancelled_polls_cancel_before_ready_future() {
        use std::sync::atomic::AtomicUsize;
        let cancel = CancellationToken::new();
        cancel.cancel();
        let polls = Arc::new(AtomicUsize::new(0));
        let p = polls.clone();
        let out = until_cancelled(
            &cancel,
            std::future::poll_fn(move |_| {
                p.fetch_add(1, Ordering::SeqCst);
                std::task::Poll::Ready(42usize)
            }),
        )
        .await;
        assert_eq!(out, None);
        assert_eq!(polls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn nested_child_scope_preserves_outer_scope_registration() {
        let (root, parent_tracker, _stop) = tasks();
        let (outer, outer_scope) = root.child_scope(root.child_token());
        let (inner, inner_scope) = outer.child_scope(outer.child_token());
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        inner.spawn(async move {
            let _ = rx.await;
        });
        assert_eq!(parent_tracker.len(), 1);
        assert_eq!(outer_scope.len(), 1);
        assert_eq!(inner_scope.len(), 1);
        tx.send(()).unwrap();
        inner_scope.close();
        inner_scope.wait().await;
        assert!(outer_scope.is_empty());
        assert!(parent_tracker.is_empty());
    }
}
