use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use concord_common::sync::lock;
use concord_common::{DialEnv, Tasks};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tokio_util::task::task_tracker::TaskTrackerToken;

use crate::launch::ManagedNode;
use crate::slot::{ExitReason, LifecycleReceipt, TailnetSlot};
use crate::via::Via;

struct ClosePayload {
    node: Option<ManagedNode>,
    done: watch::Sender<bool>,
    _scope_token: TaskTrackerToken,
}

fn run_close(payload: ClosePayload) {
    let ClosePayload {
        node,
        done,
        _scope_token,
    } = payload;
    drop(node);
    let _ = done.send(true);
}

fn spawn_with_builder<F>(name: &str, f: F, #[cfg(test)] fail_spawn: bool) -> io::Result<()>
where
    F: FnOnce() + Send + 'static,
{
    #[cfg(test)]
    if fail_spawn {
        drop(f);
        return Err(io::Error::other("injected tsnet-stop thread spawn failure"));
    }
    std::thread::Builder::new()
        .name(name.into())
        .spawn(f)
        .map(|_| ())
}

fn spawn_tsnet_stop(payload: ClosePayload, #[cfg(test)] fail_spawn: bool) {
    // `ManuallyDrop` ensures that if thread spawn fails and drops the closure on the caller
    // thread, `ManagedNode` is leaked rather than running blocking `cts_stop` synchronously here.
    let payload = std::mem::ManuallyDrop::new(payload);
    if let Err(err) = spawn_with_builder(
        "tsnet-stop",
        move || run_close(std::mem::ManuallyDrop::into_inner(payload)),
        #[cfg(test)]
        fail_spawn,
    ) {
        tracing::error!(
            "[Tailscale] failed to spawn tsnet-stop thread ({err}); leaking node to avoid blocking caller"
        );
    }
}

/// Owns the attempt's sole completion receipt and (once started) its `ManagedNode` handle so
/// `drop(node)` (`cts_stop`) never runs inside a lock or synchronously on a caller/Tokio-worker
/// thread — even if the target blocking pool is shut down and cancels the queued closure.
pub(crate) struct CloseTicket {
    payload: Option<ClosePayload>,
    #[cfg(test)]
    fail_os_thread_spawn: bool,
}

impl CloseTicket {
    fn empty(tracker: &TaskTracker) -> (Self, LifecycleReceipt) {
        let (done_tx, done_rx) = watch::channel(false);
        (
            Self {
                payload: Some(ClosePayload {
                    node: None,
                    done: done_tx,
                    _scope_token: tracker.token(),
                }),
                #[cfg(test)]
                fail_os_thread_spawn: false,
            },
            LifecycleReceipt::new(done_rx, tracker.clone()),
        )
    }

    fn install_node(&mut self, node: ManagedNode) -> Result<(), ManagedNode> {
        let Some(payload) = self.payload.as_mut() else {
            return Err(node);
        };
        if payload.node.is_some() {
            return Err(node);
        }
        payload.node = Some(node);
        Ok(())
    }

    fn run(mut self) {
        if let Some(payload) = self.payload.take() {
            run_close(payload);
        }
    }

    /// Dispatches `cts_stop` onto a tracked blocking worker (falling back to `"tsnet-stop"` OS
    /// thread via `Drop` if the blocking pool is shut down). An empty ticket (no Go handle was
    /// started) completes its receipt immediately inline. Must be called off-lock.
    pub(crate) fn dispatch_on(mut self, tasks: &Tasks) {
        if self.payload.as_ref().is_some_and(|p| p.node.is_none()) {
            if let Some(payload) = self.payload.take() {
                run_close(payload);
            }
            return;
        }
        tasks.spawn_blocking(move || self.run());
    }
}

impl Drop for CloseTicket {
    fn drop(&mut self) {
        if let Some(payload) = self.payload.take() {
            if payload.node.is_none() {
                run_close(payload);
            } else {
                spawn_tsnet_stop(
                    payload,
                    #[cfg(test)]
                    self.fail_os_thread_spawn,
                );
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GateStage {
    Unstarted,
    Launching,
    Open,
    Revoked,
}

struct NodeSlotInner {
    stage: GateStage,
    ticket: Option<CloseTicket>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GateReject {
    Revoked,
    StaleRev,
}

#[cfg(test)]
pub(crate) type GatePause = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

/// Gate owning an attempt's one-shot launch permit, FFI handle submission lock, and sole
/// `CloseTicket`. Lock order: never acquired while holding `Mesh.current`, `SlotInner.state`,
/// `DirReceipts.map`, or `Bridge.desired_lock`.
pub(crate) struct NodeSlot {
    generation: AtomicU64,
    rev: AtomicU64,
    inner: Mutex<NodeSlotInner>,
    #[cfg(test)]
    before_gate_ffi: Mutex<Option<GatePause>>,
    #[cfg(test)]
    on_drain_contended: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl NodeSlot {
    pub(crate) fn empty(tracker: &TaskTracker) -> (Arc<Self>, LifecycleReceipt) {
        let (ticket, receipt) = CloseTicket::empty(tracker);
        let slot = Arc::new(Self {
            generation: AtomicU64::new(0),
            rev: AtomicU64::new(0),
            inner: Mutex::new(NodeSlotInner {
                stage: GateStage::Unstarted,
                ticket: Some(ticket),
            }),
            #[cfg(test)]
            before_gate_ffi: Mutex::new(None),
            #[cfg(test)]
            on_drain_contended: Mutex::new(None),
        });
        (slot, receipt)
    }

    #[cfg(test)]
    pub(crate) fn set_before_gate_ffi(&self, pause: Option<GatePause>) {
        *lock(&self.before_gate_ffi) = pause;
    }

    #[cfg(test)]
    pub(crate) fn set_on_drain_contended(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        *lock(&self.on_drain_contended) = hook;
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(node: ManagedNode) -> Arc<Self> {
        Self::new_for_test_with_receipt(node).0
    }

    #[cfg(test)]
    pub(crate) fn new_for_test_with_receipt(node: ManagedNode) -> (Arc<Self>, LifecycleReceipt) {
        let tracker = TaskTracker::new();
        let (slot, receipt) = Self::empty(&tracker);
        tracker.close();
        assert!(slot.launch(|| Ok(node)).is_ok());
        (slot, receipt)
    }

    pub(crate) fn set_generation(&self, generation: u64) {
        self.generation.store(generation, Ordering::SeqCst);
    }

    /// Writes the slot's current view revision (`SeqCst`) under `SlotInner.state`; Gate 2/3 read
    /// it inside `NodeSlot.inner` without introducing a lock edge (`§13.7 ②`).
    pub(crate) fn set_rev(&self, rev: u64) {
        self.rev.store(rev, Ordering::SeqCst);
    }

    /// Invalidation barrier (`§13.7 ③.2` stage 2): acquires and releases `NodeSlot.inner` off
    /// slot/current locks so any synchronous FFI call that already passed the `(Open, g, rev)`
    /// check finishes enqueuing before the new view becomes visible.
    pub(crate) fn drain(&self) {
        #[cfg(test)]
        if matches!(
            self.inner.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        ) && let Some(hook) = lock(&self.on_drain_contended).clone()
        {
            hook();
        }
        drop(lock(&self.inner));
    }

    /// One-way revocation (Step 2 of teardown). Idempotent; must be called off slot/current locks.
    pub(crate) fn revoke(&self) {
        lock(&self.inner).stage = GateStage::Revoked;
    }

    /// Consumes the one-shot launch permit (`Unstarted -> Launching`), invokes `start_fn`
    /// off-lock, and installs the resulting handle into the pre-created `CloseTicket`. If
    /// `revoke()` ran before the permit was taken, `start_fn` is never called; if `revoke()` ran
    /// during `start_fn`, the handle is still installed into the original ticket and `Err` is
    /// returned so `AttemptExit` drains it.
    pub(crate) fn launch<F>(&self, start_fn: F) -> io::Result<()>
    where
        F: FnOnce() -> io::Result<ManagedNode>,
    {
        {
            let mut inner = lock(&self.inner);
            if inner.stage != GateStage::Unstarted {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            inner.stage = GateStage::Launching;
        }
        let node = match start_fn() {
            Ok(node) => node,
            Err(err) => {
                let mut inner = lock(&self.inner);
                if inner.stage == GateStage::Launching {
                    inner.stage = GateStage::Revoked;
                }
                return Err(err);
            }
        };
        let mut inner = lock(&self.inner);
        let uninstalled = match inner.ticket.as_mut() {
            Some(ticket) => ticket.install_node(node).err(),
            None => Some(node),
        };
        let ok = if inner.stage == GateStage::Revoked {
            false
        } else {
            inner.stage = GateStage::Open;
            true
        };
        drop(inner);
        if let Some(orphan) = uninstalled {
            let (mut ticket, _) = CloseTicket::empty(&TaskTracker::new());
            let _ = ticket.install_node(orphan);
            drop(ticket);
        }
        if ok {
            Ok(())
        } else {
            Err(io::Error::from(io::ErrorKind::Interrupted))
        }
    }

    #[cfg(test)]
    pub(crate) fn inject_os_thread_spawn_failure(&self) {
        if let Some(ticket) = lock(&self.inner).ticket.as_mut() {
            ticket.fail_os_thread_spawn = true;
        }
    }

    pub(crate) fn with<R>(&self, f: impl FnOnce(&ManagedNode) -> R) -> io::Result<R> {
        let inner = lock(&self.inner);
        if inner.stage != GateStage::Open {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        inner
            .ticket
            .as_ref()
            .and_then(|ticket| ticket.payload.as_ref())
            .and_then(|payload| payload.node.as_ref())
            .map(f)
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    /// Gate 2 (control RPC): checks `(Open, generation)` inside `NodeSlot.inner`.
    pub(crate) fn with_admitted<R>(
        &self,
        generation: u64,
        f: impl FnOnce(&ManagedNode) -> R,
    ) -> io::Result<R> {
        let inner = lock(&self.inner);
        if inner.stage != GateStage::Open || self.generation.load(Ordering::SeqCst) != generation {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        inner
            .ticket
            .as_ref()
            .and_then(|ticket| ticket.payload.as_ref())
            .and_then(|payload| payload.node.as_ref())
            .map(f)
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    fn check_admitted_rev(
        &self,
        inner: &NodeSlotInner,
        generation: u64,
        rev: u64,
    ) -> Result<(), GateReject> {
        if inner.stage != GateStage::Open || self.generation.load(Ordering::SeqCst) != generation {
            return Err(GateReject::Revoked);
        }
        if self.rev.load(Ordering::SeqCst) != rev {
            return Err(GateReject::StaleRev);
        }
        Ok(())
    }

    /// Gate 2 (view-authorized DNS): checks `(Open, generation, rev)` inside `NodeSlot.inner`
    /// and executes `f(node)` under that same lock so view revision invalidation (`set_rev` +
    /// `drain()`) and FFI submission are strictly serialized (`§13.7 ③.2`, 三审 3).
    pub(crate) fn with_admitted_rev<R>(
        &self,
        generation: u64,
        rev: u64,
        f: impl FnOnce(&ManagedNode) -> R,
    ) -> Result<R, GateReject> {
        let inner = lock(&self.inner);
        self.check_admitted_rev(&inner, generation, rev)?;
        #[cfg(test)]
        if let Some((entered, release)) = lock(&self.before_gate_ffi).take() {
            let _ = entered.send(());
            let _ = release.recv_timeout(std::time::Duration::from_secs(5));
        }
        inner
            .ticket
            .as_ref()
            .and_then(|ticket| ticket.payload.as_ref())
            .and_then(|payload| payload.node.as_ref())
            .map(f)
            .ok_or(GateReject::Revoked)
    }

    /// Gate 3: checks `(Open, generation, rev)` inside `NodeSlot.inner` before publishing a
    /// connected TCP stream or bound UDP session to the caller.
    pub(crate) fn admit_publish_rev(&self, generation: u64, rev: u64) -> Result<(), GateReject> {
        let inner = lock(&self.inner);
        self.check_admitted_rev(&inner, generation, rev)
    }

    #[cfg(test)]
    pub(crate) fn admit_publish(&self, generation: u64) -> bool {
        let inner = lock(&self.inner);
        inner.stage == GateStage::Open && self.generation.load(Ordering::SeqCst) == generation
    }

    pub(crate) fn with_mut<R>(&self, f: impl FnOnce(&mut ManagedNode) -> R) -> io::Result<R> {
        let mut inner = lock(&self.inner);
        if inner.stage != GateStage::Open {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        inner
            .ticket
            .as_mut()
            .and_then(|ticket| ticket.payload.as_mut())
            .and_then(|payload| payload.node.as_mut())
            .map(f)
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    /// Pops the sole receipt-carrying `CloseTicket` for off-lock dispatch.
    pub(crate) fn take_close_ticket(&self) -> Option<CloseTicket> {
        let mut inner = lock(&self.inner);
        inner.stage = GateStage::Revoked;
        inner.ticket.take()
    }
}

/// Per-start-attempt identity, cancellation scope, pre-allocated `NodeSlot` (holding the empty
/// `CloseTicket`), `Via` connection table, and unified `LifecycleReceipt`.
#[derive(Clone)]
pub(crate) struct Attempt {
    pub(crate) id: u64,
    pub(crate) generation: u64,
    pub(crate) stop: CancellationToken,
    pub(crate) node: Arc<NodeSlot>,
    pub(crate) conns: Arc<Via>,
    pub(crate) receipt: LifecycleReceipt,
}

impl Attempt {
    pub(crate) fn new(
        id: u64,
        name: Arc<str>,
        via: Option<Arc<str>>,
        env: Arc<ArcSwap<DialEnv>>,
        tasks: &Tasks,
    ) -> (Self, Tasks, TaskTracker) {
        let stop = tasks.child_token();
        let (node_tasks, node_tracker) = tasks.child_scope(stop.clone());
        let (node, receipt) = NodeSlot::empty(&node_tracker);
        let conns = Arc::new(Via::new(name, via, env, node_tasks.clone()));
        node_tracker.close();
        (
            Self {
                id,
                generation: 0,
                stop,
                node,
                conns,
                receipt,
            },
            node_tasks,
            node_tracker,
        )
    }

    /// Step 2 of teardown (off current/slot locks, idempotent): revokes `NodeSlot` then seals
    /// `Via` against new carrier registrations.
    pub(crate) fn revoke(&self) {
        self.node.revoke();
        self.conns.seal();
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn new_for_unit(id: u64, tasks: &Tasks) -> (Self, Tasks, TaskTracker) {
        let env = Arc::new(ArcSwap::from_pointee(crate::testing::test_env()));
        Self::new(id, Arc::from("ts"), None, env, tasks)
    }
}

pub(crate) type AttemptExitSlot = Arc<Mutex<Option<AttemptExit>>>;

struct AttemptExitState {
    slot: TailnetSlot,
    attempt: Attempt,
    tasks: Tasks,
    tracker: TaskTracker,
    drop_reason: ExitReason,
}

/// Sole teardown owner for one start attempt: constructed BEFORE `node_tasks.spawn(run_start(..))`
/// and transferred synchronously into `supervise` inside `Launch::spawn_supervise`. Runs the
/// shared 3-step teardown (declare if still Active -> off-lock revoke -> idempotent publish),
/// dispatches the single `CloseTicket`, and closes the per-attempt `TaskTracker`.
pub(crate) struct AttemptExit(Option<AttemptExitState>);

impl AttemptExit {
    pub(crate) fn for_start(
        slot: TailnetSlot,
        attempt: Attempt,
        tasks: Tasks,
        tracker: TaskTracker,
    ) -> Self {
        Self(Some(AttemptExitState {
            slot,
            attempt,
            tasks,
            tracker,
            drop_reason: ExitReason::StartCancelled,
        }))
    }

    pub(crate) fn into_supervisor(mut self) -> Self {
        if let Some(state) = self.0.as_mut() {
            state.drop_reason = ExitReason::SupervisorDropped;
        }
        self
    }

    fn finalize(&mut self, reason: ExitReason) {
        let Some(state) = self.0.take() else {
            return;
        };
        state.slot.complete_attempt_exit(&state.attempt, reason);
        if let Some(ticket) = state.attempt.node.take_close_ticket() {
            ticket.dispatch_on(&state.tasks);
        }
        state.tracker.close();
    }

    pub(crate) fn finish(mut self, reason: ExitReason) {
        self.finalize(reason);
    }
}

impl Drop for AttemptExit {
    fn drop(&mut self) {
        let reason = self
            .0
            .as_ref()
            .map_or(ExitReason::SupervisorDropped, |state| {
                state.drop_reason.clone()
            });
        self.finalize(reason);
    }
}
