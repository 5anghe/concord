use std::io;
use std::net::IpAddr;
#[cfg(test)]
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
#[cfg(test)]
use concord_common::mesh::{MeshClaims, MeshState, NameClaim};
use concord_common::mesh::{MeshControl, MeshPing, MeshStatus, TAILSCALE};
use concord_common::sync::lock;
use concord_common::{IpVersion, Outbound, OutboundInfo, OutboundKind, Tasks};
#[cfg(test)]
use concord_config::mesh::TailscaleMesh;
use concord_platform::Platform;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard, watch};
use tokio_util::sync::CancellationToken;

use crate::launch::{Attempt, AttemptExit, Launch};
use crate::outbound::TailscaleOutbound;
use crate::remembered::DirTable;
#[cfg(test)]
use crate::remembered::StateFile;
#[cfg(any(test, feature = "test-support"))]
use crate::remembered::{SharedWriteResultHook, WriteResultHook};
pub(crate) use crate::service_start::wait_on;
pub use crate::service_start::{
    Committed, ReconcileGoal, ReconcileOutcome, Staged, StagedToken, TailscaleSpec,
};
use crate::service_start::{StartTask, run_start, tsnet_starter};
#[cfg(test)]
use crate::service_start::{load_library_with, node_config};
use crate::slot::{
    ApplyResult, ClosingTarget, CommitTarget, DirReceipts, ExitReason, GenerationEnv,
    SameSlotDecision, SlotDeferred, SlotEvent, StartLease, StartRequest, TailnetSlot,
    TeardownEvent,
};
#[cfg(any(test, feature = "test-support"))]
use crate::slot_view::WaitDrainingHook;
use crate::slot_view::bump_watch;
#[cfg(test)]
use crate::slot_view::{canonical_dir_key, wait_stopped};
use crate::tailnet::{Snapshot, Tailnet};
use crate::tunnel::Start;

#[path = "service_stage.rs"]
mod stage;

static NEXT_MESH_ID: AtomicU64 = AtomicU64::new(1);

const START_REFUSED: &str = "start refused";

/// mihomo's `applyPrefs` timeout; a dial waits no longer than this, or than its own deadline.
pub(crate) const START_TIMEOUT: Duration = Duration::from_secs(30);

pub(crate) type StartFuture = Pin<Box<dyn Future<Output = io::Result<Arc<Launch>>> + Send>>;
pub(crate) type NodeStarter =
    Arc<dyn Fn(Start, Tasks, CancellationToken) -> StartFuture + Send + Sync>;

struct CurrentState {
    epoch: u64,
    spec: Option<TailscaleSpec>,
    dirs: DirTable,
}

#[cfg(test)]
type HookCallback = Arc<dyn Fn() + Send + Sync>;

#[cfg(test)]
type StagePause = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

struct Inner {
    id: u64,
    /// Single top-level mutex; lock order (never reversed): `current` -> `slot` -> `DirReceipts`.
    current: Mutex<CurrentState>,
    /// The commit right: a plan holds it until it is applied or dropped, so the candidate it
    /// admitted stays current with the epoch it was staged at.
    commit_right: Arc<AsyncMutex<()>>,
    next_id: AtomicU64,
    active: ArcSwap<TailnetSlot>,
    changes: watch::Sender<u64>,
    exit_node_mu: Arc<tokio::sync::Mutex<()>>,
    receipts: DirReceipts,
    #[cfg(any(test, feature = "test-support"))]
    on_write_result: SharedWriteResultHook,
    #[cfg(test)]
    clear_before_publish:
        Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    #[cfg(test)]
    on_current_lock_contended: Mutex<Option<HookCallback>>,
    #[cfg(test)]
    on_active_store: Mutex<Option<HookCallback>>,
    #[cfg(test)]
    current_lock_owner: Mutex<Option<std::thread::ThreadId>>,
    #[cfg(test)]
    after_disk_read: Mutex<Option<StagePause>>,
    #[cfg(test)]
    after_draining_wait: Mutex<Option<StagePause>>,
    #[cfg(test)]
    before_candidate_publish: Mutex<Option<PublishHook>>,
    #[cfg(test)]
    before_fault_commit: Mutex<Option<PublishHook>>,
}

impl Inner {
    fn commit_exit_node(&self, slot: &TailnetSlot, generation: u64, exit_node: &str) {
        let mut current = lock(&self.current);
        if let Some(spec) = current.spec.as_mut()
            && spec.slot().same_slot(slot)
            && slot.is_live_gen(generation)
        {
            spec.update_exit_node(exit_node);
            drop(current);
            bump_watch(&self.changes);
        }
    }
}

#[cfg(test)]
struct CurrentGuard<'a> {
    guard: std::sync::MutexGuard<'a, CurrentState>,
    owner: &'a Mutex<Option<std::thread::ThreadId>>,
}

#[cfg(test)]
type PublishHook = Box<dyn FnOnce(&TailnetSlot) + Send>;

#[cfg(test)]
impl std::ops::Deref for CurrentGuard<'_> {
    type Target = CurrentState;
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

#[cfg(test)]
impl std::ops::DerefMut for CurrentGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

#[cfg(test)]
impl Drop for CurrentGuard<'_> {
    fn drop(&mut self) {
        *lock(self.owner) = None;
    }
}

#[cfg(not(test))]
type CurrentGuard<'a> = std::sync::MutexGuard<'a, CurrentState>;

/// Production controller for the device's joined Tailscale mesh.
pub struct Mesh {
    platform: Arc<dyn Platform>,
    tasks: Tasks,
    starter: NodeStarter,
    inner: Arc<Inner>,
}

enum CommitPrep {
    Done(Committed),
    SameSlotAssist(Attempt),
    ReplaceOther(Attempt),
    Ready,
}

/// A goal `Mesh::prepare` admitted, with the commit right until it is applied or dropped.
pub struct MeshPlan {
    mesh: Arc<Mesh>,
    goal: ReconcileGoal,
    _right: OwnedMutexGuard<()>,
}

/// `Mesh::prepare` refused a candidate staged against another owner, epoch, or a retired slot.
#[derive(Debug, PartialEq, Eq)]
pub struct Stale;

impl MeshPlan {
    pub fn apply(self) -> Committed {
        match self.goal {
            ReconcileGoal::Clear => self.mesh.clear(),
            ReconcileGoal::ConfigureStopped(spec) => {
                self.mesh.commit_candidate(spec, CommitTarget::Stopped)
            }
            ReconcileGoal::EnsureRunning(spec) => {
                self.mesh.commit_candidate(spec, CommitTarget::Running)
            }
            ReconcileGoal::StartCurrent => self.mesh.start_current(),
        }
    }
}

impl Mesh {
    pub fn new(platform: Arc<dyn Platform>, tasks: Tasks) -> Arc<Mesh> {
        Self::with_starter(platform, tasks, tsnet_starter())
    }

    pub(crate) fn with_starter(
        platform: Arc<dyn Platform>,
        tasks: Tasks,
        starter: NodeStarter,
    ) -> Arc<Mesh> {
        let id = NEXT_MESH_ID.fetch_add(1, Ordering::Relaxed);
        let receipts = DirReceipts::default();
        let changes = watch::Sender::new(0);
        let active = TailnetSlot::stopped(
            Arc::new(Tailnet::ephemeral()),
            receipts.clone(),
            tasks.clone(),
            changes.clone(),
        );
        Arc::new(Mesh {
            platform,
            tasks,
            starter,
            inner: Arc::new(Inner {
                id,
                current: Mutex::new(CurrentState {
                    epoch: 0,
                    spec: None,
                    dirs: DirTable::default(),
                }),
                commit_right: Arc::new(AsyncMutex::new(())),
                next_id: AtomicU64::new(1),
                active: ArcSwap::from_pointee(active),
                changes,
                exit_node_mu: Arc::new(tokio::sync::Mutex::new(())),
                receipts,
                #[cfg(any(test, feature = "test-support"))]
                on_write_result: Arc::new(Mutex::new(None)),
                #[cfg(test)]
                clear_before_publish: Mutex::new(None),
                #[cfg(test)]
                on_current_lock_contended: Mutex::new(None),
                #[cfg(test)]
                on_active_store: Mutex::new(None),
                #[cfg(test)]
                current_lock_owner: Mutex::new(None),
                #[cfg(test)]
                after_disk_read: Mutex::new(None),
                #[cfg(test)]
                after_draining_wait: Mutex::new(None),
                #[cfg(test)]
                before_candidate_publish: Mutex::new(None),
                #[cfg(test)]
                before_fault_commit: Mutex::new(None),
            }),
        })
    }

    fn lock_current(&self) -> CurrentGuard<'_> {
        #[cfg(test)]
        {
            let guard = match self.inner.current.try_lock() {
                Ok(guard) => guard,
                Err(std::sync::TryLockError::Poisoned(err)) => err.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {
                    if let Some(hook) = lock(&self.inner.on_current_lock_contended).clone() {
                        hook();
                    }
                    lock(&self.inner.current)
                }
            };
            *lock(&self.inner.current_lock_owner) = Some(std::thread::current().id());
            CurrentGuard {
                guard,
                owner: &self.inner.current_lock_owner,
            }
        }
        #[cfg(not(test))]
        lock(&self.inner.current)
    }

    pub async fn reconcile(self: &Arc<Self>, goal: ReconcileGoal) -> ReconcileOutcome {
        match self.prepare(goal).await {
            Ok(plan) => plan.apply().into(),
            Err(Stale) => ReconcileOutcome::StaleCandidate,
        }
    }

    /// Admits `goal` without any effect, once no other plan holds the commit right: a stale
    /// candidate is disarmed and refused here, and an admitted one keeps the right until its
    /// plan is applied or dropped.
    pub async fn prepare(self: &Arc<Self>, goal: ReconcileGoal) -> Result<MeshPlan, Stale> {
        let right = Arc::clone(&self.inner.commit_right).lock_owned().await;
        if let ReconcileGoal::ConfigureStopped(spec) | ReconcileGoal::EnsureRunning(spec) = &goal
            && self.is_stale(&self.lock_current(), spec)
        {
            drop(right);
            spec.disarm_stage();
            return Err(Stale);
        }
        Ok(MeshPlan {
            mesh: Arc::clone(self),
            goal,
            _right: right,
        })
    }

    fn is_stale(&self, current: &CurrentState, spec: &TailscaleSpec) -> bool {
        spec.token.owner_id != self.inner.id
            || spec.token.epoch != current.epoch
            || spec.slot().is_retired()
    }

    /// Sole commit point advancing `current.epoch`, updating `current.spec`, and publishing
    /// `inner.active` under the `current` lock (shared by candidate commits and `Clear`).
    fn commit_active(
        &self,
        current: &mut CurrentState,
        spec: Option<TailscaleSpec>,
        slot: TailnetSlot,
    ) {
        current.epoch = current.epoch.wrapping_add(1);
        current.spec = spec;
        #[cfg(test)]
        if let Some(hook) = lock(&self.inner.on_active_store).clone() {
            hook();
        }
        self.inner.active.store(Arc::new(slot));
        bump_watch(&self.inner.changes);
    }

    fn clear(&self) -> Committed {
        // Step (i): declare teardown under `current` lock.
        let to_revoke = {
            let current = self.lock_current();
            current.spec.as_ref().and_then(|prev| {
                prev.slot().declare_teardown(TeardownEvent::Admin {
                    target: ClosingTarget::Retired,
                    reason: None,
                })
            })
        };
        // Step (ii): revoke off `current` and `slot` locks.
        if let Some(attempt) = to_revoke {
            attempt.revoke();
        }
        // Step (iii): publish retirement and new empty slot under `current` lock.
        let (replaced, deferred) = {
            let mut current = self.lock_current();
            let prev_spec = current.spec.clone();
            let deferred = prev_spec.as_ref().map(|prev| {
                // Retire first so the slot cannot plan new suffix writes, then transition
                // persistent `dirs[dir]` to `Draining` or `Vacant` with a fresh `ver` (§13.7 ③.5).
                let deferred = prev.slot().retire_deferred().1;
                let store = prev.slot().suffix_store();
                current
                    .dirs
                    .clear_persistent(&prev.token.canonical_dir, &store);
                deferred
            });
            #[cfg(test)]
            if let Some((entered, release)) = lock(&self.inner.clear_before_publish).take() {
                let _ = entered.send(());
                let _ = release.recv_timeout(Duration::from_secs(2));
            }
            let empty = TailnetSlot::stopped(
                Arc::new(Tailnet::ephemeral()),
                self.inner.receipts.clone(),
                self.tasks.clone(),
                self.inner.changes.clone(),
            );
            self.commit_active(&mut current, None, empty);
            (prev_spec, deferred)
        };
        // Step (iv): execute deferred teardowns and drop replaced spec off `current` lock.
        if let Some(deferred) = deferred {
            deferred.run();
        }
        drop(replaced);
        Committed::Applied
    }

    /// Step (i) of `commit_candidate`: validates candidate under `current` lock and declares
    /// teardown for any active attempt on the replaced or target slot.
    fn prepare_candidate_commit(&self, spec: &TailscaleSpec, target: CommitTarget) -> CommitPrep {
        let mut current = self.lock_current();
        let same_node_and_slot = current
            .spec
            .as_ref()
            .is_some_and(|cur| cur.same_node(spec) && cur.same_slot(spec));

        if same_node_and_slot {
            return match spec.slot().prepare_same_slot_commit(
                target,
                spec.lease_flag(),
                &spec.env,
                &spec.sock_opts,
            ) {
                SameSlotDecision::Terminal => {
                    unreachable!(
                        "only a commit retires a slot, and the plan holds the commit right"
                    )
                }
                SameSlotDecision::Kept => {
                    let slot = spec.slot().clone();
                    let replaced = current.spec.clone();
                    self.commit_active(&mut current, Some(spec.clone()), slot);
                    drop(current);
                    if target == CommitTarget::Stopped {
                        spec.disarm_stage();
                    }
                    drop(replaced);
                    CommitPrep::Done(Committed::Applied)
                }
                SameSlotDecision::AssistTeardown(attempt) => CommitPrep::SameSlotAssist(attempt),
                SameSlotDecision::Ready => CommitPrep::Ready,
            };
        }

        if let Some(prev) = current.spec.as_ref() {
            let same_slot = prev.same_slot(spec);
            let target = if same_slot {
                ClosingTarget::Stopped
            } else {
                ClosingTarget::Retired
            };
            if let Some(attempt) = prev.slot().declare_teardown(TeardownEvent::Admin {
                target,
                reason: None,
            }) {
                return if same_slot {
                    CommitPrep::SameSlotAssist(attempt)
                } else {
                    CommitPrep::ReplaceOther(attempt)
                };
            }
        }
        CommitPrep::Ready
    }

    /// Single unified candidate commit path shared by `ConfigureStopped` and `EnsureRunning`.
    fn commit_candidate(self: &Arc<Self>, spec: TailscaleSpec, target: CommitTarget) -> Committed {
        let assist_close = match self.prepare_candidate_commit(&spec, target) {
            CommitPrep::Done(outcome) => return outcome,
            CommitPrep::SameSlotAssist(attempt) => {
                let id = attempt.id;
                attempt.revoke();
                Some(id)
            }
            CommitPrep::ReplaceOther(attempt) => {
                attempt.revoke();
                None
            }
            CommitPrep::Ready => None,
        };
        #[cfg(test)]
        if let Some(hook) = lock(&self.inner.before_candidate_publish).take() {
            hook(spec.slot());
        }

        // Step (iii): publish retirement/reopen/adopt, start/stop, and active slot under `current`.
        let mut current = self.lock_current();
        let mut deferreds = Vec::new();
        if let Some(attempt_id) = assist_close {
            deferreds.push(spec.slot().finish_close_deferred(attempt_id));
        }
        let replaced = current.spec.clone();
        if let Some(prev) = replaced.as_ref()
            && !prev.same_slot(&spec)
        {
            let (frozen, d) = prev.slot().retire_deferred();
            deferreds.push(d);
            let (_, d) = spec.slot().apply_deferred(SlotEvent::Adopt(frozen), None);
            deferreds.push(d);
        } else if spec.slot().is_sealed_terminal() {
            let (res, d) = spec.slot().apply_deferred(
                SlotEvent::Reopen {
                    lease: spec.lease_flag(),
                },
                Some("reopen refused"),
            );
            deferreds.push(d);
            if !matches!(res, ApplyResult::Applied) {
                return self.commit_with_fault(current, spec, deferreds, "reopen refused");
            }
        }

        let outcome = match target {
            CommitTarget::Stopped => {
                let (res, stop_deferred) = spec.slot().apply_deferred(
                    SlotEvent::ConfigureStopped {
                        lease: spec.lease_flag(),
                    },
                    Some("stop refused"),
                );
                deferreds.push(stop_deferred);
                if !matches!(res, ApplyResult::Applied) {
                    return self.commit_with_fault(current, spec, deferreds, "stop refused");
                }
                let slot = spec.slot().clone();
                self.commit_active(&mut current, Some(spec), slot);
                drop(current);
                Committed::Applied
            }
            CommitTarget::Running => {
                let lease = spec.token.guard.clone();
                self.spawn_start_locked(current, spec, StartLease::Candidate(lease.active_flag()))
            }
        };
        for d in deferreds {
            d.run();
        }
        drop(replaced);
        outcome
    }

    /// Rule M2: once the old slot's authority is revoked, a transition the candidate's slot
    /// refuses still makes the candidate current, in the phase the refusal left its slot.
    fn commit_with_fault(
        &self,
        mut current: CurrentGuard<'_>,
        spec: TailscaleSpec,
        deferreds: Vec<SlotDeferred>,
        reason: &'static str,
    ) -> Committed {
        #[cfg(test)]
        if let Some(hook) = lock(&self.inner.before_fault_commit).take() {
            hook(spec.slot());
        }
        let replaced = current.spec.clone();
        let slot = spec.slot().clone();
        self.commit_active(&mut current, Some(spec), slot);
        drop(current);
        for d in deferreds {
            d.run();
        }
        drop(replaced);
        Committed::AppliedWithFault(reason)
    }

    fn start_current(self: &Arc<Self>) -> Committed {
        loop {
            let assist = {
                let current = self.lock_current();
                let Some(spec_ref) = current.spec.as_ref() else {
                    return Committed::Applied;
                };
                match spec_ref
                    .slot()
                    .prepare_start_current(&spec_ref.env, &spec_ref.sock_opts)
                {
                    SameSlotDecision::Kept => return Committed::Applied,
                    SameSlotDecision::Terminal => {
                        return Committed::AppliedWithFault(START_REFUSED);
                    }
                    SameSlotDecision::AssistTeardown(attempt) => attempt,
                    SameSlotDecision::Ready => {
                        let spec = spec_ref.clone();
                        return self.spawn_start_locked(current, spec, StartLease::Current);
                    }
                }
            };
            assist.revoke();
            let deferred = {
                let current = self.lock_current();
                current
                    .spec
                    .as_ref()
                    .map(|spec| spec.slot().finish_close_deferred(assist.id))
            };
            if let Some(d) = deferred {
                d.run();
            }
        }
    }

    fn spawn_start_locked(
        self: &Arc<Self>,
        mut current: CurrentGuard<'_>,
        spec: TailscaleSpec,
        lease: StartLease<'_>,
    ) -> Committed {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let refused = match lease {
            StartLease::Candidate(_) => Some(START_REFUSED),
            StartLease::Current => None,
        };
        let gen_env = GenerationEnv::new(spec.env.clone(), spec.sock_opts.clone());
        let (mut attempt, node_tasks, node_tracker) = Attempt::new(
            id,
            Arc::from(TAILSCALE),
            spec.via_proxy(),
            gen_env.env.clone(),
            &self.tasks,
        );
        let start = SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: gen_env.clone(),
            lease,
        });
        let (start_res, start_deferred) = spec.slot().apply_deferred(start, refused);
        let ApplyResult::Started { generation } = start_res else {
            drop(attempt);
            let Some(why) = refused else {
                drop(current);
                start_deferred.run();
                return Committed::AppliedWithFault(START_REFUSED);
            };
            return self.commit_with_fault(current, spec, vec![start_deferred], why);
        };
        attempt.generation = generation;
        let slot = spec.slot().clone();
        let replaced = current.spec.clone();
        self.commit_active(&mut current, Some(spec.clone()), slot);
        drop(current);
        start_deferred.run();
        drop(replaced);

        // Construct `AttemptExit` off-lock BEFORE `node_tasks.spawn(run_start(..))` so even if
        // parent `Tasks` drops `run_start` before its first poll, the sole finalizer runs the
        // 3-step teardown, dispatches the single `CloseTicket`, and closes the attempt tracker.
        let exit = AttemptExit::for_start(
            spec.slot().clone(),
            attempt.clone(),
            node_tasks.clone(),
            node_tracker,
        );
        let platform = self.platform.clone();
        let starter = self.starter.clone();
        let receipts = self.inner.receipts.clone();
        let canonical_dir = spec.token.canonical_dir.clone();
        node_tasks.spawn(run_start(StartTask {
            attempt,
            spec,
            gen_env,
            exit,
            canonical_dir,
            platform,
            node_tasks: node_tasks.clone(),
            starter,
            receipts,
        }));
        Committed::Applied
    }

    /// Synchronous stop half: executes the 3-step teardown on the active slot (declare -> off-lock
    /// revoke -> publish Stopped / Sealed and `running = false`) without waiting for `cts_stop`.
    pub fn halt(&self) {
        let active = {
            let current = self.lock_current();
            current.spec.as_ref().and_then(|spec| {
                let slot = spec.slot().clone();
                slot.declare_teardown(TeardownEvent::Admin {
                    target: ClosingTarget::Stopped,
                    reason: Some(ExitReason::Halted),
                })
                .map(|attempt| (slot, attempt))
            })
        };
        let Some((slot, attempt)) = active else {
            return;
        };
        attempt.revoke();
        let deferred = {
            let _current = self.lock_current();
            slot.finish_close_deferred(attempt.id)
        };
        deferred.run();
    }

    /// Bounded async drain half: waits until every recorded shutdown receipt completes or passes
    /// its recorded `STOP_TIMEOUT` deadline (logging an error on overdue directories).
    pub async fn drained(&self) {
        self.inner.receipts.wait_all_bounded().await;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn wait_for_settled_waiters(&self, target: usize) {
        self.inner
            .active
            .load_full()
            .wait_for_settled_waiters(target)
            .await;
    }

    #[cfg(test)]
    pub(crate) async fn stop(&self) {
        self.halt();
        self.drained().await;
    }

    pub fn link_changed(&self) {
        self.inner.active.load().link_changed(&*self.platform);
    }

    fn outbound_for(&self, slot: TailnetSlot) -> Arc<dyn Outbound> {
        Arc::new(TailscaleOutbound {
            slot,
            platform: self.platform.clone(),
            info: OutboundInfo {
                name: Arc::from(TAILSCALE),
                kind: OutboundKind::Tailscale,
                addr: Arc::from("tailscale"),
                udp: true,
                provider: None,
                ip_version: IpVersion::Dual,
            },
        })
    }

    pub fn outbound(self: &Arc<Self>) -> Arc<dyn Outbound> {
        self.outbound_for((**self.inner.active.load()).clone())
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.inner.active.load().snapshot()
    }

    pub fn watch(&self) -> watch::Receiver<u64> {
        self.inner.changes.subscribe()
    }

    pub fn configured(&self) -> bool {
        lock(&self.inner.current).spec.is_some()
    }

    pub fn running(&self) -> bool {
        self.inner.active.load().is_running()
    }

    pub fn error(&self) -> Option<String> {
        self.inner.active.load().failed_reason()
    }

    #[cfg(feature = "test-support")]
    pub fn set_on_slot_lock_contended_hook(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        self.inner.receipts.set_on_slot_lock_contended(hook);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_on_wait_draining_hook(&self, hook: Option<WaitDrainingHook>) {
        self.inner.receipts.set_on_wait_draining(hook);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_on_suffix_write_result_hook(&self, hook: Option<WriteResultHook>) {
        *lock(&self.inner.on_write_result) = hook;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn active_starting_receipt(&self) -> Option<watch::Receiver<bool>> {
        self.inner.active.load().starting_receipt()
    }
}

#[async_trait]
impl MeshControl for Mesh {
    async fn status(&self) -> MeshStatus {
        self.inner.active.load().status()
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.watch()
    }

    async fn set_exit_node(&self, exit_node: &str) -> io::Result<()> {
        let trimmed = exit_node.trim().to_string();
        let serial = self.inner.exit_node_mu.clone().lock_owned().await;
        let slot = self.inner.active.load_full();
        let (generation, launch) = slot.controllable()?;
        let (tx, rx) = tokio::sync::oneshot::channel();
        let inner = self.inner.clone();
        self.tasks.spawn_detached(async move {
            let _serial = serial;
            let res = launch
                .control(&crate::control::set_exit_node(&trimmed))
                .await
                .map(|_| inner.commit_exit_node(&slot, generation, &trimmed));
            let _ = tx.send(res);
        });
        rx.await
            .unwrap_or_else(|_| Err(io::Error::from(io::ErrorKind::BrokenPipe)))
    }

    async fn logout(&self) -> io::Result<()> {
        let (_, launch) = self.inner.active.load().controllable()?;
        launch.control(crate::control::LOGOUT).await?;
        Ok(())
    }

    async fn ping(&self, peer: IpAddr, deadline: tokio::time::Instant) -> io::Result<MeshPing> {
        let slot = (**self.inner.active.load()).clone();
        let reply = Launch::control_slot_until(slot, &self.tasks, deadline, move |left| {
            crate::control::ping(peer, left)
        })
        .await?;
        crate::control::ping_reply(&reply)
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    use concord_common::{Address, DialCx, Initiator, PacketBuf, SockOpts};
    use concord_tsnet::{Event, Host};
    use serde_json::{Value, json};
    use tokio::sync::Notify;

    use super::*;
    use crate::launch::ManagedNode;
    use crate::slot::{AddrVerdict, Authority, FrozenClaims, PublishedView};
    use crate::slot_view::{ClaimsState, ExitReason};
    use crate::testing::{test_env, test_platform};

    fn base_config(ephemeral: bool) -> TailscaleMesh {
        TailscaleMesh {
            hostname: "laptop".into(),
            auth_key: "tskey-auth-k".into(),
            control_url: "https://hs.test".into(),
            ephemeral,
            accept_routes: false,
            exit_node: "auto:any".into(),
            exit_node_allow_lan_access: true,
            dialer_proxy: "hop".into(),
            ..TailscaleMesh::default()
        }
    }

    async fn stage_spec(
        mesh: &Arc<Mesh>,
        config: TailscaleMesh,
        state_dir: PathBuf,
        custom_root_cas: Vec<Vec<u8>>,
        remembered: Option<Arc<dyn StateFile>>,
    ) -> TailscaleSpec {
        let remembered = remembered.or_else(|| {
            (!config.ephemeral).then(|| Arc::new(MemStateFile::default()) as Arc<dyn StateFile>)
        });
        let staged = mesh
            .stage(&config, &state_dir, &custom_root_cas, remembered)
            .await
            .unwrap();
        staged.token.into_spec(test_env(), SockOpts::default())
    }

    async fn sample_spec(mesh: &Arc<Mesh>, ephemeral: bool) -> TailscaleSpec {
        stage_spec(
            mesh,
            base_config(ephemeral),
            PathBuf::from("/tmp/ts-state"),
            vec![vec![1, 2, 3]],
            None,
        )
        .await
    }

    fn dns_a_reply(query: &[u8], ip: Ipv4Addr) -> Vec<u8> {
        let mut pos = 12;
        while pos < query.len() {
            let len = query[pos] as usize;
            pos += 1;
            if len == 0 {
                break;
            }
            pos += len;
        }
        let qend = pos + 4;
        let mut out = Vec::with_capacity(qend + 16);
        out.extend_from_slice(&query[..2]);
        out.extend_from_slice(&0x8180u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&query[12..qend]);
        out.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        out.extend_from_slice(&ip.octets());
        out
    }

    #[tokio::test]
    async fn unset_hostname_leaves_config_hostname_empty_for_go_default() {
        let mesh = Mesh::new(
            test_platform(),
            Tasks::current(Default::default(), Default::default()),
        );
        let mut cfg = base_config(false);
        cfg.hostname.clear();
        let spec = stage_spec(
            &mesh,
            cfg,
            PathBuf::from("/tmp/ts-state"),
            vec![vec![1, 2, 3]],
            None,
        )
        .await;
        let value: Value = serde_json::from_str(&node_config(&spec)).unwrap();
        assert_eq!(value["hostname"], "");
    }

    #[tokio::test]
    async fn node_config_sets_netmap_and_explicit_booleans() {
        let mesh = Mesh::new(
            test_platform(),
            Tasks::current(Default::default(), Default::default()),
        );
        let value: Value =
            serde_json::from_str(&node_config(&sample_spec(&mesh, true).await)).unwrap();
        assert_eq!(value["netmap"], true);
        assert_eq!(value["accept_routes"], false);
        assert_eq!(value["exit_node_allow_lan_access"], true);
        assert_eq!(value["ephemeral"], true);
        assert_eq!(value["state_in_memory"], true);
        assert_eq!(value["via"], true);
        assert_eq!(value["extra_root_cas"], json!(["AQID"]));
    }

    #[tokio::test]
    async fn same_node_ignores_env_and_sock_opts_changes() {
        let mesh = Mesh::new(
            test_platform(),
            Tasks::current(Default::default(), Default::default()),
        );
        let a = sample_spec(&mesh, false).await;
        let opts = SockOpts {
            routing_mark: Some(42),
            ..SockOpts::default()
        };
        let staged_b = mesh
            .stage(
                &base_config(false),
                Path::new("/tmp/ts-state"),
                &[vec![1, 2, 3]],
                Some(Arc::new(MemStateFile::default())),
            )
            .await
            .unwrap();
        let b = staged_b.token.into_spec(test_env(), opts);
        assert!(a.same_node(&b));
        let c = stage_spec(
            &mesh,
            base_config(false),
            PathBuf::from("/tmp/ts-state"),
            vec![vec![1, 2, 3], vec![9]],
            None,
        )
        .await;
        assert!(!a.same_node(&c));
    }

    #[test]
    fn judge_addr_distinguishes_dial_refuse_and_not_mine_regardless_of_exit_node() {
        let peer_ip: IpAddr = "100.64.0.2".parse().unwrap();
        let pub_ip: IpAddr = "1.1.1.1".parse().unwrap();
        let remembered = Arc::new(Vec::new());
        let empty = PublishedView {
            generation: 1,
            rev: 1,
            ready_stack_id: Some(1),
            claims: ClaimsState::Settled,
            authority: Authority::Own,
            waiting_guarded: false,
            is_needs_login: false,
            status: crate::slot_view::ViewStatus::Simple(MeshState::Stopped, String::new()),
            snapshot: Arc::new(Snapshot::default()),
            remembered_suffixes: remembered.clone(),
        };
        assert_eq!(empty.judge_addr(pub_ip), AddrVerdict::NotMine);
        let mut snap = Snapshot::default();
        snap.digest = serde_json::from_value(json!({
            "state": "Running",
            "self": {"id": "s", "addrs": ["100.64.0.1"]},
            "peers": [{"id": "a", "name": "phone", "addrs": ["100.64.0.2"]}],
        }))
        .unwrap();
        snap.claims = crate::Claims::new(&snap.digest, &[]);
        let snap = Arc::new(snap);
        let live = PublishedView {
            generation: 1,
            rev: 2,
            ready_stack_id: Some(1),
            claims: ClaimsState::Settled,
            authority: Authority::Own,
            waiting_guarded: false,
            is_needs_login: false,
            status: crate::slot_view::ViewStatus::Digest,
            snapshot: snap.clone(),
            remembered_suffixes: remembered.clone(),
        };
        assert!(matches!(live.judge_addr(peer_ip), AddrVerdict::Dial(_)));
        assert_eq!(live.judge_addr(pub_ip), AddrVerdict::NotMine);

        // Frozen claim MUST return Refuse even if snapshot has an exit_node set.
        let mut exit_snap = Snapshot::default();
        exit_snap.digest.exit_node = "a".into();
        let frozen = Arc::new(FrozenClaims {
            layers: vec![snap],
            names: vec![],
        });
        let refused = PublishedView {
            generation: 2,
            rev: 3,
            ready_stack_id: None,
            claims: ClaimsState::Frozen,
            authority: Authority::Frozen(frozen),
            waiting_guarded: false,
            is_needs_login: false,
            status: crate::slot_view::ViewStatus::Simple(MeshState::Stopped, String::new()),
            snapshot: Arc::new(exit_snap),
            remembered_suffixes: remembered,
        };
        assert_eq!(refused.judge_addr(peer_ip), AddrVerdict::Refuse);
        assert_eq!(refused.judge_addr(pub_ip), AddrVerdict::NotMine);
    }

    #[tokio::test]
    async fn mesh_reconcile_stopped_does_not_start_and_refuses_dials() {
        let mesh = Mesh::new(
            test_platform(),
            Tasks::current(Default::default(), Default::default()),
        );
        let spec = sample_spec(&mesh, true).await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::ConfigureStopped(spec)).await,
            ReconcileOutcome::Applied
        );
        assert!(mesh.configured());
        assert!(!mesh.running());
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let err = mesh
            .outbound()
            .connect(&cx, &Address::new("100.64.0.2", 80))
            .await
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::NotConnected);
    }

    #[tokio::test]
    async fn production_tailscale_outbound_rejects_outside_udp_and_split_dns_with_zero_packets() {
        let tracked = crate::testing::Tracked::new();
        let sent_packets = Arc::new(AtomicUsize::new(0));
        let bridge_slot: Arc<Mutex<Option<Arc<crate::tunnel::Bridge>>>> =
            Arc::new(Mutex::new(None));
        let (sp, bs) = (sent_packets.clone(), bridge_slot.clone());
        let no_exit = json!({
            "state": "Running",
            "self": {"id": "s", "addrs": ["100.64.0.1"]},
            "peers": [{"id": "a", "name": "phone", "addrs": ["100.64.0.2"]}],
            "dns": {"forward": ["corp.example"]}
        })
        .to_string();
        let init_netmap = no_exit.clone();
        let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
            let (sp, bs, nm) = (sp.clone(), bs.clone(), init_netmap.clone());
            Box::pin(async move {
                let (launch, bridge) = Launch::spawn_with(start, &tasks, |bridge| {
                    let dns_handler: crate::launch::StubDnsHandler =
                        Arc::new(|id, query, bridge| {
                            let reply = dns_a_reply(query, Ipv4Addr::new(198, 51, 100, 20));
                            bridge.dns_answer(id, Ok(&reply));
                            true
                        });
                    Ok(ManagedNode::Stub {
                        _guard: Box::new(()),
                        sent_packets: Some(sp),
                        dns: Some((bridge.clone(), dns_handler)),
                    })
                })?;
                bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.1"}"#));
                bridge.event(Event::Netmap(&nm));
                *lock(&bs) = Some(bridge);
                Ok(launch)
            })
        });

        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let spec = sample_spec(&mesh, true).await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !mesh.inner.active.load().is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        let outbound = mesh.outbound();
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);

        let tailnet_dst = Address::Socket("100.64.0.2:53".parse().unwrap());
        let session = outbound.associate(&cx, &tailnet_dst).await.unwrap();
        let mut pkt = PacketBuf::from_slice(b"hi");
        poll_fn(|c| session.poll_send(c, &mut pkt, &tailnet_dst))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while sent_packets.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("tailnet UDP packet did not reach stub node");
        let sent_after_peer = sent_packets.load(Ordering::SeqCst);

        let outside_dst = Address::Socket("198.51.100.9:53".parse().unwrap());
        let err = poll_fn(|c| session.poll_send(c, &mut pkt, &outside_dst))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);

        let split_dst = Address::new("svc.corp.example", 443);
        let udp_split_err = poll_fn(|c| session.poll_send(c, &mut pkt, &split_dst))
            .await
            .unwrap_err();
        assert_eq!(udp_split_err.kind(), io::ErrorKind::AddrNotAvailable);

        let tcp_split_err =
            tokio::time::timeout(Duration::from_secs(1), outbound.connect(&cx, &split_dst))
                .await
                .expect("split-DNS outside TCP connect must fail fast")
                .err()
                .unwrap();
        assert_eq!(tcp_split_err.kind(), io::ErrorKind::AddrNotAvailable);

        let associate_split_err =
            tokio::time::timeout(Duration::from_secs(1), outbound.associate(&cx, &split_dst))
                .await
                .expect("split-DNS outside UDP associate must fail fast")
                .err()
                .unwrap();
        assert_eq!(associate_split_err.kind(), io::ErrorKind::AddrNotAvailable);

        let resolve_err = outbound
            .resolve_udp(&cx, "svc.corp.example")
            .await
            .expect("claimed split name must be handled by resolve_udp")
            .unwrap_err();
        assert_eq!(resolve_err.kind(), io::ErrorKind::AddrNotAvailable);
        assert!(
            resolve_err.to_string().contains("outside the tailnet"),
            "{resolve_err}"
        );

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            sent_packets.load(Ordering::SeqCst),
            sent_after_peer,
            "rejected outside destinations must send 0 packets into netstack"
        );

        let with_exit = json!({
            "state": "Running",
            "self": {"id": "s", "addrs": ["100.64.0.1"]},
            "peers": [{"id": "a", "name": "phone", "addrs": ["100.64.0.2"]}],
            "exit_node": "a",
            "dns": {"forward": ["corp.example"]}
        })
        .to_string();
        lock(&bridge_slot)
            .as_ref()
            .unwrap()
            .event(Event::Netmap(&with_exit));

        poll_fn(|c| session.poll_send(c, &mut pkt, &outside_dst))
            .await
            .unwrap();
        poll_fn(|c| session.poll_send(c, &mut pkt, &split_dst))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while sent_packets.load(Ordering::SeqCst) < sent_after_peer + 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("packets did not enter netstack after exit_node was set");

        let resolved = outbound
            .resolve_udp(&cx, "svc.corp.example")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resolved, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)));

        mesh.stop().await;
    }

    struct TestNode {
        drop_entered: Option<Arc<AtomicBool>>,
        drop_release: Option<Arc<Mutex<Option<std::sync::mpsc::Receiver<()>>>>>,
        dropped: Arc<AtomicUsize>,
    }

    impl Drop for TestNode {
        fn drop(&mut self) {
            if let Some(flag) = &self.drop_entered {
                flag.store(true, Ordering::SeqCst);
            }
            if let Some(gate) = &self.drop_release
                && let Some(rx) = lock(gate).take()
            {
                let _ = rx.recv();
            }
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[derive(Default)]
    struct MemStateFile(Mutex<Option<Vec<u8>>>);

    impl StateFile for MemStateFile {
        fn read(&self) -> io::Result<Option<Vec<u8>>> {
            Ok(lock(&self.0).clone())
        }
        fn replace(&self, content: &[u8]) -> io::Result<()> {
            *lock(&self.0) = Some(content.to_vec());
            Ok(())
        }
        fn remove(&self) -> io::Result<()> {
            *lock(&self.0) = None;
            Ok(())
        }
    }

    fn stub_node(guard: TestNode) -> ManagedNode {
        ManagedNode::Stub {
            _guard: Box::new(guard),
            sent_packets: None,
            dns: None,
        }
    }

    #[tokio::test]
    async fn unchanged_reload_preserves_node_handle() {
        let tracked = crate::testing::Tracked::new();
        let spawned = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        let (sp, dr) = (spawned.clone(), dropped.clone());
        let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
            let (sp, dr) = (sp.clone(), dr.clone());
            Box::pin(async move {
                sp.fetch_add(1, Ordering::SeqCst);
                let node = TestNode {
                    drop_entered: None,
                    drop_release: None,
                    dropped: dr,
                };
                Launch::spawn_with(start, &tasks, |_| Ok(stub_node(node))).map(|(launch, _)| launch)
            })
        });
        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let spec = sample_spec(&mesh, true).await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while spawned.load(Ordering::SeqCst) == 0
                || !mesh.inner.active.load().is_phase_running()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        let mut updated = sample_spec(&mesh, true).await;
        updated.sock_opts.routing_mark = Some(99);
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(updated)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(spawned.load(Ordering::SeqCst), 1);
        assert_eq!(dropped.load(Ordering::SeqCst), 0);

        mesh.stop().await;
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn stage_publishes_remembered_suffixes_without_disturbing_active_tailnet() {
        let tracked = crate::testing::Tracked::new();
        let starter: NodeStarter = Arc::new(|_start, _tasks, _cancel| {
            Box::pin(async { Err(io::Error::other("library missing")) })
        });
        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let remembered: Arc<dyn StateFile> = Arc::new(MemStateFile(Mutex::new(Some(
            br#"["corp.example"]"#.to_vec(),
        ))));
        let cfg = base_config(false);
        let state_dir = PathBuf::from("/tmp/ts-state");
        let cas = vec![vec![1, 2, 3]];
        let staged = mesh
            .stage(&cfg, &state_dir, &cas, Some(remembered.clone()))
            .await
            .unwrap();
        let claims = staged.claims;
        assert_eq!(claims.name("db.corp.example"), NameClaim::Unsettled);
        assert_eq!(
            mesh.name("db.corp.example"),
            NameClaim::No,
            "staging must not mutate the currently active tailnet before reconcile"
        );

        let waiter = tokio::spawn({
            let claims = claims.clone();
            async move { claims.settled().await }
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());

        let spec = staged.token.into_spec(test_env(), SockOpts::default());
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(claims.name("db.corp.example"), NameClaim::No);
        assert!(mesh.error().unwrap().contains("library missing"));
    }

    #[tokio::test]
    async fn stop_and_restart_waits_for_old_node_drop_before_reusing_state_dir() {
        let tracked = crate::testing::Tracked::new();
        let spawned = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        let drop_entered = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let gate = Arc::new(Mutex::new(Some(rx)));
        let (sp, dr, de, gt) = (
            spawned.clone(),
            dropped.clone(),
            drop_entered.clone(),
            gate.clone(),
        );
        let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
            let (sp, dr, de, gt) = (sp.clone(), dr.clone(), de.clone(), gt.clone());
            Box::pin(async move {
                let n = sp.fetch_add(1, Ordering::SeqCst);
                let node = TestNode {
                    drop_entered: (n == 0).then_some(de),
                    drop_release: (n == 0).then_some(gt),
                    dropped: dr,
                };
                Launch::spawn_with(start, &tasks, |_| Ok(stub_node(node))).map(|(launch, _)| launch)
            })
        });
        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let spec1 = sample_spec(&mesh, false).await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec1)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !mesh.inner.active.load().is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        let mut cfg2 = base_config(false);
        cfg2.hostname = "laptop-2".into();
        let spec2 = stage_spec(
            &mesh,
            cfg2,
            PathBuf::from("/tmp/ts-state"),
            vec![vec![1, 2, 3]],
            None,
        )
        .await;
        assert!(
            !drop_entered.load(Ordering::SeqCst),
            "T1: stage(B) must be side-effect-free and not stop running node A"
        );
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec2)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !drop_entered.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            spawned.load(Ordering::SeqCst),
            1,
            "second node must not start on state_dir while old node is still dropping"
        );

        let _ = tx.send(());
        tokio::time::timeout(Duration::from_secs(2), async {
            while spawned.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(dropped.load(Ordering::SeqCst), 1);

        mesh.stop().await;
        assert_eq!(dropped.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn stop_and_replace_during_starting_waits_for_created_node_drop() {
        for replace in [false, true] {
            let tracked = crate::testing::Tracked::new();
            let spawned = Arc::new(AtomicUsize::new(0));
            let dropped = Arc::new(AtomicUsize::new(0));
            let created = Arc::new(Notify::new());
            let release_start = Arc::new(Notify::new());
            let drop_entered = Arc::new(AtomicBool::new(false));
            let (drop_tx, drop_rx) = std::sync::mpsc::channel::<()>();
            let drop_gate = Arc::new(Mutex::new(Some(drop_rx)));

            let (sp, dr, cr, rs, de, dg) = (
                spawned.clone(),
                dropped.clone(),
                created.clone(),
                release_start.clone(),
                drop_entered.clone(),
                drop_gate.clone(),
            );
            let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
                let (sp, dr, cr, rs, de, dg) = (
                    sp.clone(),
                    dr.clone(),
                    cr.clone(),
                    rs.clone(),
                    de.clone(),
                    dg.clone(),
                );
                Box::pin(async move {
                    let n = sp.fetch_add(1, Ordering::SeqCst);
                    let node = TestNode {
                        drop_entered: (n == 0).then_some(de),
                        drop_release: (n == 0).then_some(dg),
                        dropped: dr,
                    };
                    let (launch, _) = Launch::spawn_with(start, &tasks, |_| Ok(stub_node(node)))?;
                    if n == 0 {
                        cr.notify_one();
                        rs.notified().await;
                    }
                    Ok(launch)
                })
            });

            let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
            let spec1 = sample_spec(&mesh, false).await;
            assert_eq!(
                mesh.reconcile(ReconcileGoal::EnsureRunning(spec1)).await,
                ReconcileOutcome::Applied
            );
            created.notified().await;
            assert!(mesh.inner.active.load().is_phase_starting());

            if replace {
                let mut cfg2 = base_config(false);
                cfg2.hostname = "laptop-2".into();
                let spec2 = stage_spec(
                    &mesh,
                    cfg2,
                    PathBuf::from("/tmp/ts-state"),
                    vec![vec![1, 2, 3]],
                    None,
                )
                .await;
                assert_eq!(
                    mesh.reconcile(ReconcileGoal::EnsureRunning(spec2)).await,
                    ReconcileOutcome::Applied
                );
                release_start.notify_one();
                tokio::time::timeout(Duration::from_secs(2), async {
                    while !drop_entered.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
                tokio::time::sleep(Duration::from_millis(40)).await;
                assert_eq!(
                    spawned.load(Ordering::SeqCst),
                    1,
                    "B's run_start must wait for cancelled Starting node's drop before starting Go"
                );
                let _ = drop_tx.send(());
                tokio::time::timeout(Duration::from_secs(2), async {
                    while spawned.load(Ordering::SeqCst) < 2 {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
                assert_eq!(dropped.load(Ordering::SeqCst), 1);
                mesh.stop().await;
                assert_eq!(dropped.load(Ordering::SeqCst), 2);
            } else {
                let stop_task = tokio::spawn({
                    let mesh = mesh.clone();
                    async move { mesh.stop().await }
                });
                tokio::time::sleep(Duration::from_millis(20)).await;
                assert!(
                    !stop_task.is_finished(),
                    "stop() must wait for Starting task to finish and drop created node"
                );
                release_start.notify_one();
                tokio::time::timeout(Duration::from_secs(2), async {
                    while !drop_entered.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
                tokio::time::sleep(Duration::from_millis(30)).await;
                assert!(
                    !stop_task.is_finished(),
                    "stop() must not return while cancelled Starting node is still dropping"
                );
                let _ = drop_tx.send(());
                tokio::time::timeout(Duration::from_secs(2), stop_task)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(dropped.load(Ordering::SeqCst), 1);
            }
        }
    }

    #[tokio::test]
    async fn load_library_with_aborts_queued_and_inflight_loads_on_cancel() {
        let tasks = Tasks::current(Default::default(), Default::default());
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let calls = Arc::new(AtomicUsize::new(0));
        let c1 = calls.clone();
        let err = load_library_with(&tasks, &cancelled, move || {
            c1.fetch_add(1, Ordering::SeqCst);
            Ok::<_, &'static str>(42)
        })
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let queued_calls = Arc::new(AtomicUsize::new(0));
        let qc = queued_calls.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .max_blocking_threads(1)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let tasks = Tasks::current(Default::default(), Default::default());
                let (gate_tx, gate_rx) = std::sync::mpsc::channel::<()>();
                let occupied = Arc::new(Notify::new());
                let occ = occupied.clone();
                let blocker = tasks.spawn_blocking(move || {
                    occ.notify_one();
                    let _ = gate_rx.recv();
                });
                occupied.notified().await;

                let token = CancellationToken::new();
                let load_task = tokio::spawn({
                    let tasks = tasks.clone();
                    let token = token.clone();
                    async move {
                        load_library_with(&tasks, &token, move || {
                            qc.fetch_add(1, Ordering::SeqCst);
                            Ok::<_, &'static str>(7)
                        })
                        .await
                    }
                });
                tokio::time::sleep(Duration::from_millis(20)).await;
                token.cancel();
                let err = tokio::time::timeout(Duration::from_secs(2), load_task)
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::Interrupted);
                let _ = gate_tx.send(());
                let _ = blocker.await;
                tokio::time::sleep(Duration::from_millis(30)).await;
            });
            rt.shutdown_background();
        })
        .join()
        .unwrap();
        assert_eq!(
            queued_calls.load(Ordering::SeqCst),
            0,
            "queued blocking loader must check cancellation and skip execution"
        );

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let token = CancellationToken::new();
        let inflight = tokio::spawn({
            let tasks = tasks.clone();
            let token = token.clone();
            async move {
                load_library_with(&tasks, &token, move || {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv();
                    Ok::<_, &'static str>(99)
                })
                .await
            }
        });
        entered_rx.await.unwrap();
        token.cancel();
        let err = tokio::time::timeout(Duration::from_secs(2), inflight)
            .await
            .expect("in-flight load_library_with must return immediately on cancel")
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        let _ = release_tx.send(());
    }

    #[tokio::test]
    async fn reconcile_recovers_after_real_stack_driver_exit_and_waits_for_old_receipt() {
        let tracked = crate::testing::Tracked::new();
        let spawned = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        let drop_entered = Arc::new(AtomicBool::new(false));
        let (drop_tx, drop_rx) = std::sync::mpsc::channel::<()>();
        let drop_gate = Arc::new(Mutex::new(Some(drop_rx)));
        let (sp, dr, de, dg) = (
            spawned.clone(),
            dropped.clone(),
            drop_entered.clone(),
            drop_gate.clone(),
        );
        let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
            let (sp, dr, de, dg) = (sp.clone(), dr.clone(), de.clone(), dg.clone());
            Box::pin(async move {
                let n = sp.fetch_add(1, Ordering::SeqCst);
                let node = TestNode {
                    drop_entered: (n == 0).then_some(de),
                    drop_release: (n == 0).then_some(dg),
                    dropped: dr,
                };
                let (launch, bridge) = Launch::spawn_with(start, &tasks, |_| Ok(stub_node(node)))?;
                bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.1"}"#));
                Ok(launch)
            })
        });
        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let spec1 = sample_spec(&mesh, true).await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec1)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !mesh.inner.active.load().is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        let tunnel = mesh
            .inner
            .active
            .load()
            .tunnel_for_gen(1, Duration::from_secs(2))
            .await
            .expect("initial tunnel did not become ready");
        tunnel.stop_driver();

        tokio::time::timeout(Duration::from_secs(2), async {
            while mesh.running() || !drop_entered.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("real stack driver exit did not transition slot to Failed and start old node drop");
        assert!(
            mesh.error()
                .as_deref()
                .is_some_and(|why| why.contains("stack driver exited")),
            "unexpected error after stack exit: {:?}",
            mesh.error()
        );
        let err = mesh.logout().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);

        let spec2 = sample_spec(&mesh, true).await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec2)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            spawned.load(Ordering::SeqCst),
            1,
            "reconcile after stack exit must wait for old node's receipt before starting node 2"
        );

        let _ = drop_tx.send(());
        tokio::time::timeout(Duration::from_secs(2), async {
            while spawned.load(Ordering::SeqCst) < 2 || !mesh.inner.active.load().is_phase_running()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(spawned.load(Ordering::SeqCst), 2);
        assert!(mesh.running());
        assert_eq!(mesh.error(), None);
        assert_eq!(dropped.load(Ordering::SeqCst), 1);

        mesh.stop().await;
        assert_eq!(dropped.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn cross_slot_relative_and_canonical_state_dir_share_receipts() {
        let tracked = crate::testing::Tracked::new();
        let spawned = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        let drop_entered = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let gate = Arc::new(Mutex::new(Some(rx)));
        let (sp, dr, de, gt) = (
            spawned.clone(),
            dropped.clone(),
            drop_entered.clone(),
            gate.clone(),
        );
        let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
            let (sp, dr, de, gt) = (sp.clone(), dr.clone(), de.clone(), gt.clone());
            Box::pin(async move {
                let n = sp.fetch_add(1, Ordering::SeqCst);
                let node = TestNode {
                    drop_entered: (n == 0).then_some(de),
                    drop_release: (n == 0).then_some(gt),
                    dropped: dr,
                };
                Launch::spawn_with(start, &tasks, |_| Ok(stub_node(node))).map(|(launch, _)| launch)
            })
        });
        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);

        struct TempDir(PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let unique = format!(
            "concord-mesh-dir-alias-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = TempDir(std::env::temp_dir().join(unique));
        let real_home = dir.0.join("real-home");
        std::fs::create_dir_all(&real_home).unwrap();
        #[cfg(unix)]
        let alias_home = {
            let link = dir.0.join("link-home");
            std::os::unix::fs::symlink(&real_home, &link).unwrap();
            link
        };
        #[cfg(not(unix))]
        let alias_home = real_home.clone();

        let alias_state = alias_home.join("ts-state");
        let canon_state = std::fs::canonicalize(&real_home).unwrap().join("ts-state");
        let cwd = std::env::current_dir().unwrap();
        let rel_state = {
            let mut rel = PathBuf::new();
            for _ in cwd.components().filter(|c| {
                matches!(
                    c,
                    std::path::Component::Normal(_) | std::path::Component::CurDir
                )
            }) {
                rel.push("..");
            }
            for comp in alias_state.components() {
                if let std::path::Component::Normal(part) = comp {
                    rel.push(part);
                }
            }
            rel
        };
        assert!(rel_state.is_relative());
        assert_ne!(rel_state, canon_state);

        let spec1 = stage_spec(
            &mesh,
            base_config(false),
            rel_state,
            vec![vec![1, 2, 3]],
            None,
        )
        .await;
        let slot1 = spec1.slot().clone();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec1)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !mesh.inner.active.load().is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        let mut cfg2 = base_config(false);
        cfg2.hostname = "laptop-slot-2".into();
        let spec2 = stage_spec(&mesh, cfg2, canon_state, vec![vec![1, 2, 3]], None).await;
        assert!(
            !slot1.same_slot(spec2.slot()),
            "different hostname must allocate a distinct TailnetSlot"
        );
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec2)).await,
            ReconcileOutcome::Applied
        );

        tokio::time::timeout(Duration::from_secs(2), async {
            while !drop_entered.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            spawned.load(Ordering::SeqCst),
            1,
            "canonical state_dir node B must wait for relative/symlinked slot's lifecycle receipt"
        );

        let _ = tx.send(());
        tokio::time::timeout(Duration::from_secs(2), async {
            while spawned.load(Ordering::SeqCst) < 2 || !mesh.inner.active.load().is_phase_running()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(dropped.load(Ordering::SeqCst), 1);

        mesh.stop().await;
        assert_eq!(dropped.load(Ordering::SeqCst), 2);
    }

    fn counting_mesh(tracked: &crate::testing::Tracked) -> (Arc<Mesh>, Arc<AtomicUsize>) {
        let spawned = Arc::new(AtomicUsize::new(0));
        let sp = spawned.clone();
        let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
            let sp = sp.clone();
            Box::pin(async move {
                sp.fetch_add(1, Ordering::SeqCst);
                let node = TestNode {
                    drop_entered: None,
                    drop_release: None,
                    dropped: Arc::new(AtomicUsize::new(0)),
                };
                Launch::spawn_with(start, &tasks, |_| Ok(stub_node(node))).map(|(launch, _)| launch)
            })
        });
        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        (mesh, spawned)
    }

    /// Leaves the candidate's slot in `Closing` once the old slot is revoked, so the slot
    /// refuses the transition the commit asks of it next.
    fn close_candidate_slot_before_publish(mesh: &Arc<Mesh>) -> Arc<Mutex<Option<u64>>> {
        let closing = Arc::new(Mutex::new(None));
        let seen = closing.clone();
        let tasks = mesh.tasks.clone();
        *lock(&mesh.inner.before_candidate_publish) = Some(Box::new(move |slot: &TailnetSlot| {
            let gen_env = GenerationEnv::new(test_env(), SockOpts::default());
            let (attempt, _, _) = Attempt::new(
                9_999,
                Arc::from(TAILSCALE),
                None,
                gen_env.env.clone(),
                &tasks,
            );
            let (started, deferred) = slot.apply_deferred(
                SlotEvent::Start(StartRequest {
                    attempt: attempt.clone(),
                    gen_env,
                    lease: StartLease::Current,
                }),
                None,
            );
            deferred.run();
            assert!(matches!(started, ApplyResult::Started { .. }));
            assert!(
                slot.declare_teardown(TeardownEvent::Admin {
                    target: ClosingTarget::Stopped,
                    reason: None,
                })
                .is_some()
            );
            *lock(&seen) = Some(attempt.id);
        }));
        closing
    }

    #[tokio::test]
    async fn a_close_that_ends_right_after_the_refusal_keeps_the_refusal() {
        let tracked = crate::testing::Tracked::new();
        let (mesh, _) = counting_mesh(&tracked);
        let spec_a = sample_spec(&mesh, true).await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::ConfigureStopped(spec_a))
                .await,
            ReconcileOutcome::Applied
        );
        let mut cfg_b = base_config(true);
        cfg_b.hostname = "node-b".into();
        let spec_b = stage_spec(&mesh, cfg_b, PathBuf::from("/tmp/ts-state-b"), vec![], None).await;
        let closing = close_candidate_slot_before_publish(&mesh);
        let seen = closing.clone();
        *lock(&mesh.inner.before_fault_commit) = Some(Box::new(move |slot: &TailnetSlot| {
            let attempt = lock(&seen).expect("the candidate's slot was closing");
            slot.finish_close_deferred(attempt).run();
        }));
        assert_eq!(
            mesh.reconcile(ReconcileGoal::ConfigureStopped(spec_b))
                .await,
            ReconcileOutcome::AppliedWithFault("stop refused")
        );
        assert_eq!(mesh.error().as_deref(), Some("stop refused"));
        mesh.stop().await;
    }

    async fn a_refused_candidate_is_made_current_and_started_later(target_running: bool) {
        let tracked = crate::testing::Tracked::new();
        let (mesh, spawned) = counting_mesh(&tracked);
        let spec_a = sample_spec(&mesh, true).await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::ConfigureStopped(spec_a))
                .await,
            ReconcileOutcome::Applied
        );
        let mut cfg_b = base_config(true);
        cfg_b.hostname = "node-b".into();
        let spec_b = stage_spec(&mesh, cfg_b, PathBuf::from("/tmp/ts-state-b"), vec![], None).await;
        let closing = close_candidate_slot_before_publish(&mesh);
        let goal = if target_running {
            ReconcileGoal::EnsureRunning(spec_b.clone())
        } else {
            ReconcileGoal::ConfigureStopped(spec_b.clone())
        };
        let outcome = mesh.reconcile(goal).await;
        assert!(lock(&closing).is_some(), "the candidate's slot was closing");
        assert!(
            matches!(outcome, ReconcileOutcome::AppliedWithFault(_)),
            "a refused transition after the revoke still commits: {outcome:?}"
        );
        assert!(
            lock(&mesh.inner.current)
                .spec
                .as_ref()
                .is_some_and(|current| current.same_slot(&spec_b)),
            "the candidate is current"
        );
        assert_eq!(spawned.load(Ordering::SeqCst), 0);

        let attempt = lock(&closing).expect("the candidate's slot was closing");
        spec_b.slot().finish_close_deferred(attempt).run();
        let refused = if target_running {
            "start refused"
        } else {
            "stop refused"
        };
        assert_eq!(mesh.error().as_deref(), Some(refused));

        let mut changes = spec_b.slot().watch();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::StartCurrent).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while spawned.load(Ordering::SeqCst) == 0 || !spec_b.slot().is_phase_running() {
                changes.changed().await.unwrap();
            }
        })
        .await
        .expect("StartCurrent starts the candidate");
        assert_eq!(mesh.error(), None, "the start cleared the fault");
        mesh.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_plan_keeps_its_candidate_current_until_it_is_applied() {
        let tracked = crate::testing::Tracked::new();
        let (mesh, _) = counting_mesh(&tracked);
        let spec_a = sample_spec(&mesh, true).await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::ConfigureStopped(spec_a))
                .await,
            ReconcileOutcome::Applied
        );
        let mut cfg_b = base_config(true);
        cfg_b.hostname = "node-b".into();
        let spec_b = stage_spec(&mesh, cfg_b, PathBuf::from("/tmp/ts-state-b"), vec![], None).await;
        let plan = mesh
            .prepare(ReconcileGoal::ConfigureStopped(spec_b.clone()))
            .await
            .unwrap();

        let mut clear = std::pin::pin!(mesh.reconcile(ReconcileGoal::Clear));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let first = Future::poll(clear.as_mut(), &mut cx);
        assert_eq!(plan.apply(), Committed::Applied);
        let cleared = match first {
            std::task::Poll::Ready(outcome) => outcome,
            std::task::Poll::Pending => clear.await,
        };
        assert_eq!(cleared, ReconcileOutcome::Applied);
        assert!(
            lock(&mesh.inner.current).spec.is_none(),
            "the Clear came after the plan"
        );
        mesh.stop().await;
    }

    #[tokio::test]
    async fn a_candidate_whose_slot_refuses_to_stop_is_still_made_current() {
        a_refused_candidate_is_made_current_and_started_later(false).await;
    }

    #[tokio::test]
    async fn a_candidate_whose_slot_refuses_to_start_is_still_made_current() {
        a_refused_candidate_is_made_current_and_started_later(true).await;
    }

    #[tokio::test]
    async fn stale_candidate_and_clear_interleaving_cannot_retire_newer_node() {
        let tracked = crate::testing::Tracked::new();
        let spawned = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        let (sp, dr) = (spawned.clone(), dropped.clone());
        let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
            let (sp, dr) = (sp.clone(), dr.clone());
            Box::pin(async move {
                sp.fetch_add(1, Ordering::SeqCst);
                let node = TestNode {
                    drop_entered: None,
                    drop_release: None,
                    dropped: dr,
                };
                Launch::spawn_with(start, &tasks, |_| Ok(stub_node(node))).map(|(launch, _)| launch)
            })
        });
        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);

        // Install A.
        let spec_a = sample_spec(&mesh, true).await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_a)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !mesh.inner.active.load().is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        // Stage a brand-new UNRETIRED candidate C (distinct identity) at A's epoch, then Clear +
        // install B before C is committed. Because C's slot is NOT retired, ONLY the epoch check
        // prevents C from retiring B and overwriting `current`!
        let mut cfg_stale = base_config(true);
        cfg_stale.hostname = "node-stale-c".into();
        let stale_c_run = stage_spec(
            &mesh,
            cfg_stale.clone(),
            PathBuf::from("/tmp/ts-state-stale-c"),
            vec![],
            None,
        )
        .await;
        let stale_c_stop = stage_spec(
            &mesh,
            cfg_stale,
            PathBuf::from("/tmp/ts-state-stale-c"),
            vec![],
            None,
        )
        .await;
        assert!(!stale_c_run.slot().is_retired());
        assert!(!stale_c_stop.slot().is_retired());
        assert_eq!(
            mesh.reconcile(ReconcileGoal::Clear).await,
            ReconcileOutcome::Applied
        );
        assert!(!mesh.configured());
        assert!(!mesh.running());
        // `StartCurrent` after `Clear` must be a no-op and spawn nothing.
        assert_eq!(
            mesh.reconcile(ReconcileGoal::StartCurrent).await,
            ReconcileOutcome::Applied
        );
        assert!(!mesh.running());
        assert_eq!(spawned.load(Ordering::SeqCst), 1);

        let mut cfg_b = base_config(true);
        cfg_b.hostname = "node-b".into();
        let spec_b = stage_spec(&mesh, cfg_b, PathBuf::from("/tmp/ts-state-b"), vec![], None).await;
        let slot_b = spec_b.slot().clone();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_b)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while spawned.load(Ordering::SeqCst) < 2 || !mesh.inner.active.load().is_phase_running()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        // Submitting stale unretired candidate C (both EnsureRunning and ConfigureStopped) MUST be
        // rejected as StaleCandidate by epoch check WITHOUT retiring B or altering current/active!
        assert!(!stale_c_run.slot().is_retired());
        assert!(!stale_c_stop.slot().is_retired());
        let epoch_before_reject = lock(&mesh.inner.current).epoch;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(stale_c_run))
                .await,
            ReconcileOutcome::StaleCandidate
        );
        assert_eq!(
            mesh.reconcile(ReconcileGoal::ConfigureStopped(stale_c_stop))
                .await,
            ReconcileOutcome::StaleCandidate
        );
        assert_eq!(
            lock(&mesh.inner.current).epoch,
            epoch_before_reject,
            "rejected candidates must never advance epoch"
        );
        assert!(
            mesh.inner.active.load().same_slot(&slot_b),
            "stale candidate must not replace active slot B"
        );
        assert!(
            !slot_b.is_retired(),
            "stale candidate must not retire slot B"
        );
        assert!(mesh.running());
        assert_eq!(spawned.load(Ordering::SeqCst), 2);

        // Even with a matching epoch, an explicitly retired candidate or retired installed slot
        // must be rejected by both `EnsureRunning` and `StartCurrent`.
        let mut cfg_c = base_config(true);
        cfg_c.hostname = "node-c".into();
        let retired_c =
            stage_spec(&mesh, cfg_c, PathBuf::from("/tmp/ts-state-c"), vec![], None).await;
        retired_c.slot().retire();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(retired_c))
                .await,
            ReconcileOutcome::StaleCandidate
        );
        assert!(mesh.inner.active.load().same_slot(&slot_b));
        assert_eq!(spawned.load(Ordering::SeqCst), 2);

        mesh.stop().await;
        slot_b.retire();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::StartCurrent).await,
            ReconcileOutcome::AppliedWithFault(START_REFUSED)
        );
        assert!(!mesh.running());
        assert_eq!(spawned.load(Ordering::SeqCst), 2);
        assert_eq!(dropped.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn parent_tasks_cancel_during_starting_transitions_slot_to_failed() {
        let tracked = crate::testing::Tracked::new();
        let starter_entered = Arc::new(tokio::sync::Notify::new());
        let entered = starter_entered.clone();
        let starter: NodeStarter = Arc::new(move |_start, _tasks, cancel| {
            let entered = entered.clone();
            Box::pin(async move {
                entered.notify_one();
                cancel.cancelled().await;
                Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"))
            })
        });
        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let spec = sample_spec(&mesh, true).await;
        let slot = spec.slot().clone();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), starter_entered.notified())
            .await
            .expect("StartTask did not enter starter");
        assert!(slot.is_phase_starting());

        // Cancel the parent `Tasks` token while `StartTask` is parked before `RegisterLaunch`:
        // `StartExitGuard` must finalize `Starting` into `Failed(StartCancelled)`, complete its
        // receipt, empty `TaskTracker`, and cause subsequent `prepare_same_slot_commit` to report `Ready`.
        tracked.token.cancel();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracked.tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("StartTask did not exit after parent cancel");
        assert!(!slot.is_running(), "slot must not stay stuck in Starting");
        assert_eq!(
            slot.failed_reason().as_deref(),
            Some("tailscale start cancelled")
        );
        let live = AtomicBool::new(true);
        assert!(matches!(
            slot.prepare_same_slot_commit(
                CommitTarget::Running,
                &live,
                &test_env(),
                &SockOpts::default(),
            ),
            crate::slot::SameSlotDecision::Ready
        ));
    }

    #[tokio::test]
    async fn cross_mesh_candidate_and_configure_stopped_after_stop_preserve_consistent_view() {
        let tracked = crate::testing::Tracked::new();
        let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
            Box::pin(async move {
                let node = TestNode {
                    drop_entered: None,
                    drop_release: None,
                    dropped: Arc::new(AtomicUsize::new(0)),
                };
                Launch::spawn_with(start, &tasks, |_| Ok(stub_node(node))).map(|(launch, _)| launch)
            })
        });
        let mesh1 = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter.clone());
        let mesh2 = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);

        // 1. Cross-Mesh boundary: candidate staged on `mesh2` at epoch 0 must be rejected by
        // `mesh1` even when `mesh1` also sits at epoch 0, without advancing `mesh1`'s epoch.
        let spec_from_m2_run = sample_spec(&mesh2, true).await;
        let spec_from_m2_stop = sample_spec(&mesh2, true).await;
        assert_eq!(lock(&mesh1.inner.current).epoch, 0);
        assert_eq!(
            mesh1
                .reconcile(ReconcileGoal::EnsureRunning(spec_from_m2_run))
                .await,
            ReconcileOutcome::StaleCandidate
        );
        assert_eq!(
            mesh1
                .reconcile(ReconcileGoal::ConfigureStopped(spec_from_m2_stop))
                .await,
            ReconcileOutcome::StaleCandidate
        );
        assert_eq!(lock(&mesh1.inner.current).epoch, 0);
        assert!(!mesh1.configured());

        // 2. Single-Mesh `Failed(A) -> stage(X) -> stop() -> ConfigureStopped(X)`:
        // `ConfigureStopped` must install X (retiring A) rather than retiring X and leaving
        // X's published claims/outbound orphaned!
        let spec_a = sample_spec(&mesh1, true).await;
        let slot_a = spec_a.slot().clone();
        assert_eq!(
            mesh1.reconcile(ReconcileGoal::EnsureRunning(spec_a)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !slot_a.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        slot_a.fail_active_for_test(ExitReason::GoFailed("boom".into()));
        assert!(slot_a.failed_reason().is_some());

        // Stage X while A is Failed -> creates distinct slot X.
        let spec_x = sample_spec(&mesh1, true).await;
        let slot_x = spec_x.slot().clone();
        assert!(!slot_a.same_slot(&slot_x));

        // Public `stop()` (`halt()` + `drained()`) is a no-op on Failed (preserves failure
        // reason until next reconcile/retire).
        mesh1.stop().await;
        assert!(slot_a.failed_reason().is_some());

        // `ConfigureStopped(X)` must install X as `current`/`active` and retire A.
        assert_eq!(
            mesh1
                .reconcile(ReconcileGoal::ConfigureStopped(spec_x))
                .await,
            ReconcileOutcome::Applied
        );
        assert!(
            mesh1.inner.active.load().same_slot(&slot_x),
            "ConfigureStopped must install candidate slot X"
        );
        assert!(
            !slot_x.is_retired(),
            "installed candidate slot X must not be retired"
        );
        assert!(slot_a.is_retired(), "superseded slot A must be retired");
    }

    #[tokio::test]
    async fn suffix_cache_rotation_evicts_history_and_isolates_identities() {
        let tracked = crate::testing::Tracked::new();
        let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
            Box::pin(async move {
                let node = TestNode {
                    drop_entered: None,
                    drop_release: None,
                    dropped: Arc::new(AtomicUsize::new(0)),
                };
                Launch::spawn_with(start, &tasks, |_| Ok(stub_node(node))).map(|(launch, _)| launch)
            })
        });
        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);

        // 1. Install ephemeral A and publish real Running netmap with suffix `a.internal`.
        let mut cfg_a = base_config(true);
        cfg_a.hostname = "node-a".into();
        let spec_a = stage_spec(
            &mesh,
            cfg_a.clone(),
            PathBuf::from("/tmp/ts-rot-a"),
            vec![],
            None,
        )
        .await;
        let slot_a = spec_a.slot().clone();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_a)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !slot_a.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let _ = slot_a.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"dns":{"forward":["a.internal"]}}"#,
            links: &[],
        });
        assert_eq!(slot_a.name("db.a.internal"), NameClaim::Yes);

        // 2. Rotate to ephemeral B and publish real Running netmap with suffix `b.internal`.
        let mut cfg_b = base_config(true);
        cfg_b.hostname = "node-b".into();
        let spec_b = stage_spec(
            &mesh,
            cfg_b.clone(),
            PathBuf::from("/tmp/ts-rot-b"),
            vec![],
            None,
        )
        .await;
        let slot_b = spec_b.slot().clone();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_b)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !slot_b.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let _ = slot_b.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"b","addrs":["100.64.0.2"]},"dns":{"forward":["b.internal"]}}"#,
            links: &[],
        });
        assert_eq!(slot_b.name("db.b.internal"), NameClaim::Yes);

        // 3. Switching from B to A adopts B's frozen claims (`b.internal`) on A; failing A before
        // `confirm` seals A (`Sealed`) holding BOTH `b.internal` and A's snapshot, and `StartCurrent`
        // cannot reopen a Sealed slot.
        slot_b.fail_active_for_test(ExitReason::GoFailed("b failed".into()));
        let spec_a2 = stage_spec(
            &mesh,
            cfg_a.clone(),
            PathBuf::from("/tmp/ts-rot-a"),
            vec![],
            None,
        )
        .await;
        let slot_a2 = spec_a2.slot().clone();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_a2)).await,
            ReconcileOutcome::Applied
        );
        assert_eq!(
            slot_a2.name("db.b.internal"),
            NameClaim::Guarded,
            "slot switch must adopt predecessor B's suffixes via FrozenClaims"
        );
        // Pre-failure same-identity candidate C acquires a lease on healthy Active slot_a2.
        let spec_c = stage_spec(
            &mesh,
            cfg_a.clone(),
            PathBuf::from("/tmp/ts-rot-a"),
            vec![],
            None,
        )
        .await;
        assert!(spec_c.slot().same_slot(&slot_a2));

        // Fail unconfirmed Handover slot_a2 -> Sealed immediately (ignoring staged lease C).
        slot_a2.fail_active_for_test(ExitReason::GoFailed("a2 handover failed".into()));
        assert!(slot_a2.is_sealed_terminal());
        assert_eq!(
            slot_a2.failed_reason().as_deref(),
            Some("a2 handover failed")
        );
        assert_eq!(
            slot_a2.name("db.b.internal"),
            NameClaim::Yes,
            "Sealed slot must keep adopted claims refused (NameClaim::Yes)"
        );
        assert_eq!(
            mesh.reconcile(ReconcileGoal::StartCurrent).await,
            ReconcileOutcome::AppliedWithFault(START_REFUSED),
            "StartCurrent must reject Sealed slot"
        );

        // Pre-failure candidate C reopens Sealed slot_a2 once, retaining the frozen claims.
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_c)).await,
            ReconcileOutcome::Applied
        );
        assert!(!slot_a2.is_sealed_terminal());
        assert_eq!(slot_a2.name("db.b.internal"), NameClaim::Guarded);

        // 4. `Clear` retires without adopting so a fresh stage after Clear holds nothing.
        assert_eq!(
            mesh.reconcile(ReconcileGoal::Clear).await,
            ReconcileOutcome::Applied
        );
        let staged_b_after_clear = mesh
            .stage(&cfg_b, Path::new("/tmp/ts-rot-b"), &[], None)
            .await
            .unwrap();
        assert_eq!(
            staged_b_after_clear.claims.name("db.b.internal"),
            NameClaim::No,
            "Clear must not adopt predecessor claims"
        );
    }

    #[tokio::test]
    async fn pre_poll_parent_cancel_finalizes_starting_and_completes_receipt() {
        let tracked = crate::testing::Tracked::new();
        let starter: NodeStarter = Arc::new(|_, _, _| {
            Box::pin(async {
                panic!("starter must not run when parent Tasks is already cancelled before spawn");
            })
        });
        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let spec = sample_spec(&mesh, true).await;
        let slot = spec.slot().clone();

        // Cancel parent `Tasks` BEFORE `reconcile(EnsureRunning)` spawns `run_start` so
        // `run_until_cancelled_owned` drops the unpolled future immediately.
        tracked.token.cancel();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while slot.is_running() || !tracked.tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("pre-poll cancelled StartTask left slot stuck in Starting");
        assert_eq!(
            slot.failed_reason().as_deref(),
            Some("tailscale start cancelled")
        );
        // `prepare_same_slot_commit` must report `Ready` (not `Kept`) on the failed slot, and
        // `mesh.stop()` must converge immediately without spinning on a false/closed receipt.
        let live = AtomicBool::new(true);
        assert!(matches!(
            slot.prepare_same_slot_commit(
                CommitTarget::Running,
                &live,
                &test_env(),
                &SockOpts::default(),
            ),
            crate::slot::SameSlotDecision::Ready
        ));
        tokio::time::timeout(Duration::from_secs(2), mesh.stop())
            .await
            .expect("mesh.stop() spun on receipt after pre-poll cancel");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn parent_cancel_during_node_start_finalizes_slot_and_drops_node() {
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let tracked = crate::testing::Tracked::new();
        let parent_token = tracked.token.clone();
        let node_dropped = Arc::new(AtomicBool::new(false));
        let dropped_for_starter = node_dropped.clone();
        // Simulates synchronous `Node::start` returning a live node AFTER parent `Tasks` was
        // cancelled mid-start (so `Launch::spawn_with`'s supervisor is dropped pre-poll AND
        // `run_start` observes `task.cancel.is_cancelled()`).
        let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
            let parent_token = parent_token.clone();
            let dropped = dropped_for_starter.clone();
            Box::pin(async move {
                Launch::spawn_with(start, &tasks, |_| {
                    parent_token.cancel();
                    Ok(ManagedNode::Stub {
                        _guard: Box::new(DropFlag(dropped)),
                        sent_packets: None,
                        dns: None,
                    })
                })
                .map(|(launch, _)| launch)
            })
        });
        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let spec = sample_spec(&mesh, true).await;
        let slot = spec.slot().clone();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec)).await,
            ReconcileOutcome::Applied
        );

        tokio::time::timeout(Duration::from_secs(2), async {
            while slot.is_running()
                || !node_dropped.load(Ordering::SeqCst)
                || !tracked.tracker.is_empty()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("cancel during Node::start leaked node or left slot non-terminal");
        assert!(slot.failed_reason().is_some());
        tokio::time::timeout(Duration::from_secs(2), mesh.stop())
            .await
            .expect("mesh.stop() hung after cancel during Node::start");
    }

    #[tokio::test]
    async fn closed_false_receipt_is_evicted_without_spinning() {
        // 1. Drive `Mesh::stop()` directly (which scans via `all_pending()`) WITHOUT calling
        // `snapshot()` first, so any regression in `all_pending()` eviction is caught directly.
        let tracked = crate::testing::Tracked::new();
        let starter: NodeStarter =
            Arc::new(|_, _, _| Box::pin(async { Err(io::Error::other("unused")) }));
        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let dir = Path::new("/tmp/ts-closed-false-receipt");
        let closed_tracker = || {
            let tracker = tokio_util::task::TaskTracker::new();
            tracker.close();
            tracker
        };
        let (tx_stop, rx_stop) = watch::channel(false);
        mesh.inner.receipts.record(
            dir,
            crate::slot::LifecycleReceipt::new(rx_stop, closed_tracker()),
        );
        drop(tx_stop);
        tokio::time::timeout(Duration::from_secs(1), mesh.stop())
            .await
            .expect("Mesh::stop() spun on closed false receipt via all_pending()");
        assert!(mesh.inner.receipts.all_pending().is_empty());

        // 2. Separately verify `snapshot()` and `wait_draining()` evict a closed false receipt.
        let receipts = DirReceipts::default();
        let (tx, rx) = watch::channel(false);
        receipts.record(
            dir,
            crate::slot::LifecycleReceipt::new(rx.clone(), closed_tracker()),
        );
        assert_eq!(receipts.snapshot(dir).len(), 1);
        drop(tx);
        assert!(
            receipts.snapshot(dir).is_empty(),
            "closed false receipt must be evicted by snapshot()"
        );
        receipts.record(
            dir,
            crate::slot::LifecycleReceipt::new(rx.clone(), closed_tracker()),
        );
        let cancel = CancellationToken::new();
        let admit_res = tokio::time::timeout(Duration::from_secs(1), receipts.admit(dir, &cancel))
            .await
            .expect("DirReceipts::admit spun on closed false receipt");
        assert_eq!(admit_res, crate::slot_view::AdmitResult::Ready);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stage_and_netmap_perform_zero_file_io_under_current_or_slot_locks() {
        use crate::remembered::testing::MemoryFile;

        struct LockCheckFile {
            inner: MemoryFile,
            mesh: Mutex<Option<Arc<Mesh>>>,
            slot: Mutex<Option<TailnetSlot>>,
            reads: AtomicUsize,
            writes: AtomicUsize,
            lock_held_during_io: AtomicBool,
            written_notify: Arc<tokio::sync::Notify>,
        }

        impl LockCheckFile {
            fn check_unlocked(&self) {
                if let Some(mesh) = lock(&self.mesh).as_ref()
                    && mesh.inner.current.try_lock().is_err()
                {
                    self.lock_held_during_io.store(true, Ordering::SeqCst);
                }
                if let Some(slot) = lock(&self.slot).as_ref()
                    && !slot.try_lock_state_available()
                {
                    self.lock_held_during_io.store(true, Ordering::SeqCst);
                }
            }
        }

        impl StateFile for LockCheckFile {
            fn read(&self) -> io::Result<Option<Vec<u8>>> {
                self.reads.fetch_add(1, Ordering::SeqCst);
                self.check_unlocked();
                self.inner.read()
            }

            fn replace(&self, content: &[u8]) -> io::Result<()> {
                self.writes.fetch_add(1, Ordering::SeqCst);
                self.check_unlocked();
                let res = self.inner.replace(content);
                self.written_notify.notify_waiters();
                res
            }

            fn remove(&self) -> io::Result<()> {
                self.writes.fetch_add(1, Ordering::SeqCst);
                self.check_unlocked();
                let res = self.inner.remove();
                self.written_notify.notify_waiters();
                res
            }
        }

        let tracked = crate::testing::Tracked::new();
        let starter: NodeStarter = Arc::new(|start, tasks, _cancel| {
            Box::pin(async move {
                Launch::spawn_with(start, &tasks, |_| {
                    Ok(ManagedNode::Stub {
                        _guard: Box::new(()),
                        sent_packets: None,
                        dns: None,
                    })
                })
                .map(|(launch, _)| launch)
            })
        });
        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let written_notify = Arc::new(tokio::sync::Notify::new());
        let spy = Arc::new(LockCheckFile {
            inner: MemoryFile::default(),
            mesh: Mutex::new(Some(mesh.clone())),
            slot: Mutex::new(None),
            reads: AtomicUsize::new(0),
            writes: AtomicUsize::new(0),
            lock_held_during_io: AtomicBool::new(false),
            written_notify: written_notify.clone(),
        });
        *lock(&spy.inner.content) = Some(br#"["seed.internal"]"#.to_vec());

        // 1. `stage` reads `StateFile` OFF `current` lock.
        let staged = mesh
            .stage(
                &base_config(false),
                Path::new("/tmp/ts-lock-free-io"),
                &[],
                Some(spy.clone()),
            )
            .await
            .unwrap();
        let spec = staged.token.into_spec(test_env(), SockOpts::default());
        let slot = spec.slot().clone();
        *lock(&spy.slot) = Some(slot.clone());
        assert_eq!(spy.reads.load(Ordering::SeqCst), 1);
        assert!(
            !spy.lock_held_during_io.load(Ordering::SeqCst),
            "Remembered::load ran while holding Mesh::current lock"
        );

        // 2. `reconcile(EnsureRunning)` + `stop` + `StartCurrent` perform ZERO additional reads!
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !slot.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(spy.reads.load(Ordering::SeqCst), 1);

        // 3. `SlotEvent::Netmap` commits in-memory state under `slot` lock and dispatches
        // `StateFile::replace` OFF `slot` lock on a blocking worker!
        let notified = written_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"dns":{"forward":["live.internal"]}}"#,
            links: &[],
        });
        tokio::time::timeout(Duration::from_secs(2), notified)
            .await
            .expect("deferred SuffixWrite did not commit off-lock");
        assert!(spy.writes.load(Ordering::SeqCst) >= 1);
        assert!(
            !spy.lock_held_during_io.load(Ordering::SeqCst),
            "StateFile::replace ran while holding Mesh::current or SlotInner.state lock"
        );

        // 4. `mesh.stop()` resets the generation purely in memory (zero `StateFile::read`).
        mesh.stop().await;
        assert_eq!(
            spy.reads.load(Ordering::SeqCst),
            1,
            "Stop(Reset) must preserve loaded suffixes in memory without reading disk under lock"
        );
        assert!(!spy.lock_held_during_io.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn clear_interleaving_blocks_concurrent_candidate_and_verifies_unified_slot_ownership() {
        use concord_common::{Address, DialCx, Initiator};

        let tracked = crate::testing::Tracked::new();
        let starter: NodeStarter = Arc::new(|start, tasks, _cancel| {
            Box::pin(async move {
                Launch::spawn_with(start, &tasks, |_| {
                    Ok(ManagedNode::Stub {
                        _guard: Box::new(()),
                        sent_packets: None,
                        dns: None,
                    })
                })
                .map(|(launch, _)| launch)
            })
        });
        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);

        // Install A first and retain its outbound to prove retirement later.
        let mut cfg_a = base_config(true);
        cfg_a.hostname = "node-a".into();
        let staged_a = mesh
            .stage(&cfg_a, Path::new("/tmp/ts-clear-a"), &[], None)
            .await
            .unwrap();
        let outbound_a = staged_a.outbound;
        let spec_a = staged_a.token.into_spec(test_env(), SockOpts::default());
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_a)).await,
            ReconcileOutcome::Applied
        );

        // Stage candidate B at epoch 1 BEFORE `Clear` begins.
        let mut cfg_b = base_config(true);
        cfg_b.hostname = "node-b".into();
        let spec_b = stage_spec(&mesh, cfg_b, PathBuf::from("/tmp/ts-clear-b"), vec![], None).await;

        // Hold `Clear` between retiring A and publishing the empty slot (still under `current`
        // lock!) and verify:
        // 1. `active.store(...)` itself runs strictly while `Mesh::Inner.current` is held
        //    (catches unlocking even AFTER `clear_before_publish` and BEFORE `active.store`).
        // 2. Neither pre-Clear B (`reconcile`) nor post-Clear C (full `stage -> reconcile`)
        //    finishes before release: B waits for Clear's commit right, C for `Mesh::Inner.current`.
        let store_lock_checked = Arc::new(AtomicUsize::new(0));
        let store_mesh = mesh.clone();
        let store_checked = store_lock_checked.clone();
        *lock(&mesh.inner.on_active_store) = Some(Arc::new(move || {
            assert_eq!(
                *lock(&store_mesh.inner.current_lock_owner),
                Some(std::thread::current().id()),
                "inner.active.store ran without THIS thread holding Mesh::Inner.current lock"
            );
            store_checked.fetch_add(1, Ordering::SeqCst);
        }));

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *lock(&mesh.inner.clear_before_publish) = Some((entered_tx, release_rx));

        let (contended_tx, contended_rx) = std::sync::mpsc::channel::<()>();
        let contended_tx = Mutex::new(contended_tx);
        let contended: HookCallback = Arc::new(move || {
            let _ = lock(&contended_tx).send(());
        });
        *lock(&mesh.inner.on_current_lock_contended) = Some(contended);

        let clear_mesh = mesh.clone();
        let rt = tokio::runtime::Handle::current();
        let clear_thread = std::thread::spawn({
            let rt = rt.clone();
            move || rt.block_on(clear_mesh.reconcile(ReconcileGoal::Clear))
        });
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Clear did not pause between retire and publish");

        let b_mesh = mesh.clone();
        let b_done = Arc::new(AtomicBool::new(false));
        let b_done_flag = b_done.clone();
        let b_thread = std::thread::spawn(move || {
            let res = rt.block_on(b_mesh.reconcile(ReconcileGoal::EnsureRunning(spec_b)));
            b_done_flag.store(true, Ordering::SeqCst);
            res
        });

        let c_mesh = mesh.clone();
        let c_done = Arc::new(AtomicBool::new(false));
        let c_done_flag = c_done.clone();
        let c_task = tokio::spawn(async move {
            let mut cfg_c = base_config(true);
            cfg_c.hostname = "node-c".into();
            let staged_c = c_mesh
                .stage(&cfg_c, Path::new("/tmp/ts-clear-c"), &[], None)
                .await
                .unwrap();
            let claims_c = staged_c.claims;
            let outbound_c = staged_c.outbound;
            let spec_c = staged_c.token.into_spec(test_env(), SockOpts::default());
            let slot_c = spec_c.slot().clone();
            let res = c_mesh.reconcile(ReconcileGoal::EnsureRunning(spec_c)).await;
            c_done_flag.store(true, Ordering::SeqCst);
            (res, claims_c, outbound_c, slot_c)
        });

        contended_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("C's stage never waited behind Clear");
        assert!(
            !b_done.load(Ordering::SeqCst),
            "concurrent EnsureRunning(B) slipped past Clear before empty slot published"
        );
        assert!(
            !c_done.load(Ordering::SeqCst),
            "concurrent stage->reconcile(C) completed before Clear published empty slot"
        );

        let _ = release_tx.send(());
        assert_eq!(clear_thread.join().unwrap(), ReconcileOutcome::Applied);
        *lock(&mesh.inner.on_current_lock_contended) = None;
        assert_eq!(
            b_thread.join().unwrap(),
            ReconcileOutcome::StaleCandidate,
            "B staged before Clear must be rejected after Clear completes"
        );
        let (c_res, claims_c, outbound_c, slot_c) =
            tokio::time::timeout(Duration::from_secs(2), c_task)
                .await
                .expect("post-Clear stage->reconcile(C) hung")
                .unwrap();
        assert_eq!(c_res, ReconcileOutcome::Applied);
        assert!(
            store_lock_checked.load(Ordering::SeqCst) >= 2,
            "on_active_store hook must verify lock ownership on Clear and C commit"
        );
        *lock(&mesh.inner.on_active_store) = None;
        tokio::time::timeout(Duration::from_secs(2), async {
            while !slot_c.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        let current_slot = lock(&mesh.inner.current)
            .spec
            .as_ref()
            .expect("C installed")
            .slot()
            .clone();
        let active_slot = (**mesh.inner.active.load()).clone();
        assert!(current_slot.same_slot(&slot_c));
        assert!(active_slot.same_slot(&slot_c));
        let _ = slot_c.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"c","addrs":["100.64.0.3"]},"dns":{"forward":["c.internal"]}}"#,
            links: &[],
        });
        assert_eq!(claims_c.name("svc.c.internal"), NameClaim::Yes);
        assert_eq!(mesh.name("svc.c.internal"), NameClaim::Yes);

        // Verify actual slot ownership of BOTH `outbound_a` (retired) AND `outbound_c` (slot_c),
        // not merely `info().name`: fail `slot_c` with a unique sentinel reason and assert
        // `outbound_c.connect` surfaces that exact sentinel while `outbound_a` reports retired.
        slot_c.fail_active_for_test(ExitReason::StartFailed("slot-c-unique-sentinel".into()));
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let dst = Address::new("100.64.0.3", 80);
        let err_a = outbound_a.connect(&cx, &dst).await.err().unwrap();
        assert!(
            err_a.to_string().contains("generation was replaced"),
            "outbound_a must belong to retired slot A, got: {err_a}"
        );
        let err_c = outbound_c.connect(&cx, &dst).await.err().unwrap();
        assert!(
            err_c.to_string().contains("slot-c-unique-sentinel"),
            "outbound_c must belong to slot C, got: {err_c}"
        );
        mesh.stop().await;
    }

    #[tokio::test]
    async fn start_error_missing_rx_ring_transitions_slot_to_failed() {
        let tracked = crate::testing::Tracked::new();
        let starter: NodeStarter = Arc::new(|_, _, _| {
            Box::pin(async {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the Tailscale library did not provide an RX ring",
                ))
            })
        });
        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let spec = sample_spec(&mesh, true).await;
        let slot = spec.slot().clone();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while slot.is_running() || slot.failed_reason().is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("missing RX ring StartError did not fail slot");
        assert!(
            slot.failed_reason()
                .as_deref()
                .is_some_and(|why| why.contains("RX ring"))
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sync_launch_spawn_cancel_waits_for_old_node_stop_on_both_mesh_stop_and_second_start() {
        use concord_tsnet::{StubFfiHooks, clear_stub_library_hooks, install_stub_library};

        struct ClearHooks;
        impl Drop for ClearHooks {
            fn drop(&mut self) {
                clear_stub_library_hooks();
            }
        }

        let start_calls = Arc::new(AtomicUsize::new(0));
        let stop_calls = Arc::new(AtomicUsize::new(0));
        let (start1_entered_tx, start1_entered_rx) = std::sync::mpsc::channel();
        let (start1_release_tx, start1_release_rx) = std::sync::mpsc::channel();
        let (stop1_entered_tx, stop1_entered_rx) = std::sync::mpsc::channel();
        let (stop1_release_tx, stop1_release_rx) = std::sync::mpsc::channel();
        let (start3_entered_tx, start3_entered_rx) = std::sync::mpsc::channel();
        let (start3_release_tx, start3_release_rx) = std::sync::mpsc::channel();
        let (stop3_entered_tx, stop3_entered_rx) = std::sync::mpsc::channel();
        let (stop3_release_tx, stop3_release_rx) = std::sync::mpsc::channel();

        let start1_rel = Mutex::new(Some(start1_release_rx));
        let stop1_rel = Mutex::new(Some(stop1_release_rx));
        let start3_rel = Mutex::new(Some(start3_release_rx));
        let stop3_rel = Mutex::new(Some(stop3_release_rx));
        let start_calls_cb = start_calls.clone();
        let stop_calls_cb = stop_calls.clone();

        let lib = install_stub_library(StubFfiHooks {
            on_start: Arc::new(move |_| {
                let n = start_calls_cb.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    let _ = start1_entered_tx.send(());
                    if let Some(rx) = lock(&start1_rel).take() {
                        let _ = rx.recv_timeout(Duration::from_secs(5));
                    }
                } else if n == 3 {
                    let _ = start3_entered_tx.send(());
                    if let Some(rx) = lock(&start3_rel).take() {
                        let _ = rx.recv_timeout(Duration::from_secs(5));
                    }
                }
            }),
            on_stop: Arc::new(move |_| {
                let n = stop_calls_cb.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    let _ = stop1_entered_tx.send(());
                    if let Some(rx) = lock(&stop1_rel).take() {
                        let _ = rx.recv_timeout(Duration::from_secs(5));
                    }
                } else if n == 3 {
                    let _ = stop3_entered_tx.send(());
                    if let Some(rx) = lock(&stop3_rel).take() {
                        let _ = rx.recv_timeout(Duration::from_secs(5));
                    }
                }
            }),
        })
        .expect("stub tsnet library");
        let _clear = ClearHooks;

        // Starter calls REAL production `Launch::spawn(start, lib, &tasks)` -> `Node::start` ->
        // `ManagedNode::Real(node)` -> `cts_stop`!
        let starter: NodeStarter = Arc::new(move |start, tasks, cancel| {
            Box::pin(async move {
                if cancel.is_cancelled() {
                    return Err(io::Error::from(io::ErrorKind::Interrupted));
                }
                Launch::spawn(start, lib, &tasks)
            })
        });

        let tracked = crate::testing::Tracked::new();
        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let dir = PathBuf::from("/tmp/ts-sync-ffi-cancel-dir");

        // Observe every `watch::Receiver<bool>` channel polled Pending by `wait_stopped`
        // (covers BOTH same-dir `run_start` admission AND `Mesh::drained()` without timer sleeps).
        let (wait_rx_tx, wait_rx_rx) = std::sync::mpsc::channel::<watch::Receiver<bool>>();
        let wait_rx_tx = Mutex::new(wait_rx_tx);
        mesh.set_on_wait_draining_hook(Some(Arc::new(move |rx| {
            let _ = lock(&wait_rx_tx).send(rx.clone());
        })));

        // Case A: While node 1 is inside synchronous `cts_start`, stage + commit node 2 on the SAME
        // canonical state_dir (different hostname). `stage(cfg2)` is side-effect-free; `reconcile`
        // retires node 1 and node 2's `run_start` MUST poll Pending in `DirReceipts::admit` on node
        // 1's lifecycle receipt until `cts_stop(1)` finishes!
        let mut cfg1 = base_config(false);
        cfg1.hostname = "sync-node-1".into();
        let spec1 = stage_spec(&mesh, cfg1, dir.clone(), vec![], None).await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec1)).await,
            ReconcileOutcome::Applied
        );
        start1_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("node 1 did not enter cts_start");
        let start1_rx = mesh
            .active_starting_receipt()
            .expect("node 1 starting receipt missing");

        let mut cfg2 = base_config(false);
        cfg2.hostname = "sync-node-2".into();
        let spec2 = stage_spec(&mesh, cfg2, dir.clone(), vec![], None).await;
        let slot2 = spec2.slot().clone();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec2)).await,
            ReconcileOutcome::Applied
        );

        // Wait until slot2's `run_start` has parked Pending on `start1_rx` in `DirReceipts::admit`.
        let polled_start1 = wait_rx_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("slot2 admission did not poll node 1 starting receipt");
        assert!(polled_start1.same_channel(&start1_rx));

        // Release `cts_start(1)`: Launch::spawn installs node 1 into the attempt's sole
        // `CloseTicket`, so `start1_rx` stays Pending while `cts_stop(1)` is blocked and
        // slot2 remains parked on that exact receipt.
        let _ = start1_release_tx.send(());
        stop1_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("cancelled node 1 did not enter cts_stop");
        assert!(!*start1_rx.borrow());
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            start_calls.load(Ordering::SeqCst),
            1,
            "node 2 must not start Go before cancelled sync-start node 1 finishes cts_stop"
        );

        let _ = stop1_release_tx.send(());
        tokio::time::timeout(Duration::from_secs(2), async {
            while start_calls.load(Ordering::SeqCst) < 2 || !slot2.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("node 2 did not start after node 1 cts_stop completed");
        mesh.stop().await;
        assert_eq!(stop_calls.load(Ordering::SeqCst), 2);
        assert!(
            tracked.tracker.is_empty(),
            "Mesh::stop() returned before node 2 tasks exited parent tracker"
        );

        // Case B: While node 3 is inside synchronous `cts_start`, call `mesh.stop()`.
        // Verify `mesh.stop()` ACTUALLY polls Pending on node 3's close receipt, AND at the
        // EXACT moment `mesh.stop()` returns, `cts_stop` AND parent tracker are ALREADY drained!
        while wait_rx_rx.try_recv().is_ok() {}
        let mut cfg3 = base_config(false);
        cfg3.hostname = "sync-node-3".into();
        let spec3 = stage_spec(&mesh, cfg3, dir, vec![], None).await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec3)).await,
            ReconcileOutcome::Applied
        );
        start3_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("node 3 did not enter cts_start");
        let start3_rx = mesh
            .active_starting_receipt()
            .expect("node 3 starting receipt missing");

        let stop_task = tokio::spawn({
            let mesh = mesh.clone();
            async move { mesh.stop().await }
        });
        let polled_start3 = wait_rx_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Mesh::stop() did not poll node 3 starting receipt");
        assert!(polled_start3.same_channel(&start3_rx));
        assert!(!stop_task.is_finished());

        let _ = start3_release_tx.send(());
        stop3_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("cancelled node 3 did not enter cts_stop");
        assert!(!*start3_rx.borrow());
        assert!(
            !stop_task.is_finished(),
            "Mesh::stop() returned before cancelled sync-start node 3 finished cts_stop"
        );
        let _ = stop3_release_tx.send(());
        tokio::time::timeout(Duration::from_secs(2), stop_task)
            .await
            .expect("Mesh::stop() did not finish after cts_stop completed")
            .unwrap();
        mesh.set_on_wait_draining_hook(None);
        assert_eq!(stop_calls.load(Ordering::SeqCst), 3);
        assert!(
            tracked.tracker.is_empty(),
            "Mesh::stop() returned while node 3 tasks were still present in parent tracker"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn parent_cancel_during_starting_accepted_register_records_close_receipt_before_start_completes()
     {
        let tracked = crate::testing::Tracked::new();
        let dir = PathBuf::from("/tmp/ts-starting-parent-cancel-accepted");
        let canonical = canonical_dir_key(&dir);
        let dropped = Arc::new(AtomicUsize::new(0));
        let drop_entered = Arc::new(AtomicBool::new(false));
        let (drop_tx, drop_rx) = std::sync::mpsc::channel::<()>();
        let drop_gate = Arc::new(Mutex::new(Some(drop_rx)));

        let receipts = DirReceipts::default();
        let slot = TailnetSlot::for_test(
            Arc::new(Tailnet::ephemeral()),
            canonical.clone(),
            receipts.clone(),
            tracked.tasks.clone(),
        );
        let gen_env = GenerationEnv::new(test_env(), SockOpts::default());
        let (mut attempt, node_tasks, node_tracker) = Attempt::new_for_unit(1, &tracked.tasks);
        let ApplyResult::Started { generation, .. } = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: gen_env.clone(),
            lease: StartLease::Current,
        })) else {
            panic!("expected Started");
        };
        assert_eq!(generation, 1);
        attempt.generation = generation;
        let exit = AttemptExit::for_start(
            slot.clone(),
            attempt.clone(),
            node_tasks.clone(),
            node_tracker,
        );

        let start = Start {
            name: Arc::from("Tailscale"),
            config: String::new(),
            gen_env,
            slot: slot.clone(),
            attempt: attempt.clone(),
            exit: Arc::new(Mutex::new(Some(exit))),
            platform: test_platform(),
            version: concord_common::IpVersion::Dual,
        };
        let node = TestNode {
            drop_entered: Some(drop_entered.clone()),
            drop_release: Some(drop_gate.clone()),
            dropped: dropped.clone(),
        };
        let (launch, _bridge) =
            Launch::spawn_with(start, &node_tasks, |_| Ok(stub_node(node))).unwrap();
        let attempt_rx = attempt.receipt.done.clone();

        // Cancel `attempt.stop` while `slot` is STILL `Starting` and BEFORE `supervise` is polled
        // on this current-thread runtime, then execute `RegisterLaunch`.
        attempt.stop.cancel();
        let res = slot.apply(SlotEvent::RegisterLaunch {
            id: 1,
            generation,
            launch,
        });
        assert!(
            matches!(res, ApplyResult::Applied),
            "expected accepted RegisterLaunch while slot is Starting, got {res:?}"
        );
        assert!(slot.is_phase_running());
        assert!(!*attempt_rx.borrow());

        // Now yield so `supervise` cancels via `AttemptExit`, records the unified receipt in
        // `DirReceipts`, and dispatches `CloseTicket`; verify `wait_stopped` polls Pending on
        // that exact receipt until `TestNode::drop` completes and the node tracker empties.
        let (wait_rx_tx, wait_rx_rx) = std::sync::mpsc::channel::<watch::Receiver<bool>>();
        let wait_rx_tx = Mutex::new(wait_rx_tx);
        receipts.set_on_wait_draining(Some(Arc::new(move |rx| {
            let _ = lock(&wait_rx_tx).send(rx.clone());
        })));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !drop_entered.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("AttemptExit did not dispatch TestNode::drop");
        let recorded = receipts.snapshot(&canonical);
        assert!(
            recorded
                .iter()
                .any(|r| r.done.same_channel(&attempt_rx) && !*r.done.borrow()),
            "AttemptExit must record the unified attempt receipt while TestNode::drop is pending"
        );
        let wait_receipts = receipts.clone();
        let wait_task = tokio::spawn(async move {
            wait_stopped(wait_receipts.all_pending(), Some(&wait_receipts)).await;
        });

        let polled = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(rx) = wait_rx_rx.try_recv() {
                    return rx;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("wait_stopped did not poll Pending on recorded close receipt");
        assert!(polled.same_channel(&attempt_rx));
        assert!(!*polled.borrow());
        assert!(!wait_task.is_finished());

        let _ = drop_tx.send(());
        tokio::time::timeout(Duration::from_secs(2), wait_task)
            .await
            .expect("wait_stopped did not finish after node drop")
            .unwrap();
        receipts.set_on_wait_draining(None);
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert!(tracked.tracker.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn suffix_store_persists_in_order_across_generations_and_slots_retries_failures_and_clears()
     {
        use crate::remembered::testing::MemoryFile;

        struct GateFile {
            inner: MemoryFile,
            block_next: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
            replace_count: AtomicUsize,
        }

        impl StateFile for GateFile {
            fn read(&self) -> io::Result<Option<Vec<u8>>> {
                self.inner.read()
            }

            fn replace(&self, content: &[u8]) -> io::Result<()> {
                self.replace_count.fetch_add(1, Ordering::SeqCst);
                let gate = lock(&self.block_next).take();
                if let Some((entered, release)) = gate {
                    let _ = entered.send(());
                    release
                        .recv_timeout(Duration::from_secs(5))
                        .expect("GateFile::replace release timed out");
                }
                self.inner.replace(content)
            }

            fn remove(&self) -> io::Result<()> {
                let gate = lock(&self.block_next).take();
                if let Some((entered, release)) = gate {
                    let _ = entered.send(());
                    release
                        .recv_timeout(Duration::from_secs(5))
                        .expect("GateFile::remove release timed out");
                }
                self.inner.remove()
            }
        }

        let tracked = crate::testing::Tracked::new();
        let starter: NodeStarter = Arc::new(|start, tasks, _cancel| {
            Box::pin(async move {
                Launch::spawn_with(start, &tasks, |_| {
                    Ok(ManagedNode::Stub {
                        _guard: Box::new(()),
                        sent_packets: None,
                        dns: None,
                    })
                })
                .map(|(launch, _)| launch)
            })
        });
        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let (write_res_tx, write_res_rx) = std::sync::mpsc::channel::<bool>();
        let write_res_tx = Mutex::new(write_res_tx);
        mesh.set_on_suffix_write_result_hook(Some(Arc::new(move |ok| {
            let _ = lock(&write_res_tx).send(ok);
        })));

        // 0. Staging & dropping multiple different directories without installing leaves ZERO
        // retained entries in `SuffixStores` (Weak lifecycle, no unbounded accumulation).
        for idx in 0..5 {
            let tmp_file = Arc::new(MemoryFile::default());
            let mut tmp_cfg = base_config(false);
            tmp_cfg.hostname = format!("ephemeral-stage-{idx}");
            let staged = mesh
                .stage(
                    &tmp_cfg,
                    &PathBuf::from(format!("/tmp/ts-unstaged-{idx}")),
                    &[],
                    Some(tmp_file),
                )
                .await
                .unwrap();
            drop(staged);
            assert_eq!(
                mesh.lock_current().dirs.live_count(),
                0,
                "un-installed staged candidate must not retain a SuffixStore in registry"
            );
        }

        let dir = PathBuf::from("/tmp/ts-suffix-cross-gen");
        let file = Arc::new(GateFile {
            inner: MemoryFile::default(),
            block_next: Mutex::new(None),
            replace_count: AtomicUsize::new(0),
        });
        *lock(&file.inner.content) = Some(br#"["disk-old.example"]"#.to_vec());

        // 1. Order 1 (old write ALREADY inside I/O): gen 1 blocks inside `replace`, gen 2 queues
        // ["gen2.example"] which MUST wait for gen 1's I/O to finish before running, then prevail.
        let mut cfg1 = base_config(false);
        cfg1.hostname = "suf-1".into();
        let spec1 = stage_spec(&mesh, cfg1.clone(), dir.clone(), vec![], Some(file.clone())).await;
        let slot1 = spec1.slot().clone();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec1)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !slot1.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        let (w1_entered_tx, w1_entered_rx) = std::sync::mpsc::channel();
        let (w1_release_tx, w1_release_rx) = std::sync::mpsc::channel();
        *lock(&file.block_next) = Some((w1_entered_tx, w1_release_rx));
        let _ = slot1.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"dns":{"forward":["gen1.example"]}}"#,
            links: &[],
        });
        w1_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("gen1 suffix write did not enter StateFile::replace");
        assert_eq!(file.replace_count.load(Ordering::SeqCst), 1);

        mesh.stop().await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::StartCurrent).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !slot1.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let (w2_contended_tx, w2_contended_rx) = std::sync::mpsc::channel();
        slot1
            .suffix_store()
            .set_io_lock_contended(Some(Box::new(move || {
                let _ = w2_contended_tx.send(());
            })));
        assert!(matches!(
            slot1.apply(SlotEvent::Netmap {
                generation: 2,
                json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"dns":{"forward":["gen2.example"]}}"#,
                links: &[],
            }),
            ApplyResult::Applied
        ));
        w2_contended_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("gen2 suffix worker did not hit WouldBlock on SuffixStore::io_lock");
        assert_eq!(
            file.replace_count.load(Ordering::SeqCst),
            1,
            "new write must wait on io_lock while old write is inside replace I/O"
        );
        w1_release_tx.send(()).unwrap();
        assert!(write_res_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert!(write_res_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert_eq!(
            lock(&file.inner.content).as_deref(),
            Some(br#"["gen2.example"]"#.as_slice())
        );

        // 2. Disk fails on ["retry.example"] -> real failure event observed, committed version
        // remains ["gen2.example"], gen 3 retries identical ["retry.example"] after recovery!
        file.inner.broken.store(true, Ordering::SeqCst);
        assert!(matches!(
            slot1.apply(SlotEvent::Netmap {
                generation: 2,
                json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"dns":{"forward":["retry.example"]}}"#,
                links: &[],
            }),
            ApplyResult::Applied
        ));
        assert!(!write_res_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert_eq!(
            lock(&file.inner.content).as_deref(),
            Some(br#"["gen2.example"]"#.as_slice())
        );

        mesh.stop().await;
        file.inner.broken.store(false, Ordering::SeqCst);
        assert_eq!(
            mesh.reconcile(ReconcileGoal::StartCurrent).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !slot1.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert!(matches!(
            slot1.apply(SlotEvent::Netmap {
                generation: 3,
                json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"dns":{"forward":["retry.example"]}}"#,
                links: &[],
            }),
            ApplyResult::Applied
        ));
        assert!(write_res_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert_eq!(
            lock(&file.inner.content).as_deref(),
            Some(br#"["retry.example"]"#.as_slice())
        );

        // 3. Explicit empty snapshot clears memory AND removes disk file (never reverts).
        assert!(matches!(
            slot1.apply(SlotEvent::Netmap {
                generation: 3,
                json: r#"{"state":"NeedsLogin","auth_url":"https://login.test/clear"}"#,
                links: &[],
            }),
            ApplyResult::Applied
        ));
        assert!(slot1.current_suffixes().is_empty());
        assert!(write_res_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert!(lock(&file.inner.content).is_none());

        // 4. Order 2 (old write QUEUED before taking `io_lock` -> ACTUALLY replace slot on same
        // canonical_dir -> new slot's write SUCCEEDS -> release old write -> disk stays new value!).
        let store_ref = mesh
            .lock_current()
            .dirs
            .live_store(&canonical_dir_key(&dir))
            .expect("slot1 must have a Live store");
        let (q_entered_tx, q_entered_rx) = std::sync::mpsc::channel();
        let (q_release_tx, q_release_rx) = std::sync::mpsc::channel();
        store_ref.set_before_io_lock(Some(Box::new(move || {
            let _ = q_entered_tx.send(());
            q_release_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("stale slot1 write release timed out");
        })));
        drop(store_ref);

        assert!(matches!(
            slot1.apply(SlotEvent::Netmap {
                generation: 3,
                json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"dns":{"forward":["stale-slot1.example"]}}"#,
                links: &[],
            }),
            ApplyResult::Applied
        ));
        q_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("slot1 write did not pause before acquiring io_lock");

        // Replace slot1 with slot2 on the SAME canonical_dir (`stage` is side-effect-free;
        // `reconcile` retires slot1 and `run_start` awaits slot1's receipt).
        let mut cfg2 = base_config(false);
        cfg2.hostname = "suf-2".into();
        let staged2 = mesh
            .stage(&cfg2, &dir, &[], Some(file.clone()))
            .await
            .unwrap();
        assert_eq!(
            staged2.claims.name("db.stale-slot1.example"),
            NameClaim::Unsettled,
            "slot2 must immediately see slot1's latest snapshot before slot2's first netmap"
        );
        let spec2 = staged2.token.into_spec(test_env(), SockOpts::default());
        let slot2 = spec2.slot().clone();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec2)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !slot2.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        let _ = slot2.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"b","addrs":["100.64.0.2"]},"dns":{"forward":["winner-slot2.example"]}}"#,
            links: &[],
        });
        assert!(write_res_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert_eq!(
            lock(&file.inner.content).as_deref(),
            Some(br#"["winner-slot2.example"]"#.as_slice())
        );

        // Release slot1's stale queued write: must NOT overwrite winner-slot2.example on disk!
        let _ = q_release_tx.send(());
        mesh.stop().await;
        // Wait for slot1's blocking task to finish completely (without touching disk).
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracked.tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            lock(&file.inner.content).as_deref(),
            Some(br#"["winner-slot2.example"]"#.as_slice()),
            "stale queued slot1 write overwrote slot2's newer committed disk value"
        );

        // 5. `Clear` detaches in-memory snapshot & awaits in-flight writes -> re-enabling same dir
        // reads fresh from disk (NEVER reuses pre-Clear memory) and releases Weak entry on drop.
        // (`slot2` was halted before `confirm`, so it is `Sealed` and refuses `StartCurrent`;
        // a fresh config apply replaces it.)
        assert_eq!(
            mesh.reconcile(ReconcileGoal::StartCurrent).await,
            ReconcileOutcome::AppliedWithFault(START_REFUSED)
        );
        let spec2_b = stage_spec(&mesh, cfg2, dir.clone(), vec![], Some(file.clone())).await;
        let slot2_b = spec2_b.slot().clone();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec2_b)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !slot2_b.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        file.inner.broken.store(true, Ordering::SeqCst);
        assert!(matches!(
            slot2_b.apply(SlotEvent::Netmap {
                generation: 1,
                json: r#"{"state":"Running","self":{"id":"b","addrs":["100.64.0.2"]},"dns":{"forward":["unwritten-pre-clear.example"]}}"#,
                links: &[],
            }),
            ApplyResult::Applied
        ));
        assert!(!write_res_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert_eq!(
            mesh.reconcile(ReconcileGoal::Clear).await,
            ReconcileOutcome::Applied
        );
        drop(slot1);
        drop(slot2);
        drop(slot2_b);
        file.inner.broken.store(false, Ordering::SeqCst);
        let mut cfg3 = base_config(false);
        cfg3.hostname = "suf-3".into();
        let staged3 = mesh
            .stage(&cfg3, &dir, &[], Some(file.clone()))
            .await
            .unwrap();
        assert_eq!(
            staged3.claims.name("db.unwritten-pre-clear.example"),
            NameClaim::No,
            "re-enabling after Clear must NOT reuse pre-Clear in-memory snapshot"
        );
        assert_eq!(
            staged3.claims.name("db.winner-slot2.example"),
            NameClaim::Unsettled,
            "re-enabling after Clear must read fresh committed snapshot from disk"
        );
        drop(staged3);
        mesh.stop().await;
        assert_eq!(
            mesh.lock_current().dirs.live_count(),
            0,
            "retired slot with no in-flight writes must release SuffixStore from registry"
        );
    }

    /// §13.7 ⑤.3 (a)-(f): `stage` vs `Clear` directory races with globally monotonic `ver` and
    /// `(ver, same_channel)`-scoped `Draining` settlement.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stage_clear_directory_ver_and_draining_races_v5_3() {
        use crate::remembered::testing::MemoryFile;

        struct GateFile {
            inner: MemoryFile,
            block_next: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
        }

        impl StateFile for GateFile {
            fn read(&self) -> io::Result<Option<Vec<u8>>> {
                self.inner.read()
            }
            fn replace(&self, content: &[u8]) -> io::Result<()> {
                let gate = lock(&self.block_next).take();
                if let Some((entered, release)) = gate {
                    let _ = entered.send(());
                    let _ = release.recv_timeout(Duration::from_secs(5));
                }
                self.inner.replace(content)
            }
            fn remove(&self) -> io::Result<()> {
                self.inner.remove()
            }
        }

        let tasks = Tasks::current(Default::default(), Default::default());
        let starter: NodeStarter = Arc::new(|start, tasks, _cancel| {
            Box::pin(async move {
                Launch::spawn_with(start, &tasks, |_| {
                    Ok(ManagedNode::Stub {
                        _guard: Box::new(()),
                        sent_packets: None,
                        dns: None,
                    })
                })
                .map(|(launch, _)| launch)
            })
        });
        let mesh = Mesh::with_starter(test_platform(), tasks, starter);
        let (write_tx, write_rx) = std::sync::mpsc::channel::<bool>();
        let write_tx = Mutex::new(write_tx);
        mesh.set_on_suffix_write_result_hook(Some(Arc::new(move |ok| {
            let _ = lock(&write_tx).send(ok);
        })));

        let dir = PathBuf::from("/tmp/ts-v5-3-dir");
        let file = Arc::new(GateFile {
            inner: MemoryFile::default(),
            block_next: Mutex::new(None),
        });
        *lock(&file.inner.content) = Some(br#"["old-disk.example"]"#.to_vec());

        // (a) C reads old disk when dir has no live store, pauses; A builds Live, writes
        //     `["a-new.example"]`, then Clear (0 in-flight -> Vacant with new ver); C resumes,
        //     detects ver mismatch, discards stale read, and re-reads `["a-new.example"]`.
        let (c_read_tx, c_read_rx) = tokio::sync::oneshot::channel();
        let (c_rel_tx, c_rel_rx) = tokio::sync::oneshot::channel();
        *lock(&mesh.inner.after_disk_read) = Some((c_read_tx, c_rel_rx));
        let mut cfg_c = base_config(false);
        cfg_c.hostname = "node-c".into();
        let c_task = tokio::spawn({
            let mesh = mesh.clone();
            let dir = dir.clone();
            let file = file.clone();
            let cfg_c = cfg_c.clone();
            async move { mesh.stage(&cfg_c, &dir, &[], Some(file)).await.unwrap() }
        });
        tokio::time::timeout(Duration::from_secs(2), c_read_rx)
            .await
            .expect("C did not pause after off-lock disk read")
            .unwrap();

        let mut cfg_a = base_config(false);
        cfg_a.hostname = "node-a".into();
        let spec_a = stage_spec(
            &mesh,
            cfg_a.clone(),
            dir.clone(),
            vec![],
            Some(file.clone()),
        )
        .await;
        let slot_a = spec_a.slot().clone();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_a)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !slot_a.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert!(matches!(
            slot_a.apply(SlotEvent::Netmap {
                generation: 1,
                json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"dns":{"forward":["a-new.example"]}}"#,
                links: &[],
            }),
            ApplyResult::Applied
        ));
        assert!(write_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert_eq!(
            mesh.reconcile(ReconcileGoal::Clear).await,
            ReconcileOutcome::Applied
        );
        drop(slot_a);

        // Release C -> must discard `old-disk.example` and re-read `a-new.example`!
        c_rel_tx.send(()).unwrap();
        let staged_c = c_task.await.unwrap();
        assert_eq!(
            staged_c.claims.name("db.a-new.example"),
            NameClaim::Unsettled,
            "(a) C must re-read A's committed suffix after ver changed across Clear"
        );
        assert_eq!(staged_c.claims.name("db.old-disk.example"), NameClaim::No);

        // (d) Candidate C bound store + epoch, then Clear commits -> C commit is StaleCandidate.
        let spec_c = staged_c.token.into_spec(test_env(), SockOpts::default());
        assert_eq!(
            mesh.reconcile(ReconcileGoal::Clear).await,
            ReconcileOutcome::Applied
        );
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_c)).await,
            ReconcileOutcome::StaleCandidate
        );

        // (b) + (e) Two waiters C & D on the SAME `Draining(v, rx)`:
        //     D wakes first -> settles Draining -> Vacant -> builds Live(S) -> plans a write on S.
        //     C wakes late -> sees Live(S) (NOT Draining(v)) -> touches NOTHING -> upgrades S!
        let spec_a2 = stage_spec(
            &mesh,
            cfg_a.clone(),
            dir.clone(),
            vec![],
            Some(file.clone()),
        )
        .await;
        let slot_a2 = spec_a2.slot().clone();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_a2)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !slot_a2.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let (io1_ent_tx, io1_ent_rx) = std::sync::mpsc::channel();
        let (io1_rel_tx, io1_rel_rx) = std::sync::mpsc::channel();
        *lock(&file.block_next) = Some((io1_ent_tx, io1_rel_rx));
        assert!(matches!(
            slot_a2.apply(SlotEvent::Netmap {
                generation: 1,
                json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"dns":{"forward":["drained-a2.example"]}}"#,
                links: &[],
            }),
            ApplyResult::Applied
        ));
        io1_ent_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("A2 suffix write did not enter GateFile");
        // Clear retires slot_a2 and puts `dirs[dir]` into `Draining(v, rx)`.
        assert_eq!(
            mesh.reconcile(ReconcileGoal::Clear).await,
            ReconcileOutcome::Applied
        );
        drop(slot_a2);

        // Park C right after Draining(v) completes, before C re-locks `current`.
        let (c_woke_tx, c_woke_rx) = tokio::sync::oneshot::channel();
        let (c_go_tx, c_go_rx) = tokio::sync::oneshot::channel();
        *lock(&mesh.inner.after_draining_wait) = Some((c_woke_tx, c_go_rx));
        let mut c_waiter = tokio::spawn({
            let mesh = mesh.clone();
            let dir = dir.clone();
            let file = file.clone();
            let cfg_c = cfg_c.clone();
            async move { mesh.stage(&cfg_c, &dir, &[], Some(file)).await.unwrap() }
        });
        let mut cfg_d = base_config(false);
        cfg_d.hostname = "node-d".into();
        let mut d_waiter = tokio::spawn({
            let mesh = mesh.clone();
            let dir = dir.clone();
            let file = file.clone();
            let cfg_d = cfg_d.clone();
            async move { mesh.stage(&cfg_d, &dir, &[], Some(file)).await.unwrap() }
        });
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(!c_waiter.is_finished() && !d_waiter.is_finished());

        // Release A2's in-flight write: one waiter pauses in `after_draining_wait`, the other
        // settles Draining -> Vacant -> Live(S).
        io1_rel_tx.send(()).unwrap();
        assert!(write_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        tokio::time::timeout(Duration::from_secs(2), c_woke_rx)
            .await
            .expect("first waiter did not hit after_draining_wait")
            .unwrap();
        let (first_done, delayed) = tokio::select! {
            res = &mut d_waiter => (res.unwrap(), c_waiter),
            res = &mut c_waiter => (res.unwrap(), d_waiter),
        };
        assert_eq!(
            first_done.claims.name("db.drained-a2.example"),
            NameClaim::Unsettled
        );
        let s_store = first_done.token.slot.suffix_store();
        // Release the delayed waiter: it must NOT overwrite `Live(S)` with `Vacant`, and must
        // upgrade the EXACT SAME `SuffixStore` `S`!
        c_go_tx.send(()).unwrap();
        let second_done = delayed.await.unwrap();
        assert!(
            Arc::ptr_eq(&s_store, &second_done.token.slot.suffix_store()),
            "(e) late Draining waiter must upgrade existing Live(S) rather than creating a second store S'"
        );
        drop(s_store);
        drop(first_done);
        drop(second_done);

        // (f) Lazy prune removes `dir` after drop, another stage recreates it with monotonic
        //     `ver' > ver`; C paused on old `ver` discards its stale read and re-reads.
        *lock(&file.inner.content) = Some(br#"["before-prune.example"]"#.to_vec());
        let (f_read_tx, f_read_rx) = tokio::sync::oneshot::channel();
        let (f_rel_tx, f_rel_rx) = tokio::sync::oneshot::channel();
        *lock(&mesh.inner.after_disk_read) = Some((f_read_tx, f_rel_rx));
        let f_task = tokio::spawn({
            let mesh = mesh.clone();
            let dir = dir.clone();
            let file = file.clone();
            let cfg_c = cfg_c.clone();
            async move { mesh.stage(&cfg_c, &dir, &[], Some(file)).await.unwrap() }
        });
        tokio::time::timeout(Duration::from_secs(2), f_read_rx)
            .await
            .expect("(f) C did not pause after disk read")
            .unwrap();
        // Trigger lazy prune of `dir` by staging an unrelated directory, then update file & re-create `dir`.
        let other_dir = PathBuf::from("/tmp/ts-v5-3-other");
        let other_file = Arc::new(MemoryFile::default());
        let _other = mesh
            .stage(&cfg_d, &other_dir, &[], Some(other_file))
            .await
            .unwrap();
        assert!(
            !mesh.lock_current().dirs.has_entry(&canonical_dir_key(&dir)),
            "(f) lazy prune must remove Vacant entry for other dirs"
        );
        *lock(&file.inner.content) = Some(br#"["after-prune.example"]"#.to_vec());
        let recreated = mesh
            .stage(&cfg_d, &dir, &[], Some(file.clone()))
            .await
            .unwrap();
        drop(recreated);
        f_rel_tx.send(()).unwrap();
        let f_staged = f_task.await.unwrap();
        assert_eq!(
            f_staged.claims.name("db.after-prune.example"),
            NameClaim::Unsettled,
            "(f) monotonic next_ver must invalidate C's stale ticket after lazy prune + recreate"
        );
        assert_eq!(
            f_staged.claims.name("db.before-prune.example"),
            NameClaim::No
        );
        drop(f_staged);
        mesh.stop().await;
    }

    /// §13.7 ⑤.10 (a)(b) (复审 4, Lead #4473): Ephemeral and persistent nodes sharing the same
    /// `state_dir` never share `SuffixStore` or pollute disk; handovers protect claims via `adopt`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ephemeral_and_persistent_same_dir_isolation_v5_10() {
        use crate::remembered::testing::MemoryFile;

        let tasks = Tasks::current(Default::default(), Default::default());
        let starter: NodeStarter = Arc::new(|start, tasks, _cancel| {
            Box::pin(async move {
                Launch::spawn_with(start, &tasks, |_| {
                    Ok(ManagedNode::Stub {
                        _guard: Box::new(()),
                        sent_packets: None,
                        dns: None,
                    })
                })
                .map(|(launch, _)| launch)
            })
        });
        let mesh = Mesh::with_starter(test_platform(), tasks, starter);
        let (write_tx, write_rx) = std::sync::mpsc::channel::<bool>();
        let write_tx = Mutex::new(write_tx);
        mesh.set_on_suffix_write_result_hook(Some(Arc::new(move |ok| {
            let _ = lock(&write_tx).send(ok);
        })));

        let dir = PathBuf::from("/tmp/ts-v5-10-shared");
        let file = Arc::new(MemoryFile::default());

        // (a) Persistent A is Live(S) on `dir` with `persist-a.example` on disk; stage & run
        //     ephemeral B on the SAME `dir` (even passing `Some(file)`).
        let mut cfg_p = base_config(false);
        cfg_p.hostname = "persist-a".into();
        let spec_a = stage_spec(&mesh, cfg_p, dir.clone(), vec![], Some(file.clone())).await;
        let slot_a = spec_a.slot().clone();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_a)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !slot_a.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let _ = slot_a.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"dns":{"forward":["persist-a.example"]}}"#,
            links: &[],
        });
        assert!(write_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert_eq!(
            lock(&file.content).as_deref(),
            Some(br#"["persist-a.example"]"#.as_slice())
        );

        let mut cfg_e = base_config(true);
        cfg_e.hostname = "ephem-b".into();
        let spec_b = stage_spec(&mesh, cfg_e, dir.clone(), vec![], Some(file.clone())).await;
        let slot_b = spec_b.slot().clone();
        assert!(
            !slot_b.suffix_store().is_persistent(),
            "(a) ephemeral node must ALWAYS get a private fileless store"
        );
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_b)).await,
            ReconcileOutcome::Applied
        );
        assert_eq!(
            slot_b.name("db.persist-a.example"),
            NameClaim::Guarded,
            "(a) ephemeral B must still protect A's claims via adopt"
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !slot_b.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let _ = slot_b.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"b","addrs":["100.64.0.2"]},"dns":{"forward":["ephem-b.example"]}}"#,
            links: &[],
        });
        // Disk MUST remain `["persist-a.example"]` — ephemeral B never writes A's file!
        assert_eq!(
            lock(&file.content).as_deref(),
            Some(br#"["persist-a.example"]"#.as_slice())
        );
        drop(slot_a);

        // (b) Reverse direction: ephemeral B is running on `dir`; stage persistent C on SAME `dir`.
        //     `dirs` has no ephemeral entry, so C loads disk (`persist-a.example`) and gets a real
        //     file-backed writer, while adopting ephemeral B's claims (`ephem-b.example`).
        let mut cfg_c = base_config(false);
        cfg_c.hostname = "persist-c".into();
        let spec_c = stage_spec(&mesh, cfg_c, dir.clone(), vec![], Some(file.clone())).await;
        let slot_c = spec_c.slot().clone();
        assert!(
            slot_c.suffix_store().is_persistent(),
            "(b) persistent C must obtain a file-backed SuffixStore"
        );
        assert_eq!(slot_c.name("db.persist-a.example"), NameClaim::Unsettled);
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_c)).await,
            ReconcileOutcome::Applied
        );
        assert_eq!(
            slot_c.name("db.ephem-b.example"),
            NameClaim::Guarded,
            "(b) persistent C must protect ephemeral B's claims via adopt"
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !slot_c.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let _ = slot_c.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"c","addrs":["100.64.0.3"]},"dns":{"forward":["persist-c.example"]}}"#,
            links: &[],
        });
        assert!(write_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert_eq!(
            lock(&file.content).as_deref(),
            Some(br#"["persist-c.example"]"#.as_slice()),
            "cold-start disk file must contain only persistent node writes"
        );
        drop(slot_b);
        drop(slot_c);
        mesh.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn start_current_and_leased_commit_respect_closing_sealed_and_first_reason_r16_1() {
        use concord_tsnet::Host;

        type PausePair = (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>);
        let tracked = crate::testing::Tracked::new();
        let starts = Arc::new(AtomicUsize::new(0));
        let bridges: Arc<Mutex<Vec<Arc<crate::tunnel::Bridge>>>> = Arc::new(Mutex::new(Vec::new()));
        let pause_slots: Arc<Mutex<Vec<PausePair>>> = Arc::new(Mutex::new(Vec::new()));
        let starter: NodeStarter = {
            let starts = starts.clone();
            let bridges = bridges.clone();
            let pause_slots = pause_slots.clone();
            Arc::new(move |start, tasks, _cancel| {
                let starts = starts.clone();
                let bridges = bridges.clone();
                let pause_slots = pause_slots.clone();
                Box::pin(async move {
                    starts.fetch_add(1, Ordering::SeqCst);
                    let (launch, bridge) =
                        crate::launch::Launch::spawn_with(start, &tasks, |bridge| {
                            if let Some(pair) = lock(&pause_slots).pop() {
                                *lock(&bridge.supervise_pause) = Some(pair);
                            }
                            Ok(crate::launch::ManagedNode::Stub {
                                _guard: Box::new(()),
                                sent_packets: None,
                                dns: None,
                            })
                        })?;
                    lock(&bridges).push(bridge);
                    Ok(launch)
                })
            })
        };

        let dir = PathBuf::from("/tmp/r16-item1");
        let mesh = Mesh::with_starter(
            crate::testing::test_platform(),
            tracked.tasks.clone(),
            starter,
        );
        let cfg_for = |host: &str| {
            let mut c = base_config(true);
            c.hostname = host.into();
            c
        };

        // 1. Start and confirm A with `solo.a.test` / `100.64.0.9`.
        let spec_a = stage_spec(&mesh, cfg_for("node-a"), dir.clone(), vec![], None).await;
        let slot_a = spec_a.slot().clone();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_a)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !slot_a.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let b_a = lock(&bridges)[0].clone();
        b_a.event(concord_tsnet::Event::Addrs(r#"{"ipv4":"100.64.0.1"}"#));
        b_a.event(concord_tsnet::Event::Netmap(
            r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"peers":[{"id":"pa","name":"peer-a","dns_name":"peer-a.tail.test","addrs":["100.64.0.9"]}],"dns":{"forward":["a.internal"],"extra":[{"name":"solo.a.test","type":"A","value":"100.64.0.9"}]}}"#,
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            while slot_a.view().ready_stack_id.is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(starts.load(Ordering::SeqCst), 1);

        // 2. Handover to B (attempt #2) with supervise paused so Closing stays observable.
        let entered_b1 = Arc::new(tokio::sync::Notify::new());
        let release_b1 = Arc::new(tokio::sync::Notify::new());
        lock(&pause_slots).push((entered_b1.clone(), release_b1.clone()));
        let spec_b = stage_spec(&mesh, cfg_for("node-b"), dir.clone(), vec![], None).await;
        let slot_b = spec_b.slot().clone();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_b)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), entered_b1.notified())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !slot_b.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(starts.load(Ordering::SeqCst), 2);
        let b_b1 = lock(&bridges)[1].clone();
        b_b1.event(concord_tsnet::Event::Netmap(
            r#"{"state":"Running","self":{"id":"b","addrs":["100.64.0.2"]},"peers":[{"id":"pb","name":"peer-b","dns_name":"peer-b.tail.test","addrs":["100.64.0.10"]}],"dns":{"forward":["b.internal"],"extra":[{"name":"solo.b1.test","type":"A","value":"100.64.0.10"}]}}"#,
        ));

        // 2a. StartCurrent BEFORE Fail declaration keeps Active (zero extra starts).
        assert_eq!(
            mesh.reconcile(ReconcileGoal::StartCurrent).await,
            ReconcileOutcome::Applied
        );
        assert_eq!(starts.load(Ordering::SeqCst), 2);

        // Stage same-identity candidate `spec_c_after` while B1 is Active (acquires same-slot lease).
        let spec_c_after = stage_spec(&mesh, cfg_for("node-b"), dir.clone(), vec![], None).await;
        assert!(spec_c_after.slot().same_slot(&slot_b));

        // 2b. Go Fail declares Closing while supervise is paused; real StartCurrent MUST assist
        //     Closing -> Sealed (NOT start a 3rd attempt!) and preserve Go's first reason + A∪B claims.
        b_b1.event(concord_tsnet::Event::Failed("go-boom-1"));
        assert_eq!(
            mesh.reconcile(ReconcileGoal::StartCurrent).await,
            ReconcileOutcome::AppliedWithFault(START_REFUSED),
            "StartCurrent must not bypass Sealed when slot is Closing from Go Fail"
        );
        assert_eq!(starts.load(Ordering::SeqCst), 2);
        assert!(slot_b.is_sealed_terminal());
        assert_eq!(slot_b.failed_reason().as_deref(), Some("go-boom-1"));
        assert_eq!(
            slot_b.view().judge_name("solo.a.test"),
            crate::slot::NameVerdict::Refuse
        );
        assert_eq!(
            slot_b.view().judge_name("solo.b1.test"),
            crate::slot::NameVerdict::Refuse
        );
        assert_eq!(
            slot_b.view().judge_addr("100.64.0.9".parse().unwrap()),
            crate::slot::AddrVerdict::Refuse
        );
        assert_eq!(
            slot_b.view().judge_addr("100.64.0.10".parse().unwrap()),
            crate::slot::AddrVerdict::Refuse
        );
        release_b1.notify_one();

        // 3. Same-identity leased candidate committed AFTER terminal Sealed publish reopens once
        //    with A∪B1 frozen claims intact, and starts attempt #3.
        let entered_b2 = Arc::new(tokio::sync::Notify::new());
        let release_b2 = Arc::new(tokio::sync::Notify::new());
        lock(&pause_slots).push((entered_b2.clone(), release_b2.clone()));
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_c_after))
                .await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), entered_b2.notified())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while starts.load(Ordering::SeqCst) < 3 || !slot_b.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let b_b2 = lock(&bridges)[2].clone();
        b_b2.event(concord_tsnet::Event::Netmap(
            r#"{"state":"Running","self":{"id":"b","addrs":["100.64.0.2"]},"dns":{"extra":[{"name":"solo.b2.test","type":"A","value":"100.64.0.11"}]}}"#,
        ));

        // 4. Stage leased candidate `c_mid` while Active, then Go Fail moves B to Closing;
        //    commit `c_mid` DURING Closing -> must assist Closing->Sealed, then reopen ONCE!
        let spec_c_mid = stage_spec(&mesh, cfg_for("node-b"), dir.clone(), vec![], None).await;
        assert!(spec_c_mid.slot().same_slot(&slot_b));
        b_b2.event(concord_tsnet::Event::Failed("go-boom-2"));
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_c_mid))
                .await,
            ReconcileOutcome::Applied
        );
        release_b2.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            while starts.load(Ordering::SeqCst) < 4 || !slot_b.is_phase_running() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(starts.load(Ordering::SeqCst), 4);
        assert_ne!(
            slot_b.view().judge_name("solo.a.test"),
            crate::slot::NameVerdict::NotMine
        );
        assert_ne!(
            slot_b.view().judge_name("solo.b2.test"),
            crate::slot::NameVerdict::NotMine
        );

        // 5. Stage leased candidate `c_drop` while Active, Go Fail seals B, drop `c_drop`:
        //    StartCurrent must still be rejected and both A & B claims stay refused with Go's first reason!
        let b_b3 = lock(&bridges)[3].clone();
        b_b3.event(concord_tsnet::Event::Netmap(
            r#"{"state":"Running","self":{"id":"b","addrs":["100.64.0.2"]},"dns":{"extra":[{"name":"solo.b3.test","type":"A","value":"100.64.0.12"}]}}"#,
        ));
        let spec_c_drop = stage_spec(&mesh, cfg_for("node-b"), dir.clone(), vec![], None).await;
        b_b3.event(concord_tsnet::Event::Failed("go-boom-3"));
        tokio::time::timeout(Duration::from_secs(2), async {
            while !slot_b.is_sealed_terminal() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        drop(spec_c_drop);
        assert_eq!(
            mesh.reconcile(ReconcileGoal::StartCurrent).await,
            ReconcileOutcome::AppliedWithFault(START_REFUSED)
        );
        assert_eq!(starts.load(Ordering::SeqCst), 4);
        assert_eq!(slot_b.failed_reason().as_deref(), Some("go-boom-3"));
        assert_eq!(
            slot_b.view().judge_name("solo.a.test"),
            crate::slot::NameVerdict::Refuse
        );
        assert_eq!(
            slot_b.view().judge_name("solo.b3.test"),
            crate::slot::NameVerdict::Refuse
        );
        mesh.stop().await;
    }

    /// r17 Item 4: Real slot-lock contention between `StartCurrent` and Go `Event::Failed` across
    /// unconfirmed handover slots. Under single-lock `prepare_start_current`, either StartCurrent
    /// keeps Active before Fail seals it, or Fail enters Closing before StartCurrent assists
    /// Closing -> Sealed; in neither order can StartCurrent bypass Sealed, start a 3rd attempt,
    /// or overwrite Go's first reason. (Reverting to the old split-lock `closing_attempt` +
    /// `try_keep_alive` + `declare_teardown` sequence fails this test.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn start_current_races_go_fail_on_slot_lock_without_bypassing_sealed_r17_4() {
        use concord_tsnet::Host;
        type PausePair = (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>);

        // Mode 0: simultaneous lock-contention barrier on `slot_b.state`.
        // Modes 1..=4: inject Go `Event::Failed` strictly after `StartCurrent`'s Nth `slot_b.state`
        // unlock so any split-lock TOCTOU window (such as `closing_attempt` -> `try_keep_alive`)
        // deterministically sees `Closing(Sealed)` mid-decision.
        for mode in 0..=4usize {
            let tracked = crate::testing::Tracked::new();
            let starts = Arc::new(AtomicUsize::new(0));
            let bridges: Arc<Mutex<Vec<Arc<crate::tunnel::Bridge>>>> = Arc::default();
            let pause_slots: Arc<Mutex<Vec<PausePair>>> = Arc::default();
            let starter: NodeStarter = {
                let starts = starts.clone();
                let bridges = bridges.clone();
                let pause_slots = pause_slots.clone();
                Arc::new(move |start, tasks, _cancel| {
                    let starts = starts.clone();
                    let bridges = bridges.clone();
                    let pause_slots = pause_slots.clone();
                    Box::pin(async move {
                        starts.fetch_add(1, Ordering::SeqCst);
                        let (launch, bridge) = Launch::spawn_with(start, &tasks, |_| {
                            Ok(ManagedNode::Stub {
                                _guard: Box::new(()),
                                sent_packets: None,
                                dns: None,
                            })
                        })?;
                        if let Some(pair) = lock(&pause_slots).pop() {
                            *lock(&bridge.supervise_pause) = Some(pair);
                        }
                        lock(&bridges).push(bridge);
                        Ok(launch)
                    })
                })
            };
            let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
            let dir = PathBuf::from(format!("/tmp/ts-r17-race-{mode}"));
            let cfg_for = |host: &str| {
                let mut cfg = base_config(true);
                cfg.hostname = host.into();
                cfg
            };

            let spec_a = stage_spec(&mesh, cfg_for("node-a"), dir.clone(), vec![], None).await;
            let slot_a = spec_a.slot().clone();
            assert_eq!(
                mesh.reconcile(ReconcileGoal::EnsureRunning(spec_a)).await,
                ReconcileOutcome::Applied
            );
            tokio::time::timeout(Duration::from_secs(2), async {
                while !slot_a.is_phase_running() {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap();
            let b_a = lock(&bridges)[0].clone();
            b_a.event(concord_tsnet::Event::Netmap(
                r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"dns":{"extra":[{"name":"solo.a.test","type":"A","value":"100.64.0.9"}]}}"#,
            ));

            let entered_b = Arc::new(tokio::sync::Notify::new());
            let release_b = Arc::new(tokio::sync::Notify::new());
            lock(&pause_slots).push((entered_b.clone(), release_b.clone()));
            let spec_b = stage_spec(&mesh, cfg_for("node-b"), dir.clone(), vec![], None).await;
            let slot_b = spec_b.slot().clone();
            assert_eq!(
                mesh.reconcile(ReconcileGoal::EnsureRunning(spec_b)).await,
                ReconcileOutcome::Applied
            );
            tokio::time::timeout(Duration::from_secs(2), entered_b.notified())
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                while !slot_b.is_phase_running() {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap();
            let b_b = lock(&bridges)[1].clone();
            b_b.event(concord_tsnet::Event::Netmap(
                r#"{"state":"Running","self":{"id":"b","addrs":["100.64.0.2"]},"dns":{"extra":[{"name":"solo.b.test","type":"A","value":"100.64.0.10"}]}}"#,
            ));

            let outcome = if mode == 0 {
                // Hold `slot_b.state` so `StartCurrent` and Go `Event::Failed` both block on the
                // exact same lock, then release them simultaneously into real contention.
                let barrier = Arc::new(std::sync::Barrier::new(3));
                let hold = slot_b.hold_state_for_test();
                let t_start = std::thread::spawn({
                    let mesh = mesh.clone();
                    let barrier = barrier.clone();
                    let rt = tokio::runtime::Handle::current();
                    move || {
                        barrier.wait();
                        rt.block_on(mesh.reconcile(ReconcileGoal::StartCurrent))
                    }
                });
                let t_fail = std::thread::spawn({
                    let b_b = b_b.clone();
                    let barrier = barrier.clone();
                    move || {
                        barrier.wait();
                        b_b.event(concord_tsnet::Event::Failed("go-boom-race"));
                    }
                });
                barrier.wait();
                let deadline = std::time::Instant::now() + Duration::from_secs(2);
                while mesh.inner.current.try_lock().is_ok() {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "StartCurrent did not enter slot lock contention"
                    );
                    std::thread::yield_now();
                }
                drop(hold);
                let outcome = t_start.join().unwrap();
                t_fail.join().unwrap();
                outcome
            } else {
                let (fail_go_tx, fail_go_rx) = std::sync::mpsc::sync_channel::<()>(1);
                let (fail_done_tx, fail_done_rx) = std::sync::mpsc::sync_channel::<()>(1);
                let fail_done_rx = Arc::new(Mutex::new(fail_done_rx));
                let start_tid = Arc::new(Mutex::new(None::<std::thread::ThreadId>));
                let unlocks = Arc::new(AtomicUsize::new(0));
                let triggered = Arc::new(AtomicBool::new(false));
                slot_b.set_on_state_unlock(Some(Arc::new({
                    let start_tid = start_tid.clone();
                    let unlocks = unlocks.clone();
                    let triggered = triggered.clone();
                    let fail_go_tx = fail_go_tx.clone();
                    let fail_done_rx = fail_done_rx.clone();
                    move || {
                        let is_start =
                            lock(&start_tid).is_some_and(|tid| tid == std::thread::current().id());
                        if !is_start {
                            return;
                        }
                        if unlocks.fetch_add(1, Ordering::SeqCst) + 1 == mode
                            && !triggered.swap(true, Ordering::SeqCst)
                        {
                            let _ = fail_go_tx.try_send(());
                            lock(&fail_done_rx)
                                .recv_timeout(Duration::from_secs(2))
                                .expect("Go Event::Failed did not complete between slot locks");
                        }
                    }
                })));
                let t_fail = std::thread::spawn({
                    let b_b = b_b.clone();
                    move || {
                        fail_go_rx
                            .recv_timeout(Duration::from_secs(2))
                            .expect("fail thread never released");
                        b_b.event(concord_tsnet::Event::Failed("go-boom-race"));
                        let _ = fail_done_tx.try_send(());
                    }
                });
                let ready = Arc::new(std::sync::Barrier::new(2));
                let t_start = std::thread::spawn({
                    let mesh = mesh.clone();
                    let start_tid = start_tid.clone();
                    let ready = ready.clone();
                    let rt = tokio::runtime::Handle::current();
                    move || {
                        *lock(&start_tid) = Some(std::thread::current().id());
                        ready.wait();
                        rt.block_on(mesh.reconcile(ReconcileGoal::StartCurrent))
                    }
                });
                ready.wait();
                let outcome = t_start.join().unwrap();
                slot_b.set_on_state_unlock(None);
                if !triggered.swap(true, Ordering::SeqCst) {
                    let _ = fail_go_tx.try_send(());
                }
                t_fail.join().unwrap();
                outcome
            };

            // If StartCurrent observed the failure and was refused, it MUST already have
            // assisted Closing -> Sealed before returning (even while supervise is paused).
            if outcome == ReconcileOutcome::AppliedWithFault(START_REFUSED) {
                assert!(
                    slot_b.is_sealed_terminal(),
                    "mode {mode}: StartCurrent was refused without assisting Closing -> Sealed"
                );
            }
            release_b.notify_one();

            // Wait for Sealed publication (either assisted by StartCurrent or completed by supervise).
            tokio::time::timeout(Duration::from_secs(2), async {
                while !slot_b.is_sealed_terminal() {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "mode {mode}: StartCurrent ({outcome:?}) bypassed Sealed! starts={} reason={:?}",
                    starts.load(Ordering::SeqCst),
                    slot_b.failed_reason()
                )
            });
            assert_eq!(
                starts.load(Ordering::SeqCst),
                2,
                "mode {mode}: StartCurrent must never spawn a 3rd attempt against Go Fail"
            );
            assert_eq!(
                slot_b.failed_reason().as_deref(),
                Some("go-boom-race"),
                "mode {mode}: Go's first failure reason must be preserved"
            );
            assert_eq!(
                slot_b.view().judge_name("solo.a.test"),
                crate::slot::NameVerdict::Refuse
            );
            assert_eq!(
                slot_b.view().judge_name("solo.b.test"),
                crate::slot::NameVerdict::Refuse
            );
            mesh.stop().await;
        }
    }

    #[tokio::test]
    async fn persistent_stage_without_state_file_is_rejected_f254() {
        let mesh = Mesh::new(
            test_platform(),
            Tasks::current(Default::default(), Default::default()),
        );
        let err = mesh
            .stage(
                &base_config(false),
                Path::new("/tmp/ts-f254-no-file"),
                &[],
                None,
            )
            .await
            .err()
            .expect(
                "persistent stage without StateFile must fail instead of falling back to ephemeral",
            );
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        // Ephemeral stage without a StateFile continues to succeed cleanly.
        assert!(
            mesh.stage(&base_config(true), Path::new("/tmp/ts-f254-eph"), &[], None)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn mesh_control_watch_survives_enable_disable_and_slot_swaps_with_traffic_and_login_url()
    {
        use crate::launch::tests::{MockNode, MockState};
        use concord_common::mesh::MeshPath;

        let tracked = crate::testing::Tracked::new();
        let bridges: Arc<Mutex<Vec<Arc<crate::tunnel::Bridge>>>> = Arc::new(Mutex::new(Vec::new()));
        let bridges_cb = bridges.clone();
        let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
            let bridges_cb = bridges_cb.clone();
            Box::pin(async move {
                let (launch, bridge) = Launch::spawn_with(start, &tasks, |bridge| {
                    let state = Arc::new(MockState::default());
                    let b = bridge.clone();
                    *lock(&state.on_control) = Some(Box::new(move |id, req| {
                        let parsed: Value = serde_json::from_str(req).unwrap();
                        match parsed["op"].as_str().unwrap() {
                            "traffic" => {
                                b.control_reply(id, Ok(r#"[{"id":"p1","rx":42,"tx":84}]"#))
                            }
                            "ping" => b.control_reply(
                                id,
                                Ok(r#"{"latency_ms":12.5,"endpoint":"198.51.100.1:41641"}"#),
                            ),
                            "logout" => b.control_reply(id, Ok("{}")),
                            _ => b.control_reply(id, Err("unexpected op")),
                        }
                        true
                    }));
                    Ok(ManagedNode::Mock(MockNode {
                        state,
                        rx_taken: false,
                    }))
                })?;
                lock(&bridges_cb).push(bridge);
                Ok(launch)
            })
        });

        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let mut watch = mesh.changes();
        assert_eq!(mesh.status().await.state, MeshState::Stopped);
        assert_eq!(
            mesh.logout().await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );

        let mut cfg_a = base_config(true);
        cfg_a.hostname = "node-a".into();
        let spec_a = stage_spec(
            &mesh,
            cfg_a,
            PathBuf::from("/tmp/ts-ctrl-a"),
            Vec::new(),
            None,
        )
        .await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_a)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), watch.changed())
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&bridges).is_empty() || !mesh.inner.active.load().is_phase_running() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        let bridge_a = lock(&bridges)[0].clone();
        bridge_a.event(Event::LoginUrl("https://login.example/a"));
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let st = mesh.status().await;
                if st.state == MeshState::NeedsLogin && st.login_url == "https://login.example/a" {
                    break;
                }
                watch.changed().await.unwrap();
            }
        })
        .await
        .unwrap();

        // NeedsLogin and NeedsApproval must reject runtime controls (Blocking 3).
        assert_eq!(
            mesh.set_exit_node("router").await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(
            mesh.logout().await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(
            mesh.ping(
                "100.64.0.2".parse().unwrap(),
                tokio::time::Instant::now() + Duration::from_secs(1)
            )
            .await
            .unwrap_err()
            .kind(),
            io::ErrorKind::NotConnected
        );

        // Transitioning to NeedsMachineAuth without Addrs must report NeedsApproval, not stale NeedsLogin.
        let _ = watch.borrow_and_update();
        bridge_a.event(Event::Netmap(
            &json!({
                "state": "NeedsMachineAuth",
                "tailnet": "tailnet-a",
                "self": {"id": "s", "name": "node-a", "addrs": ["100.64.0.1"]},
                "peers": []
            })
            .to_string(),
        ));
        tokio::time::timeout(Duration::from_secs(2), watch.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mesh.status().await.state, MeshState::NeedsApproval);
        assert_eq!(
            mesh.set_exit_node("router").await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );

        let _ = watch.borrow_and_update();
        bridge_a.event(Event::Addrs(r#"{"ipv4":"100.64.0.1"}"#));
        bridge_a.event(Event::Netmap(
            &json!({
                "state": "Running",
                "tailnet": "tailnet-a",
                "self": {"id": "s", "name": "node-a", "addrs": ["100.64.0.1"]},
                "peers": [{
                    "id": "p1",
                    "name": "peer-1",
                    "addrs": ["100.64.0.2"],
                    "online": true,
                    "last_seen": "2026-12-02T12:00:00Z"
                }]
            })
            .to_string(),
        ));
        let st_a = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                watch.changed().await.unwrap();
                let st = mesh.status().await;
                if st.state == MeshState::Running && st.network == "tailnet-a" {
                    break;
                }
            }
            loop {
                let st = mesh.status().await;
                if st.peers.first().is_some_and(|p| p.rx == 42 && p.tx == 84) {
                    return st;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(st_a.peers[0].rx, 42);
        assert_eq!(st_a.peers[0].tx, 84);
        assert_eq!(st_a.peers[0].last_seen, 1_796_212_800_000);

        // Re-login URL arriving while stale Running digest is still present must surface immediately,
        // and a fresher NeedsLogin digest URL must supersede the older tunnel URL (Blocking 9).
        let _ = watch.borrow_and_update();
        bridge_a.event(Event::LoginUrl("https://relogin.example/1"));
        tokio::time::timeout(Duration::from_secs(2), watch.changed())
            .await
            .unwrap()
            .unwrap();
        let relogin = mesh.status().await;
        assert_eq!(relogin.state, MeshState::NeedsLogin);
        assert_eq!(relogin.login_url, "https://relogin.example/1");

        let _ = watch.borrow_and_update();
        bridge_a.event(Event::Netmap(
            &json!({
                "state": "NeedsLogin",
                "auth_url": "https://relogin.example/2",
                "tailnet": "tailnet-a"
            })
            .to_string(),
        ));
        tokio::time::timeout(Duration::from_secs(2), watch.changed())
            .await
            .unwrap()
            .unwrap();
        let relogin2 = mesh.status().await;
        assert_eq!(relogin2.state, MeshState::NeedsLogin);
        assert_eq!(relogin2.login_url, "https://relogin.example/2");

        let _ = watch.borrow_and_update();
        bridge_a.event(Event::Addrs(r#"{"ipv4":"100.64.0.1"}"#));
        bridge_a.event(Event::Netmap(
            &json!({
                "state": "Running",
                "tailnet": "tailnet-a",
                "self": {"id": "s", "name": "node-a", "addrs": ["100.64.0.1"]},
                "peers": [{
                    "id": "p1",
                    "name": "peer-1",
                    "addrs": ["100.64.0.2"],
                    "online": true,
                    "last_seen": "2026-12-02T12:00:00Z"
                }]
            })
            .to_string(),
        ));
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                watch.changed().await.unwrap();
                if mesh.status().await.state == MeshState::Running {
                    break;
                }
            }
        })
        .await
        .unwrap();

        let pong = mesh
            .ping(
                "100.64.0.2".parse().unwrap(),
                tokio::time::Instant::now() + Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(pong.latency, Duration::from_micros(12_500));
        assert_eq!(pong.path, MeshPath::Direct("198.51.100.1:41641".into()));
        mesh.logout().await.unwrap();

        // Slot swap (new hostname): consume prior watch version first, then assert new notification arrives.
        let _ = watch.borrow_and_update();
        let mut cfg_b = base_config(true);
        cfg_b.hostname = "node-b".into();
        let spec_b = stage_spec(
            &mesh,
            cfg_b,
            PathBuf::from("/tmp/ts-ctrl-b"),
            Vec::new(),
            None,
        )
        .await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_b)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), watch.changed())
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&bridges).len() < 2 || !mesh.inner.active.load().is_phase_running() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let _ = watch.borrow_and_update();
        let bridge_b = lock(&bridges)[1].clone();
        bridge_b.event(Event::Addrs(r#"{"ipv4":"100.64.0.9"}"#));
        bridge_b.event(Event::Netmap(
            &json!({
                "state": "Running",
                "tailnet": "tailnet-b",
                "self": {"id": "s2", "name": "node-b", "addrs": ["100.64.0.9"]},
                "peers": []
            })
            .to_string(),
        ));
        let st_b = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                watch.changed().await.unwrap();
                let st = mesh.status().await;
                if st.state == MeshState::Running && st.network == "tailnet-b" {
                    return st;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(st_b.network, "tailnet-b");

        // Disabling via Clear must fire a fresh watch notification before transitioning to Stopped.
        let _ = watch.borrow_and_update();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::Clear).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), watch.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(mesh.status().await.state, MeshState::Stopped);
        assert_eq!(
            mesh.set_exit_node("router").await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        mesh.stop().await;
        tracked.token.cancel();
        tracked.tracker.close();
        tracked.tracker.wait().await;
    }

    #[tokio::test]
    async fn mesh_control_set_exit_node_updates_identity_for_reload_and_ignores_stale_slot() {
        use crate::launch::tests::{MockNode, MockState};

        let tracked = crate::testing::Tracked::new();
        let starts = Arc::new(AtomicUsize::new(0));
        let seen_ops = Arc::new(Mutex::new(Vec::<String>::new()));
        type PendingControl = (Arc<crate::tunnel::Bridge>, u64);
        let pending_reply: Arc<Mutex<Option<PendingControl>>> = Arc::new(Mutex::new(None));
        let entered_notify = Arc::new(Notify::new());
        let hold_second = Arc::new(AtomicBool::new(false));

        let (starts_cb, ops_cb, pending_cb, entered_cb, hold_cb) = (
            starts.clone(),
            seen_ops.clone(),
            pending_reply.clone(),
            entered_notify.clone(),
            hold_second.clone(),
        );
        let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
            let (starts_cb, ops_cb, pending_cb, entered_cb, hold_cb) = (
                starts_cb.clone(),
                ops_cb.clone(),
                pending_cb.clone(),
                entered_cb.clone(),
                hold_cb.clone(),
            );
            Box::pin(async move {
                starts_cb.fetch_add(1, Ordering::SeqCst);
                let (launch, bridge) = Launch::spawn_with(start, &tasks, |bridge| {
                    let state = Arc::new(MockState::default());
                    let b = bridge.clone();
                    *lock(&state.on_control) = Some(Box::new(move |id, req| {
                        lock(&ops_cb).push(req.to_string());
                        if hold_cb.swap(false, Ordering::SeqCst) {
                            *lock(&pending_cb) = Some((b.clone(), id));
                            entered_cb.notify_one();
                        } else {
                            b.control_reply(id, Ok("{}"));
                        }
                        true
                    }));
                    Ok(ManagedNode::Mock(MockNode {
                        state,
                        rx_taken: false,
                    }))
                })?;
                bridge.event(Event::Netmap(r#"{"state":"Running","self":{"id":"s"}}"#));
                Ok(launch)
            })
        });

        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let mut cfg = base_config(true);
        cfg.exit_node = String::new();
        let spec1 = stage_spec(
            &mesh,
            cfg.clone(),
            PathBuf::from("/tmp/ts-exit-id"),
            Vec::new(),
            None,
        )
        .await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec1)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while mesh.inner.active.load().controllable().is_err() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let slot1 = mesh.inner.active.load_full();
        let gen1 = slot1.view().generation;
        assert_eq!(starts.load(Ordering::SeqCst), 1);

        // Runtime exit-node change updates current spec + NodeIdentity so reload reuses the exact slot & gen.
        mesh.set_exit_node("  router  ").await.unwrap();
        let mut cfg_after = cfg.clone();
        cfg_after.exit_node = "router".into();
        let spec2 = stage_spec(
            &mesh,
            cfg_after.clone(),
            PathBuf::from("/tmp/ts-exit-id"),
            Vec::new(),
            None,
        )
        .await;
        assert!(
            spec2.slot().same_slot(&slot1),
            "reload carrying persisted exit_node must bind the same slot"
        );
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec2)).await,
            ReconcileOutcome::Applied
        );
        assert!(mesh.inner.active.load().same_slot(&slot1));
        assert_eq!(mesh.inner.active.load().view().generation, gen1);
        assert_eq!(starts.load(Ordering::SeqCst), 1);

        // Dropping an in-flight set_exit_node RPC future after Go accepted it still updates NodeIdentity on reply.
        let mut watch = mesh.changes();
        let _ = watch.borrow_and_update();
        hold_second.store(true, Ordering::SeqCst);
        {
            let mut fut = std::pin::pin!(mesh.set_exit_node("after-cancel"));
            tokio::select! {
                _ = &mut fut => panic!("held set_exit_node should wait for reply"),
                _ = entered_notify.notified() => {}
            }
        }
        let (cancel_bridge, cancel_id) = lock(&pending_reply).take().unwrap();
        cancel_bridge.control_reply(cancel_id, Ok("{}"));
        tokio::time::timeout(Duration::from_secs(2), watch.changed())
            .await
            .unwrap()
            .unwrap();
        let mut cfg_cancelled = cfg.clone();
        cfg_cancelled.exit_node = "after-cancel".into();
        let spec_cancelled = stage_spec(
            &mesh,
            cfg_cancelled.clone(),
            PathBuf::from("/tmp/ts-exit-id"),
            Vec::new(),
            None,
        )
        .await;
        assert!(
            spec_cancelled.slot().same_slot(&slot1),
            "cancelled set_exit_node that Go accepted must still update NodeIdentity"
        );
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_cancelled))
                .await,
            ReconcileOutcome::Applied
        );
        assert_eq!(mesh.inner.active.load().view().generation, gen1);

        // Same-slot stop + restart (generation bump) during an in-flight set_exit_node must not clobber gen 2.
        hold_second.store(true, Ordering::SeqCst);
        let mesh_gen_call = mesh.clone();
        let gen_call = tokio::spawn(async move { mesh_gen_call.set_exit_node("old-gen").await });
        tokio::time::timeout(Duration::from_secs(2), entered_notify.notified())
            .await
            .unwrap();
        let (old_gen_bridge, old_gen_id) = lock(&pending_reply).take().unwrap();
        mesh.halt();
        mesh.drained().await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::StartCurrent).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while mesh.inner.active.load().controllable().is_err()
                || mesh.inner.active.load().view().generation <= gen1
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let gen2 = mesh.inner.active.load().view().generation;
        assert!(gen2 > gen1);
        old_gen_bridge.control_reply(old_gen_id, Ok("{}"));
        let _ = gen_call.await.unwrap();
        let spec_gen2_reload = stage_spec(
            &mesh,
            cfg_cancelled,
            PathBuf::from("/tmp/ts-exit-id"),
            Vec::new(),
            None,
        )
        .await;
        assert!(
            spec_gen2_reload.slot().same_slot(&slot1),
            "stale old-generation set_exit_node reply must not overwrite restarted generation identity"
        );

        // Concurrent slot swap during an in-flight set_exit_node must not clobber the new slot.
        hold_second.store(true, Ordering::SeqCst);
        let mesh_call = mesh.clone();
        let in_flight = tokio::spawn(async move { mesh_call.set_exit_node("stale-exit").await });
        tokio::time::timeout(Duration::from_secs(2), entered_notify.notified())
            .await
            .unwrap();

        let mut cfg_new = cfg.clone();
        cfg_new.hostname = "node-new".into();
        let spec_new = stage_spec(
            &mesh,
            cfg_new.clone(),
            PathBuf::from("/tmp/ts-exit-new"),
            Vec::new(),
            None,
        )
        .await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_new)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while starts.load(Ordering::SeqCst) < 3
                || mesh.inner.active.load().controllable().is_err()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let slot_new = mesh.inner.active.load_full();
        let gen_new = slot_new.view().generation;

        let (old_bridge, old_id) = lock(&pending_reply).take().unwrap();
        old_bridge.control_reply(old_id, Ok("{}"));
        in_flight.await.unwrap().unwrap();

        // Reloading the new slot with its original empty exit_node must bind the exact same slot & gen.
        let spec_new_reload = stage_spec(
            &mesh,
            cfg_new,
            PathBuf::from("/tmp/ts-exit-new"),
            Vec::new(),
            None,
        )
        .await;
        assert!(
            spec_new_reload.slot().same_slot(&slot_new),
            "stale set_exit_node completion must not overwrite the replacement slot identity"
        );
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_new_reload))
                .await,
            ReconcileOutcome::Applied
        );
        assert!(mesh.inner.active.load().same_slot(&slot_new));
        assert_eq!(mesh.inner.active.load().view().generation, gen_new);
        mesh.stop().await;
        tracked.token.cancel();
        tracked.tracker.close();
        tracked.tracker.wait().await;
    }

    #[tokio::test]
    async fn mesh_control_cancelled_mid_await_cleans_pending_control_slot() {
        use crate::launch::tests::{MockNode, MockState};

        let tracked = crate::testing::Tracked::new();
        let launch_holder: Arc<Mutex<Option<Arc<Launch>>>> = Arc::new(Mutex::new(None));
        let entered = Arc::new(Notify::new());
        let (lh_cb, entered_cb) = (launch_holder.clone(), entered.clone());
        let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
            let (lh_cb, entered_cb) = (lh_cb.clone(), entered_cb.clone());
            Box::pin(async move {
                let (launch, bridge) = Launch::spawn_with(start, &tasks, |_bridge| {
                    let state = Arc::new(MockState::default());
                    *lock(&state.on_control) = Some(Box::new(move |_id, _req| {
                        entered_cb.notify_one();
                        true
                    }));
                    Ok(ManagedNode::Mock(MockNode {
                        state,
                        rx_taken: false,
                    }))
                })?;
                bridge.event(Event::Netmap(r#"{"state":"Running","self":{"id":"s"}}"#));
                *lock(&lh_cb) = Some(launch.clone());
                Ok(launch)
            })
        });

        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let spec = sample_spec(&mesh, true).await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&launch_holder).is_none() || mesh.inner.active.load().controllable().is_err()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let launch = lock(&launch_holder).as_ref().unwrap().clone();
        assert_eq!(launch.pending_control_count(), 0);

        {
            let mut fut = std::pin::pin!(mesh.logout());
            tokio::select! {
                _ = &mut fut => panic!("logout stub never replies"),
                _ = entered.notified() => {}
            }
            assert_eq!(launch.pending_control_count(), 1);
        }
        assert_eq!(
            launch.pending_control_count(),
            0,
            "dropping MeshControl future mid-await must immediately remove pending control slot"
        );
        mesh.stop().await;
        tracked.token.cancel();
        tracked.tracker.close();
        tracked.tracker.wait().await;
    }

    #[tokio::test]
    async fn mesh_control_ping_enforces_short_timeout_in_rust() {
        use crate::launch::tests::{MockNode, MockState};

        let tracked = crate::testing::Tracked::new();
        let seen_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let reply_mode = Arc::new(Mutex::new("hang"));
        let (reqs_cb, mode_cb) = (seen_reqs.clone(), reply_mode.clone());
        let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
            let (reqs_cb, mode_cb) = (reqs_cb.clone(), mode_cb.clone());
            Box::pin(async move {
                let (launch, bridge) = Launch::spawn_with(start, &tasks, |bridge| {
                    let state = Arc::new(MockState::default());
                    let b = bridge.clone();
                    *lock(&state.on_control) = Some(Box::new(move |id, req| {
                        lock(&reqs_cb).push(req.to_string());
                        match *lock(&mode_cb) {
                            "go_timeout" => b.control_reply(id, Err("context deadline exceeded")),
                            "ok" => b.control_reply(
                                id,
                                Ok(r#"{"latency_ms":2.0,"endpoint":"198.51.100.1:41641"}"#),
                            ),
                            _ => {}
                        }
                        true
                    }));
                    Ok(ManagedNode::Mock(MockNode {
                        state,
                        rx_taken: false,
                    }))
                })?;
                bridge.event(Event::Netmap(r#"{"state":"Running","self":{"id":"s"}}"#));
                Ok(launch)
            })
        });

        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let spec = sample_spec(&mesh, true).await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while mesh.inner.active.load().controllable().is_err() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let start = tokio::time::Instant::now();
        let err = mesh
            .ping(
                "100.64.0.2".parse().unwrap(),
                tokio::time::Instant::now() + Duration::from_millis(15),
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "short ping timeout must not wait for 30s CONTROL_TIMEOUT"
        );

        // Go deadline exceeded error must preserve io::ErrorKind::TimedOut.
        *lock(&reply_mode) = "go_timeout";
        let go_err = mesh
            .ping(
                "100.64.0.2".parse().unwrap(),
                tokio::time::Instant::now() + Duration::from_secs(5),
            )
            .await
            .unwrap_err();
        assert_eq!(go_err.kind(), io::ErrorKind::TimedOut);

        // Contended slot-lock admission must time out at deadline without submitting to Go (Blocking 7).
        *lock(&reply_mode) = "ok";
        let reqs_before = lock(&seen_reqs).len();
        let slot = mesh.inner.active.load_full();
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let _guard = slot.hold_state_for_test();
            let _ = locked_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(2));
        });
        locked_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let t0 = tokio::time::Instant::now();
        let err = mesh
            .ping(
                "100.64.0.2".parse().unwrap(),
                tokio::time::Instant::now() + Duration::from_millis(20),
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            t0.elapsed() < Duration::from_millis(200),
            "ping admission must not block past deadline on contended slot lock"
        );
        let _ = release_tx.send(());
        holder.join().unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert_eq!(
            lock(&seen_reqs).len(),
            reqs_before,
            "expired ping admission must never submit a request to Go after lock release"
        );

        // Admission that finishes before deadline must forward only the remaining budget to Go.
        let slot = mesh.inner.active.load_full();
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let _guard = slot.hold_state_for_test();
            let _ = locked_tx.send(());
            std::thread::sleep(Duration::from_millis(50));
        });
        locked_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        mesh.ping(
            "100.64.0.2".parse().unwrap(),
            tokio::time::Instant::now() + Duration::from_millis(300),
        )
        .await
        .unwrap();
        holder.join().unwrap();
        let rem_req: Value = serde_json::from_str(lock(&seen_reqs).last().unwrap()).unwrap();
        let rem_ms = rem_req["timeout_ms"].as_u64().unwrap();
        assert!(
            rem_ms < 275,
            "ping must forward remaining budget after admission wait, got {rem_ms}ms of 300ms"
        );

        mesh.stop().await;
        tracked.token.cancel();
        tracked.tracker.close();
        tracked.tracker.wait().await;
    }

    #[tokio::test(start_paused = true)]
    async fn mesh_control_status_never_blocks_on_hanging_traffic_and_coalesces_samples() {
        use crate::launch::tests::{MockNode, MockState};

        let tracked = crate::testing::Tracked::new();
        let traffic_calls = Arc::new(AtomicUsize::new(0));
        let tc_cb = traffic_calls.clone();
        let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
            let tc_cb = tc_cb.clone();
            Box::pin(async move {
                let (launch, bridge) = Launch::spawn_with(start, &tasks, |_bridge| {
                    let state = Arc::new(MockState::default());
                    *lock(&state.on_control) = Some(Box::new(move |_id, req| {
                        if req.contains("\"traffic\"") {
                            tc_cb.fetch_add(1, Ordering::SeqCst);
                        }
                        // Never reply: simulates a hung Go traffic query.
                        true
                    }));
                    Ok(ManagedNode::Mock(MockNode {
                        state,
                        rx_taken: false,
                    }))
                })?;
                bridge.event(Event::Netmap(
                    &json!({
                        "state": "Running",
                        "tailnet": "hang.test",
                        "self": {"id": "s", "addrs": ["100.64.0.1"]},
                        "peers": [{"id": "p1", "name": "peer-1", "addrs": ["100.64.0.2"]}]
                    })
                    .to_string(),
                ));
                Ok(launch)
            })
        });

        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let spec = sample_spec(&mesh, true).await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec)).await,
            ReconcileOutcome::Applied
        );
        for _ in 0..10_000 {
            if mesh.inner.active.load().controllable().is_ok() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(mesh.inner.active.load().controllable().is_ok());
        let started = tokio::time::Instant::now();
        for _ in 0..5 {
            let st = mesh.status().await;
            assert_eq!(st.state, MeshState::Running);
            assert_eq!((st.peers[0].rx, st.peers[0].tx), (0, 0));
        }
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "status() must return immediately without waiting on hanging traffic RPC"
        );
        for _ in 0..5 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            traffic_calls.load(Ordering::SeqCst),
            1,
            "concurrent/repeated status calls must coalesce to one in-flight traffic sample"
        );
        mesh.stop().await;
        tracked.token.cancel();
        tracked.tracker.close();
        tracked.tracker.wait().await;
    }

    #[tokio::test]
    async fn mesh_control_queued_cancel_skips_new_slot_and_staged_candidate_revokes_old_gen() {
        use crate::launch::tests::{MockNode, MockState};

        let tracked = crate::testing::Tracked::new();
        type PendingControl = (Arc<crate::tunnel::Bridge>, u64, String);
        let pending: Arc<Mutex<Vec<PendingControl>>> = Arc::new(Mutex::new(Vec::new()));
        let entered = Arc::new(Notify::new());
        let hold_next = Arc::new(AtomicBool::new(false));
        let seen_by_node = Arc::new(Mutex::new(Vec::<(usize, String)>::new()));
        let starts = Arc::new(AtomicUsize::new(0));
        let (pending_cb, entered_cb, hold_cb, seen_cb, starts_cb) = (
            pending.clone(),
            entered.clone(),
            hold_next.clone(),
            seen_by_node.clone(),
            starts.clone(),
        );
        let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
            let (pending_cb, entered_cb, hold_cb, seen_cb, starts_cb) = (
                pending_cb.clone(),
                entered_cb.clone(),
                hold_cb.clone(),
                seen_cb.clone(),
                starts_cb.clone(),
            );
            Box::pin(async move {
                let idx = starts_cb.fetch_add(1, Ordering::SeqCst) + 1;
                let (launch, bridge) = Launch::spawn_with(start, &tasks, |bridge| {
                    let state = Arc::new(MockState::default());
                    let b = bridge.clone();
                    *lock(&state.on_control) = Some(Box::new(move |id, req| {
                        lock(&seen_cb).push((idx, req.to_string()));
                        if hold_cb.swap(false, Ordering::SeqCst) {
                            lock(&pending_cb).push((b.clone(), id, req.to_string()));
                            entered_cb.notify_one();
                        } else {
                            b.control_reply(id, Ok("{}"));
                        }
                        true
                    }));
                    Ok(ManagedNode::Mock(MockNode {
                        state,
                        rx_taken: false,
                    }))
                })?;
                bridge.event(Event::Netmap(r#"{"state":"Running","self":{"id":"s"}}"#));
                Ok(launch)
            })
        });

        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let mut cfg_a = base_config(true);
        cfg_a.hostname = "node-a".into();
        let spec_a = stage_spec(
            &mesh,
            cfg_a.clone(),
            PathBuf::from("/tmp/ts-q-a"),
            Vec::new(),
            None,
        )
        .await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_a)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while mesh.inner.active.load().controllable().is_err() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        // Part 1 (Blocking 5): client 1 holds exit_node_mu; client 2 queues then cancels before lock;
        // slot swaps to node-b; client 1 finishes -> cancelled client 2 must NEVER write to node-b.
        hold_next.store(true, Ordering::SeqCst);
        let mesh1 = mesh.clone();
        let first = tokio::spawn(async move { mesh1.set_exit_node("exit-1").await });
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .unwrap();
        {
            let mut queued = std::pin::pin!(mesh.set_exit_node("cancelled-queued"));
            // Poll once so it registers on exit_node_mu, then drop to simulate caller cancellation.
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(std::future::Future::poll(queued.as_mut(), &mut cx).is_pending());
        }
        let mut cfg_b = base_config(true);
        cfg_b.hostname = "node-b".into();
        let spec_b = stage_spec(
            &mesh,
            cfg_b.clone(),
            PathBuf::from("/tmp/ts-q-b"),
            Vec::new(),
            None,
        )
        .await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec_b)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while starts.load(Ordering::SeqCst) < 2
                || mesh.inner.active.load().controllable().is_err()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let (b1, id1, _) = lock(&pending).pop().unwrap();
        b1.control_reply(id1, Ok("{}"));
        first.await.unwrap().unwrap();
        // Run a normal write through the same exit_node_mu serial queue as a deterministic barrier.
        mesh.set_exit_node(&cfg_b.exit_node).await.unwrap();
        assert!(
            !lock(&seen_by_node)
                .iter()
                .any(|(_, req)| req.contains("cancelled-queued")),
            "cancelled queued set_exit_node must never run on the replacement slot"
        );

        // Part 2 (Blocking 6): stage candidate matching node-b (reuses slot_b), then runtime
        // set_exit_node changes current identity, then reconcile(candidate) must revoke old gen
        // BEFORE starting the fresh generation on slot_b.
        let slot_b = mesh.inner.active.load_full();
        let gen_before = slot_b.view().generation;
        let staged_b = stage_spec(
            &mesh,
            cfg_b.clone(),
            PathBuf::from("/tmp/ts-q-b"),
            Vec::new(),
            None,
        )
        .await;
        assert!(staged_b.slot().same_slot(&slot_b));
        mesh.set_exit_node("runtime-changed").await.unwrap();
        // Verify prepared commit takes the revoke path (SameSlotAssist) rather than skipping revoke.
        let prep = mesh.prepare_candidate_commit(&staged_b, CommitTarget::Running);
        let CommitPrep::SameSlotAssist(attempt) = prep else {
            panic!(
                "same-slot candidate after runtime exit_node change must revoke old generation first"
            );
        };
        attempt.revoke();
        slot_b.finish_close_deferred(attempt.id).run();
        assert!(
            !slot_b.is_live_gen(gen_before),
            "old generation must be revoked and closed before replacement starts"
        );
        // Complete installing `staged_b` on `slot_b`, then test the full end-to-end `reconcile` path.
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(staged_b)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while mesh.inner.active.load().controllable().is_err()
                || mesh.inner.active.load().view().generation <= gen_before
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let gen_mid = mesh.inner.active.load().view().generation;
        assert!(mesh.inner.active.load().same_slot(&slot_b));
        let staged_b3 =
            stage_spec(&mesh, cfg_b, PathBuf::from("/tmp/ts-q-b"), Vec::new(), None).await;
        assert!(staged_b3.slot().same_slot(&slot_b));
        mesh.set_exit_node("runtime-changed-2").await.unwrap();
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(staged_b3))
                .await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while mesh.inner.active.load().controllable().is_err()
                || mesh.inner.active.load().view().generation <= gen_mid
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(mesh.inner.active.load().same_slot(&slot_b));
        assert!(mesh.inner.active.load().view().generation > gen_mid);

        mesh.stop().await;
        tracked.token.cancel();
        tracked.tracker.close();
        tracked.tracker.wait().await;
    }

    #[tokio::test]
    async fn mesh_control_set_exit_node_commits_identity_across_transient_reauth_on_same_gen() {
        use crate::launch::tests::{MockNode, MockState};

        let tracked = crate::testing::Tracked::new();
        type PendingExit = (Arc<crate::tunnel::Bridge>, u64);
        let pending: Arc<Mutex<Option<PendingExit>>> = Arc::new(Mutex::new(None));
        let entered = Arc::new(Notify::new());
        let bridge_holder: Arc<Mutex<Option<Arc<crate::tunnel::Bridge>>>> =
            Arc::new(Mutex::new(None));
        let (pending_cb, entered_cb, bridge_cb) =
            (pending.clone(), entered.clone(), bridge_holder.clone());
        let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
            let (pending_cb, entered_cb, bridge_cb) =
                (pending_cb.clone(), entered_cb.clone(), bridge_cb.clone());
            Box::pin(async move {
                let (launch, bridge) = Launch::spawn_with(start, &tasks, |bridge| {
                    let state = Arc::new(MockState::default());
                    let b = bridge.clone();
                    *lock(&state.on_control) = Some(Box::new(move |id, req| {
                        if req.contains("set_exit_node") {
                            *lock(&pending_cb) = Some((b.clone(), id));
                            entered_cb.notify_one();
                        }
                        true
                    }));
                    Ok(ManagedNode::Mock(MockNode {
                        state,
                        rx_taken: false,
                    }))
                })?;
                *lock(&bridge_cb) = Some(bridge.clone());
                bridge.event(Event::Netmap(r#"{"state":"Running","self":{"id":"s"}}"#));
                Ok(launch)
            })
        });

        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let cfg = base_config(true);
        let spec = stage_spec(
            &mesh,
            cfg.clone(),
            PathBuf::from("/tmp/ts-reauth"),
            Vec::new(),
            None,
        )
        .await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while mesh.inner.active.load().controllable().is_err() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let slot_before = mesh.inner.active.load_full();
        let gen_before = slot_before.view().generation;
        let bridge = lock(&bridge_holder).as_ref().unwrap().clone();

        let mesh_call = mesh.clone();
        let call = tokio::spawn(async move { mesh_call.set_exit_node("exit-b").await });
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .unwrap();

        // Transiently leave Running (NeedsLogin) on the SAME slot/generation before Go replies.
        bridge.event(Event::LoginUrl("https://reauth.example/1"));
        assert!(mesh.inner.active.load().controllable().is_err());

        let (b, id) = lock(&pending).take().unwrap();
        b.control_reply(id, Ok("{}"));
        call.await.unwrap().unwrap();

        // Recover Running and reload with exit_node="exit-b": identity must match and reuse the slot/gen.
        bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.1"}"#));
        bridge.event(Event::Netmap(r#"{"state":"Running","self":{"id":"s"}}"#));
        let mut next_cfg = cfg;
        next_cfg.exit_node = "exit-b".into();
        let staged = stage_spec(
            &mesh,
            next_cfg,
            PathBuf::from("/tmp/ts-reauth"),
            Vec::new(),
            None,
        )
        .await;
        assert!(staged.slot().same_slot(&slot_before));
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(staged)).await,
            ReconcileOutcome::Applied
        );
        assert_eq!(
            mesh.inner.active.load().view().generation,
            gen_before,
            "committed exit_node identity across transient NeedsLogin must keep the same generation"
        );

        mesh.stop().await;
        tracked.token.cancel();
        tracked.tracker.close();
        tracked.tracker.wait().await;
    }

    #[tokio::test]
    async fn mesh_control_status_lock_free_and_degrades_failed_traffic_to_zero() {
        use crate::launch::tests::{MockNode, MockState};

        let tracked = crate::testing::Tracked::new();
        let reply_text = Arc::new(Mutex::new(Ok::<&'static str, &'static str>(
            r#"[{"id":"p1","rx":42,"tx":84}]"#,
        )));
        let completed = Arc::new(AtomicUsize::new(0));
        let (reply_cb, done_cb) = (reply_text.clone(), completed.clone());
        let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
            let (reply_cb, done_cb) = (reply_cb.clone(), done_cb.clone());
            Box::pin(async move {
                let (launch, bridge) = Launch::spawn_with(start, &tasks, |bridge| {
                    let state = Arc::new(MockState::default());
                    let b = bridge.clone();
                    *lock(&state.on_control) = Some(Box::new(move |id, req| {
                        if req.contains("\"traffic\"") {
                            b.control_reply(id, *lock(&reply_cb));
                            done_cb.fetch_add(1, Ordering::SeqCst);
                        }
                        true
                    }));
                    Ok(ManagedNode::Mock(MockNode {
                        state,
                        rx_taken: false,
                    }))
                })?;
                bridge.event(Event::Netmap(
                    &json!({
                        "state": "Running",
                        "tailnet": "lockfree.test",
                        "self": {"id": "s", "addrs": ["100.64.0.1"]},
                        "peers": [{"id": "p1", "name": "peer-1", "addrs": ["100.64.0.2"]}]
                    })
                    .to_string(),
                ));
                Ok(launch)
            })
        });

        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let spec = sample_spec(&mesh, true).await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while mesh.inner.active.load().controllable().is_err() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        // Part 1: status() must return immediately even while SlotInner.state lock is held.
        let slot = mesh.inner.active.load_full();
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let _held = slot.hold_state_for_test();
            let _ = locked_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_millis(150));
        });
        locked_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let t0 = tokio::time::Instant::now();
        let st = mesh.status().await;
        let elapsed = t0.elapsed();
        let _ = release_tx.send(());
        holder.join().unwrap();
        assert_eq!(st.state, MeshState::Running);
        assert!(
            elapsed < Duration::from_millis(50),
            "status() must not block on SlotInner.state lock, took {elapsed:?}"
        );

        // Part 2: first sample populates (42, 84); subsequent traffic failure must degrade cached counts to (0, 0).
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let st = mesh.status().await;
                if st.peers[0].rx == 42 && st.peers[0].tx == 84 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        *lock(&reply_text) = Err("backend failed");
        let before = completed.load(Ordering::SeqCst);
        let _ = mesh.status().await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while completed.load(Ordering::SeqCst) == before {
                tokio::task::yield_now().await;
            }
            loop {
                let st = mesh.status().await;
                if st.peers[0].rx == 0 && st.peers[0].tx == 0 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        mesh.stop().await;
        tracked.token.cancel();
        tracked.tracker.close();
        tracked.tracker.wait().await;
    }

    #[tokio::test]
    async fn mesh_control_rejects_calls_before_running_view_is_published() {
        use crate::launch::tests::{MockNode, MockState};

        let tracked = crate::testing::Tracked::new();
        let bridge_holder: Arc<Mutex<Option<Arc<crate::tunnel::Bridge>>>> =
            Arc::new(Mutex::new(None));
        let bridge_cb = bridge_holder.clone();
        let starter: NodeStarter = Arc::new(move |start, tasks, _cancel| {
            let bridge_cb = bridge_cb.clone();
            Box::pin(async move {
                let (launch, bridge) = Launch::spawn_with(start, &tasks, |bridge| {
                    let state = Arc::new(MockState::default());
                    let b = bridge.clone();
                    *lock(&state.on_control) = Some(Box::new(move |id, req| {
                        if req.contains("\"ping\"") {
                            b.control_reply(
                                id,
                                Ok(r#"{"latency_ms":1.0,"endpoint":"198.51.100.1:41641"}"#),
                            );
                        } else {
                            b.control_reply(id, Ok("{}"));
                        }
                        true
                    }));
                    Ok(ManagedNode::Mock(MockNode {
                        state,
                        rx_taken: false,
                    }))
                })?;
                *lock(&bridge_cb) = Some(bridge);
                Ok(launch)
            })
        });

        let mesh = Mesh::with_starter(test_platform(), tracked.tasks.clone(), starter);
        let spec = sample_spec(&mesh, true).await;
        assert_eq!(
            mesh.reconcile(ReconcileGoal::EnsureRunning(spec)).await,
            ReconcileOutcome::Applied
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&bridge_holder).is_none()
                || !mesh
                    .inner
                    .active
                    .load()
                    .is_live_gen(mesh.inner.active.load().view().generation)
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        let slot = mesh.inner.active.load_full();
        let bridge = lock(&bridge_holder).as_ref().unwrap().clone();
        let (paused_tx, paused_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        slot.set_after_drain_hook(Some(Box::new(move || {
            let _ = paused_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(2));
        })));
        let pub_thread = std::thread::spawn(move || {
            bridge.event(Event::Netmap(r#"{"state":"Running","self":{"id":"s"}}"#));
        });
        paused_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Raw digest is already Running in Stage 1, but Stage 3 has not published Running yet.
        assert_eq!(mesh.status().await.state, MeshState::Starting);
        assert_eq!(
            mesh.set_exit_node("router").await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(
            mesh.logout().await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(
            mesh.ping(
                "100.64.0.2".parse().unwrap(),
                tokio::time::Instant::now() + Duration::from_secs(1)
            )
            .await
            .unwrap_err()
            .kind(),
            io::ErrorKind::NotConnected
        );

        let _ = release_tx.send(());
        pub_thread.join().unwrap();
        assert_eq!(mesh.status().await.state, MeshState::Running);
        mesh.set_exit_node("router").await.unwrap();
        mesh.logout().await.unwrap();
        mesh.ping(
            "100.64.0.2".parse().unwrap(),
            tokio::time::Instant::now() + Duration::from_secs(1),
        )
        .await
        .unwrap();

        mesh.stop().await;
        tracked.token.cancel();
        tracked.tracker.close();
        tracked.tracker.wait().await;
    }
}
