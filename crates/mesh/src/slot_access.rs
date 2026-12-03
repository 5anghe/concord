use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use concord_common::mesh::{MeshStatus, NameClaim};
use concord_common::sync::lock;
use concord_platform::Platform;
use tokio::sync::watch;

use super::*;
use crate::tunnel::{DNS_TIMEOUT, ExchangeErr};

#[derive(Debug)]
pub(crate) enum TunnelGenErr {
    GenChanged,
    Io(io::Error),
}

#[cfg(test)]
struct SlotStateGuard<'a> {
    guard: Option<std::sync::MutexGuard<'a, SlotState>>,
    on_unlock: &'a Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

#[cfg(test)]
impl std::ops::Deref for SlotStateGuard<'_> {
    type Target = SlotState;

    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("slot state guard held")
    }
}

#[cfg(test)]
impl std::ops::DerefMut for SlotStateGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("slot state guard held")
    }
}

#[cfg(test)]
impl Drop for SlotStateGuard<'_> {
    fn drop(&mut self) {
        self.guard.take();
        let hook = lock(self.on_unlock).clone();
        if let Some(hook) = hook {
            hook();
        }
    }
}

#[must_use]
pub(crate) struct SlotDeferred {
    slot: TailnetSlot,
    stop_launch: Option<CancellationToken>,
    dropped_launch: Option<Arc<Launch>>,
    dropped_authority: Option<Authority>,
    dropped_view: Option<Arc<PublishedView>>,
    persist: Option<SuffixWrite>,
    notify: bool,
}

impl SlotDeferred {
    pub(crate) fn run(self) {
        if let Some(stop) = self.stop_launch {
            stop.cancel();
        }
        drop(self.dropped_launch);
        drop(self.dropped_authority);
        drop(self.dropped_view);
        if let Some(write) = self.persist {
            self.slot.0.tasks.spawn_blocking(move || {
                let _ = write.commit();
            });
        }
        if self.notify {
            self.slot.0.notify.notify_waiters();
        }
    }
}

impl TailnetSlot {
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn for_test(
        tailnet: Arc<Tailnet>,
        canonical_dir: PathBuf,
        receipts: DirReceipts,
        tasks: Tasks,
    ) -> Self {
        Self::for_mesh(
            tailnet,
            canonical_dir,
            receipts,
            tasks,
            watch::Sender::new(0),
        )
    }

    pub(crate) fn for_mesh(
        tailnet: Arc<Tailnet>,
        canonical_dir: PathBuf,
        receipts: DirReceipts,
        tasks: Tasks,
        events: watch::Sender<u64>,
    ) -> Self {
        Self::with_state(
            tailnet,
            SlotPhase::Staged,
            canonical_dir,
            receipts,
            tasks,
            events,
        )
    }

    pub(crate) fn stopped(
        tailnet: Arc<Tailnet>,
        receipts: DirReceipts,
        tasks: Tasks,
        events: watch::Sender<u64>,
    ) -> Self {
        Self::with_state(
            tailnet,
            SlotPhase::Stopped {
                claims: LiveClaims::Settled,
                receipt: None,
            },
            PathBuf::new(),
            receipts,
            tasks,
            events,
        )
    }

    fn with_state(
        tailnet: Arc<Tailnet>,
        phase: SlotPhase,
        canonical_dir: PathBuf,
        receipts: DirReceipts,
        tasks: Tasks,
        events: watch::Sender<u64>,
    ) -> Self {
        #[cfg(feature = "test-support")]
        let receipts_copy = receipts.clone();
        let store = tailnet.store();
        let state = SlotState {
            generation: 0,
            rev: 0,
            published_rev: 0,
            phase,
            authority: Authority::Own,
            tailnet,
            staged_leases: 0,
            canonical_dir,
            receipts,
            #[cfg(test)]
            on_tunnel_target_commit: None,
        };
        let view = ArcSwap::from_pointee(state.view());
        Self(Arc::new(SlotInner {
            state: Mutex::new(state),
            view,
            store,
            notify: Notify::new(),
            events,
            traffic: ArcSwap::from_pointee((0, Vec::new())),
            traffic_sampling: Arc::new(Semaphore::new(1)),
            tasks,
            #[cfg(feature = "test-support")]
            receipts: receipts_copy,
            #[cfg(any(test, feature = "test-support"))]
            settled_waiters: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(any(test, feature = "test-support"))]
            settled_waiter_notify: Notify::new(),
            #[cfg(test)]
            before_publish_hook: Mutex::new(None),
            #[cfg(test)]
            after_drain_hook: Mutex::new(None),
            #[cfg(test)]
            on_state_unlock: Mutex::new(None),
        }))
    }

    #[cfg(test)]
    pub(crate) fn set_before_outbound_publish(&self, hook: Option<Box<dyn FnOnce() + Send>>) {
        *lock(&self.0.before_publish_hook) = hook;
    }

    #[cfg(test)]
    pub(crate) fn set_after_drain_hook(&self, hook: Option<Box<dyn FnOnce() + Send>>) {
        *lock(&self.0.after_drain_hook) = hook;
    }

    #[cfg(test)]
    pub(crate) fn run_before_outbound_publish(&self) {
        let hook = lock(&self.0.before_publish_hook).take();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(test)]
    pub(crate) fn set_on_state_unlock(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        *lock(&self.0.on_state_unlock) = hook;
    }

    fn lock_state_raw(&self) -> std::sync::MutexGuard<'_, SlotState> {
        #[cfg(feature = "test-support")]
        match self.0.state.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(err)) => err.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                self.0.receipts.fire_on_slot_lock_contended();
                lock(&self.0.state)
            }
        }
        #[cfg(not(feature = "test-support"))]
        lock(&self.0.state)
    }

    #[cfg(test)]
    fn lock_state(&self) -> SlotStateGuard<'_> {
        SlotStateGuard {
            guard: Some(self.lock_state_raw()),
            on_unlock: &self.0.on_state_unlock,
        }
    }

    #[cfg(not(test))]
    fn lock_state(&self) -> std::sync::MutexGuard<'_, SlotState> {
        self.lock_state_raw()
    }

    #[cfg(test)]
    pub(crate) fn hold_state_for_test(&self) -> impl Sized + '_ {
        self.lock_state()
    }

    fn finish_deferred_locked(
        &self,
        state: &mut SlotState,
        outcome: StepOutcome,
    ) -> (StepOutcome, Option<Arc<PublishedView>>) {
        let old_view = if outcome.effect.republish() {
            let _ = state.bump_rev();
            state.published_rev = state.rev;
            let prev = self.0.view.swap(Arc::new(state.view()));
            bump_watch(&self.0.events);
            Some(prev)
        } else {
            None
        };
        (outcome, old_view)
    }

    /// Direct publication safe under `Mesh.current`: caller already revoked any previous gate in
    /// Step 2 (so `drain()` is unnecessary) and executes the returned `SlotDeferred` off-lock.
    /// A commit that holds to its candidate passes `refused`, recorded under the same lock when
    /// the slot refuses, so a close that finishes right after it cannot drop it (rule M2).
    pub(crate) fn apply_deferred(
        &self,
        event: SlotEvent<'_>,
        refused: Option<&'static str>,
    ) -> (ApplyResult, SlotDeferred) {
        let (outcome, old_view) = {
            let mut state = self.lock_state();
            let outcome = state.apply(event);
            if let Some(why) = refused
                && !matches!(
                    outcome.result,
                    ApplyResult::Applied | ApplyResult::Started { .. }
                )
            {
                state.fail_after_close(why);
            }
            self.finish_deferred_locked(&mut state, outcome)
        };
        self.split_outcome(outcome, old_view)
    }

    /// Three-stage view publication (called off `Mesh.current` lock; `§13.7 ③.2`, 三审 3):
    /// 1. Under `SlotInner.state`: apply transition, bump `rev`, store `node.rev` (`SeqCst`),
    ///    and capture the `PublishedView` snapshot bound to that exact `target_rev`.
    /// 2. Off `SlotInner.state`: call `node.drain()` so any synchronous FFI call that won an
    ///    earlier revision finishes enqueuing before `target_rev` becomes visible.
    /// 3. Under `SlotInner.state`: publish `target_rev`'s snapshot only if `published_rev < target_rev`
    ///    (never publishing an undrained newer `state.rev`).
    pub(crate) fn apply(&self, event: SlotEvent<'_>) -> ApplyResult {
        let (outcome, pending_publish) = {
            let mut state = self.lock_state();
            let outcome = state.apply(event);
            let pending = if outcome.effect.republish() {
                let (target_rev, drain_node) = state.bump_rev();
                Some((target_rev, drain_node, Arc::new(state.view())))
            } else {
                None
            };
            (outcome, pending)
        };
        let old_view = if let Some((target_rev, drain_node, view)) = pending_publish {
            if let Some(node) = drain_node {
                node.drain();
            }
            #[cfg(test)]
            {
                let hook = lock(&self.0.after_drain_hook).take();
                if let Some(hook) = hook {
                    hook();
                }
            }
            let mut state = self.lock_state();
            if state.published_rev < target_rev {
                state.published_rev = target_rev;
                let prev = self.0.view.swap(view);
                bump_watch(&self.0.events);
                Some(prev)
            } else {
                Some(view)
            }
        } else {
            None
        };
        let (result, deferred) = self.split_outcome(outcome, old_view);
        deferred.run();
        result
    }

    fn split_outcome(
        &self,
        outcome: StepOutcome,
        dropped_view: Option<Arc<PublishedView>>,
    ) -> (ApplyResult, SlotDeferred) {
        let deferred = SlotDeferred {
            slot: self.clone(),
            stop_launch: outcome.stop_launch,
            dropped_launch: outcome.dropped_launch,
            dropped_authority: outcome.dropped_authority,
            dropped_view,
            persist: outcome.persist,
            notify: outcome.effect.notify(),
        };
        (outcome.result, deferred)
    }

    /// Step 1 of 3-step teardown (safe under `Mesh.current` lock; acquires only `SlotInner.state`).
    pub(crate) fn declare_teardown(&self, event: TeardownEvent) -> Option<Attempt> {
        let (attempt, transitioned) = {
            let mut state = self.lock_state();
            state.declare_teardown(event)
        };
        if transitioned {
            self.0.notify.notify_waiters();
        }
        attempt
    }

    /// Atomic single-slot-lock decision for `StartCurrent` (`§13.7 ③.2/③.3`).
    pub(crate) fn prepare_start_current(&self, env: &DialEnv, opts: &SockOpts) -> SameSlotDecision {
        self.lock_state().prepare_start_current(env, opts)
    }

    /// Atomic single-slot-lock decision for same-slot candidate commits (`§13.7 ③.1/③.2/③.3`).
    pub(crate) fn prepare_same_slot_commit(
        &self,
        target: CommitTarget,
        lease: &AtomicBool,
        env: &DialEnv,
        opts: &SockOpts,
    ) -> SameSlotDecision {
        let (decision, transitioned) = {
            let mut state = self.lock_state();
            state.prepare_same_slot_commit(target, lease, env, opts)
        };
        if transitioned {
            self.0.notify.notify_waiters();
        }
        decision
    }

    /// Step 3 of 3-step teardown returning off-lock effects (safe under `Mesh.current`).
    pub(crate) fn finish_close_deferred(&self, attempt_id: u64) -> SlotDeferred {
        let (outcome, old_view) = {
            let mut state = self.lock_state();
            let outcome = state.finish_close(attempt_id);
            self.finish_deferred_locked(&mut state, outcome)
        };
        self.split_outcome(outcome, old_view).1
    }

    /// Step 3 of 3-step teardown (idempotent; acquires only `SlotInner.state` then runs off-lock
    /// stop cancel / launch drop).
    pub(crate) fn finish_close(&self, attempt_id: u64) {
        self.finish_close_deferred(attempt_id).run();
    }

    /// Full 3-step teardown executed by `AttemptExit` (always called off `Mesh.current` and
    /// `SlotInner.state` locks): declare if still `Active` -> off-lock revoke -> idempotent publish.
    pub(crate) fn complete_attempt_exit(&self, attempt: &Attempt, reason: ExitReason) {
        let _ = self.declare_teardown(TeardownEvent::AttemptFail {
            attempt_id: attempt.id,
            generation: attempt.generation,
            reason,
        });
        attempt.revoke();
        self.finish_close(attempt.id);
    }

    #[cfg(test)]
    pub(crate) fn fail_active_for_test(&self, reason: ExitReason) {
        if let Some(attempt) = self.declare_teardown(TeardownEvent::Admin {
            target: ClosingTarget::Failed,
            reason: Some(reason),
        }) {
            attempt.revoke();
            self.finish_close(attempt.id);
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn starting_receipt(&self) -> Option<watch::Receiver<bool>> {
        match &lock(&self.0.state).phase {
            SlotPhase::Active {
                attempt,
                sub: ActiveSub::Starting,
                ..
            } => Some(attempt.receipt.done.clone()),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn current_suffixes(&self) -> Vec<String> {
        lock(&self.0.state).tailnet.current_suffixes()
    }

    pub(crate) fn is_running(&self) -> bool {
        let phase = &lock(&self.0.state).phase;
        phase.is_active() || phase.is_closing()
    }

    pub(crate) fn is_sealed_terminal(&self) -> bool {
        self.lock_state().phase.is_sealed_terminal()
    }

    #[cfg(test)]
    pub(crate) fn is_healthy(&self) -> bool {
        !lock(&self.0.state).phase.is_unhealthy()
    }

    pub(crate) fn is_retired(&self) -> bool {
        self.lock_state().phase.is_retired()
    }

    pub(crate) fn failed_reason(&self) -> Option<String> {
        match &lock(&self.0.state).phase {
            SlotPhase::Failed { reason, .. } | SlotPhase::Sealed { reason, .. } => {
                Some(reason.clone())
            }
            _ => None,
        }
    }

    pub(crate) fn refuse_error(&self, fallback: &'static str) -> io::Error {
        if let Some(reason) = self.failed_reason() {
            return io::Error::new(io::ErrorKind::Unsupported, reason);
        }
        if self.is_retired() {
            return io::Error::new(
                io::ErrorKind::NotConnected,
                "tailscale mesh generation was replaced",
            );
        }
        io::Error::new(io::ErrorKind::NotConnected, fallback)
    }

    fn active_launch(&self) -> io::Result<(u64, Arc<Launch>)> {
        let state = self.lock_state();
        match &state.phase {
            SlotPhase::Active {
                sub: ActiveSub::Running { launch },
                ..
            } => Ok((state.generation, launch.clone())),
            SlotPhase::Failed { reason, .. } | SlotPhase::Sealed { reason, .. } => {
                Err(io::Error::new(io::ErrorKind::Unsupported, reason.clone()))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "tailscale mesh is not running",
            )),
        }
    }

    pub(crate) fn is_live_gen(&self, generation: u64) -> bool {
        self.active_launch().is_ok_and(|(cur, _)| cur == generation)
    }

    pub(crate) fn controllable(&self) -> io::Result<(u64, Arc<Launch>)> {
        let (generation, launch) = self.active_launch()?;
        let view = self.view();
        if view.generation != generation || !view.is_controllable() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "tailscale mesh is not running",
            ));
        }
        Ok((generation, launch))
    }

    pub(crate) fn status(&self) -> MeshStatus {
        let view = self.view();
        let mut status = view.mesh_status();
        if status.state == concord_common::mesh::MeshState::Running && !status.peers.is_empty() {
            let cached = self.0.traffic.load();
            if cached.0 == view.generation {
                crate::control::apply_traffic(&mut status, &cached.1);
            }
            self.request_traffic_sample(view.generation);
        }
        status
    }

    fn request_traffic_sample(&self, generation: u64) {
        let Ok(permit) = self.0.traffic_sampling.clone().try_acquire_owned() else {
            return;
        };
        let weak = Arc::downgrade(&self.0);
        self.0.tasks.spawn_detached(async move {
            let _permit = permit;
            if let Some(slot) = weak.upgrade().map(TailnetSlot)
                && let Ok((cur, launch)) = slot.controllable()
                && cur == generation
            {
                let req = crate::control::traffic(concord_common::mesh::CONTROL_TIMEOUT);
                let counts = launch
                    .control(&req)
                    .await
                    .ok()
                    .and_then(|reply| crate::control::parse_traffic(&reply).ok())
                    .unwrap_or_default();
                if slot.is_live_gen(generation) {
                    slot.0.traffic.store(Arc::new((generation, counts)));
                }
            }
        });
    }

    pub(crate) fn view(&self) -> Arc<PublishedView> {
        self.0.view.load_full()
    }

    pub(crate) fn snapshot(&self) -> Arc<Snapshot> {
        self.0.view.load().snapshot.clone()
    }

    pub(crate) fn suffix_store(&self) -> Arc<crate::remembered::SuffixStore> {
        self.0.store.clone()
    }

    pub(crate) fn name(&self, host: &str) -> NameClaim {
        self.0.view.load().name(host)
    }

    pub(crate) fn addr(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.0.view.load().addr(ip)
    }

    pub(crate) fn has_subnets(&self) -> bool {
        self.0.view.load().has_subnets()
    }

    pub(crate) fn completions(&self, host: &str) -> Vec<String> {
        self.0.view.load().snapshot.claims.completions(host)
    }

    #[cfg(test)]
    pub(crate) fn watch(&self) -> watch::Receiver<u64> {
        self.0.events.subscribe()
    }

    /// Waits without spinning until `PublishedView.rev` advances past `seen_rev` or `deadline`.
    pub(crate) async fn wait_view_after(
        &self,
        seen_rev: u64,
        deadline: tokio::time::Instant,
    ) -> io::Result<()> {
        let mut rx = self.0.events.subscribe();
        while self.0.view.load().rev == seen_rev {
            match tokio::time::timeout_at(deadline, rx.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err(io::Error::from(io::ErrorKind::BrokenPipe)),
                Err(_) => return Err(io::Error::from(io::ErrorKind::TimedOut)),
            }
        }
        Ok(())
    }

    pub(crate) fn stage_lease(&self) -> Arc<StagedGuard> {
        let _ = self.apply(SlotEvent::Acquire(AcquireKind::NewSlot));
        Arc::new(StagedGuard::new(self.clone()))
    }

    pub(crate) fn stage_lease_if_healthy(&self) -> Option<Arc<StagedGuard>> {
        match self.apply(SlotEvent::Acquire(AcquireKind::ReuseHealthy)) {
            ApplyResult::LeaseAcquired => Some(Arc::new(StagedGuard::new(self.clone()))),
            _ => None,
        }
    }

    pub(crate) fn retire_deferred(&self) -> (Arc<FrozenClaims>, SlotDeferred) {
        let (frozen, outcome, old_view) = {
            let mut state = self.lock_state();
            let (frozen, outcome) = state.retire();
            let (outcome, old_view) = self.finish_deferred_locked(&mut state, outcome);
            (frozen, outcome, old_view)
        };
        let (_, deferred) = self.split_outcome(outcome, old_view);
        (frozen, deferred)
    }

    #[cfg(test)]
    pub(crate) fn retire(&self) -> Arc<FrozenClaims> {
        let (frozen, deferred) = self.retire_deferred();
        deferred.run();
        frozen
    }

    pub(crate) fn same_slot(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub(crate) fn link_changed(&self, platform: &dyn Platform) {
        let launch = match &lock(&self.0.state).phase {
            SlotPhase::Active {
                sub: ActiveSub::Running { launch },
                ..
            } => Some(launch.clone()),
            _ => None,
        };
        if let Some(launch) = launch {
            launch.link_changed();
        }
        let links = platform.local_prefixes();
        let _ = self.apply(SlotEvent::RefreshLinks { links: &links });
    }

    pub(crate) async fn settled(&self) {
        let mut rx = self.0.events.subscribe();
        #[cfg(any(test, feature = "test-support"))]
        let mut counted = false;
        while self.0.view.load().is_waiting() {
            #[cfg(any(test, feature = "test-support"))]
            if !counted {
                counted = true;
                self.0.settled_waiters.fetch_add(1, Ordering::SeqCst);
                self.0.settled_waiter_notify.notify_waiters();
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) async fn wait_for_settled_waiters(&self, target: usize) {
        loop {
            let notified = self.0.settled_waiter_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.0.settled_waiters.load(Ordering::SeqCst) >= target {
                return;
            }
            notified.await;
        }
    }

    /// Unified DNS query entry point (`§13.7 ③.2` / `MeshClaims::answer`): judges `host` on
    /// `PublishedView`, waits or refuses fail-closed, borrows the exact generation tunnel, and
    /// submits through Gate 2 `(generation, rev)` — re-judging on revision drift without spinning.
    pub(crate) async fn answer(&self, host: &str, query: &[u8]) -> io::Result<Vec<u8>> {
        let deadline = tokio::time::Instant::now() + DNS_TIMEOUT;
        loop {
            let view = self.0.view.load_full();
            match view.judge_name(host) {
                NameVerdict::Answer(permit) => {
                    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if left.is_zero() {
                        return Err(io::Error::from(io::ErrorKind::TimedOut));
                    }
                    let tunnel = match self.tunnel_for_gen(permit.generation, left).await {
                        Ok(tunnel) => tunnel,
                        Err(TunnelGenErr::GenChanged) => {
                            self.wait_view_after(permit.rev, deadline).await?;
                            continue;
                        }
                        Err(TunnelGenErr::Io(err)) => return Err(err),
                    };
                    match tunnel
                        .exchange_admitted(permit.generation, permit.rev, query)
                        .await
                    {
                        Ok(ans) => return Ok(ans),
                        Err(ExchangeErr::StaleRev) => {
                            self.wait_view_after(permit.rev, deadline).await?;
                            continue;
                        }
                        Err(ExchangeErr::Io(err)) => return Err(err),
                    }
                }
                NameVerdict::Refuse => {
                    return Err(self.refuse_error("tailnet name is currently unavailable"));
                }
                NameVerdict::Wait { rev, .. } => {
                    self.wait_view_after(rev, deadline).await?;
                }
                NameVerdict::NotMine => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "tailnet no longer claims this name",
                    ));
                }
            }
        }
    }

    /// Waits for a ready tunnel strictly belonging to `expected_gen`.
    pub(crate) async fn tunnel_for_gen(
        &self,
        expected_gen: u64,
        wait: Duration,
    ) -> Result<Arc<Tunnel>, TunnelGenErr> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let notified = self.0.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let complaint = {
                let state = lock(&self.0.state);
                if state.generation != expected_gen {
                    return Err(TunnelGenErr::GenChanged);
                }
                match &state.phase {
                    SlotPhase::Active { sub, tunnel, .. } => match tunnel {
                        TunnelState::Ready(t) if t.usable() => return Ok(t.clone()),
                        TunnelState::NeedsLogin(url) => {
                            return Err(TunnelGenErr::Io(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("tailscale node needs login: visit {url}"),
                            )));
                        }
                        _ => match sub {
                            ActiveSub::Running { launch } => launch.last_complaint(),
                            ActiveSub::Starting => None,
                        },
                    },
                    SlotPhase::Closing {
                        target: ClosingTarget::Failed | ClosingTarget::Sealed,
                        reason: Some(reason),
                        ..
                    } => {
                        return Err(TunnelGenErr::Io(io::Error::new(
                            io::ErrorKind::Unsupported,
                            reason.as_str(),
                        )));
                    }
                    SlotPhase::Closing { .. } => {
                        return Err(TunnelGenErr::Io(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "tailscale mesh is stopping",
                        )));
                    }
                    SlotPhase::Failed { reason, .. } | SlotPhase::Sealed { reason, .. } => {
                        return Err(TunnelGenErr::Io(io::Error::new(
                            io::ErrorKind::Unsupported,
                            reason.clone(),
                        )));
                    }
                    SlotPhase::Stopped { .. } => {
                        return Err(TunnelGenErr::Io(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "tailscale mesh is not running",
                        )));
                    }
                    SlotPhase::Retired { .. } => {
                        return Err(TunnelGenErr::Io(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "tailscale mesh generation was replaced",
                        )));
                    }
                    SlotPhase::Staged => None,
                }
            };
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                let msg = match complaint {
                    Some(why) => format!("tailscale node is not running yet: {why}"),
                    None => "tailscale node is not running yet".into(),
                };
                return Err(TunnelGenErr::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    msg,
                )));
            }
        }
    }
}
