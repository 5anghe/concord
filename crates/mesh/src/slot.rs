use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
#[cfg(test)]
use concord_common::sync::lock;
use concord_common::{DialEnv, SockOpts, Tasks};
use tokio::sync::{Notify, Semaphore, watch};
use tokio_util::sync::CancellationToken;

use crate::launch::{Attempt, Launch};
use crate::remembered::SuffixWrite;
pub use crate::slot_view::StagedGuard;
pub(crate) use crate::slot_view::{
    AcquireKind, AddrVerdict, ApplyResult, Authority, ClosingTarget, CommitTarget, DirReceipts,
    ExitReason, FrozenClaims, GenerationEnv, GuardOrigin, LifecycleReceipt, NameVerdict,
    PublishedView, SameSlotDecision, ScopedClaims, SlotEvent, StartLease, StartRequest,
    TeardownEvent, TunnelUpdate, ViewPermit,
};
use crate::slot_view::{
    ActiveSub, ClaimsState, FailedClaims, LiveClaims, SlotEffect, SlotPhase, StepOutcome,
    TailnetReset, TunnelState, advance_target_ver, bump_watch,
};
use crate::tailnet::{Snapshot, Tailnet};
use crate::tunnel::Tunnel;

/// Per-profile tailnet generation: sole lifecycle authority binding node phase, tunnel readiness,
/// shutdown receipts, DNS claims, DNS exchange, and the built-in `TAILSCALE` outbound.
#[derive(Clone)]
pub struct TailnetSlot(Arc<SlotInner>);

#[cfg(test)]
pub(crate) type TargetCommitHook = Box<dyn Fn(u64) + Send>;

struct SlotState {
    generation: u64,
    rev: u64,
    published_rev: u64,
    phase: SlotPhase,
    authority: Authority,
    tailnet: Arc<Tailnet>,
    staged_leases: usize,
    canonical_dir: PathBuf,
    receipts: DirReceipts,
    #[cfg(test)]
    on_tunnel_target_commit: Option<TargetCommitHook>,
}

impl SlotState {
    fn view(&self) -> PublishedView {
        let snapshot = self.tailnet.snapshot();
        let digest_needs_login = snapshot.digest.state == "NeedsLogin";
        let (waiting_guarded, is_needs_login, ready_stack_id) = match &self.phase {
            SlotPhase::Active { tunnel, .. } => {
                let needs_login =
                    matches!(tunnel, TunnelState::NeedsLogin(_)) || digest_needs_login;
                let ready = match tunnel {
                    TunnelState::Ready(t) if t.usable() => Some(t.stack_id()),
                    _ => None,
                };
                (
                    matches!(self.authority, Authority::Guarded { .. }) && !needs_login,
                    needs_login,
                    ready,
                )
            }
            _ => (false, digest_needs_login, None),
        };
        PublishedView {
            generation: self.generation,
            rev: self.rev,
            ready_stack_id,
            claims: self.phase.claims_state(),
            authority: self.authority.clone(),
            waiting_guarded,
            is_needs_login,
            status: self.phase.view_status(),
            snapshot,
            remembered_suffixes: self.tailnet.store().snapshot_arc(),
        }
    }

    /// Bumps the slot's view revision (`rev`) and writes it `SeqCst` into the active attempt's
    /// `NodeSlot` gate under `SlotInner.state`, returning the active `NodeSlot` for off-lock
    /// Stage 2 `drain()` invalidation (`§13.7 ③.2`, 三审 3).
    fn bump_rev(&mut self) -> (u64, Option<Arc<crate::attempt::NodeSlot>>) {
        self.rev = self.rev.wrapping_add(1);
        let node = match &self.phase {
            SlotPhase::Active { attempt, .. } => {
                attempt.node.set_rev(self.rev);
                Some(attempt.node.clone())
            }
            _ => None,
        };
        (self.rev, node)
    }

    fn freeze(&self) -> Arc<FrozenClaims> {
        let mut layers = Vec::new();
        let cur = self.tailnet.snapshot();
        if !cur.claims.is_empty() {
            layers.push(cur);
        }
        let mut names = self.tailnet.current_suffixes();
        if let Some(prev) = self.authority.frozen() {
            layers.extend(prev.layers.iter().cloned());
            names.extend(prev.names.iter().cloned());
        }
        names.sort();
        names.dedup();
        Arc::new(FrozenClaims { layers, names })
    }

    fn maybe_confirm(&mut self) -> Option<Authority> {
        let ready = matches!(
            &self.phase,
            SlotPhase::Active {
                tunnel: TunnelState::Ready(t),
                ..
            } if t.usable()
        );
        if ready
            && self.tailnet.snapshot().digest.running()
            && matches!(self.authority, Authority::Guarded { .. })
        {
            Some(std::mem::replace(&mut self.authority, Authority::Own))
        } else {
            None
        }
    }

    fn is_active_gen(&self, generation: u64) -> bool {
        self.phase.is_active() && generation == self.generation
    }

    fn consume_lease(&mut self, lease: &AtomicBool) -> bool {
        if lease.swap(false, Ordering::AcqRel) {
            self.staged_leases -= 1;
            true
        } else {
            false
        }
    }

    /// Single helper advancing generation and optionally inheriting suffixes onto a fresh `Tailnet`
    /// purely in memory (zero disk I/O under slot lock).
    fn advance_generation(&mut self, reset: TailnetReset) {
        self.generation = self.generation.wrapping_add(1);
        if matches!(reset, TailnetReset::Reset) {
            self.tailnet = Arc::new(self.tailnet.reset_preserving_suffixes());
        }
    }

    /// Single helper settling `Failed { PendingRestart }` when the last staged lease ends.
    fn maybe_settle_pending(&mut self) -> bool {
        if self.staged_leases == 0
            && let SlotPhase::Failed {
                claims: claims @ FailedClaims::PendingRestart,
                ..
            } = &mut self.phase
        {
            self.tailnet.settle_failed();
            *claims = FailedClaims::Settled;
            true
        } else {
            false
        }
    }

    /// Tears down the currently held `Active` or `Closing` attempt (if any), records its shutdown
    /// receipt in `DirReceipts` using the pre-canonicalized dir key (zero FS syscalls), and
    /// returns any stop token + launch handle to cancel and drop off-lock.
    fn teardown_phase(
        &mut self,
    ) -> (
        Option<LifecycleReceipt>,
        Option<CancellationToken>,
        Option<Arc<Launch>>,
    ) {
        let prev = std::mem::replace(
            &mut self.phase,
            SlotPhase::Stopped {
                claims: LiveClaims::Settled,
                receipt: None,
            },
        );
        match prev {
            SlotPhase::Active { attempt, sub, .. } => {
                let launch = match sub {
                    ActiveSub::Starting => None,
                    ActiveSub::Running { launch } => Some(launch),
                };
                self.receipts
                    .record(&self.canonical_dir, attempt.receipt.clone());
                (Some(attempt.receipt), Some(attempt.stop), launch)
            }
            SlotPhase::Closing {
                attempt, launch, ..
            } => {
                self.receipts
                    .record(&self.canonical_dir, attempt.receipt.clone());
                (Some(attempt.receipt), Some(attempt.stop), launch)
            }
            SlotPhase::Failed { receipt, .. }
            | SlotPhase::Stopped { receipt, .. }
            | SlotPhase::Sealed { receipt, .. }
            | SlotPhase::Retired { receipt, .. } => (receipt, None, None),
            SlotPhase::Staged => (None, None, None),
        }
    }

    fn resolve_teardown_target(&self, target: ClosingTarget) -> (ClosingTarget, Authority) {
        match target {
            ClosingTarget::Retired => (ClosingTarget::Retired, Authority::Frozen(self.freeze())),
            ClosingTarget::Stopped | ClosingTarget::Failed | ClosingTarget::Sealed => {
                match &self.authority {
                    Authority::Guarded {
                        origin: GuardOrigin::Handover,
                        ..
                    } => (ClosingTarget::Sealed, Authority::Frozen(self.freeze())),
                    Authority::Guarded {
                        origin: GuardOrigin::Restart,
                        ..
                    } => (
                        target,
                        Authority::Guarded {
                            frozen: self.freeze(),
                            origin: GuardOrigin::Restart,
                        },
                    ),
                    Authority::Own => (target, Authority::Own),
                    Authority::Frozen(f) => (ClosingTarget::Sealed, Authority::Frozen(f.clone())),
                }
            }
        }
    }

    /// Step 1 of teardown (under slot lock): moves `Active` -> `Closing`, fixing `kept`,
    /// `target`, and `reason` without republishing `view`. Competing callers on `Closing` may
    /// only upgrade `target` to `Retired` and log any competing exit reason.
    fn declare_teardown(&mut self, event: TeardownEvent) -> (Option<Attempt>, bool) {
        let (target, reason, match_attempt) = match event {
            TeardownEvent::Admin { target, reason } => (target, reason, None),
            TeardownEvent::AttemptFail {
                attempt_id,
                generation,
                reason,
            } => (
                ClosingTarget::Failed,
                Some(reason),
                Some((attempt_id, generation)),
            ),
        };
        let matches_target = |attempt: &Attempt| {
            match_attempt
                .is_none_or(|(id, generation)| attempt.id == id && generation == self.generation)
        };
        let is_matching_active = matches!(
            &self.phase,
            SlotPhase::Active { attempt, .. } if matches_target(attempt)
        );
        if is_matching_active {
            let (resolved_target, kept) = self.resolve_teardown_target(target);
            let prev = std::mem::replace(&mut self.phase, SlotPhase::Staged);
            let SlotPhase::Active {
                attempt,
                sub,
                claims,
                ..
            } = prev
            else {
                unreachable!()
            };
            let launch = match sub {
                ActiveSub::Starting => None,
                ActiveSub::Running { launch } => Some(launch),
            };
            let out = attempt.clone();
            self.phase = SlotPhase::Closing {
                attempt,
                launch,
                kept,
                target: resolved_target,
                reason,
                claims,
            };
            return (Some(out), true);
        }
        let is_matching_closing = matches!(
            &self.phase,
            SlotPhase::Closing { attempt, .. } if matches_target(attempt)
        );
        if is_matching_closing {
            let refrozen =
                (target == ClosingTarget::Retired).then(|| Authority::Frozen(self.freeze()));
            let SlotPhase::Closing {
                attempt,
                kept,
                target: cur_target,
                ..
            } = &mut self.phase
            else {
                unreachable!()
            };
            if let Some(frozen) = refrozen {
                *cur_target = ClosingTarget::Retired;
                *kept = frozen;
            }
            if let Some(why) = reason {
                tracing::debug!(
                    "[Tailscale] ignoring competing exit reason during Closing: {}",
                    why.into_message()
                );
            }
            return (Some(attempt.clone()), false);
        }
        (None, false)
    }

    /// Rule M2: a commit the slot refused while closing toward `Stopped` leaves it `Failed`
    /// with that refusal once the close finishes; any other end of the close stands.
    pub(crate) fn fail_after_close(&mut self, why: &'static str) {
        if let SlotPhase::Closing { target, reason, .. } = &mut self.phase
            && *target == ClosingTarget::Stopped
        {
            *target = ClosingTarget::Failed;
            *reason = Some(ExitReason::Refused(why));
        }
    }

    /// Step 3 of teardown (under slot lock, idempotent): publishes final phase and `kept`
    /// authority from `Closing`.
    fn finish_close(&mut self, attempt_id: u64) -> StepOutcome {
        let matches = matches!(
            &self.phase,
            SlotPhase::Closing { attempt, .. } if attempt.id == attempt_id
        );
        if !matches {
            return StepOutcome::plain(ApplyResult::Applied, SlotEffect::None);
        }
        let prev = std::mem::replace(&mut self.phase, SlotPhase::Staged);
        let SlotPhase::Closing {
            attempt,
            launch,
            kept,
            target,
            reason,
            claims,
        } = prev
        else {
            unreachable!()
        };
        self.receipts
            .record(&self.canonical_dir, attempt.receipt.clone());
        let old_auth = std::mem::replace(&mut self.authority, kept);
        match target {
            ClosingTarget::Retired => {
                self.phase = SlotPhase::Retired {
                    receipt: Some(attempt.receipt),
                };
            }
            ClosingTarget::Sealed => {
                let msg = reason
                    .unwrap_or(ExitReason::SupervisorDropped)
                    .into_message();
                self.phase = SlotPhase::Sealed {
                    reason: msg,
                    receipt: Some(attempt.receipt),
                };
            }
            ClosingTarget::Stopped => {
                self.phase = SlotPhase::Stopped {
                    claims,
                    receipt: Some(attempt.receipt),
                };
            }
            ClosingTarget::Failed => {
                let failed_claims = if self.staged_leases > 0 {
                    self.tailnet.set_pending_restart();
                    FailedClaims::PendingRestart
                } else {
                    self.tailnet.settle_failed();
                    FailedClaims::Settled
                };
                let msg = reason
                    .unwrap_or(ExitReason::SupervisorDropped)
                    .into_message();
                self.phase = SlotPhase::Failed {
                    reason: msg,
                    receipt: Some(attempt.receipt),
                    claims: failed_claims,
                };
            }
        }
        StepOutcome::plain(ApplyResult::Applied, SlotEffect::RepublishAndNotify)
            .with_teardown(Some(attempt.stop), launch)
            .with_dropped_authority(Some(old_auth))
    }

    fn prepare_start_current(&mut self, env: &DialEnv, opts: &SockOpts) -> SameSlotDecision {
        match &self.phase {
            SlotPhase::Retired { .. } | SlotPhase::Sealed { .. } => SameSlotDecision::Terminal,
            SlotPhase::Closing { attempt, .. } => SameSlotDecision::AssistTeardown(attempt.clone()),
            SlotPhase::Active { gen_env, .. } => {
                gen_env.swap(env, opts);
                SameSlotDecision::Kept
            }
            SlotPhase::Staged | SlotPhase::Stopped { .. } | SlotPhase::Failed { .. } => {
                SameSlotDecision::Ready
            }
        }
    }

    fn prepare_same_slot_commit(
        &mut self,
        target: CommitTarget,
        lease: &AtomicBool,
        env: &DialEnv,
        opts: &SockOpts,
    ) -> (SameSlotDecision, bool) {
        match &self.phase {
            SlotPhase::Retired { .. } => (SameSlotDecision::Terminal, false),
            SlotPhase::Closing { attempt, .. } => {
                (SameSlotDecision::AssistTeardown(attempt.clone()), false)
            }
            SlotPhase::Sealed { .. } => (SameSlotDecision::Ready, false),
            SlotPhase::Active { gen_env, .. } => match target {
                CommitTarget::Running => {
                    gen_env.swap(env, opts);
                    self.consume_lease(lease);
                    (SameSlotDecision::Kept, false)
                }
                CommitTarget::Stopped => {
                    let (attempt, transitioned) = self.declare_teardown(TeardownEvent::Admin {
                        target: ClosingTarget::Stopped,
                        reason: None,
                    });
                    let decision =
                        attempt.map_or(SameSlotDecision::Ready, SameSlotDecision::AssistTeardown);
                    (decision, transitioned)
                }
            },
            SlotPhase::Stopped { .. } if target == CommitTarget::Stopped => {
                self.consume_lease(lease);
                (SameSlotDecision::Kept, false)
            }
            SlotPhase::Staged | SlotPhase::Stopped { .. } | SlotPhase::Failed { .. } => {
                (SameSlotDecision::Ready, false)
            }
        }
    }

    fn apply_fail(&mut self, attempt_id: u64, generation: u64, reason: ExitReason) -> StepOutcome {
        let (declared, transitioned) = self.declare_teardown(TeardownEvent::AttemptFail {
            attempt_id,
            generation,
            reason,
        });
        if transitioned {
            let stop = declared.map(|attempt| attempt.stop);
            StepOutcome::plain(ApplyResult::Applied, SlotEffect::Notify).with_teardown(stop, None)
        } else {
            StepOutcome::rejected()
        }
    }

    fn apply_start(&mut self, req: StartRequest<'_>) -> StepOutcome {
        if let StartLease::Candidate(lease) = req.lease {
            self.consume_lease(lease);
        }
        if self.phase.rejects_entry() {
            return StepOutcome::rejected();
        }
        let reset = if matches!(
            self.phase,
            SlotPhase::Staged
                | SlotPhase::Stopped {
                    claims: LiveClaims::Unsettled,
                    ..
                }
        ) {
            TailnetReset::Keep
        } else {
            TailnetReset::Reset
        };
        let old_auth = if matches!(reset, TailnetReset::Reset) {
            let frozen = self.freeze();
            let origin = match &self.authority {
                Authority::Guarded { origin, .. } => *origin,
                Authority::Own | Authority::Frozen(_) => GuardOrigin::Restart,
            };
            Some(std::mem::replace(
                &mut self.authority,
                Authority::Guarded { frozen, origin },
            ))
        } else {
            None
        };
        let (_prev_rx, stop_launch, dropped_launch) = self.teardown_phase();
        self.advance_generation(reset);
        let mut attempt = req.attempt;
        attempt.generation = self.generation;
        attempt.node.set_generation(self.generation);
        self.phase = SlotPhase::Active {
            attempt,
            sub: ActiveSub::Starting,
            gen_env: req.gen_env,
            tunnel_ver: 0,
            tunnel: TunnelState::Starting,
            claims: LiveClaims::Unsettled,
        };
        StepOutcome::plain(
            ApplyResult::Started {
                generation: self.generation,
            },
            SlotEffect::RepublishAndNotify,
        )
        .with_teardown(stop_launch, dropped_launch)
        .with_dropped_authority(old_auth)
    }

    fn apply_register_launch(
        &mut self,
        id: u64,
        generation: u64,
        launch: Arc<Launch>,
    ) -> StepOutcome {
        let prev = std::mem::replace(&mut self.phase, SlotPhase::Staged);
        match prev {
            SlotPhase::Active {
                attempt,
                sub: ActiveSub::Starting,
                gen_env,
                tunnel_ver,
                tunnel,
                claims,
            } if attempt.id == id && generation == self.generation => {
                self.phase = SlotPhase::Active {
                    attempt,
                    sub: ActiveSub::Running { launch },
                    gen_env,
                    tunnel_ver,
                    tunnel,
                    claims,
                };
                StepOutcome::plain(ApplyResult::Applied, SlotEffect::RepublishAndNotify)
            }
            other => {
                self.phase = other;
                StepOutcome::rejected().with_teardown(None, Some(launch))
            }
        }
    }

    fn apply_tunnel(
        &mut self,
        generation: u64,
        target_ver: u64,
        update: TunnelUpdate,
    ) -> StepOutcome {
        let cur_gen = self.generation;
        #[cfg(test)]
        let commit_hook = self.on_tunnel_target_commit.as_ref();
        let Some((cur_ver, slot)) = self.phase.tunnel_mut().filter(|_| generation == cur_gen)
        else {
            return StepOutcome::rejected();
        };
        let next = match update {
            TunnelUpdate::Ready(tunnel) => {
                if target_ver != *cur_ver {
                    return StepOutcome::rejected();
                }
                TunnelState::Ready(tunnel)
            }
            TunnelUpdate::NeedsLogin(url) => TunnelState::NeedsLogin(url),
            TunnelUpdate::Cleared => TunnelState::Starting,
        };
        if !matches!(next, TunnelState::Ready(_)) {
            if !advance_target_ver(cur_ver, target_ver) {
                return StepOutcome::rejected();
            }
            #[cfg(test)]
            if let Some(hook) = commit_hook {
                hook(target_ver);
            }
        }
        *slot = next;
        let old_auth = self.maybe_confirm();
        StepOutcome::plain(ApplyResult::Applied, SlotEffect::RepublishAndNotify)
            .with_dropped_authority(old_auth)
    }

    fn apply_netmap(&mut self, generation: u64, json: &str, links: &[(IpAddr, u8)]) -> StepOutcome {
        if !self.is_active_gen(generation) {
            return StepOutcome::rejected();
        }
        let persist = match self.tailnet.plan_update(json, links) {
            Ok(persist) => persist,
            Err(err) => return StepOutcome::plain(ApplyResult::BadDigest(err), SlotEffect::None),
        };
        let next = if self.tailnet.is_unsettled() {
            LiveClaims::Unsettled
        } else {
            LiveClaims::Settled
        };
        if let Some(claims) = self.phase.claims_mut() {
            *claims = next;
        }
        let snapshot = self.tailnet.snapshot();
        self.phase.follow_login(&snapshot.digest);
        let old_auth = self.maybe_confirm();
        let effect = if old_auth.is_some() || snapshot.digest.state == "NeedsLogin" {
            SlotEffect::RepublishAndNotify
        } else {
            SlotEffect::Republish
        };
        StepOutcome::plain(ApplyResult::Applied, effect)
            .with_persist(persist)
            .with_dropped_authority(old_auth)
    }

    fn apply_configure_stopped(&mut self, lease: &AtomicBool) -> StepOutcome {
        self.consume_lease(lease);
        if self.phase.rejects_entry() {
            return StepOutcome::rejected();
        }
        let _ = self.maybe_settle_pending();
        let claims = match self.phase.claims_state() {
            ClaimsState::Unsettled | ClaimsState::PendingRestart => LiveClaims::Unsettled,
            ClaimsState::Settled | ClaimsState::Frozen => LiveClaims::Settled,
        };
        let (receipt, stop_launch, dropped_launch) = self.teardown_phase();
        self.phase = SlotPhase::Stopped { claims, receipt };
        StepOutcome::plain(ApplyResult::Applied, SlotEffect::RepublishAndNotify)
            .with_teardown(stop_launch, dropped_launch)
    }

    fn apply_adopt(&mut self, frozen: Arc<FrozenClaims>) -> StepOutcome {
        if !matches!(self.phase, SlotPhase::Staged) {
            return StepOutcome::rejected();
        }
        let old_auth = std::mem::replace(
            &mut self.authority,
            Authority::Guarded {
                frozen,
                origin: GuardOrigin::Handover,
            },
        );
        StepOutcome::plain(ApplyResult::Applied, SlotEffect::Republish)
            .with_dropped_authority(Some(old_auth))
    }

    fn apply_reopen(&mut self, lease: &AtomicBool) -> StepOutcome {
        if !self.phase.is_sealed_terminal() || !self.consume_lease(lease) {
            return StepOutcome::rejected();
        }
        let prev = std::mem::replace(&mut self.phase, SlotPhase::Staged);
        let SlotPhase::Sealed { receipt, .. } = prev else {
            unreachable!()
        };
        let frozen = self
            .authority
            .frozen()
            .cloned()
            .unwrap_or_else(|| Arc::new(FrozenClaims::default()));
        let old_auth = std::mem::replace(
            &mut self.authority,
            Authority::Guarded {
                frozen,
                origin: GuardOrigin::Handover,
            },
        );
        self.tailnet = Arc::new(self.tailnet.reset_preserving_suffixes());
        self.phase = SlotPhase::Stopped {
            claims: LiveClaims::Unsettled,
            receipt,
        };
        StepOutcome::plain(ApplyResult::Applied, SlotEffect::RepublishAndNotify)
            .with_dropped_authority(Some(old_auth))
    }

    fn retire(&mut self) -> (Arc<FrozenClaims>, StepOutcome) {
        if self.phase.is_retired() {
            let frozen = self
                .authority
                .frozen()
                .cloned()
                .unwrap_or_else(|| Arc::new(FrozenClaims::default()));
            return (
                frozen,
                StepOutcome::plain(ApplyResult::Applied, SlotEffect::None),
            );
        }
        let frozen = self.freeze();
        let old_auth = std::mem::replace(&mut self.authority, Authority::Frozen(frozen.clone()));
        let (receipt, stop_launch, dropped_launch) = self.teardown_phase();
        self.phase = SlotPhase::Retired { receipt };
        (
            frozen,
            StepOutcome::plain(ApplyResult::Applied, SlotEffect::RepublishAndNotify)
                .with_teardown(stop_launch, dropped_launch)
                .with_dropped_authority(Some(old_auth)),
        )
    }

    /// Single transition function for ALL slot events: leases, lifecycle, versioned tunnel state,
    /// receipts, authority transitions, and netmap digests.
    fn apply(&mut self, event: SlotEvent<'_>) -> StepOutcome {
        match event {
            SlotEvent::Acquire(kind) => {
                let allowed = match kind {
                    AcquireKind::NewSlot => !self.phase.is_retired(),
                    AcquireKind::ReuseHealthy => !self.phase.is_unhealthy(),
                };
                if !allowed {
                    return StepOutcome::rejected();
                }
                self.staged_leases += 1;
                StepOutcome::plain(ApplyResult::LeaseAcquired, SlotEffect::None)
            }
            SlotEvent::Release { lease } => {
                if !self.consume_lease(lease) {
                    return StepOutcome::plain(ApplyResult::Applied, SlotEffect::None);
                }
                let effect = if self.maybe_settle_pending() {
                    SlotEffect::Republish
                } else {
                    SlotEffect::None
                };
                StepOutcome::plain(ApplyResult::Applied, effect)
            }
            SlotEvent::Start(req) => self.apply_start(req),
            SlotEvent::RegisterLaunch {
                id,
                generation,
                launch,
            } => self.apply_register_launch(id, generation, launch),
            SlotEvent::Tunnel {
                generation,
                target_ver,
                update,
            } => self.apply_tunnel(generation, target_ver, update),
            SlotEvent::Netmap {
                generation,
                json,
                links,
            } => self.apply_netmap(generation, json, links),
            SlotEvent::RefreshLinks { links } => {
                if !self.phase.is_active() {
                    return StepOutcome::rejected();
                }
                self.tailnet.refresh_links(links);
                StepOutcome::plain(ApplyResult::Applied, SlotEffect::Republish)
            }
            SlotEvent::Fail {
                attempt_id,
                generation,
                reason,
            } => self.apply_fail(attempt_id, generation, reason),
            SlotEvent::ConfigureStopped { lease } => self.apply_configure_stopped(lease),
            SlotEvent::Adopt(frozen) => self.apply_adopt(frozen),
            SlotEvent::Reopen { lease } => self.apply_reopen(lease),
        }
    }
}

struct SlotInner {
    state: Mutex<SlotState>,
    view: ArcSwap<PublishedView>,
    store: Arc<crate::remembered::SuffixStore>,
    notify: Notify,
    events: watch::Sender<u64>,
    traffic: ArcSwap<(u64, Vec<crate::control::Traffic>)>,
    traffic_sampling: Arc<Semaphore>,
    tasks: Tasks,
    #[cfg(feature = "test-support")]
    receipts: DirReceipts,
    #[cfg(any(test, feature = "test-support"))]
    settled_waiters: std::sync::atomic::AtomicUsize,
    #[cfg(any(test, feature = "test-support"))]
    settled_waiter_notify: Notify,
    #[cfg(test)]
    before_publish_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    after_drain_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    on_state_unlock: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

#[path = "slot_access.rs"]
mod access;
pub(crate) use access::{SlotDeferred, TunnelGenErr};

#[cfg(test)]
#[path = "slot_tests.rs"]
mod tests;
