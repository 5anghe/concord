use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use arc_swap::ArcSwap;
use concord_common::mesh::{MeshState, NameClaim};
use concord_common::{DialEnv, SockOpts};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::claims::{Claims, under_any};
use crate::digest::Digest;
use crate::launch::{Attempt, Launch};
#[cfg(any(test, feature = "test-support"))]
pub use crate::receipts::WaitDrainingHook;
#[cfg(test)]
pub(crate) use crate::receipts::wait_stopped;
pub(crate) use crate::receipts::{
    AdmitResult, DirReceipts, LifecycleReceipt, NodeIdentity, canonical_dir_key,
};
use crate::remembered::SuffixWrite;
use crate::slot::TailnetSlot;
use crate::tailnet::Snapshot;
use crate::tunnel::Tunnel;

/// Immutable set of prior-generation snapshots and remembered suffixes held across handover,
/// restart, sealing, or retirement (`§13.7 ① / ③.2`). Never touches disk.
#[derive(Debug, Default)]
pub(crate) struct FrozenClaims {
    pub(crate) layers: Vec<Arc<Snapshot>>,
    pub(crate) names: Vec<String>,
}

impl FrozenClaims {
    pub(crate) fn holds_name(&self, host: &str) -> bool {
        self.layers.iter().any(|snap| snap.claims.name(host)) || under_any(host, &self.names)
    }

    fn holds_by(&self, ip: IpAddr, held: Held) -> Option<Arc<str>> {
        self.layers.iter().find_map(|snap| held(&snap.claims, ip))
    }

    pub(crate) fn has_subnets(&self) -> bool {
        self.layers.iter().any(|snap| snap.claims.has_subnets())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GuardOrigin {
    Handover,
    Restart,
}

/// Sole claim authority of a slot (`§13.7 ③.2`).
/// The published authority for a sealed or retired slot is frozen.
#[derive(Clone, Debug)]
pub(crate) enum Authority {
    Own,
    Guarded {
        frozen: Arc<FrozenClaims>,
        origin: GuardOrigin,
    },
    Frozen(Arc<FrozenClaims>),
}

impl Authority {
    pub(crate) fn frozen(&self) -> Option<&Arc<FrozenClaims>> {
        match self {
            Self::Own => None,
            Self::Guarded { frozen, .. } | Self::Frozen(frozen) => Some(frozen),
        }
    }
}

pub(crate) enum ActiveSub {
    Starting,
    Running { launch: Arc<Launch> },
}

pub(crate) enum SlotPhase {
    Staged {
        authority: Authority,
    },
    Stopped {
        authority: Authority,
        claims: LiveClaims,
        receipt: Option<LifecycleReceipt>,
    },
    Active {
        authority: Authority,
        attempt: Attempt,
        sub: ActiveSub,
        gen_env: GenerationEnv,
        tunnel_ver: u64,
        tunnel: TunnelState,
        claims: LiveClaims,
    },
    Closing {
        authority: Authority,
        attempt: Attempt,
        launch: Option<Arc<Launch>>,
        plan: ClosePlan,
        reason: Option<ExitReason>,
        claims: LiveClaims,
    },
    Failed {
        authority: Authority,
        reason: String,
        receipt: Option<LifecycleReceipt>,
        claims: FailedClaims,
    },
    Sealed {
        frozen: Arc<FrozenClaims>,
        reason: String,
        receipt: Option<LifecycleReceipt>,
    },
    Retired {
        frozen: Arc<FrozenClaims>,
        receipt: Option<LifecycleReceipt>,
    },
}

impl SlotPhase {
    pub(crate) fn authority(&self) -> Authority {
        match self {
            Self::Staged { authority }
            | Self::Stopped { authority, .. }
            | Self::Active { authority, .. }
            | Self::Closing { authority, .. }
            | Self::Failed { authority, .. } => authority.clone(),
            Self::Sealed { frozen, .. } | Self::Retired { frozen, .. } => {
                Authority::Frozen(frozen.clone())
            }
        }
    }

    pub(crate) fn view_status(&self) -> ViewStatus {
        match self {
            Self::Failed { reason, .. } | Self::Sealed { reason, .. } => {
                ViewStatus::Simple(MeshState::Failed, reason.clone())
            }
            Self::Closing {
                plan: ClosePlan::Failed(_) | ClosePlan::Sealed(_),
                reason,
                ..
            } => ViewStatus::Simple(
                MeshState::Failed,
                reason
                    .as_ref()
                    .map_or_else(String::new, |r| r.as_str().into()),
            ),
            Self::Active {
                sub: ActiveSub::Starting,
                ..
            } => ViewStatus::Simple(MeshState::Starting, String::new()),
            Self::Active {
                sub: ActiveSub::Running { .. },
                ..
            } => ViewStatus::Digest,
            _ => ViewStatus::Simple(MeshState::Stopped, String::new()),
        }
    }

    /// The login page, possibly not yet known, when the tunnel asks for a login.
    pub(crate) fn tunnel_login(&self) -> Option<&str> {
        match self {
            Self::Active {
                tunnel: TunnelState::NeedsLogin(url),
                ..
            } => Some(url),
            _ => None,
        }
    }

    pub(crate) fn claims_state(&self) -> ClaimsState {
        match self {
            Self::Staged { .. } => ClaimsState::Unsettled,
            Self::Stopped { claims, .. }
            | Self::Active { claims, .. }
            | Self::Closing { claims, .. } => match claims {
                LiveClaims::Unsettled => ClaimsState::Unsettled,
                LiveClaims::Settled => ClaimsState::Settled,
            },
            Self::Failed { claims, .. } => match claims {
                FailedClaims::PendingRestart => ClaimsState::PendingRestart,
                FailedClaims::Settled => ClaimsState::Settled,
            },
            Self::Sealed { .. } | Self::Retired { .. } => ClaimsState::Frozen,
        }
    }

    pub(crate) fn is_unhealthy(&self) -> bool {
        matches!(
            self,
            Self::Failed { .. } | Self::Sealed { .. } | Self::Retired { .. } | Self::Closing { .. }
        )
    }

    pub(crate) fn is_sealed_terminal(&self) -> bool {
        matches!(self, Self::Sealed { .. })
    }

    pub(crate) fn is_retired(&self) -> bool {
        matches!(self, Self::Retired { .. })
    }

    pub(crate) fn is_active(&self) -> bool {
        matches!(self, Self::Active { .. })
    }

    pub(crate) fn is_closing(&self) -> bool {
        matches!(self, Self::Closing { .. })
    }

    pub(crate) fn claims_mut(&mut self) -> Option<&mut LiveClaims> {
        match self {
            Self::Active { claims, .. } => Some(claims),
            _ => None,
        }
    }

    pub(crate) fn rejects_entry(&self) -> bool {
        self.is_retired() || self.is_sealed_terminal() || self.is_closing()
    }

    pub(crate) fn tunnel_mut(&mut self) -> Option<(&mut u64, &mut TunnelState)> {
        match self {
            Self::Active {
                tunnel_ver, tunnel, ..
            } => Some((tunnel_ver, tunnel)),
            _ => None,
        }
    }

    pub(crate) fn follow_login(&mut self, digest: &Digest) {
        if let Some((_, t)) = self.tunnel_mut()
            && let TunnelState::NeedsLogin(url) = t
        {
            match digest.state.as_str() {
                "NeedsLogin" if !digest.auth_url.is_empty() => url.clone_from(&digest.auth_url),
                "NeedsMachineAuth" | "Running" | "Stopped" => *t = TunnelState::Starting,
                _ => {}
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LiveClaims {
    Unsettled,
    Settled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FailedClaims {
    PendingRestart,
    Settled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClosingTarget {
    Stopped,
    Failed,
    Retired,
}

pub(crate) enum ClosePlan {
    Stopped(Authority),
    Failed(Authority),
    Sealed(Arc<FrozenClaims>),
    Retired(Arc<FrozenClaims>),
}

pub(crate) enum TunnelState {
    Starting,
    NeedsLogin(String),
    Ready(Arc<Tunnel>),
}

#[derive(Clone, Copy)]
pub(crate) enum SlotEffect {
    None,
    Republish,
    Notify,
    RepublishAndNotify,
}

impl SlotEffect {
    pub(crate) fn republish(self) -> bool {
        matches!(self, Self::Republish | Self::RepublishAndNotify)
    }

    pub(crate) fn notify(self) -> bool {
        matches!(self, Self::Notify | Self::RepublishAndNotify)
    }
}

pub(crate) struct StepOutcome {
    pub(crate) result: ApplyResult,
    pub(crate) effect: SlotEffect,
    pub(crate) stop_launch: Option<CancellationToken>,
    pub(crate) dropped_launch: Option<Arc<Launch>>,
    pub(crate) persist: Option<SuffixWrite>,
}

impl StepOutcome {
    pub(crate) fn plain(result: ApplyResult, effect: SlotEffect) -> Self {
        Self {
            result,
            effect,
            stop_launch: None,
            dropped_launch: None,
            persist: None,
        }
    }

    pub(crate) fn rejected() -> Self {
        Self::plain(ApplyResult::Rejected, SlotEffect::None)
    }

    pub(crate) fn with_teardown(
        mut self,
        stop_launch: Option<CancellationToken>,
        dropped_launch: Option<Arc<Launch>>,
    ) -> Self {
        self.stop_launch = stop_launch;
        self.dropped_launch = dropped_launch;
        self
    }

    pub(crate) fn with_persist(mut self, persist: Option<SuffixWrite>) -> Self {
        self.persist = persist;
        self
    }
}

pub(crate) enum TailnetReset {
    Keep,
    Reset,
}

pub(crate) fn advance_target_ver(cur_ver: &mut u64, target_ver: u64) -> bool {
    if target_ver <= *cur_ver {
        return false;
    }
    *cur_ver = target_ver;
    true
}

pub(crate) fn bump_watch(events: &watch::Sender<u64>) {
    events.send_modify(|version| *version = version.wrapping_add(1));
}

/// Shared runtime dial environment and socket options for one node generation, updated in place
/// by `prepare_start_current` / `prepare_same_slot_commit` across `Active` sub-phases.
#[derive(Clone)]
pub(crate) struct GenerationEnv {
    pub(crate) env: Arc<ArcSwap<DialEnv>>,
    pub(crate) opts: Arc<ArcSwap<SockOpts>>,
}

impl GenerationEnv {
    pub(crate) fn new(env: DialEnv, opts: SockOpts) -> Self {
        Self {
            env: Arc::new(ArcSwap::from_pointee(env)),
            opts: Arc::new(ArcSwap::from_pointee(opts)),
        }
    }

    pub(crate) fn swap(&self, env: &DialEnv, opts: &SockOpts) {
        self.env.store(Arc::new(env.clone()));
        self.opts.store(Arc::new(opts.clone()));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AcquireKind {
    NewSlot,
    ReuseHealthy,
}

pub(crate) enum TunnelUpdate {
    Ready(Arc<Tunnel>),
    NeedsLogin(String),
    Cleared,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ExitReason {
    StartFailed(String),
    StartCancelled,
    StopTimedOut,
    Halted,
    GoFailed(String),
    StackDriverEnded,
    SendLoopFailed(String),
    HandoverLost(&'static str),
    Refused(&'static str),
    RxRingUnavailable,
    SupervisorDropped,
}

impl ExitReason {
    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::StartFailed(why) | Self::GoFailed(why) | Self::SendLoopFailed(why) => why,
            Self::StartCancelled => "tailscale start cancelled",
            Self::StopTimedOut => "tailscale previous node stop timed out",
            Self::Halted => "tailscale mesh halted",
            Self::StackDriverEnded => "tailscale stack driver exited unexpectedly",
            Self::HandoverLost(why) | Self::Refused(why) => why,
            Self::RxRingUnavailable => "RX ring unavailable",
            Self::SupervisorDropped => "tailscale supervisor stopped",
        }
    }

    pub(crate) fn into_message(self) -> String {
        match self {
            Self::StartFailed(why) | Self::GoFailed(why) | Self::SendLoopFailed(why) => why,
            other => other.as_str().into(),
        }
    }
}

pub(crate) enum StartLease<'a> {
    Candidate(&'a AtomicBool),
    Current,
}

pub(crate) struct StartRequest<'a> {
    pub(crate) attempt: Attempt,
    pub(crate) gen_env: GenerationEnv,
    pub(crate) lease: StartLease<'a>,
}

pub(crate) enum SlotEvent<'a> {
    Acquire(AcquireKind),
    Release {
        lease: &'a AtomicBool,
    },
    Start(StartRequest<'a>),
    RegisterLaunch {
        id: u64,
        generation: u64,
        launch: Arc<Launch>,
    },
    Tunnel {
        generation: u64,
        target_ver: u64,
        update: TunnelUpdate,
    },
    Netmap {
        generation: u64,
        json: &'a str,
        links: &'a [(IpAddr, u8)],
    },
    RefreshLinks {
        links: &'a [(IpAddr, u8)],
    },
    ConfigureStopped {
        lease: &'a AtomicBool,
    },
    Fail {
        attempt_id: u64,
        generation: u64,
        reason: ExitReason,
    },
    Adopt(Arc<FrozenClaims>),
    Reopen {
        lease: &'a AtomicBool,
    },
}

#[derive(Debug)]
pub(crate) enum ApplyResult {
    Applied,
    LeaseAcquired,
    Started { generation: u64 },
    Rejected,
    BadDigest(serde_json::Error),
}

/// Projected DNS ownership state derived purely from `SlotPhase` for lock-free reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClaimsState {
    Unsettled,
    Settled,
    PendingRestart,
    Frozen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ViewPermit {
    pub(crate) generation: u64,
    pub(crate) rev: u64,
    pub(crate) ready_stack_id: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NameVerdict {
    Answer(ViewPermit),
    Wait { rev: u64, guarded: bool },
    Refuse,
    NotMine,
}

pub(crate) enum HeldName {
    Answer(ViewPermit),
    Wait(u64),
    Refuse,
}

impl NameVerdict {
    pub(crate) fn held(self) -> Option<HeldName> {
        match self {
            Self::Answer(permit) => Some(HeldName::Answer(permit)),
            Self::Wait { rev, .. } => Some(HeldName::Wait(rev)),
            Self::Refuse => Some(HeldName::Refuse),
            Self::NotMine => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AddrVerdict {
    Dial(ViewPermit),
    Wait(u64),
    Refuse,
    NotMine,
}

/// Public lifecycle projection captured atomically inside `PublishedView`.
#[derive(Clone, Debug)]
pub(crate) enum ViewStatus {
    Simple(MeshState, String),
    Digest,
    /// The digest, overridden by the tunnel asking for a login at this URL, if it knows it yet.
    Login(String),
}

/// Lock-free atomic snapshot read by `ScopedClaims`, `TailscaleOutbound`, and `Mesh::status`.
pub(crate) struct PublishedView {
    pub(crate) generation: u64,
    pub(crate) rev: u64,
    pub(crate) ready_stack_id: Option<u64>,
    pub(crate) claims: ClaimsState,
    pub(crate) authority: Authority,
    pub(crate) waiting_guarded: bool,
    pub(crate) needs_login: bool,
    pub(crate) status: ViewStatus,
    pub(crate) snapshot: Arc<Snapshot>,
    pub(crate) remembered_suffixes: Arc<Vec<String>>,
}

impl PublishedView {
    pub(crate) fn permit(&self) -> ViewPermit {
        ViewPermit {
            generation: self.generation,
            rev: self.rev,
            ready_stack_id: self.ready_stack_id,
        }
    }

    pub(crate) fn judge_name(&self, host: &str) -> NameVerdict {
        let permit = self.permit();
        let direct = self.snapshot.claims.name(host);
        let remembered = under_any(host, &self.remembered_suffixes);
        match &self.authority {
            Authority::Frozen(frozen) => {
                if frozen.holds_name(host) {
                    NameVerdict::Refuse
                } else {
                    NameVerdict::NotMine
                }
            }
            Authority::Guarded { frozen, .. } => {
                if direct {
                    NameVerdict::Answer(permit)
                } else if frozen.holds_name(host) {
                    if self.waiting_guarded {
                        NameVerdict::Wait {
                            rev: self.rev,
                            guarded: true,
                        }
                    } else {
                        NameVerdict::Refuse
                    }
                } else if !self.needs_login
                    && remembered
                    && matches!(
                        self.claims,
                        ClaimsState::Unsettled | ClaimsState::PendingRestart
                    )
                {
                    NameVerdict::Wait {
                        rev: self.rev,
                        guarded: false,
                    }
                } else {
                    NameVerdict::NotMine
                }
            }
            Authority::Own => match self.claims {
                ClaimsState::PendingRestart => {
                    if remembered {
                        NameVerdict::Wait {
                            rev: self.rev,
                            guarded: false,
                        }
                    } else {
                        NameVerdict::NotMine
                    }
                }
                ClaimsState::Unsettled => {
                    if direct {
                        NameVerdict::Answer(permit)
                    } else if remembered {
                        NameVerdict::Wait {
                            rev: self.rev,
                            guarded: false,
                        }
                    } else {
                        NameVerdict::NotMine
                    }
                }
                ClaimsState::Settled | ClaimsState::Frozen => {
                    if direct {
                        NameVerdict::Answer(permit)
                    } else {
                        NameVerdict::NotMine
                    }
                }
            },
        }
    }

    fn addr_owner(&self, ip: IpAddr, held: Held) -> Option<(AddrOwner, Arc<str>)> {
        let live = || Some((AddrOwner::Live, held(&self.snapshot.claims, ip)?));
        let frozen = |claims: &FrozenClaims| Some((AddrOwner::Frozen, claims.holds_by(ip, held)?));
        match &self.authority {
            Authority::Frozen(claims) => frozen(claims),
            Authority::Guarded { frozen: claims, .. } => live().or_else(|| frozen(claims)),
            Authority::Own => live(),
        }
    }

    pub(crate) fn judge_addr(&self, ip: IpAddr) -> AddrVerdict {
        match self.addr_owner(ip, Claims::addr) {
            Some((AddrOwner::Live, _)) => AddrVerdict::Dial(self.permit()),
            Some((AddrOwner::Frozen, _)) if self.waiting_guarded => AddrVerdict::Wait(self.rev),
            Some((AddrOwner::Frozen, _)) => AddrVerdict::Refuse,
            None => AddrVerdict::NotMine,
        }
    }

    pub(crate) fn name(&self, host: &str) -> NameClaim {
        match self.judge_name(host) {
            NameVerdict::Answer(_) | NameVerdict::Refuse => NameClaim::Yes,
            NameVerdict::Wait { guarded: true, .. } => NameClaim::Guarded,
            NameVerdict::Wait { guarded: false, .. } => NameClaim::Unsettled,
            NameVerdict::NotMine => NameClaim::No,
        }
    }

    pub(crate) fn addr(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.addr_owner(ip, Claims::addr).map(|(_, name)| name)
    }

    pub(crate) fn subnet(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.addr_owner(ip, Claims::subnet).map(|(_, name)| name)
    }

    pub(crate) fn has_subnets(&self) -> bool {
        match &self.authority {
            Authority::Own => self.snapshot.claims.has_subnets(),
            Authority::Guarded { frozen, .. } => {
                self.snapshot.claims.has_subnets() || frozen.has_subnets()
            }
            Authority::Frozen(frozen) => frozen.has_subnets(),
        }
    }

    pub(crate) fn is_waiting(&self) -> bool {
        match &self.authority {
            Authority::Frozen(_) => false,
            Authority::Guarded { .. } => {
                self.waiting_guarded
                    || (!self.needs_login
                        && matches!(
                            self.claims,
                            ClaimsState::Unsettled | ClaimsState::PendingRestart
                        ))
            }
            Authority::Own => matches!(
                self.claims,
                ClaimsState::Unsettled | ClaimsState::PendingRestart
            ),
        }
    }
}

/// Typed teardown trigger replacing dual-`Option` arguments (`§13.7 ③.3`).
pub(crate) enum TeardownEvent {
    /// Administrative teardown (`Halt`, `Clear`, `Retire`, `ConfigureStopped`).
    Admin {
        target: ClosingTarget,
        reason: Option<ExitReason>,
    },
    /// Attempt-scoped failure (`Bridge` Go Failed, `supervise` RX/stack exit, `AttemptExit`).
    AttemptFail {
        attempt_id: u64,
        generation: u64,
        reason: ExitReason,
    },
}

enum AddrOwner {
    Live,
    Frozen,
}

type Held = fn(&Claims, IpAddr) -> Option<Arc<str>>;

/// Desired target phase for a candidate commit (`ConfigureStopped` vs `EnsureRunning`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommitTarget {
    Stopped,
    Running,
}

/// Atomic single-slot-lock decision for `StartCurrent` and same-slot candidate commits.
pub(crate) enum SameSlotDecision {
    /// Slot was kept alive (or already quiescently stopped for `ConfigureStopped`).
    Kept,
    /// Slot is `Retired` (or `Sealed` for `StartCurrent`) and cannot proceed.
    Terminal,
    /// Slot has an active (just declared `Closing`) or already-`Closing` attempt whose teardown
    /// must finish via Step 2 (`revoke`) + Step 3 (`finish_close`) before any new start/reopen.
    AssistTeardown(Attempt),
    /// Slot is quiescent (`Staged`/`Stopped`/`Failed`, or `Sealed` for candidate `reopen`).
    Ready,
}

/// RAII lease held from `Mesh::stage` until `Mesh::reconcile` completes (or the staged build
/// drops on error), keeping failures in `PendingRestart` (`Unsettled`) during handoff.
pub struct StagedGuard {
    slot: TailnetSlot,
    active: AtomicBool,
}

impl StagedGuard {
    pub(crate) fn new(slot: TailnetSlot) -> Self {
        Self {
            slot,
            active: AtomicBool::new(true),
        }
    }

    pub(crate) fn active_flag(&self) -> &AtomicBool {
        &self.active
    }

    pub(crate) fn disarm(&self) {
        let _ = self.slot.apply(SlotEvent::Release {
            lease: &self.active,
        });
    }
}

impl Drop for StagedGuard {
    fn drop(&mut self) {
        self.disarm();
    }
}
