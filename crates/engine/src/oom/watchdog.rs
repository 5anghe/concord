#[cfg(test)]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use concord_common::Tasks;
use concord_common::sync::lock;
use concord_platform::AvailableSupport;
use concord_tunnel::{ConnTable, Tunnel};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::arbiter::PressureArbiter;
use super::host::{ActionAdmission, ActionGuard, EngineWatchdogHost, WatchdogHost};
#[cfg(test)]
use super::sampler::SampleReceipt;
use super::sampler::{RunArgs, run_loop};
use super::{
    ActivePolicy, MemorySource, PlatformMemory, PolicyResolution, StoppedCause, WatchdogConfig,
};

struct Running {
    intent: RunIntent,
    stop: CancellationToken,
    wake: Arc<Notify>,
    external_pressure: Arc<AtomicBool>,
}

#[derive(Clone, Copy)]
struct RunIntent {
    config: WatchdogConfig,
    policy: ActivePolicy,
}

#[derive(Clone, Copy)]
enum WatchdogIntent {
    Disable(StoppedCause),
    Run(RunIntent),
}

impl WatchdogIntent {
    fn matches_config(&self, config: WatchdogConfig) -> bool {
        match self {
            WatchdogIntent::Disable(StoppedCause::Explicit) => !config.enabled,
            WatchdogIntent::Disable(StoppedCause::Unsupported(cfg)) => *cfg == config,
            WatchdogIntent::Disable(StoppedCause::RetryAfterUnknown) => false,
            WatchdogIntent::Run(run) => run.config == config,
        }
    }
}

#[derive(Clone, Copy)]
enum ResolvedIntent {
    NoOp(StoppedCause),
    KeepLive(RunIntent),
    Apply(WatchdogIntent),
}

impl ResolvedIntent {
    fn into_intent(self) -> WatchdogIntent {
        match self {
            ResolvedIntent::NoOp(cause) => WatchdogIntent::Disable(cause),
            ResolvedIntent::KeepLive(run) => WatchdogIntent::Run(run),
            ResolvedIntent::Apply(intent) => intent,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WatchdogNotice {
    ProbeUnknown,
}

impl WatchdogNotice {
    pub(crate) fn emit(self) {
        match self {
            WatchdogNotice::ProbeUnknown => tracing::warn!(
                "[OOM] available memory capability probe failed; keeping proven watchdog state"
            ),
        }
    }
}

enum ProbeDecision {
    Ready(ResolvedIntent),
    ProbeFailed(ResolvedIntent),
    NeedProbe(u64),
}

impl ProbeDecision {
    fn into_resolved(self) -> Result<(ResolvedIntent, Option<WatchdogNotice>), u64> {
        match self {
            ProbeDecision::Ready(resolved) => Ok((resolved, None)),
            ProbeDecision::ProbeFailed(resolved) => {
                Ok((resolved, Some(WatchdogNotice::ProbeUnknown)))
            }
            ProbeDecision::NeedProbe(epoch) => Err(epoch),
        }
    }
}

enum Revoked {
    NoDebt,
    OwesClear { proven: Option<RunIntent> },
    Live { intent: RunIntent, generation: u64 },
}

pub(crate) struct PreparedProbe {
    epoch: u64,
    support: AvailableSupport,
}

enum WatchdogSlot {
    Stopped(StoppedCause),
    Running(Running),
    PendingStart(RunIntent),
    PendingClear {
        proven: Option<RunIntent>,
        next: WatchdogIntent,
    },
    PendingOverRunning {
        live: Running,
        pending: WatchdogIntent,
    },
}

impl Default for WatchdogSlot {
    fn default() -> Self {
        WatchdogSlot::Stopped(StoppedCause::Explicit)
    }
}

impl WatchdogSlot {
    fn live(&self) -> Option<&Running> {
        match self {
            WatchdogSlot::Running(live) | WatchdogSlot::PendingOverRunning { live, .. } => {
                Some(live)
            }
            _ => None,
        }
    }

    fn cached_intent(&self, config: WatchdogConfig) -> Option<WatchdogIntent> {
        match self {
            WatchdogSlot::PendingStart(run) if run.config == config => {
                Some(WatchdogIntent::Run(*run))
            }
            WatchdogSlot::PendingClear { proven, next } => {
                next.matches_config(config).then_some(*next).or_else(|| {
                    proven
                        .filter(|p| p.config == config)
                        .map(WatchdogIntent::Run)
                })
            }
            WatchdogSlot::PendingOverRunning { pending, .. } if pending.matches_config(config) => {
                Some(*pending)
            }
            _ => None,
        }
    }
}

#[derive(Default)]
struct SlotState {
    epoch: u64,
    slot: WatchdogSlot,
}

impl SlotState {
    fn take(&mut self) -> WatchdogSlot {
        self.epoch = self.epoch.wrapping_add(1);
        std::mem::take(&mut self.slot)
    }

    fn set(&mut self, next: WatchdogSlot) {
        self.slot = next;
        self.epoch = self.epoch.wrapping_add(1);
    }
}

struct TestCell<T>(#[cfg(not(test))] T, #[cfg(test)] Mutex<T>);

impl<T: Clone> TestCell<T> {
    #[cfg(not(test))]
    fn new(value: T) -> Self {
        Self(value)
    }
    #[cfg(test)]
    fn new(value: T) -> Self {
        Self(Mutex::new(value))
    }
    #[cfg(not(test))]
    fn get(&self) -> T {
        self.0.clone()
    }
    #[cfg(test)]
    fn get(&self) -> T {
        lock(&self.0).clone()
    }
    #[cfg(test)]
    fn set(&self, value: T) {
        *lock(&self.0) = value;
    }
}

/// A reload's watchdog config, with what decides it: the intent the slot had proved for it, or
/// the platform support read off-lock when the slot had proved nothing.
pub(crate) struct ReloadPlan(Planned);

enum Planned {
    Off,
    Proven(WatchdogConfig, WatchdogIntent),
    Probed(WatchdogConfig, AvailableSupport),
}

/// The config commit's steps under the slot lock: the mesh goes in first, then the old
/// watchdog's actions are revoked, then `install` puts the new config in force.
pub(crate) struct CommitSteps<M, I> {
    pub(crate) mesh: M,
    pub(crate) install: I,
}

#[cfg(test)]
pub(super) type WatchdogPauseHook = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

#[cfg(test)]
pub(super) type WatchdogCallback = Arc<dyn Fn() + Send + Sync>;

#[cfg(test)]
#[derive(Default)]
pub(crate) struct WatchdogTestHooks {
    pub(super) loop_exited: Arc<Notify>,
    pub(super) receipt_tx: Mutex<Option<tokio::sync::mpsc::UnboundedSender<SampleReceipt>>>,
    pub(crate) pause_after_auth: Mutex<Option<WatchdogPauseHook>>,
    pub(crate) pause_after_action_permit: Mutex<Option<WatchdogPauseHook>>,
    pub(crate) pause_before_configure_enter: Mutex<Option<WatchdogPauseHook>>,
    pub(crate) pause_in_probe: Mutex<Option<WatchdogPauseHook>>,
    pub(crate) pause_configure_with_permit: Mutex<Option<WatchdogPauseHook>>,
    pub(crate) on_commit_boundary: Mutex<Option<WatchdogCallback>>,
    pub(crate) on_after_apply_outcome: Mutex<Option<WatchdogCallback>>,
    pub(crate) on_authority_contended: Mutex<Option<WatchdogCallback>>,
    pub(super) generation_observer: Mutex<Option<Arc<AtomicU64>>>,
}

#[cfg(test)]
pub(super) fn wait_pause_hook(slot: &Mutex<Option<WatchdogPauseHook>>) {
    let Some((entered, resume)) = lock(slot).take() else {
        return;
    };
    let _ = entered.send(());
    let wait = || {
        let _ = resume.recv_timeout(std::time::Duration::from_secs(10));
    };
    if tokio::runtime::Handle::try_current()
        .is_ok_and(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
    {
        tokio::task::block_in_place(wait);
    } else {
        wait();
    }
}

pub(crate) struct MemoryWatchdog {
    host: TestCell<Arc<dyn WatchdogHost>>,
    source: TestCell<Arc<dyn MemorySource>>,
    tasks: Tasks,
    /// Serializes generation revocation with tick side effects so a stopped or superseded task
    /// can never publish pressure or close connections on a newer runtime.
    authority: Arc<Mutex<u64>>,
    slot: Mutex<SlotState>,
    #[cfg(test)]
    pub(crate) hooks: Arc<WatchdogTestHooks>,
}

impl MemoryWatchdog {
    pub(crate) fn for_engine(
        table: Arc<ConnTable>,
        tunnel: Tunnel,
        pressure: Arc<PressureArbiter>,
        tasks: Tasks,
    ) -> Self {
        let host = Arc::new(EngineWatchdogHost {
            table,
            tunnel,
            pressure,
            tasks: tasks.clone(),
            #[cfg(test)]
            on_allocator_release: None,
        });
        Self::new(host, Arc::new(PlatformMemory), tasks)
    }

    pub(crate) fn new(
        host: Arc<dyn WatchdogHost>,
        source: Arc<dyn MemorySource>,
        tasks: Tasks,
    ) -> Self {
        Self {
            host: TestCell::new(host),
            source: TestCell::new(source),
            tasks,
            authority: Arc::new(Mutex::new(0)),
            slot: Mutex::new(SlotState::default()),
            #[cfg(test)]
            hooks: Arc::new(WatchdogTestHooks::default()),
        }
    }

    pub(crate) fn active_config(&self) -> Option<WatchdogConfig> {
        lock(&self.slot).slot.live().map(|live| live.intent.config)
    }

    #[cfg(test)]
    pub(super) fn authority_is_unlocked(&self) -> bool {
        self.authority.try_lock().is_ok()
    }

    #[cfg(test)]
    pub(super) fn slot_is_unlocked(&self) -> bool {
        self.slot.try_lock().is_ok()
    }

    #[cfg(test)]
    pub(crate) fn set_source(&self, source: Arc<dyn MemorySource>) {
        self.stop_for_listeners();
        self.source.set(source);
    }

    #[cfg(test)]
    pub(super) fn replace_source_without_stop(&self, source: Arc<dyn MemorySource>) {
        self.source.set(source);
    }

    #[cfg(test)]
    pub(crate) fn set_host(&self, host: Arc<dyn WatchdogHost>) {
        self.stop_for_listeners();
        self.host.set(host);
    }

    #[cfg(test)]
    pub(crate) fn exited_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.hooks.loop_exited)
    }

    #[cfg(test)]
    pub(super) fn subscribe_receipts(&self) -> tokio::sync::mpsc::UnboundedReceiver<SampleReceipt> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        *lock(&self.hooks.receipt_tx) = Some(tx);
        rx
    }

    #[cfg(test)]
    pub(super) fn current_generation(&self) -> u64 {
        *lock(&self.authority)
    }

    #[cfg(test)]
    pub(crate) fn slot_epoch(&self) -> u64 {
        lock(&self.slot).epoch
    }

    #[cfg(test)]
    pub(super) fn observe_generations(&self) -> Arc<AtomicU64> {
        let obs = Arc::new(AtomicU64::new(self.current_generation()));
        *lock(&self.hooks.generation_observer) = Some(Arc::clone(&obs));
        obs
    }

    pub(crate) fn run_off_lock_probe(&self, observed_epoch: u64) -> PreparedProbe {
        PreparedProbe {
            epoch: observed_epoch,
            support: self.probe_support(),
        }
    }

    fn probe_support(&self) -> AvailableSupport {
        #[cfg(test)]
        wait_pause_hook(&self.hooks.pause_in_probe);
        self.source.get().available_support()
    }

    /// Probes only when the slot holds no proof for the config, so a reload of a proven config
    /// keeps the dedup that `configure` has.
    pub(crate) fn prepare_reload(&self, config: Option<WatchdogConfig>) -> ReloadPlan {
        let Some(config) = config else {
            return ReloadPlan(Planned::Off);
        };
        if matches!(self.host.get().enter_action(), ActionAdmission::Rejected) {
            // The handover of a sealed lifetime installs no watchdog, so nothing is worth a read.
            return ReloadPlan(Planned::Off);
        }
        let decision = Self::resolve_intent_locked(&lock(&self.slot), config, None);
        match decision {
            ProbeDecision::NeedProbe(_) => {
                ReloadPlan(Planned::Probed(config, self.probe_support()))
            }
            decided => ReloadPlan(Planned::Proven(config, Self::settle(decided).0)),
        }
    }

    fn settle(decision: ProbeDecision) -> (WatchdogIntent, Option<WatchdogNotice>) {
        let Ok((resolved, notice)) = decision.into_resolved() else {
            unreachable!("a config resolves once its support is known");
        };
        (resolved.into_intent(), notice)
    }

    pub(crate) fn configure(&self, config: WatchdogConfig) {
        #[cfg(test)]
        wait_pause_hook(&self.hooks.pause_before_configure_enter);
        let mut prepared: Option<PreparedProbe> = None;
        loop {
            let notice = {
                let mut state = lock(&self.slot);
                let host = self.host.get();
                let admission = host.enter_action();
                if matches!(admission, ActionAdmission::Rejected) {
                    self.seal_discard_locked(&mut state);
                    return;
                }
                let (resolved, notice) = match Self::resolve_intent_locked(
                    &state,
                    config,
                    prepared
                        .take()
                        .filter(|p| p.epoch == state.epoch)
                        .map(|p| p.support),
                )
                .into_resolved()
                {
                    Ok(pair) => pair,
                    Err(observed_epoch) => {
                        drop(admission);
                        drop(state);
                        prepared = Some(self.run_off_lock_probe(observed_epoch));
                        continue;
                    }
                };
                match resolved {
                    ResolvedIntent::NoOp(_) => {}
                    ResolvedIntent::KeepLive(_) => {
                        if matches!(state.slot, WatchdogSlot::PendingOverRunning { .. })
                            && let WatchdogSlot::PendingOverRunning { live, .. } = state.take()
                        {
                            state.set(WatchdogSlot::Running(live));
                        }
                    }
                    ResolvedIntent::Apply(intent) => match admission {
                        ActionAdmission::Admitted(permit) => {
                            self.commit_under_permit_locked(&mut state, intent, host, permit, || {})
                        }
                        ActionAdmission::DeferForOpenInit => {
                            let next = match state.take() {
                                WatchdogSlot::Running(live)
                                | WatchdogSlot::PendingOverRunning { live, .. } => {
                                    WatchdogSlot::PendingOverRunning {
                                        live,
                                        pending: intent,
                                    }
                                }
                                WatchdogSlot::PendingClear { proven, .. } => {
                                    Self::slot_without_live(Revoked::OwesClear { proven }, intent)
                                }
                                _ => Self::slot_without_live(Revoked::NoDebt, intent),
                            };
                            state.set(next);
                        }
                        ActionAdmission::Rejected => unreachable!("handled above"),
                    },
                }
                notice
            };
            if let Some(notice) = notice {
                notice.emit();
            }
            return;
        }
    }

    pub(crate) fn stop_for_listeners(&self) {
        let mut state = lock(&self.slot);
        let host = self.host.get();
        let admission = host.enter_action();
        self.apply_revoking_locked(
            &mut state,
            WatchdogIntent::Disable(StoppedCause::Explicit),
            host,
            admission,
            || {},
        );
    }

    pub(crate) fn resync(&self) {
        let mut state = lock(&self.slot);
        let intent = match &state.slot {
            WatchdogSlot::Stopped(_) | WatchdogSlot::Running(_) => return,
            WatchdogSlot::PendingStart(run) => WatchdogIntent::Run(*run),
            WatchdogSlot::PendingClear { next, .. }
            | WatchdogSlot::PendingOverRunning { pending: next, .. } => *next,
        };
        let host = self.host.get();
        match host.enter_action() {
            ActionAdmission::Admitted(permit) => {
                self.commit_under_permit_locked(&mut state, intent, host, permit, || {});
            }
            ActionAdmission::DeferForOpenInit => {}
            ActionAdmission::Rejected => self.seal_discard_locked(&mut state),
        }
    }

    pub(crate) fn seal_discard(&self) {
        self.seal_discard_locked(&mut lock(&self.slot));
    }

    pub(crate) fn reload_handover(
        &self,
        plan: ReloadPlan,
        steps: CommitSteps<impl FnOnce(), impl FnOnce()>,
    ) -> Option<WatchdogNotice> {
        let mut state = lock(&self.slot);
        let host = self.host.get();
        let admission = host.enter_action();
        let (next_intent, notice) = match plan.0 {
            Planned::Off => (WatchdogIntent::Disable(StoppedCause::Explicit), None),
            // Another writer, such as an init's resync, may have replaced the slot since prepare;
            // the proof the plan carries still decides the config, without a read under the lock.
            Planned::Proven(config, proof) => {
                match Self::resolve_intent_locked(&state, config, None) {
                    ProbeDecision::NeedProbe(_) => (proof, None),
                    decided => Self::settle(decided),
                }
            }
            Planned::Probed(config, support) => {
                Self::settle(Self::resolve_intent_locked(&state, config, Some(support)))
            }
        };
        (steps.mesh)();
        let sealed = matches!(admission, ActionAdmission::Rejected);
        self.apply_revoking_locked(&mut state, next_intent, host, admission, steps.install);
        notice.filter(|_| !sealed)
    }

    fn apply_revoking_locked(
        &self,
        state: &mut SlotState,
        next: WatchdogIntent,
        host: Arc<dyn WatchdogHost>,
        admission: ActionAdmission,
        on_revoked: impl FnOnce(),
    ) {
        match admission {
            ActionAdmission::Admitted(permit) => {
                self.commit_under_permit_locked(state, next, host, permit, on_revoked);
            }
            ActionAdmission::DeferForOpenInit => {
                let revoked = self.revoke_live_locked(state);
                on_revoked();
                state.set(Self::slot_without_live(revoked, next));
            }
            ActionAdmission::Rejected => {
                self.seal_discard_locked(state);
                on_revoked();
            }
        }
    }

    fn resolve_intent_locked(
        state: &SlotState,
        config: WatchdogConfig,
        support: Option<AvailableSupport>,
    ) -> ProbeDecision {
        let slot = &state.slot;
        if !config.enabled {
            return ProbeDecision::Ready(match slot {
                WatchdogSlot::Stopped(StoppedCause::Explicit) => {
                    ResolvedIntent::NoOp(StoppedCause::Explicit)
                }
                _ => ResolvedIntent::Apply(WatchdogIntent::Disable(StoppedCause::Explicit)),
            });
        }
        if let Some(live) = slot.live()
            && live.intent.config == config
        {
            return ProbeDecision::Ready(ResolvedIntent::KeepLive(live.intent));
        }
        if config.memory_limit > 0 {
            return ProbeDecision::Ready(ResolvedIntent::Apply(WatchdogIntent::Run(RunIntent {
                config,
                policy: ActivePolicy::MemoryLimit(config.memory_limit),
            })));
        }
        if let WatchdogSlot::Stopped(cause @ StoppedCause::Unsupported(cfg)) = slot
            && *cfg == config
        {
            return ProbeDecision::Ready(ResolvedIntent::NoOp(*cause));
        }
        if let Some(cached) = slot.cached_intent(config) {
            return ProbeDecision::Ready(ResolvedIntent::Apply(cached));
        }
        let Some(support) = support else {
            return ProbeDecision::NeedProbe(state.epoch);
        };
        match ActivePolicy::select(config, || support) {
            PolicyResolution::Run(policy) => {
                ProbeDecision::Ready(ResolvedIntent::Apply(WatchdogIntent::Run(RunIntent {
                    config,
                    policy,
                })))
            }
            PolicyResolution::Disable(cause) => {
                ProbeDecision::Ready(ResolvedIntent::Apply(WatchdogIntent::Disable(cause)))
            }
            PolicyResolution::ProbeUnknown => {
                let resolved = if let Some(live) = slot.live() {
                    ResolvedIntent::KeepLive(live.intent)
                } else if let WatchdogSlot::PendingClear {
                    proven: Some(proven),
                    ..
                } = slot
                {
                    ResolvedIntent::Apply(WatchdogIntent::Run(*proven))
                } else {
                    ResolvedIntent::Apply(WatchdogIntent::Disable(StoppedCause::RetryAfterUnknown))
                };
                ProbeDecision::ProbeFailed(resolved)
            }
        }
    }

    fn slot_without_live(revoked: Revoked, next: WatchdogIntent) -> WatchdogSlot {
        let proven = match revoked {
            Revoked::NoDebt => {
                return match next {
                    WatchdogIntent::Run(run) => WatchdogSlot::PendingStart(run),
                    WatchdogIntent::Disable(cause) => WatchdogSlot::Stopped(cause),
                };
            }
            Revoked::OwesClear { proven } => proven,
            Revoked::Live { intent, .. } => Some(intent),
        };
        let kept = (!matches!(next, WatchdogIntent::Disable(StoppedCause::Explicit)))
            .then_some(proven)
            .flatten();
        WatchdogSlot::PendingClear { proven: kept, next }
    }

    fn advance_generation_locked(&self) -> u64 {
        #[cfg(test)]
        let mut active = match self.authority.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => {
                if let Some(cb) = lock(&self.hooks.on_authority_contended).take() {
                    cb();
                }
                lock(&self.authority)
            }
            Err(std::sync::TryLockError::Poisoned(err)) => err.into_inner(),
        };
        #[cfg(not(test))]
        let mut active = lock(&self.authority);
        *active += 1;
        #[cfg(test)]
        if let Some(obs) = lock(&self.hooks.generation_observer).as_ref() {
            obs.store(*active, Ordering::SeqCst);
        }
        *active
    }

    fn revoke_live_locked(&self, state: &mut SlotState) -> Revoked {
        match state.take() {
            WatchdogSlot::Running(old) | WatchdogSlot::PendingOverRunning { live: old, .. } => {
                let generation = self.advance_generation_locked();
                old.stop.cancel();
                Revoked::Live {
                    intent: old.intent,
                    generation,
                }
            }
            WatchdogSlot::PendingClear { proven, .. } => Revoked::OwesClear { proven },
            WatchdogSlot::Stopped(_) | WatchdogSlot::PendingStart(_) => Revoked::NoDebt,
        }
    }

    fn commit_under_permit_locked(
        &self,
        state: &mut SlotState,
        next: WatchdogIntent,
        host: Arc<dyn WatchdogHost>,
        permit: ActionGuard,
        on_revoked: impl FnOnce(),
    ) {
        #[cfg(test)]
        wait_pause_hook(&self.hooks.pause_configure_with_permit);
        let revoked = self.revoke_live_locked(state);
        on_revoked();
        if !matches!(revoked, Revoked::NoDebt) {
            host.clear_watchdog_pressure(&permit);
        }
        match next {
            WatchdogIntent::Run(run) => {
                let generation = match revoked {
                    Revoked::Live { generation, .. } => generation,
                    Revoked::NoDebt | Revoked::OwesClear { .. } => self.advance_generation_locked(),
                };
                self.spawn_running_locked(state, host, run, generation);
            }
            WatchdogIntent::Disable(cause) => state.set(WatchdogSlot::Stopped(cause)),
        }
        #[cfg(test)]
        if let Some(cb) = lock(&self.hooks.on_commit_boundary).clone() {
            cb();
        }
        drop(permit);
    }

    fn seal_discard_locked(&self, state: &mut SlotState) {
        let _ = self.revoke_live_locked(state);
        state.set(WatchdogSlot::Stopped(StoppedCause::Explicit));
    }

    fn spawn_running_locked(
        &self,
        state: &mut SlotState,
        host: Arc<dyn WatchdogHost>,
        run: RunIntent,
        generation: u64,
    ) {
        let stop = CancellationToken::new();
        let wake = Arc::new(Notify::new());
        let external_pressure = Arc::new(AtomicBool::new(false));
        self.tasks.spawn_to_end(run_loop(RunArgs {
            host,
            source: self.source.get(),
            config: run.config,
            policy: run.policy,
            authority: Arc::clone(&self.authority),
            generation,
            stop: stop.clone(),
            wake: Arc::clone(&wake),
            external_pressure: Arc::clone(&external_pressure),
            #[cfg(test)]
            hooks: Arc::clone(&self.hooks),
        }));
        state.set(WatchdogSlot::Running(Running {
            intent: run,
            stop,
            wake,
            external_pressure,
        }));
    }

    pub(crate) fn notify_external_pressure(&self) {
        if let Some(live) = lock(&self.slot).slot.live() {
            live.external_pressure.store(true, Ordering::Release);
            live.wake.notify_one();
        }
    }
}

impl Drop for MemoryWatchdog {
    fn drop(&mut self) {
        self.seal_discard();
    }
}
