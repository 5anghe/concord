use std::sync::{Arc, Mutex};

use concord_common::Tasks;
use concord_common::sync::lock;
use concord_tunnel::{ConnTable, Tunnel};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::arbiter::{ConfigAdmission, InFlightGuard, PressureArbiter};
use super::host::EngineWatchdogHost;
use super::sampler::{RunArgs, run_loop};
use super::{ActivePolicy, MemorySource, PlatformMemory, PolicyResolution, WatchdogConfig};

struct Running {
    intent: RunIntent,
    stop: CancellationToken,
    wake: Arc<Notify>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct RunIntent {
    config: WatchdogConfig,
    policy: ActivePolicy,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WatchdogIntent {
    Stop,
    Run(RunIntent),
}

pub(crate) struct WatchdogNotice;

impl WatchdogNotice {
    pub(crate) fn emit(self) {
        tracing::warn!("[OOM] available memory capability probe failed");
    }
}

enum WatchdogSlot {
    Stopped,
    Running(Running),
    PendingStart(RunIntent),
    PendingClear(WatchdogIntent),
    PendingOverRunning {
        live: Running,
        pending: WatchdogIntent,
    },
}

impl WatchdogSlot {
    fn live(&self) -> Option<&Running> {
        match self {
            Self::Running(live) | Self::PendingOverRunning { live, .. } => Some(live),
            _ => None,
        }
    }

    fn pending(intent: WatchdogIntent) -> Self {
        match intent {
            WatchdogIntent::Stop => Self::Stopped,
            WatchdogIntent::Run(run) => Self::PendingStart(run),
        }
    }
}

pub(crate) struct ReloadPlan {
    config: WatchdogConfig,
    policy: PolicyResolution,
}

pub(crate) struct CommitSteps<M, I> {
    pub(crate) mesh: M,
    pub(crate) install: I,
}

pub(crate) struct MemoryWatchdog {
    host: Arc<EngineWatchdogHost>,
    source: Arc<dyn MemorySource>,
    slot: Mutex<WatchdogSlot>,
}

impl MemoryWatchdog {
    pub(crate) fn for_engine(
        table: Arc<ConnTable>,
        tunnel: Tunnel,
        pressure: Arc<PressureArbiter>,
        tasks: Tasks,
    ) -> Self {
        Self::new(
            EngineWatchdogHost {
                table,
                tunnel,
                pressure,
                tasks,
            },
            Arc::new(PlatformMemory),
        )
    }

    pub(super) fn new(host: EngineWatchdogHost, source: Arc<dyn MemorySource>) -> Self {
        Self {
            host: Arc::new(host),
            source,
            slot: Mutex::new(WatchdogSlot::Stopped),
        }
    }

    pub(crate) fn active_config(&self) -> Option<WatchdogConfig> {
        lock(&self.slot).live().map(|live| live.intent.config)
    }

    pub(crate) fn prepare_reload(&self, config: Option<WatchdogConfig>) -> ReloadPlan {
        let config = config.unwrap_or_default();
        let policy = ActivePolicy::select(config, || self.source.available_support());
        ReloadPlan { config, policy }
    }

    fn resolve(slot: &WatchdogSlot, plan: ReloadPlan) -> (WatchdogIntent, Option<WatchdogNotice>) {
        match plan.policy {
            PolicyResolution::Run(policy) => (
                WatchdogIntent::Run(RunIntent {
                    config: plan.config,
                    policy,
                }),
                None,
            ),
            PolicyResolution::Disable => (WatchdogIntent::Stop, None),
            PolicyResolution::ProbeUnknown => (
                slot.live().map_or(WatchdogIntent::Stop, |live| {
                    WatchdogIntent::Run(live.intent)
                }),
                Some(WatchdogNotice),
            ),
        }
    }

    pub(crate) fn configure(&self, config: WatchdogConfig) {
        let plan = self.prepare_reload(Some(config));
        let notice = {
            let mut slot = lock(&self.slot);
            let admission = self.host.pressure.begin_watchdog_config();
            let (next, notice) = Self::resolve(&slot, plan);
            *slot = match (admission, Self::take(&mut slot)) {
                (ConfigAdmission::Rejected, previous) => {
                    self.stop_live(&previous);
                    return;
                }
                (
                    _,
                    WatchdogSlot::Running(live) | WatchdogSlot::PendingOverRunning { live, .. },
                ) if next == WatchdogIntent::Run(live.intent) => WatchdogSlot::Running(live),
                (ConfigAdmission::Admitted(guard), previous) => {
                    self.commit(previous, next, guard, || {})
                }
                (ConfigAdmission::DeferForOpenInit, previous) => match previous {
                    WatchdogSlot::Running(live) | WatchdogSlot::PendingOverRunning { live, .. } => {
                        WatchdogSlot::PendingOverRunning {
                            live,
                            pending: next,
                        }
                    }
                    WatchdogSlot::PendingClear(_) => WatchdogSlot::PendingClear(next),
                    WatchdogSlot::Stopped | WatchdogSlot::PendingStart(_) => {
                        WatchdogSlot::pending(next)
                    }
                },
            };
            notice
        };
        if let Some(notice) = notice {
            notice.emit();
        }
    }

    pub(crate) fn stop_for_listeners(&self) {
        let mut slot = lock(&self.slot);
        let admission = self.host.pressure.begin_watchdog_config();
        *slot = self.handover(
            Self::take(&mut slot),
            WatchdogIntent::Stop,
            admission,
            || {},
        );
    }

    pub(crate) fn resync(&self) {
        let mut slot = lock(&self.slot);
        let intent = match &*slot {
            WatchdogSlot::Stopped | WatchdogSlot::Running(_) => return,
            WatchdogSlot::PendingStart(run) => WatchdogIntent::Run(*run),
            WatchdogSlot::PendingClear(next)
            | WatchdogSlot::PendingOverRunning { pending: next, .. } => *next,
        };
        match self.host.pressure.begin_watchdog_config() {
            ConfigAdmission::Admitted(guard) => {
                *slot = self.commit(Self::take(&mut slot), intent, guard, || {});
            }
            ConfigAdmission::DeferForOpenInit => {}
            ConfigAdmission::Rejected => self.stop_live(&Self::take(&mut slot)),
        }
    }

    pub(crate) fn seal_discard(&self) {
        let mut slot = lock(&self.slot);
        self.stop_live(&Self::take(&mut slot));
    }

    pub(crate) fn reload_handover(
        &self,
        plan: ReloadPlan,
        steps: CommitSteps<impl FnOnce(), impl FnOnce()>,
    ) -> Option<WatchdogNotice> {
        let mut slot = lock(&self.slot);
        let admission = self.host.pressure.begin_watchdog_config();
        let (next, notice) = Self::resolve(&slot, plan);
        (steps.mesh)();
        let sealed = matches!(admission, ConfigAdmission::Rejected);
        *slot = self.handover(Self::take(&mut slot), next, admission, steps.install);
        notice.filter(|_| !sealed)
    }

    fn handover(
        &self,
        previous: WatchdogSlot,
        next: WatchdogIntent,
        admission: ConfigAdmission,
        install: impl FnOnce(),
    ) -> WatchdogSlot {
        match admission {
            ConfigAdmission::Admitted(guard) => self.commit(previous, next, guard, install),
            ConfigAdmission::DeferForOpenInit => {
                self.stop_live(&previous);
                install();
                if previous.live().is_some() || matches!(previous, WatchdogSlot::PendingClear(_)) {
                    WatchdogSlot::PendingClear(next)
                } else {
                    WatchdogSlot::pending(next)
                }
            }
            ConfigAdmission::Rejected => {
                self.stop_live(&previous);
                install();
                WatchdogSlot::Stopped
            }
        }
    }

    fn take(slot: &mut WatchdogSlot) -> WatchdogSlot {
        std::mem::replace(slot, WatchdogSlot::Stopped)
    }

    fn stop_live(&self, slot: &WatchdogSlot) {
        if let Some(live) = slot.live() {
            self.host.pressure.stop_watchdog(&live.stop);
        }
    }

    fn commit(
        &self,
        previous: WatchdogSlot,
        next: WatchdogIntent,
        _admitted: InFlightGuard,
        install: impl FnOnce(),
    ) -> WatchdogSlot {
        match previous {
            WatchdogSlot::Running(live) | WatchdogSlot::PendingOverRunning { live, .. } => {
                self.host.pressure.clear_watchdog(Some(&live.stop));
            }
            WatchdogSlot::PendingClear(_) => self.host.pressure.clear_watchdog(None),
            WatchdogSlot::Stopped | WatchdogSlot::PendingStart(_) => {}
        }
        install();
        match next {
            WatchdogIntent::Run(run) => WatchdogSlot::Running(self.spawn(run)),
            WatchdogIntent::Stop => WatchdogSlot::Stopped,
        }
    }

    fn spawn(&self, run: RunIntent) -> Running {
        let stop = CancellationToken::new();
        let wake = Arc::new(Notify::new());
        self.host.tasks.spawn_to_end(run_loop(RunArgs {
            host: Arc::clone(&self.host),
            source: Arc::clone(&self.source),
            config: run.config,
            policy: run.policy,
            stop: stop.clone(),
            wake: Arc::clone(&wake),
        }));
        Running {
            intent: run,
            stop,
            wake,
        }
    }

    pub(crate) fn notify_external_pressure(&self) {
        if let Some(live) = lock(&self.slot).live() {
            live.wake.notify_one();
        }
    }
}

impl Drop for MemoryWatchdog {
    fn drop(&mut self) {
        self.seal_discard();
    }
}
