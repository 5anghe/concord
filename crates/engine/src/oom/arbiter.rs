use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use concord_common::Tasks;
use concord_common::pressure::{MemoryPressure, PressurePublisher};
use concord_common::sync::lock;
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

#[cfg(test)]
use super::phase::PhaseKind;
use super::phase::{ArbiterState, InitEnd, InitRollback, Phase};
use crate::Failure;
use crate::engine::MitmService;

mod shutdown;

pub(crate) use shutdown::{ShutdownGuard, ShutdownRequest};

pub(super) const PRESSURE_HOLD: Duration = Duration::from_secs(60);

pub(super) enum ConfigAdmission {
    Admitted(InFlightGuard),
    DeferForOpenInit,
    Rejected,
}

/// Keeps drain from completing while an admitted host signal or config commit finishes.
pub(super) struct InFlightGuard(Arc<PressureArbiter>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        let mut state = lock(&self.0.state);
        let hit_zero = match state.phase.in_flight_mut() {
            Some(n) => {
                *n -= 1;
                *n == 0
            }
            None => false,
        };
        if hit_zero {
            self.0.on_in_flight_zero_locked(&mut state);
        }
    }
}

/// Exclusive ownership guard for `Engine::init` / `init_with_home` / `init_async`.
pub(crate) struct InitGuard {
    arbiter: Option<Arc<PressureArbiter>>,
}

impl InitGuard {
    pub(crate) fn commit(mut self) {
        if let Some(arbiter) = self.arbiter.take() {
            arbiter.end_init(InitEnd::Committed);
        }
    }
}

impl Drop for InitGuard {
    fn drop(&mut self) {
        if let Some(arbiter) = self.arbiter.take() {
            arbiter.end_init(InitEnd::Aborted);
        }
    }
}

enum InitAttempt {
    Acquired(InitGuard),
    Busy(&'static str),
    TeardownOwed,
}

/// The lifetime of the engine a request began in, from an init to the shutdown that ends it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LifeTicket {
    arbiter: u64,
    epoch: u64,
}

static NEXT_ARBITER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Single owner per `Engine` for host pressure, watchdog actions, and lifecycle phase.
pub(crate) struct PressureArbiter {
    id: u64,
    state: Mutex<ArbiterState>,
    phase_notify: Notify,
    publisher: PressurePublisher,
    mitm: Arc<MitmService>,
    tasks: Tasks,
}

impl PressureArbiter {
    pub(crate) fn new(mitm: Arc<MitmService>, tasks: Tasks) -> Self {
        Self {
            id: NEXT_ARBITER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            state: Mutex::new(ArbiterState::default()),
            phase_notify: Notify::new(),
            publisher: PressurePublisher::new(),
            mitm,
            tasks,
        }
    }

    #[cfg(test)]
    pub(crate) fn phase_kind(&self) -> PhaseKind {
        lock(&self.state).phase.kind()
    }

    fn publish_locked(&self, state: &ArbiterState) {
        self.publisher.set(state.effective_pool());
        self.mitm.apply_effective_pressure(state.effective_mitm());
    }

    fn clear_pressure_locked(&self, state: &mut ArbiterState) {
        state.host_hold = None;
        if let Some(stop) = state.timer_stop.take() {
            stop.cancel();
        }
        state.watchdog_level = MemoryPressure::None;
        self.publish_locked(state);
    }

    fn on_in_flight_zero_locked(&self, state: &mut ArbiterState) {
        match &state.phase {
            Phase::Draining {
                in_flight: 0,
                receipt,
            } => {
                let receipt = receipt.clone();
                self.clear_pressure_locked(state);
                state.phase = Phase::TearingDown { receipt };
                self.phase_notify.notify_waiters();
            }
            Phase::TeardownOwed { in_flight: 0, .. } => {
                self.clear_pressure_locked(state);
                self.phase_notify.notify_waiters();
            }
            Phase::Open { .. }
            | Phase::Initializing { .. }
            | Phase::Draining { .. }
            | Phase::TearingDown { .. }
            | Phase::TeardownOwed { .. }
            | Phase::Closed => {}
        }
    }

    async fn wait_phase<T>(&self, mut step: impl FnMut(&mut ArbiterState) -> Option<T>) -> T {
        loop {
            let notified = self.phase_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(value) = step(&mut lock(&self.state)) {
                return value;
            }
            notified.await;
        }
    }

    #[cfg(feature = "mitm")]
    pub(crate) fn install_mitm<T>(&self, swap: impl FnOnce(u8) -> T) -> T {
        let mut state = lock(&self.state);
        state.expire_host(Instant::now());
        self.publisher.set(state.effective_pool());
        swap(state.effective_mitm())
    }

    /// Single point of Open-phase admission and `in_flight` increment.
    fn try_enter_open_locked(self: &Arc<Self>, state: &mut ArbiterState) -> Option<InFlightGuard> {
        match &mut state.phase {
            Phase::Open { in_flight } => {
                *in_flight += 1;
                Some(InFlightGuard(Arc::clone(self)))
            }
            Phase::Initializing { .. }
            | Phase::Draining { .. }
            | Phase::TearingDown { .. }
            | Phase::TeardownOwed { .. }
            | Phase::Closed => None,
        }
    }

    fn next_epoch(state: &mut ArbiterState) -> u64 {
        state.next_shutdown_epoch += 1;
        state.next_shutdown_epoch
    }

    pub(super) fn begin_watchdog_config(self: &Arc<Self>) -> ConfigAdmission {
        let mut state = lock(&self.state);
        if let Some(guard) = self.try_enter_open_locked(&mut state) {
            ConfigAdmission::Admitted(guard)
        } else if matches!(
            state.phase,
            Phase::Initializing {
                rollback: InitRollback::Open,
                ..
            }
        ) {
            ConfigAdmission::DeferForOpenInit
        } else {
            ConfigAdmission::Rejected
        }
    }

    /// The token check and synchronous effects share the lock used by revocation and pressure clear.
    pub(super) fn with_watchdog_action<T>(
        &self,
        stop: &CancellationToken,
        action: impl FnOnce(&mut ArbiterState) -> T,
    ) -> Option<T> {
        let mut state = lock(&self.state);
        if stop.is_cancelled() || !matches!(state.phase, Phase::Open { .. }) {
            return None;
        }
        Some(action(&mut state))
    }

    pub(super) fn stop_watchdog(&self, stop: &CancellationToken) {
        let _state = lock(&self.state);
        stop.cancel();
    }

    pub(super) fn clear_watchdog(&self, stop: Option<&CancellationToken>) {
        let mut state = lock(&self.state);
        if let Some(stop) = stop {
            stop.cancel();
        }
        if matches!(
            state.phase,
            Phase::Open { .. }
                | Phase::Initializing {
                    rollback: InitRollback::Open,
                    ..
                }
        ) {
            self.write_watchdog_locked(&mut state, MemoryPressure::None);
        }
    }

    fn admit_host_signal(
        self: &Arc<Self>,
        level: u8,
    ) -> Option<(InFlightGuard, Option<CancellationToken>)> {
        let mut state = lock(&self.state);
        let guard = self.try_enter_open_locked(&mut state)?;
        let timer = state.apply_host(level, Instant::now());
        self.publish_locked(&state);
        Some((guard, timer))
    }

    pub(super) fn enter_host_with_timer(self: &Arc<Self>, level: u8) -> Option<InFlightGuard> {
        let (guard, timer) = self.admit_host_signal(level)?;
        if let Some(stop) = timer {
            self.tasks
                .spawn_to_end(run_host_hold_timer(Arc::downgrade(self), stop));
        }
        Some(guard)
    }

    pub(crate) fn set_host_with_actions(
        self: &Arc<Self>,
        level: i32,
        on_high_pressure: impl FnOnce(),
    ) {
        let level = u8::try_from(level.clamp(0, 3)).unwrap_or(0);
        let Some(_admit) = self.enter_host_with_timer(level) else {
            return;
        };
        if level >= 2 {
            on_high_pressure();
        }
    }

    pub(super) fn write_watchdog_locked(&self, state: &mut ArbiterState, level: MemoryPressure) {
        state.expire_host(Instant::now());
        state.watchdog_level = level;
        self.publish_locked(state);
    }

    /// Reads phase and epoch in one hold, so once shutdown has sealed a lifetime no ticket names
    /// the epoch the next one will start with.
    pub(crate) fn life_ticket(&self) -> Result<LifeTicket, Failure> {
        let state = lock(&self.state);
        Self::lifetime_locked(&state)?;
        Ok(LifeTicket {
            arbiter: self.id,
            epoch: state.next_shutdown_epoch,
        })
    }

    pub(crate) fn still(&self, ticket: LifeTicket) -> Result<(), Failure> {
        if ticket.arbiter != self.id {
            return Err(Failure::core("the ticket belongs to another engine"));
        }
        let state = lock(&self.state);
        Self::lifetime_locked(&state)?;
        if state.next_shutdown_epoch == ticket.epoch {
            Ok(())
        } else {
            Err(Failure::EngineBusy("shutting_down"))
        }
    }

    fn lifetime_locked(state: &ArbiterState) -> Result<(), Failure> {
        match state.phase {
            Phase::Open { .. } | Phase::Initializing { .. } => Ok(()),
            Phase::Draining { .. } | Phase::TearingDown { .. } => {
                Err(Failure::EngineBusy("shutting_down"))
            }
            Phase::TeardownOwed { .. } => Err(Failure::EngineBusy("teardown_owed")),
            Phase::Closed => Err(Failure::core(crate::engine::NOT_INITIALIZED)),
        }
    }

    fn attempt_init_locked(self: &Arc<Self>, state: &mut ArbiterState) -> InitAttempt {
        match state.phase {
            Phase::Open { in_flight } => {
                state.phase = Phase::Initializing {
                    in_flight,
                    rollback: InitRollback::Open,
                };
                InitAttempt::Acquired(InitGuard {
                    arbiter: Some(Arc::clone(self)),
                })
            }
            Phase::Closed => {
                state.phase = Phase::Initializing {
                    in_flight: 0,
                    rollback: InitRollback::Closed,
                };
                InitAttempt::Acquired(InitGuard {
                    arbiter: Some(Arc::clone(self)),
                })
            }
            Phase::Initializing { .. } => InitAttempt::Busy("initializing"),
            Phase::Draining { .. } | Phase::TearingDown { .. } => {
                InitAttempt::Busy("shutting_down")
            }
            Phase::TeardownOwed { .. } => InitAttempt::TeardownOwed,
        }
    }

    pub(crate) fn try_begin_init(self: &Arc<Self>) -> Result<InitGuard, Failure> {
        match self.attempt_init_locked(&mut lock(&self.state)) {
            InitAttempt::Acquired(guard) => Ok(guard),
            InitAttempt::Busy(reason) => Err(Failure::EngineBusy(reason)),
            InitAttempt::TeardownOwed => Err(Failure::EngineBusy("teardown_owed")),
        }
    }

    pub(crate) async fn begin_init_async(self: &Arc<Self>) -> Result<InitGuard, Failure> {
        self.wait_phase(|state| match self.attempt_init_locked(state) {
            InitAttempt::Acquired(guard) => Some(Ok(guard)),
            InitAttempt::TeardownOwed => Some(Err(Failure::TeardownOwed)),
            InitAttempt::Busy(_) => None,
        })
        .await
    }

    fn end_init(&self, end: InitEnd) {
        let mut state = lock(&self.state);
        match state.phase {
            Phase::Initializing {
                in_flight,
                rollback,
            } => {
                state.phase = match (end, rollback) {
                    (InitEnd::Committed, InitRollback::Open | InitRollback::Closed)
                    | (InitEnd::Aborted, InitRollback::Open) => Phase::Open { in_flight },
                    (InitEnd::Aborted, InitRollback::Closed) => Phase::Closed,
                };
                self.phase_notify.notify_waiters();
            }
            Phase::Open { .. }
            | Phase::Draining { .. }
            | Phase::TearingDown { .. }
            | Phase::TeardownOwed { .. }
            | Phase::Closed => {}
        }
    }

    pub(crate) async fn wait_drained(&self) {
        self.wait_phase(|state| match state.phase {
            Phase::TearingDown { .. } => Some(()),
            Phase::Open { .. }
            | Phase::Initializing { .. }
            | Phase::Draining { .. }
            | Phase::TeardownOwed { .. }
            | Phase::Closed => None,
        })
        .await
    }

    pub(crate) fn close_on_drop(&self) {
        let mut state = lock(&self.state);
        match state.phase {
            Phase::Open { in_flight: 0 }
            | Phase::Initializing {
                in_flight: 0,
                rollback: InitRollback::Open,
            } => {
                self.clear_pressure_locked(&mut state);
                state.phase = Phase::Closed;
                self.phase_notify.notify_waiters();
            }
            Phase::Initializing {
                in_flight: 0,
                rollback: InitRollback::Closed,
            }
            | Phase::TeardownOwed { in_flight: 0, .. } => {
                state.phase = Phase::Closed;
                self.phase_notify.notify_waiters();
            }
            Phase::Open { in_flight } | Phase::Initializing { in_flight, .. } => {
                let epoch = Self::next_epoch(&mut state);
                state.phase = Phase::TeardownOwed { in_flight, epoch };
                self.phase_notify.notify_waiters();
            }
            Phase::Draining { .. }
            | Phase::TearingDown { .. }
            | Phase::TeardownOwed { .. }
            | Phase::Closed => {}
        }
    }
}

impl Drop for PressureArbiter {
    fn drop(&mut self) {
        self.close_on_drop();
    }
}

async fn run_host_hold_timer(weak: Weak<PressureArbiter>, stop: CancellationToken) {
    loop {
        let deadline = {
            let Some(arbiter) = weak.upgrade() else {
                break;
            };
            let mut state = lock(&arbiter.state);
            let alive = matches!(state.phase, Phase::Open { .. } | Phase::Initializing { .. });
            if stop.is_cancelled() || !alive {
                break;
            }
            state.expire_host(Instant::now());
            arbiter.publish_locked(&state);
            let Some(hold) = state.host_hold else {
                state.timer_stop = None;
                break;
            };
            hold.until
        };
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            () = tokio::time::sleep_until(deadline) => {}
        }
    }
}
