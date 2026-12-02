#[cfg(test)]
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use concord_common::Tasks;
use concord_common::pressure::{MemoryPressure, PressurePublisher};
use concord_common::sync::lock;
use tokio::sync::{Notify, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::host::{ActionAdmission, ActionGuard};
#[cfg(test)]
use super::phase::PhaseKind;
use super::phase::{
    ArbiterState, InitEnd, InitRollback, Phase, ShutdownEnd, ShutdownOrigin, ShutdownReceipt,
    ShutdownStatus, TimerAction,
};
use crate::Failure;
use crate::engine::MitmService;

const PRESSURE_HOLD: Duration = Duration::from_secs(60);

#[cfg(test)]
type SyncPauseHook = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);
#[cfg(test)]
type AsyncPauseHook = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

#[cfg(test)]
#[derive(Default)]
pub(crate) struct ArbiterTestHooks {
    pub(crate) timer_spawns: AtomicUsize,
    pub(crate) timer_wakes: Arc<AtomicUsize>,
    pub(crate) timer_wake_seen: Arc<Notify>,
    pub(crate) clear_count: AtomicUsize,
    pub(crate) publish_count: AtomicUsize,
    pub(crate) last_joined_epoch: AtomicU64,
    pub(crate) timer_waiting: Arc<Notify>,
    pub(crate) timer_exited: Arc<Notify>,
    pub(crate) drain_waiting: Notify,
    pub(crate) init_waiting: Notify,
    pub(crate) shutdown_joined: Notify,
    pub(crate) before_tail_end: Mutex<Option<SyncPauseHook>>,
    pub(crate) after_receipt_wait: Mutex<Option<AsyncPauseHook>>,
    pub(crate) hold_strong_across_select: AtomicBool,
}

/// RAII guard for an admitted host signal, watchdog sample action, or watchdog configure commit.
pub(crate) struct InFlightGuard(Arc<PressureArbiter>);

impl InFlightGuard {
    pub(super) fn belongs_to(&self, arbiter: &Arc<PressureArbiter>) -> bool {
        Arc::ptr_eq(&self.0, arbiter)
    }
}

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

/// Exclusive ownership guard for an active `Engine::shutdown`.
pub(crate) struct ShutdownGuard<'a> {
    arbiter: Option<&'a PressureArbiter>,
    epoch: u64,
}

impl ShutdownGuard<'_> {
    pub(crate) fn finish(mut self) {
        if let Some(arbiter) = self.arbiter.take() {
            arbiter.end_shutdown(self.epoch, ShutdownEnd::Completed);
        }
    }
}

impl Drop for ShutdownGuard<'_> {
    fn drop(&mut self) {
        if let Some(arbiter) = self.arbiter.take() {
            arbiter.end_shutdown(self.epoch, ShutdownEnd::Cancelled);
        }
    }
}

enum InitAttempt {
    Acquired(InitGuard),
    Busy(&'static str),
    TeardownOwed,
}

enum ShutdownStep<'a> {
    Acquired(ShutdownGuard<'a>),
    AlreadyClosed,
    WaitPhase,
    JoinReceipt {
        epoch: u64,
        rx: watch::Receiver<ShutdownStatus>,
    },
}

/// Single owner per `Engine` for host pressure, watchdog actions, and lifecycle phase.
pub(crate) struct PressureArbiter {
    state: Mutex<ArbiterState>,
    phase_notify: Notify,
    publisher: PressurePublisher,
    mitm: Arc<MitmService>,
    tasks: Tasks,
    #[cfg(test)]
    hold: Mutex<Duration>,
    wake: Arc<Notify>,
    #[cfg(test)]
    pub(crate) hooks: Arc<ArbiterTestHooks>,
}

impl PressureArbiter {
    pub(crate) fn new(mitm: Arc<MitmService>, tasks: Tasks) -> Self {
        Self {
            state: Mutex::new(ArbiterState::default()),
            phase_notify: Notify::new(),
            publisher: PressurePublisher::new(),
            mitm,
            tasks,
            #[cfg(test)]
            hold: Mutex::new(PRESSURE_HOLD),
            wake: Arc::new(Notify::new()),
            #[cfg(test)]
            hooks: Arc::new(ArbiterTestHooks::default()),
        }
    }

    #[cfg(test)]
    pub(crate) fn phase_kind(&self) -> PhaseKind {
        lock(&self.state).phase.kind()
    }

    #[cfg(test)]
    pub(crate) fn current_epoch(&self) -> Option<u64> {
        lock(&self.state).phase.epoch()
    }

    #[cfg(test)]
    pub(super) fn end_shutdown_for_test(&self, epoch: u64, end: ShutdownEnd) {
        self.end_shutdown(epoch, end);
    }

    #[cfg(test)]
    pub(crate) fn set_hold_for_test(&self, hold: Duration) {
        *lock(&self.hold) = hold;
    }

    #[cfg(test)]
    pub(crate) fn timer_spawns(&self) -> usize {
        self.hooks.timer_spawns.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn timer_wakes(&self) -> usize {
        self.hooks.timer_wakes.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(super) fn subscribe_active_receipt(
        &self,
    ) -> Option<(u64, watch::Receiver<ShutdownStatus>)> {
        let state = lock(&self.state);
        state
            .phase
            .current_receipt()
            .map(|r| (r.epoch, r.subscribe()))
    }

    #[cfg(test)]
    pub(crate) fn clear_count(&self) -> usize {
        self.hooks.clear_count.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(crate) fn publish_count(&self) -> usize {
        self.hooks.publish_count.load(Ordering::SeqCst)
    }

    fn publish_locked(&self, state: &ArbiterState) {
        #[cfg(test)]
        self.hooks.publish_count.fetch_add(1, Ordering::SeqCst);
        self.publisher.set(state.effective_pool());
        self.mitm.apply_effective_pressure(state.effective_mitm());
    }

    fn clear_pressure_locked(&self, state: &mut ArbiterState) {
        #[cfg(test)]
        self.hooks.clear_count.fetch_add(1, Ordering::SeqCst);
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

    async fn wait_phase<T>(
        &self,
        mut step: impl FnMut(&mut ArbiterState) -> Option<T>,
        #[cfg(test)] waiting_signal: Option<&Notify>,
    ) -> T {
        loop {
            let notified = self.phase_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(value) = step(&mut lock(&self.state)) {
                return value;
            }
            #[cfg(test)]
            if let Some(signal) = waiting_signal {
                signal.notify_waiters();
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

    /// Admits a watchdog sample action or configure commit only while `Open`; reports
    /// `DeferForOpenInit` during a same-lifecycle `Initializing { rollback: Open }`.
    pub(crate) fn enter_action(self: &Arc<Self>) -> ActionAdmission {
        let mut state = lock(&self.state);
        if let Some(guard) = self.try_enter_open_locked(&mut state) {
            return ActionAdmission::Admitted(ActionGuard::from_arbiter(guard));
        }
        match state.phase {
            Phase::Initializing {
                rollback: InitRollback::Open,
                ..
            } => ActionAdmission::DeferForOpenInit,
            Phase::Open { .. }
            | Phase::Initializing {
                rollback: InitRollback::Closed,
                ..
            }
            | Phase::Draining { .. }
            | Phase::TearingDown { .. }
            | Phase::TeardownOwed { .. }
            | Phase::Closed => ActionAdmission::Rejected,
        }
    }

    pub(super) fn admit_host_signal(
        self: &Arc<Self>,
        level: u8,
        hold: Duration,
    ) -> Option<(InFlightGuard, TimerAction)> {
        let mut state = lock(&self.state);
        let guard = self.try_enter_open_locked(&mut state)?;
        let action = state.apply_host(level, Instant::now(), hold);
        self.publish_locked(&state);
        Some((guard, action))
    }

    pub(super) fn enter_host_with_timer(
        self: &Arc<Self>,
        level: u8,
        hold: Duration,
    ) -> Option<InFlightGuard> {
        let (guard, action) = self.admit_host_signal(level, hold)?;
        match action {
            TimerAction::Spawn(stop, timer_gen) => {
                #[cfg(test)]
                self.hooks.timer_spawns.fetch_add(1, Ordering::SeqCst);
                if !self.tasks.spawn_to_end(run_host_hold_timer(
                    Arc::downgrade(self),
                    stop.clone(),
                    Arc::clone(&self.wake),
                    #[cfg(test)]
                    Arc::clone(&self.hooks),
                )) {
                    let mut state = lock(&self.state);
                    if state.timer_gen == timer_gen {
                        state.timer_stop = None;
                    }
                }
            }
            TimerAction::Wake => self.wake.notify_one(),
            TimerAction::None => {}
        }
        Some(guard)
    }

    pub(crate) fn set_host_with_actions(
        self: &Arc<Self>,
        level: i32,
        on_high_pressure: impl FnOnce(),
    ) {
        let level = u8::try_from(level.clamp(0, 3)).unwrap_or(0);
        #[cfg(test)]
        let hold = *lock(&self.hold);
        #[cfg(not(test))]
        let hold = PRESSURE_HOLD;
        let Some(_admit) = self.enter_host_with_timer(level, hold) else {
            return;
        };
        if level >= 2 {
            on_high_pressure();
        }
        #[cfg(test)]
        if let Some((entered, resume)) = lock(&self.hooks.before_tail_end).take() {
            let _ = entered.send(());
            let _ = resume.recv();
        }
    }

    fn write_watchdog_locked(&self, state: &mut ArbiterState, level: MemoryPressure) {
        state.expire_host(Instant::now());
        state.watchdog_level = level;
        self.publish_locked(state);
    }

    pub(crate) fn set_watchdog(&self, level: MemoryPressure) {
        let mut state = lock(&self.state);
        if matches!(state.phase, Phase::Open { .. }) {
            self.write_watchdog_locked(&mut state, level);
        }
    }

    pub(crate) fn clear_watchdog_with_permit(self: &Arc<Self>, permit: &ActionGuard) {
        if !permit.belongs_to(self) {
            return;
        }
        let mut state = lock(&self.state);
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
        self.wait_phase(
            |state| match self.attempt_init_locked(state) {
                InitAttempt::Acquired(guard) => Some(Ok(guard)),
                InitAttempt::TeardownOwed => Some(Err(Failure::TeardownOwed)),
                InitAttempt::Busy(_) => None,
            },
            #[cfg(test)]
            Some(&self.hooks.init_waiting),
        )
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

    fn enter_shutdown_locked(
        &self,
        state: &mut ArbiterState,
        origin: ShutdownOrigin,
    ) -> ShutdownGuard<'_> {
        let epoch = Self::next_epoch(state);
        let receipt = ShutdownReceipt::new(epoch);
        state.phase = match origin {
            ShutdownOrigin::FromOpen { in_flight: 0 } => {
                self.clear_pressure_locked(state);
                Phase::TearingDown { receipt }
            }
            ShutdownOrigin::FromTeardownOwed { in_flight: 0 } => Phase::TearingDown { receipt },
            ShutdownOrigin::FromOpen { in_flight }
            | ShutdownOrigin::FromTeardownOwed { in_flight } => {
                Phase::Draining { in_flight, receipt }
            }
        };
        ShutdownGuard {
            arbiter: Some(self),
            epoch,
        }
    }

    fn step_shutdown_locked(&self, state: &mut ArbiterState) -> ShutdownStep<'_> {
        match &state.phase {
            Phase::Open { in_flight } => ShutdownStep::Acquired(self.enter_shutdown_locked(
                state,
                ShutdownOrigin::FromOpen {
                    in_flight: *in_flight,
                },
            )),
            Phase::TeardownOwed { in_flight, .. } => {
                ShutdownStep::Acquired(self.enter_shutdown_locked(
                    state,
                    ShutdownOrigin::FromTeardownOwed {
                        in_flight: *in_flight,
                    },
                ))
            }
            Phase::Initializing { .. } => ShutdownStep::WaitPhase,
            Phase::Draining { receipt, .. } | Phase::TearingDown { receipt } => {
                ShutdownStep::JoinReceipt {
                    epoch: receipt.epoch,
                    rx: receipt.subscribe(),
                }
            }
            Phase::Closed => ShutdownStep::AlreadyClosed,
        }
    }

    fn try_takeover_cancelled_locked(
        &self,
        state: &mut ArbiterState,
        cancelled_epoch: u64,
    ) -> Option<ShutdownGuard<'_>> {
        match &state.phase {
            Phase::TeardownOwed { in_flight, epoch } if *epoch == cancelled_epoch => {
                let in_flight = *in_flight;
                Some(
                    self.enter_shutdown_locked(
                        state,
                        ShutdownOrigin::FromTeardownOwed { in_flight },
                    ),
                )
            }
            Phase::Open { .. }
            | Phase::Initializing { .. }
            | Phase::Draining { .. }
            | Phase::TearingDown { .. }
            | Phase::TeardownOwed { .. }
            | Phase::Closed => None,
        }
    }

    pub(crate) async fn begin_shutdown(&self) -> Option<ShutdownGuard<'_>> {
        loop {
            let notified = self.phase_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let step = self.step_shutdown_locked(&mut lock(&self.state));
            match step {
                ShutdownStep::Acquired(guard) => return Some(guard),
                ShutdownStep::AlreadyClosed => return None,
                ShutdownStep::WaitPhase => notified.await,
                ShutdownStep::JoinReceipt { epoch, mut rx } => {
                    #[cfg(test)]
                    {
                        self.hooks.last_joined_epoch.store(epoch, Ordering::SeqCst);
                        self.hooks.shutdown_joined.notify_waiters();
                    }
                    let status = rx
                        .wait_for(|status| *status != ShutdownStatus::InProgress)
                        .await
                        .ok()
                        .map(|s| *s);
                    #[cfg(test)]
                    {
                        let hook = lock(&self.hooks.after_receipt_wait).take();
                        if let Some((entered, resume)) = hook {
                            let _ = entered.send(());
                            let _ = resume.await;
                        }
                    }
                    return match status {
                        Some(ShutdownStatus::Cancelled) => {
                            self.try_takeover_cancelled_locked(&mut lock(&self.state), epoch)
                        }
                        Some(ShutdownStatus::Completed)
                        | Some(ShutdownStatus::InProgress)
                        | None => None,
                    };
                }
            }
        }
    }

    fn end_shutdown(&self, epoch: u64, end: ShutdownEnd) {
        let mut state = lock(&self.state);
        let Some((in_flight, receipt)) = state.phase.active_receipt(epoch) else {
            return;
        };
        let receipt = receipt.clone();
        let (next_phase, status) = match (in_flight, end) {
            (0, ShutdownEnd::Completed) => (Phase::Closed, ShutdownStatus::Completed),
            // Reject premature `Draining + Completed` without touching phase, pressure, or receipt.
            (_, ShutdownEnd::Completed) => return,
            (in_flight, ShutdownEnd::Cancelled) => (
                Phase::TeardownOwed { in_flight, epoch },
                ShutdownStatus::Cancelled,
            ),
        };
        state.phase = next_phase;
        receipt.complete(status);
        self.phase_notify.notify_waiters();
    }

    pub(crate) async fn wait_drained(&self) {
        self.wait_phase(
            |state| match state.phase {
                Phase::TearingDown { .. } => Some(()),
                Phase::Open { .. }
                | Phase::Initializing { .. }
                | Phase::Draining { .. }
                | Phase::TeardownOwed { .. }
                | Phase::Closed => None,
            },
            #[cfg(test)]
            Some(&self.hooks.drain_waiting),
        )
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

async fn run_host_hold_timer(
    weak: Weak<PressureArbiter>,
    stop: CancellationToken,
    wake: Arc<Notify>,
    #[cfg(test)] hooks: Arc<ArbiterTestHooks>,
) {
    #[cfg(test)]
    struct TimerExit(Arc<Notify>);
    #[cfg(test)]
    impl Drop for TimerExit {
        fn drop(&mut self) {
            self.0.notify_waiters();
        }
    }
    #[cfg(test)]
    let _exit = TimerExit(Arc::clone(&hooks.timer_exited));

    loop {
        #[cfg(test)]
        let mut _held: Option<Arc<PressureArbiter>> = None;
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
            let until = hold.until;
            drop(state);
            #[cfg(test)]
            if hooks.hold_strong_across_select.load(Ordering::Relaxed) {
                _held = Some(arbiter);
            }
            until
        };
        #[cfg(test)]
        hooks.timer_waiting.notify_waiters();
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            () = wake.notified() => {
                #[cfg(test)]
                {
                    hooks.timer_wakes.fetch_add(1, Ordering::SeqCst);
                    hooks.timer_wake_seen.notify_waiters();
                }
                continue;
            }
            () = tokio::time::sleep_until(deadline) => continue,
        }
    }
}
