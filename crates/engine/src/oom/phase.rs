use std::sync::Arc;
use std::time::Duration;

use concord_common::pressure::MemoryPressure;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

fn host_to_pool_pressure(level: u8) -> MemoryPressure {
    match level {
        0 | 1 => MemoryPressure::None,
        2 => MemoryPressure::Warning,
        3..=u8::MAX => MemoryPressure::Critical,
    }
}

fn watchdog_to_mitm_level(level: MemoryPressure) -> u8 {
    match level {
        MemoryPressure::None => 0,
        MemoryPressure::Warning => 2,
        MemoryPressure::Critical => 3,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InitRollback {
    Open,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShutdownStatus {
    InProgress,
    Completed,
    Cancelled,
}

#[derive(Clone, Debug)]
pub(super) struct ShutdownReceipt {
    pub(super) epoch: u64,
    tx: Arc<watch::Sender<ShutdownStatus>>,
}

impl ShutdownReceipt {
    pub(super) fn new(epoch: u64) -> Self {
        let (tx, _) = watch::channel(ShutdownStatus::InProgress);
        Self {
            epoch,
            tx: Arc::new(tx),
        }
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<ShutdownStatus> {
        self.tx.subscribe()
    }

    pub(super) fn complete(&self, status: ShutdownStatus) {
        let _ = self.tx.send(status);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InitEnd {
    Committed,
    Aborted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ShutdownEnd {
    Completed,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ShutdownOrigin {
    FromOpen { in_flight: usize },
    FromTeardownOwed { in_flight: usize },
}

/// Named lifecycle phase shared by host signals, watchdog actions, `init`, and `shutdown`.
#[derive(Clone, Debug)]
pub(super) enum Phase {
    Open {
        in_flight: usize,
    },
    Initializing {
        in_flight: usize,
        rollback: InitRollback,
    },
    Draining {
        in_flight: usize,
        receipt: ShutdownReceipt,
    },
    TearingDown {
        receipt: ShutdownReceipt,
    },
    TeardownOwed {
        in_flight: usize,
        epoch: u64,
    },
    Closed,
}

impl Default for Phase {
    fn default() -> Self {
        Phase::Open { in_flight: 0 }
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PhaseKind {
    Open(usize),
    Initializing(usize, InitRollback),
    Draining(usize),
    TearingDown,
    TeardownOwed(usize),
    Closed,
}

impl Phase {
    pub(super) fn in_flight_mut(&mut self) -> Option<&mut usize> {
        match self {
            Phase::Open { in_flight }
            | Phase::Initializing { in_flight, .. }
            | Phase::Draining { in_flight, .. }
            | Phase::TeardownOwed { in_flight, .. } => Some(in_flight),
            Phase::TearingDown { .. } | Phase::Closed => None,
        }
    }

    pub(super) fn active_receipt(&self, epoch: u64) -> Option<(usize, &ShutdownReceipt)> {
        let (in_flight, receipt) = match self {
            Phase::TearingDown { receipt } => (0, receipt),
            Phase::Draining { in_flight, receipt } => (*in_flight, receipt),
            Phase::Open { .. }
            | Phase::Initializing { .. }
            | Phase::TeardownOwed { .. }
            | Phase::Closed => return None,
        };
        (receipt.epoch == epoch).then_some((in_flight, receipt))
    }

    #[cfg(test)]
    pub(super) fn current_receipt(&self) -> Option<&ShutdownReceipt> {
        match self {
            Phase::Draining { receipt, .. } | Phase::TearingDown { receipt } => Some(receipt),
            Phase::Open { .. }
            | Phase::Initializing { .. }
            | Phase::TeardownOwed { .. }
            | Phase::Closed => None,
        }
    }

    #[cfg(test)]
    pub(super) fn kind(&self) -> PhaseKind {
        match self {
            Phase::Open { in_flight } => PhaseKind::Open(*in_flight),
            Phase::Initializing {
                in_flight,
                rollback,
            } => PhaseKind::Initializing(*in_flight, *rollback),
            Phase::Draining { in_flight, .. } => PhaseKind::Draining(*in_flight),
            Phase::TearingDown { .. } => PhaseKind::TearingDown,
            Phase::TeardownOwed { in_flight, .. } => PhaseKind::TeardownOwed(*in_flight),
            Phase::Closed => PhaseKind::Closed,
        }
    }

    #[cfg(test)]
    pub(super) fn epoch(&self) -> Option<u64> {
        match self {
            Phase::Draining { receipt, .. } | Phase::TearingDown { receipt } => Some(receipt.epoch),
            Phase::TeardownOwed { epoch, .. } => Some(*epoch),
            Phase::Open { .. } | Phase::Initializing { .. } | Phase::Closed => None,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct HostHold {
    pub(super) level: std::num::NonZeroU8,
    pub(super) until: Instant,
}

#[derive(Default)]
pub(super) struct ArbiterState {
    pub(super) phase: Phase,
    pub(super) next_shutdown_epoch: u64,
    pub(super) host_hold: Option<HostHold>,
    pub(super) timer_stop: Option<CancellationToken>,
    pub(super) timer_gen: u64,
    pub(super) watchdog_level: MemoryPressure,
}

pub(super) enum TimerAction {
    None,
    Wake,
    Spawn(CancellationToken, u64),
}

impl ArbiterState {
    pub(super) fn host_level(&self) -> u8 {
        self.host_hold.map_or(0, |hold| hold.level.get())
    }

    pub(super) fn expire_host(&mut self, now: Instant) {
        if self.host_hold.is_some_and(|hold| now >= hold.until) {
            self.host_hold = None;
        }
    }

    pub(super) fn apply_host(&mut self, level: u8, now: Instant, hold: Duration) -> TimerAction {
        self.expire_host(now);
        let Some(level) = std::num::NonZeroU8::new(level)
            .filter(|&lvl| !self.host_hold.is_some_and(|cur| lvl < cur.level))
        else {
            return TimerAction::None;
        };
        let until = self
            .host_hold
            .map_or(now + hold, |cur| cur.until.max(now + hold));
        self.host_hold = Some(HostHold { level, until });
        if self.timer_stop.is_some() {
            return TimerAction::Wake;
        }
        let stop = CancellationToken::new();
        self.timer_gen += 1;
        self.timer_stop = Some(stop.clone());
        TimerAction::Spawn(stop, self.timer_gen)
    }

    pub(super) fn effective_pool(&self) -> MemoryPressure {
        host_to_pool_pressure(self.host_level()).max(self.watchdog_level)
    }

    pub(super) fn effective_mitm(&self) -> u8 {
        self.host_level()
            .max(watchdog_to_mitm_level(self.watchdog_level))
    }
}
