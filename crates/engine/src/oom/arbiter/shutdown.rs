use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::Ordering;

use concord_common::sync::lock;
use tokio::sync::watch;

use super::PressureArbiter;
use crate::oom::phase::{
    ArbiterState, Phase, ShutdownEnd, ShutdownOrigin, ShutdownReceipt, ShutdownStatus,
};

/// Exclusive ownership guard for an active `Engine::shutdown`.
pub(crate) struct ShutdownGuard {
    arbiter: Option<Arc<PressureArbiter>>,
    epoch: u64,
}

impl ShutdownGuard {
    pub(crate) fn finish(mut self) {
        if let Some(arbiter) = self.arbiter.take() {
            arbiter.end_shutdown(self.epoch, ShutdownEnd::Completed);
        }
    }
}

impl Drop for ShutdownGuard {
    fn drop(&mut self) {
        if let Some(arbiter) = self.arbiter.take() {
            arbiter.end_shutdown(self.epoch, ShutdownEnd::Cancelled);
        }
    }
}

/// What a shutdown call found: a lifetime it sealed on the spot, one an init holds, or the
/// receipt of the shutdown already ending it.
pub(crate) enum ShutdownRequest {
    Sealed(ShutdownGuard),
    Closed,
    AfterInit {
        lifetime: u64,
    },
    Joined {
        epoch: u64,
        rx: watch::Receiver<ShutdownStatus>,
    },
}

impl PressureArbiter {
    fn enter_shutdown_locked(
        self: &Arc<Self>,
        state: &mut ArbiterState,
        origin: ShutdownOrigin,
    ) -> ShutdownGuard {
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
            arbiter: Some(Arc::clone(self)),
            epoch,
        }
    }

    fn step_shutdown_locked(self: &Arc<Self>, state: &mut ArbiterState) -> ShutdownRequest {
        match &state.phase {
            Phase::Open { in_flight } => ShutdownRequest::Sealed(self.enter_shutdown_locked(
                state,
                ShutdownOrigin::FromOpen {
                    in_flight: *in_flight,
                },
            )),
            Phase::TeardownOwed { in_flight, .. } => {
                ShutdownRequest::Sealed(self.enter_shutdown_locked(
                    state,
                    ShutdownOrigin::FromTeardownOwed {
                        in_flight: *in_flight,
                    },
                ))
            }
            Phase::Initializing { .. } => ShutdownRequest::AfterInit {
                lifetime: state.next_shutdown_epoch,
            },
            Phase::Draining { receipt, .. } | Phase::TearingDown { receipt } => {
                ShutdownRequest::Joined {
                    epoch: receipt.epoch,
                    rx: receipt.subscribe(),
                }
            }
            Phase::Closed => ShutdownRequest::Closed,
        }
    }

    fn outlived_locked(state: &ArbiterState, lifetime: u64) -> bool {
        let ending = matches!(
            state.phase,
            Phase::Draining { .. } | Phase::TearingDown { .. } | Phase::TeardownOwed { .. }
        );
        !(state.next_shutdown_epoch == lifetime
            || (ending && state.next_shutdown_epoch == lifetime + 1))
    }

    fn try_takeover_cancelled_locked(
        self: &Arc<Self>,
        state: &mut ArbiterState,
        cancelled_epoch: u64,
    ) -> Option<ShutdownGuard> {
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

    pub(crate) fn request_shutdown(self: &Arc<Self>) -> ShutdownRequest {
        self.step_shutdown_locked(&mut lock(&self.state))
    }

    #[cfg(test)]
    pub(crate) async fn begin_shutdown(self: &Arc<Self>) -> Option<ShutdownGuard> {
        self.shutdown_of(self.request_shutdown()).await
    }

    #[cfg(test)]
    pub(crate) async fn wait_closed(&self) {
        self.wait_phase(
            |state| matches!(state.phase, Phase::Closed).then_some(()),
            None,
        )
        .await
    }

    /// The guard of the teardown `request` leads to, if it is this one's: an init's lifetime is
    /// ended once the init settles, unless it is over by then, so a request that waited out an
    /// init never ends the lifetime after it.
    pub(crate) async fn shutdown_of(
        self: &Arc<Self>,
        mut request: ShutdownRequest,
    ) -> Option<ShutdownGuard> {
        loop {
            match request {
                ShutdownRequest::Sealed(guard) => return Some(guard),
                ShutdownRequest::Closed => return None,
                ShutdownRequest::Joined { epoch, rx } => {
                    return self.join_shutdown(epoch, rx).await;
                }
                ShutdownRequest::AfterInit { lifetime } => {
                    let notified = self.phase_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    request = {
                        let mut state = lock(&self.state);
                        if Self::outlived_locked(&state, lifetime) {
                            return None;
                        }
                        self.step_shutdown_locked(&mut state)
                    };
                    if matches!(request, ShutdownRequest::AfterInit { .. }) {
                        notified.await;
                    }
                }
            }
        }
    }

    async fn join_shutdown(
        self: &Arc<Self>,
        epoch: u64,
        mut rx: watch::Receiver<ShutdownStatus>,
    ) -> Option<ShutdownGuard> {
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
        match status {
            Some(ShutdownStatus::Cancelled) => {
                self.try_takeover_cancelled_locked(&mut lock(&self.state), epoch)
            }
            Some(ShutdownStatus::Completed) | Some(ShutdownStatus::InProgress) | None => None,
        }
    }

    pub(super) fn end_shutdown(&self, epoch: u64, end: ShutdownEnd) {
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
}
