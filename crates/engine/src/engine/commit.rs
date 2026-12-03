use std::future::Future;

use tokio::sync::OwnedMutexGuard;

use super::{Applied, Engine};
use crate::error::Failure;
use crate::oom::LifeTicket;

impl Engine {
    /// Runs `work`, which owns the config guard and everything it commits, on a task the
    /// caller going away does not stop; the caller only waits for the outcome.
    pub(super) async fn hand_over<T, F>(&self, work: F) -> Result<T, Failure>
    where
        F: Future<Output = Result<T, Failure>> + Send + 'static,
        T: Send + 'static,
    {
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let started = self.own.spawn_to_end(async move {
            let _ = done_tx.send(work.await);
        });
        if !started {
            return Err(Failure::core("engine is shutting down"));
        }
        done_rx
            .await
            .map_err(|_| Failure::core("config apply commit task aborted"))?
    }
}

impl Engine {
    /// Taken where a request first reaches the engine, before it waits for a lock or reads a
    /// file, and passed down with the work it began.
    pub fn life_ticket(&self) -> Result<LifeTicket, Failure> {
        self.pressure.life_ticket()
    }

    /// The config guard, once `ticket`'s lifetime admits the work: work from a lifetime that
    /// has ended changes nothing.
    pub(super) async fn admitted(
        &self,
        ticket: LifeTicket,
    ) -> Result<OwnedMutexGuard<Option<Applied>>, Failure> {
        let state = self.state.clone().lock_owned().await;
        self.pressure.still(ticket)?;
        if !self.is_initialized() {
            return Err(Failure::core(super::NOT_INITIALIZED));
        }
        Ok(state)
    }
}
