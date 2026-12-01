use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use concord_common::Tasks;
use tokio::task::JoinHandle;

use super::session::Session;
use crate::session_slot::{Resets, Ticket};
use crate::util::lock;

/// Idle sessions and every live one. Sessions report back here when they end
/// or when a stream they carried finishes.
pub(super) struct Pool {
    all: Mutex<Live>,
    disable_reuse: bool,
    min_idle: usize,
    cleaner: Mutex<Option<JoinHandle<()>>>,
    pub(super) tasks: Tasks,
    #[cfg(test)]
    pub(super) pause_open_send: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
}

#[derive(Default)]
struct Live {
    resets: Resets,
    idle: Vec<Arc<Session>>,
    sessions: HashMap<u64, Arc<Session>>,
}

impl Drop for Pool {
    fn drop(&mut self) {
        if let Some(task) = lock(&self.cleaner).take() {
            task.abort();
        }
        self.close_all();
    }
}

impl Pool {
    pub(super) fn new(disable_reuse: bool, min_idle: usize, tasks: Tasks) -> Arc<Pool> {
        Arc::new(Pool {
            all: Mutex::new(Live::default()),
            disable_reuse,
            min_idle,
            cleaner: Mutex::new(None),
            tasks,
            #[cfg(test)]
            pause_open_send: Mutex::new(None),
        })
    }

    pub(super) fn disable_reuse(&self) -> bool {
        self.disable_reuse
    }

    #[cfg(test)]
    pub(super) fn session_count(&self) -> usize {
        lock(&self.all).sessions.len()
    }

    #[cfg(test)]
    pub(super) fn idle_count(&self) -> usize {
        lock(&self.all).idle.len()
    }

    #[cfg(test)]
    pub(super) fn single_session(&self) -> Option<Arc<Session>> {
        let all = lock(&self.all);
        if all.sessions.len() == 1 {
            all.sessions.values().next().cloned()
        } else {
            None
        }
    }

    /// The newest idle session.
    pub(super) fn take_idle(&self) -> Option<Arc<Session>> {
        let mut all = lock(&self.all);
        let newest = all
            .idle
            .iter()
            .enumerate()
            .max_by_key(|(_, session)| session.seq)
            .map(|(index, _)| index)?;
        Some(all.idle.swap_remove(newest))
    }

    pub(super) fn ticket(&self) -> Ticket {
        lock(&self.all).resets.ticket()
    }

    /// Takes in a session dialled under `ticket`. On false a reset ran since or the session is
    /// already closed, and the caller closes the session.
    pub(super) fn register(&self, session: Arc<Session>, ticket: Ticket) -> bool {
        let mut all = lock(&self.all);
        if !all.resets.none_since(ticket) || session.is_closed() {
            return false;
        }
        all.sessions.insert(session.seq, session);
        true
    }

    pub(super) fn release(&self, session: &Arc<Session>) {
        if self.disable_reuse {
            session.close();
            return;
        }
        *lock(&session.idle_since) = Instant::now();
        let mut all = lock(&self.all);
        if all.sessions.contains_key(&session.seq) && !session.is_closed() {
            all.idle.push(session.clone());
        }
    }

    pub(super) fn gone(&self, seq: u64) {
        let mut all = lock(&self.all);
        all.idle.retain(|session| session.seq != seq);
        all.sessions.remove(&seq);
    }

    pub(super) fn close_all(&self) {
        let sessions: Vec<_> = {
            let mut all = lock(&self.all);
            all.resets.bump();
            all.idle.clear();
            all.sessions.drain().map(|(_, session)| session).collect()
        };
        for session in sessions {
            session.close();
        }
    }

    pub(super) fn start_cleaner(self: &Arc<Self>, interval: Duration, timeout: Duration) {
        if self.disable_reuse {
            return;
        }
        let mut cleaner = lock(&self.cleaner);
        if cleaner.is_some() {
            return;
        }
        let pool = Arc::downgrade(self);
        *cleaner = Some(self.tasks.spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                let Some(pool) = pool.upgrade() else {
                    return;
                };
                pool.clean(timeout);
            }
        }));
    }

    fn clean(&self, timeout: Duration) {
        let now = Instant::now();
        let mut expired = Vec::new();
        {
            let mut all = lock(&self.all);
            all.idle
                .sort_by_key(|session| std::cmp::Reverse(session.seq));
            let mut active = 0;
            all.idle.retain(|session| {
                let mut since = lock(&session.idle_since);
                if now.duration_since(*since) <= timeout {
                    active += 1;
                    return true;
                }
                if active < self.min_idle {
                    *since = now;
                    active += 1;
                    return true;
                }
                expired.push(session.clone());
                false
            });
        }
        for session in expired {
            session.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use arc_swap::ArcSwap;
    use concord_common::Tasks;

    use super::*;
    use crate::anytls::padding::Padding;

    #[tokio::test]
    async fn reset_clears_idle_and_stale_release_never_reinserts() {
        let pool = Pool::new(false, 0, Tasks::default());
        let (near, _far) = tokio::io::duplex(4096);
        let padding = Arc::new(ArcSwap::from_pointee(Padding::default_scheme()));
        let ticket = pool.ticket();
        let session = Session::start(Box::new(near), 1, &pool, padding, "");
        assert!(pool.register(session.clone(), ticket));
        pool.release(&session);
        pool.close_all();
        assert!(pool.take_idle().is_none());
        pool.release(&session);
        assert!(pool.take_idle().is_none());
    }

    #[tokio::test]
    async fn register_rejects_session_closed_after_gone_ran() {
        let pool = Pool::new(false, 0, Tasks::default());
        let (near, _far) = tokio::io::duplex(4096);
        let padding = Arc::new(ArcSwap::from_pointee(Padding::default_scheme()));
        let ticket = pool.ticket();
        let session = Session::start(Box::new(near), 1, &pool, padding, "");
        // Close completes `pool.gone(1)` BEFORE `pool.register` runs.
        session.close();
        assert!(
            !pool.register(session.clone(), ticket),
            "register must reject a session whose close/gone already finished"
        );
        assert!(lock(&pool.all).sessions.is_empty());
        assert!(pool.take_idle().is_none());
    }
}
