use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use tokio::sync::oneshot;

struct Waiter {
    id: u64,
    bytes: usize,
    total: usize,
    tx: oneshot::Sender<BodyPermit>,
}

struct State {
    used: usize,
    limit: usize,
    next_id: u64,
    waiters: VecDeque<Waiter>,
}

/// Cross-reload dynamic FIFO byte budget shared across all [`crate::engine::MitmEngine`]
/// generations.
pub(crate) struct BodyPool {
    state: Mutex<State>,
}

/// RAII byte permit against a [`BodyPool`]. Releases its bytes and wakes queued waiters on drop.
pub(crate) struct BodyPermit {
    pool: Arc<BodyPool>,
    bytes: usize,
}

impl BodyPermit {
    pub(crate) fn pool(&self) -> &Arc<BodyPool> {
        &self.pool
    }

    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    pub(crate) fn merge(&mut self, mut other: BodyPermit) {
        assert!(
            Arc::ptr_eq(&self.pool, &other.pool),
            "BodyPermit belongs to a different BodyPool"
        );
        self.bytes = self.bytes.saturating_add(std::mem::take(&mut other.bytes));
    }
}

impl Drop for BodyPermit {
    fn drop(&mut self) {
        let bytes = std::mem::take(&mut self.bytes);
        if bytes > 0 {
            let mut state = lock(&self.pool.state);
            state.used = state.used.saturating_sub(bytes);
            self.pool.grant_waiters_locked(&mut state);
        }
    }
}

struct CancelWaiter<'a>(&'a Arc<BodyPool>, u64);

impl Drop for CancelWaiter<'_> {
    fn drop(&mut self) {
        let mut state = lock(&self.0.state);
        state.waiters.retain(|w| w.id != self.1);
        self.0.grant_waiters_locked(&mut state);
    }
}

impl BodyPool {
    pub(crate) fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                used: 0,
                limit: limit.max(1),
                next_id: 0,
                waiters: VecDeque::new(),
            }),
        })
    }

    fn permit(self: &Arc<Self>, bytes: usize) -> BodyPermit {
        BodyPermit {
            pool: Arc::clone(self),
            bytes,
        }
    }

    /// Evicts closed front waiters and grants eligible front waiters FIFO in O(1) when the head is
    /// live and cannot yet fit. Oversized waiters (`total > limit`) are rejected on enqueue and
    /// evicted across the whole queue on `set_limit`.
    fn grant_waiters_locked(self: &Arc<Self>, state: &mut State) {
        while let Some(front) = state.waiters.front() {
            if front.tx.is_closed() {
                state.waiters.pop_front();
                continue;
            }
            if front.bytes > state.limit.saturating_sub(state.used) {
                break;
            }
            let waiter = state.waiters.pop_front().expect("checked front");
            state.used += waiter.bytes;
            if let Err(mut returned) = waiter.tx.send(self.permit(waiter.bytes)) {
                state.used = state
                    .used
                    .saturating_sub(std::mem::take(&mut returned.bytes));
            }
        }
    }

    fn try_take_locked(self: &Arc<Self>, state: &mut State, bytes: usize) -> Option<BodyPermit> {
        self.grant_waiters_locked(state);
        let fits = state.waiters.is_empty() && bytes <= state.limit.saturating_sub(state.used);
        (bytes == 0 || fits).then(|| {
            state.used += bytes;
            self.permit(bytes)
        })
    }

    pub(crate) fn set_limit(self: &Arc<Self>, limit: usize) {
        let mut state = lock(&self.state);
        let limit = limit.max(1);
        state.limit = limit;
        state
            .waiters
            .retain(|w| !w.tx.is_closed() && w.total <= limit);
        self.grant_waiters_locked(&mut state);
    }

    pub(crate) fn try_acquire(self: &Arc<Self>, bytes: usize) -> Option<BodyPermit> {
        self.try_take_locked(&mut lock(&self.state), bytes)
    }

    /// Acquires `target - held`, rejecting `target > limit` under lock on enqueue and `set_limit`.
    pub(crate) async fn acquire_up_to(
        self: &Arc<Self>,
        held: usize,
        target: usize,
    ) -> Option<BodyPermit> {
        let delta = target.saturating_sub(held);
        let (id, rx) = {
            let mut state = lock(&self.state);
            if delta == 0 {
                return Some(self.permit(0));
            }
            if target > state.limit {
                return None;
            }
            if let Some(permit) = self.try_take_locked(&mut state, delta) {
                return Some(permit);
            }
            let id = state.next_id;
            state.next_id = state.next_id.wrapping_add(1);
            let (tx, rx) = oneshot::channel();
            state.waiters.push_back(Waiter {
                id,
                bytes: delta,
                total: target,
                tx,
            });
            (id, rx)
        };
        let guard = CancelWaiter(self, id);
        let permit = rx.await.ok();
        std::mem::forget(guard);
        permit
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    use super::*;

    impl BodyPool {
        pub(crate) async fn acquire(self: &Arc<Self>, bytes: usize) -> Option<BodyPermit> {
            self.acquire_up_to(0, bytes).await
        }

        pub(crate) fn available_permits(&self) -> usize {
            let state = lock(&self.state);
            state.limit.saturating_sub(state.used)
        }

        pub(crate) fn used(&self) -> usize {
            lock(&self.state).used
        }

        pub(crate) fn limit(&self) -> usize {
            lock(&self.state).limit
        }
    }

    fn poll_once<F: Future>(fut: std::pin::Pin<&mut F>) -> Poll<F::Output> {
        let mut cx = Context::from_waker(Waker::noop());
        fut.poll(&mut cx)
    }

    #[tokio::test]
    async fn body_pool_enforces_fifo_queue_cancel_head_and_dynamic_limit() {
        let pool = BodyPool::new(100);
        let p1 = pool.try_acquire(60).unwrap();
        assert_eq!(pool.used(), 60);

        // 1. Queued large waiter blocks BOTH later try_acquire AND later smaller acquire (FIFO).
        let mut large = Box::pin(pool.acquire(80));
        assert!(poll_once(large.as_mut()).is_pending());
        assert!(
            pool.try_acquire(10).is_none(),
            "try_acquire must not cut ahead of a queued waiter"
        );
        let mut small = Box::pin(pool.acquire(20));
        assert!(
            poll_once(small.as_mut()).is_pending(),
            "smaller waiter behind a queued head must wait in FIFO order"
        );

        // 2. Cancelling the queued head immediately wakes eligible waiters behind it.
        drop(large);
        let small_permit = match poll_once(small.as_mut()) {
            Poll::Ready(Some(permit)) => permit,
            _ => panic!("cancelling head waiter must wake queued smaller waiter"),
        };
        assert_eq!(small_permit.bytes(), 20);
        assert_eq!(pool.used(), 80);
        drop(small_permit);
        assert_eq!(pool.used(), 60);

        // 3. Releasing bytes wakes queued waiters in strict FIFO order.
        let mut large2 = Box::pin(pool.acquire(80));
        assert!(poll_once(large2.as_mut()).is_pending());
        let mut small2 = Box::pin(pool.acquire(20));
        assert!(poll_once(small2.as_mut()).is_pending());
        drop(p1);
        let p80 = match poll_once(large2.as_mut()) {
            Poll::Ready(Some(permit)) => permit,
            _ => panic!("head waiter must wake once full bytes free"),
        };
        let p20 = match poll_once(small2.as_mut()) {
            Poll::Ready(Some(permit)) => permit,
            _ => panic!("second waiter must wake once remaining bytes fit"),
        };
        assert_eq!(pool.used(), 100);
        drop(p20);
        assert_eq!(pool.used(), 80);

        // 4. Tightening limit holds queued waiters until used drops below new limit, then wakes
        //    in FIFO order; raising limit wakes queued waiters immediately.
        let mut w50 = Box::pin(pool.acquire(50));
        assert!(poll_once(w50.as_mut()).is_pending());
        let mut w10 = Box::pin(pool.acquire(10));
        assert!(poll_once(w10.as_mut()).is_pending());
        pool.set_limit(60);
        assert!(poll_once(w50.as_mut()).is_pending());
        assert!(poll_once(w10.as_mut()).is_pending());
        drop(p80);
        let g50 = match poll_once(w50.as_mut()) {
            Poll::Ready(Some(permit)) => permit,
            _ => panic!("w50 must wake after p80 drops under limit 60"),
        };
        let g10 = match poll_once(w10.as_mut()) {
            Poll::Ready(Some(permit)) => permit,
            _ => panic!("w10 must wake with remaining 10 under limit 60"),
        };
        assert_eq!(pool.used(), 60);
        drop(g10);

        let mut w40 = Box::pin(pool.acquire(40));
        assert!(poll_once(w40.as_mut()).is_pending());
        pool.set_limit(100);
        let g40 = match poll_once(w40.as_mut()) {
            Poll::Ready(Some(permit)) => permit,
            _ => panic!("raising limit must wake queued waiter immediately"),
        };
        assert_eq!(pool.used(), 90);
        drop((g50, g40));
        assert_eq!(pool.used(), 0);
    }

    async fn wait_for_waiters(pool: &Arc<BodyPool>, expected: usize) {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while lock(&pool.state).waiters.len() < expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("waiter did not enqueue within 2s");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_head_purged_by_other_thread_still_wakes_successor_with_barrier() {
        let pool = BodyPool::new(100);
        let p1 = pool.try_acquire(60).unwrap();

        // Reproduce head waiter A paused at `rx_a.await` with outer `guard_a` still armed.
        let (tx_a, rx_a) = oneshot::channel();
        let id_a = {
            let mut state = lock(&pool.state);
            let id = state.next_id;
            state.next_id = state.next_id.wrapping_add(1);
            state.waiters.push_back(Waiter {
                id,
                bytes: 80,
                total: 80,
                tx: tx_a,
            });
            id
        };
        let guard_a = CancelWaiter(&pool, id_a);

        // Spawn real task B behind A on the multi-thread runtime (real task waker, not noop).
        let task_b = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move { pool.acquire(20).await }
        });
        wait_for_waiters(&pool, 2).await;

        // Force A's receiver to close while `guard_a` is still live, then have a second OS thread
        // call `try_acquire(30)` between two barriers so it purges closed head A before `guard_a`
        // ever drops.
        let b1 = Arc::new(std::sync::Barrier::new(2));
        let b2 = Arc::new(std::sync::Barrier::new(2));
        let thr = std::thread::spawn({
            let pool = Arc::clone(&pool);
            let b1 = Arc::clone(&b1);
            let b2 = Arc::clone(&b2);
            move || {
                b1.wait();
                let denied = pool.try_acquire(30).is_none();
                b2.wait();
                denied
            }
        });

        drop(rx_a);
        b1.wait();
        b2.wait();

        // With `guard_a` still alive and `p1` still held (zero subsequent releases), B must wake.
        let permit_b = tokio::time::timeout(std::time::Duration::from_secs(2), task_b)
            .await
            .expect("purging closed head waiter must immediately wake eligible successor B")
            .unwrap()
            .expect("successor B must receive its 20 B permit");
        assert_eq!(permit_b.bytes(), 20);
        assert_eq!(pool.used(), 80);

        drop(guard_a);
        assert!(
            thr.join().unwrap(),
            "remaining 20 B after granting B must not satisfy 30 B"
        );
        drop((permit_b, p1));
        assert_eq!(pool.used(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oversized_acquire_returns_none_on_enqueue_and_on_limit_shrink() {
        let pool = BodyPool::new(100);
        let p1 = pool.try_acquire(60).unwrap();

        // 1. Oversized request (> limit) returns None immediately and does not queue ahead.
        let oversized =
            tokio::time::timeout(std::time::Duration::from_millis(500), pool.acquire(120))
                .await
                .expect("oversized acquire must return None immediately instead of queuing");
        assert!(oversized.is_none());
        let probe = pool
            .try_acquire(10)
            .expect("oversized acquire must not leave a waiter blocking try_acquire");
        drop(probe);

        // 2. Non-head oversized waiter behind a LIVE satisfiable head must be evicted immediately
        //    on `set_limit` without releasing or cancelling the head.
        let live_head = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move { pool.acquire(50).await }
        });
        wait_for_waiters(&pool, 1).await;
        let non_head = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move { pool.acquire(80).await }
        });
        wait_for_waiters(&pool, 2).await;

        pool.set_limit(75);
        let non_head_res = tokio::time::timeout(std::time::Duration::from_secs(2), non_head)
            .await
            .expect("non-head oversized waiter behind live head must wake immediately on shrink")
            .unwrap();
        assert!(non_head_res.is_none());
        assert_eq!(
            lock(&pool.state).waiters.len(),
            1,
            "satisfiable live head must remain queued while non-head oversized waiter was evicted"
        );
        drop(p1);
        let head_permit = tokio::time::timeout(std::time::Duration::from_secs(2), live_head)
            .await
            .expect("live head must wake once p1 releases")
            .unwrap()
            .expect("live head must receive 50 B");
        assert_eq!(head_permit.bytes(), 50);
        drop(head_permit);
        assert_eq!(pool.used(), 0);

        // 3. Top-up (`acquire_up_to`) judges total = held + delta against `limit` on both enqueue
        //    and `set_limit` shrink, and succeeds immediately when `held >= target`.
        pool.set_limit(96);
        let held = pool.try_acquire(64).unwrap();
        let noop = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            pool.acquire_up_to(64, 48),
        )
        .await
        .expect("held >= target must not wait")
        .expect("held >= target returns 0-byte permit");
        assert_eq!(noop.bytes(), 0);
        let impossible = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            pool.acquire_up_to(64, 128),
        )
        .await
        .expect("target 128 > limit 96 must fail immediately even though delta 64 <= 96");
        assert!(impossible.is_none());

        pool.set_limit(128);
        let other = pool.try_acquire(40).unwrap();
        let queued_topup = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move { pool.acquire_up_to(64, 128).await }
        });
        wait_for_waiters(&pool, 1).await;
        pool.set_limit(96);
        let evicted = tokio::time::timeout(std::time::Duration::from_secs(2), queued_topup)
            .await
            .expect("queued top-up whose total exceeds shrunk limit must wake immediately")
            .unwrap();
        assert!(evicted.is_none());
        drop((other, held));
        assert_eq!(pool.used(), 0);
    }
}
