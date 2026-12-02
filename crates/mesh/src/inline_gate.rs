use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use concord_proxy::stack::{Stack, StackDriver};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

/// Bit-packed borrow counter: bit 0 marks `Detaching`, bits `1..` hold active borrow count.
struct BorrowCount(AtomicUsize);

impl BorrowCount {
    fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    fn acquire(&self) {
        let _prev = self.0.fetch_add(2, Ordering::AcqRel);
        debug_assert_eq!(_prev & 1, 0);
    }

    /// Returns `true` iff this was the last active borrow while detaching (`3 -> 1`).
    fn release(&self) -> bool {
        self.0.fetch_sub(2, Ordering::AcqRel) == 3
    }

    /// Sets the detaching bit; returns `true` if no borrows were active (and resets to 0).
    fn begin_detach(&self) -> bool {
        if self.0.fetch_or(1, Ordering::AcqRel) == 0 {
            self.reset();
            true
        } else {
            false
        }
    }

    fn is_drained(&self) -> bool {
        self.0.load(Ordering::Acquire) == 1
    }

    fn reset(&self) {
        self.0.store(0, Ordering::Release);
    }
}

/// Sole consumable stop authority for one `Tunnel` (`send_stop` + `driver`), taken at most once.
pub(super) struct StopHandle {
    send_stop: CancellationToken,
    driver: StackDriver,
}

impl StopHandle {
    pub(super) fn new(send_stop: CancellationToken, driver: StackDriver) -> Self {
        Self { send_stop, driver }
    }

    pub(super) fn fire(self) {
        self.send_stop.cancel();
        self.driver.stop();
    }
}

pub(super) enum GateState {
    Idle,
    Attached { stack: Arc<Stack> },
    Detaching { stack: Arc<Stack> },
    Closed,
}

#[derive(Clone, Copy)]
pub(super) enum DetachFinal {
    Idle,
    Closed,
}

impl DetachFinal {
    fn into_gate_state(self) -> GateState {
        match self {
            Self::Idle => GateState::Idle,
            Self::Closed => GateState::Closed,
        }
    }
}

pub(super) enum DetachStart {
    Detached,
    Draining,
}

pub(super) enum NonBlockingDetach {
    /// No active borrows remain; caller must fire `stop` off-lock.
    ReadyToStop(StopHandle),
    /// Active borrows remain in `Detaching`; caller must spawn a cold finisher task to await
    /// `wait_drained()`, call `finish_detach(final_state)`, and fire `stop`.
    SpawnFinisher(StopHandle),
}

struct BorrowRelease<'a>(&'a InlineGate);

impl Drop for BorrowRelease<'_> {
    fn drop(&mut self) {
        // Never lock `state` on any callback exit path — only decrement `in_flight` and notify.
        if self.0.in_flight.release() {
            self.0.drained.notify_one();
        }
    }
}

pub(super) struct InlineBorrowGuard<'a> {
    // Field drop order is load-bearing: `stack` drops before `_release` decrements `in_flight`,
    // so `GateState` still holds a ref and `Stack::drop` never runs on the callback thread.
    stack: Arc<Stack>,
    _release: BorrowRelease<'a>,
}

impl InlineBorrowGuard<'_> {
    pub(super) fn stack(&self) -> &Stack {
        &self.stack
    }
}

/// Strict leaf-lock gate for `Bridge` inline RX: `try_borrow()` releases `state` before
/// `Stack::try_inline_rx()`; borrow exit never locks `state` (only decrements `in_flight` and
/// notifies the cold-side owner when the last borrow drains).
pub(super) struct InlineGate {
    state: Mutex<GateState>,
    in_flight: BorrowCount,
    drained: Notify,
    #[cfg(test)]
    on_detach_contended: std::sync::OnceLock<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    on_idle_read: std::sync::OnceLock<Arc<dyn Fn() + Send + Sync>>,
}

impl InlineGate {
    pub(super) fn new() -> Self {
        let state = Mutex::new(GateState::Idle);
        // Pre-warm std::sync::Mutex so first foreign-thread try_lock allocates 0 bytes on macOS.
        drop(lock(&state));
        Self {
            state,
            in_flight: BorrowCount::new(),
            drained: Notify::new(),
            #[cfg(test)]
            on_detach_contended: std::sync::OnceLock::new(),
            #[cfg(test)]
            on_idle_read: std::sync::OnceLock::new(),
        }
    }

    pub(super) fn attach(&self, stack: Arc<Stack>) -> bool {
        let mut state = lock(&self.state);
        if matches!(*state, GateState::Idle) {
            debug_assert_eq!(self.in_flight.0.load(Ordering::Acquire), 0);
            *state = GateState::Attached { stack };
            return true;
        }
        drop(state);
        drop(stack);
        false
    }

    pub(super) fn try_borrow(&self) -> Option<InlineBorrowGuard<'_>> {
        let guard = self.state.try_lock().ok()?;
        let GateState::Attached { stack } = &*guard else {
            drop(guard);
            #[cfg(test)]
            if let Some(hook) = self.on_idle_read.get() {
                hook();
            }
            return None;
        };
        self.in_flight.acquire();
        let stack = Arc::clone(stack);
        drop(guard);
        Some(InlineBorrowGuard {
            stack,
            _release: BorrowRelease(self),
        })
    }

    pub(super) async fn wait_drained(&self) {
        loop {
            let notified = self.drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.in_flight.is_drained() {
                return;
            }
            notified.await;
        }
    }

    fn complete_drained_locked(
        &self,
        state: &mut GateState,
        stack: Arc<Stack>,
        final_state: DetachFinal,
    ) -> Arc<Stack> {
        assert!(
            self.in_flight.is_drained(),
            "InlineGate::finish_detach called before borrows drained"
        );
        *state = final_state.into_gate_state();
        self.in_flight.reset();
        stack
    }

    /// Completes a `Detaching` cycle after `in_flight` has drained (`3 -> 1`), dropping the
    /// gate's `Arc<Stack>` off-lock. Caller must be the sole cold-side owner after `wait_drained`.
    pub(super) fn finish_detach(&self, final_state: DetachFinal) {
        let stack = {
            let mut state = lock(&self.state);
            let GateState::Detaching { stack } = std::mem::replace(&mut *state, GateState::Idle)
            else {
                panic!("InlineGate::finish_detach called outside Detaching");
            };
            self.complete_drained_locked(&mut state, stack, final_state)
        };
        drop(stack);
    }

    fn detach_attached_locked(
        &self,
        state: &mut GateState,
        stack: Arc<Stack>,
        next_idle: GateState,
    ) -> Option<Arc<Stack>> {
        if self.in_flight.begin_detach() {
            *state = next_idle;
            Some(stack)
        } else {
            *state = GateState::Detaching { stack };
            None
        }
    }

    pub(super) fn begin_detach(&self, target: &Arc<Stack>) -> DetachStart {
        let (start, removed) = {
            let mut state = lock(&self.state);
            match std::mem::replace(&mut *state, GateState::Idle) {
                GateState::Attached { stack } if Arc::ptr_eq(&stack, target) => {
                    match self.detach_attached_locked(&mut state, stack, GateState::Idle) {
                        Some(stack) => (DetachStart::Detached, Some(stack)),
                        None => (DetachStart::Draining, None),
                    }
                }
                other => {
                    *state = other;
                    (DetachStart::Detached, None)
                }
            }
        };
        drop(removed);
        #[cfg(test)]
        if matches!(start, DetachStart::Draining)
            && let Some(hook) = self.on_detach_contended.get()
        {
            hook();
        }
        start
    }

    /// Non-blocking stop/timeout handover: finishes immediately if already detached or drained
    /// (dropping `stack` off-lock and returning `ReadyToStop`), or leaves the gate `Detaching`
    /// and returns `SpawnFinisher(stop)` for the caller's cold-side finisher task.
    ///
    /// Tradeoff (Option A, `DetachFinal::Closed`): a never-exiting borrowed callback keeps the
    /// gate `Detaching` and the finisher task alive (retaining stack, C ring ref, `StackRecv`,
    /// tasks, and tracker tokens), blocks same-dir re-admission (`StopTimedOut`), and warns on
    /// engine drain.
    pub(super) fn take_nonblocking_detach(
        &self,
        target: &Arc<Stack>,
        stop: StopHandle,
        final_state: DetachFinal,
    ) -> NonBlockingDetach {
        let (step, removed) = {
            let mut state = lock(&self.state);
            match std::mem::replace(&mut *state, final_state.into_gate_state()) {
                GateState::Attached { stack } if Arc::ptr_eq(&stack, target) => {
                    match self.detach_attached_locked(
                        &mut state,
                        stack,
                        final_state.into_gate_state(),
                    ) {
                        Some(stack) => (NonBlockingDetach::ReadyToStop(stop), Some(stack)),
                        None => (NonBlockingDetach::SpawnFinisher(stop), None),
                    }
                }
                GateState::Detaching { stack } if Arc::ptr_eq(&stack, target) => {
                    if self.in_flight.is_drained() {
                        let stack = self.complete_drained_locked(&mut state, stack, final_state);
                        (NonBlockingDetach::ReadyToStop(stop), Some(stack))
                    } else {
                        *state = GateState::Detaching { stack };
                        (NonBlockingDetach::SpawnFinisher(stop), None)
                    }
                }
                other => {
                    *state = other;
                    (NonBlockingDetach::ReadyToStop(stop), None)
                }
            }
        };
        drop(removed);
        step
    }

    #[cfg(test)]
    pub(super) fn set_on_detach_contended(&self, hook: impl Fn() + Send + Sync + 'static) {
        let _ = self.on_detach_contended.set(Arc::new(hook));
    }

    #[cfg(test)]
    pub(super) fn set_on_idle_read(&self, hook: impl Fn() + Send + Sync + 'static) {
        let _ = self.on_idle_read.set(Arc::new(hook));
    }

    #[cfg(test)]
    pub(super) fn in_flight(&self) -> usize {
        self.in_flight.0.load(Ordering::Acquire) >> 1
    }

    #[cfg(test)]
    pub(super) fn is_drained(&self) -> bool {
        self.in_flight.is_drained()
    }

    #[cfg(test)]
    pub(super) fn is_lock_free(&self) -> bool {
        self.state.try_lock().is_ok()
    }

    #[cfg(test)]
    pub(super) fn lock_state_for_test(&self) -> std::sync::MutexGuard<'_, GateState> {
        lock(&self.state)
    }

    #[cfg(test)]
    pub(super) fn is_idle(&self) -> bool {
        matches!(*lock(&self.state), GateState::Idle)
    }

    #[cfg(test)]
    pub(super) fn is_closed(&self) -> bool {
        matches!(*lock(&self.state), GateState::Closed)
    }
}
