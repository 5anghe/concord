use std::future::Future;
use std::mem::{self, ManuallyDrop};
use std::pin::pin;
use std::sync::Condvar;
use std::thread::{self, ThreadId};

use super::assoc::TunnelAssoc;
use super::*;
use crate::table::Owner;

struct HeldTickets {
    first: *const AssocGate,
    nested: ManuallyDrop<Vec<*const AssocGate>>,
}

thread_local! {
    // A host TLS destructor can still hold the last association handle.
    static HELD: RefCell<HeldTickets> = const {
        RefCell::new(HeldTickets {
            first: std::ptr::null(),
            nested: ManuallyDrop::new(Vec::new()),
        })
    };
}

/// `Revoked`: ordinary tickets are refused, though a session teardown claimed earlier still takes
/// one, and the close waits for a closer outside every ticket. `Draining`: that closer tears the
/// I/O down. `Stopped`: no I/O is left.
#[derive(Default)]
pub(super) enum CloseStage {
    #[default]
    Open,
    Revoked(Arc<TunnelAssoc>),
    Draining(ThreadId),
    Stopped,
}

#[derive(Default)]
pub(super) struct CloseControl {
    pub(super) stage: CloseStage,
    pub(super) closers: usize,
    /// Published sessions whose `Request` may not be committed yet.
    pub(super) announcing: Vec<Arc<Tracked>>,
    /// The last note the association queued before its close finished, all a later close waits
    /// for; 0 when it queued none.
    pub(super) owed: u64,
}

const REVOKED: usize = 1;
const ONE: usize = 2;
const LAST: usize = REVOKED | ONE;

fn open(state: usize) -> bool {
    state & REVOKED == 0
}

/// Single lifecycle, hot-path admission, and close-coordination owner for one [`TunnelAssoc`].
pub(super) struct AssocGate {
    pub(super) cancel: CancellationToken,
    /// [`REVOKED`] plus [`ONE`] per ticket held.
    pub(super) state: AtomicUsize,
    pub(super) close: (Mutex<CloseControl>, Condvar),
    pub(super) last_queued: AtomicU64,
}

impl Owner for AssocGate {
    fn revoked(&self) -> bool {
        !self.is_open()
    }
    fn queued(&self, seq: u64) {
        self.last_queued.fetch_max(seq, Ordering::AcqRel);
    }
}

pub(super) struct GateAdmit<'a>(&'a AssocGate, PhantomData<*const ()>);

impl<'a> GateAdmit<'a> {
    pub(super) fn allows_next(&self) -> bool {
        self.0.is_open()
    }

    fn held(gate: &'a AssocGate) -> Self {
        HELD.with_borrow_mut(|held| {
            let gate = std::ptr::from_ref(gate);
            if held.first.is_null() {
                held.first = gate;
            } else {
                held.nested.push(gate);
            }
        });
        Self(gate, PhantomData)
    }
}

impl Drop for GateAdmit<'_> {
    fn drop(&mut self) {
        HELD.with_borrow_mut(|held| {
            let gate = std::ptr::from_ref(self.0);
            if held.first == gate {
                held.first = std::ptr::null();
            } else {
                let index = held
                    .nested
                    .iter()
                    .rposition(|&entry| entry == gate)
                    .unwrap();
                held.nested.swap_remove(index);
                if held.nested.is_empty() {
                    *held.nested = Vec::new();
                }
            }
        });
        if self.0.state.fetch_sub(ONE, Ordering::AcqRel) == LAST {
            self.0.last_out();
        }
    }
}

impl AssocGate {
    pub(super) fn held_here(&self) -> bool {
        let gate = std::ptr::from_ref(self);
        HELD.with_borrow(|held| held.first == gate || held.nested.contains(&gate))
    }

    pub(super) fn is_open(&self) -> bool {
        open(self.state.load(Ordering::Acquire))
    }

    /// Under the close lock: refuses ordinary tickets from now on.
    pub(super) fn revoke(&self, ctrl: &mut CloseControl, assoc: &Arc<TunnelAssoc>) {
        if matches!(ctrl.stage, CloseStage::Open) {
            self.state.fetch_or(REVOKED, Ordering::AcqRel);
            ctrl.stage = CloseStage::Revoked(assoc.clone());
        }
    }

    pub(super) fn admits(&self) -> usize {
        self.state.load(Ordering::Acquire) / ONE
    }

    pub(super) fn try_admit(&self) -> Option<GateAdmit<'_>> {
        self.state
            .try_update(Ordering::AcqRel, Ordering::Acquire, |s| {
                open(s).then_some(s)?.checked_add(ONE)
            })
            .ok()?;
        Some(GateAdmit::held(self))
    }

    /// For a session whose end this thread just claimed: the close waits for its teardown.
    pub(super) fn force_admit(&self) -> GateAdmit<'_> {
        self.state.fetch_add(ONE, Ordering::AcqRel);
        GateAdmit::held(self)
    }

    /// Under the close lock: the one move to `Draining`, taken once no ticket is left.
    pub(super) fn claim_drain(&self, ctrl: &mut CloseControl) -> Option<Arc<TunnelAssoc>> {
        if self.admits() != 0 {
            return None;
        }
        match mem::replace(
            &mut ctrl.stage,
            CloseStage::Draining(thread::current().id()),
        ) {
            CloseStage::Revoked(assoc) => Some(assoc),
            current => {
                ctrl.stage = current;
                None
            }
        }
    }

    /// The last ticket out after a revoke wakes the closers, or finishes the close itself
    /// when it was asked for only from inside a ticket.
    fn last_out(&self) {
        let mut ctrl = lock(&self.close.0);
        self.close.1.notify_all();
        if ctrl.closers == 0
            && let Some(assoc) = self.claim_drain(&mut ctrl)
        {
            assoc.finish_close(ctrl);
        }
    }

    /// Holds a ticket for each poll of `fut`, so a close waits out a poll already running and
    /// the next one never starts.
    pub(super) async fn admitted<F: Future>(&self, fut: F) -> Option<F::Output> {
        let mut fut = pin!(fut);
        poll_fn(|cx| {
            let Some(_admit) = self.try_admit() else {
                return Poll::Ready(None);
            };
            fut.as_mut().poll(cx).map(Some)
        })
        .await
    }

    pub(super) async fn send_packet(
        self: &Arc<Self>,
        session: &dyn PacketSession,
        packet: &mut PacketBuf,
        target: &Address,
    ) -> Option<io::Result<()>> {
        let send = self.admitted(poll_fn(|cx| session.poll_send(cx, packet, target)));
        until_cancelled(&self.cancel, send).await.flatten()
    }
}
