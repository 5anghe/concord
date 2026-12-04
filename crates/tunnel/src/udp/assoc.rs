use std::collections::hash_map::{Entry, VacantEntry};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::pin;
use std::sync::MutexGuard;

use concord_common::{UdpAssoc, UdpFlow, UdpPayload, UdpReply};

use super::gate::{AssocGate, CloseControl, CloseStage, GateAdmit};
use super::nat::{
    FlowInit, FlowTarget, Recent, build_flow, pop_eviction_victim, prepare_flow_state,
    spawn_established,
};
use super::recv::{ReplyGate, start_receiving};
use super::session::{
    AssociateError, Keyed, PendingWire, SessionSpec, aborted, associate, create_deferred,
    queue_dial_failed, send_assoc,
};
use super::sweep::finish_expired;
use super::*;
use crate::table::{Owner, Revoking};

#[cfg(test)]
pub(super) type Hook = Arc<dyn Fn() + Send + Sync>;

#[cfg(test)]
#[derive(Default)]
pub(super) struct AssocHooks {
    pub(super) before_publish: Option<Hook>,
    pub(super) before_announce: Option<Hook>,
}

#[cfg(test)]
fn run_hook(hooks: &Mutex<AssocHooks>, get: impl FnOnce(&mut AssocHooks) -> Option<Hook>) {
    let hook = get(&mut lock(hooks));
    if let Some(hook) = hook {
        hook();
    }
}

#[derive(Clone)]
pub(super) struct AssocFlow(Arc<TunnelAssoc>, Arc<Flow>);

impl AssocFlow {
    pub(super) fn flow_ref(&self) -> &Arc<Flow> {
        &self.1
    }
    pub(super) fn cancel(&self) -> &CancellationToken {
        &self.0.gate.cancel
    }
    pub(super) fn retire(&self, id: &FlowId) {
        self.0.retire_flow_instance(id, &self.1);
    }

    pub(super) fn admit(&self) -> Option<AssocAdmit<'_>> {
        self.0.admit()
    }

    pub(super) fn deliver(&self, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        let Some(admit) = self.0.admit() else { return };
        let now = self.0.inner.nat.now();
        if let Some((session, target)) = self.1.ready_or_queue(now, payload.as_slice()) {
            session.update_reply(reply);
            send_assoc(&session, payload, target, admit);
        }
    }

    pub(super) async fn send_packet(
        &self,
        session: &dyn PacketSession,
        packet: &mut PacketBuf,
        target: &Address,
    ) -> Option<io::Result<()>> {
        self.0.gate.send_packet(session, packet, target).await
    }

    pub(super) async fn connect(
        &self,
        runtime: &Arc<Runtime>,
        spec: &SessionSpec<'_>,
    ) -> io::Result<Arc<Session>> {
        let inner = &self.0.inner;
        let dial = || associate(inner, runtime, spec);
        match self.0.session_for_with(spec, dial).await {
            Ok(session) => Ok(session),
            Err(AssociateError::Dial(err)) => {
                if let Some(admit) = self.0.admit() {
                    let owner = Some(self.0.gate.clone() as Arc<dyn Owner>);
                    let seq = queue_dial_failed(inner, runtime, spec, &err, owner);
                    drop(admit);
                    inner.table.flush_to(seq);
                }
                Err(err)
            }
            Err(AssociateError::PreDial(err)) => Err(err),
        }
    }
}

pub(super) enum AssocFlowSlot {
    Existing(AssocFlow),
    Created(AssocFlow, Option<(Arc<Flow>, Option<FlowBinding>)>),
}

#[derive(Default)]
struct OpenAssoc {
    flows: HashMap<FlowId, Arc<Flow>>,
    recency: VecDeque<Recent>,
    slots: HashMap<SessionKey, SessionSlot>,
}

impl OpenAssoc {
    fn insert_connecting(
        slot: VacantEntry<'_, SessionKey, SessionSlot>,
        done: Arc<CancellationToken>,
        nat: &UdpNat,
    ) {
        slot.insert(SessionSlot::Connecting(done));
        nat.assoc_slots.fetch_add(1, Ordering::AcqRel);
    }

    fn remove_slot(&mut self, key: &SessionKey, nat: &UdpNat) -> Option<SessionSlot> {
        let slot = self.slots.remove(key);
        if slot.is_some() {
            nat.assoc_slots.fetch_sub(1, Ordering::AcqRel);
        }
        slot
    }

    fn release(self, nat: &UdpNat) -> (Vec<Arc<Flow>>, Vec<SessionSlot>) {
        nat.assoc_flows
            .fetch_sub(self.flows.len(), Ordering::AcqRel);
        nat.assoc_slots
            .fetch_sub(self.slots.len(), Ordering::AcqRel);
        (
            self.flows.into_values().collect(),
            self.slots.into_values().collect(),
        )
    }
}

/// Holds the admission count for a step that began while this association was open.
pub(super) struct AssocAdmit<'a> {
    assoc: &'a Arc<TunnelAssoc>,
    _guard: GateAdmit<'a>,
}

impl<'a> AssocAdmit<'a> {
    fn while_open<T>(&self, step: impl FnOnce() -> T) -> Option<T> {
        self.gate().is_open().then(step)
    }

    pub(super) fn inner(&self) -> &'a Arc<Inner> {
        &self.assoc.inner
    }

    pub(super) fn gate(&self) -> &Arc<AssocGate> {
        &self.assoc.gate
    }

    pub(super) fn owns(&self, session: &Session) -> bool {
        matches!(
            &session.owner,
            SessionOwner::Assoc(weak) if std::ptr::eq(weak.as_ptr(), Arc::as_ptr(self.assoc))
        )
    }

    pub(super) fn get_or_create_flow(
        &self,
        id: &FlowId,
        make: impl FnOnce() -> Arc<Flow>,
    ) -> Option<AssocFlowSlot> {
        let Some(open) = &mut *lock(&self.assoc.tables) else {
            unreachable!("AssocAdmit guarantees open association tables");
        };
        if let Some(known) = open.flows.get(id) {
            return Some(AssocFlowSlot::Existing(AssocFlow(
                self.assoc.clone(),
                known.clone(),
            )));
        }
        let nat = &self.assoc.inner.nat;
        let reserved = nat
            .assoc_flows
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_FLOWS).then_some(n + 1)
            })
            .is_ok();
        let evicted = if reserved {
            None
        } else {
            Some(evict_oldest_in_open(open)?)
        };
        let flow = make();
        open.recency.push_back(Recent {
            id: id.clone(),
            flow: Arc::downgrade(&flow),
            seen: flow.last_active.load(Ordering::Relaxed),
        });
        open.flows.insert(id.clone(), flow.clone());
        Some(AssocFlowSlot::Created(
            AssocFlow(self.assoc.clone(), flow),
            evicted,
        ))
    }
}

struct FinishClose<'a> {
    assoc: &'a TunnelAssoc,
    // Hands over the `closed` notes after the close state is published and unlocked.
    closes: Revoking<'a>,
}

impl Drop for FinishClose<'_> {
    fn drop(&mut self) {
        let gate = &self.assoc.gate;
        gate.cancel.cancel();
        let (mu, cv) = &gate.close;
        let mut ctrl = lock(mu);
        while gate.admits() > 0 {
            ctrl = cv.wait(ctrl).unwrap_or_else(|e| e.into_inner());
        }
        ctrl.owed = self.closes.owed();
        ctrl.stage = CloseStage::Stopped;
        cv.notify_all();
    }
}

/// Per-inbound UDP association table whose flows and sessions are revoked together on close.
///
/// External callbacks follow the contract on [`UdpAssoc`].
pub(crate) struct TunnelAssoc {
    inner: Arc<Inner>,
    pub(super) gate: Arc<AssocGate>,
    tables: Mutex<Option<OpenAssoc>>,
    #[cfg(test)]
    pub(super) hooks: Mutex<AssocHooks>,
}

struct TunnelAssocHandle(Arc<TunnelAssoc>);

impl UdpAssoc for TunnelAssocHandle {
    fn handle(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        self.0.handle_packet(flow, payload, reply);
    }
    fn close(&self) {
        self.0.close();
    }
}

impl Drop for TunnelAssocHandle {
    fn drop(&mut self) {
        self.0.close();
    }
}

pub(crate) fn open_assoc(inner: &Arc<Inner>) -> Arc<dyn UdpAssoc> {
    Arc::new(TunnelAssocHandle(TunnelAssoc::new(inner.clone())))
}

struct ConnectingGuard(Option<(Arc<TunnelAssoc>, SessionKey, Arc<CancellationToken>)>);

impl ConnectingGuard {
    fn install(
        self,
        keyed: Keyed<'_>,
        wire: PendingWire,
        admit: &AssocAdmit<'_>,
    ) -> Option<Arc<Session>> {
        let assoc = admit.assoc;
        let inner = &assoc.inner;
        let owner = SessionOwner::Assoc(Arc::downgrade(assoc));
        let session = admit.while_open(|| create_deferred(inner, keyed, owner, wire))??;
        let mut unpublished = Unpublished(&inner.nat, Some(session));
        // Opening the reply may have re-entered close.
        admit.while_open(|| {
            start_receiving(
                inner,
                unpublished.1.as_ref().unwrap(),
                ReplyGate::Assoc(assoc.gate.clone()),
            )
        })?;
        #[cfg(test)]
        run_hook(&assoc.hooks, |h| h.before_publish.take());
        let (published, done) = self.publish_once(admit, &mut unpublished);
        if let Some(ref session) = published {
            let mut ctrl = lock(&assoc.gate.close.0);
            ctrl.announcing.retain(|t| !t.announcement_settled());
            ctrl.announcing.push(session.registration.tracked().clone());
        }
        done.cancel();
        published
    }

    fn publish_once(
        mut self,
        admit: &AssocAdmit<'_>,
        unpublished: &mut Unpublished<'_>,
    ) -> (Option<Arc<Session>>, Arc<CancellationToken>) {
        let (assoc, key, done) = self.0.take().expect("ConnectingGuard consumed once");
        let session = unpublished.1.as_ref().unwrap();
        debug_assert!(Arc::ptr_eq(&assoc, admit.assoc));
        debug_assert!(admit.owns(session));
        debug_assert_eq!(session.key, key);
        let Some(open) = &mut *lock(&assoc.tables) else {
            unreachable!("AssocAdmit guarantees open association tables");
        };
        let (prev, published) = if session.ended.load(Ordering::Acquire) {
            (open.remove_slot(&key, &assoc.inner.nat), None)
        } else {
            let session = unpublished.1.take().unwrap();
            (
                open.slots.insert(key, SessionSlot::Ready(session.clone())),
                Some(session),
            )
        };
        debug_assert!(matches!(prev, Some(SessionSlot::Connecting(c)) if Arc::ptr_eq(&c, &done)));
        (published, done)
    }
}

impl Drop for ConnectingGuard {
    fn drop(&mut self) {
        let Some((assoc, key, done)) = self.0.take() else {
            return;
        };
        let removed = lock(&assoc.tables)
            .as_mut()
            .filter(|open| matches!(open.slots.get(&key), Some(SessionSlot::Connecting(c)) if Arc::ptr_eq(c, &done)))
            .and_then(|open| open.remove_slot(&key, &assoc.inner.nat));
        if removed.is_some() {
            done.cancel();
        }
    }
}

struct Unpublished<'a>(&'a UdpNat, Option<Arc<Session>>);

impl Drop for Unpublished<'_> {
    fn drop(&mut self) {
        if let Some(session) = self.1.take() {
            session.close();
            self.0.end_session(&session);
        }
    }
}

impl TunnelAssoc {
    pub(super) fn new(inner: Arc<Inner>) -> Arc<Self> {
        let assoc = Arc::new(TunnelAssoc {
            inner: inner.clone(),
            gate: Arc::new(AssocGate {
                cancel: CancellationToken::new(),
                state: AtomicUsize::new(0),
                close: Default::default(),
                last_queued: AtomicU64::new(0),
            }),
            tables: Mutex::new(Some(OpenAssoc::default())),
            #[cfg(test)]
            hooks: Mutex::new(AssocHooks::default()),
        });
        lock(&inner.nat.assocs).push(Arc::downgrade(&assoc));
        assoc
    }

    pub(super) fn admit(self: &Arc<Self>) -> Option<AssocAdmit<'_>> {
        let _guard = self.gate.try_admit()?;
        Some(AssocAdmit {
            assoc: self,
            _guard,
        })
    }

    pub(super) fn handle_packet(
        self: &Arc<Self>,
        flow: UdpFlow<'_>,
        payload: UdpPayload<'_>,
        reply: &Arc<dyn UdpReply>,
    ) {
        if !self.inner.handles(flow.inbound.kind) {
            return;
        }
        let id = FlowId::of(&flow);
        let known = match &*lock(&self.tables) {
            Some(open) => open
                .flows
                .get(&id)
                .map(|f| AssocFlow(self.clone(), f.clone())),
            None => return,
        };
        if let Some(known) = known {
            return known.deliver(payload, reply);
        }
        let Some(runtime) = self.inner.runtime_for(flow.inbound.kind) else {
            return;
        };
        let Some((state, plan)) = prepare_flow_state(&self.inner, &runtime, flow.meta()) else {
            return;
        };
        let epoch = CloseEpoch::capture(&self.inner);
        let (existing, evicted) = {
            let Some(admit) = self.admit() else { return };
            let Some(slot) = admit.get_or_create_flow(&id, || build_flow(&self.inner, plan)) else {
                return;
            };
            match slot {
                AssocFlowSlot::Existing(known) => (Some(known), None),
                AssocFlowSlot::Created(flow, evicted) => {
                    let ready = flow
                        .1
                        .ready_or_queue(self.inner.nat.now(), payload.as_slice());
                    debug_assert!(ready.is_none());
                    let init = FlowInit {
                        runtime,
                        target: FlowTarget::Assoc(flow),
                        id,
                        state,
                        reply: reply.clone(),
                        epoch,
                    };
                    spawn_established(&self.inner, init);
                    (None, evicted)
                }
            }
        };
        if let Some(known) = existing {
            return known.deliver(payload, reply);
        }
        if let Some((evicted, binding)) = evicted {
            evicted.finish_retire(binding);
        }
    }

    pub(super) fn retire_flow_instance(&self, id: &FlowId, flow: &Arc<Flow>) {
        let removed = if let Some(open) = &mut *lock(&self.tables)
            && open.flows.get(id).is_some_and(|cur| Arc::ptr_eq(cur, flow))
        {
            let binding = flow.take_for_retire();
            open.flows.remove(id);
            self.inner.nat.assoc_flows.fetch_sub(1, Ordering::AcqRel);
            Some(binding)
        } else {
            None
        };
        flow.finish_retire(removed.unwrap_or_else(|| flow.take_for_retire()));
    }

    /// Claims the end of `session` under the slot lock; the ticket it returns to the claimer
    /// keeps a close waiting until that teardown is done.
    pub(super) fn end_slot_instance(&self, session: &Session) -> Option<GateAdmit<'_>> {
        let mut tables = lock(&self.tables);
        session
            .claim_end(|| {
                if let Some(open) = tables.as_mut()
                    && open
                        .slots
                        .get(&session.key)
                        .is_some_and(|s| s.is_ready_ptr(session))
                {
                    open.remove_slot(&session.key, &self.inner.nat);
                }
            })
            .then(|| self.gate.force_admit())
    }

    pub(super) async fn session_for_with<F, Fut>(
        self: &Arc<Self>,
        spec: &SessionSpec<'_>,
        dial: F,
    ) -> Result<Arc<Session>, AssociateError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Arc<dyn PacketSession>, AssociateError>>,
    {
        let (keyed, nat) = (Keyed::of(spec), &self.inner.nat);
        let key = keyed.key();
        let guard = loop {
            let wait = {
                let mut tables = lock(&self.tables);
                let Some(open) = tables.as_mut().filter(|_| self.gate.is_open()) else {
                    return Err(aborted().into());
                };
                match open.slots.entry(key.clone()) {
                    Entry::Occupied(slot) => match slot.get() {
                        SessionSlot::Ready(s) => return Ok(s.clone()),
                        SessionSlot::Connecting(done) => done.clone(),
                    },
                    Entry::Vacant(slot) => {
                        let done = Arc::new(CancellationToken::new());
                        OpenAssoc::insert_connecting(slot, done.clone(), nat);
                        break ConnectingGuard(Some((self.clone(), key.clone(), done)));
                    }
                }
            };
            until_cancelled(
                &self.gate.cancel,
                timeout_at(spec.deadline, wait.cancelled()),
            )
            .await
            .ok_or_else(aborted)?
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
        };
        let mut installing = Some((keyed, guard));
        let mut dial = pin!(dial());
        let session = until_cancelled(
            &self.gate.cancel,
            poll_fn(|cx| {
                let Some(admit) = self.admit() else {
                    return Poll::Ready(Err(AssociateError::from(aborted())));
                };
                dial.as_mut().poll(cx).map(|result| {
                    let wire = PendingWire::new(result?);
                    let (keyed, guard) = installing.take().unwrap();
                    guard
                        .install(keyed, wire, &admit)
                        .ok_or_else(|| aborted().into())
                })
            }),
        )
        .await
        .ok_or_else(aborted)??;
        #[cfg(test)]
        run_hook(&self.hooks, |h| h.before_announce.take());
        let (table, tracked) = (&self.inner.table, session.registration.tracked());
        // Queued under the close lock while open, so a close either revokes it or hands it over
        // before returning.
        let ctrl = lock(&self.gate.close.0);
        let owner = Some(self.gate.clone() as Arc<dyn Owner>);
        let queued = self
            .gate
            .is_open()
            .then(|| table.queue_announce(tracked, owner));
        drop(ctrl);
        match queued {
            Some(seq) => table.flush_to(seq),
            None => Revoking::new(table).revoke(tracked),
        }
        Ok(session)
    }

    /// Returns once no I/O of the association is left and the notes queued for it were handled,
    /// or with them still queued on a thread that is handing events over. Called
    /// from inside this association's ticket, or re-entered by its closer, it only revokes: the
    /// last ticket out or the closer outside finishes.
    pub(super) fn close(self: &Arc<Self>) {
        let (mu, cv) = &self.gate.close;
        let mut ctrl = lock(mu);
        self.gate.revoke(&mut ctrl, self);
        loop {
            if let Some(assoc) = self.gate.claim_drain(&mut ctrl) {
                return assoc.finish_close(ctrl);
            }
            let held = self.gate.held_here();
            match ctrl.stage {
                CloseStage::Draining(closer) if closer == std::thread::current().id() => return,
                CloseStage::Stopped if !held => {
                    let owed = ctrl.owed;
                    drop(ctrl);
                    return self.inner.table.flush_to(owed);
                }
                _ if held => return,
                _ => {}
            }
            ctrl.closers += 1;
            ctrl = cv.wait(ctrl).unwrap_or_else(|e| e.into_inner());
            ctrl.closers -= 1;
        }
    }

    pub(super) fn finish_close(&self, mut ctrl: MutexGuard<'_, CloseControl>) {
        let revoke = std::mem::take(&mut ctrl.announcing);
        drop(ctrl);
        let nat = &self.inner.nat;
        let (flows, slots) = lock(&self.tables)
            .take()
            .expect("sole closer takes open tables after tickets drain")
            .release(nat);
        lock(&nat.assocs).retain(|w| {
            w.strong_count() > 0 && !std::ptr::eq(w.as_ptr(), std::ptr::from_ref(self))
        });
        let finish = FinishClose {
            assoc: self,
            closes: Revoking::owing(
                &self.inner.table,
                self.gate.last_queued.load(Ordering::Acquire),
            ),
        };
        for flow in flows.into_iter().rev() {
            flow.finish_retire(flow.take_for_retire());
        }
        for tracked in revoke.into_iter().rev() {
            finish.closes.revoke(&tracked);
        }
        for slot in slots.into_iter().rev() {
            match slot {
                SessionSlot::Connecting(done) => done.cancel(),
                SessionSlot::Ready(session) => {
                    session.end(ConnEnd::new(EndReason::Local));
                    nat.end_session(&session);
                    finish.closes.revoke(session.registration.tracked());
                }
            }
        }
    }

    pub(super) fn sweep_idle(&self, idle: impl Fn(u32) -> bool) {
        let nat = &self.inner.nat;
        let (flows, sessions) = {
            let Some(open) = &mut *lock(&self.tables) else {
                return;
            };
            let mut flows = Vec::new();
            open.flows.retain(|_, f| {
                let keep = !idle(f.last_active.load(Ordering::Relaxed));
                if !keep {
                    flows.push((f.clone(), f.take_for_retire()));
                }
                keep
            });
            nat.assoc_flows.fetch_sub(flows.len(), Ordering::AcqRel);
            open.recency.retain(|r| r.flow.strong_count() > 0);
            let sessions = open
                .slots
                .values()
                .filter_map(|s| {
                    let s = s.ready()?;
                    idle(s.last_active.load(Ordering::Relaxed)).then(|| s.clone())
                })
                .collect();
            (flows, sessions)
        };
        finish_expired(flows, sessions);
    }
}

fn evict_oldest_in_open(open: &mut OpenAssoc) -> Option<(Arc<Flow>, Option<FlowBinding>)> {
    let victim = pop_eviction_victim(&mut open.recency, |id, ptr| {
        let cur = open.flows.get(id)?;
        std::ptr::eq(Arc::as_ptr(cur), ptr).then(|| cur.last_active.load(Ordering::Relaxed))
    })?;
    let flow = open.flows.remove(&victim.id)?;
    Some((flow.clone(), flow.take_for_retire()))
}
