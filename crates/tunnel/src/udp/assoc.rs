use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::{RwLockReadGuard, TryLockError};

use concord_common::{UdpAssoc, UdpFlow, UdpPayload, UdpReply};

use super::nat::{
    FlowInit, FlowTarget, Recent, bind_flow_to_session, build_flow, flush_bound,
    pop_eviction_victim, prepare_flow_state, ready_or_queue, spawn_established,
};
use super::session::{
    SessionSpec, aborted, associate, create_and_start_deferred, send_assoc, session_key,
};
use super::sweep::finish_expired;
use super::*;

#[cfg(debug_assertions)]
thread_local! {
    static IN_ADMIT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) type Hook = Arc<dyn Fn() + Send + Sync>;

#[cfg(test)]
#[derive(Default)]
pub(super) struct AssocHooks {
    pub(super) close_contended: Option<Hook>,
    pub(super) first_miss: Option<Hook>,
    pub(super) before_publish: Option<Hook>,
}

#[derive(Clone)]
pub(super) struct AssocFlow(Arc<TunnelAssoc>, Arc<Flow>);

#[cfg(test)]
impl AssocFlow {
    pub(super) fn raw(&self) -> &Arc<Flow> {
        &self.1
    }
}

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
        if let Some((session, target)) = ready_or_queue(&self.0.inner, &self.1, payload.as_slice())
        {
            session.update_reply(reply);
            send_assoc(&self.0.inner, &session, payload, &target, admit);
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

    pub(super) async fn connect_and_flush(
        &self,
        runtime: &Arc<Runtime>,
        id: &FlowId,
        spec: &SessionSpec<'_>,
    ) -> io::Result<()> {
        let target = spec.target;
        let session = self
            .0
            .session_for_with(spec, || {
                associate(&self.0.inner, runtime, spec.state, spec.decision, target)
            })
            .await?;
        let Some(bound) = bind_flow_to_session(
            FlowTarget::Assoc(self.clone()),
            id,
            session,
            target.clone(),
            spec.reply,
        ) else {
            return Err(aborted());
        };
        flush_bound(&self.0.inner, &bound)
            .await
            .then_some(())
            .ok_or_else(aborted)
    }
}

pub(super) enum AssocFlowSlot {
    Existing(AssocFlow),
    Created(AssocFlow, Option<(Arc<Flow>, Option<FlowBinding>)>),
}

enum AssocSlot {
    Connecting(Arc<CancellationToken>),
    Ready(Arc<Session>),
}

#[derive(Default)]
struct OpenAssoc {
    flows: HashMap<FlowId, Arc<Flow>>,
    recency: VecDeque<Recent>,
    slots: HashMap<SessionKey, AssocSlot>,
}

enum AssocState {
    Open(OpenAssoc),
    Closed,
}

/// Revocation and synchronous I/O handoff boundary for one [`TunnelAssoc`].
pub(super) struct AssocGate {
    pub(super) cancel: CancellationToken,
    admit: RwLock<bool>,
}

/// Proof that a specific [`TunnelAssoc`] is open and its read gate is held.
pub(super) struct AssocAdmit<'a> {
    assoc: &'a Arc<TunnelAssoc>,
    _guard: RwLockReadGuard<'a, bool>,
    #[cfg(debug_assertions)]
    prev_ptr: usize,
}

#[cfg(debug_assertions)]
impl Drop for AssocAdmit<'_> {
    fn drop(&mut self) {
        IN_ADMIT.with(|c| c.set(self.prev_ptr));
    }
}

impl AssocAdmit<'_> {
    pub(super) fn gate(&self) -> &Arc<AssocGate> {
        &self.assoc.gate
    }

    pub(super) fn get_or_create_flow(
        &self,
        id: &FlowId,
        make: impl FnOnce() -> Arc<Flow>,
    ) -> Option<AssocFlowSlot> {
        let AssocState::Open(open) = &mut *lock(&self.assoc.state) else {
            unreachable!("AssocAdmit guarantees Open state");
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

impl AssocGate {
    pub(super) fn is_open(&self) -> bool {
        *read(&self.admit)
    }

    pub(super) async fn send_packet(
        self: &Arc<Self>,
        session: &dyn PacketSession,
        packet: &mut PacketBuf,
        target: &Address,
    ) -> Option<io::Result<()>> {
        let send = poll_fn(|cx| {
            let open = read(&self.admit);
            if !*open {
                return Poll::Ready(None);
            }
            session.poll_send(cx, packet, target).map(Some)
        });
        until_cancelled(&self.cancel, send).await.flatten()
    }
}

pub(crate) struct TunnelAssoc {
    inner: Arc<Inner>,
    pub(super) gate: Arc<AssocGate>,
    state: Mutex<AssocState>,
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

pub(super) fn drop_assoc_session(
    weak_assoc: &Weak<TunnelAssoc>,
    session: &Session,
    flows: HashMap<FlowId, Weak<Flow>>,
) {
    let assoc = weak_assoc.upgrade();
    for (id, weak) in flows {
        let Some(flow) = weak.upgrade() else { continue };
        match &assoc {
            Some(a) => a.retire_flow_instance(&id, &flow),
            None => flow.finish_retire(flow.take_for_retire()),
        }
    }
    if let Some(a) = assoc {
        a.remove_slot_instance(session);
    }
}

struct ConnectingGuard(Option<(Arc<TunnelAssoc>, SessionKey, Arc<CancellationToken>)>);

impl ConnectingGuard {
    fn publish_once(
        mut self,
        admit: &AssocAdmit<'_>,
        session: Arc<Session>,
    ) -> (Arc<CancellationToken>, bool) {
        let (assoc, key, done) = self.0.take().expect("ConnectingGuard consumed once");
        debug_assert!(Arc::ptr_eq(&assoc, admit.assoc));
        let AssocState::Open(open) = &mut *lock(&assoc.state) else {
            unreachable!("AssocAdmit guarantees Open state");
        };
        let ended = session.ended.load(Ordering::Acquire);
        let prev = if ended {
            assoc.inner.nat.assoc_slots.fetch_sub(1, Ordering::AcqRel);
            open.slots.remove(&key)
        } else {
            open.slots.insert(key, AssocSlot::Ready(session))
        };
        debug_assert!(matches!(prev, Some(AssocSlot::Connecting(c)) if Arc::ptr_eq(&c, &done)));
        (done, !ended)
    }
}

impl Drop for ConnectingGuard {
    fn drop(&mut self) {
        let Some((assoc, key, done)) = self.0.take() else {
            return;
        };
        if let AssocState::Open(open) = &mut *lock(&assoc.state)
            && matches!(open.slots.get(&key), Some(AssocSlot::Connecting(c)) if Arc::ptr_eq(c, &done))
        {
            open.slots.remove(&key);
            assoc.inner.nat.assoc_slots.fetch_sub(1, Ordering::AcqRel);
        }
        done.cancel();
    }
}

impl TunnelAssoc {
    pub(super) fn new(inner: Arc<Inner>) -> Arc<Self> {
        let gate = Arc::new(AssocGate {
            cancel: CancellationToken::new(),
            admit: RwLock::new(true),
        });
        let assoc = Arc::new(TunnelAssoc {
            inner: inner.clone(),
            gate,
            state: Mutex::new(AssocState::Open(OpenAssoc::default())),
            #[cfg(test)]
            hooks: Mutex::new(AssocHooks::default()),
        });
        lock(&inner.nat.assocs).push(Arc::downgrade(&assoc));
        assoc
    }

    pub(super) fn admit(self: &Arc<Self>) -> Option<AssocAdmit<'_>> {
        let _guard = read(&self.gate.admit);
        if !*_guard {
            return None;
        }
        #[cfg(debug_assertions)]
        let prev_ptr = IN_ADMIT.with(|c| c.replace(Arc::as_ptr(&self.gate) as usize));
        Some(AssocAdmit {
            assoc: self,
            _guard,
            #[cfg(debug_assertions)]
            prev_ptr,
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
        let id = FlowId {
            src: nat_src(flow.src, flow.conn),
            conn: flow.conn,
            dst: flow.dst.clone(),
        };
        let known = match &*lock(&self.state) {
            AssocState::Open(open) => open
                .flows
                .get(&id)
                .map(|f| AssocFlow(self.clone(), f.clone())),
            AssocState::Closed => return,
        };
        if let Some(known) = known {
            return known.deliver(payload, reply);
        }
        #[cfg(test)]
        {
            let hook = lock(&self.hooks).first_miss.clone();
            if let Some(hook) = hook {
                hook();
            }
        }
        let Some((runtime, state, plan)) =
            self.inner.runtime_for(flow.inbound.kind).and_then(|rt| {
                let (state, plan) = prepare_flow_state(&self.inner, &rt, flow.meta())?;
                Some((rt, state, plan))
            })
        else {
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
                    let ready = ready_or_queue(&self.inner, &flow.1, payload.as_slice());
                    debug_assert!(ready.is_none());
                    let (target, reply) = (FlowTarget::Assoc(flow), reply.clone());
                    spawn_established(
                        &self.inner,
                        FlowInit {
                            runtime,
                            target,
                            id,
                            state,
                            reply,
                            epoch,
                        },
                    );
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
        let removed = if let AssocState::Open(open) = &mut *lock(&self.state)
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

    pub(super) fn remove_slot_instance(&self, session: &Session) {
        if let AssocState::Open(open) = &mut *lock(&self.state)
            && matches!(open.slots.get(&session.key), Some(AssocSlot::Ready(c)) if std::ptr::eq(Arc::as_ptr(c), session))
        {
            open.slots.remove(&session.key);
            self.inner.nat.assoc_slots.fetch_sub(1, Ordering::AcqRel);
        }
    }

    pub(super) async fn session_for_with<F, Fut>(
        self: &Arc<Self>,
        spec: &SessionSpec<'_>,
        dial: F,
    ) -> io::Result<Arc<Session>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = io::Result<Arc<dyn PacketSession>>>,
    {
        let (key, nat) = (session_key(spec), &self.inner.nat);
        let guard = loop {
            let wait = {
                let AssocState::Open(open) = &mut *lock(&self.state) else {
                    return Err(aborted());
                };
                match open.slots.get(&key) {
                    Some(AssocSlot::Ready(s)) => return Ok(s.clone()),
                    Some(AssocSlot::Connecting(done)) => done.clone(),
                    None => {
                        let done = Arc::new(CancellationToken::new());
                        open.slots
                            .insert(key.clone(), AssocSlot::Connecting(done.clone()));
                        nat.assoc_slots.fetch_add(1, Ordering::AcqRel);
                        break ConnectingGuard(Some((self.clone(), key.clone(), done)));
                    }
                }
            };
            until_cancelled(&self.gate.cancel, wait.cancelled())
                .await
                .ok_or_else(aborted)?;
        };
        let associated = until_cancelled(&self.gate.cancel, dial())
            .await
            .ok_or_else(aborted)??;
        let committed = match self.admit() {
            None => Err(associated),
            Some(admit) => {
                let owner = SessionOwner::Assoc(Arc::downgrade(self));
                create_and_start_deferred(&self.inner, spec, key, associated, owner).map(|s| {
                    #[cfg(test)]
                    {
                        let hook = lock(&self.hooks).before_publish.take();
                        if let Some(hook) = hook {
                            hook();
                        }
                    }
                    let (done, published) = guard.publish_once(&admit, s.clone());
                    (s, done, published)
                })
            }
        };
        let (session, done, published) = match committed {
            Ok(v) => v,
            Err(socket) => {
                socket.close();
                return Err(aborted());
            }
        };
        done.cancel();
        if !published {
            return Err(aborted());
        }
        let table = &self.inner.table;
        table.announce_listed(session.registration.tracked());
        Ok(session)
    }

    pub(super) fn close(&self) {
        #[cfg(debug_assertions)]
        debug_assert!(
            IN_ADMIT.with(|c| c.get() != Arc::as_ptr(&self.gate) as usize),
            "re-entrant TunnelAssoc::close() while holding its AssocAdmit read gate"
        );
        let nat = &self.inner.nat;
        let taken = {
            let mut open = match self.gate.admit.try_write() {
                Ok(guard) => guard,
                Err(TryLockError::WouldBlock) => {
                    #[cfg(test)]
                    {
                        let hook = lock(&self.hooks).close_contended.take();
                        if let Some(hook) = hook {
                            hook();
                        }
                    }
                    write(&self.gate.admit)
                }
                Err(TryLockError::Poisoned(e)) => e.into_inner(),
            };
            if !*open {
                return;
            }
            *open = false;
            let AssocState::Open(taken) =
                std::mem::replace(&mut *lock(&self.state), AssocState::Closed)
            else {
                unreachable!("sole write gate owner flipped admit from true to false");
            };
            nat.assoc_flows
                .fetch_sub(taken.flows.len(), Ordering::AcqRel);
            nat.assoc_slots
                .fetch_sub(taken.slots.len(), Ordering::AcqRel);
            taken
        };
        lock(&nat.assocs).retain(|w| {
            w.strong_count() > 0 && !std::ptr::eq(w.as_ptr(), std::ptr::from_ref(self))
        });
        for flow in taken.flows.into_values() {
            flow.finish_retire(flow.take_for_retire());
        }
        for slot in taken.slots.into_values() {
            match slot {
                AssocSlot::Connecting(done) => done.cancel(),
                AssocSlot::Ready(s) => {
                    s.end(ConnEnd::new(EndReason::Local));
                    s.close();
                    end_session(&self.inner, &s);
                }
            }
        }
        self.gate.cancel.cancel();
    }

    pub(super) fn sweep_idle(&self, idle: impl Fn(u32) -> bool) {
        let nat = &self.inner.nat;
        let (flows, sessions) = {
            let AssocState::Open(open) = &mut *lock(&self.state) else {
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
                .filter_map(|s| match s {
                    AssocSlot::Ready(s) if idle(s.last_active.load(Ordering::Relaxed)) => {
                        Some(s.clone())
                    }
                    _ => None,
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
