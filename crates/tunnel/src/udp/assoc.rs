use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::{Condvar, RwLockReadGuard, RwLockWriteGuard};
use std::thread::ThreadId;

use concord_common::{UdpAssoc, UdpFlow, UdpPayload, UdpReply};

use super::nat::{
    FlowInit, FlowTarget, Recent, bind_flow_to_session, build_flow, flush_bound,
    pop_eviction_victim, prepare_flow_state, ready_or_queue, spawn_established,
};
use super::session::{
    AssociateError, SessionSpec, aborted, associate, create_and_start_deferred, report_dial_failed,
    send_assoc, session_key,
};
use super::sweep::finish_expired;
use super::*;

#[cfg(debug_assertions)]
thread_local! {
    static IN_ADMIT: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

#[cfg(test)]
pub(super) type Hook = Arc<dyn Fn() + Send + Sync>;

#[cfg(test)]
#[derive(Default)]
pub(super) struct AssocHooks {
    pub(super) close_contended: Option<Hook>,
    pub(super) close_wait_entered: Option<Hook>,
    pub(super) emit_wait_entered: Option<Hook>,
    pub(super) first_miss: Option<Hook>,
    pub(super) before_publish: Option<Hook>,
    pub(super) before_spawn: Option<Hook>,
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

#[cfg(test)]
impl AssocFlow {
    pub(super) fn raw(&self) -> &Arc<Flow> {
        &self.1
    }

    pub(super) fn fire_before_spawn(&self) {
        run_hook(&self.0.hooks, |h| h.before_spawn.take());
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
            send_assoc(&session, payload, &target, admit);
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
                let assoc = &self.0;
                async move {
                    match associate(&assoc.inner, runtime, spec.state, spec.decision, target).await
                    {
                        Ok(s) => Ok(s),
                        Err(AssociateError::PreDial(err)) => Err(err),
                        Err(AssociateError::Dial(err)) => {
                            if let Some(_emit) = assoc.begin_emit(None) {
                                report_dial_failed(
                                    &assoc.inner,
                                    runtime,
                                    spec.state,
                                    spec.decision,
                                    &err,
                                );
                            }
                            Err(err)
                        }
                    }
                }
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

#[derive(Default)]
struct OpenAssoc {
    flows: HashMap<FlowId, Arc<Flow>>,
    recency: VecDeque<Recent>,
    slots: HashMap<SessionKey, SessionSlot>,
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
    gate_ptr: usize,
}

#[cfg(debug_assertions)]
impl Drop for AssocAdmit<'_> {
    fn drop(&mut self) {
        IN_ADMIT.with(|v| {
            let mut stack = v.borrow_mut();
            if let Some(pos) = stack.iter().rposition(|&p| p == self.gate_ptr) {
                stack.swap_remove(pos);
            }
        });
    }
}

impl<'a> AssocAdmit<'a> {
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

#[derive(Default)]
enum ClosePhase {
    #[default]
    Open,
    Closing(ThreadId),
    Closed,
}

#[derive(Default)]
struct CloseSync {
    phase: ClosePhase,
    emitting: Vec<ThreadId>,
    unannounced: Vec<Arc<Tracked>>,
}

struct EmitGuard<'a>(&'a TunnelAssoc, ThreadId);

impl Drop for EmitGuard<'_> {
    fn drop(&mut self) {
        let (mu, cv) = &self.0.close_sync;
        let mut sync = lock(mu);
        if let Some(pos) = sync.emitting.iter().rposition(|&t| t == self.1) {
            sync.emitting.swap_remove(pos);
        }
        cv.notify_all();
    }
}

struct FinishClose<'a> {
    assoc: &'a TunnelAssoc,
    unannounced: Vec<Arc<Tracked>>,
    flows: Vec<Arc<Flow>>,
    slots: Vec<SessionSlot>,
}

fn run_step(catch: bool, f: impl FnOnce()) {
    if catch {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    } else {
        f();
    }
}

impl FinishClose<'_> {
    fn drain_all(&mut self, catch: bool) {
        while let Some(tracked) = self.unannounced.pop() {
            self.assoc.inner.table.revoke_unannounced(&tracked);
        }
        while let Some(flow) = self.flows.pop() {
            run_step(catch, || flow.finish_retire(flow.take_for_retire()));
        }
        while let Some(slot) = self.slots.pop() {
            match slot {
                SessionSlot::Connecting(done) => done.cancel(),
                SessionSlot::Ready(s) => {
                    s.end(ConnEnd::new(EndReason::Local));
                    self.assoc
                        .inner
                        .table
                        .revoke_unannounced(s.registration.tracked());
                    run_step(catch, || s.close());
                    run_step(catch, || end_session(&self.assoc.inner, &s));
                }
            }
        }
    }
}

impl Drop for FinishClose<'_> {
    fn drop(&mut self) {
        self.drain_all(true);
        self.assoc.gate.cancel.cancel();
        let (mu, cv) = &self.assoc.close_sync;
        lock(mu).phase = ClosePhase::Closed;
        cv.notify_all();
    }
}

/// Per-inbound UDP association table whose flows and sessions are revoked together on close.
///
/// Callback contract: external callbacks invoked during send, receive, close, or event
/// reporting (`UdpReply`, `PacketSession`, `EventSink`) must not synchronously wait on
/// another thread that calls `close()` on the same association.
pub(crate) struct TunnelAssoc {
    inner: Arc<Inner>,
    pub(super) gate: Arc<AssocGate>,
    state: Mutex<AssocState>,
    close_sync: (Mutex<CloseSync>, Condvar),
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

enum PublishOutcome {
    Published(Arc<Session>, Arc<CancellationToken>),
    Ended(Arc<CancellationToken>),
}

struct ConnectingGuard(Option<(Arc<TunnelAssoc>, SessionKey, Arc<CancellationToken>)>);

impl ConnectingGuard {
    fn publish_once(mut self, admit: &AssocAdmit<'_>, session: Arc<Session>) -> PublishOutcome {
        let (assoc, key, done) = self.0.take().expect("ConnectingGuard consumed once");
        debug_assert!(Arc::ptr_eq(&assoc, admit.assoc));
        debug_assert!(admit.owns(&session));
        debug_assert_eq!(session.key, key);
        let AssocState::Open(open) = &mut *lock(&assoc.state) else {
            unreachable!("AssocAdmit guarantees Open state");
        };
        let ended = session.ended.load(Ordering::Acquire);
        let (prev, outcome) = if ended {
            assoc.inner.nat.assoc_slots.fetch_sub(1, Ordering::AcqRel);
            (open.slots.remove(&key), PublishOutcome::Ended(done.clone()))
        } else {
            (
                open.slots.insert(key, SessionSlot::Ready(session.clone())),
                PublishOutcome::Published(session, done.clone()),
            )
        };
        debug_assert!(matches!(prev, Some(SessionSlot::Connecting(c)) if Arc::ptr_eq(&c, &done)));
        outcome
    }
}

impl Drop for ConnectingGuard {
    fn drop(&mut self) {
        let Some((assoc, key, done)) = self.0.take() else {
            return;
        };
        if let AssocState::Open(open) = &mut *lock(&assoc.state)
            && matches!(open.slots.get(&key), Some(SessionSlot::Connecting(c)) if Arc::ptr_eq(c, &done))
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
            close_sync: (Mutex::new(CloseSync::default()), Condvar::new()),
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
        let gate_ptr = {
            let ptr = Arc::as_ptr(&self.gate) as usize;
            IN_ADMIT.with(|v| v.borrow_mut().push(ptr));
            ptr
        };
        Some(AssocAdmit {
            assoc: self,
            _guard,
            #[cfg(debug_assertions)]
            gate_ptr,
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
        run_hook(&self.hooks, |h| h.first_miss.clone());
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
            && matches!(open.slots.get(&session.key), Some(SessionSlot::Ready(c)) if std::ptr::eq(Arc::as_ptr(c), session))
        {
            open.slots.remove(&session.key);
            self.inner.nat.assoc_slots.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn begin_emit(&self, unannounced: Option<&Arc<Tracked>>) -> Option<EmitGuard<'_>> {
        let mut sync = lock(&self.close_sync.0);
        if let Some(tracked) = unannounced
            && let Some(pos) = sync
                .unannounced
                .iter()
                .position(|t| Arc::ptr_eq(t, tracked))
        {
            sync.unannounced.swap_remove(pos);
        }
        if !matches!(sync.phase, ClosePhase::Open) {
            drop(sync);
            if let Some(tracked) = unannounced {
                self.inner.table.revoke_unannounced(tracked);
            }
            return None;
        }
        let tid = std::thread::current().id();
        sync.emitting.push(tid);
        Some(EmitGuard(self, tid))
    }

    #[cfg(test)]
    pub(super) async fn session_for_with_test<F, Fut>(
        self: &Arc<Self>,
        spec: &SessionSpec<'_>,
        dial: F,
    ) -> io::Result<Arc<Session>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = io::Result<Arc<dyn PacketSession>>>,
    {
        self.session_for_with(spec, dial).await
    }

    async fn session_for_with<F, Fut>(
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
                    Some(SessionSlot::Ready(s)) => return Ok(s.clone()),
                    Some(SessionSlot::Connecting(done)) => done.clone(),
                    None => {
                        let done = Arc::new(CancellationToken::new());
                        open.slots
                            .insert(key.clone(), SessionSlot::Connecting(done.clone()));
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
                    run_hook(&self.hooks, |h| h.before_publish.take());
                    let outcome = guard.publish_once(&admit, s);
                    if let PublishOutcome::Published(ref session, _) = outcome {
                        lock(&self.close_sync.0)
                            .unannounced
                            .push(session.registration.tracked().clone());
                    }
                    outcome
                })
            }
        };
        let session = match committed {
            Ok(PublishOutcome::Published(session, done)) => {
                done.cancel();
                session
            }
            Ok(PublishOutcome::Ended(done)) => {
                done.cancel();
                return Err(aborted());
            }
            Err(socket) => {
                socket.close();
                return Err(aborted());
            }
        };
        #[cfg(test)]
        run_hook(&self.hooks, |h| h.before_announce.take());
        let tracked = session.registration.tracked();
        if let Some(_emit) = self.begin_emit(Some(tracked)) {
            self.inner.table.announce_listed(tracked);
        }
        Ok(session)
    }

    #[cfg(not(test))]
    fn lock_admit_write(&self) -> RwLockWriteGuard<'_, bool> {
        write(&self.gate.admit)
    }

    #[cfg(test)]
    fn lock_admit_write(&self) -> RwLockWriteGuard<'_, bool> {
        match self.gate.admit.try_write() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => {
                run_hook(&self.hooks, |h| h.close_contended.take());
                write(&self.gate.admit)
            }
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
        }
    }

    pub(super) fn close(&self) {
        #[cfg(debug_assertions)]
        debug_assert!(
            !IN_ADMIT.with(|v| v.borrow().contains(&(Arc::as_ptr(&self.gate) as usize))),
            "re-entrant TunnelAssoc::close() while holding its AssocAdmit read gate"
        );
        let (mu, cv) = &self.close_sync;
        let me = std::thread::current().id();
        let mut sync = lock(mu);
        while let ClosePhase::Closing(owner) = sync.phase {
            if owner == me || sync.emitting.contains(&me) {
                return;
            }
            #[cfg(test)]
            run_hook(&self.hooks, |h| h.close_wait_entered.take());
            sync = cv.wait(sync).unwrap_or_else(|e| e.into_inner());
        }
        if matches!(sync.phase, ClosePhase::Closed) {
            return;
        }
        sync.phase = ClosePhase::Closing(me);
        drop(sync);
        let mut finish = FinishClose {
            assoc: self,
            unannounced: Vec::new(),
            flows: Vec::new(),
            slots: Vec::new(),
        };
        let nat = &self.inner.nat;
        let taken = {
            let mut open = self.lock_admit_write();
            debug_assert!(*open, "sole closer flips admit from true to false");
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
        finish.flows = taken.flows.into_values().collect();
        finish.slots = taken.slots.into_values().collect();
        let mut sync = lock(mu);
        while sync.emitting.iter().any(|&tid| tid != me) {
            #[cfg(test)]
            run_hook(&self.hooks, |h| h.emit_wait_entered.take());
            sync = cv.wait(sync).unwrap_or_else(|e| e.into_inner());
        }
        finish.unannounced = std::mem::take(&mut sync.unannounced);
        drop(sync);
        lock(&nat.assocs).retain(|w| {
            w.strong_count() > 0 && !std::ptr::eq(w.as_ptr(), std::ptr::from_ref(self))
        });
        finish.drain_all(false);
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
