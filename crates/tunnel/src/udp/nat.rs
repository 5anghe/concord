use dashmap::mapref::entry::Entry;

use super::assoc::AssocFlow;
use super::session::{aborted, send_plain};
use super::*;

#[derive(Clone)]
pub(super) struct PlainFlow(Arc<Flow>);

#[cfg(test)]
impl PlainFlow {
    pub(super) fn from_test(flow: Arc<Flow>) -> Self {
        PlainFlow(flow)
    }

    pub(super) fn raw(&self) -> &Arc<Flow> {
        &self.0
    }
}

pub(super) enum FlowSlot {
    Created(PlainFlow),
    Existing(PlainFlow),
}

#[derive(Clone)]
pub(super) enum FlowTarget {
    Plain(PlainFlow),
    Assoc(AssocFlow),
}

impl FlowTarget {
    fn flow(&self) -> &Arc<Flow> {
        match self {
            FlowTarget::Plain(f) => &f.0,
            FlowTarget::Assoc(f) => f.flow_ref(),
        }
    }

    fn retire(&self, inner: &Inner, id: &FlowId) {
        match self {
            FlowTarget::Plain(f) => inner.nat.retire_flow_instance(id, &f.0),
            FlowTarget::Assoc(f) => f.retire(id),
        }
    }
}

pub(super) struct BoundFlow {
    flow: FlowTarget,
    session: Arc<Session>,
    target: Address,
    cancel: CancellationToken,
}

pub(super) struct FlowInit {
    pub(super) runtime: Arc<Runtime>,
    pub(super) target: FlowTarget,
    pub(super) id: FlowId,
    pub(super) state: FlowState,
    pub(super) reply: Arc<dyn UdpReply>,
    pub(super) epoch: CloseEpoch,
}

#[derive(Default)]
pub(crate) struct UdpNat {
    pub(super) flows: DashMap<FlowId, Arc<Flow>>,
    /// The flows in the order the sweep clock last saw them active, oldest first.
    recency: Mutex<VecDeque<Recent>>,
    pub(super) slots: DashMap<SessionKey, SessionSlot>,
    /// Counts the idle sweep's ticks.
    pub(super) clock: AtomicU32,
    pub(super) scanning: AtomicBool,
    pub(super) assoc_flows: AtomicUsize,
    pub(super) assoc_slots: AtomicUsize,
    pub(super) assocs: Mutex<Vec<Weak<TunnelAssoc>>>,
    #[cfg(test)]
    pub(super) before_plain_publish: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl UdpNat {
    pub(super) fn now(&self) -> u32 {
        self.clock.load(Ordering::Relaxed)
    }

    fn take_flow(&self, id: &FlowId, ptr: *const Flow) -> Option<(Arc<Flow>, Option<FlowBinding>)> {
        let mut binding = None;
        let (_, flow) = self.flows.remove_if(id, |_, cur| {
            std::ptr::eq(Arc::as_ptr(cur), ptr) && binding.replace(cur.take_for_retire()).is_none()
        })?;
        Some((flow, binding?))
    }

    #[cfg(test)]
    pub(super) fn take_flow_for_test(
        &self,
        id: &FlowId,
        ptr: *const Flow,
    ) -> Option<(Arc<Flow>, Option<FlowBinding>)> {
        self.take_flow(id, ptr)
    }

    pub(super) fn retire_flow_instance(&self, id: &FlowId, flow: &Arc<Flow>) {
        let binding = self
            .take_flow(id, Arc::as_ptr(flow))
            .map_or_else(|| flow.take_for_retire(), |(_, binding)| binding);
        flow.finish_retire(binding);
    }

    pub(super) fn drop_session(&self, session: &Session) {
        let flows = lock(&session.flows).take().unwrap_or_default();
        if let SessionOwner::Assoc(weak) = &session.owner {
            assoc::drop_assoc_session(weak, session, flows);
            session.inner.close();
            session.reply.load().session_ended();
            return;
        }
        for (id, weak) in flows {
            if let Some(flow) = weak.upgrade() {
                self.retire_flow_instance(&id, &flow);
            }
        }
        self.slots.remove_if(&session.key, |_, slot| {
            slot.ready()
                .is_some_and(|current| std::ptr::eq(Arc::as_ptr(current), session))
        });
        session.inner.close();
        session.reply.load().session_ended();
    }

    pub(super) fn get_or_create_flow(
        &self,
        id: FlowId,
        make_flow: impl FnOnce() -> Arc<Flow>,
    ) -> FlowSlot {
        let (slot, recent) = match self.flows.entry(id.clone()) {
            Entry::Occupied(entry) => (FlowSlot::Existing(PlainFlow(entry.get().clone())), None),
            Entry::Vacant(entry) => {
                let flow = make_flow();
                let recent = Recent {
                    id,
                    flow: Arc::downgrade(&flow),
                    seen: flow.last_active.load(Ordering::Relaxed),
                };
                entry.insert(flow.clone());
                (FlowSlot::Created(PlainFlow(flow)), Some(recent))
            }
        };
        if let Some(recent) = recent {
            lock(&self.recency).push_back(recent);
            if self.flows.len() > MAX_FLOWS {
                forget_round_flow();
                self.evict_oldest();
            }
        }
        slot
    }

    /// One eviction per insert into a full table, as sing-tun's freelru (sing
    /// `contrab/freelru/lru.go:556-561`); a packet only stores the clock, so a flow active since
    /// it was queued moves to the back here, at most once a tick.
    pub(super) fn evict_oldest(&self) {
        let victim = pop_eviction_victim(&mut lock(&self.recency), |id, ptr| {
            let cur = self.flows.get(id)?;
            std::ptr::eq(Arc::as_ptr(&*cur), ptr).then(|| cur.last_active.load(Ordering::Relaxed))
        });
        if let Some(recent) = victim
            && let Some((flow, binding)) = self.take_flow(&recent.id, recent.flow.as_ptr())
        {
            flow.finish_retire(binding);
        }
    }

    pub(super) fn forget_departed(&self) {
        lock(&self.recency).retain(|recent| recent.flow.strong_count() > 0);
    }
}

pub(super) fn pop_eviction_victim(
    recency: &mut VecDeque<Recent>,
    active_of: impl Fn(&FlowId, *const Flow) -> Option<u32>,
) -> Option<Recent> {
    while let Some(mut recent) = recency.pop_front() {
        let Some(active) = active_of(&recent.id, recent.flow.as_ptr()) else {
            continue;
        };
        if active != recent.seen {
            recent.seen = active;
            recency.push_back(recent);
            continue;
        }
        return Some(recent);
    }
    None
}

pub(super) struct Recent {
    pub(super) id: FlowId,
    pub(super) flow: Weak<Flow>,
    pub(super) seen: u32,
}

pub(crate) fn handle(
    inner: &Arc<Inner>,
    flow: UdpFlow<'_>,
    payload: UdpPayload<'_>,
    reply: &Arc<dyn UdpReply>,
) {
    if !inner.handles(flow.inbound.kind) {
        return;
    }
    let (cached, lease) = take_round_flow(flow.src, flow.conn, &flow.dst);
    let known = cached.or_else(|| {
        let id = FlowId {
            src: nat_src(flow.src, flow.conn),
            conn: flow.conn,
            dst: flow.dst.clone(),
        };
        let known = inner.nat.flows.get(&id).map(|known| known.clone());
        known.map(|known| (id, known))
    });
    if let Some((id, known)) = known {
        let plain = PlainFlow(known);
        deliver(inner, &plain, payload, reply);
        lease.keep(id, plain.0);
        return;
    }
    let Some(runtime) = inner.runtime_for(flow.inbound.kind) else {
        return;
    };
    let id = FlowId {
        src: nat_src(flow.src, flow.conn),
        conn: flow.conn,
        dst: flow.dst.clone(),
    };
    start_flow(inner, runtime, id, flow.meta(), payload, reply.clone());
}

pub(super) fn deliver(
    inner: &Arc<Inner>,
    flow: &PlainFlow,
    payload: UdpPayload<'_>,
    reply: &Arc<dyn UdpReply>,
) {
    if let Some((session, target)) = ready_or_queue(inner, &flow.0, payload.as_slice()) {
        session.update_reply(reply);
        send_plain(inner, &session, payload, &target);
    }
}

pub(super) fn ready_or_queue(
    inner: &Inner,
    flow: &Flow,
    payload: &[u8],
) -> Option<(Arc<Session>, Address)> {
    flow.last_active.store(inner.nat.now(), Ordering::Relaxed);
    match flow.snapshot() {
        FlowSnapshot::Ready(session, target) => return Some((session, target)),
        FlowSnapshot::Retired => return None,
        FlowSnapshot::Pending => {}
    }
    let mut pending = lock(&flow.pending);
    match flow.snapshot() {
        FlowSnapshot::Ready(session, target) => return Some((session, target)),
        FlowSnapshot::Retired => return None,
        FlowSnapshot::Pending => {}
    }
    let discarded = pending.sniff.feed(payload);
    if pending.queue.len() < PENDING_CAPACITY {
        pending.queue.push_back(Queued::unsent(payload));
    }
    drop(pending);
    if let Some(discarded) = discarded {
        drop(discarded);
        flow.sniffed.notify_one();
    }
    None
}

pub(super) fn prepare_flow_state(
    inner: &Inner,
    runtime: &Runtime,
    meta: FlowMeta,
) -> Option<(FlowState, Option<QuicPlan>)> {
    let mut state = FlowState::new(meta);
    if !state.valid() {
        tracing::warn!(
            "[Metadata] not valid: {} --> {}",
            state.meta.src,
            state.meta.dst
        );
        return None;
    }
    let mut handled = state.clone();
    if let Err(err) = pre_handle(&mut handled, &runtime.dns) {
        tracing::debug!("[Metadata PreHandle] error: {err}");
        return None;
    }
    if let Some(slot) = inner.interceptor.load_full()
        && slot.0.drop_quic(&handled.intercept())
    {
        return None;
    }

    let plan = runtime
        .sniffer
        .enabled()
        .then(|| runtime.sniffer.plan_udp(&state.sniff_target()))
        .flatten();
    Some((state, plan))
}

pub(super) fn build_flow(inner: &Inner, plan: Option<QuicPlan>) -> Arc<Flow> {
    let sniff = plan.map_or(SniffState::Idle, |plan| SniffState::Waiting {
        sniffer: plan.into_sniffer(),
        deadline: Instant::now() + QUIC_WAIT,
    });
    Flow::new(inner.nat.now(), sniff)
}

pub(super) fn spawn_established(inner: &Arc<Inner>, init: FlowInit) {
    #[cfg(test)]
    if let FlowTarget::Assoc(ref flow) = init.target {
        flow.fire_before_spawn();
    }
    start_scanner(inner);
    let (id, target) = (init.id.clone(), init.target.clone());
    if !inner.tasks.spawn_to_end(establish(inner.clone(), init)) {
        target.retire(inner, &id);
    }
}

pub(super) fn start_flow(
    inner: &Arc<Inner>,
    runtime: Arc<Runtime>,
    id: FlowId,
    meta: FlowMeta,
    payload: UdpPayload<'_>,
    reply: Arc<dyn UdpReply>,
) {
    let Some((state, plan)) = prepare_flow_state(inner, &runtime, meta) else {
        return;
    };
    let epoch = CloseEpoch::capture(inner);
    let slot = inner
        .nat
        .get_or_create_flow(id.clone(), move || build_flow(inner, plan));
    let (flow, created) = match slot {
        FlowSlot::Existing(flow) => (flow, false),
        FlowSlot::Created(flow) => (flow, true),
    };
    deliver(inner, &flow, payload, &reply);
    if created {
        spawn_established(
            inner,
            FlowInit {
                runtime,
                target: FlowTarget::Plain(flow),
                id,
                state,
                reply,
                epoch,
            },
        );
    }
}

pub(super) async fn establish(inner: Arc<Inner>, mut init: FlowInit) {
    let closing = init.epoch.closing.clone();
    let target = init.target.clone();
    let set_up = async {
        finish_sniffing(init.target.flow(), &mut init.state).await;
        if !matches!(*read(&init.target.flow().phase), FlowPhase::Setting) {
            return Ok(());
        }
        let _ = pre_handle(&mut init.state, &init.runtime.dns);
        connect(&inner, &mut init).await
    };
    let res = match &target {
        FlowTarget::Plain(_) => until_cancelled(&closing, set_up).await,
        FlowTarget::Assoc(assoc) => {
            until_cancelled(assoc.cancel(), until_cancelled(&closing, set_up))
                .await
                .flatten()
        }
    };
    if !matches!(res, Some(Ok(()))) {
        if let Some(Err(err)) = res {
            tracing::debug!(
                "[UDP] {} --> {} failed: {err}",
                init.state.source_detail(),
                init.state.remote_text()
            );
        }
        target.retire(&inner, &init.id);
    }
}

pub(super) async fn finish_sniffing(flow: &Flow, state: &mut FlowState) {
    let notified = flow.sniffed.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    let deadline = match &lock(&flow.pending).sniff {
        SniffState::Waiting { deadline, .. } => Some(*deadline),
        _ => None,
    };
    if let Some(deadline) = deadline
        && Instant::now() < deadline
    {
        let _ = timeout_at(deadline, notified).await;
    }
    let prev = std::mem::replace(&mut lock(&flow.pending).sniff, SniffState::Idle);
    if let SniffState::Done(outcome) = prev {
        outcome.apply(&mut state.sniff_target());
    }
}

pub(super) fn bind_flow_to_session(
    flow: FlowTarget,
    id: &FlowId,
    session: Arc<Session>,
    target: Address,
    reply: &Arc<dyn UdpReply>,
) -> Option<BoundFlow> {
    let flow_arc = flow.flow();
    let _occupant;
    let mut phase = write(&flow_arc.phase);
    if !matches!(*phase, FlowPhase::Setting) {
        return None;
    }
    let mut guard = lock(&session.flows);
    let flows = guard.as_mut()?;
    _occupant = flows.get(id).and_then(Weak::upgrade);
    if _occupant
        .as_ref()
        .is_some_and(|c| !matches!(*read(&c.phase), FlowPhase::Retired))
    {
        return None;
    }
    flows.insert(id.clone(), Arc::downgrade(flow_arc));
    drop(guard);
    let restore = match (id.dst.ip(), target.ip()) {
        (Some(origin), Some(ip)) => {
            let (ip, origin) = (unmap(ip), unmap(origin));
            session.map_target(ip, origin).then_some((ip, origin))
        }
        _ => None,
    };
    session.update_reply(reply);
    let cancel = CancellationToken::new();
    *phase = FlowPhase::Active(
        FlowBinding {
            session: session.clone(),
            id: id.clone(),
            restore,
        },
        ActiveState::Bound(cancel.clone()),
    );
    drop(phase);
    Some(BoundFlow {
        flow,
        session,
        target,
        cancel,
    })
}

pub(super) async fn connect(inner: &Arc<Inner>, init: &mut FlowInit) -> io::Result<()> {
    let live = inner.live();
    let decision = route(&mut init.state, &init.runtime, &live, Touch::Yes)
        .await
        .inspect_err(|err| {
            tracing::warn!("[UDP] Parse metadata failed: {err}");
        })?;

    let (target, queries) =
        concord_common::query_trail::traced(resolve_target(&init.runtime, &init.state, &decision))
            .await;
    init.state.note_queries(queries);
    let target = target?;
    let spec = session::SessionSpec {
        state: &init.state,
        conn: init.id.conn,
        decision: &decision,
        reply: &init.reply,
        target: &target,
        closes: init.epoch.closes,
    };
    match &init.target {
        FlowTarget::Plain(plain) => {
            let session = session_for(inner, &init.runtime, &spec).await?;
            let Some(bound) = bind_flow_to_session(
                FlowTarget::Plain(plain.clone()),
                &init.id,
                session,
                target,
                &init.reply,
            ) else {
                return Err(aborted());
            };
            flush_bound(inner, &bound)
                .await
                .then_some(())
                .ok_or_else(aborted)
        }
        FlowTarget::Assoc(assoc) => {
            assoc
                .connect_and_flush(&init.runtime, &init.id, &spec)
                .await
        }
    }
}

pub(super) async fn resolve_target(
    runtime: &Runtime,
    state: &FlowState,
    decision: &Decision,
) -> io::Result<Address> {
    let pure = state.pure_address();
    let Address::Domain(host, port) = &pure else {
        return Ok(pure);
    };
    let env = runtime.env_for(state);
    let deadline = Instant::now() + ASSOCIATE_TIMEOUT;
    let cx = state.dial_cx(&env, decision.leaf.as_ref(), deadline)?;
    let own = timeout(ASSOCIATE_TIMEOUT, decision.leaf.resolve_udp(&cx, host))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
    if let Some(ip) = own {
        return Ok(Address::Socket(SocketAddr::new(ip?, *port)));
    }
    if let Some(ip) = state.dst_ip {
        return Ok(Address::Socket(SocketAddr::new(ip, *port)));
    }
    let initiator = if decision.leaf.info().kind.is_direct() {
        Initiator::Direct
    } else {
        Initiator::Other
    };
    let version = decision.leaf.info().ip_version;
    not_again(state, runtime, initiator, version)?;
    let ips = timeout(
        ASSOCIATE_TIMEOUT,
        runtime.dns_lookup(state, host, version, initiator),
    )
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    match ips.first(version) {
        Some(ip) => Ok(Address::Socket(SocketAddr::new(ip, *port))),
        None => Err(concord_common::CoreError::IpNotFound(host.to_string()).into()),
    }
}

/// Everything queued so far goes first and in order, and new arrivals keep
/// queueing until the queue is seen empty under the lock that publishes `ready`.
pub(super) async fn flush_bound(inner: &Arc<Inner>, bound: &BoundFlow) -> bool {
    let flow = bound.flow.flow();
    loop {
        let batch = {
            let _replaced;
            let _admit = match &bound.flow {
                FlowTarget::Plain(_) => None,
                FlowTarget::Assoc(a) => match a.admit() {
                    Some(admit) => Some(admit),
                    None => return false,
                },
            };
            let mut pending = lock(&flow.pending);
            if pending.queue.is_empty() {
                let mut phase = write(&flow.phase);
                let FlowPhase::Active(_, active @ ActiveState::Bound(_)) = &mut *phase else {
                    return false;
                };
                _replaced = std::mem::replace(active, ActiveState::Ready(bound.target.clone()));
                return true;
            }
            if !matches!(
                *read(&flow.phase),
                FlowPhase::Active(_, ActiveState::Bound(_))
            ) {
                return false;
            }
            std::mem::take(&mut pending.queue)
        };
        for queued in batch {
            let mut packet = queued.into_packet();
            let bytes = packet.len() as u64;
            let res = match &bound.flow {
                FlowTarget::Assoc(a) => until_cancelled(
                    &bound.cancel,
                    a.send_packet(&*bound.session.inner, &mut packet, &bound.target),
                )
                .await
                .flatten(),
                FlowTarget::Plain(_) => {
                    let send = send_packet(&*bound.session.inner, &mut packet, &bound.target);
                    until_cancelled(&bound.cancel, send).await
                }
            };
            let Some(res) = res else { return false };
            if res.is_ok() {
                bound.session.registration.tracked().uploaded(bytes);
            }
        }
        bound
            .session
            .last_active
            .store(inner.nat.now(), Ordering::Relaxed);
    }
}
