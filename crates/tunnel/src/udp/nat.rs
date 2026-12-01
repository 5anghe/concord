use dashmap::mapref::entry::Entry;

use super::*;

pub(super) enum FlowSlot {
    Created(Arc<Flow>),
    Existing(Arc<Flow>),
}

#[derive(Default)]
pub(crate) struct UdpNat {
    pub(super) flows: DashMap<FlowId, Arc<Flow>>,
    /// The flows in the order the sweep clock last saw them active, oldest first.
    recency: Mutex<VecDeque<Recent>>,
    pub(super) slots: DashMap<SessionKey, Arc<OnceCell<Arc<Session>>>>,
    /// Counts the idle sweep's ticks.
    pub(super) clock: AtomicU32,
    pub(super) scanning: AtomicBool,
}

impl UdpNat {
    pub(super) fn now(&self) -> u32 {
        self.clock.load(Ordering::Relaxed)
    }

    pub(super) fn take_flow(
        &self,
        id: &FlowId,
        ptr: *const Flow,
    ) -> Option<(Arc<Flow>, Option<FlowBinding>)> {
        let mut binding = None;
        let (_, flow) = self.flows.remove_if(id, |_, cur| {
            std::ptr::eq(Arc::as_ptr(cur), ptr) && binding.replace(cur.take_for_retire()).is_none()
        })?;
        Some((flow, binding?))
    }

    pub(super) fn retire_flow_instance(&self, id: &FlowId, flow: &Arc<Flow>) {
        let binding = self
            .take_flow(id, Arc::as_ptr(flow))
            .map_or_else(|| flow.take_for_retire(), |(_, binding)| binding);
        flow.finish_retire(binding);
    }

    pub(super) fn drop_session(&self, session: &Session) {
        let flows = lock(&session.flows).take().unwrap_or_default();
        for (id, weak) in flows {
            if let Some(flow) = weak.upgrade() {
                self.retire_flow_instance(&id, &flow);
            }
        }
        self.slots.remove_if(&session.key, |_, slot| {
            slot.get()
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
            Entry::Occupied(entry) => (FlowSlot::Existing(entry.get().clone()), None),
            Entry::Vacant(entry) => {
                let flow = make_flow();
                let recent = Recent {
                    id,
                    flow: Arc::downgrade(&flow),
                    seen: flow.last_active.load(Ordering::Relaxed),
                };
                entry.insert(flow.clone());
                (FlowSlot::Created(flow), Some(recent))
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
        let mut recency = lock(&self.recency);
        while let Some(mut recent) = recency.pop_front() {
            let Some(current) = self.flows.get(&recent.id) else {
                continue;
            };
            if !std::ptr::eq(Arc::as_ptr(&*current), recent.flow.as_ptr()) {
                continue;
            }
            let active = current.last_active.load(Ordering::Relaxed);
            drop(current);
            if active != recent.seen {
                recent.seen = active;
                recency.push_back(recent);
                continue;
            }
            drop(recency);
            if let Some((flow, old_phase)) = self.take_flow(&recent.id, recent.flow.as_ptr()) {
                flow.finish_retire(old_phase);
            }
            return;
        }
    }

    pub(super) fn forget_departed(&self) {
        lock(&self.recency).retain(|recent| recent.flow.strong_count() > 0);
    }
}

struct Recent {
    id: FlowId,
    flow: Weak<Flow>,
    seen: u32,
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
        deliver(inner, &known, payload, reply);
        lease.keep(id, known);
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
    flow: &Arc<Flow>,
    payload: UdpPayload<'_>,
    reply: &Arc<dyn UdpReply>,
) {
    let now = inner.nat.now();
    flow.last_active.store(now, Ordering::Relaxed);
    let Some(ready) = flow.snapshot() else {
        return;
    };
    if let Some((session, target)) = ready {
        session.update_reply(reply);
        send(inner, &session, payload, &target);
        return;
    }
    let mut pending = lock(&flow.pending);
    let Some(ready) = flow.snapshot() else {
        return;
    };
    if let Some((session, target)) = ready {
        drop(pending);
        session.update_reply(reply);
        send(inner, &session, payload, &target);
        return;
    }
    let wake = pending.sniff.feed(payload.as_slice());
    if pending.queue.len() < PENDING_CAPACITY {
        pending.queue.push_back(Queued::unsent(payload.as_slice()));
    }
    drop(pending);
    if wake {
        flow.sniffed.notify_one();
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
    let mut state = FlowState::new(meta);
    if !state.valid() {
        tracing::warn!(
            "[Metadata] not valid: {} --> {}",
            state.meta.src,
            state.meta.dst
        );
        return;
    }
    let mut handled = state.clone();
    if let Err(err) = pre_handle(&mut handled, &runtime.dns) {
        tracing::debug!("[Metadata PreHandle] error: {err}");
        return;
    }
    if let Some(slot) = inner.interceptor.load_full()
        && slot.0.drop_quic(&handled.intercept())
    {
        return;
    }

    let plan = runtime
        .sniffer
        .enabled()
        .then(|| runtime.sniffer.plan_udp(&state.sniff_target()))
        .flatten();
    let epoch = CloseEpoch::capture(inner);
    let now = inner.nat.now();
    let slot = inner.nat.get_or_create_flow(id.clone(), move || {
        let sniff = plan.map_or(SniffState::Idle, |plan| SniffState::Waiting {
            sniffer: plan.into_sniffer(),
            deadline: Instant::now() + QUIC_WAIT,
        });
        Flow::new(now, sniff)
    });
    let (flow, created) = match slot {
        FlowSlot::Existing(flow) => (flow, false),
        FlowSlot::Created(flow) => (flow, true),
    };
    deliver(inner, &flow, payload, &reply);
    if created {
        start_scanner(inner);
        let (inner_t, flow_t, id_t) = (inner.clone(), flow.clone(), id.clone());
        let task = establish(inner_t, runtime, flow_t, id_t, state, reply, epoch);
        if !inner.tasks.spawn_to_end(task) {
            inner.nat.retire_flow_instance(&id, &flow);
        }
    }
}

pub(super) async fn establish(
    inner: Arc<Inner>,
    runtime: Arc<Runtime>,
    flow: Arc<Flow>,
    id: FlowId,
    mut state: FlowState,
    reply: Arc<dyn UdpReply>,
    epoch: CloseEpoch,
) {
    let closes = epoch.closes;
    let set_up = async {
        finish_sniffing(&flow, &mut state).await;
        if !matches!(*read(&flow.phase), FlowPhase::Setting) {
            return Ok(());
        }
        let _ = pre_handle(&mut state, &runtime.dns);
        connect(&inner, &runtime, &flow, &id, &mut state, reply, closes).await
    };
    let res = until_cancelled(&epoch.closing, set_up).await;
    if !matches!(res, Some(Ok(()))) {
        if let Some(Err(err)) = res {
            tracing::debug!(
                "[UDP] {} --> {} failed: {err}",
                state.source_detail(),
                state.remote_text()
            );
        }
        inner.nat.retire_flow_instance(&id, &flow);
    }
}

pub(super) async fn finish_sniffing(flow: &Flow, state: &mut FlowState) {
    let notified = flow.sniffed.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    let deadline = match &lock(&flow.pending).sniff {
        SniffState::Waiting { sniffer, deadline } if !sniffer.finished() => Some(*deadline),
        _ => None,
    };
    if let Some(deadline) = deadline
        && Instant::now() < deadline
    {
        let _ = timeout_at(deadline, notified).await;
    }
    let outcome = lock(&flow.pending).sniff.finish();
    if let Some(outcome) = outcome {
        outcome.apply(&mut state.sniff_target());
    }
}

pub(super) fn bind_flow_to_session(
    flow: &Arc<Flow>,
    id: &FlowId,
    session: &Arc<Session>,
    target: &Address,
    reply: &Arc<dyn UdpReply>,
) -> Option<CancellationToken> {
    let _occupant;
    let mut phase = write(&flow.phase);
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
    flows.insert(id.clone(), Arc::downgrade(flow));
    drop(guard);
    if let (Some(origin), Some(ip)) = (id.dst.ip(), target.ip()) {
        session.map_target(unmap(ip), unmap(origin));
    }
    session.update_reply(reply);
    let cancel = CancellationToken::new();
    *phase = FlowPhase::Bound(FlowBinding(session.clone(), id.clone()), cancel.clone());
    Some(cancel)
}

pub(super) async fn connect(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    flow: &Arc<Flow>,
    id: &FlowId,
    state: &mut FlowState,
    reply: Arc<dyn UdpReply>,
    closes: u64,
) -> io::Result<()> {
    let live = inner.live();
    let decision = route(state, runtime, &live, Touch::Yes)
        .await
        .inspect_err(|err| {
            tracing::warn!("[UDP] Parse metadata failed: {err}");
        })?;

    let (target, queries) =
        concord_common::query_trail::traced(resolve_target(runtime, state, &decision)).await;
    state.note_queries(queries);
    let target = target?;
    let spec = session::SessionSpec {
        state,
        conn: id.conn,
        decision: &decision,
        reply: &reply,
        target: &target,
        closes,
    };
    let session = session_for(inner, runtime, &spec).await?;

    let Some(flush_cancel) = bind_flow_to_session(flow, id, &session, &target, &reply) else {
        return Err(io::ErrorKind::ConnectionAborted.into());
    };
    if !flush_pending(inner, flow, session, target, &flush_cancel).await {
        return Err(io::ErrorKind::ConnectionAborted.into());
    }
    Ok(())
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
pub(super) async fn flush_pending(
    inner: &Arc<Inner>,
    flow: &Flow,
    session: Arc<Session>,
    target: Address,
    flush_cancel: &CancellationToken,
) -> bool {
    loop {
        let batch = {
            let _replaced;
            let mut pending = lock(&flow.pending);
            if pending.queue.is_empty() {
                let mut phase = write(&flow.phase);
                let FlowPhase::Bound(b, _) = &mut *phase else {
                    return false;
                };
                let next = FlowPhase::Ready(target, FlowBinding(b.0.clone(), b.1.clone()));
                _replaced = std::mem::replace(&mut *phase, next);
                return true;
            }
            if !matches!(*read(&flow.phase), FlowPhase::Bound(..)) {
                return false;
            }
            std::mem::take(&mut pending.queue)
        };
        for queued in batch {
            let mut packet = queued.into_packet();
            let bytes = packet.len() as u64;
            let send = send_packet(&*session.inner, &mut packet, &target);
            let Some(res) = until_cancelled(flush_cancel, send).await else {
                return false;
            };
            if res.is_ok() {
                session.registration.tracked().uploaded(bytes);
            }
        }
        session
            .last_active
            .store(inner.nat.now(), Ordering::Relaxed);
    }
}
