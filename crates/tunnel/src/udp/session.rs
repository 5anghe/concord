use std::pin::pin;

use concord_net::LoopbackGuard;
use dashmap::mapref::entry::Entry;

use super::assoc::{AssocAdmit, AssocGate};
use super::*;

enum SendMode {
    Plain,
    Assoc(Arc<AssocGate>),
}

pub(super) struct SessionSpec<'a> {
    pub(super) state: &'a FlowState,
    pub(super) conn: u64,
    pub(super) decision: &'a Decision,
    pub(super) reply: &'a Arc<dyn UdpReply>,
    pub(super) target: &'a Address,
    pub(super) closes: u64,
}

pub(super) fn aborted() -> io::Error {
    io::ErrorKind::ConnectionAborted.into()
}

pub(super) fn session_key(spec: &SessionSpec<'_>) -> SessionKey {
    let (state, conn, decision) = (spec.state, spec.conn, spec.decision);
    let multi = decision.leaf.multi_destination_udp();
    let v6 = if decision.leaf.info().kind.is_direct() {
        spec.target.ip().map(|ip| ip.is_ipv6())
    } else {
        None
    };
    SessionKey {
        src: nat_src(state.meta.src, conn),
        conn,
        outbound: Arc::as_ptr(&decision.leaf).cast::<()>() as usize,
        v6,
        dst: (!multi).then(|| state.meta.dst.clone()),
    }
}

pub(super) async fn session_for(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    spec: &SessionSpec<'_>,
) -> io::Result<Arc<Session>> {
    let key = session_key(spec);
    let guard = loop {
        let wait = match inner.nat.slots.entry(key.clone()) {
            Entry::Occupied(entry) => match entry.get() {
                SessionSlot::Ready(s) => return Ok(s.clone()),
                SessionSlot::Connecting(done) => done.clone(),
            },
            Entry::Vacant(entry) => {
                let done = Arc::new(CancellationToken::new());
                entry.insert(SessionSlot::Connecting(done.clone()));
                break PlainSlotGuard(Some((inner.clone(), key.clone(), done)));
            }
        };
        wait.cancelled().await;
    };
    let associated = match associate(inner, runtime, spec.state, spec.decision, spec.target).await {
        Ok(session) => session,
        Err(AssociateError::PreDial(err)) => return Err(err),
        Err(AssociateError::Dial(err)) => {
            report_dial_failed(inner, runtime, spec.state, spec.decision, &err);
            return Err(err);
        }
    };
    let session = match create_and_start_deferred(inner, spec, key, associated, SessionOwner::Plain)
    {
        Ok(session) => session,
        Err(socket) => {
            socket.close();
            return Err(aborted());
        }
    };
    #[cfg(test)]
    if let Some(hook) = lock(&inner.nat.before_plain_publish).take() {
        hook();
    }
    let published = guard.publish_once(session.clone());
    inner.table.announce_listed(session.registration.tracked());
    if !published {
        return Err(aborted());
    }
    Ok(session)
}

/// Owned exclusively by the single initializer that inserted `SessionSlot::Connecting`.
struct PlainSlotGuard(Option<(Arc<Inner>, SessionKey, Arc<CancellationToken>)>);

impl PlainSlotGuard {
    fn publish_once(mut self, session: Arc<Session>) -> bool {
        let (inner, key, done) = self.0.take().expect("PlainSlotGuard consumed once");
        let (prev, published) = match inner.nat.slots.entry(key) {
            Entry::Occupied(entry) if session.ended.load(Ordering::Acquire) => {
                (entry.remove(), false)
            }
            Entry::Occupied(mut entry) => (entry.insert(SessionSlot::Ready(session)), true),
            Entry::Vacant(_) => {
                unreachable!("sole Connecting owner holds slot until publish or drop")
            }
        };
        debug_assert!(matches!(prev, SessionSlot::Connecting(c) if Arc::ptr_eq(&c, &done)));
        done.cancel();
        published
    }
}

impl Drop for PlainSlotGuard {
    fn drop(&mut self) {
        let Some((inner, key, done)) = self.0.take() else {
            return;
        };
        inner.nat.slots.remove_if(
            &key,
            |_, slot| matches!(slot, SessionSlot::Connecting(c) if Arc::ptr_eq(c, &done)),
        );
        done.cancel();
    }
}

pub(super) fn create_and_start_deferred(
    inner: &Arc<Inner>,
    spec: &SessionSpec<'_>,
    key: SessionKey,
    associated: Arc<dyn PacketSession>,
    owner: SessionOwner,
) -> Result<Arc<Session>, Arc<dyn PacketSession>> {
    let (state, decision, reply, hint) = (spec.state, spec.decision, spec.reply, spec.target);
    let leaf = &decision.leaf;
    tracing::info!("{}", decision.match_text(state, &inner.live()));

    let record = new_record(state, decision, server_host(&leaf.info().addr));
    let Some(registration) = inner.table.register_since_deferred(record, spec.closes) else {
        return Err(associated);
    };
    let first_target = match *hint {
        Address::Socket(addr) => addr,
        Address::Domain(_, port) => {
            SocketAddr::new(state.dst_ip.unwrap_or(IpAddr::from([0, 0, 0, 0])), port)
        }
    };
    let (session_reply, reply) = SessionReply::open(reply);
    let now = inner.nat.now();
    let session = Arc::new(Session {
        owner,
        key,
        inner: associated,
        registration,
        reply: session_reply,
        first_target,
        restore: RwLock::new(HashMap::new()),
        has_restore: AtomicBool::new(false),
        flows: Mutex::new(Some(HashMap::new())),
        last_active: AtomicU32::new(now),
        overflow: Mutex::new(VecDeque::new()),
        overflow_len: AtomicUsize::new(0),
        sender_running: AtomicBool::new(false),
        ended: AtomicBool::new(false),
        replies: Mutex::new(None),
    });
    if !adopt(inner, &session, &reply) {
        let spawned = inner
            .tasks
            .spawn_to_end(receive_loop(inner.clone(), session.clone()));
        debug_assert!(spawned, "UDP session setup runs inside an active runtime");
    }
    Ok(session)
}

pub(super) fn check_loopback(
    loopback: &LoopbackGuard,
    is_local_ip: impl FnOnce(IpAddr) -> bool,
    meta: &FlowMeta,
) -> io::Result<()> {
    if meta.inbound.tcp_carried {
        loopback.check_flow(meta.src, meta.arrived_at())
    } else {
        loopback.check_udp_source(meta.src, is_local_ip)
    }
}

pub(super) enum AssociateError {
    PreDial(io::Error),
    Dial(io::Error),
}

pub(super) async fn associate(
    inner: &Arc<Inner>,
    runtime: &Runtime,
    state: &FlowState,
    decision: &Decision,
    hint: &Address,
) -> Result<Arc<dyn PacketSession>, AssociateError> {
    let leaf = &decision.leaf;
    let deadline = Instant::now() + ASSOCIATE_TIMEOUT;
    if leaf.info().kind.is_direct() {
        check_loopback(
            &inner.loopback,
            |ip| runtime.platform.is_local_ip(ip),
            &state.meta,
        )
        .map_err(AssociateError::PreDial)?;
    }
    let env = runtime.env_for(state);
    let cx = state
        .dial_cx(&env, leaf.as_ref(), deadline)
        .map_err(AssociateError::PreDial)?
        .with_source(state.meta.src)
        .with_trace(Some(&state.timing));
    state.timing.mark(ConnStep::DialStart);
    let session = timeout_at(deadline, leaf.associate(&cx, hint))
        .await
        .unwrap_or_else(|_| Err(io::Error::from(io::ErrorKind::TimedOut)))
        .map_err(AssociateError::Dial)?;
    state.timing.mark(ConnStep::DialEnd);
    Ok(session)
}

pub(super) fn report_dial_failed(
    inner: &Inner,
    runtime: &Runtime,
    state: &FlowState,
    decision: &Decision,
    err: &io::Error,
) {
    runtime.outbounds.note_dial_failed(
        &decision.chain,
        decision.leaf.info().kind,
        concord_common::Network::Udp,
        err,
    );
    tracing::warn!(
        "[UDP] dial {} {} --> {} error: {err}",
        decision.dial_label(),
        state.source_detail(),
        state.remote_text()
    );
    inner.table.failed(|| failed_record(state, decision, err));
}

enum SendTicket<'a> {
    Plain,
    Assoc(AssocAdmit<'a>),
}

/// The fast path polls inline with a waker nobody listens to: a socket that is
/// ready costs no task, and one that is not hands the packet to `drain_overflow`,
/// which polls with a real waker.
pub(super) fn send_plain(
    inner: &Arc<Inner>,
    session: &Arc<Session>,
    payload: UdpPayload<'_>,
    target: &Address,
) {
    debug_assert!(matches!(session.owner, SessionOwner::Plain));
    session
        .last_active
        .store(inner.nat.now(), Ordering::Relaxed);
    if let Some(dst) = batch_target(session, target)
        && idle(session)
        && stage(inner, session, payload.as_slice(), dst)
    {
        return;
    }
    if is_staged(session) {
        flush_batch(inner);
    }
    send_unbatched(inner, session, payload, target, SendTicket::Plain);
}

pub(super) fn send_assoc(
    session: &Arc<Session>,
    payload: UdpPayload<'_>,
    target: &Address,
    admit: AssocAdmit<'_>,
) {
    debug_assert!(admit.owns(session));
    let inner = admit.inner();
    session
        .last_active
        .store(inner.nat.now(), Ordering::Relaxed);
    send_unbatched(inner, session, payload, target, SendTicket::Assoc(admit));
}

fn send_unbatched(
    inner: &Arc<Inner>,
    session: &Arc<Session>,
    payload: UdpPayload<'_>,
    target: &Address,
    ticket: SendTicket<'_>,
) {
    let mode = match &ticket {
        SendTicket::Plain => SendMode::Plain,
        SendTicket::Assoc(admit) => SendMode::Assoc(admit.gate().clone()),
    };
    let queued = if !idle(session) {
        Queued::unsent(payload.as_slice())
    } else {
        let mut packet = payload.into_packet();
        let bytes = packet.len() as u64;
        match poll_inline(|cx| session.inner.poll_send(cx, &mut packet, target)) {
            Poll::Ready(Ok(())) => {
                drop(ticket);
                session.registration.tracked().uploaded(bytes);
                return;
            }
            Poll::Ready(Err(err)) => {
                drop(ticket);
                send_failed(inner, session, target, &err);
                return;
            }
            Poll::Pending => Queued::Polled(packet),
        }
    };
    enqueue_mode(inner, session, mode, [(queued, target.clone())]);
}

/// Polls a send once from the reader's call, with no waker. Tokio's cooperative budget does not
/// apply: a spent budget returns `Pending` as a full socket does, nothing polls this again, and
/// the datagram would go to the overflow task for no reason.
pub(super) fn poll_inline<T>(poll: impl FnMut(&mut Context<'_>) -> Poll<T>) -> Poll<T> {
    let mut cx = Context::from_waker(Waker::noop());
    pin!(tokio::task::coop::unconstrained(poll_fn(poll))).poll(&mut cx)
}

/// A session that returned Pending holds that packet's half-sent state, so no other
/// packet may be polled while the drain task has one in flight.
pub(super) fn idle(session: &Session) -> bool {
    session.overflow_len.load(Ordering::Acquire) == 0
        && !session.sender_running.load(Ordering::Acquire)
}

pub(super) fn enqueue(
    inner: &Arc<Inner>,
    session: &Arc<Session>,
    packets: impl IntoIterator<Item = (Queued, Address)>,
) {
    enqueue_mode(inner, session, SendMode::Plain, packets);
}

fn enqueue_mode(
    inner: &Arc<Inner>,
    session: &Arc<Session>,
    mode: SendMode,
    packets: impl IntoIterator<Item = (Queued, Address)>,
) {
    let mut overflow = lock(&session.overflow);
    let before = overflow.len();
    for packet in packets {
        if overflow.len() >= OVERFLOW_CAPACITY {
            break;
        }
        overflow.push_back(packet);
    }
    if overflow.len() == before {
        return;
    }
    session
        .overflow_len
        .store(overflow.len(), Ordering::Release);
    drop(overflow);
    if !session.sender_running.swap(true, Ordering::AcqRel) {
        let task = drain_overflow_mode(inner.clone(), session.clone(), mode);
        if !inner.tasks.spawn_to_end(task) {
            clear_overflow(session);
        }
    }
}

#[cfg(test)]
pub(super) async fn drain_plain_overflow(inner: Arc<Inner>, session: Arc<Session>) {
    drain_overflow_mode(inner, session, SendMode::Plain).await;
}

async fn drain_overflow_mode(inner: Arc<Inner>, session: Arc<Session>, mode: SendMode) {
    loop {
        if let SendMode::Assoc(gate) = &mode
            && !gate.is_open()
        {
            return clear_overflow(&session);
        }
        let next = {
            let mut overflow = lock(&session.overflow);
            let next = overflow.pop_front();
            session
                .overflow_len
                .store(overflow.len(), Ordering::Release);
            if next.is_none() {
                session.sender_running.store(false, Ordering::Release);
            }
            next
        };
        let Some((queued, target)) = next else {
            return;
        };
        let mut packet = queued.into_packet();
        let bytes = packet.len() as u64;
        let sent = match &mode {
            SendMode::Assoc(g) => {
                match g.send_packet(&*session.inner, &mut packet, &target).await {
                    Some(res) => res,
                    None => return clear_overflow(&session),
                }
            }
            SendMode::Plain => send_packet(&*session.inner, &mut packet, &target).await,
        };
        match sent {
            Ok(()) => session.registration.tracked().uploaded(bytes),
            Err(err) if send_failed(&inner, &session, &target, &err) => return,
            Err(_) => {}
        }
    }
}

fn clear_overflow(session: &Session) {
    let mut overflow = lock(&session.overflow);
    overflow.clear();
    session.overflow_len.store(0, Ordering::Release);
    session.sender_running.store(false, Ordering::Release);
}

/// Logs a failed send and retires the session when its socket is gone; true when it did.
pub(super) fn send_failed(
    inner: &Inner,
    session: &Session,
    target: impl std::fmt::Display,
    err: &io::Error,
) -> bool {
    tracing::debug!("[UDP] send to {target} failed: {err}");
    if !is_gone(err) {
        return false;
    }
    session.end(ConnEnd::of_error(err));
    retire(inner, session);
    true
}

pub(super) fn is_gone(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe | io::ErrorKind::NotConnected
    )
}

/// The receive loop is parked on the dead session and only wakes on cancel, so the
/// next packet must not find this session in the table.
pub(super) fn retire(inner: &Inner, session: &Session) {
    forget_round_flow();
    session.close();
    end_session(inner, session);
}

/// Runs once, whichever of the session's closers gets here first.
pub(super) fn end_session(inner: &Inner, session: &Session) {
    if session.ended.swap(true, Ordering::AcqRel) {
        return;
    }
    inner.nat.drop_session(session);
}
