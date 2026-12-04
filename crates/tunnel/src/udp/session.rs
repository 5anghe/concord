use std::pin::pin;

use concord_net::LoopbackGuard;
use dashmap::mapref::entry::Entry;

use super::assoc::AssocAdmit;
use super::gate::AssocGate;
use super::recv::{ReplyGate, start_receiving};
use super::*;
use crate::table::Owner;
use crate::target::Via;

enum SendMode {
    Plain,
    Assoc(Arc<AssocGate>),
}

pub(super) struct SessionSpec<'a> {
    pub(super) state: &'a FlowState,
    pub(super) conn: u64,
    pub(super) decision: &'a Decision,
    pub(super) reply: &'a Arc<dyn UdpReply>,
    pub(super) target: SocketAddr,
    pub(super) via: Via,
    pub(super) closes: u64,
    /// When the attempt that made the spec runs out.
    pub(super) deadline: Instant,
}

pub(super) fn aborted() -> io::Error {
    io::ErrorKind::ConnectionAborted.into()
}

fn session_key(spec: &SessionSpec<'_>) -> SessionKey {
    let (state, conn, decision) = (spec.state, spec.conn, spec.decision);
    let multi = decision.leaf.multi_destination_udp();
    let exit = match spec.via {
        Via::Device => Exit::Device {
            v6: spec.target.is_ipv6(),
        },
        Via::Leaf => Exit::Leaf,
        Via::Tailscale => Exit::Tailscale,
    };
    SessionKey {
        src: nat_src(state.meta.src, conn),
        conn,
        outbound: Arc::as_ptr(&decision.leaf).cast::<()>() as usize,
        exit,
        dst: (!multi).then(|| state.meta.dst.clone()),
    }
}

/// A session to be made, with the key made once from the decision it borrows.
pub(super) struct Keyed<'a> {
    spec: &'a SessionSpec<'a>,
    key: SessionKey,
}

impl<'a> Keyed<'a> {
    pub(super) fn of(spec: &'a SessionSpec<'a>) -> Self {
        let key = session_key(spec);
        Keyed { spec, key }
    }

    pub(super) fn key(&self) -> &SessionKey {
        &self.key
    }
}

pub(super) async fn session_for(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    spec: &SessionSpec<'_>,
) -> io::Result<Arc<Session>> {
    let keyed = Keyed::of(spec);
    let key = keyed.key();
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
        timeout_at(spec.deadline, wait.cancelled())
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
    };
    let associated = match associate(inner, runtime, spec).await {
        Ok(session) => session,
        Err(AssociateError::PreDial(err)) => return Err(err),
        Err(AssociateError::Dial(err)) => {
            inner
                .table
                .flush_to(queue_dial_failed(inner, runtime, spec, &err, None));
            return Err(err);
        }
    };
    let wire = PendingWire::new(associated);
    let session = create_deferred(inner, keyed, SessionOwner::Plain, wire).ok_or_else(aborted)?;
    start_receiving(inner, &session, ReplyGate::Plain);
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

pub(super) struct PendingWire(Option<Arc<dyn PacketSession>>);

impl PendingWire {
    pub(super) fn new(wire: Arc<dyn PacketSession>) -> Self {
        Self(Some(wire))
    }
}

impl Drop for PendingWire {
    fn drop(&mut self) {
        if let Some(wire) = self.0.take() {
            wire.close();
        }
    }
}

pub(super) fn create_deferred(
    inner: &Arc<Inner>,
    keyed: Keyed<'_>,
    owner: SessionOwner,
    mut wire: PendingWire,
) -> Option<Arc<Session>> {
    let Keyed { spec, key } = keyed;
    let (state, decision, reply) = (spec.state, spec.decision, spec.reply);
    let leaf = &decision.leaf;
    tracing::info!("{}", decision.match_text(state, &inner.live()));

    let destination = server_host(&leaf.info().addr);
    let record = new_record(state, decision, destination, Some(spec.target.ip()));
    let registration = inner.table.register_since_deferred(record, spec.closes)?;
    let reply = SessionReply::open(reply);
    let now = inner.nat.now();
    Some(Arc::new(Session {
        owner,
        key,
        _leaf: Arc::downgrade(leaf),
        inner: wire.0.take().expect("the new session takes the wire once"),
        registration,
        reply,
        first_target: spec.target,
        restore: Restores::default(),
        flows: Mutex::new(Some(HashMap::new())),
        last_active: AtomicU32::new(now),
        overflow: Overflow::default(),
        ended: AtomicBool::new(false),
        replies: Mutex::new(None),
    }))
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

/// Only `Dial`, the outbound failing to associate, is reported as a failed connection.
#[derive(Debug)]
pub(super) enum AssociateError {
    PreDial(io::Error),
    Dial(io::Error),
}

impl From<io::Error> for AssociateError {
    fn from(err: io::Error) -> Self {
        Self::PreDial(err)
    }
}

pub(super) async fn associate(
    inner: &Arc<Inner>,
    runtime: &Runtime,
    spec: &SessionSpec<'_>,
) -> Result<Arc<dyn PacketSession>, AssociateError> {
    let (state, leaf) = (spec.state, &spec.decision.leaf);
    let deadline = spec.deadline;
    if spec.via == Via::Device {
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
    let hint = Address::Socket(spec.target);
    let associating = spec.via.associate(leaf.as_ref(), &cx, &hint);
    let session = timeout_at(deadline, associating)
        .await
        .unwrap_or_else(|_| Err(io::Error::from(io::ErrorKind::TimedOut)))
        .map_err(AssociateError::Dial)?;
    state.timing.mark(ConnStep::DialEnd);
    Ok(session)
}

pub(super) fn queue_dial_failed(
    inner: &Inner,
    runtime: &Runtime,
    spec: &SessionSpec<'_>,
    err: &io::Error,
    owner: Option<Arc<dyn Owner>>,
) -> u64 {
    let (state, decision) = (spec.state, spec.decision);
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
    inner
        .table
        .queue_failed(owner, || failed_record(state, decision, err))
}

enum SendTicket<'a> {
    Plain,
    Assoc(AssocAdmit<'a>),
}

/// The fast path polls inline with a waker nobody listens to: a socket that is
/// ready costs no task, and one that is not hands the packet to `drain_overflow_mode`,
/// which polls with a real waker.
pub(super) fn send_plain(
    inner: &Arc<Inner>,
    session: &Arc<Session>,
    payload: UdpPayload<'_>,
    target: SocketAddr,
) {
    debug_assert!(matches!(session.owner, SessionOwner::Plain));
    session
        .last_active
        .store(inner.nat.now(), Ordering::Relaxed);
    if session.inner.batches() && idle(session) && stage(inner, session, payload.as_slice(), target)
    {
        return;
    }
    if is_staged(session) {
        flush_batch(inner);
    }
    send_unbatched(
        inner,
        session,
        payload,
        &Address::Socket(target),
        SendTicket::Plain,
    );
}

pub(super) fn send_assoc(
    session: &Arc<Session>,
    payload: UdpPayload<'_>,
    target: SocketAddr,
    admit: AssocAdmit<'_>,
) {
    debug_assert!(admit.owns(session));
    let inner = admit.inner();
    session
        .last_active
        .store(inner.nat.now(), Ordering::Relaxed);
    send_unbatched(
        inner,
        session,
        payload,
        &Address::Socket(target),
        SendTicket::Assoc(admit),
    );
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

/// The packets waiting for one drain task, and whether that task owns them.
#[derive(Default)]
pub(super) struct Overflow {
    pub(super) queue: Mutex<VecDeque<(Queued, Address)>>,
    /// Written only under `queue`.
    draining: AtomicBool,
}

impl Overflow {
    pub(super) fn idle(&self) -> bool {
        !self.draining.load(Ordering::Acquire)
    }

    /// True when the caller has to start the drain task.
    fn push(&self, packets: impl IntoIterator<Item = (Queued, Address)>) -> bool {
        let mut queue = lock(&self.queue);
        let before = queue.len();
        let room = OVERFLOW_CAPACITY.saturating_sub(before);
        queue.extend(packets.into_iter().take(room));
        queue.len() > before && !self.draining.swap(true, Ordering::AcqRel)
    }

    /// `None` ends the drain.
    fn pop(&self) -> Option<(Queued, Address)> {
        let mut queue = lock(&self.queue);
        let next = queue.pop_front();
        if next.is_none() {
            self.draining.store(false, Ordering::Release);
        }
        next
    }

    fn clear(&self) {
        let mut queue = lock(&self.queue);
        queue.clear();
        self.draining.store(false, Ordering::Release);
    }
}

/// A session that returned Pending holds that packet's half-sent state, so no other
/// packet may be polled while the drain task has one in flight.
pub(super) fn idle(session: &Session) -> bool {
    session.overflow.idle()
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
    if session.overflow.push(packets) {
        let task = drain_overflow_mode(inner.clone(), session.clone(), mode);
        inner.tasks.spawn_to_end(task);
    }
}

async fn drain_overflow_mode(inner: Arc<Inner>, session: Arc<Session>, mode: SendMode) {
    loop {
        if let SendMode::Assoc(gate) = &mode
            && !gate.is_open()
        {
            return session.overflow.clear();
        }
        let next = session.overflow.pop();
        let Some((queued, target)) = next else {
            return;
        };
        let mut packet = queued.into_packet();
        let bytes = packet.len() as u64;
        let sent = match &mode {
            SendMode::Assoc(g) => {
                match g.send_packet(&*session.inner, &mut packet, &target).await {
                    Some(res) => res,
                    None => return session.overflow.clear(),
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
    inner.nat.end_session(session);
}
