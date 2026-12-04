use concord_common::{Replies, ReplyOut, ReplySource};

use super::gate::{AssocGate, GateAdmit};
use super::*;

pub(super) type Answered = Option<(Address, u32, Option<Arc<Flow>>)>;

thread_local! {
    static RECEIVED: RefCell<RecvBatch> = RefCell::default();
}

pub(super) enum ReplyGate<G = Arc<AssocGate>> {
    Plain,
    Assoc(G),
}

impl ReplyGate {
    fn of(session: &Session) -> Option<Self> {
        Some(match &session.owner {
            SessionOwner::Plain => Self::Plain,
            SessionOwner::Assoc(owner) => Self::Assoc(owner.upgrade()?.gate.clone()),
        })
    }

    fn round(&self) -> Option<ReplyGate<GateAdmit<'_>>> {
        match self {
            Self::Plain => Some(ReplyGate::Plain),
            Self::Assoc(gate) => gate.try_admit().map(ReplyGate::Assoc),
        }
    }
}

impl ReplyGate<GateAdmit<'_>> {
    /// The round keeps close waiting; each packet still needs permission after a callback.
    fn deliver<T>(&self, operation: impl FnOnce() -> T) -> Option<T> {
        match self {
            Self::Assoc(ticket) if !ticket.allows_next() => None,
            _ => Some(operation()),
        }
    }
}

pub(super) fn start_receiving(inner: &Arc<Inner>, session: &Arc<Session>, gate: ReplyGate) {
    if !adopt(inner, session, &session.reply.load(), gate) {
        inner
            .tasks
            .spawn_to_end(receive_loop(inner.clone(), session.clone()));
    }
}

pub(super) async fn receive_loop(inner: Arc<Inner>, session: Arc<Session>) {
    let tracked = session.registration.tracked().clone();
    let cancel = tracked.record.cancel.clone();
    let mut answered: Answered = None;
    if session.inner.recv_batches() {
        receive_batches(&inner, &session, &tracked, &cancel, &mut answered).await;
    } else {
        loop {
            let (packet, from) = tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                received = recv_packet(&*session.inner) => match received {
                    Ok(received) => received,
                    Err(err) => {
                        session.end(ConnEnd::of_error(&err));
                        break;
                    }
                },
            };
            let from = arrived(
                &inner,
                &session,
                &tracked,
                &mut answered,
                packet.len(),
                &from,
            );
            if !write_back(&session, &cancel, &packet, &from).await {
                break;
            }
        }
    }
    session.close();
    inner.nat.end_session(&session);
}

/// The batch belongs to the worker thread and cannot be held across an await, so each poll
/// writes back what one receive took while the reply accepts it, and copies out whatever
/// follows a reply that is not ready.
pub(super) async fn receive_batches(
    inner: &Inner,
    session: &Session,
    tracked: &Arc<Tracked>,
    cancel: &CancellationToken,
    answered: &mut Answered,
) {
    loop {
        let took = tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            took = poll_fn(|cx| take_batch(cx, inner, session, tracked, answered)) => took,
        };
        let Some(backlog) = took else {
            return;
        };
        for (packet, from) in backlog {
            if !write_back(session, cancel, &packet, &from).await {
                return;
            }
        }
    }
}

/// `None` when the session can no longer receive or its client is gone.
pub(super) fn take_batch(
    cx: &mut Context<'_>,
    inner: &Inner,
    session: &Session,
    tracked: &Arc<Tracked>,
    answered: &mut Answered,
) -> Poll<Option<Vec<(PacketBuf, Address)>>> {
    if tracked.record.is_closed() {
        return Poll::Ready(None);
    }
    let Some(gate) = ReplyGate::of(session) else {
        return Poll::Ready(None);
    };
    // Dropping the last ticket may run teardown callbacks, after the scratch borrow ends.
    let Some(round) = gate.round() else {
        return Poll::Ready(None);
    };
    RECEIVED.with_borrow_mut(|batch| {
        match session.inner.poll_recv_batch(cx, batch) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => {
                session.end(ConnEnd::of_error(&err));
                return Poll::Ready(None);
            }
            Poll::Ready(Ok(())) => {}
        }
        let reply = session.reply.load();
        let mut backlog = Vec::new();
        for (payload, from) in batch.iter() {
            if tracked.record.is_closed() {
                return Poll::Ready(None);
            }
            let from = arrived(
                inner,
                session,
                tracked,
                answered,
                payload.len(),
                &Address::from(from),
            );
            if backlog.is_empty() {
                let mut try_cx = Context::from_waker(std::task::Waker::noop());
                match round.deliver(|| reply.poll_write_back(&mut try_cx, payload, &from)) {
                    Some(Poll::Ready(result)) => {
                        if !delivered(session, result) {
                            return Poll::Ready(None);
                        }
                        continue;
                    }
                    Some(Poll::Pending) => {}
                    None => return Poll::Ready(None),
                }
            }
            let mut packet = PacketBuf::take();
            packet.extend_from_slice(payload);
            backlog.push((packet, from));
        }
        Poll::Ready(Some(backlog))
    })
}

/// Records a datagram from `from` and returns the address to answer the client from.
pub(super) fn arrived(
    inner: &Inner,
    session: &Session,
    tracked: &Arc<Tracked>,
    answered: &mut Answered,
    len: usize,
    from: &Address,
) -> Address {
    let now = inner.nat.now();
    note_received(session, tracked, now, len as u64);
    answer_from(session, answered, now, from)
}

fn note_received(session: &Session, tracked: &Arc<Tracked>, now: u32, bytes: u64) {
    session.last_active.store(now, Ordering::Relaxed);
    tracked.downloaded(bytes);
}

/// The address to answer the client from, keeping the flow it answers alive.
fn answer_from(session: &Session, answered: &mut Answered, now: u32, from: &Address) -> Address {
    let from = session.restored(from);
    let stale = answered
        .as_ref()
        .is_none_or(|(known, since, _)| *known != from || now != *since);
    if stale {
        let flow = answered_flow(session, &from);
        *answered = Some((from.clone(), now, flow));
    }
    if let Some((_, _, Some(flow))) = answered {
        flow.last_active.store(now, Ordering::Relaxed);
    }
    from
}

/// False when the client is gone or the session was cancelled.
pub(super) async fn write_back(
    session: &Session,
    cancel: &CancellationToken,
    packet: &PacketBuf,
    from: &Address,
) -> bool {
    let Some(gate) = ReplyGate::of(session) else {
        return false;
    };
    let reply = session.reply.load();
    if matches!(gate, ReplyGate::Plain)
        && !session.inner.recv_batches()
        && !cancel.is_cancelled()
        && let Poll::Ready(result) = reply.poll_write_back(
            &mut Context::from_waker(Waker::noop()),
            packet.as_slice(),
            from,
        )
    {
        return delivered(session, result);
    }
    let write = async { delivered(session, reply.write_back(packet.as_slice(), from).await) };
    let written = match gate {
        ReplyGate::Plain => until_cancelled(cancel, write).await,
        ReplyGate::Assoc(gate) => until_cancelled(cancel, gate.admitted(write))
            .await
            .flatten(),
    };
    written == Some(true)
}

/// False when a failed write means the client is gone.
fn delivered(session: &Session, result: io::Result<()>) -> bool {
    let Err(err) = result else { return true };
    tracing::debug!("[UDP] reply to the client failed: {err}");
    if is_gone(&err) {
        if !session.registration.tracked().record.cancel.is_cancelled() {
            session.end(ConnEnd::new(EndReason::Local));
        }
        return false;
    }
    true
}

/// The flow a reply from `from` answers, read only from this session's own index.
pub(super) fn answered_flow(session: &Session, from: &Address) -> Option<Arc<Flow>> {
    let id = FlowId {
        src: session.key.src,
        conn: session.key.conn,
        dst: from.clone(),
    };
    let guard = lock(&session.flows);
    let flows = guard.as_ref()?;
    if let Some(flow) = flows.get(&id) {
        return flow.upgrade();
    }
    if flows.len() == 1 {
        return flows.values().next().and_then(Weak::upgrade);
    }
    None
}

/// Hands the session's receiving to its reply writer when the session receives in batches and
/// the writer takes it; false leaves it to [`receive_loop`].
pub(super) fn adopt(
    inner: &Arc<Inner>,
    session: &Arc<Session>,
    reply: &Arc<dyn UdpReply>,
    gate: ReplyGate,
) -> bool {
    if !session.inner.recv_batches() {
        return false;
    }
    let source = Arc::new(Adopted {
        inner: inner.clone(),
        gate,
        session: session.clone(),
        tracked: session.registration.tracked().clone(),
        answered: Mutex::new(None),
        armed: AtomicBool::new(true),
    });
    if reply.adopt(source.clone()).is_err() {
        source.armed.store(false, Ordering::Release);
        return false;
    }
    inner
        .tasks
        .spawn_to_end(end_adopted(inner.clone(), session.clone()));
    true
}

/// An adopted session has no receive task to notice that it was closed, so this waits for that
/// and ends it, waking the writer to drop its source.
async fn end_adopted(inner: Arc<Inner>, session: Arc<Session>) {
    let cancel = session.registration.tracked().record.cancel.clone();
    cancel.cancelled().await;
    inner.nat.end_session(&session);
    session.wake_replies();
}

/// A session whose reply writer receives its datagrams.
pub(super) struct Adopted {
    inner: Arc<Inner>,
    /// An association's round holds a ticket, so its close waits the round out.
    gate: ReplyGate,
    session: Arc<Session>,
    tracked: Arc<Tracked>,
    answered: Mutex<Answered>,
    /// Cleared when the writer refused it, so dropping it then leaves the session open.
    armed: AtomicBool,
}

impl ReplySource for Adopted {
    fn poll_replies(&self, cx: &mut Context<'_>, out: &mut dyn ReplyOut) -> Poll<Replies> {
        let session = &self.session;
        {
            let mut waker = lock(&session.replies);
            if !waker
                .as_ref()
                .is_some_and(|known| known.will_wake(cx.waker()))
            {
                *waker = Some(cx.waker().clone());
            }
        }
        if session.ended.load(Ordering::Acquire) || self.tracked.record.cancel.is_cancelled() {
            return Poll::Ready(Replies::Ended);
        }
        let Some(round) = self.gate.round() else {
            return Poll::Ready(Replies::Ended);
        };
        RECEIVED.with_borrow_mut(|batch| {
            let mut received = false;
            // To the first empty read: only that read leaves the waker with the socket, and a
            // writer told to poll again would come back through the scheduler to make it.
            loop {
                let room = out.room();
                if room == 0 {
                    return Poll::Ready(Replies::Received);
                }
                batch.limit(room);
                match session.inner.poll_recv_batch(cx, batch) {
                    Poll::Pending if received => return Poll::Ready(Replies::Drained),
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(_)) => {
                        session.close();
                        return Poll::Ready(Replies::Ended);
                    }
                    Poll::Ready(Ok(())) => {}
                }
                let now = self.inner.nat.now();
                let mut bytes = 0;
                let mut answered = lock(&self.answered);
                let open = batch.iter().all(|(payload, from)| {
                    round.deliver(|| {
                        bytes += payload.len() as u64;
                        let from = answer_from(session, &mut answered, now, &Address::from(from));
                        delivered(session, out.put(payload, &from))
                    }) == Some(true)
                });
                drop(answered);
                if !open {
                    session.close();
                }
                note_received(session, &self.tracked, now, bytes);
                if !open {
                    return Poll::Ready(Replies::Ended);
                }
                received = true;
            }
        })
    }

    fn watch(&self, watcher: &dyn concord_common::SocketWatcher) {
        self.session.inner.watch(watcher);
    }
}

impl Drop for Adopted {
    fn drop(&mut self) {
        if self.armed.load(Ordering::Acquire) {
            self.session.close();
        }
    }
}
