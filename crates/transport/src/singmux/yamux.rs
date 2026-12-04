use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use concord_common::sync::lock;
use concord_common::{BoxRead, BoxStream, Tasks};
use futures_util::future::BoxFuture;
use futures_util::task::AtomicWaker;
use tokio::io::AsyncReadExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

mod deadline;
mod stream;

use self::deadline::AckDeadlines;
use self::stream::YamuxStream;
use super::MuxSession;
use super::inbox::{Inbox, write_frames};
use crate::http1::invalid;

const TYPE_DATA: u8 = 0;
const TYPE_WINDOW_UPDATE: u8 = 1;
const TYPE_PING: u8 = 2;
const TYPE_GO_AWAY: u8 = 3;
const FLAG_SYN: u16 = 1;
const FLAG_ACK: u16 = 2;
const FLAG_FIN: u16 = 4;
const FLAG_RST: u16 = 8;
const PEER_ASSUMED_WINDOW: u32 = 256 * 1024;
const RECV_WINDOW: u32 = 256 * 1024;
const MAX_MESSAGE: u32 = 64 * 1024 - 12;
/// hashicorp/yamux's `KeepAliveInterval` and `ConnectionWriteTimeout` (`mux.go:66-67`).
const KEEPALIVE: Duration = Duration::from_secs(30);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const QUEUE: usize = 64;
/// hashicorp/yamux's `AcceptBacklog` (`mux.go:64`): a peer's SYN past it is reset
/// (`session.go:704-714`), and an open of this end's past it waits (`:169-174`).
const ACCEPT_BACKLOG: usize = 256;
/// metacubex/yamux `dd5f17c0` `mux.go:77` `MaxIncomingStreams`, which hashicorp/yamux lacks: a SYN
/// past this many open streams is reset.
pub const MAX_INCOMING_STREAMS: usize = 1000;
const GO_AWAY_NORMAL: u32 = 0;
const GO_AWAY_PROTOCOL_ERROR: u32 = 1;
/// sing-mux's `StreamOpenTimeout`, its `TCPTimeout` (`session.go:148`, `protocol.go:30`).
const STREAM_TIMEOUT: Duration = super::DEFAULT_TCP_TIMEOUT;

fn header(kind: u8, flags: u16, sid: u32, length: u32) -> Vec<u8> {
    let [f0, f1] = flags.to_be_bytes();
    let [s0, s1, s2, s3] = sid.to_be_bytes();
    let [l0, l1, l2, l3] = length.to_be_bytes();
    vec![0, kind, f0, f1, s0, s1, s2, s3, l0, l1, l2, l3]
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Half {
    Open,
    /// The local FIN is waiting for a sender to queue it.
    Closing,
    Closed,
}

#[derive(Clone, Copy)]
enum End {
    Live {
        local: Half,
        remote_open: bool,
    },
    /// The error reported to later writes.
    Gone(io::ErrorKind),
}

struct Flow {
    credit: u32,
    buffered: u32,
    end: End,
    /// Held while a stream this end opened is in the table and the peer has not acknowledged it.
    syn_slot: Option<OwnedSemaphorePermit>,
}

impl Flow {
    fn release_syn_slot(&mut self) {
        self.syn_slot = None;
    }

    fn write_error(&self) -> Option<io::ErrorKind> {
        match self.end {
            End::Live {
                local: Half::Open, ..
            } => None,
            End::Live { .. } => Some(io::ErrorKind::BrokenPipe),
            End::Gone(kind) => Some(kind),
        }
    }
}

struct Entry {
    sid: u32,
    inbox: Inbox,
    send_window: AtomicU32,
    send_waker: AtomicWaker,
    flow: Mutex<Flow>,
}

impl Entry {
    fn new(sid: u32, syn_slot: Option<OwnedSemaphorePermit>) -> Self {
        Self {
            sid,
            inbox: Inbox::default(),
            send_window: AtomicU32::new(PEER_ASSUMED_WINDOW),
            send_waker: AtomicWaker::new(),
            flow: Mutex::new(Flow {
                credit: RECV_WINDOW,
                buffered: 0,
                end: End::Live {
                    local: Half::Open,
                    remote_open: true,
                },
                syn_slot,
            }),
        }
    }

    fn after_fin(&self, local: Half, remote_open: bool) -> End {
        if local == Half::Closed && !remote_open && self.inbox.finned() {
            End::Gone(io::ErrorKind::BrokenPipe)
        } else {
            End::Live { local, remote_open }
        }
    }
}

struct Core {
    streams: Mutex<HashMap<u32, Arc<Entry>>>,
    next_id: AtomicU32,
    /// hashicorp/yamux's `synCh` (`session.go:107`, `:169-174`): an open waits for a place.
    syn_slots: Arc<Semaphore>,
    tx: mpsc::Sender<Vec<u8>>,
    /// Ends the session's tasks, and with them the connection.
    stop: CancellationToken,
    /// The peer has said it takes no more streams; those open carry on.
    remote_go_away: AtomicBool,
    acks: AckDeadlines,
    /// The keepalive ping awaiting its acknowledgement.
    ping: Mutex<Option<(u32, oneshot::Sender<()>)>>,
    tasks: Tasks,
    /// Where a peer's SYN goes on a session that serves; None on one that only opens.
    accept: Mutex<Option<mpsc::Sender<BoxStream>>>,
}

impl Core {
    /// A closed session takes no more opens, which `syn_slots` records.
    fn is_closed(&self) -> bool {
        self.syn_slots.is_closed()
    }

    fn close(&self) {
        let streams = {
            let mut streams = lock(&self.streams);
            self.syn_slots.close();
            std::mem::take(&mut *streams)
        };
        self.stop.cancel();
        self.acks.clear();
        lock(&self.accept).take();
        for entry in streams.values() {
            entry
                .inbox
                .fail(io::ErrorKind::BrokenPipe, "yamux session closed");
            let mut flow = lock(&entry.flow);
            if !matches!(flow.end, End::Gone(_)) {
                flow.end = End::Gone(io::ErrorKind::ConnectionReset);
            }
            flow.release_syn_slot();
            drop(flow);
            entry.send_waker.wake();
        }
    }

    /// Enters a stream into the table, unless the session has closed or, for one the peer
    /// opened, already holds [`MAX_INCOMING_STREAMS`].
    fn register(&self, sid: u32, opened: Opened) -> Admission {
        let mut streams = lock(&self.streams);
        let full = streams.len() >= MAX_INCOMING_STREAMS;
        let std::collections::hash_map::Entry::Vacant(place) = streams.entry(sid) else {
            return Admission::Duplicate;
        };
        let syn_slot = match opened {
            _ if self.is_closed() => return Admission::Refused,
            Opened::Here(slot) => Some(slot),
            Opened::ByPeer if full => return Admission::Refused,
            Opened::ByPeer => None,
        };
        let entry = Arc::new(Entry::new(sid, syn_slot));
        place.insert(entry.clone());
        Admission::Taken(entry)
    }

    /// Takes a stream out of the table, freeing its place whether or not it was acknowledged
    /// (hashicorp/yamux `closeStream`, `session.go:721-731`). Leaves a stream the peer has
    /// opened since under the same id.
    fn remove(&self, entry: &Arc<Entry>) {
        let mut streams = lock(&self.streams);
        if streams
            .get(&entry.sid)
            .is_some_and(|held| Arc::ptr_eq(held, entry))
        {
            streams.remove(&entry.sid);
            drop(streams);
            lock(&entry.flow).release_syn_slot();
        }
    }

    fn send_detached(&self, frame: Vec<u8>) {
        if let Err(mpsc::error::TrySendError::Full(frame)) = self.tx.try_send(frame) {
            let tx = self.tx.clone();
            self.tasks.spawn_detached(async move {
                let _ = tx.send(frame).await;
            });
        }
    }
}

enum Role {
    Client,
    Server(mpsc::Sender<BoxStream>),
}

pub(super) struct YamuxSession {
    core: Arc<Core>,
    tasks: Vec<JoinHandle<()>>,
}

impl YamuxSession {
    pub fn new(io: BoxStream, tasks: &Tasks) -> Self {
        Self::start(io, Role::Client, tasks)
    }

    /// A session that takes the streams its peer opens, as `yamux.Server`; its own would
    /// be even.
    pub(super) fn server(io: BoxStream, tasks: &Tasks) -> (Self, mpsc::Receiver<BoxStream>) {
        let (accept, accepted) = mpsc::channel(ACCEPT_BACKLOG);
        (Self::start(io, Role::Server(accept), tasks), accepted)
    }

    pub(super) async fn shutdown(mut self) {
        self.core.close();
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }

    fn start(io: BoxStream, role: Role, tasks: &Tasks) -> Self {
        let (first_id, accept) = match role {
            Role::Client => (1, None),
            Role::Server(accept) => (2, Some(accept)),
        };
        let (read, write) = Box::new(io).into_split();
        let (tx, rx) = mpsc::channel(QUEUE);
        let core = Arc::new(Core {
            streams: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(first_id),
            syn_slots: Arc::new(Semaphore::new(ACCEPT_BACKLOG)),
            tx,
            stop: tasks.child_token(),
            remote_go_away: AtomicBool::new(false),
            acks: AckDeadlines::default(),
            ping: Mutex::new(None),
            tasks: tasks.clone(),
            accept: Mutex::new(accept),
        });
        let tasks = tasks.with_stop(core.stop.clone());
        let reader = {
            let core = core.clone();
            tasks.spawn(async move {
                let _ = read_loop(&core, read).await;
                core.close();
            })
        };
        let writer = {
            // Made before the spawn: a writer dropped unpolled closes the session too.
            let guard = CloseOnDrop(core.clone());
            tasks.spawn(async move {
                let _guard = guard;
                let _ = write_frames(write, rx).await;
            })
        };
        let keepalive = {
            let core = core.clone();
            tasks.spawn(async move { keepalive(&core).await })
        };
        let expiry = {
            let core = core.clone();
            tasks.spawn(async move { expire(&core).await })
        };
        YamuxSession {
            core,
            tasks: vec![reader, writer, keepalive, expiry],
        }
    }
}

/// A stream's pending frames die with the writer, so the session does too.
struct CloseOnDrop(Arc<Core>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// hashicorp/yamux's `setOpenTimeout` (`session.go:209-228`): a stream this end opened and
/// the peer has not acknowledged in time closes the session. One this end has half-closed
/// is reset alone instead, so that its place comes free.
async fn expire(core: &Arc<Core>) {
    loop {
        let Some(entry) = core.acks.next().await.upgrade() else {
            continue;
        };
        let local = {
            let mut flow = lock(&entry.flow);
            let End::Live {
                local,
                remote_open: true,
            } = flow.end
            else {
                continue;
            };
            if flow.syn_slot.is_none() {
                continue;
            }
            flow.end = End::Gone(io::ErrorKind::ConnectionReset);
            local
        };
        if local == Half::Open {
            core.close();
            return;
        }
        core.remove(&entry);
        entry.inbox.fin();
        core.send_detached(header(TYPE_WINDOW_UPDATE, FLAG_RST, entry.sid, 0));
    }
}

/// hashicorp/yamux's `keepalive` and `Ping` (`session.go:327-380`): a session whose ping
/// cannot be queued, or is not acknowledged by its id, in time is closed.
async fn keepalive(core: &Core) {
    let mut id = 0u32;
    loop {
        tokio::time::sleep(KEEPALIVE).await;
        id = id.wrapping_add(1);
        if !ping(core, id).await {
            core.close();
            return;
        }
    }
}

async fn ping(core: &Core, id: u32) -> bool {
    let (answer, answered) = oneshot::channel();
    *lock(&core.ping) = Some((id, answer));
    let ping = header(TYPE_PING, FLAG_SYN, 0, id);
    let queued = tokio::time::timeout(WRITE_TIMEOUT, core.tx.send(ping)).await;
    if !matches!(queued, Ok(Ok(()))) {
        return false;
    }
    matches!(
        tokio::time::timeout(WRITE_TIMEOUT, answered).await,
        Ok(Ok(()))
    )
}

async fn read_loop(core: &Arc<Core>, mut io: BoxRead) -> io::Result<()> {
    loop {
        let mut raw = [0u8; 12];
        io.read_exact(&mut raw).await?;
        let [version, kind, f0, f1, s0, s1, s2, s3, l0, l1, l2, l3] = raw;
        if version != 0 {
            return Err(invalid("yamux: invalid protocol version"));
        }
        let flags = u16::from_be_bytes([f0, f1]);
        let sid = u32::from_be_bytes([s0, s1, s2, s3]);
        let length = u32::from_be_bytes([l0, l1, l2, l3]);
        match kind {
            TYPE_DATA | TYPE_WINDOW_UPDATE => {
                handle_stream(core, &mut io, kind, flags, sid, length).await?;
            }
            TYPE_PING if flags & FLAG_SYN != 0 => {
                let _ = core.tx.send(header(TYPE_PING, FLAG_ACK, 0, length)).await;
            }
            TYPE_PING => {
                let mut ping = lock(&core.ping);
                if ping.as_ref().is_some_and(|(id, _)| *id == length)
                    && let Some((_, answer)) = ping.take()
                {
                    let _ = answer.send(());
                }
            }
            TYPE_GO_AWAY if length == GO_AWAY_NORMAL => {
                core.remote_go_away.store(true, Ordering::Relaxed);
            }
            TYPE_GO_AWAY => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    format!("yamux: remote sent go away, code {length}"),
                ));
            }
            _ => return Err(invalid("yamux: invalid message type")),
        }
    }
}

enum Incoming {
    Discard,
    Reset,
    Deliver,
}

async fn handle_stream(
    core: &Arc<Core>,
    io: &mut BoxRead,
    kind: u8,
    flags: u16,
    sid: u32,
    length: u32,
) -> io::Result<()> {
    let entry = if flags & FLAG_SYN != 0 {
        accept(core, sid).await?
    } else {
        lock(&core.streams).get(&sid).cloned()
    };
    let data_len = if kind == TYPE_DATA { length } else { 0 };
    let Some(entry) = entry else {
        return discard(io, data_len).await;
    };
    let fin = flags & FLAG_FIN != 0;
    let action = {
        let mut flow = lock(&entry.flow);
        let action = match &mut flow.end {
            End::Live { .. } if flags & FLAG_RST != 0 => {
                flow.end = End::Gone(io::ErrorKind::ConnectionReset);
                Incoming::Reset
            }
            End::Live {
                remote_open: false, ..
            } if fin => Incoming::Discard,
            End::Live { remote_open, .. } => {
                if fin {
                    *remote_open = false;
                }
                Incoming::Deliver
            }
            End::Gone(_) => Incoming::Discard,
        };
        if !matches!(action, Incoming::Discard) && flags & FLAG_ACK != 0 {
            flow.release_syn_slot();
        }
        action
    };
    match action {
        Incoming::Discard => return discard(io, data_len).await,
        Incoming::Reset => {
            entry
                .inbox
                .fail(io::ErrorKind::ConnectionReset, "yamux: stream reset");
            entry.send_waker.wake();
            core.remove(&entry);
            return discard(io, data_len).await;
        }
        Incoming::Deliver => {}
    }
    if kind == TYPE_WINDOW_UPDATE {
        entry.send_window.fetch_add(length, Ordering::Relaxed);
        entry.send_waker.wake();
    } else if length > 0 {
        receive(core, io, &entry, length).await?;
    }
    if fin {
        entry.inbox.fin();
        let mut flow = lock(&entry.flow);
        if let End::Live { local, .. } = flow.end {
            flow.end = entry.after_fin(local, false);
            if matches!(flow.end, End::Gone(_)) {
                drop(flow);
                core.remove(&entry);
            }
        }
    }
    Ok(())
}

async fn receive(
    core: &Arc<Core>,
    io: &mut BoxRead,
    entry: &Arc<Entry>,
    length: u32,
) -> io::Result<()> {
    {
        let mut flow = lock(&entry.flow);
        if length > flow.credit {
            return Err(invalid("yamux: receive window exceeded"));
        }
        flow.credit -= length;
        flow.buffered += length;
    }
    let len = usize::try_from(length).map_err(|_| invalid("yamux: length"))?;
    let mut payload = vec![0; len];
    io.read_exact(&mut payload).await?;
    if !entry.inbox.push(Bytes::from(payload)) {
        return_credit(core, entry, len);
    }
    Ok(())
}

/// A session that only opens resets the stream. One that serves takes it as `incomingStream`
/// (hashicorp/yamux `session.go:671-716`): a client's stream is odd, a duplicate ends the
/// session with a go away, and a SYN past [`MAX_INCOMING_STREAMS`] or the backlog is reset
/// without an acknowledgement, which is sent as soon as the backlog takes the stream.
async fn accept(core: &Arc<Core>, sid: u32) -> io::Result<Option<Arc<Entry>>> {
    let accept = lock(&core.accept).clone();
    if let Some(accept) = accept {
        if sid.is_multiple_of(2) {
            return Err(invalid("both yamux endpoints are clients"));
        }
        match core.register(sid, Opened::ByPeer) {
            Admission::Duplicate => {
                let away = header(TYPE_GO_AWAY, 0, 0, GO_AWAY_PROTOCOL_ERROR);
                let _ = core.tx.send(away).await;
                return Err(invalid("yamux: duplicate stream declared"));
            }
            Admission::Refused => {}
            Admission::Taken(entry) => {
                if let Ok(taken) = accept.try_reserve() {
                    let ack = header(
                        TYPE_WINDOW_UPDATE,
                        FLAG_ACK,
                        sid,
                        RECV_WINDOW - PEER_ASSUMED_WINDOW,
                    );
                    let _ = core.tx.send(ack).await;
                    taken.send(Box::new(YamuxStream::new(core.clone(), entry.clone())));
                    return Ok(Some(entry));
                }
                core.remove(&entry);
            }
        }
    }
    reset(core, sid).await?;
    Ok(None)
}

enum Opened {
    Here(OwnedSemaphorePermit),
    ByPeer,
}

enum Admission {
    Duplicate,
    Refused,
    Taken(Arc<Entry>),
}

async fn reset(core: &Core, sid: u32) -> io::Result<()> {
    core.tx
        .send(header(TYPE_WINDOW_UPDATE, FLAG_RST, sid, 0))
        .await
        .map_err(|_| io::ErrorKind::BrokenPipe.into())
}

/// Gives the peer back the window of `n` bytes the stream no longer holds, once enough is free.
fn return_credit(core: &Arc<Core>, entry: &Arc<Entry>, n: usize) {
    let n = u32::try_from(n).unwrap_or(u32::MAX);
    let delta = {
        let mut flow = lock(&entry.flow);
        flow.buffered = flow.buffered.saturating_sub(n);
        if !matches!(flow.end, End::Live { local, remote_open } if local == Half::Open || remote_open)
        {
            return;
        }
        let window = flow.credit + flow.buffered;
        let delta = RECV_WINDOW.saturating_sub(window);
        if delta < RECV_WINDOW / 2 {
            return;
        }
        flow.credit += delta;
        delta
    };
    core.send_detached(header(TYPE_WINDOW_UPDATE, 0, entry.sid, delta));
}

async fn discard(io: &mut BoxRead, mut left: u32) -> io::Result<()> {
    let mut sink = [0u8; 4096];
    while left > 0 {
        let take = usize::try_from(left).unwrap_or(sink.len()).min(sink.len());
        let Some(window) = sink.get_mut(..take) else {
            return Err(invalid("yamux: discard window"));
        };
        io.read_exact(window).await?;
        left -= u32::try_from(take).unwrap_or(left);
    }
    Ok(())
}

impl Drop for YamuxSession {
    fn drop(&mut self) {
        self.core.close();
    }
}

impl YamuxSession {
    async fn open_stream(&self) -> io::Result<YamuxStream> {
        if self.core.remote_go_away.load(Ordering::Relaxed) {
            return Err(io::Error::other("yamux: remote sent go away"));
        }
        let slot = self
            .core
            .syn_slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let id = self
            .core
            .next_id
            .try_update(Ordering::Relaxed, Ordering::Relaxed, after)
            .map_err(|_| io::Error::other("yamux: streams exhausted"))?;
        let Admission::Taken(entry) = self.core.register(id, Opened::Here(slot)) else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        self.core.track_open_deadline(&entry);
        let stream = YamuxStream::new(self.core.clone(), entry);
        self.core
            .tx
            .send(header(
                TYPE_WINDOW_UPDATE,
                FLAG_SYN,
                id,
                RECV_WINDOW - PEER_ASSUMED_WINDOW,
            ))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        Ok(stream)
    }
}

impl MuxSession for YamuxSession {
    fn open(&self) -> BoxFuture<'_, io::Result<BoxStream>> {
        Box::pin(async move { Ok(Box::new(self.open_stream().await?) as BoxStream) })
    }

    fn streams(&self) -> usize {
        lock(&self.core.streams).len()
    }

    fn is_closed(&self) -> bool {
        self.core.is_closed()
    }

    fn close(&self) {
        self.core.close();
    }

    fn can_take_new_request(&self) -> bool {
        !self.core.remote_go_away.load(Ordering::Relaxed)
            && after(self.core.next_id.load(Ordering::Relaxed)).is_some()
    }
}

/// The id to hand out after `id`; none when `id` is past the last one hashicorp/yamux hands out
/// (`session.go:176-184`).
fn after(id: u32) -> Option<u32> {
    (id < u32::MAX - 1).then(|| id + 2)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;
    use tokio::io::{AsyncRead, AsyncWrite};

    async fn next_header(far: &mut (impl AsyncRead + Unpin)) -> (u8, u16, u32, u32) {
        let mut h = [0u8; 12];
        far.read_exact(&mut h).await.unwrap();
        (
            h[1],
            u16::from_be_bytes([h[2], h[3]]),
            u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
            u32::from_be_bytes([h[8], h[9], h[10], h[11]]),
        )
    }

    #[tokio::test]
    async fn a_dropped_read_half_still_gives_the_peer_its_window_back() {
        for data_first in [true, false] {
            let (near, far) = duplex(64 * 1024);
            let (mut far_read, mut far_write) = tokio::io::split(far);
            let session = YamuxSession::new(
                Box::new(near),
                &concord_common::Tasks::current(Default::default(), Default::default()),
            );
            let stream = session.open().await.unwrap();
            let (kind, flags, sid, _) = next_header(&mut far_read).await;
            assert_eq!((kind, flags), (TYPE_WINDOW_UPDATE, FLAG_SYN));
            let (read, _write) = stream.into_split();
            let mut wire = Vec::new();
            for _ in 0..RECV_WINDOW / (64 * 1024) {
                wire.extend(header(TYPE_DATA, 0, sid, 64 * 1024));
                wire.extend_from_slice(&[7u8; 64 * 1024]);
            }
            tokio::time::timeout(Duration::from_secs(5), async {
                if data_first {
                    far_write.write_all(&wire).await.unwrap();
                    tokio::task::yield_now().await;
                    drop(read);
                } else {
                    drop(read);
                    far_write.write_all(&wire).await.unwrap();
                }
                let (kind, _, id, delta) = next_header(&mut far_read).await;
                assert_eq!((kind, id), (TYPE_WINDOW_UPDATE, sid));
                assert!(delta >= RECV_WINDOW / 2, "{delta}");
            })
            .await
            .expect("the peer's window stayed spent");
        }
    }

    fn syn(sid: u32) -> Vec<u8> {
        header(TYPE_WINDOW_UPDATE, FLAG_SYN, sid, 0)
    }

    #[tokio::test]
    async fn a_serving_session_resets_streams_past_the_incoming_limit() {
        let (near, far) = duplex(1 << 20);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let (_session, mut accepted) = YamuxSession::server(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let held = Arc::new(Mutex::new(Vec::new()));
        tokio::spawn({
            let held = held.clone();
            async move {
                while let Some(stream) = accepted.recv().await {
                    lock(&held).push(stream);
                }
            }
        });
        let ids = (0..).map(|n: u32| 2 * n + 1);
        let mut wire = Vec::new();
        for sid in ids.clone().take(MAX_INCOMING_STREAMS + 1) {
            wire.extend(syn(sid));
        }
        far_write.write_all(&wire).await.unwrap();
        for sid in ids.clone().take(MAX_INCOMING_STREAMS) {
            assert_eq!(
                next_header(&mut far_read).await,
                (TYPE_WINDOW_UPDATE, FLAG_ACK, sid, 0)
            );
        }
        let over = 2 * u32::try_from(MAX_INCOMING_STREAMS).unwrap() + 1;
        assert_eq!(
            next_header(&mut far_read).await,
            (TYPE_WINDOW_UPDATE, FLAG_RST, over, 0)
        );
        drop(lock(&held).pop());
        far_write.write_all(&syn(over + 2)).await.unwrap();
        loop {
            let (kind, flags, sid, _) = next_header(&mut far_read).await;
            if sid == over + 2 {
                assert_eq!((kind, flags), (TYPE_WINDOW_UPDATE, FLAG_ACK));
                break;
            }
        }
    }

    #[tokio::test]
    async fn a_full_backlog_resets_a_stream_without_acknowledging_it() {
        let (near, far) = duplex(1 << 20);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let (_session, _accepted) = YamuxSession::server(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let ids = (0..).map(|n: u32| 2 * n + 1);
        for sid in ids.clone().take(ACCEPT_BACKLOG + 1) {
            far_write.write_all(&syn(sid)).await.unwrap();
        }
        for sid in ids.clone().take(ACCEPT_BACKLOG) {
            assert_eq!(
                next_header(&mut far_read).await,
                (TYPE_WINDOW_UPDATE, FLAG_ACK, sid, 0)
            );
        }
        let over = 2 * u32::try_from(ACCEPT_BACKLOG).unwrap() + 1;
        assert_eq!(
            next_header(&mut far_read).await,
            (TYPE_WINDOW_UPDATE, FLAG_RST, over, 0)
        );
    }

    #[tokio::test]
    async fn an_open_waits_while_the_backlog_of_streams_is_unacknowledged() {
        let (near, far) = duplex(1 << 20);
        let (_far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut held = Vec::new();
        for _ in 0..ACCEPT_BACKLOG {
            held.push(session.open().await.unwrap());
        }
        for (flag, sid) in [(FLAG_ACK, 1), (FLAG_RST, 3)] {
            let mut next = session.open();
            assert!(futures_util::poll!(&mut next).is_pending(), "{flag}");
            far_write
                .write_all(&header(TYPE_WINDOW_UPDATE, flag, sid, 0))
                .await
                .unwrap();
            let opened = tokio::time::timeout(Duration::from_secs(1), next).await;
            held.push(opened.expect("no place came free").unwrap());
        }
        let mut next = session.open();
        assert!(futures_util::poll!(&mut next).is_pending());
        // Ended by both ends and never acknowledged, with its handle still held.
        held[2].shutdown().await.unwrap();
        far_write
            .write_all(&header(TYPE_WINDOW_UPDATE, FLAG_FIN, 5, 0))
            .await
            .unwrap();
        let opened = tokio::time::timeout(Duration::from_secs(1), next).await;
        held.push(opened.expect("a finished stream kept its place").unwrap());
        let mut next = session.open();
        assert!(futures_util::poll!(&mut next).is_pending());
        drop(held.pop());
        let opened = tokio::time::timeout(Duration::from_secs(1), next).await;
        held.push(opened.expect("a dropped stream kept its place").unwrap());
        let mut next = session.open();
        assert!(futures_util::poll!(&mut next).is_pending());
        session.close();
        let ended = tokio::time::timeout(Duration::from_secs(1), next).await;
        assert!(ended.expect("the close left an open waiting").is_err());
    }

    #[tokio::test]
    async fn both_fins_free_the_place_when_the_write_half_drops_last() {
        let (near, far) = duplex(1 << 20);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let (mut read, write) = session.open().await.unwrap().into_split();
        let (_, _, sid, _) = next_header(&mut far_read).await;
        far_write
            .write_all(&header(TYPE_WINDOW_UPDATE, FLAG_FIN, sid, 0))
            .await
            .unwrap();
        assert_eq!(read.read(&mut [0; 1]).await.unwrap(), 0);
        let mut others = Vec::new();
        for _ in 1..ACCEPT_BACKLOG {
            others.push(session.open().await.unwrap());
        }
        let mut next = session.open();
        assert!(futures_util::poll!(&mut next).is_pending());
        let capacity = session.core.tx.capacity();
        drop(write);
        assert_eq!(session.core.tx.capacity(), capacity - 1);
        let opened = tokio::time::timeout(Duration::from_secs(1), next).await;
        others.push(opened.expect("a finished stream kept its place").unwrap());
        assert_eq!(session.streams(), ACCEPT_BACKLOG);
    }

    #[tokio::test(start_paused = true)]
    async fn an_unacknowledged_stream_ends_the_connection_with_the_session() {
        let (near, mut far) = duplex(1 << 16);
        let mut session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let _stream = session.open().await.unwrap();
        let ended =
            tokio::time::timeout(2 * STREAM_TIMEOUT, far.read_to_end(&mut Vec::new())).await;
        ended.expect("the connection outlived its session").unwrap();
        assert!(session.is_closed());
        for task in session.tasks.drain(..) {
            let ended = tokio::time::timeout(Duration::from_secs(1), task).await;
            ended.expect("a task outlived its session").unwrap();
        }
        assert!(matches!(
            accept(&session.core, 2).await,
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn a_half_closed_stream_a_silent_peer_never_acknowledges_is_reset_alone() {
        let (near, far) = duplex(1 << 16);
        let (mut far_read, _far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        stream.shutdown().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far_read).await;
        let (_, flags, _, _) = next_header(&mut far_read).await;
        assert_eq!(flags, FLAG_FIN);
        let reset = tokio::time::timeout(2 * STREAM_TIMEOUT, next_header(&mut far_read))
            .await
            .expect("the stream kept its place");
        assert_eq!(reset, (TYPE_WINDOW_UPDATE, FLAG_RST, sid, 0));
        assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
        assert_eq!(session.streams(), 0);
        assert_eq!(session.core.syn_slots.available_permits(), ACCEPT_BACKLOG);
        assert!(!session.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_data_body_finishing_after_the_deadline_is_discarded() {
        let (near, far) = duplex(64);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far_read).await;
        stream.shutdown().await.unwrap();
        assert_eq!(next_header(&mut far_read).await.1, FLAG_FIN);

        far_write
            .write_all(&header(TYPE_DATA, 0, sid, 1))
            .await
            .unwrap();
        far_write.write_all(b"a").await.unwrap();
        let mut got = [0; 1];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"a");

        let entry = lock(&session.core.streams).get(&sid).cloned().unwrap();
        far_write
            .write_all(&header(TYPE_DATA, 0, sid, 1))
            .await
            .unwrap();
        tokio::task::yield_now().await;
        assert_eq!(lock(&entry.flow).buffered, 1);
        assert_eq!(next_header(&mut far_read).await.1, FLAG_RST);
        assert_eq!(stream.read(&mut got).await.unwrap(), 0);

        // A delivery that started before expiry can reach the inbox after EOF.
        assert!(!entry.inbox.push(Bytes::from_static(b"late")));
        assert_eq!(stream.read(&mut got).await.unwrap(), 0);

        far_write.write_all(b"b").await.unwrap();
        far_write
            .write_all(&header(TYPE_PING, FLAG_SYN, 0, 10))
            .await
            .unwrap();
        assert_eq!(next_header(&mut far_read).await.0, TYPE_PING);
        assert_eq!(stream.read(&mut got).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_fin_header_stops_the_open_deadline_while_its_body_arrives() {
        let (near, far) = duplex(64);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        let mut sibling = session.open().await.unwrap();
        let (_, _, sibling_id, _) = next_header(&mut far_read).await;
        far_write
            .write_all(&header(TYPE_DATA, FLAG_ACK, sibling_id, 1))
            .await
            .unwrap();
        far_write.write_all(b"a").await.unwrap();
        sibling.read_exact(&mut [0; 1]).await.unwrap();

        let mut stream = session.open().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far_read).await;
        far_write
            .write_all(&header(TYPE_DATA, FLAG_FIN, sid, 3))
            .await
            .unwrap();
        let entry = lock(&session.core.streams).get(&sid).cloned().unwrap();
        tokio::task::yield_now().await;
        assert_eq!(lock(&entry.flow).buffered, 3);
        tokio::time::sleep(2 * STREAM_TIMEOUT).await;
        assert!(!session.is_closed());

        stream.shutdown().await.unwrap();
        assert_eq!(
            next_header(&mut far_read).await,
            (TYPE_WINDOW_UPDATE, FLAG_FIN, sid, 0)
        );
        assert_eq!(session.streams(), 2);
        sibling.write_all(b"b").await.unwrap();
        assert_eq!(
            next_header(&mut far_read).await,
            (TYPE_DATA, 0, sibling_id, 1)
        );
        assert_eq!(far_read.read_u8().await.unwrap(), b'b');
        far_write.write_all(b"end").await.unwrap();
        let mut body = [0; 3];
        stream.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"end");
        assert_eq!(stream.read(&mut body).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_dropped_write_half_keeps_its_stream_until_the_fin_is_queued() {
        let (near, far) = duplex(12);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let (mut read, write) = session.open().await.unwrap().into_split();
        let mut others = Vec::new();
        // One frame fills the pipe, one waits in the writer and the rest fill the queue.
        for _ in 0..=QUEUE {
            others.push(session.open().await.unwrap());
            tokio::task::yield_now().await;
        }
        assert_eq!(session.core.tx.capacity(), 0);
        far_write
            .write_all(&header(TYPE_WINDOW_UPDATE, FLAG_FIN, 1, 0))
            .await
            .unwrap();
        assert_eq!(read.read(&mut [0; 1]).await.unwrap(), 0);
        drop(write);
        assert_eq!(session.streams(), QUEUE + 2);
        while next_header(&mut far_read).await.1 != FLAG_FIN {}
        tokio::task::yield_now().await;
        assert_eq!(session.streams(), QUEUE + 1);
    }

    /// Opens streams the peer acknowledges until the stalled session's queue is full.
    async fn fill_queue(
        session: &YamuxSession,
        peer: &mut (impl AsyncWrite + Unpin),
    ) -> Vec<BoxStream> {
        let mut held = Vec::new();
        while session.core.tx.capacity() > 0 {
            let sid = session.core.next_id.load(Ordering::Relaxed);
            held.push(session.open().await.unwrap());
            peer.write_all(&header(TYPE_WINDOW_UPDATE, FLAG_ACK, sid, 0))
                .await
                .unwrap();
            tokio::task::yield_now().await;
        }
        held
    }

    #[tokio::test(start_paused = true)]
    async fn the_deadline_frees_the_stream_before_its_reset_can_be_queued() {
        // A FIN queued before the deadline, and one still waiting at it.
        for shut_down in [true, false] {
            let (near, far) = duplex(12);
            let (mut far_read, mut far_write) = tokio::io::split(far);
            let session = YamuxSession::new(
                Box::new(near),
                &concord_common::Tasks::current(Default::default(), Default::default()),
            );
            let (mut read, mut write) = session.open().await.unwrap().into_split();
            if shut_down {
                write.shutdown().await.unwrap();
            }
            let held = fill_queue(&session, &mut far_write).await;
            drop(write);
            tokio::time::sleep(2 * STREAM_TIMEOUT).await;
            assert_eq!(read.read(&mut [0; 1]).await.unwrap(), 0);
            drop(read);
            assert_eq!(session.streams(), held.len());
            assert_eq!(session.core.syn_slots.available_permits(), ACCEPT_BACKLOG);
            let mut closing = Vec::new();
            loop {
                let (_, flags, sid, _) = next_header(&mut far_read).await;
                if sid == 1 && flags != FLAG_SYN {
                    closing.push(flags);
                    if flags == FLAG_RST {
                        break;
                    }
                }
            }
            let expected: &[_] = if shut_down {
                &[FLAG_FIN, FLAG_RST]
            } else {
                &[FLAG_RST]
            };
            assert_eq!(closing, expected);
            far_write
                .write_all(&header(TYPE_PING, FLAG_SYN, 0, 1))
                .await
                .unwrap();
            loop {
                let (kind, flags, sid, length) = next_header(&mut far_read).await;
                if kind == TYPE_PING {
                    assert_eq!((flags, sid, length), (FLAG_ACK, 0, 1));
                    break;
                }
                assert_ne!(sid, 1, "extra frame for the retired stream");
            }
            assert_eq!(session.streams(), held.len());
            assert_eq!(session.core.syn_slots.available_permits(), ACCEPT_BACKLOG);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_reset_waiting_for_the_queue_does_not_delay_another_open_deadline() {
        let (near, far) = duplex(12);
        let (_far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut half_closed = session.open().await.unwrap();
        half_closed.shutdown().await.unwrap();
        let _silent = session.open().await.unwrap();
        let _held = fill_queue(&session, &mut far_write).await;
        tokio::time::sleep(2 * STREAM_TIMEOUT).await;
        assert!(session.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_syn_does_not_reach_a_local_stream_with_the_same_id() {
        let (near, mut far) = duplex(64);
        let session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far).await;

        let mut refused = header(TYPE_DATA, FLAG_SYN | FLAG_ACK, sid, 1);
        refused.push(b'x');
        far.write_all(&refused).await.unwrap();
        far.write_all(&header(TYPE_PING, FLAG_SYN, 0, 1))
            .await
            .unwrap();
        assert_eq!(
            next_header(&mut far).await,
            (TYPE_WINDOW_UPDATE, FLAG_RST, sid, 0)
        );
        assert_eq!(next_header(&mut far).await, (TYPE_PING, FLAG_ACK, 0, 1));
        assert_eq!(
            session.core.syn_slots.available_permits(),
            ACCEPT_BACKLOG - 1
        );
        let mut got = [0; 1];
        assert!(futures_util::poll!(std::pin::pin!(stream.read(&mut got))).is_pending());
    }

    #[tokio::test]
    async fn a_duplicate_syn_ends_the_session_and_the_stream_it_named() {
        let (near, far) = duplex(1 << 16);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let (_session, mut accepted) = YamuxSession::server(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        far_write.write_all(&syn(1)).await.unwrap();
        next_header(&mut far_read).await;
        let mut stream = accepted.recv().await.unwrap();
        let reading = tokio::spawn(async move { stream.read(&mut [0u8; 1]).await });
        far_write.write_all(&syn(1)).await.unwrap();
        let away = tokio::time::timeout(Duration::from_secs(5), next_header(&mut far_read)).await;
        assert_eq!(
            away.expect("no go away"),
            (TYPE_GO_AWAY, 0, 0, GO_AWAY_PROTOCOL_ERROR)
        );
        let read = tokio::time::timeout(Duration::from_secs(5), reading)
            .await
            .expect("the first stream was left open")
            .unwrap();
        assert!(read.is_err(), "{read:?}");
    }

    #[tokio::test]
    async fn an_even_stream_from_the_client_ends_the_session() {
        let (near, far) = duplex(1 << 16);
        let (_far_read, mut far_write) = tokio::io::split(far);
        let (_session, mut accepted) = YamuxSession::server(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        far_write.write_all(&syn(2)).await.unwrap();
        let next = tokio::time::timeout(Duration::from_secs(5), accepted.recv()).await;
        assert!(matches!(next, Ok(None)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_final_frame_delivers_its_payload_before_the_end() {
        let (near, far) = duplex(1 << 16);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far_read).await;
        far_write
            .write_all(&header(TYPE_DATA, FLAG_FIN, sid, 3))
            .await
            .unwrap();
        let mut got = [0u8; 8];
        let early = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut got)).await;
        assert!(early.is_err(), "read ended before the payload: {early:?}");
        far_write.write_all(b"end").await.unwrap();
        let n = stream.read(&mut got).await.unwrap();
        assert_eq!(got.get(..n), Some(&b"end"[..]));
        assert_eq!(stream.read(&mut got).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn opening_past_the_last_id_fails_without_reusing_one() {
        let (near, far) = duplex(1 << 16);
        let (mut far_read, _far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        session.core.next_id.store(u32::MAX - 2, Ordering::Relaxed);
        let _last = session.open().await.unwrap();
        assert_eq!(next_header(&mut far_read).await.2, u32::MAX - 2);
        for _ in 0..2 {
            assert!(session.open().await.is_err());
        }
        assert_eq!(session.streams(), 1);
        assert!(!session.can_take_new_request());
    }

    #[tokio::test]
    async fn a_normal_go_away_keeps_open_streams_and_refuses_new_ones() {
        let (near, far) = duplex(1 << 16);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far_read).await;
        let mut wire = header(TYPE_GO_AWAY, 0, 0, GO_AWAY_NORMAL);
        wire.extend(header(TYPE_DATA, FLAG_ACK, sid, 1));
        wire.push(b'x');
        far_write.write_all(&wire).await.unwrap();
        let mut got = [0u8; 1];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"x");
        stream.write_all(b"y").await.unwrap();
        assert_eq!(next_header(&mut far_read).await, (TYPE_DATA, 0, sid, 1));
        assert!(!session.can_take_new_request());
        assert!(session.open().await.is_err());
        assert!(!session.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_the_peer_never_acknowledges_closes_the_session_unless_either_end_closed_it() {
        for (settle, closes) in [
            (Some(FLAG_ACK), false),
            (Some(FLAG_FIN), false),
            (Some(FLAG_RST), false),
            (None, false),
            (Some(0), true),
        ] {
            let (near, far) = duplex(1 << 16);
            let (mut far_read, mut far_write) = tokio::io::split(far);
            let session = YamuxSession::new(
                Box::new(near),
                &concord_common::Tasks::current(Default::default(), Default::default()),
            );
            let mut stream = session.open().await.unwrap();
            let (_, _, sid, _) = next_header(&mut far_read).await;
            match settle {
                Some(flags) => far_write
                    .write_all(&header(TYPE_WINDOW_UPDATE, flags, sid, 0))
                    .await
                    .unwrap(),
                None => stream.shutdown().await.unwrap(),
            }
            tokio::time::sleep(STREAM_TIMEOUT + Duration::from_secs(1)).await;
            assert_eq!(session.is_closed(), closes, "{settle:?}");
        }
    }

    /// Answers each keepalive ping with an acknowledgement of `id + offset`.
    async fn answer_pings(
        mut far_read: impl AsyncRead + Unpin,
        mut far_write: impl AsyncWrite + Unpin,
        offset: u32,
    ) {
        loop {
            let mut h = [0u8; 12];
            if far_read.read_exact(&mut h).await.is_err() {
                return;
            }
            let id = u32::from_be_bytes([h[8], h[9], h[10], h[11]]);
            if h[1] == TYPE_PING {
                let ack = header(TYPE_PING, FLAG_ACK, 0, id.wrapping_add(offset));
                if far_write.write_all(&ack).await.is_err() {
                    return;
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn keepalive_takes_only_the_acknowledgement_of_its_own_ping() {
        for (offset, closes) in [(0, false), (1, true)] {
            let (near, far) = duplex(1 << 16);
            let (far_read, far_write) = tokio::io::split(far);
            let (session, _accepted) = YamuxSession::server(
                Box::new(near),
                &concord_common::Tasks::current(Default::default(), Default::default()),
            );
            tokio::spawn(answer_pings(far_read, far_write, offset));
            tokio::time::sleep(3 * KEEPALIVE).await;
            assert_eq!(session.core.is_closed(), closes, "{offset}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn keepalive_closes_a_session_whose_writes_have_stalled() {
        let (near, far) = duplex(64);
        let (_far_read, mut far_write) = tokio::io::split(far);
        let (session, _accepted) = YamuxSession::server(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let pings: Vec<u8> = (0..QUEUE as u32 * 4)
            .flat_map(|id| header(TYPE_PING, FLAG_SYN, 0, id))
            .collect();
        tokio::spawn(async move { far_write.write_all(&pings).await });
        tokio::time::sleep(KEEPALIVE + 2 * WRITE_TIMEOUT).await;
        assert!(session.core.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn the_acknowledgement_deadlines_end_with_a_session_its_peer_closed() {
        let (near, mut far) = duplex(1 << 16);
        let mut session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let _stream = session.open_stream().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far).await;
        let entry = lock(&session.core.streams).get(&sid).unwrap().clone();
        assert_eq!(Arc::weak_count(&entry), 1);
        let expiry = session.tasks.pop().unwrap();
        drop(far);
        let ended = tokio::time::timeout(Duration::from_secs(1), expiry).await;
        assert!(matches!(ended, Ok(Ok(()))), "{ended:?}");
        assert!(session.is_closed());
        session.core.track_open_deadline(&entry);
        assert_eq!(Arc::weak_count(&entry), 0);
    }

    #[tokio::test]
    async fn a_stream_reset_and_opened_again_survives_the_old_one_dropping() {
        let (near, far) = duplex(1 << 16);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let (_session, mut accepted) = YamuxSession::server(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let sid = 3;
        far_write.write_all(&syn(sid)).await.unwrap();
        next_header(&mut far_read).await;
        let mut old = accepted.recv().await.unwrap();
        far_write
            .write_all(&header(TYPE_WINDOW_UPDATE, FLAG_RST, sid, 0))
            .await
            .unwrap();
        far_write.write_all(&syn(sid)).await.unwrap();
        let mut new = accepted.recv().await.unwrap();
        next_header(&mut far_read).await;
        old.shutdown().await.unwrap();
        assert_eq!(
            old.write_all(b"late").await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        drop(old);
        new.write_all(b"y").await.unwrap();
        assert_eq!(next_header(&mut far_read).await, (TYPE_DATA, 0, sid, 1));
        let mut body = [0; 1];
        far_read.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"y");
        let mut data = header(TYPE_DATA, 0, sid, 1);
        data.push(b'x');
        far_write.write_all(&data).await.unwrap();
        let mut got = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(5), new.read_exact(&mut got))
            .await
            .expect("the new stream lost its entry to the old one")
            .unwrap();
        assert_eq!(&got, b"x");
    }

    #[tokio::test]
    async fn data_after_peer_fin_does_not_reopen_the_receive_half() {
        let (near, far) = duplex(64);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far_read).await;
        far_write
            .write_all(&header(TYPE_WINDOW_UPDATE, FLAG_ACK | FLAG_FIN, sid, 0))
            .await
            .unwrap();
        let mut got = [0; 1];
        assert_eq!(stream.read(&mut got).await.unwrap(), 0);

        far_write
            .write_all(&header(TYPE_DATA, 0, sid, 1))
            .await
            .unwrap();
        far_write.write_all(b"x").await.unwrap();
        far_write
            .write_all(&header(TYPE_PING, FLAG_SYN, 0, 9))
            .await
            .unwrap();
        assert_eq!(
            next_header(&mut far_read).await,
            (TYPE_PING, FLAG_ACK, 0, 9)
        );
        assert_eq!(stream.read(&mut got).await.unwrap(), 0);

        stream.write_all(b"y").await.unwrap();
        assert_eq!(next_header(&mut far_read).await, (TYPE_DATA, 0, sid, 1));
    }

    #[tokio::test]
    async fn a_second_fin_is_consumed_without_a_second_end() {
        let (near, far) = duplex(1 << 16);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        let (_, _, sid, _) = next_header(&mut far_read).await;
        for (flags, body) in [(FLAG_FIN, b"a"), (FLAG_FIN | FLAG_ACK, b"b")] {
            let mut frame = header(TYPE_DATA, flags, sid, 1);
            frame.extend_from_slice(body);
            far_write.write_all(&frame).await.unwrap();
        }
        far_write
            .write_all(&header(TYPE_PING, FLAG_SYN, 0, 9))
            .await
            .unwrap();
        assert_eq!(next_header(&mut far_read).await.0, TYPE_PING);
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"a");
        assert_eq!(
            session.core.syn_slots.available_permits(),
            ACCEPT_BACKLOG - 1
        );

        far_write
            .write_all(&header(TYPE_WINDOW_UPDATE, FLAG_ACK, sid, 0))
            .await
            .unwrap();
        far_write
            .write_all(&header(TYPE_PING, FLAG_SYN, 0, 10))
            .await
            .unwrap();
        assert_eq!(next_header(&mut far_read).await.0, TYPE_PING);
        assert_eq!(session.core.syn_slots.available_permits(), ACCEPT_BACKLOG);
    }

    #[tokio::test]
    async fn a_writer_cancelled_before_its_first_poll_still_closes_the_session() {
        let (near, _far) = duplex(12);
        let stop = CancellationToken::new();
        let mut session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(Default::default(), stop.clone()),
        );
        let slot = session.core.syn_slots.clone().try_acquire_owned().unwrap();
        let Admission::Taken(held) = session.core.register(1, Opened::Here(slot)) else {
            panic!("stream registration failed");
        };
        stop.cancel();
        for task in session.tasks.drain(..) {
            task.await.unwrap();
        }
        assert!(session.is_closed());
        assert_eq!(session.streams(), 0);
        assert!(lock(&held.flow).syn_slot.is_none());
    }

    #[tokio::test]
    async fn a_stopped_owner_closes_the_session_with_frames_still_owed() {
        let (near, far) = duplex(12);
        let (_far_read, mut far_write) = tokio::io::split(far);
        let stop = tokio_util::sync::CancellationToken::new();
        let mut session = YamuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), stop.clone()),
        );
        let (read, write) = session.open().await.unwrap().into_split();
        let _held = fill_queue(&session, &mut far_write).await;
        drop(write);
        assert_eq!(
            session.core.syn_slots.available_permits(),
            ACCEPT_BACKLOG - 1
        );
        stop.cancel();
        for task in session.tasks.drain(..) {
            task.await.unwrap();
        }
        assert!(session.is_closed());
        assert_eq!(session.streams(), 0);
        assert_eq!(session.core.syn_slots.available_permits(), ACCEPT_BACKLOG);
        drop(read);
    }
}
