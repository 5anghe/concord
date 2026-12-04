use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use bytes::Bytes;
use concord_common::quota::{OwnedQuotaGuard, Quota};
use concord_common::sync::lock;
use concord_common::{BoxRead, BoxStream, BoxWrite, Stream, Tasks};
use futures_util::future::BoxFuture;
use scopeguard::ScopeGuard;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

mod writer;

use self::writer::{FrameWriter, Turn, put_frame};
use super::MuxSession;
use super::inbox::Inbox;
use crate::http1::invalid;

const VERSION: u8 = 1;
const FIRST_STREAM_ID: u32 = 3;
/// sagernet/smux numbers a server's own streams from 2; a sing-mux server never opens one.
const FIRST_SERVER_STREAM_ID: u32 = 2;
/// sagernet/smux's `defaultAcceptBacklog`: a SYN past it waits for the server to accept.
const ACCEPT_BACKLOG: usize = 1024;
const CMD_SYN: u8 = 0;
const CMD_FIN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_NOP: u8 = 3;
const CMD_UPD: u8 = 4;
const MAX_FRAME: usize = 32768;
const MAX_RECEIVE_BUFFER: i64 = 4 * 1024 * 1024;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

async fn send_frame(writer: &Arc<FrameWriter>, cmd: u8, sid: u32) -> io::Result<()> {
    let mut turn = Turn::new(writer.clone());
    poll_fn(|cx| turn.poll_send(cx, |out| put_frame(out, cmd, sid, &[]))).await
}

struct Entry {
    inbox: Inbox,
    unclaimed: Mutex<Option<OwnedQuotaGuard>>,
}

impl Entry {
    fn new(unclaimed: Option<OwnedQuotaGuard>) -> Arc<Self> {
        Arc::new(Entry {
            inbox: Inbox::default(),
            unclaimed: Mutex::new(unclaimed),
        })
    }

    fn release_unclaimed(&self) {
        drop(lock(&self.unclaimed).take());
    }
}

struct ServerAccept {
    queue: VecDeque<AcceptedSmux>,
    unclaimed: Arc<Quota>,
}

impl ServerAccept {
    fn remove(&mut self, sid: u32) -> Option<AcceptedSmux> {
        let pos = self.queue.iter().position(|s| s.id() == sid)?;
        self.queue.remove(pos)
    }
}

enum Role {
    /// Each stream sends its own FIN, and a dropped session closes the connection at once.
    ClientShared,
    /// A dropped session finishes the frame in progress and ends the one stream with a FIN
    /// unless it already sent one.
    ClientSingle { fin_sent: bool },
    /// Accepts peer-opened streams with a bounded unclaimed backlog.
    Server(ServerAccept),
}

enum SessionPhase {
    Open(Role),
    Closed,
}

struct SessionState {
    phase: SessionPhase,
    streams: HashMap<u32, Arc<Entry>>,
}

struct Core {
    state: Mutex<SessionState>,
    /// The id of the stream opened last, as sagernet/smux keeps it (`session.go:169-185`).
    last_id: AtomicU32,
    writer: Arc<FrameWriter>,
    bucket: AtomicI64,
    bucket_notify: Notify,
    accept_notify: Notify,
    tasks: Tasks,
}

enum CloseReason {
    Error(io::Error),
    Shutdown,
    SessionDrop,
}

enum DropDrain {
    Done,
    DrainOnly,
    SendFinThenDrain,
}

impl Core {
    /// Transitions the session to `Closed` once, retiring `writer` (and recording any first
    /// termination error in `FrameWriter`'s single error slot) atomically under the state lock
    /// unless `SessionDrop` preserves a `ClientSingle` drain, and wakes waiters outside the lock.
    fn close(&self, reason: CloseReason) -> DropDrain {
        let (streams, accept, wakers, drain) = {
            let mut state = lock(&self.state);
            if matches!(state.phase, SessionPhase::Closed) {
                return DropDrain::Done;
            }
            let prev = std::mem::replace(&mut state.phase, SessionPhase::Closed);
            let (accept, drain) = match (prev, &reason) {
                (SessionPhase::Open(Role::Server(a)), _) => (Some(a), DropDrain::Done),
                (
                    SessionPhase::Open(Role::ClientSingle { fin_sent: true }),
                    CloseReason::SessionDrop,
                ) => (None, DropDrain::DrainOnly),
                (
                    SessionPhase::Open(Role::ClientSingle { fin_sent: false }),
                    CloseReason::SessionDrop,
                ) => (None, DropDrain::SendFinThenDrain),
                _ => (None, DropDrain::Done),
            };
            let err = match reason {
                CloseReason::Error(err) => Some(err),
                CloseReason::Shutdown | CloseReason::SessionDrop => None,
            };
            let wakers = match drain {
                DropDrain::Done => self.writer.retire(err),
                DropDrain::DrainOnly | DropDrain::SendFinThenDrain => Vec::new(),
            };
            (std::mem::take(&mut state.streams), accept, wakers, drain)
        };
        wakers.into_iter().for_each(Waker::wake);
        for entry in streams.values() {
            entry
                .inbox
                .fail(io::ErrorKind::BrokenPipe, "smux session closed");
        }
        drop(accept);
        self.accept_notify.notify_waiters();
        self.bucket_notify.notify_one();
        drain
    }

    fn queue_rejection_fin(&self, sid: u32) -> io::Result<()> {
        if matches!(self.writer.try_queue_fin(sid), Ok(false)) {
            let err = || io::Error::new(io::ErrorKind::WouldBlock, "smux: FIN control queue full");
            self.close(CloseReason::Error(err()));
            return Err(err());
        }
        Ok(())
    }

    /// Closes the session before returning a failed write's error.
    fn close_on_err<T>(&self, result: io::Result<T>) -> io::Result<T> {
        if result.is_err() {
            self.close(CloseReason::Shutdown);
        }
        result
    }

    fn is_closed(&self) -> bool {
        matches!(lock(&self.state).phase, SessionPhase::Closed)
    }

    fn return_tokens(&self, n: usize) {
        let n = i64::try_from(n).unwrap_or(i64::MAX);
        if self.bucket.fetch_add(n, Ordering::Relaxed) <= 0 {
            self.bucket_notify.notify_one();
        }
    }
}

struct CloseOnDrop(Arc<Core>);
impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close(CloseReason::Shutdown);
    }
}

/// An accepted smux stream holding an unclaimed-backlog slot until `claim()` succeeds.
pub(super) struct AcceptedSmux(ScopeGuard<SmuxStream, fn(SmuxStream)>);

fn reject(stream: SmuxStream) {
    let shared = &stream.write.shared;
    shared.closed.store(true, Ordering::Relaxed);
    let _ = shared.core.queue_rejection_fin(shared.id);
    shared.release();
}

impl AcceptedSmux {
    fn new(stream: SmuxStream) -> Self {
        AcceptedSmux(scopeguard::guard(stream, reject))
    }

    fn id(&self) -> u32 {
        self.0.write.shared.id
    }

    /// Confirms dispatch once the stream request header is parsed, releasing the unclaimed
    /// quota before returning `Some(stream)` or returning `None` if the session closed first.
    pub(super) fn claim(self) -> Option<BoxStream> {
        let shared = &self.0.write.shared;
        if shared.core.is_closed() {
            return None;
        }
        shared.entry.release_unclaimed();
        Some(Box::new(ScopeGuard::into_inner(self.0)))
    }
}

impl AsyncRead for AcceptedSmux {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().0).poll_read(cx, buf)
    }
}

pub(super) struct SmuxSession {
    core: Arc<Core>,
    tasks: Option<[JoinHandle<()>; 2]>,
}

impl SmuxSession {
    pub fn new(io: BoxStream, tasks: &Tasks) -> Self {
        Self::start(io, Role::ClientShared, tasks)
    }

    /// A session that takes the streams its peer opens, as `smux.Server`, bounding
    /// unclaimed streams to [`ACCEPT_BACKLOG`].
    pub(super) fn server(io: BoxStream, tasks: &Tasks) -> Self {
        let accept = ServerAccept {
            queue: VecDeque::new(),
            unclaimed: Arc::new(Quota::new(ACCEPT_BACKLOG as u64)),
        };
        Self::start(io, Role::Server(accept), tasks)
    }

    pub(super) async fn accept(&self) -> Option<AcceptedSmux> {
        loop {
            let notified = self.core.accept_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match &mut lock(&self.core.state).phase {
                SessionPhase::Open(Role::Server(s)) => {
                    if let Some(stream) = s.queue.pop_front() {
                        return Some(stream);
                    }
                }
                _ => return None,
            }
            notified.await;
        }
    }

    /// A session for one stream, which it ends itself when dropped.
    pub(super) fn single(io: BoxStream, tasks: &Tasks) -> Self {
        Self::start(io, Role::ClientSingle { fin_sent: false }, tasks)
    }

    fn start(io: BoxStream, role: Role, tasks: &Tasks) -> Self {
        let first_id = match role {
            Role::Server(_) => FIRST_SERVER_STREAM_ID,
            Role::ClientShared | Role::ClientSingle { .. } => FIRST_STREAM_ID,
        };
        let (read, write) = Box::new(io).into_split();
        let core = Arc::new(Core {
            state: Mutex::new(SessionState {
                phase: SessionPhase::Open(role),
                streams: HashMap::new(),
            }),
            last_id: AtomicU32::new(first_id - 2),
            writer: FrameWriter::new(write),
            bucket: AtomicI64::new(MAX_RECEIVE_BUFFER),
            bucket_notify: Notify::new(),
            accept_notify: Notify::new(),
            tasks: tasks.clone(),
        });
        let reader = {
            let guard = CloseOnDrop(core.clone());
            let core = core.clone();
            tasks.spawn(async move {
                let _guard = guard;
                let res = read_loop(&core, read).await;
                core.close(res.err().map_or(CloseReason::Shutdown, CloseReason::Error));
            })
        };
        let driver = {
            let guard = CloseOnDrop(core.clone());
            let core = core.clone();
            tasks.spawn(async move {
                let _guard = guard;
                let _ = poll_fn(|cx| core.writer.poll_drive(cx)).await;
                core.close(CloseReason::Shutdown);
            })
        };
        SmuxSession {
            core,
            tasks: Some([reader, driver]),
        }
    }

    /// Closes the session, joins its reader and driver tasks directly, and returns the first
    /// protocol, transport, or control-queue overflow error recorded by the session.
    pub(super) async fn shutdown(mut self) -> io::Result<()> {
        self.core.close(CloseReason::Shutdown);
        if let Some(tasks) = self.tasks.take() {
            for task in tasks {
                task.abort();
                let _ = task.await;
            }
        }
        self.core.writer.error().map_or(Ok(()), Err)
    }
}

async fn read_loop(core: &Arc<Core>, mut io: BoxRead) -> io::Result<()> {
    loop {
        while core.bucket.load(Ordering::Relaxed) <= 0 {
            if core.is_closed() {
                return Ok(());
            }
            core.bucket_notify.notified().await;
        }
        let mut first = [0u8; 1];
        if io.read(&mut first).await? == 0 {
            return Ok(());
        }
        let mut rest = [0u8; 7];
        io.read_exact(&mut rest).await?;
        let [version] = first;
        let [cmd, l0, l1, s0, s1, s2, s3] = rest;
        if version != VERSION {
            return Err(invalid("smux: invalid protocol version"));
        }
        let len = usize::from(u16::from_le_bytes([l0, l1]));
        let sid = u32::from_le_bytes([s0, s1, s2, s3]);
        match cmd {
            CMD_NOP => {}
            CMD_SYN => accept(core, sid)?,
            CMD_FIN => {
                let entry = lock(&core.state).streams.get(&sid).cloned();
                if let Some(entry) = entry
                    && entry.inbox.fin()
                {
                    let queued = match &mut lock(&core.state).phase {
                        SessionPhase::Open(Role::Server(server)) => server.remove(sid),
                        _ => None,
                    };
                    entry.release_unclaimed();
                    drop(queued);
                }
            }
            CMD_PSH => {
                if len == 0 {
                    continue;
                }
                let mut payload = vec![0u8; len];
                io.read_exact(&mut payload).await?;
                // Held through the push: a close takes this lock before it fails the inboxes,
                // so a frame whose stream was found is queued ahead of the close's error.
                let state = lock(&core.state);
                if let Some(entry) = state.streams.get(&sid) {
                    core.bucket
                        .fetch_sub(i64::try_from(len).unwrap_or(i64::MAX), Ordering::Relaxed);
                    if !entry.inbox.push(Bytes::from(payload)) {
                        core.return_tokens(len);
                    }
                }
            }
            CMD_UPD => {
                let mut update = [0u8; 8];
                io.read_exact(&mut update).await?;
            }
            _ => return Err(invalid("smux: invalid command")),
        }
    }
}

/// A SYN for a stream id already open is ignored, as sagernet/smux does (`session.go:429`).
/// When the unclaimed-stream quota is full, rejects the SYN with a non-blocking FIN queued
/// on the writer (aborting the session if the bounded control queue is full).
fn accept(core: &Arc<Core>, sid: u32) -> io::Result<()> {
    {
        let mut state = lock(&core.state);
        let SessionState { streams, phase } = &mut *state;
        let SessionPhase::Open(Role::Server(server)) = phase else {
            return Ok(());
        };
        match streams.entry(sid) {
            std::collections::hash_map::Entry::Occupied(_) => return Ok(()),
            std::collections::hash_map::Entry::Vacant(slot) => {
                let Some(guard) = server.unclaimed.try_acquire_owned(1) else {
                    drop(state);
                    return core.queue_rejection_fin(sid);
                };
                let entry = Entry::new(Some(guard));
                let stream = SmuxStream::new(sid, core.clone(), entry.clone());
                slot.insert(entry);
                server.queue.push_back(AcceptedSmux::new(stream));
            }
        }
    }
    core.accept_notify.notify_one();
    Ok(())
}

impl Drop for SmuxSession {
    fn drop(&mut self) {
        let action = self.core.close(CloseReason::SessionDrop);
        if let Some(tasks) = self.tasks.take() {
            tasks.iter().for_each(JoinHandle::abort);
        }
        if matches!(action, DropDrain::Done) {
            return;
        }
        let id = FIRST_STREAM_ID;
        let deadline = tokio::time::Instant::now() + DRAIN_TIMEOUT;
        let writer = self.core.writer.clone();
        self.core.tasks.spawn_detached(async move {
            let _ = tokio::time::timeout_at(deadline, async {
                if matches!(action, DropDrain::SendFinThenDrain) {
                    send_frame(&writer, CMD_FIN, id).await?;
                }
                poll_fn(|cx| writer.poll_shutdown(cx)).await
            })
            .await;
            writer.close();
        });
    }
}

impl MuxSession for SmuxSession {
    fn open(&self) -> BoxFuture<'_, io::Result<BoxStream>> {
        Box::pin(async move {
            let (id, entry) = {
                let mut state = lock(&self.core.state);
                if matches!(state.phase, SessionPhase::Closed) {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                let id = self
                    .core
                    .last_id
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, next_id)
                    .ok()
                    .and_then(next_id)
                    .ok_or_else(|| io::Error::other("smux: streams exhausted"))?;
                let entry = Entry::new(None);
                state.streams.insert(id, entry.clone());
                (id, entry)
            };
            let stream = SmuxStream::new(id, self.core.clone(), entry);
            let sent = send_frame(&self.core.writer, CMD_SYN, id).await;
            self.core.close_on_err(sent)?;
            Ok(Box::new(stream) as BoxStream)
        })
    }

    fn streams(&self) -> usize {
        lock(&self.core.state).streams.len()
    }

    fn is_closed(&self) -> bool {
        self.core.is_closed()
    }

    fn close(&self) {
        self.core.close(CloseReason::Shutdown);
        if let Some(tasks) = &self.tasks {
            tasks.iter().for_each(JoinHandle::abort);
        }
    }

    fn can_take_new_request(&self) -> bool {
        next_id(self.core.last_id.load(Ordering::Relaxed)).is_some()
    }
}

/// The id after `last`, none past the last one.
fn next_id(last: u32) -> Option<u32> {
    last.checked_add(2)
}

struct Shared {
    id: u32,
    core: Arc<Core>,
    entry: Arc<Entry>,
    closed: AtomicBool,
}

impl Shared {
    fn close_inbox(&self) {
        let dropped = self.entry.inbox.close_read();
        if dropped > 0 {
            self.core.return_tokens(dropped);
        }
    }

    fn release(&self) {
        lock(&self.core.state).streams.remove(&self.id);
        self.entry.release_unclaimed();
        self.close_inbox();
    }
}

struct SmuxRead {
    shared: Arc<Shared>,
}

struct SmuxWrite {
    shared: Arc<Shared>,
    turn: Turn,
}

pub(super) struct SmuxStream {
    write: SmuxWrite,
    read: SmuxRead,
}

impl SmuxStream {
    fn new(id: u32, core: Arc<Core>, entry: Arc<Entry>) -> Self {
        let turn = Turn::new(core.writer.clone());
        let shared = Arc::new(Shared {
            id,
            core,
            entry,
            closed: AtomicBool::new(false),
        });
        SmuxStream {
            write: SmuxWrite {
                shared: shared.clone(),
                turn,
            },
            read: SmuxRead { shared },
        }
    }
}

impl AsyncRead for SmuxRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let shared = &*self.get_mut().shared;
        if shared.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Ok(()));
        }
        let n = ready!(shared.entry.inbox.poll_read(cx, buf))?;
        if n > 0 {
            shared.core.return_tokens(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for SmuxRead {
    fn drop(&mut self) {
        self.shared.close_inbox();
    }
}

impl AsyncWrite for SmuxWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let shared = &*this.shared;
        if shared.closed.load(Ordering::Relaxed) || shared.entry.inbox.finned() {
            this.turn.leave();
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let take = data.len().min(MAX_FRAME);
        let Some(chunk) = data.get(..take).filter(|chunk| !chunk.is_empty()) else {
            return Poll::Ready(Ok(0));
        };
        let id = shared.id;
        let sent = ready!(
            this.turn
                .poll_send(cx, |out| put_frame(out, CMD_PSH, id, chunk))
        );
        shared.core.close_on_err(sent)?;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let flushed = ready!(self.shared.core.writer.poll_flush(cx));
        Poll::Ready(self.shared.core.close_on_err(flushed))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shared.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Ok(()));
        }
        let id = this.shared.id;
        let sent = ready!(
            this.turn
                .poll_send(cx, |out| put_frame(out, CMD_FIN, id, &[]))
        );
        let shared = &*this.shared;
        shared.core.close_on_err(sent)?;
        shared.closed.store(true, Ordering::Relaxed);
        if let SessionPhase::Open(Role::ClientSingle { fin_sent }) =
            &mut lock(&shared.core.state).phase
        {
            *fin_sent = true;
        }
        shared.release();
        Poll::Ready(Ok(()))
    }
}

/// Smux has no half-close, so like `poll_shutdown` this ends the whole stream.
/// Claimed server streams and shared client streams send FIN in order via the session writer;
/// [`reject`] has already closed an unclaimed one.
impl Drop for SmuxWrite {
    fn drop(&mut self) {
        self.turn.leave();
        let shared = &*self.shared;
        if shared.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        if !matches!(
            lock(&shared.core.state).phase,
            SessionPhase::Open(Role::ClientShared | Role::Server(_))
        ) {
            shared.release();
            return;
        }
        shared.close_inbox();
        let mut ticket = None;
        let sent = shared.core.writer.poll_send(
            &mut Context::from_waker(Waker::noop()),
            &mut ticket,
            |out| put_frame(out, CMD_FIN, shared.id, &[]),
        );
        if let Some(ticket) = ticket {
            shared.core.writer.leave(ticket);
        }
        match sent {
            Poll::Ready(sent) => {
                let _ = shared.core.close_on_err(sent);
                shared.release();
            }
            Poll::Pending => {
                let owned = self.shared.clone();
                shared.core.tasks.spawn_detached(async move {
                    let sent = send_frame(&owned.core.writer, CMD_FIN, owned.id).await;
                    let _ = owned.core.close_on_err(sent);
                    owned.release();
                });
            }
        }
    }
}

impl AsyncRead for SmuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
    }
}

impl AsyncWrite for SmuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().write).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
    }
}

impl Stream for SmuxStream {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let SmuxStream { write, read } = *self;
        (Box::new(read), Box::new(write))
    }
}

#[cfg(test)]
mod tests {
    use std::task::Wake;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    fn frame(cmd: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_frame(&mut out, cmd, sid, payload);
        out
    }

    async fn read_frame(far: &mut (impl AsyncRead + Unpin)) -> (u8, u32, Vec<u8>) {
        let mut header = [0u8; 8];
        far.read_exact(&mut header).await.unwrap();
        let [_, cmd, l0, l1, s0, s1, s2, s3] = header;
        let mut payload = vec![0; usize::from(u16::from_le_bytes([l0, l1]))];
        far.read_exact(&mut payload).await.unwrap();
        (cmd, u32::from_le_bytes([s0, s1, s2, s3]), payload)
    }

    async fn next_frame(far: &mut (impl AsyncRead + Unpin)) -> (u8, u32) {
        let mut header = [0u8; 8];
        far.read_exact(&mut header).await.unwrap();
        let [_, cmd, l0, l1, s0, s1, s2, s3] = header;
        let mut payload = vec![0; usize::from(u16::from_le_bytes([l0, l1]))];
        far.read_exact(&mut payload).await.unwrap();
        (cmd, u32::from_le_bytes([s0, s1, s2, s3]))
    }

    #[tokio::test]
    async fn first_smux_syn_matches_mihomo_and_sing_box_client_bytes() {
        let (near, mut far) = duplex(128);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let _first = session.open().await.unwrap();
        let mut header = [0; 8];
        far.read_exact(&mut header).await.unwrap();
        assert_eq!(header, [1, 0, 0, 0, 3, 0, 0, 0]);
        let _second = session.open().await.unwrap();
        far.read_exact(&mut header).await.unwrap();
        assert_eq!(header, [1, 0, 0, 0, 5, 0, 0, 0]);
    }

    #[tokio::test]
    async fn opening_past_the_last_id_fails_without_reusing_one() {
        let (near, mut far) = duplex(128);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        session.core.last_id.store(u32::MAX - 2, Ordering::Relaxed);
        assert!(session.can_take_new_request());
        let _last = session.open().await.unwrap();
        assert_eq!(next_frame(&mut far).await, (CMD_SYN, u32::MAX));
        for _ in 0..2 {
            assert!(session.open().await.is_err());
        }
        assert_eq!(session.streams(), 1);
        assert!(!session.can_take_new_request());
    }

    #[tokio::test]
    async fn a_stream_the_peer_has_ended_takes_no_more_writes() {
        let (near, mut far) = duplex(128);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        assert_eq!(next_frame(&mut far).await, (CMD_SYN, 3));
        far.write_all(&frame(CMD_FIN, 3, &[])).await.unwrap();
        assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
        let err = stream.write(b"x").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    async fn psh_frames(far: &mut (impl AsyncRead + Unpin), count: usize) -> Vec<u32> {
        let mut ids = Vec::new();
        while ids.len() < count {
            let (cmd, sid) = next_frame(far).await;
            if cmd == CMD_PSH {
                ids.push(sid);
            }
        }
        ids
    }

    #[tokio::test]
    async fn streams_waiting_on_a_full_session_take_turns_in_arrival_order() {
        let (near, mut far) = duplex(64);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut streams = Vec::new();
        for _ in 0..4 {
            streams.push(session.open().await.unwrap());
            next_frame(&mut far).await;
        }
        let mut writers = Vec::new();
        for (n, mut stream) in streams.into_iter().enumerate() {
            writers.push(tokio::spawn(async move {
                stream.write_all(&[2; 1000]).await.unwrap();
                if n == 0 {
                    stream.write_all(&[2; 1000]).await.unwrap();
                }
                stream
            }));
            for _ in 0..4 {
                tokio::task::yield_now().await;
            }
        }
        let ids = tokio::time::timeout(Duration::from_secs(5), psh_frames(&mut far, 5))
            .await
            .expect("a waiting stream never got the session");
        let first_id = FIRST_STREAM_ID;
        assert_eq!(
            ids,
            [first_id, first_id, first_id + 2, first_id + 4, first_id + 6]
        );
        for writer in writers {
            writer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_writer_gone_mid_frame_leaves_the_whole_frame_before_the_next() {
        let (near, mut far) = duplex(64);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut first = session.open().await.unwrap();
        let mut second = session.open().await.unwrap();
        next_frame(&mut far).await;
        next_frame(&mut far).await;
        tokio::time::timeout(Duration::from_secs(1), first.write_all(&[1; 1000]))
            .await
            .expect("a taken frame kept its write pending")
            .unwrap();
        drop(first);
        let other = tokio::spawn(async move {
            second.write_all(&[2; 500]).await.unwrap();
            second
        });
        let frames = tokio::time::timeout(Duration::from_secs(5), async {
            let mut frames = Vec::new();
            while frames.len() < 2 {
                let (cmd, sid, payload) = read_frame(&mut far).await;
                if cmd == CMD_PSH {
                    frames.push((sid, payload));
                }
            }
            frames
        })
        .await
        .expect("the frame left half written held up the session");
        assert_eq!(frames[0], (FIRST_STREAM_ID, vec![1; 1000]));
        assert_eq!(frames[1], (FIRST_STREAM_ID + 2, vec![2; 500]));
        other.await.unwrap();
    }

    #[tokio::test]
    async fn a_frame_nobody_follows_is_finished_by_the_session() {
        let (near, mut far) = duplex(64);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut stream = session.open().await.unwrap();
        next_frame(&mut far).await;
        stream.write_all(&[4; 5000]).await.unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut far))
            .await
            .expect("a half-written frame waited for another writer");
        assert_eq!(frame, (CMD_PSH, FIRST_STREAM_ID, vec![4; 5000]));
        drop(stream);
    }

    #[derive(Default)]
    struct Wakes(std::sync::atomic::AtomicUsize);

    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[tokio::test]
    async fn a_writer_that_keeps_writing_never_wakes_the_session() {
        let (near, mut far) = duplex(64);
        let writer = FrameWriter::new(Box::new(near));
        let wakes = Arc::new(Wakes::default());
        let driver = std::task::Waker::from(wakes.clone());
        assert!(
            writer
                .poll_drive(&mut Context::from_waker(&driver))
                .is_pending()
        );
        let reader = tokio::spawn(async move {
            let mut sink = Vec::new();
            far.read_to_end(&mut sink).await.unwrap();
            sink.len()
        });
        let mut turn = Turn::new(writer.clone());
        for _ in 0..50 {
            poll_fn(|cx| turn.poll_send(cx, |out| put_frame(out, CMD_PSH, 3, &[7; 1000])))
                .await
                .unwrap();
        }
        poll_fn(|cx| writer.poll_flush(cx)).await.unwrap();
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
        writer.close();
        assert_eq!(reader.await.unwrap(), 50 * 1008);
    }

    #[tokio::test]
    async fn a_writer_dropped_while_waiting_leaves_its_place_to_the_next() {
        let (near, mut far) = duplex(64);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut streams = Vec::new();
        for _ in 0..3 {
            streams.push(session.open().await.unwrap());
            next_frame(&mut far).await;
        }
        let mut third = streams.pop().unwrap();
        let mut second = streams.pop().unwrap();
        let mut first = streams.pop().unwrap();
        let busy = tokio::spawn(async move {
            first.write_all(&[1; 1000]).await.unwrap();
            first
        });
        tokio::task::yield_now().await;
        {
            let write = second.write_all(&[2; 1000]);
            tokio::pin!(write);
            assert!(futures_util::poll!(write.as_mut()).is_pending());
        }
        drop(second);
        let last = tokio::spawn(async move {
            third.write_all(&[3; 1000]).await.unwrap();
            third
        });
        let frames = tokio::time::timeout(Duration::from_secs(5), async {
            let mut frames = Vec::new();
            while frames.len() < 2 {
                let (cmd, sid, payload) = read_frame(&mut far).await;
                if cmd == CMD_PSH {
                    frames.push((sid, payload));
                }
            }
            frames
        })
        .await
        .expect("a dropped waiter held its place");
        assert_eq!(frames[0], (FIRST_STREAM_ID, vec![1; 1000]));
        assert_eq!(frames[1], (FIRST_STREAM_ID + 4, vec![3; 1000]));
        busy.await.unwrap();
        last.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn writes_cancelled_at_random_never_tear_a_frame_or_stall_the_session() {
        const STREAMS: u32 = 8;
        const WRITES: u32 = 300;
        let (near, far) = duplex(256);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let reader = tokio::spawn(async move {
            let mut far = far;
            let mut frames = 0usize;
            loop {
                let mut header = [0u8; 8];
                if far.read_exact(&mut header).await.is_err() {
                    return frames;
                }
                let [_, cmd, l0, l1, s0, s1, s2, s3] = header;
                let sid = u32::from_le_bytes([s0, s1, s2, s3]);
                let mut payload = vec![0; usize::from(u16::from_le_bytes([l0, l1]))];
                far.read_exact(&mut payload).await.unwrap();
                if cmd == CMD_PSH {
                    let marker = u8::try_from(sid % 251).unwrap();
                    assert!(
                        payload.iter().all(|&b| b == marker),
                        "stream {sid} sent a torn frame"
                    );
                    frames += 1;
                }
            }
        });
        let mut writers = Vec::new();
        for n in 0..STREAMS {
            let mut stream = session.open().await.unwrap();
            writers.push(tokio::spawn(async move {
                let sid = FIRST_STREAM_ID + 2 * n;
                let marker = u8::try_from(sid % 251).unwrap();
                let mut seed = sid.wrapping_mul(2_654_435_761);
                for _ in 0..WRITES {
                    seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                    let len = 1 + usize::try_from(seed >> 20).unwrap() % 3000;
                    let wait = Duration::from_micros(u64::from(seed >> 24) % 200);
                    let _ = tokio::time::timeout(wait, stream.write_all(&vec![marker; len])).await;
                }
                stream.write_all(&[marker; 10]).await.unwrap();
                stream
            }));
        }
        let mut streams = Vec::new();
        for writer in writers {
            streams.push(
                tokio::time::timeout(Duration::from_secs(20), writer)
                    .await
                    .expect("a cancelled write stalled the session")
                    .unwrap(),
            );
        }
        drop(streams);
        drop(session);
        let frames = tokio::time::timeout(Duration::from_secs(5), reader)
            .await
            .expect("the session never closed")
            .unwrap();
        assert!(frames >= usize::try_from(STREAMS).unwrap());
    }

    #[tokio::test]
    async fn streams_contending_for_the_session_alternate() {
        const FRAMES: usize = 200;
        let (near, mut far) = duplex(64);
        let session = SmuxSession::new(
            Box::new(near),
            &concord_common::Tasks::current(Default::default(), Default::default()),
        );
        let mut writers = Vec::new();
        for _ in 0..2 {
            let mut stream = session.open().await.unwrap();
            writers.push(tokio::spawn(async move {
                for _ in 0..FRAMES {
                    stream.write_all(&[3; 1000]).await.unwrap();
                }
                stream
            }));
        }
        let ids = tokio::time::timeout(Duration::from_secs(10), psh_frames(&mut far, 2 * FRAMES))
            .await
            .expect("a stream starved");
        for id in [FIRST_STREAM_ID, FIRST_STREAM_ID + 2] {
            assert_eq!(ids.iter().filter(|&&sid| sid == id).count(), FRAMES);
        }
        let longest_run = ids.chunk_by(|a, b| a == b).map(<[u32]>::len).max().unwrap();
        assert!(
            longest_run <= 2,
            "one stream held the session for {longest_run} frames"
        );
        for writer in writers {
            writer.await.unwrap();
        }
    }

    #[tokio::test]
    async fn dropping_either_half_first_leaves_the_session_to_other_streams() {
        for read_first in [true, false] {
            let (near, far) = duplex(64 * 1024);
            let (mut far_read, mut far_write) = tokio::io::split(far);
            let session = SmuxSession::new(
                Box::new(near),
                &concord_common::Tasks::current(Default::default(), Default::default()),
            );
            let first = session.open().await.unwrap();
            let mut second = session.open().await.unwrap();
            assert_eq!(next_frame(&mut far_read).await, (CMD_SYN, FIRST_STREAM_ID));
            assert_eq!(
                next_frame(&mut far_read).await,
                (CMD_SYN, FIRST_STREAM_ID + 2)
            );
            let (read, write) = first.into_split();
            let rest: Box<dyn Send> = if read_first {
                drop(read);
                Box::new(write)
            } else {
                drop(write);
                Box::new(read)
            };
            let flood = usize::try_from(MAX_RECEIVE_BUFFER).unwrap() / MAX_FRAME + 8;
            tokio::time::timeout(Duration::from_secs(10), async {
                if !read_first {
                    assert_eq!(next_frame(&mut far_read).await, (CMD_FIN, FIRST_STREAM_ID));
                }
                let chunk = vec![7u8; MAX_FRAME];
                for _ in 0..flood {
                    far_write
                        .write_all(&frame(CMD_PSH, FIRST_STREAM_ID, &chunk))
                        .await
                        .unwrap();
                }
                far_write
                    .write_all(&frame(CMD_PSH, FIRST_STREAM_ID + 2, b"ok"))
                    .await
                    .unwrap();
                let mut got = [0u8; 2];
                second.read_exact(&mut got).await.unwrap();
                assert_eq!(&got, b"ok");
                drop(rest);
                if read_first {
                    assert_eq!(next_frame(&mut far_read).await, (CMD_FIN, FIRST_STREAM_ID));
                }
            })
            .await
            .expect("a dropped half held the session up");
        }
    }

    #[tokio::test]
    async fn accepted_smux_dropped_before_poll_releases_quota_and_queues_fin() {
        let (near, far) = duplex(1 << 20);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let tracker = tokio_util::task::TaskTracker::new();
        let stop = tokio_util::sync::CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), stop.clone());
        let session = SmuxSession::server(Box::new(near), &tasks);

        let mut syns = Vec::with_capacity(ACCEPT_BACKLOG * 8);
        for i in 0..ACCEPT_BACKLOG {
            let sid = 3 + 2 * u32::try_from(i).unwrap();
            syns.extend_from_slice(&frame(CMD_SYN, sid, &[]));
        }
        far_write.write_all(&syns).await.unwrap();

        let first = session.accept().await.unwrap();
        // Drop before polling any read/write on the stream: must queue FIN non-blockingly and
        // release the unclaimed slot immediately.
        drop(first);
        assert_eq!(next_frame(&mut far_read).await, (CMD_FIN, 3));

        let replacement_sid = 3 + 2 * u32::try_from(ACCEPT_BACKLOG).unwrap();
        let excess_sid = replacement_sid + 2;
        far_write
            .write_all(&frame(CMD_SYN, replacement_sid, &[]))
            .await
            .unwrap();
        far_write
            .write_all(&frame(CMD_SYN, excess_sid, &[]))
            .await
            .unwrap();
        assert_eq!(next_frame(&mut far_read).await, (CMD_FIN, excess_sid));

        session.shutdown().await.unwrap();
        assert!(tracker.is_empty());
    }

    #[test]
    fn cancelled_flush_mid_fin_and_pending_fin_flush_still_wake_driver() {
        use std::sync::atomic::{AtomicBool, AtomicUsize};

        let gate = Arc::new(AtomicUsize::new(4));
        let flush_ready = Arc::new(AtomicBool::new(true));
        let stored_waker: Arc<Mutex<Option<std::task::Waker>>> = Arc::default();
        struct PartialIo {
            gate: Arc<AtomicUsize>,
            flush_ready: Arc<AtomicBool>,
            waker: Arc<Mutex<Option<std::task::Waker>>>,
            written: Vec<u8>,
        }
        impl AsyncWrite for PartialIo {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let left = self.gate.load(Ordering::Acquire);
                if left == 0 {
                    *lock(&self.waker) = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                let n = buf.len().min(left);
                self.written.extend_from_slice(&buf[..n]);
                self.gate.fetch_sub(n, Ordering::AcqRel);
                Poll::Ready(Ok(n))
            }
            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                if !self.flush_ready.load(Ordering::Acquire) {
                    *lock(&self.waker) = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let writer = FrameWriter::new(Box::new(PartialIo {
            gate: gate.clone(),
            flush_ready: flush_ready.clone(),
            waker: stored_waker.clone(),
            written: Vec::new(),
        }));
        let driver_wakes = Arc::new(Wakes::default());
        let driver_waker = std::task::Waker::from(driver_wakes.clone());
        assert!(
            writer
                .poll_drive(&mut Context::from_waker(&driver_waker))
                .is_pending()
        );
        // 1. Mid-FIN write Pending: queue FIN(3) and FIN(5), drive 4 bytes of FIN(3).
        assert!(writer.try_queue_fin(3).unwrap());
        assert!(writer.try_queue_fin(5).unwrap());
        assert!(
            writer
                .poll_drive(&mut Context::from_waker(&driver_waker))
                .is_pending()
        );
        // Allow 8 more bytes: temporary poll_flush finishes FIN(3) and half-writes FIN(5) (4 B).
        gate.store(8, Ordering::Release);
        let flush_wakes = Arc::new(Wakes::default());
        let flush_waker = std::task::Waker::from(flush_wakes.clone());
        assert!(
            writer
                .poll_flush(&mut Context::from_waker(&flush_waker))
                .is_pending()
        );
        let before = driver_wakes.0.load(Ordering::Relaxed);
        lock(&stored_waker).take().unwrap().wake();
        assert!(
            driver_wakes.0.load(Ordering::Relaxed) > before,
            "cancelled poll_flush lost driver wakeup mid-FIN"
        );

        // 2. Last FIN write Ready but underlying poll_flush Pending: temporary poll_flush
        //    overwrites underlying flush waker and is cancelled; driver MUST still wake!
        flush_ready.store(false, Ordering::Release);
        gate.store(usize::MAX, Ordering::Release);
        assert!(
            writer
                .poll_drive(&mut Context::from_waker(&driver_waker))
                .is_pending()
        );
        assert!(
            writer
                .poll_flush(&mut Context::from_waker(&flush_waker))
                .is_pending()
        );
        let before_flush = driver_wakes.0.load(Ordering::Relaxed);
        lock(&stored_waker).take().unwrap().wake();
        assert!(
            driver_wakes.0.load(Ordering::Relaxed) > before_flush,
            "cancelled poll_flush lost driver wakeup while last FIN flush was Pending"
        );
        // Completing the flush clears fin_unflushed cleanly.
        flush_ready.store(true, Ordering::Release);
        assert!(
            writer
                .poll_drive(&mut Context::from_waker(&driver_waker))
                .is_pending()
        );
    }

    #[tokio::test]
    async fn data_after_peer_fin_is_dropped_and_its_tokens_returned() {
        let (near, mut far) = duplex(1 << 10);
        let session = SmuxSession::server(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        far.write_all(&frame(CMD_SYN, 3, &[])).await.unwrap();
        let mut stream = session.accept().await.unwrap().claim().unwrap();
        for wire in [
            frame(CMD_PSH, 3, b"a"),
            frame(CMD_FIN, 3, &[]),
            frame(CMD_PSH, 3, b"late"),
            frame(CMD_SYN, 5, &[]),
        ] {
            far.write_all(&wire).await.unwrap();
        }
        session.accept().await.unwrap();

        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"a");
        assert_eq!(stream.read(&mut [0; 4]).await.unwrap(), 0);
        assert_eq!(
            session.core.bucket.load(Ordering::Relaxed),
            MAX_RECEIVE_BUFFER
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_close_cannot_overtake_a_frame_whose_stream_was_found() {
        /// A chunk whose drop, which the inbox runs under its own lock, waits for `release`.
        struct Held {
            entered: std::sync::mpsc::Sender<()>,
            release: std::sync::mpsc::Receiver<()>,
        }
        impl AsRef<[u8]> for Held {
            fn as_ref(&self) -> &[u8] {
                b"x"
            }
        }
        impl Drop for Held {
            fn drop(&mut self) {
                let _ = self.entered.send(());
                let _ = self.release.recv();
            }
        }

        let (near, mut far) = duplex(1 << 10);
        let session = SmuxSession::server(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        far.write_all(&frame(CMD_SYN, 3, &[])).await.unwrap();
        let mut stream = session.accept().await.unwrap().claim().unwrap();
        let entry = lock(&session.core.state).streams.get(&3).cloned().unwrap();

        let (entered_tx, entered) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        assert!(entry.inbox.push(Bytes::from_owner(Held {
            entered: entered_tx,
            release: release_rx,
        })));
        let holder = std::thread::spawn({
            let entry = entry.clone();
            move || {
                let mut byte = [0u8; 1];
                let mut cx = Context::from_waker(Waker::noop());
                let _ = entry.inbox.poll_read(&mut cx, &mut ReadBuf::new(&mut byte));
            }
        });
        entered.recv_timeout(Duration::from_secs(5)).unwrap();

        far.write_all(&frame(CMD_PSH, 3, b"data")).await.unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while session.core.bucket.load(Ordering::Relaxed) == MAX_RECEIVE_BUFFER {
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(session.core.state.try_lock().is_err());
        let closer = std::thread::spawn({
            let core = session.core.clone();
            move || core.close_on_err::<()>(Err(io::ErrorKind::BrokenPipe.into()))
        });
        release.send(()).unwrap();
        holder.join().unwrap();
        assert!(closer.join().unwrap().is_err());

        let mut got = [0u8; 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"data");
        let end = stream.read(&mut got).await.unwrap_err();
        assert_eq!(end.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn paused_receiver_peer_fin_frees_accept_slot_for_new_syn() {
        let (near, far) = duplex(1 << 20);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let tracker = tokio_util::task::TaskTracker::new();
        let stop = tokio_util::sync::CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), stop.clone());
        let session = SmuxSession::server(Box::new(near), &tasks);

        // Receiver stays paused while 1024 SYNs fill the accept queue, peer FINs sid=5,
        // then sends new SYN(2051) + excess probe SYN(2053).
        let mut wire = Vec::with_capacity((ACCEPT_BACKLOG + 3) * 8);
        for i in 0..ACCEPT_BACKLOG {
            let sid = 3 + 2 * u32::try_from(i).unwrap();
            wire.extend_from_slice(&frame(CMD_SYN, sid, &[]));
        }
        let new_sid = 3 + 2 * u32::try_from(ACCEPT_BACKLOG).unwrap();
        let excess_sid = new_sid + 2;
        wire.extend_from_slice(&frame(CMD_FIN, 5, &[]));
        wire.extend_from_slice(&frame(CMD_SYN, new_sid, &[]));
        wire.extend_from_slice(&frame(CMD_SYN, excess_sid, &[]));
        far_write.write_all(&wire).await.unwrap();

        let mut fins = tokio::time::timeout(Duration::from_secs(2), async {
            [
                next_frame(&mut far_read).await,
                next_frame(&mut far_read).await,
            ]
        })
        .await
        .expect("timed out waiting for peer-FIN dequeue FIN and excess rejection FIN");
        fins.sort_by_key(|f| f.1);
        assert_eq!(fins, [(CMD_FIN, 5), (CMD_FIN, excess_sid)]);

        let mut received = Vec::with_capacity(ACCEPT_BACKLOG);
        for _ in 0..ACCEPT_BACKLOG {
            let s = session.accept().await.unwrap();
            received.push(s.id());
            drop(s);
        }
        assert!(!received.contains(&5));
        assert!(
            received.contains(&new_sid),
            "valid SYN {new_sid} after peer FIN was dropped while receiver was paused"
        );

        session.shutdown().await.unwrap();
        assert!(tracker.is_empty());
    }

    #[tokio::test]
    async fn closed_session_drops_send_no_fin_and_driver_error_propagates() {
        use std::sync::atomic::AtomicUsize;

        struct CountingFailWrite {
            fail_on_write: bool,
            writes_after_fail: Arc<AtomicUsize>,
        }
        impl AsyncRead for CountingFailWrite {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for CountingFailWrite {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.fail_on_write {
                    self.writes_after_fail.fetch_add(1, Ordering::SeqCst);
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "boom",
                    )));
                }
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl Stream for CountingFailWrite {
            concord_common::stream_policy!(default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp, into_split);
        }

        // Part A: driver write error is recorded and returned by shutdown().
        let writes = Arc::new(AtomicUsize::new(0));
        let tracker = tokio_util::task::TaskTracker::new();
        let stop = tokio_util::sync::CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), stop.clone());
        let session = SmuxSession::server(
            Box::new(CountingFailWrite {
                fail_on_write: true,
                writes_after_fail: writes.clone(),
            }),
            &tasks,
        );
        // Queue a FIN so the driver attempts a write and hits ConnectionReset.
        assert!(session.core.writer.try_queue_fin(99).unwrap());
        tokio::time::timeout(Duration::from_secs(1), async {
            while !session.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("driver error did not close session");
        let err = session.shutdown().await.expect_err("driver error was lost");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert!(tracker.is_empty());

        // Part B: dropping unclaimed/claimed streams OR claiming a stream whose full header was
        // already cached AFTER peer EOF returns None and writes 0 stray FIN bytes.
        let (near, far) = duplex(1 << 16);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let session = SmuxSession::server(Box::new(near), &tasks);
        far_write.write_all(&frame(CMD_SYN, 3, &[])).await.unwrap();
        far_write.write_all(&frame(CMD_SYN, 5, &[])).await.unwrap();
        far_write.write_all(&frame(CMD_SYN, 7, &[])).await.unwrap();
        far_write
            .write_all(&frame(CMD_PSH, 7, &[0, 0, 1, 1, 2, 3, 4, 0, 80]))
            .await
            .unwrap();
        let unclaimed = session.accept().await.unwrap();
        let claimed = session.accept().await.unwrap().claim().unwrap();
        let mut cached = session.accept().await.unwrap();
        // Read the complete stream request header before Core closes.
        let mut hdr = [0u8; 9];
        cached.read_exact(&mut hdr).await.unwrap();
        // Close peer write half -> read_loop exits with EOF and closes Core + writer atomically.
        far_write.shutdown().await.unwrap();
        assert!(session.accept().await.is_none());
        assert!(cached.claim().is_none());
        drop(unclaimed);
        drop(claimed);
        assert!(
            session.core.writer.try_queue_fin(99).is_err(),
            "writer must reject FIN queueing once Core is closed"
        );
        tokio::task::yield_now().await;
        session.shutdown().await.unwrap();
        let mut stray = Vec::new();
        far_read.read_to_end(&mut stray).await.unwrap();
        assert!(
            stray.is_empty(),
            "dropping streams after Core closed wrote stray FIN bytes: {stray:?}"
        );
        assert!(tracker.is_empty());
    }

    #[tokio::test]
    async fn claimed_stream_drop_does_not_abort_session_when_rejection_queue_full() {
        let (near, far) = duplex(1 << 20);
        let (near_read, near_write) = tokio::io::split(near);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let gate = Arc::new(std::sync::atomic::AtomicUsize::new(4));
        let waiter: Arc<Mutex<Option<Waker>>> = Arc::default();
        struct GatedWrite {
            read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
            write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
            gate: Arc<std::sync::atomic::AtomicUsize>,
            waiter: Arc<Mutex<Option<Waker>>>,
        }
        impl AsyncRead for GatedWrite {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for GatedWrite {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let left = self.gate.load(Ordering::Acquire);
                if left == 0 {
                    *lock(&self.waiter) = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                let take = buf.len().min(left);
                let n = ready!(Pin::new(&mut self.write).poll_write(cx, &buf[..take]))?;
                self.gate.fetch_sub(n, Ordering::AcqRel);
                Poll::Ready(Ok(n))
            }
            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().write).poll_flush(cx)
            }
            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
            }
        }
        impl Stream for GatedWrite {
            concord_common::stream_policy!(default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp, into_split);
        }

        let tracker = tokio_util::task::TaskTracker::new();
        let stop = tokio_util::sync::CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), stop.clone());
        let session = SmuxSession::server(
            Box::new(GatedWrite {
                read: near_read,
                write: near_write,
                gate: gate.clone(),
                waiter: waiter.clone(),
            }),
            &tasks,
        );
        far_write.write_all(&frame(CMD_SYN, 3, &[])).await.unwrap();
        let mut claimed = session.accept().await.unwrap().claim().unwrap();
        // Half-write a frame on sid=3 so FrameWriter is occupied.
        claimed.write_all(b"hi").await.unwrap();
        let mut partial = [0u8; 4];
        far_read.read_exact(&mut partial).await.unwrap();
        // Fill all 1024 rejection FIN slots directly.
        for i in 0..ACCEPT_BACKLOG {
            assert!(
                session
                    .core
                    .writer
                    .try_queue_fin(1001 + 2 * u32::try_from(i).unwrap())
                    .unwrap()
            );
        }
        // Dropping the claimed stream while rejection queue is full must NOT abort the session!
        drop(claimed);
        tokio::task::yield_now().await;
        assert!(
            !session.is_closed(),
            "dropping a claimed stream aborted the session when rejection FIN queue was full"
        );
        // Unblock writer and verify session completes cleanly without error.
        gate.store(usize::MAX, Ordering::Release);
        if let Some(w) = lock(&waiter).take() {
            w.wake();
        }
        far_write.shutdown().await.unwrap();
        assert!(session.accept().await.is_none());
        session.shutdown().await.unwrap();
        assert!(tracker.is_empty());
    }

    #[tokio::test]
    async fn paused_receiver_non_empty_fined_streams_deliver_and_enforce_cap() {
        let (near, far) = duplex(1 << 20);
        let (mut far_read, mut far_write) = tokio::io::split(far);
        let tracker = tokio_util::task::TaskTracker::new();
        let stop = tokio_util::sync::CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), stop.clone());
        let session = SmuxSession::server(Box::new(near), &tasks);

        // Receiver stays paused while 1024 short streams each send SYN + PSH("ok") + FIN,
        // followed by excess SYN(2051). Non-empty FINed streams must stay queued (bounded at 1024),
        // rejecting the 1025th SYN with FIN while preserving every stream's buffered payload.
        let mut wire = Vec::with_capacity(ACCEPT_BACKLOG * 26 + 8);
        for i in 0..ACCEPT_BACKLOG {
            let sid = 3 + 2 * u32::try_from(i).unwrap();
            wire.extend_from_slice(&frame(CMD_SYN, sid, &[]));
            wire.extend_from_slice(&frame(CMD_PSH, sid, b"ok"));
            wire.extend_from_slice(&frame(CMD_FIN, sid, &[]));
        }
        let excess_sid = 3 + 2 * u32::try_from(ACCEPT_BACKLOG).unwrap();
        wire.extend_from_slice(&frame(CMD_SYN, excess_sid, &[]));
        far_write.write_all(&wire).await.unwrap();

        let (cmd, sid) = tokio::time::timeout(Duration::from_secs(2), next_frame(&mut far_read))
            .await
            .expect("excess SYN past 1024 buffered FINed streams did not receive rejection FIN");
        assert_eq!(
            (cmd, sid),
            (CMD_FIN, excess_sid),
            "non-empty FINed stream was prematurely dropped or excess SYN was not rejected"
        );

        for i in 0..ACCEPT_BACKLOG {
            let expected_sid = 3 + 2 * u32::try_from(i).unwrap();
            let mut s = tokio::time::timeout(Duration::from_secs(2), session.accept())
                .await
                .expect("accept timed out draining buffered FINed streams")
                .expect("session ended before delivering all 1024 buffered streams");
            assert_eq!(s.id(), expected_sid);
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            assert_eq!(
                buf, b"ok",
                "buffered PSH payload on sid={expected_sid} was lost on peer FIN before accept"
            );
            drop(s);
        }

        session.shutdown().await.unwrap();
        assert!(tracker.is_empty());
    }

    #[tokio::test]
    async fn claimed_stream_drop_write_error_propagates_as_session_error() {
        use std::sync::atomic::AtomicBool;

        struct FailDropWrite {
            read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
            allow_writes: Arc<std::sync::atomic::AtomicUsize>,
            block: Arc<AtomicBool>,
            waker: Arc<Mutex<Option<Waker>>>,
        }
        impl AsyncRead for FailDropWrite {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.read).poll_read(cx, buf)
            }
        }
        impl AsyncWrite for FailDropWrite {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.block.load(Ordering::Acquire) {
                    *lock(&self.waker) = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                if self.allow_writes.load(Ordering::Acquire) > 0 {
                    self.allow_writes.fetch_sub(1, Ordering::AcqRel);
                    return Poll::Ready(Ok(buf.len()));
                }
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "write failed on drop",
                )))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl Stream for FailDropWrite {
            concord_common::stream_policy!(default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp, into_split);
        }

        // Case 1: synchronous SmuxWrite::drop hits ConnectionReset directly in poll_send.
        // Case 2: blocked first frame finishes (1 allowed write), then async fallback FIN hits
        //         ConnectionReset directly so the fallback task is the sole error discoverer.
        for async_fallback in [false, true] {
            let (near, far) = duplex(1 << 16);
            let (near_read, _near_write) = tokio::io::split(near);
            let (_far_read, mut far_write) = tokio::io::split(far);
            let allow_writes = Arc::new(std::sync::atomic::AtomicUsize::new(usize::from(
                async_fallback,
            )));
            let block = Arc::new(AtomicBool::new(async_fallback));
            let waker: Arc<Mutex<Option<Waker>>> = Arc::default();
            let tracker = tokio_util::task::TaskTracker::new();
            let stop = tokio_util::sync::CancellationToken::new();
            let tasks = Tasks::current(tracker.clone(), stop.clone());
            let session = SmuxSession::server(
                Box::new(FailDropWrite {
                    read: near_read,
                    allow_writes,
                    block: block.clone(),
                    waker: waker.clone(),
                }),
                &tasks,
            );
            far_write.write_all(&frame(CMD_SYN, 3, &[])).await.unwrap();
            let mut claimed = session.accept().await.unwrap().claim().unwrap();
            if async_fallback {
                // Park a half-written frame in FrameWriter so Drop takes the async fallback path.
                let mut write_fut = std::pin::pin!(claimed.write_all(b"x"));
                let _ = poll_fn(|cx| {
                    let _ = write_fut.as_mut().poll(cx);
                    Poll::Ready(())
                })
                .await;
            }
            drop(claimed);
            if async_fallback {
                // Let the async fallback task queue behind the parked frame before unblocking.
                tokio::task::yield_now().await;
                block.store(false, Ordering::Release);
                if let Some(w) = lock(&waker).take() {
                    w.wake();
                }
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                while !session.is_closed() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("write error on claimed Drop did not close session");
            let err = session
                .shutdown()
                .await
                .expect_err("write error discovered by claimed stream Drop was reported as Ok");
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
            assert!(tracker.is_empty());
        }
    }
}
