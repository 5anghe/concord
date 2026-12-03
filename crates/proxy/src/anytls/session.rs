use std::future::poll_fn;
use std::io;
#[cfg(any(test, feature = "server"))]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use concord_common::stream_buffer::{ReadBufferOptions, StreamBuffer};
use concord_common::{BoxRead, BoxStream, Tasks};
use tokio::io::AsyncWrite;
use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;

use super::frame::{
    CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_SERVER_SETTINGS, CMD_SETTINGS,
    CMD_SYNACK, CMD_UPDATE_PADDING, Framer, frame,
};
#[cfg(feature = "server")]
use super::frame::{CMD_SYN, MAX_FRAME};
#[cfg(feature = "server")]
use super::owner::AcceptStream;
pub(super) use super::owner::{Chunk, Flow};
use super::owner::{
    ClosePlan, Entry, LentReader, OpenWatch, Owner, ReleaseAction, RemoteClose, SessionCloseGuard,
    StreamTable,
};
use super::padding::{Padding, parse_map};
use super::pool::Pool;
use super::reader::{Frame, FrameReader};
#[cfg(feature = "server")]
use super::stream::AnyTlsStream;
use super::writer::{ControlEnd, FrameWriter, OwnedWriteTry, run_fin_loop, run_write_loop};
pub(super) use super::writer::{Out, OwnedWrite, Payload};
use crate::util::lock;

const OUT_QUEUE: usize = 1;
const CHUNK_QUEUE: usize = 1;
const SYNACK_DEADLINE: Duration = Duration::from_secs(3);
pub(super) const CONTROL_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(test)]
type ContentionHook = Arc<dyn Fn() + Send + Sync>;

/// `Session.die` is the sole session-close authority, cancelled exclusively inside `Session.streams`.
pub(super) struct Session {
    pub(super) seq: u64,
    pub(super) out: mpsc::Sender<Out>,
    pub(super) writer: Mutex<Option<FrameWriter>>,
    reader: Mutex<LentReader>,
    returned: Notify,
    pub(super) streams: Mutex<StreamTable>,
    pub(super) die: CancellationToken,
    peer_version: AtomicU8,
    pub(super) idle_since: Mutex<Instant>,
    padding: Arc<ArcSwap<Padding>>,
    tasks: Tasks,
    role: Role,
    #[cfg(test)]
    rx_send_parked: Notify,
    #[cfg(test)]
    rx_deliver_pause: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    #[cfg(test)]
    rx_before_commit_sync: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    on_streams_lock_contended: Mutex<Option<ContentionHook>>,
    #[cfg(test)]
    lent_before_poll_sync: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    pub(super) control_send_parked: Notify,
    #[cfg(test)]
    pub(super) control_queued: Notify,
    #[cfg(test)]
    pub(super) fin_settled: Notify,
}

enum LaunchRole {
    Client {
        seq: u64,
        pool: Weak<Pool>,
    },
    #[cfg(feature = "server")]
    Server(ServerSide),
}

pub(super) enum Role {
    Client(OpenWatch),
    #[cfg(feature = "server")]
    Server(ServerSide),
}

impl Role {
    pub(super) fn open_watch(&self) -> Option<&OpenWatch> {
        match self {
            Role::Client(watch) => Some(watch),
            #[cfg(feature = "server")]
            Role::Server(_) => None,
        }
    }
}

fn parse_peer_version(raw: Option<&String>) -> Option<u8> {
    raw.and_then(|v| v.parse::<i64>().ok())
        .and_then(|v| (v > 0).then(|| u8::try_from(v).unwrap_or(u8::MAX)))
}

enum Step {
    Next,
    Reply(Vec<u8>),
    End,
    /// Ends the session once this frame is written.
    #[cfg(feature = "server")]
    EndWith(Vec<u8>),
}

impl Session {
    fn client_framer(padding: &Arc<ArcSwap<Padding>>, client_metadata: &str) -> Framer {
        let settings = format!(
            "v=2\nclient={client_metadata}\npadding-md5={}",
            padding.load().md5
        );
        Framer {
            buffering: true,
            buffer: frame(CMD_SETTINGS, 0, settings.as_bytes()),
            padding_on: true,
            counter: 0,
            padding: padding.clone(),
        }
    }

    pub(super) fn start(
        conn: BoxStream,
        seq: u64,
        pool: &Arc<Pool>,
        padding: Arc<ArcSwap<Padding>>,
        client_metadata: &str,
    ) -> Arc<Session> {
        let framer = Self::client_framer(&padding, client_metadata);
        Session::launch(
            conn,
            framer,
            LaunchRole::Client {
                seq,
                pool: Arc::downgrade(pool),
            },
            padding,
            &pool.tasks,
        )
    }

    fn launch(
        conn: BoxStream,
        framer: Framer,
        launch_role: LaunchRole,
        padding: Arc<ArcSwap<Padding>>,
        tasks: &Tasks,
    ) -> Arc<Session> {
        let (seq, role, owner) = match launch_role {
            LaunchRole::Client { seq, pool } => {
                (seq, Role::Client(OpenWatch::default()), Owner::Pooled(pool))
            }
            #[cfg(feature = "server")]
            LaunchRole::Server(server) => (0, Role::Server(server), Owner::Server),
        };
        let (out, queue) = mpsc::channel(OUT_QUEUE);
        let (fin_tx, fin_rx) = mpsc::channel(concord_transport::MAX_INCOMING_STREAMS);
        let (source, sink) = conn.into_split();
        let session = Arc::new(Session {
            seq,
            out,
            writer: Mutex::new(None),
            reader: Mutex::default(),
            returned: Notify::new(),
            streams: Mutex::new(StreamTable::new(owner, fin_tx)),
            die: CancellationToken::new(),
            peer_version: AtomicU8::new(0),
            idle_since: Mutex::new(Instant::now()),
            padding,
            tasks: tasks.clone(),
            role,
            #[cfg(test)]
            rx_send_parked: Notify::new(),
            #[cfg(test)]
            rx_deliver_pause: Mutex::new(None),
            #[cfg(test)]
            rx_before_commit_sync: Mutex::new(None),
            #[cfg(test)]
            on_streams_lock_contended: Mutex::new(None),
            #[cfg(test)]
            lent_before_poll_sync: Mutex::new(None),
            #[cfg(test)]
            control_send_parked: Notify::new(),
            #[cfg(test)]
            control_queued: Notify::new(),
            #[cfg(test)]
            fin_settled: Notify::new(),
        });
        let write_guard = SessionCloseGuard::new(session.clone());
        let read_guard = SessionCloseGuard::new(session.clone());
        tasks.spawn(run_write_loop(
            session.clone(),
            queue,
            FrameWriter { sink, framer },
            write_guard,
        ));
        tasks.spawn(read_loop(session.clone(), source, read_guard));
        tasks.spawn(run_fin_loop(session.clone(), fin_rx));
        session
    }

    pub(super) fn is_closed(&self) -> bool {
        self.die.is_cancelled()
    }

    fn lock_streams(&self) -> std::sync::MutexGuard<'_, StreamTable> {
        #[cfg(test)]
        match self.streams.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(err)) => err.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                if let Some(hook) = lock(&self.on_streams_lock_contended).clone() {
                    hook();
                }
                lock(&self.streams)
            }
        }
        #[cfg(not(test))]
        lock(&self.streams)
    }

    pub(super) fn close(self: &Arc<Self>) {
        let (removed, lent, writer, pool) = {
            let mut table = self.lock_streams();
            if self.die.is_cancelled() {
                return;
            }
            let lent = std::mem::take(&mut *lock(&self.reader));
            let writer = lock(&self.writer).take();
            let (removed, pool) = table.close_all();
            self.die.cancel();
            (removed, lent, writer, pool)
        };
        if let Some(watch) = self.role.open_watch() {
            watch.disarm();
        }
        drop(removed);
        drop(lent);
        drop(writer);
        if let Some(pool) = pool.and_then(|pool| pool.upgrade()) {
            pool.gone(self.seq);
        }
    }

    pub(super) fn try_write_owned(
        &self,
        cx: &mut Context<'_>,
        sid: u32,
        flow: &Arc<Flow>,
        frame: &mut StreamBuffer,
    ) -> io::Result<OwnedWriteTry> {
        let mut writer = {
            let mut table = lock(&self.streams);
            if self.die.is_cancelled() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let Some(entry) = table.current_entry_mut(sid, flow) else {
                return Ok(OwnedWriteTry::Stale);
            };
            let Some(mut writer) = self.writer.try_lock().ok().and_then(|mut s| s.take()) else {
                return Ok(OwnedWriteTry::NotStarted(entry.add_data()));
            };
            let res = match std::pin::Pin::new(&mut writer.sink).poll_write(cx, frame.as_slice()) {
                Poll::Pending => {
                    *lock(&self.writer) = Some(writer);
                    return Ok(OwnedWriteTry::NotStarted(entry.add_data()));
                }
                Poll::Ready(Ok(0)) => Err(io::ErrorKind::WriteZero.into()),
                Poll::Ready(Ok(n)) => frame.consume(n),
                Poll::Ready(Err(err)) => Err(err),
            };
            if let Err(err) = res {
                *lock(&self.writer) = Some(writer);
                return Err(err);
            }
            if !frame.is_empty() {
                *lock(&self.writer) = Some(writer);
                return Ok(OwnedWriteTry::Partial);
            }
            writer
        };
        let flushed = std::pin::Pin::new(&mut writer.sink).poll_flush(cx);
        let _table = lock(&self.streams);
        if !self.die.is_cancelled() {
            *lock(&self.writer) = Some(writer);
        }
        match flushed {
            Poll::Ready(result) => result.map(|()| OwnedWriteTry::Done),
            Poll::Pending => Ok(OwnedWriteTry::Partial),
        }
    }

    /// Reads the stream's next frame with the reader the session lent it. Ready(None) when the
    /// reader is not lent, or this read gave it back because the frame is not the stream's or the
    /// stream wrote since its last frame.
    pub(super) fn poll_lent(
        self: &Arc<Self>,
        cx: &mut Context<'_>,
        sid: u32,
        flow: &Arc<Flow>,
    ) -> Poll<Option<StreamBuffer>> {
        if flow.is_closed() {
            return Poll::Ready(None);
        }
        let mut slot = lock(&self.reader);
        let LentReader::Lent {
            flow: lent_flow,
            reader,
        } = &mut *slot
        else {
            return Poll::Ready(None);
        };
        if !Arc::ptr_eq(lent_flow, flow) {
            return Poll::Ready(None);
        }
        #[cfg(test)]
        if let Some(hook) = lock(&self.lent_before_poll_sync).take() {
            hook();
        }
        // Never lock `self.streams` while holding `self.reader`; frames for other sids use
        // default copy buffers and are immediately held back for the session task.
        let opts = |id| (id == sid).then(|| flow.reads.get().copied()).flatten();
        let read = ready!(reader.poll_frame(cx, &self.role, opts));
        let frame = match read {
            Ok(frame) => frame,
            Err(_) => {
                drop(slot);
                self.close();
                return Poll::Ready(None);
            }
        };
        let (payload, give_back) = match frame {
            Frame::Data { sid: id, payload } if id == sid => (Some(payload), !flow.took()),
            frame => {
                reader.hold(frame);
                (None, true)
            }
        };
        if give_back && slot.give_back(flow) {
            self.returned.notify_one();
        }
        Poll::Ready(payload)
    }

    /// Returns a lent reader to the session task iff it is currently lent to `flow`.
    pub(super) fn give_back(&self, flow: &Arc<Flow>) {
        if lock(&self.reader).give_back(flow) {
            self.returned.notify_one();
        }
    }

    pub(super) fn sender(&self) -> mpsc::Sender<Out> {
        self.out.clone()
    }

    pub(super) fn peer_version(&self) -> u8 {
        self.peer_version.load(Ordering::Acquire)
    }

    pub(super) fn arm_synack_watch(self: &Arc<Self>, sid: u32) -> bool {
        if self.die.is_cancelled() {
            return false;
        }
        let watch = self.role.open_watch();
        if let Some(watch) = watch.filter(|_| sid >= 2 && self.peer_version() >= 2) {
            let deadline = tokio::time::Instant::now() + SYNACK_DEADLINE;
            let s = self.clone();
            watch.replace(Some(self.tasks.spawn(async move {
                tokio::time::sleep_until(deadline).await;
                s.close();
            })));
        }
        true
    }

    pub(super) async fn open_stream(
        self: &Arc<Self>,
        head: Vec<u8>,
    ) -> io::Result<super::stream::AnyTlsStream> {
        let (tx, rx) = mpsc::channel(CHUNK_QUEUE);
        let flow = Arc::new(Flow::default());
        if !head.is_empty() {
            flow.wrote();
        }
        let sid = {
            let mut table = lock(&self.streams);
            if self.die.is_cancelled() {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let Some(sid) = table.alloc_sid() else {
                return Err(io::ErrorKind::BrokenPipe.into());
            };
            table.map.insert(sid, Entry::new(tx, flow.clone()));
            sid
        };
        // Close the session if open_stream is dropped before returning a stream.
        let guard = SessionCloseGuard::new(self.clone());
        #[cfg(test)]
        {
            let pause = lock(&self.streams)
                .owner
                .pool()
                .and_then(|pool| pool.upgrade())
                .and_then(|pool| lock(&pool.pause_open_send).take());
            if let Some((entered, release)) = pause {
                entered.notify_one();
                release.notified().await;
            }
        }
        if self
            .out
            .send(Out::Payload(Payload::Open { sid, head }))
            .await
            .is_err()
            || self.is_closed()
        {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        guard.disarm();
        Ok(super::stream::AnyTlsStream::new(
            sid,
            self.clone(),
            rx,
            flow,
        ))
    }

    fn finish_plan(self: &Arc<Self>, plan: ClosePlan) {
        let flow = plan.entry.flow.clone();
        drop(plan.entry);
        self.give_back(&flow);
        match plan.release {
            #[cfg(feature = "server")]
            ReleaseAction::None => {}
            ReleaseAction::Close => self.close(),
            ReleaseAction::Pool(pool) => match pool.upgrade() {
                Some(pool) => pool.release(self),
                None => self.close(),
            },
        }
    }

    pub(super) fn finish_local(self: &Arc<Self>, sid: u32, flow: &Arc<Flow>) {
        let plan = lock(&self.streams).finish_local(sid, flow);
        if let Some(plan) = plan {
            self.finish_plan(plan);
        }
    }

    fn finish_remote(self: &Arc<Self>, sid: u32, close: RemoteClose) {
        let plan = lock(&self.streams).finish_remote(sid, close);
        if let Some(plan) = plan {
            self.finish_plan(plan);
        }
    }

    fn read_options(&self, sid: u32) -> Option<ReadBufferOptions> {
        lock(&self.streams)
            .map
            .get(&sid)
            .and_then(|entry| entry.flow.reads.get().copied())
    }

    /// Lends the reader, holding the stream's next frame, to the session's only live stream.
    fn lend(
        &self,
        mut reader: Box<FrameReader>,
        sid: u32,
        payload: StreamBuffer,
        tx: &mpsc::Sender<Chunk>,
        flow: &Arc<Flow>,
    ) -> Result<(), (Box<FrameReader>, StreamBuffer)> {
        let table = lock(&self.streams);
        if table.map.len() != 1 || flow.is_closed() || tx.is_closed() {
            return Err((reader, payload));
        }
        let mut slot = lock(&self.reader);
        reader.hold(Frame::Data { sid, payload });
        *slot = LentReader::Lent {
            flow: flow.clone(),
            reader,
        };
        Ok(())
    }

    /// Single RX commitment boundary serialized with `Session::close` on `Session.streams`.
    fn commit_rx(&self, flow: &Flow, permit: mpsc::OwnedPermit<Chunk>, chunk: Chunk) -> bool {
        let _table = lock(&self.streams);
        if self.die.is_cancelled() {
            return false;
        }
        flow.commit_chunk(permit, chunk)
    }

    async fn reclaim(&self) -> Box<FrameReader> {
        loop {
            if let Some(reader) = lock(&self.reader).take_returned() {
                return reader;
            }
            self.returned.notified().await;
        }
    }

    async fn reserve_rx(
        &self,
        tx: &mpsc::Sender<Chunk>,
        flow: &Flow,
    ) -> Option<mpsc::OwnedPermit<Chunk>> {
        match tx.clone().try_reserve_owned() {
            Ok(permit) => Some(permit),
            Err(mpsc::error::TrySendError::Closed(_)) => None,
            Err(mpsc::error::TrySendError::Full(_)) => {
                #[cfg(test)]
                self.rx_send_parked.notify_one();
                tokio::select! {
                    biased;
                    () = self.die.cancelled() => None,
                    () = flow.cancelled() => None,
                    res = tx.clone().reserve_owned() => res.ok(),
                }
            }
        }
    }

    /// Reads frames until the session ends; `Some` names a frame to write before it does.
    async fn receive(self: &Arc<Self>, mut r: Box<FrameReader>) -> io::Result<Option<Vec<u8>>> {
        loop {
            let frame =
                poll_fn(|cx| r.poll_frame(cx, &self.role, |id| self.read_options(id))).await?;
            let (cmd, sid, payload) = match frame {
                Frame::Data { sid, payload } => {
                    let target = lock(&self.streams)
                        .map
                        .get(&sid)
                        .map(|entry| (entry.tx.clone(), entry.flow.clone()));
                    let Some((tx, flow)) = target else {
                        continue;
                    };
                    let payload = if flow.draining.load(Ordering::Relaxed) {
                        match self.lend(r, sid, payload, &tx, &flow) {
                            Ok(()) => {
                                let sent = self
                                    .reserve_rx(&tx, &flow)
                                    .await
                                    .is_some_and(|p| self.commit_rx(&flow, p, Chunk::Lent));
                                if !sent {
                                    self.give_back(&flow);
                                }
                                drop(tx);
                                r = self.reclaim().await;
                                continue;
                            }
                            Err((back, payload)) => {
                                r = back;
                                payload
                            }
                        }
                    } else {
                        payload
                    };
                    if let Some(permit) = self.reserve_rx(&tx, &flow).await {
                        #[cfg(test)]
                        {
                            let pause = lock(&self.rx_deliver_pause).take();
                            if let Some((entered, release)) = pause {
                                entered.notify_one();
                                release.notified().await;
                            }
                            if let Some(hook) = lock(&self.rx_before_commit_sync).take() {
                                hook();
                            }
                        }
                        let _ = self.commit_rx(&flow, permit, Chunk::Data(payload));
                    }
                    continue;
                }
                Frame::Control { cmd, sid, payload } => (cmd, sid, payload),
            };
            match self.control(cmd, sid, payload) {
                Step::Next => {}
                Step::Reply(reply) => {
                    let deadline = tokio::time::Instant::now() + CONTROL_WRITE_TIMEOUT;
                    if self
                        .send_control(reply, ControlEnd::KeepOpen, None, deadline)
                        .await
                        .is_none()
                    {
                        return Ok(None);
                    }
                }
                Step::End => return Ok(None),
                #[cfg(feature = "server")]
                Step::EndWith(last) => return Ok(Some(last)),
            }
        }
    }

    fn control(self: &Arc<Self>, cmd: u8, sid: u32, payload: Vec<u8>) -> Step {
        match &self.role {
            Role::Client(_) => self.client_control(cmd, sid, &payload),
            #[cfg(feature = "server")]
            Role::Server(server) => self.serve_control(server, cmd, sid, &payload),
        }
    }

    fn client_control(self: &Arc<Self>, cmd: u8, sid: u32, payload: &[u8]) -> Step {
        match cmd {
            CMD_SYNACK if !payload.is_empty() => {
                let msg = String::from_utf8_lossy(payload);
                self.finish_remote(sid, RemoteClose::Refused(format!("remote: {msg}")));
            }
            CMD_ALERT if !payload.is_empty() => {
                tracing::debug!(
                    alert = %String::from_utf8_lossy(payload),
                    "anytls: alert from server"
                );
                return Step::End;
            }
            CMD_UPDATE_PADDING if !payload.is_empty() => {
                if let Some(scheme) = Padding::parse(payload) {
                    self.padding.store(Arc::new(scheme));
                }
            }
            CMD_SERVER_SETTINGS if !payload.is_empty() => {
                let settings = parse_map(&String::from_utf8_lossy(payload));
                if let Some(version) = parse_peer_version(settings.get("v")) {
                    self.peer_version.store(version, Ordering::Release);
                }
            }
            _ => return self.common_control(cmd, sid, payload),
        }
        Step::Next
    }

    fn common_control(self: &Arc<Self>, cmd: u8, sid: u32, payload: &[u8]) -> Step {
        match cmd {
            CMD_FIN => self.finish_remote(sid, RemoteClose::Fin),
            CMD_ALERT if !payload.is_empty() => return Step::End,
            CMD_HEART_REQUEST => return Step::Reply(frame(CMD_HEART_RESPONSE, sid, &[])),
            _ => {}
        }
        Step::Next
    }
}

#[cfg(feature = "server")]
pub(super) struct ServerSide {
    accept: Box<dyn Fn(AnyTlsStream) + Send + Sync>,
    settled: AtomicBool,
}

/// mihomo's `NewServerSession` (`session/session.go:76-85`): no padding, no idle timer,
/// and a stream for each SYN once the client has sent its settings.
#[cfg(feature = "server")]
impl Session {
    pub(super) fn serve(
        conn: BoxStream,
        padding: Arc<ArcSwap<Padding>>,
        tasks: &Tasks,
        accept: Box<dyn Fn(AnyTlsStream) + Send + Sync>,
    ) {
        let _ = Self::serve_session(conn, padding, tasks, accept);
    }

    fn serve_session(
        conn: BoxStream,
        padding: Arc<ArcSwap<Padding>>,
        tasks: &Tasks,
        accept: Box<dyn Fn(AnyTlsStream) + Send + Sync>,
    ) -> Arc<Self> {
        let framer = Framer {
            buffering: false,
            buffer: Vec::new(),
            padding_on: false,
            counter: 0,
            padding: padding.clone(),
        };
        let server = ServerSide {
            accept,
            settled: AtomicBool::new(false),
        };
        Session::launch(conn, framer, LaunchRole::Server(server), padding, tasks)
    }

    /// `recvLoop` for a server (`session.go:206-226`, `:261-301`).
    fn serve_control(
        self: &Arc<Self>,
        server: &ServerSide,
        cmd: u8,
        sid: u32,
        payload: &[u8],
    ) -> Step {
        match cmd {
            CMD_SYN if !server.settled.load(Ordering::Acquire) => {
                return Step::EndWith(frame(CMD_ALERT, 0, b"client did not send its settings"));
            }
            CMD_SYN => {
                let mut table = self.lock_streams();
                if self.die.is_cancelled() {
                    return Step::Next;
                }
                let accepted = table.accept_server_stream(sid, || {
                    let (tx, rx) = mpsc::channel(CHUNK_QUEUE);
                    let flow = Arc::new(Flow::default());
                    (Entry::new(tx, flow.clone()), (rx, flow))
                });
                drop(table);
                match accepted {
                    AcceptStream::Accepted((rx, flow)) => {
                        (server.accept)(AnyTlsStream::new(sid, self.clone(), rx, flow));
                    }
                    AcceptStream::Ignored => {}
                    AcceptStream::LimitExceeded => {
                        return Step::Reply(frame(CMD_FIN, sid, &[]));
                    }
                }
            }
            CMD_SETTINGS if !payload.is_empty() => {
                server.settled.store(true, Ordering::Release);
                let settings = parse_map(&String::from_utf8_lossy(payload));
                let padding = self.padding.load();
                let mut answer = Vec::new();
                if settings.get("padding-md5") != Some(&padding.md5) {
                    if padding.raw.len() <= MAX_FRAME {
                        answer.extend_from_slice(&frame(CMD_UPDATE_PADDING, 0, &padding.raw));
                    } else {
                        tracing::warn!(
                            len = padding.raw.len(),
                            max = MAX_FRAME,
                            "anytls: skipping update padding frame exceeding u16 limit"
                        );
                    }
                }
                if let Some(version) = parse_peer_version(settings.get("v")).filter(|v| *v >= 2) {
                    self.peer_version.store(version, Ordering::Release);
                    answer.extend_from_slice(&frame(CMD_SERVER_SETTINGS, 0, b"v=2"));
                }
                if !answer.is_empty() {
                    return Step::Reply(answer);
                }
            }
            CMD_UPDATE_PADDING | CMD_SERVER_SETTINGS => {}
            _ => return self.common_control(cmd, sid, payload),
        }
        Step::Next
    }
}

async fn read_loop(session: Arc<Session>, source: BoxRead, guard: SessionCloseGuard) {
    let last = tokio::select! {
        _ = session.die.cancelled() => None,
        ended = session.receive(Box::new(FrameReader::new(source))) => ended.ok().flatten(),
    };
    if let Some(last) = last
        && session
            .send_control(
                last,
                ControlEnd::CloseSession,
                None,
                tokio::time::Instant::now() + CONTROL_WRITE_TIMEOUT,
            )
            .await
            .is_some()
    {
        guard.disarm();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Weak;

    use super::*;
    use crate::anytls::frame::{CMD_PSH, CMD_SYN, CMD_WASTE, HEADER, MAX_FRAME};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    impl Session {
        pub(crate) fn table_len(&self) -> usize {
            lock(&self.streams).map.len()
        }

        pub(crate) fn set_next_sid(&self, next: u32) {
            lock(&self.streams).next_sid = Some(next);
        }
    }

    fn queued_stream() -> (
        super::super::stream::AnyTlsStream,
        mpsc::Receiver<Out>,
        mpsc::Sender<Out>,
    ) {
        let (out, queue) = mpsc::channel(OUT_QUEUE);
        let sender = out.clone();
        let die = CancellationToken::new();
        let (tx, chunks) = mpsc::channel(1);
        let flow = Arc::new(Flow::default());
        let (fin_tx, _fin_rx) = mpsc::channel(1);
        let mut table = StreamTable::new(Owner::Pooled(Weak::new()), fin_tx);
        table.map.insert(1, Entry::new(tx, flow.clone()));
        let session = Arc::new(Session {
            seq: 1,
            out,
            writer: Mutex::new(None),
            reader: Mutex::default(),
            returned: Notify::new(),
            streams: Mutex::new(table),
            die,
            peer_version: AtomicU8::new(0),
            idle_since: Mutex::new(Instant::now()),
            padding: Arc::new(ArcSwap::from_pointee(Padding::default_scheme())),
            tasks: crate::testing::test_tasks(),
            role: Role::Client(OpenWatch::default()),
            rx_send_parked: Notify::new(),
            rx_deliver_pause: Mutex::new(None),
            rx_before_commit_sync: Mutex::new(None),
            on_streams_lock_contended: Mutex::new(None),
            lent_before_poll_sync: Mutex::new(None),
            control_send_parked: Notify::new(),
            control_queued: Notify::new(),
            fin_settled: Notify::new(),
        });
        (
            super::super::stream::AnyTlsStream::new(1, session, chunks, flow),
            queue,
            sender,
        )
    }

    fn relay_buffer(front: usize, payload: &[u8]) -> StreamBuffer {
        use concord_common::stream_buffer::{BufferRequirements, ReadBufferOptions};

        let writer = BufferRequirements {
            front,
            ..Default::default()
        };
        let mut buffer = ReadBufferOptions::for_copy(Default::default(), writer)
            .unwrap()
            .take_for_read(payload.len(), 0)
            .unwrap();
        buffer.spare_mut()[..payload.len()].copy_from_slice(payload);
        buffer.advance(payload.len()).unwrap();
        buffer
    }

    async fn write_buffer(
        stream: &mut super::super::stream::AnyTlsStream,
        buffer: &mut StreamBuffer,
    ) -> io::Result<usize> {
        use concord_common::Stream;

        std::future::poll_fn(|cx| stream.poll_write_buffer(cx, buffer)).await
    }

    #[tokio::test]
    async fn an_owned_write_frames_the_relay_buffer_in_place() {
        use concord_common::Stream;

        let (mut stream, mut queue, _) = queued_stream();
        let requirements = stream.write_requirements();
        assert_eq!((requirements.mtu, requirements.front), (MAX_FRAME, HEADER));
        let payload = vec![0x5a; 100];
        let mut buffer = relay_buffer(requirements.front, &payload);
        let start = buffer.as_slice().as_ptr();
        assert_eq!(write_buffer(&mut stream, &mut buffer).await.unwrap(), 100);
        assert!(buffer.is_empty());
        let Some(Out::Payload(Payload::OwnedFrame {
            frame: owned,
            kind: OwnedWrite::First,
            ..
        })) = queue.recv().await
        else {
            panic!("expected the relay's buffer");
        };
        assert_eq!(owned.as_slice(), frame(CMD_PSH, 1, &payload));
        assert_eq!(owned.as_slice().as_ptr(), start.wrapping_sub(HEADER));
    }

    #[tokio::test]
    async fn a_buffer_without_header_room_or_over_a_frame_is_copied() {
        let (mut stream, mut queue, _) = queued_stream();
        let payload = vec![0x5a; 100];
        let mut buffer = relay_buffer(0, &payload);
        assert_eq!(write_buffer(&mut stream, &mut buffer).await.unwrap(), 100);
        let Some(Out::Payload(Payload::Data(bytes, _))) = queue.recv().await else {
            panic!("expected a copied frame");
        };
        assert_eq!(bytes, frame(CMD_PSH, 1, &payload));

        let payload = vec![0x5b; MAX_FRAME + 1];
        let mut buffer = relay_buffer(HEADER, &payload);
        assert_eq!(
            write_buffer(&mut stream, &mut buffer).await.unwrap(),
            MAX_FRAME
        );
        let Some(Out::Payload(Payload::Data(bytes, _))) = queue.recv().await else {
            panic!("expected copied first frame");
        };
        assert_eq!(bytes, frame(CMD_PSH, 1, &payload[..MAX_FRAME]));
        assert_eq!(write_buffer(&mut stream, &mut buffer).await.unwrap(), 1);
        let Some(Out::Payload(Payload::OwnedFrame { frame: tail, .. })) = queue.recv().await else {
            panic!("expected owned tail frame once remainder fits in one frame");
        };
        assert_eq!(tail.as_slice(), frame(CMD_PSH, 1, &payload[MAX_FRAME..]));
    }

    #[tokio::test]
    async fn a_full_queue_keeps_the_owned_buffer_until_a_slot_frees() {
        use std::task::{Context, Waker};

        use concord_common::Stream;

        let (mut stream, mut queue, sender) = queued_stream();
        for _ in 0..OUT_QUEUE {
            stream.write_all(b"fill").await.unwrap();
        }
        let payload = vec![0x5a; 100];
        let mut buffer = relay_buffer(HEADER, &payload);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(stream.poll_write_buffer(&mut cx, &mut buffer).is_pending());
        assert_eq!(
            (buffer.as_slice(), buffer.headroom()),
            (&payload[..], HEADER)
        );
        assert!(matches!(
            queue.recv().await,
            Some(Out::Payload(Payload::Data(_, _)))
        ));
        assert_eq!(write_buffer(&mut stream, &mut buffer).await.unwrap(), 100);
        assert_eq!(sender.capacity(), 0);
    }

    #[tokio::test]
    async fn an_idle_owned_write_uses_the_slot_and_queues_only_its_unwritten_tail() {
        use concord_common::Stream;
        use std::task::Waker;

        let (near, mut far) = tokio::io::duplex(16);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(Box::new(near), 1, &pool, padding, "");
        let mut stream = session.open_stream(Vec::new()).await.unwrap();
        stream.write_all(b"start").await.unwrap();
        assert_eq!(read_frame(&mut far).await.0, CMD_SETTINGS);
        assert_eq!(read_frame(&mut far).await.0, CMD_SYN);
        assert_eq!(read_frame(&mut far).await.2, b"start");

        for (payload, shared) in [(b"start".as_slice(), false), (b"next", true)] {
            let mut frame = relay_buffer(HEADER, payload);
            assert_eq!(
                write_buffer(&mut stream, &mut frame).await.unwrap(),
                payload.len()
            );
            assert_eq!(session.out.capacity(), 0);
            assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, payload.to_vec()));
            assert_eq!(lock(&session.writer).is_some(), shared);
        }
        let mut input = [0; 1];
        let mut read = tokio::io::ReadBuf::new(&mut input);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut stream), &mut cx, &mut read)
                .is_pending()
        );

        let mut short = relay_buffer(HEADER, b"a");
        assert_eq!(write_buffer(&mut stream, &mut short).await.unwrap(), 1);
        assert_eq!(session.out.capacity(), OUT_QUEUE);
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"a".to_vec()));

        let payload = [0x3c; 42];
        let mut long = relay_buffer(HEADER, &payload);
        assert_eq!(
            write_buffer(&mut stream, &mut long).await.unwrap(),
            payload.len()
        );
        assert_eq!(session.out.capacity(), 0);
        let mut next = relay_buffer(HEADER, b"next");
        let mut cx = Context::from_waker(Waker::noop());
        assert!(stream.poll_write_buffer(&mut cx, &mut next).is_pending());
        assert_eq!(next.as_slice(), b"next");

        let (sent, (first, second)) = tokio::join!(write_buffer(&mut stream, &mut next), async {
            (read_frame(&mut far).await, read_frame(&mut far).await)
        });
        assert_eq!(sent.unwrap(), 4);
        assert_eq!(first, (CMD_PSH, 1, payload.to_vec()));
        assert_eq!(second, (CMD_PSH, 1, b"next".to_vec()));

        far.write_all(&frame(CMD_PSH, 1, b"r")).await.unwrap();
        stream.read_exact(&mut input).await.unwrap();
        assert_eq!(input, *b"r");
        let mut reply = relay_buffer(HEADER, b"reply");
        assert_eq!(write_buffer(&mut stream, &mut reply).await.unwrap(), 5);
        assert_eq!(session.out.capacity(), 0);
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"reply".to_vec()));
        assert!(lock(&session.writer).is_none());
        let mut resume = relay_buffer(HEADER, b"resume");
        assert_eq!(write_buffer(&mut stream, &mut resume).await.unwrap(), 6);
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"resume".to_vec()));
        assert!(lock(&session.writer).is_some());

        let mut final_frame = relay_buffer(HEADER, &payload);
        assert_eq!(
            write_buffer(&mut stream, &mut final_frame).await.unwrap(),
            payload.len()
        );
        drop(stream);
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, payload.to_vec()));
        assert_eq!(read_frame(&mut far).await, (CMD_FIN, 1, Vec::new()));
        session.close();
    }

    #[tokio::test]
    async fn the_writer_finishes_an_accepted_frame_whose_flush_was_pending() {
        use std::task::Waker;
        use tokio::io::BufWriter;

        let (near, mut far) = tokio::io::duplex(3);
        let (out, _queue) = mpsc::channel(OUT_QUEUE);
        let (tx, _chunks) = mpsc::channel(1);
        let flow = Arc::new(Flow::default());
        let (fin_tx, _fin_rx) = mpsc::channel(1);
        let mut table = StreamTable::new(Owner::Pooled(Weak::new()), fin_tx);
        table.map.insert(1, Entry::new(tx, flow.clone()));
        let writer = FrameWriter {
            sink: Box::new(BufWriter::with_capacity(64, near)),
            framer: Framer {
                buffering: false,
                buffer: Vec::new(),
                padding_on: false,
                counter: 0,
                padding: Arc::new(ArcSwap::from_pointee(Padding::default_scheme())),
            },
        };
        let session = Arc::new(Session {
            seq: 1,
            out,
            writer: Mutex::new(Some(writer)),
            reader: Mutex::default(),
            returned: Notify::new(),
            streams: Mutex::new(table),
            die: CancellationToken::new(),
            peer_version: AtomicU8::new(0),
            idle_since: Mutex::new(Instant::now()),
            padding: Arc::new(ArcSwap::from_pointee(Padding::default_scheme())),
            tasks: crate::testing::test_tasks(),
            role: Role::Client(OpenWatch::default()),
            rx_send_parked: Notify::new(),
            rx_deliver_pause: Mutex::new(None),
            rx_before_commit_sync: Mutex::new(None),
            on_streams_lock_contended: Mutex::new(None),
            lent_before_poll_sync: Mutex::new(None),
            control_send_parked: Notify::new(),
            control_queued: Notify::new(),
            fin_settled: Notify::new(),
        });
        let mut frame = relay_buffer(0, b"complete");
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            session
                .try_write_owned(&mut cx, 1, &flow, &mut frame)
                .unwrap(),
            OwnedWriteTry::Partial
        ));
        assert!(frame.is_empty());
        let mut writer = lock(&session.writer).take().unwrap();
        let mut received = [0; 8];
        let (sent, read) = tokio::join!(
            writer.send_payload(Payload::OwnedTail(frame), &session),
            far.read_exact(&mut received)
        );
        sent.unwrap();
        read.unwrap();
        assert_eq!(&received, b"complete");
    }

    async fn wire_frames(scheme: &str, writes: &[(bool, Vec<u8>)]) -> Vec<(u8, u32, Vec<u8>)> {
        let (near, mut far) = tokio::io::duplex(1 << 20);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(
            Padding::parse(scheme.as_bytes()).unwrap(),
        ));
        let session = Session::start(Box::new(near), 1, &pool, padding, "");
        let mut stream = session.open_stream(Vec::new()).await.unwrap();
        for (owned, payload) in writes {
            if *owned {
                let mut buffer = relay_buffer(HEADER, payload);
                write_buffer(&mut stream, &mut buffer).await.unwrap();
            } else {
                stream.write_all(payload).await.unwrap();
            }
        }
        let total: usize = writes.iter().map(|(_, payload)| payload.len()).sum();
        let mut frames = Vec::new();
        let mut data = 0;
        while data < total {
            let frame = read_frame(&mut far).await;
            if frame.0 == CMD_PSH {
                data += frame.2.len();
            }
            frames.push(frame);
        }
        session.close();
        frames
    }

    #[tokio::test]
    async fn owned_and_copied_writes_put_the_same_frames_on_the_wire() {
        let payloads: Vec<Vec<u8>> = [10, 300, 32761, 5, 32761, 64]
            .iter()
            .enumerate()
            .map(|(index, &len)| vec![index as u8 + 1; len])
            .collect();
        for scheme in ["stop=0", "stop=4\n1=40-40\n2=100-100,c,200-200\n3=500-500"] {
            let copied: Vec<_> = payloads.iter().map(|p| (false, p.clone())).collect();
            let mixed: Vec<_> = payloads
                .iter()
                .enumerate()
                .map(|(index, p)| (index % 2 == 0, p.clone()))
                .collect();
            let owned: Vec<_> = payloads.iter().map(|p| (true, p.clone())).collect();
            let expected = wire_frames(scheme, &copied).await;
            assert_eq!(wire_frames(scheme, &mixed).await, expected, "{scheme}");
            assert_eq!(wire_frames(scheme, &owned).await, expected, "{scheme}");
        }
    }

    async fn read_frame(far: &mut tokio::io::DuplexStream) -> (u8, u32, Vec<u8>) {
        let mut header = [0u8; HEADER];
        far.read_exact(&mut header).await.unwrap();
        let [cmd, a, b, c, d, hi, lo] = header;
        let mut body = vec![0u8; usize::from(u16::from_be_bytes([hi, lo]))];
        far.read_exact(&mut body).await.unwrap();
        (cmd, u32::from_be_bytes([a, b, c, d]), body)
    }

    #[tokio::test]
    async fn a_stream_opens_with_settings_syn_and_data_then_reuses_the_session() {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(Box::new(near), 1, &pool, padding, "meta");
        assert!(pool.register(session.clone(), pool.ticket()));
        let mut stream = session.open_stream(Vec::new()).await.unwrap();
        stream.write_all(b"hello").await.unwrap();

        let (cmd, sid, body) = read_frame(&mut far).await;
        assert_eq!((cmd, sid), (CMD_SETTINGS, 0));
        let settings = String::from_utf8(body).unwrap();
        assert!(settings.starts_with("v=2\nclient=meta\npadding-md5="));
        assert_eq!(read_frame(&mut far).await, (CMD_SYN, 1, Vec::new()));
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"hello".to_vec()));

        far.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=2"))
            .await
            .unwrap();
        far.write_all(&frame(CMD_PSH, 1, b"world")).await.unwrap();
        let mut got = [0u8; 5];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"world");

        far.write_all(&frame(CMD_FIN, 1, &[])).await.unwrap();
        assert_eq!(stream.read(&mut got).await.unwrap(), 0);
        drop(stream);
        assert_eq!(pool.take_idle().map(|idle| idle.seq), Some(1));
    }

    #[cfg(feature = "server")]
    fn served() -> (
        tokio::io::DuplexStream,
        mpsc::UnboundedReceiver<AnyTlsStream>,
    ) {
        let (near, far) = tokio::io::duplex(1 << 16);
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=1").unwrap()));
        let (accepted, streams) = mpsc::unbounded_channel();
        Session::serve(
            Box::new(near),
            padding,
            &crate::testing::test_tasks(),
            Box::new(move |stream| {
                let _ = accepted.send(stream);
            }),
        );
        (far, streams)
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn a_server_alerts_and_ends_on_a_syn_before_the_settings() {
        let (mut far, mut streams) = served();
        far.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        let (cmd, sid, body) = read_frame(&mut far).await;
        assert_eq!((cmd, sid), (CMD_ALERT, 0));
        assert_eq!(body, b"client did not send its settings");
        let mut rest = Vec::new();
        far.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
        assert!(streams.recv().await.is_none());
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn a_server_sends_its_scheme_and_version_then_acks_each_stream() {
        let (mut far, mut streams) = served();
        far.write_all(&frame(CMD_SETTINGS, 0, b"v=2\nclient=t\npadding-md5=other"))
            .await
            .unwrap();
        assert_eq!(
            read_frame(&mut far).await,
            (CMD_UPDATE_PADDING, 0, b"stop=1".to_vec())
        );
        assert_eq!(
            read_frame(&mut far).await,
            (CMD_SERVER_SETTINGS, 0, b"v=2".to_vec())
        );

        far.write_all(&frame(CMD_SYN, 7, &[])).await.unwrap();
        far.write_all(&frame(CMD_PSH, 7, b"hello")).await.unwrap();
        let mut stream = streams.recv().await.unwrap();
        stream.handshake_success().await.unwrap();
        stream.write_all(b"back").await.unwrap();
        assert_eq!(read_frame(&mut far).await, (CMD_SYNACK, 7, Vec::new()));
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 7, b"back".to_vec()));
        let mut got = [0u8; 5];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");

        far.write_all(&frame(CMD_SYN, 7, &[])).await.unwrap();
        far.write_all(&frame(CMD_FIN, 7, &[])).await.unwrap();
        assert_eq!(stream.read(&mut got).await.unwrap(), 0);
        assert!(streams.try_recv().is_err());
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn a_server_skips_the_ack_for_a_version_1_client_with_its_scheme() {
        let (mut far, mut streams) = served();
        let md5 = Padding::parse(b"stop=1").unwrap().md5;
        let settings = format!("v=1\npadding-md5={md5}");
        far.write_all(&frame(CMD_SETTINGS, 0, settings.as_bytes()))
            .await
            .unwrap();
        far.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        let mut stream = streams.recv().await.unwrap();
        stream.handshake_success().await.unwrap();
        stream.write_all(b"x").await.unwrap();
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"x".to_vec()));
    }

    async fn read_buffer(
        stream: &mut super::super::stream::AnyTlsStream,
        options: ReadBufferOptions,
    ) -> StreamBuffer {
        use concord_common::Stream;

        poll_fn(|cx| stream.poll_read_buffer(cx, options))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_data_frame_reaches_the_relay_in_the_buffer_it_was_read_into() {
        use concord_common::Stream;
        use concord_common::stream_buffer::BufferRequirements;
        use std::task::Waker;

        let (near, mut far) = tokio::io::duplex(1 << 17);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(Box::new(near), 1, &pool, padding, "");
        let mut stream = session.open_stream(Vec::new()).await.unwrap();
        let early: Vec<u8> = (0..MAX_FRAME).map(|i| i.to_le_bytes()[1]).collect();
        far.write_all(&frame(CMD_PSH, 1, &early)).await.unwrap();
        let writer = BufferRequirements {
            front: 16,
            rear: 4,
            ..Default::default()
        };
        let options = ReadBufferOptions::for_copy(stream.read_requirements(), writer).unwrap();

        let mut copied = vec![0];
        stream.read_exact(&mut copied).await.unwrap();
        while copied.len() < early.len() {
            let buffer = read_buffer(&mut stream, options).await;
            assert!(buffer.len() < MAX_FRAME);
            assert!(options.fits(&buffer));
            copied.extend_from_slice(buffer.as_slice());
        }
        assert_eq!(copied, early);

        let mut cx = Context::from_waker(Waker::noop());
        assert!(stream.poll_read_buffer(&mut cx, options).is_pending());
        let late: Vec<u8> = early.iter().rev().copied().collect();
        far.write_all(&frame(CMD_PSH, 1, &late)).await.unwrap();
        let handed = read_buffer(&mut stream, options).await;
        assert_eq!(handed.as_slice(), late);
        assert_eq!((handed.headroom(), handed.tailroom()), (16, 4));
        session.close();
    }

    async fn lent_stream() -> (
        Arc<Pool>,
        Arc<Session>,
        super::super::stream::AnyTlsStream,
        tokio::io::DuplexStream,
    ) {
        let (near, mut far) = tokio::io::duplex(1 << 17);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(Box::new(near), 1, &pool, padding, "");
        assert!(pool.register(session.clone(), pool.ticket()));
        let mut stream = session.open_stream(Vec::new()).await.unwrap();
        for byte in *b"ab" {
            far.write_all(&frame(CMD_PSH, 1, &[byte])).await.unwrap();
            let mut got = [0];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(got, [byte]);
        }
        assert!(matches!(*lock(&session.reader), LentReader::Lent { .. }));
        (pool, session, stream, far)
    }

    #[tokio::test]
    async fn a_draining_stream_reads_with_the_lent_reader_until_it_writes() {
        let (_pool, session, mut stream, mut far) = lent_stream().await;
        let mut got = [0];
        far.write_all(&frame(CMD_HEART_REQUEST, 0, &[]))
            .await
            .unwrap();
        far.write_all(&frame(CMD_PSH, 1, b"c")).await.unwrap();
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(got, *b"c");
        assert!(matches!(*lock(&session.reader), LentReader::Lent { .. }));
        for expected in [CMD_SETTINGS, CMD_SYN, CMD_HEART_RESPONSE] {
            assert_eq!(read_frame(&mut far).await.0, expected);
        }

        stream.write_all(b"w").await.unwrap();
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"w".to_vec()));
        for byte in *b"de" {
            far.write_all(&frame(CMD_PSH, 1, &[byte])).await.unwrap();
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(got, [byte]);
            assert!(!matches!(*lock(&session.reader), LentReader::Lent { .. }));
        }
        far.write_all(&frame(CMD_FIN, 1, &[])).await.unwrap();
        assert_eq!(stream.read(&mut got).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_session_with_two_streams_keeps_its_reader() {
        let (near, mut far) = tokio::io::duplex(1 << 17);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(Box::new(near), 1, &pool, padding, "");
        let mut first = session.open_stream(Vec::new()).await.unwrap();
        let mut second = session.open_stream(Vec::new()).await.unwrap();
        let mut got = [0];
        for byte in *b"abc" {
            far.write_all(&frame(CMD_PSH, 1, &[byte])).await.unwrap();
            first.read_exact(&mut got).await.unwrap();
            assert_eq!(got, [byte]);
            assert!(!matches!(*lock(&session.reader), LentReader::Lent { .. }));
        }
        far.write_all(&frame(CMD_PSH, 2, b"d")).await.unwrap();
        second.read_exact(&mut got).await.unwrap();
        assert_eq!(got, *b"d");
        session.close();
    }

    #[tokio::test]
    async fn a_frame_read_partly_by_a_dropped_stream_is_finished_by_the_session() {
        use std::pin::Pin;
        use std::task::Waker;
        use tokio::io::AsyncRead;

        let (pool, session, mut stream, mut far) = lent_stream().await;
        let late = frame(CMD_PSH, 1, &[0x5a; 100]);
        far.write_all(&late[..50]).await.unwrap();
        let mut input = [0; 1];
        let mut read = tokio::io::ReadBuf::new(&mut input);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            Pin::new(&mut stream)
                .poll_read(&mut cx, &mut read)
                .is_pending()
        );
        drop(stream);
        far.write_all(&late[50..]).await.unwrap();
        let next = pool.take_idle().unwrap();
        assert_eq!(next.seq, session.seq);
        let mut stream = next.open_stream(Vec::new()).await.unwrap();
        far.write_all(&frame(CMD_PSH, 2, b"next")).await.unwrap();
        let mut got = [0; 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"next");
    }

    #[tokio::test]
    async fn a_lost_connection_ends_a_stream_reading_with_the_lent_reader() {
        let (_pool, session, mut stream, far) = lent_stream().await;
        let reading = tokio::spawn(async move { stream.read(&mut [0; 4]).await });
        tokio::task::yield_now().await;
        drop(far);
        let err = reading.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert!(session.is_closed());
    }

    #[tokio::test]
    async fn large_stream_writes_preserve_payload_across_frame_boundaries() {
        for size in [
            65529,
            65530,
            65535,
            65536,
            131072,
            (OUT_QUEUE + 1) * MAX_FRAME + 37,
        ] {
            let (near, mut far) = tokio::io::duplex(1024);
            let pool = Pool::new(false, 0, crate::testing::test_tasks());
            let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
            let session = Session::start(Box::new(near), 1, &pool, padding, "");
            assert!(pool.register(session.clone(), pool.ticket()));
            let mut stream = session.open_stream(Vec::new()).await.unwrap();
            let data: Vec<u8> = (0..size).map(|i| i.to_le_bytes()[0]).collect();
            tokio::join!(
                async {
                    stream.write_all(&data).await.unwrap();
                },
                async {
                    let (cmd, sid, _) = read_frame(&mut far).await;
                    assert_eq!((cmd, sid), (CMD_SETTINGS, 0));
                    assert_eq!(read_frame(&mut far).await, (CMD_SYN, 1, Vec::new()));
                    let mut got = Vec::new();
                    while got.len() < data.len() {
                        let (cmd, sid, body) = read_frame(&mut far).await;
                        assert_eq!((cmd, sid), (CMD_PSH, 1));
                        assert_eq!(body.len(), (data.len() - got.len()).min(MAX_FRAME));
                        got.extend_from_slice(&body);
                    }
                    assert_eq!(got, data);
                }
            );
            session.close();
        }
    }

    #[tokio::test]
    async fn the_halves_work_at_once_and_the_stream_ends_with_the_last_one() {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(Box::new(near), 1, &pool, padding, "meta");
        assert!(pool.register(session.clone(), pool.ticket()));
        let stream: BoxStream = Box::new(session.open_stream(Vec::new()).await.unwrap());
        let (mut read, mut write) = stream.into_split();
        let reader = tokio::spawn(async move {
            let mut got = [0u8; 5];
            read.read_exact(&mut got).await.unwrap();
            (got, read)
        });
        write.write_all(b"hello").await.unwrap();
        for expected in [CMD_SETTINGS, CMD_SYN] {
            assert_eq!(read_frame(&mut far).await.0, expected);
        }
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"hello".to_vec()));
        far.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=2"))
            .await
            .unwrap();
        far.write_all(&frame(CMD_PSH, 1, b"world")).await.unwrap();
        let (got, read) = reader.await.unwrap();
        assert_eq!(&got, b"world");
        drop(write);
        assert!(pool.take_idle().is_none());
        drop(read);
        assert_eq!(read_frame(&mut far).await, (CMD_FIN, 1, Vec::new()));
        assert_eq!(pool.take_idle().map(|idle| idle.seq), Some(1));
    }

    #[tokio::test]
    async fn a_refused_stream_reports_the_servers_message() {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::default_scheme()));
        let session = Session::start(Box::new(near), 1, &pool, padding, "");
        let mut stream = session.open_stream(Vec::new()).await.unwrap();
        far.write_all(&frame(CMD_SYNACK, 1, b"dial failed"))
            .await
            .unwrap();
        let err = stream.read(&mut [0u8; 4]).await.unwrap_err();
        assert_eq!(err.to_string(), "remote: dial failed");
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(matches!(
            concord_common::CoreError::of(&err),
            Some(concord_common::CoreError::TargetRefused(_))
        ));
    }

    #[tokio::test]
    async fn a_closed_connection_ends_the_session_and_its_streams() {
        let (near, far) = tokio::io::duplex(1 << 16);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::default_scheme()));
        let session = Session::start(Box::new(near), 1, &pool, padding, "");
        let mut stream = session.open_stream(Vec::new()).await.unwrap();
        drop(far);
        assert!(stream.read(&mut [0u8; 4]).await.is_err());
        assert!(session.is_closed());
    }

    #[tokio::test]
    async fn a_stream_open_with_destination_preserves_padding_then_combines_syn_and_head() {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(
            Padding::parse(b"stop=4\n1=120-120\n2=20-20\n3=30-30").unwrap(),
        ));
        let session = Session::start(Box::new(near), 1, &pool, padding, "m");
        assert!(pool.register(session.clone(), pool.ticket()));

        let first = session.open_stream(b"dest1".to_vec()).await.unwrap();
        assert_eq!(read_frame(&mut far).await.0, CMD_SETTINGS);
        assert_eq!(read_frame(&mut far).await, (CMD_SYN, 1, Vec::new()));
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"dest1".to_vec()));
        assert_eq!(read_frame(&mut far).await.0, CMD_WASTE);
        drop(first);
        assert_eq!(read_frame(&mut far).await, (CMD_FIN, 1, Vec::new()));
        assert_eq!(read_frame(&mut far).await.0, CMD_WASTE);

        let second = session.open_stream(b"dest2".to_vec()).await.unwrap();
        assert_eq!(read_frame(&mut far).await, (CMD_SYN, 2, Vec::new()));
        assert_eq!(read_frame(&mut far).await.0, CMD_WASTE);
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 2, b"dest2".to_vec()));
        drop(second);
        assert_eq!(read_frame(&mut far).await, (CMD_FIN, 2, Vec::new()));

        let third = session.open_stream(b"dest3".to_vec()).await.unwrap();
        assert_eq!(read_frame(&mut far).await, (CMD_SYN, 3, Vec::new()));
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 3, b"dest3".to_vec()));
        drop(third);
        assert_eq!(read_frame(&mut far).await, (CMD_FIN, 3, Vec::new()));
        session.close();
    }

    #[tokio::test]
    async fn a_remote_fin_does_not_block_the_session_reader_behind_a_queued_frame() {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(Box::new(near), 1, &pool, padding, "");
        assert!(pool.register(session.clone(), pool.ticket()));

        let mut first = session.open_stream(b"d1".to_vec()).await.unwrap();
        assert_eq!(read_frame(&mut far).await.0, CMD_SETTINGS);
        assert_eq!(read_frame(&mut far).await, (CMD_SYN, 1, Vec::new()));
        assert_eq!(read_frame(&mut far).await, (CMD_PSH, 1, b"d1".to_vec()));

        far.write_all(&frame(CMD_PSH, 1, b"first")).await.unwrap();
        far.write_all(&frame(CMD_FIN, 1, &[])).await.unwrap();

        let reused = loop {
            if let Some(idle) = pool.take_idle() {
                break idle;
            }
            tokio::task::yield_now().await;
        };
        let mut second = reused.open_stream(b"d2".to_vec()).await.unwrap();
        far.write_all(&frame(CMD_PSH, 2, b"second")).await.unwrap();
        let mut got_second = [0u8; 6];
        second.read_exact(&mut got_second).await.unwrap();
        assert_eq!(&got_second, b"second");

        let mut got_first = [0u8; 5];
        first.read_exact(&mut got_first).await.unwrap();
        assert_eq!(&got_first, b"first");
        assert_eq!(first.read(&mut got_first).await.unwrap(), 0);
        session.close();
    }

    #[tokio::test]
    async fn a_vectored_open_handles_short_writes() {
        use std::io::IoSlice;
        use std::pin::Pin;
        use tokio::io::AsyncWrite;

        struct ShortVectored {
            written: Arc<Mutex<Vec<u8>>>,
            limit: usize,
        }

        impl AsyncWrite for ShortVectored {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let take = buf.len().min(self.limit);
                lock(&self.written).extend_from_slice(&buf[..take]);
                Poll::Ready(Ok(take))
            }

            fn poll_write_vectored(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                bufs: &[IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                let mut left = self.limit;
                let mut total = 0;
                let mut out = lock(&self.written);
                for slice in bufs {
                    if left == 0 {
                        break;
                    }
                    let take = slice.len().min(left);
                    out.extend_from_slice(&slice[..take]);
                    left -= take;
                    total += take;
                }
                Poll::Ready(Ok(total))
            }

            fn is_write_vectored(&self) -> bool {
                true
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let written = Arc::new(Mutex::new(Vec::new()));
        let mut writer = FrameWriter {
            sink: Box::new(ShortVectored {
                written: written.clone(),
                limit: 3,
            }),
            framer: Framer {
                buffering: false,
                buffer: Vec::new(),
                padding_on: false,
                counter: 0,
                padding: Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap())),
            },
        };
        let (gate, _peer, _ctrl) = make_gate_stream();
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let session = Session::start(
            Box::new(gate),
            1,
            &pool,
            Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap())),
            "test",
        );
        writer
            .send_payload(
                Payload::Open {
                    sid: 7,
                    head: b"dest-addr".to_vec(),
                },
                &session,
            )
            .await
            .unwrap();
        let mut expected = frame(CMD_SYN, 7, &[]);
        expected.extend_from_slice(&frame(CMD_PSH, 7, b"dest-addr"));
        assert_eq!(*lock(&written), expected);
    }

    #[cfg(feature = "server")]
    type PollHook = Arc<Mutex<Option<Box<dyn FnMut() + Send>>>>;

    struct GateWrite {
        written: Arc<Mutex<Vec<u8>>>,
        write_chunks: Arc<Mutex<Vec<usize>>>,
        written_notify: Arc<Notify>,
        block_write: Arc<AtomicBool>,
        fail_shutdown: Arc<AtomicBool>,
        write_entered: Arc<Notify>,
        write_waker: Arc<Mutex<Option<std::task::Waker>>>,
        #[cfg(feature = "server")]
        on_poll_write: PollHook,
        #[cfg(feature = "server")]
        on_poll_flush: PollHook,
    }

    impl tokio::io::AsyncWrite for GateWrite {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.block_write.load(Ordering::Acquire) {
                *lock(&self.write_waker) = Some(cx.waker().clone());
                self.write_entered.notify_one();
                return Poll::Pending;
            }
            #[cfg(feature = "server")]
            if let Some(mut hook) = lock(&self.on_poll_write).take() {
                hook();
            }
            lock(&self.written).extend_from_slice(buf);
            lock(&self.write_chunks).push(buf.len());
            self.written_notify.notify_waiters();
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            #[cfg(feature = "server")]
            if let Some(mut hook) = lock(&self.on_poll_flush).take() {
                hook();
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            if self.fail_shutdown.load(Ordering::Acquire) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "shutdown failed",
                )));
            }
            Poll::Ready(Ok(()))
        }
    }

    struct GateRead {
        inner: tokio::io::DuplexStream,
        read_bytes: Arc<std::sync::atomic::AtomicUsize>,
        #[cfg(feature = "server")]
        max_read_buf: Arc<std::sync::atomic::AtomicUsize>,
        read_notify: Arc<Notify>,
    }

    impl tokio::io::AsyncRead for GateRead {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            #[cfg(feature = "server")]
            self.max_read_buf
                .fetch_max(buf.remaining(), Ordering::AcqRel);
            let before = buf.filled().len();
            let res = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
            let got = buf.filled().len() - before;
            if got > 0 {
                self.read_bytes.fetch_add(got, Ordering::AcqRel);
                self.read_notify.notify_waiters();
            }
            res
        }
    }

    struct GateStream {
        read: GateRead,
        write: GateWrite,
    }

    impl tokio::io::AsyncRead for GateStream {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.read).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for GateStream {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            std::pin::Pin::new(&mut self.write).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.write).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.write).poll_shutdown(cx)
        }
    }

    impl concord_common::Stream for GateStream {
        fn into_split(self: Box<Self>) -> (BoxRead, concord_common::BoxWrite) {
            (Box::new(self.read), Box::new(self.write))
        }
    }

    struct GateControl {
        written: Arc<Mutex<Vec<u8>>>,
        write_chunks: Arc<Mutex<Vec<usize>>>,
        written_notify: Arc<Notify>,
        read_bytes: Arc<std::sync::atomic::AtomicUsize>,
        #[cfg(feature = "server")]
        max_read_buf: Arc<std::sync::atomic::AtomicUsize>,
        read_notify: Arc<Notify>,
        block_write: Arc<AtomicBool>,
        fail_shutdown: Arc<AtomicBool>,
        write_entered: Arc<Notify>,
        write_waker: Arc<Mutex<Option<std::task::Waker>>>,
        #[cfg(feature = "server")]
        on_poll_write: PollHook,
        #[cfg(feature = "server")]
        on_poll_flush: PollHook,
    }

    impl GateControl {
        fn unblock_write(&self) {
            self.block_write.store(false, Ordering::Release);
            if let Some(waker) = lock(&self.write_waker).take() {
                waker.wake();
            }
        }

        async fn wait_read_bytes(&self, target: usize) {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let notified = self.read_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if self.read_bytes.load(Ordering::Acquire) >= target {
                        return;
                    }
                    notified.await;
                }
            })
            .await
            .expect("reader did not consume expected byte count");
        }
    }

    fn make_gate_stream() -> (GateStream, tokio::io::DuplexStream, GateControl) {
        let (client_read, peer_write) = tokio::io::duplex(4096);
        let written = Arc::new(Mutex::new(Vec::new()));
        let write_chunks = Arc::new(Mutex::new(Vec::new()));
        let written_notify = Arc::new(Notify::new());
        let read_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        #[cfg(feature = "server")]
        let max_read_buf = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let read_notify = Arc::new(Notify::new());
        let block_write = Arc::new(AtomicBool::new(false));
        let fail_shutdown = Arc::new(AtomicBool::new(false));
        let write_entered = Arc::new(Notify::new());
        let write_waker = Arc::new(Mutex::new(None));
        #[cfg(feature = "server")]
        let on_poll_write: PollHook = Arc::new(Mutex::new(None));
        #[cfg(feature = "server")]
        let on_poll_flush: PollHook = Arc::new(Mutex::new(None));
        let stream = GateStream {
            read: GateRead {
                inner: client_read,
                read_bytes: read_bytes.clone(),
                #[cfg(feature = "server")]
                max_read_buf: max_read_buf.clone(),
                read_notify: read_notify.clone(),
            },
            write: GateWrite {
                written: written.clone(),
                write_chunks: write_chunks.clone(),
                written_notify: written_notify.clone(),
                block_write: block_write.clone(),
                fail_shutdown: fail_shutdown.clone(),
                write_entered: write_entered.clone(),
                write_waker: write_waker.clone(),
                #[cfg(feature = "server")]
                on_poll_write: on_poll_write.clone(),
                #[cfg(feature = "server")]
                on_poll_flush: on_poll_flush.clone(),
            },
        };
        let ctrl = GateControl {
            written,
            write_chunks,
            written_notify,
            read_bytes,
            #[cfg(feature = "server")]
            max_read_buf,
            read_notify,
            block_write,
            fail_shutdown,
            write_entered,
            write_waker,
            #[cfg(feature = "server")]
            on_poll_write,
            #[cfg(feature = "server")]
            on_poll_flush,
        };
        (stream, peer_write, ctrl)
    }

    fn start_pooled(conn: BoxStream, seq: u64, tasks: &Tasks) -> (Arc<Pool>, Arc<Session>) {
        let pool = Pool::new(false, 0, tasks.clone());
        let ticket = pool.ticket();
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(conn, seq, &pool, padding, "test");
        assert!(pool.register(session.clone(), ticket));
        (pool, session)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_shutdown_returns_clean_eof_to_parked_split_reader_and_drops_in_flight_frame() {
        use concord_common::Stream as _;
        use tokio_util::task::TaskTracker;

        // Part 1: Split reader already parked on empty RX queue + concurrent local shutdown
        // must remain Pending while `finish_local` has removed the live Entry but not yet
        // published `FlowState::CleanEnd`, and then observe clean Ok(0) EOF (never ConnectionReset).
        let (gate, _peer, _ctrl) = make_gate_stream();
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let (_pool, session) = start_pooled(Box::new(gate), 1, &tasks);
        let stream = session.open_stream(b"hdr".to_vec()).await.unwrap();
        let (mut read_half, mut write_half) = Box::new(stream).into_split();

        let mut buf = [0u8; 32];
        let mut read_fut = Box::pin(read_half.read(&mut buf));
        poll_fn(|cx| {
            assert!(
                read_fut.as_mut().poll(cx).is_pending(),
                "split reader must park on empty RX queue before local shutdown"
            );
            Poll::Ready(())
        })
        .await;

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        lock(&session.streams).before_local_close = Some(Box::new(move || {
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        }));
        let shutdown_task = tokio::spawn(async move { write_half.shutdown().await });
        tokio::time::timeout(Duration::from_secs(2), entered_rx)
            .await
            .expect("finish_local did not reach pre-close pause")
            .unwrap();

        // Deterministically poll the already-parked reader inside the exact window between
        // removing `Slot::Live(Entry)` and publishing `FlowState::CleanEnd`.
        poll_fn(|cx| {
            let polled = read_fut.as_mut().poll(cx);
            assert!(
                polled.is_pending(),
                "parked split reader woke up before FlowState::CleanEnd was published: {polled:?}"
            );
            Poll::Ready(())
        })
        .await;

        let _ = release_tx.send(());
        tokio::time::timeout(Duration::from_secs(2), shutdown_task)
            .await
            .expect("local shutdown hung after release")
            .unwrap()
            .unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), read_fut)
            .await
            .expect("parked split reader hung after local shutdown")
            .expect("parked split reader must see clean Ok(0) EOF, never ConnectionReset");
        assert_eq!(n, 0);
        session.close();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("session tasks did not exit");

        // Part 2: In-flight frame with an already-reserved OwnedPermit is dropped once local
        // shutdown closes `FlowGate`, even when the RX queue has free capacity.
        let (gate, mut peer, _ctrl) = make_gate_stream();
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let (_pool, session) = start_pooled(Box::new(gate), 2, &tasks);
        let stream = session.open_stream(b"hdr".to_vec()).await.unwrap();
        let (mut read_half, mut write_half) = Box::new(stream).into_split();

        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        *lock(&session.rx_deliver_pause) = Some((entered.clone(), release.clone()));
        peer.write_all(&frame(CMD_PSH, 1, b"post-close"))
            .await
            .unwrap();
        peer.flush().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), entered.notified())
            .await
            .expect("read_loop did not pause after reserving OwnedPermit");

        write_half.shutdown().await.unwrap();
        release.notify_one();

        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(2), read_half.read(&mut buf))
            .await
            .expect("read_half hung waiting for EOF after local shutdown")
            .unwrap();
        assert_eq!(
            n, 0,
            "frame delivered after local shutdown must be dropped even when RX queue has space"
        );
        session.close();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("pooled session tasks did not exit");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn session_close_during_mid_poll_rx_permit_drops_frame_for_live_read_half() {
        use concord_common::Stream as _;
        use tokio_util::task::TaskTracker;

        let (gate, mut peer, _ctrl) = make_gate_stream();
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let (_pool, session) = start_pooled(Box::new(gate), 6, &tasks);
        let stream = session.open_stream(b"hdr".to_vec()).await.unwrap();
        let (mut read_half, _write_half) = Box::new(stream).into_split();

        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        *lock(&session.rx_before_commit_sync) = Some(Box::new(move || {
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        }));
        peer.write_all(&frame(CMD_PSH, 1, b"post-abort"))
            .await
            .unwrap();
        peer.flush().await.unwrap();
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("receive did not reach mid-poll sync hook before commit_rx");

        session.close();
        let _ = release_tx.send(());

        let mut buf = [0u8; 32];
        let err = tokio::time::timeout(Duration::from_secs(2), read_half.read(&mut buf))
            .await
            .expect("read_half hung after session abort")
            .expect_err("read_half must see ConnectionReset, never post-abort frame");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("session tasks did not exit");
    }

    #[tokio::test]
    async fn parent_tasks_cancel_closes_session_unblocks_live_read_half_and_drops_io() {
        use concord_common::Stream as _;
        use tokio_util::task::TaskTracker;

        let (client, mut peer) = tokio::io::duplex(4096);
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let (_pool, session) = start_pooled(Box::new(client), 7, &tasks);
        let stream = session.open_stream(b"hdr".to_vec()).await.unwrap();
        let (mut read_half, mut write_half) = Box::new(stream).into_split();

        write_half.write_all(b"ping").await.unwrap();
        let mut init_buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut init_buf))
            .await
            .expect("peer did not receive initial traffic")
            .unwrap();
        assert!(n > 0);

        token.cancel();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("parent cancel did not exit session tasks");

        assert!(
            session.is_closed(),
            "SessionCloseGuard must close session on parent cancel"
        );
        let mut buf = [0u8; 32];
        let err = tokio::time::timeout(Duration::from_secs(2), read_half.read(&mut buf))
            .await
            .expect("surviving read_half hung after parent cancel")
            .expect_err("surviving read_half must see ConnectionReset after parent cancel");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if peer.read(&mut buf).await.unwrap() == 0 {
                    break;
                }
            }
        })
        .await
        .expect("peer did not see EOF after parent cancel (writer leaked in Session)");
        assert!(
            peer.write_all(b"x").await.is_err(),
            "peer write must fail after parent cancel (reader leaked in Session)"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lent_reader_seeing_other_sid_frame_concurrent_with_session_close_does_not_deadlock() {
        use tokio_util::task::TaskTracker;

        let (client, mut peer) = tokio::io::duplex(4096);
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let (_pool, session) = start_pooled(Box::new(client), 8, &tasks);
        let mut stream = session.open_stream(Vec::new()).await.unwrap();

        peer.write_all(&frame(CMD_PSH, 1, b"one")).await.unwrap();
        peer.flush().await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"one");

        peer.write_all(&frame(CMD_PSH, 1, b"two")).await.unwrap();
        peer.write_all(&frame(CMD_PSH, 2, b"other-sid"))
            .await
            .unwrap();
        peer.flush().await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"two");
        assert!(
            matches!(*lock(&session.reader), LentReader::Lent { .. }),
            "reader must remain lent to stream 1 after consuming held frame"
        );

        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let session_for_hook = session.clone();
        *lock(&session.lent_before_poll_sync) = Some(Box::new(move || {
            let _ = entered_tx.send(());
            let start = Instant::now();
            while session_for_hook.streams.try_lock().is_ok()
                && start.elapsed() < Duration::from_secs(2)
            {
                std::thread::yield_now();
            }
            assert!(
                session_for_hook.streams.try_lock().is_err(),
                "Session::close did not acquire Session.streams while poll_lent held Session.reader"
            );
        }));

        let session_for_close = session.clone();
        let closer = std::thread::spawn(move || {
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("poll_lent did not enter hook");
            session_for_close.close();
        });

        let res = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
            .await
            .expect("poll_lent deadlocked with Session::close while reading other-sid frame");
        assert!(res.is_err());
        closer.join().expect("closer thread panicked");
        drop(stream);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("session tasks did not exit");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn multi_stream_session_close_serializes_in_flight_commit_with_stream_a_closed() {
        use concord_common::Stream as _;
        use tokio_util::task::TaskTracker;

        // Window 1: Stream B has ALREADY passed the close check inside `commit_rx` and paused
        // right before `permit.send(Chunk::Data)`. Because `commit_rx` and `Session::close` share
        // `Session.streams`, a concurrent `session.close()` MUST block until B's commit completes:
        // stream A cannot observe closed while B is still committing.
        {
            let (gate, mut peer, _ctrl) = make_gate_stream();
            let tracker = TaskTracker::new();
            let token = CancellationToken::new();
            let tasks = Tasks::current(tracker.clone(), token.clone());
            let (_pool, session) = start_pooled(Box::new(gate), 9, &tasks);
            let stream_a = session.open_stream(b"a".to_vec()).await.unwrap();
            let stream_b = session.open_stream(b"b".to_vec()).await.unwrap();
            let (mut read_a, mut write_a) = Box::new(stream_a).into_split();
            let (mut read_b, _write_b) = Box::new(stream_b).into_split();

            // Wait for `write_loop` to drain `Out::Open(2)` BEFORE blocking `read_loop`'s Tokio
            // worker synchronously inside `flow_b.before_permit_send` (otherwise `write_loop` may
            // sit in that blocked worker's non-stealable LIFO slot while `OUT_QUEUE` has cap 1).
            tokio::time::timeout(Duration::from_secs(2), async {
                while session.out.capacity() == 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("write_loop did not drain initial Out::Open before commit_rx test");

            let flow_a = lock(&session.streams)
                .map
                .get(&1)
                .expect("stream A missing from live table")
                .flow
                .clone();
            let flow_b = lock(&session.streams)
                .map
                .get(&2)
                .expect("stream B missing from live table")
                .flow
                .clone();
            let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            *lock(&flow_b.before_permit_send) = Some(Box::new(move || {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(5));
            }));
            let contended = Arc::new(Notify::new());
            let contended_hook = contended.clone();
            *lock(&session.on_streams_lock_contended) = Some(Arc::new(move || {
                contended_hook.notify_one();
            }));

            peer.write_all(&frame(CMD_PSH, 2, b"before-close-b"))
                .await
                .unwrap();
            peer.flush().await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), entered_rx)
                .await
                .expect("receive did not reach before_permit_send for stream B")
                .unwrap();

            let close_session = session.clone();
            let closer = std::thread::spawn(move || close_session.close());
            tokio::time::timeout(Duration::from_secs(2), contended.notified())
                .await
                .expect("Session::close did not contend on Session.streams while B paused before permit.send");
            assert!(
                !session.is_closed(),
                "Session::close must serialize behind commit_rx rather than publishing close while B commits"
            );
            assert!(
                !flow_a.is_closed(),
                "stream A must remain open while B's in-flight commit owns Session.streams"
            );
            let mut probe = [0u8; 8];
            let mut read_a_fut = Box::pin(read_a.read(&mut probe));
            poll_fn(|cx| {
                assert!(
                    read_a_fut.as_mut().poll(cx).is_pending(),
                    "stream A reader must not observe closed while B's in-flight commit owns Session.streams"
                );
                Poll::Ready(())
            })
            .await;

            let _ = release_tx.send(());
            closer.join().expect("closer thread panicked");
            assert!(session.is_closed());
            let read_a_err = tokio::time::timeout(Duration::from_secs(2), read_a_fut)
                .await
                .expect("stream A reader hung after Session::close")
                .expect_err(
                    "stream A reader must observe ConnectionReset once Session::close finishes",
                );
            assert_eq!(read_a_err.kind(), io::ErrorKind::ConnectionReset);
            let write_err =
                tokio::time::timeout(Duration::from_secs(2), write_a.write_all(b"after-close"))
                    .await
                    .expect("stream A post-close write timed out")
                    .expect_err("stream A must reject writes once Session::close finishes");
            assert_eq!(write_err.kind(), io::ErrorKind::BrokenPipe);

            // B's frame committed strictly before close, followed by ConnectionReset.
            let mut buf = [0u8; 32];
            let n = tokio::time::timeout(Duration::from_secs(2), read_b.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"before-close-b");
            let err = tokio::time::timeout(Duration::from_secs(2), read_b.read(&mut buf))
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
            tokio::time::timeout(Duration::from_secs(2), async {
                while !tracker.is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("session tasks did not exit");
        }

        // Window 2: Stream B holds an `OwnedPermit` BEFORE entering `commit_rx`; `session.close()`
        // runs first, stream A rejects writes with BrokenPipe, and B drops the frame cleanly.
        {
            let (gate, mut peer, _ctrl) = make_gate_stream();
            let tracker = TaskTracker::new();
            let token = CancellationToken::new();
            let tasks = Tasks::current(tracker.clone(), token.clone());
            let (_pool, session) = start_pooled(Box::new(gate), 10, &tasks);
            let stream_a = session.open_stream(b"a".to_vec()).await.unwrap();
            let stream_b = session.open_stream(b"b".to_vec()).await.unwrap();
            let (_read_a, mut write_a) = Box::new(stream_a).into_split();
            let (mut read_b, _write_b) = Box::new(stream_b).into_split();

            let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            *lock(&session.rx_before_commit_sync) = Some(Box::new(move || {
                let _ = entered_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(5));
            }));
            peer.write_all(&frame(CMD_PSH, 2, b"post-close-b"))
                .await
                .unwrap();
            peer.flush().await.unwrap();
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("receive did not reach pre-commit hook for stream B");

            session.close();
            let write_err = write_a
                .write_all(b"denied")
                .await
                .expect_err("stream A write must fail with BrokenPipe once session closed");
            assert_eq!(write_err.kind(), io::ErrorKind::BrokenPipe);
            let _ = release_tx.send(());

            let mut buf = [0u8; 32];
            let err = tokio::time::timeout(Duration::from_secs(2), read_b.read(&mut buf))
                .await
                .expect("stream B read hung after session close")
                .expect_err("stream B must see ConnectionReset, never committed frame");
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
            tokio::time::timeout(Duration::from_secs(2), async {
                while !tracker.is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("session tasks did not exit");
        }
    }

    #[tokio::test]
    async fn cancelled_open_stream_mid_send_cleans_up_table_pool_io_and_tasks() {
        use tokio_util::task::TaskTracker;

        let (gate, mut peer, ctrl) = make_gate_stream();
        ctrl.block_write.store(true, Ordering::Release);
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let (pool, session) = start_pooled(Box::new(gate), 11, &tasks);

        // First stream flushes buffered `CMD_SETTINGS` + `CMD_SYN` into `GateWrite::poll_write`
        // where `write_loop` blocks; then occupy the sole `OUT_QUEUE` slot so the next
        // `open_stream` parks inside `self.out.send(Out::Open)`.
        let mut s1 = session.open_stream(b"first".to_vec()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), ctrl.write_entered.notified())
            .await
            .expect("write_loop did not block in GateWrite::poll_write");
        s1.write_all(b"fill-queue").await.unwrap();
        assert_eq!(session.out.capacity(), 0);

        let mut open_fut = Box::pin(session.open_stream(b"dst".to_vec()));
        let mut parked = false;
        poll_fn(|cx| {
            let res = open_fut.as_mut().poll(cx);
            assert!(res.is_pending(), "open_stream must park on full OUT_QUEUE");
            parked = lock(&session.streams).map.contains_key(&2);
            Poll::Ready(())
        })
        .await;
        assert!(
            parked,
            "open_stream must have inserted sid 2 before parking"
        );

        // Cancel the dial future while parked in `out.send(Out::Open)`.
        drop(open_fut);

        assert!(
            session.is_closed(),
            "SessionCloseGuard in open_stream must close session when dial future is dropped"
        );
        assert!(
            lock(&session.streams).map.is_empty(),
            "cancelled open_stream must leave no table entry"
        );
        assert_eq!(
            pool.session_count(),
            0,
            "cancelled open_stream must remove session from pool.all"
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("session tasks did not exit after cancelled open_stream");
        assert_eq!(
            Arc::strong_count(&ctrl.written),
            1,
            "underlying connection writer half was leaked after cancelled open_stream"
        );
        assert!(
            peer.write_all(b"after-cancel").await.is_err(),
            "underlying connection reader half was leaked after cancelled open_stream"
        );
    }

    #[tokio::test]
    async fn open_stream_after_close_leaves_no_synack_watch_and_late_refusal_sends_no_duplicate_fin()
     {
        use tokio_util::task::TaskTracker;

        let (gate, _peer, _ctrl) = make_gate_stream();
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let (_pool, session) = start_pooled(Box::new(gate), 12, &tasks);
        session.peer_version.store(2, Ordering::Release);
        let _s1 = session.open_stream(b"s1".to_vec()).await.unwrap();
        session.close();
        assert!(session.open_stream(b"s2".to_vec()).await.is_err());
        assert!(
            !session.arm_synack_watch(2),
            "closed session must never retain or arm an orphan synack_watch"
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("closed session tasks did not exit");

        let (client, mut peer) = tokio::io::duplex(4096);
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let (_pool, session) = start_pooled(Box::new(client), 13, &tasks);
        let stream = session.open_stream(b"hdr".to_vec()).await.unwrap();
        drop(stream);
        peer.write_all(&frame(CMD_SYNACK, 1, b"late-err"))
            .await
            .unwrap();
        peer.write_all(&frame(CMD_HEART_REQUEST, 0, &[]))
            .await
            .unwrap();
        peer.flush().await.unwrap();

        let mut received = Vec::new();
        let mut fin_count = 0usize;
        let mut saw_heart_resp = false;
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut tmp = [0u8; 256];
            while !saw_heart_resp {
                let n = peer.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                received.extend_from_slice(&tmp[..n]);
                let mut pos = 0;
                fin_count = 0;
                while pos + HEADER <= received.len() {
                    let cmd = received[pos];
                    let len =
                        usize::from(u16::from_be_bytes([received[pos + 5], received[pos + 6]]));
                    let body_len = match cmd {
                        CMD_PSH | CMD_SYNACK | CMD_WASTE | CMD_SETTINGS | CMD_ALERT
                        | CMD_UPDATE_PADDING | CMD_SERVER_SETTINGS => len,
                        _ => 0,
                    };
                    if pos + HEADER + body_len > received.len() {
                        break;
                    }
                    if cmd == CMD_FIN {
                        fin_count += 1;
                    } else if cmd == CMD_HEART_RESPONSE {
                        saw_heart_resp = true;
                    }
                    pos += HEADER + body_len;
                }
            }
        })
        .await
        .expect("did not receive heartbeat response after late SYNACK refusal");
        assert_eq!(
            fin_count, 1,
            "late CMD_SYNACK refusal after local close must not emit a duplicate CMD_FIN"
        );
        session.close();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("pooled session tasks did not exit");
    }

    #[tokio::test]
    async fn pre_poll_parent_cancel_closes_session_before_first_poll() {
        use tokio_util::task::TaskTracker;

        let (client, mut peer) = tokio::io::duplex(4096);
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        token.cancel();
        let tasks = Tasks::current(tracker.clone(), token);
        let pool = Pool::new(false, 0, tasks);
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(Box::new(client), 14, &pool, padding, "test");
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("pre-cancelled session tasks did not finish");
        assert!(
            session.is_closed(),
            "SessionCloseGuard moved into future before spawn must close session on pre-poll cancel"
        );
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut buf))
            .await
            .expect("peer read hung")
            .unwrap();
        assert_eq!(
            n, 0,
            "peer must see EOF when write_loop is dropped pre-poll"
        );
        assert!(
            peer.write_all(b"x").await.is_err(),
            "peer write must fail when read_loop is dropped pre-poll"
        );
    }

    #[tokio::test]
    async fn parent_tasks_cancel_with_lent_reader_closes_session_and_drops_reader() {
        use concord_common::Stream as _;
        use tokio_util::task::TaskTracker;

        let (client, mut peer) = tokio::io::duplex(4096);
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let (_pool, session) = start_pooled(Box::new(client), 15, &tasks);
        let stream = session.open_stream(Vec::new()).await.unwrap();
        let (mut read_half, _write_half) = Box::new(stream).into_split();

        peer.write_all(&frame(CMD_PSH, 1, b"a")).await.unwrap();
        peer.flush().await.unwrap();
        let mut buf = [0u8; 16];
        let n1 = read_half.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n1], b"a");
        peer.write_all(&frame(CMD_PSH, 1, b"b")).await.unwrap();
        peer.flush().await.unwrap();
        let n2 = read_half.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], b"b");
        assert!(
            matches!(*lock(&session.reader), LentReader::Lent { .. }),
            "reader must be lent before parent cancel"
        );

        token.cancel();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("lent-reader session tasks did not exit on parent cancel");
        assert!(session.is_closed());
        assert!(matches!(*lock(&session.reader), LentReader::Home));
        let err = read_half.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert!(peer.write_all(b"x").await.is_err());
    }

    #[tokio::test]
    async fn parent_tasks_cancel_with_shared_writer_closes_session_and_drops_writer() {
        use tokio_util::task::TaskTracker;

        let (client, mut peer) = tokio::io::duplex(4096);
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let (_pool, session) = start_pooled(Box::new(client), 16, &tasks);
        let mut stream = session.open_stream(b"hdr".to_vec()).await.unwrap();

        let reader_task = tokio::spawn(async move {
            let mut discard = [0u8; 256];
            while let Ok(n) = peer.read(&mut discard).await {
                if n == 0 {
                    return peer;
                }
            }
            peer
        });

        for payload in [b"first-owned".as_slice(), b"second-owned".as_slice()] {
            let mut sb = relay_buffer(HEADER, payload);
            write_buffer(&mut stream, &mut sb).await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&session.writer).is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("FrameWriter never moved into shared session.writer slot");

        token.cancel();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("shared-writer session tasks did not exit on parent cancel");
        assert!(session.is_closed());
        assert!(
            lock(&session.writer).is_none(),
            "shared writer must be dropped on parent cancel"
        );
        let mut peer = tokio::time::timeout(Duration::from_secs(2), reader_task)
            .await
            .expect("peer never saw EOF after parent cancel with shared writer")
            .unwrap();
        assert!(peer.write_all(b"x").await.is_err());
        let write_err = stream.write_all(b"after-cancel").await.unwrap_err();
        assert_eq!(write_err.kind(), io::ErrorKind::BrokenPipe);
    }

    fn parse_wire_frames(raw: &[u8]) -> Vec<(u8, u32, Vec<u8>)> {
        let mut parsed = Vec::new();
        let mut pos = 0;
        while pos + HEADER <= raw.len() {
            let cmd = raw[pos];
            let sid = u32::from_be_bytes([raw[pos + 1], raw[pos + 2], raw[pos + 3], raw[pos + 4]]);
            let len = usize::from(u16::from_be_bytes([raw[pos + 5], raw[pos + 6]]));
            if pos + HEADER + len > raw.len() {
                break;
            }
            parsed.push((cmd, sid, raw[pos + HEADER..pos + HEADER + len].to_vec()));
            pos += HEADER + len;
        }
        parsed
    }

    async fn collect_until_frame(
        ctrl: &GateControl,
        cursor: &mut usize,
        target_cmd: u8,
        target_sid: u32,
    ) -> Vec<(u8, u32, Vec<u8>)> {
        let mut parsed = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let notified = ctrl.written_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let frames = parse_wire_frames(&lock(&ctrl.written)[*cursor..]);
                for (cmd, sid, body) in frames {
                    *cursor += HEADER + body.len();
                    if cmd == target_cmd && sid == target_sid {
                        return;
                    }
                    parsed.push((cmd, sid, body));
                }
                notified.await;
            }
        })
        .await
        .expect("did not observe target frame on wire");
        parsed
    }

    async fn collect_until_heart(
        ctrl: &GateControl,
        cursor: &mut usize,
        heart_sid: u32,
    ) -> Vec<(u8, u32, Vec<u8>)> {
        collect_until_frame(ctrl, cursor, CMD_HEART_RESPONSE, heart_sid).await
    }

    #[cfg(feature = "server")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn server_admits_idle_lower_or_reused_sid_and_isolates_old_generation() {
        use tokio_util::task::TaskTracker;

        let (gate, mut client, ctrl) = make_gate_stream();
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<AnyTlsStream>();
        let session = Session::serve_session(
            Box::new(gate),
            padding,
            &tasks,
            Box::new(move |stream| {
                let _ = acc_tx.send(stream);
            }),
        );

        // Phase 0: out-of-order SYN(2) before idle lower SYN(1) must admit BOTH streams (matching
        // sing-anytls lazy SYN ordering); duplicate active SYN(2) is silently ignored.
        client
            .write_all(&frame(CMD_SETTINGS, 0, b"v=2\npadding-md5=none"))
            .await
            .unwrap();
        client.write_all(&frame(CMD_SYN, 2, &[])).await.unwrap();
        client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        client.write_all(&frame(CMD_SYN, 2, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_PSH, 2, b"live-2"))
            .await
            .unwrap();
        client
            .write_all(&frame(CMD_PSH, 1, b"live-1"))
            .await
            .unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 100, &[]))
            .await
            .unwrap();
        client.flush().await.unwrap();

        let mut s2 = tokio::time::timeout(Duration::from_secs(2), acc_rx.recv())
            .await
            .expect("server did not accept stream 2")
            .unwrap();
        let mut s1 = tokio::time::timeout(Duration::from_secs(2), acc_rx.recv())
            .await
            .expect("server must admit idle lower stream ID 1 after SYN(2)")
            .unwrap();
        let mut wire_cursor = 0usize;
        let _handshake = collect_until_heart(&ctrl, &mut wire_cursor, 100).await;
        assert!(
            acc_rx.try_recv().is_err(),
            "duplicate active SYN(2) must be ignored"
        );
        let mut buf = [0u8; 32];
        let n2 = tokio::time::timeout(Duration::from_secs(2), s2.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n2], b"live-2");
        let n1 = tokio::time::timeout(Duration::from_secs(2), s1.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n1], b"live-1");

        // Phase 1: remote FIN(1) frees sid 1 and SYN(1) immediately reuses it; old s1's late
        // handshake_success() must fail with BrokenPipe and dropping old s1 must NOT remove or
        // FIN the live new-generation stream on sid 1.
        client.write_all(&frame(CMD_FIN, 1, &[])).await.unwrap();
        client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_PSH, 1, b"reused-1"))
            .await
            .unwrap();
        client.flush().await.unwrap();
        let mut s1_new = tokio::time::timeout(Duration::from_secs(2), acc_rx.recv())
            .await
            .expect("server must admit reused idle sid 1 after FIN")
            .unwrap();
        let err = s1
            .handshake_success()
            .await
            .expect_err("closed old generation must not send late SYNACK on reused sid");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        drop(s1);
        let n1_new = tokio::time::timeout(Duration::from_secs(2), s1_new.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n1_new], b"reused-1");
        assert!(lock(&session.streams).map.contains_key(&1));

        // Phase 2: open stream 3 and warm it into continued owned direct-write mode
        // (`session.writer == Some`), then advance the wire cursor strictly AFTER warm-up.
        client.write_all(&frame(CMD_SYN, 3, &[])).await.unwrap();
        client.flush().await.unwrap();
        let mut s3 = tokio::time::timeout(Duration::from_secs(2), acc_rx.recv())
            .await
            .expect("server did not accept stream 3")
            .unwrap();
        let mut warm1 = relay_buffer(HEADER, b"w1");
        assert_eq!(write_buffer(&mut s3, &mut warm1).await.unwrap(), 2);
        let mut warm2 = relay_buffer(HEADER, b"w2");
        assert_eq!(write_buffer(&mut s3, &mut warm2).await.unwrap(), 2);
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&session.writer).is_none() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("server session did not publish shared writer for continued owned write");
        let mut post_close_cursor = lock(&ctrl.written).len();
        let between_frames =
            parse_wire_frames(&lock(&ctrl.written)[wire_cursor..post_close_cursor]);
        assert!(
            between_frames.iter().all(|(_, sid, _)| *sid != 1),
            "old sid 1 handshake_success/drop must emit zero frames before warm-up cursor: {between_frames:?}"
        );

        // Phase 3: pause old stream 3's owned write AFTER `poll_reserve()`, close and reuse sid 3,
        // then release old stream 3; post-reserve `is_closed()` check must abort with BrokenPipe.
        let s3_flow = lock(&session.streams).map.get(&3).unwrap().flow.clone();
        let (o_entered_tx, o_entered_rx) = std::sync::mpsc::channel();
        let (o_release_tx, o_release_rx) = std::sync::mpsc::channel();
        *lock(&s3_flow.before_owned_write_commit) = Some((o_entered_tx, o_release_rx));
        let old_owned_task = tokio::spawn(async move {
            let mut owned = relay_buffer(HEADER, b"old-owned");
            let res = write_buffer(&mut s3, &mut owned).await;
            (s3, owned, res)
        });
        o_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("old continued owned write did not pass poll_reserve");

        client.write_all(&frame(CMD_FIN, 3, &[])).await.unwrap();
        client.write_all(&frame(CMD_SYN, 3, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_PSH, 3, b"reused-3"))
            .await
            .unwrap();
        client.flush().await.unwrap();
        let mut s3_new = tokio::time::timeout(Duration::from_secs(2), acc_rx.recv())
            .await
            .expect("server must admit reused idle sid 3")
            .unwrap();
        let n3 = tokio::time::timeout(Duration::from_secs(2), s3_new.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n3], b"reused-3");

        assert!(lock(&session.writer).is_some());
        let _ = o_release_tx.send(());
        let (s3, owned, o_res) = tokio::time::timeout(Duration::from_secs(2), old_owned_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            o_res
                .expect_err("closed old owned write must abort after poll_reserve")
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            owned.as_slice(),
            b"old-owned",
            "stale owned write must restore caller payload without prepended AnyTLS header"
        );
        assert!(owned.headroom() >= HEADER);
        drop(s3);

        // Phase 4: pause old stream 2's queued write AFTER `poll_reserve()`, close and reuse sid 2,
        // then release old stream 2; writer's `Session.streams` gate must drop it with 0 wire bytes.
        let s2_flow = lock(&session.streams).map.get(&2).unwrap().flow.clone();
        let (q_entered_tx, q_entered_rx) = std::sync::mpsc::channel();
        let (q_release_tx, q_release_rx) = std::sync::mpsc::channel();
        *lock(&s2_flow.before_queued_write_send) = Some((q_entered_tx, q_release_rx));
        let old_queued_task = tokio::spawn(async move {
            let res = s2.write_all(b"old-queued").await;
            (s2, res)
        });
        q_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("old queued write did not pass poll_reserve");

        client.write_all(&frame(CMD_FIN, 2, &[])).await.unwrap();
        client.write_all(&frame(CMD_SYN, 2, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_PSH, 2, b"reused-2"))
            .await
            .unwrap();
        client.flush().await.unwrap();
        let mut s2_new = tokio::time::timeout(Duration::from_secs(2), acc_rx.recv())
            .await
            .expect("server must admit reused idle sid 2")
            .unwrap();
        let n2_new = tokio::time::timeout(Duration::from_secs(2), s2_new.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n2_new], b"reused-2");

        let _ = q_release_tx.send(());
        let (s2, q_res) = tokio::time::timeout(Duration::from_secs(2), old_queued_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            q_res
                .expect_err("closed old queued write must abort consistently with owned write")
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert!(!session.is_closed());
        drop(s2);

        s1_new.write_all(b"reply-1").await.unwrap();
        s2_new.write_all(b"reply-2").await.unwrap();
        s3_new.write_all(b"reply-3").await.unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 102, &[]))
            .await
            .unwrap();
        client.flush().await.unwrap();

        let frames = collect_until_heart(&ctrl, &mut post_close_cursor, 102).await;
        let for_sid = |target: u32| -> Vec<(u8, Vec<u8>)> {
            frames
                .iter()
                .filter(|(_, sid, _)| *sid == target)
                .map(|(cmd, _, body)| (*cmd, body.clone()))
                .collect()
        };
        assert_eq!(
            for_sid(1),
            vec![(CMD_PSH, b"reply-1".to_vec())],
            "reused sid 1 must contain only new-generation reply: {frames:?}"
        );
        assert_eq!(
            for_sid(2),
            vec![(CMD_PSH, b"reply-2".to_vec())],
            "reused sid 2 must contain only new-generation reply: {frames:?}"
        );
        assert_eq!(
            for_sid(3),
            vec![(CMD_PSH, b"reply-3".to_vec())],
            "reused sid 3 must contain only new-generation reply: {frames:?}"
        );
        assert_eq!(
            frames.len(),
            3,
            "post-close window before heartbeat fence must contain only the 3 new-generation replies: {frames:?}"
        );

        // Verify LentReader identity arbitration across distinct streams: a foreign open Flow
        // cannot steal or return stream 3's lent reader once streams 1 and 2 close.
        drop(s1_new);
        drop(s2_new);
        let s3_new_flow = lock(&session.streams)
            .map
            .get(&3)
            .expect("reused stream 3 missing")
            .flow
            .clone();
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&session.streams).map.len() != 1 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        for msg in [b"warm-lent-1".as_slice(), b"warm-lent-2", b"lent-3"] {
            client.write_all(&frame(CMD_PSH, 3, msg)).await.unwrap();
            client.flush().await.unwrap();
            let n = tokio::time::timeout(Duration::from_secs(2), s3_new.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], msg);
        }
        assert!(matches!(
            &*lock(&session.reader),
            LentReader::Lent { flow, .. } if Arc::ptr_eq(flow, &s3_new_flow)
        ));
        let foreign = Arc::new(Flow::default());
        session.give_back(&foreign);
        let stolen = poll_fn(|cx| Poll::Ready(session.poll_lent(cx, 3, &foreign))).await;
        assert!(matches!(stolen, Poll::Ready(None)));
        assert!(matches!(
            &*lock(&session.reader),
            LentReader::Lent { flow, .. } if Arc::ptr_eq(flow, &s3_new_flow)
        ));

        drop(s3_new);
        token.cancel();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("server session tasks did not exit");
    }

    #[tokio::test]
    async fn last_stream_close_under_sustained_write_backpressure_reclaims_session() {
        use tokio_util::task::TaskTracker;

        for disable_reuse in [true, false] {
            let (gate, _far, ctrl) = make_gate_stream();
            let tracker = TaskTracker::new();
            let token = CancellationToken::new();
            let tasks = Tasks::current(tracker.clone(), token.clone());
            let pool = Pool::new(disable_reuse, 0, tasks.clone());
            let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
            let ticket = pool.ticket();
            let session = Session::start(Box::new(gate), 1, &pool, padding, "");
            assert!(pool.register(session.clone(), ticket));

            let mut stream = session
                .open_stream(b"hello".to_vec())
                .await
                .expect("open_stream");
            tokio::time::timeout(Duration::from_secs(2), async {
                while session.out.capacity() == 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("initial open did not drain");

            // Create sustained write backpressure: block GateWrite and saturate OUT_QUEUE.
            ctrl.block_write.store(true, Ordering::Release);
            stream.write_all(b"block-writer").await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), ctrl.write_entered.notified())
                .await
                .expect("write_loop did not block in GateWrite");
            stream.write_all(b"fill-queue").await.unwrap();
            assert_eq!(session.out.capacity(), 0);

            if !disable_reuse {
                pool.start_cleaner(Duration::from_millis(15), Duration::from_millis(25));
            }

            // Close and drop the last user stream while write backpressure persists indefinitely.
            stream.shutdown().await.unwrap();
            drop(stream);

            if disable_reuse {
                assert!(
                    session.is_closed(),
                    "disable_reuse session must close immediately when last stream exits under backpressure"
                );
                assert_eq!(pool.session_count(), 0);
            } else {
                assert!(
                    !session.is_closed(),
                    "reusable session should enter idle before cleaner timeout"
                );
                assert_eq!(
                    pool.idle_count(),
                    1,
                    "reusable session must enter pool.idle immediately despite write backpressure"
                );
                tokio::time::timeout(Duration::from_secs(2), async {
                    while !session.is_closed() || pool.session_count() != 0 {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect(
                    "idle cleaner did not reap reusable session under sustained write backpressure",
                );
            }

            ctrl.unblock_write();
            token.cancel();
            drop(pool);
            tokio::time::timeout(Duration::from_secs(2), async {
                while !tracker.is_empty() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("session tasks did not exit");
        }
    }

    #[cfg(feature = "server")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn read_half_drop_seals_inbox_before_give_back_so_late_lend_rolls_back_and_heartbeat_works()
     {
        use concord_common::Stream as _;
        use tokio_util::task::TaskTracker;

        let (server_io, mut client) = tokio::io::duplex(4096);
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<AnyTlsStream>();
        let session = Session::serve_session(
            Box::new(server_io),
            padding,
            &tasks,
            Box::new(move |stream| {
                let _ = acc_tx.send(stream);
            }),
        );

        client
            .write_all(&frame(CMD_SETTINGS, 0, b"v=2\npadding-md5=none"))
            .await
            .unwrap();
        client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        client.flush().await.unwrap();
        let stream = tokio::time::timeout(Duration::from_secs(2), acc_rx.recv())
            .await
            .expect("server did not accept stream 1")
            .unwrap();
        let flow = lock(&session.streams)
            .map
            .get(&1)
            .expect("stream 1 missing")
            .flow
            .clone();

        // Keep WriteHalf alive while ReadHalf drops; warm one frame so `flow.draining == true`
        // while the reader is still `Home` in the session receive loop.
        let (mut read_half, _write_half) = Box::new(stream).into_split();
        client.write_all(&frame(CMD_PSH, 1, b"warm")).await.unwrap();
        client.flush().await.unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(2), read_half.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"warm");
        assert!(flow.draining.load(Ordering::Acquire));

        // Pause ReadHalf::drop AFTER `give_back` and BEFORE Rust drops `self.inbox`.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *lock(&flow.after_read_half_give_back) = Some((entered_tx, release_rx));
        let drop_thread = std::thread::spawn(move || drop(read_half));
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("ReadHalf::drop did not reach post-give_back boundary");

        // Trigger a late lend attempt while `self.inbox` is still alive inside the paused Drop,
        // followed by a heartbeat request. Because ReadHalf::drop sealed `inbox.chunks` before
        // `give_back`, the late lend must roll back so the receive loop stays live and answers
        // heartbeats both during and after ReadHalf::drop.
        client
            .write_all(&frame(CMD_PSH, 1, b"late-lend"))
            .await
            .unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 77, &[]))
            .await
            .unwrap();
        client.flush().await.unwrap();

        let mut reader = FrameReader::new(Box::new(client));
        async fn read_heart(reader: &mut FrameReader, expected: u32) {
            let role = Role::Client(OpenWatch::default());
            loop {
                let frame = poll_fn(|cx| reader.poll_frame(cx, &role, |_| None))
                    .await
                    .expect("client frame read failed");
                if let Frame::Control {
                    cmd: CMD_HEART_RESPONSE,
                    sid,
                    ..
                } = frame
                    && sid == expected
                {
                    return;
                }
            }
        }
        tokio::time::timeout(Duration::from_secs(2), read_heart(&mut reader, 77))
            .await
            .expect("session receive loop stuck in reclaim after ReadHalf::drop boundary lend");

        let _ = release_tx.send(());
        drop_thread.join().unwrap();
        assert!(
            matches!(&*lock(&session.reader), LentReader::Home),
            "session reader must remain Home after ReadHalf::drop completes"
        );

        drop(_write_half);
        token.cancel();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("server session tasks did not exit");
    }

    #[tokio::test]
    async fn non_payload_and_unknown_frames_discard_body_and_keep_sync() {
        let (mut writer, reader_side) = tokio::io::duplex(64 * 1024);
        let mut wire = Vec::new();
        wire.extend_from_slice(&frame(CMD_WASTE, 0, &[0xaa; 120]));
        wire.extend_from_slice(&frame(CMD_SYN, 1, &[0xbb; 13]));
        wire.extend_from_slice(&frame(CMD_HEART_REQUEST, 2, &[0xcc; 5000]));
        wire.extend_from_slice(&frame(99, 0, &[0xdd; 7000]));
        wire.extend_from_slice(&frame(CMD_FIN, 1, &[0xee; 9]));
        wire.extend_from_slice(&frame(CMD_PSH, 1, b"ok"));
        writer.write_all(&wire).await.unwrap();
        drop(writer);

        let role = Role::Client(OpenWatch::default());
        let mut reader = FrameReader::new(Box::new(reader_side));
        let f1 = poll_fn(|cx| reader.poll_frame(cx, &role, |_| None))
            .await
            .unwrap();
        assert!(matches!(
            f1,
            Frame::Control {
                cmd: CMD_SYN,
                sid: 1,
                ref payload
            } if payload.is_empty()
        ));
        let f2 = poll_fn(|cx| reader.poll_frame(cx, &role, |_| None))
            .await
            .unwrap();
        assert!(matches!(
            f2,
            Frame::Control {
                cmd: CMD_HEART_REQUEST,
                sid: 2,
                ref payload
            } if payload.is_empty()
        ));
        let f3 = poll_fn(|cx| reader.poll_frame(cx, &role, |_| None))
            .await
            .unwrap();
        assert!(matches!(
            f3,
            Frame::Control {
                cmd: CMD_FIN,
                sid: 1,
                ref payload
            } if payload.is_empty()
        ));
        let f4 = poll_fn(|cx| reader.poll_frame(cx, &role, |_| None))
            .await
            .unwrap();
        match f4 {
            Frame::Data { sid, payload } => {
                assert_eq!(sid, 1);
                assert_eq!(payload.as_slice(), b"ok");
            }
            Frame::Control { .. } => panic!("expected data frame after discarded frames"),
        }
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn oversized_padding_scheme_loads_and_skips_update_padding_frame() {
        let mut scheme = String::from("stop=8000\n");
        for i in 0..7500 {
            scheme.push_str(&format!("{i}=10-20\n"));
        }
        assert!(scheme.len() > MAX_FRAME);
        let parsed = Padding::parse(scheme.as_bytes()).expect("oversized scheme should load");
        let padding = Arc::new(ArcSwap::from_pointee(parsed));

        let (mut client, server) = tokio::io::duplex(64 * 1024);
        let tasks = Tasks::current(Default::default(), Default::default());
        let _session = Session::serve_session(Box::new(server), padding, &tasks, Box::new(|_| {}));
        client
            .write_all(&frame(CMD_SETTINGS, 0, b"v=2\npadding-md5=other"))
            .await
            .unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 7, &[]))
            .await
            .unwrap();

        let (cmd1, _, body1) = read_frame(&mut client).await;
        assert_eq!(cmd1, CMD_SERVER_SETTINGS);
        assert_eq!(body1, b"v=2");
        let (cmd2, sid2, body2) = read_frame(&mut client).await;
        assert_eq!(cmd2, CMD_HEART_RESPONSE);
        assert_eq!(sid2, 7);
        assert!(body2.is_empty());
    }

    #[cfg(feature = "server")]
    #[tokio::test(start_paused = true)]
    async fn blocked_write_control_flood_bounds_tasks_and_closes_after_control_timeout() {
        use tokio_util::task::TaskTracker;

        let (gate, mut peer, ctrl) = make_gate_stream();
        ctrl.block_write.store(true, Ordering::Release);
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::serve_session(Box::new(gate), padding, &tasks, Box::new(|_| {}));
        let baseline = tracker.len();

        let mut flood = frame(CMD_SETTINGS, 0, b"v=2\npadding-md5=mismatch");
        for i in 1..=64u32 {
            flood.extend_from_slice(&frame(CMD_HEART_REQUEST, i, &[]));
        }
        peer.write_all(&flood).await.unwrap();
        ctrl.write_entered.notified().await;
        tokio::task::yield_now().await;

        assert_eq!(
            tracker.len(),
            baseline,
            "control replies must not spawn detached tasks under write backpressure"
        );
        tokio::time::advance(CONTROL_WRITE_TIMEOUT - Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        assert!(!session.is_closed());

        tokio::time::advance(Duration::from_millis(200)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(session.is_closed());
        ctrl.unblock_write();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(tracker.is_empty());
    }

    #[cfg(feature = "server")]
    #[tokio::test(start_paused = true)]
    async fn stalled_data_write_closes_session_within_control_timeout_when_fin_waits() {
        use tokio_util::task::TaskTracker;

        let (gate, mut peer, ctrl) = make_gate_stream();
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel();
        let session = Session::serve_session(
            Box::new(gate),
            padding.clone(),
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );

        let settings = format!("v=2\npadding-md5={}", padding.load().md5);
        peer.write_all(&frame(CMD_SETTINGS, 0, settings.as_bytes()))
            .await
            .unwrap();
        peer.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        let mut stream = acc_rx.recv().await.unwrap();
        while lock(&ctrl.written).is_empty() {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            lock(&ctrl.written).first().copied(),
            Some(CMD_SERVER_SETTINGS)
        );

        ctrl.block_write.store(true, Ordering::Release);
        stream.write_all(b"stalled-data").await.unwrap();
        ctrl.write_entered.notified().await;

        tokio::time::advance(Duration::from_secs(10)).await;
        tokio::task::yield_now().await;
        assert!(
            !session.is_closed(),
            "stalled data without waiting control frames must not trip control timeout"
        );

        drop(stream);
        tokio::task::yield_now().await;
        tokio::time::advance(CONTROL_WRITE_TIMEOUT - Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        assert!(!session.is_closed());
        tokio::time::advance(Duration::from_millis(200)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(session.is_closed());
        ctrl.unblock_write();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(tracker.is_empty());
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn server_caps_concurrent_streams_and_rejects_excess_with_fin() {
        let (mut client, server) = tokio::io::duplex(256 * 1024);
        let tasks = Tasks::current(Default::default(), Default::default());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel();
        let session = Session::serve_session(
            Box::new(server),
            padding.clone(),
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );

        let settings = format!("v=2\npadding-md5={}", padding.load().md5);
        client
            .write_all(&frame(CMD_SETTINGS, 0, settings.as_bytes()))
            .await
            .unwrap();
        let (cmd, _, _) = read_frame(&mut client).await;
        assert_eq!(cmd, CMD_SERVER_SETTINGS);

        let limit = concord_transport::MAX_INCOMING_STREAMS as u32;
        let mut syns = Vec::with_capacity(HEADER * limit as usize);
        for sid in 1..=limit {
            syns.extend_from_slice(&frame(CMD_SYN, sid, &[]));
        }
        client.write_all(&syns).await.unwrap();

        let mut held = Vec::with_capacity(limit as usize);
        for _ in 0..limit {
            held.push(acc_rx.recv().await.unwrap());
        }
        assert_eq!(session.table_len(), limit as usize);

        client
            .write_all(&frame(CMD_SYN, limit + 1, &[]))
            .await
            .unwrap();
        let (cmd, sid, body) = read_frame(&mut client).await;
        assert_eq!(cmd, CMD_FIN);
        assert_eq!(sid, limit + 1);
        assert!(body.is_empty());
        assert!(acc_rx.try_recv().is_err());
        assert_eq!(session.table_len(), limit as usize);

        held.pop();
        let (fin_cmd, fin_sid, _) =
            tokio::time::timeout(Duration::from_secs(2), read_frame(&mut client))
                .await
                .expect("expected FIN for dropped stream");
        assert_eq!(fin_cmd, CMD_FIN);
        assert_eq!(fin_sid, limit);

        // After freeing one slot, retrying the previously rejected idle SID must be admitted
        // (matching sing-anytls: only currently active SIDs are rejected as duplicates).
        client
            .write_all(&frame(CMD_SYN, limit + 1, &[]))
            .await
            .unwrap();
        let admitted = tokio::time::timeout(Duration::from_secs(2), acc_rx.recv())
            .await
            .expect("previously rejected idle SID should be admitted after freeing one slot")
            .unwrap();
        assert_eq!(session.table_len(), limit as usize);
        assert!(lock(&session.streams).map.contains_key(&(limit + 1)));
        drop(admitted);
        drop(held);
    }

    #[tokio::test]
    async fn initial_client_settings_survives_immediate_inbound_heartbeat() {
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        // Construction boundary: initial CMD_SETTINGS is preloaded in Framer::buffer with
        // buffering enabled so normal open_stream coalesces SETTINGS+SYN without touching OUT_QUEUE.
        let framer = Session::client_framer(&padding, "test");
        assert!(framer.buffering);
        assert_eq!(framer.buffer.first().copied(), Some(CMD_SETTINGS));

        let (near, mut far) = tokio::io::duplex(4096);
        // Send a heartbeat BEFORE Session::start so read_loop queues a control reply immediately.
        far.write_all(&frame(CMD_HEART_REQUEST, 9, &[]))
            .await
            .unwrap();

        let pool = Pool::new(
            false,
            0,
            Tasks::current(Default::default(), Default::default()),
        );
        let session = Session::start(Box::new(near), 1, &pool, padding, "test");
        // Single-threaded runtime has not polled write_loop yet: OUT_QUEUE must still be empty
        // (reverting to launch() + try_send(CMD_SETTINGS) immediately fails with capacity == 0).
        assert_eq!(
            session.out.capacity(),
            OUT_QUEUE,
            "Session::start must preload CMD_SETTINGS in Framer, not try_send into OUT_QUEUE"
        );
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let _stream = session.open_stream(b"dst".to_vec()).await.unwrap();

        let (cmd1, _, _) = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut far))
            .await
            .expect("missing initial client settings");
        assert_eq!(
            cmd1, CMD_SETTINGS,
            "client's first frame on the wire must always be CMD_SETTINGS"
        );
        let (cmd2, sid2, _) = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut far))
            .await
            .expect("missing heartbeat response");
        assert_eq!((cmd2, sid2), (CMD_HEART_RESPONSE, 9));
    }

    #[tokio::test(start_paused = true)]
    async fn client_inbound_heartbeat_before_first_open_flushes_settings_and_reply_or_times_out() {
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));

        // Writable peer, client NEVER opens a stream: inbound heartbeat must flush SETTINGS +
        // HEART_RESPONSE onto the wire instead of sitting in Framer::buffer.
        let (near, mut far) = tokio::io::duplex(4096);
        far.write_all(&frame(CMD_HEART_REQUEST, 11, &[]))
            .await
            .unwrap();
        let pool = Pool::new(
            false,
            0,
            Tasks::current(Default::default(), Default::default()),
        );
        let session = Session::start(Box::new(near), 1, &pool, padding.clone(), "test");
        let (cmd1, sid1, _) = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut far))
            .await
            .expect("heartbeat before first open must flush initial CMD_SETTINGS onto wire");
        assert_eq!((cmd1, sid1), (CMD_SETTINGS, 0));
        let (cmd2, sid2, body2) =
            tokio::time::timeout(Duration::from_secs(2), read_frame(&mut far))
                .await
                .expect("heartbeat before first open must flush CMD_HEART_RESPONSE onto wire");
        assert_eq!((cmd2, sid2, body2), (CMD_HEART_RESPONSE, 11, Vec::new()));
        assert!(!session.is_closed());
        session.close();

        // Stalled writer, client NEVER opens a stream: control write must actually hit the wire
        // and close the session at CONTROL_WRITE_TIMEOUT instead of confirming in Framer::buffer.
        let (gate, mut peer, ctrl) = make_gate_stream();
        ctrl.block_write.store(true, Ordering::Release);
        let stalled = Session::start(Box::new(gate), 2, &pool, padding, "test");
        peer.write_all(&frame(CMD_HEART_REQUEST, 12, &[]))
            .await
            .unwrap();
        ctrl.write_entered.notified().await;
        tokio::time::advance(CONTROL_WRITE_TIMEOUT - Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        assert!(
            !stalled.is_closed(),
            "client pre-open heartbeat closed too early"
        );
        tokio::time::advance(Duration::from_millis(200)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            stalled.is_closed(),
            "client pre-open heartbeat on stalled writer did not time out at 5s"
        );
        ctrl.unblock_write();
    }

    #[tokio::test]
    async fn close_session_control_does_not_confirm_when_shutdown_fails() {
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let pool = Pool::new(
            false,
            0,
            Tasks::current(Default::default(), Default::default()),
        );

        // Immediate shutdown I/O error: CloseSession control must report false (not confirmed).
        let (gate, _peer, ctrl) = make_gate_stream();
        ctrl.fail_shutdown.store(true, Ordering::Release);
        let session = Session::start(Box::new(gate), 1, &pool, padding.clone(), "test");
        let confirmed = session
            .send_control(
                frame(CMD_ALERT, 0, b"shutdown-err"),
                ControlEnd::CloseSession,
                None,
                tokio::time::Instant::now() + CONTROL_WRITE_TIMEOUT,
            )
            .await;
        assert!(
            confirmed.is_none(),
            "CloseSession control must not confirm when sink.shutdown() returns an I/O error"
        );
        assert!(
            !lock(&ctrl.written).is_empty(),
            "alert bytes should have been written before shutdown failed"
        );
        assert!(session.is_closed());

        // Positive control: when sink.shutdown() succeeds, CloseSession confirms true.
        let (ok_gate, _ok_peer, ok_ctrl) = make_gate_stream();
        let ok_session = Session::start(Box::new(ok_gate), 2, &pool, padding, "test");
        let confirmed = ok_session
            .send_control(
                frame(CMD_ALERT, 0, b"shutdown-ok"),
                ControlEnd::CloseSession,
                None,
                tokio::time::Instant::now() + CONTROL_WRITE_TIMEOUT,
            )
            .await;
        assert!(
            confirmed.is_some(),
            "CloseSession control should confirm when write and shutdown succeed"
        );
        assert!(!lock(&ok_ctrl.written).is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn fin_does_not_interleave_mid_partial_owned_write() {
        use tokio::io::AsyncRead;

        let (near, mut far) = tokio::io::duplex(16);
        let pool = Pool::new(
            false,
            0,
            Tasks::current(Default::default(), Default::default()),
        );
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session = Session::start(Box::new(near), 1, &pool, padding, "");

        let mut s1 = session.open_stream(Vec::new()).await.unwrap();
        s1.write_all(b"prime").await.unwrap();
        assert_eq!(read_frame(&mut far).await.0, CMD_SETTINGS);
        assert_eq!(read_frame(&mut far).await.0, CMD_SYN);
        assert_eq!(read_frame(&mut far).await.2, b"prime");

        // Second stream we will drop while s1 is mid-partial owned write.
        let s2 = session.open_stream(Vec::new()).await.unwrap();
        assert_eq!(read_frame(&mut far).await.0, CMD_SYN);

        // Two owned writes so s1 puts the writer into `Session.writer` (shared slot).
        for _ in 0..2 {
            let mut buf = relay_buffer(HEADER, b"ok");
            assert_eq!(write_buffer(&mut s1, &mut buf).await.unwrap(), 2);
            assert_eq!(read_frame(&mut far).await.2, b"ok");
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&session.writer).is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("writer did not enter shared slot");

        // Pause s1 AFTER try_write_owned wrote a positive prefix and released Session.writer,
        // while s1 still holds the sole OUT_QUEUE permit and has not submitted the tail yet.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let flow1 = lock(&session.streams).map.get(&1).unwrap().flow.clone();
        *lock(&flow1.after_partial_owned_write) = Some((entered_tx, release_rx));

        let payload = vec![0x3c; 42];
        let mut big = relay_buffer(HEADER, &payload);
        let writer_task = tokio::spawn(async move {
            assert_eq!(write_buffer(&mut s1, &mut big).await.unwrap(), 42);
            s1
        });

        tokio::task::spawn_blocking(move || {
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("s1 did not reach after_partial_owned_write")
        })
        .await
        .unwrap();

        // Read the 16-byte partial prefix already on the wire (header + 9 bytes of payload).
        // Draining the duplex leaves 16 bytes writable while Session.writer is unlocked and Some,
        // so any FIN path that bypassed OUT_QUEUE would immediately interleave mid-frame here.
        let mut prefix = [0u8; 16];
        tokio::time::timeout(Duration::from_secs(2), far.read_exact(&mut prefix))
            .await
            .expect("partial owned prefix must already be on the wire")
            .unwrap();
        assert_eq!(
            &prefix[..HEADER],
            &super::super::frame::header(CMD_PSH, 1, 42)
        );
        assert_eq!(&prefix[HEADER..], &payload[..16 - HEADER]);
        assert!(lock(&session.writer).is_some());
        assert_eq!(session.out.capacity(), 0);

        // Drop s2 and wait until fin_loop actually contends on the full OUT_QUEUE permit.
        let fin_parked = session.control_send_parked.notified();
        tokio::pin!(fin_parked);
        fin_parked.as_mut().enable();
        drop(s2);
        tokio::time::timeout(Duration::from_secs(2), fin_parked)
            .await
            .expect("fin_loop did not park contending for OUT_QUEUE");
        assert!(lock(&session.streams).fin_channel_empty());

        // Confirm no FIN bytes slipped past OUT_QUEUE onto the wire while s1 is paused.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let mut probe = [0u8; 1];
        let mut read_buf = tokio::io::ReadBuf::new(&mut probe);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(
            std::pin::Pin::new(&mut far)
                .poll_read(&mut cx, &mut read_buf)
                .is_pending(),
            "FIN must not write into unlocked Session.writer while partial owned write holds OUT_QUEUE"
        );

        // Release s1 to submit the remaining 33-byte tail; it must arrive contiguously before FIN.
        let _ = release_tx.send(());
        let mut tail = vec![0u8; payload.len() - (16 - HEADER)];
        tokio::time::timeout(Duration::from_secs(2), far.read_exact(&mut tail))
            .await
            .expect("did not read contiguous s1 PSH tail")
            .unwrap();
        assert_eq!(
            tail,
            payload[16 - HEADER..],
            "FIN must never interleave inside a partially-written owned CMD_PSH frame"
        );
        let (fin_cmd, fin_sid, fin_body) =
            tokio::time::timeout(Duration::from_secs(2), read_frame(&mut far))
                .await
                .expect("did not read s2 FIN");
        assert_eq!((fin_cmd, fin_sid, fin_body), (CMD_FIN, 2, Vec::new()));
        drop(writer_task.await.unwrap());
    }

    #[cfg(feature = "server")]
    #[tokio::test(start_paused = true)]
    async fn single_control_reply_shares_one_5s_deadline_across_queue_wait_and_write() {
        use std::sync::atomic::AtomicUsize;

        // Part A: single control reply (no flood) times out at exactly CONTROL_WRITE_TIMEOUT.
        let (gate, mut peer, ctrl) = make_gate_stream();
        ctrl.block_write.store(true, Ordering::Release);
        let tasks = Tasks::current(Default::default(), Default::default());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let session =
            Session::serve_session(Box::new(gate), padding.clone(), &tasks, Box::new(|_| {}));

        peer.write_all(&frame(CMD_HEART_REQUEST, 1, &[]))
            .await
            .unwrap();
        ctrl.write_entered.notified().await;
        tokio::time::advance(CONTROL_WRITE_TIMEOUT - Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        assert!(
            !session.is_closed(),
            "single control reply closed too early"
        );
        tokio::time::advance(Duration::from_millis(200)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            session.is_closed(),
            "single control reply did not time out at 5s"
        );
        ctrl.unblock_write();

        // Part B: 3s waiting behind stalled Out::Data + 2s stalled writing Out::Control = 5s total.
        struct StepWrite {
            budget: Arc<AtomicUsize>,
            entered: Arc<Notify>,
            waker: Arc<Mutex<Option<std::task::Waker>>>,
        }
        impl tokio::io::AsyncWrite for StepWrite {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.budget.load(Ordering::Acquire) == 0 {
                    *lock(&self.waker) = Some(cx.waker().clone());
                    self.entered.notify_one();
                    return Poll::Pending;
                }
                self.budget.fetch_sub(1, Ordering::AcqRel);
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        struct StepStream {
            read: tokio::io::DuplexStream,
            write: StepWrite,
        }
        impl tokio::io::AsyncRead for StepStream {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                std::pin::Pin::new(&mut self.read).poll_read(cx, buf)
            }
        }
        impl tokio::io::AsyncWrite for StepStream {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                std::pin::Pin::new(&mut self.write).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                std::pin::Pin::new(&mut self.write).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                std::pin::Pin::new(&mut self.write).poll_shutdown(cx)
            }
        }
        impl concord_common::Stream for StepStream {
            concord_common::stream_policy!(default: all);
        }

        let (read, mut peer) = tokio::io::duplex(4096);
        let budget = Arc::new(AtomicUsize::new(1)); // Allow initial CMD_SERVER_SETTINGS
        let entered = Arc::new(Notify::new());
        let waker: Arc<Mutex<Option<std::task::Waker>>> = Arc::new(Mutex::new(None));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel();
        let session = Session::serve_session(
            Box::new(StepStream {
                read,
                write: StepWrite {
                    budget: budget.clone(),
                    entered: entered.clone(),
                    waker: waker.clone(),
                },
            }),
            padding.clone(),
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );
        let settings = format!("v=2\npadding-md5={}", padding.load().md5);
        peer.write_all(&frame(CMD_SETTINGS, 0, settings.as_bytes()))
            .await
            .unwrap();
        peer.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        let mut stream = acc_rx.recv().await.unwrap();
        while budget.load(Ordering::Acquire) != 0 {
            tokio::task::yield_now().await;
        }

        // Stall Out::Data write.
        stream.write_all(b"stalled").await.unwrap();
        entered.notified().await;

        // Enqueue 1 heartbeat reply at t=0; spend 3s waiting behind Out::Data.
        peer.write_all(&frame(CMD_HEART_REQUEST, 2, &[]))
            .await
            .unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(!session.is_closed());

        // Let Out::Data finish (1 write), then immediately stall again on CMD_HEART_RESPONSE.
        budget.store(1, Ordering::Release);
        if let Some(w) = lock(&waker).take() {
            w.wake();
        }
        entered.notified().await;

        // Only 2s remain of the original 5s deadline (not a fresh 5s!).
        tokio::time::advance(Duration::from_millis(1900)).await;
        tokio::task::yield_now().await;
        assert!(!session.is_closed());
        tokio::time::advance(Duration::from_millis(200)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            session.is_closed(),
            "control reply must share one 5s deadline across queue wait and write"
        );
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn fin_is_served_under_continuous_data_writes_and_fin_overflow_closes_session() {
        // Part A: FIN is delivered fairly alongside continuous data writes from another stream.
        let (mut client, server) = tokio::io::duplex(4096);
        let tasks = Tasks::current(Default::default(), Default::default());
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel();
        let _session = Session::serve_session(
            Box::new(server),
            padding.clone(),
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );
        let settings = format!("v=2\npadding-md5={}", padding.load().md5);
        client
            .write_all(&frame(CMD_SETTINGS, 0, settings.as_bytes()))
            .await
            .unwrap();
        assert_eq!(read_frame(&mut client).await.0, CMD_SERVER_SETTINGS);

        client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        client.write_all(&frame(CMD_SYN, 2, &[])).await.unwrap();
        let mut s1 = acc_rx.recv().await.unwrap();
        let s2 = acc_rx.recv().await.unwrap();

        let writer = tokio::spawn(async move {
            for _ in 0..32 {
                if s1.write_all(&[0x41; 512]).await.is_err() {
                    break;
                }
            }
            s1
        });
        drop(s2);
        let mut saw_fin2 = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !saw_fin2 {
            let (cmd, sid, _) = tokio::time::timeout_at(deadline, read_frame(&mut client))
                .await
                .expect("FIN for dropped stream 2 was starved by continuous data writes");
            if cmd == CMD_FIN && sid == 2 {
                saw_fin2 = true;
            }
        }
        writer.abort();
        drop(client);

        // Part B: 1001st in-flight FIN under blocked write closes the session immediately.
        let (gate, mut peer, ctrl) = make_gate_stream();
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel();
        let session = Session::serve_session(
            Box::new(gate),
            padding.clone(),
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );
        peer.write_all(&frame(CMD_SETTINGS, 0, settings.as_bytes()))
            .await
            .unwrap();
        while lock(&ctrl.written).is_empty() {
            tokio::task::yield_now().await;
        }
        ctrl.block_write.store(true, Ordering::Release);

        let limit = concord_transport::MAX_INCOMING_STREAMS as u32;
        for sid in 1..=limit {
            peer.write_all(&frame(CMD_SYN, sid, &[])).await.unwrap();
            let s = acc_rx.recv().await.unwrap();
            drop(s);
        }
        assert!(
            !session.is_closed(),
            "session should tolerate up to MAX_INCOMING_STREAMS in-flight FINs"
        );
        peer.write_all(&frame(CMD_SYN, limit + 1, &[]))
            .await
            .unwrap();
        let overflow = acc_rx.recv().await.unwrap();
        drop(overflow);
        assert!(
            session.is_closed(),
            "exceeding MAX_INCOMING_STREAMS in-flight FINs must close the session"
        );
        ctrl.unblock_write();
    }

    #[cfg(feature = "server")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn reused_sid_drops_parked_queued_data_and_synack_before_first_byte() {
        let (gate, mut client, ctrl) = make_gate_stream();
        let tasks = crate::testing::test_tasks();
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<AnyTlsStream>();
        let session = Session::serve_session(
            Box::new(gate),
            padding,
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );

        client
            .write_all(&frame(CMD_SETTINGS, 0, b"v=2\npadding-md5=none"))
            .await
            .unwrap();
        client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        client.write_all(&frame(CMD_SYN, 2, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 200, &[]))
            .await
            .unwrap();
        let mut s1 = acc_rx.recv().await.unwrap();
        let s2 = acc_rx.recv().await.unwrap();
        let mut cursor = 0;
        let _ = collect_until_heart(&ctrl, &mut cursor, 200).await;

        // Block wire writes: park s1's already-queued Data at byte 0, and park s2's SYNACK
        // behind it in OUT_QUEUE before either sid is reused.
        ctrl.block_write.store(true, Ordering::Release);
        s1.write_all(b"old-parked-data").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), ctrl.write_entered.notified())
            .await
            .expect("queued old Data did not park at byte 0");
        let queued = session.control_queued.notified();
        tokio::pin!(queued);
        queued.as_mut().enable();
        let synack_task = tokio::spawn(async move {
            let res = s2.handshake_success().await;
            (s2, res)
        });
        tokio::time::timeout(Duration::from_secs(2), queued)
            .await
            .expect("old SYNACK did not queue behind blocked write");
        assert_eq!(session.out.capacity(), 0);

        // Close and immediately reuse both sids while both frames remain unsent.
        for sid in [1u32, 2] {
            client.write_all(&frame(CMD_FIN, sid, &[])).await.unwrap();
            client.write_all(&frame(CMD_SYN, sid, &[])).await.unwrap();
            client
                .write_all(&frame(CMD_PSH, sid, format!("new-{sid}").as_bytes()))
                .await
                .unwrap();
        }
        let mut s1_new = acc_rx.recv().await.unwrap();
        let mut s2_new = acc_rx.recv().await.unwrap();
        let mut buf = [0u8; 16];
        let n1 = s1_new.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n1], b"new-1");
        let n2 = s2_new.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], b"new-2");

        ctrl.unblock_write();
        let (s2, synack_res) = tokio::time::timeout(Duration::from_secs(2), synack_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            synack_res
                .expect_err("parked stale SYNACK must return BrokenPipe on reuse")
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert!(
            !session.is_closed(),
            "stale SYNACK cancellation must keep session open"
        );
        drop(s1);
        drop(s2);

        s1_new.write_all(b"reply-1").await.unwrap();
        s2_new.write_all(b"reply-2").await.unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 201, &[]))
            .await
            .unwrap();
        let frames = collect_until_heart(&ctrl, &mut cursor, 201).await;
        assert_eq!(
            frames,
            vec![
                (CMD_PSH, 1, b"reply-1".to_vec()),
                (CMD_PSH, 2, b"reply-2".to_vec()),
            ],
            "neither parked old Data nor parked old SYNACK may reach wire after reuse: {frames:?}"
        );
    }

    #[cfg(feature = "server")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn reused_sid_cancels_queued_and_parked_stale_fin_without_closing_new_stream() {
        let (gate, mut client, ctrl) = make_gate_stream();
        let tasks = crate::testing::test_tasks();
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<AnyTlsStream>();
        let session = Session::serve_session(
            Box::new(gate),
            padding,
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );

        client
            .write_all(&frame(CMD_SETTINGS, 0, b"v=2\npadding-md5=none"))
            .await
            .unwrap();
        client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        client.write_all(&frame(CMD_SYN, 2, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 210, &[]))
            .await
            .unwrap();
        let s1 = acc_rx.recv().await.unwrap();
        let s2 = acc_rx.recv().await.unwrap();
        let mut cursor = 0;
        let _ = collect_until_heart(&ctrl, &mut cursor, 210).await;

        // Window A: s1 closes locally and its CMD_FIN(1) parks at byte 0 inside write_gated.
        ctrl.block_write.store(true, Ordering::Release);
        drop(s1);
        tokio::time::timeout(Duration::from_secs(2), ctrl.write_entered.notified())
            .await
            .expect("stale CMD_FIN(1) did not park at byte 0");
        client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_PSH, 1, b"reused-1"))
            .await
            .unwrap();
        let mut s1_new = acc_rx.recv().await.unwrap();
        let mut buf = [0u8; 16];
        let n1 = s1_new.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n1], b"reused-1");

        ctrl.unblock_write();
        s1_new.write_all(b"ok-1").await.unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 211, &[]))
            .await
            .unwrap();
        let frames_a = collect_until_heart(&ctrl, &mut cursor, 211).await;
        assert_eq!(
            frames_a,
            vec![(CMD_PSH, 1, b"ok-1".to_vec())],
            "parked byte-0 CMD_FIN(1) must be cancelled by same-sid SYN: {frames_a:?}"
        );

        // Window B: occupy writer + OUT_QUEUE via real stream writes so s2's CMD_FIN(2) parks
        // waiting for OUT_QUEUE permit.
        ctrl.block_write.store(true, Ordering::Release);
        s1_new.write_all(b"hold").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), ctrl.write_entered.notified())
            .await
            .expect("hold write did not enter GateWrite");
        s1_new.write_all(b"fill-queue").await.unwrap();
        assert_eq!(session.out.capacity(), 0);
        let fin_parked = session.control_send_parked.notified();
        tokio::pin!(fin_parked);
        fin_parked.as_mut().enable();
        drop(s2);
        tokio::time::timeout(Duration::from_secs(2), fin_parked)
            .await
            .expect("fin_loop did not park waiting for OUT_QUEUE permit");

        client.write_all(&frame(CMD_SYN, 2, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_PSH, 2, b"reused-2"))
            .await
            .unwrap();
        let mut s2_new = acc_rx.recv().await.unwrap();
        let n2 = s2_new.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], b"reused-2");

        ctrl.unblock_write();
        s2_new.write_all(b"ok-2").await.unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 213, &[]))
            .await
            .unwrap();
        let frames_b = collect_until_heart(&ctrl, &mut cursor, 213).await;
        assert!(
            frames_b
                .iter()
                .all(|(cmd, sid, _)| !(*cmd == CMD_FIN && *sid == 2)),
            "queued stale CMD_FIN(2) must be cancelled by same-sid SYN: {frames_b:?}"
        );
        assert!(frames_b.contains(&(CMD_PSH, 2, b"ok-2".to_vec())));
        assert!(!session.is_closed());
        assert!(lock(&session.streams).closing.is_empty());
    }

    #[cfg(feature = "server")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn partial_owned_write_finishes_tail_contiguously_even_if_sid_reused() {
        let (near, mut client) = tokio::io::duplex(16);
        let tasks = crate::testing::test_tasks();
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<AnyTlsStream>();
        let session = Session::serve_session(
            Box::new(near),
            padding.clone(),
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );

        let settings = format!("v=2\npadding-md5={}", padding.load().md5);
        client
            .write_all(&frame(CMD_SETTINGS, 0, settings.as_bytes()))
            .await
            .unwrap();
        assert_eq!(read_frame(&mut client).await.0, CMD_SERVER_SETTINGS);
        client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        let mut s1 = acc_rx.recv().await.unwrap();

        // Warm s1 into continued owned write mode (`session.writer == Some`).
        for msg in [b"w1".as_slice(), b"w2"] {
            let mut b = relay_buffer(HEADER, msg);
            assert_eq!(write_buffer(&mut s1, &mut b).await.unwrap(), msg.len());
            assert_eq!(read_frame(&mut client).await, (CMD_PSH, 1, msg.to_vec()));
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&session.writer).is_none() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("server did not publish shared writer");

        // Pause s1 after try_write_owned writes a 16-byte prefix into duplex(16).
        let s1_flow = lock(&session.streams).map.get(&1).unwrap().flow.clone();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *lock(&s1_flow.after_partial_owned_write) = Some((entered_tx, release_rx));
        let payload = [0x4d; 42];
        let writer_task = tokio::spawn(async move {
            let mut big = relay_buffer(HEADER, &payload);
            assert_eq!(
                write_buffer(&mut s1, &mut big).await.unwrap(),
                payload.len()
            );
            s1
        });
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("partial owned write did not pause");

        // Read the 16-byte prefix, then close and reuse sid 1 BEFORE the 33-byte tail is submitted.
        let mut prefix = [0u8; 16];
        client.read_exact(&mut prefix).await.unwrap();
        assert_eq!(
            &prefix[..HEADER],
            &super::super::frame::header(CMD_PSH, 1, 42)
        );
        assert_eq!(&prefix[HEADER..], &payload[..16 - HEADER]);

        client.write_all(&frame(CMD_FIN, 1, &[])).await.unwrap();
        client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_PSH, 1, b"reused-1"))
            .await
            .unwrap();
        let mut s1_new = acc_rx.recv().await.unwrap();
        let mut buf = [0u8; 16];
        let n = s1_new.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"reused-1");

        // Release s1: tail must finish contiguously (never truncated), followed by s1_new's frame.
        let _ = release_tx.send(());
        let mut tail = vec![0u8; payload.len() - (16 - HEADER)];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut tail))
            .await
            .expect("partial owned write tail was dropped or truncated on reuse")
            .unwrap();
        assert_eq!(tail, payload[16 - HEADER..]);
        let s1 = writer_task.await.unwrap();
        drop(s1);

        s1_new.write_all(b"after-tail").await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), read_frame(&mut client))
                .await
                .expect("new generation reply did not arrive cleanly after partial tail"),
            (CMD_PSH, 1, b"after-tail".to_vec())
        );
    }

    #[cfg(feature = "server")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn write_then_immediate_shutdown_delivers_last_frame_before_fin() {
        let (gate, mut client, ctrl) = make_gate_stream();
        let tasks = crate::testing::test_tasks();
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<AnyTlsStream>();
        let session = Session::serve_session(
            Box::new(gate),
            padding,
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );

        client
            .write_all(&frame(CMD_SETTINGS, 0, b"v=2\npadding-md5=none"))
            .await
            .unwrap();
        client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        client.write_all(&frame(CMD_SYN, 2, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 220, &[]))
            .await
            .unwrap();
        let mut s1 = acc_rx.recv().await.unwrap();
        let mut s2 = acc_rx.recv().await.unwrap();
        let mut cursor = 0;
        let _ = collect_until_heart(&ctrl, &mut cursor, 220).await;

        // Copied write + immediate shutdown (isolated from s2 so fin_loop cannot race OUT_QUEUE).
        ctrl.block_write.store(true, Ordering::Release);
        let entered1 = ctrl.write_entered.notified();
        tokio::pin!(entered1);
        entered1.as_mut().enable();
        s1.write_all(b"last-copied").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), entered1)
            .await
            .expect("s1 last frame did not park at byte 0");
        s1.shutdown().await.unwrap();
        drop(s1);
        let settled1 = session.fin_settled.notified();
        tokio::pin!(settled1);
        settled1.as_mut().enable();
        ctrl.unblock_write();
        tokio::time::timeout(Duration::from_secs(2), settled1)
            .await
            .expect("s1 graceful FIN did not settle");
        client
            .write_all(&frame(CMD_HEART_REQUEST, 221, &[]))
            .await
            .unwrap();
        let frames1 = collect_until_heart(&ctrl, &mut cursor, 221).await;
        assert_eq!(
            frames1,
            vec![
                (CMD_PSH, 1, b"last-copied".to_vec()),
                (CMD_FIN, 1, Vec::new()),
            ],
            "copied write + immediate shutdown must deliver PSH before FIN: {frames1:?}"
        );

        // Owned write + immediate shutdown.
        ctrl.block_write.store(true, Ordering::Release);
        let entered2 = ctrl.write_entered.notified();
        tokio::pin!(entered2);
        entered2.as_mut().enable();
        let mut owned = relay_buffer(HEADER, b"last-owned");
        assert_eq!(write_buffer(&mut s2, &mut owned).await.unwrap(), 10);
        tokio::time::timeout(Duration::from_secs(2), entered2)
            .await
            .expect("s2 last owned frame did not park at byte 0");
        s2.shutdown().await.unwrap();
        drop(s2);
        let settled2 = session.fin_settled.notified();
        tokio::pin!(settled2);
        settled2.as_mut().enable();
        ctrl.unblock_write();
        tokio::time::timeout(Duration::from_secs(2), settled2)
            .await
            .expect("s2 graceful FIN did not settle");
        client
            .write_all(&frame(CMD_HEART_REQUEST, 222, &[]))
            .await
            .unwrap();
        let frames2 = collect_until_heart(&ctrl, &mut cursor, 222).await;
        assert_eq!(
            frames2,
            vec![
                (CMD_PSH, 2, b"last-owned".to_vec()),
                (CMD_FIN, 2, Vec::new()),
            ],
            "owned write + immediate shutdown must deliver PSH before FIN: {frames2:?}"
        );
        assert!(lock(&session.streams).closing.is_empty());
        assert_eq!(lock(&session.streams).fin_in_flight, 0);
    }

    #[cfg(feature = "server")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn poll_write_holds_streams_lock_across_commit_and_direct_flush_releases_both_locks() {
        let (gate, mut client, ctrl) = make_gate_stream();
        let tasks = crate::testing::test_tasks();
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<AnyTlsStream>();
        let session = Session::serve_session(
            Box::new(gate),
            padding,
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );
        client
            .write_all(&frame(CMD_SETTINGS, 0, b"v=2\npadding-md5=none"))
            .await
            .unwrap();
        client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 230, &[]))
            .await
            .unwrap();
        let mut s1 = acc_rx.recv().await.unwrap();
        let mut cursor = 0;
        let _ = collect_until_heart(&ctrl, &mut cursor, 230).await;

        let contended = Arc::new(Notify::new());
        let c_notify = contended.clone();
        *lock(&session.on_streams_lock_contended) = Some(Arc::new(move || c_notify.notify_one()));

        // Part A: queued Data write holds Session.streams across byte-0 poll_write and blocks SYN.
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let s_chk = session.clone();
        *lock(&ctrl.on_poll_write) = Some(Box::new(move || {
            assert!(
                s_chk.streams.try_lock().is_err(),
                "queued Data byte-0 poll_write must hold Session.streams"
            );
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(2));
        }));
        let wait_c1 = contended.notified();
        tokio::pin!(wait_c1);
        wait_c1.as_mut().enable();
        s1.write_all(b"queued-commit").await.unwrap();
        tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(2)))
            .await
            .unwrap()
            .expect("queued Data did not enter poll_write");
        client.write_all(&frame(CMD_SYN, 9, &[])).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), wait_c1)
            .await
            .expect("concurrent CMD_SYN(9) did not contend on Session.streams");
        let _ = release_tx.send(());
        let _s9 = tokio::time::timeout(Duration::from_secs(2), acc_rx.recv())
            .await
            .expect("stream 9 not accepted after poll_write release")
            .unwrap();

        // Part B: direct Continued owned write holds Session.streams across byte-0 poll_write
        // and releases BOTH Session.streams and Session.writer before poll_flush.
        for msg in [b"w1".as_slice(), b"w2"] {
            let mut b = relay_buffer(HEADER, msg);
            assert_eq!(write_buffer(&mut s1, &mut b).await.unwrap(), msg.len());
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&session.writer).is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("server did not publish shared writer");

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let s_chk = session.clone();
        *lock(&ctrl.on_poll_write) = Some(Box::new(move || {
            assert!(
                s_chk.streams.try_lock().is_err(),
                "direct Continued owned poll_write must hold Session.streams"
            );
            let _ = entered_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(2));
        }));
        let (flush_entered_tx, flush_entered_rx) = std::sync::mpsc::channel();
        let (flush_release_tx, flush_release_rx) = std::sync::mpsc::channel();
        *lock(&ctrl.on_poll_flush) = Some(Box::new(move || {
            let _ = flush_entered_tx.send(());
            let _ = flush_release_rx.recv_timeout(Duration::from_secs(2));
        }));
        let wait_c2 = contended.notified();
        tokio::pin!(wait_c2);
        wait_c2.as_mut().enable();
        let owned_task = tokio::spawn(async move {
            let mut b = relay_buffer(HEADER, b"direct-owned");
            assert_eq!(write_buffer(&mut s1, &mut b).await.unwrap(), 12);
            s1
        });
        tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(2)))
            .await
            .unwrap()
            .expect("direct owned write did not enter poll_write");
        client.write_all(&frame(CMD_SYN, 10, &[])).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), wait_c2)
            .await
            .expect("concurrent CMD_SYN(10) did not contend on Session.streams");
        let _ = release_tx.send(());
        tokio::task::spawn_blocking(move || flush_entered_rx.recv_timeout(Duration::from_secs(2)))
            .await
            .unwrap()
            .expect("direct owned write did not enter poll_flush");
        let _s10 = tokio::time::timeout(Duration::from_secs(2), acc_rx.recv())
            .await
            .expect(
                "CMD_SYN(10) must be admitted while direct poll_flush runs (Session.streams unlocked)",
            )
            .unwrap();
        {
            let slot = session
                .writer
                .try_lock()
                .expect("direct owned poll_flush must release Session.writer");
            assert!(slot.is_none());
        }
        let _ = flush_release_tx.send(());
        let _s1 = tokio::time::timeout(Duration::from_secs(2), owned_task)
            .await
            .unwrap()
            .unwrap();
    }

    #[cfg(feature = "server")]
    #[tokio::test(start_paused = true)]
    async fn cancelled_synack_in_permit_queue_and_first_poll_never_times_out() {
        for pos in 0..3 {
            let (gate, mut client, ctrl) = make_gate_stream();
            let tasks = crate::testing::test_tasks();
            let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
            let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<AnyTlsStream>();
            let session = Session::serve_session(
                Box::new(gate),
                padding.clone(),
                &tasks,
                Box::new(move |s| {
                    let _ = acc_tx.send(s);
                }),
            );
            let got_settings = ctrl.written_notify.notified();
            tokio::pin!(got_settings);
            got_settings.as_mut().enable();
            let settings = format!("v=2\npadding-md5={}", padding.load().md5);
            client
                .write_all(&frame(CMD_SETTINGS, 0, settings.as_bytes()))
                .await
                .unwrap();
            client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
            client.write_all(&frame(CMD_SYN, 99, &[])).await.unwrap();
            let s1 = acc_rx.recv().await.unwrap();
            let mut s_hold = acc_rx.recv().await.unwrap();
            got_settings.await;

            ctrl.block_write.store(true, Ordering::Release);
            let synack_task = match pos {
                0 => {
                    let entered = ctrl.write_entered.notified();
                    tokio::pin!(entered);
                    entered.as_mut().enable();
                    s_hold.write_all(b"hold").await.unwrap();
                    entered.await;
                    s_hold.write_all(b"fill").await.unwrap();
                    assert_eq!(session.out.capacity(), 0);
                    let parked = session.control_send_parked.notified();
                    tokio::pin!(parked);
                    parked.as_mut().enable();
                    let t = tokio::spawn(async move { s1.handshake_success().await });
                    parked.await;
                    t
                }
                1 => {
                    let entered = ctrl.write_entered.notified();
                    tokio::pin!(entered);
                    entered.as_mut().enable();
                    s_hold.write_all(b"hold").await.unwrap();
                    entered.await;
                    let queued = session.control_queued.notified();
                    tokio::pin!(queued);
                    queued.as_mut().enable();
                    let t = tokio::spawn(async move { s1.handshake_success().await });
                    queued.await;
                    assert_eq!(session.out.capacity(), 0);
                    t
                }
                _ => {
                    let entered = ctrl.write_entered.notified();
                    tokio::pin!(entered);
                    entered.as_mut().enable();
                    let t = tokio::spawn(async move { s1.handshake_success().await });
                    entered.await;
                    t
                }
            };

            client.write_all(&frame(CMD_FIN, 1, &[])).await.unwrap();
            client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
            let _s1_new = acc_rx.recv().await.unwrap();
            let err = synack_task
                .await
                .unwrap()
                .expect_err("cancelled SYNACK must return BrokenPipe immediately");
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

            tokio::time::advance(CONTROL_WRITE_TIMEOUT + Duration::from_secs(1)).await;
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert!(
                !session.is_closed(),
                "pos {pos}: cancelled SYNACK must not time out live session under blocked socket"
            );
            ctrl.unblock_write();
        }
    }

    #[cfg(feature = "server")]
    #[tokio::test(start_paused = true)]
    async fn cancelled_fin_in_permit_queue_and_first_poll_never_times_out() {
        for pos in 0..3 {
            let (gate, mut client, ctrl) = make_gate_stream();
            let tasks = crate::testing::test_tasks();
            let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
            let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<AnyTlsStream>();
            let session = Session::serve_session(
                Box::new(gate),
                padding.clone(),
                &tasks,
                Box::new(move |s| {
                    let _ = acc_tx.send(s);
                }),
            );
            let got_settings = ctrl.written_notify.notified();
            tokio::pin!(got_settings);
            got_settings.as_mut().enable();
            let settings = format!("v=2\npadding-md5={}", padding.load().md5);
            client
                .write_all(&frame(CMD_SETTINGS, 0, settings.as_bytes()))
                .await
                .unwrap();
            client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
            client.write_all(&frame(CMD_SYN, 99, &[])).await.unwrap();
            let s1 = acc_rx.recv().await.unwrap();
            let mut s_hold = acc_rx.recv().await.unwrap();
            got_settings.await;

            ctrl.block_write.store(true, Ordering::Release);
            match pos {
                0 => {
                    let entered = ctrl.write_entered.notified();
                    tokio::pin!(entered);
                    entered.as_mut().enable();
                    s_hold.write_all(b"hold").await.unwrap();
                    entered.await;
                    s_hold.write_all(b"fill").await.unwrap();
                    assert_eq!(session.out.capacity(), 0);
                    let parked = session.control_send_parked.notified();
                    tokio::pin!(parked);
                    parked.as_mut().enable();
                    drop(s1);
                    parked.await;
                }
                1 => {
                    let entered = ctrl.write_entered.notified();
                    tokio::pin!(entered);
                    entered.as_mut().enable();
                    s_hold.write_all(b"hold").await.unwrap();
                    entered.await;
                    let queued = session.control_queued.notified();
                    tokio::pin!(queued);
                    queued.as_mut().enable();
                    drop(s1);
                    queued.await;
                    assert_eq!(session.out.capacity(), 0);
                }
                _ => {
                    let entered = ctrl.write_entered.notified();
                    tokio::pin!(entered);
                    entered.as_mut().enable();
                    drop(s1);
                    entered.await;
                }
            }

            let settled = session.fin_settled.notified();
            tokio::pin!(settled);
            settled.as_mut().enable();
            client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
            let _s1_new = acc_rx.recv().await.unwrap();
            settled.await;
            assert!(lock(&session.streams).closing.is_empty());
            assert_eq!(lock(&session.streams).fin_in_flight, 0);

            tokio::time::advance(CONTROL_WRITE_TIMEOUT + Duration::from_secs(1)).await;
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert!(
                !session.is_closed(),
                "pos {pos}: cancelled FIN must not time out live session under blocked socket"
            );
            // Cancelled ticket whose deadline already elapsed must still disarm SessionCloseGuard.
            let expired = super::super::owner::WriteTicket::new();
            expired.cancel();
            let outcome = session
                .send_control(
                    frame(CMD_FIN, 77, &[]),
                    ControlEnd::KeepOpen,
                    Some(expired),
                    tokio::time::Instant::now(),
                )
                .await;
            assert!(matches!(
                outcome,
                Some(super::super::writer::WriteOutcome::Stale)
            ));
            assert!(!session.is_closed());
            ctrl.unblock_write();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn refused_and_remote_fin_after_local_shutdown_cancel_unstarted_psh() {
        // Part A: remote Refused cancels queued unstarted PSH and emits only CMD_FIN.
        {
            let (gate, mut peer, ctrl) = make_gate_stream();
            let pool = Pool::new(false, 0, crate::testing::test_tasks());
            let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
            let session = Session::start(Box::new(gate), 1, &pool, padding, "test");

            let mut s1 = session.open_stream(b"open-1".to_vec()).await.unwrap();
            peer.write_all(&frame(CMD_HEART_REQUEST, 310, &[]))
                .await
                .unwrap();
            let mut cursor = 0;
            let _ = collect_until_heart(&ctrl, &mut cursor, 310).await;

            ctrl.block_write.store(true, Ordering::Release);
            let entered = ctrl.write_entered.notified();
            tokio::pin!(entered);
            entered.as_mut().enable();
            s1.write_all(b"stale-refused").await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), entered)
                .await
                .expect("s1 PSH did not park at byte 0");
            peer.write_all(&frame(CMD_SYNACK, 1, b"denied"))
                .await
                .unwrap();
            let mut buf = [0u8; 8];
            let err = tokio::time::timeout(Duration::from_secs(2), s1.read(&mut buf))
                .await
                .unwrap()
                .expect_err("refused stream must return error");
            assert!(err.to_string().contains("denied"), "unexpected err: {err}");
            let settled = session.fin_settled.notified();
            tokio::pin!(settled);
            settled.as_mut().enable();
            ctrl.unblock_write();
            tokio::time::timeout(Duration::from_secs(2), settled)
                .await
                .expect("refused stream FIN did not settle");
            peer.write_all(&frame(CMD_HEART_REQUEST, 311, &[]))
                .await
                .unwrap();
            let frames_a = collect_until_heart(&ctrl, &mut cursor, 311).await;
            assert_eq!(
                frames_a,
                vec![(CMD_FIN, 1, Vec::new())],
                "Refused must cancel unstarted PSH and emit only CMD_FIN: {frames_a:?}"
            );
            assert!(lock(&session.streams).closing.is_empty());
            assert_eq!(lock(&session.streams).fin_in_flight, 0);
        }

        // Part B: local shutdown keeps PSH queued, then remote CMD_FIN cancels it before byte 0.
        {
            let (gate, mut peer, ctrl) = make_gate_stream();
            let pool = Pool::new(false, 0, crate::testing::test_tasks());
            let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
            let session = Session::start(Box::new(gate), 2, &pool, padding, "test");

            let mut s1 = session.open_stream(b"open-2".to_vec()).await.unwrap();
            peer.write_all(&frame(CMD_HEART_REQUEST, 312, &[]))
                .await
                .unwrap();
            let mut cursor = 0;
            let _ = collect_until_heart(&ctrl, &mut cursor, 312).await;

            ctrl.block_write.store(true, Ordering::Release);
            let entered = ctrl.write_entered.notified();
            tokio::pin!(entered);
            entered.as_mut().enable();
            s1.write_all(b"stale-after-shutdown").await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), entered)
                .await
                .expect("s1 PSH did not park at byte 0");
            s1.shutdown().await.unwrap();
            assert!(lock(&session.streams).closing.contains_key(&1));
            let fin_entered = ctrl.write_entered.notified();
            tokio::pin!(fin_entered);
            fin_entered.as_mut().enable();
            peer.write_all(&frame(CMD_FIN, 1, &[])).await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), fin_entered)
                .await
                .expect("remote FIN did not cancel parked PSH and advance to FIN(1)");
            assert!(
                lock(&session.streams)
                    .closing
                    .get(&1)
                    .is_some_and(|(data, _)| data.is_empty())
            );
            let settled = session.fin_settled.notified();
            tokio::pin!(settled);
            settled.as_mut().enable();
            ctrl.unblock_write();
            tokio::time::timeout(Duration::from_secs(2), settled)
                .await
                .expect("s1 FIN did not settle");
            peer.write_all(&frame(CMD_HEART_REQUEST, 313, &[]))
                .await
                .unwrap();
            let frames_b = collect_until_heart(&ctrl, &mut cursor, 313).await;
            assert_eq!(
                frames_b,
                vec![(CMD_FIN, 1, Vec::new())],
                "remote FIN after local shutdown must cancel unstarted PSH: {frames_b:?}"
            );
            assert!(lock(&session.streams).closing.is_empty());
            assert_eq!(lock(&session.streams).fin_in_flight, 0);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn client_framer_preserves_buffered_settings_syn_and_padding_counter_on_stale_psh() {
        let (gate, mut peer, ctrl) = make_gate_stream();
        let pool = Pool::new(false, 0, crate::testing::test_tasks());
        let padding = Arc::new(ArcSwap::from_pointee(
            Padding::parse(b"stop=3\n1=200-200\n2=150-150").unwrap(),
        ));
        let session = Session::start(Box::new(gate), 1, &pool, padding, "test");

        let mut s1 = session.open_stream(Vec::new()).await.unwrap();
        ctrl.block_write.store(true, Ordering::Release);
        let entered = ctrl.write_entered.notified();
        tokio::pin!(entered);
        entered.as_mut().enable();
        s1.write_all(b"stale-first").await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), entered)
            .await
            .expect("padded first PSH did not park at byte 0");

        // Remote FIN cancels s1's PSH before byte 0 -> write_framed must restore Framer buffer
        // (CMD_SETTINGS + CMD_SYN(1)) and padding counter == 0.
        peer.write_all(&frame(CMD_FIN, 1, &[])).await.unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), s1.read(&mut buf))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        ctrl.unblock_write();

        let _s2 = session.open_stream(b"live-2".to_vec()).await.unwrap();
        peer.write_all(&frame(CMD_HEART_REQUEST, 320, &[]))
            .await
            .unwrap();
        let mut cursor = 0;
        let frames = collect_until_heart(&ctrl, &mut cursor, 320).await;
        assert!(
            frames
                .iter()
                .any(|(cmd, sid, _)| *cmd == CMD_SETTINGS && *sid == 0),
            "CMD_SETTINGS was dropped on stale PSH rollback: {frames:?}"
        );
        assert!(
            frames
                .iter()
                .any(|(cmd, sid, _)| *cmd == CMD_SYN && *sid == 1),
            "buffered CMD_SYN(1) was dropped on stale PSH rollback: {frames:?}"
        );
        assert!(
            frames
                .iter()
                .any(|(cmd, sid, _)| *cmd == CMD_SYN && *sid == 2),
            "CMD_SYN(2) missing: {frames:?}"
        );
        assert!(
            frames
                .iter()
                .any(|(cmd, sid, body)| *cmd == CMD_PSH && *sid == 2 && body == b"live-2"),
            "CMD_PSH(2, live-2) missing: {frames:?}"
        );
        assert!(
            frames
                .iter()
                .all(|(cmd, sid, _)| !(*cmd == CMD_PSH && *sid == 1)),
            "stale PSH(1) must not reach wire: {frames:?}"
        );
        let chunks = lock(&ctrl.write_chunks).clone();
        assert_eq!(
            chunks.first().copied(),
            Some(200),
            "rolled-back padding counter must apply rule 1=200-200 to first real packet: {chunks:?}"
        );
        assert_eq!(
            chunks.get(1).copied(),
            Some(150),
            "second real packet must apply rule 2=150-150: {chunks:?}"
        );
    }

    const WATCH_EXPECTED: Duration = Duration::from_secs(3);

    #[cfg(feature = "server")]
    impl Role {
        pub(in crate::anytls) fn test_server() -> Self {
            Role::Server(ServerSide {
                accept: Box::new(|_| {}),
                settled: AtomicBool::new(false),
            })
        }
    }

    async fn wait_die(session: &Session) {
        tokio::time::timeout(Duration::from_millis(50), session.die.cancelled())
            .await
            .expect("expected watchdog to close silent session");
    }

    async fn wait_for_syn(ctrl: &GateControl, cursor: &mut usize, target_sid: u32) {
        let _ = collect_until_frame(ctrl, cursor, CMD_SYN, target_sid).await;
    }

    async fn settle_pooled_v2(
        seq: u64,
    ) -> (
        Arc<Pool>,
        Arc<Session>,
        tokio::io::DuplexStream,
        GateControl,
        usize,
        tokio_util::task::TaskTracker,
    ) {
        let (gate, mut peer, ctrl) = make_gate_stream();
        let tracker = tokio_util::task::TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
        let (pool, session) = start_pooled(Box::new(gate), seq, &tasks);
        assert!(session.role.open_watch().is_some());
        let s1 = session.open_stream(b"dst1".to_vec()).await.unwrap();
        peer.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=2"))
            .await
            .unwrap();
        peer.write_all(&frame(CMD_HEART_REQUEST, 1, &[]))
            .await
            .unwrap();
        let mut cursor = 0;
        let _ = collect_until_heart(&ctrl, &mut cursor, 1).await;
        assert_eq!(session.peer_version(), 2);
        drop(s1);
        let _ = collect_until_frame(&ctrl, &mut cursor, CMD_FIN, 1).await;
        let reused = pool.take_idle().expect("session must return to idle pool");
        assert!(Arc::ptr_eq(&reused, &session));
        (pool, session, peer, ctrl, cursor, tracker)
    }

    #[tokio::test(start_paused = true)]
    async fn second_stream_watchdog_arms_only_after_writer_ownership_and_fires_on_silence() {
        // Part A1: sid == 1 never arms watchdog even when peer_version == 2 is already settled.
        {
            let (gate, mut peer, ctrl) = make_gate_stream();
            let tracker = tokio_util::task::TaskTracker::new();
            let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
            let (_pool, session) = start_pooled(Box::new(gate), 1, &tasks);
            peer.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=2"))
                .await
                .unwrap();
            peer.write_all(&frame(CMD_HEART_REQUEST, 10, &[]))
                .await
                .unwrap();
            let mut cursor = 0;
            let _ = collect_until_heart(&ctrl, &mut cursor, 10).await;
            assert_eq!(session.peer_version(), 2);
            let _s1 = session.open_stream(b"dst1".to_vec()).await.unwrap();
            wait_for_syn(&ctrl, &mut cursor, 1).await;
            assert_eq!(tracker.len(), 3, "sid 1 must not spawn watchdog task");
            tokio::time::advance(WATCH_EXPECTED + Duration::from_secs(1)).await;
            assert!(!session.is_closed(), "sid 1 must never arm open watchdog");
        }

        // Part A2: v1 peer never arms watchdog for sid >= 2; v=256 saturates to 255 and
        // subsequent v=0 is ignored per sing-anytls@580984e4 session.go:399-403.
        {
            let (gate, mut peer, ctrl) = make_gate_stream();
            let tracker = tokio_util::task::TaskTracker::new();
            let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
            let (pool, session) = start_pooled(Box::new(gate), 2, &tasks);
            let s1 = session.open_stream(b"dst1".to_vec()).await.unwrap();
            peer.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=1"))
                .await
                .unwrap();
            peer.write_all(&frame(CMD_HEART_REQUEST, 1, &[]))
                .await
                .unwrap();
            let mut cursor = 0;
            let _ = collect_until_heart(&ctrl, &mut cursor, 1).await;
            assert_eq!(session.peer_version(), 1);
            drop(s1);
            let _ = collect_until_frame(&ctrl, &mut cursor, CMD_FIN, 1).await;
            let session = pool.take_idle().unwrap();

            let s2 = session.open_stream(b"dst2".to_vec()).await.unwrap();
            wait_for_syn(&ctrl, &mut cursor, 2).await;
            assert_eq!(tracker.len(), 3, "v1 peer must not spawn watchdog task");
            tokio::time::advance(WATCH_EXPECTED + Duration::from_secs(1)).await;
            assert!(
                !session.is_closed(),
                "v1 peer must never arm open watchdog for sid >= 2"
            );

            peer.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=256"))
                .await
                .unwrap();
            peer.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=0"))
                .await
                .unwrap();
            peer.write_all(&frame(CMD_HEART_REQUEST, 11, &[]))
                .await
                .unwrap();
            let _ = collect_until_heart(&ctrl, &mut cursor, 11).await;
            assert_eq!(
                session.peer_version(),
                u8::MAX,
                "v=256 must saturate to 255 and v=0 must be ignored"
            );
            drop(s2);
            let _ = collect_until_frame(&ctrl, &mut cursor, CMD_FIN, 2).await;
            let session = pool.take_idle().unwrap();
            let _s3 = session.open_stream(b"dst3".to_vec()).await.unwrap();
            wait_for_syn(&ctrl, &mut cursor, 3).await;
            assert_eq!(tracker.len(), 4, "saturated v=255 must arm watchdog");
        }

        // Part B1: sid >= 2 queued behind full OUT_QUEUE must NOT arm until writer owns FrameWriter.
        {
            let (gate, mut peer, ctrl) = make_gate_stream();
            let tracker = tokio_util::task::TaskTracker::new();
            let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
            let (_pool, session) = start_pooled(Box::new(gate), 3, &tasks);
            let mut s1 = session.open_stream(b"dst1".to_vec()).await.unwrap();
            peer.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=2"))
                .await
                .unwrap();
            peer.write_all(&frame(CMD_HEART_REQUEST, 2, &[]))
                .await
                .unwrap();
            let mut cursor = 0;
            let _ = collect_until_heart(&ctrl, &mut cursor, 2).await;

            ctrl.block_write.store(true, Ordering::Release);
            let entered = ctrl.write_entered.notified();
            tokio::pin!(entered);
            entered.as_mut().enable();
            s1.write_all(b"hold").await.unwrap();
            entered.await;
            s1.write_all(b"fill").await.unwrap();
            assert_eq!(session.out.capacity(), 0);

            let mut open2 = Box::pin(session.open_stream(b"dst2".to_vec()));
            poll_fn(|cx| {
                assert!(open2.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            assert!(lock(&session.streams).map.contains_key(&2));
            assert_eq!(tracker.len(), 3);

            tokio::time::advance(WATCH_EXPECTED + Duration::from_secs(1)).await;
            assert!(
                !session.is_closed(),
                "watchdog must not arm while stream 2 waits on OUT_QUEUE"
            );
            assert_eq!(tracker.len(), 3);
            ctrl.unblock_write();
            let _s2 = open2.await.unwrap();
            wait_for_syn(&ctrl, &mut cursor, 2).await;
            assert_eq!(tracker.len(), 4);
        }

        // Part B2: Pool-reused stream 2 arms BEFORE send_open writes its first byte (blocked sink)
        // and closes the silent session at the 3s watchdog deadline.
        {
            let (_pool, session, _peer, ctrl, cursor, tracker) = settle_pooled_v2(4).await;
            ctrl.block_write.store(true, Ordering::Release);
            let write_wait = ctrl.write_entered.notified();
            tokio::pin!(write_wait);
            write_wait.as_mut().enable();

            let _s2 = session.open_stream(b"dst2".to_vec()).await.unwrap();
            tokio::time::timeout(Duration::from_millis(50), write_wait)
                .await
                .expect("send_open(2) did not enter GateWrite");
            assert_eq!(
                tracker.len(),
                4,
                "watchdog must arm before send_open writes its first byte"
            );
            assert!(
                parse_wire_frames(&lock(&ctrl.written)[cursor..])
                    .iter()
                    .all(|(cmd, sid, _)| !(*cmd == CMD_SYN && *sid == 2)),
                "send_open(2) must still be blocked before first wire byte when watchdog arms"
            );

            tokio::time::advance(WATCH_EXPECTED - Duration::from_millis(100)).await;
            assert!(!session.is_closed(), "watchdog fired before 3s deadline");
            tokio::time::advance(Duration::from_millis(200)).await;
            wait_die(&session).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn any_peer_frame_header_disarms_watchdog_across_receive_and_lent_reader() {
        async fn open_reused_v2_stream2(
            seq: u64,
        ) -> (
            Arc<Pool>,
            Arc<Session>,
            tokio::io::DuplexStream,
            GateControl,
            usize,
            super::super::stream::AnyTlsStream,
        ) {
            let (pool, session, peer, ctrl, mut cursor, tracker) = settle_pooled_v2(seq).await;
            let s2 = session.open_stream(b"dst2".to_vec()).await.unwrap();
            wait_for_syn(&ctrl, &mut cursor, 2).await;
            assert_eq!(tracker.len(), 4);
            (pool, session, peer, ctrl, cursor, s2)
        }

        // Case A: CMD_PSH (without CMD_SYNACK) disarms watchdog on pool-reused stream 2
        // per sing-anytls@580984e4 session.go:234-243 (note at :238-239).
        {
            let (_pool, session, mut peer, _ctrl, _c, mut s2) = open_reused_v2_stream2(11).await;
            peer.write_all(&frame(CMD_PSH, 2, b"peer-data"))
                .await
                .unwrap();
            let mut buf = [0u8; 16];
            let n = s2.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"peer-data");
            tokio::time::advance(WATCH_EXPECTED + Duration::from_secs(1)).await;
            assert!(!session.is_closed());
        }

        // Case B1: CMD_WASTE (internally discarded by FrameReader) disarms watchdog once read.
        {
            let (_pool, session, mut peer, ctrl, _c, _s2) = open_reused_v2_stream2(12).await;
            let base = ctrl.read_bytes.load(Ordering::Acquire);
            let waste = frame(CMD_WASTE, 0, &[0xaa; 8]);
            peer.write_all(&waste).await.unwrap();
            ctrl.wait_read_bytes(base + waste.len()).await;
            tokio::time::advance(WATCH_EXPECTED + Duration::from_secs(1)).await;
            assert!(
                !session.is_closed(),
                "CMD_WASTE header must disarm watchdog"
            );
        }

        // Case B2: 7-byte header alone (body Pending) disarms; 6-byte header does NOT;
        // cross-epoch 6+1 disarms E3 while a header completed in E2 cannot disarm E3 (Blocking #3).
        {
            let (_pool, session, mut peer, ctrl, _c, _s2) = open_reused_v2_stream2(13).await;
            let base = ctrl.read_bytes.load(Ordering::Acquire);
            peer.write_all(&super::super::frame::header(CMD_PSH, 2, 100))
                .await
                .unwrap();
            ctrl.wait_read_bytes(base + HEADER).await;
            tokio::time::advance(WATCH_EXPECTED + Duration::from_secs(1)).await;
            assert!(
                !session.is_closed(),
                "complete 7-byte header must disarm watchdog even while body is Pending"
            );

            // Negative check: 6 bytes consumed by reader must leave watchdog armed and time out.
            let (_p2, partial, mut partial_peer, ctrl2, _c2, _ps2) =
                open_reused_v2_stream2(14).await;
            let base2 = ctrl2.read_bytes.load(Ordering::Acquire);
            partial_peer
                .write_all(&super::super::frame::header(CMD_PSH, 2, 8)[..6])
                .await
                .unwrap();
            ctrl2.wait_read_bytes(base2 + 6).await;
            tokio::time::advance(WATCH_EXPECTED + Duration::from_millis(100)).await;
            wait_die(&partial).await;

            // Cross-epoch 6+1: 6 bytes in E2 + 7th byte arriving after E3 arms must disarm E3.
            let (pool3, s3_sess, mut peer3, ctrl3, mut cur3, s2_3) =
                open_reused_v2_stream2(15).await;
            let base3 = ctrl3.read_bytes.load(Ordering::Acquire);
            let hdr = super::super::frame::header(CMD_WASTE, 0, 0);
            peer3.write_all(&hdr[..6]).await.unwrap();
            ctrl3.wait_read_bytes(base3 + 6).await;
            drop(s2_3);
            let _ = collect_until_frame(&ctrl3, &mut cur3, CMD_FIN, 2).await;
            let reused3 = pool3.take_idle().unwrap();
            let _s3 = reused3.open_stream(b"dst3".to_vec()).await.unwrap();
            wait_for_syn(&ctrl3, &mut cur3, 3).await;
            peer3.write_all(&hdr[6..]).await.unwrap();
            ctrl3.wait_read_bytes(base3 + HEADER).await;
            tokio::time::advance(WATCH_EXPECTED + Duration::from_secs(1)).await;
            assert!(
                !s3_sess.is_closed(),
                "7th header byte arriving in E3 must disarm E3"
            );

            // Header completed in E2 disarms E2 via OpenWatch::disarm and cannot disarm E3.
            let (pool4, s4_sess, mut peer4, ctrl4, mut cur4, s2_4) =
                open_reused_v2_stream2(16).await;
            let base4 = ctrl4.read_bytes.load(Ordering::Acquire);
            peer4
                .write_all(&super::super::frame::header(CMD_WASTE, 0, 0))
                .await
                .unwrap();
            ctrl4.wait_read_bytes(base4 + HEADER).await;
            drop(s2_4);
            let _ = collect_until_frame(&ctrl4, &mut cur4, CMD_FIN, 2).await;
            let reused4 = pool4.take_idle().unwrap();
            let _s3 = reused4.open_stream(b"dst3".to_vec()).await.unwrap();
            wait_for_syn(&ctrl4, &mut cur4, 3).await;
            tokio::time::advance(WATCH_EXPECTED + Duration::from_millis(100)).await;
            wait_die(&s4_sess).await;
        }

        // Case C (local borrow-path invariant stress test — normal pool reuse returns reader
        // before pooling): LentReader::Lent in poll_lent disarms on 7-byte header mid-body Pending.
        {
            let (gate, mut peer, ctrl) = make_gate_stream();
            let tracker = tokio_util::task::TaskTracker::new();
            let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
            let (_pool, session) = start_pooled(Box::new(gate), 17, &tasks);
            let mut s1 = session.open_stream(b"dst1".to_vec()).await.unwrap();
            peer.write_all(&frame(CMD_SERVER_SETTINGS, 0, b"v=2"))
                .await
                .unwrap();
            peer.write_all(&frame(CMD_HEART_REQUEST, 1, &[]))
                .await
                .unwrap();
            let mut cursor = 0;
            let _ = collect_until_heart(&ctrl, &mut cursor, 1).await;

            let mut buf = [0u8; 32];
            for msg in [b"a".as_slice(), b"b", b"c"] {
                peer.write_all(&frame(CMD_PSH, 1, msg)).await.unwrap();
                let n = s1.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], msg);
            }
            assert!(matches!(*lock(&session.reader), LentReader::Lent { .. }));

            let _s2 = session.open_stream(b"dst2".to_vec()).await.unwrap();
            wait_for_syn(&ctrl, &mut cursor, 2).await;
            assert_eq!(tracker.len(), 4);

            let base = ctrl.read_bytes.load(Ordering::Acquire);
            peer.write_all(&super::super::frame::header(CMD_PSH, 1, 8))
                .await
                .unwrap();
            let mut body_buf = [0u8; 8];
            let mut read_fut = Box::pin(s1.read_exact(&mut body_buf));
            poll_fn(|cx| {
                assert!(read_fut.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            assert_eq!(ctrl.read_bytes.load(Ordering::Acquire), base + HEADER);
            tokio::time::advance(WATCH_EXPECTED + Duration::from_secs(1)).await;
            assert!(
                !session.is_closed(),
                "poll_lent must disarm watchdog on 7-byte header even while body is Pending"
            );
            peer.write_all(b"lentbody").await.unwrap();
            read_fut.await.unwrap();
            assert_eq!(&body_buf, b"lentbody");
        }
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn server_ignores_inbound_synack_with_payload_and_keeps_stream_open() {
        let (gate, mut client, ctrl) = make_gate_stream();
        let tasks = crate::testing::test_tasks();
        let padding = Arc::new(ArcSwap::from_pointee(Padding::parse(b"stop=0").unwrap()));
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel::<AnyTlsStream>();
        let session = Session::serve_session(
            Box::new(gate),
            padding,
            &tasks,
            Box::new(move |s| {
                let _ = acc_tx.send(s);
            }),
        );
        assert!(
            session.role.open_watch().is_none(),
            "server construction must not own client OpenWatch"
        );

        client
            .write_all(&frame(CMD_SETTINGS, 0, b"v=2\npadding-md5=none"))
            .await
            .unwrap();
        client.write_all(&frame(CMD_SYN, 1, &[])).await.unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 10, &[]))
            .await
            .unwrap();
        let mut s1 = acc_rx.recv().await.unwrap();
        let mut cursor = 0;
        let _ = collect_until_heart(&ctrl, &mut cursor, 10).await;

        // Per sing-anytls@580984e4 session.go:328-331,213-218, server discards the exact inbound
        // CMD_SYNACK length without closing the stream or emitting CMD_FIN; Concord drains via
        // reader.rs:125-130 (<=4096B stack buffer). Each discard boundary is followed immediately
        // by a unique PSH so +1B over-discard or -1B under-discard fails the very next read.
        ctrl.max_read_buf.store(0, Ordering::Release);
        let base = ctrl.read_bytes.load(Ordering::Acquire);
        client
            .write_all(&super::super::frame::header(CMD_SYNACK, 1, 10_000))
            .await
            .unwrap();
        client.write_all(&[0xab; 2000]).await.unwrap();
        ctrl.wait_read_bytes(base + HEADER + 2000).await;
        for chunk_len in [3000usize, 3000, 2000] {
            client.write_all(&vec![0xab; chunk_len]).await.unwrap();
        }
        client
            .write_all(&frame(CMD_PSH, 1, b"after-10k"))
            .await
            .unwrap();

        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(Duration::from_secs(2), s1.read(&mut buf))
            .await
            .expect("server stream hung after 10KB CMD_SYNACK")
            .expect("server must ignore 10KB CMD_SYNACK");
        assert_eq!(&buf[..n], b"after-10k");
        assert!(
            ctrl.max_read_buf.load(Ordering::Acquire) <= 4096,
            "server must discard 10KB CMD_SYNACK in <=4096B chunks, saw {}",
            ctrl.max_read_buf.load(Ordering::Acquire)
        );
        s1.write_all(b"reply-10k").await.unwrap();

        // Separately verify a short refusal-shaped CMD_SYNACK keeps stream 1 open with exact boundary.
        client
            .write_all(&frame(CMD_SYNACK, 1, b"spoofed-refuse"))
            .await
            .unwrap();
        client
            .write_all(&frame(CMD_PSH, 1, b"still-alive"))
            .await
            .unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), s1.read(&mut buf))
            .await
            .expect("server stream hung after short CMD_SYNACK")
            .expect("server must ignore short CMD_SYNACK with payload");
        assert_eq!(&buf[..n], b"still-alive");

        s1.write_all(b"server-reply").await.unwrap();
        client
            .write_all(&frame(CMD_HEART_REQUEST, 11, &[]))
            .await
            .unwrap();
        let frames = collect_until_heart(&ctrl, &mut cursor, 11).await;
        assert_eq!(
            frames,
            vec![
                (CMD_PSH, 1, b"reply-10k".to_vec()),
                (CMD_PSH, 1, b"server-reply".to_vec()),
            ],
            "server must not emit CMD_FIN on inbound CMD_SYNACK: {frames:?}"
        );
        assert!(lock(&session.streams).map.contains_key(&1));
        assert!(!session.is_closed());
    }
}
