//! Mux.Cool, which a VMess or VLESS client opens with the mux command, served as
//! sing-vmess's `HandleMuxConnection` serves it (`mux.go:22-387`): each session the client
//! opens is a TCP request or a UDP association of its own, and XUDP is its UDP session.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, ready};

use concord_common::serve::{InboundCx, Peer};
use concord_common::{Address, BoxStream, InboundInfo, Stream};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream, ReadBuf, ReadHalf,
    WriteHalf, split,
};
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tokio_util::sync::{CancellationToken, DropGuard};

use super::flows;
use super::mux::Mux;
use super::packets;
use crate::addr_codec::{MAX_ADDR_LEN, VMESS};
use crate::uot::AddrFrames;
use crate::util::{invalid_data, lock};
use crate::v2ray::{
    MUX_META_MIN_LEN, NETWORK_UDP, OPTION_DATA, OPTION_ERROR, STATUS_END, STATUS_KEEP,
    STATUS_KEEP_ALIVE, STATUS_NEW, mux_min_frame_header, udp_meta_len,
};

const NETWORK_TCP: u8 = 1;
/// One frame's data each way between the connection and a session's flow.
const PIPE: usize = 65535;
/// What the client's frames may hold between the connection and all its sessions' flows:
/// one frame with its datagram header, as sing-vmess's `recv` writes each frame into an
/// `io.Pipe` and waits for the flow to take it (`mux.go:213-225`).
const IN_FLIGHT: usize = PIPE + MAX_ADDR_LEN + 2;
/// The most of a flow's output one frame carries.
const CHUNK: usize = 32 * 1024;

type Writer = Arc<AsyncMutex<WriteHalf<BoxStream>>>;
type Sessions = Arc<Mutex<HashMap<u16, Session>>>;
type WeakSessions = Weak<Mutex<HashMap<u16, Session>>>;
type Pipe = Arc<AsyncMutex<WriteHalf<DuplexStream>>>;

struct Session {
    to: Delivery,
    /// Which session under its id this is, so that a pump ends only its own.
    generation: u64,
    /// Dropped when the session ends or is replaced, cancelling the flow and its pump reads.
    _stop: DropGuard,
}

/// Where a session's data from the client goes.
#[derive(Clone)]
struct Delivery {
    pipe: Pipe,
    /// Bytes in the pipe the flow has not read, which hold that much of [`IN_FLIGHT`].
    held: Arc<AtomicUsize>,
    network: u8,
    destination: Address,
}

fn with_tasks(cx: &InboundCx, tasks: concord_common::Tasks) -> Arc<InboundCx> {
    Arc::new(InboundCx {
        name: cx.name.clone(),
        special: cx.special.clone(),
        handler: cx.handler.clone(),
        tasks,
    })
}

/// Runs the connection until the client ends it. A session's flow sees its end when the
/// client ends the session or the connection; the client sees one when the flow stops
/// writing.
pub(super) async fn serve(
    stream: BoxStream,
    inbound: InboundInfo,
    peer: Peer,
    cx: Arc<InboundCx>,
    mux: Mux,
) {
    let stop = cx.tasks.child_token();
    let (child_tasks, scope) = cx.tasks.child_scope(stop.clone());
    let (reader, writer) = split(stream);
    let mut conn = Conn {
        reader: BufReader::new(reader),
        writer: Arc::new(AsyncMutex::new(writer)),
        sessions: Arc::default(),
        budget: Arc::new(Semaphore::new(IN_FLIGHT)),
        generations: 0,
        inbound,
        peer,
        cx: with_tasks(&cx, child_tasks),
        mux,
        stop,
    };
    let ended = conn.receive().await;
    let name = conn.inbound.name.clone();
    drop(conn);
    scope.close();
    scope.wait().await;
    if let Err(err) = ended {
        tracing::debug!("{name}: mux.cool: {err}");
    }
}

struct Conn {
    reader: BufReader<ReadHalf<BoxStream>>,
    writer: Writer,
    sessions: Sessions,
    budget: Arc<Semaphore>,
    generations: u64,
    inbound: InboundInfo,
    peer: Peer,
    cx: Arc<InboundCx>,
    mux: Mux,
    stop: CancellationToken,
}

impl Drop for Conn {
    fn drop(&mut self) {
        let dropped = std::mem::take(&mut *lock(&self.sessions));
        drop(dropped);
        self.stop.cancel();
    }
}

impl Conn {
    /// `recv` (`mux.go:77-218`), frame by frame.
    async fn receive(&mut self) -> std::io::Result<()> {
        let mut meta = Vec::new();
        let mut data = Vec::new();
        loop {
            let len = match self.reader.read_u16().await {
                Ok(len) => usize::from(len),
                Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(err) => return Err(err),
            };
            if len < MUX_META_MIN_LEN {
                return Err(invalid_data("short mux.cool frame"));
            }
            let id = self.reader.read_u16().await?;
            let status = self.reader.read_u8().await?;
            let option = self.reader.read_u8().await?;
            meta.resize(len - MUX_META_MIN_LEN, 0);
            self.reader.read_exact(&mut meta).await?;
            let (network, destination) = match meta.split_first() {
                None => (0, None),
                Some((&network, addr)) => {
                    let (addr, _) = VMESS
                        .parse(addr)?
                        .ok_or_else(|| invalid_data("short mux.cool address"))?;
                    (network, Some(addr))
                }
            };
            let session = match status {
                STATUS_NEW => self.open(id, network, destination.clone())?,
                STATUS_KEEP => {
                    let session = self.pipe_of(id);
                    if session.is_none() {
                        write(&self.writer, &close_frame(id, CloseKind::Error)).await?;
                    }
                    session
                }
                STATUS_END => {
                    let old = lock(&self.sessions).remove(&id);
                    drop(old);
                    None
                }
                STATUS_KEEP_ALIVE => None,
                _ => return Err(invalid_data("bad mux.cool session status")),
            };
            if option & OPTION_DATA == 0 {
                continue;
            }
            let len = usize::from(self.reader.read_u16().await?);
            data.resize(len, 0);
            self.reader.read_exact(&mut data).await?;
            let Some(to) = session else {
                continue;
            };
            if len == 0 {
                continue;
            }
            let delivered = match to.network {
                NETWORK_TCP => deliver(&self.budget, &to, &data).await,
                _ => {
                    let addr = destination.as_ref().unwrap_or(&to.destination);
                    let mut packet = vec![0; VMESS.len(addr)];
                    VMESS.write_into(addr, &mut packet)?;
                    packet.extend_from_slice(&(len as u16).to_be_bytes());
                    packet.extend_from_slice(&data);
                    deliver(&self.budget, &to, &packet).await
                }
            };
            if delivered.is_err() && lock(&self.sessions).remove(&id).is_some() {
                write(&self.writer, &close_frame(id, CloseKind::Error)).await?;
            }
        }
    }

    /// A new session replaces one the client opened under the same id, as sing-vmess's
    /// map does.
    fn open(
        &mut self,
        id: u16,
        network: u8,
        destination: Option<Address>,
    ) -> std::io::Result<Option<Delivery>> {
        if network != NETWORK_TCP && network != NETWORK_UDP {
            return Err(invalid_data("bad mux.cool network"));
        }
        let destination =
            destination.ok_or_else(|| invalid_data("a mux.cool session without a destination"))?;
        let (near, far) = tokio::io::duplex(PIPE);
        let (far_read, far_write) = split(far);
        let pipe: Pipe = Arc::new(AsyncMutex::new(far_write));
        let held = Arc::new(AtomicUsize::new(0));
        let near = Metered {
            inner: Some(near),
            budget: self.budget.clone(),
            held: held.clone(),
        };
        let to = Delivery {
            pipe,
            held,
            network,
            destination: destination.clone(),
        };
        self.generations += 1;
        let generation = self.generations;
        let session_stop = self.cx.tasks.child_token();
        let session_cx = with_tasks(&self.cx, self.cx.tasks.with_stop(session_stop.clone()));
        let session = Session {
            to: to.clone(),
            generation,
            _stop: session_stop.clone().drop_guard(),
        };
        let old = lock(&self.sessions).insert(id, session);
        drop(old);
        let pump = Pump {
            id,
            generation,
            far: far_read,
            writer: self.writer.clone(),
            sessions: Arc::downgrade(&self.sessions),
        };
        let inbound = self.inbound.clone();
        if network == NETWORK_TCP {
            self.cx.tasks.spawn(pump.tcp(session_stop));
            flows::tcp(
                Box::new(near),
                destination.clone(),
                inbound,
                self.peer,
                &session_cx,
                &self.mux,
            );
        } else {
            self.cx.tasks.spawn(pump.udp(session_stop));
            let frames = AddrFrames(VMESS);
            let association = packets::serve(
                Box::new(near),
                frames,
                frames,
                destination.clone(),
                inbound,
                self.peer.src,
                session_cx.clone(),
            );
            session_cx.tasks.spawn(association);
        }
        Ok(Some(to))
    }

    fn pipe_of(&self, id: u16) -> Option<Delivery> {
        lock(&self.sessions)
            .get(&id)
            .map(|session| session.to.clone())
    }
}

/// Waits for room in [`IN_FLIGHT`] before it writes, so a flow that does not read holds the
/// whole connection, as in sing-vmess.
async fn deliver(budget: &Semaphore, to: &Delivery, bytes: &[u8]) -> io::Result<()> {
    let n = u32::try_from(bytes.len()).map_err(|_| invalid_data("mux.cool frame too long"))?;
    budget
        .acquire_many(n)
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?
        .forget();
    to.held.fetch_add(bytes.len(), Ordering::AcqRel);
    let written = to.pipe.lock().await.write_all(bytes).await;
    if written.is_err() {
        budget.add_permits(to.held.swap(0, Ordering::AcqRel));
    }
    written
}

/// A session's end of its pipe, which gives the connection's budget back as the flow reads,
/// and what it left unread once it drops.
struct Metered<S = DuplexStream> {
    /// Taken on drop, so that the pipe is closed before what it holds is given back: a frame
    /// written in between would succeed and its budget would never return.
    inner: Option<S>,
    budget: Arc<Semaphore>,
    held: Arc<AtomicUsize>,
}

impl<S> Metered<S> {
    fn inner(&mut self) -> io::Result<Pin<&mut S>>
    where
        S: Unpin,
    {
        let inner = self.inner.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        Ok(Pin::new(inner))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Metered<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        ready!(this.inner()?.poll_read(cx, buf))?;
        let n = buf.filled().len() - before;
        if n > 0 {
            this.held.fetch_sub(n, Ordering::AcqRel);
            this.budget.add_permits(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Metered<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().inner()?.poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().inner()?.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().inner()?.poll_shutdown(cx)
    }
}

impl<S> Drop for Metered<S> {
    fn drop(&mut self) {
        drop(self.inner.take());
        self.budget.add_permits(self.held.swap(0, Ordering::AcqRel));
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin + 'static> Stream for Metered<S> {
    concord_common::stream_policy!(default: all);
}

/// What one session's flow writes, framed for the client.
struct Pump {
    id: u16,
    generation: u64,
    far: ReadHalf<DuplexStream>,
    writer: Writer,
    sessions: WeakSessions,
}

impl Pump {
    /// `writeFrame` (`mux.go:257-279`).
    async fn tcp(self, stopped: CancellationToken) {
        let Pump {
            id,
            generation,
            mut far,
            writer,
            sessions,
        } = self;
        let mut chunk = vec![0; CHUNK];
        let mut frame = Vec::with_capacity(8 + CHUNK);
        loop {
            let data = tokio::select! {
                read = far.read(&mut chunk) => match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => chunk.get(..n).unwrap_or_default(),
                },
                () = stopped.cancelled() => return,
            };
            frame.clear();
            frame.extend_from_slice(&mux_min_frame_header(id, STATUS_KEEP, OPTION_DATA));
            frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
            frame.extend_from_slice(data);
            if write(&writer, &frame).await.is_err() {
                break;
            }
        }
        finish(id, generation, &writer, &sessions).await;
    }

    /// `writePacketFrame` (`mux.go:298-330`), from the frames `AddrFrames` encodes.
    async fn udp(self, stopped: CancellationToken) {
        let Pump {
            id,
            generation,
            mut far,
            writer,
            sessions,
        } = self;
        let [hi, lo] = id.to_be_bytes();
        let mut payload = Vec::new();
        loop {
            let read_pkt = async {
                let to = VMESS.read(&mut far).await.ok()?;
                let len = far.read_u16().await.ok()?;
                payload.resize(usize::from(len), 0);
                far.read_exact(&mut payload).await.ok()?;
                Some((to, len))
            };
            let Some((to, len)) = (tokio::select! {
                pkt = read_pkt => pkt,
                () = stopped.cancelled() => return,
            }) else {
                break;
            };
            let mut addr = vec![0; VMESS.len(&to)];
            if VMESS.write_into(&to, &mut addr).is_err() {
                break;
            }
            let Some(meta) = udp_meta_len(addr.len(), 0) else {
                break;
            };
            let mut frame = meta.to_be_bytes().to_vec();
            frame.extend_from_slice(&[hi, lo, STATUS_KEEP, OPTION_DATA, NETWORK_UDP]);
            frame.extend_from_slice(&addr);
            frame.extend_from_slice(&len.to_be_bytes());
            frame.extend_from_slice(&payload);
            if write(&writer, &frame).await.is_err() {
                break;
            }
        }
        finish(id, generation, &writer, &sessions).await;
    }
}

/// The session ends with whichever comes first: the flow stops writing, which ends it for
/// the client too (`serverMuxConn.Close`), or the client or the connection ends it.
async fn finish(id: u16, generation: u64, writer: &Writer, sessions: &WeakSessions) {
    let removed = sessions.upgrade().and_then(|sessions| {
        let mut sessions = lock(&sessions);
        let own = sessions
            .get(&id)
            .is_some_and(|session| session.generation == generation);
        own.then(|| sessions.remove(&id)).flatten()
    });
    if let Some(session) = removed {
        drop(session);
        let _ = write(writer, &close_frame(id, CloseKind::Normal)).await;
    }
}

async fn write(writer: &Writer, frame: &[u8]) -> std::io::Result<()> {
    let mut writer = writer.lock().await;
    writer.write_all(frame).await?;
    writer.flush().await
}

#[derive(Clone, Copy)]
enum CloseKind {
    Normal,
    Error,
}

/// `writeCloseFrame` (`mux.go:368-387`).
fn close_frame(id: u16, kind: CloseKind) -> [u8; 2 + MUX_META_MIN_LEN] {
    let option = match kind {
        CloseKind::Normal => 0,
        CloseKind::Error => OPTION_ERROR,
    };
    mux_min_frame_header(id, STATUS_END, option)
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;

    use concord_common::packet::UdpPayload;
    use concord_common::{FlowHandler, FlowMeta, InboundKind, Tasks, UdpFlow, UdpReply};
    use tokio::io::DuplexStream;

    use super::*;

    const ECHO: u16 = 7;
    const WATCH: u16 = 8;
    const HOLD: u16 = 9;

    /// Echoes a TCP flow to port 7, counts the flows to port 8 that read to their end, keeps
    /// those to port 9 unread, and sends any other `bye` before closing it; answers each
    /// datagram with itself, from where it was sent.
    #[derive(Clone, Default)]
    struct Echo {
        watched: Arc<AtomicUsize>,
        held: Arc<Mutex<Vec<BoxStream>>>,
    }

    impl FlowHandler for Echo {
        fn handle_tcp(&self, meta: FlowMeta, mut stream: BoxStream) {
            let echo = self.clone();
            tokio::spawn(async move {
                match meta.dst.port() {
                    ECHO => {
                        let (mut read, mut write) = split(stream);
                        let _ = tokio::io::copy(&mut read, &mut write).await;
                    }
                    WATCH => {
                        let _ = stream.read_to_end(&mut Vec::new()).await;
                        echo.watched.fetch_add(1, Ordering::SeqCst);
                    }
                    HOLD => lock(&echo.held).push(stream),
                    _ => {
                        let _ = stream.write_all(b"bye").await;
                    }
                }
            });
        }

        fn handle_udp(
            &self,
            flow: UdpFlow<'_>,
            payload: UdpPayload<'_>,
            reply: &Arc<dyn UdpReply>,
        ) {
            let (reply, data, from) = (reply.clone(), payload.as_slice().to_vec(), flow.dst);
            tokio::spawn(async move {
                let _ = poll_fn(|cx| reply.poll_write_back(cx, &data, &from)).await;
            });
        }
    }

    fn start() -> DuplexStream {
        start_with(&Echo::default())
    }

    fn start_with(echo: &Echo) -> DuplexStream {
        let cx = Arc::new(InboundCx {
            name: "in".into(),
            special: None,
            handler: Arc::new(echo.clone()),
            tasks: crate::testing::test_tasks(),
        });
        let peer = Peer {
            src: "10.0.0.2:4000".parse().unwrap(),
            local: "10.0.0.1:443".parse().unwrap(),
        };
        let inbound = cx.inbound(InboundKind::Vmess, peer.local, None);
        let (near, far) = tokio::io::duplex(1 << 16);
        let mux = Mux::sing_mux_uot(Arc::default()).mux_cool_child();
        tokio::spawn(serve(Box::new(far), inbound, peer, cx.clone(), mux));
        near
    }

    fn frame(id: u16, status: u8, network: Option<(u8, &Address)>, data: Option<&[u8]>) -> Vec<u8> {
        let mut meta = id.to_be_bytes().to_vec();
        let option = if data.is_some() { OPTION_DATA } else { 0 };
        meta.extend_from_slice(&[status, option]);
        if let Some((network, to)) = network {
            meta.push(network);
            let mut addr = vec![0; VMESS.len(to)];
            VMESS.write_into(to, &mut addr).unwrap();
            meta.extend_from_slice(&addr);
        }
        let mut out = (meta.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&meta);
        if let Some(data) = data {
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    #[derive(Debug, PartialEq)]
    struct Frame {
        id: u16,
        status: u8,
        option: u8,
        to: Option<Address>,
        data: Vec<u8>,
    }

    async fn next(conn: &mut DuplexStream) -> Frame {
        let len = usize::from(conn.read_u16().await.unwrap());
        let mut meta = vec![0; len];
        conn.read_exact(&mut meta).await.unwrap();
        let to = meta.get(5..).filter(|addr| !addr.is_empty()).map(|addr| {
            assert_eq!(meta[4], NETWORK_UDP);
            VMESS.parse(addr).unwrap().unwrap().0
        });
        let mut data = Vec::new();
        if meta[3] & OPTION_DATA != 0 {
            data.resize(usize::from(conn.read_u16().await.unwrap()), 0);
            conn.read_exact(&mut data).await.unwrap();
        }
        Frame {
            id: u16::from_be_bytes([meta[0], meta[1]]),
            status: meta[2],
            option: meta[3],
            to,
            data,
        }
    }

    fn keep(id: u16, to: Option<Address>, data: &[u8]) -> Frame {
        Frame {
            id,
            status: STATUS_KEEP,
            option: OPTION_DATA,
            to,
            data: data.to_vec(),
        }
    }

    fn end(id: u16, option: u8) -> Frame {
        Frame {
            id,
            status: STATUS_END,
            option,
            to: None,
            data: Vec::new(),
        }
    }

    #[tokio::test]
    async fn tcp_sessions_of_one_connection_carry_their_own_bytes() {
        let mut conn = start();
        let echo = Address::new("example.com", ECHO);
        for (id, data) in [(1, &b"one"[..]), (2, b"two")] {
            let opening = frame(id, STATUS_NEW, Some((NETWORK_TCP, &echo)), Some(data));
            conn.write_all(&opening).await.unwrap();
            assert_eq!(next(&mut conn).await, keep(id, None, data));
        }
        conn.write_all(&frame(1, STATUS_END, None, None))
            .await
            .unwrap();
        conn.write_all(&frame(2, STATUS_KEEP, None, Some(b"again")))
            .await
            .unwrap();
        assert_eq!(next(&mut conn).await, keep(2, None, b"again"));
    }

    #[tokio::test]
    async fn a_flow_that_stops_writing_ends_its_session_for_the_client() {
        let mut conn = start();
        let to = Address::new("example.com", 80);
        conn.write_all(&frame(5, STATUS_NEW, Some((NETWORK_TCP, &to)), None))
            .await
            .unwrap();
        assert_eq!(next(&mut conn).await, keep(5, None, b"bye"));
        assert_eq!(next(&mut conn).await, end(5, 0));
    }

    #[tokio::test]
    async fn an_xudp_session_answers_from_each_datagrams_destination() {
        let mut conn = start();
        let (first, second) = (Address::new("8.8.8.8", 53), Address::new("1.1.1.1", 53));
        let mut opening = frame(0, STATUS_NEW, Some((NETWORK_UDP, &first)), Some(b"q1"));
        let global_id = [9u8; 8];
        let meta_end = 2 + usize::from(u16::from_be_bytes([opening[0], opening[1]]));
        opening.splice(meta_end..meta_end, global_id);
        let meta_len = (meta_end - 2 + global_id.len()) as u16;
        opening[..2].copy_from_slice(&meta_len.to_be_bytes());
        conn.write_all(&opening).await.unwrap();
        assert_eq!(next(&mut conn).await, keep(0, Some(first), b"q1"));

        let other = frame(0, STATUS_KEEP, Some((NETWORK_UDP, &second)), Some(b"q2"));
        conn.write_all(&other).await.unwrap();
        assert_eq!(next(&mut conn).await, keep(0, Some(second), b"q2"));
    }

    #[tokio::test]
    async fn data_for_a_session_never_opened_is_answered_with_an_error_end() {
        let mut conn = start();
        conn.write_all(&frame(9, STATUS_KEEP, None, Some(b"lost")))
            .await
            .unwrap();
        assert_eq!(next(&mut conn).await, end(9, OPTION_ERROR));

        let echo = Address::new("example.com", ECHO);
        let opening = frame(3, STATUS_NEW, Some((NETWORK_TCP, &echo)), Some(b"still"));
        conn.write_all(&opening).await.unwrap();
        assert_eq!(next(&mut conn).await, keep(3, None, b"still"));
    }

    #[tokio::test]
    async fn a_session_that_does_not_read_holds_the_connection_at_one_frame() {
        let echo = Echo::default();
        let mut conn = start_with(&echo);
        let hold = Address::new("example.com", HOLD);
        let chunk = vec![1u8; 40_000];
        for id in [1, 2] {
            let opening = frame(id, STATUS_NEW, Some((NETWORK_TCP, &hold)), Some(&chunk));
            conn.write_all(&opening).await.unwrap();
        }
        let echoed = Address::new("example.com", ECHO);
        conn.write_all(&frame(
            3,
            STATUS_NEW,
            Some((NETWORK_TCP, &echoed)),
            Some(b"ping"),
        ))
        .await
        .unwrap();
        let early = tokio::time::timeout(std::time::Duration::from_millis(300), next(&mut conn));
        assert!(early.await.is_err(), "a second frame passed the unread one");
        lock(&echo.held).clear();
        let mut frames = Vec::new();
        while !frames.contains(&keep(3, None, b"ping")) {
            frames.push(next(&mut conn).await);
        }
    }

    #[tokio::test]
    async fn a_session_opened_again_under_its_id_replaces_the_old_one() {
        let mut conn = start();
        let echoed = Address::new("example.com", ECHO);
        for data in [&b"a"[..], b"b"] {
            let opening = frame(1, STATUS_NEW, Some((NETWORK_TCP, &echoed)), Some(data));
            conn.write_all(&opening).await.unwrap();
            assert_eq!(next(&mut conn).await, keep(1, None, data));
        }
        // Sibling round-trip acts as an event barrier for the old generation's stop without sleep.
        conn.write_all(&frame(
            2,
            STATUS_NEW,
            Some((NETWORK_TCP, &echoed)),
            Some(b"sync"),
        ))
        .await
        .unwrap();
        assert_eq!(next(&mut conn).await, keep(2, None, b"sync"));
        conn.write_all(&frame(1, STATUS_KEEP, None, Some(b"c")))
            .await
            .unwrap();
        assert_eq!(next(&mut conn).await, keep(1, None, b"c"));
    }

    #[tokio::test]
    async fn the_end_of_the_connection_ends_every_session() {
        let echo = Echo::default();
        let mut conn = start_with(&echo);
        let watched = Address::new("example.com", WATCH);
        for id in [1, 2] {
            conn.write_all(&frame(id, STATUS_NEW, Some((NETWORK_TCP, &watched)), None))
                .await
                .unwrap();
        }
        conn.shutdown().await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while echo.watched.load(Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a session outlived its connection");
    }

    fn session(generation: u64) -> Session {
        let (_near, far) = tokio::io::duplex(16);
        let (_read, write) = split(far);
        Session {
            to: Delivery {
                pipe: Arc::new(AsyncMutex::new(write)),
                held: Arc::default(),
                network: NETWORK_TCP,
                destination: Address::new("example.com", ECHO),
            },
            generation,
            _stop: CancellationToken::new().drop_guard(),
        }
    }

    #[tokio::test]
    async fn a_pump_that_ends_leaves_a_newer_session_under_its_id() {
        let sessions: Sessions = Arc::default();
        lock(&sessions).insert(1, session(2));
        let (mut client, server) = tokio::io::duplex(64);
        let (read, write) = split(Box::new(server) as BoxStream);
        let writer: Writer = Arc::new(AsyncMutex::new(write));
        finish(1, 1, &writer, &Arc::downgrade(&sessions)).await;
        assert!(lock(&sessions).get(&1).is_some_and(|s| s.generation == 2));
        drop((read, writer));
        let mut sent = Vec::new();
        client.read_to_end(&mut sent).await.unwrap();
        assert!(sent.is_empty(), "{sent:?}");
    }

    /// Stands for a frame the receive loop writes while a session's pipe closes: what the
    /// session holds grows as the pipe drops.
    struct LateFrame {
        held: Arc<AtomicUsize>,
        len: usize,
    }

    impl Drop for LateFrame {
        fn drop(&mut self) {
            self.held.fetch_add(self.len, Ordering::AcqRel);
        }
    }

    #[test]
    fn a_frame_written_as_its_session_drops_gives_its_budget_back() {
        let budget = Arc::new(Semaphore::new(IN_FLIGHT));
        let held = Arc::new(AtomicUsize::new(0));
        let len = 1000;
        budget.try_acquire_many(1000).unwrap().forget();
        let late = LateFrame {
            held: held.clone(),
            len,
        };
        drop(Metered {
            inner: Some(late),
            budget: budget.clone(),
            held,
        });
        assert_eq!(budget.available_permits(), IN_FLIGHT);
    }

    #[tokio::test]
    async fn finish_drops_upgraded_sessions_arc_before_writing_close_frame() {
        let sessions: Sessions = Arc::default();
        lock(&sessions).insert(1, session(1));
        let weak = Arc::downgrade(&sessions);
        let (_client, server) = tokio::io::duplex(64);
        let (_read, write) = split(Box::new(server) as BoxStream);
        let writer: Writer = Arc::new(AsyncMutex::new(write));
        // Hold writer lock so `finish` blocks inside `write(writer, &close_frame(...)).await`.
        let guard = writer.lock().await;
        let writer_for_task = writer.clone();
        let weak_for_task = weak.clone();
        let task = tokio::spawn(async move {
            finish(1, 1, &writer_for_task, &weak_for_task).await;
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while lock(&sessions).contains_key(&1) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("finish did not remove session");
        // Drop the owner's Arc while `finish` is still awaiting `writer.lock().await`.
        drop(sessions);
        assert_eq!(
            weak.strong_count(),
            0,
            "finish held an upgraded strong Arc<Sessions> across close-frame write"
        );
        drop(guard);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn mux_cool_vmess_vless_nested_matrix_and_brutal_refusals() {
        use std::time::{Duration, SystemTime};

        use concord_config::listener::{MuxBrutal, MuxServer, VlessUser, VmessUser};
        use concord_test_support::tcp_pair;
        use concord_transport::{MuxDialFn, MuxProtocol, SingMuxClient, SingMuxOptions};

        use crate::server::front::Conn as FrontConn;
        use crate::server::mux::MuxServe;
        use crate::server::vless::Vless;
        use crate::server::vmess::Vmess;
        use crate::v2ray::user_id;
        use crate::vless::CMD_MUX as VLESS_CMD_MUX;
        use crate::vmess::crypto::Security;
        use crate::vmess::header::{RequestOptions, RequestTarget, VmessCfg};
        use crate::vmess::stream::VmessStream;

        #[derive(Default)]
        struct SeenTcp {
            dsts: Mutex<Vec<Address>>,
        }

        impl FlowHandler for SeenTcp {
            fn handle_tcp(&self, meta: FlowMeta, stream: BoxStream) {
                lock(&self.dsts).push(meta.dst);
                tokio::spawn(async move {
                    let (mut r, mut w) = split(stream);
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                    let _ = w.shutdown().await;
                });
            }

            fn handle_udp(
                &self,
                _flow: UdpFlow<'_>,
                _payload: UdpPayload<'_>,
                _reply: &Arc<dyn UdpReply>,
            ) {
            }
        }

        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let peer = Peer {
            src: "127.0.0.1:43000".parse().unwrap(),
            local: "127.0.0.1:8443".parse().unwrap(),
        };
        let brutal_cfg = MuxServer {
            padding: false,
            brutal: Some(MuxBrutal {
                up: "10 Mbps".into(),
                down: "10 Mbps".into(),
            }),
        };
        let plain_cfg = MuxServer::default();

        async fn read_mc(io: &mut BoxStream, head_done: &mut bool) -> Frame {
            if !*head_done {
                let mut h = [0u8; 2];
                io.read_exact(&mut h).await.unwrap();
                assert_eq!(h, [0, 0]);
                *head_done = true;
            }
            let len = usize::from(io.read_u16().await.unwrap());
            let mut meta = vec![0u8; len];
            io.read_exact(&mut meta).await.unwrap();
            let mut data = Vec::new();
            if meta[3] & OPTION_DATA != 0 {
                data.resize(usize::from(io.read_u16().await.unwrap()), 0);
                io.read_exact(&mut data).await.unwrap();
            }
            Frame {
                id: u16::from_be_bytes([meta[0], meta[1]]),
                status: meta[2],
                option: meta[3],
                to: None,
                data,
            }
        }

        // Test BOTH real VMess RequestTarget::Mux and real VLESS CMD_MUX on real TcpStream sockets.
        for use_vless in [false, true] {
            for brutal_enabled in [true, false] {
                let handler = Arc::new(SeenTcp::default());
                let cx = Arc::new(InboundCx {
                    name: "mc".into(),
                    special: None,
                    handler: handler.clone(),
                    tasks: crate::testing::test_tasks(),
                });
                let mux_serve = MuxServe::new(if brutal_enabled {
                    &brutal_cfg
                } else {
                    &plain_cfg
                });
                let (client_tcp, server_tcp) = tcp_pair().await;
                let mut parent: BoxStream = if use_vless {
                    let srv = Arc::new(
                        Vless::new(&[VlessUser {
                            username: "v".into(),
                            uuid: uuid.into(),
                            flow: String::new(),
                        }])
                        .with_mux(mux_serve),
                    );
                    let mux = srv.mux().with_socket(&server_tcp);
                    if brutal_enabled && cfg!(unix) {
                        assert!(
                            matches!(mux, Mux::Sing(_, Some(_)) | Mux::SingUot(_, Some(_))),
                            "parent must hold duplicable socket"
                        );
                    }
                    tokio::spawn(srv.handle(Box::new(server_tcp), peer, cx.clone(), mux));
                    let mut c = client_tcp;
                    let mut hdr = vec![0u8];
                    hdr.extend_from_slice(&user_id(uuid));
                    hdr.push(0);
                    hdr.push(VLESS_CMD_MUX);
                    c.write_all(&hdr).await.unwrap();
                    Box::new(c)
                } else {
                    let srv = Arc::new(
                        Vmess::new(
                            &[VmessUser {
                                username: "m".into(),
                                uuid: uuid.into(),
                                alter_id: 0,
                            }],
                            Arc::default(),
                            Arc::default(),
                        )
                        .with_mux(mux_serve),
                    );
                    let mux = srv.mux().with_socket(&server_tcp);
                    if brutal_enabled && cfg!(unix) {
                        assert!(
                            matches!(mux, Mux::Sing(_, Some(_)) | Mux::SingUot(_, Some(_))),
                            "parent must hold duplicable socket"
                        );
                    }
                    tokio::spawn(srv.handle(Box::new(server_tcp), peer, cx.clone(), mux));
                    let cfg = Arc::new(VmessCfg::new(
                        uuid,
                        0,
                        Security::Aes128Gcm,
                        RequestOptions::default(),
                        Arc::new(SystemTime::now),
                    ));
                    Box::new(VmessStream::new(client_tcp, cfg, RequestTarget::Mux).unwrap())
                };

                // Consume VLESS 2-byte response head on the first read.
                let mut vless_head_read = !use_vless;

                // 1. Child v1.mux.cool:0 must close on itself (STATUS_END) with 0 handle_tcp.
                let mc_dst = Address::new("v1.mux.cool", 0);
                parent
                    .write_all(&frame(1, STATUS_NEW, Some((NETWORK_TCP, &mc_dst)), None))
                    .await
                    .unwrap();
                parent.flush().await.unwrap();
                let f1 = tokio::time::timeout(
                    Duration::from_secs(2),
                    read_mc(&mut parent, &mut vless_head_read),
                )
                .await
                .expect("child v1.mux.cool did not close");
                assert_eq!(f1, end(1, 0));

                // 2. Sibling normal TCP flow succeeds.
                let sib_dst = Address::new("mc-sib.example", 443);
                parent
                    .write_all(&frame(
                        2,
                        STATUS_NEW,
                        Some((NETWORK_TCP, &sib_dst)),
                        Some(b"sib"),
                    ))
                    .await
                    .unwrap();
                parent.flush().await.unwrap();
                assert_eq!(
                    read_mc(&mut parent, &mut vless_head_read).await,
                    keep(2, None, b"sib")
                );

                // 3. Brutal sing-mux child over Mux.Cool returns the exact expected refusal:
                //    "brutal: nested multiplexing is not supported" when enabled, vs
                //    "brutal is not enabled by the server" when disabled.
                //    SingMuxClient retries once on dial error, so serve a fresh Mux.Cool session
                //    per dial attempt.
                let (mut parent_r, parent_w) = split(parent);
                let parent_w = Arc::new(AsyncMutex::new(parent_w));
                let smux_dst = Address::new("sp.mux.sing-box.arpa", 444);
                let bridges: Arc<Mutex<HashMap<u16, WriteHalf<DuplexStream>>>> = Arc::default();
                let down_bridges = bridges.clone();
                let down = tokio::spawn(async move {
                    while let Ok(len) = parent_r.read_u16().await {
                        let mut meta = vec![0u8; usize::from(len)];
                        if parent_r.read_exact(&mut meta).await.is_err() {
                            break;
                        }
                        let id = u16::from_be_bytes([meta[0], meta[1]]);
                        let status = meta[2];
                        let option = meta[3];
                        let mut data = Vec::new();
                        if option & OPTION_DATA != 0 {
                            let Ok(dlen) = parent_r.read_u16().await else {
                                break;
                            };
                            data.resize(usize::from(dlen), 0);
                            if parent_r.read_exact(&mut data).await.is_err() {
                                break;
                            }
                        }
                        if !data.is_empty() {
                            let writer = lock(&down_bridges).remove(&id);
                            if let Some(mut w) = writer {
                                let ok = w.write_all(&data).await.is_ok();
                                if ok && status != STATUS_END {
                                    lock(&down_bridges).insert(id, w);
                                }
                            }
                        } else if status == STATUS_END {
                            lock(&down_bridges).remove(&id);
                        }
                    }
                });
                let next_id = Arc::new(AtomicUsize::new(3));
                let make_dial = |pw: Arc<AsyncMutex<WriteHalf<BoxStream>>>,
                                 bridges: Arc<Mutex<HashMap<u16, WriteHalf<DuplexStream>>>>,
                                 next_id: Arc<AtomicUsize>,
                                 dst: Address|
                 -> MuxDialFn {
                    Arc::new(move |_| {
                        let (pw, bridges, dst) = (pw.clone(), bridges.clone(), dst.clone());
                        let sid = u16::try_from(next_id.fetch_add(1, Ordering::SeqCst)).unwrap();
                        Box::pin(async move {
                            let (bridge_c, bridge_s) = tokio::io::duplex(1 << 16);
                            let (mut bridge_r, bridge_w) = split(bridge_s);
                            lock(&bridges).insert(sid, bridge_w);
                            {
                                let mut w = pw.lock().await;
                                w.write_all(&frame(
                                    sid,
                                    STATUS_NEW,
                                    Some((NETWORK_TCP, &dst)),
                                    None,
                                ))
                                .await?;
                                w.flush().await?;
                            }
                            tokio::spawn(async move {
                                let mut buf = [0u8; 4096];
                                while let Ok(n) = bridge_r.read(&mut buf).await {
                                    if n == 0 {
                                        break;
                                    }
                                    let mut w = pw.lock().await;
                                    if w.write_all(&frame(sid, STATUS_KEEP, None, Some(&buf[..n])))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                    let _ = w.flush().await;
                                }
                            });
                            Ok(Box::new(bridge_c) as BoxStream)
                        })
                    })
                };

                let mut opts = SingMuxOptions {
                    protocol: MuxProtocol::Smux,
                    padding: false,
                    max_connections: 1,
                    ..SingMuxOptions::default()
                };
                opts.brutal = Some(concord_transport::Brutal {
                    send_bps: 1000,
                    receive_bps: 1000,
                });
                let brutal_client = SingMuxClient::new(
                    opts,
                    make_dial(
                        parent_w.clone(),
                        bridges.clone(),
                        next_id.clone(),
                        smux_dst.clone(),
                    ),
                    crate::testing::test_tasks(),
                );
                let err = brutal_client
                    .connect_tcp(&Address::new("never.example", 80))
                    .await
                    .err()
                    .expect("Brutal over Mux.Cool must fail")
                    .to_string();
                let expected = if brutal_enabled {
                    "brutal: nested multiplexing is not supported"
                } else {
                    "brutal is not enabled by the server"
                };
                assert!(
                    err.contains(expected),
                    "use_vless={use_vless} brutal_enabled={brutal_enabled}: got {err:?}"
                );

                // 4. Only once per protocol, test non-Brutal sing-mux child & its grandchildren.
                if brutal_enabled {
                    let smux_client = SingMuxClient::new(
                        SingMuxOptions {
                            protocol: MuxProtocol::Smux,
                            padding: false,
                            max_connections: 1,
                            ..SingMuxOptions::default()
                        },
                        make_dial(parent_w.clone(), bridges.clone(), next_id.clone(), smux_dst),
                        crate::testing::test_tasks(),
                    );

                    // Grandchild normal TCP succeeds
                    let mut gc = smux_client
                        .connect_tcp(&Address::new("gc.example", 443))
                        .await
                        .unwrap();
                    gc.write_all(b"gc").await.unwrap();
                    let mut got = [0u8; 2];
                    gc.read_exact(&mut got).await.unwrap();
                    assert_eq!(&got, b"gc");

                    // Grandchild sp.mux.sing-box.arpa:444 (valid nested handshake) & v1.mux.cool:0 close
                    let mut ggc_req = vec![0u8, 0];
                    crate::addr_codec::SOCKS
                        .write(&Address::new("ggc.example", 80), &mut ggc_req)
                        .unwrap();
                    ggc_req.extend_from_slice(b"gg");
                    let mut nested_wire = vec![0u8, 0, 1, 0, 0, 0, 3, 0, 0, 0];
                    nested_wire.extend_from_slice(&[
                        1,
                        2,
                        (ggc_req.len() as u16).to_le_bytes()[0],
                        (ggc_req.len() as u16).to_le_bytes()[1],
                        3,
                        0,
                        0,
                        0,
                    ]);
                    nested_wire.extend_from_slice(&ggc_req);

                    let mut gc_mux = smux_client
                        .connect_tcp(&Address::new("sp.mux.sing-box.arpa", 444))
                        .await
                        .unwrap();
                    let _ = gc_mux.write_all(&nested_wire).await;
                    let mut out = Vec::new();
                    match gc_mux.read_to_end(&mut out).await {
                        Ok(0) => {}
                        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {}
                        other => panic!("nested sing-mux grandchild unexpected result: {other:?}"),
                    }
                    assert!(out.is_empty());

                    let mut gc_mc = smux_client
                        .connect_tcp(&Address::new("v1.mux.cool", 0))
                        .await
                        .unwrap();
                    let _ = gc_mc.write_all(b"no").await;
                    let mut out = Vec::new();
                    match gc_mc.read_to_end(&mut out).await {
                        Ok(0) => {}
                        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {}
                        other => {
                            panic!("nested v1.mux.cool grandchild unexpected result: {other:?}")
                        }
                    }
                    assert!(out.is_empty());

                    assert_eq!(
                        *lock(&handler.dsts),
                        [
                            Address::new("mc-sib.example", 443),
                            Address::new("gc.example", 443),
                        ]
                    );
                } else {
                    assert_eq!(*lock(&handler.dsts), [Address::new("mc-sib.example", 443)]);
                }
                down.abort();
            }
        }
    }

    #[tokio::test]
    async fn mux_cool_cancel_in_deliver_stops_bucket_parked_smux_driver_and_normal_eof_waits_scope()
    {
        use std::sync::atomic::AtomicBool;
        use std::time::Duration;

        use tokio::sync::{Notify, oneshot};
        use tokio_util::sync::CancellationToken;
        use tokio_util::task::TaskTracker;

        struct MeteredServer {
            inner: DuplexStream,
            read_bytes: Arc<AtomicUsize>,
            read_notify: Arc<Notify>,
            write_budget: Arc<AtomicUsize>,
            write_blocked: Arc<AtomicBool>,
            write_blocked_notify: Arc<Notify>,
            write_waker: Arc<Mutex<Option<std::task::Waker>>>,
        }
        impl AsyncRead for MeteredServer {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let before = buf.filled().len();
                let res = ready!(Pin::new(&mut self.inner).poll_read(cx, buf));
                let added = buf.filled().len() - before;
                if added > 0 {
                    self.read_bytes.fetch_add(added, Ordering::AcqRel);
                    self.read_notify.notify_waiters();
                }
                Poll::Ready(res)
            }
        }
        impl AsyncWrite for MeteredServer {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let allow = self.write_budget.load(Ordering::Acquire);
                if allow == 0 {
                    *lock(&self.write_waker) = Some(cx.waker().clone());
                    self.write_blocked.store(true, Ordering::Release);
                    self.write_blocked_notify.notify_waiters();
                    return Poll::Pending;
                }
                let take = buf.len().min(allow);
                let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &buf[..take]))?;
                if allow != usize::MAX {
                    self.write_budget.fetch_sub(n, Ordering::AcqRel);
                }
                Poll::Ready(Ok(n))
            }
            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }
        impl Stream for MeteredServer {
            concord_common::stream_policy!(default: all);
        }

        let smux_frame = |cmd: u8, sid: u32, body: &[u8]| -> Vec<u8> {
            let mut out = Vec::with_capacity(8 + body.len());
            out.push(1);
            out.push(cmd);
            out.extend_from_slice(&(body.len() as u16).to_le_bytes());
            out.extend_from_slice(&sid.to_le_bytes());
            out.extend_from_slice(body);
            out
        };
        let smux_dst = Address::new("sp.mux.sing-box.arpa", 444);
        let hold_dst = Address::new("hold.example", HOLD);
        let echo_dst = Address::new("echo.example", ECHO);

        // --- Part A: Parent normal EOF waits for child scope AND preserves an already-scoped parent Tasks ---
        {
            let echo = Echo::default();
            let root_tracker = TaskTracker::new();
            let root_token = CancellationToken::new();
            let root_tasks = Tasks::current(root_tracker.clone(), root_token.clone());
            let (outer_tasks, outer_scope) = root_tasks.child_scope(root_tasks.child_token());
            let cx = Arc::new(InboundCx {
                name: "mc-eof".into(),
                special: None,
                handler: Arc::new(echo.clone()),
                tasks: outer_tasks,
            });
            let peer = Peer {
                src: "10.0.0.2:4000".parse().unwrap(),
                local: "10.0.0.1:443".parse().unwrap(),
            };
            let inbound = cx.inbound(InboundKind::Vmess, peer.local, None);
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let mux = Mux::sing_mux_uot(Arc::default()).mux_cool_child();
            let serve_task = tokio::spawn(serve(Box::new(server), inbound, peer, cx, mux));

            let mut req = vec![0u8, 0];
            crate::addr_codec::SOCKS.write(&hold_dst, &mut req).unwrap();
            let mut init = vec![0u8, 0]; // v0 smux
            init.extend_from_slice(&smux_frame(0, 3, &[]));
            init.extend_from_slice(&smux_frame(2, 3, &req));
            client
                .write_all(&frame(
                    1,
                    STATUS_NEW,
                    Some((NETWORK_TCP, &smux_dst)),
                    Some(&init),
                ))
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                while lock(&echo.held).is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("grandchild hold flow did not arrive");
            // Pump(1) + mux::serve + inner SmuxSession reader + inner SmuxSession driver = 4 tasks.
            tokio::time::timeout(Duration::from_secs(1), async {
                while root_tracker.len() != 4 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("expected 4 nested session tasks (Pump + mux::serve + smux reader/driver)");
            // Outer scope must NOT be clobbered by muxcool::serve's child_scope.
            assert_eq!(
                outer_scope.len(),
                4,
                "muxcool::serve clobbered outer scope registration"
            );

            client.shutdown().await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), serve_task)
                .await
                .expect("muxcool::serve did not return after EOF")
                .unwrap();
            assert!(
                outer_scope.is_empty() && root_tracker.is_empty(),
                "muxcool::serve returned before child/outer scope (including smux driver) exited"
            );
            let mut gc = lock(&echo.held).pop().unwrap();
            let err = match gc.write_all(b"after-eof").await {
                Err(err) => err,
                Ok(()) => gc.flush().await.unwrap_err(),
            };
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        }

        // --- Part B: Cancel muxcool::serve while blocked in `deliver` (observed via byte-read barrier),
        //     with inner SmuxSession read_loop parked at `core.bucket <= 0`. ---
        {
            let echo = Echo::default();
            let tracker = TaskTracker::new();
            let token = CancellationToken::new();
            let cx = Arc::new(InboundCx {
                name: "mc-cancel".into(),
                special: None,
                handler: Arc::new(echo.clone()),
                tasks: Tasks::current(tracker.clone(), token.clone()),
            });
            let peer = Peer {
                src: "10.0.0.2:4001".parse().unwrap(),
                local: "10.0.0.1:443".parse().unwrap(),
            };
            let inbound = cx.inbound(InboundKind::Vmess, peer.local, None);
            let (mut client, server) = tokio::io::duplex(1 << 20);
            let read_bytes = Arc::new(AtomicUsize::new(0));
            let read_notify = Arc::new(Notify::new());
            let metered = MeteredServer {
                inner: server,
                read_bytes: read_bytes.clone(),
                read_notify: read_notify.clone(),
                write_budget: Arc::new(AtomicUsize::new(usize::MAX)),
                write_blocked: Arc::new(AtomicBool::new(false)),
                write_blocked_notify: Arc::new(Notify::new()),
                write_waker: Arc::default(),
            };
            let mux = Mux::sing_mux_uot(Arc::default()).mux_cool_child();
            let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
            let serve_task = tokio::spawn(async move {
                tokio::select! {
                    () = serve(Box::new(metered), inbound, peer, cx, mux) => {}
                    _ = cancel_rx => {}
                }
            });

            // Open Child 1 -> sing-mux smux -> Grandchild 1 (HOLD).
            let mut req = vec![0u8, 0];
            crate::addr_codec::SOCKS.write(&hold_dst, &mut req).unwrap();
            let mut init = vec![0u8, 0];
            init.extend_from_slice(&smux_frame(0, 3, &[]));
            init.extend_from_slice(&smux_frame(2, 3, &req));
            let f1 = frame(1, STATUS_NEW, Some((NETWORK_TCP, &smux_dst)), Some(&init));
            let mut sent_total = f1.len();
            client.write_all(&f1).await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                while lock(&echo.held).is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("grandchild hold flow did not arrive");
            // Pump(1) + mux::serve + inner SmuxSession reader + inner SmuxSession driver = 4 tasks.
            tokio::time::timeout(Duration::from_secs(1), async {
                while tracker.len() != 4 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("expected 4 nested session tasks (Pump + mux::serve + smux reader/driver)");

            let chunk = smux_frame(2, 3, &vec![0x5a; 32 * 1024]);
            let keep_chunk = frame(1, STATUS_KEEP, None, Some(&chunk));
            for _ in 0..129 {
                sent_total += keep_chunk.len();
                client.write_all(&keep_chunk).await.unwrap();
            }
            let sync_f = frame(3, STATUS_NEW, Some((NETWORK_TCP, &echo_dst)), Some(b"sync"));
            sent_total += sync_f.len();
            client.write_all(&sync_f).await.unwrap();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(5), next(&mut client))
                    .await
                    .expect("sync barrier timed out"),
                keep(3, None, b"sync")
            );

            // Child 2 HOLD sends 40_000 B (> remaining IN_FLIGHT budget after 32_776 B held in Child 1).
            // Wait until conn.receive() has consumed ALL bytes of Child 2's frame (event barrier -> parked in deliver!).
            let blocker = vec![1u8; 40_000];
            let f2 = frame(
                2,
                STATUS_NEW,
                Some((NETWORK_TCP, &hold_dst)),
                Some(&blocker),
            );
            sent_total += f2.len();
            client.write_all(&f2).await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let notified = read_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if read_bytes.load(Ordering::Acquire) >= sent_total {
                        break;
                    }
                    notified.await;
                }
            })
            .await
            .expect("conn.receive did not consume Child 2 frame before deliver");
            assert!(!serve_task.is_finished());

            cancel_tx.send(()).unwrap();
            serve_task.await.unwrap();

            tokio::time::timeout(Duration::from_secs(2), async {
                while !tracker.is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("Conn::drop did not stop bucket-parked smux reader/driver");

            let mut gc = lock(&echo.held).remove(0);
            let err = match gc.write_all(b"after-cancel").await {
                Err(err) => err,
                Ok(()) => gc.flush().await.unwrap_err(),
            };
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
            drop(client);
        }

        // --- Part C: Both STATUS_END(1) AND same-ID STATUS_NEW(1) replacement stop a bucket-parked
        //     inner SmuxSession while the outer Mux.Cool connection stays open. ---
        for replace_with_new in [false, true] {
            let echo = Echo::default();
            let tracker = TaskTracker::new();
            let token = CancellationToken::new();
            let cx = Arc::new(InboundCx {
                name: "mc-end".into(),
                special: None,
                handler: Arc::new(echo.clone()),
                tasks: Tasks::current(tracker.clone(), token.clone()),
            });
            let peer = Peer {
                src: "10.0.0.2:4002".parse().unwrap(),
                local: "10.0.0.1:443".parse().unwrap(),
            };
            let inbound = cx.inbound(InboundKind::Vmess, peer.local, None);
            let (mut client, server) = tokio::io::duplex(1 << 20);
            let mux = Mux::sing_mux_uot(Arc::default()).mux_cool_child();
            let serve_task = tokio::spawn(serve(Box::new(server), inbound, peer, cx, mux));

            let mut req = vec![0u8, 0];
            crate::addr_codec::SOCKS.write(&hold_dst, &mut req).unwrap();
            let mut init = vec![0u8, 0];
            init.extend_from_slice(&smux_frame(0, 3, &[]));
            init.extend_from_slice(&smux_frame(2, 3, &req));
            client
                .write_all(&frame(
                    1,
                    STATUS_NEW,
                    Some((NETWORK_TCP, &smux_dst)),
                    Some(&init),
                ))
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                while lock(&echo.held).is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("grandchild hold flow did not arrive");
            // Pump(1) + mux::serve + inner SmuxSession reader + inner SmuxSession driver = 4 tasks.
            tokio::time::timeout(Duration::from_secs(1), async {
                while tracker.len() != 4 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("expected 4 nested session tasks (Pump + mux::serve + smux reader/driver)");

            let chunk = smux_frame(2, 3, &vec![0x5a; 32 * 1024]);
            let keep_chunk = frame(1, STATUS_KEEP, None, Some(&chunk));
            for _ in 0..129 {
                client.write_all(&keep_chunk).await.unwrap();
            }
            if replace_with_new {
                client
                    .write_all(&frame(
                        1,
                        STATUS_NEW,
                        Some((NETWORK_TCP, &echo_dst)),
                        Some(b"replaced"),
                    ))
                    .await
                    .unwrap();
                assert_eq!(
                    tokio::time::timeout(Duration::from_secs(5), next(&mut client))
                        .await
                        .expect("replacement session 1 timed out"),
                    keep(1, None, b"replaced")
                );
            } else {
                client
                    .write_all(&frame(1, STATUS_END, None, None))
                    .await
                    .unwrap();
                client
                    .write_all(&frame(
                        4,
                        STATUS_NEW,
                        Some((NETWORK_TCP, &echo_dst)),
                        Some(b"alive"),
                    ))
                    .await
                    .unwrap();
                assert_eq!(
                    tokio::time::timeout(Duration::from_secs(5), next(&mut client))
                        .await
                        .expect("sibling after STATUS_END timed out"),
                    keep(4, None, b"alive")
                );
            }
            // Old bucket-parked SmuxSession's grandchild MUST have been closed by per-session _stop.
            let mut gc = lock(&echo.held).remove(0);
            let err = match gc.write_all(b"after-stop").await {
                Err(err) => err,
                Ok(()) => gc.flush().await.unwrap_err(),
            };
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
            drop(gc);

            // Prove EVERY task of the old Session 1 (Pump + mux::serve + inner SmuxSession reader
            // & driver) has exited WHILE the outer Mux.Cool connection and sibling stay open!
            tokio::time::timeout(Duration::from_secs(2), async {
                while tracker.len() > 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect(
                "old nested SmuxSession driver tasks did not exit while outer Mux.Cool stayed open",
            );
            assert_eq!(tracker.len(), 1);
            let live_id = if replace_with_new { 1 } else { 4 };
            client
                .write_all(&frame(live_id, STATUS_KEEP, None, Some(b"still-up")))
                .await
                .unwrap();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), next(&mut client))
                    .await
                    .expect("live sibling did not echo after old nested driver exited"),
                keep(live_id, None, b"still-up")
            );

            client.shutdown().await.unwrap();
            serve_task.await.unwrap();
            assert!(tracker.is_empty());
        }

        // --- Part D (Blocker 6 & 8): Under production Tasks wrapper with a write-stalled parent writer:
        //     (1) Normal flow completion still delivers intact STATUS_END(1) followed by intact sibling frame
        //         (dropping Session._stop does NOT cancel the connection-scoped Pump's close-frame write);
        //     (2) Cancelling muxcool::serve while Pump is parked inside write(close_frame) AFTER Session
        //         was already removed relies on Conn::drop's `self.stop.cancel()` (sessions.clear() alone
        //         cannot stop it!). ---
        {
            let bye_dst = Address::new("bye.example", 99);
            // Subtest D1: intact STATUS_END(1) + intact sibling STATUS_KEEP(2) under stalled writer.
            let echo = Echo::default();
            let tracker = TaskTracker::new();
            let token = CancellationToken::new();
            let cx = Arc::new(InboundCx {
                name: "mc-pend-end".into(),
                special: None,
                handler: Arc::new(echo.clone()),
                tasks: Tasks::current(tracker.clone(), token.clone()),
            });
            let peer = Peer {
                src: "10.0.0.2:4003".parse().unwrap(),
                local: "10.0.0.1:443".parse().unwrap(),
            };
            let inbound = cx.inbound(InboundKind::Vmess, peer.local, None);
            let (mut client, server) = tokio::io::duplex(1 << 16);
            // Allow Flow 1's "bye" frame (11 bytes = 2 len + 4 meta + 2 data len + 3 "bye") plus 2 bytes
            // of STATUS_END(1) (6 bytes total), stalling mid-close-frame!
            let write_budget = Arc::new(AtomicUsize::new(11 + 2));
            let write_blocked = Arc::new(AtomicBool::new(false));
            let write_blocked_notify = Arc::new(Notify::new());
            let write_waker: Arc<Mutex<Option<std::task::Waker>>> = Arc::default();
            let metered = MeteredServer {
                inner: server,
                read_bytes: Arc::new(AtomicUsize::new(0)),
                read_notify: Arc::new(Notify::new()),
                write_budget: write_budget.clone(),
                write_blocked: write_blocked.clone(),
                write_blocked_notify: write_blocked_notify.clone(),
                write_waker: write_waker.clone(),
            };
            let mux = Mux::sing_mux_uot(Arc::default()).mux_cool_child();
            let serve_task = tokio::spawn(serve(Box::new(metered), inbound, peer, cx, mux));

            // Flow 1 sends "bye" and exits normally -> Pump removes Session 1 and stalls mid-STATUS_END(1).
            client
                .write_all(&frame(1, STATUS_NEW, Some((NETWORK_TCP, &bye_dst)), None))
                .await
                .unwrap();
            // Wait until writer stalls mid-close-frame (proving Session 1 was already removed & dropped!).
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let n = write_blocked_notify.notified();
                    tokio::pin!(n);
                    n.as_mut().enable();
                    if write_blocked.load(Ordering::Acquire) {
                        break;
                    }
                    n.await;
                }
            })
            .await
            .expect("Pump did not stall inside close-frame write");
            // Open sibling Flow 2 while Pump 1 is stalled mid-STATUS_END(1), then release write gate.
            client
                .write_all(&frame(
                    2,
                    STATUS_NEW,
                    Some((NETWORK_TCP, &echo_dst)),
                    Some(b"sib"),
                ))
                .await
                .unwrap();
            write_budget.store(usize::MAX, Ordering::Release);
            if let Some(w) = lock(&write_waker).take() {
                w.wake();
            }
            assert_eq!(next(&mut client).await, keep(1, None, b"bye"));
            assert_eq!(
                next(&mut client).await,
                end(1, 0),
                "normal STATUS_END was lost or torn under write Pending"
            );
            assert_eq!(
                next(&mut client).await,
                keep(2, None, b"sib"),
                "sibling frame was corrupted after congested STATUS_END"
            );
            client.shutdown().await.unwrap();
            serve_task.await.unwrap();
            assert!(tracker.is_empty());

            // Subtest D2: Conn::drop's `self.stop.cancel()` stops a Pump parked in write(close_frame)
            // AFTER its Session was already removed from `conn.sessions`.
            let echo = Echo::default();
            let tracker = TaskTracker::new();
            let token = CancellationToken::new();
            let cx = Arc::new(InboundCx {
                name: "mc-stop-pump".into(),
                special: None,
                handler: Arc::new(echo),
                tasks: Tasks::current(tracker.clone(), token.clone()),
            });
            let inbound = cx.inbound(InboundKind::Vmess, peer.local, None);
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let write_budget = Arc::new(AtomicUsize::new(11 + 2));
            let write_blocked = Arc::new(AtomicBool::new(false));
            let write_blocked_notify = Arc::new(Notify::new());
            let metered = MeteredServer {
                inner: server,
                read_bytes: Arc::new(AtomicUsize::new(0)),
                read_notify: Arc::new(Notify::new()),
                write_budget,
                write_blocked: write_blocked.clone(),
                write_blocked_notify: write_blocked_notify.clone(),
                write_waker: Arc::default(),
            };
            let mux = Mux::sing_mux_uot(Arc::default()).mux_cool_child();
            let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
            let serve_task = tokio::spawn(async move {
                tokio::select! {
                    () = serve(Box::new(metered), inbound, peer, cx, mux) => {}
                    _ = cancel_rx => {}
                }
            });
            client
                .write_all(&frame(1, STATUS_NEW, Some((NETWORK_TCP, &bye_dst)), None))
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    let n = write_blocked_notify.notified();
                    tokio::pin!(n);
                    n.as_mut().enable();
                    if write_blocked.load(Ordering::Acquire) {
                        break;
                    }
                    n.await;
                }
            })
            .await
            .expect("Pump did not stall mid-close-frame after Session removal");
            // Session 1 is ALREADY gone from `conn.sessions`; only Conn::drop -> `self.stop.cancel()`
            // can cancel the parked Pump!
            cancel_tx.send(()).unwrap();
            serve_task.await.unwrap();
            tokio::time::timeout(Duration::from_secs(2), async {
                while !tracker.is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect(
                "Conn::drop self.stop.cancel() did not stop orphaned Pump in write(close_frame)",
            );
            drop(client);
        }
    }
}
