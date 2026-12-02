use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use concord_common::addr::unmap;
use concord_common::sync::lock;
use concord_common::task::until_cancelled;
use concord_common::{
    Address, FlowHandler, InboundInfo, InboundKind, PacketBuf, UdpAssoc, UdpFlow, UdpPayload,
    UdpReply, next_conn,
};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::coop::consume_budget;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::accept::next_backoff;
use crate::bind::{bind_udp_ephemeral, ephemeral_addr};
use crate::ctx::{LanCheck, ListenCtx, Live, Peer, unmap_addr};
use crate::listener::Service;
use crate::socks5::{
    MAX_UDP_HEADER, REP_ADDRESS_TYPE_NOT_SUPPORTED, REP_COMMAND_NOT_SUPPORTED, REP_GENERAL_FAILURE,
    REP_NOT_ALLOWED, UdpBindTarget, Writer, addr_len, decode_udp, write_addr,
};
use crate::spec::{Authenticated, Policy};
use crate::udp::{DRAIN_BATCH, poll_try_send, queue_waker, wake_all};

pub(crate) const ASSOC_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub(crate) const MAX_ASSOCS: usize = 16_384;

#[derive(Clone)]
pub(crate) struct AssocGate(Arc<Semaphore>);

impl Default for AssocGate {
    fn default() -> Self {
        AssocGate(Arc::new(Semaphore::new(MAX_ASSOCS)))
    }
}

impl AssocGate {
    fn try_acquire(&self) -> Option<OwnedSemaphorePermit> {
        self.0.clone().try_acquire_owned().ok()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IpFamily {
    V4,
    V6,
}

fn ip_family(ip: IpAddr) -> IpFamily {
    if ip.is_ipv4() {
        IpFamily::V4
    } else {
        IpFamily::V6
    }
}

pub(crate) trait DatagramSend: Send + Sync {
    fn try_send_to(&self, data: &[u8], target: SocketAddr) -> io::Result<usize>;
}

pub(crate) trait RelaySocket: DatagramSend + 'static {
    async fn readable(&self) -> io::Result<()>;
    async fn writable(&self) -> io::Result<()>;
    fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
}

impl DatagramSend for UdpSocket {
    fn try_send_to(&self, data: &[u8], target: SocketAddr) -> io::Result<usize> {
        UdpSocket::try_send_to(self, data, target)
    }
}

impl RelaySocket for UdpSocket {
    async fn readable(&self) -> io::Result<()> {
        UdpSocket::readable(self).await
    }

    async fn writable(&self) -> io::Result<()> {
        UdpSocket::writable(self).await
    }

    fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        UdpSocket::try_recv_from(self, buf)
    }
}

/// Adapter pinning one relay to a single generation of a `FlowHandler` that does not implement
/// [`FlowHandler::open_udp_assoc`]; `close()` is a no-op because that handler has no association
/// teardown hook.
struct BoundHandler(Arc<dyn FlowHandler>);

impl UdpAssoc for BoundHandler {
    fn handle(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        self.0.handle_udp(flow, payload, reply);
    }

    fn close(&self) {}
}

fn open_assoc(handler: Arc<dyn FlowHandler>) -> Arc<dyn UdpAssoc> {
    handler
        .open_udp_assoc()
        .unwrap_or_else(|| Arc::new(BoundHandler(handler)))
}

struct OpenRelay<S> {
    socket: Weak<S>,
    deadline: Instant,
}

enum RelayState<S> {
    Open(OpenRelay<S>),
    Closed,
}

/// Write-back gate, idle deadline owner, and stop boundary for one SOCKS5 UDP association.
/// Holds only a `Weak` socket handle so `DedicatedRelay` owns the sole strong socket reference.
struct RelayOut<S = UdpSocket> {
    state: Mutex<RelayState<S>>,
    waiters: Mutex<Vec<Waker>>,
    want_write: Notify,
    done: CancellationToken,
    tunnel_assoc: Arc<dyn UdpAssoc>,
}

impl<S: DatagramSend> RelayOut<S> {
    fn new(socket: &Arc<S>, tunnel_assoc: Arc<dyn UdpAssoc>, start: Instant) -> Arc<Self> {
        Arc::new(RelayOut {
            state: Mutex::new(RelayState::Open(OpenRelay {
                socket: Arc::downgrade(socket),
                deadline: start + ASSOC_IDLE_TIMEOUT,
            })),
            waiters: Mutex::new(Vec::new()),
            want_write: Notify::new(),
            done: CancellationToken::new(),
            tunnel_assoc,
        })
    }

    fn deadline(&self) -> Option<Instant> {
        match &*lock(&self.state) {
            RelayState::Open(open) => Some(open.deadline),
            RelayState::Closed => None,
        }
    }

    fn close_if(&self, should_close: impl FnOnce(&OpenRelay<S>) -> bool) -> bool {
        let mut state = lock(&self.state);
        match &*state {
            RelayState::Closed => return true,
            RelayState::Open(open) if !should_close(open) => return false,
            RelayState::Open(_) => *state = RelayState::Closed,
        }
        drop(state);
        self.tunnel_assoc.close();
        self.done.cancel();
        wake_all(&self.waiters);
        true
    }

    /// Revokes write-back admission and tunnel association admission before cancellation is
    /// observable externally; tunnel teardown, cancellation and wakes run outside locks.
    fn stop(&self) {
        self.close_if(|_| true);
    }

    fn try_expire(&self, now: Instant) -> bool {
        self.close_if(|open| now >= open.deadline)
    }

    fn try_admit(&self, now: Instant) -> bool {
        let mut state = lock(&self.state);
        match &mut *state {
            RelayState::Open(open) if now < open.deadline => {
                open.deadline = open.deadline.max(now + ASSOC_IDLE_TIMEOUT);
                true
            }
            _ => false,
        }
    }

    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        data: &[u8],
        target: SocketAddr,
    ) -> Poll<io::Result<()>> {
        let mut notify_writer = false;
        let poll = {
            let mut state = lock(&self.state);
            let Some((open, socket)) = (match &mut *state {
                RelayState::Open(open) if Instant::now() < open.deadline => {
                    open.socket.upgrade().map(|socket| (open, socket))
                }
                _ => None,
            }) else {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            };
            let poll = poll_try_send(socket.try_send_to(data, target), || {
                notify_writer = queue_waker(&mut lock(&self.waiters), cx.waker());
            });
            if matches!(poll, Poll::Ready(Ok(()))) {
                open.deadline = open.deadline.max(Instant::now() + ASSOC_IDLE_TIMEOUT);
            }
            poll
        };
        if notify_writer {
            self.want_write.notify_one();
        }
        poll
    }
}

impl<S: RelaySocket> RelayOut<S> {
    async fn wait_writable_once(&self, socket: &S) {
        while lock(&self.waiters).is_empty() {
            self.want_write.notified().await;
        }
        let _ = socket.writable().await;
        wake_all(&self.waiters);
    }
}

struct SocksUdpReply<S = UdpSocket> {
    out: Weak<RelayOut<S>>,
    client: SocketAddr,
}

impl<S: DatagramSend + 'static> UdpReply for SocksUdpReply<S> {
    fn poll_write_back(
        &self,
        cx: &mut Context<'_>,
        payload: &[u8],
        from: &Address,
    ) -> Poll<io::Result<()>> {
        let Some(out) = self.out.upgrade() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let header = match addr_len(from) {
            Ok(len) => 3 + len,
            Err(err) => return Poll::Ready(Err(err)),
        };
        let mut packet = PacketBuf::with_headroom(header.min(MAX_UDP_HEADER));
        packet.extend_from_slice(payload);
        let mut writer = Writer::new(packet.prepend(header));
        writer.put(&[0, 0, 0]);
        write_addr(&mut writer, from);
        out.poll_send(cx, packet.as_slice(), self.client)
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum OpenAssocError {
    #[error("SOCKS5 UDP associate is disabled")]
    Disabled,
    #[error("unsupported SOCKS5 UDP client endpoint")]
    UnsupportedEndpoint,
    #[error("SOCKS5 UDP client endpoint not allowed")]
    NotAllowed,
    #[error("SOCKS5 UDP association capacity reached")]
    CapacityReached,
    #[error("failed to bind SOCKS5 UDP relay socket: {0}")]
    Bind(#[source] io::Error),
}

impl OpenAssocError {
    pub(crate) fn reply_code(&self) -> u8 {
        match self {
            Self::Disabled => REP_COMMAND_NOT_SUPPORTED,
            Self::UnsupportedEndpoint => REP_ADDRESS_TYPE_NOT_SUPPORTED,
            Self::NotAllowed => REP_NOT_ALLOWED,
            Self::CapacityReached => REP_GENERAL_FAILURE,
            Self::Bind(err) => {
                tracing::debug!("SOCKS5 UDP relay bind failed: {err}");
                REP_GENERAL_FAILURE
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExpectedClient {
    AnyPort(IpAddr),
    Exact { ip: IpAddr, port: u16 },
}

impl ExpectedClient {
    fn matches(self, ip: IpAddr, port: u16) -> bool {
        match self {
            Self::AnyPort(expected) => ip == expected,
            Self::Exact { ip: eip, port: ep } => ip == eip && port == ep,
        }
    }
}

enum AssocState<S = UdpSocket> {
    Pending(ExpectedClient),
    Bound(Arc<SocksUdpReply<S>>),
}

fn resolve_declared_endpoint(
    tcp_src: SocketAddr,
    relay_family: IpFamily,
    declared: &UdpBindTarget,
    auth: &Authenticated,
    lan: LanCheck,
    policy: &Policy,
) -> Result<ExpectedClient, OpenAssocError> {
    let UdpBindTarget::Socket(sock) = declared else {
        return Err(OpenAssocError::UnsupportedEndpoint);
    };
    let (tcp_ip, declared_ip) = (unmap(tcp_src.ip()), unmap(sock.ip()));
    let family_mismatch = ip_family(declared_ip) != relay_family;
    let expected_ip = if declared_ip.is_unspecified()
        || (sock.port() == 0
            && declared_ip.is_loopback()
            && tcp_ip.is_loopback()
            && family_mismatch)
    {
        tcp_ip
    } else if family_mismatch {
        return Err(OpenAssocError::UnsupportedEndpoint);
    } else if declared_ip.is_multicast()
        || matches!(declared_ip, IpAddr::V4(v4) if v4.is_broadcast())
    {
        return Err(OpenAssocError::NotAllowed);
    } else {
        declared_ip
    };
    if !lan.allows(policy, expected_ip) {
        return Err(OpenAssocError::NotAllowed);
    }
    if expected_ip != tcp_ip {
        let denied = match auth {
            Authenticated::Host => !expected_ip.is_loopback(),
            Authenticated::Unverified(_) => lan.enforces_policy_auth(policy, expected_ip),
            Authenticated::VerifiedUser(_) => false,
        };
        if denied {
            return Err(OpenAssocError::NotAllowed);
        }
    }
    Ok(match sock.port() {
        0 => ExpectedClient::AnyPort(expected_ip),
        port => ExpectedClient::Exact {
            ip: expected_ip,
            port,
        },
    })
}

async fn wait_recv_or_idle<S: RelaySocket>(
    out: &RelayOut<S>,
    socket: &S,
    read_wait: ReadWait,
    mut check_at: Option<Instant>,
) -> Option<RecvWaitOutcome> {
    let wait_fut = read_wait.wait(socket);
    tokio::pin!(wait_fut);
    loop {
        if let Some(now) = check_at.take()
            && out.try_expire(now)
        {
            return None;
        }
        let target = out.deadline()?;
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(target) => {
                if out.try_expire(target) {
                    return None;
                }
            }
            outcome = &mut wait_fut => return Some(outcome),
        }
    }
}

struct SocksAssoc<S = UdpSocket> {
    conn: u64,
    ctx: Arc<ListenCtx>,
    inbound: InboundInfo,
    lan: LanCheck,
    state: AssocState<S>,
}

impl<S: DatagramSend + 'static> SocksAssoc<S> {
    fn admit(
        &mut self,
        mut packet: PacketBuf,
        from: SocketAddr,
        clock: &impl Fn() -> Instant,
        out: &Arc<RelayOut<S>>,
    ) -> Option<Instant> {
        let src = unmap_addr(from);
        if !self.lan.allows(&self.ctx.shared.policy(), src.ip()) {
            return None;
        }
        let reply = match &self.state {
            AssocState::Pending(exp) if exp.matches(src.ip(), src.port()) => None,
            AssocState::Bound(reply) if from == reply.client => Some(reply.clone()),
            _ => return None,
        };
        let (dst, header) = decode_udp(packet.as_slice())?;
        packet.consume(header);
        let now = clock();
        if !out.try_admit(now) {
            return Some(now);
        }
        let reply = reply.unwrap_or_else(|| {
            let reply = Arc::new(SocksUdpReply {
                out: Arc::downgrade(out),
                client: from,
            });
            self.state = AssocState::Bound(reply.clone());
            reply
        });
        let reply: Arc<dyn UdpReply> = reply;
        let flow = UdpFlow {
            inbound: &self.inbound,
            src,
            conn: self.conn,
            dst,
            dscp: 0,
        };
        out.tunnel_assoc
            .handle(flow, UdpPayload::Owned(packet), &reply);
        None
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ReadyWait(Duration);

impl ReadyWait {
    fn initial() -> Self {
        Self(Duration::ZERO)
    }

    fn on_recv(&mut self) {
        self.0 = Duration::ZERO;
    }

    fn into_backoff(self, now: Instant) -> ReadWait {
        let delay = next_backoff(self.0);
        ReadWait::Backoff {
            delay,
            until: now + delay,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ReadWait {
    Ready(ReadyWait),
    Backoff { delay: Duration, until: Instant },
}

#[derive(Debug, PartialEq, Eq)]
enum RecvWaitOutcome {
    BackoffElapsed(ReadyWait),
    ReadError(ReadyWait),
    Readable(ReadyWait),
}

impl ReadWait {
    async fn wait<S: RelaySocket>(self, socket: &S) -> RecvWaitOutcome {
        match self {
            Self::Backoff { delay, until } => {
                tokio::time::sleep_until(until).await;
                RecvWaitOutcome::BackoffElapsed(ReadyWait(delay))
            }
            Self::Ready(ready) => match socket.readable().await {
                Ok(()) => RecvWaitOutcome::Readable(ready),
                Err(_) => RecvWaitOutcome::ReadError(ready),
            },
        }
    }
}

async fn watch_control_until_closed<R: AsyncRead + Unpin>(control: &mut R) {
    let mut sink = [0u8; 512];
    loop {
        match control.read(&mut sink).await {
            Ok(0) | Err(_) => return,
            Ok(_) => consume_budget().await,
        }
    }
}

/// Runs for the lifetime of an association and cannot complete on its own; callers cancel it
/// via `until_stopped(...)`.
async fn drive_writable_forever<S: RelaySocket>(out: &RelayOut<S>, socket: &S) -> Infallible {
    loop {
        out.wait_writable_once(socket).await;
        consume_budget().await;
    }
}

async fn drive_recv_loop<S: RelaySocket>(
    assoc: &mut SocksAssoc<S>,
    out: &Arc<RelayOut<S>>,
    socket: &S,
    clock: &impl Fn() -> Instant,
) {
    let mut read_wait = ReadWait::Ready(ReadyWait::initial());
    let mut check_expiry = None;
    loop {
        let Some(outcome) = wait_recv_or_idle(out, socket, read_wait, check_expiry.take()).await
        else {
            return;
        };
        let mut ready = match outcome {
            RecvWaitOutcome::BackoffElapsed(ready) => {
                read_wait = ReadWait::Ready(ready);
                continue;
            }
            RecvWaitOutcome::ReadError(ready) => {
                read_wait = ready.into_backoff(clock());
                continue;
            }
            RecvWaitOutcome::Readable(ready) => ready,
        };
        read_wait = 'batch: {
            for _ in 0..DRAIN_BATCH {
                consume_budget().await;
                let now = clock();
                if out.deadline().is_none_or(|d| now >= d) {
                    check_expiry = Some(now);
                    break;
                }
                let mut packet = PacketBuf::take();
                match socket.try_recv_from(packet.spare_mut()) {
                    Ok((len, from)) => {
                        packet.advance(len);
                        if let Some(expired_at) = assoc.admit(packet, from, clock, out) {
                            check_expiry = Some(expired_at);
                            break;
                        }
                        ready.on_recv();
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break 'batch ready.into_backoff(clock()),
                }
            }
            ReadWait::Ready(ready)
        };
    }
}

struct StopOnDrop<S: DatagramSend>(Arc<RelayOut<S>>);

impl<S: DatagramSend> Drop for StopOnDrop<S> {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// Dedicated ephemeral-port relay owner for one SOCKS5 UDP association; holds the sole strong
/// socket handle and association permit.
pub(crate) struct DedicatedRelay<S: DatagramSend = UdpSocket> {
    assoc: SocksAssoc<S>,
    socket: Arc<S>,
    pub(crate) relay_local: SocketAddr,
    _permit: OwnedSemaphorePermit,
}

impl DedicatedRelay {
    pub(crate) fn open(
        live: &Live,
        peer: &Peer,
        bind_local: SocketAddr,
        declared: &UdpBindTarget,
        auth: Authenticated,
    ) -> Result<Self, OpenAssocError> {
        if !matches!(
            &*live.service,
            Service::Socks { udp: true, .. } | Service::Mixed { udp: true, .. }
        ) {
            return Err(OpenAssocError::Disabled);
        }
        let lan = live.auth.lan_check();
        let relay_target = ephemeral_addr(bind_local);
        let expected = resolve_declared_endpoint(
            peer.src,
            ip_family(relay_target.ip()),
            declared,
            &auth,
            lan,
            &live.tcp.snapshot.policy,
        )?;
        let permit = live
            .assoc_gate
            .try_acquire()
            .ok_or(OpenAssocError::CapacityReached)?;
        let (socket, relay_local) =
            bind_udp_ephemeral(relay_target, live.mark).map_err(OpenAssocError::Bind)?;
        Ok(DedicatedRelay {
            assoc: SocksAssoc {
                conn: next_conn(),
                ctx: live.udp.clone(),
                inbound: live.udp.inbound_for(
                    InboundKind::Socks5,
                    Some(peer.local),
                    &auth.into_client(),
                ),
                lan,
                state: AssocState::Pending(expected),
            },
            socket: Arc::new(socket),
            relay_local,
            _permit: permit,
        })
    }

    pub(crate) async fn run(self, control: TcpStream) {
        self.run_with(control, Instant::now).await;
    }
}

impl<S: RelaySocket> DedicatedRelay<S> {
    async fn run_with<R: AsyncRead + Unpin>(mut self, mut control: R, clock: impl Fn() -> Instant) {
        let tunnel_assoc = open_assoc(self.assoc.ctx.snapshot.handler.clone());
        let guard = StopOnDrop(RelayOut::new(&self.socket, tunnel_assoc, clock()));
        {
            let (out, socket, assoc) = (&guard.0, &*self.socket, &mut self.assoc);
            let watch_control = async {
                if until_cancelled(&out.done, watch_control_until_closed(&mut control))
                    .await
                    .is_some()
                {
                    out.stop();
                }
            };
            let drive_writable = until_cancelled(&out.done, drive_writable_forever(out, socket));
            let drive_recv =
                until_cancelled(&out.done, drive_recv_loop(assoc, out, socket, &clock));
            // Tokio's `join!` deterministically rotates the first-polled branch across polls so
            // all three loops share one task without random-start starvation.
            tokio::join!(watch_control, drive_writable, drive_recv);
        }
        drop(guard);
        drop(self);
        drop(control);
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "test sockets bind loopback directly"
)]
mod tests {
    use std::error::Error as _;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::task::Wake;

    use concord_common::{Tasks, UdpFlow, UdpPayload};
    use tokio::io::{AsyncWriteExt, ReadBuf};

    use crate::ctx::Auth;

    use super::*;
    use crate::ListenSpec;
    use crate::listener::ProxyAuth;
    use crate::spec::CredentialPolicy;

    impl AssocGate {
        fn new(limit: usize) -> Self {
            AssocGate(Arc::new(Semaphore::new(limit)))
        }
    }

    #[derive(Default)]
    struct Counter(AtomicUsize);

    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[derive(Default)]
    struct NotifyWaker {
        wakes: AtomicUsize,
        notified: Notify,
    }

    impl Wake for NotifyWaker {
        fn wake(self: Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::SeqCst);
            self.notified.notify_waiters();
        }
    }

    struct NoopAssoc;

    impl UdpAssoc for NoopAssoc {
        fn handle(&self, _flow: UdpFlow<'_>, _payload: UdpPayload<'_>, _reply: &Arc<dyn UdpReply>) {
        }
        fn close(&self) {}
    }

    fn test_relay_out<S: DatagramSend>(socket: &Arc<S>) -> Arc<RelayOut<S>> {
        RelayOut::new(socket, Arc::new(NoopAssoc), Instant::now())
    }

    #[derive(Default)]
    struct Count {
        packets: AtomicUsize,
        received: Notify,
        last_reply: Mutex<Option<Arc<dyn UdpReply>>>,
    }

    impl concord_common::FlowHandler for Count {
        fn handle_tcp(&self, _meta: concord_common::FlowMeta, _stream: concord_common::BoxStream) {}

        fn handle_udp(
            &self,
            _flow: UdpFlow<'_>,
            _payload: UdpPayload<'_>,
            reply: &Arc<dyn UdpReply>,
        ) {
            *lock(&self.last_reply) = Some(reply.clone());
            self.packets.fetch_add(1, Ordering::SeqCst);
            self.received.notify_one();
        }
    }

    fn live_with_gate(
        spec: &ListenSpec,
        handler: Arc<dyn concord_common::FlowHandler>,
        gate: AssocGate,
    ) -> Live {
        let shared = Arc::new(crate::ctx::Shared::new(Policy::from_spec(spec)));
        shared.publish(Arc::new(crate::ctx::Snapshot {
            handler,
            policy: Arc::new(Policy::from_spec(spec)),
            tls: None,
        }));
        let snapshot = shared.load();
        let ctx = Arc::new(ListenCtx {
            shared: shared.clone(),
            snapshot: snapshot.clone(),
            name: Arc::from("test"),
            special: None,
        });
        Live {
            tcp: ctx.clone(),
            udp: ctx,
            auth: Auth::Global,
            service: Arc::new(Service::Socks {
                auth: ProxyAuth::Global,
                udp: true,
            }),
            mark: 0,
            assoc_gate: gate,
            cx: Arc::new(concord_common::serve::InboundCx {
                name: Arc::from("test"),
                special: None,
                handler: snapshot.handler.clone(),
                tasks: Tasks::current(Default::default(), Default::default()),
            }),
        }
    }

    struct BlockingSocket {
        entered: Mutex<Option<mpsc::Sender<()>>>,
        release: Mutex<mpsc::Receiver<()>>,
        calls: AtomicUsize,
        would_block: bool,
    }

    impl BlockingSocket {
        fn new(would_block: bool) -> (Arc<Self>, mpsc::Receiver<()>, mpsc::Sender<()>) {
            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let socket = Arc::new(BlockingSocket {
                entered: Mutex::new(Some(entered_tx)),
                release: Mutex::new(release_rx),
                calls: AtomicUsize::new(0),
                would_block,
            });
            (socket, entered_rx, release_tx)
        }
    }

    impl DatagramSend for BlockingSocket {
        fn try_send_to(&self, data: &[u8], _target: SocketAddr) -> io::Result<usize> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(tx) = lock(&self.entered).take() {
                let _ = tx.send(());
            }
            let _ = lock(&self.release).recv();
            if self.would_block {
                Err(io::ErrorKind::WouldBlock.into())
            } else {
                Ok(data.len())
            }
        }
    }

    /// Real UdpSocket with controlled first-send `WouldBlock` and controlled `writable()` gate so
    /// tests can observe the driver parked inside `writable()` before flipping readiness to ready.
    struct ControlledRelaySocket {
        inner: UdpSocket,
        block_first: AtomicBool,
        writable_waiting: AtomicBool,
        writable_entered: Notify,
        allow_writable: AtomicBool,
        writable_gate: Notify,
    }

    impl ControlledRelaySocket {
        fn new(inner: UdpSocket) -> Arc<Self> {
            Arc::new(ControlledRelaySocket {
                inner,
                block_first: AtomicBool::new(true),
                writable_waiting: AtomicBool::new(false),
                writable_entered: Notify::new(),
                allow_writable: AtomicBool::new(false),
                writable_gate: Notify::new(),
            })
        }

        async fn wait_writable_entered(&self) {
            loop {
                let wait = self.writable_entered.notified();
                if self.writable_waiting.load(Ordering::SeqCst) {
                    return;
                }
                wait.await;
            }
        }

        fn open_writable(&self) {
            self.allow_writable.store(true, Ordering::SeqCst);
            self.writable_gate.notify_waiters();
        }
    }

    impl DatagramSend for ControlledRelaySocket {
        fn try_send_to(&self, data: &[u8], target: SocketAddr) -> io::Result<usize> {
            if self.block_first.swap(false, Ordering::SeqCst) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.inner.try_send_to(data, target)
        }
    }

    impl RelaySocket for ControlledRelaySocket {
        async fn readable(&self) -> io::Result<()> {
            self.inner.readable().await
        }

        async fn writable(&self) -> io::Result<()> {
            self.writable_waiting.store(true, Ordering::SeqCst);
            self.writable_entered.notify_waiters();
            while !self.allow_writable.load(Ordering::SeqCst) {
                self.writable_gate.notified().await;
            }
            self.inner.writable().await
        }

        fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            self.inner.try_recv_from(buf)
        }
    }

    /// Continuously readable & writable stress socket participating in Tokio's cooperative budget.
    /// Alternates `WouldBlock` and `Ok` on `try_send_to` so downlink retries must park and resume
    /// through production `poll_write_back` and `drive_writable`.
    struct StressSocket {
        client: SocketAddr,
        send_attempts: AtomicUsize,
        sends: AtomicUsize,
    }

    impl DatagramSend for StressSocket {
        fn try_send_to(&self, data: &[u8], _target: SocketAddr) -> io::Result<usize> {
            if self
                .send_attempts
                .fetch_add(1, Ordering::SeqCst)
                .is_multiple_of(2)
            {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.sends.fetch_add(1, Ordering::SeqCst);
            Ok(data.len())
        }
    }

    impl RelaySocket for StressSocket {
        async fn readable(&self) -> io::Result<()> {
            consume_budget().await;
            Ok(())
        }

        async fn writable(&self) -> io::Result<()> {
            consume_budget().await;
            Ok(())
        }

        fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            const PKT: [u8; 11] = [0, 0, 0, 1, 8, 8, 8, 8, 0, 53, b's'];
            buf[..PKT.len()].copy_from_slice(&PKT);
            Ok((PKT.len(), self.client))
        }
    }

    /// Real downlink driver that exercises production `poll_write_back`: each wake retries the
    /// `WouldBlock`-parked send (succeeding) and immediately issues the next send (parking again
    /// via `RelayOut::poll_send`) until teardown revokes admission with `BrokenPipe`.
    struct DownlinkPumpWaker {
        reply: Arc<dyn UdpReply>,
        retries_ok: AtomicUsize,
        broken_pipe: AtomicUsize,
    }

    impl DownlinkPumpWaker {
        fn pump(self: &Arc<Self>) {
            let waker = Waker::from(self.clone());
            let mut cx = Context::from_waker(&waker);
            let from = Address::new("8.8.8.8", 53);
            loop {
                match self.reply.poll_write_back(&mut cx, b"down", &from) {
                    Poll::Ready(Ok(())) => {
                        self.retries_ok.fetch_add(1, Ordering::SeqCst);
                    }
                    Poll::Pending => return,
                    Poll::Ready(Err(err)) => {
                        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
                        self.broken_pipe.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                }
            }
        }
    }

    impl Wake for DownlinkPumpWaker {
        fn wake(self: Arc<Self>) {
            self.pump();
        }
    }

    /// Control stream that waits until triggered, then opens `socket`'s writable gate right as it
    /// returns EOF so both cancellation and writability become ready together with EOF observed first.
    struct EofOpensWritableControl {
        socket: Arc<ControlledRelaySocket>,
        eof_ready: Arc<AtomicBool>,
        waker: Arc<Mutex<Option<Waker>>>,
    }

    impl EofOpensWritableControl {
        fn new(
            socket: Arc<ControlledRelaySocket>,
        ) -> (Self, Arc<AtomicBool>, Arc<Mutex<Option<Waker>>>) {
            let eof_ready = Arc::new(AtomicBool::new(false));
            let waker = Arc::new(Mutex::new(None));
            (
                EofOpensWritableControl {
                    socket,
                    eof_ready: eof_ready.clone(),
                    waker: waker.clone(),
                },
                eof_ready,
                waker,
            )
        }
    }

    impl AsyncRead for EofOpensWritableControl {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.eof_ready.load(Ordering::SeqCst) {
                self.socket.open_writable();
                return Poll::Ready(Ok(()));
            }
            *lock(&self.waker) = Some(cx.waker().clone());
            if self.eof_ready.load(Ordering::SeqCst) {
                self.socket.open_writable();
                return Poll::Ready(Ok(()));
            }
            Poll::Pending
        }
    }

    /// Waker asserting that send admission is already revoked (`BrokenPipe` from `poll_write_back`)
    /// the instant any wake occurs.
    struct AssertRevokedOnWake {
        reply: Arc<dyn UdpReply>,
        wakes: AtomicUsize,
        saw_non_broken_pipe: AtomicBool,
    }

    impl Wake for AssertRevokedOnWake {
        fn wake(self: Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::SeqCst);
            let mut cx = Context::from_waker(Waker::noop());
            let from = Address::new("8.8.8.8", 53);
            let revoked = matches!(
                self.reply.poll_write_back(&mut cx, b"late", &from),
                Poll::Ready(Err(ref err)) if err.kind() == io::ErrorKind::BrokenPipe
            );
            if !revoked {
                self.saw_non_broken_pipe.store(true, Ordering::SeqCst);
            }
        }
    }

    /// Socket with a controlled `readable()` gate and a pre-staged valid SOCKS5 UDP datagram
    /// that counts every `try_recv_from` invocation.
    struct ControlledRecvSocket {
        client: SocketAddr,
        readable_waiting: AtomicBool,
        readable_entered: Notify,
        allow_readable: AtomicBool,
        readable_gate: Notify,
        try_recv_calls: AtomicUsize,
    }

    impl ControlledRecvSocket {
        fn new(client: SocketAddr) -> Arc<Self> {
            Arc::new(Self {
                client,
                readable_waiting: AtomicBool::new(false),
                readable_entered: Notify::new(),
                allow_readable: AtomicBool::new(false),
                readable_gate: Notify::new(),
                try_recv_calls: AtomicUsize::new(0),
            })
        }

        async fn wait_readable_entered(&self) {
            while !self.readable_waiting.load(Ordering::SeqCst) {
                let notified = self.readable_entered.notified();
                if self.readable_waiting.load(Ordering::SeqCst) {
                    return;
                }
                notified.await;
            }
        }

        fn open_readable(&self) {
            self.allow_readable.store(true, Ordering::SeqCst);
            self.readable_gate.notify_waiters();
        }
    }

    impl DatagramSend for ControlledRecvSocket {
        fn try_send_to(&self, data: &[u8], _target: SocketAddr) -> io::Result<usize> {
            Ok(data.len())
        }
    }

    impl RelaySocket for ControlledRecvSocket {
        async fn readable(&self) -> io::Result<()> {
            self.readable_waiting.store(true, Ordering::SeqCst);
            self.readable_entered.notify_waiters();
            while !self.allow_readable.load(Ordering::SeqCst) {
                self.readable_gate.notified().await;
            }
            Ok(())
        }

        async fn writable(&self) -> io::Result<()> {
            Ok(())
        }

        fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            let call = self.try_recv_calls.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                const PKT: [u8; 11] = [0, 0, 0, 1, 8, 8, 8, 8, 0, 53, b'r'];
                buf[..PKT.len()].copy_from_slice(&PKT);
                Ok((PKT.len(), self.client))
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            }
        }
    }

    /// Control stream that waits until triggered, then opens `socket`'s readable gate right as it
    /// returns EOF so cancellation and a pre-staged valid datagram become ready together with EOF
    /// observed first.
    struct EofOpensReadableControl {
        socket: Arc<ControlledRecvSocket>,
        eof_ready: Arc<AtomicBool>,
        waker: Arc<Mutex<Option<Waker>>>,
    }

    impl EofOpensReadableControl {
        fn new(
            socket: Arc<ControlledRecvSocket>,
        ) -> (Self, Arc<AtomicBool>, Arc<Mutex<Option<Waker>>>) {
            let eof_ready = Arc::new(AtomicBool::new(false));
            let waker = Arc::new(Mutex::new(None));
            (
                Self {
                    socket,
                    eof_ready: eof_ready.clone(),
                    waker: waker.clone(),
                },
                eof_ready,
                waker,
            )
        }
    }

    impl AsyncRead for EofOpensReadableControl {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.eof_ready.load(Ordering::SeqCst) {
                self.socket.open_readable();
                return Poll::Ready(Ok(()));
            }
            *lock(&self.waker) = Some(cx.waker().clone());
            if self.eof_ready.load(Ordering::SeqCst) {
                self.socket.open_readable();
                return Poll::Ready(Ok(()));
            }
            Poll::Pending
        }
    }

    /// Control stream that stays continuously readable until `eof` is flipped, then returns EOF.
    struct SwitchControl {
        reads: Arc<AtomicUsize>,
        eof: Arc<AtomicBool>,
    }

    impl AsyncRead for SwitchControl {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.eof.load(Ordering::SeqCst) {
                return Poll::Ready(Ok(()));
            }
            self.reads.fetch_add(1, Ordering::SeqCst);
            buf.put_slice(&[0xaa; 64]);
            Poll::Ready(Ok(()))
        }
    }

    struct StepClock {
        base: Instant,
        offsets: Vec<Duration>,
        calls: AtomicUsize,
    }

    impl StepClock {
        fn new(base: Instant, offsets: Vec<Duration>) -> Arc<Self> {
            Arc::new(StepClock {
                base,
                offsets,
                calls: AtomicUsize::new(0),
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        fn now(&self) -> Instant {
            let index = self.calls.fetch_add(1, Ordering::SeqCst);
            let offset = self
                .offsets
                .get(index)
                .or_else(|| self.offsets.last())
                .copied()
                .unwrap_or(Duration::ZERO);
            self.base + offset
        }
    }

    /// Real loopback `UdpSocket` wrapper whose `try_send_to` always returns `WouldBlock`,
    /// letting tests park senders through production `RelayOut::poll_send`.
    struct WouldBlockSendSocket(UdpSocket);

    impl DatagramSend for WouldBlockSendSocket {
        fn try_send_to(&self, _data: &[u8], _target: SocketAddr) -> io::Result<usize> {
            Err(io::ErrorKind::WouldBlock.into())
        }
    }

    impl RelaySocket for WouldBlockSendSocket {
        async fn readable(&self) -> io::Result<()> {
            self.0.readable().await
        }

        async fn writable(&self) -> io::Result<()> {
            self.0.writable().await
        }

        fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            self.0.try_recv_from(buf)
        }
    }

    /// Real loopback `UdpSocket` wrapper that counts successful `try_recv_from` reads so tests
    /// can observe datagram consumption at the I/O boundary without any production hook.
    struct CountingRecvSocket {
        inner: UdpSocket,
        recvs: AtomicUsize,
        notified: Notify,
    }

    impl CountingRecvSocket {
        fn new(inner: UdpSocket) -> Arc<Self> {
            Arc::new(Self {
                inner,
                recvs: AtomicUsize::new(0),
                notified: Notify::new(),
            })
        }

        async fn wait_recvs(&self, target: usize) {
            loop {
                let wait = self.notified.notified();
                if self.recvs.load(Ordering::SeqCst) >= target {
                    return;
                }
                wait.await;
            }
        }
    }

    impl DatagramSend for CountingRecvSocket {
        fn try_send_to(&self, data: &[u8], target: SocketAddr) -> io::Result<usize> {
            self.inner.try_send_to(data, target)
        }
    }

    impl RelaySocket for CountingRecvSocket {
        async fn readable(&self) -> io::Result<()> {
            self.inner.readable().await
        }

        async fn writable(&self) -> io::Result<()> {
            self.inner.writable().await
        }

        fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            let res = self.inner.try_recv_from(buf);
            if res.is_ok() {
                self.recvs.fetch_add(1, Ordering::SeqCst);
                self.notified.notify_waiters();
            }
            res
        }
    }

    /// Control stream that stays pending until `eof` is flipped, then returns EOF.
    struct EofControl(Arc<AtomicBool>);

    impl AsyncRead for EofControl {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.0.load(Ordering::SeqCst) {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }
    }

    /// Continuously readable control stream backed by `tokio::io::duplex` so reads participate in
    /// Tokio's real cooperative budget and allow other tasks to stay scheduled.
    struct FloodControl {
        reader: tokio::io::DuplexStream,
        reads: Arc<AtomicUsize>,
    }

    impl FloodControl {
        fn spawn(reads: Arc<AtomicUsize>) -> (Self, tokio::task::JoinHandle<()>) {
            let (mut writer, reader) = tokio::io::duplex(64 * 1024);
            let writer_task = tokio::spawn(async move {
                let chunk = [0xaa; 4096];
                while writer.write_all(&chunk).await.is_ok() {}
            });
            (FloodControl { reader, reads }, writer_task)
        }
    }

    impl AsyncRead for FloodControl {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            let poll = Pin::new(&mut self.reader).poll_read(cx, buf);
            if matches!(poll, Poll::Ready(Ok(()))) && buf.filled().len() > before {
                self.reads.fetch_add(1, Ordering::SeqCst);
            }
            poll
        }
    }

    #[tokio::test]
    async fn relay_out_wakes_every_parked_sender_and_rewakes_on_next_round() {
        let target: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let socket = Arc::new(WouldBlockSendSocket(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ));
        let out = test_relay_out(&socket);
        let driver = tokio::spawn({
            let out = out.clone();
            let socket = socket.clone();
            async move {
                out.wait_writable_once(&*socket).await;
            }
        });
        let (first, second) = (Arc::new(Counter::default()), Arc::new(Counter::default()));
        let (first_waker, second_waker) = (Waker::from(first.clone()), Waker::from(second.clone()));
        let mut cx1 = Context::from_waker(&first_waker);
        let mut cx2 = Context::from_waker(&second_waker);
        assert!(matches!(
            out.poll_send(&mut cx1, b"a", target),
            Poll::Pending
        ));
        assert!(matches!(
            out.poll_send(&mut cx1, b"a", target),
            Poll::Pending
        ));
        assert!(matches!(
            out.poll_send(&mut cx2, b"b", target),
            Poll::Pending
        ));
        driver.await.unwrap();
        assert_eq!(first.0.load(Ordering::SeqCst), 1);
        assert_eq!(second.0.load(Ordering::SeqCst), 1);
        assert!(lock(&out.waiters).is_empty());

        for round in 2..=3 {
            let driver = tokio::spawn({
                let out = out.clone();
                let socket = socket.clone();
                async move {
                    out.wait_writable_once(&*socket).await;
                }
            });
            assert!(matches!(
                out.poll_send(&mut cx1, b"a", target),
                Poll::Pending
            ));
            driver.await.unwrap();
            assert_eq!(first.0.load(Ordering::SeqCst), round);
        }
    }

    #[test]
    fn relay_out_close_waits_for_in_flight_poll_send_and_revokes_admission() {
        let target: SocketAddr = "127.0.0.1:5353".parse().unwrap();

        // Case 1: in-flight production poll_send holds the real state read lock while stop() blocks on write lock.
        let (socket, entered_rx, release_tx) = BlockingSocket::new(false);
        let out = test_relay_out(&socket);
        assert_eq!(Arc::strong_count(&socket), 1);
        let parked = Arc::new(Counter::default());
        queue_waker(&mut lock(&out.waiters), &Waker::from(parked.clone()));

        let sender = std::thread::spawn({
            let out = out.clone();
            move || {
                let mut cx = Context::from_waker(Waker::noop());
                out.poll_send(&mut cx, b"in-flight", target)
            }
        });
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("poll_send did not enter try_send_to");
        assert_eq!(Arc::strong_count(&socket), 2);
        assert!(
            out.state.try_lock().is_err(),
            "poll_send must hold state read lock while try_send_to is in flight"
        );

        let (close_done_tx, close_done_rx) = mpsc::channel();
        let closer = std::thread::spawn({
            let out = out.clone();
            move || {
                out.stop();
                let _ = close_done_tx.send(());
            }
        });
        assert!(
            close_done_rx
                .recv_timeout(Duration::from_millis(30))
                .is_err(),
            "stop() finished before in-flight try_send_to was released"
        );

        release_tx.send(()).unwrap();
        assert!(matches!(sender.join().unwrap(), Poll::Ready(Ok(()))));
        close_done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("stop() did not finish after send completed");
        closer.join().unwrap();

        assert_eq!(parked.0.load(Ordering::SeqCst), 1);
        assert_eq!(Arc::strong_count(&socket), 1);

        let mut cx = Context::from_waker(Waker::noop());
        let err = match out.poll_send(&mut cx, b"after-close", target) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected BrokenPipe after stop, got {other:?}"),
        };
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(socket.calls.load(Ordering::SeqCst), 1);

        // Case 2: WouldBlock in-flight poll_send holds the state read lock across try_send_to and waiter parking.
        let (socket, entered_rx, release_tx) = BlockingSocket::new(true);
        let out = test_relay_out(&socket);
        let send_wake = Arc::new(Counter::default());
        let sender = std::thread::spawn({
            let out = out.clone();
            let wake = send_wake.clone();
            move || {
                let waker = Waker::from(wake);
                let mut cx = Context::from_waker(&waker);
                out.poll_send(&mut cx, b"would-block", target)
            }
        });
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("WouldBlock poll_send did not enter try_send_to");
        assert!(
            out.state.try_lock().is_err(),
            "WouldBlock poll_send must hold state read lock while try_send_to is in flight"
        );

        let (close_done_tx, close_done_rx) = mpsc::channel();
        let closer = std::thread::spawn({
            let out = out.clone();
            move || {
                out.stop();
                let _ = close_done_tx.send(());
            }
        });
        assert!(
            close_done_rx
                .recv_timeout(Duration::from_millis(30))
                .is_err(),
            "stop() finished before WouldBlock try_send_to released lock"
        );

        release_tx.send(()).unwrap();
        assert!(matches!(sender.join().unwrap(), Poll::Pending));
        close_done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("stop() did not finish after WouldBlock send");
        closer.join().unwrap();
        assert_eq!(send_wake.0.load(Ordering::SeqCst), 1);
        assert_eq!(Arc::strong_count(&socket), 1);
        assert!(matches!(
            out.poll_send(&mut cx, b"retry", target),
            Poll::Ready(Err(ref err)) if err.kind() == io::ErrorKind::BrokenPipe
        ));

        // Case 3: poll_send after stop() observes Closed under the same state lock and never queues a waiter.
        let (socket, _entered_rx, _release_tx) = BlockingSocket::new(true);
        let out = test_relay_out(&socket);
        out.stop();
        assert!(lock(&out.waiters).is_empty());
        let late_wake = Arc::new(Counter::default());
        let waker = Waker::from(late_wake.clone());
        let mut late_cx = Context::from_waker(&waker);
        assert!(matches!(
            out.poll_send(&mut late_cx, b"after-stop", target),
            Poll::Ready(Err(ref err)) if err.kind() == io::ErrorKind::BrokenPipe
        ));
        assert_eq!(socket.calls.load(Ordering::SeqCst), 0);
        assert_eq!(late_wake.0.load(Ordering::SeqCst), 0);
        assert!(lock(&out.waiters).is_empty());
    }

    #[tokio::test]
    async fn continuously_readable_control_does_not_starve_deadline_or_udp_progress() {
        let peer = Peer {
            src: "127.0.0.1:40000".parse().unwrap(),
            local: "127.0.0.1:7890".parse().unwrap(),
        };
        let zero = UdpBindTarget::Socket("0.0.0.0:0".parse().unwrap());

        // Part A: under continuously readable control input, idle deadline still closes the association on time.
        let count = Arc::new(Count::default());
        let gate = AssocGate::new(4);
        let live = live_with_gate(&ListenSpec::default(), count.clone(), gate);
        let relay = DedicatedRelay::open(
            &live,
            &peer,
            peer.local,
            &zero,
            Authenticated::Unverified(None),
        )
        .unwrap();
        let relay_addr = relay.relay_local;
        let reads = Arc::new(AtomicUsize::new(0));
        tokio::time::pause();
        let (flood, writer_task) = FloodControl::spawn(reads.clone());
        let mut task = tokio::spawn(relay.run_with(flood, Instant::now));
        for _ in 0..16 {
            tokio::task::yield_now().await;
            if reads.load(Ordering::SeqCst) > 0 {
                break;
            }
        }
        assert!(reads.load(Ordering::SeqCst) > 0);
        tokio::time::advance(ASSOC_IDLE_TIMEOUT + Duration::from_millis(1)).await;
        let at_expiry = Instant::now();
        for _ in 0..64 {
            tokio::task::yield_now().await;
            if task.is_finished() {
                break;
            }
        }
        assert!(
            task.is_finished(),
            "continuously readable control stream starved the idle deadline"
        );
        assert_eq!(Instant::now(), at_expiry);
        (&mut task).await.unwrap();
        writer_task.abort();
        let _ = writer_task.await;
        std::net::UdpSocket::bind(relay_addr).expect("expired relay still holds UDP port");
        tokio::time::resume();

        // Part B: under continuous control input, uplink, controlled pending->ready writable gate
        // (`WouldBlock -> park -> wait in writable() -> open writable -> wake -> retry`), and downlink
        // all make bounded-time progress.
        let count = Arc::new(Count::default());
        let gate = AssocGate::new(4);
        let live = live_with_gate(&ListenSpec::default(), count.clone(), gate);
        let raw_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = raw_udp.local_addr().unwrap();
        let socket = ControlledRelaySocket::new(raw_udp);
        let permit = live.assoc_gate.try_acquire().unwrap();
        let relay = DedicatedRelay {
            assoc: SocksAssoc {
                conn: next_conn(),
                ctx: live.udp.clone(),
                inbound: live.udp.inbound_for(
                    InboundKind::Socks5,
                    Some(peer.local),
                    &Authenticated::Unverified(None).into_client(),
                ),
                lan: LanCheck::Global,
                state: AssocState::Pending(ExpectedClient::AnyPort(peer.src.ip())),
            },
            socket: socket.clone(),
            relay_local: relay_addr,
            _permit: permit,
        };
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let reads = Arc::new(AtomicUsize::new(0));
        let (flood, writer_task) = FloodControl::spawn(reads.clone());
        let task = tokio::spawn(relay.run_with(flood, Instant::now));
        client_udp
            .send_to(&[0, 0, 0, 1, 8, 8, 8, 8, 0, 53, b'o', b'k'], relay_addr)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while count.packets.load(Ordering::SeqCst) == 0 {
                count.received.notified().await;
            }
        })
        .await
        .expect("continuously readable control stream starved UDP receive");
        assert!(reads.load(Ordering::SeqCst) > 0);

        // First send hits WouldBlock and parks our waker; observe production drive_writable parked
        // inside socket.writable() with zero premature wakes before opening readiness.
        let reply = lock(&count.last_reply).clone().expect("reply captured");
        let from = Address::new("8.8.8.8", 53);
        let wake_probe = Arc::new(NotifyWaker::default());
        let waker = Waker::from(wake_probe.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(
            reply.poll_write_back(&mut cx, b"pong", &from).is_pending(),
            "first reply write-back must hit WouldBlock and park"
        );
        tokio::time::timeout(Duration::from_secs(1), socket.wait_writable_entered())
            .await
            .expect("writable driver did not enter socket.writable() wait");
        assert_eq!(
            wake_probe.wakes.load(Ordering::SeqCst),
            0,
            "parked sender must not be woken before socket becomes writable"
        );

        socket.open_writable();
        tokio::time::timeout(Duration::from_secs(1), async {
            while wake_probe.wakes.load(Ordering::SeqCst) == 0 {
                wake_probe.notified.notified().await;
            }
        })
        .await
        .expect("writable driver did not wake parked reply sender after readiness opened");

        // Retry after writable wakeup succeeds and client receives the downlink datagram.
        assert!(matches!(
            reply.poll_write_back(&mut cx, b"pong", &from),
            Poll::Ready(Ok(()))
        ));
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(1), client_udp.recv_from(&mut buf))
            .await
            .expect("client did not receive UDP reply")
            .unwrap();
        assert_eq!(&buf[n - 4..n], b"pong");

        task.abort();
        let _ = task.await;
        writer_task.abort();
        let _ = writer_task.await;
    }

    #[tokio::test]
    async fn eof_cancels_writable_driver_before_waking_parked_senders() {
        let count = Arc::new(Count::default());
        let gate = AssocGate::new(1);
        let live = live_with_gate(&ListenSpec::default(), count.clone(), gate);
        let peer = Peer {
            src: "127.0.0.1:40000".parse().unwrap(),
            local: "127.0.0.1:7890".parse().unwrap(),
        };
        let raw_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        raw_socket.writable().await.unwrap();
        let relay_addr = raw_socket.local_addr().unwrap();
        let socket = ControlledRelaySocket::new(raw_socket);
        let permit = live.assoc_gate.try_acquire().unwrap();
        let relay = DedicatedRelay {
            assoc: SocksAssoc {
                conn: next_conn(),
                ctx: live.udp.clone(),
                inbound: live.udp.inbound_for(
                    InboundKind::Socks5,
                    Some(peer.local),
                    &Authenticated::Unverified(None).into_client(),
                ),
                lan: LanCheck::Global,
                state: AssocState::Pending(ExpectedClient::AnyPort(peer.src.ip())),
            },
            socket: socket.clone(),
            relay_local: relay_addr,
            _permit: permit,
        };
        let (control, eof_ready, control_waker) = EofOpensWritableControl::new(socket.clone());
        let task = tokio::spawn(relay.run_with(control, Instant::now));

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_udp
            .send_to(&[0, 0, 0, 1, 8, 8, 8, 8, 0, 53, b'x'], relay_addr)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while count.packets.load(Ordering::SeqCst) == 0 {
                count.received.notified().await;
            }
        })
        .await
        .expect("relay did not deliver initial datagram");
        let reply = lock(&count.last_reply).clone().expect("reply captured");

        let probe = Arc::new(AssertRevokedOnWake {
            reply: reply.clone(),
            wakes: AtomicUsize::new(0),
            saw_non_broken_pipe: AtomicBool::new(false),
        });
        let waker = Waker::from(probe.clone());
        let mut cx = Context::from_waker(&waker);
        let from = Address::new("8.8.8.8", 53);
        assert!(matches!(
            reply.poll_write_back(&mut cx, b"down", &from),
            Poll::Pending
        ));

        // Wait until production drive_writable is suspended inside socket.writable().
        tokio::time::timeout(Duration::from_secs(1), socket.wait_writable_entered())
            .await
            .expect("writable driver did not enter socket.writable() wait");
        assert_eq!(
            probe.wakes.load(Ordering::SeqCst),
            0,
            "parked sender must not be woken while writable gate is closed"
        );

        // Trigger EOF; control opens writable gate at the exact moment it returns EOF so both
        // cancellation and writability are ready simultaneously with EOF observed first.
        eof_ready.store(true, Ordering::SeqCst);
        let wake = lock(&control_waker).take();
        if let Some(w) = wake {
            w.wake();
        }
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("relay did not exit after EOF")
            .unwrap();

        assert_eq!(
            probe.wakes.load(Ordering::SeqCst),
            1,
            "teardown must wake parked sender once"
        );
        assert!(
            !probe.saw_non_broken_pipe.load(Ordering::SeqCst),
            "send admission was not yet revoked (BrokenPipe) when parked sender woke"
        );
        assert!(live.assoc_gate.try_acquire().is_some());
    }

    #[tokio::test]
    async fn eof_cancels_recv_driver_before_receiving_ready_datagram() {
        let count = Arc::new(Count::default());
        let gate = AssocGate::new(1);
        let live = live_with_gate(&ListenSpec::default(), count.clone(), gate);
        let peer = Peer {
            src: "127.0.0.1:40000".parse().unwrap(),
            local: "127.0.0.1:7890".parse().unwrap(),
        };
        let socket = ControlledRecvSocket::new("127.0.0.1:45000".parse().unwrap());
        let permit = live.assoc_gate.try_acquire().unwrap();
        let relay = DedicatedRelay {
            assoc: SocksAssoc {
                conn: next_conn(),
                ctx: live.udp.clone(),
                inbound: live.udp.inbound_for(
                    InboundKind::Socks5,
                    Some(peer.local),
                    &Authenticated::Unverified(None).into_client(),
                ),
                lan: LanCheck::Global,
                state: AssocState::Pending(ExpectedClient::AnyPort(peer.src.ip())),
            },
            socket: socket.clone(),
            relay_local: "127.0.0.1:19998".parse().unwrap(),
            _permit: permit,
        };
        let (control, eof_ready, control_waker) = EofOpensReadableControl::new(socket.clone());
        let task = tokio::spawn(relay.run_with(control, Instant::now));

        // Pin production drive_recv suspended inside socket.readable().
        tokio::time::timeout(Duration::from_secs(1), socket.wait_readable_entered())
            .await
            .expect("recv driver did not enter socket.readable() wait");
        assert_eq!(socket.try_recv_calls.load(Ordering::SeqCst), 0);
        assert_eq!(count.packets.load(Ordering::SeqCst), 0);

        // Trigger EOF; control opens readable gate with a pre-staged valid datagram right as it
        // returns EOF so cancellation and readiness arrive together with EOF observed first.
        eof_ready.store(true, Ordering::SeqCst);
        let wake = lock(&control_waker).take();
        if let Some(w) = wake {
            w.wake();
        }
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("relay did not exit after EOF")
            .unwrap();

        assert_eq!(
            socket.try_recv_calls.load(Ordering::SeqCst),
            0,
            "recv driver must not call try_recv_from after EOF cancellation"
        );
        assert_eq!(
            count.packets.load(Ordering::SeqCst),
            0,
            "recv driver must not deliver ready datagram after EOF cancellation"
        );
        assert!(live.assoc_gate.try_acquire().is_some());
    }

    #[tokio::test]
    async fn stop_revokes_write_back_admission_before_relay_drop() {
        struct CloseProbe {
            last_reply: Mutex<Option<Arc<dyn UdpReply>>>,
            close_calls: AtomicUsize,
            saw_non_broken_pipe_on_close: AtomicBool,
        }
        struct CloseProbeAssoc(Arc<CloseProbe>);
        impl UdpAssoc for CloseProbeAssoc {
            fn handle(&self, _: UdpFlow<'_>, _: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
                *lock(&self.0.last_reply) = Some(reply.clone());
            }
            fn close(&self) {
                self.0.close_calls.fetch_add(1, Ordering::SeqCst);
                if let Some(reply) = lock(&self.0.last_reply).clone() {
                    let mut cx = Context::from_waker(Waker::noop());
                    let from = Address::new("8.8.8.8", 53);
                    let revoked = matches!(
                        reply.poll_write_back(&mut cx, b"during-close", &from),
                        Poll::Ready(Err(ref err)) if err.kind() == io::ErrorKind::BrokenPipe
                    );
                    if !revoked {
                        self.0
                            .saw_non_broken_pipe_on_close
                            .store(true, Ordering::SeqCst);
                    }
                }
            }
        }
        struct CloseProbeHandler(Arc<CloseProbe>);
        impl FlowHandler for CloseProbeHandler {
            fn handle_tcp(&self, _: concord_common::FlowMeta, _: concord_common::BoxStream) {}
            fn handle_udp(&self, _: UdpFlow<'_>, _: UdpPayload<'_>, _: &Arc<dyn UdpReply>) {}
            fn open_udp_assoc(&self) -> Option<Arc<dyn UdpAssoc>> {
                Some(Arc::new(CloseProbeAssoc(self.0.clone())))
            }
        }

        let probe = Arc::new(CloseProbe {
            last_reply: Mutex::new(None),
            close_calls: AtomicUsize::new(0),
            saw_non_broken_pipe_on_close: AtomicBool::new(false),
        });
        let gate = AssocGate::new(1);
        let live = live_with_gate(
            &ListenSpec::default(),
            Arc::new(CloseProbeHandler(probe.clone())),
            gate,
        );
        let peer = Peer {
            src: "127.0.0.1:40000".parse().unwrap(),
            local: "127.0.0.1:7890".parse().unwrap(),
        };
        let socket = ControlledRecvSocket::new("127.0.0.1:45000".parse().unwrap());
        socket.open_readable();
        let permit = live.assoc_gate.try_acquire().unwrap();
        let relay = DedicatedRelay {
            assoc: SocksAssoc {
                conn: next_conn(),
                ctx: live.udp.clone(),
                inbound: live.udp.inbound_for(
                    InboundKind::Socks5,
                    Some(peer.local),
                    &Authenticated::Unverified(None).into_client(),
                ),
                lan: LanCheck::Global,
                state: AssocState::Pending(ExpectedClient::AnyPort(peer.src.ip())),
            },
            socket: socket.clone(),
            relay_local: "127.0.0.1:19997".parse().unwrap(),
            _permit: permit,
        };
        let eof = Arc::new(AtomicBool::new(false));
        let mut fut = Box::pin(relay.run_with(EofControl(eof.clone()), Instant::now));

        // Poll 0 (Rotator=0): watch_control Pending, drive_writable Pending, drive_recv delivers
        // initial datagram and captures the production reply handle.
        let p0 = std::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await;
        assert!(p0.is_pending());
        let reply = lock(&probe.last_reply).clone().expect("reply captured");
        let mut cx = Context::from_waker(Waker::noop());
        let from = Address::new("8.8.8.8", 53);
        assert!(matches!(
            reply.poll_write_back(&mut cx, b"before-stop", &from),
            Poll::Ready(Ok(()))
        ));

        // Poll 1 (Rotator=1): drive_writable polls first (Pending), then drive_recv (Pending),
        // then watch_control observes EOF and publishes stop via out.stop(). Because drive_writable
        // already returned Pending in this poll, join! stays Pending so DedicatedRelay drop has
        // NOT executed yet — while tunnel_assoc.close() and write-back revocation already ran.
        eof.store(true, Ordering::SeqCst);
        let p1 = std::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await;
        assert!(
            p1.is_pending(),
            "join! must stay pending on Poll 1 so DedicatedRelay has not dropped yet"
        );
        assert_eq!(probe.close_calls.load(Ordering::SeqCst), 1);
        assert!(
            !probe.saw_non_broken_pipe_on_close.load(Ordering::SeqCst),
            "write-back must already be revoked (BrokenPipe) before tunnel_assoc.close() runs"
        );
        assert!(
            live.assoc_gate.try_acquire().is_none(),
            "DedicatedRelay must still own its association permit before Drop"
        );
        let err = match reply.poll_write_back(&mut cx, b"after-stop-before-drop", &from) {
            Poll::Ready(Err(err)) => err,
            other => panic!(
                "new write-back after stop publication but before Drop must return BrokenPipe, got {other:?}"
            ),
        };
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

        // Poll 2 completes join! and drops DedicatedRelay to reclaim the permit.
        let p2 = std::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await;
        assert!(p2.is_ready());
        assert!(live.assoc_gate.try_acquire().is_some());
    }

    #[tokio::test]
    async fn continuous_udp_and_writable_stress_guarantees_round_robin_progress_and_control_eof() {
        let peer = Peer {
            src: "127.0.0.1:40000".parse().unwrap(),
            local: "127.0.0.1:7890".parse().unwrap(),
        };

        // Phase 1: deterministic 3-poll round-robin bound under simultaneous control flood,
        // continuously readable UDP, and real poll_write_back WouldBlock -> wake -> retry Ok.
        let count = Arc::new(Count::default());
        let gate = AssocGate::new(1);
        let live = live_with_gate(&ListenSpec::default(), count.clone(), gate);
        let socket = Arc::new(StressSocket {
            client: "127.0.0.1:45000".parse().unwrap(),
            send_attempts: AtomicUsize::new(0),
            sends: AtomicUsize::new(0),
        });
        let permit = live.assoc_gate.try_acquire().unwrap();
        let relay = DedicatedRelay {
            assoc: SocksAssoc {
                conn: next_conn(),
                ctx: live.udp.clone(),
                inbound: live.udp.inbound_for(
                    InboundKind::Socks5,
                    Some(peer.local),
                    &Authenticated::Unverified(None).into_client(),
                ),
                lan: LanCheck::Global,
                state: AssocState::Pending(ExpectedClient::AnyPort(peer.src.ip())),
            },
            socket: socket.clone(),
            relay_local: "127.0.0.1:19999".parse().unwrap(),
            _permit: permit,
        };

        let reads = Arc::new(AtomicUsize::new(0));
        let eof = Arc::new(AtomicBool::new(false));
        let control = SwitchControl {
            reads: reads.clone(),
            eof: eof.clone(),
        };
        let mut fut = Box::pin(relay.run_with(control, Instant::now));

        // Capture the production reply handle within the first 3-poll round-robin window.
        for _ in 0..3 {
            let polled = std::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await;
            assert!(polled.is_pending(), "relay exited before EOF");
            tokio::task::yield_now().await;
            if lock(&count.last_reply).is_some() {
                break;
            }
        }
        let reply = lock(&count.last_reply)
            .clone()
            .expect("window 0: UDP recv was starved before initial reply capture");

        // Prime downlink through production poll_write_back (attempt 0 -> WouldBlock -> parks).
        let downlink = Arc::new(DownlinkPumpWaker {
            reply,
            retries_ok: AtomicUsize::new(0),
            broken_pipe: AtomicUsize::new(0),
        });
        downlink.pump();
        assert_eq!(downlink.retries_ok.load(Ordering::SeqCst), 0);
        assert_eq!(socket.sends.load(Ordering::SeqCst), 0);

        for window in 0..24 {
            let (r0, ok0, s0, p0) = (
                reads.load(Ordering::SeqCst),
                downlink.retries_ok.load(Ordering::SeqCst),
                socket.sends.load(Ordering::SeqCst),
                count.packets.load(Ordering::SeqCst),
            );
            for _ in 0..3 {
                let polled = std::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await;
                assert!(polled.is_pending(), "relay exited before EOF");
                tokio::task::yield_now().await;
            }
            assert!(
                reads.load(Ordering::SeqCst) > r0
                    && downlink.retries_ok.load(Ordering::SeqCst) > ok0
                    && socket.sends.load(Ordering::SeqCst) > s0
                    && count.packets.load(Ordering::SeqCst) > p0,
                "window {window}: round-robin must advance control, downlink retry Ok, and UDP recv every 3 polls"
            );
        }

        // Phase 2: spawn the whole relay task with real Tokio Wakers while all 3 paths keep
        // contending (including continuous downlink WouldBlock -> retry -> re-park), then flip
        // EOF without stopping downlink re-parking and verify bounded exit.
        let handle = tokio::spawn(fut);
        let (r_spawn, ok_spawn, p_spawn) = (
            reads.load(Ordering::SeqCst),
            downlink.retries_ok.load(Ordering::SeqCst),
            count.packets.load(Ordering::SeqCst),
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while reads.load(Ordering::SeqCst) == r_spawn
                || downlink.retries_ok.load(Ordering::SeqCst) == ok_spawn
                || count.packets.load(Ordering::SeqCst) == p_spawn
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("spawned relay did not advance all three paths under real Tokio Wakers");

        eof.store(true, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("spawned relay did not exit within 2s after EOF under continuous UDP and writable contention")
            .unwrap();

        assert!(
            downlink.broken_pipe.load(Ordering::SeqCst) >= 1,
            "parked downlink sender did not observe BrokenPipe after EOF teardown"
        );
        assert!(
            live.assoc_gate.try_acquire().is_some(),
            "EOF teardown did not release association permit"
        );
    }

    #[tokio::test]
    async fn cancelling_running_relay_future_revokes_reply_wakes_parked_and_releases_resources() {
        // 1. Production outer handoff (`DedicatedRelay::open` -> `relay.run`): cancelling via Tasks
        //    revokes reply admission, frees the UDP port, and returns the association permit.
        let count = Arc::new(Count::default());
        let gate = AssocGate::new(1);
        let live = live_with_gate(&ListenSpec::default(), count.clone(), gate);
        let peer = Peer {
            src: "127.0.0.1:40000".parse().unwrap(),
            local: "127.0.0.1:7890".parse().unwrap(),
        };
        let zero = UdpBindTarget::Socket("0.0.0.0:0".parse().unwrap());
        let (_ctrl_client, ctrl_server) = concord_test_support::tcp_pair().await;
        let relay = DedicatedRelay::open(
            &live,
            &peer,
            peer.local,
            &zero,
            Authenticated::Unverified(None),
        )
        .unwrap();
        let relay_addr = relay.relay_local;
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let stop = tokio_util::sync::CancellationToken::new();
        let tasks = Tasks::current(Default::default(), Default::default()).with_stop(stop.clone());
        let handle = tasks.spawn(relay.run(ctrl_server));
        client_udp
            .send_to(&[0, 0, 0, 1, 8, 8, 8, 8, 0, 53, b'a'], relay_addr)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while count.packets.load(Ordering::SeqCst) == 0 {
                count.received.notified().await;
            }
        })
        .await
        .expect("relay did not deliver initial datagram");

        let reply = lock(&count.last_reply).clone().expect("reply captured");
        stop.cancel();
        handle.await.unwrap();

        let mut cx = Context::from_waker(Waker::noop());
        let from = Address::new("8.8.8.8", 53);
        let err = match reply.poll_write_back(&mut cx, b"late", &from) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected BrokenPipe after relay cancel, got {other:?}"),
        };
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        std::net::UdpSocket::bind(relay_addr).expect("cancelled relay still holds UDP port");
        let reopened = DedicatedRelay::open(
            &live,
            &peer,
            peer.local,
            &zero,
            Authenticated::Unverified(None),
        )
        .expect("cancelled relay did not return its association permit");
        drop(reopened);

        // 2. Parked reply waker through outer `run_with` handoff: a real WouldBlock parks the
        //    sender waker, and task cancellation wakes it with BrokenPipe already visible.
        let count2 = Arc::new(Count::default());
        let live2 = live_with_gate(&ListenSpec::default(), count2.clone(), AssocGate::new(1));
        let raw_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr2 = raw_udp.local_addr().unwrap();
        let socket2 = ControlledRelaySocket::new(raw_udp);
        let permit2 = live2.assoc_gate.try_acquire().unwrap();
        let relay2 = DedicatedRelay {
            assoc: SocksAssoc {
                conn: next_conn(),
                ctx: live2.udp.clone(),
                inbound: live2.udp.inbound_for(
                    InboundKind::Socks5,
                    Some(peer.local),
                    &Authenticated::Unverified(None).into_client(),
                ),
                lan: LanCheck::Global,
                state: AssocState::Pending(ExpectedClient::AnyPort(peer.src.ip())),
            },
            socket: socket2.clone(),
            relay_local: relay_addr2,
            _permit: permit2,
        };
        let (_ctrl_c2, ctrl_s2) = concord_test_support::tcp_pair().await;
        let stop2 = tokio_util::sync::CancellationToken::new();
        let tasks2 =
            Tasks::current(Default::default(), Default::default()).with_stop(stop2.clone());
        let handle2 = tasks2.spawn(relay2.run_with(ctrl_s2, Instant::now));
        client_udp
            .send_to(&[0, 0, 0, 1, 8, 8, 8, 8, 0, 53, b'b'], relay_addr2)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while count2.packets.load(Ordering::SeqCst) == 0 {
                count2.received.notified().await;
            }
        })
        .await
        .expect("relay2 did not deliver initial datagram");
        let reply2 = lock(&count2.last_reply).clone().expect("reply2 captured");
        let probe = Arc::new(AssertRevokedOnWake {
            reply: reply2.clone(),
            wakes: AtomicUsize::new(0),
            saw_non_broken_pipe: AtomicBool::new(false),
        });
        let waker = Waker::from(probe.clone());
        let mut p_cx = Context::from_waker(&waker);
        assert!(
            reply2
                .poll_write_back(&mut p_cx, b"park", &from)
                .is_pending()
        );
        tokio::time::timeout(Duration::from_secs(1), socket2.wait_writable_entered())
            .await
            .expect("writable driver did not park on writable()");
        assert_eq!(probe.wakes.load(Ordering::SeqCst), 0);

        stop2.cancel();
        handle2.await.unwrap();
        assert_eq!(probe.wakes.load(Ordering::SeqCst), 1);
        assert!(!probe.saw_non_broken_pipe.load(Ordering::SeqCst));
        assert!(live2.assoc_gate.try_acquire().is_some());
    }

    #[derive(Clone, Copy)]
    enum BackoffStep {
        ReadErr,
        Packet,
        WouldBlock,
    }

    struct ScriptedBackoffSocket {
        client: SocketAddr,
        steps: Vec<BackoffStep>,
        index: AtomicUsize,
        readable_waits: AtomicUsize,
        calls: Mutex<Vec<(usize, Instant)>>,
    }

    impl ScriptedBackoffSocket {
        fn new(client: SocketAddr, steps: Vec<BackoffStep>) -> Arc<Self> {
            Arc::new(Self {
                client,
                steps,
                index: AtomicUsize::new(0),
                readable_waits: AtomicUsize::new(0),
                calls: Mutex::new(Vec::new()),
            })
        }
    }

    impl DatagramSend for ScriptedBackoffSocket {
        fn try_send_to(&self, data: &[u8], _target: SocketAddr) -> io::Result<usize> {
            Ok(data.len())
        }
    }

    impl RelaySocket for ScriptedBackoffSocket {
        async fn readable(&self) -> io::Result<()> {
            if self.index.load(Ordering::SeqCst) < self.steps.len() {
                self.readable_waits.fetch_add(1, Ordering::SeqCst);
                Ok(())
            } else {
                std::future::pending().await
            }
        }

        async fn writable(&self) -> io::Result<()> {
            Ok(())
        }

        fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            let idx = self.index.fetch_add(1, Ordering::SeqCst);
            let Some(&step) = self.steps.get(idx) else {
                return Err(io::ErrorKind::WouldBlock.into());
            };
            lock(&self.calls).push((self.readable_waits.load(Ordering::SeqCst), Instant::now()));
            match step {
                BackoffStep::ReadErr => Err(io::Error::other("scripted read error")),
                BackoffStep::WouldBlock => Err(io::ErrorKind::WouldBlock.into()),
                BackoffStep::Packet => {
                    const PKT: [u8; 11] = [0, 0, 0, 1, 8, 8, 8, 8, 0, 53, b'b'];
                    buf[..PKT.len()].copy_from_slice(&PKT);
                    Ok((PKT.len(), self.client))
                }
            }
        }
    }

    #[tokio::test]
    async fn relay_backoff_wait_respects_idle_deadline_and_wakes_writable() {
        let target: SocketAddr = "127.0.0.1:5353".parse().unwrap();
        let socket = Arc::new(WouldBlockSendSocket(
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        ));
        let out = test_relay_out(&socket);
        tokio::time::pause();

        let counter = Arc::new(Counter::default());
        let waker = Waker::from(counter.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(
            out.poll_send(&mut cx, b"x", target),
            Poll::Pending
        ));
        let start = Instant::now();
        out.wait_writable_once(&*socket).await;
        assert_eq!(counter.0.load(Ordering::SeqCst), 1);
        assert_eq!(Instant::now(), start);

        let count = Arc::new(Count::default());
        let gate = AssocGate::new(1);
        let live = live_with_gate(&ListenSpec::default(), count.clone(), gate);
        let peer = Peer {
            src: "127.0.0.1:40000".parse().unwrap(),
            local: "127.0.0.1:7890".parse().unwrap(),
        };
        let scripted = ScriptedBackoffSocket::new(
            "127.0.0.1:45000".parse().unwrap(),
            vec![
                BackoffStep::ReadErr,
                BackoffStep::ReadErr,
                BackoffStep::Packet,
                BackoffStep::WouldBlock,
                BackoffStep::ReadErr,
                BackoffStep::Packet,
            ],
        );
        let recv_out = RelayOut::new(
            &scripted,
            open_assoc(live.udp.snapshot.handler.clone()),
            Instant::now(),
        );
        let mut assoc = SocksAssoc {
            conn: next_conn(),
            ctx: live.udp.clone(),
            inbound: live.udp.inbound_for(
                InboundKind::Socks5,
                Some(peer.local),
                &Authenticated::Unverified(None).into_client(),
            ),
            lan: LanCheck::Global,
            state: AssocState::Pending(ExpectedClient::AnyPort(peer.src.ip())),
        };
        drive_recv_loop(&mut assoc, &recv_out, &*scripted, &Instant::now).await;
        assert!(recv_out.deadline().is_none());
        assert_eq!(count.packets.load(Ordering::SeqCst), 2);

        let calls = lock(&scripted.calls).clone();
        let waits: Vec<usize> = calls.iter().map(|&(waits, _)| waits).collect();
        let times: Vec<Instant> = calls.iter().map(|&(_, at)| at).collect();
        assert_eq!(
            waits,
            vec![1, 2, 3, 3, 4, 5],
            "WouldBlock must exit the batch and wait for readable() before the next error"
        );
        assert_eq!(times[1] - times[0], Duration::from_millis(5));
        assert_eq!(times[2] - times[1], Duration::from_millis(10));
        assert_eq!(times[3], times[2]);
        assert_eq!(times[4], times[2]);
        assert_eq!(
            times[5] - times[4],
            Duration::from_millis(5),
            "successful packet delivery before batch exit must reset backoff to 5ms"
        );

        let expire_out = test_relay_out(&socket);
        tokio::time::advance(ASSOC_IDLE_TIMEOUT - Duration::from_millis(200)).await;
        let t_now = Instant::now();
        let backoff = ReadWait::Backoff {
            delay: Duration::from_secs(1),
            until: t_now + Duration::from_secs(1),
        };
        let event = wait_recv_or_idle(&expire_out, &*socket, backoff, None).await;
        assert_eq!(event, None);
        assert!(expire_out.deadline().is_none());
        assert_eq!(Instant::now() - t_now, Duration::from_millis(200));
    }

    #[tokio::test]
    async fn commit_point_expiry_drops_already_read_datagram_without_binding_or_renewing() {
        let count = Arc::new(Count::default());
        let gate = AssocGate::new(4);
        let live = live_with_gate(&ListenSpec::default(), count.clone(), gate);
        let peer = Peer {
            src: "127.0.0.1:40000".parse().unwrap(),
            local: "127.0.0.1:7890".parse().unwrap(),
        };
        let zero = UdpBindTarget::Socket("0.0.0.0:0".parse().unwrap());
        let (mut ctrl_client, ctrl_server) = concord_test_support::tcp_pair().await;
        let relay = DedicatedRelay::open(
            &live,
            &peer,
            peer.local,
            &zero,
            Authenticated::Unverified(None),
        )
        .unwrap();
        let relay_addr = relay.relay_local;
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let datagram = [0, 0, 0, 1, 8, 8, 8, 8, 0, 53, b'z'];
        sender.send_to(&datagram, relay_addr).unwrap();
        relay.socket.readable().await.unwrap();

        tokio::time::pause();
        let start = Instant::now();
        let clock = StepClock::new(
            start,
            vec![
                Duration::ZERO,
                ASSOC_IDLE_TIMEOUT - Duration::from_secs(1),
                ASSOC_IDLE_TIMEOUT,
            ],
        );
        let run_clock = clock.clone();
        let mut task = tokio::spawn(relay.run_with(ctrl_server, move || run_clock.now()));
        for _ in 0..16 {
            tokio::task::yield_now().await;
            if task.is_finished() {
                break;
            }
        }
        assert!(
            task.is_finished(),
            "relay must stop immediately when commit-point clock crosses deadline"
        );
        assert_eq!(
            Instant::now(),
            start,
            "paused clock must not auto-advance to a later deadline"
        );
        (&mut task).await.unwrap();
        assert_eq!(clock.calls(), 3);
        assert_eq!(
            count.packets.load(Ordering::SeqCst),
            0,
            "datagram read before expiry must not be delivered once expired at commit"
        );
        let mut buf = [0u8; 1];
        assert_eq!(ctrl_client.read(&mut buf).await.unwrap(), 0);
        std::net::UdpSocket::bind(relay_addr).expect("expired relay still holds UDP port");

        // Direct commit-point check: expired admit refuses the packet without binding, renewing,
        // or writing Closed; only wait_recv_or_idle's timer try_expire closes RelayOut.
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let out = RelayOut::new(&sock, Arc::new(NoopAssoc), start);
        let mut assoc = SocksAssoc {
            conn: 1,
            ctx: live.udp.clone(),
            inbound: InboundInfo::new(InboundKind::Socks5),
            lan: LanCheck::Bypass,
            state: AssocState::Pending(ExpectedClient::AnyPort("127.0.0.1".parse().unwrap())),
        };
        let expired = start + ASSOC_IDLE_TIMEOUT;
        let mut packet = PacketBuf::take();
        packet.extend_from_slice(&datagram);
        assert_eq!(
            assoc.admit(
                packet,
                "127.0.0.1:41234".parse().unwrap(),
                &|| expired,
                &out
            ),
            Some(expired)
        );
        assert!(matches!(assoc.state, AssocState::Pending(_)));
        assert_eq!(
            out.deadline(),
            Some(expired),
            "receive-side admit must not write Closed or close tunnel; timer owns expiry"
        );
        assert_eq!(count.packets.load(Ordering::SeqCst), 0);
        assert_eq!(
            wait_recv_or_idle(
                &out,
                &*sock,
                ReadWait::Ready(ReadyWait::initial()),
                Some(expired)
            )
            .await,
            None
        );
        assert_eq!(out.deadline(), None);
    }

    #[tokio::test]
    async fn socks5_udp_associate_returns_0x01_on_cap_and_bind_error_and_recovers() {
        let gate = AssocGate::new(1);
        let live = Arc::new(live_with_gate(
            &ListenSpec::default(),
            Arc::new(Count::default()),
            gate,
        ));
        let creds = CredentialPolicy::from_parts(None, None);
        let req = [5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0];

        // Typed open error preserves Bind(io::Error) via std::error::Error::source.
        let unbindable = Peer {
            src: "203.0.113.2:40000".parse().unwrap(),
            local: "203.0.113.1:7890".parse().unwrap(),
        };
        let err = DedicatedRelay::open(
            &live,
            &unbindable,
            unbindable.local,
            &UdpBindTarget::Socket("0.0.0.0:0".parse().unwrap()),
            Authenticated::Unverified(None),
        )
        .err()
        .expect("unbindable local address must fail");
        let OpenAssocError::Bind(ref inner) = err else {
            panic!("expected OpenAssocError::Bind, got {err:?}");
        };
        let source = err
            .source()
            .expect("OpenAssocError::Bind must expose io::Error via Error::source")
            .downcast_ref::<io::Error>()
            .expect("source must downcast to io::Error");
        assert_eq!(source.kind(), io::ErrorKind::AddrNotAvailable);
        assert!(source.raw_os_error().is_some());
        assert_eq!(source.kind(), inner.kind());
        assert_eq!(source.raw_os_error(), inner.raw_os_error());
        assert_eq!(err.reply_code(), REP_GENERAL_FAILURE);

        let test_permit = || {
            Arc::new(concord_common::quota::Quota::new(1))
                .try_acquire_owned(1)
                .unwrap()
        };

        // Protocol-level bind failure replies 0x01, closes TCP, and frees its permit.
        let (mut client, server) = concord_test_support::tcp_pair().await;
        let permit = test_permit();
        let task = tokio::spawn({
            let live = live.clone();
            async move {
                crate::socks::handle_socks5(
                    &live,
                    server,
                    unbindable,
                    unbindable.local,
                    creds,
                    permit,
                )
                .await
            }
        });
        client.write_all(&req).await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        task.await.unwrap();
        assert_eq!(
            reply,
            [5, 0, 5, REP_GENERAL_FAILURE, 0, 1, 0, 0, 0, 0, 0, 0]
        );

        // First association takes the single permit and succeeds.
        let peer = Peer {
            src: "127.0.0.1:40000".parse().unwrap(),
            local: "127.0.0.1:7890".parse().unwrap(),
        };
        let (mut ctrl1, srv1) = concord_test_support::tcp_pair().await;
        let permit = test_permit();
        let task1 = tokio::spawn({
            let live = live.clone();
            async move {
                crate::socks::handle_socks5(&live, srv1, peer, peer.local, creds, permit).await
            }
        });
        ctrl1.write_all(&req).await.unwrap();
        let mut ok_head = [0u8; 12];
        ctrl1.read_exact(&mut ok_head).await.unwrap();
        assert_eq!(&ok_head[..6], &[5, 0, 5, 0, 0, 1]);

        // Second concurrent association hits CapacityReached -> 0x01 and TCP close.
        assert!(matches!(
            DedicatedRelay::open(
                &live,
                &peer,
                peer.local,
                &UdpBindTarget::Socket("0.0.0.0:0".parse().unwrap()),
                Authenticated::Unverified(None),
            ),
            Err(OpenAssocError::CapacityReached)
        ));
        let (mut ctrl2, srv2) = concord_test_support::tcp_pair().await;
        let permit = test_permit();
        let task2 = tokio::spawn({
            let live = live.clone();
            async move {
                crate::socks::handle_socks5(&live, srv2, peer, peer.local, creds, permit).await
            }
        });
        ctrl2.write_all(&req).await.unwrap();
        let mut capped = Vec::new();
        ctrl2.read_to_end(&mut capped).await.unwrap();
        task2.await.unwrap();
        assert_eq!(
            capped,
            [5, 0, 5, REP_GENERAL_FAILURE, 0, 1, 0, 0, 0, 0, 0, 0]
        );

        // Closing the first association releases its permit so a new association succeeds.
        drop(ctrl1);
        task1.await.unwrap();
        let (mut ctrl3, srv3) = concord_test_support::tcp_pair().await;
        let permit = test_permit();
        let task3 = tokio::spawn({
            let live = live.clone();
            async move {
                crate::socks::handle_socks5(&live, srv3, peer, peer.local, creds, permit).await
            }
        });
        ctrl3.write_all(&req).await.unwrap();
        ctrl3.read_exact(&mut ok_head).await.unwrap();
        assert_eq!(&ok_head[..6], &[5, 0, 5, 0, 0, 1]);
        drop(ctrl3);
        task3.await.unwrap();
    }

    #[tokio::test]
    async fn invalid_packets_do_not_claim_port_or_refresh_while_valid_packets_extend_timeout() {
        let peer = Peer {
            src: "127.0.0.1:40000".parse().unwrap(),
            local: "127.0.0.1:7890".parse().unwrap(),
        };
        let zero = UdpBindTarget::Socket("0.0.0.0:0".parse().unwrap());

        // Part A: same pending association rejects P1 bad packets (observed at the I/O recv boundary),
        // accepts P2 first valid packet, and rejects subsequent P1 valid packet.
        let count = Arc::new(Count::default());
        let gate = AssocGate::new(4);
        let live = live_with_gate(&ListenSpec::default(), count.clone(), gate);
        let (ctrl_client, ctrl_server) = concord_test_support::tcp_pair().await;
        let raw_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = raw_udp.local_addr().unwrap();
        let socket = CountingRecvSocket::new(raw_udp);
        let permit = live.assoc_gate.try_acquire().unwrap();
        let relay = DedicatedRelay {
            assoc: SocksAssoc {
                conn: next_conn(),
                ctx: live.udp.clone(),
                inbound: live.udp.inbound_for(
                    InboundKind::Socks5,
                    Some(peer.local),
                    &Authenticated::Unverified(None).into_client(),
                ),
                lan: LanCheck::Global,
                state: AssocState::Pending(ExpectedClient::AnyPort(peer.src.ip())),
            },
            socket: socket.clone(),
            relay_local: relay_addr,
            _permit: permit,
        };
        let task = tokio::spawn(relay.run_with(ctrl_server, Instant::now));
        let bad_sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let good_sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert_ne!(
            bad_sender.local_addr().unwrap().port(),
            good_sender.local_addr().unwrap().port()
        );
        bad_sender
            .send_to(&[0, 0, 0, 3, 0, 0, 53, b'x'], relay_addr)
            .await
            .unwrap();
        bad_sender
            .send_to(&[0, 0, 1, 1, 8, 8, 8, 8, 0, 53, b'x'], relay_addr)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), socket.wait_recvs(2))
            .await
            .expect("relay did not read P1 invalid datagrams");
        tokio::task::yield_now().await;
        assert_eq!(count.packets.load(Ordering::SeqCst), 0);

        good_sender
            .send_to(&[0, 0, 0, 1, 8, 8, 8, 8, 0, 53, b'x'], relay_addr)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while count.packets.load(Ordering::SeqCst) == 0 {
                count.received.notified().await;
            }
        })
        .await
        .expect("invalid datagram from P1 latched port 0 and blocked valid datagram from P2");
        assert_eq!(count.packets.load(Ordering::SeqCst), 1);

        bad_sender
            .send_to(&[0, 0, 0, 1, 8, 8, 8, 8, 0, 53, b'y'], relay_addr)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), socket.wait_recvs(4))
            .await
            .expect("relay did not read subsequent packet from P1");
        tokio::task::yield_now().await;
        assert_eq!(count.packets.load(Ordering::SeqCst), 1);
        drop(ctrl_client);
        task.await.unwrap();
        drop(socket);

        // Part B: invalid datagrams at t=200s (observed at the I/O recv boundary with timeout)
        // must not extend the initial 300s deadline.
        let count = Arc::new(Count::default());
        let gate = AssocGate::new(4);
        let live = live_with_gate(&ListenSpec::default(), count.clone(), gate);
        let (mut ctrl_client, ctrl_server) = concord_test_support::tcp_pair().await;
        let raw_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = raw_udp.local_addr().unwrap();
        let socket = CountingRecvSocket::new(raw_udp);
        let permit = live.assoc_gate.try_acquire().unwrap();
        let relay = DedicatedRelay {
            assoc: SocksAssoc {
                conn: next_conn(),
                ctx: live.udp.clone(),
                inbound: live.udp.inbound_for(
                    InboundKind::Socks5,
                    Some(peer.local),
                    &Authenticated::Unverified(None).into_client(),
                ),
                lan: LanCheck::Global,
                state: AssocState::Pending(ExpectedClient::AnyPort(peer.src.ip())),
            },
            socket: socket.clone(),
            relay_local: relay_addr,
            _permit: permit,
        };
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let start = Instant::now();
        let clock = StepClock::new(start, vec![Duration::ZERO, Duration::from_secs(200)]);
        let run_clock = clock.clone();
        let mut task = tokio::spawn(relay.run_with(ctrl_server, move || run_clock.now()));
        sender
            .send_to(&[0, 0, 0, 3, 0, 0, 53, b'x'], relay_addr)
            .await
            .unwrap();
        sender
            .send_to(&[0, 0, 1, 1, 8, 8, 8, 8, 0, 53, b'x'], relay_addr)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), socket.wait_recvs(2))
            .await
            .expect("relay did not read invalid datagrams at t=200s");
        tokio::task::yield_now().await;
        assert_eq!(count.packets.load(Ordering::SeqCst), 0);

        tokio::time::pause();
        // Alive 1ms before 300s, expired at exact 300s (catches both early expiry and any bad-packet renewal).
        let just_before_300 = (start + ASSOC_IDLE_TIMEOUT - Duration::from_millis(1))
            .saturating_duration_since(Instant::now());
        tokio::time::advance(just_before_300).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            !task.is_finished(),
            "relay must still be alive 1ms before initial 300s deadline"
        );
        let to_exact_300 = (start + ASSOC_IDLE_TIMEOUT).saturating_duration_since(Instant::now());
        tokio::time::advance(to_exact_300).await;
        let at_expiry = Instant::now();
        assert_eq!(at_expiry, start + ASSOC_IDLE_TIMEOUT);
        for _ in 0..16 {
            tokio::task::yield_now().await;
            if task.is_finished() {
                break;
            }
        }
        assert!(task.is_finished(), "relay must expire at exact 300s mark");
        assert_eq!(Instant::now(), at_expiry);
        (&mut task).await.unwrap();
        drop(socket);
        let mut buf = [0u8; 1];
        assert_eq!(ctrl_client.read(&mut buf).await.unwrap(), 0);
        std::net::UdpSocket::bind(relay_addr).expect("timed-out relay still holds UDP port");
        tokio::time::resume();

        // Part C: a valid datagram at t=200s must extend the deadline to exact 500s (alive at 500s-1ms, done at 500s).
        let (mut ctrl_client, ctrl_server) = concord_test_support::tcp_pair().await;
        let relay = DedicatedRelay::open(
            &live,
            &peer,
            peer.local,
            &zero,
            Authenticated::Unverified(None),
        )
        .unwrap();
        let relay_addr = relay.relay_local;
        let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let start = Instant::now();
        let clock = StepClock::new(start, vec![Duration::ZERO, Duration::from_secs(200)]);
        let run_clock = clock.clone();
        let mut task = tokio::spawn(relay.run_with(ctrl_server, move || run_clock.now()));
        udp_client
            .send_to(&[0, 0, 0, 1, 8, 8, 8, 8, 0, 53, b'x'], relay_addr)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while count.packets.load(Ordering::SeqCst) == 0 {
                count.received.notified().await;
            }
        })
        .await
        .expect("relay did not deliver valid datagram at t=200s");

        tokio::time::pause();
        let extended_deadline = start + Duration::from_secs(200) + ASSOC_IDLE_TIMEOUT;
        let just_before_500 = (extended_deadline - Duration::from_millis(1))
            .saturating_duration_since(Instant::now());
        tokio::time::advance(just_before_500).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            !task.is_finished(),
            "valid datagram must keep relay alive until 1ms before extended 500s deadline"
        );
        let to_exact_500 = extended_deadline.saturating_duration_since(Instant::now());
        tokio::time::advance(to_exact_500).await;
        let at_extended_expiry = Instant::now();
        assert_eq!(at_extended_expiry, extended_deadline);
        for _ in 0..16 {
            tokio::task::yield_now().await;
            if task.is_finished() {
                break;
            }
        }
        assert!(
            task.is_finished(),
            "relay must expire at exact extended 500s mark"
        );
        assert_eq!(Instant::now(), at_extended_expiry);
        (&mut task).await.unwrap();
        assert_eq!(ctrl_client.read(&mut buf).await.unwrap(), 0);
        std::net::UdpSocket::bind(relay_addr).expect("idle-expired relay still holds UDP port");
    }

    #[test]
    fn declared_endpoint_policy_enforces_atyp_multicast_reload_and_lan_rules() {
        let v4_peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let v6_peer: SocketAddr = "[::1]:50000".parse().unwrap();
        let lan_peer: SocketAddr = "192.168.1.10:50000".parse().unwrap();
        let sock = |s: &str| UdpBindTarget::Socket(s.parse().unwrap());
        let unverified = Authenticated::Unverified(None);
        let verified = Authenticated::VerifiedUser(Some(Arc::from("alice")));
        let host = Authenticated::Host;

        let policy_with_skip = Policy::from_spec(&ListenSpec {
            lan_disallowed_ips: vec!["192.168.1.99/32".parse().unwrap()],
            authentication: vec![("alice".into(), "pw".into())],
            skip_auth: vec!["192.168.1.10/32".parse().unwrap()],
            ..Default::default()
        });
        let policy_after_reload = Policy::from_spec(&ListenSpec {
            lan_disallowed_ips: vec!["192.168.1.99/32".parse().unwrap()],
            authentication: vec![("alice".into(), "pw".into())],
            skip_auth: Vec::new(),
            ..Default::default()
        });

        assert!(matches!(
            resolve_declared_endpoint(
                v4_peer,
                IpFamily::V4,
                &UdpBindTarget::UnsupportedAtyp,
                &unverified,
                LanCheck::Global,
                &policy_with_skip,
            ),
            Err(OpenAssocError::UnsupportedEndpoint)
        ));
        assert_eq!(
            resolve_declared_endpoint(
                v4_peer,
                IpFamily::V4,
                &sock("[::1]:0"),
                &unverified,
                LanCheck::Global,
                &policy_with_skip,
            )
            .unwrap(),
            ExpectedClient::AnyPort(v4_peer.ip())
        );
        assert_eq!(
            resolve_declared_endpoint(
                v6_peer,
                IpFamily::V6,
                &sock("127.0.0.1:0"),
                &unverified,
                LanCheck::Global,
                &policy_with_skip,
            )
            .unwrap(),
            ExpectedClient::AnyPort(v6_peer.ip())
        );
        for (peer, family, target) in [
            (v4_peer, IpFamily::V4, sock("[2001:db8::1]:0")),
            (v4_peer, IpFamily::V4, sock("[::1]:5353")),
            (lan_peer, IpFamily::V4, sock("[::1]:0")),
        ] {
            assert!(matches!(
                resolve_declared_endpoint(
                    peer,
                    family,
                    &target,
                    &unverified,
                    LanCheck::Global,
                    &policy_with_skip,
                ),
                Err(OpenAssocError::UnsupportedEndpoint)
            ));
        }
        for (peer, family, target) in [
            (v4_peer, IpFamily::V4, sock("224.0.0.1:5353")),
            (v4_peer, IpFamily::V4, sock("255.255.255.255:5353")),
            (v4_peer, IpFamily::V4, sock("[::ffff:224.0.0.1]:5353")),
            (v4_peer, IpFamily::V4, sock("[::ffff:255.255.255.255]:5353")),
            (v6_peer, IpFamily::V6, sock("[ff02::1]:5353")),
        ] {
            assert!(
                matches!(
                    resolve_declared_endpoint(
                        peer,
                        family,
                        &target,
                        &verified,
                        LanCheck::Global,
                        &policy_after_reload,
                    ),
                    Err(OpenAssocError::NotAllowed)
                ),
                "{target:?}"
            );
        }
        assert!(matches!(
            resolve_declared_endpoint(
                lan_peer,
                IpFamily::V4,
                &sock("192.168.1.99:5353"),
                &verified,
                LanCheck::Global,
                &policy_with_skip,
            ),
            Err(OpenAssocError::NotAllowed)
        ));
        assert!(matches!(
            resolve_declared_endpoint(
                v4_peer,
                IpFamily::V4,
                &sock("192.168.1.20:5353"),
                &host,
                LanCheck::Global,
                &policy_with_skip,
            ),
            Err(OpenAssocError::NotAllowed)
        ));
        assert_eq!(
            resolve_declared_endpoint(
                v4_peer,
                IpFamily::V4,
                &sock("127.0.0.2:5353"),
                &host,
                LanCheck::Global,
                &policy_with_skip,
            )
            .unwrap(),
            ExpectedClient::Exact {
                ip: "127.0.0.2".parse().unwrap(),
                port: 5353,
            }
        );
        assert!(matches!(
            resolve_declared_endpoint(
                lan_peer,
                IpFamily::V4,
                &sock("192.168.1.20:5353"),
                &unverified,
                LanCheck::Global,
                &policy_after_reload,
            ),
            Err(OpenAssocError::NotAllowed)
        ));
        assert_eq!(
            resolve_declared_endpoint(
                lan_peer,
                IpFamily::V4,
                &sock("192.168.1.20:5353"),
                &verified,
                LanCheck::Global,
                &policy_after_reload,
            )
            .unwrap(),
            ExpectedClient::Exact {
                ip: "192.168.1.20".parse().unwrap(),
                port: 5353,
            }
        );
    }

    #[tokio::test]
    async fn relay_out_stop_closes_tunnel_assoc_before_done_becomes_visible() {
        struct OrderProbe {
            closed: AtomicBool,
            close_calls: AtomicUsize,
            done_was_cancelled_during_close: AtomicBool,
            done: Mutex<Option<CancellationToken>>,
        }

        impl UdpAssoc for OrderProbe {
            fn handle(
                &self,
                _flow: UdpFlow<'_>,
                _payload: UdpPayload<'_>,
                _reply: &Arc<dyn UdpReply>,
            ) {
            }

            fn close(&self) {
                self.close_calls.fetch_add(1, Ordering::SeqCst);
                let cancelled = lock(&self.done)
                    .as_ref()
                    .is_some_and(CancellationToken::is_cancelled);
                self.done_was_cancelled_during_close
                    .store(cancelled, Ordering::SeqCst);
                self.closed.store(true, Ordering::SeqCst);
            }
        }

        let probe = Arc::new(OrderProbe {
            closed: AtomicBool::new(false),
            close_calls: AtomicUsize::new(0),
            done_was_cancelled_during_close: AtomicBool::new(false),
            done: Mutex::new(None),
        });
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let out = RelayOut::new(&socket, probe.clone(), Instant::now());
        *lock(&probe.done) = Some(out.done.clone());

        let seen_closed_at_done = Arc::new(AtomicBool::new(false));
        let watcher = tokio::spawn({
            let done = out.done.clone();
            let probe = probe.clone();
            let seen = seen_closed_at_done.clone();
            async move {
                done.cancelled().await;
                seen.store(probe.closed.load(Ordering::SeqCst), Ordering::SeqCst);
            }
        });
        tokio::task::yield_now().await;

        out.stop();
        // Repeated stop() calls are idempotent and must not close twice.
        out.stop();
        watcher.await.unwrap();

        assert_eq!(probe.close_calls.load(Ordering::SeqCst), 1);
        assert!(
            !probe.done_was_cancelled_during_close.load(Ordering::SeqCst),
            "tunnel_assoc.close() must run before done.cancel()"
        );
        assert!(
            seen_closed_at_done.load(Ordering::SeqCst),
            "external done wakeup must observe tunnel_assoc already closed"
        );
    }

    #[tokio::test]
    async fn downlink_replies_renew_idle_timeout_while_errors_and_pending_do_not() {
        struct CaptureReply {
            reply: Mutex<Option<Arc<dyn UdpReply>>>,
            got_reply: Notify,
            closed: AtomicBool,
        }

        struct CaptureAssoc(Arc<CaptureReply>);

        impl UdpAssoc for CaptureAssoc {
            fn handle(
                &self,
                _flow: UdpFlow<'_>,
                _payload: UdpPayload<'_>,
                reply: &Arc<dyn UdpReply>,
            ) {
                *lock(&self.0.reply) = Some(reply.clone());
                self.0.got_reply.notify_waiters();
            }

            fn close(&self) {
                self.0.closed.store(true, Ordering::SeqCst);
            }
        }

        struct CaptureHandler(Arc<CaptureReply>);

        impl FlowHandler for CaptureHandler {
            fn handle_tcp(&self, _: concord_common::FlowMeta, _: concord_common::BoxStream) {}
            fn handle_udp(&self, _: UdpFlow<'_>, _: UdpPayload<'_>, _: &Arc<dyn UdpReply>) {}
            fn open_udp_assoc(&self) -> Option<Arc<dyn UdpAssoc>> {
                Some(Arc::new(CaptureAssoc(self.0.clone())))
            }
        }

        let captured = Arc::new(CaptureReply {
            reply: Mutex::new(None),
            got_reply: Notify::new(),
            closed: AtomicBool::new(false),
        });
        let gate = AssocGate::new(4);
        let live = live_with_gate(
            &ListenSpec::default(),
            Arc::new(CaptureHandler(captured.clone())),
            gate,
        );
        let peer = Peer {
            src: "127.0.0.1:40000".parse().unwrap(),
            local: "127.0.0.1:7890".parse().unwrap(),
        };
        let zero = UdpBindTarget::Socket("0.0.0.0:0".parse().unwrap());
        let (mut ctrl_client, ctrl_server) = concord_test_support::tcp_pair().await;
        let relay = DedicatedRelay::open(
            &live,
            &peer,
            peer.local,
            &zero,
            Authenticated::Unverified(None),
        )
        .unwrap();
        let relay_addr = relay.relay_local;
        let client_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        client_udp
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        // 1. Deliver ONE uplink packet before pausing Tokio's clock so kernel delivery never
        //    parks the runtime and triggers paused-clock auto-advance; send no further uplinks.
        let uplink = [0, 0, 0, 1, 8, 8, 8, 8, 0, 53, b'q'];
        client_udp.send_to(&uplink, relay_addr).unwrap();
        relay.socket.readable().await.unwrap();

        tokio::time::pause();
        let t0 = Instant::now();
        let got_reply = captured.got_reply.notified();
        tokio::pin!(got_reply);
        let mut task = tokio::spawn(relay.run_with(ctrl_server, Instant::now));
        while lock(&captured.reply).is_none() {
            got_reply.as_mut().await;
            got_reply.set(captured.got_reply.notified());
        }
        let reply = lock(&captured.reply).clone().unwrap();
        let src = Address::Socket("8.8.8.8:53".parse().unwrap());
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // 2. At t = 200 s (no further uplinks), a successful downlink reply must extend expiry to 500 s.
        tokio::time::advance(Duration::from_secs(200)).await;
        assert_eq!(Instant::now(), t0 + Duration::from_secs(200));
        assert!(matches!(
            reply.poll_write_back(&mut cx, b"r1", &src),
            Poll::Ready(Ok(()))
        ));
        let mut buf = [0u8; 64];
        let (n, _) = client_udp.recv_from(&mut buf).unwrap();
        assert!(buf[..n].ends_with(b"r1"));

        // 3. Advance to t = 350 s (past the original 300 s uplink deadline): relay must still be
        //    alive and a second downlink reply must extend expiry to 650 s.
        tokio::time::advance(Duration::from_secs(150)).await;
        assert_eq!(Instant::now(), t0 + Duration::from_secs(350));
        assert!(
            !task.is_finished(),
            "downlink-only session must stay alive past 300 s after t = 200 s reply"
        );
        assert!(matches!(
            reply.poll_write_back(&mut cx, b"r2", &src),
            Poll::Ready(Ok(()))
        ));
        let (n, _) = client_udp.recv_from(&mut buf).unwrap();
        assert!(buf[..n].ends_with(b"r2"));

        // 4. Stay alive 1 ms before 650 s, then expire cleanly at 650 s + 1 ms and close tunnel_assoc.
        tokio::time::advance(ASSOC_IDLE_TIMEOUT - Duration::from_millis(1)).await;
        assert_eq!(
            Instant::now(),
            t0 + Duration::from_secs(350) + ASSOC_IDLE_TIMEOUT - Duration::from_millis(1)
        );
        assert!(
            !task.is_finished(),
            "association must stay alive until 300 s after last downlink reply"
        );
        tokio::time::advance(Duration::from_millis(2)).await;
        (&mut task).await.unwrap();
        assert_eq!(
            Instant::now(),
            t0 + Duration::from_secs(350) + ASSOC_IDLE_TIMEOUT + Duration::from_millis(1)
        );
        assert!(captured.closed.load(Ordering::SeqCst));
        let mut eof = [0u8; 1];
        tokio::time::resume();
        assert_eq!(ctrl_client.read(&mut eof).await.unwrap(), 0);
        tokio::time::pause();
        let err = match reply.poll_write_back(&mut cx, b"late", &src) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected BrokenPipe after expiry, got {other:?}"),
        };
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

        // 5. Pending (WouldBlock) and Err downlink sends must NOT renew the deadline, and a late
        //    send at or after the deadline must be rejected with BrokenPipe without touching socket.
        struct ScriptedSend {
            results: Mutex<std::collections::VecDeque<io::Result<usize>>>,
        }
        impl DatagramSend for ScriptedSend {
            fn try_send_to(&self, _data: &[u8], _target: SocketAddr) -> io::Result<usize> {
                lock(&self.results).pop_front().expect("scripted result")
            }
        }
        let scripted = Arc::new(ScriptedSend {
            results: Mutex::new(std::collections::VecDeque::from([
                Err(io::Error::from(io::ErrorKind::WouldBlock)),
                Err(io::Error::from(io::ErrorKind::NetworkUnreachable)),
                Ok(16),
            ])),
        });
        let start = Instant::now();
        let out = RelayOut::new(&scripted, Arc::new(NoopAssoc), start);
        let scripted_reply = SocksUdpReply {
            out: Arc::downgrade(&out),
            client: "127.0.0.1:41234".parse().unwrap(),
        };

        tokio::time::advance(Duration::from_secs(200)).await;
        assert!(matches!(
            scripted_reply.poll_write_back(&mut cx, b"p", &src),
            Poll::Pending
        ));
        assert_eq!(
            out.deadline(),
            Some(start + ASSOC_IDLE_TIMEOUT),
            "WouldBlock/Pending must not renew idle deadline"
        );

        tokio::time::advance(Duration::from_secs(50)).await;
        assert!(matches!(
            scripted_reply.poll_write_back(&mut cx, b"e", &src),
            Poll::Ready(Err(_))
        ));
        assert_eq!(
            out.deadline(),
            Some(start + ASSOC_IDLE_TIMEOUT),
            "send error must not renew idle deadline"
        );

        // At exact expiry (start + 300 s), send admission is refused with BrokenPipe before try_send_to.
        tokio::time::advance(Duration::from_secs(50)).await;
        let late_err = match scripted_reply.poll_write_back(&mut cx, b"late", &src) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected BrokenPipe at exact expiry, got {other:?}"),
        };
        assert_eq!(late_err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(
            lock(&scripted.results).len(),
            1,
            "expired poll_send must not invoke socket.try_send_to"
        );

        // 6a. Post-send timestamp test: Sender 1 enters poll_send at t = 200 s and pauses inside
        //     try_send_to while paused time advances to t = 280 s; with no second sender, the
        //     committed deadline must reflect post-send t = 280 s (580 s), not pre-send 200 s (500 s).
        struct BarrierSend {
            entered: std::sync::Barrier,
            release: std::sync::Barrier,
            first_blocked: AtomicBool,
        }
        impl DatagramSend for BarrierSend {
            fn try_send_to(&self, data: &[u8], _target: SocketAddr) -> io::Result<usize> {
                if !self.first_blocked.swap(true, Ordering::SeqCst) {
                    self.entered.wait();
                    self.release.wait();
                }
                Ok(data.len())
            }
        }
        let handle = tokio::runtime::Handle::current();
        let ts_sock = Arc::new(BarrierSend {
            entered: std::sync::Barrier::new(2),
            release: std::sync::Barrier::new(2),
            first_blocked: AtomicBool::new(false),
        });
        let ts_start = Instant::now();
        let ts_out = RelayOut::new(&ts_sock, Arc::new(NoopAssoc), ts_start);
        tokio::time::advance(Duration::from_secs(200)).await;
        let ts_send_out = ts_out.clone();
        let h0 = handle.clone();
        let ts_sender = std::thread::spawn(move || {
            let _guard = h0.enter();
            let w = Waker::noop();
            let mut cx = Context::from_waker(w);
            ts_send_out.poll_send(&mut cx, b"ts", "127.0.0.1:41234".parse().unwrap())
        });
        ts_sock.entered.wait();
        tokio::time::advance(Duration::from_secs(80)).await;
        let ts_after_send = Instant::now();
        ts_sock.release.wait();
        assert!(matches!(ts_sender.join().unwrap(), Poll::Ready(Ok(()))));
        assert_eq!(
            ts_out.deadline(),
            Some(ts_after_send + ASSOC_IDLE_TIMEOUT),
            "downlink renewal must use post-send timestamp (580 s), not pre-send timestamp (500 s)"
        );

        // 6b. Causal concurrency test (paused clock):
        //     Sender 1 enters poll_send at t = 200 s and pauses inside try_send_to while paused
        //     time advances to t = 300 s (old_deadline). While Sender 1 holds lock(state), BOTH
        //     try_expire(300 s) and Sender 2 (poll_send at 300 s) block on the same lock; once
        //     Sender 1 completes, try_expire returns false and Sender 2 succeeds without BrokenPipe.
        let barrier_sock = Arc::new(BarrierSend {
            entered: std::sync::Barrier::new(2),
            release: std::sync::Barrier::new(2),
            first_blocked: AtomicBool::new(false),
        });
        let race_start = Instant::now();
        let old_deadline = race_start + ASSOC_IDLE_TIMEOUT;
        let race_out = RelayOut::new(&barrier_sock, Arc::new(NoopAssoc), race_start);
        tokio::time::advance(Duration::from_secs(200)).await;

        let send1_out = race_out.clone();
        let h1 = handle.clone();
        let sender1 = std::thread::spawn(move || {
            let _guard = h1.enter();
            let w = Waker::noop();
            let mut cx = Context::from_waker(w);
            send1_out.poll_send(&mut cx, b"s1", "127.0.0.1:41234".parse().unwrap())
        });
        barrier_sock.entered.wait();
        // Advance paused clock to exact old_deadline (t = 300 s) while Sender 1 is inside try_send_to.
        tokio::time::advance(Duration::from_secs(100)).await;
        assert_eq!(Instant::now(), old_deadline);
        assert!(race_out.state.try_lock().is_err());

        let exp_out = race_out.clone();
        let exp_thread = std::thread::spawn(move || exp_out.try_expire(old_deadline));
        let send2_out = race_out.clone();
        let h2 = handle.clone();
        let sender2 = std::thread::spawn(move || {
            let _guard = h2.enter();
            let w = Waker::noop();
            let mut cx = Context::from_waker(w);
            send2_out.poll_send(&mut cx, b"s2", "127.0.0.1:41234".parse().unwrap())
        });

        barrier_sock.release.wait();
        assert!(matches!(sender1.join().unwrap(), Poll::Ready(Ok(()))));
        assert!(
            !exp_thread.join().unwrap(),
            "try_expire must observe in-flight poll_send renewal and leave association open"
        );
        assert!(
            matches!(sender2.join().unwrap(), Poll::Ready(Ok(()))),
            "concurrent poll_send arriving at old_deadline must observe Sender 1's renewal, never BrokenPipe"
        );
        assert_eq!(race_out.deadline(), Some(old_deadline + ASSOC_IDLE_TIMEOUT),);

        // 7. Recv-loop exit path causal test: while poll_send is in flight inside try_send_to
        //    and paused time reaches old_deadline, drive_recv_loop runs its batch expiry check
        //    (try_expire), waits on lock(state), observes the renewed deadline once poll_send
        //    commits, stays alive, and delivers the ready uplink datagram instead of exiting.
        struct RecvRaceSocket {
            readable_entered: AtomicBool,
            allow_readable: Notify,
            entered_send: std::sync::Barrier,
            release_send: std::sync::Barrier,
            delivered_once: AtomicBool,
            client: SocketAddr,
        }
        impl DatagramSend for RecvRaceSocket {
            fn try_send_to(&self, data: &[u8], _target: SocketAddr) -> io::Result<usize> {
                self.entered_send.wait();
                self.release_send.wait();
                Ok(data.len())
            }
        }
        impl RelaySocket for RecvRaceSocket {
            async fn readable(&self) -> io::Result<()> {
                if self.delivered_once.load(Ordering::SeqCst) {
                    return std::future::pending().await;
                }
                let notified = self.allow_readable.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                self.readable_entered.store(true, Ordering::SeqCst);
                notified.await;
                Ok(())
            }
            async fn writable(&self) -> io::Result<()> {
                std::future::pending().await
            }
            fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
                if self.delivered_once.swap(true, Ordering::SeqCst) {
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                let dgram = [0, 0, 0, 1, 8, 8, 8, 8, 0, 53, b'u'];
                buf[..dgram.len()].copy_from_slice(&dgram);
                Ok((dgram.len(), self.client))
            }
        }
        let recv_count = Arc::new(Count::default());
        let recv_live = live_with_gate(
            &ListenSpec::default(),
            recv_count.clone(),
            AssocGate::new(4),
        );
        let recv_sock = Arc::new(RecvRaceSocket {
            readable_entered: AtomicBool::new(false),
            allow_readable: Notify::new(),
            entered_send: std::sync::Barrier::new(2),
            release_send: std::sync::Barrier::new(2),
            delivered_once: AtomicBool::new(false),
            client: "127.0.0.1:41234".parse().unwrap(),
        });
        let recv_start = Instant::now();
        let recv_old_deadline = recv_start + ASSOC_IDLE_TIMEOUT;
        let recv_out = RelayOut::new(
            &recv_sock,
            open_assoc(recv_live.udp.snapshot.handler.clone()),
            recv_start,
        );

        let clock_entered = Arc::new(AtomicBool::new(false));
        let clock_entered_flag = clock_entered.clone();
        let recv_out_task = recv_out.clone();
        let recv_sock_task = recv_sock.clone();
        let mut recv_assoc = SocksAssoc {
            conn: next_conn(),
            ctx: recv_live.udp.clone(),
            inbound: InboundInfo::new(InboundKind::Socks5),
            lan: LanCheck::Bypass,
            state: AssocState::Pending(ExpectedClient::AnyPort(peer.src.ip())),
        };
        let recv_task = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            rt.block_on(until_cancelled(
                &recv_out_task.done,
                drive_recv_loop(&mut recv_assoc, &recv_out_task, &*recv_sock_task, &|| {
                    clock_entered_flag.store(true, Ordering::SeqCst);
                    recv_old_deadline
                }),
            ));
        });
        while !recv_sock.readable_entered.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }

        tokio::time::advance(Duration::from_secs(200)).await;
        let recv_sender_out = recv_out.clone();
        let h3 = handle.clone();
        let recv_sender = std::thread::spawn(move || {
            let _guard = h3.enter();
            let w = Waker::noop();
            let mut cx = Context::from_waker(w);
            recv_sender_out.poll_send(&mut cx, b"dn", "127.0.0.1:41234".parse().unwrap())
        });
        recv_sock.entered_send.wait();
        tokio::time::advance(Duration::from_secs(100)).await;
        assert_eq!(Instant::now(), recv_old_deadline);

        recv_sock.allow_readable.notify_one();
        while !clock_entered.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        recv_sock.release_send.wait();
        assert!(matches!(recv_sender.join().unwrap(), Poll::Ready(Ok(()))));

        tokio::select! {
            () = async {
                let notified = recv_count.received.notified();
                tokio::pin!(notified);
                while recv_count.packets.load(Ordering::SeqCst) == 0 {
                    notified.as_mut().await;
                    notified.set(recv_count.received.notified());
                }
            } => {}
            () = recv_out.done.cancelled() => {
                panic!("drive_recv_loop closed association on stale deadline instead of observing in-flight renewal");
            }
        }
        assert_eq!(
            recv_out.deadline(),
            Some(recv_old_deadline + ASSOC_IDLE_TIMEOUT)
        );
        recv_out.stop();
        recv_task.join().unwrap();
    }
}
