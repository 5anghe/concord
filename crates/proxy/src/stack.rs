//! The user-space IP stack a tunnel runs its connections on. What is `pub` here is what a crate
//! that joins a network builds its own tunnel from; the rest serves the outbounds in this crate.

pub mod dns;
mod egress;
mod session;
mod stream;
use egress::TxState;
pub use egress::{OUTBOUND_QUEUE, Outbound, StackRecv, TAILSCALE_MTU};
pub use session::{SessionTunnel, StackSession};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
pub use stream::IpStream;

use concord_common::{Stream, Tasks};
use concord_netstack::frag::Reassembler;
use concord_netstack::wire::{
    BuildError, IpView, L4Checksum, L4Kind, Parsed, build_echo_reply, build_udp, parse_packet,
    parse_udp,
};
use concord_netstack::{
    Admit, Egress, Gather, NetReadHalf, NetStream, NetWriteHalf, TcpConfig, TcpStack,
};
use gotatun::packet::{Ip, Packet};
use gotatun::tun::{IpSend, MtuWatcher};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;

use crate::util::lock;

pub use concord_netstack::Congestion;

#[cfg(test)]
mod serve;
#[cfg(test)]
mod tests;

const UDP_RECEIVE_CAPACITY: usize = 212_992;
const RX_BATCH: usize = 64;
const EPHEMERAL_START: u16 = 32768;
const EPHEMERAL_END: u16 = 60999;

pub struct StackConfig {
    pub addrs: Vec<IpAddr>,
    pub mtu: usize,
    pub gso: bool,
}

/// Exclusive pull-based batch packet source owned by one `Stack` driver (`Send + !Sync`),
/// avoiding an intermediate relay task and enforcing single-consumer ownership across stack swaps.
pub(crate) trait DirectRx: Send + 'static {
    /// Discards stale batches and opens the source for this driver.
    fn open(&mut self);
    /// Stops accepting incoming batches and wakes any blocked producer.
    fn close(&mut self);
    /// Drains ready batches. Each `visit` slice stays valid until `visit` returns so `Gather` can
    /// coalesce writes across the whole batch before buffers are recycled.
    fn drain_batches(&mut self, visit: &mut dyn FnMut(&[&[u8]]));
    /// Returns the wakeup handle signaled when the producer wakes a parked driver.
    fn wake(&self) -> Arc<Notify>;
    /// Called before `drive_loop` parks; returns `true` if packets arrived concurrently so the
    /// loop must drain again instead of sleeping.
    fn prepare_park(&mut self) -> bool {
        false
    }
    /// Called after `drive_loop` wakes from parking.
    fn unpark(&mut self) {}
}

#[derive(Default)]
struct UdpSlot {
    queue: VecDeque<(SocketAddr, Vec<u8>)>,
    queued_bytes: usize,
    waker: Option<Waker>,
}

fn datagram_cost(data: &[u8]) -> usize {
    data.len() + size_of::<(SocketAddr, Vec<u8>)>()
}

struct Inner {
    tcp: TcpStack,
    udp: HashMap<u16, UdpSlot>,
    listeners: HashMap<u16, mpsc::UnboundedSender<NetStream>>,
    fragments: Reassembler,
    v4: Option<IpAddr>,
    v6: Option<IpAddr>,
    rx: VecDeque<Packet>,
    tx: TxState,
    next_port: u16,
    send_wakers: Vec<Waker>,
}

impl Inner {
    fn local_for(&self, remote: IpAddr) -> io::Result<IpAddr> {
        let local = if remote.is_ipv4() { self.v4 } else { self.v6 };
        local.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no route inside the tunnel",
            )
        })
    }

    fn port(&mut self) -> u16 {
        let port = self.next_port;
        self.next_port = if port >= EPHEMERAL_END {
            EPHEMERAL_START
        } else {
            port + 1
        };
        port
    }

    fn feed_packets<'a>(&mut self, packets: impl Iterator<Item = &'a [u8]>, whole: &mut Vec<u8>) {
        let mut gather = Gather::default();
        let mut now = self.tcp.now();
        self.tcp.set_batch_now(Some(now));
        for (index, packet) in packets.enumerate() {
            if index > 0 && index % RX_BATCH == 0 {
                now = self.tcp.now();
                self.tcp.set_batch_now(Some(now));
            }
            match parse_packet(packet) {
                Ok(Parsed::Packet(view)) => self.dispatch(&view, &mut gather),
                Ok(Parsed::Fragment(frag)) => {
                    self.tcp.flush(&mut gather);
                    if self.fragments.push(&frag, now, whole)
                        && let Ok(Parsed::Packet(view)) = parse_packet(whole)
                    {
                        let mut own = Gather::default();
                        self.dispatch(&view, &mut own);
                        self.tcp.flush(&mut own);
                    }
                }
                Err(_) => {}
            }
        }
        self.tcp.set_batch_now(None);
        self.tcp.flush(&mut gather);
    }

    fn handle_rx(&mut self, direct: Option<&mut dyn DirectRx>) {
        let mut whole = Vec::new();
        if !self.rx.is_empty() {
            let mut packets = std::mem::take(&mut self.rx);
            self.feed_packets(packets.iter().map(Packet::as_ref), &mut whole);
            packets.clear();
            self.rx = packets;
        }
        if let Some(source) = direct {
            source.drain_batches(&mut |slices| {
                self.feed_packets(slices.iter().copied(), &mut whole);
            });
        }
    }

    fn dispatch<'a>(&mut self, view: &IpView<'a>, gather: &mut Gather<'a>) {
        match view.kind {
            L4Kind::Tcp => {
                let listeners = &self.listeners;
                let mut out = self.tx.out();
                self.tcp.input_gathered(
                    view.src,
                    view.dst,
                    view.l4,
                    &mut out,
                    |_, local| {
                        if listeners.contains_key(&local.port()) {
                            Admit::Accept(u32::from(local.port()))
                        } else {
                            Admit::Reject
                        }
                    },
                    gather,
                );
            }
            L4Kind::Udp => {
                if let Ok(udp) = parse_udp(view)
                    && let Some(slot) = self.udp.get_mut(&udp.dst_port)
                    && slot.queued_bytes < UDP_RECEIVE_CAPACITY
                {
                    let from = SocketAddr::new(view.src, udp.src_port);
                    slot.queued_bytes += datagram_cost(udp.payload);
                    slot.queue.push_back((from, udp.payload.to_vec()));
                    if let Some(waker) = slot.waker.take() {
                        waker.wake();
                    }
                }
            }
            // Pings to the stack's own address, as the peer's `ping` of this node expects.
            L4Kind::Icmp if [self.v4, self.v6].contains(&Some(view.dst)) => {
                self.tx.out().send(&mut |buf| build_echo_reply(buf, view));
            }
            L4Kind::Icmp => {}
        }
    }

    fn poll_tcp(&mut self) -> Option<Instant> {
        let mut out = self.tx.out();
        let next = self.tcp.poll(&mut out);
        while let Some(accepted) = self.tcp.take_accepted() {
            let port = u16::try_from(accepted.tag).unwrap_or_default();
            if let Some(listener) = self.listeners.get(&port) {
                let _ = listener.send(accepted.stream);
            }
        }
        next.map(|at| self.tcp.instant_at(at))
    }

    fn drain(&mut self, out: &mpsc::Sender<Outbound>, channel_units: &AtomicUsize) {
        while let Some(front) = self.tx.queue.front() {
            let units = front.units();
            if self.tx.gso {
                let queued = channel_units.load(Ordering::Acquire);
                if queued > 0 && queued + units > OUTBOUND_QUEUE {
                    break;
                }
            }
            let Some(packet) = self.tx.pop() else {
                break;
            };
            match out.try_send(packet) {
                Ok(()) => {
                    if self.tx.gso {
                        channel_units.fetch_add(units, Ordering::Release);
                    }
                }
                Err(mpsc::error::TrySendError::Full(packet)) => {
                    self.tx.push_front(packet);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => break,
            }
        }
        if self.tx.has_room() {
            for waker in self.send_wakers.drain(..) {
                waker.wake();
            }
        }
    }
}

pub struct Stack {
    inner: Mutex<Inner>,
    wake: Arc<Notify>,
    rx_space: Arc<Notify>,
    tx_space: Arc<Notify>,
    channel_units: Arc<AtomicUsize>,
    gso: bool,
    active: AtomicUsize,
}

struct NotifyWake(Arc<Notify>);

impl Wake for NotifyWake {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.notify_one();
    }
}

#[derive(Clone)]
pub struct StackDriver {
    stop: CancellationToken,
    finished: Arc<AtomicBool>,
}

impl StackDriver {
    pub fn stop(&self) {
        self.stop.cancel();
    }

    pub fn is_finished(&self) -> bool {
        self.finished.load(Ordering::Acquire)
    }
}

/// Receives the exclusive `DirectRx` back once `Stack`'s driver exits and closes it.
pub(crate) type RxReturn = oneshot::Receiver<Option<Box<dyn DirectRx>>>;

/// The two halves gotatun talks to, and the handle the application side uses.
pub struct Wired {
    pub stack: Arc<Stack>,
    pub send: StackSend,
    pub recv: StackRecv,
    pub driver: StackDriver,
    /// Delivers the owned `DirectRx` back once `drive_loop` exits and closes it, guaranteeing no
    /// old consumer can still borrow ring slots when a replacement stack takes ownership.
    pub(crate) rx_return: RxReturn,
}

pub struct StackSend {
    tx: mpsc::Sender<Packet>,
    #[cfg(test)]
    stack: Arc<Stack>,
}

#[cfg(test)]
impl StackSend {
    /// Hands a whole receive batch into the stack in one lock and wakes its driver once.
    pub async fn send_batch(&mut self, batch: &mut VecDeque<Packet>) -> io::Result<()> {
        while !batch.is_empty() {
            if self.tx.is_closed() {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            let space_notified = self.stack.rx_space.notified();
            let pushed = {
                let mut inner = lock(&self.stack.inner);
                let room = OUTBOUND_QUEUE.saturating_sub(inner.rx.len());
                let take = room.min(batch.len());
                for packet in batch.drain(..take) {
                    inner.rx.push_back(packet);
                }
                take
            };
            if pushed > 0 {
                self.stack.poke();
            }
            if !batch.is_empty() {
                tokio::select! {
                    () = self.tx.closed() => return Err(io::Error::from(io::ErrorKind::BrokenPipe)),
                    () = space_notified => {}
                }
            }
        }
        Ok(())
    }
}

impl IpSend for StackSend {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        self.tx
            .send(packet.into_bytes())
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }
}

impl Stack {
    pub fn start(config: &StackConfig, tasks: &Tasks) -> Wired {
        Stack::start_with_rx(config, tasks, None)
    }

    pub(crate) fn start_with_rx(
        config: &StackConfig,
        tasks: &Tasks,
        mut direct_rx: Option<Box<dyn DirectRx>>,
    ) -> Wired {
        let (to_wg, from_stack) = mpsc::channel(OUTBOUND_QUEUE);
        let (to_stack, from_wg) = mpsc::channel(OUTBOUND_QUEUE);
        let tcp = TcpStack::new(concord_netstack::StackConfig {
            tcp: TcpConfig {
                mtu: config.mtu,
                ..TcpConfig::default()
            },
            ..concord_netstack::StackConfig::default()
        });
        let gso_pool = Arc::new(Mutex::new(Vec::new()));
        let tx_space = Arc::new(Notify::new());
        let channel_units = Arc::new(AtomicUsize::new(0));
        let wake = direct_rx
            .as_ref()
            .map_or_else(|| Arc::new(Notify::new()), |source| source.wake());
        if let Some(source) = direct_rx.as_deref_mut() {
            source.open();
        }
        let stack = Arc::new(Stack {
            inner: Mutex::new(Inner {
                tcp,
                udp: HashMap::new(),
                listeners: HashMap::new(),
                fragments: Reassembler::default(),
                v4: config.addrs.iter().copied().find(IpAddr::is_ipv4),
                v6: config.addrs.iter().copied().find(IpAddr::is_ipv6),
                rx: VecDeque::new(),
                tx: TxState::new(gso_pool.clone(), config.mtu, config.gso),
                next_port: rand::random_range(EPHEMERAL_START..=EPHEMERAL_END),
                send_wakers: Vec::new(),
            }),
            wake,
            rx_space: Arc::new(Notify::new()),
            tx_space: tx_space.clone(),
            channel_units: channel_units.clone(),
            gso: config.gso,
            active: AtomicUsize::new(0),
        });
        let stop = CancellationToken::new();
        let finished = Arc::new(AtomicBool::new(false));
        let (rx_return_tx, rx_return) = oneshot::channel();
        let task = drive(
            stack.clone(),
            to_wg,
            from_wg,
            direct_rx,
            rx_return_tx,
            stop.clone(),
            finished.clone(),
        );
        assert!(
            tasks.spawn_to_end(task),
            "Stack::start requires a Tokio runtime"
        );
        Wired {
            stack: stack.clone(),
            send: StackSend {
                tx: to_stack,
                #[cfg(test)]
                stack,
            },
            recv: StackRecv {
                rx: from_stack,
                gso_pool,
                channel_units,
                tx_space,
                gso: config.gso,
                mtu: MtuWatcher::new(u16::try_from(config.mtu).unwrap_or(u16::MAX)),
            },
            driver: StackDriver { stop, finished },
            rx_return,
        }
    }

    pub(crate) fn active(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    fn poke(&self) {
        self.wake.notify_one();
    }

    pub fn connect_tcp(
        self: &Arc<Self>,
        remote: SocketAddr,
        congestion: Congestion,
    ) -> io::Result<TcpConn> {
        let mut inner = lock(&self.inner);
        let ip = inner.local_for(remote.ip())?;
        let mut local = SocketAddr::new(ip, inner.port());
        while inner.tcp.is_bound(local, remote) {
            local.set_port(inner.port());
        }
        let stream = inner.tcp.connect(local, remote, congestion)?;
        drop(inner);
        self.poke();
        self.active.fetch_add(1, Ordering::Relaxed);
        Ok(TcpConn {
            stream,
            active: Active(self.clone()),
        })
    }

    pub fn bind_udp(self: &Arc<Self>) -> io::Result<UdpPort> {
        let mut inner = lock(&self.inner);
        let mut port = inner.port();
        while inner.udp.contains_key(&port) {
            port = inner.port();
        }
        drop(inner);
        self.bind_udp_at(port)
    }

    fn bind_udp_at(self: &Arc<Self>, port: u16) -> io::Result<UdpPort> {
        let mut inner = lock(&self.inner);
        if inner.udp.contains_key(&port) {
            return Err(io::Error::from(io::ErrorKind::AddrInUse));
        }
        inner.udp.insert(port, UdpSlot::default());
        drop(inner);
        self.active.fetch_add(1, Ordering::Relaxed);
        Ok(UdpPort {
            stack: self.clone(),
            port,
        })
    }
}

/// Fails every connection and wakes every parked receive when the driver ends, whether its
/// loop returned or its task was cancelled.
struct Stopped<'a> {
    stack: &'a Stack,
    finished: &'a AtomicBool,
}

impl Drop for Stopped<'_> {
    fn drop(&mut self) {
        self.finished.store(true, Ordering::Release);
        let mut inner = lock(&self.stack.inner);
        inner.tcp.shutdown();
        for slot in inner.udp.values_mut() {
            if let Some(waker) = slot.waker.take() {
                waker.wake();
            }
        }
    }
}

async fn drive(
    stack: Arc<Stack>,
    out: mpsc::Sender<Outbound>,
    mut from_wg: mpsc::Receiver<Packet>,
    mut direct_rx: Option<Box<dyn DirectRx>>,
    rx_return: oneshot::Sender<Option<Box<dyn DirectRx>>>,
    stop: CancellationToken,
    finished: Arc<AtomicBool>,
) {
    let stopped = Stopped {
        stack: &stack,
        finished: &finished,
    };
    let use_from_wg = direct_rx.is_none();
    let disconnected = stop
        .run_until_cancelled(drive_loop(
            &stack,
            &out,
            &mut from_wg,
            direct_rx.as_deref_mut(),
        ))
        .await
        .is_some();
    drop(stopped);
    if let Some(source) = direct_rx.as_deref_mut() {
        source.close();
    }
    let _ = rx_return.send(direct_rx);
    if disconnected {
        let drain = async {
            tokio::join!(out.closed(), async {
                if use_from_wg {
                    while from_wg.recv().await.is_some() {}
                }
            });
        };
        let _ = stop.run_until_cancelled(drain).await;
    }
}

async fn drive_loop(
    stack: &Stack,
    out: &mpsc::Sender<Outbound>,
    from_wg: &mut mpsc::Receiver<Packet>,
    mut direct_rx: Option<&mut dyn DirectRx>,
) {
    let waker = Waker::from(Arc::new(NotifyWake(stack.wake.clone())));
    let use_from_wg = direct_rx.is_none();
    loop {
        let (deadline, backlog, blocked, drained_rx) = {
            let mut inner = lock(&stack.inner);
            inner.tcp.register_waker(&waker);
            let drained_rx = !inner.rx.is_empty();
            inner.handle_rx(direct_rx.as_deref_mut());
            let deadline = inner.poll_tcp();
            inner.drain(out, &stack.channel_units);
            (
                deadline,
                !inner.tx.queue.is_empty(),
                inner.tcp.has_blocked() && inner.tx.has_room(),
                drained_rx,
            )
        };
        if drained_rx {
            stack.rx_space.notify_one();
        }
        if blocked {
            tokio::task::coop::consume_budget().await;
            continue;
        }
        if direct_rx.as_deref_mut().is_some_and(DirectRx::prepare_park) {
            tokio::task::coop::consume_budget().await;
            continue;
        }
        tokio::select! {
            packet = from_wg.recv(), if use_from_wg => {
                let Some(packet) = packet else { break };
                let mut inner = lock(&stack.inner);
                inner.rx.push_back(packet);
                while inner.rx.len() < RX_BATCH {
                    match from_wg.try_recv() {
                        Ok(more) => inner.rx.push_back(more),
                        Err(_) => break,
                    }
                }
            }
            permit = out.reserve(), if backlog && !stack.gso => {
                let Ok(permit) = permit else { break };
                if let Some(packet) = lock(&stack.inner).tx.pop() {
                    permit.send(packet);
                }
            }
            () = stack.tx_space.notified(), if backlog && stack.gso => {}
            () = out.closed(), if backlog && stack.gso => break,
            () = stack.wake.notified() => {}
            () = async {
                match deadline {
                    Some(deadline) => sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => {}
        }
        if let Some(source) = direct_rx.as_deref_mut() {
            source.unpark();
        }
    }
}

pub struct TcpConn {
    stream: NetStream,
    active: Active,
}

/// Keeps the stack's count of live connections.
pub(crate) struct Active(Arc<Stack>);

impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

impl TcpConn {
    pub(crate) fn into_split(self) -> (NetReadHalf, NetWriteHalf, Active) {
        let (read, write) = self.stream.into_split();
        (read, write, self.active)
    }

    pub fn poll_established(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_established(cx)
    }
}

impl AsyncRead for TcpConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TcpConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl Stream for TcpConn {
    concord_common::stream_policy!(stream;
        forward: direct;
        default: into_split, read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
            tcp, peer_addr, needs_handshake, into_tcp);
}

pub struct UdpPort {
    stack: Arc<Stack>,
    port: u16,
}

impl UdpPort {
    pub(crate) fn close(&self) {
        let mut inner = lock(&self.stack.inner);
        if let Some(mut slot) = inner.udp.remove(&self.port)
            && let Some(waker) = slot.waker.take()
        {
            waker.wake();
        }
        for waker in inner.send_wakers.drain(..) {
            waker.wake();
        }
    }

    pub(crate) fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        data: &[u8],
        dst: SocketAddr,
    ) -> Poll<io::Result<()>> {
        let mut guard = lock(&self.stack.inner);
        let inner = &mut *guard;
        let src = SocketAddr::new(inner.local_for(dst.ip())?, self.port);
        if !inner.tx.has_room() {
            inner.send_wakers.push(cx.waker().clone());
            return Poll::Pending;
        }
        let mut result = Ok(());
        inner.tx.out().send(
            &mut |buf| match build_udp(buf, src, dst, data, L4Checksum::Full) {
                Ok(len) => Some(len),
                Err(BuildError::TooLarge | BuildError::Family) => {
                    result = Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "datagram larger than the tunnel MTU",
                    ));
                    None
                }
            },
        );
        drop(guard);
        self.stack.poke();
        Poll::Ready(result)
    }

    pub(crate) fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        let mut inner = lock(&self.stack.inner);
        let Some(slot) = inner.udp.get_mut(&self.port) else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::NotConnected)));
        };
        let Some((from, data)) = slot.queue.pop_front() else {
            slot.waker = Some(cx.waker().clone());
            return Poll::Pending;
        };
        slot.queued_bytes -= datagram_cost(&data);
        let Some(dst) = buf.get_mut(..data.len()) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "datagram larger than the buffer",
            )));
        };
        dst.copy_from_slice(&data);
        Poll::Ready(Ok((data.len(), from)))
    }
}

impl Drop for UdpPort {
    fn drop(&mut self) {
        lock(&self.stack.inner).udp.remove(&self.port);
        self.stack.active.fetch_sub(1, Ordering::Relaxed);
    }
}
