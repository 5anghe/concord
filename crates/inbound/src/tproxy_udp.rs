use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use concord_common::CoreError;
use concord_common::quota::{OwnedQuotaGuard, Quota};
use concord_common::sync::lock;
use concord_common::{Address, InboundKind, PacketBuf, Tasks, UdpFlow, UdpPayload, UdpReply};
use concord_platform::FdPressure;
use tokio::net::UdpSocket;
use tokio::task::coop::consume_budget;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::accept::next_backoff;
use crate::ctx::{Slot, unmap_addr};
use crate::transparent::Transparent;

const DRAIN_BATCH: usize = 64;
const FOREIGN_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_FOREIGN: usize = 16_384;

type Pair = (SocketAddr, SocketAddr);

struct Foreign {
    socket: UdpSocket,
    closed: CancellationToken,
    last_active_ms: AtomicU64,
    _permit: OwnedQuotaGuard,
}

impl Foreign {
    fn touch(&self, now_ms: u64) {
        self.last_active_ms.fetch_max(now_ms, Ordering::AcqRel);
    }
}

impl Drop for Foreign {
    fn drop(&mut self) {
        self.closed.cancel();
    }
}

/// Per-listener state for TProxy UDP reply sockets. Real NAT sessions mint an exclusive
/// `Reply` via `UdpReply::open_session`; direct handlers without NAT reuse `direct` per pair.
struct Table {
    slot: Arc<Slot>,
    transparent: Arc<dyn Transparent>,
    fd_pressure: Arc<FdPressure>,
    cancel: CancellationToken,
    tasks: Tasks,
    epoch: Instant,
    idle_timeout: Duration,
    quota: Arc<Quota>,
    direct: Mutex<HashMap<Pair, Weak<Reply>>>,
}

impl Table {
    fn now_ms(&self) -> u64 {
        u64::try_from(
            Instant::now()
                .saturating_duration_since(self.epoch)
                .as_millis(),
        )
        .unwrap_or(u64::MAX)
    }

    fn direct_reply(self: &Arc<Self>, key: Pair) -> Arc<Reply> {
        let mut direct = lock(&self.direct);
        if let Some(existing) = direct.get(&key).and_then(Weak::upgrade) {
            return existing;
        }
        let reply = Reply::new(self, key.0, key.1, ReplyOwner::Direct);
        direct.insert(key, Arc::downgrade(&reply));
        reply
    }

    fn bind_primary(self: &Arc<Self>, key: Pair, owner: Weak<Reply>) -> io::Result<Arc<Foreign>> {
        if self.fd_pressure.should_block() {
            return Err(CoreError::FdPressure.into());
        }
        let permit = self.quota.try_acquire_owned(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::WouldBlock, "tproxy reply socket table full")
        })?;
        let socket = UdpSocket::from_std(self.transparent.reply_socket(key.0, key.1)?)?;
        let held = Arc::new(Foreign {
            socket,
            closed: self.cancel.child_token(),
            last_active_ms: AtomicU64::new(self.now_ms()),
            _permit: permit,
        });
        self.tasks
            .spawn(read_back(self.clone(), key, owner, held.clone()));
        Ok(held)
    }

    fn deliver(
        self: &Arc<Self>,
        local: Option<SocketAddr>,
        key: Pair,
        packet: PacketBuf,
        dscp: u8,
    ) {
        let live = self.slot.load();
        let inbound = live.udp.inbound(InboundKind::TProxy, local, None);
        let flow = UdpFlow {
            inbound: &inbound,
            src: key.1,
            conn: 0,
            dst: Address::from(key.0),
            dscp,
        };
        let reply: Arc<dyn UdpReply> = self.direct_reply(key);
        live.udp
            .snapshot
            .handler
            .handle_udp(flow, UdpPayload::Owned(packet), &reply);
    }
}

enum ReplyState {
    Open(Option<Arc<Foreign>>),
    Closed,
}

impl ReplyState {
    fn close(&mut self) -> Option<Arc<Foreign>> {
        match self {
            Self::Closed => None,
            Self::Open(primary) => {
                let removed = primary.take();
                *self = Self::Closed;
                removed
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplyOwner {
    Direct,
    Session,
}

/// Exclusive owner of one TProxy UDP session's primary reply socket. Lock order is strictly
/// `Table::direct` -> `Reply::state`; holding `state` across non-blocking `poll_send`
/// linearizes write-back with `session_ended()` and per-socket idle expiry.
struct Reply {
    table: Arc<Table>,
    client: SocketAddr,
    dst: SocketAddr,
    owner: ReplyOwner,
    self_weak: Weak<Reply>,
    state: Mutex<ReplyState>,
}

impl Reply {
    fn new(
        table: &Arc<Table>,
        dst: SocketAddr,
        client: SocketAddr,
        owner: ReplyOwner,
    ) -> Arc<Self> {
        Arc::new_cyclic(|weak| Self {
            table: table.clone(),
            client,
            dst,
            owner,
            self_weak: weak.clone(),
            state: Mutex::new(ReplyState::Open(None)),
        })
    }

    fn key(&self) -> Pair {
        (self.dst, self.client)
    }

    fn retire_socket(&self, held: &Arc<Foreign>) {
        let retired = {
            let mut state = lock(&self.state);
            match &mut *state {
                ReplyState::Open(primary)
                    if primary.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, held)) =>
                {
                    primary.take()
                }
                _ => None,
            }
        };
        if let Some(foreign) = retired {
            foreign.closed.cancel();
        }
    }

    /// Retires only the expired primary socket while leaving `Reply` open so a multi-destination
    /// session keeps answering from other sources and cleanly rebinds the primary on later traffic.
    fn retire_idle_socket(&self, held: &Arc<Foreign>, now_ms: u64) -> bool {
        let retired = {
            let mut state = lock(&self.state);
            let ReplyState::Open(primary) = &mut *state else {
                return true;
            };
            if !primary.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, held)) {
                return true;
            }
            let idle_ms = u64::try_from(self.table.idle_timeout.as_millis()).unwrap_or(u64::MAX);
            if now_ms.saturating_sub(held.last_active_ms.load(Ordering::Acquire)) < idle_ms {
                return false;
            }
            primary.take()
        };
        if let Some(foreign) = retired {
            foreign.closed.cancel();
        }
        true
    }

    fn end_session(&self) {
        let retired = match self.owner {
            ReplyOwner::Direct => {
                let mut direct = lock(&self.table.direct);
                let removed = lock(&self.state).close();
                if direct
                    .get(&self.key())
                    .is_some_and(|w| std::ptr::eq(w.as_ptr(), self))
                {
                    direct.remove(&self.key());
                }
                removed
            }
            ReplyOwner::Session => lock(&self.state).close(),
        };
        if let Some(foreign) = retired {
            foreign.closed.cancel();
        }
    }
}

impl Drop for Reply {
    fn drop(&mut self) {
        self.end_session();
    }
}

impl UdpReply for Reply {
    fn open_session(&self) -> Option<Arc<dyn UdpReply>> {
        Some(Reply::new(
            &self.table,
            self.dst,
            self.client,
            ReplyOwner::Session,
        ))
    }

    fn poll_write_back(
        &self,
        cx: &mut Context<'_>,
        payload: &[u8],
        from: &Address,
    ) -> Poll<io::Result<()>> {
        let from_addr = match from {
            Address::Socket(addr) => unmap_addr(*addr),
            Address::Domain(..) => self.dst,
        };
        let mut state = lock(&self.state);
        if self.table.cancel.is_cancelled() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let primary = match &mut *state {
            ReplyState::Closed => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            ReplyState::Open(primary) => primary,
        };
        if from_addr == self.dst {
            let held = match primary {
                Some(held) => held,
                None => match self.table.bind_primary(self.key(), self.self_weak.clone()) {
                    Ok(held) => primary.insert(held),
                    Err(err) => return Poll::Ready(Err(err)),
                },
            };
            let poll = held.socket.poll_send(cx, payload).map_ok(drop);
            match &poll {
                Poll::Ready(Ok(())) => held.touch(self.table.now_ms()),
                Poll::Ready(Err(_)) => {
                    let retired = primary.take();
                    drop(state);
                    if let Some(foreign) = retired {
                        foreign.closed.cancel();
                    }
                }
                Poll::Pending => {}
            }
            return poll;
        }
        if self.table.fd_pressure.should_block() {
            return Poll::Ready(Err(CoreError::FdPressure.into()));
        }
        let socket = match self.table.transparent.reply_socket(from_addr, self.client) {
            Ok(socket) => socket,
            Err(err) => return Poll::Ready(Err(err)),
        };
        Poll::Ready(socket.send(payload).map(drop))
    }

    fn session_ended(&self) {
        self.end_session();
    }
}

async fn read_back(table: Arc<Table>, key: Pair, owner: Weak<Reply>, held: Arc<Foreign>) {
    let local = held.socket.local_addr().ok();
    let mut delay = Duration::ZERO;
    loop {
        let last_ms = held.last_active_ms.load(Ordering::Acquire);
        let deadline = table.epoch + Duration::from_millis(last_ms) + table.idle_timeout;
        let mut packet = PacketBuf::take();
        let received = tokio::select! {
            biased;
            () = held.closed.cancelled() => {
                if let Some(reply) = owner.upgrade() {
                    reply.retire_socket(&held);
                }
                break;
            }
            () = tokio::time::sleep_until(deadline) => {
                match owner.upgrade() {
                    Some(reply) if !reply.retire_idle_socket(&held, table.now_ms()) => continue,
                    _ => break,
                }
            }
            received = held.socket.recv(packet.spare_mut()) => received,
        };
        match received {
            Ok(len) => {
                delay = Duration::ZERO;
                held.touch(table.now_ms());
                packet.advance(len);
                table.deliver(local, key, packet, 0);
            }
            Err(_) => {
                delay = next_backoff(delay);
                tokio::select! {
                    () = held.closed.cancelled() => break,
                    () = tokio::time::sleep(delay) => {}
                }
            }
        }
    }
}

pub(crate) async fn run(
    slot: Arc<Slot>,
    socket: UdpSocket,
    transparent: Arc<dyn Transparent>,
    fd_pressure: Arc<FdPressure>,
    cancel: CancellationToken,
    tasks: Tasks,
) {
    let local = socket.local_addr().ok();
    let table = Arc::new(Table {
        slot,
        transparent,
        fd_pressure,
        cancel: cancel.clone(),
        tasks,
        epoch: Instant::now(),
        idle_timeout: FOREIGN_IDLE_TIMEOUT,
        quota: Arc::new(Quota::new(MAX_FOREIGN as u64)),
        direct: Mutex::new(HashMap::new()),
    });
    let mut delay = Duration::ZERO;
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            ready = socket.readable() => {
                if ready.is_err() {
                    delay = next_backoff(delay);
                    tokio::time::sleep(delay).await;
                    continue;
                }
            }
        }
        for _ in 0..DRAIN_BATCH {
            // Readiness and a `try_` receive take none of tokio's budget, so a socket that
            // keeps reporting ready would hold the worker and any task woken into its slot.
            consume_budget().await;
            let mut packet = PacketBuf::take();
            match table.transparent.recv_udp(&socket, packet.spare_mut()) {
                Ok(datagram) => {
                    packet.advance(datagram.len);
                    let key = (unmap_addr(datagram.dst), unmap_addr(datagram.src));
                    table.deliver(local, key, packet, datagram.dscp);
                    delay = Duration::ZERO;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::InvalidData => {}
                Err(_) => {
                    delay = next_backoff(delay);
                    tokio::time::sleep(delay).await;
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test sockets bind loopback directly and tests unwrap setup"
)]
mod tests {
    use std::future::poll_fn;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::task::{Wake, Waker};

    use socket2::Socket;
    use tokio::io::Interest;

    use super::*;
    use crate::ctx::{Auth, ListenCtx, Live, Shared, Snapshot};
    use crate::listener::Service;
    use crate::socks_udp::AssocGate;
    use crate::spec::{ListenSpec, Policy};
    use concord_common::{BoxStream, FlowHandler, FlowMeta};

    struct Delivered {
        src: SocketAddr,
        dst: Address,
        payload: Vec<u8>,
    }

    struct RecordingHandler {
        delivered: Mutex<Vec<Delivered>>,
    }

    impl FlowHandler for RecordingHandler {
        fn handle_tcp(&self, _meta: FlowMeta, _stream: BoxStream) {}
        fn handle_udp(
            &self,
            flow: UdpFlow<'_>,
            payload: UdpPayload<'_>,
            _reply: &Arc<dyn UdpReply>,
        ) {
            lock(&self.delivered).push(Delivered {
                src: flow.src,
                dst: flow.dst,
                payload: payload.as_slice().to_vec(),
            });
        }
    }

    struct CountingTransparent {
        bound: AtomicUsize,
        fail_bind: AtomicBool,
        bound_addrs: Mutex<Vec<SocketAddr>>,
    }

    impl Transparent for CountingTransparent {
        fn original_dst(&self, _conn: &tokio::net::TcpStream) -> io::Result<SocketAddr> {
            Err(io::ErrorKind::Unsupported.into())
        }
        fn make_transparent(&self, _socket: &Socket, _is_v6: bool) -> io::Result<()> {
            Err(io::ErrorKind::Unsupported.into())
        }
        fn recv_udp(
            &self,
            _socket: &UdpSocket,
            _buf: &mut [u8],
        ) -> io::Result<crate::transparent::TproxyDatagram> {
            Err(io::ErrorKind::WouldBlock.into())
        }
        fn reply_socket(
            &self,
            _from: SocketAddr,
            to: SocketAddr,
        ) -> io::Result<std::net::UdpSocket> {
            if self.fail_bind.load(Ordering::SeqCst) {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "injected bind fail",
                ));
            }
            self.bound.fetch_add(1, Ordering::SeqCst);
            let sock = std::net::UdpSocket::bind("127.0.0.1:0")?;
            lock(&self.bound_addrs).push(sock.local_addr()?);
            sock.set_nonblocking(true)?;
            sock.connect(to)?;
            Ok(sock)
        }
    }

    fn quota_used(quota: &Arc<Quota>) -> u64 {
        let limit = quota.limit();
        for free in (0..=limit).rev() {
            if let Some(guard) = quota.try_acquire_owned(free) {
                drop(guard);
                return limit - free;
            }
        }
        limit
    }

    fn test_table(
        max_foreign: usize,
        idle_timeout: Duration,
    ) -> (Arc<Table>, Arc<CountingTransparent>, Arc<RecordingHandler>) {
        let tasks = Tasks::current(Default::default(), Default::default());
        let handler = Arc::new(RecordingHandler {
            delivered: Mutex::new(Vec::new()),
        });
        let shared = Arc::new(Shared::new(Policy::from_spec(&ListenSpec::default())));
        shared.publish(Arc::new(Snapshot {
            handler: handler.clone(),
            policy: Arc::new(Policy::from_spec(&ListenSpec::default())),
            tls: None,
        }));
        let ctx = Arc::new(ListenCtx {
            shared: shared.clone(),
            snapshot: shared.load(),
            name: Arc::from("tproxy"),
            special: None,
        });
        let slot = Arc::new(Slot::new(Arc::new(Live {
            tcp: ctx.clone(),
            udp: ctx,
            auth: Auth::Open,
            service: Arc::new(Service::TProxy { udp: true }),
            mark: 0,
            assoc_gate: AssocGate::default(),
            cx: Arc::new(concord_common::serve::InboundCx {
                name: Arc::from("tproxy"),
                special: None,
                handler: handler.clone(),
                tasks: tasks.clone(),
            }),
        })));
        let transparent = Arc::new(CountingTransparent {
            bound: AtomicUsize::new(0),
            fail_bind: AtomicBool::new(false),
            bound_addrs: Mutex::new(Vec::new()),
        });
        let table = Arc::new(Table {
            slot,
            transparent: transparent.clone(),
            fd_pressure: Arc::new(FdPressure::new()),
            cancel: CancellationToken::new(),
            tasks,
            epoch: Instant::now(),
            idle_timeout,
            quota: Arc::new(Quota::new(max_foreign as u64)),
            direct: Mutex::new(HashMap::new()),
        });
        (table, transparent, handler)
    }

    async fn send_reply(reply: &dyn UdpReply, payload: &[u8], from: SocketAddr) -> io::Result<()> {
        let addr = Address::from(from);
        poll_fn(|cx| reply.poll_write_back(cx, payload, &addr)).await
    }

    async fn recv_packet(sock: &UdpSocket) -> Vec<u8> {
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        buf.get(..n).unwrap().to_vec()
    }

    #[tokio::test]
    async fn overlapping_sessions_for_same_pair_own_independent_writers_and_readback_delivers() {
        let (table, transparent, handler) = test_table(16, Duration::from_secs(300));
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = client_sock.local_addr().unwrap();
        let d1: SocketAddr = "198.51.100.1:53".parse().unwrap();

        let direct = table.direct_reply((d1, client));
        let w1 = direct.open_session().unwrap();
        let w2 = direct.open_session().unwrap();
        assert!(!Arc::ptr_eq(&w1, &w2));

        send_reply(w1.as_ref(), b"s1", d1).await.unwrap();
        send_reply(w2.as_ref(), b"s2", d1).await.unwrap();
        assert_eq!(transparent.bound.load(Ordering::SeqCst), 2);
        assert_eq!(quota_used(&table.quota), 2);

        w1.session_ended();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(quota_used(&table.quota), 1);
        assert_eq!(
            send_reply(w1.as_ref(), b"late", d1)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        send_reply(w2.as_ref(), b"s2-again", d1).await.unwrap();
        assert_eq!(transparent.bound.load(Ordering::SeqCst), 2);

        let w2_addr = *lock(&transparent.bound_addrs).get(1).unwrap();
        client_sock.send_to(b"from-client", w2_addr).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while lock(&handler.delivered).is_empty() {
            assert!(Instant::now() < deadline, "read_back did not deliver");
            tokio::task::yield_now().await;
        }
        {
            let delivered = lock(&handler.delivered);
            let first = delivered.first().unwrap();
            assert_eq!(first.src, client);
            assert_eq!(first.dst, Address::from(d1));
            assert_eq!(first.payload, b"from-client");
        }

        let d3: SocketAddr = "198.51.100.3:53".parse().unwrap();
        send_reply(w2.as_ref(), b"cone", d3).await.unwrap();
        assert_eq!(quota_used(&table.quota), 1);

        // Direct fallback reply atomically detaches on close; a stale direct close cannot detach
        // the replacement installed under the same pair.
        direct.session_ended();
        let next_direct = table.direct_reply((d1, client));
        assert!(!Arc::ptr_eq(&direct, &next_direct));
        direct.session_ended();
        assert!(Arc::ptr_eq(&next_direct, &table.direct_reply((d1, client))));

        // Monotonic touch: an older timestamp sample must never overwrite a newer one.
        let held = table
            .bind_primary((d1, client), Arc::downgrade(&next_direct))
            .unwrap();
        held.touch(100);
        held.touch(50);
        assert_eq!(held.last_active_ms.load(Ordering::Acquire), 100);
        drop(held);

        next_direct.session_ended();
        w2.session_ended();
        table.cancel.cancel();
    }

    #[tokio::test]
    async fn poll_write_back_holds_state_lock_across_poll_send_without_sleep() {
        struct SendLockProbe {
            reply: Arc<Reply>,
            transparent: Arc<CountingTransparent>,
            ran: Arc<AtomicBool>,
            barrier: Arc<Barrier>,
        }

        #[allow(
            clippy::manual_noop_waker,
            reason = "probe observes Drop inside poll_send waker replacement"
        )]
        impl Wake for SendLockProbe {
            fn wake(self: Arc<Self>) {}
        }

        impl Drop for SendLockProbe {
            fn drop(&mut self) {
                assert_eq!(
                    self.transparent.bound.load(Ordering::SeqCst),
                    1,
                    "probe must run after bind_primary has completed"
                );
                assert!(
                    self.reply.state.try_lock().is_err(),
                    "Reply::state must remain locked across held.socket.poll_send"
                );
                self.ran.store(true, Ordering::SeqCst);
                self.barrier.wait();
            }
        }

        let (table, transparent, _) = test_table(16, Duration::from_secs(300));
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = client_sock.local_addr().unwrap();
        let dst: SocketAddr = "198.51.100.30:53".parse().unwrap();
        let reply = Reply::new(&table, dst, client, ReplyOwner::Session);

        send_reply(reply.as_ref(), b"prime", dst).await.unwrap();
        assert_eq!(recv_packet(&client_sock).await, b"prime");

        // Clear Tokio's cached WRITABLE readiness on the already-bound primary socket so the next
        // two polls enter `held.socket.poll_send`'s waker registration path deterministically.
        let held = match &*lock(&reply.state) {
            ReplyState::Open(Some(held)) => held.clone(),
            _ => panic!("primary socket must be bound"),
        };
        let _ = held.socket.try_io(Interest::WRITABLE, || {
            Err::<(), io::Error>(io::ErrorKind::WouldBlock.into())
        });

        let ran = Arc::new(AtomicBool::new(false));
        let barrier = Arc::new(Barrier::new(2));
        let probe_waker = Waker::from(Arc::new(SendLockProbe {
            reply: reply.clone(),
            transparent: transparent.clone(),
            ran: ran.clone(),
            barrier: barrier.clone(),
        }));
        let addr = Address::from(dst);
        let mut cx1 = Context::from_waker(&probe_waker);
        assert!(
            reply
                .poll_write_back(&mut cx1, b"pending-1", &addr)
                .is_pending(),
            "cleared readiness must make first poll_send return Pending"
        );
        drop(probe_waker);

        let closer = std::thread::spawn({
            let reply = reply.clone();
            let barrier = barrier.clone();
            move || {
                barrier.wait();
                reply.session_ended();
            }
        });

        let noop = Waker::noop();
        let mut cx2 = Context::from_waker(noop);
        let poll2 = reply.poll_write_back(&mut cx2, b"pending-2", &addr);
        assert!(poll2.is_pending());
        assert!(
            ran.load(Ordering::SeqCst),
            "replacing the registered waker inside poll_send must run SendLockProbe::drop"
        );
        closer.join().unwrap();

        assert_eq!(
            send_reply(reply.as_ref(), b"after-close", dst)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        let mut buf = [0u8; 32];
        assert_eq!(
            client_sock.try_recv(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        // Ready-before-close linearization: a completed send delivers before session_ended closes.
        let reply2 = Reply::new(&table, dst, client, ReplyOwner::Session);
        send_reply(reply2.as_ref(), b"delivered", dst)
            .await
            .unwrap();
        reply2.session_ended();
        assert_eq!(recv_packet(&client_sock).await, b"delivered");
        assert_eq!(
            send_reply(reply2.as_ref(), b"after-delivered-close", dst)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        table.cancel.cancel();
    }

    #[tokio::test]
    async fn multi_destination_session_survives_primary_expiry_and_rebinds_until_session_ended() {
        let (table, transparent, _) = test_table(16, Duration::from_secs(5));
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = client_sock.local_addr().unwrap();
        let dst_a: SocketAddr = "198.51.100.10:53".parse().unwrap();
        let dst_b: SocketAddr = "198.51.100.20:53".parse().unwrap();

        let reply = table.direct_reply((dst_a, client)).open_session().unwrap();
        send_reply(reply.as_ref(), b"a1", dst_a).await.unwrap();
        assert_eq!(recv_packet(&client_sock).await, b"a1");
        assert_eq!(quota_used(&table.quota), 1);

        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(3)).await;
        send_reply(reply.as_ref(), b"a2", dst_a).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = client_sock.recv_from(&mut buf).await.unwrap();
        assert_eq!(buf.get(..n).unwrap(), b"a2");
        tokio::time::advance(Duration::from_secs(3)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            quota_used(&table.quota),
            1,
            "activity at t=3s must extend 5s idle deadline to t=8s"
        );

        // Keep destination B active while destination A's primary socket expires.
        tokio::time::advance(Duration::from_secs(3)).await;
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            quota_used(&table.quota),
            0,
            "expired primary socket for A must release its quota slot"
        );
        tokio::time::resume();

        send_reply(reply.as_ref(), b"b-active", dst_b)
            .await
            .unwrap();
        assert_eq!(recv_packet(&client_sock).await, b"b-active");
        assert_eq!(quota_used(&table.quota), 0);

        // Destination A cleanly rebinds a fresh primary socket on subsequent traffic.
        send_reply(reply.as_ref(), b"a-rebind", dst_a)
            .await
            .unwrap();
        assert_eq!(recv_packet(&client_sock).await, b"a-rebind");
        assert_eq!(transparent.bound.load(Ordering::SeqCst), 3);
        assert_eq!(quota_used(&table.quota), 1);

        // Session end permanently closes BOTH destinations and releases the quota slot.
        reply.session_ended();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(quota_used(&table.quota), 0);
        assert_eq!(
            send_reply(reply.as_ref(), b"a-late", dst_a)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            send_reply(reply.as_ref(), b"b-late", dst_b)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
        table.cancel.cancel();
    }

    #[tokio::test]
    async fn full_table_preserves_live_sessions_and_bind_failure_does_not_detach_existing() {
        let (table, transparent, _) = test_table(2, Duration::from_secs(300));
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = client_sock.local_addr().unwrap();
        let d1: SocketAddr = "198.51.100.11:53".parse().unwrap();
        let d2: SocketAddr = "198.51.100.12:53".parse().unwrap();
        let d3: SocketAddr = "198.51.100.13:53".parse().unwrap();

        let r1 = table.direct_reply((d1, client)).open_session().unwrap();
        let r2 = table.direct_reply((d2, client)).open_session().unwrap();
        let r3 = table.direct_reply((d3, client)).open_session().unwrap();

        send_reply(r1.as_ref(), b"1", d1).await.unwrap();
        send_reply(r2.as_ref(), b"2", d2).await.unwrap();
        assert_eq!(quota_used(&table.quota), 2);

        let err = send_reply(r3.as_ref(), b"3", d3).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(quota_used(&table.quota), 2);
        send_reply(r1.as_ref(), b"1b", d1).await.unwrap();
        send_reply(r2.as_ref(), b"2b", d2).await.unwrap();
        assert_eq!(transparent.bound.load(Ordering::SeqCst), 2);

        r2.session_ended();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(quota_used(&table.quota), 1);
        transparent.fail_bind.store(true, Ordering::SeqCst);
        assert_eq!(
            send_reply(r3.as_ref(), b"3-fail", d3)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::AddrInUse
        );
        assert_eq!(quota_used(&table.quota), 1);
        send_reply(r1.as_ref(), b"1c", d1).await.unwrap();

        transparent.fail_bind.store(false, Ordering::SeqCst);
        send_reply(r3.as_ref(), b"3-ok", d3).await.unwrap();
        assert_eq!(quota_used(&table.quota), 2);

        r1.session_ended();
        r3.session_ended();
        table.cancel.cancel();
    }
}
