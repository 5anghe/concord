use crate::mieru::sessions::{Farewell, SendGate};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant as StdInstant;

use concord_common::addr::unmap;
use concord_common::serve::{
    HeldUdp, InboundCx, Peer, ReloadOutcome, StartedUdp, UdpEndpoint, UdpReload, UdpServe,
};
use concord_common::task::until_cancelled;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use super::auth::{new_session_id, valid_server_direction};
use super::session_io::{ServerOut, ServerSink, ServerStream};
use super::udp_session::{self, UdpSessionInit};
use super::{Shared, serve_over_udp};
use crate::mieru::MTU;
use crate::mieru::cipher::PacketCipher;
use crate::mieru::frame::{self, DataFrame};
use crate::mieru::meta::{self, Meta, NONCE_LEN, invalid};
use crate::mieru::packet::{
    EVENT_QUEUE, INBOUND_QUEUE, Inbound, MAX_PADDING, NON_HEADER, OUT_QUEUE, PACKET_OVERHEAD, TICK,
    parse_payload,
};
use crate::mieru::padding;
use crate::mieru::pattern::Pattern;
use crate::util::lock;

pub(super) struct MieruUdp {
    shared: Arc<Shared>,
}

pub(super) struct PortSocket {
    udp: HeldUdp,
    stop: CancellationToken,
}

impl MieruUdp {
    pub(super) fn new(shared: Arc<Shared>) -> Self {
        MieruUdp { shared }
    }
}

impl UdpEndpoint for MieruUdp {
    fn start(
        self: Arc<Self>,
        socket: std::net::UdpSocket,
        cx: Arc<InboundCx>,
    ) -> io::Result<StartedUdp<UdpReload<Self>>> {
        socket.set_nonblocking(true)?;
        let (udp, released) = HeldUdp::new(UdpSocket::from_std(socket)?);
        let bound = udp.socket().local_addr()?;
        let stop = cx.tasks.child_token();
        let stop_guard = stop.clone().drop_guard();
        let socket = Arc::new(PortSocket { udp, stop });
        let (tx, current) = watch::channel((self.shared.clone(), cx));
        let reload: UdpReload<Self> = Box::new(move |next, cx| {
            let _guard = &stop_guard;
            if tx.send((next.shared.clone(), cx)).is_ok() {
                ReloadOutcome::Applied
            } else {
                ReloadOutcome::Rebind
            }
        });
        let fut = Box::pin(udp_loop(socket, bound, current));
        Ok((reload, UdpServe::with_release(fut, released)))
    }
}

struct UdpHandle {
    cipher: Arc<PacketCipher>,
    user: Arc<str>,
    inbound: mpsc::Sender<Inbound>,
}

#[derive(Default)]
pub(super) struct SessionTable {
    by_key: HashMap<(SocketAddr, u32), UdpHandle>,
    by_peer: HashMap<SocketAddr, Vec<u32>>,
}

impl SessionTable {
    fn peer_ciphers(&self, peer: SocketAddr) -> Vec<(Arc<PacketCipher>, Arc<str>)> {
        let Some(ids) = self.by_peer.get(&peer) else {
            return Vec::new();
        };
        ids.iter()
            .filter_map(|id| {
                self.by_key
                    .get(&(peer, *id))
                    .map(|h| (h.cipher.clone(), h.user.clone()))
            })
            .collect()
    }

    fn insert(&mut self, peer: SocketAddr, id: u32, handle: UdpHandle) {
        self.by_key.insert((peer, id), handle);
        let list = self.by_peer.entry(peer).or_default();
        if !list.contains(&id) {
            list.push(id);
        }
    }

    pub(super) fn remove(&mut self, peer: SocketAddr, id: u32) {
        self.by_key.remove(&(peer, id));
        if let Some(list) = self.by_peer.get_mut(&peer) {
            list.retain(|entry| *entry != id);
            if list.is_empty() {
                self.by_peer.remove(&peer);
            }
        }
    }

    fn route(&self, peer: SocketAddr, id: u32, seg: Inbound) -> Result<(), Inbound> {
        match self.by_key.get(&(peer, id)) {
            Some(handle) => {
                let _ = handle.inbound.try_send(seg);
                Ok(())
            }
            None => Err(seg),
        }
    }

    fn prune_closed(&mut self) {
        let closed: Vec<(SocketAddr, u32)> = self
            .by_key
            .iter()
            .filter(|(_, h)| h.inbound.is_closed())
            .map(|(k, _)| *k)
            .collect();
        for (peer, id) in closed {
            self.remove(peer, id);
        }
    }
}

pub(super) async fn send_datagram(
    socket: &PortSocket,
    bound_v6: bool,
    datagram: &[u8],
    peer: SocketAddr,
) -> io::Result<()> {
    let target = match (bound_v6, peer) {
        (true, SocketAddr::V4(v4)) => SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port()),
        (_, peer) => peer,
    };
    match until_cancelled(&socket.stop, socket.udp.socket().send_to(datagram, target)).await {
        Some(Ok(_)) => Ok(()),
        Some(Err(err))
            if matches!(
                err.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
            ) =>
        {
            Ok(())
        }
        Some(Err(err)) => Err(err),
        None => Err(io::ErrorKind::BrokenPipe.into()),
    }
}

async fn udp_loop(
    socket: Arc<PortSocket>,
    bound: SocketAddr,
    mut current: watch::Receiver<(Arc<Shared>, Arc<InboundCx>)>,
) {
    let bound_v6 = bound.is_ipv6();
    let local = SocketAddr::new(unmap(bound.ip()), bound.port());
    let die = &socket.stop;
    let stop_on_exit = die.clone().drop_guard();
    let table = Arc::new(Mutex::new(SessionTable::default()));
    let mut shared = current.borrow_and_update().0.clone();
    let mut buf = vec![0u8; 2048];
    let mut clean = tokio::time::interval(TICK);

    loop {
        tokio::select! {
            () = die.cancelled() => break,
            changed = current.changed() => {
                if changed.is_err() {
                    break;
                }
                shared = current.borrow_and_update().0.clone();
            }
            _ = clean.tick() => {
                lock(&table).prune_closed();
            }
            got = socket.udp.socket().recv_from(&mut buf) => {
                let (len, from) = match got {
                    Ok(got) => got,
                    Err(err) if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
                    ) => continue,
                    Err(err) => {
                        tracing::debug!(%err, "mieru server: udp recv failed");
                        break;
                    }
                };
                let peer = SocketAddr::new(unmap(from.ip()), from.port());
                let Some(raw) = buf.get(..len) else { continue };
                let cx = current.borrow().1.clone();
                let dispatch = DispatchCx {
                    shared: &shared,
                    socket: &socket,
                    bound_v6,
                    local,
                    table: &table,
                    cx: &cx,
                };
                handle_packet(&dispatch, peer, raw).await;
            }
        }
    }

    drop(stop_on_exit);
    let mut guard = lock(&table);
    guard.by_key.clear();
    guard.by_peer.clear();
}

struct DispatchCx<'a> {
    shared: &'a Arc<Shared>,
    socket: &'a Arc<PortSocket>,
    bound_v6: bool,
    local: SocketAddr,
    table: &'a Arc<Mutex<SessionTable>>,
    cx: &'a Arc<InboundCx>,
}

async fn handle_packet(dcx: &DispatchCx<'_>, peer: SocketAddr, raw: &[u8]) {
    if raw.len() < NON_HEADER {
        return;
    }
    let (header, rest) = raw.split_at(NON_HEADER);
    let (nonce, sealed_meta) = header.split_at(NONCE_LEN);

    let (meta_bytes, cipher, user, discovered_user_id) =
        match try_existing(dcx.table, peer, nonce, sealed_meta) {
            Some((meta_bytes, cipher, user)) => (meta_bytes, cipher, user, None),
            None => {
                let Some(hit) = dcx.shared.users.discover(
                    header,
                    Some(peer.ip()),
                    dcx.shared.user_hint_is_mandatory,
                    meta::unix_now(),
                ) else {
                    return;
                };
                let cipher = Arc::new(PacketCipher::new(
                    &hit.key,
                    &hit.user,
                    dcx.shared.pattern.nonce.clone(),
                ));
                (hit.meta_bytes, cipher, hit.user, Some(hit.user_id))
            }
        };
    if dcx
        .shared
        .replays
        .packet
        .is_duplicate(header, Some(peer), StdInstant::now())
    {
        return;
    }
    let Ok(meta) = Meta::decode(&meta_bytes) else {
        return;
    };
    if !valid_server_direction(&meta) {
        return;
    }
    let Ok(payload) = parse_payload(&cipher, nonce, meta, rest) else {
        return;
    };
    if let Some(user_id) = discovered_user_id {
        dcx.shared.users.record_authenticated(peer.ip(), user_id);
    }
    let seg = Inbound { meta, payload };

    match meta {
        Meta::Session {
            kind: meta::OPEN_REQUEST,
            ..
        } => {
            let Some(id) = new_session_id(&meta) else {
                return;
            };
            let routed = lock(dcx.table).route(peer, id, seg);
            if let Err(seg) = routed {
                open_udp_session(dcx, peer, id, cipher, user, seg);
            }
        }
        Meta::Session {
            kind: meta::CLOSE_REQUEST | meta::CLOSE_RESPONSE,
            id,
            ..
        } => {
            let _ = lock(dcx.table).route(peer, id, seg);
        }
        Meta::Data { id, unack, .. } => {
            let missing = lock(dcx.table).route(peer, id, seg).is_err();
            if missing
                && let Ok(close) = session_datagram(
                    &cipher,
                    &user,
                    &dcx.shared.pattern,
                    meta::CLOSE_REQUEST,
                    id,
                    unack,
                )
            {
                let _ = send_datagram(dcx.socket, dcx.bound_v6, &close, peer).await;
            }
        }
        _ => {}
    }
}

fn try_existing(
    table: &Arc<Mutex<SessionTable>>,
    peer: SocketAddr,
    nonce: &[u8],
    sealed_meta: &[u8],
) -> Option<(Vec<u8>, Arc<PacketCipher>, Arc<str>)> {
    let candidates = lock(table).peer_ciphers(peer);
    for (cipher, user) in candidates {
        if let Ok(meta_bytes) = cipher.open(nonce, sealed_meta) {
            return Some((meta_bytes, cipher, user));
        }
    }
    None
}

fn open_udp_session(
    dcx: &DispatchCx<'_>,
    peer_src: SocketAddr,
    id: u32,
    cipher: Arc<PacketCipher>,
    user: Arc<str>,
    first: Inbound,
) {
    let (events_tx, events_rx) = mpsc::channel(EVENT_QUEUE);
    let (out_tx, out_rx) = mpsc::channel(OUT_QUEUE);
    let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_QUEUE);
    let _ = inbound_tx.try_send(first);
    {
        let mut guard = lock(dcx.table);
        if guard.by_key.contains_key(&(peer_src, id)) {
            return;
        }
        guard.insert(
            peer_src,
            id,
            UdpHandle {
                cipher: cipher.clone(),
                user: user.clone(),
                inbound: inbound_tx,
            },
        );
    }
    let sink = Arc::new(UdpSessionSink { out: out_tx });
    let session = udp_session::spawn(UdpSessionInit {
        socket: Arc::downgrade(dcx.socket),
        bound_v6: dcx.bound_v6,
        peer: peer_src,
        id,
        cipher,
        user: user.clone(),
        pattern: dcx.shared.pattern.clone(),
        table: dcx.table.clone(),
        die: dcx.socket.stop.clone(),
        events: events_tx,
        inbound: inbound_rx,
        tasks: dcx.cx.tasks.clone(),
    });
    dcx.cx.tasks.spawn(session.run(out_rx));
    let stream = ServerStream::new(id, sink, events_rx, meta::MAX_PDU);
    let peer = Peer {
        src: peer_src,
        local: dcx.local,
    };
    dcx.cx
        .tasks
        .spawn(serve_over_udp(stream, user, peer, dcx.cx.clone()));
}

struct UdpSessionSink {
    out: mpsc::Sender<ServerOut>,
}

impl SendGate<ServerOut> for UdpSessionSink {}

impl ServerSink for UdpSessionSink {
    fn sender(&self) -> mpsc::Sender<ServerOut> {
        self.out.clone()
    }

    fn release(&self, id: u32, farewell: Farewell) {
        if !farewell.packet_close() {
            return;
        }
        // A full queue needs no waiter: this sink holds the last sender, whose drop closes
        // the session as the frame would.
        let _ = self.out.try_send(ServerOut::Close { id });
    }
}

fn padding_cap(payload: usize, existing: usize, configured: usize) -> usize {
    let room = MTU.saturating_sub(payload + PACKET_OVERHEAD);
    let base = if room <= existing {
        0
    } else {
        (room - existing).min(MAX_PADDING)
    };
    base.min(configured)
}

pub(super) fn session_datagram(
    cipher: &PacketCipher,
    user: &str,
    pattern: &Pattern,
    kind: u8,
    id: u32,
    seq: u32,
) -> io::Result<Vec<u8>> {
    let cap = padding_cap(0, 0, pattern.max_end);
    let padding = padding::session_padding(cap, PACKET_OVERHEAD, user);
    let mut out = Vec::with_capacity(PACKET_OVERHEAD + padding.len());
    frame::write_session(&mut cipher.sealer(), kind, id, seq, &[], &padding, &mut out)?;
    Ok(out)
}

#[expect(
    clippy::too_many_arguments,
    reason = "packet data frame encodes all Mieru dataAck header fields"
)]
pub(super) fn data_datagram(
    cipher: &PacketCipher,
    pattern: &Pattern,
    kind: u8,
    id: u32,
    seq: u32,
    ack: (u32, u16),
    fragment: u8,
    payload: &[u8],
    client_low: bool,
) -> io::Result<Vec<u8>> {
    let low = pattern
        .low_entropy
        .filter(|_| kind == meta::DATA_S2C && client_low);
    let wire_len = match low {
        Some(low) => padding::encoded_len(payload.len(), low.mode)?,
        None => payload.len(),
    };
    let prefix = padding::middle_padding(padding_cap(wire_len, 0, pattern.max_middle));
    let suffix = padding::middle_padding(padding_cap(wire_len, prefix.len(), pattern.max_end));
    let frame = DataFrame {
        kind,
        id,
        seq,
        unack: ack.0,
        window: ack.1,
        fragment,
        prefix: &prefix,
        suffix: &suffix,
        payload,
        low,
    };
    let mut out = Vec::with_capacity(PACKET_OVERHEAD + wire_len + prefix.len() + suffix.len());
    frame::write_data(&mut cipher.sealer(), &frame, &mut out)?;
    if low.is_some() && out.len() > MTU {
        return Err(invalid("low entropy datagram exceeds the MTU"));
    }
    Ok(out)
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "the test binds a loopback UDP socket"
)]
mod tests {
    use std::time::Duration;

    use concord_common::Tasks;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;

    use super::*;

    /// A session whose peer closed while its second chunk still waits to be read, and the
    /// task running it.
    async fn closed_by_peer_unread() -> (ServerStream, tokio::task::JoinHandle<()>) {
        let (udp, _released) = HeldUdp::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let socket = Arc::new(PortSocket {
            udp,
            stop: CancellationToken::new(),
        });
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pattern = Arc::new(Pattern::parse("").unwrap());
        let cipher = Arc::new(PacketCipher::new(&[0; 32], "alice", pattern.nonce.clone()));
        let (events, events_rx) = mpsc::channel(1);
        let (out, out_rx) = mpsc::channel(OUT_QUEUE);
        let (inbound, inbound_rx) = mpsc::channel(4);
        let session_segment = |kind, seq| Inbound {
            meta: Meta::Session {
                kind,
                id: 1,
                seq,
                status: 0,
                payload_len: 0,
                suffix_len: 0,
            },
            payload: Vec::new(),
        };
        let data_segment = |seq| Inbound {
            meta: Meta::Data {
                kind: meta::DATA_C2S,
                id: 1,
                seq,
                unack: 0,
                window: 4096,
                fragment: 0,
                prefix_len: 0,
                payload_len: 1,
                suffix_len: 0,
                low: Default::default(),
            },
            payload: vec![0],
        };
        for segment in [
            session_segment(meta::OPEN_REQUEST, 0),
            data_segment(1),
            data_segment(2),
            session_segment(meta::CLOSE_REQUEST, 3),
        ] {
            inbound.try_send(segment).ok().unwrap();
        }
        let session = udp_session::spawn(UdpSessionInit {
            socket: Arc::downgrade(&socket),
            bound_v6: false,
            peer: client.local_addr().unwrap(),
            id: 1,
            cipher: cipher.clone(),
            user: "alice".into(),
            pattern,
            table: Default::default(),
            die: socket.stop.clone(),
            events,
            inbound: inbound_rx,
            tasks: Tasks::current(Default::default(), Default::default()),
        });
        let sink = Arc::new(UdpSessionSink { out });
        let stream = ServerStream::new(1, sink, events_rx, meta::MAX_PDU);
        let running = tokio::spawn(session.run(out_rx));

        let mut buf = [0; 2048];
        loop {
            tokio::time::timeout(Duration::from_secs(5), client.recv(&mut buf))
                .await
                .expect("the close is answered")
                .unwrap();
            let sealed = &buf[NONCE_LEN..NON_HEADER];
            let reply = cipher.open(&buf[..NONCE_LEN], sealed).unwrap();
            if matches!(
                Meta::decode(&reply).unwrap(),
                Meta::Session {
                    kind: meta::CLOSE_RESPONSE,
                    ..
                }
            ) {
                break;
            }
        }
        (stream, running)
    }

    #[tokio::test]
    async fn a_write_after_the_peer_closed_fails_while_its_data_is_undelivered() {
        let (mut stream, running) = closed_by_peer_unread().await;
        assert!(!running.is_finished(), "delivery is not held back");
        let err = stream.write_all(b"late").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        running.abort();
    }

    #[tokio::test]
    async fn a_shutdown_after_the_peer_closed_succeeds_and_the_data_is_still_read() {
        let (mut stream, running) = closed_by_peer_unread().await;
        stream.shutdown().await.unwrap();
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, [0, 0]);
        running.await.unwrap();
    }

    #[tokio::test]
    async fn port_stop_releases_socket_held_by_a_pending_detached_close_reply() {
        let (ready, socket) = oneshot::channel();
        let (finish, keep_alive) = oneshot::channel::<()>();
        // Keep the socket on an undriven reactor so a real send_to stays pending.
        let reactor = tokio::task::spawn_blocking(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()
                .unwrap();
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            let socket = {
                let _entered = runtime.enter();
                UdpSocket::from_std(socket).unwrap()
            };
            ready.send(socket).unwrap();
            let _ = keep_alive.blocking_recv();
        });
        let socket = socket.await.unwrap();
        let addr = socket.local_addr().unwrap();
        {
            let mut send = std::pin::pin!(socket.send_to(b"probe", addr));
            assert!(futures_util::poll!(&mut send).is_pending());
        }
        let stop = CancellationToken::new();
        let (udp, mut released) = HeldUdp::new(socket);
        let socket = Arc::new(PortSocket {
            udp,
            stop: stop.clone(),
        });
        let holder = Arc::downgrade(&socket);
        let pattern = Arc::new(Pattern::parse("").unwrap());
        let cipher = Arc::new(PacketCipher::new(&[0; 32], "alice", pattern.nonce.clone()));
        let (events, _app) = mpsc::channel(1);
        let (_out, out) = mpsc::channel(1);
        let (peer, inbound) = mpsc::channel(1);
        peer.try_send(Inbound {
            meta: Meta::Session {
                kind: meta::CLOSE_REQUEST,
                id: 1,
                seq: 0,
                status: 0,
                payload_len: 0,
                suffix_len: 0,
            },
            payload: Vec::new(),
        })
        .unwrap_or_else(|_| panic!("close request should fit"));
        let session = udp_session::spawn(UdpSessionInit {
            socket: holder.clone(),
            bound_v6: false,
            peer: addr,
            id: 1,
            cipher,
            user: "alice".into(),
            pattern,
            table: Default::default(),
            die: stop.clone(),
            events,
            inbound,
            tasks: Tasks::current(Default::default(), Default::default()),
        });
        session.run(out).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while holder.strong_count() < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("detached close reply did not hold the socket");
        drop(socket);
        assert!(futures_util::poll!(&mut released).is_pending());
        stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), released)
            .await
            .expect("port stop leaked the pending detached close reply");
        std::net::UdpSocket::bind(addr).unwrap();
        drop(finish);
        reactor.await.unwrap();
    }
}
