use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant as StdInstant;

use concord_common::addr::unmap;
use concord_common::serve::{InboundCx, Peer, ReloadOutcome, ServeFuture, UdpEndpoint, UdpReload};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use super::auth::{new_session_id, valid_server_direction};
use super::session_io::{ServerOut, ServerSink, ServerStream};
use super::udp_session::{self, UdpSessionInit};
use super::{Shared, accept_session};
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
    ) -> io::Result<(UdpReload<Self>, ServeFuture)> {
        socket.set_nonblocking(true)?;
        let socket = Arc::new(UdpSocket::from_std(socket)?);
        let bound = socket.local_addr()?;
        let (tx, current) = watch::channel((self.shared.clone(), cx));
        let reload: UdpReload<Self> = Box::new(move |next, cx| {
            if tx.send((next.shared.clone(), cx)).is_ok() {
                ReloadOutcome::Applied
            } else {
                ReloadOutcome::Rebind
            }
        });
        let fut = Box::pin(async move {
            udp_loop(socket, bound, current).await;
        });
        Ok((reload, fut))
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
    socket: &UdpSocket,
    bound_v6: bool,
    datagram: &[u8],
    peer: SocketAddr,
) -> io::Result<()> {
    let target = match (bound_v6, peer) {
        (true, SocketAddr::V4(v4)) => SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port()),
        (_, peer) => peer,
    };
    match socket.send_to(datagram, target).await {
        Ok(_) => Ok(()),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

async fn udp_loop(
    socket: Arc<UdpSocket>,
    bound: SocketAddr,
    mut current: watch::Receiver<(Arc<Shared>, Arc<InboundCx>)>,
) {
    let bound_v6 = bound.is_ipv6();
    let local = SocketAddr::new(unmap(bound.ip()), bound.port());
    let die = CancellationToken::new();
    let table = Arc::new(Mutex::new(SessionTable::default()));
    let mut shared = current.borrow_and_update().0.clone();
    let mut buf = vec![0u8; 2048];
    let mut clean = tokio::time::interval(TICK);

    loop {
        tokio::select! {
            changed = current.changed() => {
                if changed.is_err() {
                    break;
                }
                shared = current.borrow_and_update().0.clone();
            }
            _ = clean.tick() => {
                lock(&table).prune_closed();
            }
            got = socket.recv_from(&mut buf) => {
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
                    die: &die,
                    cx: &cx,
                };
                handle_packet(&dispatch, peer, raw).await;
            }
        }
    }

    die.cancel();
    let mut guard = lock(&table);
    guard.by_key.clear();
    guard.by_peer.clear();
}

struct DispatchCx<'a> {
    shared: &'a Arc<Shared>,
    socket: &'a Arc<UdpSocket>,
    bound_v6: bool,
    local: SocketAddr,
    table: &'a Arc<Mutex<SessionTable>>,
    die: &'a CancellationToken,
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
                    dcx.shared.unix_secs(),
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
        die: dcx.die.clone(),
        events: events_tx,
        out: out_rx,
        inbound: inbound_rx,
        tasks: dcx.cx.tasks.clone(),
    });
    dcx.cx.tasks.spawn(session.run());
    let stream = ServerStream::new(id, sink, events_rx, meta::MAX_PDU);
    let peer = Peer {
        src: peer_src,
        local: dcx.local,
    };
    dcx.cx
        .tasks
        .spawn(accept_session(stream, user, peer, dcx.cx.clone(), false));
}

struct UdpSessionSink {
    out: mpsc::Sender<ServerOut>,
}

impl ServerSink for UdpSessionSink {
    fn sender(&self) -> mpsc::Sender<ServerOut> {
        self.out.clone()
    }

    fn queue_close(&self, id: u32) {
        let _ = self.out.try_send(ServerOut::Close { id });
    }

    fn forget(&self, _id: u32) {}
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
