use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use concord_common::serve::InboundCx;
use concord_common::{
    Address, BoxStream, FlowHandler, FlowMeta, Tasks, UdpFlow, UdpPayload, UdpReply,
};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use quinn_proto::ConnectionId;
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

pub(super) mod alloc;

use super::classify::classify_datagram;
use super::forwarder::{
    AUTH_CAPTURE_TTL, AUTH_DRAIN_TTL, FALLBACK_QUEUE, FORWARD_IDLE_TIMEOUT, JlsForwarder,
    LOCAL_CID_LEN, MAX_AUTHENTICATING_CONNS, MAX_AUTHENTICATING_CONNS_PER_CLIENT,
    MAX_CAPTURE_BYTES_PER_CLIENT, MAX_CAPTURE_BYTES_PER_CONN, MAX_CAPTURE_BYTES_PER_SERVER,
    MAX_FORWARD_CONNS, MAX_FORWARD_CONNS_PER_CLIENT, MAX_TENTATIVE_CLIENTS, MAX_TENTATIVE_FORWARDS,
    MAX_TENTATIVE_PATHS_PER_CLIENT, MIN_QUIC_INITIAL_LEN, QUIC_V1_BYTES, TENTATIVE_RATE_PER_SEC,
    UpstreamTarget,
};
use super::socket::{JlsUdpSocket, UdpRateLimiter};
use super::state::{ForwardPhase, ForwardState, IncomingAction, ReplyOutcome};
use crate::util::lock;

trait IncomingActionExt {
    fn deliver(self) -> bool;
}

impl IncomingActionExt for IncomingAction {
    fn deliver(self) -> bool {
        !matches!(self, Self::Drop)
    }
}

const UPSTREAM_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);
const UPSTREAM_PORT: u16 = 443;

#[derive(Default)]
struct MockRawState {
    sent: Vec<(SocketAddr, Vec<u8>)>,
    recv_queue: VecDeque<Vec<(Vec<u8>, RecvMeta)>>,
    fail_send_for: HashSet<SocketAddr>,
}

struct MockRawSocket {
    local: SocketAddr,
    segments: usize,
    state: Mutex<MockRawState>,
}

impl MockRawSocket {
    fn new(segments: usize) -> Arc<Self> {
        Arc::new(Self {
            local: SocketAddr::from((Ipv4Addr::LOCALHOST, 14_433)),
            segments,
            state: Mutex::default(),
        })
    }

    fn push_recv(&self, data: Vec<u8>, meta: RecvMeta) {
        lock(&self.state).recv_queue.push_back(vec![(data, meta)]);
    }

    fn push_recv_batch(&self, batch: Vec<(Vec<u8>, RecvMeta)>) {
        lock(&self.state).recv_queue.push_back(batch);
    }

    fn fail_send_for(&self, peer: SocketAddr) {
        lock(&self.state).fail_send_for.insert(peer);
    }

    fn clear_fail_send_for(&self, peer: SocketAddr) {
        lock(&self.state).fail_send_for.remove(&peer);
    }

    fn sent(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        lock(&self.state).sent.clone()
    }
}

impl std::fmt::Debug for MockRawSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockRawSocket").finish()
    }
}

struct AlwaysWritable;

impl std::fmt::Debug for AlwaysWritable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlwaysWritable").finish()
    }
}

impl UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for MockRawSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let mut st = lock(&self.state);
        if st.fail_send_for.contains(&transmit.destination) {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        st.sent
            .push((transmit.destination, transmit.contents.to_vec()));
        Ok(())
    }

    fn poll_recv(
        &self,
        _cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut st = lock(&self.state);
        let Some(batch) = st.recv_queue.pop_front() else {
            return Poll::Pending;
        };
        let n = batch.len().min(bufs.len()).min(meta.len());
        for (i, (data, m)) in batch.into_iter().take(n).enumerate() {
            bufs[i][..data.len()].copy_from_slice(&data);
            meta[i] = m;
        }
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn max_transmit_segments(&self) -> usize {
        self.segments
    }

    fn max_receive_segments(&self) -> usize {
        self.segments
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

#[derive(Default)]
struct MockFlowState {
    received: Vec<(SocketAddr, Vec<u8>)>,
    replies: Vec<Arc<dyn UdpReply>>,
    replies_by_peer: HashMap<SocketAddr, Arc<dyn UdpReply>>,
}

struct MockHandler {
    state: Mutex<MockFlowState>,
    notify: Notify,
}

impl MockHandler {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::default(),
            notify: Notify::new(),
        })
    }

    fn received_count(&self) -> usize {
        lock(&self.state).received.len()
    }

    fn last_reply(&self) -> Option<Arc<dyn UdpReply>> {
        lock(&self.state).replies.last().cloned()
    }

    fn reply_for(&self, peer: SocketAddr) -> Option<Arc<dyn UdpReply>> {
        lock(&self.state).replies_by_peer.get(&peer).cloned()
    }
}

impl FlowHandler for MockHandler {
    fn handle_tcp(&self, _meta: FlowMeta, _stream: BoxStream) {}

    fn handle_udp(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        let mut st = lock(&self.state);
        st.received.push((flow.src, payload.as_slice().to_vec()));
        st.replies.push(reply.clone());
        st.replies_by_peer.insert(flow.src, reply.clone());
        drop(st);
        self.notify.notify_waiters();
    }
}

fn make_forwarder(
    segments: usize,
) -> (
    Arc<JlsForwarder>,
    Arc<MockRawSocket>,
    Arc<MockHandler>,
    CancellationToken,
) {
    make_forwarder_with_rate_limit(segments, 0)
}

fn make_forwarder_with_rate_limit(
    segments: usize,
    rate_limit: u64,
) -> (
    Arc<JlsForwarder>,
    Arc<MockRawSocket>,
    Arc<MockHandler>,
    CancellationToken,
) {
    let raw = MockRawSocket::new(segments);
    let raw_dyn: Arc<dyn AsyncUdpSocket> = raw.clone();
    let handler = MockHandler::new();
    let tracker = TaskTracker::new();
    let stop = CancellationToken::new();
    let cx = Arc::new(InboundCx {
        name: Arc::from("sq"),
        handler: handler.clone(),
        special: None,
        tasks: Tasks::current(tracker, stop.clone()),
    });
    let upstream = UpstreamTarget {
        addr: format!("{UPSTREAM_IP}:{UPSTREAM_PORT}"),
        proxy: None,
        rate_limit,
    };
    let fwd = JlsForwarder::new(&raw_dyn, upstream, cx, stop.clone());
    (fwd, raw, handler, stop)
}

async fn close_fallback_via_send_error(
    fwd: &JlsForwarder,
    raw: &MockRawSocket,
    handler: &MockHandler,
    peer: SocketAddr,
) {
    while handler.reply_for(peer).is_none() {
        tokio::task::yield_now().await;
    }
    raw.fail_send_for(peer);
    let reply = handler.reply_for(peer).expect("reply sink registered");
    let real_up = Address::Socket(SocketAddr::from((UPSTREAM_IP, UPSTREAM_PORT)));
    let _ = std::future::poll_fn(|cx| reply.poll_write_back(cx, b"CLOSE", &real_up)).await;
    while fwd.has_fallback(peer) {
        tokio::task::yield_now().await;
    }
    raw.clear_fail_send_for(peer);
}

fn v1_initial(dcid: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0u8; MIN_QUIC_INITIAL_LEN];
    pkt[0] = 0xc3;
    pkt[1..5].copy_from_slice(&QUIC_V1_BYTES);
    pkt[5] = dcid.len() as u8;
    pkt[6..6 + dcid.len()].copy_from_slice(dcid);
    pkt
}

fn v1_initial_with_scid(dcid: &[u8], scid: &[u8]) -> Vec<u8> {
    let mut pkt = v1_initial(dcid);
    let scid_off = 6 + dcid.len();
    pkt[scid_off] = scid.len() as u8;
    pkt[scid_off + 1..scid_off + 1 + scid.len()].copy_from_slice(scid);
    pkt
}

fn long_header_with_scid(dcid: &[u8], scid: &[u8; LOCAL_CID_LEN]) -> Vec<u8> {
    let mut pkt = vec![0xc3, 0, 0, 0, 1, dcid.len() as u8];
    pkt.extend_from_slice(dcid);
    pkt.push(LOCAL_CID_LEN as u8);
    pkt.extend_from_slice(scid);
    pkt.extend_from_slice(&[0u8; 32]);
    pkt
}

fn short_header(dcid: &[u8; LOCAL_CID_LEN]) -> Vec<u8> {
    let mut pkt = vec![0x43];
    pkt.extend_from_slice(dcid);
    pkt.extend_from_slice(&[0xaa; 32]);
    pkt
}

#[tokio::test(start_paused = true)]
async fn quic_v1_initial_classifier_accepts_only_valid_v1_initials() {
    let (fwd, _raw, _handler, stop) = make_forwarder(1);
    let peer = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 9), 40_009));
    let valid = v1_initial(&[1, 2, 3, 4, 5, 6, 7, 8]);
    assert!(fwd.on_incoming(peer, &valid).deliver());
    assert_eq!(fwd.authenticating_count(), 1);

    let mut v2 = v1_initial(&[2; 8]);
    v2[1..5].copy_from_slice(&0x6b33_43cfu32.to_be_bytes());
    let mut greased = v1_initial(&[3; 8]);
    greased[0] = 0x80;
    let mut short_dcid = v1_initial(&[4; 8]);
    short_dcid[5] = 4;
    let mut client_vn = v1_initial(&[5; 8]);
    client_vn[1..5].copy_from_slice(&0u32.to_be_bytes());
    let mut v1_handshake = v1_initial(&[6; 8]);
    v1_handshake[0] = 0xe3;
    let mut long_dcid_v2 = vec![0xc3, 0x6b, 0x33, 0x43, 0xcf, 21];
    long_dcid_v2.extend_from_slice(&[0x77; 21]);
    long_dcid_v2.push(4);
    long_dcid_v2.extend_from_slice(&[0x88; 4]);
    long_dcid_v2.resize(MIN_QUIC_INITIAL_LEN, 0);

    // Packets forwarded to tentative camouflage (unsupported version, greased Fixed Bit,
    // short-DCID v1 Initial per `server.go:704-709`, short-header).
    for (idx, pkt) in [
        v2.as_slice(),
        greased.as_slice(),
        short_dcid.as_slice(),
        b"hello world".as_slice(),
    ]
    .into_iter()
    .enumerate()
    {
        let p = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 10 + idx as u8), 40_010));
        assert!(!fwd.on_incoming(p, pkt).deliver());
        assert!(
            fwd.has_tentative(p),
            "expected packet #{idx} to create a tentative camouflage entry"
        );
    }
    assert_eq!(fwd.tentative_count(), 4);

    // Packets silently dropped with NO tentative creation (`transport.go:608`, `server.go:426-567`).
    for (idx, pkt) in [
        &valid[..1199],
        client_vn.as_slice(),
        v1_handshake.as_slice(),
        long_dcid_v2.as_slice(),
    ]
    .into_iter()
    .enumerate()
    {
        let p = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 20 + idx as u8), 40_020));
        assert!(!fwd.on_incoming(p, pkt).deliver());
        assert!(
            !fwd.has_tentative(p),
            "expected packet #{idx} to be dropped silently without creating a tentative"
        );
    }
    assert_eq!(fwd.tentative_count(), 4);
    assert_eq!(fwd.authenticating_count(), 1);
    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn auth_handle_drop_releases_cid_and_prevents_leak_and_multi_conn_same_tuple_stays_isolated()
{
    let (fwd, _raw, _handler, stop) = make_forwarder(1);
    let peer = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 1), 40_000));
    let dcid1 = [0x11; 8];
    let scid1 = [0xa1; LOCAL_CID_LEN];
    let dcid2 = [0x22; 8];
    let scid2 = [0xa2; LOCAL_CID_LEN];

    assert!(fwd.on_incoming(peer, &v1_initial(&dcid1)).deliver());
    assert!(fwd.on_incoming(peer, &v1_initial(&dcid2)).deliver());
    assert_eq!(fwd.authenticating_count(), 2);

    // Pre-authentication output is blocked for both SCIDs.
    assert!(!fwd.allow_outgoing(peer, &long_header_with_scid(&dcid1, &scid1)));
    assert!(!fwd.allow_outgoing(peer, &long_header_with_scid(&dcid2, &scid2)));

    let claim1 = fwd
        .claim_capture(peer, ConnectionId::new(&dcid1), ConnectionId::new(&[]))
        .unwrap();
    let handle1 = fwd.authenticate_claimed(claim1, scid1).unwrap();
    let claim2 = fwd
        .claim_capture(peer, ConnectionId::new(&dcid2), ConnectionId::new(&[]))
        .unwrap();
    let handle2 = fwd.authenticate_claimed(claim2, scid2).unwrap();
    assert_eq!(fwd.authenticated_count(), 2);
    assert!(fwd.allow_outgoing(peer, &long_header_with_scid(&dcid1, &scid1)));
    assert!(fwd.allow_outgoing(peer, &long_header_with_scid(&dcid2, &scid2)));

    // Dropping conn 1 (handshake failure / timeout / close) revokes ONLY scid1; conn 2 stays live.
    drop(handle1);
    assert_eq!(fwd.authenticated_count(), 1);
    assert!(!fwd.allow_outgoing(peer, &long_header_with_scid(&dcid1, &scid1)));
    assert!(fwd.allow_outgoing(peer, &long_header_with_scid(&dcid2, &scid2)));
    assert!(fwd.allow_outgoing(peer, &short_header(&scid2)));

    // Dropping conn 2 leaves zero authenticated sessions and blocks all outgoing packets.
    drop(handle2);
    assert_eq!(fwd.authenticated_count(), 0);
    assert!(!fwd.allow_outgoing(peer, &long_header_with_scid(&dcid2, &scid2)));
    assert!(!fwd.allow_outgoing(peer, &short_header(&scid2)));
    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn nat_rebinding_routes_1rtt_packets_by_cid_and_never_forwards_upstream() {
    use quinn_proto::ConnectionIdGenerator;

    let (fwd, _raw, handler, stop) = make_forwarder(1);
    let old_peer = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 41_000));
    let new_peer = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 77), 55_555));
    let dcid = [0x33; 8];
    let scid = [0xb3; LOCAL_CID_LEN];

    // Extra CID generated by NeedIdentifiers before authenticate() must not route before auth,
    // and must route once the connection authenticates.
    let mut cid_gen = fwd.cid_generator();
    let extra_cid_raw = cid_gen.generate_cid();
    let extra_cid: [u8; LOCAL_CID_LEN] = extra_cid_raw[..].try_into().unwrap();
    assert!(
        !fwd.on_incoming(old_peer, &short_header(&extra_cid))
            .deliver()
    );

    assert!(fwd.on_incoming(old_peer, &v1_initial(&dcid)).deliver());
    let claim = fwd
        .claim_capture(old_peer, ConnectionId::new(&dcid), ConnectionId::new(&[]))
        .unwrap();
    let _handle = fwd.authenticate_claimed(claim, scid).unwrap();

    // After NAT rebinding to a completely different IP:port, 1-RTT packets (including RFC 9287
    // greased fixed-bit = 0 and NeedIdentifiers extra CIDs) go to quinn, never to jls-upstream.
    let mut greased_1rtt = short_header(&scid);
    greased_1rtt[0] = 0x03;
    assert!(fwd.on_incoming(new_peer, &short_header(&scid)).deliver());
    assert!(fwd.on_incoming(new_peer, &greased_1rtt).deliver());
    assert!(
        fwd.on_incoming(new_peer, &short_header(&extra_cid))
            .deliver()
    );
    tokio::task::yield_now().await;
    assert_eq!(fwd.tentative_count(), 1); // only the pre-auth probe above
    assert_eq!(fwd.fallback_count(), 0);
    assert_eq!(handler.received_count(), 1);
    assert!(fwd.allow_outgoing(new_peer, &short_header(&[0xff; LOCAL_CID_LEN])));
    assert!(fwd.allow_outgoing(new_peer, &greased_1rtt));

    // Unknown CID from the new address is NOT delivered to quinn; it goes to tentative forwarding.
    assert!(
        !fwd.on_incoming(new_peer, &short_header(&[0x99; LOCAL_CID_LEN]))
            .deliver()
    );
    assert_eq!(fwd.tentative_count(), 2);
    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn draining_cid_absorbs_trailing_packets_and_expires_after_ttl() {
    use quinn_proto::ConnectionIdGenerator;

    let (fwd, _raw, _handler, stop) = make_forwarder(1);
    let peer = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 3), 42_000));
    let dcid = [0x44; 8];
    let mut cid_gen = fwd.cid_generator();
    let scid: [u8; LOCAL_CID_LEN] = cid_gen.generate_cid()[..].try_into().unwrap();

    assert!(fwd.on_incoming(peer, &v1_initial(&dcid)).deliver());
    let claim = fwd
        .claim_capture(peer, ConnectionId::new(&dcid), ConnectionId::new(&[]))
        .unwrap();
    let handle = fwd.authenticate_claimed(claim, scid).unwrap();
    drop(handle);

    // Trailing CONNECTION_CLOSE for scid stays in quinn rather than leaking to upstream.
    assert!(fwd.on_incoming(peer, &short_header(&scid)).deliver());
    assert_eq!(fwd.tentative_count(), 0);

    tokio::time::advance(AUTH_DRAIN_TTL + Duration::from_millis(100)).await;
    fwd.sweep_expired(Instant::now());

    // Once drained past TTL, an unknown short-header packet enters tentative forwarding.
    assert!(!fwd.on_incoming(peer, &short_header(&scid)).deliver());
    assert_eq!(fwd.tentative_count(), 1);
    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn authenticating_caps_and_rate_limits_enforce_per_client_and_global_bounds() {
    let (fwd, _raw, _handler, stop) = make_forwarder(1);
    let ip_a = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1));

    // Per-client concurrent cap (16).
    for i in 0..MAX_AUTHENTICATING_CONNS_PER_CLIENT {
        let mut dcid = [0u8; 8];
        dcid[..2].copy_from_slice(&(i as u16).to_be_bytes());
        assert!(
            fwd.on_incoming(SocketAddr::new(ip_a, 10_000 + i as u16), &v1_initial(&dcid))
                .deliver()
        );
    }
    assert_eq!(
        fwd.authenticating_count(),
        MAX_AUTHENTICATING_CONNS_PER_CLIENT
    );
    // Auth reservation overflow routes to VersionProbe tentative (`server.go:794-799`).
    let overflow_peer = SocketAddr::new(ip_a, 20_000);
    assert!(
        !fwd.on_incoming(overflow_peer, &v1_initial(&[0xff; 8]))
            .deliver()
    );
    assert!(fwd.has_tentative(overflow_peer));

    // Per-client creation rate bucket (16/s): freeing all 16 slots at t=0 still rate-limits #17
    // (routing it to VersionProbe); after 1 s refill, a fresh flow enters authenticating.
    for i in 0..MAX_AUTHENTICATING_CONNS_PER_CLIENT {
        let mut dcid = [0u8; 8];
        dcid[..2].copy_from_slice(&(i as u16).to_be_bytes());
        let p = SocketAddr::new(ip_a, 10_000 + i as u16);
        let claim = fwd
            .claim_capture(p, ConnectionId::new(&dcid), ConnectionId::new(&[]))
            .unwrap();
        let h = fwd
            .authenticate_claimed(claim, [i as u8; LOCAL_CID_LEN])
            .unwrap();
        drop(h);
    }
    assert_eq!(fwd.authenticating_count(), 0);
    let rate_peer = SocketAddr::new(ip_a, 20_001);
    assert!(
        !fwd.on_incoming(rate_peer, &v1_initial(&[0xfe; 8]))
            .deliver()
    );
    assert!(fwd.has_tentative(rate_peer));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(
        fwd.on_incoming(SocketAddr::new(ip_a, 20_002), &v1_initial(&[0xfd; 8]))
            .deliver()
    );

    // Global concurrent cap (256 across 16 distinct IPs).
    tokio::time::advance(Duration::from_secs(2)).await;
    let (fwd2, _r2, _h2, stop2) = make_forwarder(1);
    for idx in 0..MAX_AUTHENTICATING_CONNS {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 2, (idx / 16) as u8, 1));
        let mut dcid = [0u8; 8];
        dcid[..2].copy_from_slice(&(idx as u16).to_be_bytes());
        assert!(
            fwd2.on_incoming(SocketAddr::new(ip, 30_000 + idx as u16), &v1_initial(&dcid))
                .deliver()
        );
    }
    assert_eq!(fwd2.authenticating_count(), MAX_AUTHENTICATING_CONNS);
    let extra_ip = IpAddr::V4(Ipv4Addr::new(10, 3, 0, 1));
    assert!(
        !fwd2
            .on_incoming(SocketAddr::new(extra_ip, 40_000), &v1_initial(&[0xab; 8]))
            .deliver()
    );

    // Global creation rate bucket (AUTH_RATE_PER_SEC = 256/s): freeing one slot at t=0 leaves
    // authenticating_count() == 255 < 256, yet #257 in the same instant is still rate-limited.
    let claim_free = fwd2
        .claim_capture(
            SocketAddr::from((Ipv4Addr::new(10, 2, 0, 1), 30_000)),
            ConnectionId::new(&[0u8; 8]),
            ConnectionId::new(&[]),
        )
        .unwrap();
    let h_free = fwd2
        .authenticate_claimed(claim_free, [0xee; LOCAL_CID_LEN])
        .unwrap();
    drop(h_free);
    assert_eq!(fwd2.authenticating_count(), MAX_AUTHENTICATING_CONNS - 1);
    let global_rate_peer = SocketAddr::new(extra_ip, 40_001);
    assert!(
        !fwd2
            .on_incoming(global_rate_peer, &v1_initial(&[0xac; 8]))
            .deliver()
    );
    assert!(fwd2.has_tentative(global_rate_peer));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(
        fwd2.on_incoming(SocketAddr::new(extra_ip, 40_002), &v1_initial(&[0xad; 8]))
            .deliver()
    );

    stop.cancel();
    stop2.cancel();
}

#[tokio::test(start_paused = true)]
async fn capture_byte_caps_enforce_per_conn_10m_per_client_20m_and_global_100m() {
    let (fwd, _raw, _handler, stop) = make_forwarder(1);
    let big_chunk = vec![0x00u8; 2 << 20]; // 2 MiB synthetic retransmit chunk

    // 1. Per-connection 10 MiB cap.
    let ip1 = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1));
    let mut pkt = v1_initial(&[1; 8]);
    pkt.resize(big_chunk.len(), 0);
    assert!(fwd.on_incoming(SocketAddr::new(ip1, 1001), &pkt).deliver()); // 2 MiB
    for _ in 0..4 {
        assert!(fwd.on_incoming(SocketAddr::new(ip1, 1001), &pkt).deliver()); // +8 MiB = 10 MiB
    }
    assert_eq!(
        fwd.authenticating_overflow(ConnectionId::new(&[1; 8])),
        Some(false)
    );
    assert_eq!(fwd.authenticating_bytes(), MAX_CAPTURE_BYTES_PER_CONN);
    // Exceeding 10 MiB overflows this connection and releases its captured bytes.
    assert!(fwd.on_incoming(SocketAddr::new(ip1, 1001), &pkt).deliver());
    assert_eq!(
        fwd.authenticating_overflow(ConnectionId::new(&[1; 8])),
        Some(true)
    );
    assert_eq!(fwd.authenticating_bytes(), 0);

    // 2. Per-client 20 MiB cap across multiple connections from same IP.
    for conn_idx in 0u8..2 {
        let mut p = v1_initial(&[10 + conn_idx; 8]);
        p.resize(MAX_CAPTURE_BYTES_PER_CONN, 0);
        assert!(
            fwd.on_incoming(SocketAddr::new(ip1, 1100 + u16::from(conn_idx)), &p)
                .deliver()
        );
    }
    assert_eq!(fwd.authenticating_bytes(), MAX_CAPTURE_BYTES_PER_CLIENT);
    // 3rd connection from same IP exceeds 20 MiB per-client budget -> overflows immediately.
    let mut p3 = v1_initial(&[12; 8]);
    p3.resize(4096, 0);
    assert!(fwd.on_incoming(SocketAddr::new(ip1, 1102), &p3).deliver());
    assert_eq!(
        fwd.authenticating_overflow(ConnectionId::new(&[12; 8])),
        Some(true)
    );
    assert_eq!(fwd.authenticating_bytes(), MAX_CAPTURE_BYTES_PER_CLIENT);

    // 3. Server-wide 100 MiB cap across 5 distinct client IPs (20 MiB each).
    for ip_idx in 2u8..6 {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 10, 0, ip_idx));
        for conn_idx in 0u8..2 {
            let mut p = v1_initial(&[ip_idx * 10 + conn_idx; 8]);
            p.resize(MAX_CAPTURE_BYTES_PER_CONN, 0);
            assert!(
                fwd.on_incoming(SocketAddr::new(ip, 1200 + u16::from(conn_idx)), &p)
                    .deliver()
            );
        }
    }
    assert_eq!(fwd.authenticating_bytes(), MAX_CAPTURE_BYTES_PER_SERVER);
    let ip_extra = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 99));
    assert!(
        fwd.on_incoming(SocketAddr::new(ip_extra, 1300), &v1_initial(&[99; 8]))
            .deliver()
    );
    assert_eq!(
        fwd.authenticating_overflow(ConnectionId::new(&[99; 8])),
        Some(true)
    );
    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn tentative_evicts_oldest_on_full_and_promotes_only_after_verified_upstream_reply() {
    let (fwd, raw, handler, stop) = make_forwarder(1);
    let ip = IpAddr::V4(Ipv4Addr::new(10, 20, 0, 1));

    // Fill per-client tentative cap (16) without upstream replies: zero formal fallbacks consumed.
    for i in 0..MAX_TENTATIVE_PATHS_PER_CLIENT {
        let peer = SocketAddr::new(ip, 5000 + i as u16);
        assert!(!fwd.on_incoming(peer, b"STRANGER-UDP").deliver());
    }
    assert_eq!(fwd.tentative_count(), MAX_TENTATIVE_PATHS_PER_CLIENT);
    assert_eq!(fwd.fallback_count(), 0);
    assert!(fwd.has_tentative(SocketAddr::new(ip, 5000)));

    // After rate refill, 17th tentative evicts the oldest tentative (port 5000).
    tokio::time::advance(Duration::from_secs(1)).await;
    let peer_new = SocketAddr::new(ip, 5000 + MAX_TENTATIVE_PATHS_PER_CLIENT as u16);
    assert!(!fwd.on_incoming(peer_new, b"STRANGER-UDP-17").deliver());
    assert_eq!(fwd.tentative_count(), MAX_TENTATIVE_PATHS_PER_CLIENT);
    assert!(!fwd.has_tentative(SocketAddr::new(ip, 5000)));
    assert!(fwd.has_tentative(peer_new));

    // Wait for mock handler to capture the reply sink for peer_new.
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    let reply = handler.last_reply().expect("tentative dialed upstream");

    // Spoofed third-party reply is dropped and does NOT promote to formal fallback.
    let spoofed = Address::Socket(SocketAddr::from((Ipv4Addr::new(203, 0, 113, 99), 9999)));
    let _ = std::future::poll_fn(|cx| reply.poll_write_back(cx, b"SPOOFED", &spoofed)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(raw.sent().is_empty());
    assert_eq!(fwd.fallback_count(), 0);
    assert!(fwd.has_tentative(peer_new));

    // First verified upstream reply on a Path tentative is relayed, but does NOT promote yet
    // (`jls_forwarder.go:1074-1092`: Path requires reply -> client follow-up -> reply).
    let real_up = Address::Socket(SocketAddr::from((UPSTREAM_IP, UPSTREAM_PORT)));
    let _ = std::future::poll_fn(|cx| reply.poll_write_back(cx, b"REAL-REPLY-1", &real_up)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(raw.sent(), vec![(peer_new, b"REAL-REPLY-1".to_vec())]);
    assert!(fwd.has_tentative(peer_new));
    assert!(!fwd.has_fallback(peer_new));

    // A second upstream reply before any client follow-up still does NOT promote.
    let _ = std::future::poll_fn(|cx| reply.poll_write_back(cx, b"REAL-REPLY-1B", &real_up)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(fwd.has_tentative(peer_new));
    assert!(!fwd.has_fallback(peer_new));

    // Client follow-up packet forwarded + next verified upstream reply completes the round trip
    // and promotes peer_new to formal fallback.
    let before_up = handler.received_count();
    assert!(!fwd.on_incoming(peer_new, b"STRANGER-FOLLOWUP").deliver());
    while handler.received_count() == before_up {
        tokio::task::yield_now().await;
    }
    let _ = std::future::poll_fn(|cx| reply.poll_write_back(cx, b"REAL-REPLY-2", &real_up)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        raw.sent().last(),
        Some(&(peer_new, b"REAL-REPLY-2".to_vec()))
    );
    assert!(!fwd.has_tentative(peer_new));
    assert!(fwd.has_fallback(peer_new));
    assert_eq!(fwd.fallback_count(), 1);
    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn formal_fallback_caps_and_idle_timeout_reclaim_under_paused_clock() {
    let (fwd, raw, handler, stop) = make_forwarder(1);
    let ip = IpAddr::V4(Ipv4Addr::new(10, 30, 0, 1));

    // Capture 16 Initials at t=0, then advance 1 s so `auth_rate` refills before we spend
    // `FORWARD_PER_CLIENT_RATE_PER_SEC` (16/s) via `fallback()` at t=1 s.
    let dcids: Vec<[u8; 8]> = (0..MAX_FORWARD_CONNS_PER_CLIENT)
        .map(|i| [0x50, i as u8, 0, 0, 0, 0, 0, 0])
        .collect();
    for (i, dcid) in dcids.iter().enumerate() {
        let peer = SocketAddr::new(ip, 6000 + i as u16);
        assert!(fwd.on_incoming(peer, &v1_initial(dcid)).deliver());
    }
    tokio::time::advance(Duration::from_secs(1)).await;
    for (i, dcid) in dcids.iter().enumerate() {
        let p = SocketAddr::new(ip, 6000 + i as u16);
        let claim = fwd
            .claim_capture(p, ConnectionId::new(dcid), ConnectionId::new(&[]))
            .unwrap();
        fwd.fallback_claimed(claim);
    }
    assert_eq!(fwd.fallback_count(), MAX_FORWARD_CONNS_PER_CLIENT);

    // Free 1 slot at t=1 s via real production send-error exit so concurrency is 15 < 16 while
    // `auth_rate` has tokens; the 17th fallback is blocked purely by `FORWARD_PER_CLIENT_RATE_PER_SEC` (16/s).
    close_fallback_via_send_error(&fwd, &raw, &handler, SocketAddr::new(ip, 6000)).await;
    assert_eq!(fwd.fallback_count(), MAX_FORWARD_CONNS_PER_CLIENT - 1);
    let dcid_rate = [0x50, 98, 0, 0, 0, 0, 0, 0];
    let peer_rate = SocketAddr::new(ip, 6098);
    assert!(
        fwd.on_incoming(peer_rate, &v1_initial(&dcid_rate))
            .deliver()
    );
    let claim_rate = fwd
        .claim_capture(
            peer_rate,
            ConnectionId::new(&dcid_rate),
            ConnectionId::new(&[]),
        )
        .unwrap();
    fwd.fallback_claimed(claim_rate);
    assert_eq!(fwd.fallback_count(), MAX_FORWARD_CONNS_PER_CLIENT - 1);
    assert!(!fwd.has_fallback(peer_rate));

    // After 1 s rate refill, filling the freed slot succeeds back to 16.
    tokio::time::advance(Duration::from_secs(1)).await;
    let dcid_refill = [0x50, 97, 0, 0, 0, 0, 0, 0];
    let peer_refill = SocketAddr::new(ip, 6097);
    assert!(
        fwd.on_incoming(peer_refill, &v1_initial(&dcid_refill))
            .deliver()
    );
    let claim_refill = fwd
        .claim_capture(
            peer_refill,
            ConnectionId::new(&dcid_refill),
            ConnectionId::new(&[]),
        )
        .unwrap();
    fwd.fallback_claimed(claim_refill);
    assert_eq!(fwd.fallback_count(), MAX_FORWARD_CONNS_PER_CLIENT);

    // 17th formal fallback from same IP is rejected by MAX_FORWARD_CONNS_PER_CLIENT even after refill.
    tokio::time::advance(Duration::from_secs(2)).await;
    let dcid17 = [0x50, 99, 0, 0, 0, 0, 0, 0];
    let peer17 = SocketAddr::new(ip, 6099);
    assert!(fwd.on_incoming(peer17, &v1_initial(&dcid17)).deliver());
    let claim17 = fwd
        .claim_capture(peer17, ConnectionId::new(&dcid17), ConnectionId::new(&[]))
        .unwrap();
    fwd.fallback_claimed(claim17);
    assert_eq!(fwd.fallback_count(), MAX_FORWARD_CONNS_PER_CLIENT);
    assert!(!fwd.has_fallback(peer17));

    // Advance past FORWARD_IDLE_TIMEOUT (120 s) so all idle fallback tasks reclaim their slots.
    tokio::time::advance(FORWARD_IDLE_TIMEOUT + Duration::from_secs(1)).await;
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    assert_eq!(fwd.fallback_count(), 0);
    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn auth_capture_ttl_sweeps_stale_capture_to_fallback_under_paused_clock() {
    let (fwd, _raw, handler, stop) = make_forwarder(1);
    let peer = SocketAddr::from((Ipv4Addr::new(10, 40, 0, 1), 7000));
    let dcid = [0x66; 8];

    assert!(fwd.on_incoming(peer, &v1_initial(&dcid)).deliver());
    assert_eq!(fwd.authenticating_count(), 1);
    assert_eq!(fwd.fallback_count(), 0);

    // Before AUTH_CAPTURE_TTL (5 s), capture remains authenticating.
    tokio::time::advance(AUTH_CAPTURE_TTL - Duration::from_secs(1)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(fwd.authenticating_count(), 1);
    assert_eq!(fwd.fallback_count(), 0);

    // Past AUTH_CAPTURE_TTL, periodic background sweeper promotes it to fallback and replays packet.
    tokio::time::advance(Duration::from_secs(2)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(fwd.authenticating_count(), 0);
    assert_eq!(fwd.fallback_count(), 1);
    assert_eq!(handler.received_count(), 1);
    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn gro_coalesced_batch_splits_by_stride_and_forwards_gso_capability() {
    let (fwd, raw, handler, stop) = make_forwarder(16);
    let raw_dyn: Arc<dyn AsyncUdpSocket> = raw.clone();
    let sock = JlsUdpSocket::new(raw_dyn, fwd.clone());
    assert_eq!(sock.max_transmit_segments(), 16);
    assert_eq!(sock.max_receive_segments(), 16);

    let peer = SocketAddr::from((Ipv4Addr::new(10, 50, 0, 1), 8000));
    let dcid = [0x77; 8];
    let scid = [0xd7; LOCAL_CID_LEN];
    assert!(fwd.on_incoming(peer, &v1_initial(&dcid)).deliver());
    let claim = fwd
        .claim_capture(peer, ConnectionId::new(&dcid), ConnectionId::new(&[]))
        .unwrap();
    let _auth = fwd.authenticate_claimed(claim, scid).unwrap();

    // Case A: all 3 GRO segments belong to authenticated CID -> delivered intact zero-copy.
    let stride = 64usize;
    let mut authed_seg = vec![0x43; stride];
    authed_seg[1..1 + LOCAL_CID_LEN].copy_from_slice(&scid);
    let mut batch_a = Vec::with_capacity(stride * 3);
    for _ in 0..3 {
        batch_a.extend_from_slice(&authed_seg);
    }
    raw.push_recv(
        batch_a.clone(),
        RecvMeta {
            addr: peer,
            len: batch_a.len(),
            stride,
            ecn: None,
            dst_ip: None,
        },
    );
    let mut storage = [vec![0u8; 4096], vec![0u8; 4096]];
    let mut meta = [RecvMeta::default(); 2];
    let n = tokio::time::timeout(
        Duration::from_secs(1),
        std::future::poll_fn(|cx| {
            let [s0, s1] = &mut storage;
            let mut slices = [IoSliceMut::new(s0), IoSliceMut::new(s1)];
            sock.poll_recv(cx, &mut slices, &mut meta)
        }),
    )
    .await
    .expect("all-authenticated GRO batch must resolve immediately")
    .unwrap();
    assert_eq!(n, 1);
    assert_eq!(meta[0].len, stride * 3);
    assert_eq!(meta[0].stride, stride);
    assert_eq!(handler.received_count(), 0);

    // Case B: mixed GRO batch (authed, stranger, authed) -> stranger forwarded, 2 authed delivered.
    let stranger_seg = vec![0x01u8; stride];
    let mut batch_b = Vec::with_capacity(stride * 3);
    batch_b.extend_from_slice(&authed_seg);
    batch_b.extend_from_slice(&stranger_seg);
    batch_b.extend_from_slice(&authed_seg);
    raw.push_recv(
        batch_b.clone(),
        RecvMeta {
            addr: peer,
            len: batch_b.len(),
            stride,
            ecn: None,
            dst_ip: None,
        },
    );
    let n2 = tokio::time::timeout(
        Duration::from_secs(1),
        std::future::poll_fn(|cx| {
            let [s0, s1] = &mut storage;
            let mut slices = [IoSliceMut::new(s0), IoSliceMut::new(s1)];
            sock.poll_recv(cx, &mut slices, &mut meta)
        }),
    )
    .await
    .expect("mixed GRO batch must resolve immediately")
    .unwrap();
    assert_eq!(n2, 2);
    assert_eq!(meta[0].len, stride);
    assert_eq!(meta[0].stride, stride);
    assert_eq!(meta[1].len, stride);
    assert_eq!(meta[1].stride, stride);
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(handler.received_count(), 1);
    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn retained_segments_keep_receive_order_across_slots() {
    let (fwd, raw, _handler, stop) = make_forwarder(16);
    let socket = JlsUdpSocket::new(raw.clone(), fwd.clone());
    let peer = SocketAddr::from((Ipv4Addr::new(10, 50, 0, 2), 8000));
    let dcid = [0x78; 8];
    let scid = [0xd8; LOCAL_CID_LEN];
    assert!(fwd.on_incoming(peer, &v1_initial(&dcid)).deliver());
    let claim = fwd
        .claim_capture(peer, ConnectionId::new(&dcid), ConnectionId::new(&[]))
        .unwrap();
    let _auth = fwd.authenticate_claimed(claim, scid).unwrap();

    let stride = 64usize;
    let authed = |tag: u8| {
        let mut seg = vec![0x43; stride];
        seg[1..1 + LOCAL_CID_LEN].copy_from_slice(&scid);
        seg[stride - 1] = tag;
        seg
    };
    let slot = |segments: &[Vec<u8>]| {
        let data = segments.concat();
        let meta = RecvMeta {
            addr: peer,
            len: data.len(),
            stride,
            ecn: None,
            dst_ip: None,
        };
        (data, meta)
    };
    raw.push_recv_batch(vec![
        slot(&[authed(1)]),
        slot(&[authed(2), vec![0x01; stride]]),
        slot(&[authed(3), authed(4)]),
        slot(&[authed(5)]),
    ]);

    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut storage: [Vec<u8>; 4] = std::array::from_fn(|_| vec![0u8; 4096]);
    let mut meta = [RecvMeta::default(); 4];
    let mut delivered = Vec::new();
    loop {
        let mut slices = storage.each_mut().map(|buf| IoSliceMut::new(buf));
        let Poll::Ready(Ok(count)) = socket.poll_recv(&mut cx, &mut slices, &mut meta) else {
            break;
        };
        for (buf, meta) in storage.iter().zip(&meta).take(count) {
            delivered.extend_from_slice(&buf[..meta.len]);
        }
    }
    assert_eq!(delivered, [1, 2, 3, 4, 5].map(authed).concat());
    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn authenticated_subsequent_initial_to_server_scid_never_captures_or_leaks_to_upstream() {
    let (fwd, _raw, handler, stop) = make_forwarder(1);
    let peer = SocketAddr::from((Ipv4Addr::new(10, 60, 0, 1), 9001));
    let orig_dcid = [0x88; 8];
    let scid = [0xe8; LOCAL_CID_LEN];

    assert!(fwd.on_incoming(peer, &v1_initial(&orig_dcid)).deliver());
    let claim = fwd
        .claim_capture(peer, ConnectionId::new(&orig_dcid), ConnectionId::new(&[]))
        .unwrap();
    let _auth = fwd.authenticate_claimed(claim, scid).unwrap();

    // Client's second flight (e.g. jls-quic-go coalesced Initial(ACK) + Handshake(ClientFinished))
    // addresses DCID = server's initial_scid and is padded to 1280 B.
    let mut second_flight = v1_initial(&scid);
    second_flight.resize(1280, 0xaa);
    assert!(fwd.on_incoming(peer, &second_flight).deliver());
    assert_eq!(fwd.authenticating_count(), 0);
    assert_eq!(fwd.fallback_count(), 0);

    // Advance paused clock past AUTH_CAPTURE_TTL (5 s): nothing swept, 0 upstream packets.
    tokio::time::advance(AUTH_CAPTURE_TTL + Duration::from_secs(2)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(fwd.authenticating_count(), 0);
    assert_eq!(fwd.fallback_count(), 0);
    assert_eq!(handler.received_count(), 0);
    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn failed_initial_flood_never_evicts_authenticated_cid_from_quinn_routing() {
    use quinn_proto::ConnectionIdGenerator;

    let (fwd, _raw, handler, stop) = make_forwarder(1);
    let authed_peer = SocketAddr::from((Ipv4Addr::new(10, 70, 0, 1), 40_000));
    let migrated_peer = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 88), 51_234));
    let mut cid_gen = fwd.cid_generator();
    let orig_dcid = [0x91; 8];
    let initial_scid: [u8; LOCAL_CID_LEN] = cid_gen.generate_cid()[..].try_into().unwrap();
    let migrated_cid: [u8; LOCAL_CID_LEN] = cid_gen.generate_cid()[..].try_into().unwrap();

    assert!(
        fwd.on_incoming(authed_peer, &v1_initial(&orig_dcid))
            .deliver()
    );
    let claim = fwd
        .claim_capture(
            authed_peer,
            ConnectionId::new(&orig_dcid),
            ConnectionId::new(&[]),
        )
        .unwrap();
    let _auth = fwd.authenticate_claimed(claim, initial_scid).unwrap();

    // Flood > 2048 failed unauthenticated Initials and simulate Endpoint::initial_close
    // generating a fresh CID on every failure.
    for i in 0..2500u32 {
        if i > 0 && i % 200 == 0 {
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        let ip = IpAddr::V4(Ipv4Addr::new(
            10,
            71,
            ((i / 250) & 0xff) as u8,
            (i % 250 + 1) as u8,
        ));
        let mut dcid = [0u8; 8];
        dcid[..4].copy_from_slice(&i.to_be_bytes());
        let flood_peer = SocketAddr::new(ip, 10_000 + (i % 50_000) as u16);
        let _ = fwd.on_incoming(flood_peer, &v1_initial(&dcid)).deliver();
        let close_cid: [u8; LOCAL_CID_LEN] = cid_gen.generate_cid()[..].try_into().unwrap();
        // Unauthenticated initial_close must be blocked by allow_outgoing (never emitted).
        assert!(!fwd.allow_outgoing(flood_peer, &long_header_with_scid(&dcid, &close_cid)));
        if let Some(claim) =
            fwd.claim_capture(flood_peer, ConnectionId::new(&dcid), ConnectionId::new(&[]))
        {
            fwd.fallback_claimed(claim);
        }
    }

    let upstream_before = handler.received_count();
    let tentatives_before = fwd.tentative_count();

    // Authenticated connection's initial_scid AND migrated extra CID (including greased fixed bit)
    // must still route straight to quinn with 0 packets sent to jls-upstream.
    let mut greased = short_header(&migrated_cid);
    greased[0] = 0x03;
    assert!(
        fwd.on_incoming(migrated_peer, &short_header(&initial_scid))
            .deliver()
    );
    assert!(
        fwd.on_incoming(migrated_peer, &short_header(&migrated_cid))
            .deliver()
    );
    assert!(fwd.on_incoming(migrated_peer, &greased).deliver());
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(fwd.tentative_count(), tentatives_before);
    assert_eq!(handler.received_count(), upstream_before);
    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn fallback_queue_stays_bounded() {
    // FALLBACK_QUEUE (64): without yielding, initial packet + 64 queued fit; excess dropped.
    let (fwd, _raw, handler, stop) = make_forwarder(1);
    let peer = SocketAddr::from((Ipv4Addr::new(10, 80, 0, 1), 12_000));
    let dcid = [0x92; 8];
    assert!(fwd.on_incoming(peer, &v1_initial(&dcid)).deliver());
    let claim = fwd
        .claim_capture(peer, ConnectionId::new(&dcid), ConnectionId::new(&[]))
        .unwrap();
    fwd.fallback_claimed(claim);
    assert_eq!(fwd.fallback_count(), 1);
    for seq in 0..(FALLBACK_QUEUE + 10) {
        let pkt = vec![0x01u8, (seq & 0xff) as u8, 0xaa, 0xbb];
        assert!(!fwd.on_incoming(peer, &pkt).deliver());
    }
    for _ in 0..32 {
        tokio::task::yield_now().await;
    }
    assert_eq!(handler.received_count(), 1 + FALLBACK_QUEUE);
    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn global_tentative_cap_and_rate_buckets_bound_camouflage_creation() {
    // 1. Per-client rate bucket (16/s) rejects #17 at t=0 WITHOUT spuriously evicting oldest.
    let (fwd1, _r1, _h1, stop1) = make_forwarder(1);
    let ip1 = IpAddr::V4(Ipv4Addr::new(10, 81, 0, 1));
    for i in 0..MAX_TENTATIVE_PATHS_PER_CLIENT {
        assert!(
            !fwd1
                .on_incoming(SocketAddr::new(ip1, 5000 + i as u16), b"STRANGER")
                .deliver()
        );
    }
    let peer17 = SocketAddr::new(ip1, 5000 + MAX_TENTATIVE_PATHS_PER_CLIENT as u16);
    assert!(!fwd1.on_incoming(peer17, b"RATE-LIMITED").deliver());
    assert_eq!(fwd1.tentative_count(), MAX_TENTATIVE_PATHS_PER_CLIENT);
    assert!(fwd1.has_tentative(SocketAddr::new(ip1, 5000)));
    assert!(!fwd1.has_tentative(peer17));
    stop1.cancel();

    // 2. Global TENTATIVE_RATE_PER_SEC (64/s) & global MAX_TENTATIVE_FORWARDS (64).
    let (fwd2, _r2, _h2, stop2) = make_forwarder(1);
    for idx in 0..MAX_TENTATIVE_FORWARDS {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 82, (idx / 16) as u8, 1));
        assert!(
            !fwd2
                .on_incoming(SocketAddr::new(ip, 6000 + idx as u16), b"STRANGER")
                .deliver()
        );
    }
    assert_eq!(fwd2.tentative_count(), MAX_TENTATIVE_FORWARDS);
    let oldest_global = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 82, 0, 1)), 6000);
    let peer65 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 82, 99, 1)), 7000);
    // At t=0 global rate bucket (64/s) is empty -> rejected without evicting oldest_global.
    assert!(!fwd2.on_incoming(peer65, b"STRANGER-65").deliver());
    assert!(fwd2.has_tentative(oldest_global));
    assert!(!fwd2.has_tentative(peer65));
    // After 1 s refill, #65 succeeds and evicts oldest_global while capping total at 64.
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(!fwd2.on_incoming(peer65, b"STRANGER-65").deliver());
    assert_eq!(fwd2.tentative_count(), MAX_TENTATIVE_FORWARDS);
    assert!(!fwd2.has_tentative(oldest_global));
    assert!(fwd2.has_tentative(peer65));
    stop2.cancel();
}

#[tokio::test(start_paused = true)]
async fn global_forward_cap_rate_bucket_and_client_table_stay_bounded() {
    // 1. Global FORWARD_RATE_PER_SEC (64/s) + global MAX_FORWARD_CONNS (256).
    let (fwd, _raw, _handler, stop) = make_forwarder(1);
    // Batch 1 (65 distinct flows across 17 IPs, <= 4 per IP): 64 succeed, 65th rate-limited.
    for idx in 0..65usize {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 83, (idx / 4) as u8, 1));
        let mut dcid = [0u8; 8];
        dcid[..2].copy_from_slice(&(idx as u16).to_be_bytes());
        let peer = SocketAddr::new(ip, 10_000 + idx as u16);
        assert!(fwd.on_incoming(peer, &v1_initial(&dcid)).deliver());
        let claim = fwd
            .claim_capture(peer, ConnectionId::new(&dcid), ConnectionId::new(&[]))
            .unwrap();
        fwd.fallback_claimed(claim);
    }
    assert_eq!(fwd.fallback_count(), 64);

    // Fill remaining 192 formal slots in 3 refills of 64/s across distinct IPs (<= 16 per IP).
    for batch in 1..4usize {
        tokio::time::advance(Duration::from_secs(1)).await;
        for j in 0..64usize {
            let idx = batch * 64 + j;
            let ip = IpAddr::V4(Ipv4Addr::new(10, 84, (idx / 16) as u8, 1));
            let mut dcid = [0u8; 8];
            dcid[..2].copy_from_slice(&(idx as u16).to_be_bytes());
            let peer = SocketAddr::new(ip, 20_000 + idx as u16);
            assert!(fwd.on_incoming(peer, &v1_initial(&dcid)).deliver());
            let claim = fwd
                .claim_capture(peer, ConnectionId::new(&dcid), ConnectionId::new(&[]))
                .unwrap();
            fwd.fallback_claimed(claim);
        }
    }
    assert_eq!(fwd.fallback_count(), MAX_FORWARD_CONNS);

    // Refill rate buckets and try #257 from a brand-new IP -> rejected by MAX_FORWARD_CONNS.
    tokio::time::advance(Duration::from_secs(2)).await;
    let peer257 = SocketAddr::from((Ipv4Addr::new(10, 85, 0, 1), 30_000));
    let dcid257 = [0xd7; 8];
    assert!(fwd.on_incoming(peer257, &v1_initial(&dcid257)).deliver());
    let claim257 = fwd
        .claim_capture(peer257, ConnectionId::new(&dcid257), ConnectionId::new(&[]))
        .unwrap();
    fwd.fallback_claimed(claim257);
    assert_eq!(fwd.fallback_count(), MAX_FORWARD_CONNS);
    assert!(!fwd.has_fallback(peer257));
    stop.cancel();

    // 2. MAX_TENTATIVE_CLIENTS (1024): cycling > 1024 distinct IPs bounds clients table at 1024.
    let (fwd2, _r2, _h2, stop2) = make_forwarder(1);
    for idx in 0..(MAX_TENTATIVE_CLIENTS + 50) {
        if idx > 0 && idx % 200 == 0 {
            tokio::time::advance(Duration::from_secs(1)).await;
        }
        let ip = IpAddr::V4(Ipv4Addr::new(
            10,
            86,
            ((idx / 250) & 0xff) as u8,
            (idx % 250 + 1) as u8,
        ));
        let mut dcid = [0u8; 8];
        dcid[..4].copy_from_slice(&(idx as u32).to_be_bytes());
        let peer = SocketAddr::new(ip, 40_000);
        assert!(fwd2.on_incoming(peer, &v1_initial(&dcid)).deliver());
        let claim = fwd2
            .claim_capture(peer, ConnectionId::new(&dcid), ConnectionId::new(&[]))
            .unwrap();
        let h = fwd2
            .authenticate_claimed(claim, [0xaa; LOCAL_CID_LEN])
            .unwrap();
        drop(h);
    }
    assert_eq!(fwd2.client_count(), MAX_TENTATIVE_CLIENTS);
    stop2.cancel();
}

#[tokio::test(start_paused = true)]
async fn udp_rate_limiter_drops_over_burst_and_refills() {
    let start = Instant::now();
    // 16_000 bps = 2000 B/s; burst floor is 1452 B.
    let mut lim = UdpRateLimiter::at(16_000, start);
    assert!(lim.allow_at(1024, start));
    assert!(!lim.allow_at(1024, start));
    assert!(lim.allow_at(1024, start + Duration::from_millis(500)));

    let mut unlimited = UdpRateLimiter::at(0, start);
    assert!(unlimited.allow_at(65_535, start));
}

#[tokio::test(start_paused = true)]
async fn non_v1_long_header_with_authenticated_cid_is_dropped_and_vn_blocked() {
    let (fwd, _raw, handler, stop) = make_forwarder(1);
    let authed_peer = SocketAddr::from((Ipv4Addr::new(10, 90, 0, 1), 41_000));
    let prober = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 77), 55_555));
    let orig_dcid = [0x95; 8];
    let scid = [0xe9; LOCAL_CID_LEN];

    assert!(
        fwd.on_incoming(authed_peer, &v1_initial(&orig_dcid))
            .deliver()
    );
    let claim = fwd
        .claim_capture(
            authed_peer,
            ConnectionId::new(&orig_dcid),
            ConnectionId::new(&[]),
        )
        .unwrap();
    let _auth = fwd.authenticate_claimed(claim, scid).unwrap();

    // 1. Prober sends a >=1200 B QUIC v2 long-header targeting the authenticated initial_scid.
    // Must be silently dropped: never enters quinn (no VN), never forwarded to jls-upstream.
    let mut v2_probe = v1_initial(&scid);
    v2_probe[1..5].copy_from_slice(&0x6b33_43cfu32.to_be_bytes());
    assert!(!fwd.on_incoming(prober, &v2_probe).deliver());
    assert_eq!(fwd.tentative_count(), 0);
    assert_eq!(fwd.fallback_count(), 0);

    // Version 0 long-header targeting initial_scid is also silently dropped.
    let mut v0_probe = v1_initial(&scid);
    v0_probe[1..5].copy_from_slice(&0u32.to_be_bytes());
    assert!(!fwd.on_incoming(prober, &v0_probe).deliver());
    assert_eq!(fwd.tentative_count(), 0);
    assert_eq!(fwd.fallback_count(), 0);

    // Legitimate RFC 9287 greased QUIC v1 Handshake targeting initial_scid still reaches quinn.
    let mut greased_v1_hs = long_header_with_scid(&scid, &[0x11; LOCAL_CID_LEN]);
    greased_v1_hs[0] = 0xa3;
    assert!(fwd.on_incoming(authed_peer, &greased_v1_hs).deliver());

    // 2. Outgoing Version Negotiation (version == 0) and non-v1 long headers carrying initial_scid
    // are always blocked by allow_outgoing, while v1 long headers with initial_scid pass.
    let v1_out = long_header_with_scid(&orig_dcid, &scid);
    assert!(fwd.allow_outgoing(authed_peer, &v1_out));
    let mut vn_out = v1_out.clone();
    vn_out[1..5].copy_from_slice(&0u32.to_be_bytes());
    assert!(!fwd.allow_outgoing(authed_peer, &vn_out));
    let mut v2_out = v1_out;
    v2_out[1..5].copy_from_slice(&0x6b33_43cfu32.to_be_bytes());
    assert!(!fwd.allow_outgoing(authed_peer, &v2_out));
    // Complete v1 long header carrying authenticated initial_scid but DCID > 20 B must be rejected.
    let mut long_dcid_out = vec![0xc3];
    long_dcid_out.extend_from_slice(&QUIC_V1_BYTES);
    long_dcid_out.push(21);
    long_dcid_out.extend_from_slice(&[0xaa; 21]);
    long_dcid_out.push(LOCAL_CID_LEN as u8);
    long_dcid_out.extend_from_slice(&scid);
    assert!(
        !fwd.allow_outgoing(authed_peer, &long_dcid_out),
        "outgoing v1 long header with authenticated SCID and DCID > 20 B must be blocked"
    );

    // 3. Pre-auth authenticating flow: non-v1 or cleared-Fixed-Bit long-header with matching
    // orig_dcid must NOT enter quinn or capture, falling through to tentative camouflage.
    let pending_dcid = [0x96; 8];
    let pending_peer = SocketAddr::from((Ipv4Addr::new(10, 90, 0, 2), 42_000));
    assert!(
        fwd.on_incoming(pending_peer, &v1_initial(&pending_dcid))
            .deliver()
    );
    assert_eq!(fwd.authenticating_count(), 1);
    let captured_before = fwd.authenticating_bytes();

    let mut v2_pending = v1_initial(&pending_dcid);
    v2_pending[1..5].copy_from_slice(&0x6b33_43cfu32.to_be_bytes());
    assert!(!fwd.on_incoming(prober, &v2_pending).deliver());
    assert_eq!(fwd.authenticating_bytes(), captured_before);
    assert_eq!(fwd.tentative_count(), 1);

    let prober2 = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 78), 55_556));
    let mut greased_pending = v1_initial(&pending_dcid);
    greased_pending[0] = 0xa3;
    assert!(!fwd.on_incoming(prober2, &greased_pending).deliver());
    assert_eq!(fwd.authenticating_bytes(), captured_before);
    assert_eq!(fwd.tentative_count(), 2);

    // Yield and confirm the v2/v0 probes to initial_scid produced 0 upstream packets
    // (only the 2 camouflage probes on pending_dcid reached the upstream handler).
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(handler.received_count(), 2);
    stop.cancel();
}

pub(super) fn make_test_forwarder() -> (Arc<JlsForwarder>, CancellationToken) {
    let (fwd, _raw, _handler, stop) = make_forwarder(1);
    (fwd, stop)
}

pub(super) fn client_tp(scid: &[u8]) -> Vec<u8> {
    let mut tp = vec![0x04, 0x01, 0x01, 0x0f, scid.len() as u8];
    tp.extend_from_slice(scid);
    tp
}

pub(super) fn build_jls_quic_ch(
    x25519_pub: &[u8],
    versions: &[u16],
    alpn: Option<&[u8]>,
    tp: &[u8],
    early_data: bool,
) -> Vec<u8> {
    let mut exts = Vec::new();
    let sni = b"sq.test";
    exts.extend_from_slice(&0u16.to_be_bytes());
    exts.extend_from_slice(&((5 + sni.len()) as u16).to_be_bytes());
    exts.extend_from_slice(&((3 + sni.len()) as u16).to_be_bytes());
    exts.push(0);
    exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni);
    exts.extend_from_slice(&[0, 10, 0, 4, 0, 2, 0x00, 0x1d]);
    exts.extend_from_slice(&[0, 13, 0, 4, 0, 2, 0x04, 0x03]);
    if let Some(proto) = alpn {
        let list_len = 1 + proto.len();
        exts.extend_from_slice(&16u16.to_be_bytes());
        exts.extend_from_slice(&((2 + list_len) as u16).to_be_bytes());
        exts.extend_from_slice(&(list_len as u16).to_be_bytes());
        exts.push(proto.len() as u8);
        exts.extend_from_slice(proto);
    }
    let vers_len = versions.len() * 2;
    exts.extend_from_slice(&43u16.to_be_bytes());
    exts.extend_from_slice(&((1 + vers_len) as u16).to_be_bytes());
    exts.push(vers_len as u8);
    for &v in versions {
        exts.extend_from_slice(&v.to_be_bytes());
    }
    let entry_len = 4 + x25519_pub.len();
    exts.extend_from_slice(&51u16.to_be_bytes());
    exts.extend_from_slice(&((2 + entry_len) as u16).to_be_bytes());
    exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    exts.extend_from_slice(&(x25519_pub.len() as u16).to_be_bytes());
    exts.extend_from_slice(x25519_pub);
    exts.extend_from_slice(&0x0039u16.to_be_bytes());
    exts.extend_from_slice(&(tp.len() as u16).to_be_bytes());
    exts.extend_from_slice(tp);
    if early_data {
        exts.extend_from_slice(&[0x00, 0x2a, 0x00, 0x00]);
    }

    let mut body = vec![3, 3];
    body.extend_from_slice(&[0u8; 32]);
    body.push(0);
    body.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let len = body.len() as u32;
    let mut msg = vec![1, (len >> 16) as u8, (len >> 8) as u8, len as u8];
    msg.extend_from_slice(&body);
    msg
}

pub(super) fn seal_client_hello(auth: &concord_tls::JlsAuth, hello: &mut [u8]) {
    let mut auth_data = hello.to_vec();
    auth_data[6..38].fill(0);
    let random = auth.seal_random(&auth_data).unwrap();
    hello[6..38].copy_from_slice(&random);
}

pub(super) fn make_jls_quic_shared(
    auth: &concord_tls::JlsAuth,
) -> (
    Arc<concord_tls::server::JlsQuicServer>,
    super::crypto::JlsQuicShared,
) {
    let (cert_der, cert_key) = super::super::certs::jls_p256().unwrap();
    let jls = concord_tls::server::JlsQuicServer::new(
        concord_tls::server::JlsQuicOptions {
            users: vec![auth.clone()],
            server_name: "sq.test".into(),
            alpn: vec!["h3".into()],
            cert_der: cert_der.clone(),
            cert_key: cert_key.clone(),
        },
        Arc::new(concord_tls::server::JlsReplays::default()),
    )
    .unwrap();
    let shared = super::crypto::JlsQuicShared::new(cert_der, cert_key, jls.clone()).unwrap();
    (jls, shared)
}

/// Encodes a 1200-byte RFC 9000 QUIC v1 Initial datagram carrying `CRYPTO(offset=0, ch)`.
fn encrypt_client_initial(
    keys: &quinn_proto::crypto::Keys,
    dcid: &[u8],
    scid: &[u8],
    ch: &[u8],
) -> Vec<u8> {
    let tag_len = keys.packet.remote.tag_len();
    let mut header = vec![0xc0]; // Long Header | Fixed Bit | Initial | 1-byte PN
    header.extend_from_slice(&QUIC_V1_BYTES);
    header.push(dcid.len() as u8);
    header.extend_from_slice(dcid);
    header.push(scid.len() as u8);
    header.extend_from_slice(scid);
    header.push(0); // token length = 0
    let pn_offset = header.len() + 2; // 2-byte varint length follows
    let header_len = pn_offset + 1;
    let payload_len = MIN_QUIC_INITIAL_LEN - header_len - tag_len;
    let total_len = (1 + payload_len + tag_len) as u16;
    header.extend_from_slice(&(0x4000u16 | total_len).to_be_bytes());
    header.push(0); // packet number = 0

    let mut pkt = header;
    // CRYPTO frame: type 0x06, offset 0x00, 2-byte varint len, ClientHello bytes.
    pkt.push(0x06);
    pkt.push(0x00);
    pkt.extend_from_slice(&(0x4000u16 | (ch.len() as u16)).to_be_bytes());
    pkt.extend_from_slice(ch);
    pkt.resize(MIN_QUIC_INITIAL_LEN - tag_len, 0); // PADDING frames
    pkt.resize(MIN_QUIC_INITIAL_LEN, 0); // AEAD tag slot
    keys.packet.remote.encrypt(0, &mut pkt, header_len);
    keys.header.remote.encrypt(pn_offset, &mut pkt);
    pkt
}

#[tokio::test(start_paused = true)]
async fn quic_endpoint_initial_close_delivers_post_auth_alerts_and_blocks_stranger() {
    use aws_lc_rs::agreement::{EphemeralPrivateKey, X25519};
    use aws_lc_rs::rand::SystemRandom;
    use bytes::BytesMut;
    use concord_tls::JlsAuth;
    use quinn_proto::crypto::{Keys, ServerConfig as _};
    use quinn_proto::{ConnectionId, DatagramEvent, Endpoint, EndpointConfig, ServerConfig};

    const QUIC_V1: u32 = 0x0000_0001;

    fn read_varint(bytes: &[u8]) -> (u64, usize) {
        let len = 1usize << (bytes[0] >> 6);
        let mut val = u64::from(bytes[0] & 0x3f);
        for &b in &bytes[1..len] {
            val = (val << 8) | u64::from(b);
        }
        (val, len)
    }

    /// Decrypts a server QUIC v1 Initial `CONNECTION_CLOSE` packet and returns its error code.
    fn decrypt_server_initial_close(keys: &Keys, wire: &[u8]) -> u64 {
        let mut pkt = wire.to_vec();
        assert_eq!(pkt[0] & 0xf0, 0xc0, "must be QUIC v1 Initial");
        assert_eq!(&pkt[1..5], &QUIC_V1_BYTES);
        let dcid_len = usize::from(pkt[5]);
        let scid_len = usize::from(pkt[6 + dcid_len]);
        let tok_pos = 7 + dcid_len + scid_len;
        let (tok_len, tok_var_len) = read_varint(&pkt[tok_pos..]);
        let len_pos = tok_pos + tok_var_len + tok_len as usize;
        let (pkt_len, len_var_len) = read_varint(&pkt[len_pos..]);
        let pn_offset = len_pos + len_var_len;
        keys.header.local.decrypt(pn_offset, &mut pkt);
        let pn_len = usize::from(pkt[0] & 0x03) + 1;
        let mut pn = 0u64;
        for &b in &pkt[pn_offset..pn_offset + pn_len] {
            pn = (pn << 8) | u64::from(b);
        }
        let header_len = pn_offset + pn_len;
        let header = pkt[..header_len].to_vec();
        let mut payload = BytesMut::from(&pkt[header_len..pn_offset + pkt_len as usize]);
        keys.packet
            .local
            .decrypt(pn, &header, &mut payload)
            .expect("server initial_close packet must decrypt with Initial keys");
        let pos = payload.iter().position(|&b| b != 0).expect("non-padding");
        assert_eq!(payload[pos], 0x1c, "expected CONNECTION_CLOSE frame");
        let (code, _) = read_varint(&payload[pos + 1..]);
        code
    }

    let auth = JlsAuth {
        username: "alice".into(),
        password: "secret".into(),
    };
    let (_jls, shared) = make_jls_quic_shared(&auth);
    let (fwd, raw, handler, stop) = make_forwarder(1);
    let crypto_cfg = Arc::new(shared.endpoint_config(fwd.clone()));
    let srv_cfg = Arc::new(ServerConfig::with_crypto(crypto_cfg.clone()));
    let fwd_cid = fwd.clone();
    let mut ep_cfg = EndpointConfig::default();
    ep_cfg.cid_generator(move || Box::new(fwd_cid.cid_generator()));
    let mut endpoint = Endpoint::new(Arc::new(ep_cfg), Some(srv_cfg), false, Some([7u8; 32]));
    let jls_socket = JlsUdpSocket::new(raw.clone(), fwd.clone());

    let client_sk = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
    let pub_bytes = client_sk.compute_public_key().unwrap();

    // Three authenticated RFC 9001 violations inside the FIRST QUIC Initial:
    // endpoint.accept() drops the session and emits Endpoint::initial_close with a fresh SCID.
    // JlsUdpSocket::try_send must deliver that single CONNECTION_CLOSE carrying the exact alert
    // (0x12f / 0x178 / 0x146), revoke the permit immediately, and never fall back upstream.
    let cases = [
        (
            "early_data_no_psk",
            [0xa1; 8],
            [0xc1; 8],
            vec![0x0304],
            Some(b"h3".as_slice()),
            true,
            0x12fu64, // illegal_parameter (0x100 + 47)
        ),
        (
            "missing_alpn",
            [0xa2; 8],
            [0xc2; 8],
            vec![0x0304],
            None,
            false,
            0x178u64, // no_application_protocol (0x100 + 120)
        ),
        (
            "pre_tls13_version",
            [0xa3; 8],
            [0xc3; 8],
            vec![0x0304, 0x0303],
            Some(b"h3".as_slice()),
            false,
            0x146u64, // protocol_version (0x100 + 70)
        ),
    ];

    for (idx, (label, dcid, client_scid, versions, alpn, early_data, expected_code)) in
        cases.into_iter().enumerate()
    {
        let peer = SocketAddr::from((Ipv4Addr::new(10, 91, 0, (idx + 1) as u8), 42_000));
        let keys = crypto_cfg
            .initial_keys(QUIC_V1, &ConnectionId::new(&dcid))
            .unwrap();
        let mut ch = build_jls_quic_ch(
            pub_bytes.as_ref(),
            &versions,
            alpn,
            &client_tp(&client_scid),
            early_data,
        );
        seal_client_hello(&auth, &mut ch);
        let initial_pkt = encrypt_client_initial(&keys, &dcid, &client_scid, &ch);

        assert!(fwd.on_incoming(peer, &initial_pkt).deliver(), "{label}");
        assert_eq!(fwd.authenticating_count(), 1, "{label}");

        let now = Instant::now().into_std();
        let mut resp_buf = Vec::new();
        let incoming = match endpoint.handle(
            now,
            peer,
            None,
            None,
            BytesMut::from(initial_pkt.as_slice()),
            &mut resp_buf,
        ) {
            Some(DatagramEvent::NewConnection(inc)) => inc,
            other => panic!("{label}: expected NewConnection, got {}", other.is_some()),
        };
        let peer_srv_cfg = Arc::new(ServerConfig::with_crypto(Arc::new(shared.incoming_config(
            fwd.clone(),
            incoming.remote_address(),
            *incoming.initial_src_cid(),
        ))));
        let accept_err = endpoint
            .accept(incoming, now, &mut resp_buf, Some(peer_srv_cfg))
            .expect_err("authenticated violation must fail accept");
        let transmit = accept_err
            .response
            .expect("endpoint must emit initial_close response");
        let udp_tx = Transmit {
            destination: transmit.destination,
            ecn: None,
            contents: &resp_buf[..transmit.size],
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        };

        let sent_before = raw.sent().len();
        jls_socket.try_send(&udp_tx).unwrap();
        let sent = raw.sent();
        assert_eq!(
            sent.len(),
            sent_before + 1,
            "{label}: initial_close must pass outbound filter"
        );
        assert_eq!(sent[sent_before].0, peer);
        let code = decrypt_server_initial_close(&keys, &sent[sent_before].1);
        assert_eq!(code, expected_code, "{label}: wrong wire CRYPTO_ERROR");

        // Permit is strictly one-shot: a second close packet targeting the same client SCID
        // (even with a different server SCID) is dropped.
        jls_socket.try_send(&udp_tx).unwrap();
        let second_close = long_header_with_scid(&client_scid, &[0xef; LOCAL_CID_LEN]);
        let second_tx = Transmit {
            destination: transmit.destination,
            ecn: None,
            contents: &second_close,
            segment_size: None,
            src_ip: transmit.src_ip,
        };
        jls_socket.try_send(&second_tx).unwrap();
        assert_eq!(
            raw.sent().len(),
            sent_before + 1,
            "{label}: second close packet for the same SCID must be dropped"
        );
        assert_eq!(fwd.authenticating_count(), 0, "{label}: capture discarded");
        assert_eq!(fwd.fallback_count(), 0, "{label}: must not fall back");
    }

    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(handler.received_count(), 0);

    // Unauthenticated stranger violating all three rules in the first Initial:
    // Endpoint::initial_close must be dropped by JlsUdpSocket (zero UDP output) and the
    // captured packet must fall back silently to jls-upstream.
    let stranger_dcid = [0xa9; 8];
    let stranger_scid = [0xc9; 8];
    let stranger_peer = SocketAddr::from((Ipv4Addr::new(10, 91, 0, 99), 42_099));
    let stranger_keys = crypto_cfg
        .initial_keys(QUIC_V1, &ConnectionId::new(&stranger_dcid))
        .unwrap();
    let stranger_ch = build_jls_quic_ch(
        pub_bytes.as_ref(),
        &[0x0304, 0x0303],
        None,
        &client_tp(&stranger_scid),
        true,
    );
    let stranger_pkt =
        encrypt_client_initial(&stranger_keys, &stranger_dcid, &stranger_scid, &stranger_ch);
    assert!(fwd.on_incoming(stranger_peer, &stranger_pkt).deliver());

    let now = Instant::now().into_std();
    let mut resp_buf = Vec::new();
    let incoming = match endpoint.handle(
        now,
        stranger_peer,
        None,
        None,
        BytesMut::from(stranger_pkt.as_slice()),
        &mut resp_buf,
    ) {
        Some(DatagramEvent::NewConnection(inc)) => inc,
        _ => panic!("stranger: expected NewConnection"),
    };
    let stranger_srv_cfg = Arc::new(ServerConfig::with_crypto(Arc::new(shared.incoming_config(
        fwd.clone(),
        incoming.remote_address(),
        *incoming.initial_src_cid(),
    ))));
    let accept_err = endpoint
        .accept(incoming, now, &mut resp_buf, Some(stranger_srv_cfg))
        .expect_err("stranger must fail accept");
    let transmit = accept_err.response.expect("endpoint produces close");
    let udp_tx = Transmit {
        destination: transmit.destination,
        ecn: None,
        contents: &resp_buf[..transmit.size],
        segment_size: transmit.segment_size,
        src_ip: transmit.src_ip,
    };
    let sent_before = raw.sent().len();
    jls_socket.try_send(&udp_tx).unwrap();
    assert_eq!(
        raw.sent().len(),
        sent_before,
        "stranger initial_close must be dropped (zero pre-auth output)"
    );
    assert_eq!(fwd.fallback_count(), 1);
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(handler.received_count(), 1);

    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn stateless_hmac_cids_drain_past_1024_closures_and_reject_forged_cids() {
    use quinn_proto::ConnectionIdGenerator;

    let (fwd, _raw, _handler, stop) = make_forwarder(1);
    let peer = SocketAddr::from((Ipv4Addr::new(10, 92, 0, 1), 43_000));
    let mut cid_gen = fwd.cid_generator();

    let first_cid: [u8; LOCAL_CID_LEN] = cid_gen.generate_cid()[..].try_into().unwrap();
    let migrated_cid: [u8; LOCAL_CID_LEN] = cid_gen.generate_cid()[..].try_into().unwrap();
    let forged_cid = [0x99; LOCAL_CID_LEN];

    // Before any session authenticates, HMAC-signed CIDs do not route to quinn.
    assert!(!fwd.on_incoming(peer, &short_header(&first_cid)).deliver());
    assert_eq!(fwd.tentative_count(), 1);

    // Close 1025 authenticated sessions using real HMAC-signed server CIDs within AUTH_DRAIN_TTL.
    let mut last_cid = first_cid;
    for idx in 0..=1024usize {
        let scid = if idx == 0 {
            first_cid
        } else {
            cid_gen.generate_cid()[..].try_into().unwrap()
        };
        last_cid = scid;
        let mut dcid = [0u8; 8];
        dcid[..4].copy_from_slice(&(idx as u32).to_be_bytes());
        let p = SocketAddr::from((
            Ipv4Addr::new(10, 93, (idx / 250) as u8, (idx % 250 + 1) as u8),
            40_000,
        ));
        assert!(fwd.on_incoming(p, &v1_initial(&dcid)).deliver());
        let claim = fwd
            .claim_capture(p, ConnectionId::new(&dcid), ConnectionId::new(&[]))
            .unwrap();
        let h = fwd.authenticate_claimed(claim, scid).unwrap();
        drop(h);
        tokio::time::advance(Duration::from_millis(4)).await;
    }

    // All closed HMAC-signed CIDs (oldest, newest, and migrated) stay in quinn during drain,
    // without evicting older CIDs, while forged unsigned CIDs still enter tentative forwarding.
    let tentatives_before = fwd.tentative_count();
    assert!(fwd.on_incoming(peer, &short_header(&first_cid)).deliver());
    assert!(fwd.on_incoming(peer, &short_header(&last_cid)).deliver());
    assert!(
        fwd.on_incoming(peer, &short_header(&migrated_cid))
            .deliver()
    );
    assert_eq!(fwd.tentative_count(), tentatives_before);

    let stranger_peer = SocketAddr::from((Ipv4Addr::new(10, 92, 0, 2), 43_001));
    assert!(
        !fwd.on_incoming(stranger_peer, &short_header(&forged_cid))
            .deliver()
    );
    assert_eq!(fwd.tentative_count(), tentatives_before + 1);

    // Once AUTH_DRAIN_TTL elapses after the last close, HMAC CIDs stop routing to quinn.
    tokio::time::advance(AUTH_DRAIN_TTL + Duration::from_millis(100)).await;
    let late_peer = SocketAddr::from((Ipv4Addr::new(10, 92, 0, 3), 43_002));
    assert!(
        !fwd.on_incoming(late_peer, &short_header(&first_cid))
            .deliver()
    );
    assert!(
        !fwd.on_incoming(
            SocketAddr::from((Ipv4Addr::new(10, 92, 0, 4), 43_003)),
            &short_header(&migrated_cid),
        )
        .deliver()
    );
    stop.cancel();
}

#[tokio::test]
async fn shadowquic_reload_keeps_same_upstream_and_rebinds_on_upstream_change() {
    use concord_common::serve::ReloadOutcome;
    use concord_config::listener::{JlsUser, ShadowQuicJlsUpstream, ShadowQuicServer};
    use concord_tls::server::JlsReplays;

    use super::ShadowQuic;
    use crate::server::quic;
    use crate::server::quic_testing::Running;

    fn sq_cfg(user: &str, upstream_addr: &str) -> ShadowQuicServer {
        ShadowQuicServer {
            users: vec![JlsUser {
                username: user.into(),
                password: "pw".into(),
            }],
            jls_upstream: ShadowQuicJlsUpstream {
                addr: upstream_addr.into(),
                sni: "sq.test".into(),
                proxy: String::new(),
                rate_limit: 0,
            },
            alpn: vec!["h3".into()],
            zero_rtt: false,
            congestion: String::new(),
            up: String::new(),
            down: String::new(),
            ignore_client_bandwidth: false,
            max_idle_ms: 0,
            max_datagram_frame_size: 0,
            recv_window_conn: 0,
            recv_window: 0,
            disable_mtu_discovery: false,
            cwnd: 0,
            bbr_profile: String::new(),
            mux: Default::default(),
        }
    }

    let replays = Arc::new(JlsReplays::default());
    let first = quic::endpoint(
        ShadowQuic::new(&sq_cfg("alice", "198.51.100.10:443"), replays.clone()).unwrap(),
    );
    let same_upstream = quic::endpoint(
        ShadowQuic::new(&sq_cfg("bob", "198.51.100.10:443"), replays.clone()).unwrap(),
    );
    let diff_upstream =
        quic::endpoint(ShadowQuic::new(&sq_cfg("bob", "198.51.100.11:443"), replays).unwrap());

    let running = Running::start(first);
    assert_eq!(running.reload(&same_upstream), ReloadOutcome::Applied);
    assert_eq!(running.reload(&diff_upstream), ReloadOutcome::Rebind);
    running.stop_and_rebind().await;
}

#[tokio::test]
async fn concurrent_auth_close_preserves_drain_window_until_last_session_closes() {
    use quinn_proto::ConnectionIdGenerator;

    let (fwd, _raw, _handler, stop) = make_forwarder(1);
    let mut cid_gen = fwd.cid_generator();
    let scid_a: [u8; LOCAL_CID_LEN] = cid_gen.generate_cid()[..].try_into().unwrap();
    let scid_b: [u8; LOCAL_CID_LEN] = cid_gen.generate_cid()[..].try_into().unwrap();

    let dummy = SocketAddr::from((Ipv4Addr::LOCALHOST, 40_000));
    assert!(fwd.on_incoming(dummy, &v1_initial(&[1; 8])).deliver());
    let claim_a = fwd
        .claim_capture(dummy, ConnectionId::new(&[1; 8]), ConnectionId::new(&[]))
        .unwrap();
    let handle_a = fwd.authenticate_claimed(claim_a, scid_a).unwrap();
    assert!(fwd.on_incoming(dummy, &v1_initial(&[2; 8])).deliver());
    let claim_b = fwd
        .claim_capture(dummy, ConnectionId::new(&[2; 8]), ConnectionId::new(&[]))
        .unwrap();
    let handle_b = fwd.authenticate_claimed(claim_b, scid_b).unwrap();
    assert_eq!(fwd.authenticated_count(), 2);

    let mut short_a = vec![0x40];
    short_a.extend_from_slice(&scid_a);
    short_a.extend_from_slice(&[0u8; 32]);
    let mut short_b = vec![0x40];
    short_b.extend_from_slice(&scid_b);
    short_b.extend_from_slice(&[0u8; 32]);

    // Dropping one of two active sessions keeps authenticated_count > 0 and outgoing permitted.
    drop(handle_a);
    assert_eq!(fwd.authenticated_count(), 1);
    assert!(fwd.allow_outgoing(dummy, &short_b));
    assert!(fwd.on_incoming(dummy, &short_a).deliver());

    // Dropping the last session revokes short-header outgoing while draining trailing packets.
    drop(handle_b);
    assert_eq!(fwd.authenticated_count(), 0);
    assert!(!fwd.allow_outgoing(dummy, &short_b));
    assert!(
        fwd.on_incoming(dummy, &short_b).deliver(),
        "trailing short-header packets for closed authenticated CID must stay absorbed during drain window"
    );
    stop.cancel();
}

pub(super) fn server_tp(
    orig_dcid: &[u8],
    initial_scid: Option<&[u8]>,
) -> quinn_proto::transport_parameters::TransportParameters {
    let mut raw = vec![0x00, orig_dcid.len() as u8];
    raw.extend_from_slice(orig_dcid);
    if let Some(scid) = initial_scid {
        raw.push(0x0f);
        raw.push(scid.len() as u8);
        raw.extend_from_slice(scid);
    }
    quinn_proto::transport_parameters::TransportParameters::read(
        quinn_proto::Side::Client,
        &mut io::Cursor::new(&raw),
    )
    .unwrap()
}

#[tokio::test(start_paused = true)]
async fn conflicting_initial_does_not_divert_authenticated_capture_after_ttl() {
    use aws_lc_rs::agreement::{EphemeralPrivateKey, X25519};
    use aws_lc_rs::rand::SystemRandom;
    use concord_tls::JlsAuth;
    use quinn_proto::crypto::ServerConfig as _;

    let (fwd, _raw, upstream, stop) = make_forwarder(1);
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 44_000));
    let orig_dcid = [0xd0; 8];
    let client_scid = [0xc1; 8];
    let server_scid = [0xaa; LOCAL_CID_LEN];
    let initial = v1_initial_with_scid(&orig_dcid, &client_scid);
    assert!(fwd.on_incoming(peer, &initial).deliver());
    assert!(
        !fwd.on_incoming(peer, &v1_initial_with_scid(&orig_dcid, &[0xc2; 8]))
            .deliver()
    );
    assert_eq!(fwd.authenticating_bytes(), initial.len());

    let auth = JlsAuth {
        username: "alice".into(),
        password: "secret".into(),
    };
    let (_jls, shared) = make_jls_quic_shared(&auth);
    let client_sk = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
    let client_key = client_sk.compute_public_key().unwrap();
    let mut hello = build_jls_quic_ch(
        client_key.as_ref(),
        &[0x0304],
        Some(b"h3"),
        &client_tp(&client_scid),
        false,
    );
    seal_client_hello(&auth, &mut hello);
    let mut session =
        Arc::new(shared.incoming_config(fwd.clone(), peer, ConnectionId::new(&client_scid)))
            .start_session(1, &server_tp(&orig_dcid, Some(&server_scid)));
    assert!(session.read_handshake(&hello).unwrap());

    tokio::time::advance(AUTH_CAPTURE_TTL).await;
    fwd.sweep_expired(Instant::now());
    tokio::task::yield_now().await;
    assert!(
        !fwd.has_fallback(peer),
        "authenticated capture entered fallback"
    );
    assert!(fwd.on_incoming(peer, &initial).deliver());
    let mut handshake = long_header_with_scid(&server_scid, &[0xc1; LOCAL_CID_LEN]);
    handshake[0] = 0xe3;
    assert!(fwd.on_incoming(peer, &handshake).deliver());
    assert_eq!(fwd.authenticating_count(), 0);
    assert_eq!(upstream.received_count(), 0);
    stop.cancel();
}

#[tokio::test]
async fn malformed_peer_tp_falls_back_and_missing_initial_scid_stays_closed() {
    use aws_lc_rs::agreement::{EphemeralPrivateKey, X25519};
    use aws_lc_rs::rand::SystemRandom;
    use concord_tls::JlsAuth;
    use quinn_proto::crypto::ServerConfig as _;
    use quinn_proto::transport_parameters::TransportParameters;
    use quinn_proto::{Side, TransportErrorCode};

    const QUIC_V1: u32 = 0x0000_0001;
    const MALFORMED_TP: &[u8] = &[0x04, 0x05, 0x01];

    let valid_tp = client_tp(&[1, 2, 3, 4]);
    let mut roundtrip = Vec::new();
    TransportParameters::read(Side::Server, &mut io::Cursor::new(&valid_tp))
        .expect("client TP fixture must decode")
        .write(&mut roundtrip);
    assert!(roundtrip.windows(6).any(|w| w == [0x0f, 4, 1, 2, 3, 4]));

    let auth = JlsAuth {
        username: "alice".into(),
        password: "secret".into(),
    };
    let (_jls, shared) = make_jls_quic_shared(&auth);
    let (fwd, _raw, _handler, stop) = make_forwarder(3);

    let client_sk = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
    let pub_bytes = client_sk.compute_public_key().unwrap();
    let signed = |tp: &[u8]| {
        let mut ch = build_jls_quic_ch(pub_bytes.as_ref(), &[0x0304], Some(b"h3"), tp, false);
        seal_client_hello(&auth, &mut ch);
        ch
    };

    // Positive control: valid server SCID + valid client TP authenticates cleanly.
    let peer_ok = SocketAddr::from((Ipv4Addr::new(10, 93, 0, 1), 44_001));
    let dcid_ok = [0xd0; 8];
    assert!(fwd.on_incoming(peer_ok, &v1_initial(&dcid_ok)).deliver());
    let mut sess_ok =
        Arc::new(shared.incoming_config(fwd.clone(), peer_ok, ConnectionId::new(&[])))
            .start_session(QUIC_V1, &server_tp(&dcid_ok, Some(&[0xaa; LOCAL_CID_LEN])));
    assert!(sess_ok.read_handshake(&signed(&valid_tp)).unwrap());
    assert_eq!((fwd.authenticating_count(), fwd.fallback_count()), (0, 0));
    drop(sess_ok);

    // Missing server initial_scid leaves session Closed without claiming (TTL sweep owns capture).
    let peer_no_scid = SocketAddr::from((Ipv4Addr::new(10, 93, 0, 2), 44_002));
    let dcid_no_scid = [0xd1; 8];
    assert!(
        fwd.on_incoming(peer_no_scid, &v1_initial(&dcid_no_scid))
            .deliver()
    );
    let mut sess_no_scid =
        Arc::new(shared.incoming_config(fwd.clone(), peer_no_scid, ConnectionId::new(&[])))
            .start_session(QUIC_V1, &server_tp(&dcid_no_scid, None));
    let err = sess_no_scid
        .read_handshake(&signed(&valid_tp))
        .expect_err("missing initial_scid");
    assert_eq!(err.code, TransportErrorCode::crypto(80));
    assert_eq!((fwd.authenticating_count(), fwd.fallback_count()), (1, 0));
    drop(sess_no_scid);
    assert_eq!((fwd.authenticating_count(), fwd.fallback_count()), (1, 0));

    // Present-but-malformed peer TP triggers immediate fallback once via install_flight.
    let scid_bad_tp = [0xab; LOCAL_CID_LEN];
    let peer_bad_tp = SocketAddr::from((Ipv4Addr::new(10, 93, 0, 3), 44_002));
    let dcid_bad_tp = [0xd2; 8];
    assert!(
        fwd.on_incoming(peer_bad_tp, &v1_initial(&dcid_bad_tp))
            .deliver()
    );
    let mut sess_bad_tp =
        Arc::new(shared.incoming_config(fwd.clone(), peer_bad_tp, ConnectionId::new(&[])))
            .start_session(QUIC_V1, &server_tp(&dcid_bad_tp, Some(&scid_bad_tp)));
    let err = sess_bad_tp
        .read_handshake(&signed(MALFORMED_TP))
        .expect_err("malformed peer TP");
    assert_eq!(err.code, TransportErrorCode::crypto(80));
    assert_eq!((fwd.authenticating_count(), fwd.fallback_count()), (1, 1));
    drop(sess_bad_tp);
    assert_eq!(fwd.fallback_count(), 1);
    stop.cancel();
}

fn send_initial_close(socket: &JlsUdpSocket, destination: SocketAddr, client_scid: &[u8]) {
    let pkt = long_header_with_scid(client_scid, &[0xef; LOCAL_CID_LEN]);
    let tx = Transmit {
        destination,
        ecn: None,
        contents: &pkt,
        segment_size: None,
        src_ip: None,
    };
    socket.try_send(&tx).unwrap();
}

fn recv_initial_via_poll_recv(
    raw: &MockRawSocket,
    socket: &JlsUdpSocket,
    addr: SocketAddr,
    pkt: Vec<u8>,
) -> bool {
    let len = pkt.len();
    raw.push_recv(
        pkt,
        RecvMeta {
            addr,
            len,
            stride: len,
            ecn: None,
            dst_ip: None,
        },
    );
    let mut buf = vec![0u8; len];
    let mut bufs = [IoSliceMut::new(&mut buf)];
    let mut meta = [RecvMeta::default()];
    let mut cx = Context::from_waker(std::task::Waker::noop());
    matches!(
        socket.poll_recv(&mut cx, &mut bufs, &mut meta),
        Poll::Ready(Ok(1))
    )
}

#[tokio::test(start_paused = true)]
async fn close_permit_cap_drops_excess_post_auth_close_packet() {
    let (fwd, raw, _handler, stop) = make_forwarder(1);
    // Stop the background sweeper so virtual clock advances test permit cap/refresh deterministically.
    stop.cancel();
    tokio::task::yield_now().await;
    let jls_socket = JlsUdpSocket::new(raw.clone(), fwd.clone());

    let make_id = |prefix: u8, idx: usize| -> [u8; 8] {
        let mut id = [prefix; 8];
        id[4..8].copy_from_slice(&(idx as u32).to_be_bytes());
        id
    };

    for idx in 0..MAX_AUTHENTICATING_CONNS {
        let peer = SocketAddr::from((
            Ipv4Addr::new(10, 94, (idx / 16) as u8, (idx % 16 + 1) as u8),
            45_000,
        ));
        let dcid = make_id(0xd0, idx);
        let scid = make_id(0xc0, idx);
        assert!(
            fwd.on_incoming(peer, &v1_initial_with_scid(&dcid, &scid))
                .deliver()
        );
        let claim = fwd
            .claim_capture(peer, ConnectionId::new(&dcid), ConnectionId::new(&scid))
            .unwrap();
        fwd.permit_rejected_close(claim);
    }

    // Refill global auth rate tokens well inside AUTH_CAPTURE_TTL so the 257th Initial enters.
    tokio::time::advance(Duration::from_millis(10)).await;
    let overflow_peer = SocketAddr::from((Ipv4Addr::new(10, 94, 99, 1), 45_001));
    let overflow_dcid = make_id(0xd0, MAX_AUTHENTICATING_CONNS);
    let overflow_scid = make_id(0xc0, MAX_AUTHENTICATING_CONNS);
    assert!(
        fwd.on_incoming(
            overflow_peer,
            &v1_initial_with_scid(&overflow_dcid, &overflow_scid)
        )
        .deliver()
    );
    let overflow_claim = fwd
        .claim_capture(
            overflow_peer,
            ConnectionId::new(&overflow_dcid),
            ConnectionId::new(&overflow_scid),
        )
        .unwrap();
    fwd.permit_rejected_close(overflow_claim);
    assert_eq!((fwd.authenticating_count(), fwd.fallback_count()), (0, 0));

    // The 257th new SCID is rejected at cap and its close packet is silently dropped.
    send_initial_close(&jls_socket, overflow_peer, &overflow_scid);
    assert!(
        raw.sent().is_empty(),
        "close permit past MAX_AUTHENTICATING_CONNS cap must drop outgoing close"
    );

    // While the table is still full at 256 live entries, an existing SCID refreshes its deadline.
    tokio::time::advance(Duration::from_secs(2)).await;
    let first_scid = make_id(0xc0, 0);
    let refresh_dcid = make_id(0xd1, 0);
    let first_peer = SocketAddr::from((Ipv4Addr::new(10, 94, 0, 1), 45_000));
    assert!(
        fwd.on_incoming(
            first_peer,
            &v1_initial_with_scid(&refresh_dcid, &first_scid)
        )
        .deliver()
    );
    let refresh_claim = fwd
        .claim_capture(
            first_peer,
            ConnectionId::new(&refresh_dcid),
            ConnectionId::new(&first_scid),
        )
        .unwrap();
    fwd.permit_rejected_close(refresh_claim);

    // The 256th admitted permit still delivers within the original TTL.
    send_initial_close(
        &jls_socket,
        SocketAddr::from((Ipv4Addr::new(10, 94, 15, 16), 45_000)),
        &make_id(0xc0, MAX_AUTHENTICATING_CONNS - 1),
    );
    assert_eq!(raw.sent().len(), 1);

    // Past the original 5 s TTL, the refreshed existing SCID still delivers once.
    tokio::time::advance(AUTH_CAPTURE_TTL - Duration::from_secs(1)).await;
    send_initial_close(&jls_socket, first_peer, &first_scid);
    assert_eq!(
        raw.sent().len(),
        2,
        "existing SCID refreshed at full cap must survive past original TTL"
    );
}

#[tokio::test(start_paused = true)]
async fn close_permit_expiry_drops_stale_post_auth_close_packet() {
    let (fwd, raw, _handler, stop) = make_forwarder(1);
    // Stop the background sweeper so virtual clock advances test permit expiry deterministically.
    stop.cancel();
    tokio::task::yield_now().await;
    let jls_socket = JlsUdpSocket::new(raw.clone(), fwd.clone());

    // Permit installed mid-window expires at the original started + AUTH_CAPTURE_TTL deadline.
    let peer_a = SocketAddr::from((Ipv4Addr::new(10, 95, 0, 1), 46_001));
    let (dcid_a, scid_a) = ([0xd1; 8], [0xc1; 8]);
    assert!(
        fwd.on_incoming(peer_a, &v1_initial_with_scid(&dcid_a, &scid_a))
            .deliver()
    );
    tokio::time::advance(Duration::from_secs(2)).await;
    let claim_a = fwd
        .claim_capture(
            peer_a,
            ConnectionId::new(&dcid_a),
            ConnectionId::new(&scid_a),
        )
        .unwrap();
    fwd.permit_rejected_close(claim_a);
    tokio::time::advance(AUTH_CAPTURE_TTL - Duration::from_secs(2)).await;
    send_initial_close(&jls_socket, peer_a, &scid_a);
    assert!(
        raw.sent().is_empty(),
        "expired close permit must drop outgoing close packet"
    );

    // Capture rejected after started + AUTH_CAPTURE_TTL is never inserted into close_permits.
    let peer_b = SocketAddr::from((Ipv4Addr::new(10, 95, 0, 2), 46_002));
    let (dcid_b, scid_b) = ([0xd2; 8], [0xc2; 8]);
    assert!(
        fwd.on_incoming(peer_b, &v1_initial_with_scid(&dcid_b, &scid_b))
            .deliver()
    );
    tokio::time::advance(AUTH_CAPTURE_TTL).await;
    assert_eq!(
        fwd.authenticating_count(),
        1,
        "capture must still be present before permit_rejected_close"
    );
    let claim_b = fwd
        .claim_capture(
            peer_b,
            ConnectionId::new(&dcid_b),
            ConnectionId::new(&scid_b),
        )
        .unwrap();
    fwd.permit_rejected_close(claim_b);
    assert!(
        !fwd.has_close_permit(peer_b, ConnectionId::new(&scid_b)),
        "close permit past started + AUTH_CAPTURE_TTL must not be inserted into close_permits"
    );
    send_initial_close(&jls_socket, peer_b, &scid_b);
    assert!(
        raw.sent().is_empty(),
        "close permit past started + AUTH_CAPTURE_TTL must not deliver a close packet"
    );

    // Positive control: a fresh permit sent immediately is delivered once.
    let peer_c = SocketAddr::from((Ipv4Addr::new(10, 95, 0, 3), 46_003));
    let (dcid_c, scid_c) = ([0xd3; 8], [0xc3; 8]);
    assert!(
        fwd.on_incoming(peer_c, &v1_initial_with_scid(&dcid_c, &scid_c))
            .deliver()
    );
    let claim_c = fwd
        .claim_capture(
            peer_c,
            ConnectionId::new(&dcid_c),
            ConnectionId::new(&scid_c),
        )
        .unwrap();
    fwd.permit_rejected_close(claim_c);
    send_initial_close(&jls_socket, peer_c, &scid_c);
    assert_eq!(raw.sent().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn close_permit_binds_destination_peer_for_same_scid() {
    let (fwd, raw, _handler, stop) = make_forwarder(1);
    stop.cancel();
    tokio::task::yield_now().await;
    let jls_socket = JlsUdpSocket::new(raw.clone(), fwd.clone());

    let peer_auth = SocketAddr::from((Ipv4Addr::new(10, 96, 0, 1), 47_001));
    let peer_diff_ip = SocketAddr::from((Ipv4Addr::new(10, 96, 0, 2), 47_001));
    let peer_diff_port = SocketAddr::from((Ipv4Addr::new(10, 96, 0, 1), 47_999));
    let v4mapped_ip = Ipv4Addr::new(10, 96, 0, 1).to_ipv6_mapped();
    let peer_auth_v4mapped = SocketAddr::V6(SocketAddrV6::new(v4mapped_ip, 47_001, 0, 0));
    let shared_scid = [0xc7; 8];
    let dcid_auth = [0xd7; 8];

    assert!(recv_initial_via_poll_recv(
        &raw,
        &jls_socket,
        peer_auth,
        v1_initial_with_scid(&dcid_auth, &shared_scid),
    ));
    let claim_auth = fwd
        .claim_capture(
            peer_auth,
            ConnectionId::new(&dcid_auth),
            ConnectionId::new(&shared_scid),
        )
        .unwrap();
    fwd.permit_rejected_close(claim_auth);

    // Different IP (same port) and different port (same IP) sharing client SCID must be dropped
    // without consuming peer_auth's permit.
    send_initial_close(&jls_socket, peer_diff_ip, &shared_scid);
    send_initial_close(&jls_socket, peer_diff_port, &shared_scid);
    assert!(
        raw.sent().is_empty(),
        "close packet to another IP or port sharing client SCID must be dropped"
    );

    // Dual-stack IPv6 sockets pass IPv4-mapped destination addresses with scope_id == 0;
    // canonicalization matches plain IPv4 peer_auth, delivers once, and consumes the permit.
    send_initial_close(&jls_socket, peer_auth_v4mapped, &shared_scid);
    assert_eq!(
        raw.sent().len(),
        1,
        "IPv4-mapped destination with zero scope_id must match canonical IPv4 peer_auth permit"
    );
    send_initial_close(&jls_socket, peer_auth, &shared_scid);
    assert_eq!(
        raw.sent().len(),
        1,
        "consumed permit must not deliver a second close packet"
    );

    // IPv4-mapped IPv6 with non-zero scope_id preserves its scope (matching Go net/udpsock.go):
    // it stays isolated from plain IPv4 and from other scope_ids, while ignoring flowinfo.
    let mapped_scope1 = SocketAddr::V6(SocketAddrV6::new(v4mapped_ip, 47_001, 0, 1));
    let mapped_scope1_flow = SocketAddr::V6(SocketAddrV6::new(v4mapped_ip, 47_001, 0x5678, 1));
    let mapped_scope2 = SocketAddr::V6(SocketAddrV6::new(v4mapped_ip, 47_001, 0, 2));
    let dcid_mapped = [0xd5; 8];
    assert!(recv_initial_via_poll_recv(
        &raw,
        &jls_socket,
        mapped_scope1,
        v1_initial_with_scid(&dcid_mapped, &shared_scid),
    ));
    let claim_mapped = fwd
        .claim_capture(
            mapped_scope1,
            ConnectionId::new(&dcid_mapped),
            ConnectionId::new(&shared_scid),
        )
        .unwrap();
    fwd.permit_rejected_close(claim_mapped);
    send_initial_close(&jls_socket, peer_auth, &shared_scid);
    send_initial_close(&jls_socket, mapped_scope2, &shared_scid);
    assert_eq!(
        raw.sent().len(),
        1,
        "IPv4-mapped non-zero scope_id must stay isolated from plain IPv4 and other scopes"
    );
    send_initial_close(&jls_socket, mapped_scope1_flow, &shared_scid);
    assert_eq!(
        raw.sent().len(),
        2,
        "matching IPv4-mapped scope_id (ignoring flowinfo) must deliver once"
    );

    // Native IPv6 link-local addresses on distinct interfaces (scope_id) stay isolated end-to-end
    // through JlsUdpSocket::poll_recv -> JlsUdpSocket::try_send.
    let ll_ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    let ll_scope1 = SocketAddr::V6(SocketAddrV6::new(ll_ip, 47_001, 0, 1));
    let ll_scope1_flow = SocketAddr::V6(SocketAddrV6::new(ll_ip, 47_001, 0x1234, 1));
    let ll_scope2 = SocketAddr::V6(SocketAddrV6::new(ll_ip, 47_001, 0, 2));
    let dcid_ll = [0xd6; 8];
    assert!(recv_initial_via_poll_recv(
        &raw,
        &jls_socket,
        ll_scope1,
        v1_initial_with_scid(&dcid_ll, &shared_scid),
    ));
    let claim_ll = fwd
        .claim_capture(
            ll_scope1,
            ConnectionId::new(&dcid_ll),
            ConnectionId::new(&shared_scid),
        )
        .unwrap();
    fwd.permit_rejected_close(claim_ll);
    send_initial_close(&jls_socket, ll_scope2, &shared_scid);
    assert_eq!(
        raw.sent().len(),
        2,
        "different IPv6 scope_id must not consume link-local close permit"
    );
    send_initial_close(&jls_socket, ll_scope1_flow, &shared_scid);
    assert_eq!(
        raw.sent().len(),
        3,
        "matching IPv6 scope_id (ignoring flowinfo) must deliver once"
    );

    // Two distinct peers presenting the same client SCID concurrently hold independent permits.
    let dcid_a = [0xd8; 8];
    let dcid_b = [0xd9; 8];
    assert!(recv_initial_via_poll_recv(
        &raw,
        &jls_socket,
        peer_auth,
        v1_initial_with_scid(&dcid_a, &shared_scid),
    ));
    assert!(recv_initial_via_poll_recv(
        &raw,
        &jls_socket,
        peer_diff_ip,
        v1_initial_with_scid(&dcid_b, &shared_scid),
    ));
    let claim_a = fwd
        .claim_capture(
            peer_auth,
            ConnectionId::new(&dcid_a),
            ConnectionId::new(&shared_scid),
        )
        .unwrap();
    fwd.permit_rejected_close(claim_a);
    let claim_b = fwd
        .claim_capture(
            peer_diff_ip,
            ConnectionId::new(&dcid_b),
            ConnectionId::new(&shared_scid),
        )
        .unwrap();
    fwd.permit_rejected_close(claim_b);
    send_initial_close(&jls_socket, peer_auth, &shared_scid);
    send_initial_close(&jls_socket, peer_diff_ip, &shared_scid);
    assert_eq!(
        raw.sent().len(),
        5,
        "distinct peers with identical SCID must hold independent close permits"
    );
}

#[tokio::test(start_paused = true)]
async fn authenticating_capture_rejects_different_peer_reusing_orig_dcid() {
    let (fwd, _raw, handler, stop) = make_forwarder(1);
    stop.cancel();
    tokio::task::yield_now().await;

    let peer_a = SocketAddr::from((Ipv4Addr::new(10, 97, 0, 1), 48_001));
    let peer_b = SocketAddr::from((Ipv4Addr::new(10, 97, 0, 2), 48_001));
    let orig_dcid = [0xda; 8];
    let other_dcid = [0xdb; 8];
    let scid_a = [0xca; 8];
    let scid_b = [0xcb; 8];
    let make_handshake = |dcid: &[u8], scid: &[u8]| -> Vec<u8> {
        let mut pkt = vec![0xe0, 0, 0, 0, 1, dcid.len() as u8];
        pkt.extend_from_slice(dcid);
        pkt.push(scid.len() as u8);
        pkt.extend_from_slice(scid);
        pkt.extend_from_slice(&[0u8; 32]);
        pkt
    };

    assert!(
        fwd.on_incoming(peer_a, &v1_initial_with_scid(&orig_dcid, &scid_a))
            .deliver()
    );
    let bytes_after_a = fwd.authenticating_bytes();

    // Conflicts on an in-flight authenticating orig_dcid—different peer (with same OR different
    // SCID) or same peer with different SCID, for BOTH Initial and Handshake—must be silently
    // dropped synchronously without entering quinn, appending to capture, or creating tentatives.
    for (label, peer, pkt) in [
        (
            "diff-peer same-SCID Initial",
            peer_b,
            v1_initial_with_scid(&orig_dcid, &scid_a),
        ),
        (
            "diff-peer diff-SCID Initial",
            peer_b,
            v1_initial_with_scid(&orig_dcid, &scid_b),
        ),
        (
            "same-peer diff-SCID Initial",
            peer_a,
            v1_initial_with_scid(&orig_dcid, &scid_b),
        ),
        (
            "diff-peer same-SCID Handshake",
            peer_b,
            make_handshake(&orig_dcid, &scid_a),
        ),
        (
            "diff-peer diff-SCID Handshake",
            peer_b,
            make_handshake(&orig_dcid, &scid_b),
        ),
        (
            "same-peer diff-SCID Handshake",
            peer_a,
            make_handshake(&orig_dcid, &scid_b),
        ),
    ] {
        assert!(
            !fwd.on_incoming(peer, &pkt).deliver(),
            "{label} must not enter quinn"
        );
        assert_eq!(
            fwd.authenticating_bytes(),
            bytes_after_a,
            "{label} must not append to peer_a's capture"
        );
        assert_eq!(
            (fwd.tentative_count(), fwd.fallback_count()),
            (0, 0),
            "{label} must be silently dropped, not camouflage-forwarded"
        );
    }

    // Malformed QUIC v1 Initial with SCID > 20 B must also be dropped silently (`server.go:512`),
    // never forwarded to camouflage upstream.
    let mut bad_scid_initial = v1_initial(&other_dcid);
    bad_scid_initial[6 + other_dcid.len()] = 21;
    assert!(!fwd.on_incoming(peer_b, &bad_scid_initial).deliver());
    assert_eq!(
        (fwd.tentative_count(), fwd.fallback_count()),
        (0, 0),
        "v1 Initial with SCID > 20 B must be dropped silently, not camouflage-forwarded"
    );

    // Positive control 1: Peer A's matching (peer, SCID) Initial and Handshake stay owned.
    assert!(
        fwd.on_incoming(peer_a, &v1_initial_with_scid(&orig_dcid, &scid_a))
            .deliver()
    );
    let bytes_after_retry = fwd.authenticating_bytes();
    assert!(bytes_after_retry > bytes_after_a);
    assert!(
        fwd.on_incoming(peer_a, &make_handshake(&orig_dcid, &scid_a))
            .deliver()
    );
    assert!(fwd.authenticating_bytes() > bytes_after_retry);

    // Unmatched QUIC v1 Handshake (Fixed Bit = 1) is also dropped silently (`server.go:539-543`),
    // while a greased Fixed Bit Handshake (`server.go:487-490`) enters tentative forwarding,
    // proving the conflict and bad-SCID assertions above distinguish silent drop vs forwarding.
    assert!(
        !fwd.on_incoming(peer_b, &make_handshake(&other_dcid, &scid_b))
            .deliver()
    );
    assert_eq!(
        fwd.tentative_count(),
        0,
        "unmatched v1 Handshake with Fixed Bit = 1 must be dropped silently (server.go:539-543)"
    );
    let mut greased_hs = make_handshake(&other_dcid, &scid_b);
    greased_hs[0] = 0xa3;
    assert!(!fwd.on_incoming(peer_b, &greased_hs).deliver());
    assert_eq!(
        fwd.tentative_count(),
        1,
        "greased Fixed Bit Handshake must enter tentative camouflage forwarding (server.go:487-490)"
    );

    // Formal fallback priority (`jls-quic-go` `transport.go:590-594`): when a peer already has a
    // formal fallback, BOTH Initial and Handshake targeting another peer's in-flight `orig_dcid`
    // go straight to that peer's formal fallback rather than being silently dropped.
    let peer_fb = SocketAddr::from((Ipv4Addr::new(10, 97, 0, 3), 48_003));
    let fb_dcid = [0xdd; 8];
    assert!(
        fwd.on_incoming(peer_fb, &v1_initial_with_scid(&fb_dcid, &scid_b))
            .deliver()
    );
    let fb_claim = fwd
        .claim_capture(
            peer_fb,
            ConnectionId::new(&fb_dcid),
            ConnectionId::new(&scid_b),
        )
        .unwrap();
    fwd.fallback_claimed(fb_claim);
    assert!(fwd.has_fallback(peer_fb));
    let bytes_before_fb = fwd.authenticating_bytes();
    assert!(
        !fwd.on_incoming(peer_fb, &v1_initial_with_scid(&orig_dcid, &scid_b))
            .deliver()
    );
    assert!(
        !fwd.on_incoming(peer_fb, &make_handshake(&orig_dcid, &scid_b))
            .deliver()
    );
    assert_eq!(
        fwd.authenticating_bytes(),
        bytes_before_fb,
        "formal-fallback peer must not pollute peer_a's capture"
    );
    assert_eq!(
        fwd.tentative_count(),
        1,
        "formal-fallback peer must use its existing formal fallback, not create a tentative"
    );

    // Same-peer conflicting packets above must not prevent peer_a's real (orig_dcid, scid_a)
    // Incoming from claiming and authenticating, nor divert it to fallback on TTL sweep.
    assert!(
        fwd.claim_capture(
            peer_a,
            ConnectionId::new(&orig_dcid),
            ConnectionId::new(&scid_b)
        )
        .is_none(),
        "wrong client SCID must not claim peer_a's capture"
    );
    let claim_a = fwd
        .claim_capture(
            peer_a,
            ConnectionId::new(&orig_dcid),
            ConnectionId::new(&scid_a),
        )
        .expect("matching (peer, orig_dcid, scid_a) must claim after dropped conflicts");
    let _auth_a = fwd
        .authenticate_claimed(claim_a, [0xaa; LOCAL_CID_LEN])
        .expect("claimed capture must authenticate atomically");
    tokio::time::advance(AUTH_CAPTURE_TTL).await;
    fwd.sweep_expired(Instant::now());
    tokio::task::yield_now().await;
    assert!(!fwd.has_fallback(peer_a));
    assert_eq!(handler.received_count(), 0);
    assert!(
        fwd.on_incoming(peer_a, &v1_initial_with_scid(&orig_dcid, &scid_a))
            .deliver()
    );
}

#[tokio::test(start_paused = true)]
async fn stale_session_rejection_never_steals_reused_orig_dcid_capture() {
    let (fwd, raw, _handler, stop) = make_forwarder(1);
    stop.cancel();
    tokio::task::yield_now().await;
    let jls_socket = JlsUdpSocket::new(raw.clone(), fwd.clone());

    let peer_a = SocketAddr::from((Ipv4Addr::new(10, 98, 0, 1), 49_001));
    let peer_b = SocketAddr::from((Ipv4Addr::new(10, 98, 0, 2), 49_002));
    let orig_dcid = [0xdc; 8];
    let scid_a = [0xc1; 8];
    let scid_b = [0xc2; 8];

    assert!(
        fwd.on_incoming(peer_a, &v1_initial_with_scid(&orig_dcid, &scid_a))
            .deliver()
    );
    let claim_a = fwd
        .claim_capture(
            peer_a,
            ConnectionId::new(&orig_dcid),
            ConnectionId::new(&scid_a),
        )
        .expect("first session must claim capture");
    assert!(
        fwd.claim_capture(
            peer_a,
            ConnectionId::new(&orig_dcid),
            ConnectionId::new(&scid_a)
        )
        .is_none(),
        "second session must not claim an already-claimed capture"
    );

    // Capture A expires and is swept; Peer B starts a fresh capture reusing orig_dcid.
    tokio::time::advance(AUTH_CAPTURE_TTL).await;
    fwd.sweep_expired(Instant::now());
    assert_eq!(fwd.authenticating_count(), 0);
    assert!(
        fwd.on_incoming(peer_b, &v1_initial_with_scid(&orig_dcid, &scid_b))
            .deliver()
    );
    assert_eq!(fwd.authenticating_count(), 1);

    // Delayed accept_with from peer_a must NOT claim peer_b's capture.
    assert!(
        fwd.claim_capture(
            peer_a,
            ConnectionId::new(&orig_dcid),
            ConnectionId::new(&scid_a)
        )
        .is_none(),
        "delayed accept from peer_a must not claim peer_b's capture"
    );

    // Stale Session A authenticating after sweep won must fail closed (None), registering zero
    // auth state and leaving Capture B untouched.
    assert!(
        fwd.authenticate_claimed(claim_a, [0xaa; LOCAL_CID_LEN])
            .is_none(),
        "stale claim_a after sweep must fail closed without authenticating"
    );
    assert_eq!(fwd.authenticated_count(), 0);
    assert_eq!(fwd.authenticating_count(), 1);
    let bytes_b = fwd.authenticating_bytes();
    assert!(
        fwd.on_incoming(peer_b, &v1_initial_with_scid(&orig_dcid, &scid_b))
            .deliver()
    );
    assert!(
        fwd.authenticating_bytes() > bytes_b,
        "stale session auth must not bypass Capture B's capture_more"
    );

    // Stale Session A rejecting or falling back with claim_a must NOT touch Capture B or issue a permit.
    fwd.permit_rejected_close(claim_a);
    fwd.fallback_claimed(claim_a);
    assert_eq!(
        fwd.authenticating_count(),
        1,
        "stale claim_a must not remove Capture B"
    );
    send_initial_close(&jls_socket, peer_a, &scid_a);
    send_initial_close(&jls_socket, peer_b, &scid_b);
    assert!(
        raw.sent().is_empty(),
        "stale claim_a must not issue a close permit for Capture B or Peer A"
    );

    // Session B claiming Capture B and rejecting installs only Peer B's permit.
    let claim_b = fwd
        .claim_capture(
            peer_b,
            ConnectionId::new(&orig_dcid),
            ConnectionId::new(&scid_b),
        )
        .expect("session B must claim Capture B");
    fwd.permit_rejected_close(claim_b);
    send_initial_close(&jls_socket, peer_b, &scid_b);
    assert_eq!(raw.sent().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn closed_unclaimed_session_does_not_poison_jls_replay_filter() {
    use aws_lc_rs::agreement::{EphemeralPrivateKey, X25519};
    use aws_lc_rs::rand::SystemRandom;
    use concord_tls::JlsAuth;
    use quinn_proto::crypto::ServerConfig as _;

    let (fwd, _raw, _upstream, stop) = make_forwarder(1);
    let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 44_100));
    let orig_dcid = [0xd4; 8];
    let client_scid = [0xc4; 8];
    let server_scid = [0xab; LOCAL_CID_LEN];
    assert!(
        fwd.on_incoming(peer, &v1_initial_with_scid(&orig_dcid, &client_scid))
            .deliver()
    );

    let auth = JlsAuth {
        username: "alice".into(),
        password: "secret".into(),
    };
    let (_jls, shared) = make_jls_quic_shared(&auth);
    let client_sk = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
    let client_key = client_sk.compute_public_key().unwrap();
    let mut hello = build_jls_quic_ch(
        client_key.as_ref(),
        &[0x0304],
        Some(b"h3"),
        &client_tp(&client_scid),
        false,
    );
    seal_client_hello(&auth, &mut hello);

    // An unclaimed session (mismatched SCID -> RouteState::Closed) must fail before JlsReplays.
    let mut unclaimed =
        Arc::new(shared.incoming_config(fwd.clone(), peer, ConnectionId::new(&[0xc9; 8])))
            .start_session(1, &server_tp(&orig_dcid, Some(&server_scid)));
    assert!(unclaimed.read_handshake(&hello).is_err());
    drop(unclaimed);

    // The legitimate session claiming the capture with that exact ClientHello still authenticates.
    let mut claimed =
        Arc::new(shared.incoming_config(fwd.clone(), peer, ConnectionId::new(&client_scid)))
            .start_session(1, &server_tp(&orig_dcid, Some(&server_scid)));
    assert!(claimed.read_handshake(&hello).unwrap());
    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn per_client_rate_limit_rejection_does_not_drain_global_auth_or_fallback_rate() {
    let (fwd, _raw, _handler, stop) = make_forwarder(1);
    let ip_a = IpAddr::V4(Ipv4Addr::new(10, 120, 0, 1));
    let ip_b = IpAddr::V4(Ipv4Addr::new(10, 120, 0, 2));

    // Client A spends its 16/s auth rate, frees slots, then floods 300 locally rejected Initials.
    for i in 0..MAX_AUTHENTICATING_CONNS_PER_CLIENT {
        let peer = SocketAddr::new(ip_a, 10_000 + i as u16);
        let dcid = [0x61, i as u8, 0, 0, 0, 0, 0, 0];
        assert!(fwd.on_incoming(peer, &v1_initial(&dcid)).deliver());
        let claim = fwd
            .claim_capture(peer, ConnectionId::new(&dcid), ConnectionId::new(&[]))
            .unwrap();
        drop(
            fwd.authenticate_claimed(claim, [i as u8; LOCAL_CID_LEN])
                .unwrap(),
        );
    }
    for i in 0..300u16 {
        let dcid = [0x62, (i >> 8) as u8, i as u8, 0, 0, 0, 0, 0];
        assert!(
            !fwd.on_incoming(SocketAddr::new(ip_a, 20_000 + i), &v1_initial(&dcid))
                .deliver()
        );
    }
    // Client B's auth admission must remain unaffected (global auth bucket was not drained).
    let dcid_b = [0x63; 8];
    assert!(
        fwd.on_incoming(SocketAddr::new(ip_b, 30_000), &v1_initial(&dcid_b))
            .deliver()
    );

    // Formal fallback rate: Client A spends its 16/s fallback bucket, frees its slots, then triggers
    // 16 locally rejected fallbacks in the same tick. The remaining 48 global tokens (64 - 16) must
    // still be available to 3 other clients (16 each) in that same tick.
    let (fwd2, raw2, handler2, stop2) = make_forwarder(1);
    let mut claims_a = Vec::new();
    for i in 0..MAX_FORWARD_CONNS_PER_CLIENT {
        let peer = SocketAddr::new(ip_a, 40_000 + i as u16);
        let dcid = [0x64, i as u8, 0, 0, 0, 0, 0, 0];
        assert!(fwd2.on_incoming(peer, &v1_initial(&dcid)).deliver());
        claims_a.push((
            peer,
            fwd2.claim_capture(peer, ConnectionId::new(&dcid), ConnectionId::new(&[]))
                .unwrap(),
        ));
    }
    tokio::time::advance(Duration::from_secs(1)).await;
    for (peer, claim) in claims_a {
        fwd2.fallback_claimed(claim);
        close_fallback_via_send_error(&fwd2, &raw2, &handler2, peer).await;
    }
    // Same tick: auth_rate refilled at t=1s, fallback_rate for ip_a is 0, global fallback is 48.
    for i in 0..MAX_FORWARD_CONNS_PER_CLIENT {
        let peer = SocketAddr::new(ip_a, 41_000 + i as u16);
        let dcid = [0x65, i as u8, 0, 0, 0, 0, 0, 0];
        assert!(fwd2.on_incoming(peer, &v1_initial(&dcid)).deliver());
        let claim = fwd2
            .claim_capture(peer, ConnectionId::new(&dcid), ConnectionId::new(&[]))
            .unwrap();
        fwd2.fallback_claimed(claim);
        assert!(!fwd2.has_fallback(peer));
    }
    // 3 other clients must still claim all 48 remaining global fallback tokens in the same tick.
    for c in 0..3u8 {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 121, 0, c + 1));
        for i in 0..MAX_FORWARD_CONNS_PER_CLIENT {
            let peer = SocketAddr::new(ip, 50_000 + i as u16);
            let dcid = [0x70 + c, i as u8, 0, 0, 0, 0, 0, 0];
            assert!(fwd2.on_incoming(peer, &v1_initial(&dcid)).deliver());
            let claim = fwd2
                .claim_capture(peer, ConnectionId::new(&dcid), ConnectionId::new(&[]))
                .unwrap();
            fwd2.fallback_claimed(claim);
            assert!(
                fwd2.has_fallback(peer),
                "rejected peer fallbacks must not drain global fallback tokens"
            );
        }
    }
    assert_eq!(fwd2.fallback_count(), 48);
    stop.cancel();
    stop2.cancel();
}

#[tokio::test(start_paused = true)]
async fn mixed_ipv4_and_scoped_mapped_v6_share_client_budget_debit_and_release() {
    let (fwd, _raw, _handler, stop) = make_forwarder(1);

    let v4 = Ipv4Addr::new(10, 98, 0, 9);
    let plain_v4 = SocketAddr::from((v4, 50_000));
    let mapped_scoped = SocketAddr::V6(SocketAddrV6::new(v4.to_ipv6_mapped(), 50_000, 0, 1));
    let mut dcids = Vec::with_capacity(MAX_AUTHENTICATING_CONNS_PER_CLIENT);
    for idx in 0..MAX_AUTHENTICATING_CONNS_PER_CLIENT {
        let dcid = [0xe0, idx as u8, 0, 0, 0, 0, 0, 1];
        assert!(fwd.on_incoming(plain_v4, &v1_initial(&dcid)).deliver());
        dcids.push(dcid);
    }
    assert_eq!(fwd.client_count(), 1);
    assert!(
        !fwd.on_incoming(mapped_scoped, &v1_initial(&[0xe1; 8]))
            .deliver(),
        "scoped IPv4-mapped address must share per-client debit budget with plain IPv4"
    );
    assert!(fwd.has_tentative(mapped_scoped));

    // Releasing one plain IPv4 capture frees a slot for a fresh scoped IPv4-mapped capture on the
    // same client (distinct SCID so it does not hit the overflow VersionProbe keyed by empty SCID).
    tokio::time::advance(Duration::from_secs(1)).await;
    let claim0 = fwd
        .claim_capture(
            plain_v4,
            ConnectionId::new(&dcids[0]),
            ConnectionId::new(&[]),
        )
        .unwrap();
    let h0 = fwd
        .authenticate_claimed(claim0, [0x11; LOCAL_CID_LEN])
        .unwrap();
    drop(h0);
    let mapped_dcid = [0xe1; 8];
    let mapped_scid = [0x01; 4];
    assert!(
        fwd.on_incoming(
            mapped_scoped,
            &v1_initial_with_scid(&mapped_dcid, &mapped_scid)
        )
        .deliver(),
        "freeing a plain IPv4 slot must admit scoped IPv4-mapped capture on shared budget"
    );
    assert_eq!(fwd.client_count(), 1);

    // Releasing ALL captures (plain IPv4 + scoped IPv4-mapped) and stopping the overflow tentative
    // must bring client active counts back to 0 so sweep_expired reclaims the idle client entry.
    for dcid in &dcids[1..] {
        let claim = fwd
            .claim_capture(plain_v4, ConnectionId::new(dcid), ConnectionId::new(&[]))
            .unwrap();
        let h = fwd
            .authenticate_claimed(claim, [0x22; LOCAL_CID_LEN])
            .unwrap();
        drop(h);
    }
    let mapped_claim = fwd
        .claim_capture(
            mapped_scoped,
            ConnectionId::new(&mapped_dcid),
            ConnectionId::new(&mapped_scid),
        )
        .unwrap();
    fwd.permit_rejected_close(mapped_claim);
    assert_eq!(fwd.authenticating_count(), 0);
    stop.cancel();
    for _ in 0..32 {
        if fwd.tentative_count() == 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(fwd.tentative_count(), 0);

    tokio::time::advance(FORWARD_IDLE_TIMEOUT + Duration::from_secs(1)).await;
    fwd.sweep_expired(Instant::now());
    assert_eq!(
        fwd.client_count(),
        0,
        "releasing mixed plain IPv4 and scoped IPv4-mapped captures must leave zero leaked budget"
    );
}

#[tokio::test]
async fn shadowquic_rejects_sing_mux_and_uot_over_real_bidi_handler() {
    use concord_common::serve::Peer;
    use concord_config::listener::{JlsUser, ShadowQuicJlsUpstream, ShadowQuicServer};

    use super::super::quic_testing::{Flows, client_endpoint, tls_setup};
    use super::{Conn, ShadowQuic};
    use crate::addr_codec::SOCKS;
    use crate::shadowquic::udp::Shared;
    use crate::shadowquic::wire::CONNECT;

    let tls = tls_setup();
    let srv_crypto = super::super::quic::crypto(&tls, &[String::from("h3")], false).unwrap();
    let server_ep = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(srv_crypto)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let server_addr = server_ep.local_addr().unwrap();
    let client_ep = client_endpoint("127.0.0.1:0".parse().unwrap(), b"h3");

    let (client_conn, server_conn) = tokio::join!(
        async {
            client_ep
                .connect(server_addr, "localhost")
                .unwrap()
                .await
                .unwrap()
        },
        async { server_ep.accept().await.unwrap().await.unwrap() }
    );

    let cfg = ShadowQuicServer {
        users: vec![JlsUser {
            username: "alice".into(),
            password: "pw".into(),
        }],
        jls_upstream: ShadowQuicJlsUpstream {
            addr: "198.51.100.10:443".into(),
            sni: "sq.test".into(),
            proxy: String::new(),
            rate_limit: 0,
        },
        alpn: vec!["h3".into()],
        zero_rtt: false,
        congestion: String::new(),
        up: String::new(),
        down: String::new(),
        ignore_client_bandwidth: false,
        max_idle_ms: 0,
        max_datagram_frame_size: 0,
        recv_window_conn: 0,
        recv_window: 0,
        disable_mtu_discovery: false,
        cwnd: 0,
        bbr_profile: String::new(),
        mux: Default::default(),
    };
    let sq = Arc::new(ShadowQuic::new(&cfg, Arc::default()).unwrap());
    let flows = Arc::new(Flows::default());
    let cx = Arc::new(InboundCx {
        name: "sq".into(),
        special: None,
        handler: flows.clone(),
        tasks: crate::testing::test_tasks(),
    });
    let peer = Peer {
        src: client_conn.remote_address(),
        local: server_addr,
    };
    let conn = Arc::new(Conn {
        server: sq,
        conn: server_conn,
        peer,
        cx,
        user: Some(Arc::from("alice")),
        controllers: concord_quic::SwitchFactory::new(Arc::new(
            quinn::congestion::BbrConfig::default(),
        )),
        shared: Arc::new(Shared::default()),
    });
    let bidi_task = tokio::spawn({
        let conn = conn.clone();
        async move { conn.bidi().await }
    });

    for dst in [
        Address::new(
            concord_transport::SING_MUX_HOST,
            concord_transport::SING_MUX_PORT,
        ),
        Address::new("v1.mux.cool", 0),
        Address::new("sp.v2.udp-over-tcp.arpa", 0),
        Address::new("sp.udp-over-tcp.arpa", 0),
    ] {
        let (mut send, mut recv) = client_conn.open_bi().await.unwrap();
        let mut req = vec![CONNECT];
        SOCKS.write(&dst, &mut req).unwrap();
        send.write_all(&req).await.unwrap();
        let res = tokio::time::timeout(Duration::from_secs(2), recv.read_to_end(128))
            .await
            .expect("rejected ShadowQUIC stream did not close");
        if let Ok(bytes) = res {
            assert!(bytes.is_empty(), "rejected {dst} sent {bytes:?}");
        }
    }

    // Normal TCP CONNECT still dispatches cleanly; zero reserved destinations leaked.
    let (mut send, _recv) = client_conn.open_bi().await.unwrap();
    let mut req = vec![CONNECT];
    SOCKS.write(&Address::new("1.2.3.4", 80), &mut req).unwrap();
    send.write_all(&req).await.unwrap();
    let opened = flows.wait_for(1).await;
    assert_eq!(
        opened,
        [(Address::new("1.2.3.4", 80), Some(Arc::from("alice")))]
    );

    client_conn.close(0u32.into(), b"");
    server_ep.close(0u32.into(), b"");
    let _ = tokio::time::timeout(Duration::from_secs(2), bidi_task).await;
}

#[tokio::test(start_paused = true)]
async fn tentative_path_requires_round_trip_and_version_probe_ignores_vn_and_rate_limited_reply() {
    let (fwd, raw, handler, stop) = make_forwarder(1);
    let real_up = Address::Socket(SocketAddr::from((UPSTREAM_IP, UPSTREAM_PORT)));

    // 1. Authenticated connection on `peer` + concurrent unknown Path tentative:
    // - A packet queued BEFORE the 1st upstream reply MUST NOT count as post-response follow-up.
    // - A concurrent VersionProbe on the SAME peer gets its own TentativeKey and MUST NOT feed
    //   Path's queue or advance Path's round-trip state.
    let peer = SocketAddr::from((Ipv4Addr::new(10, 136, 0, 1), 45_001));
    let dcid_auth = [0x81; 8];
    let scid_auth = [0x82; LOCAL_CID_LEN];
    assert!(fwd.on_incoming(peer, &v1_initial(&dcid_auth)).deliver());
    let claim_auth = fwd
        .claim_capture(peer, ConnectionId::new(&dcid_auth), ConnectionId::new(&[]))
        .unwrap();
    let _auth_lease = fwd.authenticate_claimed(claim_auth, scid_auth).unwrap();

    // Start Path tentative and wait for its reply sink, then relay `UP-REPLY-1` (Path must not
    // promote on a single reply, and a concurrent VersionProbe on the SAME peer must keep its own
    // TentativeKey and not advance Path).
    assert!(!fwd.on_incoming(peer, b"UNKNOWN-PATH-PROBE").deliver());
    while handler.reply_for(peer).is_none() {
        tokio::task::yield_now().await;
    }
    let path_reply = handler.reply_for(peer).unwrap();
    let _ =
        std::future::poll_fn(|cx| path_reply.poll_write_back(cx, b"UP-REPLY-1", &real_up)).await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    // Send a VersionProbe on the SAME peer: must get its own tentative entry (count == 2) and
    // must NOT advance Path.
    let mut v2_probe = vec![0xc3, 0x6b, 0x33, 0x43, 0xcf, 8];
    v2_probe.extend_from_slice(&[0x77; 8]);
    v2_probe.push(4);
    v2_probe.extend_from_slice(&[0x88; 4]);
    v2_probe.resize(MIN_QUIC_INITIAL_LEN, 0);
    assert!(!fwd.on_incoming(peer, &v2_probe).deliver());
    assert_eq!(
        fwd.tentative_count(),
        2,
        "same-peer VersionProbe must keep its own TentativeKey separate from Path"
    );

    // A 2nd upstream reply on Path still MUST NOT promote Path or divert authenticated long headers.
    let _ =
        std::future::poll_fn(|cx| path_reply.poll_write_back(cx, b"UP-REPLY-2", &real_up)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(fwd.has_tentative(peer));
    assert!(
        !fwd.has_fallback(peer),
        "pre-reply queued packet and same-peer VersionProbe must not promote Path"
    );
    let up_before = handler.received_count();
    assert_eq!(
        fwd.on_incoming(peer, &v1_initial(&dcid_auth)),
        IncomingAction::Direct,
        "unpromoted Path tentative must not divert authenticated long headers"
    );
    assert_eq!(handler.received_count(), up_before);

    // 2. VersionProbe (QUIC v2 long header): Version Negotiation reply stays tentative,
    // non-VN verified reply promotes to formal fallback.
    let peer_vp = SocketAddr::from((Ipv4Addr::new(10, 136, 0, 2), 45_002));
    assert!(!fwd.on_incoming(peer_vp, &v2_probe).deliver());
    while handler.reply_for(peer_vp).is_none() {
        tokio::task::yield_now().await;
    }
    let vp_reply = handler.reply_for(peer_vp).unwrap();
    let vn_pkt = [
        0x80, 0, 0, 0, 0, 4, 0x88, 0x88, 0x88, 0x88, 8, 1, 2, 3, 4, 5, 6, 7, 8,
    ];
    let _ = std::future::poll_fn(|cx| vp_reply.poll_write_back(cx, &vn_pkt, &real_up)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(raw.sent().last(), Some(&(peer_vp, vn_pkt.to_vec())));
    assert!(
        fwd.has_tentative(peer_vp) && !fwd.has_fallback(peer_vp),
        "Version Negotiation reply must not promote VersionProbe tentative"
    );

    let non_vn = [0xc0, 0x6b, 0x33, 0x43, 0xcf, 4, 0x88, 0x88, 0x88, 0x88];
    let _ = std::future::poll_fn(|cx| vp_reply.poll_write_back(cx, &non_vn, &real_up)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(!fwd.has_tentative(peer_vp));
    assert!(fwd.has_fallback(peer_vp));

    // 3. Downstream rate-limited reply:
    // - VersionProbe promotes on non-VN even when down_limiter drops the reply (`jls_forwarder.go:1039-1055`).
    // - Path does NOT advance or promote when down_limiter drops the reply (`jls_forwarder.go:1076-1088`).
    let (fwd_rl, raw_rl, handler_rl, stop_rl) = make_forwarder_with_rate_limit(1, 8_000);
    let peer_rl_vp = SocketAddr::from((Ipv4Addr::new(10, 136, 0, 3), 45_003));
    assert!(!fwd_rl.on_incoming(peer_rl_vp, &v2_probe).deliver());
    while handler_rl.reply_for(peer_rl_vp).is_none() {
        tokio::task::yield_now().await;
    }
    let rl_vp_reply = handler_rl.reply_for(peer_rl_vp).unwrap();
    let oversized_non_vn = vec![0xc0u8; 2000];
    let _ = std::future::poll_fn(|cx| rl_vp_reply.poll_write_back(cx, &oversized_non_vn, &real_up))
        .await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(raw_rl.sent().is_empty());
    assert!(
        !fwd_rl.has_tentative(peer_rl_vp) && fwd_rl.has_fallback(peer_rl_vp),
        "VersionProbe non-VN reply promotes even when rate-limited (jls_forwarder.go:1039-1055)"
    );

    let peer_rl_path = SocketAddr::from((Ipv4Addr::new(10, 136, 0, 4), 45_004));
    assert!(!fwd_rl.on_incoming(peer_rl_path, b"PATH-PROBE").deliver());
    while handler_rl.reply_for(peer_rl_path).is_none() {
        tokio::task::yield_now().await;
    }
    let rl_path_reply = handler_rl.reply_for(peer_rl_path).unwrap();
    let _ =
        std::future::poll_fn(|cx| rl_path_reply.poll_write_back(cx, &oversized_non_vn, &real_up))
            .await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(!fwd_rl.on_incoming(peer_rl_path, b"PATH-FOLLOWUP").deliver());
    let _ =
        std::future::poll_fn(|cx| rl_path_reply.poll_write_back(cx, &oversized_non_vn, &real_up))
            .await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(raw_rl.sent().is_empty());
    assert!(
        fwd_rl.has_tentative(peer_rl_path) && !fwd_rl.has_fallback(peer_rl_path),
        "Path tentative must not promote when upstream replies are dropped by down_limiter"
    );
    stop.cancel();
    stop_rl.cancel();
}

#[tokio::test(start_paused = true)]
async fn captured_bytes_stay_charged_while_replaying_or_queued_and_release_once() {
    let (fwd, _raw, handler, stop) = make_forwarder(1);
    let ip = IpAddr::V4(Ipv4Addr::new(10, 137, 0, 1));

    // 1. Swept capture's 10 MiB stays charged while SpawnJob awaits replay.
    let mut big_1 = v1_initial(&[0x31; 8]);
    big_1.resize(MAX_CAPTURE_BYTES_PER_CONN, 0);
    assert!(fwd.on_incoming(SocketAddr::new(ip, 7001), &big_1).deliver());
    assert_eq!(fwd.authenticating_bytes(), MAX_CAPTURE_BYTES_PER_CONN);

    tokio::time::advance(AUTH_CAPTURE_TTL).await;
    fwd.sweep_expired(Instant::now());
    assert_eq!(fwd.authenticating_count(), 0);
    assert_eq!(
        fwd.authenticating_bytes(),
        MAX_CAPTURE_BYTES_PER_CONN,
        "swept capture bytes must stay charged until replay completes"
    );

    // Same client IP can use only the remaining 10 MiB (20 MiB per-client cap); a 3rd overflows.
    let mut big_2 = v1_initial(&[0x32; 8]);
    big_2.resize(MAX_CAPTURE_BYTES_PER_CONN, 0);
    assert!(fwd.on_incoming(SocketAddr::new(ip, 7002), &big_2).deliver());
    assert_eq!(fwd.authenticating_bytes(), MAX_CAPTURE_BYTES_PER_CLIENT);
    assert!(
        fwd.on_incoming(SocketAddr::new(ip, 7003), &v1_initial(&[0x33; 8]))
            .deliver()
    );
    assert_eq!(
        fwd.authenticating_overflow(ConnectionId::new(&[0x33; 8])),
        Some(true),
        "in-flight replay bytes must still count against per-client capture budget"
    );

    // Yield so SpawnJob replays big_1 and drops its CaptureByteLease exactly once.
    while handler.received_count() == 0 {
        tokio::task::yield_now().await;
    }
    tokio::task::yield_now().await;
    assert_eq!(
        fwd.authenticating_bytes(),
        MAX_CAPTURE_BYTES_PER_CONN,
        "replayed SpawnJob must release its 10 MiB once"
    );

    // 2. Existing formal fallback channel holds queued capture bytes until drained,
    // and queue-full rejection releases immediately without deadlock or leak.
    let (fwd2, _raw2, handler2, stop2) = make_forwarder(1);
    let peer = SocketAddr::from((Ipv4Addr::new(10, 137, 0, 2), 8001));
    let dcid_a = [0x41; 8];
    let dcid_b = [0x42; 8];
    let dcid_c = [0x43; 8];
    let pkt_a = v1_initial(&dcid_a);
    let mut pkt_b = v1_initial(&dcid_b);
    pkt_b.resize(2400, 0);
    let pkt_c = v1_initial(&dcid_c);
    assert!(fwd2.on_incoming(peer, &pkt_a).deliver());
    assert!(fwd2.on_incoming(peer, &pkt_b).deliver());
    assert!(fwd2.on_incoming(peer, &pkt_c).deliver());
    assert_eq!(fwd2.authenticating_bytes(), 1200 + 2400 + 1200);

    let claim_a = fwd2
        .claim_capture(peer, ConnectionId::new(&dcid_a), ConnectionId::new(&[]))
        .unwrap();
    fwd2.fallback_claimed(claim_a);
    while handler2.received_count() < 1 {
        tokio::task::yield_now().await;
    }
    tokio::task::yield_now().await;
    assert_eq!(fwd2.authenticating_bytes(), 2400 + 1200);

    // Enqueue dcid_b into existing formal fallback channel: 2400 B stays charged before task drains.
    let claim_b = fwd2
        .claim_capture(peer, ConnectionId::new(&dcid_b), ConnectionId::new(&[]))
        .unwrap();
    fwd2.fallback_claimed(claim_b);
    assert_eq!(
        fwd2.authenticating_bytes(),
        2400 + 1200,
        "bytes queued in existing fallback channel must stay charged before drain"
    );
    while handler2.received_count() < 2 {
        tokio::task::yield_now().await;
    }
    tokio::task::yield_now().await;
    assert_eq!(fwd2.authenticating_bytes(), 1200);

    // Fill FALLBACK_QUEUE (64) without yielding, then fallback dcid_c: try_send fails Full,
    // disarms CaptureByteLease without deadlock, and releases 1200 B immediately.
    for _ in 0..FALLBACK_QUEUE {
        assert!(!fwd2.on_incoming(peer, b"FILL").deliver());
    }
    let claim_c = fwd2
        .claim_capture(peer, ConnectionId::new(&dcid_c), ConnectionId::new(&[]))
        .unwrap();
    fwd2.fallback_claimed(claim_c);
    assert_eq!(
        fwd2.authenticating_bytes(),
        0,
        "queue-full rejection must disarm lease and release bytes immediately"
    );
    while handler2.received_count() < 2 + FALLBACK_QUEUE {
        tokio::task::yield_now().await;
    }
    assert_eq!(fwd2.authenticating_bytes(), 0);
    stop.cancel();
    stop2.cancel();
}

#[tokio::test(start_paused = true)]
async fn version_probe_key_domain_long_scid_and_mixed_tentative_budgets() {
    fn version_probe_pkt(version: u32, dcid: &[u8], scid: &[u8]) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(64);
        pkt.push(0xc3);
        pkt.extend_from_slice(&version.to_be_bytes());
        pkt.push(dcid.len() as u8);
        pkt.extend_from_slice(dcid);
        pkt.push(scid.len() as u8);
        pkt.extend_from_slice(scid);
        pkt.resize(pkt.len().max(MIN_QUIC_INITIAL_LEN), 0);
        pkt
    }

    // 1. VersionProbe accepts arbitrary-length SCID (> 20 B) and isolates by (version, scid) on
    // the SAME peer; existing-tentative lookup runs before bounded-DCID check (`transport.go:590-594`).
    let (fwd, _raw, handler, stop) = make_forwarder(1);
    let peer = SocketAddr::from((Ipv4Addr::new(10, 142, 0, 1), 47_001));
    let scid_long_1 = [0x11u8; 32];
    let scid_long_2 = [0x22u8; 32];
    let v2 = 0x6b33_43cfu32;
    let v_alt = 0x1a2a_3a4au32;

    assert!(
        !fwd.on_incoming(peer, &version_probe_pkt(v2, &[1; 8], &scid_long_1))
            .deliver()
    );
    assert_eq!(fwd.tentative_count(), 1);

    // Same peer, same version, different >20 B SCID -> independent VersionProbe.
    assert!(
        !fwd.on_incoming(peer, &version_probe_pkt(v2, &[1; 8], &scid_long_2))
            .deliver()
    );
    assert_eq!(fwd.tentative_count(), 2);

    // Same peer, different version, same >20 B SCID -> independent VersionProbe.
    assert!(
        !fwd.on_incoming(peer, &version_probe_pkt(v_alt, &[1; 8], &scid_long_1))
            .deliver()
    );
    assert_eq!(fwd.tentative_count(), 3);

    for _ in 0..32 {
        if handler.received_count() >= 3 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(handler.received_count(), 3);

    // Follow-up on existing VersionProbe (even with DCID > 20 B) matches existing tentative before
    // QUIC demux and forwards to upstream without creating a 4th tentative.
    assert!(
        !fwd.on_incoming(peer, &version_probe_pkt(v2, &[9; 25], &scid_long_1))
            .deliver()
    );
    assert_eq!(fwd.tentative_count(), 3);
    for _ in 0..32 {
        if handler.received_count() >= 4 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(handler.received_count(), 4);
    stop.cancel();

    // 2. Mixed budgets (`jls_forwarder.go:715-755,938-984`):
    // VersionProbe consumes global rate/cap ONLY — never per-client Path rate or Path slots, and
    // per-client Path eviction evicts ONLY the oldest Path (never an older VersionProbe).
    let (fwd2, _raw2, _handler2, stop2) = make_forwarder(1);
    let client_ip = IpAddr::V4(Ipv4Addr::new(10, 143, 0, 1));
    let vp_count = MAX_TENTATIVE_PATHS_PER_CLIENT + 4;
    for i in 0..vp_count {
        let p = SocketAddr::new(client_ip, 48_000 + i as u16);
        let scid = [i as u8; 24];
        assert!(
            !fwd2
                .on_incoming(p, &version_probe_pkt(v2, &[2; 8], &scid))
                .deliver()
        );
    }
    assert_eq!(
        fwd2.tentative_count(),
        vp_count,
        "VersionProbe must not be capped by per-client Path rate or MAX_TENTATIVE_PATHS_PER_CLIENT"
    );

    // Immediately at t=0, same client IP still has all 16 Path tokens and all 16 Path slots.
    for i in 0..MAX_TENTATIVE_PATHS_PER_CLIENT {
        let p = SocketAddr::new(client_ip, 49_000 + i as u16);
        assert!(!fwd2.on_incoming(p, b"PATH-PROBE").deliver());
    }
    assert_eq!(
        fwd2.tentative_count(),
        vp_count + MAX_TENTATIVE_PATHS_PER_CLIENT
    );

    // Refill per-client Path rate; 17th Path must evict oldest Path (port 49000) and keep all
    // older VersionProbes (ports 48000..) intact.
    tokio::time::advance(Duration::from_secs(1)).await;
    let path_17 = SocketAddr::new(client_ip, 49_000 + MAX_TENTATIVE_PATHS_PER_CLIENT as u16);
    assert!(!fwd2.on_incoming(path_17, b"PATH-PROBE-17").deliver());
    assert_eq!(
        fwd2.tentative_count(),
        vp_count + MAX_TENTATIVE_PATHS_PER_CLIENT
    );
    assert!(
        !fwd2.has_tentative(SocketAddr::new(client_ip, 49_000)),
        "per-client Path eviction must evict oldest Path"
    );
    assert!(
        fwd2.has_tentative(SocketAddr::new(client_ip, 48_000)),
        "per-client Path eviction must NEVER evict an older VersionProbe"
    );
    assert!(fwd2.has_tentative(path_17));

    // Global cap (64) still bounds both kinds and evicts globally oldest (port 48000 VersionProbe).
    let other_ip = IpAddr::V4(Ipv4Addr::new(10, 143, 0, 2));
    let rem = MAX_TENTATIVE_FORWARDS - fwd2.tentative_count();
    for i in 0..rem {
        let p = SocketAddr::new(other_ip, 50_000 + i as u16);
        assert!(
            !fwd2
                .on_incoming(p, &version_probe_pkt(v2, &[3; 8], &[i as u8; 8]))
                .deliver()
        );
    }
    assert_eq!(fwd2.tentative_count(), MAX_TENTATIVE_FORWARDS);
    tokio::time::advance(Duration::from_secs(1)).await;
    let global_65 = SocketAddr::new(other_ip, 51_000);
    assert!(
        !fwd2
            .on_incoming(global_65, &version_probe_pkt(v2, &[3; 8], &[0xff; 8]))
            .deliver()
    );
    assert_eq!(fwd2.tentative_count(), MAX_TENTATIVE_FORWARDS);
    assert!(
        !fwd2.has_tentative(SocketAddr::new(client_ip, 48_000)),
        "global eviction must evict globally oldest tentative regardless of kind"
    );
    assert!(fwd2.has_tentative(global_65));
    stop2.cancel();
}

#[tokio::test(start_paused = true)]
async fn tentative_path_state_machine_rejects_pre_reply_queued_packet_deterministically() {
    let now = Instant::now();
    let cid_mac_key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &[7u8; 32]);
    let upstream = UpstreamTarget {
        addr: format!("{UPSTREAM_IP}:{UPSTREAM_PORT}"),
        proxy: None,
        rate_limit: 0,
    };
    let state = Mutex::new(ForwardState::new(
        std::sync::Weak::new(),
        upstream,
        cid_mac_key,
        Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        now,
    ));
    let peer = SocketAddr::from((Ipv4Addr::new(10, 144, 0, 1), 49_500));

    // 1. First Path packet creates tentative job.
    let (action, job, evicted) = classify_datagram(&mut lock(&state), peer, b"PATH-1", now);
    assert_eq!(action, IncomingAction::Drop);
    assert!(evicted.is_none());
    let mut job = job.expect("first Path packet creates SpawnJob");
    let ForwardPhase::Tentative { key, seq, .. } = &job.phase else {
        panic!("expected Tentative phase");
    };
    let (key, seq) = (key.clone(), *seq);

    // 2. Client packet queued BEFORE first upstream reply is tagged Plain.
    assert_eq!(
        classify_datagram(&mut lock(&state), peer, b"PRE-REPLY", now).0,
        IncomingAction::Drop
    );
    let pre_reply_pkt = job.rx.try_recv().expect("pre-reply packet queued");

    // 3. First relayed upstream reply moves Path to ResponseRelayed (does NOT promote).
    assert_eq!(
        lock(&state).on_tentative_reply(&key, seq, b"UP-REPLY-1", true, now),
        ReplyOutcome::Stay
    );

    // 4. Production `on_upload_submitted` must ignore the pre-reply packet's `Plain` tag, so a
    // 2nd relayed upstream reply STILL stays tentative.
    job.phase.on_upload_submitted(&state, &pre_reply_pkt.1);
    assert_eq!(
        lock(&state).on_tentative_reply(&key, seq, b"UP-REPLY-2", true, now),
        ReplyOutcome::Stay,
        "pre-reply queued packet must never advance Path round-trip state"
    );
    assert!(!lock(&state).fallbacks.contains_key(&peer));

    // 5. Client packet arriving AFTER ResponseRelayed is tagged PathAfterResponse and advances
    // Path via the same production `on_upload_submitted`; an unrelayed reply still stays, and the
    // next relayed reply promotes to formal fallback.
    assert_eq!(
        classify_datagram(&mut lock(&state), peer, b"POST-REPLY", now).0,
        IncomingAction::Drop
    );
    let post_reply_pkt = job.rx.try_recv().expect("post-reply packet queued");
    job.phase.on_upload_submitted(&state, &post_reply_pkt.1);
    assert_eq!(
        lock(&state).on_tentative_reply(&key, seq, b"UP-REPLY-DROP", false, now),
        ReplyOutcome::Stay,
        "unrelayed reply must not promote Path"
    );
    assert_eq!(
        lock(&state).on_tentative_reply(&key, seq, b"UP-REPLY-3", true, now),
        ReplyOutcome::Promoted
    );
    assert!(lock(&state).fallbacks.contains_key(&peer));
    assert!(lock(&state).tentatives.is_empty());
}

#[tokio::test(start_paused = true)]
async fn authenticated_long_header_beats_coexisting_version_probe_and_formal_fallback() {
    let (fwd, _raw, handler, stop) = make_forwarder(1);
    let peer = SocketAddr::from((Ipv4Addr::new(10, 145, 0, 1), 52_001));
    let orig_dcid = [0xd5; 8];
    let client_scid = [0xc5; 8];
    let server_scid = [0xe5; LOCAL_CID_LEN];

    // 1. Authenticate a connection on `peer` with `(orig_dcid, server_scid, client_scid)`.
    assert!(
        fwd.on_incoming(peer, &v1_initial_with_scid(&orig_dcid, &client_scid))
            .deliver()
    );
    let claim = fwd
        .claim_capture(
            peer,
            ConnectionId::new(&orig_dcid),
            ConnectionId::new(&client_scid),
        )
        .unwrap();
    let _auth = fwd.authenticate_claimed(claim, server_scid).unwrap();

    // 2. Create a coexisting VersionProbe on the SAME `(peer, version = QUIC_V1, scid = client_scid)`
    // via a greased Fixed Bit v1 packet targeting an unrelated DCID.
    let mut greased_probe = v1_initial_with_scid(&[0x77; 8], &client_scid);
    greased_probe[0] = 0xa3;
    assert!(!fwd.on_incoming(peer, &greased_probe).deliver());
    assert_eq!(fwd.tentative_count(), 1);
    for _ in 0..32 {
        if handler.received_count() >= 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(handler.received_count(), 1);

    // 3. Priority `1 > 5` (F865): authenticated long headers carrying the SAME `(peer, v1, client_scid)`
    // MUST go `Direct` to Quinn and NEVER leak to the coexisting VersionProbe upstream!
    let auth_2nd_flight = v1_initial_with_scid(&server_scid, &client_scid);
    let auth_orig_retransmit = v1_initial_with_scid(&orig_dcid, &client_scid);
    let mut auth_hs = v1_initial_with_scid(&server_scid, &client_scid);
    auth_hs[0] = 0xe3;
    assert_eq!(
        fwd.on_incoming(peer, &auth_2nd_flight),
        IncomingAction::Direct
    );
    assert_eq!(
        fwd.on_incoming(peer, &auth_orig_retransmit),
        IncomingAction::Direct
    );
    assert_eq!(fwd.on_incoming(peer, &auth_hs), IncomingAction::Direct);

    // Authenticated server CID / orig_dcid with SCID > 20 B or non-v1 MUST silently Drop (0 upstream).
    let mut bad_scid_srv = vec![0xc3];
    bad_scid_srv.extend_from_slice(&QUIC_V1_BYTES);
    bad_scid_srv.push(server_scid.len() as u8);
    bad_scid_srv.extend_from_slice(&server_scid);
    bad_scid_srv.push(25);
    bad_scid_srv.extend_from_slice(&[0x55; 25]);
    bad_scid_srv.resize(MIN_QUIC_INITIAL_LEN, 0);
    assert_eq!(fwd.on_incoming(peer, &bad_scid_srv), IncomingAction::Drop);

    let mut bad_scid_orig = vec![0xc3];
    bad_scid_orig.extend_from_slice(&QUIC_V1_BYTES);
    bad_scid_orig.push(orig_dcid.len() as u8);
    bad_scid_orig.extend_from_slice(&orig_dcid);
    bad_scid_orig.push(25);
    bad_scid_orig.extend_from_slice(&[0x55; 25]);
    bad_scid_orig.resize(MIN_QUIC_INITIAL_LEN, 0);
    assert_eq!(fwd.on_incoming(peer, &bad_scid_orig), IncomingAction::Drop);

    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        handler.received_count(),
        1,
        "authenticated long headers must never leak to coexisting VersionProbe"
    );

    // Positive control: unowned follow-up with DCID > 20 B still hits existing VersionProbe (5).
    let mut probe_followup = vec![0xc3];
    probe_followup.extend_from_slice(&QUIC_V1_BYTES);
    probe_followup.push(25);
    probe_followup.extend_from_slice(&[0x99; 25]);
    probe_followup.push(client_scid.len() as u8);
    probe_followup.extend_from_slice(&client_scid);
    probe_followup.resize(MIN_QUIC_INITIAL_LEN, 0);
    assert_eq!(fwd.on_incoming(peer, &probe_followup), IncomingAction::Drop);
    for _ in 0..32 {
        if handler.received_count() >= 2 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(handler.received_count(), 2);

    // 4. Priority `1 > 2` (F865): promote `peer` to formal fallback via an unrelated unauthenticated
    // capture; authenticated long headers STILL go `Direct` with 0 packets leaked to formal fallback,
    // while a truncated long header (`raw_hdr == None`) STILL forwards to formal fallback (`2`).
    let fb_dcid = [0x88; 8];
    assert!(
        fwd.on_incoming(peer, &v1_initial_with_scid(&fb_dcid, &[0x44; 8]))
            .deliver()
    );
    let fb_claim = fwd
        .claim_capture(
            peer,
            ConnectionId::new(&fb_dcid),
            ConnectionId::new(&[0x44; 8]),
        )
        .unwrap();
    fwd.fallback_claimed(fb_claim);
    assert!(fwd.has_fallback(peer));
    for _ in 0..32 {
        if handler.received_count() >= 3 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(handler.received_count(), 3);

    assert_eq!(
        fwd.on_incoming(peer, &auth_2nd_flight),
        IncomingAction::Direct
    );
    assert_eq!(
        fwd.on_incoming(peer, &auth_orig_retransmit),
        IncomingAction::Direct
    );
    assert_eq!(fwd.on_incoming(peer, &bad_scid_srv), IncomingAction::Drop);
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        handler.received_count(),
        3,
        "authenticated long headers must beat coexisting formal fallback (1 > 2)"
    );

    // Truncated long header (`raw_hdr == None`) still forwards to formal fallback (`2`).
    let truncated_long = [0xc3, 0x00, 0x00, 0x00, 0x01, 8, 1, 2, 3];
    assert_eq!(fwd.on_incoming(peer, &truncated_long), IncomingAction::Drop);
    for _ in 0..32 {
        if handler.received_count() >= 4 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(handler.received_count(), 4);
    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn short_dcid_and_auth_overflow_route_to_version_probe_while_active_capture_keeps_short_followup()
 {
    let (fwd, _raw, handler, stop) = make_forwarder(1);

    // 1. Blocker 3 + `4 > 5`: active authenticating capture MUST retain `< 1200 B` Initial
    // follow-ups (and beat a coexisting same-(peer, v1, scid) VersionProbe), while replaying
    // all captured bytes verbatim on TTL sweep.
    let peer = SocketAddr::from((Ipv4Addr::new(10, 146, 0, 1), 53_001));
    let dcid = [0xd6; 8];
    let scid = [0xc6; 8];
    let init = v1_initial_with_scid(&dcid, &scid);
    assert!(fwd.on_incoming(peer, &init).deliver());
    assert_eq!(fwd.authenticating_bytes(), init.len());

    // Create a coexisting `(peer, v1, scid)` VersionProbe via greased packet on unrelated DCID.
    let mut greased = v1_initial_with_scid(&[0x76; 8], &scid);
    greased[0] = 0xa3;
    assert!(!fwd.on_incoming(peer, &greased).deliver());
    assert_eq!(fwd.tentative_count(), 1);
    for _ in 0..32 {
        if handler.received_count() >= 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(handler.received_count(), 1);

    // Same-owner `< 1200 B` Initial follow-up on `dcid` must hit `4` (BEFORE `< 1200 B` gate `9b`
    // and BEFORE VersionProbe `5`), deliver `Auth`, and append its 600 B to the capture buffer.
    let mut short_followup = v1_initial_with_scid(&dcid, &scid);
    short_followup.truncate(600);
    assert!(
        fwd.on_incoming(peer, &short_followup).deliver(),
        "active capture must retain <1200 B same-owner Initial follow-up"
    );
    assert_eq!(fwd.authenticating_bytes(), init.len() + 600);

    // Conflicting SCID `< 1200 B` Initial on `dcid` drops silently without touching capture or probe.
    let mut conflict_short = v1_initial_with_scid(&dcid, &[0x99; 8]);
    conflict_short.truncate(600);
    assert_eq!(fwd.on_incoming(peer, &conflict_short), IncomingAction::Drop);
    assert_eq!(fwd.authenticating_bytes(), init.len() + 600);
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(handler.received_count(), 1);

    // TTL sweep replays BOTH captured packets (initial + 600 B follow-up) to formal fallback.
    tokio::time::advance(AUTH_CAPTURE_TTL).await;
    fwd.sweep_expired(Instant::now());
    for _ in 0..32 {
        if handler.received_count() >= 3 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        handler.received_count(),
        3,
        "formal fallback must replay both initial and 600 B follow-up"
    );

    // 2. Blocker 2a (`9c`): unmatched `>= 1200 B` short-DCID (`< 8 B`) v1 Initial routes to
    // `VersionProbe` (NOT `Path`—distinct SCIDs and a short-header Path on the SAME peer each get
    // their own tentative key), while unmatched `< 1200 B` Initial drops silently (`9b`).
    let peer_short_dcid = SocketAddr::from((Ipv4Addr::new(10, 146, 0, 2), 53_002));
    let before_9c = fwd.tentative_count();
    let short_dcid_pkt_1 = v1_initial_with_scid(&[0x12; 4], &[0x34; 8]);
    let short_dcid_pkt_2 = v1_initial_with_scid(&[0x12; 4], &[0x56; 8]);
    assert!(
        !fwd.on_incoming(peer_short_dcid, &short_dcid_pkt_1)
            .deliver()
    );
    assert_eq!(
        fwd.tentative_count(),
        before_9c + 1,
        "unmatched >=1200 B short-DCID v1 Initial must route to VersionProbe (9c)"
    );
    assert!(
        !fwd.on_incoming(peer_short_dcid, &short_dcid_pkt_2)
            .deliver()
    );
    assert_eq!(
        fwd.tentative_count(),
        before_9c + 2,
        "9c must key by VersionProbe (version, scid) rather than collapsing into Path"
    );
    assert!(!fwd.on_incoming(peer_short_dcid, b"SHORT-PATH").deliver());
    assert_eq!(
        fwd.tentative_count(),
        before_9c + 3,
        "Path on the same peer must remain independent from 9c VersionProbe"
    );
    let peer_tiny = SocketAddr::from((Ipv4Addr::new(10, 146, 0, 3), 53_003));
    assert!(!fwd.on_incoming(peer_tiny, &init[..600]).deliver());
    assert!(
        !fwd.has_tentative(peer_tiny),
        "unmatched <1200 B v1 Initial must drop silently without VersionProbe (9b)"
    );
    for _ in 0..32 {
        if handler.received_count() >= 6 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(handler.received_count(), 6);

    // 3. Blocker 2b (`9d` -> `VersionProbe`): auth reservation failure routes to VersionProbe
    // until global tentative rate burst (`TENTATIVE_RATE_PER_SEC`) is also exhausted, then drops.
    let (fwd2, _r2, handler2, stop2) = make_forwarder(1);
    let flood_ip = IpAddr::V4(Ipv4Addr::new(10, 147, 0, 1));
    for i in 0..MAX_AUTHENTICATING_CONNS_PER_CLIENT {
        let p = SocketAddr::new(flood_ip, 54_000 + i as u16);
        assert!(
            fwd2.on_incoming(p, &v1_initial(&[0xe0, i as u8, 0, 0, 0, 0, 0, 1]))
                .deliver()
        );
    }
    assert_eq!(
        fwd2.authenticating_count(),
        MAX_AUTHENTICATING_CONNS_PER_CLIENT
    );

    let rate_burst = TENTATIVE_RATE_PER_SEC as usize;
    let max_live = rate_burst.min(MAX_TENTATIVE_FORWARDS);
    for i in 0..rate_burst {
        let p = SocketAddr::new(flood_ip, 55_000 + i as u16);
        let pkt = v1_initial_with_scid(&[0xe1, i as u8, 0, 0, 0, 0, 0, 1], &[i as u8; 8]);
        assert!(!fwd2.on_incoming(p, &pkt).deliver());
        assert!(
            fwd2.has_tentative(p),
            "auth-overflow packet #{i} must route to VersionProbe while probe budget remains"
        );
    }
    assert_eq!(fwd2.tentative_count(), max_live);

    // Next packet fails BOTH auth reservation and global tentative rate -> drops without evicting.
    let oldest_surviving = SocketAddr::new(flood_ip, 55_000 + (rate_burst - max_live) as u16);
    let dropped_peer = SocketAddr::new(flood_ip, 56_000);
    let dropped_pkt = v1_initial_with_scid(&[0xe2; 8], &[0xff; 8]);
    assert!(!fwd2.on_incoming(dropped_peer, &dropped_pkt).deliver());
    assert!(!fwd2.has_tentative(dropped_peer));
    assert!(fwd2.has_tentative(oldest_surviving));
    assert_eq!(fwd2.tentative_count(), max_live);
    for _ in 0..64 {
        if handler2.received_count() >= max_live {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        (max_live..=rate_burst).contains(&handler2.received_count()),
        "only admitted VersionProbe packets (not the rate-dropped packet) may reach upstream"
    );

    stop.cancel();
    stop2.cancel();
}
