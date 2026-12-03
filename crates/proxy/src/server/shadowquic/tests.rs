use std::collections::VecDeque;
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
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

pub(super) mod alloc;

use super::forwarder::{
    AUTH_CAPTURE_TTL, AUTH_DRAIN_TTL, FALLBACK_QUEUE, FORWARD_IDLE_TIMEOUT, JlsForwarder,
    LOCAL_CID_LEN, MAX_AUTHENTICATING_CONNS, MAX_AUTHENTICATING_CONNS_PER_CLIENT,
    MAX_CAPTURE_BYTES_PER_CLIENT, MAX_CAPTURE_BYTES_PER_CONN, MAX_CAPTURE_BYTES_PER_SERVER,
    MAX_FORWARD_CONNS, MAX_FORWARD_CONNS_PER_CLIENT, MAX_TENTATIVE_CLIENTS, MAX_TENTATIVE_FORWARDS,
    MAX_TENTATIVE_PATHS_PER_CLIENT, MIN_QUIC_INITIAL_LEN, QUIC_V1_BYTES, UpstreamTarget,
};
use super::socket::{JlsUdpSocket, UdpRateLimiter};
use super::state::parse_quic_v1_initial;
use crate::util::lock;

const UPSTREAM_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);
const UPSTREAM_PORT: u16 = 443;

#[derive(Default)]
struct MockRawState {
    sent: Vec<(SocketAddr, Vec<u8>)>,
    recv_queue: VecDeque<(Vec<u8>, RecvMeta)>,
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
        lock(&self.state).recv_queue.push_back((data, meta));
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
        lock(&self.state)
            .sent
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
        let Some((data, m)) = st.recv_queue.pop_front() else {
            return Poll::Pending;
        };
        bufs[0][..data.len()].copy_from_slice(&data);
        meta[0] = m;
        Poll::Ready(Ok(1))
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
}

impl FlowHandler for MockHandler {
    fn handle_tcp(&self, _meta: FlowMeta, _stream: BoxStream) {}

    fn handle_udp(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        let mut st = lock(&self.state);
        st.received.push((flow.src, payload.as_slice().to_vec()));
        st.replies.push(reply.clone());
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
        rate_limit: 0,
    };
    let fwd = JlsForwarder::new(&raw_dyn, upstream, cx, stop.clone());
    (fwd, raw, handler, stop)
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

#[test]
fn quic_v1_initial_classifier_accepts_only_valid_v1_initials() {
    let valid = v1_initial(&[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(
        parse_quic_v1_initial(&valid),
        Some(vec![1, 2, 3, 4, 5, 6, 7, 8])
    );

    let mut v2 = valid.clone();
    v2[1..5].copy_from_slice(&0x6b33_43cfu32.to_be_bytes());
    assert_eq!(parse_quic_v1_initial(&v2), None);

    let mut greased = valid.clone();
    greased[0] = 0x80;
    assert_eq!(parse_quic_v1_initial(&greased), None);

    let mut short_dcid = valid.clone();
    short_dcid[5] = 4;
    assert_eq!(parse_quic_v1_initial(&short_dcid), None);

    assert_eq!(parse_quic_v1_initial(&valid[..1199]), None);
    assert_eq!(parse_quic_v1_initial(b"hello world"), None);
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

    assert!(fwd.on_incoming(peer, &v1_initial(&dcid1)));
    assert!(fwd.on_incoming(peer, &v1_initial(&dcid2)));
    assert_eq!(fwd.authenticating_count(), 2);

    // Pre-authentication output is blocked for both SCIDs.
    assert!(!fwd.allow_outgoing(peer, &long_header_with_scid(&dcid1, &scid1)));
    assert!(!fwd.allow_outgoing(peer, &long_header_with_scid(&dcid2, &scid2)));

    let handle1 = fwd.authenticate(peer, &dcid1, scid1);
    let handle2 = fwd.authenticate(peer, &dcid2, scid2);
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
    assert!(!fwd.on_incoming(old_peer, &short_header(&extra_cid)));

    assert!(fwd.on_incoming(old_peer, &v1_initial(&dcid)));
    let _handle = fwd.authenticate(old_peer, &dcid, scid);

    // After NAT rebinding to a completely different IP:port, 1-RTT packets (including RFC 9287
    // greased fixed-bit = 0 and NeedIdentifiers extra CIDs) go to quinn, never to jls-upstream.
    let mut greased_1rtt = short_header(&scid);
    greased_1rtt[0] = 0x03;
    assert!(fwd.on_incoming(new_peer, &short_header(&scid)));
    assert!(fwd.on_incoming(new_peer, &greased_1rtt));
    assert!(fwd.on_incoming(new_peer, &short_header(&extra_cid)));
    tokio::task::yield_now().await;
    assert_eq!(fwd.tentative_count(), 1); // only the pre-auth probe above
    assert_eq!(fwd.fallback_count(), 0);
    assert_eq!(handler.received_count(), 1);
    assert!(fwd.allow_outgoing(new_peer, &short_header(&[0xff; LOCAL_CID_LEN])));
    assert!(fwd.allow_outgoing(new_peer, &greased_1rtt));

    // Unknown CID from the new address is NOT delivered to quinn; it goes to tentative forwarding.
    assert!(!fwd.on_incoming(new_peer, &short_header(&[0x99; LOCAL_CID_LEN])));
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

    assert!(fwd.on_incoming(peer, &v1_initial(&dcid)));
    let handle = fwd.authenticate(peer, &dcid, scid);
    drop(handle);

    // Trailing CONNECTION_CLOSE for scid stays in quinn rather than leaking to upstream.
    assert!(fwd.on_incoming(peer, &short_header(&scid)));
    assert_eq!(fwd.tentative_count(), 0);

    tokio::time::advance(AUTH_DRAIN_TTL + Duration::from_millis(100)).await;
    fwd.sweep_expired(Instant::now());

    // Once drained past TTL, an unknown short-header packet enters tentative forwarding.
    assert!(!fwd.on_incoming(peer, &short_header(&scid)));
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
        assert!(fwd.on_incoming(SocketAddr::new(ip_a, 10_000 + i as u16), &v1_initial(&dcid)));
    }
    assert_eq!(
        fwd.authenticating_count(),
        MAX_AUTHENTICATING_CONNS_PER_CLIENT
    );
    assert!(!fwd.on_incoming(SocketAddr::new(ip_a, 20_000), &v1_initial(&[0xff; 8])));

    // Per-client creation rate bucket (16/s): freeing all 16 slots at t=0 still rate-limits #17.
    for i in 0..MAX_AUTHENTICATING_CONNS_PER_CLIENT {
        let mut dcid = [0u8; 8];
        dcid[..2].copy_from_slice(&(i as u16).to_be_bytes());
        let h = fwd.authenticate(
            SocketAddr::new(ip_a, 10_000 + i as u16),
            &dcid,
            [i as u8; LOCAL_CID_LEN],
        );
        drop(h);
    }
    assert_eq!(fwd.authenticating_count(), 0);
    assert!(!fwd.on_incoming(SocketAddr::new(ip_a, 20_001), &v1_initial(&[0xfe; 8])));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(fwd.on_incoming(SocketAddr::new(ip_a, 20_001), &v1_initial(&[0xfe; 8])));

    // Global concurrent cap (256 across 16 distinct IPs).
    tokio::time::advance(Duration::from_secs(2)).await;
    let (fwd2, _r2, _h2, stop2) = make_forwarder(1);
    for idx in 0..MAX_AUTHENTICATING_CONNS {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 2, (idx / 16) as u8, 1));
        let mut dcid = [0u8; 8];
        dcid[..2].copy_from_slice(&(idx as u16).to_be_bytes());
        assert!(fwd2.on_incoming(SocketAddr::new(ip, 30_000 + idx as u16), &v1_initial(&dcid)));
    }
    assert_eq!(fwd2.authenticating_count(), MAX_AUTHENTICATING_CONNS);
    let extra_ip = IpAddr::V4(Ipv4Addr::new(10, 3, 0, 1));
    assert!(!fwd2.on_incoming(SocketAddr::new(extra_ip, 40_000), &v1_initial(&[0xab; 8])));

    // Global creation rate bucket (AUTH_RATE_PER_SEC = 256/s): freeing one slot at t=0 leaves
    // authenticating_count() == 255 < 256, yet #257 in the same instant is still rate-limited.
    let h_free = fwd2.authenticate(
        SocketAddr::from((Ipv4Addr::new(10, 2, 0, 1), 30_000)),
        &[0u8; 8],
        [0xee; LOCAL_CID_LEN],
    );
    drop(h_free);
    assert_eq!(fwd2.authenticating_count(), MAX_AUTHENTICATING_CONNS - 1);
    assert!(!fwd2.on_incoming(SocketAddr::new(extra_ip, 40_001), &v1_initial(&[0xac; 8])));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(fwd2.on_incoming(SocketAddr::new(extra_ip, 40_001), &v1_initial(&[0xac; 8])));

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
    assert!(fwd.on_incoming(SocketAddr::new(ip1, 1001), &pkt)); // 2 MiB
    for _ in 0..4 {
        assert!(fwd.on_incoming(SocketAddr::new(ip1, 1001), &pkt)); // +8 MiB = 10 MiB
    }
    assert_eq!(fwd.authenticating_overflow(&[1; 8]), Some(false));
    assert_eq!(fwd.authenticating_bytes(), MAX_CAPTURE_BYTES_PER_CONN);
    // Exceeding 10 MiB overflows this connection and releases its captured bytes.
    assert!(fwd.on_incoming(SocketAddr::new(ip1, 1001), &pkt));
    assert_eq!(fwd.authenticating_overflow(&[1; 8]), Some(true));
    assert_eq!(fwd.authenticating_bytes(), 0);

    // 2. Per-client 20 MiB cap across multiple connections from same IP.
    for conn_idx in 0u8..2 {
        let mut p = v1_initial(&[10 + conn_idx; 8]);
        p.resize(MAX_CAPTURE_BYTES_PER_CONN, 0);
        assert!(fwd.on_incoming(SocketAddr::new(ip1, 1100 + u16::from(conn_idx)), &p));
    }
    assert_eq!(fwd.authenticating_bytes(), MAX_CAPTURE_BYTES_PER_CLIENT);
    // 3rd connection from same IP exceeds 20 MiB per-client budget -> overflows immediately.
    let mut p3 = v1_initial(&[12; 8]);
    p3.resize(4096, 0);
    assert!(fwd.on_incoming(SocketAddr::new(ip1, 1102), &p3));
    assert_eq!(fwd.authenticating_overflow(&[12; 8]), Some(true));
    assert_eq!(fwd.authenticating_bytes(), MAX_CAPTURE_BYTES_PER_CLIENT);

    // 3. Server-wide 100 MiB cap across 5 distinct client IPs (20 MiB each).
    for ip_idx in 2u8..6 {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 10, 0, ip_idx));
        for conn_idx in 0u8..2 {
            let mut p = v1_initial(&[ip_idx * 10 + conn_idx; 8]);
            p.resize(MAX_CAPTURE_BYTES_PER_CONN, 0);
            assert!(fwd.on_incoming(SocketAddr::new(ip, 1200 + u16::from(conn_idx)), &p));
        }
    }
    assert_eq!(fwd.authenticating_bytes(), MAX_CAPTURE_BYTES_PER_SERVER);
    let ip_extra = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 99));
    assert!(fwd.on_incoming(SocketAddr::new(ip_extra, 1300), &v1_initial(&[99; 8])));
    assert_eq!(fwd.authenticating_overflow(&[99; 8]), Some(true));
    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn tentative_evicts_oldest_on_full_and_promotes_only_after_verified_upstream_reply() {
    let (fwd, raw, handler, stop) = make_forwarder(1);
    let ip = IpAddr::V4(Ipv4Addr::new(10, 20, 0, 1));

    // Fill per-client tentative cap (16) without upstream replies: zero formal fallbacks consumed.
    for i in 0..MAX_TENTATIVE_PATHS_PER_CLIENT {
        let peer = SocketAddr::new(ip, 5000 + i as u16);
        assert!(!fwd.on_incoming(peer, b"STRANGER-UDP"));
    }
    assert_eq!(fwd.tentative_count(), MAX_TENTATIVE_PATHS_PER_CLIENT);
    assert_eq!(fwd.fallback_count(), 0);
    assert!(fwd.has_tentative(SocketAddr::new(ip, 5000)));

    // After rate refill, 17th tentative evicts the oldest tentative (port 5000).
    tokio::time::advance(Duration::from_secs(1)).await;
    let peer_new = SocketAddr::new(ip, 5000 + MAX_TENTATIVE_PATHS_PER_CLIENT as u16);
    assert!(!fwd.on_incoming(peer_new, b"STRANGER-UDP-17"));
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

    // Verified upstream reply is relayed to peer_new AND promotes it to formal fallback.
    let real_up = Address::Socket(SocketAddr::from((UPSTREAM_IP, UPSTREAM_PORT)));
    let _ = std::future::poll_fn(|cx| reply.poll_write_back(cx, b"REAL-REPLY", &real_up)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(raw.sent(), vec![(peer_new, b"REAL-REPLY".to_vec())]);
    assert!(!fwd.has_tentative(peer_new));
    assert!(fwd.has_fallback(peer_new));
    assert_eq!(fwd.fallback_count(), 1);
    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn formal_fallback_caps_and_idle_timeout_reclaim_under_paused_clock() {
    let (fwd, _raw, _handler, stop) = make_forwarder(1);
    let ip = IpAddr::V4(Ipv4Addr::new(10, 30, 0, 1));

    // Capture 16 Initials at t=0, then advance 1 s so `auth_rate` refills before we spend
    // `FORWARD_PER_CLIENT_RATE_PER_SEC` (16/s) via `fallback()` at t=1 s.
    let dcids: Vec<[u8; 8]> = (0..MAX_FORWARD_CONNS_PER_CLIENT)
        .map(|i| [0x50, i as u8, 0, 0, 0, 0, 0, 0])
        .collect();
    for (i, dcid) in dcids.iter().enumerate() {
        let peer = SocketAddr::new(ip, 6000 + i as u16);
        assert!(fwd.on_incoming(peer, &v1_initial(dcid)));
    }
    tokio::time::advance(Duration::from_secs(1)).await;
    for (i, dcid) in dcids.iter().enumerate() {
        fwd.fallback(SocketAddr::new(ip, 6000 + i as u16), dcid);
    }
    assert_eq!(fwd.fallback_count(), MAX_FORWARD_CONNS_PER_CLIENT);

    // Free 1 slot at t=1 s so concurrency is 15 < 16 while `auth_rate` has tokens;
    // the 17th fallback is blocked purely by `FORWARD_PER_CLIENT_RATE_PER_SEC` (16/s).
    fwd.release_fallback_for_test(SocketAddr::new(ip, 6000));
    assert_eq!(fwd.fallback_count(), MAX_FORWARD_CONNS_PER_CLIENT - 1);
    let dcid_rate = [0x50, 98, 0, 0, 0, 0, 0, 0];
    let peer_rate = SocketAddr::new(ip, 6098);
    assert!(fwd.on_incoming(peer_rate, &v1_initial(&dcid_rate)));
    fwd.fallback(peer_rate, &dcid_rate);
    assert_eq!(fwd.fallback_count(), MAX_FORWARD_CONNS_PER_CLIENT - 1);
    assert!(!fwd.has_fallback(peer_rate));

    // After 1 s rate refill, filling the freed slot succeeds back to 16.
    tokio::time::advance(Duration::from_secs(1)).await;
    let dcid_refill = [0x50, 97, 0, 0, 0, 0, 0, 0];
    let peer_refill = SocketAddr::new(ip, 6097);
    assert!(fwd.on_incoming(peer_refill, &v1_initial(&dcid_refill)));
    fwd.fallback(peer_refill, &dcid_refill);
    assert_eq!(fwd.fallback_count(), MAX_FORWARD_CONNS_PER_CLIENT);

    // 17th formal fallback from same IP is rejected by MAX_FORWARD_CONNS_PER_CLIENT even after refill.
    tokio::time::advance(Duration::from_secs(2)).await;
    let dcid17 = [0x50, 99, 0, 0, 0, 0, 0, 0];
    let peer17 = SocketAddr::new(ip, 6099);
    assert!(fwd.on_incoming(peer17, &v1_initial(&dcid17)));
    fwd.fallback(peer17, &dcid17);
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

    assert!(fwd.on_incoming(peer, &v1_initial(&dcid)));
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
    assert!(fwd.on_incoming(peer, &v1_initial(&dcid)));
    let _auth = fwd.authenticate(peer, &dcid, scid);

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
async fn authenticated_subsequent_initial_to_server_scid_never_captures_or_leaks_to_upstream() {
    let (fwd, _raw, handler, stop) = make_forwarder(1);
    let peer = SocketAddr::from((Ipv4Addr::new(10, 60, 0, 1), 9001));
    let orig_dcid = [0x88; 8];
    let scid = [0xe8; LOCAL_CID_LEN];

    assert!(fwd.on_incoming(peer, &v1_initial(&orig_dcid)));
    let _auth = fwd.authenticate(peer, &orig_dcid, scid);

    // Client's second flight (e.g. jls-quic-go coalesced Initial(ACK) + Handshake(ClientFinished))
    // addresses DCID = server's initial_scid and is padded to 1280 B.
    let mut second_flight = v1_initial(&scid);
    second_flight.resize(1280, 0xaa);
    assert!(fwd.on_incoming(peer, &second_flight));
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

    assert!(fwd.on_incoming(authed_peer, &v1_initial(&orig_dcid)));
    let _auth = fwd.authenticate(authed_peer, &orig_dcid, initial_scid);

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
        let _ = fwd.on_incoming(flood_peer, &v1_initial(&dcid));
        let close_cid: [u8; LOCAL_CID_LEN] = cid_gen.generate_cid()[..].try_into().unwrap();
        // Unauthenticated initial_close must be blocked by allow_outgoing (never emitted).
        assert!(!fwd.allow_outgoing(flood_peer, &long_header_with_scid(&dcid, &close_cid)));
        fwd.fallback(flood_peer, &dcid);
    }

    let upstream_before = handler.received_count();
    let tentatives_before = fwd.tentative_count();

    // Authenticated connection's initial_scid AND migrated extra CID (including greased fixed bit)
    // must still route straight to quinn with 0 packets sent to jls-upstream.
    let mut greased = short_header(&migrated_cid);
    greased[0] = 0x03;
    assert!(fwd.on_incoming(migrated_peer, &short_header(&initial_scid)));
    assert!(fwd.on_incoming(migrated_peer, &short_header(&migrated_cid)));
    assert!(fwd.on_incoming(migrated_peer, &greased));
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
    assert!(fwd.on_incoming(peer, &v1_initial(&dcid)));
    fwd.fallback(peer, &dcid);
    assert_eq!(fwd.fallback_count(), 1);
    for seq in 0..(FALLBACK_QUEUE + 10) {
        let pkt = vec![0x01u8, (seq & 0xff) as u8, 0xaa, 0xbb];
        assert!(!fwd.on_incoming(peer, &pkt));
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
        assert!(!fwd1.on_incoming(SocketAddr::new(ip1, 5000 + i as u16), b"STRANGER"));
    }
    let peer17 = SocketAddr::new(ip1, 5000 + MAX_TENTATIVE_PATHS_PER_CLIENT as u16);
    assert!(!fwd1.on_incoming(peer17, b"RATE-LIMITED"));
    assert_eq!(fwd1.tentative_count(), MAX_TENTATIVE_PATHS_PER_CLIENT);
    assert!(fwd1.has_tentative(SocketAddr::new(ip1, 5000)));
    assert!(!fwd1.has_tentative(peer17));
    stop1.cancel();

    // 2. Global TENTATIVE_RATE_PER_SEC (64/s) & global MAX_TENTATIVE_FORWARDS (64).
    let (fwd2, _r2, _h2, stop2) = make_forwarder(1);
    for idx in 0..MAX_TENTATIVE_FORWARDS {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 82, (idx / 16) as u8, 1));
        assert!(!fwd2.on_incoming(SocketAddr::new(ip, 6000 + idx as u16), b"STRANGER"));
    }
    assert_eq!(fwd2.tentative_count(), MAX_TENTATIVE_FORWARDS);
    let oldest_global = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 82, 0, 1)), 6000);
    let peer65 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 82, 99, 1)), 7000);
    // At t=0 global rate bucket (64/s) is empty -> rejected without evicting oldest_global.
    assert!(!fwd2.on_incoming(peer65, b"STRANGER-65"));
    assert!(fwd2.has_tentative(oldest_global));
    assert!(!fwd2.has_tentative(peer65));
    // After 1 s refill, #65 succeeds and evicts oldest_global while capping total at 64.
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(!fwd2.on_incoming(peer65, b"STRANGER-65"));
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
        assert!(fwd.on_incoming(peer, &v1_initial(&dcid)));
        fwd.fallback(peer, &dcid);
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
            assert!(fwd.on_incoming(peer, &v1_initial(&dcid)));
            fwd.fallback(peer, &dcid);
        }
    }
    assert_eq!(fwd.fallback_count(), MAX_FORWARD_CONNS);

    // Refill rate buckets and try #257 from a brand-new IP -> rejected by MAX_FORWARD_CONNS.
    tokio::time::advance(Duration::from_secs(2)).await;
    let peer257 = SocketAddr::from((Ipv4Addr::new(10, 85, 0, 1), 30_000));
    let dcid257 = [0xd7; 8];
    assert!(fwd.on_incoming(peer257, &v1_initial(&dcid257)));
    fwd.fallback(peer257, &dcid257);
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
        assert!(fwd2.on_incoming(peer, &v1_initial(&dcid)));
        let h = fwd2.authenticate(peer, &dcid, [0xaa; LOCAL_CID_LEN]);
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

    assert!(fwd.on_incoming(authed_peer, &v1_initial(&orig_dcid)));
    let _auth = fwd.authenticate(authed_peer, &orig_dcid, scid);

    // 1. Prober sends a >=1200 B QUIC v2 long-header targeting the authenticated initial_scid.
    // Must be silently dropped: never enters quinn (no VN), never forwarded to jls-upstream.
    let mut v2_probe = v1_initial(&scid);
    v2_probe[1..5].copy_from_slice(&0x6b33_43cfu32.to_be_bytes());
    assert!(!fwd.on_incoming(prober, &v2_probe));
    assert_eq!(fwd.tentative_count(), 0);
    assert_eq!(fwd.fallback_count(), 0);

    // Version 0 long-header targeting initial_scid is also silently dropped.
    let mut v0_probe = v1_initial(&scid);
    v0_probe[1..5].copy_from_slice(&0u32.to_be_bytes());
    assert!(!fwd.on_incoming(prober, &v0_probe));
    assert_eq!(fwd.tentative_count(), 0);
    assert_eq!(fwd.fallback_count(), 0);

    // Legitimate RFC 9287 greased QUIC v1 Handshake targeting initial_scid still reaches quinn.
    let mut greased_v1_hs = long_header_with_scid(&scid, &[0x11; LOCAL_CID_LEN]);
    greased_v1_hs[0] = 0xa3;
    assert!(fwd.on_incoming(authed_peer, &greased_v1_hs));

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

    // 3. Pre-auth authenticating flow: non-v1 or cleared-Fixed-Bit long-header with matching
    // orig_dcid must NOT enter quinn or capture, falling through to tentative camouflage.
    let pending_dcid = [0x96; 8];
    let pending_peer = SocketAddr::from((Ipv4Addr::new(10, 90, 0, 2), 42_000));
    assert!(fwd.on_incoming(pending_peer, &v1_initial(&pending_dcid)));
    assert_eq!(fwd.authenticating_count(), 1);
    let captured_before = fwd.authenticating_bytes();

    let mut v2_pending = v1_initial(&pending_dcid);
    v2_pending[1..5].copy_from_slice(&0x6b33_43cfu32.to_be_bytes());
    assert!(!fwd.on_incoming(prober, &v2_pending));
    assert_eq!(fwd.authenticating_bytes(), captured_before);
    assert_eq!(fwd.tentative_count(), 1);

    let prober2 = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 78), 55_556));
    let mut greased_pending = v1_initial(&pending_dcid);
    greased_pending[0] = 0xa3;
    assert!(!fwd.on_incoming(prober2, &greased_pending));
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

    /// Encodes a 1200-byte RFC 9000 QUIC v1 Initial datagram carrying `CRYPTO(offset=0, ch)`.
    fn encrypt_client_initial(keys: &Keys, dcid: &[u8], scid: &[u8], ch: &[u8]) -> Vec<u8> {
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
    let crypto_cfg = Arc::new(shared.bind(fwd.clone(), None));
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

    let now = std::time::Instant::now();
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

        assert!(fwd.on_incoming(peer, &initial_pkt), "{label}");
        assert_eq!(fwd.authenticating_count(), 1, "{label}");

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
        let peer_srv_cfg = Arc::new(ServerConfig::with_crypto(Arc::new(
            shared.bind(fwd.clone(), Some(incoming.remote_address())),
        )));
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
    assert!(fwd.on_incoming(stranger_peer, &stranger_pkt));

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
    let stranger_srv_cfg = Arc::new(ServerConfig::with_crypto(Arc::new(
        shared.bind(fwd.clone(), Some(incoming.remote_address())),
    )));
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
    assert!(!fwd.on_incoming(peer, &short_header(&first_cid)));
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
        let h = fwd.authenticate(SocketAddr::from((Ipv4Addr::LOCALHOST, 40_000)), &dcid, scid);
        drop(h);
        tokio::time::advance(Duration::from_millis(1)).await;
    }

    // All closed HMAC-signed CIDs (oldest, newest, and migrated) stay in quinn during drain,
    // without evicting older CIDs, while forged unsigned CIDs still enter tentative forwarding.
    let tentatives_before = fwd.tentative_count();
    assert!(fwd.on_incoming(peer, &short_header(&first_cid)));
    assert!(fwd.on_incoming(peer, &short_header(&last_cid)));
    assert!(fwd.on_incoming(peer, &short_header(&migrated_cid)));
    assert_eq!(fwd.tentative_count(), tentatives_before);

    let stranger_peer = SocketAddr::from((Ipv4Addr::new(10, 92, 0, 2), 43_001));
    assert!(!fwd.on_incoming(stranger_peer, &short_header(&forged_cid)));
    assert_eq!(fwd.tentative_count(), tentatives_before + 1);

    // Once AUTH_DRAIN_TTL elapses after the last close, HMAC CIDs stop routing to quinn.
    tokio::time::advance(AUTH_DRAIN_TTL + Duration::from_millis(100)).await;
    let late_peer = SocketAddr::from((Ipv4Addr::new(10, 92, 0, 3), 43_002));
    assert!(!fwd.on_incoming(late_peer, &short_header(&first_cid)));
    assert!(!fwd.on_incoming(
        SocketAddr::from((Ipv4Addr::new(10, 92, 0, 4), 43_003)),
        &short_header(&migrated_cid),
    ));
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
async fn concurrent_auth_close_records_drain_timestamp_inside_lock() {
    use quinn_proto::ConnectionIdGenerator;

    let (fwd, _raw, _handler, stop) = make_forwarder(1);
    let mut cid_gen = fwd.cid_generator();
    let scid_a: [u8; LOCAL_CID_LEN] = cid_gen.generate_cid()[..].try_into().unwrap();
    let scid_b: [u8; LOCAL_CID_LEN] = cid_gen.generate_cid()[..].try_into().unwrap();

    let dummy = SocketAddr::from((Ipv4Addr::LOCALHOST, 40_000));
    fwd.register_authenticated_for_test(dummy, &[1; 8], scid_a);
    fwd.register_authenticated_for_test(dummy, &[2; 8], scid_b);

    fwd.release_authenticated_with_for_test(&[1; 8], scid_a, || {
        panic!("drain timestamp must not be sampled while another session is active")
    });
    assert!(fwd.last_auth_closed_for_test().is_none());

    let stamp = Instant::now() + Duration::from_secs(7);
    let mut saw_lock_held = false;
    fwd.release_authenticated_with_for_test(&[2; 8], scid_b, || {
        saw_lock_held = fwd.state_is_locked_for_test();
        stamp
    });
    assert!(
        saw_lock_held,
        "last_auth_closed must be sampled while holding state lock"
    );
    assert_eq!(fwd.last_auth_closed_for_test(), Some(stamp));

    let handle = fwd.authenticate(dummy, &[3; 8], scid_a);
    let before_drop = Instant::now();
    drop(handle);
    let recorded = fwd
        .last_auth_closed_for_test()
        .expect("AuthHandle drop must record last_auth_closed");
    assert!(recorded >= before_drop);
    stop.cancel();
}

#[tokio::test]
async fn install_flight_falls_back_on_missing_initial_scid_and_malformed_peer_tp() {
    use aws_lc_rs::agreement::{EphemeralPrivateKey, X25519};
    use aws_lc_rs::rand::SystemRandom;
    use concord_tls::JlsAuth;
    use quinn_proto::crypto::ServerConfig as _;
    use quinn_proto::transport_parameters::TransportParameters;
    use quinn_proto::{Side, TransportErrorCode};

    const QUIC_V1: u32 = 0x0000_0001;
    const MALFORMED_TP: &[u8] = &[0x04, 0x05, 0x01];

    fn server_tp(orig_dcid: &[u8], initial_scid: Option<&[u8]>) -> TransportParameters {
        let mut raw = vec![0x00, orig_dcid.len() as u8];
        raw.extend_from_slice(orig_dcid);
        if let Some(scid) = initial_scid {
            raw.push(0x0f);
            raw.push(scid.len() as u8);
            raw.extend_from_slice(scid);
        }
        TransportParameters::read(Side::Client, &mut io::Cursor::new(&raw)).unwrap()
    }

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
    assert!(fwd.on_incoming(peer_ok, &v1_initial(&dcid_ok)));
    let mut sess_ok = Arc::new(shared.bind(fwd.clone(), Some(peer_ok)))
        .start_session(QUIC_V1, &server_tp(&dcid_ok, Some(&[0xaa; LOCAL_CID_LEN])));
    assert!(sess_ok.read_handshake(&signed(&valid_tp)).unwrap());
    assert_eq!((fwd.authenticating_count(), fwd.fallback_count()), (0, 0));
    drop(sess_ok);

    // Both missing server initial_scid and present-but-malformed peer TP fall back once.
    let scid_bad_tp = [0xab; LOCAL_CID_LEN];
    for (idx, (label, dcid, scid, tp)) in [
        ("missing initial_scid", [0xd1; 8], None, valid_tp.as_slice()),
        (
            "malformed peer TP",
            [0xd2; 8],
            Some(scid_bad_tp.as_slice()),
            MALFORMED_TP,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let peer = SocketAddr::from((Ipv4Addr::new(10, 93, 0, (idx + 2) as u8), 44_002));
        assert!(fwd.on_incoming(peer, &v1_initial(&dcid)), "{label}");
        let mut sess = Arc::new(shared.bind(fwd.clone(), Some(peer)))
            .start_session(QUIC_V1, &server_tp(&dcid, scid));
        let err = sess.read_handshake(&signed(tp)).expect_err(label);
        assert_eq!(err.code, TransportErrorCode::crypto(80), "{label}");
        assert_eq!(
            (fwd.authenticating_count(), fwd.fallback_count()),
            (0, idx + 1),
            "{label}"
        );
        drop(sess);
        assert_eq!(fwd.fallback_count(), idx + 1, "{label}");
    }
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

fn reject_captured(fwd: &JlsForwarder, peer: SocketAddr, orig_dcid: &[u8]) {
    if let Some(id) = fwd.claim_capture(orig_dcid, peer) {
        fwd.permit_rejected_close(orig_dcid, id);
    }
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
        assert!(fwd.on_incoming(peer, &v1_initial_with_scid(&dcid, &scid)));
        reject_captured(&fwd, peer, &dcid);
    }

    // Refill global auth rate tokens well inside AUTH_CAPTURE_TTL so the 257th Initial enters.
    tokio::time::advance(Duration::from_millis(10)).await;
    let overflow_peer = SocketAddr::from((Ipv4Addr::new(10, 94, 99, 1), 45_001));
    let overflow_dcid = make_id(0xd0, MAX_AUTHENTICATING_CONNS);
    let overflow_scid = make_id(0xc0, MAX_AUTHENTICATING_CONNS);
    assert!(fwd.on_incoming(
        overflow_peer,
        &v1_initial_with_scid(&overflow_dcid, &overflow_scid)
    ));
    reject_captured(&fwd, overflow_peer, &overflow_dcid);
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
    assert!(fwd.on_incoming(
        first_peer,
        &v1_initial_with_scid(&refresh_dcid, &first_scid)
    ));
    reject_captured(&fwd, first_peer, &refresh_dcid);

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
    assert!(fwd.on_incoming(peer_a, &v1_initial_with_scid(&dcid_a, &scid_a)));
    tokio::time::advance(Duration::from_secs(2)).await;
    reject_captured(&fwd, peer_a, &dcid_a);
    tokio::time::advance(AUTH_CAPTURE_TTL - Duration::from_secs(2)).await;
    send_initial_close(&jls_socket, peer_a, &scid_a);
    assert!(
        raw.sent().is_empty(),
        "expired close permit must drop outgoing close packet"
    );

    // Capture rejected after started + AUTH_CAPTURE_TTL is never inserted into close_permits.
    let peer_b = SocketAddr::from((Ipv4Addr::new(10, 95, 0, 2), 46_002));
    let (dcid_b, scid_b) = ([0xd2; 8], [0xc2; 8]);
    assert!(fwd.on_incoming(peer_b, &v1_initial_with_scid(&dcid_b, &scid_b)));
    tokio::time::advance(AUTH_CAPTURE_TTL).await;
    assert_eq!(
        fwd.authenticating_count(),
        1,
        "capture must still be present before permit_rejected_close"
    );
    reject_captured(&fwd, peer_b, &dcid_b);
    assert!(
        !fwd.has_close_permit(peer_b, &scid_b),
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
    assert!(fwd.on_incoming(peer_c, &v1_initial_with_scid(&dcid_c, &scid_c)));
    reject_captured(&fwd, peer_c, &dcid_c);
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
    reject_captured(&fwd, peer_auth, &dcid_auth);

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
    reject_captured(&fwd, mapped_scope1, &dcid_mapped);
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
    reject_captured(&fwd, ll_scope1, &dcid_ll);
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
    reject_captured(&fwd, peer_auth, &dcid_a);
    reject_captured(&fwd, peer_diff_ip, &dcid_b);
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
    let (fwd, _raw, _handler, stop) = make_forwarder(1);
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

    assert!(fwd.on_incoming(peer_a, &v1_initial_with_scid(&orig_dcid, &scid_a)));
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
        assert!(!fwd.on_incoming(peer, &pkt), "{label} must not enter quinn");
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
    assert!(!fwd.on_incoming(peer_b, &bad_scid_initial));
    assert_eq!(
        (fwd.tentative_count(), fwd.fallback_count()),
        (0, 0),
        "v1 Initial with SCID > 20 B must be dropped silently, not camouflage-forwarded"
    );

    // Positive control 1: Peer A's matching (peer, SCID) Initial and Handshake stay owned.
    assert!(fwd.on_incoming(peer_a, &v1_initial_with_scid(&orig_dcid, &scid_a)));
    let bytes_after_retry = fwd.authenticating_bytes();
    assert!(bytes_after_retry > bytes_after_a);
    assert!(fwd.on_incoming(peer_a, &make_handshake(&orig_dcid, &scid_a)));
    assert!(fwd.authenticating_bytes() > bytes_after_retry);

    // Positive control 2: Handshake targeting an unrelated DCID enters tentative forwarding,
    // proving the conflict and bad-SCID assertions above distinguish silent drop vs forwarding.
    assert!(!fwd.on_incoming(peer_b, &make_handshake(&other_dcid, &scid_b)));
    assert_eq!(
        fwd.tentative_count(),
        1,
        "unmatched Handshake DCID must enter tentative camouflage forwarding"
    );

    // Formal fallback priority (`jls-quic-go` `transport.go:590-594`): when a peer already has a
    // formal fallback, BOTH Initial and Handshake targeting another peer's in-flight `orig_dcid`
    // go straight to that peer's formal fallback rather than being silently dropped.
    let peer_fb = SocketAddr::from((Ipv4Addr::new(10, 97, 0, 3), 48_003));
    let fb_dcid = [0xdd; 8];
    assert!(fwd.on_incoming(peer_fb, &v1_initial_with_scid(&fb_dcid, &scid_b)));
    fwd.fallback(peer_fb, &fb_dcid);
    assert!(fwd.has_fallback(peer_fb));
    let bytes_before_fb = fwd.authenticating_bytes();
    assert!(!fwd.on_incoming(peer_fb, &v1_initial_with_scid(&orig_dcid, &scid_b)));
    assert!(!fwd.on_incoming(peer_fb, &make_handshake(&orig_dcid, &scid_b)));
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

    assert!(fwd.on_incoming(peer_a, &v1_initial_with_scid(&orig_dcid, &scid_a)));
    let claim_a = fwd
        .claim_capture(&orig_dcid, peer_a)
        .expect("first session must claim capture");
    assert!(
        fwd.claim_capture(&orig_dcid, peer_a).is_none(),
        "second session must not claim an already-claimed capture"
    );

    // Capture A expires and is swept; Peer B starts a fresh capture reusing orig_dcid.
    tokio::time::advance(AUTH_CAPTURE_TTL).await;
    fwd.sweep_expired(Instant::now());
    assert_eq!(fwd.authenticating_count(), 0);
    assert!(fwd.on_incoming(peer_b, &v1_initial_with_scid(&orig_dcid, &scid_b)));
    assert_eq!(fwd.authenticating_count(), 1);

    // Delayed accept_with from peer_a must NOT claim peer_b's capture.
    assert!(
        fwd.claim_capture(&orig_dcid, peer_a).is_none(),
        "delayed accept from peer_a must not claim peer_b's capture"
    );

    // Stale Session A authenticating after Capture B reused orig_dcid must NOT remove Capture B
    // or hijack Capture B's subsequent Initials via authenticated_orig_dcids.
    let stale_auth = fwd.authenticate_claimed(&orig_dcid, [0xaa; LOCAL_CID_LEN], Some(claim_a));
    assert_eq!(fwd.authenticating_count(), 1);
    let bytes_b = fwd.authenticating_bytes();
    assert!(fwd.on_incoming(peer_b, &v1_initial_with_scid(&orig_dcid, &scid_b)));
    assert!(
        fwd.authenticating_bytes() > bytes_b,
        "stale session auth must not bypass Capture B's capture_more"
    );
    drop(stale_auth);

    // Stale Session A rejecting or falling back with claim_a must NOT touch Capture B or issue a permit.
    fwd.permit_rejected_close(&orig_dcid, claim_a);
    fwd.fallback_claimed(&orig_dcid, claim_a);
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
        .claim_capture(&orig_dcid, peer_b)
        .expect("session B must claim Capture B");
    assert_ne!(claim_a, claim_b);
    fwd.permit_rejected_close(&orig_dcid, claim_b);
    send_initial_close(&jls_socket, peer_b, &scid_b);
    assert_eq!(raw.sent().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn ambiguous_unclaimed_capture_fails_closed_after_sweep_same_peer_diff_scid() {
    let (fwd, raw, _handler, stop) = make_forwarder(1);
    stop.cancel();
    tokio::task::yield_now().await;
    let jls_socket = JlsUdpSocket::new(raw.clone(), fwd.clone());

    let peer_a = SocketAddr::from((Ipv4Addr::new(10, 99, 0, 1), 51_001));
    let orig_dcid = [0xde; 8];
    let scid_a = [0xc1; 8];
    let scid_b = [0xc2; 8];

    // A's Initial enters Quinn's Incoming queue (not yet accepted -> unclaimed) and overflows
    // capture bytes so sweep_expired drops it without creating a formal fallback for peer_a.
    let mut big_a = v1_initial_with_scid(&orig_dcid, &scid_a);
    big_a.resize(MAX_CAPTURE_BYTES_PER_CONN + 1, 0);
    assert!(fwd.on_incoming(peer_a, &big_a));
    assert_eq!(fwd.authenticating_overflow(&orig_dcid), Some(true));

    // Sweep removes unclaimed Capture A; same peer_a now starts Capture B with a DIFFERENT SCID.
    tokio::time::advance(AUTH_CAPTURE_TTL).await;
    fwd.sweep_expired(Instant::now());
    assert_eq!((fwd.authenticating_count(), fwd.fallback_count()), (0, 0));
    assert!(fwd.on_incoming(peer_a, &v1_initial_with_scid(&orig_dcid, &scid_b)));
    assert_eq!(fwd.authenticating_count(), 1);

    // Delayed A (or B) claiming the ambiguous (peer_a, orig_dcid) key MUST fail closed (None),
    // issuing zero close permits for either SCID.
    assert!(
        fwd.claim_capture(&orig_dcid, peer_a).is_none(),
        "ambiguous (peer, orig_dcid) after unclaimed sweep with different SCID must fail closed"
    );
    send_initial_close(&jls_socket, peer_a, &scid_a);
    send_initial_close(&jls_socket, peer_a, &scid_b);
    assert!(
        raw.sent().is_empty(),
        "ambiguous capture must issue zero close permits"
    );

    // Positive control: same peer retrying with the SAME SCID after an unclaimed sweep stays
    // unambiguous and delivers its close permit once.
    let peer_ok = SocketAddr::from((Ipv4Addr::new(10, 99, 0, 2), 51_002));
    let dcid_ok = [0xdf; 8];
    let scid_ok = [0xc9; 8];
    let mut big_ok = v1_initial_with_scid(&dcid_ok, &scid_ok);
    big_ok.resize(MAX_CAPTURE_BYTES_PER_CONN + 1, 0);
    assert!(fwd.on_incoming(peer_ok, &big_ok));
    tokio::time::advance(AUTH_CAPTURE_TTL).await;
    fwd.sweep_expired(Instant::now());
    assert!(fwd.on_incoming(peer_ok, &v1_initial_with_scid(&dcid_ok, &scid_ok)));
    let claim_ok = fwd
        .claim_capture(&dcid_ok, peer_ok)
        .expect("same-SCID retry after unclaimed sweep must remain claimable");
    fwd.permit_rejected_close(&dcid_ok, claim_ok);
    send_initial_close(&jls_socket, peer_ok, &scid_ok);
    assert_eq!(raw.sent().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn mixed_ipv4_and_scoped_mapped_v6_share_client_budget_debit_and_release() {
    let (fwd, _raw, _handler, stop) = make_forwarder(1);
    stop.cancel();
    tokio::task::yield_now().await;

    let v4 = Ipv4Addr::new(10, 98, 0, 9);
    let plain_v4 = SocketAddr::from((v4, 50_000));
    let mapped_scoped = SocketAddr::V6(SocketAddrV6::new(v4.to_ipv6_mapped(), 50_000, 0, 1));
    let mut dcids = Vec::with_capacity(MAX_AUTHENTICATING_CONNS_PER_CLIENT);
    for idx in 0..MAX_AUTHENTICATING_CONNS_PER_CLIENT {
        let dcid = [0xe0, idx as u8, 0, 0, 0, 0, 0, 1];
        assert!(fwd.on_incoming(plain_v4, &v1_initial(&dcid)));
        dcids.push(dcid);
    }
    assert_eq!(fwd.client_count(), 1);
    assert!(
        !fwd.on_incoming(mapped_scoped, &v1_initial(&[0xe1; 8])),
        "scoped IPv4-mapped address must share per-client debit budget with plain IPv4"
    );

    // Releasing one plain IPv4 capture frees a slot for the scoped IPv4-mapped peer on the same client.
    tokio::time::advance(Duration::from_secs(1)).await;
    let h0 = fwd.authenticate(plain_v4, &dcids[0], [0x11; LOCAL_CID_LEN]);
    drop(h0);
    let mapped_dcid = [0xe1; 8];
    assert!(
        fwd.on_incoming(mapped_scoped, &v1_initial(&mapped_dcid)),
        "freeing a plain IPv4 slot must admit scoped IPv4-mapped capture on shared budget"
    );
    assert_eq!(fwd.client_count(), 1);

    // Releasing ALL captures (plain IPv4 + scoped IPv4-mapped) must bring client authenticating
    // count back to 0 so all 16 slots reopen and sweep_expired reclaims the idle client entry.
    for dcid in &dcids[1..] {
        let h = fwd.authenticate(plain_v4, dcid, [0x22; LOCAL_CID_LEN]);
        drop(h);
    }
    reject_captured(&fwd, mapped_scoped, &mapped_dcid);
    assert_eq!(fwd.authenticating_count(), 0);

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
