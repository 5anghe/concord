//! End-to-end congestion window floor contracts for stock BBR (`standard`) and Concord's profiled
//! BBR (`conservative`, `aggressive`) driven through real `quinn_proto::Connection` callbacks.
//!
//! Direct `Mode` state-machine assertions (Startup/ProbeRtt/quiescence/expiry) live in the unit
//! tests in `crates/quic/src/bbr.rs` and `vendor/quinn-proto/src/congestion/bbr/mod.rs`; these
//! integration tests verify only the observable end-to-end window contract over a real connection.

use std::any::Any;
use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use concord_common::sync::lock;
use concord_quic::{BbrProfile, bbr_factory};
use quinn_proto::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_proto::{
    ClientConfig, Connection, ConnectionHandle, DatagramEvent, Dir, EcnCodepoint, Endpoint,
    RttEstimator, ServerConfig, StreamId, TransportConfig,
};

#[derive(Default)]
struct Observations {
    acks: Vec<(Duration, bool, u64)>, // (elapsed_since_start, app_limited, window_after_end_acks)
    start: Option<Instant>,
    last_in_flight: u64,
}

struct ObservingFactory {
    inner: Arc<dyn ControllerFactory + Send + Sync>,
    obs: Arc<Mutex<Observations>>,
}

impl ControllerFactory for ObservingFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(ObservingController {
            inner: self.inner.clone().build(now, current_mtu),
            obs: self.obs.clone(),
        })
    }
}

struct ObservingController {
    inner: Box<dyn Controller>,
    obs: Arc<Mutex<Observations>>,
}

impl Controller for ObservingController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.inner.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.inner.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.inner
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        let mut obs = lock(&self.obs);
        let start = *obs.start.get_or_insert(now);
        obs.last_in_flight = in_flight;
        obs.acks.push((
            now.saturating_duration_since(start),
            app_limited,
            self.inner.window(),
        ));
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.inner
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.inner.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        self.inner.window()
    }

    fn metrics(&self) -> ControllerMetrics {
        self.inner.metrics()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            inner: self.inner.clone_box(),
            obs: self.obs.clone(),
        })
    }

    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

fn tls_pair() -> (rustls::ServerConfig, rustls::ClientConfig) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = rustls::pki_types::CertificateDer::from(cert.cert);
    let key_der =
        rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    server.alpn_protocols = vec![b"bbr-test".to_vec()];

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![b"bbr-test".to_vec()];
    (server, client)
}

struct Side {
    endpoint: Endpoint,
    conn: Option<Connection>,
    handle: Option<ConnectionHandle>,
    addr: SocketAddr,
    inbound: VecDeque<(Instant, Bytes)>,
}

impl Side {
    fn conn(&mut self) -> &mut Connection {
        self.conn.as_mut().unwrap()
    }

    fn ingest(&mut self, now: Instant, remote: SocketAddr) {
        let mut resp = Vec::new();
        while self.inbound.front().is_some_and(|(t, _)| *t <= now) {
            let (recv_time, bytes) = self.inbound.pop_front().unwrap();
            match self.endpoint.handle(
                recv_time,
                remote,
                None,
                None::<EcnCodepoint>,
                BytesMut::from(bytes.as_ref()),
                &mut resp,
            ) {
                Some(DatagramEvent::NewConnection(inc)) => {
                    let (h, c) = self.endpoint.accept(inc, now, &mut resp, None).unwrap();
                    self.handle = Some(h);
                    self.conn = Some(c);
                }
                Some(DatagramEvent::ConnectionEvent(_, ev)) => self.conn().handle_event(ev),
                Some(DatagramEvent::Response(_)) => panic!("unexpected response"),
                None => {}
            }
        }
    }

    fn emit(&mut self, now: Instant) -> Vec<Bytes> {
        let Some(conn) = &mut self.conn else {
            return Vec::new();
        };
        if conn.poll_timeout().is_some_and(|t| t <= now) {
            conn.handle_timeout(now);
        }
        while let Some(ev) = conn.poll_endpoint_events() {
            if let Some(cev) = self.endpoint.handle_event(self.handle.unwrap(), ev) {
                conn.handle_event(cev);
            }
        }
        let mut out = Vec::new();
        let mut buf = Vec::new();
        for _ in 0..256 {
            let Some(tx) = conn.poll_transmit(now, 1, &mut buf) else {
                break;
            };
            out.push(Bytes::copy_from_slice(&buf[..tx.size]));
            buf.clear();
        }
        out
    }

    fn next_time(&mut self) -> Option<Instant> {
        self.inbound
            .front()
            .map(|(t, _)| *t)
            .into_iter()
            .chain(self.conn.as_mut().and_then(|c| c.poll_timeout()))
            .min()
    }
}

/// Simulate a bottleneck link with fixed propagation delay and serialization interval per packet
/// so BBR estimates a realistic finite bandwidth and BDP.
fn enqueue_on_link(
    queue: &mut VecDeque<(Instant, Bytes)>,
    now: Instant,
    one_way: Duration,
    serial_per_pkt: Duration,
    pkt: Bytes,
) {
    let base = now + one_way;
    let deliver_at = queue
        .back()
        .map_or(base, |(last, _)| (*last + serial_per_pkt).max(base));
    queue.push_back((deliver_at, pkt));
}

fn drain_recv(server: &mut Side, stream: StreamId) {
    if let Some(sc) = server.conn.as_mut()
        && let Ok(mut chunks) = sc.recv_stream(stream).read(true)
    {
        while let Ok(Some(_)) = chunks.next(usize::MAX) {}
        let _ = chunks.finalize();
    }
}

struct BbrHarness {
    client: Side,
    server: Side,
    obs: Arc<Mutex<Observations>>,
    stream: StreamId,
    now: Instant,
    one_way: Duration,
    serial: Duration,
    chunk: Vec<u8>,
}

impl BbrHarness {
    fn connect(
        profile: BbrProfile,
        initial_window: u64,
        one_way: Duration,
        serial: Duration,
    ) -> Self {
        let (server_tls, client_tls) = tls_pair();
        let obs = Arc::new(Mutex::new(Observations::default()));
        let mut client_transport = TransportConfig::default();
        client_transport
            .max_idle_timeout(None)
            .mtu_discovery_config(None)
            .initial_rtt(one_way * 2)
            .congestion_controller_factory(Arc::new(ObservingFactory {
                inner: bbr_factory(profile, initial_window),
                obs: obs.clone(),
            }));
        let mut server_transport = TransportConfig::default();
        server_transport
            .max_idle_timeout(None)
            .mtu_discovery_config(None)
            .stream_receive_window((32 * 1024 * 1024u32).into())
            .receive_window((32 * 1024 * 1024u32).into());

        let mut server_cfg =
            ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls).unwrap()));
        server_cfg.transport_config(Arc::new(server_transport));
        let mut client_cfg =
            ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_tls).unwrap()));
        client_cfg.transport_config(Arc::new(client_transport));

        let mut client_ep = Endpoint::new(Default::default(), None, false, None);
        let server_ep = Endpoint::new(Default::default(), Some(Arc::new(server_cfg)), false, None);
        let start = Instant::now();
        let client_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 41001));
        let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 41002));
        let (ch, conn) = client_ep
            .connect(start, client_cfg, server_addr, "localhost")
            .unwrap();

        let mut client = Side {
            endpoint: client_ep,
            conn: Some(conn),
            handle: Some(ch),
            addr: client_addr,
            inbound: VecDeque::new(),
        };
        let mut server = Side {
            endpoint: server_ep,
            conn: None,
            handle: None,
            addr: server_addr,
            inbound: VecDeque::new(),
        };
        let mut now = start;

        while client.conn().is_handshaking()
            || server.conn.as_ref().is_none_or(|c| c.is_handshaking())
        {
            client.ingest(now, server.addr);
            server.ingest(now, client.addr);
            for pkt in client.emit(now) {
                enqueue_on_link(&mut server.inbound, now, one_way, serial, pkt);
            }
            for pkt in server.emit(now) {
                enqueue_on_link(&mut client.inbound, now, one_way, serial, pkt);
            }
            now = client
                .next_time()
                .into_iter()
                .chain(server.next_time())
                .min()
                .unwrap();
        }

        let stream = client.conn().streams().open(Dir::Uni).unwrap();
        Self {
            client,
            server,
            obs,
            stream,
            now,
            one_way,
            serial,
            chunk: vec![0x5Au8; 64 * 1024],
        }
    }

    fn step(&mut self, feed_data: bool) -> bool {
        self.client.ingest(self.now, self.server.addr);
        self.server.ingest(self.now, self.client.addr);
        drain_recv(&mut self.server, self.stream);
        if feed_data {
            let _ = self
                .client
                .conn()
                .send_stream(self.stream)
                .write(&self.chunk);
        }
        for pkt in self.client.emit(self.now) {
            enqueue_on_link(
                &mut self.server.inbound,
                self.now,
                self.one_way,
                self.serial,
                pkt,
            );
        }
        for pkt in self.server.emit(self.now) {
            enqueue_on_link(
                &mut self.client.inbound,
                self.now,
                self.one_way,
                self.serial,
                pkt,
            );
        }
        let Some(next) = self
            .client
            .next_time()
            .into_iter()
            .chain(self.server.next_time())
            .min()
        else {
            return false;
        };
        self.now = next.max(self.now + Duration::from_millis(1));
        true
    }

    fn window(&mut self) -> u64 {
        self.client
            .conn()
            .congestion_state()
            .metrics()
            .congestion_window
    }
}

/// All BBR profiles (`standard`, `conservative`, `aggressive`) must keep the congestion window at
/// or above `initial_window` across early non-app-limited ACK batches during Startup.
#[test]
fn bbr_startup_keeps_initial_window_floor_on_early_acks() {
    let initial_window: u64 = 24 * 1200;
    let one_way = Duration::from_millis(100); // 200 ms base RTT
    let serial = Duration::from_millis(10); // ~120 KB/s bottleneck (~24 KB BDP)

    for profile in [
        BbrProfile::Standard,
        BbrProfile::Conservative,
        BbrProfile::Aggressive,
    ] {
        let mut h = BbrHarness::connect(profile, initial_window, one_way, serial);
        let upload_start = h.now;

        while h.now < upload_start + Duration::from_secs(2) {
            if !h.step(true) {
                break;
            }
        }

        let recorded = lock(&h.obs);
        let startup_non_app: Vec<(Duration, u64)> = recorded
            .acks
            .iter()
            .filter(|&&(elapsed, app_limited, _)| !app_limited && elapsed < Duration::from_secs(5))
            .map(|&(elapsed, _, win)| (elapsed, win))
            .collect();
        assert!(
            !startup_non_app.is_empty(),
            "{profile:?}: expected non-app-limited ACK batches during Startup"
        );
        let min_startup_win = startup_non_app.iter().map(|&(_, w)| w).min().unwrap();
        assert!(
            min_startup_win >= initial_window,
            "{profile:?}: Startup window dropped to {min_startup_win} (< initial_window {initial_window}) on early non-app-limited ACKs"
        );
    }
}

/// After draining to `in_flight == 0` and sitting idle past 10 s, resuming bulk transfer must keep
/// the congestion window at or above `initial_window` (window contract for quiescence exit).
#[test]
fn bbr_quiescence_exit_keeps_window_floor_on_resume() {
    let initial_window: u64 = 40 * 1200; // 48 KB (~BDP); ProbeRTT would drop to ~36 KB
    let one_way = Duration::from_millis(20); // 40 ms base RTT
    let serial = Duration::from_millis(1); // ~1.2 MB/s bottleneck (~48 KB BDP)

    for profile in [
        BbrProfile::Standard,
        BbrProfile::Conservative,
        BbrProfile::Aggressive,
    ] {
        let mut h = BbrHarness::connect(profile, initial_window, one_way, serial);

        // Write a bounded 256 KB burst so min_rtt and bandwidth are established and the stream
        // send buffer drains cleanly to in_flight == 0 within ~0.3 s.
        for _ in 0..4 {
            let _ = h.client.conn().send_stream(h.stream).write(&h.chunk);
        }

        // Drain all queued bytes, in-flight packets, and delayed ACKs until true quiescence
        // (`in_flight == 0` on `on_end_acks`).
        let drain_end = h.now + Duration::from_secs(3);
        while h.now < drain_end {
            if !h.step(false) {
                break;
            }
            if h.client.inbound.is_empty()
                && h.server.inbound.is_empty()
                && lock(&h.obs).last_in_flight == 0
                && !lock(&h.obs).acks.is_empty()
            {
                break;
            }
        }
        assert_eq!(
            lock(&h.obs).last_in_flight,
            0,
            "{profile:?}: failed to drain to in_flight == 0 before quiescence"
        );

        // Advance past MIN_RTT_EXPIRY (10 s) while truly idle, then resume bulk transfer.
        h.now += Duration::from_secs(11);
        let resume_end = h.now + Duration::from_secs(1);
        let mut min_post_resume_win = u64::MAX;
        let acks_before_resume = lock(&h.obs).acks.len();
        while h.now < resume_end {
            if !h.step(true) {
                break;
            }
            min_post_resume_win = min_post_resume_win.min(h.window());
        }
        assert!(
            lock(&h.obs).acks.len() > acks_before_resume,
            "{profile:?}: expected post-quiescence ACKs after resuming transfer"
        );

        assert!(
            min_post_resume_win >= initial_window,
            "{profile:?}: post-quiescence bulk resume dropped window to {min_post_resume_win} (< initial_window {initial_window})"
        );
    }
}
