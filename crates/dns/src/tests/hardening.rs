#![allow(
    clippy::disallowed_methods,
    reason = "loopback test servers and mock clients"
)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use concord_common::packet::PacketBuf;
use concord_common::{Address, HostResolver, Initiator, IpVersion, PacketSession};
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify};

use super::lookup_v4;
use super::support::*;
use crate::client::{Client, ClientRef, Params};
use crate::dialer::{Connector, Cx, Shared, UdpLink, Via};
use crate::doh::{DohClient, DohTarget};
use crate::doh3::{Doh3Client, PreferH3Client};
use crate::doq::DoqClient;
use crate::msg;
use crate::plain::exchange_datagram;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn quic_server_config(alpn: &[u8]) -> quinn::ServerConfig {
    use quinn::crypto::rustls::QuicServerConfig;
    let (mut tls, _) = concord_test_support::localhost_tls(&[&rustls::version::TLS13]);
    tls.alpn_protocols = vec![alpn.to_vec()];
    quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()))
}

fn test_connector() -> Arc<Connector> {
    let sink = Arc::new(Sink::default());
    let deps = deps(&sink);
    Arc::new(Connector::new(
        Arc::new(Shared::of(&deps)),
        Via::Direct,
        None,
    ))
}

#[tokio::test]
async fn doq_rejects_zero_length_prefix_and_short_frame() {
    let endpoint =
        quinn::Endpoint::server(quic_server_config(b"doq"), "127.0.0.1:0".parse().unwrap())
            .unwrap();
    let addr = endpoint.local_addr().unwrap();
    let mode = Arc::new(AtomicU8::new(0)); // 0 = zero-length prefix, 1 = declared > actual
    let hits = Arc::new(AtomicUsize::new(0));
    let mode_srv = Arc::clone(&mode);
    let hits_srv = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let mode = Arc::clone(&mode_srv);
            let hits = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let Ok(body) = recv.read_to_end(65_535).await else {
                        return;
                    };
                    let req = msg::decode(&body[2..]).unwrap();
                    hits.fetch_add(1, Ordering::SeqCst);
                    let wire = answer_with(Ipv4Addr::new(10, 0, 53, 1))(&req)
                        .unwrap()
                        .to_vec()
                        .unwrap();
                    let frame = match mode.load(Ordering::SeqCst) {
                        0 => {
                            // Zero-length prefix followed by a valid DNS response.
                            let mut out = 0u16.to_be_bytes().to_vec();
                            out.extend_from_slice(&wire);
                            out
                        }
                        _ => {
                            // Declared length larger than the actual payload bytes sent.
                            let declared = (wire.len() as u16) + 20;
                            let mut out = declared.to_be_bytes().to_vec();
                            out.extend_from_slice(&wire);
                            out
                        }
                    };
                    let _ = send.write_all(&frame).await;
                    let _ = send.finish();
                }
            });
        }
    });

    let up = up(&format!(
        "quic://127.0.0.1:{}#skip-cert-verify=true",
        addr.port()
    ));
    let client = DoqClient::new(
        "127.0.0.1".into(),
        addr.port(),
        test_connector(),
        &Params(&up),
    )
    .unwrap();
    let req = msg::build_query("doq-frame.test", RecordType::A).unwrap();
    let cx = Cx {
        initiator: Initiator::App,
    };

    let err_zero = client.exchange(&req, cx).await.unwrap_err();
    assert_eq!(err_zero.kind(), io::ErrorKind::InvalidData);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    mode.store(1, Ordering::SeqCst);
    assert!(client.exchange(&req, cx).await.is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn doh_and_doh3_reject_nonzero_response_id() {
    // 1. DoH (HTTPS H2) server returning response with ID 0x1234 instead of 0.
    let (mut tls, _) = concord_test_support::localhost_tls(rustls::DEFAULT_VERSIONS);
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let doh_addr = listener.local_addr().unwrap();
    let doh_hits = Arc::new(AtomicUsize::new(0));
    let doh_hits_srv = Arc::clone(&doh_hits);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let doh_hits = Arc::clone(&doh_hits_srv);
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(stream).await else {
                    return;
                };
                let service =
                    hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let doh_hits = Arc::clone(&doh_hits);
                        async move {
                            let q = req.uri().query().unwrap().strip_prefix("dns=").unwrap();
                            let decoded = URL_SAFE_NO_PAD.decode(q).unwrap();
                            let dns_req = msg::decode(&decoded).unwrap();
                            doh_hits.fetch_add(1, Ordering::SeqCst);
                            let mut resp =
                                answer_with(Ipv4Addr::new(10, 0, 53, 2))(&dns_req).unwrap();
                            resp.metadata.id = 0x1234;
                            let body = resp.to_vec().unwrap();
                            Ok::<_, std::convert::Infallible>(
                                http::Response::builder()
                                    .header("content-type", "application/dns-message")
                                    .body(http_body_util::Full::new(bytes::Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    });
                let _ =
                    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
            });
        }
    });

    let doh_up = up(&format!(
        "https://127.0.0.1:{}/dns-query#skip-cert-verify=true",
        doh_addr.port()
    ));
    let doh = DohClient::new(
        DohTarget {
            secure: true,
            host: "127.0.0.1".into(),
            port: doh_addr.port(),
            path: "/dns-query".into(),
        },
        test_connector(),
        &Params(&doh_up),
    )
    .unwrap();
    let req = msg::build_query("bad-id.test", RecordType::A).unwrap();
    let cx = Cx {
        initiator: Initiator::App,
    };
    let err = doh.exchange(&req, cx).await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(doh_hits.load(Ordering::SeqCst), 1);

    // 2. DoH3 server returning response with ID 0x5678 instead of 0.
    let h3_server = serve_h3(Arc::new(|req| {
        let mut resp = answer_with(Ipv4Addr::new(10, 0, 53, 3))(req)?;
        resp.metadata.id = 0x5678;
        Some(resp)
    }))
    .await;
    let h3_up = up(&format!(
        "https://127.0.0.1:{}/dns-query#skip-cert-verify=true",
        h3_server.addr.port()
    ));
    let doh3 = Doh3Client::new(
        DohTarget {
            secure: true,
            host: "127.0.0.1".into(),
            port: h3_server.addr.port(),
            path: "/dns-query".into(),
        },
        test_connector(),
        &Params(&h3_up),
    )
    .unwrap();
    let err3 = doh3.exchange(&req, cx).await.unwrap_err();
    assert_eq!(err3.kind(), io::ErrorKind::InvalidData);
    assert_eq!(h3_server.hits(), 1);
}

struct ScriptedUdpSession {
    spoofed_peers: Vec<SocketAddr>,
    genuine_source: SocketAddr,
    incoming: Mutex<std::collections::VecDeque<(Vec<u8>, Address)>>,
    ready: Notify,
}

impl PacketSession for ScriptedUdpSession {
    fn poll_send(
        &self,
        _cx: &mut Context<'_>,
        packet: &mut PacketBuf,
        _target: &Address,
    ) -> Poll<io::Result<()>> {
        let req = msg::decode(packet.as_slice()).unwrap();
        let spoofed = answer_with(Ipv4Addr::new(10, 99, 99, 99))(&req)
            .unwrap()
            .to_vec()
            .unwrap();
        let genuine = answer_with(Ipv4Addr::new(10, 0, 54, 1))(&req)
            .unwrap()
            .to_vec()
            .unwrap();
        if let Ok(mut queue) = self.incoming.try_lock() {
            for peer in &self.spoofed_peers {
                queue.push_back((spoofed.clone(), Address::Socket(*peer)));
            }
            queue.push_back((genuine, Address::Socket(self.genuine_source)));
            self.ready.notify_one();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_recv(&self, cx: &mut Context<'_>, packet: &mut PacketBuf) -> Poll<io::Result<Address>> {
        if let Ok(mut queue) = self.incoming.try_lock()
            && let Some((bytes, src)) = queue.pop_front()
        {
            packet.clear();
            packet.extend_from_slice(&bytes);
            return Poll::Ready(Ok(src));
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn close(&self) {}
}

#[tokio::test]
async fn proxied_udp_ignores_reply_from_wrong_peer_and_accepts_genuine_peer() {
    let expected: SocketAddr = "198.51.100.53:53".parse().unwrap();
    let wrong_ip: SocketAddr = "203.0.113.66:53".parse().unwrap();
    let wrong_port: SocketAddr = "198.51.100.53:5353".parse().unwrap();
    let mapped_genuine: SocketAddr = "[::ffff:198.51.100.53]:53".parse().unwrap();
    let session = Arc::new(ScriptedUdpSession {
        spoofed_peers: vec![wrong_ip, wrong_port],
        genuine_source: mapped_genuine,
        incoming: Mutex::new(std::collections::VecDeque::new()),
        ready: Notify::new(),
    });
    let link = UdpLink::Session {
        session,
        peer: expected,
    };
    let req = msg::build_query("peer-check.test", RecordType::A).unwrap();
    let resp = exchange_datagram(&link, &req).await.unwrap();
    assert_eq!(msg::answer_ips(&resp), vec![ip("10.0.54.1")]);
}

#[tokio::test]
async fn doq_late_exchange_failure_does_not_evict_replacement_connection() {
    let endpoint =
        quinn::Endpoint::server(quic_server_config(b"doq"), "127.0.0.1:0".parse().unwrap())
            .unwrap();
    let addr = endpoint.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let (a_seen_tx, a_seen_rx) = tokio::sync::oneshot::channel();
    let (a_release_tx, a_release_rx) = tokio::sync::oneshot::channel();
    let a_seen = Arc::new(std::sync::Mutex::new(Some(a_seen_tx)));
    let a_release = Arc::new(tokio::sync::Mutex::new(Some(a_release_rx)));

    let accepts_srv = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let conn_no = accepts_srv.fetch_add(1, Ordering::SeqCst) + 1;
            let a_seen = Arc::clone(&a_seen);
            let a_release = Arc::clone(&a_release);
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let a_seen = Arc::clone(&a_seen);
                    let a_release = Arc::clone(&a_release);
                    tokio::spawn(async move {
                        let Ok(body) = recv.read_to_end(65_535).await else {
                            return;
                        };
                        let req = msg::decode(&body[2..]).unwrap();
                        let domain = msg::msg_domain(&req);
                        if conn_no == 1 && domain == "hold-a.test" {
                            if let Some(tx) = a_seen.lock().unwrap().take() {
                                let _ = tx.send(());
                            }
                            if let Some(rx) = a_release.lock().await.take() {
                                let _ = rx.await;
                            }
                            // Fail request A late on connection #1 (zero-length frame -> InvalidData).
                            let _ = send.write_all(&0u16.to_be_bytes()).await;
                            let _ = send.finish();
                            return;
                        }
                        if conn_no == 1 && domain == "fail-b.test" {
                            // Fail request B immediately on connection #1 so it evicts #1 and dials #2.
                            let _ = send.write_all(&0u16.to_be_bytes()).await;
                            let _ = send.finish();
                            return;
                        }
                        let wire = answer_with(Ipv4Addr::new(10, 0, 55, conn_no as u8))(&req)
                            .unwrap()
                            .to_vec()
                            .unwrap();
                        let mut frame = (wire.len() as u16).to_be_bytes().to_vec();
                        frame.extend_from_slice(&wire);
                        let _ = send.write_all(&frame).await;
                        let _ = send.finish();
                    });
                }
            });
        }
    });

    let up = up(&format!(
        "quic://127.0.0.1:{}#skip-cert-verify=true",
        addr.port()
    ));
    let client = Arc::new(
        DoqClient::new(
            "127.0.0.1".into(),
            addr.port(),
            test_connector(),
            &Params(&up),
        )
        .unwrap(),
    );
    let cx = Cx {
        initiator: Initiator::App,
    };

    // 1. Warm up connection #1 so both A and B share it as reused.
    let warm = msg::build_query("warm.test", RecordType::A).unwrap();
    let warm_resp = client.exchange(&warm, cx).await.unwrap();
    assert_eq!(msg::answer_ips(&warm_resp), vec![ip("10.0.55.1")]);
    assert_eq!(accepts.load(Ordering::SeqCst), 1);

    // 2. Query A enters connection #1 and parks after server reads the request.
    let req_a = msg::build_query("hold-a.test", RecordType::A).unwrap();
    let task_a = tokio::spawn({
        let client = Arc::clone(&client);
        async move { client.exchange(&req_a, cx).await }
    });
    tokio::time::timeout(Duration::from_secs(2), a_seen_rx)
        .await
        .expect("query A must reach DoQ connection #1")
        .unwrap();

    // 3. Query B fails on connection #1, evicts #1, reconnects to #2, and succeeds on #2.
    let req_b = msg::build_query("fail-b.test", RecordType::A).unwrap();
    let resp_b = client.exchange(&req_b, cx).await.unwrap();
    assert_eq!(msg::answer_ips(&resp_b), vec![ip("10.0.55.2")]);
    assert_eq!(accepts.load(Ordering::SeqCst), 2);

    // 4. Release query A to fail late on connection #1; its failure MUST NOT evict connection #2,
    // and its retry (plus subsequent query C) must reuse connection #2 (accepts stays 2).
    let _ = a_release_tx.send(());
    let resp_a = tokio::time::timeout(Duration::from_secs(2), task_a)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(msg::answer_ips(&resp_a), vec![ip("10.0.55.2")]);

    let req_c = msg::build_query("after-c.test", RecordType::A).unwrap();
    let resp_c = client.exchange(&req_c, cx).await.unwrap();
    assert_eq!(msg::answer_ips(&resp_c), vec![ip("10.0.55.2")]);
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        2,
        "late failure on DoQ connection #1 must not evict replacement connection #2"
    );
}

const MODE_FAST: u8 = 0;
const MODE_SILENT: u8 = 1;
const MODE_FAIL: u8 = 2;

struct SwitchClient {
    name: &'static str,
    ip: Ipv4Addr,
    mode: AtomicU8,
    hits: AtomicUsize,
}

#[async_trait]
impl Client for SwitchClient {
    async fn exchange(&self, req: &Message, _cx: Cx) -> io::Result<Message> {
        self.hits.fetch_add(1, Ordering::SeqCst);
        match self.mode.load(Ordering::SeqCst) {
            MODE_FAST => Ok(answer_with(self.ip)(req).unwrap()),
            MODE_SILENT => std::future::pending().await,
            _ => Err(io::Error::new(io::ErrorKind::ConnectionReset, "boom")),
        }
    }

    fn address(&self) -> String {
        self.name.to_string()
    }
}

#[tokio::test]
async fn prefer_h3_reset_reprobes_both_directions_including_silent_h3() {
    let h3 = Arc::new(SwitchClient {
        name: "https://h3.test/dns-query",
        ip: Ipv4Addr::new(10, 0, 56, 3),
        mode: AtomicU8::new(MODE_FAST),
        hits: AtomicUsize::new(0),
    });
    let h2 = Arc::new(SwitchClient {
        name: "https://h2.test/dns-query",
        ip: Ipv4Addr::new(10, 0, 56, 2),
        mode: AtomicU8::new(MODE_SILENT),
        hits: AtomicUsize::new(0),
    });
    let client = PreferH3Client::new(h3.clone() as ClientRef, h2.clone() as ClientRef);
    let req = msg::build_query("prefer.test", RecordType::A).unwrap();
    let cx = Cx {
        initiator: Initiator::App,
    };

    // 1. Initial probe picks H3.
    let first = client.exchange(&req, cx).await.unwrap();
    assert_eq!(msg::answer_ips(&first), vec![ip("10.0.56.3")]);
    let h2_before = h2.hits.load(Ordering::SeqCst);
    let second = client.exchange(&req, cx).await.unwrap();
    assert_eq!(msg::answer_ips(&second), vec![ip("10.0.56.3")]);
    assert_eq!(h2.hits.load(Ordering::SeqCst), h2_before);

    // 2. Network reset: H3 goes silent while H2 is healthy. Must re-probe and answer via H2 immediately.
    h3.mode.store(MODE_SILENT, Ordering::SeqCst);
    h2.mode.store(MODE_FAST, Ordering::SeqCst);
    client.reset();
    let after_h3_silent =
        tokio::time::timeout(Duration::from_millis(200), client.exchange(&req, cx))
            .await
            .expect("reset must clear H3 choice instead of hanging on silent H3")
            .unwrap();
    assert_eq!(msg::answer_ips(&after_h3_silent), vec![ip("10.0.56.2")]);

    // 3. Network reset again: H3 is fast while H2 goes silent. Must re-probe and pick H3 again.
    h3.mode.store(MODE_FAST, Ordering::SeqCst);
    h2.mode.store(MODE_SILENT, Ordering::SeqCst);
    client.reset();
    let after_h3_back = tokio::time::timeout(Duration::from_millis(200), client.exchange(&req, cx))
        .await
        .expect("reset must clear H2 choice so H3 can be re-probed")
        .unwrap();
    assert_eq!(msg::answer_ips(&after_h3_back), vec![ip("10.0.56.3")]);

    // 4. Without reset, an explicit H3 error falls back to H2 and clears H3 choice.
    h3.mode.store(MODE_FAIL, Ordering::SeqCst);
    h2.mode.store(MODE_FAST, Ordering::SeqCst);
    let fell_back = client.exchange(&req, cx).await.unwrap();
    assert_eq!(msg::answer_ips(&fell_back), vec![ip("10.0.56.2")]);
    h3.mode.store(MODE_SILENT, Ordering::SeqCst);
    let after_fallback =
        tokio::time::timeout(Duration::from_millis(200), client.exchange(&req, cx))
            .await
            .expect("H3 failure must clear sticky H3 choice")
            .unwrap();
    assert_eq!(msg::answer_ips(&after_fallback), vec![ip("10.0.56.2")]);
}

#[tokio::test]
async fn system_dns_switch_and_clear_cache_block_stale_inflight_writeback() {
    let old_entered = Arc::new(Notify::new());
    let old_release = Arc::new(Notify::new());

    // Old system UDP server that parks on receiving the query until released.
    let old_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let old_addr = old_sock.local_addr().unwrap();
    let old_entered_srv = Arc::clone(&old_entered);
    let old_release_srv = Arc::clone(&old_release);
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = old_sock.recv_from(&mut buf).await {
            let Ok(req) = msg::decode(&buf[..n]) else {
                continue;
            };
            old_entered_srv.notify_waiters();
            old_release_srv.notified().await;
            let resp = answer_with(Ipv4Addr::new(10, 0, 57, 1))(&req)
                .unwrap()
                .to_vec()
                .unwrap();
            let _ = old_sock.send_to(&resp, peer).await;
        }
    });

    let new_srv = serve_udp(answer_with(Ipv4Addr::new(10, 0, 57, 2)), Duration::ZERO).await;
    let (resolver, _) = build(&config(&["system".into()]));
    resolver.set_system_servers(vec![old_addr]);

    // Start query 1 against old system DNS and wait until it is in flight at old_sock.
    let entered = old_entered.notified();
    let old_query = tokio::spawn({
        let resolver = resolver.clone();
        async move {
            resolver
                .lookup("switch.test", IpVersion::Ipv4, Initiator::App)
                .await
                .unwrap()
                .v4
        }
    });
    entered.await;

    // Switch system DNS while old_query is still in flight.
    resolver.set_system_servers(vec![new_srv.addr]);

    // Release old_query first (before any new query fills cache): old answer MUST NOT populate cache.
    old_release.notify_waiters();
    assert_eq!(old_query.await.unwrap(), vec![ip("10.0.57.1")]);

    // Subsequent lookup must hit new_srv rather than reading stale 10.0.57.1 from cache.
    assert_eq!(
        lookup_v4(&resolver, "switch.test").await.unwrap(),
        vec![ip("10.0.57.2")]
    );
    assert_eq!(new_srv.hits(), 1);

    // Also verify a concurrent new query started after switch does NOT join an old in-flight query.
    resolver.set_system_servers(vec![old_addr]);
    let entered2 = old_entered.notified();
    let old_query2 = tokio::spawn({
        let resolver = resolver.clone();
        async move {
            resolver
                .lookup("join.test", IpVersion::Ipv4, Initiator::App)
                .await
                .unwrap()
                .v4
        }
    });
    entered2.await;
    resolver.set_system_servers(vec![new_srv.addr]);
    let fresh = tokio::time::timeout(
        Duration::from_millis(500),
        lookup_v4(&resolver, "join.test"),
    )
    .await
    .expect("post-switch query must not join pre-switch flight")
    .unwrap();
    assert_eq!(fresh, vec![ip("10.0.57.2")]);
    old_release.notify_waiters();
    assert_eq!(old_query2.await.unwrap(), vec![ip("10.0.57.1")]);
    // Cache must keep 10.0.57.2, not overwritten by late old_query2.
    assert_eq!(
        lookup_v4(&resolver, "join.test").await.unwrap(),
        vec![ip("10.0.57.2")]
    );
}

struct BarrierClient {
    name: &'static str,
    ip: Ipv4Addr,
    mode: AtomicU8,
    hits: AtomicUsize,
    resets: AtomicUsize,
    entered: std::sync::Mutex<std::collections::VecDeque<tokio::sync::oneshot::Sender<()>>>,
    releases: std::sync::Mutex<std::collections::VecDeque<tokio::sync::oneshot::Receiver<bool>>>,
}

impl BarrierClient {
    fn new(name: &'static str, ip: Ipv4Addr, mode: u8) -> Arc<Self> {
        Arc::new(Self {
            name,
            ip,
            mode: AtomicU8::new(mode),
            hits: AtomicUsize::new(0),
            resets: AtomicUsize::new(0),
            entered: std::sync::Mutex::new(std::collections::VecDeque::new()),
            releases: std::sync::Mutex::new(std::collections::VecDeque::new()),
        })
    }

    fn arm_gate(
        &self,
    ) -> (
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<bool>,
    ) {
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
        let (rel_tx, rel_rx) = tokio::sync::oneshot::channel();
        self.entered.lock().unwrap().push_back(seen_tx);
        self.releases.lock().unwrap().push_back(rel_rx);
        (seen_rx, rel_tx)
    }
}

#[async_trait]
impl Client for BarrierClient {
    async fn exchange(&self, req: &Message, _cx: Cx) -> io::Result<Message> {
        self.hits.fetch_add(1, Ordering::SeqCst);
        let gate = {
            let mut e = self.entered.lock().unwrap();
            let mut r = self.releases.lock().unwrap();
            e.pop_front().zip(r.pop_front())
        };
        if let Some((seen_tx, rel_rx)) = gate {
            let _ = seen_tx.send(());
            let ok = rel_rx.await.unwrap_or(false);
            return if ok {
                Ok(answer_with(self.ip)(req).unwrap())
            } else {
                Err(io::Error::new(io::ErrorKind::ConnectionReset, "gated fail"))
            };
        }
        match self.mode.load(Ordering::SeqCst) {
            MODE_FAST => Ok(answer_with(self.ip)(req).unwrap()),
            MODE_SILENT => std::future::pending().await,
            _ => Err(io::Error::new(io::ErrorKind::ConnectionReset, "boom")),
        }
    }

    fn address(&self) -> String {
        self.name.to_string()
    }

    fn reset(&self) {
        self.resets.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn prefer_h3_interleaved_reset_and_late_h3_failure_preserve_new_choice() {
    let h3 = BarrierClient::new(
        "https://h3.test/dns-query",
        Ipv4Addr::new(10, 0, 56, 3),
        MODE_FAST,
    );
    let h2 = BarrierClient::new(
        "https://h2.test/dns-query",
        Ipv4Addr::new(10, 0, 56, 2),
        MODE_SILENT,
    );
    let client = Arc::new(PreferH3Client::new(
        h3.clone() as ClientRef,
        h2.clone() as ClientRef,
    ));
    let req = msg::build_query("interleave.test", RecordType::A).unwrap();
    let cx = Cx {
        initiator: Initiator::App,
    };

    // 1. Mid-probe reset: old probe starts in version 0, reset() advances to version 1 and resets
    // children, then old probe succeeds on H3 -> MUST NOT write H3 choice into version 1.
    let (probe_seen, probe_release) = h3.arm_gate();
    let old_probe = tokio::spawn({
        let client = Arc::clone(&client);
        let req = req.clone();
        async move { client.exchange(&req, cx).await }
    });
    tokio::time::timeout(Duration::from_secs(2), probe_seen)
        .await
        .expect("old probe must reach H3")
        .unwrap();
    client.reset();
    assert_eq!(h3.resets.load(Ordering::SeqCst), 1);
    assert_eq!(h2.resets.load(Ordering::SeqCst), 1);
    let _ = probe_release.send(true);
    let old_resp = old_probe.await.unwrap().unwrap();
    assert_eq!(msg::answer_ips(&old_resp), vec![ip("10.0.56.3")]);

    // If old_probe overwrote version 1 with Choice::H3, a silent H3 + fast H2 query would hang.
    h3.mode.store(MODE_SILENT, Ordering::SeqCst);
    h2.mode.store(MODE_FAST, Ordering::SeqCst);
    let after_reset = tokio::time::timeout(Duration::from_millis(200), client.exchange(&req, cx))
        .await
        .expect("stale pre-reset probe must not commit Choice::H3 into post-reset version")
        .unwrap();
    assert_eq!(msg::answer_ips(&after_reset), vec![ip("10.0.56.2")]);

    // 2. Same-generation late H3 failure: select H3, launch q1 and q2 concurrently under that same
    // version; q1 fails -> clears H3 -> q3 re-probes and re-selects H3 -> q2 fails late with the
    // older observed version -> MUST NOT clear q3's new Choice::H3.
    h3.mode.store(MODE_FAST, Ordering::SeqCst);
    h2.mode.store(MODE_SILENT, Ordering::SeqCst);
    client.reset();
    let pick_h3 = client.exchange(&req, cx).await.unwrap();
    assert_eq!(msg::answer_ips(&pick_h3), vec![ip("10.0.56.3")]);

    let (q1_seen, q1_release) = h3.arm_gate();
    let (q2_seen, q2_release) = h3.arm_gate();
    let q1 = tokio::spawn({
        let client = Arc::clone(&client);
        let req = req.clone();
        async move { client.exchange(&req, cx).await }
    });
    let q2 = tokio::spawn({
        let client = Arc::clone(&client);
        let req = req.clone();
        async move { client.exchange(&req, cx).await }
    });
    tokio::time::timeout(Duration::from_secs(2), q1_seen)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), q2_seen)
        .await
        .unwrap()
        .unwrap();

    // q1 fails -> clears H3 and falls back to H2.
    h2.mode.store(MODE_FAST, Ordering::SeqCst);
    let _ = q1_release.send(false);
    let r1 = q1.await.unwrap().unwrap();
    assert_eq!(msg::answer_ips(&r1), vec![ip("10.0.56.2")]);

    // q3 re-probes and picks H3 again (advancing version past q2's observed version).
    h2.mode.store(MODE_SILENT, Ordering::SeqCst);
    let r3 = client.exchange(&req, cx).await.unwrap();
    assert_eq!(msg::answer_ips(&r3), vec![ip("10.0.56.3")]);

    // Now q2's late failure completes (with the older observed version) and falls back to H2.
    h2.mode.store(MODE_FAST, Ordering::SeqCst);
    let _ = q2_release.send(false);
    let r2 = q2.await.unwrap().unwrap();
    assert_eq!(msg::answer_ips(&r2), vec![ip("10.0.56.2")]);

    // Next query q4 must go directly to H3 without touching H2 (proving Choice::H3 survived q2).
    let h2_before = h2.hits.load(Ordering::SeqCst);
    let r4 = client.exchange(&req, cx).await.unwrap();
    assert_eq!(msg::answer_ips(&r4), vec![ip("10.0.56.3")]);
    assert_eq!(
        h2.hits.load(Ordering::SeqCst),
        h2_before,
        "late H3 failure from older version must not clear newly re-selected Choice::H3"
    );
}

struct DynamicSystemPlatform {
    servers: Arc<std::sync::Mutex<Vec<SocketAddr>>>,
}

#[async_trait]
impl concord_platform::Platform for DynamicSystemPlatform {
    fn protect(&self, _socket: concord_common::RawSocket) -> bool {
        true
    }

    async fn find_owner(
        &self,
        _flow: &concord_common::FlowKey,
    ) -> Option<concord_common::ProcessInfo> {
        None
    }

    fn default_interface(&self) -> Option<concord_platform::InterfaceInfo> {
        None
    }

    fn system_dns(&self) -> Vec<SocketAddr> {
        self.servers.lock().unwrap().clone()
    }
}

#[tokio::test]
async fn failure_retry_and_auto_system_dns_refresh_isolate_epochs() {
    use concord_config::hosts::HostsConfig;
    use concord_net::Sockets;

    // Part A: Failing old-epoch flight must neither remove a live new-epoch flight for the same
    // domain nor schedule a retry in the new epoch.
    let upstream = BarrierClient::new(
        "udp://retry.test:53",
        Ipv4Addr::new(10, 0, 57, 9),
        MODE_FAST,
    );
    let sink = Arc::new(Sink::default());
    let group = crate::resolver::Group::new(
        crate::resolver::GroupParts {
            main: vec![upstream.clone() as ClientRef],
            fallback: Vec::new(),
            fallback_domain: Vec::new(),
            fallback_ip: Vec::new(),
            fallback_lazy: false,
            policy: Arc::new(Vec::new()),
            cache_algorithm: Default::default(),
            cache_size: 16,
            ipv6_timeout: Duration::ZERO,
            tasks: concord_common::Tasks::current(Default::default(), Default::default()),
        },
        sink.clone(),
    );
    let req = msg::build_query("retry-race.test", RecordType::A).unwrap();

    // Arm gate 1 (old epoch -> will fail) and gate 2 (new epoch -> will succeed).
    let (old_seen, old_release) = upstream.arm_gate();
    let (new_seen, new_release) = upstream.arm_gate();

    let old_task = tokio::spawn({
        let group = Arc::clone(&group);
        let req = req.clone();
        async move { group.exchange(&req, Initiator::App).await }
    });
    tokio::time::timeout(Duration::from_secs(2), old_seen)
        .await
        .expect("old flight must hit upstream")
        .unwrap();

    // Advance epoch while old_task is parked, then start a new-epoch flight for the same domain.
    group.clear_cache();
    let new_task_1 = tokio::spawn({
        let group = Arc::clone(&group);
        let req = req.clone();
        async move { group.exchange(&req, Initiator::App).await }
    });
    tokio::time::timeout(Duration::from_secs(2), new_seen)
        .await
        .expect("new flight must hit upstream in new epoch")
        .unwrap();

    // Release old_task to fail: must NOT evict new_task_1's flight or spawn a cross-epoch retry.
    let _ = old_release.send(false);
    assert!(old_task.await.unwrap().is_err());

    // Second caller in the new epoch must join new_task_1 (upstream hits stay 2: old + new_1).
    let new_task_2 = tokio::spawn({
        let group = Arc::clone(&group);
        let req = req.clone();
        async move { group.exchange(&req, Initiator::App).await }
    });
    tokio::task::yield_now().await;
    let _ = new_release.send(true);
    let r1 = new_task_1.await.unwrap().unwrap();
    let r2 = new_task_2.await.unwrap().unwrap();
    assert_eq!(msg::answer_ips(&r1), vec![ip("10.0.57.9")]);
    assert_eq!(msg::answer_ips(&r2), vec![ip("10.0.57.9")]);
    assert_eq!(
        upstream.hits.load(Ordering::SeqCst),
        2,
        "old-epoch failure must neither evict new-epoch flight nor trigger retry"
    );

    // Part B: Auto-discovered system DNS refresh flushes cached platform servers BEFORE advancing groups.
    let auto_old = serve_udp(answer_with(Ipv4Addr::new(10, 0, 57, 10)), Duration::ZERO).await;
    let auto_new = serve_udp(answer_with(Ipv4Addr::new(10, 0, 57, 20)), Duration::ZERO).await;
    let dyn_servers = Arc::new(std::sync::Mutex::new(vec![auto_old.addr]));
    let platform: Arc<dyn concord_platform::Platform> = Arc::new(DynamicSystemPlatform {
        servers: Arc::clone(&dyn_servers),
    });
    let mut resolver_deps = deps(&sink);
    resolver_deps.sockets = Arc::new(Sockets::new(platform.clone()));
    resolver_deps.platform = platform;
    let auto_resolver = crate::Resolver::new(
        &config(&["system".into()]),
        &HostsConfig::default(),
        resolver_deps,
    )
    .unwrap();

    assert_eq!(
        lookup_v4(&auto_resolver, "auto-sys.test").await.unwrap(),
        vec![ip("10.0.57.10")]
    );
    assert_eq!(auto_old.hits(), 1);

    *dyn_servers.lock().unwrap() = vec![auto_new.addr];
    auto_resolver.clear_cache();
    assert_eq!(
        lookup_v4(&auto_resolver, "auto-sys.test").await.unwrap(),
        vec![ip("10.0.57.20")]
    );
    assert_eq!(auto_new.hits(), 1);
    assert_eq!(auto_old.hits(), 1);

    *dyn_servers.lock().unwrap() = vec![auto_old.addr];
    auto_resolver.reset_connections_and_clear_cache();
    assert_eq!(
        lookup_v4(&auto_resolver, "auto-sys.test").await.unwrap(),
        vec![ip("10.0.57.10")]
    );
    assert_eq!(auto_old.hits(), 2);
}
