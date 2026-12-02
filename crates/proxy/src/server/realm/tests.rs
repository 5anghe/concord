#![allow(
    clippy::disallowed_methods,
    reason = "tests connect to local loopback realm server directly"
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use concord_common::serve::{InboundCx, Peer, StreamService};
use concord_common::{
    BoxStream, ClockOffset, FlowHandler, FlowMeta, Tasks, UdpFlow, UdpPayload, UdpReply,
};
use concord_config::listener::Hysteria2RealmServer;
use concord_platform::HomeDir;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::state::{EVENTS_BUFFER, MAX_PENDING, RealmState, SESSION_TTL};
use super::*;
use crate::server::{Carried, Keep, ServerEnv};

struct NoopHandler;

impl FlowHandler for NoopHandler {
    fn handle_tcp(&self, _meta: FlowMeta, _stream: BoxStream) {}
    fn handle_udp(&self, _flow: UdpFlow<'_>, _payload: UdpPayload<'_>, _reply: &Arc<dyn UdpReply>) {
    }
}

async fn start_realm(
    cfg: Hysteria2RealmServer,
) -> (SocketAddr, Arc<Realm>, CancellationToken, Tasks) {
    let tmp = tempfile::tempdir().unwrap();
    let home = Arc::new(HomeDir::new(tmp.path().to_path_buf()));
    let stop = CancellationToken::new();
    let tasks = crate::testing::test_tasks().with_stop(stop.clone());
    let carried = Carried::default();
    let clock = Arc::new(ClockOffset::default());
    let keep = Keep::Named("realm-test".into());
    let env = ServerEnv {
        home: &home,
        tasks: &tasks,
        keep: &keep,
        carried: &carried,
        clock: &clock,
        resolver: None,
        trust: None,
    };
    let kept = Kept::default();
    let realm = Realm::new(&cfg, &kept, &env).unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cx = Arc::new(InboundCx {
        name: "realm-test".into(),
        special: None,
        handler: Arc::new(NoopHandler),
        tasks: tasks.clone(),
    });
    let svc = realm.clone();
    let accept_tasks = tasks.clone();
    tasks.spawn(async move {
        while let Ok((stream, src)) = listener.accept().await {
            let peer = Peer { src, local: addr };
            let svc = svc.clone();
            let cx = cx.clone();
            accept_tasks.spawn(async move {
                svc.serve(stream, peer, cx).await;
            });
        }
    });
    (addr, realm, stop, tasks)
}

async fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("\r\n");
    stream.write_all(raw.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    stream.flush().await.unwrap();
    let mut resp = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => resp.extend_from_slice(&chunk[..n]),
            Err(err)
                if !resp.is_empty()
                    && matches!(
                        err.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                    ) =>
            {
                break;
            }
            Err(err) => panic!("http_req read failed: {err}"),
        }
    }
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, body_part.to_owned())
}

fn base_cfg(token: &str) -> Hysteria2RealmServer {
    Hysteria2RealmServer {
        token: token.into(),
        max_realms: 65_536,
        max_realms_per_ip: 4,
        trusted_proxy_header: String::new(),
        realm_name_pattern: "^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$".into(),
        tls: None,
        alpn: vec!["h2".into(), "http/1.1".into()],
    }
}

#[tokio::test]
async fn full_rendezvous_lifecycle_sse_connect_and_deregister() {
    let (addr, realm, stop, _tasks) = start_realm(base_cfg("secret-token")).await;
    let auth = [("Authorization", "Bearer secret-token")];

    // Register
    let (status, body) = http_req(
        addr,
        "POST",
        "/v1/my-realm",
        &auth,
        br#"{"addresses":["203.0.113.10:4000"]}"#,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let reg: Value = serde_json::from_str(&body).unwrap();
    let session_id = reg["session_id"].as_str().unwrap().to_owned();
    assert_eq!(reg["ttl"].as_u64(), Some(60));
    let sess_auth_val = format!("Bearer {session_id}");
    let sess_auth = [("Authorization", sess_auth_val.as_str())];

    // Open SSE stream
    let mut sse = TcpStream::connect(addr).await.unwrap();
    let sse_req = format!(
        "GET /v1/my-realm/events HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {session_id}\r\n\r\n"
    );
    sse.write_all(sse_req.as_bytes()).await.unwrap();
    let mut buf = [0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), sse.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let head = String::from_utf8_lossy(buf.get(..n).unwrap_or_default());
    assert!(head.contains("200 OK"), "{head}");
    assert!(head.contains("text/event-stream"), "{head}");

    // Heartbeat pushes heartbeat_ack over SSE
    let (status, body) = http_req(addr, "POST", "/v1/my-realm/heartbeat", &sess_auth, b"").await;
    assert_eq!(status, 200, "{body}");
    let n = tokio::time::timeout(Duration::from_secs(5), sse.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let ev = String::from_utf8_lossy(buf.get(..n).unwrap_or_default());
    assert!(ev.contains("event: heartbeat_ack"), "{ev}");

    // Client connect -> server receives punch SSE -> server responds with fresh address
    let nonce = "0123456789abcdef0123456789abcdef";
    let obfs = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    let connect_body = json!({
        "addresses": ["198.51.100.2:5000"],
        "nonce": nonce,
        "obfs": obfs,
    })
    .to_string();
    let connect_task = tokio::spawn(async move {
        http_req(
            addr,
            "POST",
            "/v1/my-realm/connect",
            &[("Authorization", "Bearer secret-token")],
            connect_body.as_bytes(),
        )
        .await
    });

    let n = tokio::time::timeout(Duration::from_secs(5), sse.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let punch = String::from_utf8_lossy(buf.get(..n).unwrap_or_default());
    assert!(punch.contains("event: punch"), "{punch}");
    assert!(punch.contains(nonce), "{punch}");

    let (status, body) = http_req(
        addr,
        "POST",
        &format!("/v1/my-realm/connects/{nonce}"),
        &sess_auth,
        br#"{"addresses":["203.0.113.10:4999"]}"#,
    )
    .await;
    assert_eq!(status, 204, "{body}");

    let (status, body) = connect_task.await.unwrap();
    assert_eq!(status, 200, "{body}");
    let resp: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(resp["addresses"], json!(["203.0.113.10:4999"]));
    assert_eq!(resp["nonce"], json!(nonce));
    assert_eq!(resp["obfs"], json!(obfs));

    // Deregister ends the active SSE stream immediately (chunked terminator 0\r\n\r\n).
    let (status, _) = http_req(addr, "DELETE", "/v1/my-realm", &sess_auth, b"").await;
    assert_eq!(status, 204);
    let n = tokio::time::timeout(Duration::from_secs(5), sse.read(&mut buf))
        .await
        .expect("SSE did not finish on deregister")
        .unwrap();
    let end = String::from_utf8_lossy(buf.get(..n).unwrap_or_default());
    assert!(n == 0 || end.contains("0\r\n\r\n"), "{end:?}");

    drop(realm);
    stop.cancel();
}

#[tokio::test]
async fn limits_auth_validation_oversized_body_and_reaper() {
    let mut cfg = base_cfg("tok");
    cfg.max_realms = 2;
    cfg.max_realms_per_ip = 1;
    cfg.trusted_proxy_header = "X-Forwarded-For".into();
    let (addr, realm, stop, _tasks) = start_realm(cfg).await;

    // Wrong token -> 401
    let (status, body) = http_req(
        addr,
        "POST",
        "/v1/r1",
        &[("Authorization", "Bearer wrong")],
        br#"{"addresses":["1.2.3.4:1000"]}"#,
    )
    .await;
    assert_eq!(status, 401);
    assert!(body.contains("invalid_token"), "{body}");

    // Oversized body (> 4 KiB) -> 400
    let huge = format!(
        r#"{{"addresses":["1.2.3.4:1000"],"pad":"{}"}}"#,
        "x".repeat(5000)
    );
    let (status, _) = http_req(
        addr,
        "POST",
        "/v1/r1",
        &[("Authorization", "Bearer tok")],
        huge.as_bytes(),
    )
    .await;
    assert_eq!(status, 400);

    // Invalid realm name -> 400; unknown path -> 404; wrong method -> 405
    let (status, _) = http_req(
        addr,
        "POST",
        "/v1/-bad",
        &[("Authorization", "Bearer tok")],
        br#"{"addresses":["1.2.3.4:1000"]}"#,
    )
    .await;
    assert_eq!(status, 400);
    let (status, body) = http_req(addr, "GET", "/v2/unknown", &[], b"").await;
    assert_eq!(status, 404);
    assert!(body.contains("not_found"), "{body}");
    let (status, _) = http_req(addr, "PUT", "/v1/r1", &[], b"").await;
    assert_eq!(status, 405);

    // Register r1 from IP A -> 200; duplicate realm -> 409; second realm from IP A -> 429 ip_limit
    let (status, _) = http_req(
        addr,
        "POST",
        "/v1/r1",
        &[
            ("Authorization", "Bearer tok"),
            ("X-Forwarded-For", "10.0.0.1, 10.0.0.9"),
        ],
        br#"{"addresses":["1.2.3.4:1000"]}"#,
    )
    .await;
    assert_eq!(status, 200);
    let (status, body) = http_req(
        addr,
        "POST",
        "/v1/r1",
        &[
            ("Authorization", "Bearer tok"),
            ("X-Forwarded-For", "10.0.0.2"),
        ],
        br#"{"addresses":["1.2.3.4:1000"]}"#,
    )
    .await;
    assert_eq!(status, 409);
    assert!(body.contains("realm_taken"), "{body}");
    let (status, body) = http_req(
        addr,
        "POST",
        "/v1/r2",
        &[
            ("Authorization", "Bearer tok"),
            ("X-Forwarded-For", "10.0.0.1"),
        ],
        br#"{"addresses":["1.2.3.4:1000"]}"#,
    )
    .await;
    assert_eq!(status, 429);
    assert!(body.contains("ip_limit_reached"), "{body}");

    // Register r2 from IP B -> 200; r3 from IP C -> 429 global limit
    let (status, _) = http_req(
        addr,
        "POST",
        "/v1/r2",
        &[
            ("Authorization", "Bearer tok"),
            ("X-Forwarded-For", "10.0.0.2"),
        ],
        br#"{"addresses":["1.2.3.4:1000"]}"#,
    )
    .await;
    assert_eq!(status, 200);
    let (status, body) = http_req(
        addr,
        "POST",
        "/v1/r3",
        &[
            ("Authorization", "Bearer tok"),
            ("X-Forwarded-For", "10.0.0.3"),
        ],
        br#"{"addresses":["1.2.3.4:1000"]}"#,
    )
    .await;
    assert_eq!(status, 429);
    assert!(body.contains("realm_limit_reached"), "{body}");

    drop(realm);
    stop.cancel();
}

#[test]
fn state_bounds_pending_events_and_reaps_expired_sessions() {
    let state = RealmState::new(
        "tok".into(),
        10,
        1,
        String::new(),
        Regex::new("^[a-z0-9]+$").unwrap(),
    );
    let now = Instant::now();
    let _sid = state
        .register(
            "r1".into(),
            vec!["1.2.3.4:1000".into()],
            "10.0.0.1".into(),
            now,
        )
        .unwrap();

    // Fill all MAX_PENDING (= EVENTS_BUFFER = 16) slots -> 17th fails with RateLimited.
    let mut guards = Vec::new();
    for i in 0..MAX_PENDING.min(EVENTS_BUFFER) {
        let nonce = format!("{i:032x}");
        let obfs = "a".repeat(64);
        let started = state
            .start_connect("r1", vec!["1.2.3.5:2000".into()], &nonce, &obfs, now)
            .unwrap();
        guards.push(started);
    }
    assert!(matches!(
        state.start_connect(
            "r1",
            vec!["1.2.3.5:2000".into()],
            &format!("{:032x}", 99),
            &"a".repeat(64),
            now,
        ),
        Err(ConnectStartError::RateLimited(_))
    ));

    // Reaping past SESSION_TTL frees both realm and IP quota.
    state.reap_expired(now + SESSION_TTL + Duration::from_secs(1));
    assert!(
        state
            .register(
                "r1".into(),
                vec!["1.2.3.4:1000".into()],
                "10.0.0.1".into(),
                now + SESSION_TTL + Duration::from_secs(2),
            )
            .is_ok()
    );
}

#[tokio::test]
async fn tls_http1_serves_register_without_alpn() {
    use concord_config::listener::{ClientAuth, ServerTls};

    let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let mut cfg = base_cfg("tls-tok");
    cfg.tls = Some(ServerTls {
        certificate: made.cert.pem(),
        private_key: made.signing_key.serialize_pem(),
        client_auth: ClientAuth::None,
        client_auth_cert: String::new(),
        ech_key: String::new(),
    });
    let (addr, realm, stop, _tasks) = start_realm(cfg).await;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(made.cert.der().clone()).unwrap();
    let mut client_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(name, tcp).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), None);

    let payload = br#"{"addresses":["203.0.113.9:443"]}"#;
    let raw_req = format!(
        "POST /v1/h1realm HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tls-tok\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    tls.write_all(raw_req.as_bytes()).await.unwrap();
    tls.write_all(payload).await.unwrap();
    tls.flush().await.unwrap();
    let mut raw_resp = Vec::new();
    tls.read_to_end(&mut raw_resp).await.unwrap();
    let text = String::from_utf8(raw_resp).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "head: {head}");
    assert!(
        head.contains("\r\nContent-Type: application/json\r\n"),
        "expected title-cased Content-Type header, got:\n{head}"
    );
    assert!(
        body.ends_with('\n'),
        "expected trailing newline matching Go json.Encoder, got: {body:?}"
    );
    let reg: Value = serde_json::from_str(body).unwrap();
    let sid = reg.get("session_id").and_then(Value::as_str).unwrap();

    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(name, tcp).await.unwrap();
    let del_req = format!(
        "DELETE /v1/h1realm HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {sid}\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(del_req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    let mut del_resp = Vec::new();
    tls.read_to_end(&mut del_resp).await.unwrap();
    assert!(String::from_utf8_lossy(&del_resp).starts_with("HTTP/1.1 204 No Content\r\n"));

    drop(realm);
    stop.cancel();
}

#[tokio::test]
async fn tls_ech_serves_register_without_alpn() {
    use base64::Engine as _;
    use concord_config::listener::{ClientAuth, ServerTls};

    let made = rcgen::generate_simple_self_signed(vec![
        "localhost".to_owned(),
        "public.ech.test".to_owned(),
    ])
    .unwrap();
    let (ech_cfg, ech_pem) = concord_tls::server::generate_ech_keypair("public.ech.test").unwrap();
    let ech_list = base64::engine::general_purpose::STANDARD
        .decode(&ech_cfg)
        .unwrap();
    let mut cfg = base_cfg("tls-ech-tok");
    cfg.tls = Some(ServerTls {
        certificate: made.cert.pem(),
        private_key: made.signing_key.serialize_pem(),
        client_auth: ClientAuth::None,
        client_auth_cert: String::new(),
        ech_key: ech_pem,
    });
    let (addr, realm, stop, _tasks) = start_realm(cfg).await;

    let tls_opts = concord_tls::TlsOptions {
        server_name: Some("localhost".into()),
        skip_cert_verify: true,
        alpn: vec!["h2".into(), "http/1.1".into()],
        ech_config_list: Some(ech_list),
        ..Default::default()
    };
    let trust = concord_tls::TrustStore::from_parts(vec![], b"", vec![]);
    let connector = concord_tls::TlsConnector::new(tls_opts, trust).unwrap();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls = connector.connect(Box::new(tcp), "localhost").await.unwrap();
    assert_eq!(tls.negotiated_alpn(), None);

    let payload = br#"{"addresses":["203.0.113.9:443"]}"#;
    let raw_req = format!(
        "POST /v1/echrealm HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tls-ech-tok\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    tls.write_all(raw_req.as_bytes()).await.unwrap();
    tls.write_all(payload).await.unwrap();
    tls.flush().await.unwrap();
    let mut raw_resp = Vec::new();
    tls.read_to_end(&mut raw_resp).await.unwrap();
    let text = String::from_utf8(raw_resp).unwrap();
    let (head, _) = text.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "head: {head}");

    drop(realm);
    stop.cancel();
}

#[tokio::test]
async fn kept_carries_state_when_unchanged_and_rebuilds_on_change() {
    let tmp = tempfile::tempdir().unwrap();
    let home = Arc::new(HomeDir::new(tmp.path().to_path_buf()));
    let stop = CancellationToken::new();
    let tasks = crate::testing::test_tasks().with_stop(stop.clone());
    let carried = Carried::default();
    let clock = Arc::new(ClockOffset::default());
    let keep = Keep::Named("realm-kept".into());
    let env = ServerEnv {
        home: &home,
        tasks: &tasks,
        keep: &keep,
        carried: &carried,
        clock: &clock,
        resolver: None,
        trust: None,
    };
    let kept = Kept::default();
    let cfg = base_cfg("tok-1");
    let first = Realm::new(&cfg, &kept, &env).unwrap();
    let sid = first
        .core
        .state
        .register(
            "kept-realm".into(),
            vec!["203.0.113.1:443".into()],
            "10.0.0.1".into(),
            Instant::now(),
        )
        .unwrap();

    let second = Realm::new(&cfg, &kept, &env).unwrap();
    assert!(Arc::ptr_eq(&first.core, &second.core));
    drop(first);
    assert!(
        second
            .core
            .state
            .session_for("kept-realm", &sid, Instant::now())
            .is_some()
    );

    let changed = base_cfg("tok-2");
    let third = Realm::new(&changed, &kept, &env).unwrap();
    assert!(!Arc::ptr_eq(&second.core, &third.core));
    drop(second);
    assert!(
        third
            .core
            .state
            .session_for("kept-realm", &sid, Instant::now())
            .is_none()
    );

    drop(third);
    stop.cancel();
}

#[test]
fn stale_sse_drop_does_not_overwrite_replacement_channel() {
    let state = RealmState::new(
        "tok".into(),
        10,
        4,
        String::new(),
        Regex::new("^[a-z0-9]+$").unwrap(),
    );
    let now = Instant::now();
    let sid = state
        .register(
            "r1".into(),
            vec!["1.2.3.4:1000".into()],
            "10.0.0.1".into(),
            now,
        )
        .unwrap();
    let sess = state.session_for("r1", &sid, now).unwrap();

    // First consumer takes the initial channel; a concurrent replacement gets a new epoch.
    let (epoch1, rx1, _) = state.take_events(&sess).unwrap();
    let (epoch2, mut rx2, _) = state.take_events(&sess).unwrap();
    assert_ne!(epoch1, epoch2);

    // Dropping/returning the stale receiver must NOT replace the active channel slot.
    state.return_events(&sess, epoch1, rx1);
    assert!(state.heartbeat(&sess, None, now));
    assert_eq!(rx2.try_recv().unwrap().kind, "heartbeat_ack");

    // Returning the live receiver and re-taking preserves delivery.
    state.return_events(&sess, epoch2, rx2);
    let (epoch3, mut rx3, _) = state.take_events(&sess).unwrap();
    assert_eq!(epoch3, epoch2);
    assert!(state.heartbeat(&sess, None, now));
    assert_eq!(rx3.try_recv().unwrap().kind, "heartbeat_ack");
}
