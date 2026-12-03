#![allow(
    clippy::disallowed_methods,
    reason = "clients knocking on the core's ports from outside"
)]

//! What runs in each phase of the core's life: a config applied, the core started, stopped and
//! started again. Only what takes traffic in is the run's: the listeners and `dns.listen` open
//! with `engine.start` and close with `engine.stop`. Health checks and provider updates go on
//! from the apply whether or not the core runs, and a stop leaves established connections alone.
//! A task that comes up with `engine.start` and outlives `engine.stop` fails here.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use concord_common::CoreOptions;
use concord_test_support::{port_to_bind_later, tcp_echo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

use super::tests::{bare_engine, running, socks};
use super::*;

const PATIENCE: Duration = Duration::from_secs(10);

#[derive(Clone, Copy)]
struct Ports {
    mixed: u16,
    dns: u16,
}

/// What the config's own background work has fetched so far.
struct Fetched {
    checks: Arc<AtomicUsize>,
    provider: Arc<AtomicUsize>,
}

impl Fetched {
    async fn goes_on(counter: &AtomicUsize) -> bool {
        let before = counter.load(Ordering::SeqCst);
        timeout(PATIENCE, async {
            while counter.load(Ordering::SeqCst) == before {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .is_ok()
    }

    async fn assert_goes_on(&self, phase: &str) {
        assert!(
            Self::goes_on(&self.checks).await,
            "health checks paused: {phase}"
        );
        assert!(
            Self::goes_on(&self.provider).await,
            "provider updates paused: {phase}"
        );
    }
}

/// An HTTP origin that answers every request with `body` and counts them.
async fn counting_origin(body: &'static str) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let counted = count.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let counted = counted.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0; 1024];
                while !head.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                counted.fetch_add(1, Ordering::SeqCst);
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    (addr, count)
}

#[derive(Debug, PartialEq)]
struct Listening {
    mixed: bool,
    dns: bool,
}

impl Listening {
    const ALL: Listening = Listening {
        mixed: true,
        dns: true,
    };
    const NONE: Listening = Listening {
        mixed: false,
        dns: false,
    };
}

/// An initialized engine whose `config.yaml` opens a mixed port and `dns.listen`, health-checks a
/// url-test group and updates a proxy provider every second.
async fn engine_with_every_service() -> (Arc<Engine>, Ports, Fetched, tempfile::TempDir) {
    let (check_url, checks) = counting_origin("ok").await;
    let (provider_url, provider) =
        counting_origin("proxies:\n  - {name: n, type: socks5, server: 127.0.0.1, port: 1}\n")
            .await;
    let ports = Ports {
        mixed: port_to_bind_later(),
        dns: port_to_bind_later(),
    };
    let home = tempfile::tempdir().unwrap();
    let config = format!(
        "mixed-port: {}\n\
         dns:\n  enable: true\n  listen: 127.0.0.1:{}\n  nameserver:\n    - 127.0.0.1:1\n\
         proxy-providers:\n  p: {{type: http, url: 'http://{provider_url}/p.yaml', path: ./p.yaml, interval: 1}}\n\
         proxy-groups:\n  - {{name: g, type: url-test, proxies: [DIRECT], url: 'http://{check_url}/', interval: 1, lazy: false}}\n\
         rules:\n  - MATCH,DIRECT\n",
        ports.mixed, ports.dns
    );
    std::fs::write(home.path().join("config.yaml"), config).unwrap();
    let engine = bare_engine();
    engine.init(home.path().to_str().unwrap(), 0).unwrap();
    let fetched = Fetched { checks, provider };
    (engine, ports, fetched, home)
}

async fn apply(engine: &Arc<Engine>) {
    let request = SetupRequest {
        source: crate::ProfileSource::Working,
        selected: BTreeMap::new(),
        options: CoreOptions::default(),
    };
    timeout(PATIENCE, engine.setup(request))
        .await
        .expect("apply hung")
        .unwrap();
}

async fn accepts(port: u16) -> bool {
    matches!(
        timeout(PATIENCE, TcpStream::connect((Ipv4Addr::LOCALHOST, port))).await,
        Ok(Ok(_))
    )
}

async fn listening(ports: Ports) -> Listening {
    Listening {
        mixed: accepts(ports.mixed).await,
        dns: accepts(ports.dns).await,
    }
}

/// The engine's task count once it has held still for a while, so a task that only answers a
/// knock or frees memory after an apply is not counted.
async fn settled_tasks(engine: &Engine) -> usize {
    let settle = async {
        let (mut last, mut still) = (engine.tasks.len(), 0);
        loop {
            sleep(Duration::from_millis(20)).await;
            let now = engine.tasks.len();
            if now == last {
                still += 1;
                if still == 10 {
                    return now;
                }
            } else {
                (last, still) = (now, 0);
            }
        }
    };
    timeout(PATIENCE, settle)
        .await
        .expect("the engine's tasks never settled")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_stop_ends_everything_engine_start_began() {
    let (engine, ports, fetched, _home) = engine_with_every_service().await;
    apply(&engine).await;
    fetched.assert_goes_on("applied, never started").await;
    let applied = settled_tasks(&engine).await;
    assert_eq!(
        listening(ports).await,
        Listening::NONE,
        "applied, never started"
    );

    timeout(PATIENCE, engine.start_listeners()).await.unwrap();
    assert_eq!(listening(ports).await, Listening::ALL, "started");
    let started = settled_tasks(&engine).await;

    timeout(PATIENCE, engine.stop_listeners()).await.unwrap();
    assert_eq!(listening(ports).await, Listening::NONE, "stopped");
    fetched.assert_goes_on("stopped").await;
    assert_eq!(
        settled_tasks(&engine).await,
        applied,
        "a task engine.start began outlived engine.stop"
    );

    timeout(PATIENCE, engine.start_listeners()).await.unwrap();
    assert_eq!(listening(ports).await, Listening::ALL, "started again");
    assert_eq!(
        settled_tasks(&engine).await,
        started,
        "a second start ran a different set of tasks"
    );
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_before_the_first_apply_opens_what_the_apply_brings() {
    let (engine, ports, _fetched, _home) = engine_with_every_service().await;
    timeout(PATIENCE, engine.start_listeners()).await.unwrap();
    apply(&engine).await;
    assert_eq!(listening(ports).await, Listening::ALL);

    timeout(PATIENCE, engine.stop_listeners()).await.unwrap();
    assert_eq!(listening(ports).await, Listening::NONE);
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_stop_leaves_an_established_connection_relaying() {
    let echo = tcp_echo().await;
    let (engine, port, _home) = running("rules:\n  - MATCH,DIRECT\n").await;
    let (mut client, _) = socks(port, 1, echo).await;
    timeout(PATIENCE, engine.stop_listeners()).await.unwrap();
    client.write_all(b"ping").await.unwrap();
    let mut echoed = [0; 4];
    timeout(PATIENCE, client.read_exact(&mut echoed))
        .await
        .expect("the connection stopped relaying")
        .unwrap();
    assert_eq!(&echoed, b"ping");
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[tokio::test]
async fn stop_listeners_releases_dns_udp_and_tcp_ports_before_returning() {
    let port = port_to_bind_later();
    let home = tempfile::tempdir().unwrap();
    let config = format!(
        "dns:\n  enable: true\n  listen: 127.0.0.1:{port}\n  nameserver:\n    - 127.0.0.1:1\n\
         rules:\n  - MATCH,DIRECT\n"
    );
    std::fs::write(home.path().join("config.yaml"), config).unwrap();
    let engine = bare_engine();
    engine
        .init_async(home.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    apply(&engine).await;
    timeout(PATIENCE, engine.start_listeners()).await.unwrap();
    assert!(
        engine.faults.list().is_empty(),
        "{:?}",
        engine.faults.list()
    );

    timeout(PATIENCE, engine.stop_listeners()).await.unwrap();
    let addr = (Ipv4Addr::LOCALHOST, port);
    let tcp = std::net::TcpListener::bind(addr)
        .expect("DNS TCP port must be free when stop_listeners returns");
    let udp = std::net::UdpSocket::bind(addr)
        .expect("DNS UDP port must be free when stop_listeners returns");
    drop((tcp, udp));
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[cfg(feature = "mitm")]
#[tokio::test]
async fn invalid_mitm_limits_reject_apply_without_mutating_active_mitm_or_modules() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountApplied(AtomicUsize);
    impl concord_common::EventSink for CountApplied {
        fn enabled(&self) -> bool {
            true
        }
        fn publish(&self, event: concord_common::CoreEvent) {
            if matches!(
                event,
                concord_common::CoreEvent::State(concord_common::StateChange {
                    change: concord_common::Change::Applied,
                    ..
                })
            ) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    let applied_events = Arc::new(CountApplied(AtomicUsize::new(0)));
    let home = tempfile::tempdir().unwrap();
    let engine = Engine::new(EngineConfig {
        android: false,
        platform: Arc::new(concord_platform::NativePlatform::default()),
        sink: applied_events.clone(),
    });
    engine
        .init_async(home.path().to_str().unwrap(), 0)
        .await
        .unwrap();

    let good_cfg = "\
mixed-port: 0
mitm:
  enable: true
  hostname:
    - example.test
  map-local:
    - '^http://example\\.test/ping$ data-type=text data=\"pong\"'
  modules:
    - name: mod-a
      text: \"[MITM]\\nhostname = %APPEND% a.test\\n\"
rules:
  - MATCH,DIRECT
";
    let initial_options = CoreOptions {
        test_url: "https://keep.test".to_string(),
        mitm_capture: true,
        mitm_trusted_ca: Some("aa:bb:cc".to_string()),
        ..Default::default()
    };
    std::fs::write(home.path().join("config.yaml"), good_cfg).unwrap();
    engine
        .setup(SetupRequest {
            source: crate::ProfileSource::Working,
            selected: Default::default(),
            options: initial_options.clone(),
        })
        .await
        .unwrap();
    timeout(PATIENCE, async {
        while applied_events.0.load(Ordering::SeqCst) < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("Change::Applied delivered by OrderedEvents");
    assert_eq!(applied_events.0.load(Ordering::SeqCst), 1);
    let mods_before: Vec<String> = engine
        .mitm()
        .module_status()
        .unwrap()
        .into_iter()
        .map(|m| m.name)
        .collect();
    assert_eq!(mods_before, vec!["mod-a".to_string()]);

    // Record a real captured exchange under active MITM before attempting an invalid apply.
    {
        use concord_common::intercept::{InterceptFlow, Offer};
        use concord_common::{Address, ConnTiming, FlowMeta, InboundInfo, InboundKind, Network};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let interceptor = engine.mitm().interceptor().expect("MITM interceptor");
        let (mut client, server) = tokio::io::duplex(4096);
        let req = b"GET /ping HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n";
        let flow = InterceptFlow {
            meta: FlowMeta {
                network: Network::Tcp,
                inbound: InboundInfo::new(InboundKind::Http),
                src: "127.0.0.1:40000".parse().unwrap(),
                dst: Address::new("example.test", 80),
                dscp: 0,
            },
            host: Some("example.test".into()),
            sniffed: false,
            dst_ip: None,
            port: 80,
            timing: ConnTiming::default(),
            dns_queries: Vec::new(),
        };
        let offer = tokio::spawn(async move {
            interceptor
                .offer(&flow, Box::new(server), req.to_vec())
                .await
        });
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        let _ = client.shutdown().await;
        assert!(matches!(offer.await.unwrap(), Offer::Taken));
        assert!(String::from_utf8_lossy(&resp).contains("pong"));
    }
    let before_cap = engine
        .mitm()
        .query(&concord_common::exchange_query::ExchangeQuery::default())
        .unwrap();
    assert!(before_cap.capturing);
    assert_eq!(before_cap.exchanges.len(), 1);

    let bad_cfg = "\
mixed-port: 0
mitm:
  enable: true
  hostname:
    - example.test
  limits:
    memory-budget: 1024
  modules:
    - name: mod-b
      text: \"[MITM]\\nhostname = %APPEND% b.test\\n\"
rules:
  - MATCH,DIRECT
";
    let base_path = home.path().join("candidate-base.yaml");
    std::fs::write(&base_path, "rules:\n  - MATCH,DIRECT\n").unwrap();
    let err = engine
        .setup(SetupRequest {
            source: crate::ProfileSource::Merged {
                path: base_path.to_str().unwrap().to_string(),
                overlay: bad_cfg.to_string(),
            },
            selected: Default::default(),
            options: CoreOptions {
                test_url: "https://drop.test".to_string(),
                mitm_capture: false,
                mitm_trusted_ca: Some("11:22:33".to_string()),
                ..Default::default()
            },
        })
        .await
        .expect_err(
            "invalid MITM limits must fail apply before writing config.yaml or mutating state",
        );
    assert!(
        matches!(err, crate::error::Failure::InvalidArguments(_)),
        "unexpected error: {err:?}"
    );
    assert_eq!(
        std::fs::read_to_string(home.path().join("config.yaml")).unwrap(),
        good_cfg,
        "rejected base setup must leave prior config.yaml on disk untouched"
    );
    assert_eq!(
        applied_events.0.load(Ordering::SeqCst),
        1,
        "Change::Applied must not be published on rejected MITM limits"
    );
    let mods_after: Vec<String> = engine
        .mitm()
        .module_status()
        .unwrap()
        .into_iter()
        .map(|m| m.name)
        .collect();
    assert_eq!(mods_after, vec!["mod-a".to_string()]);
    let opts_after = engine.shared.options.current.load();
    assert!(opts_after.mitm_capture);
    assert_eq!(opts_after.mitm_trusted_ca.as_deref(), Some("aa:bb:cc"));
    assert_eq!(opts_after.test_url, "https://keep.test");
    assert_eq!(
        engine.mitm().trusted_ca_option().as_deref(),
        Some("aa:bb:cc")
    );
    let after_cap = engine
        .mitm()
        .query(&concord_common::exchange_query::ExchangeQuery::default())
        .unwrap();
    assert!(
        after_cap.capturing,
        "rejected setup must not toggle off active MITM capture"
    );
    assert_eq!(
        after_cap.exchanges.len(),
        1,
        "rejected setup must not clear existing captured exchanges"
    );
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[cfg(feature = "mitm")]
#[tokio::test]
async fn setup_as_succeeds_while_script_slot_busy_and_isolates_interleaved_module_download() {
    let empty_setup = || SetupRequest {
        source: crate::ProfileSource::Working,
        selected: Default::default(),
        options: CoreOptions::default(),
    };
    let home = tempfile::tempdir().unwrap();
    let engine = bare_engine();
    engine
        .init_async(home.path().to_str().unwrap(), 0)
        .await
        .unwrap();

    let res_dir = home.path().join("mitm/resources");
    std::fs::create_dir_all(&res_dir).unwrap();
    std::fs::write(
        res_dir.join("slow.js"),
        "setTimeout(() => $done({ from: 'slow' }), 250);",
    )
    .unwrap();
    std::fs::write(res_dir.join("gen2.js"), "$done({ from: 'gen2' });").unwrap();

    let cfg1 = "\
mixed-port: 0
mitm:
  enable: true
  hostname:
    - example.test
  limits:
    script-concurrency: 1
    script-memory: 16777216
    capture-bytes: 1048576
  script:
    - Slow = type=generic, script-path=slow.js
rules:
  - MATCH,DIRECT
";
    std::fs::write(home.path().join("config.yaml"), cfg1).unwrap();
    engine.setup(empty_setup()).await.unwrap();
    engine.start_listeners().await;

    // Occupy the sole QuickJS script slot with a live running script.
    let slow_run = tokio::spawn({
        let engine = engine.clone();
        async move { engine.mitm().run_script("Slow").await }
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(!slow_run.is_finished());

    // Real Engine::setup_as must succeed immediately while the sole slot is busy, then install
    // Gen2 automatically once the busy script finishes.
    let cfg2 = "\
mixed-port: 0
mitm:
  enable: true
  hostname:
    - example.test
  limits:
    script-concurrency: 1
    script-memory: 16777216
    capture-bytes: 1048576
  script:
    - Gen2 = type=generic, script-path=gen2.js
rules:
  - MATCH,DIRECT
";
    std::fs::write(home.path().join("config.yaml"), cfg2).unwrap();
    let started = std::time::Instant::now();
    engine
        .setup_as(Origin::Host, empty_setup())
        .await
        .expect("setup_as must commit immediately even while script pool is busy");
    assert!(started.elapsed() < Duration::from_millis(180));

    let slow_out = slow_run.await.unwrap().unwrap();
    assert_eq!(slow_out.result, r#"{"from":"slow"}"#);
    let gen2_out = timeout(PATIENCE, async {
        loop {
            if let Ok(out) = engine.mitm().run_script("Gen2").await {
                break out;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("Gen2 script installed automatically after busy slot released");
    assert_eq!(gen2_out.result, r#"{"from":"gen2"}"#);

    // Interleaved old module download vs new profile commit + busy-slot module refresh:
    let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_port = srv.local_addr().unwrap().port();
    let (m1_hit_tx, m1_hit_rx) = tokio::sync::oneshot::channel::<()>();
    let (m1_release_tx, m1_release_rx) = tokio::sync::oneshot::channel::<()>();
    let m2_body = Arc::new(std::sync::Mutex::new(
        "$done({ from: 'mod-v1' });".to_string(),
    ));
    let m2_body_srv = m2_body.clone();
    let srv_task = tokio::spawn(async move {
        let mut m1_hit = Some(m1_hit_tx);
        let mut m1_rel = Some(m1_release_rx);
        loop {
            let Ok((mut sock, _)) = srv.accept().await else {
                break;
            };
            let mut buf = [0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.contains("GET /m1.js") {
                if let Some(tx) = m1_hit.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = m1_rel.take() {
                    let _ = rx.await;
                }
                "$done({ from: 'stale-m1' });".to_string()
            } else {
                concord_common::sync::lock(&m2_body_srv).clone()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let mod_cfg1 = format!(
        "\
mixed-port: 0
mitm:
  enable: true
  limits:
    script-concurrency: 1
    script-memory: 16777216
    capture-bytes: 1048576
  modules:
    - name: m1
      text: \"[Script]\\nM1 = type=generic, script-path=http://127.0.0.1:{srv_port}/m1.js\\n\"
rules:
  - MATCH,DIRECT
"
    );
    std::fs::write(home.path().join("config.yaml"), mod_cfg1).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    timeout(PATIENCE, m1_hit_rx).await.unwrap().unwrap();

    // Commit a new profile while m1's remote download is still in flight.
    let mod_cfg2 = format!(
        "\
mixed-port: 0
mitm:
  enable: true
  limits:
    script-concurrency: 1
    script-memory: 16777216
    capture-bytes: 1048576
  script:
    - Slow = type=generic, script-path=slow.js
  modules:
    - name: m2
      text: \"[Script]\\nM2 = type=generic, script-path=http://127.0.0.1:{srv_port}/m2.js\\n\"
rules:
  - MATCH,DIRECT
"
    );
    std::fs::write(home.path().join("config.yaml"), mod_cfg2).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();

    // Release stale m1 download: it must NOT overwrite gen m2.
    let _ = m1_release_tx.send(());
    let m2_v1 = timeout(PATIENCE, async {
        loop {
            if let Ok(out) = engine.mitm().run_script("M2").await {
                break out;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("M2 installed from current generation");
    assert_eq!(m2_v1.result, r#"{"from":"mod-v1"}"#);
    assert!(
        engine.mitm().run_script("M1").await.is_err(),
        "stale m1 download must never overwrite newer generation"
    );

    // Update remote m2.js while sole slot is busy, fetch module, release slot, and verify v2
    // installs automatically (and repeated fetch of identical content keeps v2 active).
    *concord_common::sync::lock(&m2_body) = "$done({ from: 'mod-v2' });".to_string();
    let hold_slot = tokio::spawn({
        let engine = engine.clone();
        async move { engine.mitm().run_script("Slow").await }
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    engine.mitm().fetch_module(Some("m2".to_string())).unwrap();
    let _ = hold_slot.await.unwrap().unwrap();
    let m2_v2 = timeout(PATIENCE, async {
        loop {
            if let Ok(out) = engine.mitm().run_script("M2").await
                && out.result == r#"{"from":"mod-v2"}"#
            {
                break out;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("refetched module installed automatically after busy slot released");
    assert_eq!(m2_v2.result, r#"{"from":"mod-v2"}"#);

    engine.mitm().fetch_module(Some("m2".to_string())).unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        engine.mitm().run_script("M2").await.unwrap().result,
        r#"{"from":"mod-v2"}"#
    );

    srv_task.abort();
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[cfg(feature = "mitm")]
#[tokio::test]
async fn superseded_module_download_cancels_cleanly_and_leaves_no_side_effects() {
    use concord_common::{CoreEvent, ResourceKind, ResourcePhase};

    struct RecordEvents(std::sync::Mutex<Vec<(String, ResourcePhase)>>);
    impl concord_common::EventSink for RecordEvents {
        fn enabled(&self) -> bool {
            true
        }
        fn publish(&self, event: CoreEvent) {
            if let CoreEvent::Resource(update) = event
                && update.kind == ResourceKind::MitmModule
            {
                concord_common::sync::lock(&self.0).push((update.name.to_string(), update.phase));
            }
        }
    }

    let events = Arc::new(RecordEvents(Default::default()));
    let home = tempfile::tempdir().unwrap();
    let engine = Engine::new(EngineConfig {
        android: false,
        platform: Arc::new(concord_platform::NativePlatform::default()),
        sink: events.clone(),
    });
    engine
        .init_async(home.path().to_str().unwrap(), 0)
        .await
        .unwrap();

    let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = srv.local_addr().unwrap().port();
    let (stale_hit_tx, stale_hit_rx) = tokio::sync::oneshot::channel::<()>();
    let (stale_rel_tx, stale_rel_rx) = tokio::sync::oneshot::channel::<()>();
    let (shared_hit_tx, shared_hit_rx) = tokio::sync::oneshot::channel::<()>();
    let (shared_rel_tx, shared_rel_rx) = tokio::sync::oneshot::channel::<()>();
    let stale_hit = Arc::new(std::sync::Mutex::new(Some(stale_hit_tx)));
    let stale_rel = Arc::new(std::sync::Mutex::new(Some(stale_rel_rx)));
    let shared_hit = Arc::new(std::sync::Mutex::new(Some(shared_hit_tx)));
    let shared_rel = Arc::new(std::sync::Mutex::new(Some(shared_rel_rx)));
    let srv_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = srv.accept().await else {
                break;
            };
            let stale_hit = stale_hit.clone();
            let stale_rel = stale_rel.clone();
            let shared_hit = shared_hit.clone();
            let shared_rel = shared_rel.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("GET /stale.js") {
                    if let Some(tx) = concord_common::sync::lock(&stale_hit).take() {
                        let _ = tx.send(());
                    }
                    let rx = concord_common::sync::lock(&stale_rel).take();
                    if let Some(rx) = rx {
                        let _ = rx.await;
                    }
                    "$done({ from: 'stale' });"
                } else if req.contains("GET /shared.js") {
                    if let Some(tx) = concord_common::sync::lock(&shared_hit).take() {
                        let _ = tx.send(());
                    }
                    let rx = concord_common::sync::lock(&shared_rel).take();
                    if let Some(rx) = rx {
                        let _ = rx.await;
                    }
                    "$done({ from: 'shared-v1' });"
                } else {
                    "$done({ from: 'other' });"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let empty_setup = || SetupRequest {
        source: crate::ProfileSource::Working,
        selected: Default::default(),
        options: CoreOptions::default(),
    };

    // 1. Stale download of /stale.js superseded by /shared.js (gen A) must leave no file,
    //    no index entry, and no Updated/Failed event for mod-stale.
    let stale_url = format!("http://127.0.0.1:{port}/stale.js");
    let shared_url = format!("http://127.0.0.1:{port}/shared.js");
    let cfg_stale = format!(
        "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: mod-stale\n      text: \"[Script]\\nStale = type=generic, script-path={stale_url}\\n\"\nrules:\n  - MATCH,DIRECT\n"
    );
    std::fs::write(home.path().join("config.yaml"), cfg_stale).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    engine.start_listeners().await;
    timeout(PATIENCE, stale_hit_rx).await.unwrap().unwrap();

    // 2. Gen A starts downloading /shared.js; while in flight, Gen B commits with the SAME URL.
    //    Each module refresh owns its own download: Gen A cancels cleanly and Gen B completes.
    let cfg_a = format!(
        "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: mod-old\n      text: \"[Script]\\nSharedOld = type=generic, script-path={shared_url}\\n\"\nrules:\n  - MATCH,DIRECT\n"
    );
    std::fs::write(home.path().join("config.yaml"), cfg_a).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    timeout(PATIENCE, shared_hit_rx).await.unwrap().unwrap();

    let cfg_b = format!(
        "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: mod-new\n      text: \"[Script]\\nSharedNew = type=generic, script-path={shared_url}\\n\"\nrules:\n  - MATCH,DIRECT\n"
    );
    std::fs::write(home.path().join("config.yaml"), cfg_b).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();

    let _ = stale_rel_tx.send(());
    let _ = shared_rel_tx.send(());

    let out = timeout(PATIENCE, async {
        loop {
            if let Ok(out) = engine.mitm().run_script("SharedNew").await {
                break out;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("gen B must install SharedNew cleanly");
    assert_eq!(out.result, r#"{"from":"shared-v1"}"#);

    let index_path = home.path().join("mitm/module-resources.json");
    let (index_text, index_json) = timeout(PATIENCE, async {
        loop {
            if let Ok(text) = std::fs::read_to_string(&index_path)
                && let Ok(json) = serde_json::from_str::<serde_json::Value>(&text)
                && json["urls"].get(&shared_url).is_some()
            {
                break (text, json);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("module-resources.json persisted");
    assert_eq!(index_json["version"], 2);
    assert!(
        index_json["urls"].get(&stale_url).is_none(),
        "stale download must never be recorded in module-resources.json: {index_text}"
    );
    let shared_file = index_json["urls"][&shared_url]["file"]
        .as_str()
        .expect("shared URL recorded in index");
    let expected_shared =
        concord_config::mitm::modules::stored_name(&shared_url, b"$done({ from: 'shared-v1' });");
    let stale_file =
        concord_config::mitm::modules::stored_name(&stale_url, b"$done({ from: 'stale' });");
    assert_eq!(shared_file, expected_shared);
    assert!(
        home.path()
            .join("mitm/resources/managed")
            .join(shared_file)
            .is_file()
    );
    assert!(
        !home
            .path()
            .join("mitm/resources/managed")
            .join(&stale_file)
            .exists(),
        "stale download must never materialize in mitm/resources/managed"
    );

    let phases_of = |name: &str| -> Vec<ResourcePhase> {
        concord_common::sync::lock(&events.0)
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, p)| p.clone())
            .collect()
    };
    assert!(
        !phases_of("mod-stale")
            .iter()
            .any(|p| matches!(p, ResourcePhase::Updated | ResourcePhase::Failed(_))),
        "stale module must not emit Updated/Failed: {:?}",
        phases_of("mod-stale")
    );
    assert!(
        !phases_of("mod-old")
            .iter()
            .any(|p| matches!(p, ResourcePhase::Updated | ResourcePhase::Failed(_))),
        "superseded module must not emit Updated/Failed: {:?}",
        phases_of("mod-old")
    );
    assert_eq!(
        phases_of("mod-new"),
        vec![ResourcePhase::Updating, ResourcePhase::Updated]
    );

    // Repeated refetch of identical content reports Unchanged and keeps SharedNew active.
    engine
        .mitm()
        .fetch_module(Some("mod-new".to_string()))
        .unwrap();
    timeout(PATIENCE, async {
        while phases_of("mod-new").len() < 4 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("identical refetch finished");
    assert_eq!(
        &phases_of("mod-new")[2..4],
        &[ResourcePhase::Updating, ResourcePhase::Unchanged]
    );
    assert_eq!(
        engine.mitm().run_script("SharedNew").await.unwrap().result,
        r#"{"from":"shared-v1"}"#
    );

    srv_task.abort();
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[cfg(feature = "mitm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mitm_cross_gen_compose_window_recomputes_when_old_download_commits_before_new_profile() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (hit_tx, hit_rx) = tokio::sync::oneshot::channel::<()>();
    let (rel_tx, rel_rx) = tokio::sync::oneshot::channel::<()>();
    let hit_tx = Arc::new(std::sync::Mutex::new(Some(hit_tx)));
    let rel_rx = Arc::new(std::sync::Mutex::new(Some(rel_rx)));
    let http_hits = Arc::new(AtomicUsize::new(0));
    let srv_task = tokio::spawn({
        let http_hits = Arc::clone(&http_hits);
        async move {
            let body = b"$done({ from: 'cross-v1' });";
            for _ in 0..2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                http_hits.fetch_add(1, Ordering::SeqCst);
                let hit_tx = hit_tx.clone();
                let rel_rx = rel_rx.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let tx = concord_common::sync::lock(&hit_tx).take();
                    if let Some(tx) = tx {
                        let _ = tx.send(());
                    }
                    let rx = concord_common::sync::lock(&rel_rx).take();
                    if let Some(rx) = rx {
                        let _ = rx.await;
                    }
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(reply.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                    let _ = sock.shutdown().await;
                });
            }
        }
    });

    let home = tempfile::tempdir().unwrap();
    let engine = bare_engine();
    engine.init(home.path().to_str().unwrap(), 0).unwrap();
    let empty_setup = || SetupRequest {
        source: crate::ProfileSource::Working,
        selected: Default::default(),
        options: CoreOptions::default(),
    };
    let url = format!("http://127.0.0.1:{port}/cross.js");

    // Gen A begins downloading /cross.js and pauses at our HTTP origin.
    let cfg_a = format!(
        "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: mod-a\n      text: \"[Script]\\nOldScript = type=generic, script-path={url}\\n\"\nrules:\n  - MATCH,DIRECT\n"
    );
    std::fs::write(home.path().join("config.yaml"), cfg_a).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    engine.start_listeners().await;
    timeout(PATIENCE, hit_rx).await.unwrap().unwrap();

    // Stage Gen B via production `prepare_apply` while /cross.js is STILL absent from the index,
    // capturing `candidate_rev == 0` with NewScript unresolved.
    let store = engine.mitm().resource_store().unwrap();
    assert_eq!(store.stored(&url), None);
    let cfg_b = format!(
        "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: mod-b\n      text: \"[Script]\\nNewScript = type=generic, script-path={url}\\n\"\nrules:\n  - MATCH,DIRECT\n"
    );
    std::fs::write(home.path().join("config.yaml"), cfg_b).unwrap();
    let home_dir = engine.home().unwrap();
    let (profile_b, limits_b, _) = crate::apply::load_profile_checked(
        &engine.shared,
        &home_dir,
        crate::ProfileSource::Working,
        |s| engine.mitm().resolve_limits(s),
    )
    .await
    .unwrap()
    .unwrap();
    let term_b = engine.mitm().snapshot_active().unwrap();
    let trust_b = engine.mitm().current_mitm().unwrap().current_trust();
    let prep_b = engine
        .mitm()
        .prepare_apply(
            term_b,
            &profile_b.mitm,
            profile_b.modules,
            limits_b,
            trust_b,
            engine.shared.proxy_tasks.tasks(),
        )
        .await
        .unwrap();

    // Release Gen A's download BEFORE Gen B persists/commits: Gen A commits /cross.js and advances
    // `index_rev > candidate_rev`.
    let _ = rel_tx.send(());
    timeout(PATIENCE, async {
        while store.stored(&url).is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("Gen A committed /cross.js to ResourceStore index before Gen B committed");
    assert_eq!(http_hits.load(Ordering::SeqCst), 1);

    // Commit staged Gen B: `persist_profile_candidate` detects `index_rev > candidate_rev` and
    // `finish_post_commit` triggers same-gen recompose without any second HTTP fetch.
    let _apply = engine.mitm().lock_apply_owned().await;
    let publish = engine.mitm().lock_publish_for(&prep_b).await;
    let persisted = engine
        .mitm()
        .persist_prepared(prep_b, publish)
        .await
        .unwrap();
    let post = engine.mitm().commit_apply_locked(persisted);
    drop(_apply);
    engine.mitm().finish_post_commit(post).await;

    let out = timeout(PATIENCE, async {
        loop {
            if let Ok(out) = engine.mitm().run_script("NewScript").await {
                break out;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("Gen B recomposed and installed NewScript after cross-gen index advance");
    assert_eq!(out.result, r#"{"from":"cross-v1"}"#);
    assert_eq!(
        http_hits.load(Ordering::SeqCst),
        1,
        "Gen B must install NewScript via index_rev > candidate_rev recompose, not a second fetch"
    );
    assert!(
        engine.mitm().run_script("OldScript").await.is_err(),
        "new profile must never run old profile's module script"
    );

    let statuses = engine.mitm().module_status().unwrap();
    assert_eq!(statuses.len(), 1);
    assert_eq!(
        statuses[0].resources[0].state,
        crate::engine::mitm::ResourceState::Ok
    );

    // Manual refetch of identical content keeps NewScript active.
    engine.mitm().fetch_module(Some("mod-b".into())).unwrap();
    assert_eq!(
        engine.mitm().run_script("NewScript").await.unwrap().result,
        r#"{"from":"cross-v1"}"#
    );

    srv_task.abort();
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[cfg(feature = "mitm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mitm_same_gen_out_of_order_refresh_and_post_shutdown_refresh_do_not_regress() {
    use concord_config::mitm::modules::stored_name;
    use concord_mitm::PrepareTarget;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let body = Arc::new(std::sync::Mutex::new(b"$done({ v: 1 });".to_vec()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_task = tokio::spawn({
        let body = body.clone();
        async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let payload = concord_common::sync::lock(&body).clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = sock.write_all(reply.as_bytes()).await;
                    let _ = sock.write_all(&payload).await;
                    let _ = sock.shutdown().await;
                });
            }
        }
    });

    let home = tempfile::tempdir().unwrap();
    let engine = bare_engine();
    engine.init(home.path().to_str().unwrap(), 0).unwrap();
    let empty_setup = || SetupRequest {
        source: crate::ProfileSource::Working,
        selected: Default::default(),
        options: CoreOptions::default(),
    };
    let url = format!("http://127.0.0.1:{port}/ver.js");
    let cfg = format!(
        "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: mod-ver\n      text: \"[Script]\\nVer = type=generic, script-path={url}\\n\"\nrules:\n  - MATCH,DIRECT\n"
    );
    std::fs::write(home.path().join("config.yaml"), cfg).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    engine.start_listeners().await;

    let out1 = timeout(PATIENCE, async {
        loop {
            if let Ok(out) = engine.mitm().run_script("Ver").await {
                break out;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("v1 installed");
    assert_eq!(out1.result, r#"{"v":1}"#);

    let store = engine.mitm().resource_store().unwrap();
    let mitm = engine.mitm().current_mitm().unwrap();
    let (generation, applied) = store.applied().unwrap();

    // 1. Hold apply_gate while v2 publishes to index, prepare a real v2 candidate via production
    //    `snapshot_for_refresh` + `mitm.prepare`, then publish & install v3, then deliver the
    //    stale prepared v2 candidate to `commit_refresh`: must NOT regress v3 back to v2.
    let apply_guard = engine.mitm().lock_apply_owned().await;
    let v2_body = b"$done({ v: 2 });";
    *concord_common::sync::lock(&body) = v2_body.to_vec();
    let v2_expected = format!("managed/{}", stored_name(&url, v2_body));
    engine.mitm().fetch_module(Some("mod-ver".into())).unwrap();
    timeout(PATIENCE, async {
        while store.stored(&url).as_deref() != Some(v2_expected.as_str()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("v2 published to index");
    let snap_v2 = store.snapshot_for_refresh(generation, &applied).unwrap();
    let prep_v2 = mitm
        .prepare(
            PrepareTarget::from_def(
                snap_v2.composed,
                applied.limits,
                Arc::clone(&applied.trust),
                Arc::clone(&snap_v2.pin),
                snap_v2.inline_files,
            ),
            &applied.tasks,
        )
        .await
        .unwrap();

    let v3_body = b"$done({ v: 3 });";
    *concord_common::sync::lock(&body) = v3_body.to_vec();
    let v3_expected = format!("managed/{}", stored_name(&url, v3_body));
    engine.mitm().fetch_module(Some("mod-ver".into())).unwrap();
    timeout(PATIENCE, async {
        while store.stored(&url).as_deref() != Some(v3_expected.as_str()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("v3 published to index");
    drop(apply_guard);

    timeout(PATIENCE, async {
        loop {
            if let Ok(out) = engine.mitm().run_script("Ver").await
                && out.result == r#"{"v":3}"#
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("v3 installed");

    // Deliver stale prepared v2 candidate after v3 is already installed.
    store.commit_refresh(
        &mitm,
        generation,
        snap_v2.rev,
        prep_v2,
        snap_v2.pin,
        applied.tasks.clone(),
    );
    assert_eq!(
        engine.mitm().run_script("Ver").await.unwrap().result,
        r#"{"v":3}"#,
        "stale same-gen prepared v2 candidate must not overwrite newer installed v3"
    );

    // 2. Prepare a real v4 candidate BEFORE shutdown, shut down the engine, then deliver prepared
    //    v4 to `commit_refresh`: must NOT reinstall a live MITM engine.
    let apply_guard = engine.mitm().lock_apply_owned().await;
    let v4_body = b"$done({ v: 4 });";
    *concord_common::sync::lock(&body) = v4_body.to_vec();
    let v4_expected = format!("managed/{}", stored_name(&url, v4_body));
    engine.mitm().fetch_module(Some("mod-ver".into())).unwrap();
    timeout(PATIENCE, async {
        while store.stored(&url).as_deref() != Some(v4_expected.as_str()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("v4 published to index");
    let snap_v4 = store.snapshot_for_refresh(generation, &applied).unwrap();
    let prep_v4 = mitm
        .prepare(
            PrepareTarget::from_def(
                snap_v4.composed,
                applied.limits,
                Arc::clone(&applied.trust),
                Arc::clone(&snap_v4.pin),
                snap_v4.inline_files,
            ),
            &applied.tasks,
        )
        .await
        .unwrap();
    drop(apply_guard);

    let mitm_before_sd = engine.mitm().current_mitm().unwrap();
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
    assert!(
        !store.has_active_gen() && store.is_closed_for_test(),
        "shutdown must close ResourceStore"
    );
    store.commit_refresh(
        &mitm_before_sd,
        generation,
        snap_v4.rev,
        prep_v4,
        snap_v4.pin,
        applied.tasks.clone(),
    );
    assert!(
        mitm_before_sd.run_script("Ver").await.is_err(),
        "prepared refresh delivered after shutdown must not reinstall a live MITM engine"
    );
    srv_task.abort();
}

#[cfg(feature = "mitm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mitm_large_map_local_file_stays_pinned_while_old_engine_serves_across_reload() {
    use concord_common::intercept::{InterceptFlow, Offer};
    use concord_common::{Address, ConnTiming, FlowMeta, InboundInfo, InboundKind, Network};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let make_flow = |src_port: u16| -> InterceptFlow {
        let meta = FlowMeta {
            dscp: 0,
            network: Network::Tcp,
            inbound: InboundInfo::new(InboundKind::Http),
            src: SocketAddr::from((Ipv4Addr::LOCALHOST, src_port)),
            dst: Address::new("example.test", 80),
        };
        InterceptFlow {
            meta,
            host: Some(concord_common::Host::from("example.test")),
            sniffed: false,
            dst_ip: None,
            port: 80,
            timing: ConnTiming::start(),
            dns_queries: Vec::new(),
        }
    };
    let empty_setup = || SetupRequest {
        source: crate::ProfileSource::Working,
        selected: Default::default(),
        options: CoreOptions::default(),
    };

    // 48 KiB (> LOCAL_PIECE = 32 KiB) so map-local reads from disk at answer time.
    let big_payload: Vec<u8> = (0..(48 * 1024)).map(|i| b'a' + (i % 26) as u8).collect();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_task = tokio::spawn({
        let big_payload = big_payload.clone();
        async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    big_payload.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
                let _ = sock.write_all(&big_payload).await;
                let _ = sock.shutdown().await;
            }
        }
    });

    let home = tempfile::tempdir().unwrap();
    let engine = bare_engine();
    engine.init(home.path().to_str().unwrap(), 0).unwrap();
    let big_url = format!("http://127.0.0.1:{port}/big.bin");
    let cfg_with_big = format!(
        "mixed-port: 0\nmitm:\n  enable: true\n  hostname:\n    - example.test\n  modules:\n    - name: mod-big\n      text: \"[Map Local]\\n^http://example\\\\.test/big data={big_url}\\n\"\nrules:\n  - MATCH,DIRECT\n"
    );
    std::fs::write(home.path().join("config.yaml"), cfg_with_big).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    engine.start_listeners().await;

    let store = engine.mitm().resource_store().unwrap();
    let big_file = timeout(PATIENCE, async {
        loop {
            if let Some(file) = store.stored(&big_url) {
                break file;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("large map-local file downloaded");
    let big_disk = home.path().join("mitm/resources").join(&big_file);
    assert!(big_disk.is_file());

    // Wait until the recomposed engine has installed the map-local rule.
    timeout(PATIENCE, async {
        loop {
            let (mut c, m) = tokio::io::duplex(64 * 1024);
            let req = b"GET /big HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n";
            let flow = make_flow(12345);
            let interceptor = engine.mitm().interceptor().unwrap();
            let offer_task =
                tokio::spawn(
                    async move { interceptor.offer(&flow, Box::new(m), req.to_vec()).await },
                );
            let mut wire = Vec::new();
            let _ = c.read_to_end(&mut wire).await;
            if matches!(offer_task.await.unwrap(), Offer::Taken)
                && wire.starts_with(b"HTTP/1.1 200 ")
                && wire.ends_with(&big_payload)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("map-local rule active and serving 48 KiB file");

    // Start an in-flight request over a small 1 KiB duplex pipe so the old engine stays alive
    // mid-stream while we reload to a profile that removes mod-big and evicts big_file.
    let (mut client, mitm_side) = tokio::io::duplex(1024);
    let req = b"GET /big HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n";
    let flow = make_flow(12346);
    let interceptor = engine.mitm().interceptor().unwrap();
    let offer_task = tokio::spawn(async move {
        interceptor
            .offer(&flow, Box::new(mitm_side), req.to_vec())
            .await
    });
    let mut first_chunk = vec![0u8; 256];
    timeout(PATIENCE, client.read_exact(&mut first_chunk))
        .await
        .unwrap()
        .unwrap();
    assert!(first_chunk.starts_with(b"HTTP/1.1 200 "));

    // Reload removing mod-big: index evicts big_url, but SnapshotPin keeps big_file on disk.
    let cfg_empty =
        "mixed-port: 0\nmitm:\n  enable: true\n  modules: []\nrules:\n  - MATCH,DIRECT\n";
    std::fs::write(home.path().join("config.yaml"), cfg_empty).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    timeout(PATIENCE, async {
        while store.stored(&big_url).is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("index evicted big_url on reload");
    assert!(
        big_disk.is_file(),
        "large map-local file must stay on disk while in-flight request holds old engine pin"
    );

    // Finish draining the 48 KiB response from the old engine without 502 or truncation.
    let mut rest = Vec::new();
    timeout(PATIENCE, client.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    let mut full = first_chunk;
    full.extend_from_slice(&rest);
    let split = full.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    assert_eq!(&full[split + 4..], big_payload.as_slice());
    drop(client);
    assert!(matches!(
        timeout(PATIENCE, offer_task).await.unwrap().unwrap(),
        Offer::Taken
    ));

    // Once the old engine finishes and releases its SnapshotPin, pin_count drops to 0 WITHOUT
    // triggering a pin-drop sweep; the next successful open() sweeps the unpinned file cleanly.
    let bare_big = big_file.strip_prefix("managed/").unwrap_or(&big_file);
    timeout(PATIENCE, async {
        while store.pin_count(bare_big) > 0 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("old engine dropped SnapshotPin");
    assert!(
        big_disk.is_file(),
        "dropping last SnapshotPin must not trigger filesystem sweep"
    );

    srv_task.abort();
    drop(store);
    timeout(PATIENCE, engine.shutdown()).await.unwrap();

    // Reopening the home sweeps the unreferenced & unpinned managed file cleanly.
    let engine2 = bare_engine();
    engine2.init(home.path().to_str().unwrap(), 0).unwrap();
    assert!(
        !big_disk.exists(),
        "reopen sweep must unlink unreferenced unpinned managed file"
    );
    timeout(PATIENCE, engine2.shutdown()).await.unwrap();
}

#[cfg(feature = "mitm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ordered_events_preserves_fifo_across_mitm_callback_apply_and_select_and_drops_stale_gen() {
    use concord_common::{Change, CoreEvent, ResourceKind, ResourcePhase};

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Seen {
        Resource(String, ResourcePhase),
        State(u64, Change),
    }

    struct Sink {
        seen: std::sync::Mutex<Vec<Seen>>,
        on_first_resource: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }
    impl concord_common::EventSink for Sink {
        fn enabled(&self) -> bool {
            true
        }
        fn publish(&self, event: CoreEvent) {
            match event {
                CoreEvent::Resource(u) if u.kind == ResourceKind::MitmModule => {
                    let cb = concord_common::sync::lock(&self.on_first_resource).take();
                    concord_common::sync::lock(&self.seen)
                        .push(Seen::Resource(u.name.to_string(), u.phase));
                    if let Some(cb) = cb {
                        cb();
                    }
                }
                CoreEvent::State(s) => {
                    concord_common::sync::lock(&self.seen).push(Seen::State(s.seq, s.change));
                }
                _ => {}
            }
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (hit_tx, hit_rx) = tokio::sync::oneshot::channel::<()>();
    let (rel_tx, rel_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = hit_tx.send(());
            let _ = rel_rx.await;
            let resp =
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\n$done({});";
            let _ = sock.write_all(resp).await;
        }
    });

    let sink = Arc::new(Sink {
        seen: Default::default(),
        on_first_resource: Default::default(),
    });
    let home = tempfile::tempdir().unwrap();
    let engine = Engine::new(EngineConfig {
        android: false,
        platform: Arc::new(concord_platform::NativePlatform::default()),
        sink: sink.clone(),
    });
    engine.init(home.path().to_str().unwrap(), 0).unwrap();

    let empty_setup = || SetupRequest {
        source: crate::ProfileSource::Working,
        selected: Default::default(),
        options: CoreOptions::default(),
    };
    let url = format!("http://127.0.0.1:{port}/slow.js");
    let cfg1 = format!(
        "mixed-port: 0\n\
         proxy-groups:\n  - {{name: G, type: select, proxies: [DIRECT, REJECT]}}\n\
         mitm:\n  enable: true\n  modules:\n    - name: m1\n      text: \"[Script]\\nS = type=generic, script-path={url}\\n\"\n\
         rules:\n  - MATCH,G\n"
    );
    let cfg2 = "\
mixed-port: 0
proxy-groups:
  - {name: G, type: select, proxies: [DIRECT, REJECT]}
mitm:
  enable: true
  modules: []
rules:
  - MATCH,G
";

    // Pause the EventSink callback on gen-1 Updating (test-owned barrier, no production hook),
    // advance to gen 2 via setup + select while gen-1 download is still in flight, then release:
    // FIFO order [Updating, Applied(2), Selected(3)] holds, reentrant engine calls do not deadlock,
    // and gen-1's late download never enqueues a stale terminal Updated/Failed event.
    let (cb_in_tx, cb_in_rx) = tokio::sync::oneshot::channel();
    let (cb_rel_tx, cb_rel_rx) = std::sync::mpsc::channel();
    let reentrant_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let engine_cb = engine.clone();
        let reentrant_done = reentrant_done.clone();
        *concord_common::sync::lock(&sink.on_first_resource) = Some(Box::new(move || {
            let _ = cb_in_tx.send(());
            let _ = cb_rel_rx.recv();
            engine_cb.update_system_dns("1.1.1.1".to_string());
            reentrant_done.store(true, Ordering::SeqCst);
        }));
    }

    std::fs::write(home.path().join("config.yaml"), &cfg1).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    timeout(PATIENCE, cb_in_rx).await.unwrap().unwrap();
    timeout(PATIENCE, hit_rx).await.unwrap().unwrap();

    std::fs::write(home.path().join("config.yaml"), cfg2).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    engine.select("G", "REJECT").await.unwrap();
    let _ = rel_tx.send(());
    let _ = cb_rel_tx.send(());
    timeout(PATIENCE, async {
        while !concord_common::sync::lock(&sink.seen)
            .iter()
            .any(|s| matches!(s, Seen::State(3, Change::Selected { .. })))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("OrderedEvents delivered Applied(2) and Selected(3)");
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(reentrant_done.load(Ordering::SeqCst));

    let log = concord_common::sync::lock(&sink.seen).clone();
    let idx_res = log
        .iter()
        .position(|s| matches!(s, Seen::Resource(n, ResourcePhase::Updating) if n == "m1"))
        .expect("Updating callback delivered");
    let idx_applied = log
        .iter()
        .position(|s| matches!(s, Seen::State(2, Change::Applied)))
        .expect("Applied(2) delivered");
    let idx_selected = log
        .iter()
        .position(|s| matches!(s, Seen::State(3, Change::Selected { .. })))
        .expect("Selected(3) delivered");
    assert!(
        idx_res < idx_applied && idx_applied < idx_selected,
        "exact FIFO order [resource Updating, Applied(2), Selected(3)] violated: {log:?}"
    );
    assert!(
        !log.iter().any(|s| matches!(
            s,
            Seen::Resource(n, ResourcePhase::Updated | ResourcePhase::Failed(_)) if n == "m1"
        )),
        "stale gen-1 tail resource events must not be enqueued after profile switch: {log:?}"
    );

    srv_task.abort();
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[tokio::test]
async fn ordered_events_delivers_sequenced_state_changes_without_mitm_feature() {
    use concord_common::{Change, CoreEvent};

    struct StateSink(std::sync::Mutex<Vec<(u64, Change)>>);
    impl concord_common::EventSink for StateSink {
        fn enabled(&self) -> bool {
            true
        }
        fn publish(&self, event: CoreEvent) {
            if let CoreEvent::State(s) = event {
                concord_common::sync::lock(&self.0).push((s.seq, s.change));
            }
        }
    }

    let sink = Arc::new(StateSink(Default::default()));
    let home = tempfile::tempdir().unwrap();
    let engine = Engine::new(EngineConfig {
        android: false,
        platform: Arc::new(concord_platform::NativePlatform::default()),
        sink: sink.clone(),
    });
    engine
        .init_async(home.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    let cfg = "\
mixed-port: 0
proxy-groups:
  - {name: G, type: select, proxies: [DIRECT, REJECT]}
rules:
  - MATCH,G
";
    std::fs::write(home.path().join("config.yaml"), cfg).unwrap();
    apply(&engine).await;
    engine.select("G", "REJECT").await.unwrap();
    timeout(PATIENCE, async {
        while concord_common::sync::lock(&sink.0).len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("OrderedEvents delivered Applied then Selected");
    assert_eq!(
        *concord_common::sync::lock(&sink.0),
        vec![
            (1, Change::Applied),
            (
                2,
                Change::Selected {
                    group: "G".into(),
                    proxy: "REJECT".into(),
                }
            ),
        ]
    );
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[cfg(feature = "mitm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_profile_adopt_under_apply_gate_host_source_chain_and_reopen_lease() {
    use std::error::Error as _;

    let home = tempfile::tempdir().unwrap();
    let engine = bare_engine();
    engine.init(home.path().to_str().unwrap(), 0).unwrap();
    let empty_setup = || SetupRequest {
        source: crate::ProfileSource::Working,
        selected: Default::default(),
        options: CoreOptions::default(),
    };

    // 1. Host-entry `module_status()` preserves typed ResourceError -> FetchError -> BudgetExceeded
    //    source chain across a real HTTP module download exceeding DEFAULT_RESOURCE_LIMIT.
    let limit = concord_common::budget::DEFAULT_RESOURCE_LIMIT;
    let total = limit + 1;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_port = listener.local_addr().unwrap().port();
    let srv_task = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let head =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n");
            if sock.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            let chunk = vec![b'A'; 64 * 1024];
            let mut left = total;
            while left > 0 {
                let take = usize::try_from(left.min(chunk.len() as u64)).unwrap();
                if sock.write_all(&chunk[..take]).await.is_err() {
                    break;
                }
                left -= take as u64;
            }
        }
    });
    let store = engine.mitm().resource_store().unwrap();
    let over_url = format!("http://127.0.0.1:{srv_port}/oversized.js");
    let cfg_fail = format!(
        "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: m-fail\n      text: \"[Script]\\nF = type=generic, script-path={over_url}\\n\"\nrules:\n  - MATCH,DIRECT\n"
    );
    std::fs::write(home.path().join("config.yaml"), cfg_fail).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    let failure = timeout(PATIENCE, async {
        loop {
            let status = engine.mitm().module_status().unwrap();
            if let Some(err) = status[0].resources[0].error.clone() {
                break err;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("host module_status reported budget-exceeded download");
    srv_task.abort();
    assert!(!failure.detail.is_empty());
    let src_res = failure
        .source()
        .expect("host FetchFailure must expose ResourceError as source");
    assert!(src_res.is::<crate::error::ResourceError>());
    let src_fetch = src_res
        .source()
        .expect("ResourceError::Fetch must expose FetchError as source");
    assert!(src_fetch.is::<concord_group::FetchError>());
    let src_budget = src_fetch
        .source()
        .expect("FetchError must preserve BudgetExceeded as source");
    let budget = src_budget
        .downcast_ref::<concord_common::budget::BudgetExceeded>()
        .expect("leaf source must downcast to concord_common::budget::BudgetExceeded");
    assert_eq!(budget.limit, limit);
    assert!(
        budget.attempted > limit,
        "unexpected attempted bytes: {budget:?}"
    );
    assert!(failure.to_string().contains("length limit exceeded"));
    let wire = serde_json::to_value(&failure).unwrap();
    assert_eq!(wire["reason"], "other");
    assert!(wire.get("source").is_none());

    // 2a. Cancel setup while waiting on publish_gate -> old Applied & runtime stay completely intact.
    let held_gate = store.publish_gate.clone().lock_owned().await;
    let cfg_gate_cancel = "\
mixed-port: 0
mitm:
  enable: true
  modules: []
rules:
  - MATCH,DIRECT
";
    std::fs::write(home.path().join("config.yaml"), cfg_gate_cancel).unwrap();
    let waiting_setup = tokio::spawn({
        let e = engine.clone();
        async move { e.setup_as(Origin::Host, empty_setup()).await }
    });
    tokio::time::sleep(Duration::from_millis(35)).await;
    assert!(
        !waiting_setup.is_finished(),
        "setup must wait on publish_gate before taking old Applied"
    );
    waiting_setup.abort();
    let _ = waiting_setup.await;
    drop(held_gate);
    assert_eq!(
        engine.mitm().module_status().unwrap()[0].name,
        "m-fail",
        "cancelling setup while waiting on publish_gate must preserve old Applied intact"
    );

    // 2b. Cancel setup with adopt_resources while publish_gate is held -> old profile stays intact
    //     with zero adopted index entry; dropping a staged prepare_apply before persist/commit also
    //     preserves old profile intact; subsequent setup installs adopted script cleanly.
    std::fs::create_dir_all(home.path().join("mitm/resources")).unwrap();
    std::fs::write(
        home.path().join("mitm/resources/adopted.js"),
        "$done({ adopted: true });",
    )
    .unwrap();
    let adopt_url = "https://adopt.test/a.js";
    let cfg_adopt = format!(
        "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: m-adopt\n      adopt-resources:\n        '{adopt_url}': adopted.js\n      text: \"[Script]\\nAd = type=generic, script-path={adopt_url}\\n\"\nrules:\n  - MATCH,DIRECT\n"
    );
    std::fs::write(home.path().join("config.yaml"), &cfg_adopt).unwrap();
    let held_adopt_gate = store.publish_gate.clone().lock_owned().await;
    let cancelled_adopt = tokio::spawn({
        let e = engine.clone();
        async move { e.setup_as(Origin::Host, empty_setup()).await }
    });
    timeout(PATIENCE, async {
        while engine.state.try_lock().is_ok() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("cancelled adopt setup entered Engine.state");
    assert!(!cancelled_adopt.is_finished());
    cancelled_adopt.abort();
    let _ = cancelled_adopt.await;
    drop(held_adopt_gate);
    assert_eq!(engine.mitm().module_status().unwrap()[0].name, "m-fail");
    assert_eq!(store.stored(adopt_url), None);

    // Stage adopt via production `prepare_apply` and drop before persist/commit -> old profile
    // and index remain intact; full setup then succeeds.
    let home_dir = engine.home().unwrap();
    let (prof_adopt, lim_adopt, _) = crate::apply::load_profile_checked(
        &engine.shared,
        &home_dir,
        crate::ProfileSource::Working,
        |s| engine.mitm().resolve_limits(s),
    )
    .await
    .unwrap()
    .unwrap();
    let staged_adopt = engine
        .mitm()
        .prepare_apply(
            engine.mitm().snapshot_active().unwrap(),
            &prof_adopt.mitm,
            prof_adopt.modules,
            lim_adopt,
            engine.mitm().current_mitm().unwrap().current_trust(),
            engine.shared.proxy_tasks.tasks(),
        )
        .await
        .unwrap();
    drop(staged_adopt);
    assert_eq!(engine.mitm().module_status().unwrap()[0].name, "m-fail");
    assert_eq!(store.stored(adopt_url), None);

    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    assert_eq!(
        engine.mitm().run_script("Ad").await.unwrap().result,
        r#"{"adopted":true}"#
    );

    let adopt_url2 = "https://adopt.test/b.js";
    let cfg_adopt2 = format!(
        "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: m-adopt-2\n      adopt-resources:\n        '{adopt_url2}': adopted2.js\n      text: \"[Script]\\nAd2 = type=generic, script-path={adopt_url2}\\n\"\nrules:\n  - MATCH,DIRECT\n"
    );
    std::fs::write(
        home.path().join("mitm/resources/adopted2.js"),
        "$done({ adopted: 2 });",
    )
    .unwrap();
    std::fs::write(home.path().join("config.yaml"), &cfg_adopt2).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    assert_eq!(
        engine.mitm().run_script("Ad2").await.unwrap().result,
        r#"{"adopted":2}"#
    );

    // 4. Switch from active home A to busy home B fails cleanly on real DIR_LEASE_WAIT leaving A
    //    intact; switching to free home B closes old store A so old generation is immediately revoked.
    let busy_home = tempfile::tempdir().unwrap();
    let other_engine = bare_engine();
    other_engine
        .init(busy_home.path().to_str().unwrap(), 0)
        .unwrap();
    let switch_err = engine
        .init(busy_home.path().to_str().unwrap(), 77)
        .expect_err("switching to busy home B must fail on DirLease");
    assert!(
        switch_err.to_string().contains("lease") || switch_err.to_string().contains("busy"),
        "unexpected switch error: {switch_err}"
    );
    assert_eq!(
        engine.sdk_version(),
        0,
        "failed switch must not mutate sdk_version"
    );
    assert_eq!(
        engine.home().unwrap().root(),
        home.path(),
        "failed switch must preserve active home A"
    );
    assert_eq!(
        engine.mitm().module_status().unwrap()[0].name,
        "m-adopt-2",
        "failed switch must preserve active MITM state on home A"
    );
    timeout(PATIENCE, other_engine.shutdown()).await.unwrap();

    // Now B is free: holding A's publish_gate makes home switch A -> B wait until it clears,
    // then closes A before publishing B.
    let old_store_a = engine.mitm().resource_store().unwrap();
    let held_a = old_store_a.publish_gate.clone().lock_owned().await;
    let switch_engine = Arc::clone(&engine);
    let busy_path = busy_home.path().to_str().unwrap().to_string();
    let switch_task = tokio::task::spawn_blocking(move || switch_engine.init(&busy_path, 42));
    timeout(PATIENCE, async {
        while engine.pressure.phase_kind() == crate::oom::PhaseKind::Open(0) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("home switch A -> B entered switch task");
    assert!(
        !switch_task.is_finished(),
        "home switch A -> B must wait for A's active publish_gate holder"
    );
    drop(held_a);
    timeout(PATIENCE, switch_task)
        .await
        .unwrap()
        .unwrap()
        .expect("switch to free home B must succeed once A's publish_gate clears");
    assert!(
        !old_store_a.has_active_gen(),
        "switching home A -> B must close old store A"
    );
    drop(old_store_a);
    drop(store);
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[cfg(feature = "mitm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mitm_reopen_while_external_pin_held_fails_on_lease_then_succeeds_after_drop() {
    let empty_setup = || SetupRequest {
        source: crate::ProfileSource::Working,
        selected: Default::default(),
        options: CoreOptions::default(),
    };
    let busy_home = tempfile::tempdir().unwrap();
    let engine = bare_engine();
    engine.init(busy_home.path().to_str().unwrap(), 0).unwrap();
    let adopt_url = "https://adopt.test/pin.js";
    let cfg_adopt = format!(
        "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: m-pin\n      adopt-resources:\n        '{adopt_url}': pin.js\n      text: \"[Script]\\nPin = type=generic, script-path={adopt_url}\\n\"\nrules:\n  - MATCH,DIRECT\n"
    );
    std::fs::write(busy_home.path().join("config.yaml"), &cfg_adopt).unwrap();
    std::fs::create_dir_all(busy_home.path().join("mitm/resources")).unwrap();
    std::fs::write(
        busy_home.path().join("mitm/resources/pin.js"),
        "$done({ pinned: true });",
    )
    .unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    let store_b = engine.mitm().resource_store().unwrap();
    let adopt_rel = store_b.stored(adopt_url).expect("adopted file stored");
    let adopt_bare = adopt_rel.strip_prefix("managed/").unwrap_or(&adopt_rel);
    let held_pin = store_b.hold_pin_for_test(adopt_bare.to_string());
    drop(store_b);
    timeout(PATIENCE, engine.shutdown()).await.unwrap();

    let err = engine
        .init(busy_home.path().to_str().unwrap(), 0)
        .expect_err("init must propagate real DirLease timeout while external SnapshotPin is held");
    assert!(
        err.to_string().contains("lease") || err.to_string().contains("busy"),
        "unexpected init error: {err}"
    );
    assert!(
        engine.mitm().current_home().is_none(),
        "failed init must not partially install MitmService"
    );

    drop(held_pin);
    engine
        .init(busy_home.path().to_str().unwrap(), 0)
        .expect("init must succeed once external SnapshotPin drops");
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[cfg(feature = "mitm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setup_prepare_before_handover_preserves_old_services_options_and_events_on_persist_failure_and_cancel()
 {
    use concord_common::{Change, CoreEvent, EventSink};

    #[derive(Default)]
    struct AppliedCounter {
        applied: AtomicUsize,
    }

    impl EventSink for AppliedCounter {
        fn enabled(&self) -> bool {
            true
        }

        fn publish(&self, event: CoreEvent) {
            if matches!(
                event,
                CoreEvent::State(state) if state.change == Change::Applied
            ) {
                self.applied.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    let events = Arc::new(AppliedCounter::default());
    let engine = Engine::new(EngineConfig {
        platform: Arc::new(concord_platform::NativePlatform::new()),
        sink: events.clone(),
        android: false,
    });
    let home = tempfile::tempdir().unwrap();
    engine.init(home.path().to_str().unwrap(), 0).unwrap();
    std::fs::create_dir_all(home.path().join("mitm/resources")).unwrap();
    std::fs::write(
        home.path().join("mitm/resources/old.js"),
        "$done({ old: 1 });",
    )
    .unwrap();
    std::fs::write(
        home.path().join("mitm/resources/new.js"),
        "$done({ next: 2 });",
    )
    .unwrap();

    let cfg_old = "\
mixed-port: 0
mitm:
  enable: true
  modules:
    - name: m-old
      adopt-resources:
        'https://old.test/old.js': old.js
      text: \"[Script]\\nOld = type=generic, script-path=https://old.test/old.js\\n\"
rules:
  - MATCH,DIRECT
";
    let old_opts = CoreOptions {
        test_url: "http://127.0.0.1:1/old".to_string(),
        delay_test_timeout: 2000,
        skip_cert_verify: false,
        mitm_capture: true,
        mitm_trusted_ca: Some("aa:bb".to_string()),
        ..CoreOptions::default()
    };
    std::fs::write(home.path().join("config.yaml"), cfg_old).unwrap();
    engine
        .setup_as(
            Origin::Host,
            SetupRequest {
                source: crate::ProfileSource::Working,
                selected: Default::default(),
                options: old_opts.clone(),
            },
        )
        .await
        .unwrap();
    timeout(PATIENCE, async {
        while events.applied.load(Ordering::SeqCst) < 1 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("initial Applied event delivered");
    let applied_before = events.applied.load(Ordering::SeqCst);
    let old_stop = engine
        .state
        .lock()
        .await
        .as_ref()
        .expect("old Applied active")
        .stop
        .clone();

    // 1. Candidate index persist failure must return Err BEFORE retiring old Applied, mutating
    //    options, or emitting Change::Applied.
    let cfg_new = "\
mixed-port: 0
mitm:
  enable: true
  modules:
    - name: m-new
      adopt-resources:
        'https://new.test/new.js': new.js
      text: \"[Script]\\nNew = type=generic, script-path=https://new.test/new.js\\n\"
rules:
  - MATCH,DIRECT
";
    let new_opts = CoreOptions {
        test_url: "http://127.0.0.1:1/new".to_string(),
        delay_test_timeout: 3000,
        skip_cert_verify: true,
        mitm_capture: false,
        mitm_trusted_ca: Some("cc:dd".to_string()),
        ..CoreOptions::default()
    };
    std::fs::write(home.path().join("config.yaml"), cfg_new).unwrap();
    let store = engine.mitm().resource_store().unwrap();
    super::mitm::test_faults::arm(home.path(), super::mitm::test_faults::Fault::IndexDirSync);
    let err = engine
        .setup_as(
            Origin::Host,
            SetupRequest {
                source: crate::ProfileSource::Working,
                selected: Default::default(),
                options: new_opts,
            },
        )
        .await
        .expect_err("persist failure must fail setup_as");
    assert!(err.to_string().contains("persistence"), "{err}");
    sleep(Duration::from_millis(30)).await;
    assert!(
        !old_stop.is_cancelled(),
        "failed setup must not cancel old Applied services"
    );
    assert_eq!(
        engine.mitm().module_status().unwrap()[0].name,
        "m-old",
        "failed setup must keep old MITM modules"
    );
    assert_eq!(
        engine.mitm().run_script("Old").await.unwrap().result,
        r#"{"old":1}"#,
        "failed setup must keep old MITM runtime active"
    );
    assert!(
        engine.mitm().capture_option(),
        "failed setup must preserve old mitm_capture option"
    );
    assert_eq!(
        engine.mitm().trusted_ca_option().as_deref(),
        Some("aa:bb"),
        "failed setup must preserve old mitm_trusted_ca option"
    );
    assert_eq!(
        engine.shared.options.current.load().test_url,
        "http://127.0.0.1:1/old",
        "failed setup must preserve old CoreOptions"
    );
    assert_eq!(
        events.applied.load(Ordering::SeqCst),
        applied_before,
        "failed setup must not emit Change::Applied"
    );

    // 2. Cancelling setup_as while waiting on publish_gate must also leave old services, old
    //    options (capture & trusted CA), and host events completely unchanged.
    let held_publish = store.publish_gate.clone().lock_owned().await;
    let cancel_opts = CoreOptions {
        test_url: "http://127.0.0.1:1/cancelled".to_string(),
        delay_test_timeout: 4000,
        skip_cert_verify: true,
        mitm_capture: false,
        mitm_trusted_ca: Some("ee:ff".to_string()),
        ..CoreOptions::default()
    };
    let waiting = tokio::spawn({
        let e = Arc::clone(&engine);
        async move {
            e.setup_as(
                Origin::Host,
                SetupRequest {
                    source: crate::ProfileSource::Working,
                    selected: Default::default(),
                    options: cancel_opts,
                },
            )
            .await
        }
    });
    sleep(Duration::from_millis(35)).await;
    assert!(
        !waiting.is_finished(),
        "setup must wait on publish_gate before handover"
    );
    waiting.abort();
    let _ = waiting.await;
    drop(held_publish);
    sleep(Duration::from_millis(30)).await;
    assert!(!old_stop.is_cancelled());
    assert_eq!(engine.mitm().module_status().unwrap()[0].name, "m-old");
    assert_eq!(
        engine.mitm().run_script("Old").await.unwrap().result,
        r#"{"old":1}"#
    );
    assert!(
        engine.mitm().capture_option(),
        "cancelled setup waiting on gate must not mutate mitm_capture"
    );
    assert_eq!(
        engine.mitm().trusted_ca_option().as_deref(),
        Some("aa:bb"),
        "cancelled setup waiting on gate must not mutate mitm_trusted_ca"
    );
    assert_eq!(
        engine.shared.options.current.load().test_url,
        "http://127.0.0.1:1/old"
    );
    assert_eq!(events.applied.load(Ordering::SeqCst), applied_before);

    drop(store);
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[cfg(feature = "mitm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn home_switch_drains_publish_gate_closes_a_before_b_and_waits_for_a_setup_in_flight() {
    use concord_config::mitm::modules::{MANAGED_DIR, stored_name};

    let empty_setup = || SetupRequest {
        source: crate::ProfileSource::Working,
        selected: Default::default(),
        options: CoreOptions::default(),
    };

    // Part A: Download on home A paused at the HTTP origin -> switch A -> B closes A first ->
    // releasing A's HTTP response must neither write A's index nor sweep A's managed/ directory.
    let engine = bare_engine();
    let home_a = tempfile::tempdir().unwrap();
    let home_b = tempfile::tempdir().unwrap();
    engine.init(home_a.path().to_str().unwrap(), 0).unwrap();
    let store_a = engine.mitm().resource_store().unwrap();

    let canary_name = stored_name("https://canary.test/unreferenced.js", b"canary");
    let canary_path = home_a.path().join(MANAGED_DIR).join(&canary_name);
    std::fs::write(&canary_path, b"canary").unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_a = listener.local_addr().unwrap().port();
    let (dl_in_tx, dl_in_rx) = tokio::sync::oneshot::channel::<()>();
    let (dl_rel_tx, dl_rel_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_a = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = dl_in_tx.send(());
            let _ = dl_rel_rx.await;
            let body = b"$done({ from: 'a' });";
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(body).await;
        }
    });
    let url_a = format!("http://127.0.0.1:{port_a}/a.js");
    let cfg_a = format!(
        "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: m-a\n      text: \"[Script]\\nA = type=generic, script-path={url_a}\\n\"\nrules:\n  - MATCH,DIRECT\n"
    );
    std::fs::write(home_a.path().join("config.yaml"), cfg_a).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    timeout(PATIENCE, dl_in_rx).await.unwrap().unwrap();

    let index_a_before = std::fs::read(home_a.path().join("mitm/module-resources.json")).unwrap();
    engine
        .init(home_b.path().to_str().unwrap(), 1)
        .expect("switch A -> B must succeed");
    assert!(!store_a.has_active_gen(), "store A must be Closed");
    assert_eq!(engine.home().unwrap().root(), home_b.path());

    let _ = dl_rel_tx.send(());
    let _ = timeout(PATIENCE, srv_a).await;
    assert_eq!(
        store_a.stored(&url_a),
        None,
        "closed store A must not publish late download"
    );
    assert_eq!(
        std::fs::read(home_a.path().join("mitm/module-resources.json")).unwrap(),
        index_a_before,
        "closed store A must not write index after home switch"
    );
    assert!(
        canary_path.is_file(),
        "closed store A must not sweep managed/ after home switch"
    );
    drop(store_a);

    // Part B: While home B's publish_gate is held, switch B -> C waits without publishing C;
    // releasing publish_gate closes B and publishes C cleanly.
    let home_c = tempfile::tempdir().unwrap();
    let store_b = engine.mitm().resource_store().unwrap();
    let held_b = store_b.publish_gate.clone().lock_owned().await;
    let switch_bc = tokio::spawn({
        let e = Arc::clone(&engine);
        let p = home_c.path().to_str().unwrap().to_string();
        async move { e.init_async(&p, 2).await }
    });
    timeout(PATIENCE, async {
        while engine.pressure.phase_kind() == crate::oom::PhaseKind::Open(0) {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("home switch B -> C entered switch task");
    assert!(
        !switch_bc.is_finished(),
        "home switch B -> C must wait inside B's publish_gate before closing B and publishing C"
    );
    assert_eq!(
        engine.home().unwrap().root(),
        home_b.path(),
        "home C must not be published while B's publish_gate is held"
    );
    drop(held_b);
    timeout(PATIENCE, switch_bc)
        .await
        .unwrap()
        .unwrap()
        .expect("switch B -> C must succeed once B's publish_gate clears");
    assert!(store_b.is_closed_for_test(), "store B must be Closed");
    assert_eq!(engine.home().unwrap().root(), home_c.path());
    drop(store_b);
    // Part C: a setup on home C holds the config guard, so a switch C -> D waits for
    //         it: a sync init refuses at once, an async one commits C's setup first.
    let home_d = tempfile::tempdir().unwrap();
    let store_c = engine.mitm().resource_store().unwrap();
    let (prep_in_tx, prep_in_rx) = tokio::sync::oneshot::channel();
    let (prep_rel_tx, prep_rel_rx) = tokio::sync::oneshot::channel();
    *concord_common::sync::lock(&engine.pause_after_setup_read_before_prepare) =
        Some((prep_in_tx, prep_rel_rx));
    std::fs::write(
        home_c.path().join("config.yaml"),
        "mixed-port: 0\nmitm:\n  enable: true\n  modules: []\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    let stale_setup = tokio::spawn({
        let e = Arc::clone(&engine);
        async move { e.setup_as(Origin::Host, empty_setup()).await }
    });
    timeout(PATIENCE, prep_in_rx).await.unwrap().unwrap();
    let busy = engine.init(home_d.path().to_str().unwrap(), 3);
    assert!(
        matches!(busy, Err(Failure::EngineBusy("config_apply"))),
        "a sync init must refuse while a commit holds the config: {busy:?}"
    );
    assert!(!store_c.is_closed_for_test());
    let switch_cd = super::commit_tests::init_behind_commit(&engine, home_d.path(), 3).await;
    let _ = prep_rel_tx.send(());
    timeout(PATIENCE, stale_setup)
        .await
        .unwrap()
        .unwrap()
        .expect("the setup that held the config commits on C before the switch");
    timeout(PATIENCE, switch_cd)
        .await
        .unwrap()
        .unwrap()
        .expect("switch C -> D after the commit");
    assert!(store_c.is_closed_for_test());
    assert_eq!(engine.home().unwrap().root(), home_d.path());
    drop(store_c);
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[cfg(feature = "mitm")]
#[test]
fn init_async_home_switch_waits_for_the_config_without_blocking_single_worker() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();

    let home_a = tempfile::tempdir().unwrap();
    let home_b = tempfile::tempdir().unwrap();
    let path_a = home_a.path().to_str().unwrap().to_string();
    let path_b = home_b.path().to_str().unwrap().to_string();
    let root_b = home_b.path().to_path_buf();

    let (done_tx, done_rx) = std::sync::mpsc::channel::<Result<(), String>>();

    rt.spawn(async move {
        let engine = bare_engine();
        engine.init_async(&path_a, 0).await.unwrap();
        std::fs::write(
            std::path::Path::new(&path_a).join("config.yaml"),
            "mixed-port: 0\nmitm:\n  enable: true\n  modules: []\nrules:\n  - MATCH,DIRECT\n",
        )
        .unwrap();
        let store_a = engine.mitm().resource_store().unwrap();
        let (in_tx, in_rx) = tokio::sync::oneshot::channel();
        let (rel_tx, rel_rx) = tokio::sync::oneshot::channel();
        *concord_common::sync::lock(&engine.pause_after_setup_read_before_prepare) =
            Some((in_tx, rel_rx));

        let setup_task = tokio::spawn({
            let e = Arc::clone(&engine);
            async move {
                e.setup_as(
                    Origin::Host,
                    SetupRequest {
                        source: crate::ProfileSource::Working,
                        selected: Default::default(),
                        options: CoreOptions::default(),
                    },
                )
                .await
            }
        });
        in_rx.await.unwrap();

        let queued = engine.test_hooks.init_queued.notified();
        tokio::pin!(queued);
        queued.as_mut().enable();
        let switch = tokio::spawn({
            let engine = Arc::clone(&engine);
            async move { engine.init_async(&path_b, 1).await }
        });
        queued.await;
        // Proves the sole Tokio worker is NOT blocked while init_async queues for the config guard.
        let worker_alive = tokio::spawn(async { true }).await.unwrap_or(false);
        let still_waiting = !switch.is_finished();
        let _ = rel_tx.send(());
        let switch_res = switch.await.map_err(|e| e.to_string());
        let setup_res = setup_task.await.map_err(|e| e.to_string());
        let outcome = match (switch_res, setup_res) {
            (Ok(Ok(())), Ok(Ok(()))) if worker_alive && still_waiting => {
                if !store_a.is_closed_for_test() {
                    Err("store A must be Closed after init_async switch".to_string())
                } else if engine.home().unwrap().root() != root_b {
                    Err("engine home must be home B after init_async switch".to_string())
                } else {
                    Ok(())
                }
            }
            (switch_res, setup_res) => Err(format!(
                "worker_alive={worker_alive}, still_waiting={still_waiting}, switch={switch_res:?}, setup={setup_res:?}"
            )),
        };
        drop(store_a);
        engine.shutdown().await;
        let _ = done_tx.send(outcome);
    });

    match done_rx.recv_timeout(PATIENCE) {
        Ok(Ok(())) => rt.shutdown_timeout(PATIENCE),
        Ok(Err(msg)) => {
            rt.shutdown_background();
            panic!("init_async single-worker test failed: {msg}");
        }
        Err(_) => {
            rt.shutdown_background();
            panic!(
                "init_async deadlocked single-worker Tokio runtime while waiting on publish_gate"
            );
        }
    }
}

#[cfg(feature = "mitm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn init_async_drop_before_publish_gate_and_during_open_yields_only_intact_a_or_complete_b() {
    use concord_config::mitm::modules::stored_name;

    use crate::oom::PhaseKind;

    async fn serve_dynamic(
        body: Arc<std::sync::Mutex<Vec<u8>>>,
    ) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let payload = concord_common::sync::lock(&body).clone();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&payload).await;
            }
        });
        (port, task)
    }

    let empty_setup = || SetupRequest {
        source: crate::ProfileSource::Working,
        selected: Default::default(),
        options: CoreOptions::default(),
    };
    let wait_open = |engine: &Arc<Engine>, budget: Duration| {
        let engine = Arc::clone(engine);
        async move {
            timeout(budget, async {
                while engine.pressure.phase_kind() != PhaseKind::Open(0) {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("independent init switch task must finish and return arbiter to Open(0)")
        }
    };
    let wait_entered = |engine: &Arc<Engine>| {
        let engine = Arc::clone(engine);
        async move {
            timeout(PATIENCE, async {
                while engine.pressure.phase_kind() == PhaseKind::Open(0) {
                    sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("init_async must enter independent switch task")
        }
    };

    let engine = bare_engine();
    let home_a = tempfile::tempdir().unwrap();
    let home_b = tempfile::tempdir().unwrap();
    let home_c = tempfile::tempdir().unwrap();
    let home_d = tempfile::tempdir().unwrap();

    // 1. Make home A Active with a fetched module, then drop init_async while switch task waits
    //    on A's publish_gate -> independent switch owner finishes closing A and publishing B.
    engine
        .init_async(home_a.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    let body_a = Arc::new(std::sync::Mutex::new(b"$done({ from: 'a-v1' });".to_vec()));
    let (port_a, srv_a) = serve_dynamic(Arc::clone(&body_a)).await;
    let url_a = format!("http://127.0.0.1:{port_a}/a.js");
    std::fs::write(
        home_a.path().join("config.yaml"),
        format!(
            "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: m-a\n      text: \"[Script]\\nA = type=generic, script-path={url_a}\\n\"\nrules:\n  - MATCH,DIRECT\n"
        ),
    )
    .unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    let store_a = engine.mitm().resource_store().unwrap();
    timeout(PATIENCE, async {
        while store_a.stored(&url_a).is_none() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("home A initial module fetch succeeded");
    let held_a = store_a.publish_gate.clone().lock_owned().await;

    let init_ab = tokio::spawn({
        let e = Arc::clone(&engine);
        let p = home_b.path().to_str().unwrap().to_string();
        async move { e.init_async(&p, 1).await }
    });
    wait_entered(&engine).await;
    init_ab.abort();
    let _ = init_ab.await;
    drop(held_a);

    wait_open(&engine, PATIENCE).await;
    assert!(
        store_a.is_closed_for_test() && !store_a.has_active_gen(),
        "store A must transition from Active to Closed"
    );
    assert_eq!(
        engine.home().unwrap().root(),
        home_b.path(),
        "dropping init_async while waiting on publish_gate must still complete B publish"
    );
    assert_eq!(engine.sdk_version(), 1);
    srv_a.abort();
    drop(store_a);

    // 2a. Drop init_async future while B->C is preparing C (waiting on C's lease held briefly by
    //     holder_c) -> once holder_c releases C, independent switch owner finishes opening C,
    //     closing B (Closed, not Ready), and publishing C completely.
    std::fs::write(
        home_b.path().join("config.yaml"),
        "mixed-port: 0\nmitm:\n  enable: true\n  modules: []\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    let store_b = engine.mitm().resource_store().unwrap();
    assert!(store_b.has_active_gen(), "home B must be Active before C");
    let holder_c = bare_engine();
    holder_c
        .init_async(home_c.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    let init_bc = tokio::spawn({
        let e = Arc::clone(&engine);
        let p = home_c.path().to_str().unwrap().to_string();
        async move { e.init_async(&p, 2).await }
    });
    wait_entered(&engine).await;
    assert!(
        store_b.has_active_gen() && !store_b.is_closed_for_test(),
        "previous home B must remain Active while new home C is still preparing"
    );
    init_bc.abort();
    let _ = init_bc.await;
    timeout(PATIENCE, holder_c.shutdown()).await.unwrap();

    wait_open(&engine, PATIENCE).await;
    assert!(
        store_b.is_closed_for_test() && !store_b.has_active_gen(),
        "store B must transition from Active to Closed"
    );
    assert_eq!(
        engine.home().unwrap().root(),
        home_c.path(),
        "dropping init_async during C open must still complete C publish"
    );
    assert_eq!(engine.sdk_version(), 2);
    drop(store_b);

    // 2b. Drop init_async future while C->D is waiting on D's permanently busy lease (real
    //     DIR_LEASE_WAIT) -> D fails cleanly, C stays Active with original sdk and home, and a
    //     live refresh on C persists v2.
    let c_v1 = b"$done({ from: 'c-v1' });";
    let c_v2 = b"$done({ from: 'c-v2-updated' });";
    let body_c = Arc::new(std::sync::Mutex::new(c_v1.to_vec()));
    let (port_c, srv_c) = serve_dynamic(Arc::clone(&body_c)).await;
    let url_c = format!("http://127.0.0.1:{port_c}/c.js");
    let expected_c_v1_file = stored_name(&url_c, c_v1);
    let expected_c_v2_file = stored_name(&url_c, c_v2);
    assert_ne!(expected_c_v1_file, expected_c_v2_file);
    std::fs::write(
        home_c.path().join("config.yaml"),
        format!(
            "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: m-c\n      text: \"[Script]\\nC = type=generic, script-path={url_c}\\n\"\nrules:\n  - MATCH,DIRECT\n"
        ),
    )
    .unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    let store_c = engine.mitm().resource_store().unwrap();
    timeout(PATIENCE, async {
        while store_c.stored(&url_c).is_none() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("home C initial module fetch succeeded");

    let holder = bare_engine();
    holder
        .init_async(home_d.path().to_str().unwrap(), 0)
        .await
        .unwrap();

    let init_cd = tokio::spawn({
        let e = Arc::clone(&engine);
        let p = home_d.path().to_str().unwrap().to_string();
        async move { e.init_async(&p, 3).await }
    });
    wait_entered(&engine).await;
    init_cd.abort();
    let _ = init_cd.await;

    wait_open(&engine, Duration::from_secs(30)).await;
    assert_eq!(
        engine.home().unwrap().root(),
        home_c.path(),
        "failed D lease after dropped init_async must preserve home C"
    );
    assert_eq!(
        engine.sdk_version(),
        2,
        "failed D switch must not advance sdk_version"
    );
    assert!(
        store_c.has_active_gen() && !store_c.is_closed_for_test(),
        "home C must stay Active and uncancelled after failed D prepare"
    );

    *concord_common::sync::lock(&body_c) = c_v2.to_vec();
    engine.mitm().fetch_module(Some("m-c".to_string())).unwrap();
    timeout(PATIENCE, async {
        while store_c.stored(&url_c).as_deref()
            != Some(format!("managed/{expected_c_v2_file}").as_str())
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("home C must still refresh after cancelled/failed D switch");
    let index_c_after =
        std::fs::read_to_string(home_c.path().join("mitm/module-resources.json")).unwrap();
    assert!(
        index_c_after.contains(&expected_c_v2_file),
        "home C on-disk index must record the refreshed payload hash: {index_c_after}"
    );

    srv_c.abort();
    drop(store_c);
    timeout(PATIENCE, holder.shutdown()).await.unwrap();
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[cfg(feature = "mitm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_home_switch_waits_for_a_setup_that_read_the_old_home() {
    let engine = bare_engine();
    let home_a = tempfile::tempdir().unwrap();
    let home_b = tempfile::tempdir().unwrap();
    engine
        .init_async(home_a.path().to_str().unwrap(), 0)
        .await
        .unwrap();

    std::fs::write(
        home_a.path().join("config.yaml"),
        "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: m-from-a\n      text: \"[Script]\\nOnlyA = type=generic, script-path=https://only-a.test/a.js\\n\"\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();

    let (read_in_tx, read_in_rx) = tokio::sync::oneshot::channel();
    let (read_rel_tx, read_rel_rx) = tokio::sync::oneshot::channel();
    *concord_common::sync::lock(&engine.pause_after_setup_read_before_prepare) =
        Some((read_in_tx, read_rel_rx));

    let setup_task = tokio::spawn({
        let e = Arc::clone(&engine);
        async move {
            e.setup_as(
                Origin::Host,
                SetupRequest {
                    source: crate::ProfileSource::Working,
                    selected: Default::default(),
                    options: CoreOptions::default(),
                },
            )
            .await
        }
    });
    timeout(PATIENCE, read_in_rx).await.unwrap().unwrap();

    // A switch to B asked for after setup_as read home A's config waits for that setup.
    let switch = super::commit_tests::init_behind_commit(&engine, home_b.path(), 1).await;
    assert_eq!(engine.home().unwrap().root(), home_a.path());
    let _ = read_rel_tx.send(());
    timeout(PATIENCE, setup_task)
        .await
        .unwrap()
        .unwrap()
        .expect("the setup that read home A commits on home A");
    let modules_a = engine.mitm().module_status().unwrap();
    timeout(PATIENCE, switch)
        .await
        .unwrap()
        .unwrap()
        .expect("switch A -> B after the setup");
    assert!(
        modules_a.iter().any(|module| module.name == "m-from-a"),
        "home A's setup must have committed its module before the switch: {modules_a:?}"
    );
    assert!(
        engine.mitm().module_status().unwrap().is_empty(),
        "home B must not inherit modules from home A's setup"
    );
    let index_b = std::fs::read_to_string(home_b.path().join("mitm/module-resources.json"))
        .unwrap_or_default();
    assert!(
        !index_b.contains("only-a.test"),
        "home B's resource index must not name home A's resources: {index_b}"
    );
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
    // After shutdown clears the active MITM term, snapshot_active must fail with closed (never
    // return None and skip MITM installation).
    let snap_err = engine
        .mitm()
        .snapshot_active()
        .err()
        .expect("snapshot_active after shutdown must return Err(closed), never skip");
    assert!(
        snap_err.to_string().contains("closed"),
        "expected closed error from snapshot_active after shutdown, got: {snap_err}"
    );
    assert!(
        engine.home().is_none(),
        "home must be cleared with active term on shutdown"
    );
    let public_setup_err = engine
        .setup_as(
            Origin::Host,
            SetupRequest {
                source: crate::ProfileSource::Working,
                selected: Default::default(),
                options: CoreOptions::default(),
            },
        )
        .await
        .expect_err("public setup_as after shutdown must return Err");
    assert!(
        public_setup_err.to_string().contains(NOT_INITIALIZED),
        "expected not initialized error from public setup_as after shutdown, got: {public_setup_err}"
    );
}

#[cfg(feature = "mitm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_home_switch_waits_for_an_adopting_setup_and_its_files_stay_in_the_old_home() {
    use concord_config::mitm::modules::MANAGED_DIR;

    let engine = bare_engine();
    let home_a = tempfile::tempdir().unwrap();
    let home_b = tempfile::tempdir().unwrap();
    engine
        .init_async(home_a.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    let store_a = engine.mitm().resource_store().unwrap();

    std::fs::create_dir_all(home_a.path().join("mitm/resources")).unwrap();
    std::fs::write(
        home_a.path().join("mitm/resources/legacy-adopt.js"),
        "$done({ adopted: 'late' });",
    )
    .unwrap();
    let adopt_url = "https://adopt-race.test/a.js";
    std::fs::write(
        home_a.path().join("config.yaml"),
        format!(
            "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: m-adopt-race\n      adopt-resources:\n        '{adopt_url}': legacy-adopt.js\n      text: \"[Script]\\nAd = type=generic, script-path={adopt_url}\\n\"\nrules:\n  - MATCH,DIRECT\n"
        ),
    )
    .unwrap();

    let (collect_in_tx, collect_in_rx) = tokio::sync::oneshot::channel();
    let (collect_rel_tx, collect_rel_rx) = tokio::sync::oneshot::channel();
    *concord_common::sync::lock(&engine.pause_after_setup_read_before_prepare) =
        Some((collect_in_tx, collect_rel_rx));

    let setup_task = tokio::spawn({
        let e = Arc::clone(&engine);
        async move {
            e.setup_as(
                Origin::Host,
                SetupRequest {
                    source: crate::ProfileSource::Working,
                    selected: Default::default(),
                    options: CoreOptions::default(),
                },
            )
            .await
        }
    });
    timeout(PATIENCE, collect_in_rx).await.unwrap().unwrap();

    // A switch to B asked for after setup read config and captured home A's ActiveTerm, while
    // holding the config guard, waits for the setup: the adoption lands in home A, then A closes.
    let switch = super::commit_tests::init_behind_commit(&engine, home_b.path(), 1).await;
    assert!(
        !store_a.is_closed_for_test(),
        "store A must stay open until the setup commits"
    );

    let _ = collect_rel_tx.send(());
    timeout(PATIENCE, setup_task)
        .await
        .unwrap()
        .unwrap()
        .expect("the adopting setup commits on home A");
    timeout(PATIENCE, switch)
        .await
        .unwrap()
        .unwrap()
        .expect("switch A -> B after the setup");
    assert!(store_a.is_closed_for_test(), "store A must be Closed");

    let managed_entries: Vec<String> = std::fs::read_dir(home_a.path().join(MANAGED_DIR))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        managed_entries
            .iter()
            .any(|name| name != ".concord-managed"),
        "the adoption must have landed in home A's managed/: {managed_entries:?}"
    );
    let staging_entries: Vec<_> = std::fs::read_dir(home_a.path().join("mitm/resources/.staging"))
        .map(|it| it.filter_map(|e| e.ok()).collect())
        .unwrap_or_default();
    assert!(
        staging_entries.is_empty(),
        "store A must leave zero staging files: {staging_entries:?}"
    );
    assert!(
        engine.mitm().module_status().unwrap().is_empty(),
        "home B must remain untouched"
    );
    assert!(
        !home_b.path().join(MANAGED_DIR).exists()
            || std::fs::read_dir(home_b.path().join(MANAGED_DIR))
                .unwrap()
                .all(|entry| entry.unwrap().file_name() == ".concord-managed"),
        "home A's adoption must not land in home B"
    );
    drop(store_a);
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_tunnel_assoc_handle_without_close_tears_down_session_and_counters() {
    use concord_common::{
        Address, FlowHandler, InboundInfo, InboundKind, UdpFlow, UdpPayload, UdpReply,
    };
    use tokio::sync::Notify;

    struct EchoReply {
        got: Notify,
    }

    impl UdpReply for EchoReply {
        fn poll_write_back(
            &self,
            _cx: &mut std::task::Context<'_>,
            _payload: &[u8],
            _from: &Address,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.got.notify_waiters();
            std::task::Poll::Ready(Ok(()))
        }
    }

    let echo = concord_test_support::udp_echo().await;
    let (engine, _port, _home) = running("rules:\n  - MATCH,DIRECT\n").await;
    let assoc = engine
        .shared
        .tunnel
        .open_udp_assoc()
        .expect("Tunnel must provide UdpAssoc handle");
    let reply_impl = Arc::new(EchoReply { got: Notify::new() });
    let reply: Arc<dyn UdpReply> = reply_impl.clone();
    let got = reply_impl.got.notified();
    tokio::pin!(got);

    let inbound = InboundInfo::new(InboundKind::Socks5);
    assoc.handle(
        UdpFlow {
            inbound: &inbound,
            src: SocketAddr::from(([127, 0, 0, 1], 45001)),
            conn: 7001,
            dst: Address::Socket(echo),
            dscp: 0,
        },
        UdpPayload::Borrowed(b"drop-handle-ping"),
        &reply,
    );
    timeout(PATIENCE, got)
        .await
        .expect("direct UDP echo via TunnelAssocHandle timed out");
    assert_eq!(
        engine
            .connections()
            .into_iter()
            .filter(|c| c.meta.network == concord_common::Network::Udp)
            .count(),
        1
    );

    // Drop the external handle directly WITHOUT calling `assoc.close()`.
    drop(assoc);

    let torn_down = timeout(Duration::from_secs(2), async {
        loop {
            let active = engine
                .connections()
                .into_iter()
                .filter(|c| c.meta.network == concord_common::Network::Udp)
                .count();
            if active == 0 {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        torn_down.is_ok(),
        "dropping TunnelAssocHandle without close() must immediately tear down its UDP session"
    );
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[cfg(feature = "mitm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn home_switch_reads_capture_and_trusted_ca_after_the_setup_in_flight() {
    let engine = bare_engine();
    let home_a = tempfile::tempdir().unwrap();
    let home_b = tempfile::tempdir().unwrap();
    engine
        .init_async(home_a.path().to_str().unwrap(), 0)
        .await
        .unwrap();

    let cfg = "mixed-port: 0\nmitm:\n  enable: true\n  modules: []\nrules:\n  - MATCH,DIRECT\n";
    std::fs::write(home_a.path().join("config.yaml"), cfg).unwrap();
    engine
        .setup_as(
            Origin::Host,
            SetupRequest {
                source: crate::ProfileSource::Working,
                selected: Default::default(),
                options: CoreOptions {
                    mitm_capture: true,
                    mitm_trusted_ca: Some("AA:BB:CC:DD".to_string()),
                    ..CoreOptions::default()
                },
            },
        )
        .await
        .unwrap();
    assert!(engine.mitm().capture_option());
    assert!(engine.mitm().current_mitm().unwrap().capture_enabled());

    // A setup_as on home A that turns capture OFF and updates trusted_ca pauses holding the
    // config guard; init_async(home_b) queues behind it; once the setup is released, B MUST read
    // the updated settings at publish time (never stale values).
    let store_a = engine.mitm().resource_store().unwrap();
    let (in_tx, in_rx) = tokio::sync::oneshot::channel();
    let (rel_tx, rel_rx) = tokio::sync::oneshot::channel();
    *concord_common::sync::lock(&engine.pause_after_setup_read_before_prepare) =
        Some((in_tx, rel_rx));

    let setup_task = tokio::spawn({
        let e = Arc::clone(&engine);
        async move {
            e.setup_as(
                Origin::Host,
                SetupRequest {
                    source: crate::ProfileSource::Working,
                    selected: Default::default(),
                    options: CoreOptions {
                        mitm_capture: false,
                        mitm_trusted_ca: Some("11:22:33:44".to_string()),
                        ..CoreOptions::default()
                    },
                },
            )
            .await
        }
    });
    timeout(PATIENCE, in_rx).await.unwrap().unwrap();

    let switch_task = super::commit_tests::init_behind_commit(&engine, home_b.path(), 1).await;
    let _ = rel_tx.send(());

    timeout(PATIENCE, setup_task)
        .await
        .unwrap()
        .unwrap()
        .expect("setup_as updating capture/trusted_ca succeeded");
    timeout(PATIENCE, switch_task)
        .await
        .unwrap()
        .unwrap()
        .expect("init_async to home B succeeded");

    assert!(
        !engine.mitm().capture_option(),
        "service capture option must reflect setup_as turning capture off"
    );
    let mitm_b = engine.mitm().current_mitm().unwrap();
    assert!(
        !mitm_b.capture_enabled(),
        "published home B Mitm must inherit capture=false from the publish boundary"
    );
    assert_eq!(
        mitm_b.trusted_ca_fingerprint().as_deref(),
        Some("11:22:33:44"),
        "published home B Mitm must inherit updated trusted_ca from the publish boundary"
    );
    assert!(
        !mitm_b.is_running(),
        "published home B Mitm must reflect running=false"
    );
    drop(store_a);
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn sync_init_on_current_thread_runtime_fails_before_side_effects() {
    use crate::oom::PhaseKind;

    let engine = bare_engine();
    let home_a = tempfile::tempdir().unwrap();
    let home_b = tempfile::tempdir().unwrap();

    // Uninitialized engine: sync init on current_thread returns explicit error with zero side effects.
    let err = engine
        .init(home_a.path().to_str().unwrap(), 7)
        .expect_err("sync init on current_thread runtime must return Err");
    assert!(
        err.to_string().contains("init_async"),
        "error must direct caller to init_async, got: {err}"
    );
    assert!(
        engine.home().is_none(),
        "failed sync init must not set home"
    );
    assert!(!engine.is_initialized());
    assert_eq!(engine.sdk_version(), 0);
    assert_eq!(engine.pressure.phase_kind(), PhaseKind::Open(0));
    assert!(
        std::fs::read_dir(home_a.path()).unwrap().next().is_none(),
        "failed sync init must not touch home directory on disk"
    );

    // Already initialized engine: sync init on current_thread preserves active home A untouched.
    engine
        .init_async(home_a.path().to_str().unwrap(), 1)
        .await
        .unwrap();
    let home_before = engine.home().unwrap();
    let err2 = engine
        .init(home_b.path().to_str().unwrap(), 2)
        .expect_err("sync re-init on current_thread runtime must return Err");
    assert!(
        err2.to_string().contains("init_async"),
        "error must direct caller to init_async, got: {err2}"
    );
    let home_after = engine.home().unwrap();
    assert!(
        Arc::ptr_eq(&home_before, &home_after),
        "failed sync re-init must preserve exact active HomeDir"
    );
    assert_eq!(engine.sdk_version(), 1);
    assert!(
        std::fs::read_dir(home_b.path()).unwrap().next().is_none(),
        "failed sync re-init must not touch target directory B"
    );
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_path_reinit_rejects_mismatched_access_backend_and_reuses_single_home() {
    use std::os::unix::fs::MetadataExt;

    let engine = bare_engine();
    let dir = tempfile::tempdir().unwrap();
    let meta = std::fs::metadata(dir.path()).unwrap();
    let (uid, gid) = (meta.uid(), meta.gid());

    // 1. Plain init followed by Unix-owner init on the same path must fail and preserve Plain.
    engine
        .init_with_home(concord_platform::HomeDir::new(dir.path()), 10)
        .unwrap();
    let plain_home = engine.home().unwrap();
    let err = engine
        .init_with_home(
            concord_platform::HomeDir::with_owner(dir.path(), uid, gid),
            11,
        )
        .expect_err("same-path re-init with different access backend must fail");
    assert!(
        err.to_string().contains("access policy"),
        "expected access policy mismatch error, got: {err}"
    );
    assert!(
        Arc::ptr_eq(&plain_home, &engine.home().unwrap()),
        "rejected re-init must keep original HomeDir"
    );
    assert_eq!(engine.sdk_version(), 10);

    // 2. Same-path re-init with matching Plain backend succeeds and returns the exact single Arc.
    engine
        .init_with_home(concord_platform::HomeDir::new(dir.path()), 12)
        .unwrap();
    assert!(
        Arc::ptr_eq(&plain_home, &engine.home().unwrap()),
        "matching same-path re-init must reuse the single existing HomeDir Arc"
    );
    assert_eq!(engine.sdk_version(), 12);

    // 3. Reverse direction after shutdown: Unix-owner init rejects Plain re-init, accepts Unix-owner.
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
    engine
        .init_with_home(
            concord_platform::HomeDir::with_owner(dir.path(), uid, gid),
            20,
        )
        .unwrap();
    let unix_home = engine.home().unwrap();
    let err2 = engine
        .init_with_home(concord_platform::HomeDir::new(dir.path()), 21)
        .expect_err("same-path Plain re-init over Unix-owner home must fail");
    assert!(
        err2.to_string().contains("access policy"),
        "expected access policy mismatch error, got: {err2}"
    );
    assert!(Arc::ptr_eq(&unix_home, &engine.home().unwrap()));
    assert_eq!(engine.sdk_version(), 20);

    engine
        .init_with_home(
            concord_platform::HomeDir::with_owner(dir.path(), uid, gid),
            22,
        )
        .unwrap();
    assert!(Arc::ptr_eq(&unix_home, &engine.home().unwrap()));
    assert_eq!(engine.sdk_version(), 22);
    timeout(PATIENCE, engine.shutdown()).await.unwrap();
}

#[cfg(feature = "mitm")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_profile_that_cannot_be_saved_leaves_the_module_index_alone() {
    let home = tempfile::tempdir().unwrap();
    let engine = bare_engine();
    engine.init(home.path().to_str().unwrap(), 0).unwrap();
    std::fs::create_dir_all(home.path().join("mitm/resources")).unwrap();
    std::fs::write(home.path().join("mitm/resources/adopted.js"), "$done({});").unwrap();
    let url = "https://adopt.test/a.js";
    std::fs::write(
        home.path().join("config.yaml"),
        format!(
            "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: m\n      adopt-resources:\n        '{url}': adopted.js\n      text: \"[Script]\\nA = type=generic, script-path={url}\\n\"\nrules:\n  - MATCH,DIRECT\n"
        ),
    )
    .unwrap();
    engine.setup(super::tests::setup_request()).await.unwrap();
    let index = home.path().join("mitm/module-resources.json");
    let before = std::fs::read_to_string(&index).unwrap();
    assert!(before.contains(url), "{before}");

    std::fs::remove_file(home.path().join("config.yaml")).unwrap();
    std::fs::create_dir(home.path().join("config.yaml")).unwrap();
    let refused = engine
        .setup(SetupRequest {
            source: crate::ProfileSource::Text(
                b"mixed-port: 0\nmitm:\n  enable: true\n  modules: []\nrules:\n  - MATCH,DIRECT\n"
                    .to_vec(),
            ),
            ..super::tests::setup_request()
        })
        .await;
    assert!(refused.is_err(), "the working profile cannot be written");
    assert_eq!(
        std::fs::read_to_string(&index).unwrap(),
        before,
        "the index dropped a module the saved profile still lists"
    );
    engine.shutdown().await;
}
