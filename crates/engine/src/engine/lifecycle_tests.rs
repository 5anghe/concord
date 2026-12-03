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
    let srv_task = tokio::spawn(async move {
        let body = b"$done({ from: 'cross-v1' });";
        for _ in 0..2 {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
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

    // Gen B stages prepare while /cross.js is STILL absent from the index, then pauses BEFORE commit.
    let store = engine.mitm().resource_store().unwrap();
    let (staged_tx, staged_rx) = tokio::sync::oneshot::channel();
    let (commit_tx, commit_rx) = tokio::sync::oneshot::channel();
    *concord_common::sync::lock(&store.hooks.after_stage_prepare) = Some((staged_tx, commit_rx));
    let cfg_b = format!(
        "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: mod-b\n      text: \"[Script]\\nNewScript = type=generic, script-path={url}\\n\"\nrules:\n  - MATCH,DIRECT\n"
    );
    std::fs::write(home.path().join("config.yaml"), cfg_b).unwrap();
    let setup_b = tokio::spawn({
        let e = engine.clone();
        async move { e.setup_as(Origin::Host, empty_setup()).await }
    });
    timeout(PATIENCE, staged_rx).await.unwrap().unwrap();

    // Release Gen A's download while Gen B is paused post-compose: index_rev advances past Gen B's candidate_rev.
    let _ = rel_tx.send(());
    timeout(PATIENCE, async {
        while store.stored(&url).is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("Gen A committed /cross.js to ResourceStore index before Gen B committed");

    // Resume Gen B: commit_profile detects index_rev > candidate_rev and triggers recompose.
    let _ = commit_tx.send(());
    timeout(PATIENCE, setup_b).await.unwrap().unwrap().unwrap();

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

    // Pause refresh A (v2) post-prepare (holding apply_gate).
    *concord_common::sync::lock(&body) = b"$done({ v: 2 });".to_vec();
    let (a_tx, a_rx) = tokio::sync::oneshot::channel();
    let (a_res_tx, a_res_rx) = tokio::sync::oneshot::channel();
    concord_common::sync::lock(&store.hooks.after_refresh_prepare).push_back((a_tx, a_res_rx));
    engine.mitm().fetch_module(Some("mod-ver".into())).unwrap();
    timeout(PATIENCE, a_rx).await.unwrap().unwrap();

    // Start refresh B (v3): publishes v3 to index while A holds apply_gate, then queues on apply_gate.
    *concord_common::sync::lock(&body) = b"$done({ v: 3 });".to_vec();
    let v3_expected = format!(
        "managed/{}",
        concord_config::mitm::modules::stored_name(&url, b"$done({ v: 3 });")
    );
    engine.mitm().fetch_module(Some("mod-ver".into())).unwrap();
    timeout(PATIENCE, async {
        while store.stored(&url).as_deref() != Some(v3_expected.as_str()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("v3 published to ResourceStore index");

    // Release A (v2): A finishes and hands apply_gate to B (v3), which installs v3 and never regresses.
    let _ = a_res_tx.send(());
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
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        engine.mitm().run_script("Ver").await.unwrap().result,
        r#"{"v":3}"#,
        "stale same-gen refresh A (v2) must not overwrite newer installed v3"
    );

    // Pause refresh C (v4) post-prepare, shutdown the engine, then release C: must NOT reinstall.
    *concord_common::sync::lock(&body) = b"$done({ v: 4 });".to_vec();
    let (c_tx, c_rx) = tokio::sync::oneshot::channel();
    let (c_res_tx, c_res_rx) = tokio::sync::oneshot::channel();
    concord_common::sync::lock(&store.hooks.after_refresh_prepare).push_back((c_tx, c_res_rx));
    engine.mitm().fetch_module(Some("mod-ver".into())).unwrap();
    timeout(PATIENCE, c_rx).await.unwrap().unwrap();

    let mitm_before_sd = engine.mitm().current_mitm().unwrap();
    let sd_task = tokio::spawn({
        let e = engine.clone();
        async move { e.shutdown().await }
    });
    timeout(PATIENCE, async {
        while store.has_active_gen() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("shutdown revoked ResourceStore authority");

    let _ = c_res_tx.send(());
    timeout(PATIENCE, sd_task).await.unwrap().unwrap();
    assert!(
        mitm_before_sd.run_script("Ver").await.is_err(),
        "refresh released after shutdown must not reinstall a live MITM engine"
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

    // 1. Pause the single OrderedEvents consumer BEFORE is_active_gen(gen) runs on an already-
    //    enqueued gen-1 resource event, advance to gen 2 via real setup + select, then resume:
    //    the consumer's own `is_active_gen` check MUST drop the already-enqueued stale event.
    let (pre_paused_tx, pre_paused_rx) = tokio::sync::oneshot::channel();
    let (pre_resume_tx, pre_resume_rx) = tokio::sync::oneshot::channel();
    *concord_common::sync::lock(&engine.ordered_events.pause_before_gen_check) =
        Some((pre_paused_tx, pre_resume_rx));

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
    std::fs::write(home.path().join("config.yaml"), &cfg1).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    timeout(PATIENCE, pre_paused_rx).await.unwrap().unwrap();
    timeout(PATIENCE, hit_rx).await.unwrap().unwrap();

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
    std::fs::write(home.path().join("config.yaml"), cfg2).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    engine.select("G", "REJECT").await.unwrap();
    let _ = rel_tx.send(());
    let _ = pre_resume_tx.send(());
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
    {
        let log = concord_common::sync::lock(&sink.seen).clone();
        assert!(
            !log.iter()
                .any(|s| matches!(s, Seen::Resource(n, _) if n == "m1")),
            "already-enqueued stale gen-1 resource event must be dropped by consumer is_active_gen: {log:?}"
        );
    }

    // 2. Now pause RIGHT AFTER is_active_gen passes and BEFORE sink.publish on gen 3, trigger
    //    real setup (Applied(4)) + real select (Selected(5)), and run a real Engine call inside
    //    sink.publish to verify exact FIFO ordering and non-deadlocking callbacks.
    concord_common::sync::lock(&sink.seen).clear();
    let (paused_tx, paused_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
    *concord_common::sync::lock(&engine.ordered_events.pause_after_gen_check) =
        Some((paused_tx, resume_rx));
    let reentrant_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let engine_cb = engine.clone();
        let reentrant_done = reentrant_done.clone();
        *concord_common::sync::lock(&sink.on_first_resource) = Some(Box::new(move || {
            engine_cb.update_system_dns("1.1.1.1".to_string());
            reentrant_done.store(true, Ordering::SeqCst);
        }));
    }

    let dead_port = port_to_bind_later();
    let cfg3 = format!(
        "mixed-port: 0\n\
         proxy-groups:\n  - {{name: G, type: select, proxies: [DIRECT, REJECT]}}\n\
         mitm:\n  enable: true\n  modules:\n    - name: m2\n      text: \"[Script]\\nS = type=generic, script-path=http://127.0.0.1:{dead_port}/s.js\\n\"\n\
         rules:\n  - MATCH,G\n"
    );
    std::fs::write(home.path().join("config.yaml"), cfg3).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    timeout(PATIENCE, paused_rx).await.unwrap().unwrap();

    std::fs::write(home.path().join("config.yaml"), cfg2).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    engine.select("G", "DIRECT").await.unwrap();
    let _ = resume_tx.send(());
    timeout(PATIENCE, async {
        while !concord_common::sync::lock(&sink.seen)
            .iter()
            .any(|s| matches!(s, Seen::State(_, Change::Selected { .. })))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("OrderedEvents delivered Applied and Selected");
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(reentrant_done.load(Ordering::SeqCst));

    let log = concord_common::sync::lock(&sink.seen).clone();
    let idx_res = log
        .iter()
        .position(|s| matches!(s, Seen::Resource(n, ResourcePhase::Updating) if n == "m2"))
        .expect("verified Updating callback delivered");
    let idx_applied = log
        .iter()
        .position(|s| matches!(s, Seen::State(5, Change::Applied)))
        .expect("Applied(5) delivered");
    let idx_selected = log
        .iter()
        .position(|s| matches!(s, Seen::State(6, Change::Selected { .. })))
        .expect("Selected(6) delivered");
    assert!(
        idx_res < idx_applied && idx_applied < idx_selected,
        "exact FIFO order [verified resource, Applied(5), Selected(6)] violated: {log:?}"
    );
    assert!(
        !log.iter().any(|s| matches!(
            s,
            Seen::Resource(n, ResourcePhase::Updated | ResourcePhase::Failed(_)) if n == "m2"
        )),
        "stale gen-3 tail resource events must be dropped: {log:?}"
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
    //    source chain across a real HTTP module download exceeding the byte budget.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_port = listener.local_addr().unwrap().port();
    let srv_task = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let body = vec![b'A'; 256];
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(&body).await;
        }
    });
    let store = engine.mitm().resource_store().unwrap();
    *concord_common::sync::lock(&store.hooks.size_limit_override) = Some(64);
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
    *concord_common::sync::lock(&store.hooks.size_limit_override) = None;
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
    assert_eq!(budget.limit, 64);
    assert!(
        budget.attempted > 64 && budget.attempted <= 256,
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

    // 2b. Stage new profile P with adopt_resources, cancel mid-blocking-adopt (pause_in_adopt) ->
    //    gen 1 stays intact and owned publish_gate stays held until blocking adopt finishes.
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
    let (adopt_in_tx, adopt_in_rx) = std::sync::mpsc::channel();
    let (adopt_rel_tx, adopt_rel_rx) = std::sync::mpsc::channel();
    *concord_common::sync::lock(&store.hooks.pause_in_adopt) = Some((adopt_in_tx, adopt_rel_rx));
    std::fs::write(home.path().join("config.yaml"), &cfg_adopt).unwrap();
    let cancelled_adopt = tokio::spawn({
        let e = engine.clone();
        async move { e.setup_as(Origin::Host, empty_setup()).await }
    });
    assert!(
        tokio::task::spawn_blocking(move || adopt_in_rx.recv_timeout(PATIENCE).is_ok())
            .await
            .unwrap()
    );
    cancelled_adopt.abort();
    let _ = cancelled_adopt.await;
    // Gen 1 remains intact (m-fail still active, not m-adopt).
    assert_eq!(engine.mitm().module_status().unwrap()[0].name, "m-fail");

    // Start successor setup while cancelled blocking adopt still holds owned publish_gate.
    let successor = tokio::spawn({
        let e = engine.clone();
        async move { e.setup_as(Origin::Host, empty_setup()).await }
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        !successor.is_finished(),
        "successor setup must wait for owned publish_gate held by cancelled blocking adopt"
    );
    let _ = adopt_rel_tx.send(());
    timeout(PATIENCE, successor)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        engine.mitm().run_script("Ad").await.unwrap().result,
        r#"{"adopted":true}"#
    );

    // 3. Cancel setup mid-commit (paused inside blocking profile persist): commit owner holds
    //    Engine.state & publish_gate to completion so Engine is never left half-applied.
    std::fs::write(
        home.path().join("mitm/resources/adopted2.js"),
        "$done({ adopted: 2 });",
    )
    .unwrap();
    let adopt_url2 = "https://adopt.test/b.js";
    let cfg_adopt2 = format!(
        "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: m-adopt-2\n      adopt-resources:\n        '{adopt_url2}': adopted2.js\n      text: \"[Script]\\nAd2 = type=generic, script-path={adopt_url2}\\n\"\nrules:\n  - MATCH,DIRECT\n"
    );
    let (persist_in_tx, persist_in_rx) = std::sync::mpsc::channel();
    let (persist_rel_tx, persist_rel_rx) = std::sync::mpsc::channel();
    *concord_common::sync::lock(&store.hooks.pause_in_profile_persist) =
        Some((persist_in_tx, persist_rel_rx));
    std::fs::write(home.path().join("config.yaml"), &cfg_adopt2).unwrap();
    let cancelled_commit = tokio::spawn({
        let e = engine.clone();
        async move { e.setup_as(Origin::Host, empty_setup()).await }
    });
    assert!(
        tokio::task::spawn_blocking(move || persist_in_rx.recv_timeout(PATIENCE).is_ok())
            .await
            .unwrap()
    );
    cancelled_commit.abort();
    let _ = cancelled_commit.await;
    let _ = persist_rel_tx.send(());
    // Follow-up setup acquires Engine.state only after the owner task finishes commit cleanly.
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    assert_eq!(
        engine.mitm().run_script("Ad2").await.unwrap().result,
        r#"{"adopted":2}"#
    );

    // 4. Switch from active home A to busy home B fails cleanly leaving A intact; switching to
    //    free home B closes old store A so old generation is immediately revoked.
    let busy_home = tempfile::tempdir().unwrap();
    let other_engine = bare_engine();
    other_engine
        .init(busy_home.path().to_str().unwrap(), 0)
        .unwrap();
    engine
        .mitm()
        .set_lease_wait_for_test(Some(Duration::from_millis(80)));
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

    // Now B is free: pause an in-flight download on old store A before rename, switch A -> B,
    // verify old store A is immediately closed, then release A's late download and confirm it
    // is revoked without modifying home A.
    let late_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let late_port = late_listener.local_addr().unwrap().port();
    let late_srv = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        if let Ok((mut sock, _)) = late_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let body = b"$done({ late: true });";
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(body).await;
        }
    });
    let late_url = format!("http://127.0.0.1:{late_port}/late.js");
    let cfg_late = format!(
        "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: m-late\n      text: \"[Script]\\nL = type=generic, script-path={late_url}\\n\"\nrules:\n  - MATCH,DIRECT\n"
    );
    let old_store_a = engine.mitm().resource_store().unwrap();
    let (late_in_tx, late_in_rx) = std::sync::mpsc::channel();
    let (late_rel_tx, late_rel_rx) = std::sync::mpsc::channel();
    *concord_common::sync::lock(&old_store_a.hooks.pause_in_publish_before_rename) =
        Some((late_in_tx, late_rel_rx));
    std::fs::write(home.path().join("config.yaml"), cfg_late).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    assert!(
        tokio::task::spawn_blocking(move || late_in_rx.recv_timeout(PATIENCE).is_ok())
            .await
            .unwrap()
    );
    assert!(old_store_a.has_active_gen());
    engine
        .mitm()
        .set_lease_wait_for_test(Some(Duration::from_secs(2)));
    // Switch A -> B runs on a blocking thread and MUST wait on A's publish_gate until A's
    // blocking publisher finishes, then mark A Closed before publishing B.
    let (wait_late_tx, wait_late_rx) = tokio::sync::oneshot::channel();
    old_store_a.publish_gate.set_on_wait_enter(wait_late_tx);
    let switch_engine = Arc::clone(&engine);
    let busy_path = busy_home.path().to_str().unwrap().to_string();
    let switch_task = tokio::task::spawn_blocking(move || switch_engine.init(&busy_path, 42));
    timeout(PATIENCE, wait_late_rx)
        .await
        .expect("home switch A -> B must enter A's publish_gate wait")
        .unwrap();
    assert!(
        !switch_task.is_finished(),
        "home switch A -> B must wait for A's active publish_gate holder"
    );
    let _ = late_rel_tx.send(());
    timeout(PATIENCE, switch_task)
        .await
        .unwrap()
        .unwrap()
        .expect("switch to free home B must succeed once A's publish_gate clears");
    assert!(
        !old_store_a.has_active_gen(),
        "switching home A -> B must close old store A"
    );
    assert_eq!(
        old_store_a.stored(&late_url),
        None,
        "late-returning download on closed store A must be revoked after home switch"
    );
    late_srv.abort();
    drop(old_store_a);
    drop(store);

    // 5. Reopen home B while an external pin from store B is still held -> lease timeout error
    //    propagated from init() without touching service, then succeeds once pin drops.
    std::fs::write(busy_home.path().join("config.yaml"), &cfg_adopt2).unwrap();
    std::fs::create_dir_all(busy_home.path().join("mitm/resources")).unwrap();
    std::fs::write(
        busy_home.path().join("mitm/resources/adopted2.js"),
        "$done({ adopted: 2 });",
    )
    .unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    let store_b = engine.mitm().resource_store().unwrap();
    let adopt_rel = store_b.stored(adopt_url2).expect("adopted file stored");
    let adopt_bare = adopt_rel.strip_prefix("managed/").unwrap_or(&adopt_rel);
    let held_pin = store_b.hold_pin_for_test(adopt_bare.to_string());
    drop(store_b);
    timeout(PATIENCE, engine.shutdown()).await.unwrap();

    engine
        .mitm()
        .set_lease_wait_for_test(Some(Duration::from_millis(80)));
    let err = engine
        .init(busy_home.path().to_str().unwrap(), 0)
        .expect_err("init must propagate DirLease timeout while external SnapshotPin is held");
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
        .mitm()
        .set_lease_wait_for_test(Some(Duration::from_secs(2)));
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
    store
        .hooks
        .fail_index_dir_sync_once
        .store(true, Ordering::SeqCst);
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
    let held_publish = store.publish_gate.lock_owned().await;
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

    async fn serve_once(body: &'static [u8]) -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(body).await;
            }
        });
        (port, task)
    }

    let empty_setup = || SetupRequest {
        source: crate::ProfileSource::Working,
        selected: Default::default(),
        options: CoreOptions::default(),
    };

    // Part A: Download on home A already passed admission and is paused right before index write
    //         (after_download_before_publish) -> switch A -> B closes A first -> releasing A must
    //         neither write A's index nor sweep A's managed/ directory.
    let engine = bare_engine();
    let home_a = tempfile::tempdir().unwrap();
    let home_b = tempfile::tempdir().unwrap();
    engine.init(home_a.path().to_str().unwrap(), 0).unwrap();
    let store_a = engine.mitm().resource_store().unwrap();

    // Place an unreferenced managed-format canary file in A's managed/ to detect any late sweep.
    let canary_name = stored_name("https://canary.test/unreferenced.js", b"canary");
    let canary_path = home_a.path().join(MANAGED_DIR).join(&canary_name);
    std::fs::write(&canary_path, b"canary").unwrap();

    let (port_a, srv_a) = serve_once(b"$done({ from: 'a' });").await;
    let url_a = format!("http://127.0.0.1:{port_a}/a.js");
    let cfg_a = format!(
        "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: m-a\n      text: \"[Script]\\nA = type=generic, script-path={url_a}\\n\"\nrules:\n  - MATCH,DIRECT\n"
    );
    let (dl_in_tx, dl_in_rx) = tokio::sync::oneshot::channel();
    let (dl_rel_tx, dl_rel_rx) = tokio::sync::oneshot::channel();
    let (exit_a_tx, exit_a_rx) = tokio::sync::oneshot::channel();
    let timeline_a: Arc<std::sync::Mutex<Vec<&'static str>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    *concord_common::sync::lock(&store_a.hooks.after_download_before_publish) =
        Some((dl_in_tx, dl_rel_rx));
    *concord_common::sync::lock(&store_a.hooks.on_refresh_exit) = Some(exit_a_tx);
    *concord_common::sync::lock(&store_a.hooks.on_timeline_event) = Some({
        let timeline = Arc::clone(&timeline_a);
        Arc::new(move |ev| concord_common::sync::lock(&timeline).push(ev))
    });
    std::fs::write(home_a.path().join("config.yaml"), cfg_a).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    timeout(PATIENCE, dl_in_rx).await.unwrap().unwrap();

    let index_a_before = std::fs::read(home_a.path().join("mitm/module-resources.json")).unwrap();
    engine
        .init(home_b.path().to_str().unwrap(), 1)
        .expect("switch A -> B must succeed");
    assert!(!store_a.has_active_gen(), "store A must be Closed");
    assert_eq!(engine.home().unwrap().root(), home_b.path());

    // Resume A's already-admitted download AFTER switch A -> B, confirm it enters
    // publish_staged_blocking (pause_in_publish_before_rename), then wait for exit_a_rx
    // before asserting zero late index write or sweep.
    let (ren_in_tx, ren_in_rx) = std::sync::mpsc::channel();
    let (ren_rel_tx, ren_rel_rx) = std::sync::mpsc::channel();
    *concord_common::sync::lock(&store_a.hooks.pause_in_publish_before_rename) =
        Some((ren_in_tx, ren_rel_rx));
    let _ = dl_rel_tx.send(());
    assert!(
        tokio::task::spawn_blocking(move || ren_in_rx.recv_timeout(PATIENCE).is_ok())
            .await
            .unwrap(),
        "late home A refresh must reach publish_staged_blocking live check"
    );
    let _ = ren_rel_tx.send(());
    timeout(PATIENCE, exit_a_rx)
        .await
        .expect("old home A refresh task must exit cleanly")
        .unwrap();
    assert_eq!(
        *concord_common::sync::lock(&timeline_a),
        vec!["store_closed"],
        "closed store A must record neither index write nor sweep after close"
    );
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
    srv_a.abort();
    drop(store_a);

    // Part B: Download on home B is INSIDE B's publish_gate paused right before index write
    //         (pause_in_publish_before_index) -> switch B -> C MUST wait on B's publish_gate
    //         (confirmed by on_wait_enter receipt) until B's publisher finishes writing index &
    //         sweeping and B is marked Closed before publishing C at the real publish point.
    let home_c = tempfile::tempdir().unwrap();
    let store_b = engine.mitm().resource_store().unwrap();
    let canary_b_name = stored_name("https://canary.test/b-unreferenced.js", b"canary-b");
    let canary_b_path = home_b.path().join(MANAGED_DIR).join(&canary_b_name);
    std::fs::write(&canary_b_path, b"canary-b").unwrap();

    let (port_b, srv_b) = serve_once(b"$done({ from: 'b' });").await;
    let url_b = format!("http://127.0.0.1:{port_b}/b.js");
    let expected_b_file = stored_name(&url_b, b"$done({ from: 'b' });");
    let cfg_b = format!(
        "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: m-b\n      text: \"[Script]\\nB = type=generic, script-path={url_b}\\n\"\nrules:\n  - MATCH,DIRECT\n"
    );
    let (idx_in_tx, idx_in_rx) = std::sync::mpsc::channel();
    let (idx_rel_tx, idx_rel_rx) = std::sync::mpsc::channel();
    let (exit_b_tx, exit_b_rx) = tokio::sync::oneshot::channel();
    let timeline_b: Arc<std::sync::Mutex<Vec<&'static str>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    *concord_common::sync::lock(&store_b.hooks.pause_in_publish_before_index) =
        Some((idx_in_tx, idx_rel_rx));
    *concord_common::sync::lock(&store_b.hooks.on_refresh_exit) = Some(exit_b_tx);
    *concord_common::sync::lock(&store_b.hooks.on_timeline_event) = Some({
        let timeline = Arc::clone(&timeline_b);
        Arc::new(move |ev| concord_common::sync::lock(&timeline).push(ev))
    });
    std::fs::write(home_b.path().join("config.yaml"), cfg_b).unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    assert!(
        tokio::task::spawn_blocking(move || idx_in_rx.recv_timeout(PATIENCE).is_ok())
            .await
            .unwrap()
    );

    let (bc_wait_tx, bc_wait_rx) = tokio::sync::oneshot::channel();
    store_b.publish_gate.set_on_wait_enter(bc_wait_tx);
    engine.mitm().set_on_active_published(Some({
        let timeline = Arc::clone(&timeline_b);
        Arc::new(move |_| concord_common::sync::lock(&timeline).push("home_c_published"))
    }));
    let switch_engine = Arc::clone(&engine);
    let path_c = home_c.path().to_str().unwrap().to_string();
    let switch_bc = tokio::spawn(async move { switch_engine.init_async(&path_c, 2).await });
    timeout(PATIENCE, bc_wait_rx)
        .await
        .expect("home switch B -> C must enter B's publish_gate wait")
        .unwrap();
    assert!(
        !switch_bc.is_finished(),
        "home switch B -> C must wait inside B's publish_gate before closing B and publishing C"
    );
    assert!(
        concord_common::sync::lock(&timeline_b).is_empty(),
        "neither index write, sweep, close, nor home C publish may precede releasing the publish barrier"
    );
    assert_eq!(
        engine.home().unwrap().root(),
        home_b.path(),
        "home C must not be published while B's publisher still holds publish_gate"
    );
    let _ = idx_rel_tx.send(());
    timeout(PATIENCE, switch_bc)
        .await
        .unwrap()
        .unwrap()
        .expect("switch B -> C must succeed once B's publisher exits");
    timeout(PATIENCE, exit_b_rx)
        .await
        .expect("home B refresh task must exit cleanly")
        .unwrap();
    assert_eq!(
        *concord_common::sync::lock(&timeline_b),
        vec![
            "publish_index_written",
            "publish_sweep_done",
            "store_closed",
            "home_c_published",
        ],
        "home switch B -> C must strictly order B publish/sweep -> B Closed -> C published"
    );
    assert!(
        home_b
            .path()
            .join(MANAGED_DIR)
            .join(&expected_b_file)
            .is_file(),
        "home B's committed managed file must be durable after both tasks exit"
    );
    let index_b_after =
        std::fs::read_to_string(home_b.path().join("mitm/module-resources.json")).unwrap();
    assert!(
        index_b_after.contains(&expected_b_file),
        "home B's persisted index must contain committed file after both tasks exit"
    );
    assert!(
        !canary_b_path.exists(),
        "home B's pre-close sweep must have removed unreferenced canary"
    );
    assert!(!store_b.has_active_gen(), "store B must be Closed");
    assert_eq!(engine.home().unwrap().root(), home_c.path());
    srv_b.abort();
    drop(store_b);

    // Part C: a setup prepared on home C holds the config guard, so a switch C -> D waits for
    //         it: a sync init refuses at once, an async one commits C's setup first.
    let home_d = tempfile::tempdir().unwrap();
    let store_c = engine.mitm().resource_store().unwrap();
    let (prep_in_tx, prep_in_rx) = tokio::sync::oneshot::channel();
    let (prep_rel_tx, prep_rel_rx) = tokio::sync::oneshot::channel();
    *concord_common::sync::lock(&store_c.hooks.after_stage_prepare) =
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
    let root_a = home_a.path().to_path_buf();
    let root_b = home_b.path().to_path_buf();

    let (persist_in_tx, persist_in_rx) = std::sync::mpsc::channel();
    let (persist_rel_tx, persist_rel_rx) = std::sync::mpsc::channel();
    let (start_switch_tx, start_switch_rx) = tokio::sync::oneshot::channel::<()>();
    let (gate_wait_tx, gate_wait_rx) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<Result<(), String>>();

    rt.spawn(async move {
        let engine = bare_engine();
        engine.init_async(&path_a, 0).await.unwrap();
        std::fs::create_dir_all(root_a.join("mitm/resources")).unwrap();
        std::fs::write(
            root_a.join("mitm/resources/single-worker.js"),
            "$done({ ok: true });",
        )
        .unwrap();
        let adopt_url = "https://single-worker.test/a.js";
        std::fs::write(
            root_a.join("config.yaml"),
            format!(
                "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: m-single\n      adopt-resources:\n        '{adopt_url}': single-worker.js\n      text: \"[Script]\\nSw = type=generic, script-path={adopt_url}\\n\"\nrules:\n  - MATCH,DIRECT\n"
            ),
        )
        .unwrap();
        let store_a = engine.mitm().resource_store().unwrap();
        *concord_common::sync::lock(&store_a.hooks.pause_in_profile_persist) =
            Some((persist_in_tx, persist_rel_rx));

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

        let _ = start_switch_rx.await;
        let queued = engine.test_hooks.init_queued.notified();
        tokio::pin!(queued);
        queued.as_mut().enable();
        let switch = tokio::spawn({
            let engine = Arc::clone(&engine);
            async move { engine.init_async(&path_b, 1).await }
        });
        queued.await;
        let _ = gate_wait_tx.send(());
        let switch_res = switch.await.unwrap();
        let setup_res = setup_task.await.map_err(|e| e.to_string());
        let outcome = match (switch_res, setup_res) {
            (Ok(()), Ok(Ok(()))) => {
                if store_a.has_active_gen() {
                    Err("store A must be Closed after init_async switch".to_string())
                } else if engine.home().unwrap().root() != root_b {
                    Err("engine home must be home B after init_async switch".to_string())
                } else {
                    Ok(())
                }
            }
            (switch_res, setup_res) => Err(format!("switch={switch_res:?}, setup={setup_res:?}")),
        };
        drop(store_a);
        engine.shutdown().await;
        let _ = done_tx.send(outcome);
    });

    assert!(
        persist_in_rx.recv_timeout(PATIENCE).is_ok(),
        "setup_as must reach pause_in_profile_persist holding publish_gate"
    );
    let _ = start_switch_tx.send(());
    let (wait_mpsc_tx, wait_mpsc_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        if gate_wait_rx.blocking_recv().is_ok() {
            let _ = wait_mpsc_tx.send(());
        }
    });
    let entered_gate_wait = wait_mpsc_rx.recv_timeout(Duration::from_secs(2)).is_ok();
    let _ = persist_rel_tx.send(());
    assert!(
        entered_gate_wait,
        "init_async must queue for the config guard while setup_as holds it, without taking the only worker"
    );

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
    use concord_config::mitm::modules::{MANAGED_DIR, stored_name};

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
    let wait_open = |engine: &Arc<Engine>| {
        let engine = Arc::clone(engine);
        async move {
            timeout(PATIENCE, async {
                while engine.pressure.phase_kind() != PhaseKind::Open(0) {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("independent init switch task must finish and return arbiter to Open(0)")
        }
    };

    let engine = bare_engine();
    let home_a = tempfile::tempdir().unwrap();
    let home_b = tempfile::tempdir().unwrap();
    let home_c = tempfile::tempdir().unwrap();
    let home_d = tempfile::tempdir().unwrap();

    // 1. Make home A genuinely Active with a fetched module, then drop init_async while switch
    //    task is waiting on A's publish_gate -> independent switch owner must finish closing A
    //    (Closed, not Ready) and publishing B completely (including sdk_version).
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
    assert!(
        store_a.has_active_gen(),
        "home A must be Active before switching to B"
    );
    let held_a = store_a.publish_gate.lock_owned().await;
    let (wait_tx, wait_rx) = tokio::sync::oneshot::channel();
    store_a.publish_gate.set_on_wait_enter(wait_tx);

    let init_ab = tokio::spawn({
        let e = Arc::clone(&engine);
        let p = home_b.path().to_str().unwrap().to_string();
        async move { e.init_async(&p, 1).await }
    });
    timeout(PATIENCE, wait_rx)
        .await
        .expect("init_async switch task must enter A's publish_gate wait")
        .unwrap();
    init_ab.abort();
    let _ = init_ab.await;
    drop(held_a);

    wait_open(&engine).await;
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
    std::fs::write(
        home_b.path().join("config.yaml"),
        "mixed-port: 0\nmitm:\n  enable: true\n  modules: []\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    engine.setup_as(Origin::Host, empty_setup()).await.unwrap();
    drop(store_a);

    // 2a. Drop init_async future while B->C is opening C's store (open succeeds) -> independent
    //     switch owner finishes closing B (Closed, not Ready) and publishing C completely.
    let store_b = engine.mitm().resource_store().unwrap();
    assert!(
        store_b.has_active_gen(),
        "home B must be Active before switching to C"
    );
    let (open_in_tx, open_in_rx) = std::sync::mpsc::channel();
    let (open_rel_tx, open_rel_rx) = std::sync::mpsc::channel();
    engine
        .mitm()
        .set_pause_in_open_new_store(Some((open_in_tx, open_rel_rx)));
    let init_bc = tokio::spawn({
        let e = Arc::clone(&engine);
        let p = home_c.path().to_str().unwrap().to_string();
        async move { e.init_async(&p, 2).await }
    });
    assert!(
        tokio::task::spawn_blocking(move || open_in_rx.recv_timeout(PATIENCE).is_ok())
            .await
            .unwrap(),
        "init_async must reach pause_in_open_new_store before closing B"
    );
    assert!(
        store_b.has_active_gen() && !store_b.is_closed_for_test(),
        "previous home B must remain Active while new home C is still opening"
    );
    init_bc.abort();
    let _ = init_bc.await;
    let _ = open_rel_tx.send(());

    wait_open(&engine).await;
    assert!(
        store_b.is_closed_for_test() && !store_b.has_active_gen(),
        "store B must transition from Active to Closed"
    );
    assert_eq!(
        engine.home().unwrap().root(),
        home_c.path(),
        "dropping init_async during open_new_store must complete C publish"
    );
    assert_eq!(engine.sdk_version(), 2);
    drop(store_b);

    // 2b. Drop init_async future while C->D is waiting on D's busy lease (synchronized via
    //     DirLease wait receipt, no sleep) -> D fails cleanly, C stays Active with original sdk
    //     and home before any retry, and a live refresh of C updates store + on-disk index to a
    //     second unique payload.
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
    assert_eq!(
        store_c.stored(&url_c).as_deref(),
        Some(format!("managed/{expected_c_v1_file}").as_str())
    );

    // Hold home D's directory lease on a second engine so D preparation fails by lease timeout.
    let holder = bare_engine();
    holder
        .init_async(home_d.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    engine
        .mitm()
        .set_lease_wait_for_test(Some(Duration::from_millis(120)));
    let (lease_wait_tx, lease_wait_rx) = tokio::sync::oneshot::channel();
    super::mitm::set_dir_lease_wait_hook(&home_d.path().join(MANAGED_DIR), lease_wait_tx);

    let init_cd = tokio::spawn({
        let e = Arc::clone(&engine);
        let p = home_d.path().to_str().unwrap().to_string();
        async move { e.init_async(&p, 3).await }
    });
    timeout(PATIENCE, lease_wait_rx)
        .await
        .expect("init_async switch task must enter D's directory lease wait")
        .unwrap();
    init_cd.abort();
    let _ = init_cd.await;

    wait_open(&engine).await;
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
    assert_eq!(
        store_c.stored(&url_c).as_deref(),
        Some(format!("managed/{expected_c_v1_file}").as_str())
    );

    *concord_common::sync::lock(&body_c) = c_v2.to_vec();
    let (refresh_exit_tx, refresh_exit_rx) = tokio::sync::oneshot::channel();
    *concord_common::sync::lock(&store_c.hooks.on_refresh_exit) = Some(refresh_exit_tx);
    engine.mitm().fetch_module(Some("m-c".to_string())).unwrap();
    timeout(PATIENCE, refresh_exit_rx)
        .await
        .expect("home C must still refresh after cancelled/failed D switch")
        .unwrap();
    assert_eq!(
        store_c.stored(&url_c).as_deref(),
        Some(format!("managed/{expected_c_v2_file}").as_str()),
        "home C live refresh must install the second unique payload"
    );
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
    *concord_common::sync::lock(&store_a.hooks.after_collect_adopt_before_gate) =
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

    // A switch to B asked for while adopt_candidates were collected, before publish_gate is
    // acquired, waits for the setup: the adoption lands in home A, then A closes.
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

    // A setup_as on home A that turns capture OFF and updates trusted_ca pauses while holding
    // store_a.publish_gate; init_async(home_b) queues behind it for the config guard; once the
    // setup is released, B MUST read the updated settings at publish time (never stale values).
    let store_a = engine.mitm().resource_store().unwrap();
    std::fs::create_dir_all(home_a.path().join("mitm/resources")).unwrap();
    std::fs::write(
        home_a.path().join("mitm/resources/toggle.js"),
        "$done({ toggle: true });",
    )
    .unwrap();
    std::fs::write(
        home_a.path().join("config.yaml"),
        "mixed-port: 0\nmitm:\n  enable: true\n  modules:\n    - name: m-toggle\n      adopt-resources:\n        'https://toggle.test/t.js': toggle.js\n      text: \"[Script]\\nT = type=generic, script-path=https://toggle.test/t.js\\n\"\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    let (persist_in_tx, persist_in_rx) = std::sync::mpsc::channel();
    let (persist_rel_tx, persist_rel_rx) = std::sync::mpsc::channel();
    *concord_common::sync::lock(&store_a.hooks.pause_in_profile_persist) =
        Some((persist_in_tx, persist_rel_rx));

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
    assert!(
        tokio::task::spawn_blocking(move || persist_in_rx.recv_timeout(PATIENCE).is_ok())
            .await
            .unwrap(),
        "setup_as must reach pause_in_profile_persist holding publish_gate"
    );

    let switch_task = super::commit_tests::init_behind_commit(&engine, home_b.path(), 1).await;
    let _ = persist_rel_tx.send(());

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
        "published home B Mitm must inherit capture=false from the publish boundary, not pre-wait"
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
