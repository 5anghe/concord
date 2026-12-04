use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use concord_common::{CoreEvent, CoreOptions, ResourcePhase};
use concord_platform::NativePlatform;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

use super::*;

struct NoEvents;

impl EventSink for NoEvents {
    fn enabled(&self) -> bool {
        false
    }

    fn publish(&self, _event: CoreEvent) {}
}

impl Engine {
    pub(crate) async fn lock_state_for_test(&self) -> tokio::sync::MutexGuard<'_, Option<Applied>> {
        self.state.lock().await
    }

    pub(crate) async fn lock_tun_for_test(&self) -> tokio::sync::MutexGuard<'_, TunSlot> {
        self.tun.lock().await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_applies_release_the_runtimes_they_replace() {
    let home = tempfile::tempdir().unwrap();
    let engine = Engine::new(EngineConfig {
        sink: Arc::new(NoEvents),
        android: false,
        platform: Arc::new(NativePlatform::new()),
    });
    engine.init(home.path().to_str().unwrap(), 0).unwrap();
    let mut replaced = Vec::new();
    for round in 0..3 {
        let config = format!(
            "proxies:\n  - {{name: n{round}, type: socks5, server: 127.0.0.1, port: 1}}\n\
             rules:\n  - MATCH,n{round}\n"
        );
        std::fs::write(home.path().join("config.yaml"), config).unwrap();
        engine
            .setup(SetupRequest {
                source: crate::ProfileSource::Working,
                selected: BTreeMap::new(),
                options: CoreOptions::default(),
            })
            .await
            .unwrap();
        replaced.push(Arc::downgrade(&engine.runtime().unwrap()));
    }
    let current = replaced.pop().unwrap();
    let released = tokio::time::timeout(Duration::from_secs(10), async {
        while replaced.iter().any(|old| old.upgrade().is_some()) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        released.is_ok(),
        "a runtime an apply replaced is still held after ten seconds"
    );
    assert!(current.upgrade().is_some());
    engine.shutdown().await;
}

#[tokio::test]
async fn a_panicked_holder_of_the_answer_token_still_lets_first_loads_wait() {
    let engine = Engine::new(EngineConfig {
        sink: Arc::new(NoEvents),
        android: false,
        platform: Arc::new(NativePlatform::new()),
    });
    concord_test_support::poison(&engine.answered);
    let answering = engine.hold_first_loads();
    let held = lock(&engine.answered).clone();
    assert!(!held.is_cancelled(), "the next apply's first loads wait");
    drop(answering);
    assert!(held.is_cancelled());
}

#[tokio::test]
async fn a_system_dns_update_sent_before_shutdown_has_landed_when_it_returns() {
    let engine = Engine::new(EngineConfig {
        sink: Arc::new(NoEvents),
        android: false,
        platform: Arc::new(NativePlatform::new()),
    });
    engine.update_system_dns("192.0.2.1:53".to_string());
    engine.shutdown().await;
    assert_eq!(
        lock(&engine.runtime_settings).system_dns,
        Some(vec!["192.0.2.1:53".parse().unwrap()])
    );
}

#[tokio::test]
#[allow(
    clippy::disallowed_methods,
    reason = "external DNS clients and a silent upstream for the lifecycle test"
)]
async fn shutdown_releases_dns_sockets_and_streams_before_reinit() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = reserved.local_addr().unwrap();
    let home = tempfile::tempdir().unwrap();
    let engine = Engine::new(EngineConfig {
        sink: Arc::new(NoEvents),
        android: false,
        platform: Arc::new(NativePlatform::new()),
    });
    let config = format!(
        "dns:\n  enable: true\n  listen: {address}\n  nameserver:\n    - {}\nrules:\n  - MATCH,DIRECT\n",
        upstream.local_addr().unwrap()
    );
    std::fs::write(home.path().join("config.yaml"), config).unwrap();
    drop(reserved);
    let home_dir = home.path().to_str().unwrap();
    let request = || SetupRequest {
        source: crate::ProfileSource::Working,
        selected: BTreeMap::new(),
        options: CoreOptions::default(),
    };
    engine.init_async(home_dir, 0).await.unwrap();
    engine.setup(request()).await.unwrap();
    engine.start_listeners().await;
    assert!(engine.faults.list().is_empty());

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_query =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07udpwait\x04test\x00\x00\x01\x00\x01";
    udp.send_to(udp_query, address).await.unwrap();
    let mut received = [0; 512];
    tokio::time::timeout(Duration::from_secs(10), upstream.recv_from(&mut received))
        .await
        .unwrap()
        .unwrap();
    let mut tcp = TcpStream::connect(address).await.unwrap();
    let tcp_query =
        b"\x56\x78\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07tcpwait\x04test\x00\x00\x01\x00\x01";
    tcp.write_u16(u16::try_from(tcp_query.len()).unwrap())
        .await
        .unwrap();
    tcp.write_all(tcp_query).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), upstream.recv_from(&mut received))
        .await
        .unwrap()
        .unwrap();

    tokio::time::timeout(Duration::from_secs(10), engine.shutdown())
        .await
        .expect("shutdown waited for an unanswered DNS query");
    let rebound_udp = UdpSocket::bind(address).await.unwrap();
    let rebound_tcp = TcpListener::bind(address).await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), tcp.read(&mut received))
            .await
            .unwrap()
            .unwrap(),
        0,
        "a DNS stream outlived shutdown"
    );
    drop((rebound_udp, rebound_tcp));
    engine.init_async(home_dir, 0).await.unwrap();
    engine.setup(request()).await.unwrap();
    engine.start_listeners().await;
    assert!(engine.faults.list().is_empty());
    assert_eq!(
        UdpSocket::bind(address).await.unwrap_err().kind(),
        std::io::ErrorKind::AddrInUse
    );
    engine.shutdown().await;
}

#[derive(Default)]
struct GeoPhases(StdMutex<Vec<ResourcePhase>>);

impl EventSink for GeoPhases {
    fn enabled(&self) -> bool {
        true
    }

    fn publish(&self, event: CoreEvent) {
        if let CoreEvent::Resource(update) = event {
            lock(&self.0).push(update.phase);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_ends_a_geo_update_in_flight_and_frees_its_claim() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    let home = tempfile::tempdir().unwrap();
    let phases = Arc::new(GeoPhases::default());
    let engine = Engine::new(EngineConfig {
        sink: phases.clone(),
        android: false,
        platform: Arc::new(NativePlatform::new()),
    });
    let home_dir = home.path().to_str().unwrap();
    engine.init(home_dir, 0).unwrap();
    let config =
        format!("geox-url:\n  asn: http://127.0.0.1:{port}/asn\nrules:\n  - MATCH,DIRECT\n");
    std::fs::write(home.path().join("config.yaml"), config).unwrap();
    engine
        .setup(SetupRequest {
            source: crate::ProfileSource::Working,
            selected: BTreeMap::new(),
            options: CoreOptions::default(),
        })
        .await
        .unwrap();
    engine.geo_update("ASN").unwrap();
    let (mut download, _) = tokio::time::timeout(Duration::from_secs(10), server.accept())
        .await
        .unwrap()
        .unwrap();
    let mut request = [0; 1024];
    let _ = download.read(&mut request).await.unwrap();

    tokio::time::timeout(Duration::from_secs(10), engine.shutdown())
        .await
        .expect("shutdown waited out the download");
    assert!(
        matches!(lock(&phases.0).last(), Some(ResourcePhase::Failed(_))),
        "the update was still running when shutdown returned"
    );
    engine.init(home_dir, 0).unwrap();
    assert!(engine.geo_update("ASN").is_ok());
    engine.shutdown().await;
}

pub(super) fn quiet_config() -> EngineConfig {
    EngineConfig {
        sink: Arc::new(NoEvents),
        android: false,
        platform: Arc::new(NativePlatform::new()),
    }
}

pub(super) fn bare_engine() -> Arc<Engine> {
    Engine::new(quiet_config())
}

#[tokio::test]
async fn shutdown_stops_the_proxy_tasks_and_waits_for_their_teardown() {
    let engine = bare_engine();
    let tasks = engine.shared.proxy_tasks.tasks();
    let torn_down = Arc::new(AtomicBool::new(false));
    tasks.spawn(std::future::pending());
    tasks.spawn_detached(std::future::pending());
    tasks.spawn_to_end({
        let (tasks, torn_down) = (tasks.clone(), torn_down.clone());
        async move {
            tasks.stopped().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            torn_down.store(true, Ordering::SeqCst);
        }
    });
    engine.shutdown().await;
    assert!(torn_down.load(Ordering::SeqCst));
    assert!(engine.tasks.is_empty());
    let next = engine.shared.proxy_tasks.tasks();
    let (ran, done) = tokio::sync::oneshot::channel();
    next.spawn(async move {
        let _ = ran.send(());
    });
    assert!(
        done.await.is_ok(),
        "a config built after shutdown starts stopped"
    );
}

#[tokio::test(start_paused = true)]
async fn shutdown_returns_at_its_bound_when_a_task_never_ends() {
    let engine = bare_engine();
    engine
        .shared
        .proxy_tasks
        .tasks()
        .spawn_to_end(std::future::pending());
    let started = tokio::time::Instant::now();
    engine.shutdown().await;
    let took = started.elapsed();
    assert!(
        (SHUTDOWN_GRACE..SHUTDOWN_GRACE + Duration::from_secs(1)).contains(&took),
        "{took:?}"
    );
    assert_eq!(engine.tasks.len(), 1);
}

#[tokio::test]
async fn configured_follows_applied_through_home_switch_and_teardown() {
    let (engine, _, _home) = running("rules:\n  - MATCH,DIRECT\n").await;
    assert!(engine.is_configured());

    let new_home = tempfile::tempdir().unwrap();
    engine
        .init_async(new_home.path().to_str().unwrap(), 1)
        .await
        .unwrap();
    let applied_stop = engine.state.lock().await.as_ref().unwrap().stop.clone();
    assert!(
        engine.is_configured(),
        "switching home preserves the applied config"
    );

    let (release, held) = tokio::sync::oneshot::channel::<()>();
    engine.own.spawn_to_end(async move {
        let _ = held.await;
    });
    let teardown = engine.own.spawn_independent({
        let engine = engine.clone();
        async move { engine.shutdown().await }
    });
    tokio::time::timeout(Duration::from_secs(10), applied_stop.cancelled())
        .await
        .expect("teardown retires the applied config");
    assert!(!teardown.is_finished());
    let configured_during_teardown = engine.is_configured();
    drop(release);
    teardown.await.unwrap();

    assert!(
        !configured_during_teardown,
        "the retired config is no longer in force"
    );
    assert_eq!(engine.is_configured(), engine.state.lock().await.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(
    clippy::disallowed_methods,
    reason = "an echo origin and a silent DNS upstream outside the core"
)]
async fn shutdown_leaves_no_task_of_a_live_flow_a_resolver_or_a_group_running() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = origin.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = origin.accept().await {
            tokio::spawn(async move {
                let mut buf = [0; 64];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = silent.local_addr().unwrap();
    let (engine, port, _home) = running(&format!(
        "dns:\n  enable: true\n  nameserver:\n    - {upstream}\n\
         proxy-groups:\n  - {{name: g, type: url-test, proxies: [DIRECT], url: 'http://{target}/', interval: 60}}\n\
         rules:\n  - MATCH,g\n"
    ))
    .await;
    let (mut client, _) = socks(port, 1, target).await;
    client.write_all(b"ping").await.unwrap();
    let mut echoed = [0; 4];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping");
    assert!(!engine.tasks.is_empty());

    let started = tokio::time::Instant::now();
    engine.shutdown().await;
    assert!(engine.tasks.is_empty(), "{} tasks left", engine.tasks.len());
    assert!(
        started.elapsed() < SHUTDOWN_GRACE,
        "{:?}",
        started.elapsed()
    );
}

/// An engine started from `config` plus a free mixed port, with its listeners up.
pub(super) async fn running(config: &str) -> (Arc<Engine>, u16, tempfile::TempDir) {
    running_as(bare_engine(), config).await
}

/// As [`running`], for an engine the test built.
pub(super) async fn running_as(
    engine: Arc<Engine>,
    config: &str,
) -> (Arc<Engine>, u16, tempfile::TempDir) {
    let mixed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = mixed.local_addr().unwrap().port();
    drop(mixed);
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join("config.yaml"),
        format!("mixed-port: {port}\n{config}"),
    )
    .unwrap();
    engine
        .init_async(home.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    engine.setup(setup_request()).await.unwrap();
    engine.start_listeners().await;
    (engine, port, home)
}

/// The profile an apply would install from `source`, read as the apply reads it.
async fn staged(
    engine: &Engine,
    home: &Arc<HomeDir>,
    source: ProfileSource,
) -> Option<concord_config::Profile> {
    match apply::load_profile_checked(&engine.shared, home, source, |_| Ok(())).await {
        Ok(Ok((profile, (), _))) => Some(profile),
        _ => None,
    }
}

pub(super) fn setup_request() -> SetupRequest {
    SetupRequest {
        source: crate::ProfileSource::Working,
        selected: BTreeMap::new(),
        options: CoreOptions::default(),
    }
}

const UNBUILDABLE: &str = "mixed-port: 0\ngeox-url:\n  mmdb: http://127.0.0.1:1/country.mmdb\n\
                           tls:\n  custom-certificates: [not a certificate]\n\
                           rules:\n  - GEOIP,CN,DIRECT\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_core_that_owns_its_profile_keeps_running_the_one_a_rejected_profile_would_replace() {
    let engine = bare_engine();
    engine.set_profile_controller(true);
    let (engine, port, home) = running_as(engine, "rules:\n  - MATCH,DIRECT\n").await;
    let working = std::fs::read(home.path().join("config.yaml")).unwrap();

    let rejected = engine
        .setup(SetupRequest {
            source: ProfileSource::Text(UNBUILDABLE.into()),
            ..setup_request()
        })
        .await;
    assert!(
        matches!(
            rejected,
            Err(Failure::ConfigRejected {
                fell_back: false,
                ..
            })
        ),
        "{rejected:?}"
    );
    assert_eq!(
        engine.general().await.unwrap().mixed_port,
        port,
        "the rejected profile replaced the running one"
    );
    assert_eq!(
        std::fs::read(home.path().join("config.yaml")).unwrap(),
        working
    );
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_profile_that_fails_to_build_is_not_saved_as_the_working_one() {
    let (engine, _, home) = running("rules:\n  - MATCH,DIRECT\n").await;
    let working = std::fs::read(home.path().join("config.yaml")).unwrap();

    let rejected = engine
        .setup(SetupRequest {
            source: ProfileSource::Text(UNBUILDABLE.into()),
            ..setup_request()
        })
        .await;
    assert!(
        matches!(rejected, Err(Failure::ConfigRejected { .. })),
        "{rejected:?}"
    );
    assert!(engine.is_configured(), "a host gets the built-in default");
    assert_eq!(
        std::fs::read(home.path().join("config.yaml")).unwrap(),
        working,
        "the profile that was rejected was saved as the working one"
    );
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_profile_that_fails_to_build_leaves_geo_urls_user_agent_and_trust_in_force() {
    let (engine, _, home) = running(
        "global-ua: in-force\ngeox-url:\n  mmdb: http://a.test/country.mmdb\nrules:\n  - MATCH,DIRECT\n",
    )
    .await;
    let identity = engine.shared.fetcher.identity.load_full();
    let urls = engine.shared.geo.urls.load_full();
    assert_eq!(identity.user_agent, "in-force");
    assert_eq!(urls.mmdb, "http://a.test/country.mmdb");
    std::fs::write(
        home.path().join("config.yaml"),
        "global-ua: rejected\ngeox-url:\n  mmdb: http://127.0.0.1:1/country.mmdb\n\
         tls:\n  custom-certificates: [not a certificate]\n\
         rules:\n  - GEOIP,CN,DIRECT\n",
    )
    .unwrap();
    let home_dir = engine.home().unwrap();
    let profile = staged(&engine, &home_dir, ProfileSource::Working)
        .await
        .unwrap();
    let built = apply::build(
        &engine.shared,
        &home_dir,
        profile,
        Arc::new(SelectionStore::new()),
        &CoreOptions::default(),
    )
    .await;
    assert!(built.is_err(), "the country database cannot be downloaded");
    assert!(Arc::ptr_eq(
        &engine.shared.fetcher.identity.load_full(),
        &identity
    ));
    assert!(Arc::ptr_eq(&engine.shared.geo.urls.load_full(), &urls));
    engine.shutdown().await;
}

/// Sends a SOCKS5 request for `target` with `command` (1 connect, 3 UDP associate) and returns
/// the stream with the address the reply binds.
#[expect(clippy::disallowed_methods, reason = "a client outside the core")]
pub(super) async fn socks(port: u16, command: u8, target: SocketAddr) -> (TcpStream, SocketAddr) {
    let SocketAddr::V4(v4) = target else {
        panic!("IPv4 expected")
    };
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    client.read_exact(&mut method).await.unwrap();
    let mut request = vec![5, command, 0, 1];
    request.extend_from_slice(&v4.ip().octets());
    request.extend_from_slice(&v4.port().to_be_bytes());
    client.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0);
    let bound = SocketAddr::from((
        [reply[4], reply[5], reply[6], reply[7]],
        u16::from_be_bytes([reply[8], reply[9]]),
    ));
    (client, bound)
}

/// An engine routing everything to a SOCKS5 node that takes each connection and never answers,
/// so a flow stays in its dial; the receiver hears each dial arrive.
async fn dialing_a_silent_node() -> (
    Arc<Engine>,
    u16,
    mpsc::UnboundedReceiver<()>,
    tempfile::TempDir,
) {
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let node = silent.local_addr().unwrap().port();
    let (arrived, dials) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = silent.accept().await {
            held.push(stream);
            let _ = arrived.send(());
        }
    });
    let (engine, port, home) = running(&format!(
        "proxies:\n  - {{name: silent, type: socks5, server: 127.0.0.1, port: {node}, udp: true}}\n\
         rules:\n  - MATCH,silent\n"
    ))
    .await;
    (engine, port, dials, home)
}

async fn shuts_down_promptly(engine: &Arc<Engine>) {
    assert!(!engine.tasks.is_empty());
    let started = tokio::time::Instant::now();
    engine.shutdown().await;
    assert!(engine.tasks.is_empty(), "{} tasks left", engine.tasks.len());
    assert!(
        started.elapsed() < SHUTDOWN_GRACE / 2,
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_ends_a_tcp_flow_still_dialing_its_node() {
    let (engine, port, mut dials, _home) = dialing_a_silent_node().await;
    let _client = socks(port, 1, SocketAddr::from(([192, 0, 2, 1], 80))).await;
    tokio::time::timeout(Duration::from_secs(5), dials.recv())
        .await
        .unwrap();
    shuts_down_promptly(&engine).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[expect(clippy::disallowed_methods, reason = "a client outside the core")]
async fn shutdown_ends_a_udp_flow_still_associating_with_its_node() {
    let (engine, port, mut dials, _home) = dialing_a_silent_node().await;
    let (_control, relay) = socks(port, 3, SocketAddr::from(([0, 0, 0, 0], 0))).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut packet = vec![0, 0, 0, 1, 192, 0, 2, 1, 0, 53];
    packet.extend_from_slice(b"datagram");
    socket.send_to(&packet, relay).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), dials.recv())
        .await
        .unwrap();
    shuts_down_promptly(&engine).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[expect(clippy::disallowed_methods, reason = "a client outside the core")]
async fn shutdown_closes_a_connection_still_in_its_handshake() {
    let (engine, port, _home) = running("rules:\n  - MATCH,DIRECT\n").await;
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(&[5]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    shuts_down_promptly(&engine).await;
    let mut rest = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(1), client.read(&mut rest)).await;
    assert!(
        matches!(read, Ok(Ok(0) | Err(_))),
        "the connection stayed open: {read:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_reload_and_rule_stats_toggle_stay_in_step() {
    use concord_common::{Address, FlowMeta, InboundInfo, InboundKind, Network, RouteState};
    use concord_rules::{MatchCtx, Step};

    let flow = FlowMeta {
        dscp: 0,
        network: Network::Tcp,
        inbound: InboundInfo::new(InboundKind::Socks5),
        src: "127.0.0.1:12345".parse().unwrap(),
        dst: Address::Socket("127.0.0.1:443".parse().unwrap()),
    };
    let state = RouteState::seed(&flow.dst);
    let home = tempfile::tempdir().unwrap();
    let engine = Engine::new(EngineConfig {
        sink: Arc::new(NoEvents),
        android: false,
        platform: Arc::new(NativePlatform::new()),
    });
    engine.init(home.path().to_str().unwrap(), 0).unwrap();
    let write_cfg = |round: usize| {
        let config = format!("rules:\n  - DOMAIN,r{round}.example.test,DIRECT\n  - MATCH,DIRECT\n");
        std::fs::write(home.path().join("config.yaml"), config).unwrap();
    };
    write_cfg(0);
    engine
        .setup(SetupRequest {
            source: crate::ProfileSource::Working,
            selected: BTreeMap::new(),
            options: CoreOptions::default(),
        })
        .await
        .unwrap();

    for expected_end in [true, false] {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let eng_bg = engine.clone();
        let toggler = std::thread::spawn(move || {
            let mut next = !expected_end;
            while !stop_bg.load(Ordering::Relaxed) {
                eng_bg.set_rule_stats_enabled(next);
                next = !next;
            }
            eng_bg.set_rule_stats_enabled(expected_end);
        });
        for round in 1..=8 {
            write_cfg(round);
            engine
                .setup(SetupRequest {
                    source: crate::ProfileSource::Working,
                    selected: BTreeMap::new(),
                    options: CoreOptions::default(),
                })
                .await
                .unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        toggler.join().unwrap();

        let runtime = engine.runtime().unwrap();
        let mut run = runtime.program.start();
        let step = run.step(&flow, &state, &MatchCtx::new(&runtime.geo));
        assert!(matches!(
            step,
            Step::Candidate {
                target: "DIRECT",
                ..
            }
        ));
        let _ = run.finish();
        assert_eq!(engine.rules()[1].hit_count, u64::from(expected_end));
    }

    shuts_down_promptly(&engine).await;
}

#[cfg(unix)]
fn minimal_geosite_bytes() -> Vec<u8> {
    // GeoSiteList { entry: [GeoSiteEntry { country_code: "CN", domain: [Domain { type: 2, value: "baidu.com" }] }] }
    let mut domain = vec![0x08, 0x02, 0x12, 9];
    domain.extend_from_slice(b"baidu.com");
    let mut entry = vec![0x0a, 2, b'C', b'N', 0x12, domain.len() as u8];
    entry.extend_from_slice(&domain);
    let mut list = vec![0x0a, entry.len() as u8];
    list.extend_from_slice(&entry);
    list
}

pub(crate) fn minimal_mmdb_bytes() -> Vec<u8> {
    fn ctrl(out: &mut Vec<u8>, kind: u8, size: usize) {
        let (ext, bits) = if kind > 7 { (kind - 7, 0) } else { (0, kind) };
        out.push((bits << 5) | (size as u8));
        if kind > 7 {
            out.push(ext);
        }
    }
    fn s(out: &mut Vec<u8>, text: &str) {
        ctrl(out, 2, text.len());
        out.extend_from_slice(text.as_bytes());
    }
    fn uint(out: &mut Vec<u8>, kind: u8, val: u64) {
        let bytes: Vec<u8> = val
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        ctrl(out, kind, bytes.len());
        out.extend_from_slice(&bytes);
    }

    // 1 node (6 bytes for 24-bit records pointing to node_count=1 = empty) + 16-byte separator.
    let mut out = vec![0, 0, 1, 0, 0, 1];
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
    ctrl(&mut out, 7, 9);
    s(&mut out, "binary_format_major_version");
    uint(&mut out, 5, 2);
    s(&mut out, "binary_format_minor_version");
    uint(&mut out, 5, 0);
    s(&mut out, "build_epoch");
    uint(&mut out, 9, 1);
    s(&mut out, "database_type");
    s(&mut out, "GeoLite2-Country");
    s(&mut out, "description");
    ctrl(&mut out, 7, 1);
    s(&mut out, "en");
    s(&mut out, "test");
    s(&mut out, "ip_version");
    uint(&mut out, 5, 4);
    s(&mut out, "languages");
    ctrl(&mut out, 11, 1);
    s(&mut out, "en");
    s(&mut out, "node_count");
    uint(&mut out, 6, 1);
    s(&mut out, "record_size");
    uint(&mut out, 5, 24);
    out
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn elevated_engine_geo_store_and_file_digest_reject_links_while_unprivileged_allows_symlinks()
{
    use std::os::unix::fs::{MetadataExt, symlink};

    use concord_rules::geo::GeoFile;

    use crate::resources::file_digest;

    let mmdb = minimal_mmdb_bytes();
    let geosite = minimal_geosite_bytes();

    // 1. Unprivileged Engine::init keeps symlink support (e.g. Nix store / shared system dirs).
    let shared = tempfile::tempdir().unwrap();
    let unpriv_dir = tempfile::tempdir().unwrap();
    std::fs::write(shared.path().join("Country.mmdb"), &mmdb).unwrap();
    std::fs::write(shared.path().join("GeoSite.dat"), &geosite).unwrap();
    symlink(
        shared.path().join("Country.mmdb"),
        unpriv_dir.path().join("Country.mmdb"),
    )
    .unwrap();
    symlink(
        shared.path().join("GeoSite.dat"),
        unpriv_dir.path().join("GeoSite.dat"),
    )
    .unwrap();

    let unpriv_engine = Engine::new(EngineConfig {
        sink: Arc::new(concord_common::NullSink),
        android: false,
        platform: Arc::new(NativePlatform::new()),
    });
    unpriv_engine
        .init(unpriv_dir.path().to_str().unwrap(), 0)
        .unwrap();
    assert!(
        unpriv_engine.shared.geo.store.ensure(GeoFile::Mmdb).is_ok(),
        "unprivileged mode must allow symlinked Country.mmdb"
    );
    assert!(
        unpriv_engine
            .shared
            .geo
            .store
            .site_slot("cn")
            .unwrap()
            .matches("www.baidu.com"),
        "unprivileged mode must allow symlinked GeoSite.dat"
    );
    let unpriv_home = unpriv_engine.home().unwrap();
    assert!(
        file_digest(
            &unpriv_home,
            &unpriv_dir.path().join("Country.mmdb"),
            concord_common::budget::DEFAULT_GEO_LIMIT,
        )
        .unwrap()
        .is_some()
    );
    unpriv_engine.shutdown().await;

    // 2. Elevated Engine::init_with_home rejects hard-linked & symlinked Country.mmdb / GeoSite.dat.
    let elev_dir = tempfile::tempdir().unwrap();
    let meta = std::fs::metadata(elev_dir.path()).unwrap();
    let elev_engine = Engine::new(EngineConfig {
        sink: Arc::new(concord_common::NullSink),
        android: false,
        platform: Arc::new(NativePlatform::new()),
    });
    elev_engine
        .init_with_home(
            HomeDir::with_owner(elev_dir.path(), meta.uid(), meta.gid()),
            0,
        )
        .unwrap();
    let elev_home = elev_engine.home().unwrap();

    // Hard links inside home must be rejected by both GeoStore openers and file_digest.
    std::fs::write(elev_dir.path().join("orig.mmdb"), &mmdb).unwrap();
    std::fs::hard_link(
        elev_dir.path().join("orig.mmdb"),
        elev_dir.path().join("Country.mmdb"),
    )
    .unwrap();
    std::fs::write(elev_dir.path().join("orig.dat"), &geosite).unwrap();
    std::fs::hard_link(
        elev_dir.path().join("orig.dat"),
        elev_dir.path().join("GeoSite.dat"),
    )
    .unwrap();
    assert!(
        elev_engine.shared.geo.store.ensure(GeoFile::Mmdb).is_err(),
        "elevated GeoStore must reject hard-linked Country.mmdb"
    );
    assert!(
        elev_engine.shared.geo.store.site_slot("cn").is_err(),
        "elevated GeoStore must reject hard-linked GeoSite.dat"
    );
    assert!(
        file_digest(
            &elev_home,
            &elev_dir.path().join("Country.mmdb"),
            concord_common::budget::DEFAULT_GEO_LIMIT,
        )
        .is_err(),
        "elevated file_digest must reject hard link"
    );

    // Symlinks to external dir must also be rejected when elevated.
    std::fs::remove_file(elev_dir.path().join("Country.mmdb")).unwrap();
    std::fs::remove_file(elev_dir.path().join("GeoSite.dat")).unwrap();
    symlink(
        shared.path().join("Country.mmdb"),
        elev_dir.path().join("Country.mmdb"),
    )
    .unwrap();
    symlink(
        shared.path().join("GeoSite.dat"),
        elev_dir.path().join("GeoSite.dat"),
    )
    .unwrap();
    assert!(elev_engine.shared.geo.store.ensure(GeoFile::Mmdb).is_err());
    assert!(elev_engine.shared.geo.store.site_slot("cn").is_err());
    assert!(
        file_digest(
            &elev_home,
            &elev_dir.path().join("Country.mmdb"),
            concord_common::budget::DEFAULT_GEO_LIMIT,
        )
        .is_err()
    );

    // Single-link regular files inside home succeed when elevated.
    std::fs::remove_file(elev_dir.path().join("Country.mmdb")).unwrap();
    std::fs::remove_file(elev_dir.path().join("GeoSite.dat")).unwrap();
    std::fs::write(elev_dir.path().join("Country.mmdb"), &mmdb).unwrap();
    std::fs::write(elev_dir.path().join("GeoSite.dat"), &geosite).unwrap();
    assert!(elev_engine.shared.geo.store.ensure(GeoFile::Mmdb).is_ok());
    assert!(
        elev_engine
            .shared
            .geo
            .store
            .site_slot("cn")
            .unwrap()
            .matches("www.baidu.com")
    );
    assert!(
        file_digest(
            &elev_home,
            &elev_dir.path().join("Country.mmdb"),
            concord_common::budget::DEFAULT_GEO_LIMIT,
        )
        .unwrap()
        .is_some()
    );
    elev_engine.shutdown().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn elevated_engine_callers_reject_hard_links_and_symlink_parents() {
    use std::os::unix::fs::{MetadataExt, symlink};

    use concord_config::provider::{RuleBehavior, RuleFormat, RuleProviderDef, RuleSource};
    use concord_rules::RuleSetStore;

    use crate::resources::RuleProviders;

    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let meta = std::fs::metadata(dir.path()).unwrap();
    let engine = Engine::new(EngineConfig {
        sink: Arc::new(concord_common::NullSink),
        android: false,
        platform: Arc::new(NativePlatform::new()),
    });
    engine
        .init_with_home(HomeDir::with_owner(dir.path(), meta.uid(), meta.gid()), 0)
        .unwrap();
    let home = engine.home().unwrap();

    let cfg_yaml = "proxies:\n  - name: p1\n    type: socks5\n    server: 1.2.3.4\n    port: 1080\nrules:\n  - MATCH,DIRECT\n";
    let ext_cfg = outside.path().join("ext.yaml");
    std::fs::write(&ext_cfg, cfg_yaml).unwrap();
    std::fs::write(dir.path().join("orig_cfg.yaml"), cfg_yaml).unwrap();
    std::fs::hard_link(
        dir.path().join("orig_cfg.yaml"),
        dir.path().join("config.yaml"),
    )
    .unwrap();

    // 1. An apply refuses an external source, a hard-linked source and a hard-linked config.yaml.
    assert!(
        staged(
            &engine,
            &home,
            ProfileSource::Merged {
                path: ext_cfg.to_string_lossy().into_owned(),
                overlay: "{}".into()
            }
        )
        .await
        .is_none(),
        "an apply must refuse an external source when elevated"
    );
    assert!(
        staged(
            &engine,
            &home,
            ProfileSource::Merged {
                path: dir
                    .path()
                    .join("config.yaml")
                    .to_string_lossy()
                    .into_owned(),
                overlay: "{}".into()
            }
        )
        .await
        .is_none(),
        "an apply must refuse a hard-linked source when elevated"
    );
    assert!(
        staged(&engine, &home, ProfileSource::Working)
            .await
            .is_none(),
        "an apply must refuse a hard-linked config.yaml when elevated"
    );

    // 2. proxy.definition rejects hard-linked config.yaml and reads single-link config.yaml.
    assert!(
        engine.proxy_definition("p1".into()).await.is_err(),
        "proxy_definition must reject hard-linked config.yaml when elevated"
    );
    std::fs::remove_file(dir.path().join("config.yaml")).unwrap();
    std::fs::write(dir.path().join("config.yaml"), cfg_yaml).unwrap();
    assert!(
        engine
            .proxy_definition("p1".into())
            .await
            .unwrap()
            .is_some()
    );

    // 3. apply::module_texts rejects hard-linked module file.
    let mitm_dir = dir.path().join("mitm");
    std::fs::create_dir_all(&mitm_dir).unwrap();
    std::fs::write(dir.path().join("orig.sgmodule"), "#!name=m\n").unwrap();
    std::fs::hard_link(
        dir.path().join("orig.sgmodule"),
        mitm_dir.join("hard.sgmodule"),
    )
    .unwrap();
    let cfg_with_mod =
        "mitm:\n  modules:\n    - name: m\n      path: hard.sgmodule\nrules:\n  - MATCH,DIRECT\n";
    std::fs::write(dir.path().join("config.yaml"), cfg_with_mod).unwrap();
    let profile = staged(&engine, &home, ProfileSource::Working)
        .await
        .unwrap();
    assert!(
        matches!(
            profile.modules.first().and_then(|m| m.problem.as_ref()),
            Some(concord_config::mitm::modules::ModuleProblem::Unreadable { .. })
        ),
        "hard-linked MITM module must be unreadable: {:?}",
        profile.modules
    );

    // 4. ModuleResources::open ignores hard-linked module-resources.json and reads single-link.
    #[cfg(feature = "mitm")]
    {
        use crate::engine::mitm::ModuleResources;
        let store_dir = tempfile::tempdir().unwrap();
        let store_meta = std::fs::metadata(store_dir.path()).unwrap();
        let store_home = Arc::new(HomeDir::with_owner(
            store_dir.path(),
            store_meta.uid(),
            store_meta.gid(),
        ));
        let store_mitm_dir = store_dir.path().join("mitm");
        let res_dir = store_mitm_dir.join("resources");
        std::fs::create_dir_all(&res_dir).unwrap();
        std::fs::write(res_dir.join("x.js"), b"x-body").unwrap();
        let index_file = store_mitm_dir.join("module-resources.json");
        let index_body = r#"{"urls":{"https://a.test/x":{"file":"x.js"}}}"#;
        std::fs::write(store_dir.path().join("orig_index.json"), index_body).unwrap();
        std::fs::hard_link(store_dir.path().join("orig_index.json"), &index_file).unwrap();
        let hard_store = ModuleResources::open(super::mitm::StoreHandles {
            home: store_home.clone(),
            fetcher: engine.shared.fetcher.clone(),
            events: engine.ordered_events.clone(),
            table: engine.table.clone(),
            io_tasks: engine.shared.proxy_tasks.tasks(),
            apply_gate: Arc::new(tokio::sync::Mutex::new(())),
        });
        assert_eq!(
            hard_store.stored("https://a.test/x"),
            None,
            "ModuleResources::open must reject hard-linked module-resources.json when elevated"
        );
        drop(hard_store);
        std::fs::remove_file(&index_file).unwrap();
        std::fs::write(&index_file, index_body).unwrap();
        let ok_store = ModuleResources::open(super::mitm::StoreHandles {
            home: store_home,
            fetcher: engine.shared.fetcher.clone(),
            events: engine.ordered_events.clone(),
            table: engine.table.clone(),
            io_tasks: engine.shared.proxy_tasks.tasks(),
            apply_gate: Arc::new(tokio::sync::Mutex::new(())),
        });
        let expected = format!(
            "managed/{}",
            concord_config::mitm::modules::stored_name("https://a.test/x", b"x-body")
        );
        assert_eq!(
            ok_store.stored("https://a.test/x").as_deref(),
            Some(expected.as_str())
        );
        drop(ok_store);
    }

    // 5. ruleSet.compile rejects hard-linked local file and reads single-link file.
    let rules_dir = dir.path().join("providers/rules");
    std::fs::create_dir_all(&rules_dir).unwrap();
    let rule_body = "payload:\n  - example.com\n";
    std::fs::write(dir.path().join("orig_rules.yaml"), rule_body).unwrap();
    std::fs::hard_link(
        dir.path().join("orig_rules.yaml"),
        rules_dir.join("hard.yaml"),
    )
    .unwrap();
    std::fs::write(rules_dir.join("ok.yaml"), rule_body).unwrap();
    assert!(
        engine.compile_rule_set("hard.yaml", "").await.is_err(),
        "compile_rule_set must reject hard link when elevated"
    );
    assert!(engine.compile_rule_set("ok.yaml", "").await.is_ok());

    // 6. RuleProviders initial/pull reject hard-linked file and post-init symlink-parent swap.
    let rp_sub = dir.path().join("rp/sub");
    std::fs::create_dir_all(&rp_sub).unwrap();
    std::fs::write(rp_sub.join("list.yaml"), rule_body).unwrap();
    let def = RuleProviderDef {
        name: "rp1".into(),
        behavior: RuleBehavior::Domain,
        format: RuleFormat::Yaml,
        source: RuleSource::File {
            path: "rp/sub/list.yaml".into(),
        },
        interval: 0,
        fallback: Vec::new(),
        path_in_bundle: String::new(),
        raw: Default::default(),
    };
    let rp_store = Arc::new(RuleSetStore::new());
    let make_providers = || {
        RuleProviders::new(
            std::slice::from_ref(&def),
            &rp_store,
            &engine.shared.geo,
            home.clone(),
            engine.shared.fetcher.clone(),
            Arc::new(concord_common::NullSink),
            engine.shared.route.clone(),
        )
        .unwrap()
    };
    let providers = make_providers();
    let fresh_hardlink = make_providers();
    let fresh_symlink = make_providers();
    assert!(providers.initial(&providers.list[0]).await.is_ok());
    assert!(providers.pull(&providers.list[0]).await.is_ok());

    // Replace target with a hard link after RuleProviders::new.
    std::fs::remove_file(rp_sub.join("list.yaml")).unwrap();
    std::fs::hard_link(dir.path().join("orig_rules.yaml"), rp_sub.join("list.yaml")).unwrap();
    assert!(
        fresh_hardlink
            .initial(&fresh_hardlink.list[0])
            .await
            .is_err(),
        "RuleProviders::initial must reject hard link when elevated"
    );
    assert!(
        providers.pull(&providers.list[0]).await.is_err(),
        "RuleProviders::pull must reject hard link when elevated"
    );

    // Replace parent directory with a symlink to outside after RuleProviders::new.
    std::fs::remove_dir_all(&rp_sub).unwrap();
    std::fs::write(outside.path().join("list.yaml"), rule_body).unwrap();
    symlink(outside.path(), &rp_sub).unwrap();
    assert!(
        fresh_symlink.initial(&fresh_symlink.list[0]).await.is_err(),
        "RuleProviders::initial must reject post-init symlink parent swap"
    );
    assert!(
        providers.pull(&providers.list[0]).await.is_err(),
        "RuleProviders::pull must reject post-init symlink parent swap"
    );

    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[expect(clippy::disallowed_methods, reason = "loopback test client and server")]
async fn inbound_https_forward_uses_installed_trust_and_ignores_failed_candidate_build() {
    use tokio_rustls::TlsAcceptor;

    async fn start_https(body: &'static str) -> (u16, String, tokio::task::JoinHandle<()>) {
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, body);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let pem = ca_params.self_signed(&ca_key).unwrap().pem();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        let tls_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(socket).await else {
                        return;
                    };
                    let mut head = Vec::new();
                    let mut buf = [0u8; 512];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        let Ok(n) = tls.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        head.extend_from_slice(&buf[..n]);
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        (port, pem, task)
    }

    fn yaml_with_cert(pem: &str, extra: &str) -> String {
        let indented: String = pem.lines().map(|line| format!("      {line}\n")).collect();
        format!("tls:\n  custom-certificates:\n    - |\n{indented}{extra}")
    }

    async fn proxy_https_get(proxy_port: u16, target_port: u16) -> String {
        let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        let req = format!(
            "GET https://127.0.0.1:{target_port}/ HTTP/1.1\r\n\
             Host: 127.0.0.1:{target_port}\r\n\
             Connection: close\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let outcome =
            tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut out)).await;
        let read = out.len();
        match outcome {
            Err(_) => panic!("GET to port {target_port} timed out after {read} bytes"),
            Ok(Err(err)) => panic!("GET to port {target_port} failed after {read} bytes: {err}"),
            Ok(Ok(0)) => panic!("GET to port {target_port} ended in EOF with no response"),
            Ok(Ok(_)) => String::from_utf8_lossy(&out).into_owned(),
        }
    }

    let (p1, pem1, srv1) = start_https("from-ca1").await;
    let (p2, pem2, srv2) = start_https("from-ca2").await;

    let (engine, proxy_port, home) =
        running(&yaml_with_cert(&pem1, "rules:\n  - MATCH,DIRECT\n")).await;

    let ok1 = proxy_https_get(proxy_port, p1).await;
    assert!(
        ok1.contains("200 OK") && ok1.ends_with("from-ca1"),
        "{ok1:?}"
    );
    let bad2 = proxy_https_get(proxy_port, p2).await;
    assert!(
        bad2.starts_with("HTTP/1.1 502 Bad Gateway"),
        "untrusted CA 2 unexpectedly accepted: {bad2:?}"
    );

    // Build a failing candidate config carrying CA 2 (warming TrustCache without installing).
    let failing_yaml = yaml_with_cert(
        &pem2,
        &format!(
            "mixed-port: {proxy_port}\n\
             geox-url:\n  mmdb: http://127.0.0.1:1/country.mmdb\n\
             rules:\n  - GEOIP,CN,DIRECT\n"
        ),
    );
    std::fs::write(home.path().join("config.yaml"), failing_yaml).unwrap();
    let home_dir = engine.home().unwrap();
    let profile = staged(&engine, &home_dir, ProfileSource::Working)
        .await
        .unwrap();
    let built = apply::build(
        &engine.shared,
        &home_dir,
        profile,
        Arc::new(SelectionStore::new()),
        &CoreOptions::default(),
    )
    .await;
    assert!(built.is_err(), "candidate build must fail");

    // Re-reconciling listeners on the installed generation must still use CA 1, not CA 2.
    engine.start_listeners().await;
    let still_ok1 = proxy_https_get(proxy_port, p1).await;
    assert!(
        still_ok1.contains("200 OK") && still_ok1.ends_with("from-ca1"),
        "installed CA 1 must survive failed candidate build: {still_ok1:?}"
    );
    let still_bad2 = proxy_https_get(proxy_port, p2).await;
    assert!(
        still_bad2.starts_with("HTTP/1.1 502 Bad Gateway"),
        "failed candidate CA 2 leaked into running listeners: {still_bad2:?}"
    );

    // Installing a valid generation with CA 2 switches the inbound TLS dialer to CA 2.
    let gen2_yaml = yaml_with_cert(
        &pem2,
        &format!("mixed-port: {proxy_port}\nrules:\n  - MATCH,DIRECT\n"),
    );
    std::fs::write(home.path().join("config.yaml"), gen2_yaml).unwrap();
    engine.setup(setup_request()).await.unwrap();
    let ok2 = proxy_https_get(proxy_port, p2).await;
    assert!(
        ok2.contains("200 OK") && ok2.ends_with("from-ca2"),
        "{ok2:?}"
    );
    let bad1 = proxy_https_get(proxy_port, p1).await;
    assert!(
        bad1.starts_with("HTTP/1.1 502 Bad Gateway"),
        "replaced CA 1 still trusted: {bad1:?}"
    );

    srv1.abort();
    srv2.abort();
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_empty_profile_file_changes_nothing() {
    let (engine, port, home) = running("rules:\n  - MATCH,DIRECT\n").await;
    let empty = home.path().join("empty.yaml");
    std::fs::write(&empty, "").unwrap();

    let file = engine
        .read_profile_file(empty.to_str().unwrap().to_string(), 1024)
        .await
        .unwrap();
    let refused = engine
        .setup(SetupRequest {
            source: ProfileSource::File(file),
            ..setup_request()
        })
        .await;
    assert!(matches!(refused, Err(Failure::Config(_))), "{refused:?}");
    assert_eq!(engine.general().await.unwrap().mixed_port, port);
    engine.shutdown().await;
}

#[tokio::test]
async fn a_delay_test_before_any_config_names_the_url_it_would_have_tested() {
    let engine = Engine::new(EngineConfig {
        sink: Arc::new(concord_common::NullSink),
        android: false,
        platform: Arc::new(concord_platform::NativePlatform::new()),
    });
    let result = engine
        .prepare_delay("  ", Default::default(), 0)
        .run(&concord_group::DelayTarget::Named, "n")
        .await;
    assert_eq!(
        (result.url.as_str(), result.value),
        (concord_group::DEFAULT_TEST_URL, -2)
    );
}

/// A directory where the module index belongs makes every write of it fail.
#[cfg(feature = "mitm")]
pub(super) fn block_index(index: &std::path::Path) -> std::path::PathBuf {
    let aside = index.with_extension("aside");
    std::fs::rename(index, &aside).unwrap();
    std::fs::create_dir(index).unwrap();
    aside
}

#[cfg(feature = "mitm")]
pub(super) fn unblock_index(index: &std::path::Path, aside: &std::path::Path) {
    std::fs::remove_dir(index).unwrap();
    std::fs::rename(aside, index).unwrap();
}
