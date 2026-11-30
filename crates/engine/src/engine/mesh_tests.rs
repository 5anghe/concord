//! The connections a joined network makes for itself, to its control and relay servers. They
//! are what brings the network up, so the network neither takes them, carries them, nor is
//! asked for a name on their way.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Weak;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use concord_common::mesh::{MeshClaims, NameClaim};
use concord_common::{Address, CoreError};
use concord_dns::{RESPECT_RULES, UpstreamDialer, UpstreamTunnel};
use concord_test_support::tcp_echo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Semaphore;

use super::tests::{quiet_config, running, running_as, setup_request};
use super::*;

/// A group's settings under which two failed dials would make it test its members.
const TESTED: &str = "url: 'http://127.0.0.1:9/', max-failed-times: 2, lazy: true";

#[derive(Default)]
struct Tailnet {
    asked: AtomicUsize,
}

#[async_trait]
impl MeshClaims for Tailnet {
    fn name(&self, host: &str) -> NameClaim {
        match host.ends_with(".tail.example") {
            true => NameClaim::Yes,
            false => NameClaim::No,
        }
    }

    fn addr(&self, _ip: IpAddr) -> Option<Arc<str>> {
        None
    }

    fn has_subnets(&self) -> bool {
        false
    }

    async fn exchange(&self, _query: &[u8]) -> std::io::Result<Vec<u8>> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        Err(std::io::ErrorKind::Unsupported.into())
    }

    async fn settled(&self) {}
}

/// A server that closes whatever reaches it, and how many connections did.
pub(super) async fn closing() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let reached = Arc::new(AtomicUsize::new(0));
    let count = reached.clone();
    tokio::spawn(async move {
        while listener.accept().await.is_ok() {
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    (port, reached)
}

/// A nameserver for which every name is this device.
pub(super) async fn nameserver() -> u16 {
    let open = Arc::new(Semaphore::new(Semaphore::MAX_PERMITS));
    held_nameserver(open).await.0
}

/// As [`nameserver`], answering a question once `open` has a permit for it, and how many
/// questions reached it.
#[expect(clippy::disallowed_methods, reason = "a server outside the core")]
pub(super) async fn held_nameserver(open: Arc<Semaphore>) -> (u16, Arc<AtomicUsize>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((len, from)) = socket.recv_from(&mut buf).await {
            count.fetch_add(1, Ordering::SeqCst);
            open.acquire().await.unwrap().forget();
            let name_end = buf[12..len].iter().position(|byte| *byte == 0);
            let end = 12 + name_end.unwrap_or(0) + 5;
            let is_a = buf.get(end - 4..end - 2) == Some(&[0, 1]);
            let mut answer = buf[..end].to_vec();
            answer[2..4].copy_from_slice(&[0x81, 0x80]);
            answer[6..12].copy_from_slice(&[0, u8::from(is_a), 0, 0, 0, 0]);
            if is_a {
                answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                answer.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
            }
            let _ = socket.send_to(&answer, from).await;
        }
    });
    (port, asked)
}

/// The dialers a query of the config in force would take, for the resolver and for the
/// network's own lookups.
fn dialers(engine: &Engine) -> (Arc<dyn UpstreamDialer>, Arc<dyn UpstreamDialer>) {
    let runtime = engine.runtime().unwrap();
    let begin = |tunnel: Weak<dyn UpstreamTunnel>| tunnel.upgrade().unwrap().begin();
    (
        begin(runtime.upstreams.general()),
        begin(runtime.upstreams.own()),
    )
}

pub(super) async fn until(what: &str, met: impl Fn() -> bool) {
    let waited = tokio::time::timeout(Duration::from_secs(10), async {
        while !met() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    assert!(waited.await.is_ok(), "{what}");
}

async fn joined(tailnet: &Arc<Tailnet>, config: &str) -> (Arc<Engine>, u16, tempfile::TempDir) {
    let engine = Engine::with_mesh(quiet_config(), tailnet.clone());
    running_as(engine, config).await
}

fn tail_name(host: &str, port: u16) -> Address {
    Address::Domain(format!("{host}.tail.example").into(), port)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_the_network_makes_for_itself_stays_out_of_the_network() {
    let echo = tcp_echo().await;
    let (policy, carried) = closing().await;
    let (hop, hopped) = closing().await;
    let dns = nameserver().await;
    let tailnet = Arc::new(Tailnet::default());
    let (engine, _, _home) = joined(
        &tailnet,
        &format!(
            "hosts: {{echo.tail.example: 127.0.0.1}}\n\
             dns: {{enable: true, nameserver: ['127.0.0.1:{dns}']}}\n\
             proxies:\n  \
             - {{name: TAILSCALE, type: socks5, server: 127.0.0.1, port: {policy}, udp: true}}\n  \
             - {{name: hop, type: socks5, server: hop.tail.example, port: {hop}}}\n\
             rules:\n  - MATCH,DIRECT\n"
        ),
    )
    .await;
    let target = tail_name("echo", echo.port());
    let seen = || {
        (
            carried.load(Ordering::SeqCst),
            hopped.load(Ordering::SeqCst),
            tailnet.asked.load(Ordering::SeqCst),
        )
    };
    let (core, own) = dialers(&engine);

    assert!(core.connect(RESPECT_RULES, &target).await.is_err());
    assert_eq!(seen(), (1, 0, 0), "the network takes its name");
    assert!(core.connect("hop", &target).await.is_err());
    assert_eq!(
        seen(),
        (2, 0, 0),
        "the network carries a node to its server"
    );
    assert!(core.bind_udp(RESPECT_RULES, &target).await.is_err());
    assert_eq!(
        seen(),
        (3, 0, 0),
        "the network takes a datagram to its name"
    );

    let mut stream = own.connect(RESPECT_RULES, &target).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut back = [0u8; 4];
    stream.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"ping");
    assert!(own.connect("hop", &target).await.is_err());
    assert_eq!(seen(), (3, 1, 0));
    assert!(own.bind_udp(RESPECT_RULES, &target).await.is_ok());
    assert_eq!(seen(), (3, 1, 0));
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_the_network_makes_for_itself_is_refused_the_networks_policy() {
    let (policy, carried) = closing().await;
    let (far, reached) = closing().await;
    let tailnet = Arc::new(Tailnet::default());
    let (engine, _, _home) = joined(
        &tailnet,
        &format!(
            "proxies:\n  \
             - {{name: TAILSCALE, type: socks5, server: 127.0.0.1, port: {policy}, udp: true}}\n  \
             - {{name: far, type: socks5, server: 127.0.0.1, port: {far}, udp: true, dialer-proxy: pick}}\n\
             proxy-groups:\n  - {{name: pick, type: select, proxies: [TAILSCALE]}}\n  \
             - {{name: quick, type: url-test, proxies: [TAILSCALE, far], {TESTED}}}\n  \
             - {{name: back, type: fallback, proxies: [far, TAILSCALE], {TESTED}}}\n\
             rules:\n  - DOMAIN,ruled.example,TAILSCALE\n  - DOMAIN,grouped.example,pick\n  \
             - MATCH,DIRECT\n"
        ),
    )
    .await;
    let (core, own) = dialers(&engine);
    let name = |host: &str| Address::Domain(host.into(), 80);
    let asks = [
        (RESPECT_RULES, name("ruled.example")),
        (RESPECT_RULES, name("grouped.example")),
        ("TAILSCALE", name("control.example")),
        ("pick", name("control.example")),
        ("far", name("control.example")),
        ("quick", name("control.example")),
        ("back", name("control.example")),
    ];

    let barred = |refused: Option<std::io::Error>| {
        let refused = refused.expect("refused");
        let barred = matches!(CoreError::of(&refused), Some(CoreError::BarredNode(_)));
        assert!(barred, "{refused}");
    };
    let refuse_all = || async {
        for (via, target) in &asks {
            barred(own.connect(via, target).await.err());
            barred(own.bind_udp(via, target).await.err());
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        carried.load(Ordering::SeqCst)
    };
    let probed = refuse_all().await;
    assert_eq!(
        refuse_all().await,
        probed,
        "only the groups' own tests reach the policy's server"
    );
    assert_eq!(reached.load(Ordering::SeqCst), 0);

    for (via, target) in &asks {
        let before = carried.load(Ordering::SeqCst);
        let _ = core.connect(via, target).await;
        assert!(carried.load(Ordering::SeqCst) > before, "{via} {target}");
    }
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resolvers_upstream_is_dialed_in_the_config_the_resolver_belongs_to() {
    let echo = tcp_echo().await;
    let (policy, carried) = closing().await;
    let (before, to_before) = closing().await;
    let (after, to_after) = closing().await;
    let tailnet = Arc::new(Tailnet::default());
    let config = |hop: u16, rest: &str| {
        format!(
            "hosts: {{echo.tail.example: 127.0.0.1}}\n\
             proxies:\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {hop}}}\n{rest}\
             rules:\n  - MATCH,DIRECT\n"
        )
    };
    let (engine, mixed, home) = joined(&tailnet, &config(before, "")).await;
    let old_runtime = engine.runtime().unwrap();
    let (old, _) = dialers(&engine);

    let policy =
        format!("  - {{name: TAILSCALE, type: socks5, server: 127.0.0.1, port: {policy}}}\n");
    let next = format!("mixed-port: {mixed}\n{}", config(after, &policy));
    std::fs::write(home.path().join("config.yaml"), next).unwrap();
    engine.setup(setup_request()).await.unwrap();
    let (new, _) = dialers(&engine);
    assert!(!Arc::ptr_eq(&old_runtime, &engine.runtime().unwrap()));
    let target = tail_name("echo", echo.port());
    let seen = || {
        let count = |counter: &Arc<AtomicUsize>| counter.load(Ordering::SeqCst);
        (count(&to_before), count(&to_after), count(&carried))
    };

    assert!(old.connect("hop", &target).await.is_err());
    assert_eq!(seen(), (1, 0, 0), "the node of the config before");
    assert!(old.connect(RESPECT_RULES, &target).await.is_ok());
    assert_eq!(
        seen(),
        (1, 0, 0),
        "the config before has no policy for the network"
    );

    assert!(new.connect("hop", &target).await.is_err());
    assert!(new.connect(RESPECT_RULES, &target).await.is_err());
    assert_eq!(
        seen(),
        (1, 1, 1),
        "the node and the network's policy of the config after"
    );
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_made_for_a_networks_own_lookups_unless_a_network_is_joined() {
    let config = "dns: {enable: true, nameserver: ['127.0.0.1:53']}\n\
                  proxies:\n  - {name: TAILSCALE, type: socks5, server: 127.0.0.1, port: 9}\n\
                  rules:\n  - MATCH,DIRECT\n";
    let (plain, _, _plain_home) = running(config).await;
    assert!(!plain.runtime().unwrap().keeps_own_lookups());
    plain.shutdown().await;

    let tailnet = Arc::new(Tailnet::default());
    let (joined, _, _joined_home) = joined(&tailnet, config).await;
    assert!(joined.runtime().unwrap().keeps_own_lookups());
    joined.shutdown().await;
}
