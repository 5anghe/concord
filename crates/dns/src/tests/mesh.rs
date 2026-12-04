use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use async_trait::async_trait;
use concord_common::mesh::{MeshClaims, NameClaim};
use concord_common::sync::lock;
use tokio::sync::Notify;

use super::*;

/// A tailnet that holds `tail.example`, answers its names with 100.64.0.2 and keeps what it was
/// asked. Until `up` it is still coming up and only remembers the suffix.
#[derive(Default)]
struct Tailnet {
    up: AtomicBool,
    came_up: Notify,
    asked: Mutex<Vec<(String, RecordType)>>,
}

impl Tailnet {
    fn running() -> Arc<Tailnet> {
        let tailnet = Arc::new(Tailnet::default());
        tailnet.up.store(true, Ordering::SeqCst);
        tailnet
    }

    fn come_up(&self) {
        self.up.store(true, Ordering::SeqCst);
        self.came_up.notify_waiters();
    }
}

#[async_trait]
impl MeshClaims for Tailnet {
    fn name(&self, host: &str) -> NameClaim {
        let host = host.trim_end_matches('.');
        let held = host.ends_with("tail.example") || host == "phone";
        match (held, self.up.load(Ordering::SeqCst)) {
            (false, _) => NameClaim::No,
            (true, true) => NameClaim::Yes,
            (true, false) => NameClaim::Unsettled,
        }
    }

    fn addr(&self, ip: IpAddr) -> Option<Arc<str>> {
        let held = [super::ip("100.64.0.53"), super::ip("100.64.0.2")].contains(&ip);
        held.then(|| Arc::from("peer"))
    }

    fn subnet(&self, _ip: IpAddr) -> Option<Arc<str>> {
        None
    }

    fn completions(&self, host: &str) -> Vec<String> {
        match host.contains('.') {
            true => Vec::new(),
            false => vec![
                format!("{host}.corp.example"),
                format!("{host}.tail.example"),
            ],
        }
    }

    fn has_subnets(&self) -> bool {
        false
    }

    async fn answer(&self, _host: &str, query: &[u8]) -> std::io::Result<Vec<u8>> {
        let req = parse(query);
        let question = req.queries[0].clone();
        lock(&self.asked).push((crate::msg::msg_domain(&req), question.query_type));
        let mut resp = crate::msg::empty_answer(&req);
        resp.metadata.id = req.metadata.id.wrapping_add(1);
        if crate::msg::msg_domain(&req).ends_with("corp.example") {
            resp.metadata.response_code = ResponseCode::NXDomain;
        } else if question.query_type == RecordType::HTTPS
            && question.name.to_utf8().starts_with("ech.")
        {
            resp.answers = https_ech(Some(ECH.to_vec()))(&req).unwrap().answers;
        } else if question.query_type == RecordType::A {
            let ip = Ipv4Addr::new(100, 64, 0, 2);
            resp.answers
                .push(crate::msg::a_record(&question.name, 60, ip));
        }
        Ok(resp.to_vec().unwrap())
    }

    async fn settled(&self) {
        let came_up = self.came_up.notified();
        if !self.up.load(Ordering::SeqCst) {
            came_up.await;
        }
    }
}

fn joined(config: &concord_config::dns::DnsConfig, tailnet: &Arc<Tailnet>) -> Arc<crate::Resolver> {
    let sink = Arc::new(Sink::default());
    let deps = crate::ResolverDeps {
        mesh: Some(tailnet.clone()),
        ..deps(&sink)
    };
    crate::Resolver::new(config, &HostsConfig::default(), deps).unwrap()
}

#[tokio::test]
async fn a_tailnet_name_is_answered_by_the_tailnet_and_no_upstream_sees_it() {
    let server = serve_udp(answer_with(Ipv4Addr::new(10, 9, 0, 1)), Duration::ZERO).await;
    let tailnet = Tailnet::running();
    let mut cfg = fake_ip_config(server.udp_url());
    cfg.ipv6 = false;
    cfg.nameserver_policy = vec![PolicyEntry {
        key: PolicyKey::Domain("+.tail.example".into()),
        servers: vec![up(&server.udp_url())],
    }];
    let resolver = joined(&cfg, &tailnet);

    let query = query_bytes("phone.tail.example", RecordType::A);
    let reply = parse(&resolver.handle_query(&query, Initiator::App).await.unwrap());
    assert_eq!(first_a(&reply), Some(ip("100.64.0.2")));
    assert_eq!(reply.metadata.id, parse(&query).metadata.id);
    assert!(!resolver.is_fake_ip(ip("100.64.0.2")));
    let text = resolver
        .handle_query(
            &query_bytes("phone.tail.example", RecordType::TXT),
            Initiator::App,
        )
        .await
        .unwrap();
    assert!(parse(&text).answers.is_empty());
    let found = resolver
        .lookup("phone.tail.example", IpVersion::Dual, Initiator::Proxy)
        .await
        .unwrap();
    assert_eq!(found.v4, vec![ip("100.64.0.2")]);
    assert_eq!(server.hits(), 0);
    assert_eq!(
        *lock(&tailnet.asked),
        [
            ("phone.tail.example".to_string(), RecordType::A),
            ("phone.tail.example".to_string(), RecordType::TXT),
            ("phone.tail.example".to_string(), RecordType::A),
            ("phone.tail.example".to_string(), RecordType::AAAA),
        ]
    );

    assert_eq!(
        first_a(&ask_a(&resolver, "a.fake.test").await),
        Some(ip("198.18.0.4"))
    );
    assert_eq!(lock(&tailnet.asked).len(), 4);
}

#[tokio::test]
async fn a_name_the_tailnet_has_no_address_for_is_not_found_and_stays_inside() {
    let server = serve_udp(answer_with(Ipv4Addr::new(10, 9, 0, 1)), Duration::ZERO).await;
    let tailnet = Tailnet::running();
    let resolver = joined(&config(&[server.udp_url()]), &tailnet);
    let err = resolver
        .lookup("phone.tail.example", IpVersion::Ipv6, Initiator::App)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("phone.tail.example"), "{err}");
    assert_eq!(server.hits(), 0);
}

#[tokio::test]
async fn hosts_come_before_the_tailnet() {
    let tailnet = Tailnet::running();
    let hosts = HostsConfig {
        entries: vec![HostEntry {
            domain: "phone.tail.example".into(),
            value: ConfigHostValue::Ips(vec![ip("10.0.0.7")]),
        }],
    };
    let sink = Arc::new(Sink::default());
    let deps = crate::ResolverDeps {
        mesh: Some(tailnet.clone()),
        ..deps(&sink)
    };
    let mut cfg = config(&["udp://127.0.0.1:53".to_string()]);
    cfg.use_hosts = true;
    let resolver = crate::Resolver::new(&cfg, &hosts, deps).unwrap();
    assert_eq!(
        first_a(&ask_a(&resolver, "phone.tail.example").await),
        Some(ip("10.0.0.7"))
    );
    assert!(lock(&tailnet.asked).is_empty());
}

#[tokio::test]
async fn a_name_of_a_tailnet_still_coming_up_waits_for_it() {
    let tailnet = Arc::new(Tailnet::default());
    let resolver = joined(&config(&["udp://127.0.0.1:9".to_string()]), &tailnet);
    let asking = tokio::spawn({
        let resolver = resolver.clone();
        async move { ask_a(&resolver, "phone.tail.example").await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!asking.is_finished());
    tailnet.come_up();
    assert_eq!(first_a(&asking.await.unwrap()), Some(ip("100.64.0.2")));
}

#[tokio::test]
async fn the_tailnets_own_lookups_do_not_ask_the_tailnet() {
    let server = serve_udp(answer_with(Ipv4Addr::new(10, 9, 0, 1)), Duration::ZERO).await;
    let tailnet = Tailnet::running();
    let mut cfg = config(&[server.udp_url()]);
    cfg.ipv6 = false;
    let resolver = joined(&cfg, &tailnet);
    let found = resolver
        .outside_mesh()
        .lookup("control.tail.example", IpVersion::Dual, Initiator::Proxy)
        .await
        .unwrap();
    assert_eq!(found.v4, vec![ip("10.9.0.1")]);
    assert!(lock(&tailnet.asked).is_empty());
}

#[tokio::test]
async fn an_upstream_on_the_tailnet_is_reached_through_it() {
    let tailnet = Tailnet::running();
    let dialer = UdpDialer::new(&["DIRECT"]);
    let sink = Arc::new(Sink::default());
    let mut deps = deps(&sink);
    deps.mesh = Some(tailnet.clone());
    deps.dialer = Arc::downgrade(&dialer) as std::sync::Weak<dyn crate::UpstreamTunnel>;
    let cfg = config(&[
        "udp://100.64.0.53:53".to_string(),
        "udp://127.0.0.1:9".to_string(),
    ]);
    let resolver = crate::Resolver::new(&cfg, &HostsConfig::default(), deps).unwrap();
    let asking = tokio::spawn(async move { lookup_v4(&resolver, "a.over.test").await });
    let through = concord_test_support::eventually(|| !dialer.asked().is_empty()).await;
    asking.abort();
    assert!(through);
    let on_the_tailnet = (
        "TAILSCALE".to_string(),
        Address::Socket("100.64.0.53:53".parse().unwrap()),
    );
    assert!(dialer.asked().iter().all(|asked| *asked == on_the_tailnet));
}

#[tokio::test]
async fn a_nameserver_list_of_only_tailscale_servers_refuses_and_keeps_off_the_fallback() {
    let fallback = serve_udp(answer_with(Ipv4Addr::new(10, 9, 9, 9)), Duration::ZERO).await;
    for lazy in [false, true] {
        let text = format!(
            "dns:\n  enable: true\n  nameserver: ['ts://office', 'tailscale://office']\n  fallback: ['{}']\n  fallback-lazy-query: {lazy}\n",
            fallback.udp_url()
        );
        let profile = concord_config::load_str(&text, &Default::default()).unwrap();
        let sink = Arc::new(Sink::default());
        let resolver = crate::Resolver::new(&profile.dns, &profile.hosts, deps(&sink)).unwrap();
        assert!(lookup_v4(&resolver, "db.office.example").await.is_err());
        let reply = ask_a(&resolver, "db.office.example").await;
        assert_eq!(reply.metadata.response_code, ResponseCode::Refused);
    }
    assert_eq!(fallback.hits(), 0);
}

#[tokio::test]
async fn each_address_of_a_tcp_upstream_gets_the_carrier_it_needs_and_the_next_is_still_tried() {
    let closed = concord_test_support::free_port();
    let two: Handler = Arc::new(|req| {
        let query = req.queries.first()?;
        let mut resp = crate::msg::empty_answer(req);
        if query.query_type == RecordType::A {
            for ip in [Ipv4Addr::LOCALHOST, Ipv4Addr::new(100, 64, 0, 53)] {
                resp.answers.push(crate::msg::a_record(&query.name, 60, ip));
            }
        }
        Some(resp)
    });
    let bootstrap = serve_udp(two, Duration::ZERO).await;
    let tailnet = Tailnet::running();
    let dialer = UdpDialer::new(&["DIRECT"]);
    let sink = Arc::new(Sink::default());
    let mut deps = deps(&sink);
    deps.mesh = Some(tailnet.clone());
    deps.dialer = Arc::downgrade(&dialer) as std::sync::Weak<dyn crate::UpstreamTunnel>;
    let mut cfg = config(&[format!("tcp://ns.over.test:{closed}")]);
    cfg.default_nameserver = vec![up(&bootstrap.udp_url())];
    cfg.ipv6 = false;
    let resolver = crate::Resolver::new(&cfg, &HostsConfig::default(), deps).unwrap();

    assert!(lookup_v4(&resolver, "a.over.test").await.is_err());
    let on_the_tailnet = (
        "TAILSCALE".to_string(),
        Address::Socket(format!("100.64.0.53:{closed}").parse().unwrap()),
    );
    let connects = lock(&dialer.connects).clone();
    assert!(!connects.is_empty());
    assert!(
        connects.iter().all(|asked| *asked == on_the_tailnet),
        "{connects:?}"
    );
}

fn wired(tailnet: &Arc<Tailnet>, dialer: &Arc<UdpDialer>) -> crate::ResolverDeps {
    let sink = Arc::new(Sink::default());
    crate::ResolverDeps {
        dialer: Arc::downgrade(dialer) as std::sync::Weak<dyn crate::UpstreamTunnel>,
        mesh: Some(tailnet.clone()),
        ..deps(&sink)
    }
}

const ECH: &[u8] = &[0x00, 0x04, 0xfe, 0x0d, 0x00, 0x00];

#[tokio::test]
async fn an_ech_config_of_a_tailnet_name_comes_from_the_tailnets_https_record() {
    let upstream = serve_udp(https_ech(Some(vec![9; 6])), Duration::ZERO).await;
    let tailnet = Tailnet::running();
    let resolver = joined(&config(&[upstream.udp_url()]), &tailnet);

    let ech = resolver
        .resolve_ech("ech.tail.example", Initiator::Proxy)
        .await;
    assert_eq!(ech.unwrap(), ECH);
    assert_eq!(upstream.hits(), 0);
}

#[tokio::test]
async fn a_query_by_hand_and_an_ech_lookup_of_a_tailnet_name_stay_inside_too() {
    let upstream = serve_udp(answer_with(Ipv4Addr::new(10, 9, 9, 9)), Duration::ZERO).await;
    let tailnet = Tailnet::running();
    let resolver = joined(&config(&[upstream.udp_url()]), &tailnet);

    let view = resolver.query("phone.tail.example", "A").await.unwrap();
    assert_eq!(view.answers[0].data, "100.64.0.2");
    let ech = resolver
        .resolve_ech("phone.tail.example", Initiator::Proxy)
        .await;
    assert!(ech.is_err());
    assert_eq!(
        *lock(&tailnet.asked),
        [
            ("phone.tail.example".to_string(), RecordType::A),
            ("phone.tail.example".to_string(), RecordType::HTTPS),
        ]
    );
    assert_eq!(upstream.hits(), 0);
}

#[tokio::test]
async fn a_single_label_is_asked_as_each_name_it_stands_for_and_answered_under_its_own() {
    let upstream = serve_udp(answer_with(Ipv4Addr::new(10, 9, 9, 9)), Duration::ZERO).await;
    let tailnet = Tailnet::running();
    let resolver = joined(&config(&[upstream.udp_url()]), &tailnet);

    let reply = ask_a(&resolver, "phone").await;
    assert_eq!(first_a(&reply), Some(ip("100.64.0.2")));
    assert_eq!(crate::msg::msg_domain(&reply), "phone");
    assert_eq!(reply.answers[0].name, reply.queries[0].name);
    assert_eq!(
        *lock(&tailnet.asked),
        [
            ("phone.corp.example".to_string(), RecordType::A),
            ("phone.tail.example".to_string(), RecordType::A),
        ]
    );
    assert_eq!(upstream.hits(), 0);
}

#[tokio::test]
async fn an_upstream_named_inside_the_tailnet_is_resolved_and_reached_there() {
    let bootstrap = serve_udp(answer_with(Ipv4Addr::new(10, 9, 9, 9)), Duration::ZERO).await;
    let tailnet = Tailnet::running();
    let dialer = UdpDialer::new(&["DIRECT"]);
    let port = concord_test_support::free_port();
    let mut cfg = config(&[format!("tcp://ns.tail.example:{port}")]);
    cfg.default_nameserver = vec![up(&bootstrap.udp_url())];
    let resolver =
        crate::Resolver::new(&cfg, &HostsConfig::default(), wired(&tailnet, &dialer)).unwrap();

    assert!(lookup_v4(&resolver, "a.over.test").await.is_err());
    let on_the_tailnet = (
        "TAILSCALE".to_string(),
        Address::Socket(format!("100.64.0.2:{port}").parse().unwrap()),
    );
    let connects = lock(&dialer.connects).clone();
    assert!(!connects.is_empty());
    assert!(
        connects.iter().all(|asked| *asked == on_the_tailnet),
        "{connects:?}"
    );
    assert_eq!(bootstrap.hits(), 0);
}

#[tokio::test]
async fn a_lookup_the_tailnet_makes_for_itself_dials_nothing_through_the_tailnet() {
    let tailnet = Tailnet::running();
    let dialer = UdpDialer::new(&["DIRECT"]);
    let cfg = config(&[
        "udp://100.64.0.53:53".to_string(),
        "tcp://100.64.0.53:53".to_string(),
        "tcp://ns.tail.example:53".to_string(),
    ]);
    let resolver =
        crate::Resolver::new(&cfg, &HostsConfig::default(), wired(&tailnet, &dialer)).unwrap();
    let own = resolver.outside_mesh();
    let lookup = own.lookup("control.example", IpVersion::Ipv4, Initiator::Proxy);
    let _ = tokio::time::timeout(Duration::from_millis(500), lookup).await;
    assert!(dialer.asked().is_empty(), "{:?}", dialer.asked());
    assert!(lock(&dialer.connects).is_empty());
    assert!(lock(&tailnet.asked).is_empty());
}

#[tokio::test]
async fn the_tailnets_own_lookups_reach_a_proxied_or_ruled_server_through_their_own_dialer() {
    let cases = [
        ("tcp://192.0.2.53:53#node", false, "node"),
        ("tcp://192.0.2.53:53", true, crate::RESPECT_RULES),
    ];
    for (server, respect_rules, via) in cases {
        let tailnet = Tailnet::running();
        let (main, own) = (UdpDialer::new(&["node"]), UdpDialer::new(&["node"]));
        let mut cfg = config(&[server.to_string()]);
        cfg.respect_rules = respect_rules;
        let deps = crate::ResolverDeps {
            own_dialer: Arc::downgrade(&own) as std::sync::Weak<dyn crate::UpstreamTunnel>,
            ..wired(&tailnet, &main)
        };
        let resolver = crate::Resolver::new(&cfg, &HostsConfig::default(), deps).unwrap();
        let lookup = resolver.outside_mesh();
        let lookup = lookup.lookup("control.example", IpVersion::Ipv4, Initiator::Proxy);
        let _ = tokio::time::timeout(Duration::from_millis(500), lookup).await;
        assert!(lock(&main.connects).is_empty(), "{via}");
        let dialed = lock(&own.connects).clone();
        assert!(!dialed.is_empty(), "{via}");
        let server: concord_common::Address = "192.0.2.53:53".parse::<SocketAddr>().unwrap().into();
        assert!(
            dialed
                .iter()
                .all(|dial| *dial == (via.to_string(), server.clone())),
            "{dialed:?}"
        );
    }
}

#[tokio::test]
async fn the_tailnets_own_lookup_opens_its_own_connection_to_a_server_already_connected() {
    let (tls, _) = concord_test_support::localhost_tls(rustls::DEFAULT_VERSIONS);
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let accepted = connections.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            accepted.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    let handler = answer_with(Ipv4Addr::new(10, 9, 0, 1));
                    serve_framed(tls, handler, Arc::new(AtomicUsize::new(0))).await;
                }
            });
        }
    });
    let tailnet = Tailnet::running();
    let mut cfg = config(&[format!("tls://{addr}#skip-cert-verify=true")]);
    cfg.ipv6 = false;
    let resolver = joined(&cfg, &tailnet);
    let own = resolver.outside_mesh();
    let connections = || connections.load(Ordering::SeqCst);

    for name in ["a.example", "b.example"] {
        lookup_v4(&resolver, name).await.unwrap();
    }
    assert_eq!(connections(), 1);
    for name in ["control.example", "relay.example"] {
        own.lookup(name, IpVersion::Ipv4, Initiator::Proxy)
            .await
            .unwrap();
    }
    assert_eq!(connections(), 2);
}

#[tokio::test]
async fn the_tailnets_own_lookups_follow_the_ipv6_switch() {
    let server = serve_udp(answer_with(Ipv4Addr::new(10, 9, 0, 1)), Duration::ZERO).await;
    let tailnet = Tailnet::running();
    let resolver = joined(&config(&[server.udp_url()]), &tailnet);
    let own = resolver.outside_mesh();
    let v6_only = || own.lookup("control.example", IpVersion::Ipv6, Initiator::Proxy);

    resolver.set_ipv6(false);
    let refused = v6_only().await.unwrap_err();
    assert!(
        matches!(
            refused.get_ref().and_then(|e| e.downcast_ref()),
            Some(concord_common::CoreError::Ipv6Disabled)
        ),
        "{refused}"
    );
    assert_eq!(server.hits(), 0);

    resolver.set_ipv6(true);
    let _ = v6_only().await;
    assert!(server.hits() > 0);
}

#[tokio::test]
async fn unsettled_tailnet_past_dns_deadline_returns_timed_out_with_zero_upstream_queries() {
    let server = serve_udp(answer_with(Ipv4Addr::new(10, 9, 0, 1)), Duration::ZERO).await;
    let tailnet = Arc::new(Tailnet::default());
    let resolver = joined(&config(&[server.udp_url()]), &tailnet);

    let query = query_bytes("phone.tail.example", RecordType::A);
    let (lookup_res, query_res, ech_res) = tokio::join!(
        resolver.lookup("phone.tail.example", IpVersion::Ipv4, Initiator::Direct),
        resolver.handle_query(&query, Initiator::App),
        resolver.resolve_ech("ech.tail.example", Initiator::Proxy),
    );

    let lookup_err =
        lookup_res.expect_err("unsettled tailnet name must fail with TimedOut past DNS deadline");
    assert_eq!(lookup_err.kind(), std::io::ErrorKind::TimedOut);

    let reply = query_res.expect("handle_query should return SERVFAIL reply on timeout");
    assert_eq!(parse(&reply).metadata.response_code, ResponseCode::ServFail);

    let ech_err =
        ech_res.expect_err("unsettled ECH query must fail with TimedOut past DNS deadline");
    assert_eq!(ech_err.kind(), std::io::ErrorKind::TimedOut);

    assert_eq!(server.hits(), 0);
    assert!(lock(&tailnet.asked).is_empty());
}

#[tokio::test]
async fn post_deadline_empty_view_still_returns_timed_out_with_zero_upstream_queries() {
    struct FlipsToNoAfterFirstCheck {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl MeshClaims for FlipsToNoAfterFirstCheck {
        fn name(&self, _host: &str) -> NameClaim {
            if self.calls.fetch_add(1, Ordering::SeqCst) < 3 {
                NameClaim::Unsettled
            } else {
                NameClaim::No
            }
        }

        fn addr(&self, _ip: IpAddr) -> Option<Arc<str>> {
            None
        }

        fn subnet(&self, _ip: IpAddr) -> Option<Arc<str>> {
            None
        }

        fn has_subnets(&self) -> bool {
            false
        }

        async fn answer(&self, _host: &str, _query: &[u8]) -> std::io::Result<Vec<u8>> {
            unreachable!("timed-out unsettled query must not call answer")
        }

        async fn settled(&self) {
            std::future::pending::<()>().await;
        }
    }

    let server = serve_udp(answer_with(Ipv4Addr::new(10, 9, 0, 1)), Duration::ZERO).await;
    let claims = Arc::new(FlipsToNoAfterFirstCheck {
        calls: AtomicUsize::new(0),
    });
    let sink = Arc::new(Sink::default());
    let deps = crate::ResolverDeps {
        mesh: Some(claims.clone()),
        ..deps(&sink)
    };
    let resolver =
        crate::Resolver::new(&config(&[server.udp_url()]), &HostsConfig::default(), deps).unwrap();

    let query = query_bytes("phone.tail.example", RecordType::A);
    let (lookup_res, query_res, ech_res) = tokio::join!(
        resolver.lookup("phone.tail.example", IpVersion::Ipv4, Initiator::Direct),
        resolver.handle_query(&query, Initiator::App),
        resolver.resolve_ech("ech.tail.example", Initiator::Proxy),
    );
    assert_eq!(lookup_res.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    assert_eq!(
        parse(&query_res.unwrap()).metadata.response_code,
        ResponseCode::ServFail
    );
    assert_eq!(ech_res.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    assert_eq!(server.hits(), 0);
    assert_eq!(
        claims.calls.load(Ordering::SeqCst),
        3,
        "holder must not re-read name() after deadline timeout"
    );
}

#[tokio::test]
async fn simultaneous_deadline_and_settled_returns_timed_out_with_zero_upstream_queries() {
    struct SimultaneousSettled {
        settled: AtomicBool,
        parked: AtomicUsize,
        calls: AtomicUsize,
        notify: Notify,
    }

    #[async_trait]
    impl MeshClaims for SimultaneousSettled {
        fn name(&self, _host: &str) -> NameClaim {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.settled.load(Ordering::SeqCst) {
                NameClaim::No
            } else {
                NameClaim::Unsettled
            }
        }

        fn addr(&self, _ip: IpAddr) -> Option<Arc<str>> {
            None
        }

        fn subnet(&self, _ip: IpAddr) -> Option<Arc<str>> {
            None
        }

        fn has_subnets(&self) -> bool {
            false
        }

        async fn answer(&self, _host: &str, _query: &[u8]) -> std::io::Result<Vec<u8>> {
            unreachable!("timed-out unsettled query must not call answer")
        }

        async fn settled(&self) {
            let fut = self.notify.notified();
            tokio::pin!(fut);
            fut.as_mut().enable();
            self.parked.fetch_add(1, Ordering::SeqCst);
            if !self.settled.load(Ordering::SeqCst) {
                fut.await;
            }
        }
    }

    let server = serve_udp(answer_with(Ipv4Addr::new(10, 9, 0, 1)), Duration::ZERO).await;
    let claims = Arc::new(SimultaneousSettled {
        settled: AtomicBool::new(false),
        parked: AtomicUsize::new(0),
        calls: AtomicUsize::new(0),
        notify: Notify::new(),
    });
    let sink = Arc::new(Sink::default());
    let deps = crate::ResolverDeps {
        mesh: Some(claims.clone()),
        ..deps(&sink)
    };
    let resolver =
        crate::Resolver::new(&config(&[server.udp_url()]), &HostsConfig::default(), deps).unwrap();

    let query = query_bytes("phone.tail.example", RecordType::A);
    let lookup_task = tokio::spawn({
        let resolver = resolver.clone();
        async move {
            resolver
                .lookup("phone.tail.example", IpVersion::Ipv4, Initiator::Direct)
                .await
        }
    });
    let query_task = tokio::spawn({
        let resolver = resolver.clone();
        async move { resolver.handle_query(&query, Initiator::App).await }
    });
    let ech_task = tokio::spawn({
        let resolver = resolver.clone();
        async move {
            resolver
                .resolve_ech("ech.tail.example", Initiator::Proxy)
                .await
        }
    });

    while claims.parked.load(Ordering::SeqCst) < 3 {
        tokio::task::yield_now().await;
    }
    tokio::task::yield_now().await;

    // Block the current_thread runtime past DNS_TIMEOUT, then mark settled + notify before
    // yielding so both `sleep_until(deadline)` and `mesh.settled()` are ready in the same poll.
    std::thread::sleep(crate::resolver::DNS_TIMEOUT + Duration::from_millis(50));
    claims.settled.store(true, Ordering::SeqCst);
    claims.notify.notify_waiters();

    let lookup_res = lookup_task.await.unwrap();
    let query_res = query_task.await.unwrap();
    let ech_res = ech_task.await.unwrap();

    assert_eq!(lookup_res.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    assert_eq!(
        parse(&query_res.unwrap()).metadata.response_code,
        ResponseCode::ServFail
    );
    assert_eq!(ech_res.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    assert_eq!(server.hits(), 0);
    assert_eq!(
        claims.calls.load(Ordering::SeqCst),
        3,
        "deadline must take priority when settled() becomes ready in the same poll"
    );
}

#[tokio::test]
async fn waited_guarded_name_withdrawn_on_settle_fails_while_cold_start_unsettled_falls_through() {
    struct ToggleClaim {
        initial: NameClaim,
        settled: AtomicBool,
        parked: AtomicUsize,
        notify: Notify,
    }

    #[async_trait]
    impl MeshClaims for ToggleClaim {
        fn name(&self, _host: &str) -> NameClaim {
            if self.settled.load(Ordering::SeqCst) {
                NameClaim::No
            } else {
                self.initial
            }
        }

        fn addr(&self, _ip: IpAddr) -> Option<Arc<str>> {
            None
        }

        fn subnet(&self, _ip: IpAddr) -> Option<Arc<str>> {
            None
        }

        fn has_subnets(&self) -> bool {
            false
        }

        async fn answer(&self, _host: &str, _query: &[u8]) -> std::io::Result<Vec<u8>> {
            unreachable!("withdrawn claim must not call answer")
        }

        async fn settled(&self) {
            let fut = self.notify.notified();
            tokio::pin!(fut);
            fut.as_mut().enable();
            self.parked.fetch_add(1, Ordering::SeqCst);
            if !self.settled.load(Ordering::SeqCst) {
                fut.await;
            }
        }
    }

    let upstream = serve_udp(answer_with(Ipv4Addr::new(10, 9, 0, 1)), Duration::ZERO).await;
    let fallback = serve_udp(answer_with(Ipv4Addr::new(10, 9, 0, 2)), Duration::ZERO).await;
    let mut cfg = config(&[upstream.udp_url()]);
    cfg.fallback = vec![up(&fallback.udp_url())];
    cfg.ipv6 = false;

    // 1. Guarded (inherited handover claim) -> withdrawn to No after waiting:
    //    THIS request must fail with ZERO upstream & fallback queries, while a NEW request succeeds.
    let guarded = Arc::new(ToggleClaim {
        initial: NameClaim::Guarded,
        settled: AtomicBool::new(false),
        parked: AtomicUsize::new(0),
        notify: Notify::new(),
    });
    let sink = Arc::new(Sink::default());
    let mut deps_g = deps(&sink);
    deps_g.mesh = Some(guarded.clone());
    let resolver_g = crate::Resolver::new(&cfg, &HostsConfig::default(), deps_g).unwrap();
    let q = query_bytes("solo.a.test", RecordType::A);
    let lookup_task = tokio::spawn({
        let r = resolver_g.clone();
        async move {
            r.lookup("solo.a.test", IpVersion::Ipv4, Initiator::Direct)
                .await
        }
    });
    let query_task = tokio::spawn({
        let r = resolver_g.clone();
        async move { r.handle_query(&q, Initiator::App).await }
    });
    while guarded.parked.load(Ordering::SeqCst) < 2 {
        tokio::task::yield_now().await;
    }
    guarded.settled.store(true, Ordering::SeqCst);
    guarded.notify.notify_waiters();

    assert_eq!(
        lookup_task.await.unwrap().unwrap_err().kind(),
        std::io::ErrorKind::NotConnected
    );
    assert_eq!(
        parse(&query_task.await.unwrap().unwrap())
            .metadata
            .response_code,
        ResponseCode::ServFail
    );
    assert_eq!(upstream.hits(), 0);
    assert_eq!(fallback.hits(), 0);

    // Subsequent new request sees No immediately on first check -> resolves via profile upstream.
    let fresh = resolver_g
        .lookup("solo.a.test", IpVersion::Ipv4, Initiator::Direct)
        .await
        .unwrap();
    assert_eq!(fresh.v4, vec![Ipv4Addr::new(10, 9, 0, 1)]);
    assert_eq!(upstream.hits(), 1);

    // 2. Ordinary cold-start Unsettled -> withdrawn to No after waiting: preserves cold-start
    //    semantics and falls through to profile upstream cleanly.
    let cold = Arc::new(ToggleClaim {
        initial: NameClaim::Unsettled,
        settled: AtomicBool::new(false),
        parked: AtomicUsize::new(0),
        notify: Notify::new(),
    });
    let mut deps_c = deps(&sink);
    deps_c.mesh = Some(cold.clone());
    let resolver_c = crate::Resolver::new(&cfg, &HostsConfig::default(), deps_c).unwrap();
    let cold_task = tokio::spawn({
        let r = resolver_c.clone();
        async move {
            r.lookup("old.cold.example", IpVersion::Ipv4, Initiator::Direct)
                .await
        }
    });
    while cold.parked.load(Ordering::SeqCst) < 1 {
        tokio::task::yield_now().await;
    }
    cold.settled.store(true, Ordering::SeqCst);
    cold.notify.notify_waiters();
    let cold_res = cold_task.await.unwrap().unwrap();
    assert_eq!(cold_res.v4, vec![Ipv4Addr::new(10, 9, 0, 1)]);
}
