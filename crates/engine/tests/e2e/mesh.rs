use std::net::IpAddr;

use async_trait::async_trait;
use concord_common::mesh::{MeshClaims, NameClaim};

use super::*;

const PHONE: &str = "100.64.0.2";

struct Tailnet {
    loopback: bool,
}

#[async_trait]
impl MeshClaims for Tailnet {
    fn name(&self, host: &str) -> NameClaim {
        match host.ends_with(".tail.example") {
            true => NameClaim::Yes,
            false => NameClaim::No,
        }
    }

    fn addr(&self, ip: IpAddr) -> Option<Arc<str>> {
        match ip.to_string().as_str() {
            PHONE => Some(Arc::from("phone")),
            "10.1.0.9" => Some(Arc::from("10.1.0.0/16")),
            _ if self.loopback && ip.is_loopback() => Some(Arc::from("loopback")),
            _ => None,
        }
    }

    fn has_subnets(&self) -> bool {
        true
    }

    async fn answer(&self, _host: &str, _query: &[u8]) -> std::io::Result<Vec<u8>> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    async fn settled(&self) {}
}

fn joined_to(tailnet: Tailnet) -> Rig {
    let platform = Arc::new(NativePlatform::new());
    let build = |config| Engine::with_mesh(config, Arc::new(tailnet));
    Rig::built(tempfile::tempdir().unwrap(), build, platform)
}

fn joined() -> Rig {
    joined_to(Tailnet { loopback: false })
}

/// A SOCKS5 CONNECT that names its target, which the core routes without waiting for it.
async fn socks_to(port: u16, host: &str, target_port: u16) -> TcpStream {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    stream.read_exact(&mut method).await.unwrap();
    let mut request = match host.parse::<Ipv4Addr>() {
        Ok(ip) => [&[5, 1, 0, 1][..], &ip.octets()].concat(),
        Err(_) => [&[5, 1, 0, 3, host.len() as u8][..], host.as_bytes()].concat(),
    };
    request.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&request).await.unwrap();
    stream
}

/// The profile's own node under the network's policy name stands in for the tailnet.
fn profile(port: u16, mode: &str) -> String {
    format!(
        "mode: {mode}\nhosts: {{db.example: 10.1.0.9}}\nproxies:\n  - {{name: TAILSCALE, type: socks5, server: 127.0.0.1, port: {port}}}\nrules:\n  - MATCH,REJECT\n"
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_joined_network_takes_its_names_and_addresses_in_every_mode() {
    for mode in ["rule", "global", "direct"] {
        let (port, seen) = upstream_socks().await;
        let rig = joined();
        rig.apply(&profile(port, mode)).await.unwrap();
        rig.engine.start_listeners().await;
        let _held = [
            socks_to(rig.mixed, "phone.tail.example", 80).await,
            socks_to(rig.mixed, PHONE, 81).await,
            socks_to(rig.mixed, "db.example", 82).await,
        ];
        assert!(
            eventually(|| lock(&seen).len() == 3).await,
            "{mode}: {:?}",
            lock(&seen)
        );
        let mut targets = lock(&seen).clone();
        targets.sort();
        assert_eq!(
            targets,
            ["10.1.0.9:82", "100.64.0.2:81", "phone.tail.example:80"],
            "{mode}"
        );
        rig.engine.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_the_network_took_names_the_peer_as_its_rule() {
    let echo = tcp_echo().await;
    let (port, _seen) = upstream_socks().await;
    let rig = joined();
    rig.apply(&format!(
        "hosts: {{phone.tail.example: 127.0.0.1}}\nproxies:\n  - {{name: TAILSCALE, type: socks5, server: 127.0.0.1, port: {port}}}\nrules:\n  - MATCH,REJECT\n"
    ))
    .await
    .unwrap();
    rig.engine.start_listeners().await;
    let mut stream = socks_to(rig.mixed, "phone.tail.example", echo.port()).await;
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    round_trip(&mut stream).await;
    assert!(eventually(|| rig.engine.connection_count() == 1).await);
    let record = &rig.engine.connections()[0];
    assert_eq!(
        (record.rule.as_ref(), record.rule_payload.as_ref()),
        ("Tailscale", "phone.tail.example")
    );
    assert_eq!(record.rule_index, None);
    assert_eq!(*record.chains, [Arc::from("TAILSCALE")]);
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_network_does_not_hold_follows_the_rules() {
    let echo = tcp_echo().await;
    let (port, seen) = upstream_socks().await;
    let rig = joined();
    rig.apply(&profile(port, "rule")).await.unwrap();
    rig.engine.start_listeners().await;
    assert!(refused(rig.mixed, echo).await);
    assert!(lock(&seen).is_empty());
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_profile_without_the_networks_policy_leaves_its_traffic_to_the_rules() {
    let rig = joined();
    rig.apply("rules:\n  - MATCH,REJECT\n").await.unwrap();
    rig.engine.start_listeners().await;
    let target: SocketAddr = format!("{PHONE}:80").parse().unwrap();
    assert!(refused(rig.mixed, target).await);
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_networks_policy_the_cores_own_connections_stay_on_the_device() {
    let echo = tcp_echo().await;
    let (port, seen) = upstream_socks().await;
    let rig = joined_to(Tailnet { loopback: true });
    rig.apply(&format!(
        "proxies:\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {port}}}\nproxy-groups:\n  - {{name: pick, type: select, proxies: [DIRECT, hop]}}\nrules:\n  - MATCH,pick\n"
    ))
    .await
    .unwrap();
    rig.engine.start_listeners().await;

    let mut direct = socks_connect(rig.mixed, echo).await.unwrap();
    direct.write_all(b"ping").await.unwrap();
    let mut back = [0u8; 4];
    direct.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"ping");
    let record = rig.engine.connections().pop().unwrap();
    assert_eq!(*record.chains, [Arc::from("DIRECT"), Arc::from("pick")]);

    rig.engine.select("pick", "hop").await.unwrap();
    let _through = socks_connect(rig.mixed, echo).await;
    assert!(
        eventually(|| *lock(&seen) == [echo.to_string()]).await,
        "{:?}",
        lock(&seen)
    );
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_whose_server_is_on_the_network_is_dialed_through_it() {
    let echo = tcp_echo().await;
    let (port, seen) = upstream_socks().await;
    let rig = joined();
    rig.apply(&format!(
        "proxies:\n  - {{name: TAILSCALE, type: socks5, server: 127.0.0.1, port: {port}}}\n  - {{name: far, type: socks5, server: {PHONE}, port: 1080}}\n  - {{name: named, type: socks5, server: hop.tail.example, port: 1081}}\nproxy-groups:\n  - {{name: pick, type: select, proxies: [far, named]}}\nrules:\n  - MATCH,pick\n"
    ))
    .await
    .unwrap();
    rig.engine.start_listeners().await;
    let _first = socks_connect(rig.mixed, echo).await;
    assert!(
        eventually(|| *lock(&seen) == ["100.64.0.2:1080"]).await,
        "{:?}",
        lock(&seen)
    );
    rig.engine.select("pick", "named").await.unwrap();
    let _second = socks_connect(rig.mixed, echo).await;
    assert!(
        eventually(|| lock(&seen)
            .last()
            .is_some_and(|last| last == "hop.tail.example:1081"))
        .await,
        "{:?}",
        lock(&seen)
    );
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_on_the_network_is_fetched_through_it() {
    let (port, seen) = upstream_socks().await;
    let rig = joined();
    rig.apply(&format!(
        "proxies:\n  - {{name: TAILSCALE, type: socks5, server: 127.0.0.1, port: {port}}}\nproxy-providers:\n  p: {{type: http, url: \"http://{PHONE}:8080/p.yaml\", path: ./p.yaml}}\nrules:\n  - MATCH,DIRECT\n"
    ))
    .await
    .unwrap();
    assert!(
        eventually(|| *lock(&seen) == ["100.64.0.2:8080"]).await,
        "{:?}",
        lock(&seen)
    );
    rig.engine.shutdown().await;
}

async fn nameserver(
    records: &'static [(&'static str, &'static [[u8; 4]])],
) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((len, from)) = socket.recv_from(&mut buf).await {
            let mut name = Vec::new();
            let mut at = 12;
            while at < len && buf[at] != 0 {
                let label = &buf[at + 1..at + 1 + usize::from(buf[at])];
                name.push(String::from_utf8_lossy(label).into_owned());
                at += 1 + label.len();
            }
            let name = name.join(".");
            let end = at + 5;
            let is_a = buf.get(end - 4..end - 2) == Some(&[0, 1]);
            let known = records.iter().find(|(known, _)| *known == name);
            let ips = known
                .map_or(&[][..], |(_, ips)| ips)
                .iter()
                .filter(|_| is_a);
            if is_a {
                lock(&log).push(name);
            }
            let mut answer = buf[..end].to_vec();
            answer[2..4].copy_from_slice(&[0x81, 0x80]);
            answer[6..12].copy_from_slice(&[0, ips.clone().count() as u8, 0, 0, 0, 0]);
            for ip in ips {
                answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                answer.extend_from_slice(ip);
            }
            let _ = socket.send_to(&answer, from).await;
        }
    });
    (addr, asked)
}

const RECORDS: &[(&str, &[[u8; 4]])] = &[
    ("mixed.example", &[[203, 0, 113, 5], [10, 1, 0, 9]]),
    ("public.example", &[[203, 0, 113, 5]]),
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_that_resolves_into_a_subnet_is_dialed_at_that_address_with_one_lookup() {
    let (dns, asked) = nameserver(RECORDS).await;
    let (tailnet, to_tailnet) = upstream_socks().await;
    let (hop, to_hop) = upstream_socks().await;
    let listen = port_to_bind_later();
    let rig = joined();
    rig.apply(&format!(
        "ipv6: false\ndns:\n  enable: true\n  ipv6: false\n  listen: 127.0.0.1:{listen}\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/16\n  nameserver: ['udp://{dns}']\nproxies:\n  - {{name: TAILSCALE, type: socks5, server: 127.0.0.1, port: {tailnet}}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {hop}}}\nrules:\n  - IP-CIDR,203.0.113.0/24,hop\n  - MATCH,REJECT\n"
    ))
    .await
    .unwrap();
    rig.engine.start_listeners().await;

    let _mixed = socks_to(rig.mixed, "mixed.example", 80).await;
    assert!(
        eventually(|| *lock(&to_tailnet) == ["10.1.0.9:80"]).await,
        "{:?}",
        lock(&to_tailnet)
    );

    let _public = socks_to(rig.mixed, "public.example", 80).await;
    assert!(
        eventually(|| *lock(&to_hop) == ["public.example:80"]).await,
        "{:?}",
        lock(&to_hop)
    );
    assert_eq!(*lock(&asked), ["mixed.example", "public.example"]);

    let asking = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let query = dns_query("mixed.example");
    asking
        .send_to(&query, (Ipv4Addr::LOCALHOST, listen))
        .await
        .unwrap();
    let mut answer = [0u8; 512];
    let (len, _) = timeout(PATIENCE, asking.recv_from(&mut answer))
        .await
        .unwrap()
        .unwrap();
    let fake = Ipv4Addr::from(last_a_record(&answer[..len]));
    assert!(fake.octets().starts_with(&[198, 18]), "{fake}");
    let _faked = socks_to(rig.mixed, &fake.to_string(), 81).await;
    assert!(
        eventually(|| lock(&to_tailnet)
            .last()
            .is_some_and(|last| last == "10.1.0.9:81"))
        .await,
        "{:?}",
        lock(&to_tailnet)
    );
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_inbound_that_names_its_proxy_keeps_it_for_what_the_network_holds() {
    let (tailnet, to_tailnet) = upstream_socks().await;
    let (hop, to_hop) = upstream_socks().await;
    let pinned = port_to_bind_later();
    let rig = joined();
    rig.apply(&format!(
        "proxies:\n  - {{name: TAILSCALE, type: socks5, server: 127.0.0.1, port: {tailnet}}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {hop}}}\nlisteners:\n  - {{name: pinned, type: mixed, port: {pinned}, listen: 127.0.0.1, proxy: hop}}\nrules:\n  - MATCH,REJECT\n"
    ))
    .await
    .unwrap();
    rig.engine.start_listeners().await;
    let _stream = socks_to(pinned, PHONE, 80).await;
    assert!(
        eventually(|| *lock(&to_hop) == ["100.64.0.2:80"]).await,
        "{:?}",
        lock(&to_hop)
    );
    assert!(lock(&to_tailnet).is_empty());
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sniffed_name_of_the_network_takes_a_flow_to_an_address_outside_it() {
    let (server, _) = http_server(HashMap::from([("/", "hello".to_string())])).await;
    let (tailnet, to_tailnet) = upstream_socks().await;
    let rig = joined();
    rig.apply(&format!(
        "proxies:\n  - {{name: TAILSCALE, type: socks5, server: 127.0.0.1, port: {tailnet}}}\n\
         sniffer:\n  enable: true\n  parse-pure-ip: true\n  sniff:\n    HTTP:\n      ports: [{}]\n      override-destination: false\n\
         rules:\n  - MATCH,REJECT\n",
        server.port()
    ))
    .await
    .unwrap();
    rig.engine.start_listeners().await;

    let mut stream = socks_connect(rig.mixed, server).await.unwrap();
    let request = b"GET / HTTP/1.1\r\nHost: phone.tail.example\r\nConnection: close\r\n\r\n";
    stream.write_all(request).await.unwrap();
    let mut body = Vec::new();
    let read = timeout(PATIENCE, stream.read_to_end(&mut body)).await;
    read.expect("no HTTP answer").unwrap();
    assert!(String::from_utf8_lossy(&body).ends_with("hello"));
    assert_eq!(*lock(&to_tailnet), [server.to_string()]);
    let record = &rig.engine.connections()[0];
    assert_eq!(
        (record.rule.as_ref(), record.rule_payload.as_ref()),
        ("Tailscale", "phone.tail.example")
    );
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_owner_of_a_flow_the_network_takes_is_looked_up_only_when_the_mode_always_does() {
    for (mode, lookups) in [("strict", 0), ("always", 1)] {
        let (tailnet, to_tailnet) = upstream_socks().await;
        let owners = super::find_process::Owners::new();
        let build = |config| Engine::with_mesh(config, Arc::new(Tailnet { loopback: false }));
        let rig = Rig::built(tempfile::tempdir().unwrap(), build, owners.clone());
        rig.apply(&format!(
            "find-process-mode: {mode}\nproxies:\n  - {{name: TAILSCALE, type: socks5, server: 127.0.0.1, port: {tailnet}}}\nrules:\n  - PROCESS-NAME,curl,REJECT\n  - MATCH,REJECT\n"
        ))
        .await
        .unwrap();
        rig.engine.start_listeners().await;
        let _stream = socks_to(rig.mixed, PHONE, 80).await;
        assert!(eventually(|| lock(&to_tailnet).len() == 1).await, "{mode}");
        assert_eq!(owners.lookups(), lookups, "{mode}");
        rig.engine.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flow_of_a_config_without_the_policy_is_not_taken_when_the_next_config_has_it() {
    let echo = tcp_echo().await;
    let (tailnet, to_tailnet) = upstream_socks().await;
    let dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let ask = dns.local_addr().unwrap();
    let rig = joined();
    let config = |proxies: &str| {
        format!(
            "ipv6: false\ndns:\n  enable: true\n  ipv6: false\n  nameserver: ['udp://{ask}']\n{proxies}rules:\n  - IP-CIDR,203.0.113.0/24,REJECT\n  - MATCH,DIRECT\n"
        )
    };
    rig.apply(&config("")).await.unwrap();
    rig.engine.start_listeners().await;

    let mut held = socks_to(rig.mixed, "late.tail.example", echo.port()).await;
    let mut query = [0u8; 512];
    let (len, from) = timeout(PATIENCE, dns.recv_from(&mut query))
        .await
        .unwrap()
        .unwrap();
    let with_policy = format!(
        "proxies:\n  - {{name: TAILSCALE, type: socks5, server: 127.0.0.1, port: {tailnet}}}\n"
    );
    rig.apply(&config(&with_policy)).await.unwrap();

    let mut answer = query[..len].to_vec();
    answer[2..4].copy_from_slice(&[0x81, 0x80]);
    answer[6..8].copy_from_slice(&[0, 1]);
    answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
    dns.send_to(&answer, from).await.unwrap();

    let mut reply = [0u8; 10];
    timeout(PATIENCE, held.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    round_trip(&mut held).await;
    assert!(lock(&to_tailnet).is_empty(), "{:?}", lock(&to_tailnet));

    let _taken = socks_to(rig.mixed, "late.tail.example", echo.port()).await;
    let taken = format!("late.tail.example:{}", echo.port());
    assert!(
        eventually(|| *lock(&to_tailnet) == [taken.clone()]).await,
        "{:?}",
        lock(&to_tailnet)
    );
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_config_without_the_policy_asks_its_own_servers_for_a_name_of_the_network() {
    let (dns, asked) = nameserver(RECORDS).await;
    let listen = port_to_bind_later();
    let rig = joined();
    rig.apply(&format!(
        "ipv6: false\ndns:\n  enable: true\n  ipv6: false\n  listen: 127.0.0.1:{listen}\n  nameserver: ['udp://{dns}']\nrules:\n  - MATCH,DIRECT\n"
    ))
    .await
    .unwrap();
    rig.engine.start_listeners().await;

    let asking = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    asking
        .send_to(
            &dns_query("phone.tail.example"),
            (Ipv4Addr::LOCALHOST, listen),
        )
        .await
        .unwrap();
    let mut answer = [0u8; 512];
    timeout(PATIENCE, asking.recv_from(&mut answer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(*lock(&asked), ["phone.tail.example"]);
    rig.engine.shutdown().await;
}

fn lookups_of(rig: &Rig, name: &str) -> usize {
    let asked = |event: &&CoreEvent| matches!(event, CoreEvent::Dns(record) if record.domain == name && record.qtype == "A");
    lock(&rig.events.seen).iter().filter(asked).count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lookup_for_the_network_that_fails_is_not_made_again_for_the_rules() {
    let (dns, _) = nameserver(RECORDS).await;
    let (tailnet, to_tailnet) = upstream_socks().await;
    let (hop, to_hop) = upstream_socks().await;
    let rig = joined();
    rig.apply(&format!(
        "ipv6: false\ndns:\n  enable: true\n  ipv6: false\n  nameserver: ['udp://{dns}']\nproxies:\n  - {{name: TAILSCALE, type: socks5, server: 127.0.0.1, port: {tailnet}}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {hop}}}\nrules:\n  - IP-CIDR,203.0.113.0/24,REJECT\n  - MATCH,hop\n"
    ))
    .await
    .unwrap();
    rig.engine.start_listeners().await;

    let _stream = socks_to(rig.mixed, "nowhere.example", 80).await;
    assert!(
        eventually(|| *lock(&to_hop) == ["nowhere.example:80"]).await,
        "{:?}",
        lock(&to_hop)
    );
    assert_eq!(lookups_of(&rig, "nowhere.example"), 1);
    assert!(lock(&to_tailnet).is_empty());
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flow_taken_for_one_of_a_names_addresses_is_dialed_at_that_address() {
    let (tailnet, to_tailnet) = upstream_socks().await;
    let (hop, to_hop) = upstream_socks().await;
    let rig = joined();
    rig.apply(&format!(
        "hosts: {{many.example: [10.1.0.9, 203.0.113.5]}}\nproxies:\n  - {{name: TAILSCALE, type: socks5, server: 127.0.0.1, port: {tailnet}}}\n  - {{name: hop, type: socks5, server: 127.0.0.1, port: {hop}}}\nrules:\n  - MATCH,hop\n"
    ))
    .await
    .unwrap();
    rig.engine.start_listeners().await;

    const FLOWS: usize = 16;
    let mut held = Vec::new();
    for _ in 0..FLOWS {
        held.push(socks_to(rig.mixed, "many.example", 80).await);
    }
    let dialed = || lock(&to_tailnet).len() + lock(&to_hop).len();
    assert!(eventually(|| dialed() == FLOWS).await, "{}", dialed());
    let taken = lock(&to_tailnet).clone();
    assert!(
        !taken.is_empty(),
        "none of {FLOWS} flows chose the address the network holds"
    );
    assert!(taken.iter().all(|dst| dst == "10.1.0.9:80"), "{taken:?}");
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flow_to_an_address_the_network_holds_is_dialed_there_when_its_name_is_restored() {
    let (dns, _) = nameserver(RECORDS).await;
    let (tailnet, to_tailnet) = upstream_socks().await;
    let listen = port_to_bind_later();
    let rig = joined();
    rig.apply(&format!(
        "ipv6: false\ndns:\n  enable: true\n  ipv6: false\n  listen: 127.0.0.1:{listen}\n  enhanced-mode: redir-host\n  nameserver: ['udp://{dns}']\nproxies:\n  - {{name: TAILSCALE, type: socks5, server: 127.0.0.1, port: {tailnet}}}\nrules:\n  - MATCH,REJECT\n"
    ))
    .await
    .unwrap();
    rig.engine.start_listeners().await;

    let asking = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    asking
        .send_to(&dns_query("mixed.example"), (Ipv4Addr::LOCALHOST, listen))
        .await
        .unwrap();
    let mut answer = [0u8; 512];
    timeout(PATIENCE, asking.recv_from(&mut answer))
        .await
        .unwrap()
        .unwrap();

    let _stream = socks_to(rig.mixed, "10.1.0.9", 80).await;
    assert!(
        eventually(|| *lock(&to_tailnet) == ["10.1.0.9:80"]).await,
        "{:?}",
        lock(&to_tailnet)
    );
    let record = &rig.engine.connections()[0];
    assert_eq!(record.meta.host.as_str(), "mixed.example");
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lookup_for_the_network_that_fails_is_not_made_again_to_dial_direct() {
    let (dns, _) = nameserver(RECORDS).await;
    let (tailnet, _to_tailnet) = upstream_socks().await;
    let rig = joined();
    rig.apply(&format!(
        "ipv6: false\ndns:\n  enable: true\n  ipv6: false\n  nameserver: ['udp://{dns}']\nproxies:\n  - {{name: TAILSCALE, type: socks5, server: 127.0.0.1, port: {tailnet}}}\nrules:\n  - DOMAIN-KEYWORD,plain,DIRECT\n  - IP-CIDR,203.0.113.0/24,REJECT\n  - MATCH,DIRECT\n"
    ))
    .await
    .unwrap();
    rig.engine.start_listeners().await;

    for name in ["plain.example", "ruled.example"] {
        let mut stream = socks_to(rig.mixed, name, 80).await;
        let mut rest = Vec::new();
        let closed = timeout(PATIENCE, stream.read_to_end(&mut rest)).await;
        assert!(closed.is_ok(), "the connection to {name} stayed open");
        assert_eq!(lookups_of(&rig, name), 1, "{name}");
    }

    let client = associate(rig.mixed).await;
    for name in ["plain.datagram.example", "ruled.datagram.example"] {
        let packet = datagram_to(name, 53);
        client.socket.send_to(&packet, client.relay).await.unwrap();
        assert!(eventually(|| lookups_of(&rig, name) > 0).await, "{name}");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(lookups_of(&rig, name), 1, "{name}");
    }
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_only_the_direct_nameserver_knows_is_still_dialed_direct() {
    const KNOWN: &[(&str, &[[u8; 4]])] = &[("inside.example", &[[127, 0, 0, 1]])];
    let (dns, _) = nameserver(RECORDS).await;
    let (direct_dns, asked) = nameserver(KNOWN).await;
    let (tailnet, _to_tailnet) = upstream_socks().await;
    let echo = tcp_echo().await;
    let rig = joined();
    rig.apply(&format!(
        "ipv6: false\ndns:\n  enable: true\n  ipv6: false\n  nameserver: ['udp://{dns}']\n  direct-nameserver: ['udp://{direct_dns}']\nproxies:\n  - {{name: TAILSCALE, type: socks5, server: 127.0.0.1, port: {tailnet}}}\nrules:\n  - IP-CIDR,203.0.113.0/24,REJECT\n  - MATCH,DIRECT\n"
    ))
    .await
    .unwrap();
    rig.engine.start_listeners().await;

    let mut stream = socks_to(rig.mixed, "inside.example", echo.port()).await;
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut back = [0u8; 4];
    timeout(PATIENCE, stream.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&back, b"ping");
    assert_eq!(*lock(&asked), ["inside.example"]);
    rig.engine.shutdown().await;
}

/// The lookup made before routing asks for both families and stops waiting for the AAAA
/// answer soon after the A answer. An outbound that dials IPv6 only waits for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lookup_that_stopped_waiting_for_ipv6_does_not_fail_an_ipv6_only_dial() {
    let dns = loopback_nameserver(false, Duration::from_millis(600)).await;
    let (tailnet, _to_tailnet) = upstream_socks().await;
    let listener = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let rig = joined();
    rig.apply(&format!(
        "ipv6: true\ndns:\n  enable: true\n  ipv6: true\n  nameserver: ['udp://{dns}']\nproxies:\n  - {{name: TAILSCALE, type: socks5, server: 127.0.0.1, port: {tailnet}}}\n  - {{name: six, type: direct, ip-version: ipv6}}\nrules:\n  - MATCH,six\n"
    ))
    .await
    .unwrap();
    rig.engine.start_listeners().await;

    let _stream = socks_to(rig.mixed, "late.example", port).await;
    let reached = timeout(PATIENCE, listener.accept()).await;
    assert!(reached.is_ok(), "the dial did not wait for the AAAA answer");
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_datagram_to_a_name_that_resolves_into_a_subnet_goes_to_that_address() {
    let (dns, _) = nameserver(RECORDS).await;
    let relayed = Arc::new(Mutex::new(Vec::new()));
    let seen = relayed.clone();
    let tailnet = socks_udp_relay(move |dst| lock(&seen).push(dst)).await;
    let rig = joined();
    rig.apply(&format!(
        "ipv6: false\ndns:\n  enable: true\n  ipv6: false\n  nameserver: ['udp://{dns}']\nproxies:\n  - {{name: TAILSCALE, type: socks5, server: 127.0.0.1, port: {tailnet}, udp: true}}\nrules:\n  - MATCH,REJECT\n"
    ))
    .await
    .unwrap();
    rig.engine.start_listeners().await;

    let client = associate(rig.mixed).await;
    let packet = datagram_to("mixed.example", 53);
    client.socket.send_to(&packet, client.relay).await.unwrap();
    let subnet: SocketAddr = "10.1.0.9:53".parse().unwrap();
    assert!(
        eventually(|| *lock(&relayed) == [subnet]).await,
        "{:?}",
        lock(&relayed)
    );
    rig.engine.shutdown().await;
}
