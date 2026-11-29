#![allow(
    clippy::disallowed_methods,
    reason = "unit tests connect to loopback TCP listeners to verify RST behavior"
)]

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use concord_common::{FlowHandler, PacketBuf, PacketSession, Tasks, UdpFlow, UdpPayload, UdpReply};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::util::lock;

#[derive(Default)]
struct EchoHandler {
    tcp_meta: Mutex<Vec<FlowMeta>>,
    drop_without_write: bool,
}

impl FlowHandler for EchoHandler {
    fn handle_tcp(&self, meta: FlowMeta, mut stream: BoxStream) {
        lock(&self.tcp_meta).push(meta);
        if self.drop_without_write {
            drop(stream);
            return;
        }
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = stream.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if stream
                    .write_all(buf.get(..n).unwrap_or_default())
                    .await
                    .is_err()
                {
                    return;
                }
            }
            let _ = stream.shutdown().await;
        });
    }

    fn handle_udp(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        let from = match flow.dst {
            Address::Socket(addr) => Address::Socket(addr),
            Address::Domain(_, port) => Address::Socket(SocketAddr::new(
                IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1)),
                port,
            )),
        };
        let data = payload.as_slice().to_vec();
        let reply = reply.clone();
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| reply.poll_write_back(cx, &data, &from)).await;
        });
    }
}

fn test_cx(handler: Arc<dyn FlowHandler>) -> (Arc<InboundCx>, Peer) {
    let cx = Arc::new(InboundCx {
        name: "snell".into(),
        special: None,
        handler,
        tasks: Tasks::default(),
    });
    let peer = Peer {
        src: "127.0.0.1:41000".parse().unwrap(),
        local: "127.0.0.1:8388".parse().unwrap(),
    };
    (cx, peer)
}

fn tcp_req(command: u8, client_id: &str, host: &str, port: u16) -> Vec<u8> {
    let mut out = vec![PROTOCOL, command, client_id.len() as u8];
    out.extend_from_slice(client_id.as_bytes());
    out.push(host.len() as u8);
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    out
}

fn snell_cfg(version: u8, psk: &str, mode: &str, udp: bool) -> SnellServer {
    SnellServer {
        psk: psk.into(),
        version,
        mode: mode.into(),
        udp,
        simple_obfs: None,
        shadow_tls: None,
    }
}

async fn read_frame<D: Decode>(
    io: &mut (impl AsyncRead + Unpin),
    opener: &mut D,
    input: &mut BytesMut,
    plain: &mut BytesMut,
) -> io::Result<Chunk> {
    loop {
        if let Some(chunk) = opener.open(input, plain)? {
            return Ok(chunk);
        }
        let mut buf = [0u8; 4096];
        let n = io.read(&mut buf).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        input.extend_from_slice(buf.get(..n).unwrap_or_default());
    }
}

async fn round_trip_reuse<E: Encode, D: Decode>(
    client: &mut (impl AsyncRead + AsyncWrite + Unpin),
    sealer: &mut E,
    opener: &mut D,
    label: &str,
) {
    let mut wire = Vec::new();
    let mut input = BytesMut::new();
    let mut plain = BytesMut::new();
    for (user, host, port, body, expect) in [
        ("alice", "a.test", 80, &b"one"[..], &b"\x00one"[..]),
        ("bob", "b.test", 443, &b"two"[..], &b"\x00two"[..]),
    ] {
        let mut req = tcp_req(CONNECT_V2, user, host, port);
        req.extend_from_slice(body);
        sealer.seal_stream(&mut wire, &req).unwrap();
        sealer.seal_zero(&mut wire).unwrap();
        client.write_all(&wire).await.unwrap();
        wire.clear();

        let mut got = Vec::new();
        while let Chunk::Data = read_frame(client, opener, &mut input, &mut plain)
            .await
            .unwrap()
        {
            got.extend_from_slice(&plain.split());
        }
        assert_eq!(got, expect, "{label} {user}");
    }
}

#[tokio::test]
async fn tcp_echo_and_reuse_across_v1_through_v6_modes() {
    let psk = "0123456789abcdef";
    for (version, mode) in [
        (1, ""),
        (2, ""),
        (3, ""),
        (4, ""),
        (5, ""),
        (6, "default"),
        (6, "unshaped"),
        (6, "unsafe-raw"),
    ] {
        let kept = Kept::default();
        let server = build(&snell_cfg(version, psk, mode, true), &kept, None).unwrap();
        let handler = Arc::new(EchoHandler::default());
        let (cx, peer) = test_cx(handler.clone());
        let (mut client, server_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(server.serve_stream(Box::new(server_io), None, peer, cx));
        let label = format!("v{version} {mode}");
        if version == 6 {
            let v6_mode = V6Mode::parse(mode).unwrap();
            let profile =
                (v6_mode == V6Mode::Default).then(|| Arc::new(V6Profile::new(psk.as_bytes())));
            let mut sealer = V6Sealer::new(v6_mode, psk.as_bytes(), profile.clone()).unwrap();
            let mut opener = V6Opener::new(v6_mode, psk.as_bytes(), profile);
            round_trip_reuse(&mut client, &mut sealer, &mut opener, &label).await;
        } else {
            let scheme = match version {
                1 => Scheme::Chacha,
                2 | 3 => Scheme::Aes,
                _ => Scheme::V4,
            };
            let mut sealer = Sealer::new(scheme, psk.as_bytes());
            let mut opener = Opener::new(scheme, psk.as_bytes());
            round_trip_reuse(&mut client, &mut sealer, &mut opener, &label).await;
        }
        drop(client);
        srv.await.unwrap();
        let metas = lock(&handler.tcp_meta);
        assert_eq!(metas.len(), 2, "{label}");
        let [first, second] = metas.as_slice() else {
            panic!("expected two flows for {label}");
        };
        assert_eq!(first.inbound.kind, InboundKind::Snell);
        assert_eq!(first.inbound.user.as_deref(), Some("alice"));
        assert_eq!(second.inbound.user.as_deref(), Some("bob"));
        assert_eq!(second.dst, Address::new("b.test", 443));
    }
}

#[tokio::test]
async fn ping_remote_eof_wrong_psk_and_replayed_salt_across_reloads() {
    let psk = "0123456789abcdef";
    let kept = Kept::default();
    let server = build(&snell_cfg(4, psk, "", true), &kept, None).unwrap();

    // Ping -> Pong
    let (cx, peer) = test_cx(Arc::new(EchoHandler::default()));
    let (mut client, server_io) = tokio::io::duplex(4096);
    let srv = tokio::spawn(
        server
            .clone()
            .serve_stream(Box::new(server_io), None, peer, cx),
    );
    let mut sealer = Sealer::new(Scheme::V4, psk.as_bytes());
    let mut opener = Opener::new(Scheme::V4, psk.as_bytes());
    let mut wire = Vec::new();
    sealer.seal_stream(&mut wire, &[PROTOCOL, PING]).unwrap();
    client.write_all(&wire).await.unwrap();
    let mut input = BytesMut::new();
    let mut plain = BytesMut::new();
    assert!(matches!(
        read_frame(&mut client, &mut opener, &mut input, &mut plain)
            .await
            .unwrap(),
        Chunk::Data
    ));
    assert_eq!(plain.as_ref(), &[PONG]);
    drop(client);
    srv.await.unwrap();

    // Remote EOF before any write -> CommandError(0x65, "Remote EOF")
    let (cx, peer) = test_cx(Arc::new(EchoHandler {
        tcp_meta: Mutex::default(),
        drop_without_write: true,
    }));
    let (mut client, server_io) = tokio::io::duplex(4096);
    let srv = tokio::spawn(
        server
            .clone()
            .serve_stream(Box::new(server_io), None, peer, cx),
    );
    let mut sealer = Sealer::new(Scheme::V4, psk.as_bytes());
    let mut opener = Opener::new(Scheme::V4, psk.as_bytes());
    wire.clear();
    sealer
        .seal_stream(&mut wire, &tcp_req(CONNECT, "", "x.test", 80))
        .unwrap();
    client.write_all(&wire).await.unwrap();
    let mut input = BytesMut::new();
    let mut plain = BytesMut::new();
    assert!(matches!(
        read_frame(&mut client, &mut opener, &mut input, &mut plain)
            .await
            .unwrap(),
        Chunk::Data
    ));
    assert_eq!(plain.first(), Some(&REPLY_ERROR));
    assert_eq!(plain.get(1), Some(&ERR_REMOTE_EOF));
    assert_eq!(plain.get(3..), Some(&b"Remote EOF"[..]));
    drop(client);
    srv.await.unwrap();

    // Wrong PSK -> closed immediately on AEAD tag failure without waiting for EOF.
    let (cx, peer) = test_cx(Arc::new(EchoHandler::default()));
    let (mut client, server_io) = tokio::io::duplex(4096);
    let srv = tokio::spawn(
        server
            .clone()
            .serve_stream(Box::new(server_io), None, peer, cx),
    );
    let mut wrong = Sealer::new(Scheme::V4, b"wrong-psk-000000");
    let mut bad = Vec::new();
    wrong
        .seal_stream(&mut bad, &tcp_req(CONNECT, "", "x.test", 80))
        .unwrap();
    client.write_all(&bad).await.unwrap();
    srv.await.unwrap();
    drop(client);

    // Replay of the exact captured v4 request after reload is refused.
    let reloaded = build(&snell_cfg(4, psk, "", true), &kept, None).unwrap();
    let handler = Arc::new(EchoHandler::default());
    let (cx, peer) = test_cx(handler.clone());
    let (mut client, server_io) = tokio::io::duplex(4096);
    let srv = tokio::spawn(reloaded.serve_stream(Box::new(server_io), None, peer, cx));
    client.write_all(&wire).await.unwrap();
    drop(client);
    srv.await.unwrap();
    assert!(lock(&handler.tcp_meta).is_empty());
}

#[tokio::test]
async fn udp_round_trip_and_disabled_udp_rejection() {
    let psk = "0123456789abcdef";
    let kept = Kept::default();
    let server = build(&snell_cfg(4, psk, "", true), &kept, None).unwrap();
    let (cx, peer) = test_cx(Arc::new(EchoHandler::default()));
    let (mut client, server_io) = tokio::io::duplex(64 * 1024);
    let srv = tokio::spawn(server.serve_stream(Box::new(server_io), None, peer, cx));

    let mut sealer = Sealer::new(Scheme::V4, psk.as_bytes());
    let mut wire = Vec::new();
    sealer.seal_chunk(&mut wire, &[PROTOCOL, UDP, 0]).unwrap();
    client.write_all(&wire).await.unwrap();
    client.flush().await.unwrap();
    let packets = SnellPackets::new(Box::new(client), Scheme::V4, psk.as_bytes(), sealer);
    packets.read_reply().await.unwrap();

    for dst in [
        Address::new("dns.test", 53),
        Address::Socket("203.0.113.7:5353".parse().unwrap()),
        Address::Socket("[2001:db8::1]:53".parse().unwrap()),
    ] {
        let mut pkt = PacketBuf::take();
        pkt.extend_from_slice(b"ping-udp");
        std::future::poll_fn(|cx| packets.poll_send(cx, &mut pkt, &dst))
            .await
            .unwrap();
        let mut out = PacketBuf::take();
        let from = std::future::poll_fn(|cx| packets.poll_recv(cx, &mut out))
            .await
            .unwrap();
        assert_eq!(out.as_slice(), b"ping-udp");
        assert_eq!(from.port(), dst.port());
    }
    packets.close();
    drop(packets);
    srv.await.unwrap();

    // udp: false closes without writing CommandTunnel
    let disabled = build(&snell_cfg(4, psk, "", false), &Kept::default(), None).unwrap();
    let (cx, peer) = test_cx(Arc::new(EchoHandler::default()));
    let (mut client, server_io) = tokio::io::duplex(4096);
    let srv = tokio::spawn(disabled.serve_stream(Box::new(server_io), None, peer, cx));
    let mut sealer = Sealer::new(Scheme::V4, psk.as_bytes());
    let mut wire = Vec::new();
    sealer.seal_chunk(&mut wire, &[PROTOCOL, UDP, 0]).unwrap();
    client.write_all(&wire).await.unwrap();
    client.shutdown().await.unwrap();
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    assert!(got.is_empty());
    srv.await.unwrap();
}

struct CountingDuplex {
    inner: tokio::io::DuplexStream,
    read_bytes: Arc<AtomicUsize>,
}

impl AsyncRead for CountingDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let delta = buf.filled().len().saturating_sub(before);
            self.read_bytes.fetch_add(delta, Ordering::Relaxed);
        }
        res
    }
}

impl AsyncWrite for CountingDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Stream for CountingDuplex {
    concord_common::stream_policy!(default: all);
}

#[tokio::test]
async fn pre_auth_random_probe_reads_only_needed_bytes_and_resets_tcp() {
    let psk = "0123456789abcdef";
    let profile = V6Profile::new(psk.as_bytes());
    let expected_v6_default = profile.salt_len + profile.prefix_len(0) + 7 + 16;
    let probe = [0xA5u8; 600];

    for (version, mode, expected) in [
        (1, "", 16 + 2 + 16),
        (2, "", 16 + 2 + 16),
        (4, "", 16 + 7 + 16),
        (6, "unshaped", 16 + 7 + 16),
        (6, "default", expected_v6_default),
    ] {
        let server = build(&snell_cfg(version, psk, mode, true), &Kept::default(), None).unwrap();
        let (cx, peer) = test_cx(Arc::new(EchoHandler::default()));
        let (mut client, server_io) = tokio::io::duplex(4096);
        let read_bytes = Arc::new(AtomicUsize::new(0));
        let counted = CountingDuplex {
            inner: server_io,
            read_bytes: read_bytes.clone(),
        };
        let srv = tokio::spawn(server.serve_stream(Box::new(counted), None, peer, cx));
        client.write_all(&probe).await.unwrap();
        client.flush().await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), srv)
            .await
            .expect("random probe timed out")
            .unwrap();
        assert_eq!(
            read_bytes.load(Ordering::Relaxed),
            expected,
            "v{version} ({mode}) must stop reading at first-frame auth failure"
        );
        drop(client);
    }

    // Real loopback TCP probe: leaving unread bytes in the kernel recv queue sends RST, not FIN.
    for (version, mode) in [(1, ""), (4, ""), (6, "default")] {
        let server = build(&snell_cfg(version, psk, mode, true), &Kept::default(), None).unwrap();
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (cx, _) = test_cx(Arc::new(EchoHandler::default()));
        let srv = tokio::spawn(async move {
            let (sock, src) = listener.accept().await.unwrap();
            let peer = Peer { src, local: addr };
            server.serve_stream(Box::new(sock), None, peer, cx).await;
        });
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client.write_all(&probe).await.unwrap();
        client.flush().await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), srv)
            .await
            .expect("TCP probe server timed out")
            .unwrap();
        let mut buf = [0u8; 64];
        let res = tokio::time::timeout(std::time::Duration::from_secs(5), client.read(&mut buf))
            .await
            .expect("TCP probe read timed out");
        assert!(
            matches!(res, Err(ref e) if e.kind() == io::ErrorKind::ConnectionReset),
            "v{version} ({mode}) expected TCP RST on 600 B random probe, got {res:?}"
        );
    }
}

struct PartialWriteDropHandler;

impl FlowHandler for PartialWriteDropHandler {
    fn handle_tcp(&self, _meta: FlowMeta, mut stream: BoxStream) {
        let done_payload = vec![b'Z'; 4096];
        tokio::spawn(async move {
            // Drain peer payload + zero chunk so peer_zero becomes true.
            let mut buf = [0u8; 64];
            while let Ok(n) = stream.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
            // Write 4 KiB into a 64 B duplex without flushing/draining, leaving `out` non-empty.
            let _ = stream.write(&done_payload).await;
            // Drop immediately without flush or shutdown.
            drop(stream);
        });
    }

    fn handle_udp(&self, _: UdpFlow<'_>, _: UdpPayload<'_>, _: &Arc<dyn UdpReply>) {}
}

#[tokio::test]
async fn dropped_flow_with_unflushed_out_does_not_reuse_or_write_zero() {
    let psk = "secret";
    let server = build(&snell_cfg(4, psk, "", true), &Kept::default(), None).unwrap();
    let (cx, peer) = test_cx(Arc::new(PartialWriteDropHandler));
    // Tiny 64 B duplex ensures the 4 KiB sealed frame cannot finish draining in one poll_write.
    let (mut client, server_io) = tokio::io::duplex(64);
    let srv = tokio::spawn(server.serve_stream(Box::new(server_io), None, peer, cx));

    let mut sealer = Sealer::new(Scheme::V4, psk.as_bytes());
    let mut wire = Vec::new();
    let mut head = vec![PROTOCOL, CONNECT_V2, 0, 10];
    head.extend_from_slice(b"example.co");
    head.extend_from_slice(&80u16.to_be_bytes());
    sealer.seal_stream(&mut wire, &head).unwrap();
    sealer.seal_zero(&mut wire).unwrap();
    // Write request + zero chunk in background while not reading from client yet,
    // so server's 4 KiB reply fills the 64 B duplex and leaves `out` unflushed on drop.
    let writer = tokio::spawn(async move {
        client.write_all(&wire).await.unwrap();
        client.flush().await.unwrap();
        client
    });
    let mut client = writer.await.unwrap();

    // Server must mark `failed = true` on drop and terminate instead of blocking on write_zero.
    tokio::time::timeout(std::time::Duration::from_secs(5), srv)
        .await
        .expect("server hung trying to write zero chunk after partial frame drop")
        .unwrap();

    // Whatever partial bytes were buffered before drop must NOT form a valid complete tunnel + zero frame.
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    assert!(
        got.len() <= 64,
        "unexpected extra bytes written after drop: {}",
        got.len()
    );
}

#[tokio::test]
async fn non_utf8_hostname_dials_and_returns_remote_eof() {
    let psk = "secret";
    let handler = Arc::new(EchoHandler {
        drop_without_write: true,
        ..EchoHandler::default()
    });
    let server = build(&snell_cfg(4, psk, "", true), &Kept::default(), None).unwrap();
    let (cx, peer) = test_cx(handler.clone());
    let (mut client, server_io) = tokio::io::duplex(4096);
    let srv = tokio::spawn(server.serve_stream(Box::new(server_io), None, peer, cx));

    let mut sealer = Sealer::new(Scheme::V4, psk.as_bytes());
    let mut wire = Vec::new();
    let raw_host = [0xffu8, 0xfe, b'.', b't'];
    let mut head = vec![PROTOCOL, CONNECT, 0, raw_host.len() as u8];
    head.extend_from_slice(&raw_host);
    head.extend_from_slice(&80u16.to_be_bytes());
    sealer.seal_stream(&mut wire, &head).unwrap();
    client.write_all(&wire).await.unwrap();
    client.shutdown().await.unwrap();

    let mut opener = Opener::new(Scheme::V4, psk.as_bytes());
    let (mut input, mut plain) = (BytesMut::new(), BytesMut::new());
    read_frame(&mut client, &mut opener, &mut input, &mut plain)
        .await
        .unwrap();
    assert_eq!(plain.first().copied(), Some(REPLY_ERROR));
    assert_eq!(plain.get(1).copied(), Some(ERR_REMOTE_EOF));
    assert!(plain.ends_with(b"Remote EOF"), "{plain:?}");
    assert_eq!(lock(&handler.tcp_meta).len(), 1);
    srv.await.unwrap();
}
