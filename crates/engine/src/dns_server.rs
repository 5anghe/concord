use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use concord_common::quota::Quota;
use concord_common::{Initiator, Tasks};
use concord_dns::{Admission, admit};
use concord_tunnel::Runtime;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const FIRST_QUERY_TIMEOUT: Duration = Duration::from_secs(2);
const STREAM_IDLE: Duration = Duration::from_secs(8);
const STREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_TCP_QUERIES: usize = 128;
const MAX_DATAGRAM: usize = 512;

fn admission_quota() -> Arc<Quota> {
    // Matches `FdPressure`'s 3/4 RLIMIT_NOFILE ceiling on Unix; `None` on Windows
    // (where `windows::FdPressure` never blocks) leaves the quota unbounded.
    let ceiling = concord_platform::fd_pressure_ceiling().unwrap_or(u64::MAX);
    Arc::new(Quota::new(ceiling))
}

/// `dns.listen`: the same answers the TUN hijack gives, for clients that ask directly.
///
/// A question is answered by the resolver of the config in force when it arrived, and keeps
/// that config's runtime until it is answered: an upstream it reaches through an outbound or
/// by the rules is dialed with that config's nodes, rules and mode, whatever config takes
/// over meanwhile.
pub(crate) struct DnsServer {
    address: String,
    mark: u32,
    config: Arc<ArcSwap<Runtime>>,
    stop: CancellationToken,
    handles: Vec<JoinHandle<()>>,
}

impl Drop for DnsServer {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

fn listen_address(address: &str) -> io::Result<SocketAddr> {
    let full = match address.strip_prefix(':') {
        Some(port) => format!("[::]:{port}"),
        None => address.to_string(),
    };
    if let Ok(addr) = full.parse() {
        return Ok(addr);
    }
    // A lookup here would go through getaddrinfo, ahead of the resolver being served.
    match full.rsplit_once(':') {
        Some(("localhost", port)) => port
            .parse()
            .map(|port| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput)),
        _ => Err(io::Error::from(io::ErrorKind::InvalidInput)),
    }
}

fn bound_socket(addr: SocketAddr, ty: Type, protocol: Protocol, mark: u32) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), ty, Some(protocol))?;
    if mark != 0 {
        concord_platform::set_routing_mark(&socket, mark)?;
    }
    let wildcard = addr.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    concord_platform::prepare_listener(&socket, wildcard)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}

impl DnsServer {
    pub fn start(
        address: &str,
        mark: u32,
        config: Arc<Runtime>,
        tasks: &Tasks,
    ) -> io::Result<Self> {
        let addr = listen_address(address)?;
        let _runtime = tasks.enter();
        let udp =
            UdpSocket::from_std(bound_socket(addr, Type::DGRAM, Protocol::UDP, mark)?.into())?;
        let stream = bound_socket(addr, Type::STREAM, Protocol::TCP, mark)?;
        stream.listen(concord_inbound::LISTEN_BACKLOG)?;
        let tcp = TcpListener::from_std(stream.into())?;

        let config = Arc::new(ArcSwap::new(config));
        let stop = CancellationToken::new();
        let tasks = tasks.with_stop(stop.clone());
        let udp_handle = tasks.spawn(serve_udp(Arc::new(udp), config.clone(), tasks.clone()));
        let tcp_handle = tasks.spawn(serve_tcp(tcp, stop.clone(), config.clone(), tasks.clone()));
        Ok(DnsServer {
            address: address.to_string(),
            mark,
            config,
            stop,
            handles: vec![udp_handle, tcp_handle],
        })
    }

    pub async fn stop(mut self) {
        self.stop.cancel();
        for handle in self.handles.drain(..) {
            let _ = handle.await;
        }
    }

    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn mark(&self) -> u32 {
        self.mark
    }

    pub fn set_config(&self, config: Arc<Runtime>) {
        self.config.store(config);
    }
}

/// Runs on `tasks`, whose stop is the server's, as are the answers it starts.
pub(crate) async fn serve_udp(socket: Arc<UdpSocket>, config: Arc<ArcSwap<Runtime>>, tasks: Tasks) {
    serve_udp_with_quota(socket, config, tasks, admission_quota()).await;
}

async fn serve_udp_with_quota(
    socket: Arc<UdpSocket>,
    config: Arc<ArcSwap<Runtime>>,
    tasks: Tasks,
    quota: Arc<Quota>,
) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let received = socket.recv_from(&mut buf).await;
        let Ok((len, peer)) = received else {
            continue;
        };
        let Some(permit) = quota.try_acquire_owned(1) else {
            continue;
        };
        let Some(query) = buf.get(..len).map(<[u8]>::to_vec) else {
            continue;
        };
        let config = config.load_full();
        let socket: Weak<UdpSocket> = Arc::downgrade(&socket);
        tasks.spawn(async move {
            let _permit = permit;
            let answer = match admit(&query) {
                Admission::Ignore => return,
                Admission::Reply(reply) => Some(reply),
                Admission::Accept => config.dns.handle_query_udp(&query, Initiator::App).await,
            };
            if let (Some(answer), Some(socket)) = (answer, socket.upgrade()) {
                let _ = socket.send_to(&answer, peer).await;
            }
        });
    }
}

async fn serve_tcp(
    listener: TcpListener,
    stop: CancellationToken,
    config: Arc<ArcSwap<Runtime>>,
    tasks: Tasks,
) {
    serve_tcp_with_quota(listener, stop, config, tasks, admission_quota()).await;
}

async fn serve_tcp_with_quota(
    listener: TcpListener,
    stop: CancellationToken,
    config: Arc<ArcSwap<Runtime>>,
    tasks: Tasks,
    quota: Arc<Quota>,
) {
    serve_tcp_with(
        || listener.accept(),
        stop,
        |stream| {
            if config.load().platform.fd_pressure() {
                drop(stream);
                return;
            }
            let Some(permit) = quota.try_acquire_owned(1) else {
                drop(stream);
                return;
            };
            let config = config.clone();
            tasks.spawn(async move {
                let _permit = permit;
                let _ = serve_stream(stream, &config).await;
            });
        },
    )
    .await;
}

async fn serve_tcp_with<F, Fut>(
    accept: F,
    stop: CancellationToken,
    mut on_stream: impl FnMut(TcpStream),
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = io::Result<(TcpStream, SocketAddr)>>,
{
    concord_inbound::accept_loop_with(accept, stop, |stream, _| on_stream(stream)).await;
}

async fn read_tcp_frame_into<S>(
    stream: &mut S,
    limit: Duration,
    query: &mut Vec<u8>,
) -> io::Result<()>
where
    S: AsyncRead + Unpin,
{
    query.clear();
    tokio::time::timeout(limit, async {
        let mut prefix = [0u8; 2];
        stream.read_exact(&mut prefix).await?;
        let declared = usize::from(u16::from_be_bytes(prefix));
        if declared == 0 {
            return Ok(());
        }
        // Grow incrementally as bytes arrive so a 2-byte 0xffff prefix cannot pin 64 KiB.
        let read = (&mut *stream)
            .take(declared as u64)
            .read_to_end(query)
            .await?;
        if read < declared {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        Ok(())
    })
    .await
    .map_err(|_| io::ErrorKind::TimedOut)?
}

pub(crate) async fn serve_stream<S>(mut stream: S, config: &ArcSwap<Runtime>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut query = Vec::new();
    for index in 0..MAX_TCP_QUERIES {
        let read_limit = if index == 0 {
            FIRST_QUERY_TIMEOUT
        } else {
            STREAM_IDLE
        };
        read_tcp_frame_into(&mut stream, read_limit, &mut query).await?;
        if query.is_empty() {
            continue;
        }
        let answer = match admit(&query) {
            Admission::Ignore => continue,
            Admission::Reply(reply) => reply,
            Admission::Accept => {
                let config = config.load_full();
                let answered = config.dns.handle_query(&query, Initiator::App).await;
                answered.ok_or(io::ErrorKind::InvalidData)?
            }
        };
        let len = u16::try_from(answer.len()).map_err(|_| io::ErrorKind::InvalidData)?;
        let mut framed = Vec::with_capacity(answer.len() + 2);
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(&answer);
        tokio::time::timeout(STREAM_WRITE_TIMEOUT, stream.write_all(&framed))
            .await
            .map_err(|_| io::ErrorKind::TimedOut)??;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_port_listens_on_every_address() {
        assert_eq!(
            listen_address(":1053").unwrap(),
            "[::]:1053".parse().unwrap()
        );
        assert_eq!(
            listen_address("127.0.0.1:53").unwrap(),
            "127.0.0.1:53".parse().unwrap()
        );
        assert!(listen_address("nonsense").is_err());
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn the_listen_routing_mark_is_set_on_the_socket() {
        let addr = "127.0.0.1:0".parse().unwrap();
        match bound_socket(addr, Type::DGRAM, Protocol::UDP, 0x1234) {
            Ok(socket) => assert_eq!(socket.mark().unwrap(), 0x1234),
            Err(err) => assert_eq!(err.kind(), io::ErrorKind::PermissionDenied),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn dns_tcp_accept_errors_log_warn_once_and_back_off_without_fixed_50ms_sleep() {
        use std::collections::VecDeque;
        use std::fmt;
        use std::sync::Mutex;

        use concord_common::sync::lock;
        use tracing::field::{Field, Visit};
        use tracing::{Event, Level, Subscriber};
        use tracing_subscriber::Layer;
        use tracing_subscriber::layer::{Context, SubscriberExt};

        #[derive(Default)]
        struct MessageVisitor(String);

        impl Visit for MessageVisitor {
            fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
        }

        struct EventCapture(Arc<Mutex<Vec<(Level, String)>>>);

        impl<S: Subscriber> Layer<S> for EventCapture {
            fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
                let mut visitor = MessageVisitor::default();
                event.record(&mut visitor);
                lock(&self.0).push((*event.metadata().level(), visitor.0));
            }
        }

        let events = Arc::new(Mutex::new(Vec::new()));
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::registry().with(EventCapture(events.clone())),
        );

        let mut steps: VecDeque<io::Result<(TcpStream, SocketAddr)>> = VecDeque::from([
            Err(io::Error::from(io::ErrorKind::ConnectionAborted)),
            Err(io::Error::other("first dns accept error")),
            Err(io::Error::other("second dns accept error")),
        ]);
        let start = tokio::time::Instant::now();
        let mut elapsed_ms = Vec::new();
        let stop = CancellationToken::new();
        let stop_on_end = stop.clone();

        serve_tcp_with(
            || {
                elapsed_ms.push(start.elapsed().as_millis());
                let next = steps.pop_front();
                let stop = stop_on_end.clone();
                async move {
                    match next {
                        Some(step) => step,
                        None => {
                            stop.cancel();
                            std::future::pending().await
                        }
                    }
                }
            },
            stop,
            |_| unreachable!("no stream accepted"),
        )
        .await;

        assert_eq!(
            elapsed_ms,
            [0, 0, 5, 15],
            "lost connections skip backoff; errors double from 5 ms rather than sleeping 50 ms"
        );
        let captured = lock(&events);
        assert_eq!(captured.len(), 1, "{captured:?}");
        assert_eq!(captured[0].0, Level::WARN);
        assert!(
            captured[0].1.contains("first dns accept error"),
            "{captured:?}"
        );
    }

    struct NoEvents;

    impl concord_common::EventSink for NoEvents {
        fn enabled(&self) -> bool {
            false
        }

        fn publish(&self, _event: concord_common::CoreEvent) {}
    }

    struct TogglePressure {
        native: concord_platform::NativePlatform,
        pressure: Arc<std::sync::atomic::AtomicBool>,
    }

    #[async_trait::async_trait]
    impl concord_platform::Platform for TogglePressure {
        fn protect(&self, socket: concord_common::RawSocket) -> bool {
            self.native.protect(socket)
        }

        async fn find_owner(
            &self,
            flow: &concord_common::FlowKey,
        ) -> Option<concord_common::ProcessInfo> {
            self.native.find_owner(flow).await
        }

        fn default_interface(&self) -> Option<concord_platform::InterfaceInfo> {
            self.native.default_interface()
        }

        fn system_dns(&self) -> Vec<SocketAddr> {
            self.native.system_dns()
        }

        fn fd_pressure(&self) -> bool {
            self.pressure.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    async fn test_runtime(
        yaml: &str,
        pressure: Arc<std::sync::atomic::AtomicBool>,
    ) -> (Arc<crate::Engine>, Arc<ArcSwap<Runtime>>, tempfile::TempDir) {
        let home = tempfile::tempdir().unwrap();
        std::fs::write(home.path().join("config.yaml"), yaml).unwrap();
        let platform = Arc::new(TogglePressure {
            native: concord_platform::NativePlatform::new(),
            pressure,
        });
        let engine = crate::Engine::new(crate::EngineConfig {
            sink: Arc::new(NoEvents),
            android: false,
            platform,
        });
        engine
            .init_async(home.path().to_str().unwrap(), 0)
            .await
            .unwrap();
        engine
            .setup(crate::SetupRequest {
                source: crate::ProfileSource::Working,
                selected: std::collections::BTreeMap::new(),
                options: concord_common::CoreOptions::default(),
            })
            .await
            .unwrap();
        let runtime = engine.shared.tunnel.runtime().unwrap();
        (engine, Arc::new(ArcSwap::new(runtime)), home)
    }

    fn simple_query(id: u16, label: &str) -> Vec<u8> {
        let mut q = id.to_be_bytes().to_vec();
        q.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
        q.extend_from_slice(b"\x04test\x00\x00\x01\x00\x01");
        q
    }

    fn framed(body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(body);
        out
    }

    #[tokio::test]
    #[expect(clippy::disallowed_methods, reason = "loopback test UDP server")]
    async fn udp_quota_drops_excess_and_readmits_after_release() {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let upstream_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_srv = Arc::clone(&upstream_hits);
        tokio::spawn(async move {
            let mut entered_tx = Some(entered_tx);
            let mut release_rx = Some(release_rx);
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = upstream.recv_from(&mut buf).await {
                hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if let (Some(tx), Some(rx)) = (entered_tx.take(), release_rx.take()) {
                    let _ = tx.send(());
                    let _ = rx.await;
                }
                let mut reply = buf[..n].to_vec();
                reply[2] = 0x81;
                reply[3] = 0x80;
                let _ = upstream.send_to(&reply, peer).await;
            }
        });

        let yaml = format!(
            "dns:\n  enable: true\n  nameserver:\n    - 127.0.0.1:{upstream_port}\nrules:\n  - MATCH,DIRECT\n"
        );
        let pressure = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (engine, config, _home) = test_runtime(&yaml, pressure).await;

        let sock = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let listen = sock.local_addr().unwrap();
        let stop = CancellationToken::new();
        let tracker = tokio_util::task::TaskTracker::new();
        let tasks = Tasks::new(
            tracker.clone(),
            stop.clone(),
            tokio::runtime::Handle::current(),
        );
        let quota = Arc::new(Quota::new(1));
        let server = tokio::spawn({
            let stop = stop.clone();
            async move {
                let _ = stop
                    .run_until_cancelled(serve_udp_with_quota(sock, config, tasks, quota))
                    .await;
            }
        });

        let c1 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let c2 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        c1.send_to(&simple_query(1, "hold"), listen).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), entered_rx)
            .await
            .expect("first UDP query must reach upstream")
            .unwrap();

        // Quota is 1 and c1's task holds it: c2's datagram must be dropped without answer.
        c2.send_to(&simple_query(2, "drop"), listen).await.unwrap();
        let mut buf = [0u8; 512];
        assert!(
            tokio::time::timeout(Duration::from_millis(80), c2.recv_from(&mut buf))
                .await
                .is_err(),
            "excess UDP datagram must be dropped while quota is full"
        );

        // Release c1; once c1's spawned task exits and drops its permit, c2 is readmitted.
        let _ = release_tx.send(());
        let (n1, _) = tokio::time::timeout(Duration::from_secs(2), c1.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..2], &1u16.to_be_bytes());
        assert!(n1 >= 12);

        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("c1 UDP task must finish and release quota");
        assert_eq!(
            upstream_hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "dropped excess query must never reach upstream"
        );

        c2.send_to(&simple_query(3, "ok"), listen).await.unwrap();
        let (n2, _) = tokio::time::timeout(Duration::from_secs(2), c2.recv_from(&mut buf))
            .await
            .expect("UDP listener must readmit after permit release")
            .unwrap();
        assert_eq!(&buf[..2], &3u16.to_be_bytes());
        assert!(n2 >= 12);
        assert_eq!(upstream_hits.load(std::sync::atomic::Ordering::SeqCst), 2);

        stop.cancel();
        let _ = server.await;
        engine.shutdown().await;
    }

    #[tokio::test]
    #[expect(clippy::disallowed_methods, reason = "loopback test TCP server")]
    async fn tcp_admission_rejects_on_fd_pressure_or_full_quota_and_readmits() {
        let yaml = "dns:\n  enable: true\n  use-hosts: true\nhosts:\n  ok.test: 10.0.49.1\n";
        let pressure = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (engine, config, _home) = test_runtime(yaml, Arc::clone(&pressure)).await;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let listen = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let tracker = tokio_util::task::TaskTracker::new();
        let tasks = Tasks::new(
            tracker.clone(),
            stop.clone(),
            tokio::runtime::Handle::current(),
        );
        let quota = Arc::new(Quota::new(1));
        let server = tokio::spawn(serve_tcp_with_quota(
            listener,
            stop.clone(),
            config,
            tasks,
            quota,
        ));

        // 1. Under FdPressure, accepted TCP connection is closed immediately (even if a valid query is sent).
        pressure.store(true, std::sync::atomic::Ordering::SeqCst);
        let mut refused = TcpStream::connect(listen).await.unwrap();
        let _ = refused.write_all(&framed(&simple_query(9, "ok"))).await;
        let mut sink = Vec::new();
        let res = tokio::time::timeout(Duration::from_millis(500), refused.read_to_end(&mut sink))
            .await
            .expect("FdPressure must close connection immediately, not wait for 2 s read timeout");
        assert!(
            matches!(res, Ok(0))
                || matches!(&res, Err(err) if err.kind() == io::ErrorKind::ConnectionReset),
            "expected immediate EOF or RST on refused TCP connection, got {res:?}"
        );
        assert!(sink.is_empty());
        pressure.store(false, std::sync::atomic::Ordering::SeqCst);

        // 2. First connection occupies Quota(1) and receives a valid answer.
        let mut c1 = TcpStream::connect(listen).await.unwrap();
        c1.write_all(&framed(&simple_query(10, "ok")))
            .await
            .unwrap();
        let mut len = [0u8; 2];
        c1.read_exact(&mut len).await.unwrap();
        let mut reply = vec![0u8; usize::from(u16::from_be_bytes(len))];
        c1.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..2], &10u16.to_be_bytes());

        // 3. Second concurrent connection exceeds Quota(1) and is closed immediately (even if queried).
        let mut c2 = TcpStream::connect(listen).await.unwrap();
        let _ = c2.write_all(&framed(&simple_query(12, "ok"))).await;
        let mut buf2 = Vec::new();
        let res2 = tokio::time::timeout(Duration::from_millis(500), c2.read_to_end(&mut buf2))
            .await
            .expect("full Quota must close connection immediately, not wait for 2 s read timeout");
        assert!(
            matches!(res2, Ok(0))
                || matches!(&res2, Err(err) if err.kind() == io::ErrorKind::ConnectionReset),
            "expected immediate EOF or RST on quota-rejected TCP connection, got {res2:?}"
        );
        assert!(buf2.is_empty());

        // 4. Closing c1 releases the quota permit; c3 is admitted and answered.
        drop(c1);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tracker.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("c1 TCP task must exit and release quota");

        let mut c3 = TcpStream::connect(listen).await.unwrap();
        c3.write_all(&framed(&simple_query(11, "ok")))
            .await
            .unwrap();
        let mut l = [0u8; 2];
        c3.read_exact(&mut l).await.unwrap();
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(l))];
        c3.read_exact(&mut body).await.unwrap();
        assert_eq!(&body[..2], &11u16.to_be_bytes());

        stop.cancel();
        let _ = server.await;
        engine.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn tcp_frame_read_shares_deadline_and_avoids_64kib_preallocation() {
        // 1. First frame: prefix split across 1.5 s and body never sent -> times out at 2 s total.
        let (mut client, mut server) = tokio::io::duplex(256);
        let start = tokio::time::Instant::now();
        let writer = tokio::spawn(async move {
            client.write_all(&[0xff]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1500)).await;
            client.write_all(&[0xff]).await.unwrap();
            std::future::pending::<()>().await;
        });
        let mut buf = Vec::new();
        let err = read_tcp_frame_into(&mut server, Duration::from_secs(2), &mut buf)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), Duration::from_secs(2));
        assert!(
            buf.capacity() < 4096,
            "0xffff prefix with no body must not preallocate 64 KiB (cap={})",
            buf.capacity()
        );
        writer.abort();

        // 2. Zero-length frame returns empty Ok within the read deadline without closing; partial
        // 1-byte zero prefix still obeys the 2 s read deadline.
        let (mut c0, mut s0) = tokio::io::duplex(64);
        c0.write_all(&[0, 0]).await.unwrap();
        let mut buf0 = Vec::new();
        read_tcp_frame_into(&mut s0, Duration::from_secs(2), &mut buf0)
            .await
            .unwrap();
        assert!(buf0.is_empty());

        let (mut c_stall, mut s_stall) = tokio::io::duplex(64);
        let stall_start = tokio::time::Instant::now();
        c_stall.write_all(&[0x00]).await.unwrap();
        let mut buf_stall = Vec::new();
        let stall_err = read_tcp_frame_into(&mut s_stall, Duration::from_secs(2), &mut buf_stall)
            .await
            .unwrap_err();
        assert_eq!(stall_err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(stall_start.elapsed(), Duration::from_secs(2));
    }

    #[tokio::test(start_paused = true)]
    async fn tcp_stream_enforces_subsequent_idle_write_timeout_and_128_query_cap() {
        let yaml = "dns:\n  enable: true\n  use-hosts: true\nhosts:\n  ok.test: 10.0.49.2\n";
        let pressure = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (engine, config, _home) = test_runtime(yaml, pressure).await;

        // A. First frame timeout is 2 s (checked directly through serve_stream, not production consts).
        let (mut slow_first_c, slow_first_s) = tokio::io::duplex(256);
        let cfg0 = config.clone();
        let first_start = tokio::time::Instant::now();
        let first_task = tokio::spawn(async move { serve_stream(slow_first_s, &cfg0).await });
        slow_first_c.write_all(&[0x00]).await.unwrap();
        let first_err = first_task.await.unwrap().unwrap_err();
        assert_eq!(first_err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(first_start.elapsed(), Duration::from_secs(2));

        // B. Subsequent frame shares single 8 s deadline across prefix and body.
        let (mut client, server) = tokio::io::duplex(4096);
        let cfg = config.clone();
        let task = tokio::spawn(async move { serve_stream(server, &cfg).await });
        client
            .write_all(&framed(&simple_query(1, "ok")))
            .await
            .unwrap();
        let mut len = [0u8; 2];
        client.read_exact(&mut len).await.unwrap();
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
        client.read_exact(&mut body).await.unwrap();

        let second_start = tokio::time::Instant::now();
        tokio::time::sleep(Duration::from_secs(5)).await;
        client.write_all(&[0x00, 0x20]).await.unwrap();
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(second_start.elapsed(), Duration::from_secs(8));

        // C. Write backpressure times out after 2 s.
        let (mut stalled_client, stalled_server) = tokio::io::duplex(32);
        let cfg2 = config.clone();
        let write_task = tokio::spawn(async move { serve_stream(stalled_server, &cfg2).await });
        // Answer is >32 bytes so write_all blocks when client stops reading.
        stalled_client
            .write_all(&framed(&simple_query(2, "ok")))
            .await
            .unwrap();
        let write_start = tokio::time::Instant::now();
        let write_err = write_task.await.unwrap().unwrap_err();
        assert_eq!(write_err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(write_start.elapsed(), Duration::from_secs(2));

        // D. Zero-length TCP frame is discarded without closing, counts toward the 128-frame cap,
        // and the subsequent frame continues on the same stream.
        let (mut bulk_client, bulk_server) = tokio::io::duplex(4096);
        let cfg3 = config.clone();
        let bulk_task = tokio::spawn(async move { serve_stream(bulk_server, &cfg3).await });
        bulk_client.write_all(&[0, 0]).await.unwrap();
        for i in 1u16..128u16 {
            bulk_client
                .write_all(&framed(&simple_query(i, "ok")))
                .await
                .unwrap();
            let mut l = [0u8; 2];
            bulk_client.read_exact(&mut l).await.unwrap();
            let mut ans = vec![0u8; usize::from(u16::from_be_bytes(l))];
            bulk_client.read_exact(&mut ans).await.unwrap();
            assert_eq!(&ans[..2], &i.to_be_bytes());
        }
        bulk_task.await.unwrap().unwrap();
        let mut eof = Vec::new();
        bulk_client.read_to_end(&mut eof).await.unwrap();
        assert!(eof.is_empty());

        engine.shutdown().await;
    }
}
