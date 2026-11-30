use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use concord_common::{Initiator, Tasks};
use concord_dns::{Admission, admit};
use concord_tunnel::Runtime;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const STREAM_IDLE: Duration = Duration::from_secs(8);
const MAX_DATAGRAM: usize = 512;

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
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let received = socket.recv_from(&mut buf).await;
        let Ok((len, peer)) = received else {
            continue;
        };
        let Some(query) = buf.get(..len).map(<[u8]>::to_vec) else {
            continue;
        };
        let config = config.load_full();
        let socket: Weak<UdpSocket> = Arc::downgrade(&socket);
        tasks.spawn(async move {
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
    serve_tcp_with(
        || listener.accept(),
        stop,
        |stream| {
            let config = config.clone();
            tasks.spawn(async move {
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

pub(crate) async fn serve_stream(
    mut stream: TcpStream,
    config: &ArcSwap<Runtime>,
) -> io::Result<()> {
    loop {
        let mut prefix = [0u8; 2];
        tokio::time::timeout(STREAM_IDLE, stream.read_exact(&mut prefix))
            .await
            .map_err(|_| io::ErrorKind::TimedOut)??;
        let mut query = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
        tokio::time::timeout(STREAM_IDLE, stream.read_exact(&mut query))
            .await
            .map_err(|_| io::ErrorKind::TimedOut)??;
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
        stream.write_all(&framed).await?;
    }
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
}
