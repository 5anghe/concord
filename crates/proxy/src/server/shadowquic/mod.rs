//! The ShadowQUIC server: `mihomo Alpha 3c0d10a5` `listener/shadowquic/server.go` and
//! `transport/shadowquic/server.go` over QUIC JLS (`metacubex/jls-quic-go`, `metacubex/jls-tls`).

mod crypto;
mod forwarder;
mod socket;
mod state;
#[cfg(test)]
mod tests;

use std::any::Any;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;
use std::time::{Duration, Instant};

use concord_common::InboundKind;
use concord_common::serve::{Current, InboundCx, Peer, QuicService, ServeFuture};
use concord_config::listener::ShadowQuicServer;
use concord_quic::{
    BbrProfile, Brutal, CONN_WINDOW, CappedFrame, DatagramHub, ObfsSpec, QuicStream,
    SERVER_STREAMS, STREAM_WINDOW, SwitchFactory, Transport, bbr_factory, bbr_window, or_default,
};
use concord_tls::JlsAuth;
use concord_tls::server::{JlsQuicOptions, JlsQuicServer, JlsReplays};
use quinn::congestion::ControllerFactory;
use quinn::{AsyncUdpSocket, Incoming, RecvStream, SendStream};
use tokio::io::AsyncReadExt;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use self::crypto::{JlsQuicHandshakeData, JlsQuicShared};
use self::forwarder::{JlsForwarder, UpstreamTarget};
use self::socket::JlsUdpSocket;
use super::jls::random_p256_cert;
use super::mux::{Mux, MuxServe};
use super::quic::{self, BoundSocket, QuicServer};
use super::{ServerError, bounded, flows, packets};
use crate::addr_codec::SOCKS;
use crate::shadowquic::udp::{ShadowPackets, Shared};
use crate::shadowquic::wire::{
    ASSOCIATE_DATAGRAM, ASSOCIATE_STREAM, CONNECT, EXTENSION, EXTENSION_CONN_GET_STATS,
    EXTENSION_ERR_NOT_AVAILABLE, OPCODE_BRUTAL, OPCODE_CONN, OPCODE_USER, brutal_response,
    conn_stats_response, extension_error, read_brutal_response,
};
use crate::shadowquic::{controller, read_uni};
use crate::util::parse_bps;

/// `listener/shadowquic/server.go:88-95`: default 30 s idle timeout, 1400 B datagram frame, 32 cwnd.
const DEFAULT_MAX_IDLE: Duration = Duration::from_millis(30_000);
const DEFAULT_MAX_DATAGRAM_FRAME: u64 = 1400;
const DEFAULT_CWND: u32 = 32;
/// `transport/shadowquic/extension_brutal.go:20`.
const BRUTAL_NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) struct ShadowQuic {
    shared_crypto: Arc<JlsQuicShared>,
    upstream: UpstreamTarget,
    socket_key: u64,
    congestion: String,
    send_bps: u64,
    receive_bps: u64,
    ignore_client_bandwidth: bool,
    idle: Duration,
    datagram_frame: u64,
    stream_window: u64,
    conn_window: u64,
    mtu_discovery: bool,
    cwnd: u32,
    bbr_profile: String,
    mux: Arc<MuxServe>,
}

impl ShadowQuic {
    pub(super) fn new(
        server: &ShadowQuicServer,
        replays: Arc<JlsReplays>,
    ) -> Result<Self, ServerError> {
        let (cert_der, cert_key) = random_p256_cert()?;
        let users = server
            .users
            .iter()
            .map(|u| JlsAuth {
                username: u.username.clone(),
                password: u.password.clone(),
            })
            .collect();
        let jls = JlsQuicServer::new(
            JlsQuicOptions {
                users,
                server_name: server.jls_upstream.sni.clone(),
                alpn: server.alpn.clone(),
                cert_der: cert_der.clone(),
                cert_key: cert_key.clone(),
            },
            replays,
        )
        .map_err(|err| ServerError::Invalid(err.to_string()))?;
        let shared_crypto = Arc::new(JlsQuicShared::new(cert_der, cert_key, jls)?);

        let datagram_frame = or_default(server.max_datagram_frame_size, DEFAULT_MAX_DATAGRAM_FRAME);
        let upstream = UpstreamTarget {
            addr: server.jls_upstream.addr.clone(),
            proxy: (!server.jls_upstream.proxy.is_empty())
                .then(|| Arc::from(server.jls_upstream.proxy.as_str())),
            rate_limit: server.jls_upstream.rate_limit,
        };
        let mut hasher = DefaultHasher::new();
        upstream.hash(&mut hasher);
        let socket_key = hasher.finish();

        Ok(Self {
            shared_crypto,
            upstream,
            socket_key,
            congestion: server.congestion.clone(),
            send_bps: parse_bps(&server.up),
            receive_bps: parse_bps(&server.down),
            ignore_client_bandwidth: server.ignore_client_bandwidth,
            idle: match server.max_idle_ms {
                0 => DEFAULT_MAX_IDLE,
                ms => Duration::from_millis(ms),
            },
            datagram_frame,
            stream_window: or_default(server.recv_window_conn, STREAM_WINDOW),
            conn_window: or_default(server.recv_window, CONN_WINDOW),
            mtu_discovery: !server.disable_mtu_discovery,
            cwnd: if server.cwnd == 0 {
                DEFAULT_CWND
            } else {
                server.cwnd
            },
            bbr_profile: server.bbr_profile.clone(),
            mux: MuxServe::new(&server.mux),
        })
    }

    fn initial_controller(&self) -> Arc<dyn ControllerFactory + Send + Sync> {
        controller(
            &self.congestion,
            bbr_window(self.cwnd),
            BbrProfile::parse(&self.bbr_profile),
        )
    }

    fn connection_config(
        &self,
        fwd: &Arc<JlsForwarder>,
        congestion: Option<Arc<dyn ControllerFactory + Send + Sync>>,
    ) -> quinn::ServerConfig {
        let crypto = Arc::new(CappedFrame::new(
            Arc::new(self.shared_crypto.bind(fwd.clone())),
            self.datagram_frame,
        ));
        let mut config = quinn::ServerConfig::with_crypto(crypto);
        config.transport_config(
            Transport {
                stream_window: self.stream_window,
                conn_window: self.conn_window,
                peer_bounded_send: false,
                idle: self.idle,
                keep_alive: None,
                datagram_frame: self.datagram_frame,
                streams: Some(SERVER_STREAMS),
                mtu_discovery: self.mtu_discovery,
                congestion: congestion.or_else(|| Some(self.initial_controller())),
            }
            .build(),
        );
        config
    }

    /// `transport/shadowquic/server.go:130-143`: configures Brutal or falls back to BBR.
    fn apply_brutal(
        &self,
        conn: &quinn::Connection,
        controllers: &SwitchFactory,
        client_rx: u64,
    ) -> Option<bool> {
        if self.receive_bps > 0 && self.ignore_client_bandwidth && client_rx == 0 {
            return None;
        }
        let ignore_only_client = self.receive_bps == 0 && self.ignore_client_bandwidth;
        if !ignore_only_client && client_rx > 0 {
            let rate = if self.send_bps > 0 && client_rx > self.send_bps {
                self.send_bps
            } else {
                client_rx
            };
            controllers.replace_brutal(Brutal::shadowquic(rate, conn.rtt(), Instant::now()));
            Some(false)
        } else {
            controllers.rebuild(bbr_factory(
                BbrProfile::parse(&self.bbr_profile),
                bbr_window(self.cwnd),
            ));
            Some(true)
        }
    }
}

impl QuicService for ShadowQuic {
    fn run(
        self: Arc<Self>,
        socket: std::net::UdpSocket,
        current: watch::Receiver<Current>,
    ) -> std::io::Result<ServeFuture> {
        quic::run(self, socket, current)
    }

    fn socket_key(&self) -> u64 {
        self.socket_key
    }
}

impl QuicServer for ShadowQuic {
    fn config(&self) -> quinn::ServerConfig {
        unreachable!("ShadowQuic builds per-socket configs via bind_socket/reload_config")
    }

    fn obfs(&self) -> &ObfsSpec {
        &ObfsSpec::None
    }

    fn bind_socket(
        &self,
        raw: Arc<dyn AsyncUdpSocket>,
        cx: &Arc<InboundCx>,
        stop: CancellationToken,
    ) -> BoundSocket {
        let fwd = JlsForwarder::new(&raw, self.upstream.clone(), cx.clone(), stop);
        let mut endpoint_config = quinn::EndpointConfig::default();
        let cid_fwd = fwd.clone();
        endpoint_config.cid_generator(move || Box::new(cid_fwd.cid_generator()));
        let server_config = self.connection_config(&fwd, None);
        let socket = Arc::new(JlsUdpSocket::new(raw, fwd.clone()));
        BoundSocket {
            socket,
            endpoint_config,
            server_config: Some(server_config),
            cookie: Some(fwd),
        }
    }

    fn reload_config(&self, cookie: &Arc<dyn Any + Send + Sync>) -> Option<quinn::ServerConfig> {
        let fwd = cookie.clone().downcast::<JlsForwarder>().ok()?;
        fwd.update_upstream(self.upstream.clone());
        Some(self.connection_config(&fwd, None))
    }

    fn connection(
        self: Arc<Self>,
        incoming: Incoming,
        peer: Peer,
        cx: Arc<InboundCx>,
    ) -> ServeFuture {
        self.connection_for_socket(incoming, peer, cx, None)
    }

    fn connection_for_socket(
        self: Arc<Self>,
        incoming: Incoming,
        peer: Peer,
        cx: Arc<InboundCx>,
        cookie: Option<Arc<dyn Any + Send + Sync>>,
    ) -> ServeFuture {
        Box::pin(async move {
            let Some(fwd) = cookie.and_then(|c| c.downcast::<JlsForwarder>().ok()) else {
                return;
            };
            let controllers = SwitchFactory::new(self.initial_controller());
            let config = Arc::new(self.connection_config(&fwd, Some(controllers.clone())));
            let Ok(connecting) = incoming.accept_with(config) else {
                return;
            };
            let Ok(Ok(conn)) = tokio::time::timeout(quic::HANDSHAKE_LIMIT, connecting).await else {
                return;
            };
            let user = conn
                .handshake_data()
                .and_then(|data| data.downcast::<JlsQuicHandshakeData>().ok())
                .map(|data| data.user);
            let state = Arc::new(Conn {
                server: self,
                conn,
                peer,
                cx,
                user,
                controllers,
                shared: Arc::new(Shared::default()),
            });
            tokio::join!(state.bidi(), state.uni(), state.datagrams());
            state.shared.close_all();
        })
    }
}

struct Conn {
    server: Arc<ShadowQuic>,
    conn: quinn::Connection,
    peer: Peer,
    cx: Arc<InboundCx>,
    user: Option<Arc<str>>,
    controllers: Arc<SwitchFactory>,
    shared: Arc<Shared>,
}

impl Conn {
    async fn bidi(self: &Arc<Self>) {
        while let Ok((send, recv)) = self.conn.accept_bi().await {
            let this = self.clone();
            self.cx.tasks.spawn(async move {
                this.handle_bi(send, recv).await;
            });
        }
    }

    async fn uni(self: &Arc<Self>) {
        while let Ok(mut stream) = self.conn.accept_uni().await {
            let shared = self.shared.clone();
            self.cx.tasks.spawn(async move {
                let _ = read_uni(&mut stream, &shared).await;
            });
        }
    }

    async fn datagrams(&self) {
        while let Ok(bytes) = self.conn.read_datagram().await {
            self.shared.dispatch(&bytes);
        }
    }

    async fn handle_bi(self: Arc<Self>, mut send: SendStream, mut recv: RecvStream) {
        let Some(cmd) = bounded(async { recv.read_u8().await.ok() }).await else {
            let _ = send.finish();
            return;
        };
        match cmd {
            CONNECT => {
                let Some(target) = bounded(async { SOCKS.read(&mut recv).await.ok() }).await else {
                    let _ = send.finish();
                    return;
                };
                let stream = QuicStream::new(send, recv, Box::new(self.conn.clone()));
                let inbound =
                    self.cx
                        .inbound(InboundKind::ShadowQuic, self.peer.local, self.user.clone());
                let mux = Mux::new(&self.server.mux);
                flows::tcp(Box::new(stream), target, inbound, self.peer, &self.cx, &mux);
            }
            ASSOCIATE_DATAGRAM | ASSOCIATE_STREAM => {
                let Some(_) = bounded(async { SOCKS.read(&mut recv).await.ok() }).await else {
                    let _ = send.finish();
                    return;
                };
                let over_stream = cmd == ASSOCIATE_STREAM;
                let control = QuicStream::new(send, recv, Box::new(self.conn.clone()));
                let session = Arc::new(ShadowPackets::new(
                    self.conn.clone(),
                    self.shared.clone(),
                    control,
                    over_stream,
                    self.clone(),
                    &self.cx.tasks,
                ));
                let inbound =
                    self.cx
                        .inbound(InboundKind::ShadowQuic, self.peer.local, self.user.clone());
                packets::serve_session(session, inbound, self.peer.src, self.cx.clone()).await;
            }
            EXTENSION => {
                self.handle_extension(&mut send, &mut recv).await;
                let _ = send.finish();
            }
            _ => {
                let _ = send.finish();
            }
        }
    }

    async fn handle_extension(&self, send: &mut SendStream, recv: &mut RecvStream) {
        let Some(opcode) = bounded(async { recv.read_u64().await.ok() }).await else {
            return;
        };
        match opcode {
            OPCODE_BRUTAL => {
                let Ok(Ok((client_rx, _))) =
                    tokio::time::timeout(BRUTAL_NEGOTIATION_TIMEOUT, read_brutal_response(recv))
                        .await
                else {
                    return;
                };
                let Some(rx_auto) =
                    self.server
                        .apply_brutal(&self.conn, &self.controllers, client_rx)
                else {
                    return;
                };
                let _ = send
                    .write_all(&brutal_response(self.server.receive_bps, rx_auto))
                    .await;
            }
            OPCODE_CONN => {
                let Some(sub) = bounded(async { recv.read_u8().await.ok() }).await else {
                    return;
                };
                if sub != EXTENSION_CONN_GET_STATS {
                    let _ = send
                        .write_all(&extension_error(EXTENSION_ERR_NOT_AVAILABLE))
                        .await;
                    return;
                }
                let stats = self.conn.stats();
                let resp = conn_stats_response(
                    stats.path.lost_packets,
                    stats.path.sent_packets,
                    stats.path.rtt.as_secs_f64() * 1000.0,
                    stats.path.current_mtu,
                );
                let _ = send.write_all(&resp).await;
            }
            OPCODE_USER => {
                if bounded(async { recv.read_u8().await.ok() }).await.is_some() {
                    let _ = send
                        .write_all(&extension_error(EXTENSION_ERR_NOT_AVAILABLE))
                        .await;
                }
            }
            _ => {
                let _ = send
                    .write_all(&extension_error(EXTENSION_ERR_NOT_AVAILABLE))
                    .await;
            }
        }
    }
}
