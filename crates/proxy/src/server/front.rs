use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::BoxStream;
use concord_common::serve::{InboundCx, Peer, ServeFuture, StreamService};
use concord_config::listener::{
    HttpCarriers as HttpCarriersDef, Security, ServerTls, XhttpServer as XhttpServerDef,
};
use concord_tls::server::{JlsReplays, TlsServer};
use concord_tls::{Tls13Stream, TlsConn};
use concord_transport::server::{self, AuthHandle, HttpCarriers, OnStream};
use concord_transport::{XhttpServer, XhttpServerOptions};
use tokio::net::TcpStream;

use super::certs::{ServerCerts, TlsSetup};
use super::jls::JlsFront;
use super::mux::{Mux, MuxServe};
use super::reality::RealityFront;
use super::shadowtls::ShadowFront;
use super::{ServerEnv, ServerError};

/// What lies between an accepted connection and the protocol: TLS, ShadowTLS, REALITY or JLS,
/// then a websocket or gun streams, as the listener's options ask.
pub(super) struct Front {
    pub(super) tls: Option<(TlsServer, ServerCerts)>,
    pub(super) wrap: Option<Wrap>,
    pub(super) carriers: HttpCarriers,
}

impl Front {
    pub(super) fn build(
        tls: Option<&ServerTls>,
        security: Option<&Security>,
        carriers: &HttpCarriersDef,
        env: &ServerEnv<'_>,
    ) -> Result<Self, ServerError> {
        let xhttp = carriers.xhttp.as_ref().map(build_xhttp).transpose()?;
        let carriers = HttpCarriers {
            ws_path: carriers.ws_path.clone(),
            grpc_service_name: carriers.grpc_service_name.clone(),
            xhttp,
        };
        let wrap = match security {
            Some(Security::ShadowTls(shadow)) => Some(Wrap::ShadowTls(ShadowFront::new(shadow))),
            Some(Security::Reality(reality)) => Some(Wrap::Reality(RealityFront::new(
                reality,
                env.carried.of(env.keep).reality.clone(),
                env.clock.clone(),
            )?)),
            Some(Security::Jls(jls)) => Some(Wrap::Jls(JlsFront::new(
                jls,
                env.carried.of(env.keep).jls.clone(),
            )?)),
            None => None,
        };
        let Some(tls) = tls else {
            return Ok(Front {
                tls: None,
                wrap,
                carriers,
            });
        };
        let setup = TlsSetup::new(tls, None, env)?;
        let server = TlsServer::new(&setup.options(carriers.alpn()))?;
        Ok(Front {
            tls: Some((server, setup.certs)),
            wrap,
            carriers,
        })
    }
}

fn build_xhttp(cfg: &XhttpServerDef) -> Result<Arc<XhttpServer>, ServerError> {
    XhttpServer::new(XhttpServerOptions {
        path: cfg.path.clone(),
        host: cfg.host.clone(),
        mode: cfg.mode.clone(),
        x_padding_bytes: cfg.x_padding_bytes.clone(),
        x_padding_obfs_mode: cfg.x_padding_obfs_mode,
        x_padding_key: cfg.x_padding_key.clone(),
        x_padding_header: cfg.x_padding_header.clone(),
        x_padding_placement: cfg.x_padding_placement.clone(),
        x_padding_method: cfg.x_padding_method.clone(),
        uplink_http_method: cfg.uplink_http_method.clone(),
        session_placement: cfg.session_placement.clone(),
        session_key: cfg.session_key.clone(),
        seq_placement: cfg.seq_placement.clone(),
        seq_key: cfg.seq_key.clone(),
        uplink_data_placement: cfg.uplink_data_placement.clone(),
        uplink_data_key: cfg.uplink_data_key.clone(),
        uplink_chunk_size: cfg.uplink_chunk_size.clone(),
        no_sse_header: cfg.no_sse_header,
        sc_stream_up_server_secs: cfg.sc_stream_up_server_secs.clone(),
        sc_max_buffered_posts: cfg.sc_max_buffered_posts.clone(),
        sc_max_each_post_bytes: cfg.sc_max_each_post_bytes.clone(),
    })
    .map_err(|err| ServerError::Invalid(err.to_string()))
}

/// A layer in place of the listener's TLS that runs its own handshake against a `dest`.
pub(super) enum Wrap {
    ShadowTls(Arc<ShadowFront>),
    Reality(Arc<RealityFront>),
    Jls(Arc<JlsFront>),
}

/// Authentication-carrying front layer (`shadow-tls` or TCP `jls-config`) for protocols
/// (`shadowsocks`, `snell`) that propagate the outer authenticated user to `IN-USER`.
pub(super) enum AuthFront {
    ShadowTls(Arc<ShadowFront>),
    Jls(Arc<JlsFront>),
}

impl AuthFront {
    pub(super) fn from_security(
        security: Option<&Security>,
        jls_replays: &Arc<JlsReplays>,
    ) -> Result<Option<Self>, ServerError> {
        match security {
            Some(Security::ShadowTls(shadow)) => {
                Ok(Some(AuthFront::ShadowTls(ShadowFront::new(shadow))))
            }
            Some(Security::Jls(jls)) => Ok(Some(AuthFront::Jls(JlsFront::new(
                jls,
                jls_replays.clone(),
            )?))),
            Some(Security::Reality(_)) | None => Ok(None),
        }
    }

    pub(super) fn serve<F, Fut>(
        &self,
        stream: TcpStream,
        src: SocketAddr,
        cx: Arc<InboundCx>,
        then: F,
    ) where
        F: FnOnce(BoxStream, Option<Arc<str>>, Arc<InboundCx>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        match self {
            AuthFront::ShadowTls(shadow) => {
                shadow.clone().serve(stream, src, cx, then);
            }
            AuthFront::Jls(jls) => {
                jls.clone().serve(stream, src, cx, |stream, user, cx| {
                    then(Box::new(stream), Some(user), cx)
                });
            }
        }
    }
}

/// One protocol connection over a stream the front opened. It reads the request under its
/// own bound and hands the flow on.
pub(super) trait Conn: Send + Sync + 'static {
    fn mux(&self) -> &Arc<MuxServe>;

    fn handle(
        self: Arc<Self>,
        stream: BoxStream,
        peer: Peer,
        cx: Arc<InboundCx>,
        mux: Mux,
    ) -> ServeFuture;

    fn handle_carried(
        self: Arc<Self>,
        stream: BoxStream,
        _auth: AuthHandle,
        peer: Peer,
        cx: Arc<InboundCx>,
        mux: Mux,
    ) -> ServeFuture {
        self.handle(stream, peer, cx, mux)
    }

    /// Whether the listener's TLS, when nothing is carried over it, comes to
    /// [`Conn::handle_tls`] with its own record layer, for a protocol that may take the
    /// transport beneath (XTLS Vision). The others use `TlsServer::accept` (tokio-rustls
    /// without `ech-key`, or BoringSSL handed off to Concord's record layer — retaining
    /// BoringSSL's own record layer when handoff is unavailable — with `ech-key`).
    fn takes_records(&self) -> bool {
        false
    }

    fn handle_tls(
        self: Arc<Self>,
        tls: TlsConn,
        peer: Peer,
        cx: Arc<InboundCx>,
        mux: Mux,
    ) -> ServeFuture {
        self.handle(Box::new(tls), peer, cx, mux)
    }
}

pub(super) struct Fronted<C> {
    front: Front,
    conn: Arc<C>,
}

impl<C: Conn> Fronted<C> {
    pub(super) fn service(front: Front, conn: C) -> Arc<dyn StreamService> {
        Arc::new(Fronted {
            front,
            conn: Arc::new(conn),
        })
    }
}

impl<C: Conn> StreamService for Fronted<C> {
    fn serve(self: Arc<Self>, stream: TcpStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture {
        Box::pin(async move {
            if let Some(wrap) = &self.front.wrap {
                let mux = if self.front.carriers.is_empty() {
                    Mux::over(self.conn.mux(), &stream)
                } else {
                    Mux::new(self.conn.mux())
                };
                match wrap {
                    Wrap::ShadowTls(shadow) => {
                        shadow
                            .clone()
                            .serve(stream, peer.src, cx, move |stream, _, cx| {
                                self.carry(stream, peer, cx, mux)
                            });
                    }
                    Wrap::Reality(reality) => {
                        reality
                            .clone()
                            .serve(stream, peer.src, cx, move |stream, cx| {
                                self.tls13(stream, peer, cx, mux)
                            });
                    }
                    Wrap::Jls(jls) => {
                        jls.clone()
                            .serve(stream, peer.src, cx, move |stream, _, cx| {
                                self.tls13(stream, peer, cx, mux)
                            });
                    }
                }
                return;
            }
            let bare = self.front.tls.is_none() && self.front.carriers.is_empty();
            let mux = if bare {
                Mux::over(self.conn.mux(), &stream)
            } else {
                Mux::new(self.conn.mux())
            };
            let stream: BoxStream = match &self.front.tls {
                Some((tls, _)) if self.front.carriers.is_empty() && self.conn.takes_records() => {
                    if let Ok(tls) = tls.accept_records(Box::new(stream)).await {
                        self.conn.clone().handle_tls(tls, peer, cx, mux).await;
                    }
                    return;
                }
                Some((tls, _)) => match tls.accept(stream).await {
                    Ok(tls) => Box::new(tls),
                    Err(_) => return,
                },
                None => Box::new(stream),
            };
            self.carry(stream, peer, cx, mux).await;
        })
    }
}

impl<C: Conn> Fronted<C> {
    async fn tls13(self: Arc<Self>, stream: Tls13Stream, peer: Peer, cx: Arc<InboundCx>, mux: Mux) {
        if self.front.carriers.is_empty() && self.conn.takes_records() {
            let tls = TlsConn::Tls13(Box::new(stream));
            self.conn.clone().handle_tls(tls, peer, cx, mux).await;
        } else {
            self.carry(Box::new(stream), peer, cx, mux).await;
        }
    }

    async fn carry(self: Arc<Self>, stream: BoxStream, peer: Peer, cx: Arc<InboundCx>, mux: Mux) {
        if self.front.carriers.is_empty() {
            self.conn.clone().handle(stream, peer, cx, mux).await;
            return;
        }
        let conn = self.conn.clone();
        let carried = cx.clone();
        let on_stream: OnStream = Arc::new(move |stream, auth| {
            carried.tasks.spawn(conn.clone().handle_carried(
                stream,
                auth,
                peer,
                carried.clone(),
                mux.clone(),
            ));
        });
        let _ = server::accept(stream, &self.front.carriers, &cx.tasks, on_stream).await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use concord_common::Tasks;
    use concord_config::listener::{MuxBrutal, MuxServer};
    use concord_test_support::tcp_pair;
    use concord_tls::server::{Certs, ClientAuth, ServerOptions};

    use concord_config::listener::{
        ShadowTlsHandshake, ShadowTlsServer as ShadowTlsDef, WildcardSni,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::super::quic_testing::{Flows, SHADOW_TLS_V1_RECORDS};
    use super::super::shadowtls::ShadowFront;
    use super::*;
    use crate::util::lock;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Handed {
        Stream,
        Records,
    }

    struct Seen {
        serve: Arc<MuxServe>,
        records: bool,
        got: Arc<Mutex<Vec<(Handed, bool)>>>,
    }

    impl Seen {
        fn note(&self, handed: Handed, mux: &Mux) -> ServeFuture {
            lock(&self.got).push((handed, mux.may_run_brutal()));
            Box::pin(async {})
        }
    }

    impl Conn for Seen {
        fn mux(&self) -> &Arc<MuxServe> {
            &self.serve
        }

        fn handle(
            self: Arc<Self>,
            _: BoxStream,
            _: Peer,
            _: Arc<InboundCx>,
            mux: Mux,
        ) -> ServeFuture {
            self.note(Handed::Stream, &mux)
        }

        fn takes_records(&self) -> bool {
            self.records
        }

        fn handle_tls(
            self: Arc<Self>,
            _: TlsConn,
            _: Peer,
            _: Arc<InboundCx>,
            mux: Mux,
        ) -> ServeFuture {
            self.note(Handed::Records, &mux)
        }
    }

    fn tls_front() -> ((TlsServer, ServerCerts), tokio_rustls::TlsConnector) {
        let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let certs = Certs::new(
            made.cert.pem().as_bytes(),
            made.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        let certs = Arc::new(certs);
        let server = TlsServer::new(&ServerOptions {
            certs: certs.clone(),
            client_auth: ClientAuth::None,
            client_ca_pem: None,
            alpn: Vec::new(),
            ech_keys: None,
        })
        .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(made.cert.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        ((server, ServerCerts::fixed(certs)), connector)
    }

    /// What a listener with Brutal on hands its protocol for one connection, and whether the
    /// mux it hands with it may run Brutal.
    fn brutal() -> Arc<MuxServe> {
        MuxServe::new(&MuxServer {
            brutal: Some(MuxBrutal {
                up: "10 Mbps".into(),
                down: "10 Mbps".into(),
            }),
            ..MuxServer::default()
        })
    }

    fn peer_of(served: &TcpStream) -> Peer {
        Peer {
            src: served.peer_addr().unwrap(),
            local: served.local_addr().unwrap(),
        }
    }

    fn inbound(handler: Arc<Flows>) -> Arc<InboundCx> {
        Arc::new(InboundCx {
            name: "in".into(),
            special: None,
            handler,
            tasks: Tasks::default(),
        })
    }

    async fn handed(tls: bool, records: bool) -> Vec<(Handed, bool)> {
        let got = Arc::new(Mutex::new(Vec::new()));
        let conn = Seen {
            serve: brutal(),
            records,
            got: got.clone(),
        };
        let (front_tls, connector) = if tls {
            let (front, connector) = tls_front();
            (Some(front), Some(connector))
        } else {
            (None, None)
        };
        let front = Front {
            tls: front_tls,
            wrap: None,
            carriers: HttpCarriers::default(),
        };
        let service = Fronted::service(front, conn);
        let (client, served) = tcp_pair().await;
        let peer = peer_of(&served);
        let cx = inbound(Arc::new(Flows::default()));
        let secure = async move {
            let connector = connector?;
            let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
            Some(connector.connect(name, client).await.unwrap())
        };
        let (secured, ()) = tokio::join!(secure, service.serve(served, peer, cx));
        drop(secured);
        std::mem::take(&mut *lock(&got))
    }

    #[tokio::test]
    async fn only_a_bare_connection_hands_a_mux_that_may_run_brutal() {
        assert_eq!(handed(false, false).await, [(Handed::Stream, cfg!(unix))]);
        assert_eq!(handed(true, false).await, [(Handed::Stream, false)]);
    }

    #[tokio::test]
    async fn a_protocol_that_takes_records_gets_the_listeners_tls_as_records() {
        assert_eq!(handed(true, true).await, [(Handed::Records, false)]);
        assert_eq!(handed(false, true).await, [(Handed::Stream, cfg!(unix))]);
    }

    #[tokio::test]
    async fn a_connection_past_shadow_tls_hands_a_mux_that_may_run_brutal() {
        let decoy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let shadow_tls = ShadowFront::new(&ShadowTlsDef {
            version: 1,
            password: String::new(),
            users: Vec::new(),
            handshake: ShadowTlsHandshake {
                dest: decoy.local_addr().unwrap().to_string(),
                proxy: String::new(),
            },
            handshake_for_server_name: Default::default(),
            strict_mode: false,
            wildcard_sni: WildcardSni::Off,
        });
        let got = Arc::new(Mutex::new(Vec::new()));
        let conn = Seen {
            serve: brutal(),
            records: false,
            got: got.clone(),
        };
        let front = Front {
            tls: None,
            wrap: Some(Wrap::ShadowTls(shadow_tls)),
            carriers: HttpCarriers::default(),
        };
        let flows = Arc::new(Flows::default());
        flows.forward();
        let (mut client, served) = tcp_pair().await;
        let peer = peer_of(&served);
        Fronted::service(front, conn)
            .serve(served, peer, inbound(flows))
            .await;
        client.write_all(&SHADOW_TLS_V1_RECORDS).await.unwrap();
        let (mut upstream, _) = decoy.accept().await.unwrap();
        let mut relayed = [0; SHADOW_TLS_V1_RECORDS.len()];
        upstream.read_exact(&mut relayed).await.unwrap();
        upstream.write_all(&SHADOW_TLS_V1_RECORDS).await.unwrap();
        client.read_exact(&mut relayed).await.unwrap();
        assert!(concord_test_support::eventually(|| !lock(&got).is_empty()).await);
        assert_eq!(*lock(&got), [(Handed::Stream, cfg!(unix))]);
    }
}
