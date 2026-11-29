//! The protocol servers behind a profile's `listeners`, `ss-config` and `vmess-config`.

mod anytls;
mod certs;
mod flows;
mod front;
mod hysteria2;
mod inner;
mod jls;
mod mieru;
mod mux;
mod muxcool;
mod packets;
mod quic;
#[cfg(test)]
mod quic_testing;
mod reality;
mod realm;
mod salt;
mod shadowquic;
mod shadowtls;
mod snell;
mod ss;
mod trojan;
mod tuic;
mod vless;
mod vmess;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use concord_common::serve::{HANDSHAKE_TIMEOUT, OnUdp, Protocol, QuicService, StreamService};
use concord_common::{BoxStream, ClockOffset, HostResolver, InboundKind, Tasks};
use concord_config::listener::{ClientAuth, ListenerKind, Security, ServerTls, SimpleObfsMode};
use concord_platform::HomeDir;
use concord_tls::TrustStore;
use concord_tls::server::{
    ClientAuth as TlsClientAuth, JlsReplays, RealityReplays, ServerOptions, ServerTlsError,
    TlsServer,
};
use concord_transport::ObfsMode;
use concord_transport::{XhttpServer, XhttpServerOptions};

use self::certs::ServerCerts;
use concord_transport::server::HttpCarriers;
use tokio::io::BufReader;

use self::front::{AuthFront, Front, Fronted, Wrap};
use self::jls::JlsFront;
use self::mux::MuxServe;
use self::reality::RealityFront;
use self::shadowtls::ShadowFront;
use crate::BuildError;
use crate::util::lock;

/// Why a listener's server could not be built; the listener stays closed.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Build(#[from] BuildError),
    #[error("{path}: {source}")]
    File {
        path: String,
        source: std::io::Error,
    },
    #[error(transparent)]
    Tls(#[from] ServerTlsError),
}

/// What a server needs beyond its definition: where relative certificate paths start, where
/// the watch on its certificate files runs, and what the listener of this name kept from
/// the servers it ran before.
pub struct ServerEnv<'a> {
    pub home: &'a Arc<HomeDir>,
    pub tasks: &'a Tasks,
    pub keep: &'a Keep,
    pub carried: &'a Carried,
    /// The engine's clock, NTP corrected, as mihomo hands `ntp.Now` to its services.
    pub clock: &'a Arc<ClockOffset>,
    pub resolver: Option<&'a Arc<dyn HostResolver>>,
    pub trust: Option<&'a Arc<TrustStore>>,
}

/// What a listener is kept under across reloads: its name, or the top-level key of a
/// default listener, which a listener named alike must not take.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Keep {
    Named(Arc<str>),
    Default(&'static str),
}

/// What each listener's server hands on to the one a reload builds in its place: the
/// requests and datagrams it has seen, so a reload reopens no replay.
#[derive(Default)]
pub struct Carried(Mutex<HashMap<Keep, Arc<Kept>>>);

#[derive(Default)]
struct Kept {
    vmess: Arc<vmess::AuthIds>,
    ss: Arc<ss::Kept>,
    snell: snell::Kept,
    trojan_ss: trojan::Kept,
    realm: realm::Kept,
    mieru: Arc<mieru::Replays>,
    self_signed: certs::SelfSigned,
    reality: Arc<RealityReplays>,
    jls: Arc<JlsReplays>,
}

impl Carried {
    fn of(&self, keep: &Keep) -> Arc<Kept> {
        lock(&self.0).entry(keep.clone()).or_default().clone()
    }

    pub fn retain(&self, wanted: impl Fn(&Keep) -> bool) {
        lock(&self.0).retain(|keep, _| wanted(keep));
    }
}

/// The server for a listener this crate serves, `None` for one it does not.
pub fn build(kind: &ListenerKind, env: &ServerEnv<'_>) -> Result<Option<Protocol>, ServerError> {
    let (kind, stream) = match kind {
        ListenerKind::Trojan(server) => {
            let front = front(
                server.tls.as_ref(),
                server.security.as_ref(),
                &server.carriers,
                env,
            )?;
            let kept = env.carried.of(env.keep);
            let conn = trojan::Trojan::new(&server.users)
                .with_ss(server.ss.as_ref(), &kept.trojan_ss)?
                .with_mux(MuxServe::new(&server.mux));
            (InboundKind::Trojan, Fronted::service(front, conn))
        }
        ListenerKind::Vless(server) => {
            let front = front(
                server.tls.as_ref(),
                server.security.as_ref(),
                &server.carriers,
                env,
            )?;
            let conn = vless::Vless::new(&server.users)
                .with_decryption(server.decryption.as_deref())?
                .with_mux(MuxServe::new(&server.mux));
            (InboundKind::Vless, Fronted::service(front, conn))
        }
        ListenerKind::AnyTls(server) => {
            let front = front(
                server.tls.as_ref(),
                server.security.as_ref(),
                &Default::default(),
                env,
            )?;
            (
                InboundKind::AnyTls,
                Fronted::service(front, anytls::AnyTls::new(server)?),
            )
        }
        ListenerKind::Vmess(server) => {
            let front = front(
                server.tls.as_ref(),
                server.security.as_ref(),
                &server.carriers,
                env,
            )?;
            let conn = vmess::Vmess::new(
                &server.users,
                env.carried.of(env.keep).vmess.clone(),
                env.clock.clone(),
            )
            .with_mux(MuxServe::new(&server.mux));
            (InboundKind::Vmess, Fronted::service(front, conn))
        }
        ListenerKind::Shadowsocks(server) => {
            let kept = env.carried.of(env.keep);
            let service = ss::build(server, &kept.ss, env.clock)?;
            let udp = server
                .udp
                .then(|| OnUdp::Datagram(Arc::new(ss::SsDatagrams(service.clone()))));
            let stream: Arc<dyn StreamService> =
                match AuthFront::from_security(server.security.as_ref(), &kept.jls)? {
                    Some(front) => Arc::new(ss::Shadowed(front, service)),
                    None => service,
                };
            return Ok(Some(Protocol {
                kind: InboundKind::Shadowsocks,
                stream: Some(stream),
                udp,
            }));
        }
        ListenerKind::Snell(server) => {
            let kept = env.carried.of(env.keep);
            let front = AuthFront::from_security(server.security.as_ref(), &kept.jls)?;
            let service: Arc<dyn StreamService> = snell::build(server, &kept.snell, front)?;
            (InboundKind::Snell, service)
        }
        ListenerKind::Tuic(server) => {
            let kept = env.carried.of(env.keep);
            let tls = TlsSetup::new(&server.tls, Some(&kept.self_signed), env)?;
            return Ok(Some(quic_protocol(
                InboundKind::Tuic,
                tuic::Tuic::new(server, tls)?,
            )));
        }
        ListenerKind::Hysteria2(server) => {
            let kept = env.carried.of(env.keep);
            let tls = TlsSetup::new(&server.tls, Some(&kept.self_signed), env)?;
            return Ok(Some(quic_protocol(
                InboundKind::Hysteria2,
                hysteria2::Hysteria2::new(server, tls, env)?,
            )));
        }
        ListenerKind::Hysteria2Realm(server) => {
            let kept = env.carried.of(env.keep);
            let service: Arc<dyn StreamService> = realm::Realm::new(server, &kept.realm, env)?;
            (InboundKind::Hysteria2Realm, service)
        }
        ListenerKind::Mieru(server) => {
            let kept = env.carried.of(env.keep);
            return Ok(Some(mieru::build(server, &kept.mieru, env.clock)?));
        }
        ListenerKind::ShadowQuic(server) => {
            let kept = env.carried.of(env.keep);
            let service = shadowquic::ShadowQuic::new(server, kept.jls.clone())?;
            return Ok(Some(quic_protocol(InboundKind::ShadowQuic, service)));
        }
        _ => return Ok(None),
    };
    Ok(Some(Protocol {
        kind,
        stream: Some(stream),
        udp: None,
    }))
}

fn quic_protocol<S: QuicService + 'static>(kind: InboundKind, service: S) -> Protocol {
    Protocol {
        kind,
        stream: None,
        udp: Some(OnUdp::Endpoint(Arc::new(service))),
    }
}

fn front(
    tls: Option<&ServerTls>,
    security: Option<&Security>,
    carriers: &concord_config::listener::HttpCarriers,
    env: &ServerEnv<'_>,
) -> Result<Front, ServerError> {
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

fn build_xhttp(
    cfg: &concord_config::listener::XhttpServer,
) -> Result<Arc<XhttpServer>, ServerError> {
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

/// A listener's certificate and how it asks clients for theirs.
struct TlsSetup {
    certs: ServerCerts,
    client_auth: TlsClientAuth,
    client_ca: Option<Vec<u8>>,
}

impl TlsSetup {
    fn new(
        tls: &ServerTls,
        self_signed: Option<&certs::SelfSigned>,
        env: &ServerEnv<'_>,
    ) -> Result<Self, ServerError> {
        let mut certs = certs::load(&tls.certificate, &tls.private_key, self_signed, env)?;
        if !tls.ech_key.is_empty() {
            certs = certs.with_ech(certs::load_ech(&tls.ech_key, env)?);
        }
        let client_ca = (!tls.client_auth_cert.is_empty())
            .then(|| certs::read_pem(&tls.client_auth_cert, env.home))
            .transpose()?;
        Ok(TlsSetup {
            certs,
            client_auth: match tls.client_auth {
                ClientAuth::None => TlsClientAuth::None,
                ClientAuth::Request => TlsClientAuth::Request,
                ClientAuth::RequireAny => TlsClientAuth::RequireAny,
                ClientAuth::VerifyIfGiven => TlsClientAuth::VerifyIfGiven,
                ClientAuth::RequireAndVerify => TlsClientAuth::RequireAndVerify,
            },
            client_ca,
        })
    }

    fn options(&self, alpn: Vec<Vec<u8>>) -> ServerOptions<'_> {
        ServerOptions {
            certs: self.certs.certs.clone(),
            client_auth: self.client_auth,
            client_ca_pem: self.client_ca.as_deref(),
            alpn,
            ech_keys: self.certs.ech_keys.clone(),
        }
    }
}

/// What a request header read through a buffer left unread, put back in front of the
/// stream.
fn unread(buffered: BufReader<BoxStream>) -> BoxStream {
    let ahead = buffered.buffer().to_vec();
    let stream = buffered.into_inner();
    if ahead.is_empty() {
        stream
    } else {
        Box::new(concord_common::PeekedStream::new(ahead, stream))
    }
}

/// A request's user as `IN-USER` matches it; a nameless one matches none.
fn user(name: &str) -> Option<Arc<str>> {
    (!name.is_empty()).then(|| Arc::from(name))
}

fn obfs_mode(mode: SimpleObfsMode) -> ObfsMode {
    match mode {
        SimpleObfsMode::Http => ObfsMode::Http,
        SimpleObfsMode::Tls => ObfsMode::Tls,
    }
}

/// Bounds reading a request header, as the listener bounds the front.
async fn bounded<T>(work: impl std::future::Future<Output = Option<T>>) -> Option<T> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, work)
        .await
        .ok()
        .flatten()
}
