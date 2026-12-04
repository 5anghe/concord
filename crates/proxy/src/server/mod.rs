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
#[cfg(test)]
mod replay_tests;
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

use concord_common::serve::{HANDSHAKE_TIMEOUT, OnUdp, Protocol, StreamService};
use concord_common::{BoxStream, ClockOffset, HostResolver, InboundKind, Tasks};
use concord_config::listener::{ListenerKind, SimpleObfsMode};
use concord_platform::HomeDir;
use concord_tls::TrustStore;
use concord_tls::server::{JlsReplays, RealityReplays, ServerTlsError};
use concord_transport::ObfsMode;
use tokio::io::BufReader;

use self::certs::TlsSetup;
use self::front::{AuthFront, Front, Fronted};
use self::mux::MuxServe;
use crate::BuildError;
use crate::util::lock;

/// Why a listener's server could not be built; the listener stays closed.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Build(#[from] BuildError),
    #[error("{diagnostic_name}: {source}")]
    File {
        diagnostic_name: String,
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
    snell_salts: Arc<salt::SaltFilter>,
    trojan_salts: Arc<salt::SaltFilter>,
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
            let front = Front::build(&server.security, &server.carriers, env)?;
            let kept = env.carried.of(env.keep);
            let conn = trojan::Trojan::new(&server.users)
                .with_ss(server.ss.as_ref(), &kept.trojan_salts)?
                .with_mux(MuxServe::new(&server.mux));
            (InboundKind::Trojan, Fronted::service(front, conn))
        }
        ListenerKind::Vless(server) => {
            let front = Front::build(&server.security, &server.carriers, env)?;
            let conn = vless::Vless::new(&server.users)
                .with_decryption(server.decryption.as_deref())?
                .with_mux(MuxServe::new(&server.mux));
            (InboundKind::Vless, Fronted::service(front, conn))
        }
        ListenerKind::AnyTls(server) => {
            let front = Front::build(&server.security, &Default::default(), env)?;
            (
                InboundKind::AnyTls,
                Fronted::service(front, anytls::AnyTls::new(server)?),
            )
        }
        ListenerKind::Vmess(server) => {
            let front = Front::build(&server.security, &server.carriers, env)?;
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
            let stream: Arc<dyn StreamService> = match server
                .security
                .as_ref()
                .map(|def| AuthFront::new(def, env))
                .transpose()?
            {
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
            let front = server
                .security
                .as_ref()
                .map(|def| AuthFront::new(def, env))
                .transpose()?;
            let service: Arc<dyn StreamService> = snell::build(server, &kept.snell_salts, front)?;
            (InboundKind::Snell, service)
        }
        ListenerKind::Tuic(server) => {
            let kept = env.carried.of(env.keep);
            let tls = TlsSetup::new(&server.tls, &kept.self_signed, env)?;
            return Ok(Some(quic_protocol(
                InboundKind::Tuic,
                tuic::Tuic::new(server, tls)?,
            )));
        }
        ListenerKind::Hysteria2(server) => {
            let kept = env.carried.of(env.keep);
            let tls = TlsSetup::new(&server.tls, &kept.self_signed, env)?;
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
            return Ok(Some(mieru::build(server, &kept.mieru)?));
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

fn quic_protocol<S: quic::QuicServer>(kind: InboundKind, service: S) -> Protocol {
    Protocol {
        kind,
        stream: None,
        udp: Some(OnUdp::Endpoint(quic::endpoint(service))),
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
