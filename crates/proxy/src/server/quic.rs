//! What the QUIC servers share: an endpoint on the listener's socket, to which a reload
//! hands the settings of new connections without closing the open ones.

use std::any::Any;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use concord_common::addr::unmap;
use concord_common::serve::{Current, InboundCx, Peer, QuicService, ServeFuture};
use concord_quic::{ObfsSpec, Released};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{AsyncUdpSocket, Endpoint, Incoming, VarInt};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::{ServerError, TlsSetup};

pub(super) use crate::quic::HANDSHAKE_IDLE;

/// quic-go drops a connection whose handshake has not completed within twice the handshake
/// idle timeout (`config.go:17-18`, `connection.go:697`), which mihomo's QUIC servers keep.
pub(super) const HANDSHAKE_LIMIT: Duration = HANDSHAKE_IDLE.saturating_mul(2);

pub(super) trait QuicServer: QuicService {
    fn config(&self) -> quinn::ServerConfig;

    fn obfs(&self) -> &ObfsSpec;

    /// Wraps the raw OS UDP socket before `obfs` is applied.
    fn wrap_raw(
        &self,
        raw: Arc<dyn AsyncUdpSocket>,
        _cx: &Arc<InboundCx>,
        _stop: CancellationToken,
    ) -> Arc<dyn AsyncUdpSocket> {
        raw
    }

    /// Per-socket setup: wraps `raw`, optionally customizes [`quinn::EndpointConfig`] and
    /// [`quinn::ServerConfig`], and returns an opaque per-socket cookie passed back on reloads.
    fn bind_socket(
        &self,
        raw: Arc<dyn AsyncUdpSocket>,
        cx: &Arc<InboundCx>,
        stop: CancellationToken,
    ) -> BoundSocket {
        BoundSocket {
            socket: self.wrap_raw(raw, cx, stop),
            endpoint_config: quinn::EndpointConfig::default(),
            server_config: None,
            cookie: None,
        }
    }

    /// Builds the reloaded [`quinn::ServerConfig`] bound to an existing socket's cookie.
    fn reload_config(&self, _cookie: &Arc<dyn Any + Send + Sync>) -> Option<quinn::ServerConfig> {
        None
    }

    /// One connection, from the first packet the endpoint took for it.
    fn connection(
        self: Arc<Self>,
        incoming: Incoming,
        peer: Peer,
        cx: Arc<InboundCx>,
    ) -> ServeFuture;

    /// Like [`QuicServer::connection`], receiving the per-socket cookie from `bind_socket`.
    fn connection_for_socket(
        self: Arc<Self>,
        incoming: Incoming,
        peer: Peer,
        cx: Arc<InboundCx>,
        _cookie: Option<Arc<dyn Any + Send + Sync>>,
    ) -> ServeFuture {
        self.connection(incoming, peer, cx)
    }
}

/// The TLS side of a QUIC server, offering `alpn` or, when it names none, `h3`.
pub(super) fn crypto(
    tls: &TlsSetup,
    alpn: &[String],
    early_data: bool,
) -> Result<QuicServerConfig, ServerError> {
    let alpn = if alpn.is_empty() {
        vec![b"h3".to_vec()]
    } else {
        alpn.iter().map(|alpn| alpn.as_bytes().to_vec()).collect()
    };
    let mut crypto = concord_tls::server::TlsServer::quic(&tls.options(alpn))?;
    if early_data {
        crypto.max_early_data_size = u32::MAX;
    }
    QuicServerConfig::try_from(Arc::new(crypto))
        .map_err(|err| ServerError::Invalid(format!("QUIC TLS: {err}")))
}

/// How long a stopped endpoint waits for its connections to let go of the port, so the
/// listener built in its place can bind it.
const RELEASE_WAIT: Duration = Duration::from_secs(5);

pub(super) struct BoundSocket {
    pub(super) socket: Arc<dyn AsyncUdpSocket>,
    pub(super) endpoint_config: quinn::EndpointConfig,
    pub(super) server_config: Option<quinn::ServerConfig>,
    pub(super) cookie: Option<Arc<dyn Any + Send + Sync>>,
}

pub(super) fn run<S: QuicServer>(
    first: Arc<S>,
    socket: std::net::UdpSocket,
    current: watch::Receiver<Current>,
) -> io::Result<ServeFuture> {
    let cx = current.borrow().cx.clone();
    let tasks = cx.tasks.clone();
    let stop = CancellationToken::new();
    let stop_guard = stop.clone().drop_guard();
    let mut cookie: Option<Arc<dyn Any + Send + Sync>> = None;
    let (endpoint, released) =
        concord_quic::server_endpoint_custom(socket, first.obfs(), &tasks, |raw| {
            let setup = first.bind_socket(raw, &cx, stop.clone());
            cookie = setup.cookie;
            let cfg = setup.server_config.unwrap_or_else(|| first.config());
            (setup.socket, setup.endpoint_config, cfg)
        })?;
    let bound = endpoint.local_addr()?;
    Ok(Box::pin(async move {
        let _stop_guard = stop_guard;
        let closing = Closing(Some(endpoint.clone()));
        serve(first, &endpoint, bound, cookie, current).await;
        stop.cancel();
        drop(endpoint);
        closing.release(released).await;
    }))
}

async fn serve<S: QuicServer>(
    first: Arc<S>,
    endpoint: &Endpoint,
    bound: SocketAddr,
    cookie: Option<Arc<dyn Any + Send + Sync>>,
    mut current: watch::Receiver<Current>,
) {
    let mut serving = first;
    loop {
        tokio::select! {
            changed = current.changed() => {
                if changed.is_err() {
                    return;
                }
                let service = current.borrow_and_update().service.clone();
                let Ok(next) = (service as Arc<dyn Any + Send + Sync>).downcast::<S>() else {
                    return;
                };
                let cfg = cookie
                    .as_ref()
                    .and_then(|c| next.reload_config(c))
                    .unwrap_or_else(|| next.config());
                endpoint.set_server_config(Some(cfg));
                serving = next;
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    return;
                };
                let src = incoming.remote_address();
                let local = incoming.local_ip().unwrap_or(bound.ip());
                let peer = Peer {
                    src: SocketAddr::new(unmap(src.ip()), src.port()),
                    local: SocketAddr::new(unmap(local), bound.port()),
                };
                let cx = current.borrow().cx.clone();
                cx.tasks.spawn(serving.clone().connection_for_socket(
                    incoming,
                    peer,
                    cx.clone(),
                    cookie.clone(),
                ));
            }
        }
    }
}

/// Closes the connections with the listener, as mihomo's `Close` does: at once when the
/// listener's task is dropped, and letting go of the port first when it stops.
struct Closing(Option<Endpoint>);

impl Closing {
    async fn release(mut self, released: Released) {
        if let Some(endpoint) = self.0.take() {
            concord_quic::release_endpoint(endpoint, released, RELEASE_WAIT).await;
        }
    }
}

impl Drop for Closing {
    fn drop(&mut self) {
        if let Some(endpoint) = &self.0 {
            endpoint.close(VarInt::from_u32(0), b"");
        }
    }
}
