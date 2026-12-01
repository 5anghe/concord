//! mihomo's mieru listener (`listener/inbound/mieru.go`, `listener/mieru/server.go`)
//! speaking the `enfein/mieru/v3` v3 TCP stream and UDP packet underlay protocols.

mod auth;
mod packet;
mod session_io;
mod stream;
mod udp_session;

#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use concord_common::serve::{InboundCx, OnUdp, Peer, Protocol, UdpEndpointService};
use concord_common::{ClockOffset, FlowMeta, InboundKind, Network};
use concord_config::listener::{MieruServer, MieruTransport};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(crate) use self::auth::Replays;
use self::auth::Users;
use self::packet::MieruUdp;
use self::session_io::ServerStream;
use self::stream::MieruTcp;
use super::{ServerError, packets};
use crate::addr_codec::SOCKS;
use crate::dgram::StreamSession;
use crate::mieru::pattern::Pattern;
use crate::mieru::{CONNECT, MAX_CREDENTIAL, UDP_ASSOCIATE, udp};

/// `enfein/mieru/v3` `apis/server/server.go:141`.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const SOCKS5_SUCCESS: [u8; 10] = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];

struct Shared {
    users: Arc<Users>,
    user_hint_is_mandatory: bool,
    pattern: Arc<Pattern>,
    tcp_idle_timeout: Option<Duration>,
    clock: Arc<ClockOffset>,
    replays: Arc<Replays>,
}

impl Shared {
    fn unix_secs(&self) -> i64 {
        self.clock
            .now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(0))
    }
}

pub(super) fn build(
    server: &MieruServer,
    kept: &Arc<Replays>,
    clock: &Arc<ClockOffset>,
) -> Result<Protocol, ServerError> {
    if server.users.is_empty() {
        return Err(ServerError::Invalid("mieru: users is empty".into()));
    }
    for (username, password) in &server.users {
        if username.is_empty() || password.is_empty() {
            return Err(ServerError::Invalid(
                "mieru: username and password must be non-empty".into(),
            ));
        }
        if username.len() > MAX_CREDENTIAL || password.len() > MAX_CREDENTIAL {
            return Err(ServerError::Invalid(
                "mieru: credential exceeds 64 bytes".into(),
            ));
        }
    }
    if server.tcp_idle_timeout_secs != 0 && server.tcp_idle_timeout_secs < 60 {
        return Err(ServerError::Invalid(
            "mieru: tcp-idle-timeout must be 0 or at least 60 seconds".into(),
        ));
    }
    let pattern = Pattern::parse(&server.traffic_pattern).map_err(|err| {
        ServerError::Invalid(format!(
            "mieru: failed to decode traffic pattern {:?}: {err}",
            server.traffic_pattern
        ))
    })?;
    let shared = Arc::new(Shared {
        users: Arc::new(Users::new(&server.users)),
        user_hint_is_mandatory: server.user_hint_is_mandatory,
        pattern: Arc::new(pattern),
        tcp_idle_timeout: (server.tcp_idle_timeout_secs > 0)
            .then(|| Duration::from_secs(server.tcp_idle_timeout_secs)),
        clock: clock.clone(),
        replays: kept.clone(),
    });
    match server.transport {
        MieruTransport::Tcp => Ok(Protocol {
            kind: InboundKind::Mieru,
            stream: Some(Arc::new(MieruTcp::new(shared))),
            udp: None,
        }),
        MieruTransport::Udp => Ok(Protocol {
            kind: InboundKind::Mieru,
            stream: None,
            udp: Some(OnUdp::Endpoint(UdpEndpointService::new(MieruUdp::new(
                shared,
            )))),
        }),
    }
}

/// Reads the session's SOCKS5 request, replies with a synthetic success response, and
/// hands the flow to the tunnel (`listener/mieru/server.go:19-86`).
async fn accept_session(
    mut stream: ServerStream,
    user: Arc<str>,
    peer: Peer,
    cx: Arc<InboundCx>,
    over_tcp: bool,
) {
    let request = tokio::time::timeout(REQUEST_TIMEOUT, async {
        let mut head = [0u8; 3];
        stream.read_exact(&mut head).await?;
        if head[0] != 5 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid socks5 version",
            ));
        }
        let dst = SOCKS.read(&mut stream).await?;
        Ok((head[1], dst))
    })
    .await;
    let Ok(Ok((command, dst))) = request else {
        return;
    };
    if stream.write_all(&SOCKS5_SUCCESS).await.is_err() || stream.flush().await.is_err() {
        return;
    }
    let inbound = cx.inbound(InboundKind::Mieru, peer.local, Some(user));
    match command {
        CONNECT => cx.handler.handle_tcp(
            FlowMeta {
                network: Network::Tcp,
                inbound,
                src: peer.src,
                dst,
                dscp: 0,
            },
            Box::new(stream),
        ),
        UDP_ASSOCIATE if over_tcp => {
            packets::serve(
                Box::new(stream),
                udp::Frames,
                udp::Frames,
                dst,
                inbound,
                peer.src,
                cx,
            )
            .await;
        }
        UDP_ASSOCIATE => {
            let session = Arc::new(StreamSession::new(
                Box::new(stream),
                udp::Frames,
                udp::Frames,
                dst,
                &cx.tasks,
            ));
            packets::serve_session(session, inbound, peer.src, cx).await;
        }
        _ => {}
    }
}
