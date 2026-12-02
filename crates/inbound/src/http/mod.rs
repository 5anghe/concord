mod body;
mod forward;
mod head;
mod target;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::BytesMut;
use concord_common::quota::{OwnedQuotaGuard, Quota};
use concord_common::{InboundKind, PeekedStream, Stream};
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::time::{Instant, timeout_at};

use crate::ctx::{Client, HANDSHAKE_TIMEOUT, ListenCtx, Peer, dst_address};
use crate::spec::{Authenticated, CredentialPolicy};
use forward::Upstreams;
use head::{Headers, RequestHead, read_request_head};
use target::parse_authority;

const KEEP_ALIVE_IDLE: Duration = Duration::from_secs(4);

pub(crate) struct Session<'a, S> {
    rd: ReadHalf<S>,
    wr: WriteHalf<S>,
    rbuf: BytesMut,
    upstreams: &'a Upstreams,
    client: Client,
}

pub(crate) enum Next {
    Continue,
    Close,
}

pub(crate) fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        407 => "Proxy Authentication Required",
        502 => "Bad Gateway",
        _ => "Status",
    }
}

#[derive(Clone, Copy)]
pub(super) enum ConnHeader {
    Omit,
    KeepAlive,
    Close,
}

impl ConnHeader {
    pub(super) fn write_into(self, out: &mut Vec<u8>) {
        match self {
            Self::Omit => {}
            Self::Close => out.extend_from_slice(b"Connection: close\r\n"),
            Self::KeepAlive => out.extend_from_slice(
                format!(
                    "Proxy-Connection: keep-alive\r\nConnection: keep-alive\r\nKeep-Alive: timeout={}\r\n",
                    KEEP_ALIVE_IDLE.as_secs()
                )
                .as_bytes(),
            ),
        }
    }
}

fn status_response(minor: u8, status: u16, keep_alive: bool) -> Vec<u8> {
    let mut out = format!("HTTP/1.{minor} {status} {}\r\n", status_text(status)).into_bytes();
    if status == 407 {
        out.extend_from_slice(
            b"Proxy-Authenticate: Basic realm=\"concord\", charset=\"UTF-8\"\r\n",
        );
    }
    out.extend_from_slice(b"Content-Length: 0\r\n");
    if keep_alive {
        ConnHeader::KeepAlive
    } else {
        ConnHeader::Close
    }
    .write_into(&mut out);
    out.extend_from_slice(b"\r\n");
    out
}

fn split_basic(plain: &[u8]) -> Option<(&[u8], &[u8])> {
    let sep = plain.iter().position(|&byte| byte == b':')?;
    Some((plain.get(..sep)?, plain.get(sep + 1..)?))
}

/// Decodes a `Basic` `Proxy-Authorization` value as raw bytes so credentials with
/// non-UTF-8 bytes never match a lossy replacement string.
fn authenticate(headers: &Headers, creds: CredentialPolicy<'_>) -> Option<Client> {
    let plain = headers
        .get("Proxy-Authorization")
        .and_then(|value| {
            let (scheme, rest) = value.split_at_checked(6)?;
            scheme.eq_ignore_ascii_case(b"Basic ").then_some(rest)
        })
        .filter(|credential| !credential.is_empty())
        .and_then(|credential| STANDARD.decode(credential).ok());
    creds
        .authenticate(plain.as_deref().and_then(split_basic))
        .map(Authenticated::into_client)
}

enum ConnPhase {
    Initial {
        permit: OwnedQuotaGuard,
        deadline: Instant,
    },
    InitialChallenged {
        permit: OwnedQuotaGuard,
        deadline: Instant,
    },
    KeepAlive,
    KeepAliveChallenged {
        deadline: Instant,
    },
}

impl ConnPhase {
    fn auth_deadline(&self) -> Option<Instant> {
        match self {
            Self::Initial { deadline, .. }
            | Self::InitialChallenged { deadline, .. }
            | Self::KeepAliveChallenged { deadline } => Some(*deadline),
            Self::KeepAlive => None,
        }
    }

    fn head_deadline(&self, now: Instant) -> Instant {
        self.auth_deadline().unwrap_or(now + HANDSHAKE_TIMEOUT)
    }

    fn idle_until(&self, now: Instant) -> Option<Instant> {
        match self {
            Self::Initial { .. } => None,
            Self::InitialChallenged { deadline, .. } | Self::KeepAliveChallenged { deadline } => {
                Some((now + KEEP_ALIVE_IDLE).min(*deadline))
            }
            Self::KeepAlive => Some(now + KEEP_ALIVE_IDLE),
        }
    }

    fn into_challenged(self, now: Instant) -> Self {
        match self {
            Self::Initial { permit, deadline } | Self::InitialChallenged { permit, deadline } => {
                Self::InitialChallenged { permit, deadline }
            }
            Self::KeepAlive => Self::KeepAliveChallenged {
                deadline: now + HANDSHAKE_TIMEOUT,
            },
            Self::KeepAliveChallenged { deadline } => Self::KeepAliveChallenged { deadline },
        }
    }

    fn take_or_acquire_permit(self, quota: &Arc<Quota>) -> Option<OwnedQuotaGuard> {
        match self {
            Self::Initial { permit, .. } | Self::InitialChallenged { permit, .. } => Some(permit),
            Self::KeepAlive | Self::KeepAliveChallenged { .. } => quota.try_acquire_owned(1),
        }
    }
}

pub(super) async fn write_bounded_until<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    timeout_at(deadline, async {
        writer.write_all(bytes).await?;
        writer.flush().await
    })
    .await
    .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

async fn read_next_request_head<S: Stream>(
    session: &mut Session<'_, S>,
    phase: &ConnPhase,
) -> io::Result<Option<RequestHead>> {
    let now = Instant::now();
    if let Some(deadline) = phase.auth_deadline()
        && now >= deadline
    {
        return Err(io::ErrorKind::TimedOut.into());
    }
    if let Some(idle_until) = phase.idle_until(now)
        && session.rbuf.is_empty()
    {
        let read = timeout_at(idle_until, head::fill(&mut session.rd, &mut session.rbuf))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        if read == 0 {
            return Ok(None);
        }
    }
    let now = Instant::now();
    let deadline = phase.head_deadline(now);
    if now >= deadline {
        return Err(io::ErrorKind::TimedOut.into());
    }
    timeout_at(
        deadline,
        read_request_head(&mut session.rd, &mut session.rbuf),
    )
    .await
    .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

pub(crate) async fn serve<S: Stream>(
    ctx: Arc<ListenCtx>,
    stream: S,
    peer: Peer,
    creds: CredentialPolicy<'_>,
    permit: OwnedQuotaGuard,
    handshake_quota: Arc<Quota>,
) {
    let upstreams = Upstreams::new(ctx.clone(), peer);
    tokio::select! {
        () = serve_session(ctx, stream, peer, creds, permit, handshake_quota, &upstreams) => {}
        () = upstreams.reap_loop() => {}
    }
}

async fn serve_session<S: Stream>(
    ctx: Arc<ListenCtx>,
    stream: S,
    peer: Peer,
    creds: CredentialPolicy<'_>,
    permit: OwnedQuotaGuard,
    handshake_quota: Arc<Quota>,
    upstreams: &Upstreams,
) {
    let (rd, wr) = tokio::io::split(stream);
    let mut session = Session {
        rd,
        wr,
        rbuf: BytesMut::new(),
        upstreams,
        client: Client::default(),
    };
    let mut phase = ConnPhase::Initial {
        permit,
        deadline: Instant::now() + HANDSHAKE_TIMEOUT,
    };

    loop {
        let head = match read_next_request_head(&mut session, &phase).await {
            Ok(Some(head)) => head,
            _ => return,
        };
        let keep_alive = head
            .headers
            .get("Proxy-Connection")
            .is_some_and(|value| value.trim_ascii().eq_ignore_ascii_case(b"keep-alive"));

        let Some(client) = authenticate(&head.headers, creds) else {
            let client_close = head.headers.has_token("Connection", "close")
                || head.headers.has_token("Proxy-Connection", "close");
            // Unread request body bytes would desync the next keep-alive request head.
            let no_body = body::request_framing(head.minor, &head.method, &head.headers)
                .is_ok_and(|f| !f.has_body());
            let keep = keep_alive && !client_close && head.minor >= 1 && no_body;
            let reply = status_response(head.minor, 407, keep);
            let now = Instant::now();
            phase = phase.into_challenged(now);
            if write_bounded_until(&mut session.wr, &reply, phase.head_deadline(now))
                .await
                .is_err()
                || !keep
            {
                return;
            }
            continue;
        };
        if client != session.client {
            session.upstreams.clear();
            session.client = client;
        }
        if head.method == "CONNECT" {
            if body::request_framing(head.minor, &head.method, &head.headers).is_err() {
                return;
            }
            let Some(permit) = phase.take_or_acquire_permit(&handshake_quota) else {
                return;
            };
            connect(&ctx, session, peer, head, permit).await;
            return;
        }
        phase = ConnPhase::KeepAlive;
        if head.headers.has_token("Connection", "upgrade") {
            let _ = session.upgrade(head).await;
            return;
        }
        match session.forward(head, keep_alive).await {
            Ok(Next::Continue) => {}
            _ => return,
        }
    }
}

async fn connect<S: Stream>(
    ctx: &ListenCtx,
    mut session: Session<'_, S>,
    peer: Peer,
    head: RequestHead,
    permit: OwnedQuotaGuard,
) {
    let Some(authority) = parse_authority(&head.target) else {
        return;
    };
    let reply = format!("HTTP/1.{} 200 Connection established\r\n\r\n", head.minor);
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    if write_bounded_until(&mut session.wr, reply.as_bytes(), deadline)
        .await
        .is_err()
    {
        return;
    }
    drop(permit);
    let Session {
        rd,
        wr,
        rbuf,
        client,
        ..
    } = session;
    let stream = rd.unsplit(wr);
    let mut meta = ctx.tcp_meta(
        InboundKind::Https,
        &peer,
        dst_address(&authority.host, authority.dial_port(false)),
        client,
    );
    meta.inbound.user_agent = head
        .headers
        .get("User-Agent")
        .and_then(|agent| std::str::from_utf8(agent).ok())
        .map(Arc::from);
    if rbuf.is_empty() {
        ctx.hand_off(meta, Box::new(stream));
    } else {
        ctx.hand_off(meta, Box::new(PeekedStream::new(rbuf.to_vec(), stream)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Headers {
        let mut headers = Headers::default();
        for (name, value) in pairs {
            headers.push(name, value.as_bytes());
        }
        headers
    }

    fn basic(user: &str, pass: &str) -> String {
        format!("Basic {}", STANDARD.encode(format!("{user}:{pass}")))
    }

    #[test]
    fn credentials_are_decoded_even_without_an_authenticator() {
        let open = CredentialPolicy::from_parts(None, None);
        let h = headers(&[("Proxy-Authorization", &basic("alice", "pw"))]);
        assert_eq!(authenticate(&h, open), Some(Client::named("alice")));
        assert_eq!(authenticate(&headers(&[]), open), Some(Client::default()));
    }

    #[test]
    fn missing_malformed_and_wrong_credentials_are_refused() {
        let spec = crate::ListenSpec {
            authentication: vec![("alice".into(), "pw".into())],
            ..Default::default()
        };
        let policy = crate::spec::Policy::from_spec(&spec);
        let creds = CredentialPolicy::from_parts(
            policy.authenticator(std::net::Ipv4Addr::LOCALHOST.into()),
            None,
        );
        assert_eq!(authenticate(&headers(&[]), creds), None);
        let h = headers(&[("Proxy-Authorization", &basic("alice", "bad"))]);
        assert_eq!(authenticate(&h, creds), None);
        let h = headers(&[("Proxy-Authorization", "Basic !!!")]);
        assert_eq!(authenticate(&h, creds), None);
        let h = headers(&[("proxy-authorization", &basic("alice", "pw").to_lowercase())]);
        assert_eq!(authenticate(&h, creds), None);
        let h = headers(&[(
            "Proxy-Authorization",
            &basic("alice", "pw").replace("Basic", "bAsIc"),
        )]);
        assert_eq!(authenticate(&h, creds), Some(Client::named("alice")));
    }

    fn host_policy(users: &[(&str, &str)]) -> crate::spec::Policy {
        crate::spec::Policy::from_spec(&crate::ListenSpec {
            authentication: users
                .iter()
                .map(|(user, pass)| ((*user).into(), (*pass).into()))
                .collect(),
            host_credential: Some(("host".into(), "secret".into())),
            ..Default::default()
        })
    }

    #[test]
    fn the_host_credential_passes_with_or_without_authentication_and_names_no_user() {
        let loopback = std::net::Ipv4Addr::LOCALHOST.into();
        let h = headers(&[("Proxy-Authorization", &basic("host", "secret"))]);
        for policy in [host_policy(&[]), host_policy(&[("alice", "pw")])] {
            let creds =
                CredentialPolicy::from_parts(policy.authenticator(loopback), policy.host(loopback));
            assert_eq!(authenticate(&h, creds), Some(Client::host()));
        }
    }

    #[test]
    fn a_wrong_or_remote_host_credential_is_an_ordinary_credential() {
        let loopback = std::net::Ipv4Addr::LOCALHOST.into();
        let lan = std::net::Ipv4Addr::new(192, 168, 1, 2).into();
        let wrong = headers(&[("Proxy-Authorization", &basic("host", "guess"))]);
        let right = headers(&[("Proxy-Authorization", &basic("host", "secret"))]);

        let open = host_policy(&[]);
        assert_eq!(
            authenticate(
                &wrong,
                CredentialPolicy::from_parts(None, open.host(loopback))
            ),
            Some(Client::named("host"))
        );
        assert_eq!(
            authenticate(&right, CredentialPolicy::from_parts(None, open.host(lan))),
            Some(Client::named("host"))
        );

        let closed = host_policy(&[("alice", "pw")]);
        let loopback_creds =
            CredentialPolicy::from_parts(closed.authenticator(loopback), closed.host(loopback));
        let lan_creds = CredentialPolicy::from_parts(closed.authenticator(lan), closed.host(lan));
        assert_eq!(authenticate(&wrong, loopback_creds), None);
        assert_eq!(authenticate(&right, lan_creds), None);
        assert_eq!(authenticate(&headers(&[]), loopback_creds), None);
    }

    #[test]
    fn invalid_utf8_credentials_do_not_match_replacement_char() {
        let loopback = std::net::Ipv4Addr::LOCALHOST.into();
        let policy = crate::spec::Policy::from_spec(&crate::ListenSpec {
            authentication: vec![("u\u{FFFD}".into(), "p\u{FFFD}".into())],
            host_credential: Some(("h\u{FFFD}".into(), "s\u{FFFD}".into())),
            ..Default::default()
        });
        let creds =
            CredentialPolicy::from_parts(policy.authenticator(loopback), policy.host(loopback));
        let raw_header = |plain: &[u8]| {
            headers(&[(
                "Proxy-Authorization",
                &format!("Basic {}", STANDARD.encode(plain)),
            )])
        };

        assert_eq!(
            authenticate(&raw_header("u\u{FFFD}:p\u{FFFD}".as_bytes()), creds),
            Some(Client::named("u\u{FFFD}"))
        );

        for forged in [
            &b"u\xff:p\xff"[..],
            &b"u\xef\xbf\xbd:p\xff"[..],
            &b"u\xfe:p\xef\xbf\xbd"[..],
            &b"h\xff:s\xff"[..],
        ] {
            assert_eq!(authenticate(&raw_header(forged), creds), None, "{forged:?}");
        }

        assert_eq!(
            authenticate(&raw_header("h\u{FFFD}:s\u{FFFD}".as_bytes()), creds),
            Some(Client::host())
        );
    }

    #[tokio::test]
    async fn connect_holds_handshake_permit_during_reply_write_and_times_out_when_blocked() {
        use std::net::SocketAddr;
        use tokio::io::AsyncReadExt;

        struct EchoOnce;
        impl concord_common::FlowHandler for EchoOnce {
            fn handle_tcp(
                &self,
                _meta: concord_common::FlowMeta,
                mut stream: concord_common::BoxStream,
            ) {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = stream.read(&mut buf).await
                        && n > 0
                    {
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await;
                    }
                });
            }
            fn handle_udp(
                &self,
                _flow: concord_common::UdpFlow<'_>,
                _payload: concord_common::UdpPayload<'_>,
                _reply: &Arc<dyn concord_common::UdpReply>,
            ) {
            }
        }

        let shared = Arc::new(crate::ctx::Shared::new(crate::spec::Policy::from_spec(
            &crate::spec::ListenSpec::default(),
        )));
        shared.publish(Arc::new(crate::ctx::Snapshot {
            handler: Arc::new(EchoOnce),
            policy: Arc::new(crate::spec::Policy::from_spec(
                &crate::spec::ListenSpec::default(),
            )),
            tls: None,
        }));
        let ctx = Arc::new(ListenCtx {
            shared: shared.clone(),
            snapshot: shared.load(),
            name: Arc::from("http"),
            special: None,
        });
        let peer = Peer {
            src: "127.0.0.1:40000".parse::<SocketAddr>().unwrap(),
            local: "127.0.0.1:8080".parse().unwrap(),
        };

        // 1. Initial CONNECT holds permit while 39-byte reply write is blocked on 8-byte duplex.
        let quota = Arc::new(Quota::new(1));
        let permit = quota.try_acquire_owned(1).unwrap();
        let (mut client, server) = tokio::io::duplex(8);
        let task = tokio::spawn({
            let ctx = ctx.clone();
            let quota = quota.clone();
            async move {
                serve(
                    ctx,
                    server,
                    peer,
                    CredentialPolicy::from_parts(None, None),
                    permit,
                    quota,
                )
                .await;
            }
        });
        client
            .write_all(b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n")
            .await
            .unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(quota.try_acquire_owned(1).is_none());
        let mut reply = [0u8; 39];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"HTTP/1.1 200 Connection established\r\n\r\n");
        task.await.unwrap();
        assert!(quota.try_acquire_owned(1).is_some());

        // 2. Post-KeepAlive CONNECT re-acquires permit while 200 reply write is blocked!
        let quota_ka = Arc::new(Quota::new(1));
        let permit_ka = quota_ka.try_acquire_owned(1).unwrap();
        let (mut ka_client, ka_server) = tokio::io::duplex(128);
        let task_ka = tokio::spawn({
            let ctx = ctx.clone();
            let quota_ka = quota_ka.clone();
            async move {
                serve(
                    ctx,
                    ka_server,
                    peer,
                    CredentialPolicy::from_parts(None, None),
                    permit_ka,
                    quota_ka,
                )
                .await;
            }
        });
        // First request enters KeepAlive and releases initial handshake permit.
        ka_client
            .write_all(
                b"GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\nProxy-Connection: keep-alive\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp = vec![0u8; 128];
        let n = ka_client.read(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("200 OK"));
        assert!(
            quota_ka.try_acquire_owned(1).is_some(),
            "normal keep-alive must not hold a handshake permit"
        );
        // Hold the sole quota permit from outside so a post-KeepAlive CONNECT is rejected cleanly.
        let external = quota_ka.try_acquire_owned(1).unwrap();
        ka_client
            .write_all(b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n")
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), task_ka)
            .await
            .expect("post-KeepAlive CONNECT beyond handshake quota must close")
            .unwrap();
        drop(external);

        // 3. Stalled CONNECT reply write times out after HANDSHAKE_TIMEOUT and returns permit.
        let quota2 = Arc::new(Quota::new(1));
        let permit2 = quota2.try_acquire_owned(1).unwrap();
        let (mut stalled_client, stalled_server) = tokio::io::duplex(8);
        let task2 = tokio::spawn({
            let quota2 = quota2.clone();
            async move {
                serve(
                    ctx,
                    stalled_server,
                    peer,
                    CredentialPolicy::from_parts(None, None),
                    permit2,
                    quota2,
                )
                .await;
            }
        });
        stalled_client
            .write_all(b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n")
            .await
            .unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        tokio::time::pause();
        tokio::time::advance(HANDSHAKE_TIMEOUT + Duration::from_secs(1)).await;
        tokio::time::resume();
        tokio::time::timeout(Duration::from_secs(2), task2)
            .await
            .expect("stalled CONNECT reply write must time out")
            .unwrap();
        assert!(quota2.try_acquire_owned(1).is_some());
    }

    #[tokio::test]
    async fn repeated_407_after_keep_alive_shares_single_15s_deadline() {
        use std::net::SocketAddr;
        use tokio::io::AsyncReadExt;

        struct OkOnce;
        impl concord_common::FlowHandler for OkOnce {
            fn handle_tcp(
                &self,
                _meta: concord_common::FlowMeta,
                mut stream: concord_common::BoxStream,
            ) {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = stream.read(&mut buf).await
                        && n > 0
                    {
                        let _ = stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await;
                    }
                });
            }
            fn handle_udp(
                &self,
                _flow: concord_common::UdpFlow<'_>,
                _payload: concord_common::UdpPayload<'_>,
                _reply: &Arc<dyn concord_common::UdpReply>,
            ) {
            }
        }

        let spec = crate::spec::ListenSpec {
            authentication: vec![("alice".into(), "secret".into())],
            ..Default::default()
        };
        let policy = Arc::new(crate::spec::Policy::from_spec(&spec));
        let shared = Arc::new(crate::ctx::Shared::new(crate::spec::Policy::from_spec(
            &spec,
        )));
        shared.publish(Arc::new(crate::ctx::Snapshot {
            handler: Arc::new(OkOnce),
            policy: policy.clone(),
            tls: None,
        }));
        let ctx = Arc::new(ListenCtx {
            shared: shared.clone(),
            snapshot: shared.load(),
            name: Arc::from("http"),
            special: None,
        });
        let peer = Peer {
            src: "127.0.0.1:40001".parse::<SocketAddr>().unwrap(),
            local: "127.0.0.1:8080".parse().unwrap(),
        };
        let quota = Arc::new(Quota::new(2));
        let permit = quota.try_acquire_owned(1).unwrap();
        let (mut client, server) = tokio::io::duplex(4096);
        let task = tokio::spawn({
            let quota = quota.clone();
            async move {
                let creds = CredentialPolicy::from_parts(
                    policy.authenticator(peer.src.ip()),
                    policy.host(peer.src.ip()),
                );
                serve(ctx, server, peer, creds, permit, quota).await;
            }
        });

        // 1. Authenticated request enters KeepAlive.
        let authed = format!(
            "GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\nProxy-Authorization: {}\r\nProxy-Connection: keep-alive\r\n\r\n",
            basic("alice", "secret")
        );
        client.write_all(authed.as_bytes()).await.unwrap();
        let mut buf = [0u8; 256];
        let n = client.read(&mut buf).await.unwrap();
        assert!(std::str::from_utf8(&buf[..n]).unwrap().contains("200 OK"));

        // 2. Repeated 407 challenges after KeepAlive must share ONE 15s deadline (not reset per 407).
        tokio::time::pause();
        let bad =
            b"GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\nProxy-Connection: keep-alive\r\n\r\n";
        for round in 0..5 {
            if round > 0 {
                tokio::time::advance(Duration::from_secs(3)).await;
            }
            client.write_all(bad).await.unwrap();
            let n = client.read(&mut buf).await.unwrap();
            assert!(
                std::str::from_utf8(&buf[..n]).unwrap().contains("407"),
                "round {round} expected 407"
            );
        }
        // 12 s elapsed across 4 intervals; advancing 3.5 s crosses the single 15 s deadline
        // while still < 4 s since the last 407. Assert closure WITHOUT resuming the clock so a
        // regression resetting the 15 s deadline per 407 cannot pass via the 4 s idle timer!
        tokio::time::advance(Duration::from_millis(3500)).await;
        for _ in 0..16 {
            if task.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            task.is_finished(),
            "repeated 407 after KeepAlive must close at single 15 s deadline before 4 s idle"
        );
        task.await.unwrap();
    }

    #[tokio::test]
    async fn prebuffered_next_request_head_and_auth_strict_basic_prefix() {
        use std::net::SocketAddr;

        // 1. Reverted trim_ascii: extra space after "Basic " must fail base64 decode, matching baseline.
        let spec = crate::spec::ListenSpec {
            authentication: vec![("alice".into(), "secret".into())],
            ..Default::default()
        };
        let policy = crate::spec::Policy::from_spec(&spec);
        let creds = CredentialPolicy::from_parts(
            policy.authenticator("127.0.0.1".parse().unwrap()),
            policy.host("127.0.0.1".parse().unwrap()),
        );
        let encoded = STANDARD.encode("alice:secret");
        assert!(
            authenticate(
                &headers(&[("Proxy-Authorization", &format!("Basic {encoded}"))]),
                creds
            )
            .is_some()
        );
        assert!(
            authenticate(
                &headers(&[("Proxy-Authorization", &format!("Basic  {encoded}"))]),
                creds
            )
            .is_none(),
            "extra space after Basic prefix must not be trimmed"
        );

        // 2. When the next request head is ALREADY buffered in rbuf, crossing the 15 s deadline
        //    must reject it immediately instead of parsing or issuing another 407.
        tokio::time::pause();
        let shared = Arc::new(crate::ctx::Shared::new(crate::spec::Policy::from_spec(
            &spec,
        )));
        let ctx = Arc::new(ListenCtx {
            shared: shared.clone(),
            snapshot: shared.load(),
            name: Arc::from("http"),
            special: None,
        });
        let peer = Peer {
            src: "127.0.0.1:40002".parse::<SocketAddr>().unwrap(),
            local: "127.0.0.1:8080".parse().unwrap(),
        };
        let upstreams = Upstreams::new(ctx, peer);
        let (_client, server) = tokio::io::duplex(4096);
        let (rd, wr) = tokio::io::split(server);
        let mut rbuf = BytesMut::from(
            &b"GET http://a.test/next HTTP/1.1\r\nHost: a.test\r\nProxy-Connection: keep-alive\r\n\r\n"[..],
        );
        let mut session = Session {
            rd,
            wr,
            rbuf: rbuf.split(),
            upstreams: &upstreams,
            client: Client::default(),
        };
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        let phase = ConnPhase::KeepAliveChallenged { deadline };
        tokio::time::advance(HANDSHAKE_TIMEOUT).await;
        let err = read_next_request_head(&mut session, &phase)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        let write_err = write_bounded_until(&mut session.wr, b"HTTP/1.1 407\r\n\r\n", deadline)
            .await
            .unwrap_err();
        assert_eq!(write_err.kind(), io::ErrorKind::TimedOut);
    }
}
