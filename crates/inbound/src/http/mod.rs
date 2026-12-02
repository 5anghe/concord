mod body;
mod forward;
mod head;
mod target;

use std::io;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::BytesMut;
use concord_common::{InboundKind, PeekedStream, Stream};
use tokio::io::{AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::time::timeout;

use self::forward::Upstreams;
use self::head::{Headers, RequestHead, read_request_head};
use self::target::parse_authority;
use crate::ctx::{Client, HANDSHAKE_TIMEOUT, ListenCtx, Peer, dst_address};
use crate::spec::{Authenticated, CredentialPolicy};

pub(crate) struct Session<S> {
    rd: ReadHalf<S>,
    wr: WriteHalf<S>,
    rbuf: BytesMut,
    upstreams: Upstreams,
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

fn connection_headers(out: &mut Vec<u8>, close: bool) {
    out.extend_from_slice(if close {
        b"Connection: close\r\n"
    } else {
        b"Proxy-Connection: keep-alive\r\nConnection: keep-alive\r\nKeep-Alive: timeout=4\r\n"
    });
}

fn status_response(minor: u8, status: u16, keep_alive: bool) -> Vec<u8> {
    let mut out = format!("HTTP/1.{minor} {status} {}\r\n", status_text(status)).into_bytes();
    if status == 407 {
        out.extend_from_slice(
            b"Proxy-Authenticate: Basic realm=\"concord\", charset=\"UTF-8\"\r\n",
        );
    }
    out.extend_from_slice(b"Content-Length: 0\r\n");
    connection_headers(&mut out, !keep_alive);
    out.extend_from_slice(b"\r\n");
    out
}

fn split_basic(plain: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = plain.iter().position(|&byte| byte == b':')?;
    let (user, rest) = plain.split_at_checked(colon)?;
    Some((user, rest.get(1..)?))
}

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

pub(crate) async fn serve<S: Stream>(
    ctx: Arc<ListenCtx>,
    stream: S,
    peer: Peer,
    creds: CredentialPolicy<'_>,
) {
    let (rd, wr) = tokio::io::split(stream);
    let mut session = Session {
        rd,
        wr,
        rbuf: BytesMut::new(),
        upstreams: Upstreams::new(ctx.clone(), peer),
        client: Client::default(),
    };
    let mut served = false;

    loop {
        let read = read_request_head(&mut session.rd, &mut session.rbuf);
        let head = if served {
            read.await
        } else {
            timeout(HANDSHAKE_TIMEOUT, read)
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        };
        let head = match head {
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
            let no_body = matches!(
                body::request_framing(&head.headers),
                Ok(body::Framing::None | body::Framing::Length(0))
            );
            let keep = keep_alive && !client_close && head.minor >= 1 && no_body;
            let reply = status_response(head.minor, 407, keep);
            if session.wr.write_all(&reply).await.is_err()
                || session.wr.flush().await.is_err()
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
            connect(&ctx, session, peer, head).await;
            return;
        }
        if head.headers.has_token("Connection", "upgrade") {
            let _ = session.upgrade(head).await;
            return;
        }
        served = true;
        match session.forward(head, keep_alive).await {
            Ok(Next::Continue) => {}
            _ => return,
        }
    }
}

async fn connect<S: Stream>(
    ctx: &ListenCtx,
    mut session: Session<S>,
    peer: Peer,
    head: RequestHead,
) {
    let Some((host, port)) = parse_authority(&head.target) else {
        return;
    };
    let reply = format!("HTTP/1.{} 200 Connection established\r\n\r\n", head.minor);
    if session.wr.write_all(reply.as_bytes()).await.is_err() || session.wr.flush().await.is_err() {
        return;
    }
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
        dst_address(&host, port.unwrap_or(80)),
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
}
