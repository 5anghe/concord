//! A listener's `jls-config` in front of its TCP protocol (`transport/jls/jls.go`).

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::Address;
use concord_common::serve::{HANDSHAKE_TIMEOUT, InboundCx};
use concord_config::listener::JlsServer as JlsDef;
use concord_tls::server::{JlsReplays, JlsServer, JlsServerOptions};
use concord_tls::{JlsAuth, Tls13Stream};
use rcgen::{CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256, SerialNumber};
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::net::TcpStream;

use super::{ServerError, inner};

const CERT_VALIDITY_DAYS: i64 = 365;

pub(super) struct JlsFront {
    server: JlsServer,
    dest: String,
    proxy: Option<Arc<str>>,
}

impl JlsFront {
    pub(super) fn new(def: &JlsDef, replays: Arc<JlsReplays>) -> Result<Arc<Self>, ServerError> {
        let (cert_der, cert_key) = random_p256_cert()?;
        let users = def
            .users
            .iter()
            .map(|u| JlsAuth {
                username: u.username.clone(),
                password: u.password.clone(),
            })
            .collect();
        let options = JlsServerOptions {
            users,
            server_name: def.sni.clone(),
            alpn: def.alpn.clone(),
            rate_limit_bps: def.rate_limit,
            cert_der,
            cert_key,
        };
        let server = JlsServer::new(options, replays)
            .map_err(|err| ServerError::Invalid(err.to_string()))?;
        Ok(Arc::new(JlsFront {
            server,
            dest: def.dest.clone(),
            proxy: (!def.proxy.is_empty()).then(|| Arc::from(def.proxy.as_str())),
        }))
    }

    /// Runs the JLS server handshake. `dest` is dialed lazily through an inner flow only when
    /// a client fails authentication and falls back (`transport/jls/jls.go:213-224`).
    pub(super) fn serve<F, Fut>(
        self: Arc<Self>,
        stream: TcpStream,
        src: SocketAddr,
        cx: Arc<InboundCx>,
        then: F,
    ) where
        F: FnOnce(Tls13Stream, Arc<str>, Arc<InboundCx>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let tasks = cx.tasks.clone();
        tasks.spawn(async move {
            let dest_addr = self.dest.clone();
            let proxy = self.proxy.clone();
            let dial_cx = cx.clone();
            let dial_dest = move || async move {
                let dst = Address::parse(&dest_addr).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("jls: dest {:?}", dest_addr),
                    )
                })?;
                Ok(inner::dial(&dial_cx, dst, proxy, Some(src)))
            };
            match self.server.serve(Box::new(stream), dial_dest).await {
                Ok(accepted) => {
                    let _ = tokio::time::timeout(
                        HANDSHAKE_TIMEOUT,
                        then(accepted.stream, accepted.user, cx.clone()),
                    )
                    .await;
                }
                Err(err) => tracing::debug!("jls: {err}"),
            }
        });
    }
}

/// Random P-256 self-signed certificate shaped like mihomo's `ca.NewRandomTLSKeyPair(P256)`
/// (`component/ca/keypair.go:116-150`): serial 1, empty subject/issuer DN, `now ± 365 days`.
pub(super) fn random_p256_cert() -> Result<(Vec<u8>, Vec<u8>), ServerError> {
    let invalid = |err: rcgen::Error| ServerError::Invalid(format!("JLS certificate: {err}"));
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(invalid)?;
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.serial_number = Some(SerialNumber::from(vec![1]));
    let now = OffsetDateTime::now_utc();
    params.not_before = now - TimeDuration::days(CERT_VALIDITY_DAYS);
    params.not_after = now + TimeDuration::days(CERT_VALIDITY_DAYS);
    let cert = params.self_signed(&key).map_err(invalid)?;
    Ok((cert.der().to_vec(), key.serialize_der()))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use concord_common::{InboundKind, Tasks};
    use concord_config::listener::JlsUser;
    use concord_test_support::tcp_pair;
    use concord_tls::{ClientFingerprint, TlsConnector, TlsOptions, TrustStore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::super::quic_testing::Flows;
    use super::*;

    fn def(dest: String) -> JlsDef {
        JlsDef {
            dest,
            sni: "jls.test".into(),
            alpn: vec!["h2".into(), "http/1.1".into()],
            users: vec![JlsUser {
                username: "alice".into(),
                password: "secret".into(),
            }],
            rate_limit: 0,
            proxy: "out".into(),
        }
    }

    #[tokio::test]
    async fn stranger_reaches_dest_through_inner_flow_while_authed_client_never_dials_dest() {
        let dest = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let flows = Arc::new(Flows::default());
        flows.forward();
        let cx = Arc::new(InboundCx {
            name: "in".into(),
            special: None,
            handler: flows.clone(),
            tasks: Tasks::default(),
        });
        let front =
            JlsFront::new(&def(dest.local_addr().unwrap().to_string()), Arc::default()).unwrap();

        // 1) Authenticated JLS client succeeds and opens ZERO inner flows to dest.
        let (client, served) = tcp_pair().await;
        let src = served.peer_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        front
            .clone()
            .serve(served, src, cx.clone(), |mut stream, user, _| async move {
                let mut got = [0u8; 4];
                stream.read_exact(&mut got).await.unwrap();
                stream.write_all(b"pong").await.unwrap();
                stream.flush().await.unwrap();
                let _ = tx.send((user, got));
            });

        let opts = TlsOptions {
            jls: Some(JlsAuth {
                username: "alice".into(),
                password: "secret".into(),
            }),
            client_fingerprint: Some(ClientFingerprint::Chrome),
            ..TlsOptions::default()
        };
        let connector = TlsConnector::new(opts, TrustStore::new(b"", Vec::new())).unwrap();
        let mut tls = connector
            .connect(Box::new(client), "jls.test")
            .await
            .unwrap();
        tls.write_all(b"ping").await.unwrap();
        tls.flush().await.unwrap();
        let mut reply = [0u8; 4];
        tls.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
        let (user, got) = rx.await.unwrap();
        assert_eq!(&*user, "alice");
        assert_eq!(&got, b"ping");
        assert!(
            flows.opened().is_empty(),
            "authenticated JLS client must never dial dest"
        );

        // 2) Stranger reaches dest through an Inner flow with exact bytes relayed.
        let (mut stranger, served) = tcp_pair().await;
        let src = served.peer_addr().unwrap();
        front.serve(served, src, cx, |_, _, _| async {
            panic!("stranger got past JLS")
        });
        stranger.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let (mut far, _) = tokio::time::timeout(Duration::from_secs(5), dest.accept())
            .await
            .unwrap()
            .unwrap();
        let mut req = [0u8; 18];
        far.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"GET / HTTP/1.1\r\n\r\n");
        far.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        let mut resp = [0u8; 19];
        stranger.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"HTTP/1.1 200 OK\r\n\r\n");
        assert_eq!(flows.opened().len(), 1);
        assert_eq!(flows.kinds(), [InboundKind::Inner]);
    }

    #[test]
    fn random_p256_cert_has_serial_one_and_empty_dn() {
        let (der, _) = random_p256_cert().unwrap();
        // Serial number 1: INTEGER 0x01
        assert!(der.windows(3).any(|w| w == [0x02, 0x01, 0x01]));
        // Empty DN: no X.520 OID prefix 06 03 55 (2.5.4.*)
        assert!(!der.windows(3).any(|w| w == [0x06, 0x03, 0x55]));
    }
}
