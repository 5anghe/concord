//! A listener's `reality-config` in front of its protocol (`listener/reality/reality.go`).

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::serve::{HANDSHAKE_TIMEOUT, InboundCx};
use concord_common::{Address, ClockOffset, addr::split_inner_host_port};
use concord_config::listener::{RealityLimit, RealityServer as RealityDef};
use concord_tls::Tls13Stream;
use concord_tls::server::{FallbackLimit, RealityReplays, RealityServer, RealityServerOptions};
use tokio::net::TcpStream;

use super::front::authenticated;
use super::{ServerError, certs, inner};

pub(super) struct RealityFront {
    server: RealityServer,
    dest: Option<Address>,
    proxy: Option<Arc<str>>,
}

impl RealityFront {
    pub(super) fn new(
        def: &RealityDef,
        replays: Arc<RealityReplays>,
        clock: Arc<ClockOffset>,
    ) -> Result<Arc<Self>, ServerError> {
        let (cert_der, cert_key) = certs::reality_ed25519()?;
        let options = RealityServerOptions {
            private_key: def.private_key,
            server_names: def.server_names.iter().cloned().collect(),
            short_ids: def.short_ids.iter().copied().collect(),
            max_time_diff: std::time::Duration::from_micros(def.max_time_difference_us),
            upload: limit(&def.limit_fallback_upload),
            download: limit(&def.limit_fallback_download),
            cert_der: cert_der.clone(),
            cert_key: cert_key.clone(),
        };
        let server = RealityServer::new(options, replays, clock)
            .map_err(|err| ServerError::Invalid(err.to_string()))?;
        Ok(Arc::new(RealityFront {
            server,
            dest: split_inner_host_port(&def.dest).map(|(host, port)| Address::new(host, port)),
            proxy: (!def.proxy.is_empty()).then(|| Arc::from(def.proxy.as_str())),
        }))
    }

    /// Dials `dest` as the connection comes (`reality.go:351-355`) and runs the handshake
    /// past the listener's bound, since a stranger's relay to `dest` lasts as long as the
    /// stranger likes; a client past it goes to `then` under a bound of its own.
    pub(super) fn serve<F, Fut>(
        self: Arc<Self>,
        stream: TcpStream,
        src: SocketAddr,
        cx: Arc<InboundCx>,
        then: F,
    ) where
        F: FnOnce(Tls13Stream, Arc<InboundCx>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let tasks = cx.tasks.clone();
        tasks.spawn(async move {
            let Some(dst) = self.dest.clone() else {
                tracing::debug!("reality: {}", io::ErrorKind::InvalidInput);
                return;
            };
            let dest = inner::dial(&cx, dst, self.proxy.clone(), Some(src));
            let outcome = self.server.serve(Box::new(stream), dest).await;
            if let Some(stream) = authenticated(outcome, "reality") {
                let _ = tokio::time::timeout(HANDSHAKE_TIMEOUT, then(stream, cx)).await;
            }
        });
    }
}

fn limit(limit: &RealityLimit) -> FallbackLimit {
    FallbackLimit {
        after_bytes: limit.after_bytes,
        bytes_per_sec: limit.bytes_per_sec,
        burst_bytes_per_sec: limit.burst_bytes_per_sec,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use concord_common::InboundKind;
    use concord_test_support::tcp_pair;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use concord_config::listener::{ListenerKind, Security, TcpSecurity, VlessServer, VlessUser};

    use super::super::quic_testing::{Flows, inbound_cx};
    use super::super::{Carried, Keep, ServerEnv, build};
    use super::*;

    fn def(dest: String) -> RealityDef {
        RealityDef {
            dest,
            private_key: [7; 32],
            short_ids: vec![[0; 8]],
            server_names: vec!["a.test".into()],
            max_time_difference_us: 0,
            proxy: "out".into(),
            limit_fallback_upload: RealityLimit::default(),
            limit_fallback_download: RealityLimit::default(),
        }
    }

    /// `listener/reality/reality.go:76-78`: dest is dialed through the tunnel, as an inner flow.
    #[tokio::test]
    async fn a_stranger_reaches_dest_through_an_inner_flow() {
        let dest = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let flows = Arc::new(Flows::default());
        flows.forward();
        let cx = inbound_cx(flows.clone());
        let def = def(dest.local_addr().unwrap().to_string());
        let front = RealityFront::new(&def, Arc::default(), Arc::default()).unwrap();
        let (mut client, served) = tcp_pair().await;
        let src = served.peer_addr().unwrap();
        front.serve(served, src, cx, |_, _| async {
            panic!("a stranger got past")
        });
        let (mut far, _) = dest.accept().await.unwrap();
        far.write_all(b"220 dest\r\n").await.unwrap();
        let mut banner = [0; 10];
        client.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"220 dest\r\n");
        client.write_all(b"HELO").await.unwrap();
        let mut sent = [0; 4];
        tokio::time::timeout(Duration::from_secs(10), far.read_exact(&mut sent))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&sent, b"HELO");
        assert_eq!(flows.opened().len(), 1);
        assert_eq!(flows.kinds(), [InboundKind::Inner]);
    }

    #[tokio::test]
    async fn a_bad_dest_keeps_the_listener_but_closes_each_connection() {
        let flows = Arc::new(Flows::default());
        let cx = inbound_cx(flows.clone());
        let front =
            RealityFront::new(&def("a.test".into()), Arc::default(), Arc::default()).unwrap();
        for _ in 0..2 {
            let (mut client, served) = tcp_pair().await;
            let src = served.peer_addr().unwrap();
            front.clone().serve(served, src, cx.clone(), |_, _| async {
                panic!("bad dest reached the authenticated handler")
            });
            let mut byte = [0];
            assert_eq!(client.read(&mut byte).await.unwrap(), 0);
        }
        assert!(flows.opened().is_empty());
    }

    /// `reference-choices` `REALITY replay filter`: a reload keeps what the last server let in.
    #[test]
    fn a_listener_built_again_shares_the_hellos_its_name_kept() {
        let dir = tempfile::tempdir().unwrap();
        let carried = Carried::default();
        let keep = Keep::Named("in".into());
        let env = ServerEnv {
            home: &Arc::new(concord_platform::HomeDir::new(dir.path())),
            tasks: &crate::testing::test_tasks(),
            keep: &keep,
            carried: &carried,
            clock: &Arc::new(ClockOffset::default()),
            resolver: None,
            trust: None,
        };
        let kind = ListenerKind::Vless(VlessServer {
            users: vec![VlessUser {
                username: String::new(),
                uuid: "b831381d-6324-4d53-ad4f-8cda48b30811".into(),
                flow: String::new(),
            }],
            decryption: None,
            security: TcpSecurity::Wrapped(Security::Reality(def("a.test:443".into()))),
            carriers: Default::default(),
            mux: Default::default(),
        });
        let first = build(&kind, &env).unwrap();
        let again = build(&kind, &env).unwrap();
        assert!(first.is_some() && again.is_some());
        assert_eq!(Arc::strong_count(&carried.of(&keep).reality), 3);
    }

    #[test]
    fn the_certificate_is_made_once_with_serial_zero_and_no_names() {
        use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, UnparsedPublicKey};
        use rcgen::{KeyPair, PublicKeyData};
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use time::{Date, Month, OffsetDateTime, Time};

        let (der, key) = certs::reality_ed25519().unwrap();
        assert!(std::ptr::eq(
            certs::reality_ed25519().unwrap(),
            certs::reality_ed25519().unwrap()
        ));
        let (rest, cert) = x509_parser::prelude::parse_x509_certificate(der).unwrap();
        assert!(rest.is_empty());
        assert_eq!(cert.raw_serial(), [0]);
        assert!(cert.subject().iter().next().is_none());
        assert!(cert.issuer().iter().next().is_none());
        assert!(cert.extensions().is_empty());
        assert_eq!(
            cert.signature_algorithm.algorithm.to_id_string(),
            "1.3.101.112"
        );
        assert_eq!(
            cert.public_key().algorithm.algorithm.to_id_string(),
            "1.3.101.112"
        );
        assert_eq!(cert.public_key().subject_public_key.data.len(), 32);
        UnparsedPublicKey::new(&ED25519, cert.public_key().subject_public_key.as_ref())
            .verify(cert.tbs_certificate.as_ref(), cert.signature_value.as_ref())
            .unwrap();

        Ed25519KeyPair::from_pkcs8(key).unwrap();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.as_slice()));
        let parsed_key = KeyPair::try_from(&key_der).unwrap();
        assert_eq!(parsed_key.subject_public_key_info(), cert.public_key().raw);

        let zero = OffsetDateTime::new_utc(
            Date::from_calendar_date(1, Month::January, 1).unwrap(),
            Time::MIDNIGHT,
        );
        assert_eq!(cert.validity().not_before.to_datetime(), zero);
        assert_eq!(cert.validity().not_after.to_datetime(), zero);
    }
}
