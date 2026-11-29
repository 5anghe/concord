//! A listener's `reality-config` in front of its protocol (`listener/reality/reality.go`).

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use concord_common::serve::{HANDSHAKE_TIMEOUT, InboundCx};
use concord_common::{Address, ClockOffset};
use concord_config::listener::{RealityLimit, RealityServer as RealityDef};
use concord_tls::Tls13Stream;
use concord_tls::server::{FallbackLimit, RealityReplays, RealityServer, RealityServerOptions};
use rcgen::{CertificateParams, DistinguishedName, KeyPair, PKCS_ED25519, SerialNumber};
use time::{Date, Month, OffsetDateTime, Time};
use tokio::net::TcpStream;

use super::{ServerError, inner};

pub(super) struct RealityFront {
    server: RealityServer,
    dest: String,
    proxy: Option<Arc<str>>,
}

impl RealityFront {
    pub(super) fn new(
        def: &RealityDef,
        replays: Arc<RealityReplays>,
        clock: Arc<ClockOffset>,
    ) -> Result<Arc<Self>, ServerError> {
        let (cert_der, cert_key) = server_cert()?;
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
            dest: def.dest.clone(),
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
            let Some(dst) = Address::parse(&self.dest) else {
                tracing::debug!("reality: dest {:?}", self.dest);
                return;
            };
            let dest = inner::dial(&cx, dst, self.proxy.clone(), Some(src));
            match self.server.serve(Box::new(stream), dest).await {
                Ok(stream) => {
                    let _ = tokio::time::timeout(HANDSHAKE_TIMEOUT, then(stream, cx.clone())).await;
                }
                Err(err) => tracing::debug!("reality: {err}"),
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

/// One Ed25519 certificate for the process, shaped as Go's `realityServerCert`
/// (`reality.go:200-205`): serial 0, no names, the zero time for its validity.
fn server_cert() -> Result<&'static (Vec<u8>, Vec<u8>), ServerError> {
    static CERT: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    if let Some(cert) = CERT.get() {
        return Ok(cert);
    }
    let invalid = |err: rcgen::Error| ServerError::Invalid(format!("REALITY certificate: {err}"));
    let key = KeyPair::generate_for(&PKCS_ED25519).map_err(invalid)?;
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.serial_number = Some(SerialNumber::from(vec![0]));
    let zero = Date::from_calendar_date(1, Month::January, 1)
        .map(|date| OffsetDateTime::new_utc(date, Time::MIDNIGHT))
        .map_err(|err| ServerError::Invalid(format!("REALITY certificate: {err}")))?;
    params.not_before = zero;
    params.not_after = zero;
    let cert = params.self_signed(&key).map_err(invalid)?;
    Ok(CERT.get_or_init(|| (cert.der().to_vec(), key.serialize_der())))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use concord_common::{InboundKind, Tasks};
    use concord_test_support::tcp_pair;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use concord_config::listener::{ListenerKind, Security, VlessServer, VlessUser};

    use super::super::quic_testing::Flows;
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
        let cx = Arc::new(InboundCx {
            name: "in".into(),
            special: None,
            handler: flows.clone(),
            tasks: Tasks::default(),
        });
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

    /// `reference-choices` `REALITY replay filter`: a reload keeps what the last server let in.
    #[test]
    fn a_listener_built_again_shares_the_hellos_its_name_kept() {
        let dir = tempfile::tempdir().unwrap();
        let carried = Carried::default();
        let keep = Keep::Named("in".into());
        let env = ServerEnv {
            home: &Arc::new(concord_platform::HomeDir::new(dir.path())),
            tasks: &Tasks::default(),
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
            tls: None,
            security: Some(Security::Reality(def("a.test:443".into()))),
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
        let (der, _) = server_cert().unwrap();
        assert!(std::ptr::eq(server_cert().unwrap(), server_cert().unwrap()));
        let serial_zero = [0x02, 0x01, 0x00];
        assert!(der.windows(3).any(|window| window == serial_zero));
        assert!(!der.windows(3).any(|window| window == [0x06, 0x03, 0x55]));
    }
}
