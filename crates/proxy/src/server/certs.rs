//! The certificate a listener serves: inline PEM, files under the home directory that a
//! change reloads, or one made for the listener when it names none
//! (`component/ca/keypair.go:25-75`).

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use concord_config::listener::{ClientAuth, ServerTls};
use concord_platform::{FileWatch, HomeDir};
use concord_tls::server::{Certs, ClientAuth as TlsClientAuth, EchKeys, ServerOptions};
use rcgen::{
    CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ED25519,
    PKCS_RSA_SHA256, RsaKeySize, SerialNumber,
};
use time::{Date, Duration, Month, OffsetDateTime, Time};
use tokio_util::sync::{CancellationToken, DropGuard};

use super::{ServerEnv, ServerError};
use crate::util::lock;

const SELF_SIGNED_VALIDITY_DAYS: i64 = 365;

/// A certificate made for a listener, kept across reloads so clients that pinned it still
/// connect, where mihomo makes a new one each time.
#[derive(Default)]
pub(super) struct SelfSigned(Mutex<Option<(String, String)>>);

impl SelfSigned {
    fn pair(&self) -> Result<(String, String), ServerError> {
        let mut made = lock(&self.0);
        if let Some(pair) = made.as_ref() {
            return Ok(pair.clone());
        }
        let pair = self_signed()?;
        *made = Some(pair.clone());
        Ok(pair)
    }
}

enum SelfSignedProfile {
    /// mihomo's `NewRandomTLSKeyPair(KeyPairTypeRSA)`: RSA 2048, serial 1, no subject or names,
    /// valid from a year ago to a year ahead (`keypair.go:116-150`).
    TlsRsa,
    /// mihomo's `NewRandomTLSKeyPair(P256)`: P-256, serial 1, empty DN, `now ± 365 days`
    /// (`component/ca/keypair.go:116-150`).
    JlsP256,
    /// Go's `realityServerCert`: Ed25519, serial 0, no names, zero-time validity
    /// (`reality.go:200-205`).
    RealityEd25519,
}

fn generate_self_signed(
    profile: SelfSignedProfile,
) -> Result<(rcgen::Certificate, KeyPair), ServerError> {
    let label = match profile {
        SelfSignedProfile::TlsRsa => "self-signed certificate",
        SelfSignedProfile::JlsP256 => "JLS certificate",
        SelfSignedProfile::RealityEd25519 => "REALITY certificate",
    };
    let invalid = |err: rcgen::Error| ServerError::Invalid(format!("{label}: {err}"));
    let key = match profile {
        SelfSignedProfile::TlsRsa => KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_2048),
        SelfSignedProfile::JlsP256 => KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256),
        SelfSignedProfile::RealityEd25519 => KeyPair::generate_for(&PKCS_ED25519),
    }
    .map_err(invalid)?;

    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    match profile {
        SelfSignedProfile::TlsRsa | SelfSignedProfile::JlsP256 => {
            params.serial_number = Some(SerialNumber::from(vec![1]));
            let now = OffsetDateTime::now_utc();
            params.not_before = now - Duration::days(SELF_SIGNED_VALIDITY_DAYS);
            params.not_after = now + Duration::days(SELF_SIGNED_VALIDITY_DAYS);
        }
        SelfSignedProfile::RealityEd25519 => {
            params.serial_number = Some(SerialNumber::from(vec![0]));
            let zero = Date::from_calendar_date(1, Month::January, 1)
                .map(|date| OffsetDateTime::new_utc(date, Time::MIDNIGHT))
                .map_err(|err| ServerError::Invalid(format!("{label}: {err}")))?;
            params.not_before = zero;
            params.not_after = zero;
        }
    }
    let cert = params.self_signed(&key).map_err(invalid)?;
    Ok((cert, key))
}

fn self_signed() -> Result<(String, String), ServerError> {
    let (cert, key) = generate_self_signed(SelfSignedProfile::TlsRsa)?;
    Ok((cert.pem(), key.serialize_pem()))
}

/// Random P-256 self-signed DER certificate and PKCS#8 key for TCP and QUIC JLS listeners.
pub(super) fn jls_p256() -> Result<(Vec<u8>, Vec<u8>), ServerError> {
    let (cert, key) = generate_self_signed(SelfSignedProfile::JlsP256)?;
    Ok((cert.der().to_vec(), key.serialize_der()))
}

fn get_or_try_init_once<'a, T, E>(
    cell: &'a OnceLock<T>,
    init_lock: &Mutex<()>,
    init: impl FnOnce() -> Result<T, E>,
) -> Result<&'a T, E> {
    if let Some(value) = cell.get() {
        return Ok(value);
    }
    let _guard = lock(init_lock);
    if let Some(value) = cell.get() {
        return Ok(value);
    }
    let value = init()?;
    Ok(cell.get_or_init(|| value))
}

/// Process-wide Ed25519 self-signed DER certificate and PKCS#8 key for REALITY listeners.
pub(super) fn reality_ed25519() -> Result<&'static (Vec<u8>, Vec<u8>), ServerError> {
    static CERT: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
    static INIT: Mutex<()> = Mutex::new(());
    get_or_try_init_once(&CERT, &INIT, || {
        let (cert, key) = generate_self_signed(SelfSignedProfile::RealityEd25519)?;
        Ok((cert.der().to_vec(), key.serialize_der()))
    })
}

/// A listener's certificate and ECH keys, and the watches on their files, which end with it.
pub(super) struct ServerCerts {
    pub(super) certs: Arc<Certs>,
    _watch: Option<DropGuard>,
    pub(super) ech_keys: Option<Arc<EchKeys>>,
    _ech_watch: Option<DropGuard>,
    #[cfg(test)]
    ech_rejections: Option<Arc<std::sync::atomic::AtomicUsize>>,
}

pub(super) struct LoadedEch {
    pub(super) keys: Arc<EchKeys>,
    watch: Option<DropGuard>,
    #[cfg(test)]
    rejections: Arc<std::sync::atomic::AtomicUsize>,
}

impl ServerCerts {
    pub(super) fn with_ech(mut self, loaded: LoadedEch) -> Self {
        self.ech_keys = Some(loaded.keys);
        self._ech_watch = loaded.watch;
        #[cfg(test)]
        {
            self.ech_rejections = Some(loaded.rejections);
        }
        self
    }
}

#[cfg(test)]
impl ServerCerts {
    pub(super) fn fixed(certs: Arc<Certs>) -> Self {
        ServerCerts {
            certs,
            _watch: None,
            ech_keys: None,
            _ech_watch: None,
            ech_rejections: None,
        }
    }
}

enum Source {
    Pem(Vec<u8>),
    File(PathBuf),
}

impl Source {
    /// mihomo's `ca.NewTLSKeyPairLoader`: the text itself when it is PEM, otherwise a path
    /// that must stay inside the home directory.
    fn of(text: &str, home: &HomeDir) -> Result<Source, ServerError> {
        if text.contains("-----BEGIN") {
            return Ok(Source::Pem(text.as_bytes().to_vec()));
        }
        home.confine_profile_file(text)
            .map(Source::File)
            .map_err(|source| ServerError::File {
                path: text.to_owned(),
                source,
            })
    }

    fn read(&self, home: &HomeDir) -> Result<Vec<u8>, ServerError> {
        match self {
            Source::Pem(pem) => Ok(pem.clone()),
            Source::File(path) => home.read(path).map_err(|source| ServerError::File {
                path: path.display().to_string(),
                source,
            }),
        }
    }

    fn file(&self) -> Option<PathBuf> {
        match self {
            Source::Pem(_) => None,
            Source::File(path) => Some(path.clone()),
        }
    }
}

pub(super) fn read_pem(text: &str, home: &HomeDir) -> Result<Vec<u8>, ServerError> {
    Source::of(text, home)?.read(home)
}

fn watch_then_read(
    sources: &[Source],
    home: &HomeDir,
    after_read: impl FnOnce(),
) -> Result<(Vec<FileWatch>, Vec<Vec<u8>>), ServerError> {
    let watches: Vec<FileWatch> = sources
        .iter()
        .filter_map(Source::file)
        .map(FileWatch::new)
        .collect();
    let contents: Vec<Vec<u8>> = sources
        .iter()
        .map(|source| source.read(home))
        .collect::<Result<_, _>>()?;
    after_read();
    Ok((watches, contents))
}

/// `self_signed` names where a listener that gives neither part keeps the one made for it;
/// without it such a listener has no certificate.
pub(super) fn load(
    certificate: &str,
    private_key: &str,
    self_signed: Option<&SelfSigned>,
    env: &ServerEnv<'_>,
) -> Result<ServerCerts, ServerError> {
    load_inner(certificate, private_key, self_signed, env, || {})
}

fn load_inner(
    certificate: &str,
    private_key: &str,
    self_signed: Option<&SelfSigned>,
    env: &ServerEnv<'_>,
    after_read: impl FnOnce(),
) -> Result<ServerCerts, ServerError> {
    if let Some(made) = self_signed.filter(|_| certificate.is_empty() && private_key.is_empty()) {
        let (certificate, private_key) = made.pair()?;
        return Ok(ServerCerts {
            certs: Arc::new(Certs::new(certificate.as_bytes(), private_key.as_bytes())?),
            _watch: None,
            ech_keys: None,
            _ech_watch: None,
            #[cfg(test)]
            ech_rejections: None,
        });
    }
    let sources = [
        Source::of(certificate, env.home)?,
        Source::of(private_key, env.home)?,
    ];
    let (watches, contents) = watch_then_read(&sources, env.home, after_read)?;
    let [cert, key] = contents.as_slice() else {
        unreachable!("two certificate sources yield two buffers");
    };
    let certs = Arc::new(Certs::new(cert, key)?);
    let watch = (!watches.is_empty()).then(|| {
        let stop = CancellationToken::new();
        env.tasks.spawn(reload(
            Arc::downgrade(&certs),
            sources,
            watches,
            env.home.clone(),
            stop.clone(),
        ));
        stop.drop_guard()
    });
    Ok(ServerCerts {
        certs,
        _watch: watch,
        ech_keys: None,
        _ech_watch: None,
        #[cfg(test)]
        ech_rejections: None,
    })
}

/// Loads ECH server keys by trying inline PEM first and falling back to a confined file
/// under the home directory watched for hot reload, matching mihomo's `ech.LoadECHKey`.
pub(super) fn load_ech(text: &str, env: &ServerEnv<'_>) -> Result<LoadedEch, ServerError> {
    load_ech_inner(text, env, || {})
}

fn load_ech_inner(
    text: &str,
    env: &ServerEnv<'_>,
    after_read: impl FnOnce(),
) -> Result<LoadedEch, ServerError> {
    #[cfg(test)]
    let rejections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    match EchKeys::new(text.as_bytes()) {
        Ok(keys) => Ok(LoadedEch {
            keys: Arc::new(keys),
            watch: None,
            #[cfg(test)]
            rejections,
        }),
        Err(inline_err) => {
            let file = match env.home.confine_profile_file(text) {
                Ok(file) => file,
                Err(file_err) => {
                    if text.contains('\n') || text.contains("-----BEGIN") {
                        return Err(inline_err.into());
                    }
                    return Err(ServerError::File {
                        path: text.to_owned(),
                        source: file_err,
                    });
                }
            };
            let source = Source::File(file);
            let (mut watches, contents) =
                match watch_then_read(std::slice::from_ref(&source), env.home, after_read) {
                    Ok(read) => read,
                    Err(read_err) => {
                        if text.contains('\n') {
                            return Err(inline_err.into());
                        }
                        return Err(read_err);
                    }
                };
            let Some(pem) = contents.first() else {
                unreachable!("one ECH source yields one buffer");
            };
            let keys = Arc::new(EchKeys::new(pem)?);
            let watch = watches.pop().map(|watch| {
                let stop = CancellationToken::new();
                env.tasks.spawn(reload_ech(
                    Arc::downgrade(&keys),
                    source,
                    watch,
                    env.home.clone(),
                    stop.clone(),
                    #[cfg(test)]
                    rejections.clone(),
                ));
                stop.drop_guard()
            });
            Ok(LoadedEch {
                keys,
                watch,
                #[cfg(test)]
                rejections,
            })
        }
    }
}

async fn reload_ech(
    keys: Weak<EchKeys>,
    source: Source,
    mut watch: FileWatch,
    home: Arc<HomeDir>,
    stop: CancellationToken,
    #[cfg(test)] rejections: Arc<std::sync::atomic::AtomicUsize>,
) {
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            () = watch.changed() => {}
        }
        let Some(keys) = keys.upgrade() else {
            tracing::warn!("listener ECH keys dropped; stopping ECH hot reload");
            return;
        };
        let loaded = source.read(&home).and_then(|pem| Ok(keys.replace(&pem)?));
        match loaded {
            Ok(()) => tracing::info!("listener ECH keys reloaded"),
            Err(err) => {
                #[cfg(test)]
                rejections.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tracing::warn!("listener ECH keys kept, the new ones failed: {err}");
            }
        }
    }
}

/// Reads both parts again when either file changes; a pair that does not load leaves the
/// old certificate in place, as mihomo's watcher does.
async fn reload(
    certs: Weak<Certs>,
    [cert, key]: [Source; 2],
    mut watches: Vec<FileWatch>,
    home: Arc<HomeDir>,
    stop: CancellationToken,
) {
    loop {
        let changed = futures_util::future::select_all(
            watches.iter_mut().map(|watch| Box::pin(watch.changed())),
        );
        tokio::select! {
            () = stop.cancelled() => return,
            _ = changed => {}
        }
        let Some(certs) = certs.upgrade() else {
            return;
        };
        let loaded = cert
            .read(&home)
            .and_then(|cert| Ok((cert, key.read(&home)?)))
            .and_then(|(cert, key)| Ok(certs.replace(&cert, &key)?));
        match loaded {
            Ok(()) => tracing::info!("listener certificate reloaded"),
            Err(err) => tracing::warn!("listener certificate kept, the new one failed: {err}"),
        }
    }
}

/// A listener's certificate and how it asks clients for theirs.
pub(super) struct TlsSetup {
    pub(super) certs: ServerCerts,
    client_auth: TlsClientAuth,
    client_ca: Option<Vec<u8>>,
}

impl TlsSetup {
    pub(super) fn new(
        tls: &ServerTls,
        self_signed: Option<&SelfSigned>,
        env: &ServerEnv<'_>,
    ) -> Result<Self, ServerError> {
        let mut certs = load(&tls.certificate, &tls.private_key, self_signed, env)?;
        if !tls.ech_key.is_empty() {
            certs = certs.with_ech(load_ech(&tls.ech_key, env)?);
        }
        let client_ca = (!tls.client_auth_cert.is_empty())
            .then(|| read_pem(&tls.client_auth_cert, env.home))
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

    pub(super) fn options(&self, alpn: Vec<Vec<u8>>) -> ServerOptions<'_> {
        ServerOptions {
            certs: self.certs.certs.clone(),
            client_auth: self.client_auth,
            client_ca_pem: self.client_ca.as_deref(),
            alpn,
            ech_keys: self.certs.ech_keys.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use concord_common::{ClockOffset, Tasks};
    use rustls::pki_types::CertificateDer;

    use super::super::{Carried, Keep};
    use super::*;

    struct Home {
        dir: tempfile::TempDir,
        home: Arc<HomeDir>,
        tasks: Tasks,
    }

    impl Home {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let home = Arc::new(HomeDir::new(dir.path()));
            Home {
                dir,
                home,
                tasks: crate::testing::test_tasks(),
            }
        }

        fn load(
            &self,
            certificate: &str,
            key: &str,
            made: Option<&SelfSigned>,
        ) -> Result<ServerCerts, ServerError> {
            let env = ServerEnv {
                home: &self.home,
                tasks: &self.tasks,
                keep: &Keep::Named("in".into()),
                carried: &Carried::default(),
                clock: &Arc::new(ClockOffset::default()),
                resolver: None,
                trust: None,
            };
            load(certificate, key, made, &env)
        }

        fn write(&self, (cert, key): &(String, String)) {
            std::fs::write(self.dir.path().join("server.crt"), cert).unwrap();
            std::fs::write(self.dir.path().join("server.key"), key).unwrap();
        }
    }

    fn leaf(certs: &Certs) -> CertificateDer<'static> {
        certs.current().cert[0].clone()
    }

    fn leaf_of((cert, key): &(String, String)) -> CertificateDer<'static> {
        leaf(&Certs::new(cert.as_bytes(), key.as_bytes()).unwrap())
    }

    #[tokio::test]
    async fn a_listener_naming_neither_part_signs_one_and_keeps_it() {
        let home = Home::new();
        let made = SelfSigned::default();
        let other = SelfSigned::default();
        let first = home.load("", "", Some(&made)).unwrap();
        let again = home.load("", "", Some(&made)).unwrap();
        let second = home.load("", "", Some(&other)).unwrap();
        assert_eq!(leaf(&first.certs), leaf(&again.certs));
        let der_a = leaf(&first.certs);
        let der_b = leaf(&second.certs);
        let (_, cert_a) = x509_parser::prelude::parse_x509_certificate(der_a.as_ref()).unwrap();
        let (_, cert_b) = x509_parser::prelude::parse_x509_certificate(der_b.as_ref()).unwrap();
        assert_ne!(cert_a.public_key().raw, cert_b.public_key().raw);
        assert!(home.load("", "", None).is_err());
    }

    #[tokio::test]
    async fn one_part_alone_is_an_error() {
        let home = Home::new();
        let pair = self_signed().unwrap();
        home.write(&pair);
        let made = SelfSigned::default();
        assert!(home.load("server.crt", "", Some(&made)).is_err());
        assert!(home.load("", "server.key", Some(&made)).is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rewritten_file_replaces_the_certificate_and_a_broken_one_does_not() {
        let home = Home::new();
        let (old, new) = (self_signed().unwrap(), self_signed().unwrap());
        home.write(&old);
        let loaded = home.load("server.crt", "server.key", None).unwrap();
        assert_eq!(leaf(&loaded.certs), leaf_of(&old));

        home.write(&new);
        let deadline = Instant::now() + Duration::from_secs(10);
        while leaf(&loaded.certs) != leaf_of(&new) {
            assert!(
                Instant::now() < deadline,
                "the new certificate never loaded"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        home.write(&("broken".to_owned(), new.1.clone()));
        tokio::time::sleep(Duration::from_secs(4)).await;
        assert_eq!(leaf(&loaded.certs), leaf_of(&new));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ech_keys_load_inline_and_from_confined_file_with_hot_reload() {
        use base64::Engine as _;
        use concord_config::listener::{ClientAuth, ServerTls};
        use concord_tls::server::TlsServer;
        use rustls::client::{EchConfig, EchMode};
        use rustls::pki_types::{EchConfigListBytes, ServerName};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let home = Home::new();
        let made = rcgen::generate_simple_self_signed(vec![
            "localhost".to_owned(),
            "public.ech.test".to_owned(),
        ])
        .unwrap();
        std::fs::write(home.dir.path().join("server.crt"), made.cert.pem()).unwrap();
        std::fs::write(
            home.dir.path().join("server.key"),
            made.signing_key.serialize_pem(),
        )
        .unwrap();

        let (cfg1, pem1) =
            concord_tls::server::generate_ech_keypair_with_id(1, "public.ech.test").unwrap();
        let (cfg2, pem2) =
            concord_tls::server::generate_ech_keypair_with_id(2, "public.ech.test").unwrap();
        let (cfg3, pem3) =
            concord_tls::server::generate_ech_keypair_with_id(3, "public.ech.test").unwrap();
        let env = ServerEnv {
            home: &home.home,
            tasks: &home.tasks,
            keep: &Keep::Named("in".into()),
            carried: &Carried::default(),
            clock: &Arc::new(ClockOffset::default()),
            resolver: None,
            trust: None,
        };

        let loaded_inline = load_ech(&pem1, &env).unwrap();
        assert!(loaded_inline.watch.is_none());
        assert!(load_ech("../outside.pem", &env).is_err());
        assert!(
            load_ech(
                "-----BEGIN ECH KEYS-----\nAAAA\n-----END ECH KEYS-----\n",
                &env
            )
            .is_err()
        );

        std::fs::create_dir_all(home.dir.path().join("keys")).unwrap();
        std::fs::write(home.dir.path().join("keys/my-----BEGIN.pem"), &pem1).unwrap();
        let loaded_begin_path = load_ech("keys/my-----BEGIN.pem", &env).unwrap();
        assert!(loaded_begin_path.watch.is_some());

        std::fs::write(home.dir.path().join("ech.pem"), &pem1).unwrap();
        let tls = ServerTls {
            certificate: "server.crt".into(),
            private_key: "server.key".into(),
            client_auth: ClientAuth::None,
            client_auth_cert: String::new(),
            ech_key: "ech.pem".into(),
        };
        let (server, kept_certs) = {
            let setup = TlsSetup::new(&tls, None, &env).unwrap();
            let server = Arc::new(TlsServer::new(&setup.options(vec![])).unwrap());
            (server, setup.certs)
        };

        let cert_der = made.cert.der().clone();
        let single_shot = |server: Arc<TlsServer>, cfg_b64: &str| {
            let list = base64::engine::general_purpose::STANDARD
                .decode(cfg_b64)
                .unwrap();
            let cert_der = cert_der.clone();
            async move {
                let mut roots = rustls::RootCertStore::empty();
                roots.add(cert_der).unwrap();
                let ech = EchConfig::new(
                    EchConfigListBytes::from(list),
                    rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
                )
                .unwrap();
                let mut client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_ech(EchMode::Enable(ech))
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
                client_cfg.resumption = rustls::client::Resumption::disabled();
                let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
                let (client_io, server_io) = tokio::io::duplex(64 * 1024);
                let srv = tokio::spawn(async move {
                    if let Ok(mut s) = server.accept(server_io).await {
                        let mut b = [0u8; 4];
                        if s.read_exact(&mut b).await.is_ok() {
                            let _ = s.write_all(&b).await;
                            let _ = s.shutdown().await;
                        }
                    }
                });
                let name = ServerName::try_from("localhost").unwrap();
                let res = match connector.connect(name, client_io).await {
                    Ok(mut c) => {
                        c.write_all(b"ping").await.unwrap();
                        let mut got = [0u8; 4];
                        c.read_exact(&mut got).await.unwrap();
                        assert_eq!(&got, b"ping");
                        Ok(())
                    }
                    Err(err) => Err(err),
                };
                let _ = srv.await;
                res
            }
        };

        single_shot(server.clone(), &cfg1).await.unwrap();
        assert!(single_shot(server.clone(), &cfg2).await.is_err());

        std::fs::write(home.dir.path().join("ech.pem"), &pem2).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while single_shot(server.clone(), &cfg2).await.is_err() {
            assert!(
                Instant::now() < deadline,
                "reloaded ECH key never became active"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let err = single_shot(server.clone(), &cfg1).await.unwrap_err();
        let retry_present = err
            .get_ref()
            .and_then(|source| source.downcast_ref::<rustls::Error>())
            .is_some_and(|e| {
                matches!(
                    e,
                    rustls::Error::PeerIncompatible(
                        rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(Some(configs))
                    ) if !configs.is_empty()
                )
            });
        assert!(retry_present, "old key must trigger retry_configs: {err}");

        let rejections = kept_certs.ech_rejections.as_ref().unwrap();
        let rejected_before = rejections.load(std::sync::atomic::Ordering::SeqCst);
        std::fs::write(home.dir.path().join("ech.pem"), "broken").unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while rejections.load(std::sync::atomic::Ordering::SeqCst) == rejected_before {
            assert!(
                Instant::now() < deadline,
                "watcher never observed broken ECH file"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        single_shot(server.clone(), &cfg2).await.unwrap();

        std::fs::write(home.dir.path().join("ech.pem"), &pem3).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while single_shot(server.clone(), &cfg3).await.is_err() {
            assert!(
                Instant::now() < deadline,
                "watcher did not apply valid ECH rotation after broken file"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let err = single_shot(server.clone(), &cfg2).await.unwrap_err();
        let retry_present = err
            .get_ref()
            .and_then(|source| source.downcast_ref::<rustls::Error>())
            .is_some_and(|e| {
                matches!(
                    e,
                    rustls::Error::PeerIncompatible(
                        rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(Some(configs))
                    ) if !configs.is_empty()
                )
            });
        assert!(
            retry_present,
            "superseded key2 must trigger retry_configs: {err}"
        );

        drop(kept_certs);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn file_watch_baseline_precedes_initial_read_for_certs_and_ech() {
        use base64::Engine as _;
        use concord_tls::server::{ClientAuth, ServerOptions, TlsServer};
        use rustls::client::{EchConfig, EchMode};
        use rustls::pki_types::{EchConfigListBytes, ServerName};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let home = Home::new();
        let env = ServerEnv {
            home: &home.home,
            tasks: &home.tasks,
            keep: &Keep::Named("in".into()),
            carried: &Carried::default(),
            clock: &Arc::new(ClockOffset::default()),
            resolver: None,
            trust: None,
        };

        let (old, new) = (self_signed().unwrap(), self_signed().unwrap());
        let new_padded = (format!("# rotated\n{}", new.0), new.1.clone());
        home.write(&old);
        let loaded_cert = load_inner("server.crt", "server.key", None, &env, || {
            home.write(&new_padded);
        })
        .unwrap();
        assert_eq!(leaf(&loaded_cert.certs), leaf_of(&old));
        let deadline = Instant::now() + Duration::from_secs(10);
        while leaf(&loaded_cert.certs) != leaf_of(&new) {
            assert!(
                Instant::now() < deadline,
                "certificate rotated during startup read was missed"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let made = rcgen::generate_simple_self_signed(vec![
            "localhost".to_owned(),
            "public.ech.test".to_owned(),
        ])
        .unwrap();
        let server_certs = Arc::new(
            Certs::new(
                made.cert.pem().as_bytes(),
                made.signing_key.serialize_pem().as_bytes(),
            )
            .unwrap(),
        );
        let (cfg1, pem1) =
            concord_tls::server::generate_ech_keypair_with_id(1, "public.ech.test").unwrap();
        let (cfg2, pem2) =
            concord_tls::server::generate_ech_keypair_with_id(2, "public.ech.test").unwrap();
        let pem2_padded = format!("# rotated\n{pem2}");
        std::fs::write(home.dir.path().join("ech.pem"), &pem1).unwrap();
        let loaded_ech = load_ech_inner("ech.pem", &env, || {
            std::fs::write(home.dir.path().join("ech.pem"), &pem2_padded).unwrap();
        })
        .unwrap();
        let server = Arc::new(
            TlsServer::new(&ServerOptions {
                certs: server_certs,
                client_auth: ClientAuth::None,
                client_ca_pem: None,
                alpn: vec![],
                ech_keys: Some(loaded_ech.keys.clone()),
            })
            .unwrap(),
        );

        let cert_der = made.cert.der().clone();
        let try_ech = |cfg_b64: &str| {
            let list = base64::engine::general_purpose::STANDARD
                .decode(cfg_b64)
                .unwrap();
            let cert_der = cert_der.clone();
            let server = server.clone();
            async move {
                let mut roots = rustls::RootCertStore::empty();
                roots.add(cert_der).unwrap();
                let ech = EchConfig::new(
                    EchConfigListBytes::from(list),
                    rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
                )
                .unwrap();
                let mut client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_ech(EchMode::Enable(ech))
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
                client_cfg.resumption = rustls::client::Resumption::disabled();
                let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
                let (client_io, server_io) = tokio::io::duplex(64 * 1024);
                let srv = tokio::spawn(async move {
                    if let Ok(mut s) = server.accept(server_io).await {
                        let mut b = [0u8; 2];
                        if s.read_exact(&mut b).await.is_ok() {
                            let _ = s.write_all(&b).await;
                            let _ = s.shutdown().await;
                        }
                    }
                });
                let name = ServerName::try_from("localhost").unwrap();
                let res = match connector.connect(name, client_io).await {
                    Ok(mut c) => {
                        c.write_all(b"ok").await.unwrap();
                        let mut got = [0u8; 2];
                        c.read_exact(&mut got).await.unwrap();
                        assert_eq!(&got, b"ok");
                        Ok(())
                    }
                    Err(err) => Err(err),
                };
                let _ = srv.await;
                res
            }
        };

        try_ech(&cfg1).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while try_ech(&cfg2).await.is_err() {
            assert!(
                Instant::now() < deadline,
                "ECH key rotated during startup read was missed"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        drop(loaded_ech);
    }

    #[test]
    fn self_signed_rsa_profile_has_serial_one_empty_dn_and_two_year_validity() {
        use aws_lc_rs::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
        use rcgen::PublicKeyData;
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use x509_parser::pem::Pem;
        use x509_parser::public_key::PublicKey;

        const YEAR: i64 = 365 * 86_400;

        let before = OffsetDateTime::now_utc().unix_timestamp();
        let (cert_pem, key_pem) = self_signed().unwrap();
        let after = OffsetDateTime::now_utc().unix_timestamp();

        let cert_blocks: Vec<_> = Pem::iter_from_buffer(cert_pem.as_bytes())
            .map(Result::unwrap)
            .collect();
        assert_eq!(cert_blocks.len(), 1);
        assert_eq!(cert_blocks[0].label, "CERTIFICATE");

        let key_blocks: Vec<_> = Pem::iter_from_buffer(key_pem.as_bytes())
            .map(Result::unwrap)
            .collect();
        assert_eq!(key_blocks.len(), 1);
        assert_eq!(key_blocks[0].label, "PRIVATE KEY");

        let (rest, cert) =
            x509_parser::prelude::parse_x509_certificate(&cert_blocks[0].contents).unwrap();
        assert!(rest.is_empty());
        assert_eq!(cert.raw_serial(), [1]);
        assert!(cert.subject().iter().next().is_none());
        assert!(cert.issuer().iter().next().is_none());
        assert!(cert.extensions().is_empty());
        assert_eq!(
            cert.signature_algorithm.algorithm.to_id_string(),
            "1.2.840.113549.1.1.11"
        );
        match cert.public_key().parsed().unwrap() {
            PublicKey::RSA(rsa) => assert_eq!(rsa.key_size(), 2048),
            other => panic!("expected RSA 2048 public key, got {other:?}"),
        }
        UnparsedPublicKey::new(
            &RSA_PKCS1_2048_8192_SHA256,
            cert.public_key().subject_public_key.as_ref(),
        )
        .verify(cert.tbs_certificate.as_ref(), cert.signature_value.as_ref())
        .unwrap();

        let key_der =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_blocks[0].contents.clone()));
        let parsed_key = KeyPair::try_from(&key_der).unwrap();
        assert_eq!(parsed_key.subject_public_key_info(), cert.public_key().raw);

        let nb = cert.validity().not_before.timestamp();
        let na = cert.validity().not_after.timestamp();
        assert!(nb >= before - YEAR - 1 && nb <= after - YEAR + 1);
        assert!(na >= before + YEAR - 1 && na <= after + YEAR + 1);
        assert_eq!(na - nb, 2 * YEAR);
    }

    #[test]
    fn once_init_serializes_concurrent_first_call_and_retries_after_error() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let cell: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();
        let init_lock = Mutex::new(());
        let calls = AtomicUsize::new(0);

        let err = get_or_try_init_once(&cell, &init_lock, || -> Result<_, &'static str> {
            calls.fetch_add(1, Ordering::SeqCst);
            Err("transient failure")
        });
        assert_eq!(err, Err("transient failure"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(cell.get().is_none());

        let barrier = Barrier::new(8);
        let ptrs: Vec<usize> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        let pair = get_or_try_init_once(&cell, &init_lock, || {
                            calls.fetch_add(1, Ordering::SeqCst);
                            let (cert, key) =
                                generate_self_signed(SelfSignedProfile::RealityEd25519)?;
                            Ok::<_, ServerError>((cert.der().to_vec(), key.serialize_der()))
                        })
                        .unwrap();
                        std::ptr::from_ref(pair).addr()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let first = *ptrs.first().unwrap();
        assert!(ptrs.iter().all(|ptr| *ptr == first));

        let reality_barrier = Barrier::new(4);
        let reality_ptrs: Vec<usize> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        reality_barrier.wait();
                        std::ptr::from_ref(reality_ed25519().unwrap()).addr()
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let first_reality = *reality_ptrs.first().unwrap();
        assert!(reality_ptrs.iter().all(|ptr| *ptr == first_reality));
    }
}
