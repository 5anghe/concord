//! The certificate a listener serves: inline PEM, files under the home directory that a
//! change reloads, or one made for the listener when it names none
//! (`component/ca/keypair.go:25-75`).

use std::path::PathBuf;
use std::sync::{Arc, Mutex, Weak};

use concord_platform::{FileWatch, HomeDir};
use concord_tls::server::{Certs, EchKeys};
use rcgen::{CertificateParams, KeyPair, PKCS_RSA_SHA256, RsaKeySize, SerialNumber};
use time::{Duration, OffsetDateTime};
use tokio_util::sync::{CancellationToken, DropGuard};

use super::{ServerEnv, ServerError};
use crate::util::lock;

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

/// mihomo's `NewRandomTLSKeyPair(KeyPairTypeRSA)`: RSA 2048, serial 1, no subject or names,
/// valid from a year ago to a year ahead (`keypair.go:116-150`).
fn self_signed() -> Result<(String, String), ServerError> {
    let invalid =
        |err: rcgen::Error| ServerError::Invalid(format!("self-signed certificate: {err}"));
    let key = KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_2048).map_err(invalid)?;
    let mut params = CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.serial_number = Some(SerialNumber::from(vec![1]));
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(365);
    params.not_after = now + Duration::days(365);
    let cert = params.self_signed(&key).map_err(invalid)?;
    Ok((cert.pem(), key.serialize_pem()))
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
                tasks: Tasks::default(),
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
        let first = home.load("", "", Some(&made)).unwrap();
        let again = home.load("", "", Some(&made)).unwrap();
        assert_eq!(leaf(&first.certs), leaf(&again.certs));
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
            let setup = super::super::TlsSetup::new(&tls, None, &env).unwrap();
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
}
