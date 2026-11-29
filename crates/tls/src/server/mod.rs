//! The TLS a profile's listeners serve: a certificate and key the profile gives, which a
//! reload of their files replaces under live listeners, ALPN, the client certificate
//! modes of Go's `tls.ClientAuthType`, and server-side ECH through BoringSSL.

mod boring;

pub use crate::ech::{EchKeyError, generate_ech_keypair, generate_ech_keypair_with_id};
pub use crate::jls::quic::{
    JlsQuicError, JlsQuicFlight, JlsQuicHandshake, JlsQuicOptions, JlsQuicServer, JlsQuicSuite,
};
pub use crate::jls::replay::JlsReplays;
pub use crate::jls::server::{JlsAccepted, JlsServer, JlsServerOptions};
pub use crate::reality::server::{
    FallbackLimit, RealityReplays, RealityServer, RealityServerOptions,
};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};

use arc_swap::ArcSwap;
use concord_common::sync::lock;
use concord_common::{BoxStream, Stream};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{
    ClientHello, ResolvesServerCert, ServerConfig, VerifierBuilderError, WebPkiClientVerifier,
};
use rustls::sign::CertifiedKey;
use rustls::{
    DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme, SupportedCipherSuite,
    SupportedProtocolVersion,
};
use rustls_pki_types::pem::{self, PemObject};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::TlsAcceptor;

pub use self::boring::EchKeys;
#[cfg(test)]
use self::boring::TicketPolicy;
use self::boring::{BoringCert, BoringServer};
use crate::TlsConn;
use crate::policy::provider;

/// Go's `tls.ClientAuthType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAuth {
    None,
    Request,
    RequireAny,
    VerifyIfGiven,
    RequireAndVerify,
}

pub struct ServerOptions<'a> {
    pub certs: Arc<Certs>,
    pub client_auth: ClientAuth,
    /// The CAs a client certificate is verified against, for the verifying modes.
    pub client_ca_pem: Option<&'a [u8]>,
    pub alpn: Vec<Vec<u8>>,
    pub ech_keys: Option<Arc<EchKeys>>,
}

/// Why a listener's TLS could not be built, named by the profile field at fault.
#[derive(Debug, thiserror::Error)]
pub enum ServerTlsError {
    #[error("{field}: {source}")]
    Pem {
        field: &'static str,
        source: pem::Error,
    },
    #[error("certificate: no certificate in the PEM")]
    NoCertificate,
    #[error("{field}: {source}")]
    Rustls {
        field: &'static str,
        source: rustls::Error,
    },
    #[error("client-auth-cert: {0}")]
    Verifier(#[from] VerifierBuilderError),
    #[error("ech-key: {0}")]
    EchKey(#[from] EchKeyError),
    #[error("boringssl {field}: {source}")]
    Boring {
        field: &'static str,
        source: ::boring::error::ErrorStack,
    },
}

fn pem_error(field: &'static str) -> impl FnOnce(pem::Error) -> ServerTlsError {
    move |source| ServerTlsError::Pem { field, source }
}

fn rustls_error(field: &'static str) -> impl FnOnce(rustls::Error) -> ServerTlsError {
    move |source| ServerTlsError::Rustls { field, source }
}

struct CertBundle {
    certified: Arc<CertifiedKey>,
    chain_der: Vec<Vec<u8>>,
    key_der: Vec<u8>,
    boring: OnceLock<Result<Arc<BoringCert>, ::boring::error::ErrorStack>>,
}

impl std::fmt::Debug for CertBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertBundle")
            .field("certified", &self.certified)
            .finish()
    }
}

impl CertBundle {
    fn boring(&self) -> Result<Arc<BoringCert>, ServerTlsError> {
        self.boring
            .get_or_init(|| BoringCert::from_der(&self.chain_der, &self.key_der).map(Arc::new))
            .clone()
            .map_err(|source| ServerTlsError::Boring {
                field: "certificate",
                source,
            })
    }
}

/// The certificate a listener presents, which every new handshake reads, so replacing it
/// leaves established connections alone.
#[derive(Debug)]
pub struct Certs {
    bundle: ArcSwap<CertBundle>,
    update: Mutex<bool>,
}

impl Certs {
    pub fn new(certificate_pem: &[u8], private_key_pem: &[u8]) -> Result<Self, ServerTlsError> {
        Ok(Certs {
            bundle: ArcSwap::from_pointee(certified(certificate_pem, private_key_pem)?),
            update: Mutex::new(false),
        })
    }

    /// Leaves the certificate as it was when the new one does not load.
    pub fn replace(
        &self,
        certificate_pem: &[u8],
        private_key_pem: &[u8],
    ) -> Result<(), ServerTlsError> {
        self.replace_inner(certificate_pem, private_key_pem, || {})
    }

    #[cfg(test)]
    pub(crate) fn replace_with_hook(
        &self,
        certificate_pem: &[u8],
        private_key_pem: &[u8],
        after_check: impl FnOnce(),
    ) -> Result<(), ServerTlsError> {
        self.replace_inner(certificate_pem, private_key_pem, after_check)
    }

    fn replace_inner(
        &self,
        certificate_pem: &[u8],
        private_key_pem: &[u8],
        after_check: impl FnOnce(),
    ) -> Result<(), ServerTlsError> {
        let bundle = certified(certificate_pem, private_key_pem)?;
        let boring_enabled = lock(&self.update);
        if *boring_enabled && let Err(err) = bundle.boring() {
            tracing::warn!("rejected replacement certificate for BoringSSL backend: {err}");
            return Err(err);
        }
        after_check();
        self.bundle.store(Arc::new(bundle));
        Ok(())
    }

    pub fn current(&self) -> Arc<CertifiedKey> {
        self.bundle.load().certified.clone()
    }

    fn enable_boring(&self) -> Result<Arc<BoringCert>, ServerTlsError> {
        let mut boring_enabled = lock(&self.update);
        self.finish_enable_boring(&mut boring_enabled)
    }

    #[cfg(test)]
    fn enable_boring_with_hooks(
        &self,
        on_contention: impl FnOnce(),
        on_entered: impl FnOnce(),
    ) -> Result<Arc<BoringCert>, ServerTlsError> {
        let mut boring_enabled = match self.update.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => {
                on_contention();
                lock(&self.update)
            }
            Err(std::sync::TryLockError::Poisoned(err)) => err.into_inner(),
        };
        on_entered();
        self.finish_enable_boring(&mut boring_enabled)
    }

    fn finish_enable_boring(
        &self,
        boring_enabled: &mut bool,
    ) -> Result<Arc<BoringCert>, ServerTlsError> {
        let cert = self.bundle.load().boring()?;
        *boring_enabled = true;
        Ok(cert)
    }

    fn current_boring(&self) -> Result<Arc<BoringCert>, ServerTlsError> {
        self.bundle.load().boring()
    }
}

impl ResolvesServerCert for Certs {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current())
    }
}

fn certified(certificate_pem: &[u8], private_key_pem: &[u8]) -> Result<CertBundle, ServerTlsError> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(certificate_pem)
        .collect::<Result<_, _>>()
        .map_err(pem_error("certificate"))?;
    if chain.is_empty() {
        return Err(ServerTlsError::NoCertificate);
    }
    let key = PrivateKeyDer::from_pem_slice(private_key_pem).map_err(pem_error("private-key"))?;
    let chain_der: Vec<Vec<u8>> = chain.iter().map(|cert| cert.as_ref().to_vec()).collect();
    let key_der = key.secret_der().to_vec();
    let certified =
        CertifiedKey::from_der(chain, key, &provider()).map_err(rustls_error("private-key"))?;
    Ok(CertBundle {
        certified: Arc::new(certified),
        chain_der,
        key_der,
        boring: OnceLock::new(),
    })
}

/// Shared TLS policy derived once from [`ServerOptions`] for both server backends.
pub(super) struct ServerPolicy {
    pub(super) verifier: Arc<dyn ClientCertVerifier>,
    pub(super) client_cas: Vec<CertificateDer<'static>>,
    pub(super) alpn: Vec<Vec<u8>>,
    pub(super) tls12_ciphers: Vec<u16>,
    pub(super) versions: &'static [&'static SupportedProtocolVersion],
}

impl ServerPolicy {
    fn new(
        options: &ServerOptions<'_>,
        versions: &'static [&'static SupportedProtocolVersion],
    ) -> Result<Self, ServerTlsError> {
        let (verifier, client_cas) = client_verifier(options)?;
        let tls12_ciphers = provider()
            .cipher_suites
            .iter()
            .filter_map(|suite| match suite {
                SupportedCipherSuite::Tls12(suite) => Some(u16::from(suite.common.suite)),
                SupportedCipherSuite::Tls13(_) => None,
            })
            .collect();
        Ok(ServerPolicy {
            verifier,
            client_cas,
            alpn: options.alpn.clone(),
            tls12_ciphers,
            versions,
        })
    }

    pub(super) fn boring_versions(&self) -> (::boring::ssl::SslVersion, ::boring::ssl::SslVersion) {
        let has_12 = self
            .versions
            .iter()
            .any(|v| v.version == rustls::ProtocolVersion::TLSv1_2);
        let has_13 = self
            .versions
            .iter()
            .any(|v| v.version == rustls::ProtocolVersion::TLSv1_3);
        let min = if has_12 {
            ::boring::ssl::SslVersion::TLS1_2
        } else {
            ::boring::ssl::SslVersion::TLS1_3
        };
        let max = if has_13 {
            ::boring::ssl::SslVersion::TLS1_3
        } else {
            ::boring::ssl::SslVersion::TLS1_2
        };
        (min, max)
    }
}

/// Server-preference ALPN match over a client's wire-format ALPN list, matching rustls's
/// `server/hs.rs:101-119`.
pub(super) fn select_alpn<'a>(offered: &[Vec<u8>], mut client_wire: &'a [u8]) -> Option<&'a [u8]> {
    let mut client = Vec::new();
    while let Some((&len, rest)) = client_wire.split_first() {
        let len = usize::from(len);
        let (proto, tail) = rest.split_at_checked(len)?;
        client.push(proto);
        client_wire = tail;
    }
    offered.iter().find_map(|ours| {
        client
            .iter()
            .copied()
            .find(|&theirs| theirs == ours.as_slice())
    })
}

#[derive(Clone)]
pub struct TlsServer {
    backend: ServerBackend,
}

#[derive(Clone)]
enum ServerBackend {
    Rustls {
        acceptor: TlsAcceptor,
        records: Arc<ServerConfig>,
    },
    Boring(BoringServer),
}

impl TlsServer {
    pub fn new(options: &ServerOptions<'_>) -> Result<Self, ServerTlsError> {
        let policy = ServerPolicy::new(options, rustls::DEFAULT_VERSIONS)?;
        if let Some(ech_keys) = options.ech_keys.clone() {
            let server = BoringServer::new(&policy, options.certs.clone(), Some(ech_keys))?;
            return Ok(TlsServer {
                backend: ServerBackend::Boring(server),
            });
        }
        let config = rustls_server_config(options.certs.clone(), &policy)?;
        let mut records = config.clone();
        records.enable_secret_extraction = true;
        Ok(TlsServer {
            backend: ServerBackend::Rustls {
                acceptor: TlsAcceptor::from(Arc::new(config)),
                records: Arc::new(records),
            },
        })
    }

    #[cfg(test)]
    pub(crate) fn new_boring(options: &ServerOptions<'_>) -> Result<Self, ServerTlsError> {
        let policy = ServerPolicy::new(options, rustls::DEFAULT_VERSIONS)?;
        let server = BoringServer::new(&policy, options.certs.clone(), options.ech_keys.clone())?;
        Ok(TlsServer {
            backend: ServerBackend::Boring(server),
        })
    }

    #[cfg(test)]
    pub(crate) fn new_boring_with_cert_hooks(
        options: &ServerOptions<'_>,
        on_contention: impl FnOnce(),
        on_entered: impl FnOnce(),
    ) -> Result<Self, ServerTlsError> {
        let policy = ServerPolicy::new(options, rustls::DEFAULT_VERSIONS)?;
        let server = BoringServer::new_with_cert_hooks(
            &policy,
            options.certs.clone(),
            options.ech_keys.clone(),
            on_contention,
            on_entered,
        )?;
        Ok(TlsServer {
            backend: ServerBackend::Boring(server),
        })
    }

    #[cfg(test)]
    pub(crate) fn new_boring_with_tickets(
        options: &ServerOptions<'_>,
    ) -> Result<Self, ServerTlsError> {
        let policy = ServerPolicy::new(options, rustls::DEFAULT_VERSIONS)?;
        let server = BoringServer::new_with_tickets(
            &policy,
            options.certs.clone(),
            options.ech_keys.clone(),
            TicketPolicy::Enabled,
        )?;
        Ok(TlsServer {
            backend: ServerBackend::Boring(server),
        })
    }

    #[cfg(test)]
    pub(crate) async fn accept_boring_fallback<S: Stream>(
        &self,
        stream: S,
    ) -> io::Result<ServerTls<S>> {
        match &self.backend {
            ServerBackend::Boring(server) => Ok(ServerTls(ServerTlsInner::Boring(Box::new(
                server.accept_fallback(Box::new(stream)).await?,
            )))),
            ServerBackend::Rustls { .. } => Err(io::Error::other("not a BoringSSL server")),
        }
    }

    #[cfg(test)]
    pub(crate) async fn accept_flushing_preface_to_records<S: Stream>(
        &self,
        stream: S,
        preface: &'static [u8],
    ) -> io::Result<ServerTls<S>> {
        match &self.backend {
            ServerBackend::Boring(server) => Ok(ServerTls(ServerTlsInner::Boring(Box::new(
                server
                    .accept_flushing_preface_to_records(Box::new(stream), preface)
                    .await?,
            )))),
            ServerBackend::Rustls { .. } => Err(io::Error::other("not a BoringSSL server")),
        }
    }

    /// The TLS of a QUIC listener, which QUIC requires to be 1.3.
    pub fn quic(options: &ServerOptions<'_>) -> Result<ServerConfig, ServerTlsError> {
        static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
        let policy = ServerPolicy::new(options, TLS13_ONLY)?;
        rustls_server_config(options.certs.clone(), &policy)
    }

    pub async fn accept<S: Stream>(&self, stream: S) -> io::Result<ServerTls<S>> {
        match &self.backend {
            ServerBackend::Rustls { acceptor, .. } => Ok(ServerTls(ServerTlsInner::Rustls(
                Box::new(acceptor.accept(stream).await?),
            ))),
            ServerBackend::Boring(server) => Ok(ServerTls(ServerTlsInner::Boring(Box::new(
                server.accept(Box::new(stream)).await?,
            )))),
        }
    }

    /// The same handshake, past which the connection keeps its own record layer and hands
    /// out the transport beneath at a record boundary, as XTLS Vision needs.
    pub async fn accept_records(&self, stream: BoxStream) -> io::Result<TlsConn> {
        match &self.backend {
            ServerBackend::Rustls { records, .. } => {
                let records = crate::rustls_backend::accept(records, stream).await?;
                Ok(TlsConn::Record(Box::new(records)))
            }
            ServerBackend::Boring(server) => server.accept_records(stream).await,
        }
    }
}

fn rustls_server_config(
    certs: Arc<Certs>,
    policy: &ServerPolicy,
) -> Result<ServerConfig, ServerTlsError> {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(policy.versions)
        .map_err(rustls_error("tls"))?
        .with_client_cert_verifier(policy.verifier.clone())
        .with_cert_resolver(certs);
    config.alpn_protocols = policy.alpn.clone();
    Ok(config)
}

fn client_verifier(
    options: &ServerOptions<'_>,
) -> Result<(Arc<dyn ClientCertVerifier>, Vec<CertificateDer<'static>>), ServerTlsError> {
    let verified = |optional: bool| -> Result<
        (Arc<dyn ClientCertVerifier>, Vec<CertificateDer<'static>>),
        ServerTlsError,
    > {
        let mut roots = RootCertStore::empty();
        let mut cas = Vec::new();
        for cert in CertificateDer::pem_slice_iter(options.client_ca_pem.unwrap_or_default()) {
            let cert = cert.map_err(pem_error("client-auth-cert"))?;
            roots
                .add(cert.clone())
                .map_err(rustls_error("client-auth-cert"))?;
            cas.push(cert);
        }
        let builder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider());
        let builder = if optional {
            builder.allow_unauthenticated()
        } else {
            builder
        };
        Ok((builder.build()?, cas))
    };
    Ok(match options.client_auth {
        ClientAuth::None => (WebPkiClientVerifier::no_client_auth(), Vec::new()),
        ClientAuth::Request => (Arc::new(AnyClientCert { mandatory: false }), Vec::new()),
        ClientAuth::RequireAny => (Arc::new(AnyClientCert { mandatory: true }), Vec::new()),
        ClientAuth::VerifyIfGiven => verified(true)?,
        ClientAuth::RequireAndVerify => verified(false)?,
    })
}

/// Go's `RequestClientCert` and `RequireAnyClientCert`: any certificate is taken, though
/// the handshake still proves the client holds its key.
#[derive(Debug)]
struct AnyClientCert {
    mandatory: bool,
}

impl ClientCertVerifier for AnyClientCert {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

enum ServerTlsInner<S> {
    Rustls(Box<tokio_rustls::server::TlsStream<S>>),
    Boring(Box<TlsConn>),
}

pub struct ServerTls<S>(ServerTlsInner<S>);

impl<S> ServerTls<S> {
    pub fn alpn(&self) -> Option<&[u8]> {
        match &self.0 {
            ServerTlsInner::Rustls(stream) => stream.get_ref().1.alpn_protocol(),
            ServerTlsInner::Boring(conn) => conn.negotiated_alpn(),
        }
    }

    #[cfg(test)]
    pub(crate) fn is_record(&self) -> bool {
        matches!(&self.0, ServerTlsInner::Boring(conn) if matches!(**conn, TlsConn::Record(_)))
    }
}

impl<S: Stream> AsyncRead for ServerTls<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.0 {
            ServerTlsInner::Rustls(stream) => Pin::new(stream).poll_read(cx, buf),
            ServerTlsInner::Boring(stream) => {
                let before = buf.filled().len();
                let had_space = buf.remaining() > 0;
                let poll = Pin::new(&mut **stream).poll_read(cx, buf);
                if let Poll::Ready(Ok(())) = &poll
                    && had_space
                    && buf.filled().len() == before
                    && let TlsConn::Boring(boring) = &**stream
                    && !boring
                        .ssl()
                        .shutdown_state()
                        .contains(::boring::ssl::ShutdownState::RECEIVED)
                {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "tls: peer closed connection without sending TLS close_notify",
                    )));
                }
                poll
            }
        }
    }
}

impl<S: Stream> AsyncWrite for ServerTls<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.0 {
            ServerTlsInner::Rustls(stream) => Pin::new(stream).poll_write(cx, buf),
            ServerTlsInner::Boring(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            ServerTlsInner::Rustls(stream) => Pin::new(stream).poll_flush(cx),
            ServerTlsInner::Boring(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.0 {
            ServerTlsInner::Rustls(stream) => Pin::new(stream).poll_shutdown(cx),
            ServerTlsInner::Boring(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match &mut self.0 {
            ServerTlsInner::Rustls(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            ServerTlsInner::Boring(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match &self.0 {
            ServerTlsInner::Rustls(stream) => stream.is_write_vectored(),
            ServerTlsInner::Boring(stream) => stream.is_write_vectored(),
        }
    }
}

/// The records hide what the stream beneath could hand out: its socket carries ciphertext.
impl<S: Stream> Stream for ServerTls<S> {
    concord_common::stream_policy!(default: all);
}
