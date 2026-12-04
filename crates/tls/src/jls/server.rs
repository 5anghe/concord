use std::future::Future;
use std::io;
use std::sync::Arc;

use aws_lc_rs::rand::fill;
use concord_common::BoxStream;
use concord_common::serve::HANDSHAKE_TIMEOUT;
use tokio::io::AsyncWriteExt;

use super::cert::JlsCert;
use super::hello::{ParsedClientHello, ReadHello, read_client_hello};
use super::rate_limit::relay_fallback;
use super::replay::JlsReplays;
use super::{DEFAULT_GROUPS, JlsAuth};
use crate::ciphers::aes_gcm_hardware;
use crate::error::invalid_data;
use crate::server::ServeOutcome;
use crate::tls13::finish::{FinishedDue, client_finished_direct};
use crate::tls13::flight::ServerFlight;
use crate::tls13::schedule::{CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, Suite};
use crate::tls13::share::{hybrid, server_share};
use crate::tls13::stream::Tls13Stream;
use crate::tls13::wire::{
    HS_NEW_SESSION_TICKET, HS_SERVER_HELLO, handshake_record, put_len16, put_u24,
};

pub(super) const SIG_ECDSA_P256_SHA256: u16 = 0x0403;
const CHANGE_CIPHER_SPEC: [u8; 6] = [CT_CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1];
/// TLS alert descriptions matching `jls-tls` `alert.go`, RFC 8446 §6.2, and RFC 9001 §4.8.
const ALERT_HANDSHAKE_FAILURE: u8 = 40;
const ALERT_ILLEGAL_PARAMETER: u8 = 47;
const ALERT_PROTOCOL_VERSION: u8 = 70;
const ALERT_MISSING_EXTENSION: u8 = 109;
const ALERT_NO_APPLICATION_PROTOCOL: u8 = 120;
/// `jls-tls` `common.go:83` `maxSessionTicketLifetime = 7 * 24 * time.Hour`.
const TICKET_LIFETIME_SECS: u32 = 7 * 24 * 3600;
/// `jls-tls` `ticket.go:112-177,334`: AES IV (16) + SessionState fixed header (25) + HMAC-SHA256 (32).
const TICKET_BASE_LEN: usize = 73;

/// Go `jls-tls` `defaults.go:75-95` TLS 1.3 cipher suite preference orders.
const SUITES_AES_FIRST: [u16; 3] = [0x1301, 0x1302, 0x1303];
const SUITES_CHACHA_FIRST: [u16; 3] = [0x1303, 0x1301, 0x1302];
/// Go `jls-tls` `cipher_suites.go:376-385` (`aesgcmCiphers`): AES-GCM suites that trigger AES preference.
const GO_AES_GCM_SUITES: [u16; 6] = [0x1301, 0x1302, 0xc02b, 0xc02f, 0xc02c, 0xc030];
/// Go `jls-tls` `cipher_suites.go:668-694`: all 25 TLS 1.2 + TLS 1.3 cipher suites.
const GO_KNOWN_SUITES: [u16; 25] = [
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc027, 0xc023, 0xc009,
    0xc013, 0xc00a, 0xc014, 0x009c, 0x009d, 0x003c, 0x002f, 0x0035, 0xc012, 0x000a, 0x0005, 0xc011,
    0xc007,
];

/// Configuration for [`JlsServer`] (`mihomo/transport/jls/jls.go:121-174`).
pub struct JlsServerOptions {
    pub users: Vec<JlsAuth>,
    pub server_name: String,
    pub alpn: Vec<String>,
    pub rate_limit_bps: u64,
    pub cert_der: Vec<u8>,
    pub cert_key: Vec<u8>,
}

/// An authenticated TCP JLS connection past TLS 1.3 Finished.
pub struct JlsAccepted {
    pub stream: Tls13Stream,
    pub user: Arc<str>,
}

/// Transport context for shared JLS ClientHello admission (`jls-tls` `c.quic != nil`).
#[derive(Clone, Copy)]
pub(super) enum JlsTransport {
    Tcp,
    Quic,
}

/// Shared JLS TLS 1.3 server configuration, replay filter, and ClientHello admission
/// (`jls-tls` `handshake_server_tls13.go:105-297`, `jls.go:306-389`).
pub(super) struct JlsCore {
    users: Vec<(Arc<str>, JlsAuth)>,
    server_name: String,
    alpn: Vec<String>,
    cert: JlsCert,
    replays: Arc<JlsReplays>,
}

pub(super) struct PreparedHello<'a> {
    pub(super) user: Arc<str>,
    pub(super) auth: &'a JlsAuth,
    pub(super) session_id: &'a [u8],
    pub(super) suite: Suite,
    pub(super) group: u16,
    pub(super) server_share: Vec<u8>,
    pub(super) shared_secret: Vec<u8>,
    pub(super) alpn: Option<String>,
    pub(super) server_name_ack: bool,
    pub(super) psk_dhe_ke: bool,
    pub(super) peer_transport_params: &'a [u8],
}

pub(super) enum AdmitReject {
    /// Failed pre-auth checks, JLS authentication, or replay protection, or needed a
    /// HelloRetryRequest, which revokes JLS authentication (`jls-tls`
    /// `handshake_server_tls13.go:240-246`); both TCP and QUIC fall back silently.
    Unauthenticated,
    /// Passed JLS authentication and replay protection, then violated a post-auth TLS 1.3 /
    /// RFC 9001 rule; TCP still falls back silently, QUIC closes with `alert` (`0x100 + alert`).
    PostAuth { alert: u8, reason: &'static str },
}

impl JlsCore {
    pub(super) fn new(
        users: Vec<JlsAuth>,
        server_name: String,
        alpn: Vec<String>,
        cert_der: Vec<u8>,
        cert_key: &[u8],
        replays: Arc<JlsReplays>,
    ) -> io::Result<Self> {
        if users.is_empty() {
            return Err(invalid_data("JLS: at least one user is required"));
        }
        let mut indexed = Vec::with_capacity(users.len());
        for auth in users {
            if auth.username.is_empty() || auth.password.is_empty() {
                return Err(invalid_data("JLS: username and password are required"));
            }
            let name: Arc<str> = Arc::from(auth.username.as_str());
            indexed.push((name, auth));
        }
        let cert = JlsCert::new(cert_der, cert_key)?;
        Ok(Self {
            users: indexed,
            server_name,
            alpn,
            cert,
            replays,
        })
    }

    /// Runs the unified JLS TLS 1.3 ClientHello admission, replay recording, and key-share
    /// preparation shared between TCP and QUIC (`jls-tls` `handshake_server_tls13.go:105-297`,
    /// `jls.go:306-389`, `handshake_server.go:328-355`).
    pub(super) fn admit_and_prepare<'a>(
        &'a self,
        message: &'a [u8],
        transport: JlsTransport,
    ) -> Result<PreparedHello<'a>, AdmitReject> {
        let (hello, user, auth) = self
            .authenticate(message, transport)
            .ok_or(AdmitReject::Unauthenticated)?;
        self.negotiate(hello, user, auth, transport)
    }

    /// Checks made before and during JLS authentication (`jls-tls`
    /// `handshake_server_tls13.go:113-148`, `jls.go:306-331`), then records the random.
    /// Returns no alert: whatever fails here falls back.
    fn authenticate<'a>(
        &'a self,
        message: &'a [u8],
        transport: JlsTransport,
    ) -> Option<(ParsedClientHello<'a>, &'a Arc<str>, &'a JlsAuth)> {
        let hello = ParsedClientHello::parse(message)?;
        if !hello.offers_tls13() || hello.compression_methods != [0] {
            return None;
        }
        if matches!(transport, JlsTransport::Tcp)
            && (hello.early_data || hello.quic_transport_parameters.is_some())
        {
            return None;
        }
        if !self.server_name.is_empty() && hello.server_name.as_deref() != Some(&self.server_name) {
            return None;
        }
        let (user, auth) = self.users.iter().find(|(_, auth)| {
            auth.verify_client_hello(message, &hello.psk_binder_ranges)
                .unwrap_or(false)
        })?;
        self.replays
            .record_authenticated(hello.random)
            .then_some((hello, user, auth))
    }

    /// Checks after JLS authentication, in `jls-tls` order (`handshake_server_tls13.go:158-286`,
    /// then `pickCertificate` `:494-512`).
    fn negotiate<'a>(
        &'a self,
        hello: ParsedClientHello<'a>,
        user: &Arc<str>,
        auth: &'a JlsAuth,
        transport: JlsTransport,
    ) -> Result<PreparedHello<'a>, AdmitReject> {
        if hello.renegotiation_info_non_empty {
            return Err(post_auth(
                ALERT_HANDSHAKE_FAILURE,
                "JLS: non-empty renegotiation_info",
            ));
        }
        if matches!(transport, JlsTransport::Quic)
            && hello.early_data
            && hello.psk_binder_ranges.is_empty()
        {
            return Err(post_auth(
                ALERT_ILLEGAL_PARAMETER,
                "JLS QUIC: early_data without pre_shared_key",
            ));
        }
        let suite = pick_suite(&hello.cipher_suites, aes_gcm_hardware()).ok_or(post_auth(
            ALERT_HANDSHAKE_FAILURE,
            "JLS: no cipher suite supported by both sides",
        ))?;
        let (group, client_share) = pick_group(&hello).ok_or(post_auth(
            ALERT_HANDSHAKE_FAILURE,
            "JLS: no key exchange supported by both sides",
        ))?;
        let client_share = client_share.ok_or(AdmitReject::Unauthenticated)?;
        let (server_share, shared_secret) = server_share(group, client_share)
            .map_err(|_| post_auth(ALERT_ILLEGAL_PARAMETER, "JLS: invalid client key share"))?;
        let alpn = negotiate_alpn(&self.alpn, &hello.alpn, transport).ok_or(post_auth(
            ALERT_NO_APPLICATION_PROTOCOL,
            "JLS: no matching application protocol",
        ))?;
        let peer_transport_params = match transport {
            JlsTransport::Tcp => &[][..],
            JlsTransport::Quic => {
                if hello.supported_versions.iter().any(|&v| v < TLS13) {
                    return Err(post_auth(
                        ALERT_PROTOCOL_VERSION,
                        "JLS QUIC: offered TLS version older than 1.3",
                    ));
                }
                hello.quic_transport_parameters.ok_or(post_auth(
                    ALERT_MISSING_EXTENSION,
                    "JLS QUIC: missing quic_transport_parameters",
                ))?
            }
        };
        if hello.signature_algorithms.is_empty() {
            return Err(post_auth(
                ALERT_MISSING_EXTENSION,
                "JLS: missing signature_algorithms",
            ));
        }
        if !hello.signature_algorithms.contains(&SIG_ECDSA_P256_SHA256) {
            return Err(post_auth(
                ALERT_HANDSHAKE_FAILURE,
                "JLS: no usable signature algorithm",
            ));
        }
        Ok(PreparedHello {
            user: user.clone(),
            auth,
            session_id: hello.session_id,
            suite,
            group,
            server_share,
            shared_secret,
            alpn,
            server_name_ack: hello.server_name.is_some(),
            psk_dhe_ke: hello.psk_dhe_ke,
            peer_transport_params,
        })
    }

    pub(super) fn cert(&self) -> &JlsCert {
        &self.cert
    }
}

/// Pure-Rust TCP JLS TLS 1.3 server (`mihomo/transport/jls/jls.go`, `metacubex/jls-tls`).
pub struct JlsServer {
    core: JlsCore,
    rate_limit_bps: u64,
}

impl JlsServer {
    pub fn new(options: JlsServerOptions, replays: Arc<JlsReplays>) -> io::Result<Self> {
        let core = JlsCore::new(
            options.users,
            options.server_name,
            options.alpn,
            options.cert_der,
            &options.cert_key,
            replays,
        )?;
        Ok(JlsServer {
            core,
            rate_limit_bps: options.rate_limit_bps,
        })
    }

    /// Runs a TCP JLS server handshake on `client`. Unauthenticated or pre-auth-failing
    /// clients receive zero bytes from Concord and are transparently relayed to the stream
    /// returned by `dial_dest` with `rate_limit_bps` applied.
    pub async fn serve<F, Fut>(
        &self,
        mut client: BoxStream,
        dial_dest: F,
    ) -> io::Result<ServeOutcome<JlsAccepted>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = io::Result<BoxStream>>,
    {
        let read = tokio::time::timeout(HANDSHAKE_TIMEOUT, read_client_hello(&mut client))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "JLS: ClientHello timed out"))??;

        let (message, recorded, rest) = match read {
            ReadHello::ClientHello {
                message,
                recorded,
                rest,
            } => (message, recorded, rest),
            ReadHello::NotHello { recorded } => {
                return self.fall_back(client, recorded, dial_dest).await;
            }
        };

        let Ok(prepared) = self.core.admit_and_prepare(&message, JlsTransport::Tcp) else {
            return self.fall_back(client, recorded, dial_dest).await;
        };

        let mut server_hello = build_server_hello(
            prepared.session_id,
            prepared.suite.id(),
            prepared.group,
            &prepared.server_share,
        )?;
        prepared.auth.seal_server_hello(&mut server_hello)?;

        let flight = ServerFlight::new(
            prepared.suite,
            &prepared.shared_secret,
            &message,
            &server_hello,
        );
        let mut server_key = flight.server_key()?;
        let client_key = flight.client_key()?;
        let ee =
            build_encrypted_extensions(prepared.alpn.as_deref(), None, prepared.server_name_ack)?;
        let cert = self.core.cert();
        let (messages, awaiting) = flight.messages(&ee, cert.der(), cert)?;
        let mut server_app_key = awaiting.server_application_key()?;

        let mut wire = handshake_record(&server_hello, "JLS: record too large")?;
        wire.extend_from_slice(&CHANGE_CIPHER_SPEC);
        for msg in &messages {
            wire.extend_from_slice(&server_key.seal(CT_HANDSHAKE, msg)?);
        }
        if prepared.psk_dhe_ke {
            let ticket = build_new_session_ticket(prepared.suite.hash().len())?;
            wire.extend_from_slice(&server_app_key.seal(CT_HANDSHAKE, &ticket)?);
        }
        client.write_all(&wire).await?;
        client.flush().await?;

        let due = FinishedDue {
            client_key,
            server_key: server_app_key,
            awaiting,
        };
        let finished =
            client_finished_direct(&mut client, rest, due, super::hello::MAX_USELESS).await?;
        let alpn = prepared.alpn.map(String::into_bytes);
        let stream = finished.into_stream(client, prepared.suite, prepared.group, alpn)?;
        Ok(ServeOutcome::Established(JlsAccepted {
            stream,
            user: prepared.user,
        }))
    }

    async fn fall_back<F, Fut>(
        &self,
        client: BoxStream,
        recorded: Vec<u8>,
        dial_dest: F,
    ) -> io::Result<ServeOutcome<JlsAccepted>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = io::Result<BoxStream>>,
    {
        let dest = dial_dest().await?;
        relay_fallback(client, dest, recorded, self.rate_limit_bps).await?;
        Ok(ServeOutcome::Relayed)
    }
}

fn is_aes_gcm_preferred(ciphers: &[u16]) -> bool {
    for &id in ciphers {
        if GO_KNOWN_SUITES.contains(&id) {
            return GO_AES_GCM_SUITES.contains(&id);
        }
    }
    false
}

/// `jls-tls` `handshake_server_tls13.go:183-196`: AES-GCM first only when this machine has
/// AES-GCM hardware and the client's first known suite is AES-GCM.
fn pick_suite(offered: &[u16], aes_gcm_hardware: bool) -> Option<Suite> {
    let order = if aes_gcm_hardware && is_aes_gcm_preferred(offered) {
        &SUITES_AES_FIRST
    } else {
        &SUITES_CHACHA_FIRST
    };
    order
        .iter()
        .find(|id| offered.contains(id))
        .and_then(|id| Suite::from_id(*id))
}

/// Group selection matching `jls-tls/handshake_server_tls13.go:210-246`: the ML-KEM hybrids
/// (`common.go:164-171` `isPQKeyExchange`) first, then groups with a client key share. `None`
/// means no shared group; a selected group without a client share would need a
/// HelloRetryRequest.
fn pick_group<'a>(hello: &ParsedClientHello<'a>) -> Option<(u16, Option<&'a [u8]>)> {
    let mut groups: Vec<u16> = DEFAULT_GROUPS
        .iter()
        .copied()
        .filter(|group| hello.supported_groups.contains(group))
        .collect();
    groups.sort_by_key(|group| usize::from(hello.key_share(*group).is_none()));
    groups.sort_by_key(|group| usize::from(hybrid(*group).is_none()));
    let selected = *groups.first()?;
    Some((selected, hello.key_share(selected)))
}
use crate::tls13::wire::{
    EXT_ALPN, EXT_KEY_SHARE, EXT_QUIC_TRANSPORT_PARAMETERS, EXT_SERVER_NAME,
    EXT_SUPPORTED_VERSIONS, TLS12, TLS13,
};

const fn post_auth(alert: u8, reason: &'static str) -> AdmitReject {
    AdmitReject::PostAuth { alert, reason }
}

/// ALPN negotiation matching `jls-tls/handshake_server.go:328-355`.
/// Under QUIC (RFC 9001 §8.1), an empty client ALPN list is rejected whenever the server
/// configures ALPN protocols, and the h2 server / http/1.1 client allowance (`:342-352`) is
/// TCP-only, where jls-tls also applies it to QUIC.
pub(super) fn negotiate_alpn(
    server: &[String],
    client: &[&[u8]],
    transport: JlsTransport,
) -> Option<Option<String>> {
    if server.is_empty() || client.is_empty() {
        if matches!(transport, JlsTransport::Quic) && !server.is_empty() {
            return None;
        }
        return Some(None);
    }
    let mut http11_fallback = false;
    for s in server {
        for &c in client {
            if s.as_bytes() == c {
                return Some(Some(s.clone()));
            }
            if s == "h2" && c == b"http/1.1" {
                http11_fallback = true;
            }
        }
    }
    (http11_fallback && matches!(transport, JlsTransport::Tcp)).then_some(None)
}

/// Builds a TLS 1.3 ServerHello with Go's exact extension order (`supported_versions`,
/// then `key_share`) and a zeroed 32-byte random ready for JLS sealing.
pub(super) fn build_server_hello(
    session_id: &[u8],
    cipher_suite: u16,
    group: u16,
    share: &[u8],
) -> io::Result<Vec<u8>> {
    let mut exts = Vec::new();
    exts.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
    put_len16(&mut exts, 2)?;
    exts.extend_from_slice(&TLS13.to_be_bytes());
    exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
    put_len16(&mut exts, 4 + share.len())?;
    exts.extend_from_slice(&group.to_be_bytes());
    put_len16(&mut exts, share.len())?;
    exts.extend_from_slice(share);

    let sid_len = u8::try_from(session_id.len()).map_err(|_| invalid_data("JLS: session id"))?;
    let mut body = Vec::with_capacity(2 + 32 + 1 + session_id.len() + 2 + 1 + 2 + exts.len());
    body.extend_from_slice(&TLS12.to_be_bytes());
    body.extend_from_slice(&[0u8; 32]);
    body.push(sid_len);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&cipher_suite.to_be_bytes());
    body.push(0);
    put_len16(&mut body, exts.len())?;
    body.extend_from_slice(&exts);

    let mut message = Vec::with_capacity(4 + body.len());
    message.push(HS_SERVER_HELLO);
    put_u24(&mut message, body.len());
    message.extend_from_slice(&body);
    Ok(message)
}

/// Builds EncryptedExtensions body in Go's exact order (`handshake_messages.go:1012-1053`):
/// ALPN (0x0010), optional `quic_transport_parameters` (0x0039), then empty `server_name` ack.
pub(super) fn build_encrypted_extensions(
    alpn: Option<&str>,
    quic_transport_params: Option<&[u8]>,
    server_name_ack: bool,
) -> io::Result<Vec<u8>> {
    let mut exts = Vec::new();
    if let Some(proto) = alpn
        && !proto.is_empty()
    {
        let proto_len =
            u8::try_from(proto.len()).map_err(|_| invalid_data("JLS: ALPN too long"))?;
        let mut entry = Vec::with_capacity(1 + proto.len());
        entry.push(proto_len);
        entry.extend_from_slice(proto.as_bytes());
        let mut list = Vec::with_capacity(2 + entry.len());
        put_len16(&mut list, entry.len())?;
        list.extend_from_slice(&entry);
        exts.extend_from_slice(&EXT_ALPN.to_be_bytes());
        put_len16(&mut exts, list.len())?;
        exts.extend_from_slice(&list);
    }
    if let Some(params) = quic_transport_params {
        exts.extend_from_slice(&EXT_QUIC_TRANSPORT_PARAMETERS.to_be_bytes());
        put_len16(&mut exts, params.len())?;
        exts.extend_from_slice(params);
    }
    if server_name_ack {
        exts.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
        exts.extend_from_slice(&[0, 0]);
    }
    Ok(exts)
}

/// Builds a TLS 1.3 NewSessionTicket matching `jls-tls` `handshake_server_tls13.go:999-1052`
/// and `ticket.go:112-177,329-355` (opaque encrypted ticket of exact Go wire length).
fn build_new_session_ticket(hash_len: usize) -> io::Result<Vec<u8>> {
    build_new_session_ticket_with_extra(hash_len, 0)
}

/// Builds a TLS 1.3 NewSessionTicket with `extra_bytes` of additional encrypted `SessionState`
/// `Extra` payload (used by QUIC JLS to match `jls-quic-go` `crypto_setup.go:381-383`).
pub(super) fn build_new_session_ticket_with_extra(
    hash_len: usize,
    extra_bytes: usize,
) -> io::Result<Vec<u8>> {
    let mut age_add = [0u8; 4];
    fill(&mut age_add).map_err(|_| invalid_data("JLS: random failed"))?;
    let mut label = vec![0u8; TICKET_BASE_LEN + hash_len + extra_bytes];
    fill(&mut label).map_err(|_| invalid_data("JLS: random failed"))?;

    let body_len = 4 + 4 + 1 + 2 + label.len() + 2;
    let mut message = Vec::with_capacity(4 + body_len);
    message.push(HS_NEW_SESSION_TICKET);
    put_u24(&mut message, body_len);
    message.extend_from_slice(&TICKET_LIFETIME_SECS.to_be_bytes());
    message.extend_from_slice(&age_add);
    message.push(0);
    put_len16(&mut message, label.len())?;
    message.extend_from_slice(&label);
    message.extend_from_slice(&[0, 0]);
    Ok(message)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rcgen::{
        CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256, SerialNumber,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;
    use crate::fingerprints::GROUP_X25519;
    use crate::tls13::schedule::{RecordKey, finished_verify_data, handshake_secrets};
    use crate::tls13::share::GROUP_SECP384R1_MLKEM1024;
    use crate::tls13::share::testing::client;
    use crate::tls13::wire::HS_FINISHED;
    use crate::{ClientFingerprint, TlsConnector, TlsOptions, TrustStore};

    fn p256_cert() -> (Vec<u8>, Vec<u8>) {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.serial_number = Some(SerialNumber::from(vec![1]));
        let cert = params.self_signed(&key).unwrap();
        (cert.der().to_vec(), key.serialize_der())
    }

    fn server_with(users: Vec<JlsAuth>, sni: &str, rate_limit_bps: u64) -> Arc<JlsServer> {
        let (cert_der, cert_key) = p256_cert();
        Arc::new(
            JlsServer::new(
                JlsServerOptions {
                    users,
                    server_name: sni.to_owned(),
                    alpn: vec!["h2".into(), "http/1.1".into()],
                    rate_limit_bps,
                    cert_der,
                    cert_key,
                },
                Arc::default(),
            )
            .unwrap(),
        )
    }

    #[tokio::test]
    async fn authenticated_client_completes_tls13_handshake_without_dialing_dest() {
        let auth = JlsAuth {
            username: "alice".into(),
            password: "secret".into(),
        };
        let server = server_with(vec![auth.clone()], "jls.test", 0);
        let (client_io, server_io) = duplex(1 << 16);

        let srv = tokio::spawn(async move {
            server
                .serve(Box::new(server_io), || async {
                    panic!("authenticated JLS client must never dial dest")
                })
                .await
        });

        let opts = TlsOptions {
            jls: Some(auth),
            alpn: vec!["h2".into(), "http/1.1".into()],
            client_fingerprint: Some(ClientFingerprint::Chrome),
            ..TlsOptions::default()
        };
        let connector = TlsConnector::new(opts, TrustStore::new(b"", Vec::new())).unwrap();
        let mut client = connector
            .connect(Box::new(client_io), "jls.test")
            .await
            .unwrap();

        let ServeOutcome::Established(mut accepted) = srv.await.unwrap().unwrap() else {
            panic!("expected established JLS connection");
        };
        assert_eq!(&*accepted.user, "alice");
        assert_eq!(accepted.stream.negotiated_alpn(), Some(b"h2".as_slice()));

        client.write_all(b"ping-jls").await.unwrap();
        client.flush().await.unwrap();
        let mut got = [0u8; 8];
        accepted.stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping-jls");

        accepted.stream.write_all(b"pong-jls").await.unwrap();
        accepted.stream.flush().await.unwrap();
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"pong-jls");
    }

    #[tokio::test]
    async fn stranger_and_wrong_sni_fall_back_with_zero_server_bytes() {
        let server = server_with(
            vec![JlsAuth {
                username: "alice".into(),
                password: "secret".into(),
            }],
            "jls.test",
            0,
        );

        // Non-TLS plaintext probe falls back immediately with exact prefix replayed.
        let (mut client_io, server_io) = duplex(1 << 16);
        let (dest_near, mut dest_far) = duplex(1 << 16);
        let srv = tokio::spawn({
            let server = server.clone();
            async move {
                server
                    .serve(Box::new(server_io), move || async move {
                        Ok(Box::new(dest_near) as BoxStream)
                    })
                    .await
            }
        });
        client_io
            .write_all(b"GET / HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        client_io.shutdown().await.unwrap();
        let mut req = Vec::new();
        dest_far.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"GET / HTTP/1.1\r\n\r\n");
        dest_far
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
            .await
            .unwrap();
        dest_far.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client_io.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"HTTP/1.1 200 OK\r\n\r\n");
        assert!(matches!(srv.await.unwrap(), Ok(ServeOutcome::Relayed)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_fallback_upload_error_releases_the_waiting_download() {
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

        struct FailedUpload(DuplexStream);

        impl AsyncRead for FailedUpload {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for FailedUpload {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            }

            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.0).poll_shutdown(cx)
            }
        }

        impl concord_common::Stream for FailedUpload {
            concord_common::stream_policy!(default: all);
        }

        let auth = JlsAuth {
            username: "alice".into(),
            password: "secret".into(),
        };
        let server = server_with(vec![auth], "jls.test", 0);
        let (mut client, incoming) = duplex(64);
        let (dest, mut far) = duplex(64);
        client.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();

        // dest stays open until it sees EOF from JLS. The old join would wait for dest first.
        let timeout = tokio::time::timeout(Duration::from_secs(1), async {
            let served = server.serve(Box::new(incoming), || async {
                Ok(Box::new(FailedUpload(dest)) as BoxStream)
            });
            let mut byte = [0];
            let (result, eof) = tokio::join!(served, far.read(&mut byte));
            assert_eq!(result.err().unwrap().kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(eof.unwrap(), 0);
        });
        timeout.await.unwrap();
        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn fallback_paces_upload_and_download_independently() {
        use tokio::time::{Instant, timeout};

        let auth = JlsAuth {
            username: "alice".into(),
            password: "secret".into(),
        };
        let server = server_with(vec![auth], "jls.test", 16_000);
        let (mut client, incoming) = duplex(1024);
        let (dest, mut far) = duplex(1024);
        let served = tokio::spawn(async move {
            server
                .serve(Box::new(incoming), || async {
                    Ok(Box::new(dest) as BoxStream)
                })
                .await
        });

        timeout(Duration::from_secs(3), async {
            // 400 B at 2,000 B/s, in 20 B bursts with only the first burst free.
            let mut got = [0; 400];
            let started = Instant::now();
            client.write_all(&[b'Q'; 400]).await.unwrap();
            far.read_exact(&mut got).await.unwrap();
            assert_eq!(got, [b'Q'; 400]);
            assert!(
                started.elapsed() >= Duration::from_millis(190),
                "upload was not paced"
            );
            client.shutdown().await.unwrap();
            assert_eq!(far.read(&mut [0]).await.unwrap(), 0);

            let started = Instant::now();
            far.write_all(&[b'R'; 400]).await.unwrap();
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(got, [b'R'; 400]);
            assert!(
                started.elapsed() >= Duration::from_millis(190),
                "download was not paced"
            );
            far.shutdown().await.unwrap();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        })
        .await
        .unwrap();
        assert!(matches!(served.await.unwrap(), Ok(ServeOutcome::Relayed)));
    }

    fn raw_client_hello(
        sni: &str,
        (group, share): (u16, &[u8]),
        sig_algs: &[u16],
        psk_dhe_ke: bool,
    ) -> Vec<u8> {
        let mut exts = Vec::new();
        let mut sni_list = vec![0u8];
        sni_list.extend_from_slice(&u16::try_from(sni.len()).unwrap().to_be_bytes());
        sni_list.extend_from_slice(sni.as_bytes());
        exts.extend_from_slice(&EXT_SERVER_NAME.to_be_bytes());
        exts.extend_from_slice(&u16::try_from(2 + sni_list.len()).unwrap().to_be_bytes());
        exts.extend_from_slice(&u16::try_from(sni_list.len()).unwrap().to_be_bytes());
        exts.extend_from_slice(&sni_list);
        exts.extend_from_slice(&10u16.to_be_bytes());
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&group.to_be_bytes());
        if !sig_algs.is_empty() {
            let list_len = sig_algs.len() * 2;
            exts.extend_from_slice(&13u16.to_be_bytes());
            exts.extend_from_slice(&u16::try_from(2 + list_len).unwrap().to_be_bytes());
            exts.extend_from_slice(&u16::try_from(list_len).unwrap().to_be_bytes());
            for &alg in sig_algs {
                exts.extend_from_slice(&alg.to_be_bytes());
            }
        }
        exts.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
        exts.extend_from_slice(&3u16.to_be_bytes());
        exts.push(2);
        exts.extend_from_slice(&TLS13.to_be_bytes());
        if psk_dhe_ke {
            exts.extend_from_slice(&45u16.to_be_bytes());
            exts.extend_from_slice(&2u16.to_be_bytes());
            exts.extend_from_slice(&[1, 1]);
        }
        let ks_entry = 4 + share.len();
        exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
        exts.extend_from_slice(&u16::try_from(2 + ks_entry).unwrap().to_be_bytes());
        exts.extend_from_slice(&u16::try_from(ks_entry).unwrap().to_be_bytes());
        exts.extend_from_slice(&group.to_be_bytes());
        exts.extend_from_slice(&u16::try_from(share.len()).unwrap().to_be_bytes());
        exts.extend_from_slice(share);

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&[0u8; 32]);
        body.push(32);
        body.extend_from_slice(&[0x33u8; 32]);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&exts);

        let mut msg = vec![1];
        put_u24(&mut msg, body.len());
        msg.extend_from_slice(&body);
        msg
    }

    async fn read_tls_record<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 5];
        r.read_exact(&mut hdr).await.unwrap();
        let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).await.unwrap();
        (hdr[0], body)
    }

    #[tokio::test(start_paused = true)]
    async fn client_hello_times_out_after_fifteen_seconds() {
        use std::time::Duration;

        let server = server_with(
            vec![JlsAuth {
                username: "alice".into(),
                password: "secret".into(),
            }],
            "jls.test",
            0,
        );
        let (mut client_io, server_io) = duplex(1024);
        let mut srv = tokio::spawn(async move {
            server
                .serve(Box::new(server_io), || async {
                    panic!("ClientHello timeout must not dial dest")
                })
                .await
        });
        client_io.write_all(&[CT_HANDSHAKE, 3]).await.unwrap();
        client_io.flush().await.unwrap();
        tokio::task::yield_now().await;
        let start = tokio::time::Instant::now();

        tokio::time::advance(HANDSHAKE_TIMEOUT - Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(!srv.is_finished(), "must not time out before 15 s");

        let err = tokio::time::timeout(Duration::from_secs(2), &mut srv)
            .await
            .expect("must time out at 15 s")
            .unwrap()
            .err()
            .expect("expected TimedOut");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), HANDSHAKE_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn client_finished_times_out_after_fifteen_seconds() {
        use std::time::Duration;

        use crate::tls13::finish::FINISHED_TIMEOUT;

        let auth = JlsAuth {
            username: "alice".into(),
            password: "secret".into(),
        };
        let server = server_with(vec![auth.clone()], "jls.test", 0);
        let key = aws_lc_rs::agreement::EphemeralPrivateKey::generate(
            &aws_lc_rs::agreement::X25519,
            &aws_lc_rs::rand::SystemRandom::new(),
        )
        .unwrap();
        let mut ch = raw_client_hello(
            "jls.test",
            (GROUP_X25519, key.compute_public_key().unwrap().as_ref()),
            &[SIG_ECDSA_P256_SHA256],
            true,
        );
        auth.seal(&mut ch).unwrap();
        let rec = handshake_record(&ch, "test ClientHello exceeds record size").unwrap();

        let (mut client_io, server_io) = duplex(1 << 16);
        let mut srv = tokio::spawn(async move {
            server
                .serve(Box::new(server_io), || async {
                    panic!("authenticated JLS client must not dial dest")
                })
                .await
        });
        client_io.write_all(&rec).await.unwrap();
        client_io.flush().await.unwrap();

        for _ in 0..7 {
            let _ = read_tls_record(&mut client_io).await;
        }
        let start = tokio::time::Instant::now();
        tokio::time::advance(FINISHED_TIMEOUT - Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(!srv.is_finished(), "must not time out before 15 s");

        let err = tokio::time::timeout(Duration::from_secs(2), &mut srv)
            .await
            .expect("must time out at 15 s")
            .unwrap()
            .err()
            .expect("expected TimedOut");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed(), FINISHED_TIMEOUT);
    }

    async fn assert_authenticates(server: &Arc<JlsServer>, auth: &JlsAuth, wire: &[u8]) {
        let (mut c, s) = duplex(1 << 16);
        let srv = tokio::spawn({
            let server = server.clone();
            async move {
                server
                    .serve(Box::new(s), || async {
                        panic!("authenticated hello must not dial dest")
                    })
                    .await
            }
        });
        c.write_all(wire).await.unwrap();
        let (kind, sh) = read_tls_record(&mut c).await;
        assert_eq!(kind, CT_HANDSHAKE);
        assert!(auth.verify(&sh).unwrap());
        drop(c);
        let _ = srv.await;
    }

    async fn assert_falls_back(server: &Arc<JlsServer>, wire: &[u8]) {
        let (mut c, s) = duplex(1 << 16);
        let (dn, mut df) = duplex(1 << 16);
        let srv = tokio::spawn({
            let server = server.clone();
            async move {
                server
                    .serve(
                        Box::new(s),
                        move || async move { Ok(Box::new(dn) as BoxStream) },
                    )
                    .await
            }
        });
        c.write_all(wire).await.unwrap();
        c.shutdown().await.unwrap();
        let mut got_at_dest = Vec::new();
        df.read_to_end(&mut got_at_dest).await.unwrap();
        assert_eq!(got_at_dest, wire);
        df.write_all(b"DEST-ONLY").await.unwrap();
        df.shutdown().await.unwrap();
        let mut got_at_client = Vec::new();
        c.read_to_end(&mut got_at_client).await.unwrap();
        assert_eq!(got_at_client, b"DEST-ONLY");
        assert!(matches!(srv.await.unwrap(), Ok(ServeOutcome::Relayed)));
    }

    #[tokio::test(start_paused = true)]
    async fn replayed_client_hello_falls_back_to_dest_and_reopens_after_eviction() {
        let auth = JlsAuth {
            username: "alice".into(),
            password: "secret".into(),
        };
        let (cert_der, cert_key) = p256_cert();
        let server = Arc::new(
            JlsServer::new(
                JlsServerOptions {
                    users: vec![auth.clone()],
                    server_name: "jls.test".into(),
                    alpn: vec!["h2".into(), "http/1.1".into()],
                    rate_limit_bps: 0,
                    cert_der,
                    cert_key,
                },
                Arc::new(JlsReplays::with_capacity(2)),
            )
            .unwrap(),
        );

        let make_ch = || {
            let key = aws_lc_rs::agreement::EphemeralPrivateKey::generate(
                &aws_lc_rs::agreement::X25519,
                &aws_lc_rs::rand::SystemRandom::new(),
            )
            .unwrap();
            let mut ch = raw_client_hello(
                "jls.test",
                (GROUP_X25519, key.compute_public_key().unwrap().as_ref()),
                &[SIG_ECDSA_P256_SHA256],
                false,
            );
            auth.seal(&mut ch).unwrap();
            handshake_record(&ch, "test ClientHello exceeds record size").unwrap()
        };

        let captured = make_ch();
        assert_authenticates(&server, &auth, &captured).await;
        for _ in 0..8 {
            assert_falls_back(&server, b"GET / HTTP/1.1\r\n\r\n").await;
        }
        assert_falls_back(&server, &captured).await;
        // Capacity-only filter does not expire by time.
        tokio::time::advance(std::time::Duration::from_secs(600)).await;
        assert_falls_back(&server, &captured).await;

        for _ in 0..2 {
            assert_authenticates(&server, &auth, &make_ch()).await;
        }
        assert_authenticates(&server, &auth, &captured).await;
    }

    #[tokio::test]
    async fn new_session_ticket_sent_with_psk_dhe_ke_and_omitted_without() {
        use crate::tls13::schedule::{
            CT_APPLICATION_DATA, RecordKey, application_secrets, finished_verify_data,
            handshake_secrets,
        };
        use crate::tls13::wire::{Cursor, HS_FINISHED};

        let auth = JlsAuth {
            username: "alice".into(),
            password: "secret".into(),
        };
        let server = server_with(vec![auth.clone()], "jls.test", 0);

        for offer_psk_dhe in [true, false] {
            let secret_key = aws_lc_rs::agreement::EphemeralPrivateKey::generate(
                &aws_lc_rs::agreement::X25519,
                &aws_lc_rs::rand::SystemRandom::new(),
            )
            .unwrap();
            let mut ch = raw_client_hello(
                "jls.test",
                (
                    GROUP_X25519,
                    secret_key.compute_public_key().unwrap().as_ref(),
                ),
                &[SIG_ECDSA_P256_SHA256],
                offer_psk_dhe,
            );
            auth.seal(&mut ch).unwrap();
            let ch_rec = handshake_record(&ch, "test ClientHello exceeds record size").unwrap();

            let (mut c, s) = duplex(1 << 16);
            let srv = tokio::spawn({
                let server = server.clone();
                async move {
                    let ServeOutcome::Established(mut accepted) = server
                        .serve(Box::new(s), || async { panic!("must not dial dest") })
                        .await
                        .unwrap()
                    else {
                        panic!("expected established JLS connection");
                    };
                    accepted.stream.write_all(b"app-ok").await.unwrap();
                    accepted.stream.flush().await.unwrap();
                }
            });

            c.write_all(&ch_rec).await.unwrap();
            let (kind, sh) = read_tls_record(&mut c).await;
            assert_eq!(kind, CT_HANDSHAKE);
            let mut sh_cur = Cursor::new(&sh);
            sh_cur.take(4 + 2 + 32).unwrap();
            let _ = sh_cur.vec8().unwrap();
            let suite = Suite::from_id(sh_cur.u16().unwrap()).unwrap();
            let _ = sh_cur.u8().unwrap();
            let mut exts = Cursor::new(sh_cur.vec16().unwrap());
            let mut srv_pub = Vec::new();
            while !exts.is_empty() {
                let k = exts.u16().unwrap();
                let mut b = Cursor::new(exts.vec16().unwrap());
                if k == EXT_KEY_SHARE {
                    let _ = b.u16().unwrap();
                    srv_pub = b.vec16().unwrap().to_vec();
                }
            }
            let shared = aws_lc_rs::agreement::agree_ephemeral(
                secret_key,
                aws_lc_rs::agreement::UnparsedPublicKey::new(
                    &aws_lc_rs::agreement::X25519,
                    &srv_pub,
                ),
                (),
                |k| Ok(k.to_vec()),
            )
            .unwrap();
            let mut transcript = [ch.as_slice(), sh.as_slice()].concat();
            let hs = handshake_secrets(suite.hash(), &shared, &transcript);
            let mut srv_hs_key = RecordKey::new(suite, &hs.server).unwrap();
            let mut cli_hs_key = RecordKey::new(suite, &hs.client).unwrap();

            let (ccs_kind, _) = read_tls_record(&mut c).await;
            assert_eq!(ccs_kind, CT_CHANGE_CIPHER_SPEC);
            for _ in 0..4 {
                let (rk, mut body) = read_tls_record(&mut c).await;
                assert_eq!(rk, CT_APPLICATION_DATA);
                let hdr = [rk, 3, 3, (body.len() >> 8) as u8, body.len() as u8];
                let (ik, ilen) = srv_hs_key.open_in_place(&hdr, &mut body).unwrap();
                assert_eq!(ik, CT_HANDSHAKE);
                transcript.extend_from_slice(&body[..ilen]);
            }

            let (_, srv_app_secret) = application_secrets(suite.hash(), &hs.master, &transcript);
            let mut srv_app_key = RecordKey::new(suite, &srv_app_secret).unwrap();

            if offer_psk_dhe {
                // 5th record must be NewSessionTicket encrypted with server app key (seq 0).
                let (rk, mut body) = read_tls_record(&mut c).await;
                assert_eq!(rk, CT_APPLICATION_DATA);
                assert_eq!(
                    body.len(),
                    4 + 13 + TICKET_BASE_LEN + suite.hash().len() + 1 + 16
                );
                let hdr = [rk, 3, 3, (body.len() >> 8) as u8, body.len() as u8];
                let (ik, ilen) = srv_app_key.open_in_place(&hdr, &mut body).unwrap();
                assert_eq!(ik, CT_HANDSHAKE);
                assert_eq!(body[0], HS_NEW_SESSION_TICKET);
                let mut nst = Cursor::new(&body[4..ilen]);
                assert_eq!(
                    u32::from_be_bytes(nst.take(4).unwrap().try_into().unwrap()),
                    TICKET_LIFETIME_SECS
                );
                let _age_add = nst.take(4).unwrap();
                assert!(nst.vec8().unwrap().is_empty());
                assert_eq!(
                    nst.vec16().unwrap().len(),
                    TICKET_BASE_LEN + suite.hash().len()
                );
                assert!(nst.vec16().unwrap().is_empty());
            }

            // Send Client Finished and verify server's application data decrypts at the right seq.
            let verify_data = finished_verify_data(suite.hash(), &hs.client, &transcript);
            let mut cfin = vec![HS_FINISHED];
            put_u24(&mut cfin, verify_data.len());
            cfin.extend_from_slice(&verify_data);
            c.write_all(&cli_hs_key.seal(CT_HANDSHAKE, &cfin).unwrap())
                .await
                .unwrap();
            c.flush().await.unwrap();

            let (rk, mut app_body) = read_tls_record(&mut c).await;
            assert_eq!(rk, CT_APPLICATION_DATA);
            let hdr = [rk, 3, 3, (app_body.len() >> 8) as u8, app_body.len() as u8];
            let (ik, ilen) = srv_app_key.open_in_place(&hdr, &mut app_body).unwrap();
            assert_eq!(ik, CT_APPLICATION_DATA);
            assert_eq!(&app_body[..ilen], b"app-ok");
            srv.await.unwrap();
        }
    }

    #[tokio::test]
    async fn tcp_handshake_over_secp384r1_mlkem1024_completes_and_falls_back_once_unsealed() {
        let auth = JlsAuth {
            username: "alice".into(),
            password: "secret".into(),
        };
        let server = server_with(vec![auth.clone()], "jls.test", 0);
        let group = GROUP_SECP384R1_MLKEM1024;
        let (share, complete) = client(group);
        let mut ch = raw_client_hello("jls.test", (group, &share), &[SIG_ECDSA_P256_SHA256], false);
        auth.seal(&mut ch).unwrap();
        let wire = handshake_record(&ch, "test ClientHello exceeds record size").unwrap();

        let mut unsealed = wire.clone();
        unsealed[5 + 6] ^= 1;
        assert_falls_back(&server, &unsealed).await;

        let (mut c, s) = duplex(1 << 16);
        let srv = tokio::spawn(async move {
            server
                .serve(Box::new(s), || async { panic!("must not dial dest") })
                .await
        });
        c.write_all(&wire).await.unwrap();
        let (kind, sh) = read_tls_record(&mut c).await;
        assert_eq!(kind, CT_HANDSHAKE);
        let (head, server_share) = sh.split_at(sh.len() - (97 + 1568));
        assert_eq!(head[head.len() - 4..head.len() - 2], group.to_be_bytes());
        let suite = Suite::Aes128Gcm;
        let mut transcript = [&ch[..], &sh[..]].concat();
        let secrets = handshake_secrets(suite.hash(), &complete(server_share), &transcript);
        assert_eq!(read_tls_record(&mut c).await.0, CT_CHANGE_CIPHER_SPEC);
        let mut server_key = RecordKey::new(suite, &secrets.server).unwrap();
        for _ in 0..4 {
            let (kind, mut body) = read_tls_record(&mut c).await;
            let len = u16::try_from(body.len()).unwrap().to_be_bytes();
            let header = [kind, 3, 3, len[0], len[1]];
            let (inner, plain) = server_key.open_in_place(&header, &mut body).unwrap();
            assert_eq!(inner, CT_HANDSHAKE);
            transcript.extend_from_slice(&body[..plain]);
        }
        let verify_data = finished_verify_data(suite.hash(), &secrets.client, &transcript);
        let mut client_fin = vec![HS_FINISHED];
        put_u24(&mut client_fin, verify_data.len());
        client_fin.extend_from_slice(&verify_data);
        let mut client_key = RecordKey::new(suite, &secrets.client).unwrap();
        c.write_all(&client_key.seal(CT_HANDSHAKE, &client_fin).unwrap())
            .await
            .unwrap();
        let ServeOutcome::Established(accepted) = srv.await.unwrap().unwrap() else {
            panic!("expected established JLS connection");
        };
        assert_eq!(accepted.stream.key_exchange_group(), group);
    }

    #[tokio::test]
    async fn missing_ecdsa_p256_sigalg_falls_back_to_dest() {
        let auth = JlsAuth {
            username: "alice".into(),
            password: "secret".into(),
        };
        let server = server_with(vec![auth.clone()], "jls.test", 0);
        let key = aws_lc_rs::agreement::EphemeralPrivateKey::generate(
            &aws_lc_rs::agreement::X25519,
            &aws_lc_rs::rand::SystemRandom::new(),
        )
        .unwrap();
        // Only offer Ed25519 (0x0807), omitting ecdsa_secp256r1_sha256 (0x0403).
        let mut ch = raw_client_hello(
            "jls.test",
            (GROUP_X25519, key.compute_public_key().unwrap().as_ref()),
            &[0x0807],
            true,
        );
        auth.seal(&mut ch).unwrap();
        let wire = handshake_record(&ch, "test ClientHello exceeds record size").unwrap();

        let (mut c, s) = duplex(1 << 16);
        let (dn, mut df) = duplex(1 << 16);
        let srv = tokio::spawn(async move {
            server
                .serve(
                    Box::new(s),
                    move || async move { Ok(Box::new(dn) as BoxStream) },
                )
                .await
        });
        c.write_all(&wire).await.unwrap();
        c.shutdown().await.unwrap();
        let mut got = Vec::new();
        df.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, wire);
        drop(df);
        assert!(matches!(srv.await.unwrap(), Ok(ServeOutcome::Relayed)));
    }

    #[test]
    fn suite_preference_recognizes_all_go_known_suites() {
        // 0xc027 (TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256) is a known non-AES-GCM Go suite:
        // when offered first, Go prefers ChaCha20-Poly1305 (0x1303) over AES-GCM.
        assert_eq!(
            pick_suite(&[0xc027, 0x1301, 0x1303], true).unwrap().id(),
            0x1303
        );
        assert_eq!(
            pick_suite(&[0x1301, 0xc027, 0x1303], true).unwrap().id(),
            0x1301
        );
    }

    /// `jls-tls` `handshake_server_test.go:1944-2010` `TestAESCipherReorderingTLS13`.
    #[test]
    fn suite_order_matches_go_aes_reordering() {
        const AES: u16 = 0x1301;
        const CHACHA: u16 = 0x1303;
        const GREASE: u16 = 0x0a0a;
        const GO_ECDHE_ECDSA_RC4: u16 = 0xc007;
        const UNKNOWN_0007: u16 = 0x0007;
        const RSA_AES_128_GCM: u16 = 0x009c;
        const RSA_AES_256_GCM: u16 = 0x009d;
        for (offered, hardware, want) in [
            (&[CHACHA, AES][..], true, CHACHA),
            (&[CHACHA, AES], false, CHACHA),
            (&[AES, CHACHA], false, CHACHA),
            (&[GREASE, AES, CHACHA], false, CHACHA),
            (&[AES, CHACHA], true, AES),
            (&[GREASE, AES, CHACHA], true, AES),
            (&[GO_ECDHE_ECDSA_RC4, AES, CHACHA], true, CHACHA),
            (&[UNKNOWN_0007, AES, CHACHA], true, AES),
            (&[RSA_AES_128_GCM, AES, CHACHA], true, CHACHA),
            (&[RSA_AES_256_GCM, AES, CHACHA], true, CHACHA),
        ] {
            let got = pick_suite(offered, hardware).unwrap().id();
            assert_eq!(got, want, "{offered:x?} hardware={hardware}");
        }
    }

    /// `jls-tls` `handshake_server.go:342-352` lets an http/1.1 client reach an h2-only server
    /// without ALPN; RFC 9001 §8.1 requires QUIC to close instead.
    #[test]
    fn http11_client_reaches_h2_server_without_alpn_on_tcp_only() {
        let server = ["h2".to_owned()];
        let client = [b"http/1.1".as_slice()];
        assert_eq!(
            negotiate_alpn(&server, &client, JlsTransport::Tcp),
            Some(None)
        );
        assert_eq!(negotiate_alpn(&server, &client, JlsTransport::Quic), None);
    }
}
