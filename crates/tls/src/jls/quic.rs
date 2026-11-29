//! Transport-agnostic QUIC TLS 1.3 server handshake for JLS (`metacubex/jls-tls 67adc0e2f796`,
//! RFC 9001). Produces ServerHello, encrypted-level handshake messages, and Handshake/1-RTT
//! traffic secrets from raw QUIC `CRYPTO` frame bytes without depending on `quinn-proto`.

use std::io;
use std::sync::Arc;

use super::JlsAuth;
use super::cert::JlsCert;
use super::hello::ParsedClientHello;
use super::replay::JlsReplays;
use super::server::{
    SIG_ECDSA_P256_SHA256, build_encrypted_extensions, build_new_session_ticket_with_extra,
    build_server_hello, negotiate_alpn, pick_group, pick_suite,
};
use crate::error::invalid_data;
use crate::tls13::flight::{AwaitingFinished, ServerFlight};
use crate::tls13::schedule::{Suite, expand_label, prk_from_secret};
use crate::tls13::share::server_share;
use crate::tls13::wire::{HS_FINISHED, MAX_HANDSHAKE};

const HS_CLIENT_HELLO: u8 = 1;

/// Configuration for [`JlsQuicServer`].
pub struct JlsQuicOptions {
    pub users: Vec<JlsAuth>,
    pub server_name: String,
    pub alpn: Vec<String>,
    pub cert_der: Vec<u8>,
    pub cert_key: Vec<u8>,
}

/// TLS 1.3 cipher suite negotiated for a QUIC JLS connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JlsQuicSuite {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl JlsQuicSuite {
    fn from_tls(suite: Suite) -> Self {
        match suite {
            Suite::Aes128Gcm => Self::Aes128Gcm,
            Suite::Aes256Gcm => Self::Aes256Gcm,
            Suite::ChaCha20Poly1305 => Self::ChaCha20Poly1305,
        }
    }

    fn to_tls(self) -> Suite {
        match self {
            Self::Aes128Gcm => Suite::Aes128Gcm,
            Self::Aes256Gcm => Suite::Aes256Gcm,
            Self::ChaCha20Poly1305 => Suite::ChaCha20Poly1305,
        }
    }

    pub fn key_len(self) -> usize {
        self.to_tls().key_len()
    }

    pub fn aead_algorithm(self) -> &'static aws_lc_rs::aead::Algorithm {
        self.to_tls().algorithm()
    }

    /// Expands a QUIC traffic secret using RFC 9001 §5.1 HKDF-Expand-Label (`"tls13 " + label`).
    pub fn expand_quic_label(self, secret: &[u8], label: &str, len: usize) -> Vec<u8> {
        let prk = prk_from_secret(self.to_tls().hash(), secret);
        expand_label(&prk, label, &[], len)
    }

    /// Ratchets a 1-RTT traffic secret for QUIC key update (RFC 9001 §6 `"quic ku"`).
    pub fn next_secret(self, secret: &[u8]) -> Vec<u8> {
        let hash = self.to_tls().hash();
        let prk = prk_from_secret(hash, secret);
        expand_label(&prk, "quic ku", &[], hash.len())
    }
}

/// Why a QUIC JLS handshake step failed.
#[derive(Debug, thiserror::Error)]
pub enum JlsQuicError {
    /// ClientHello did not authenticate for JLS (stranger, wrong user/SNI, non-TLS13,
    /// missing QUIC transport parameters, or HRR required): emit zero bytes and fall back.
    #[error("JLS QUIC client did not authenticate")]
    Unauthenticated,
    /// Post-authentication TLS 1.3 handshake error (e.g. invalid Client Finished).
    #[error("JLS QUIC protocol error: {0}")]
    Protocol(String),
}

/// Server flight and traffic secrets produced once a QUIC JLS ClientHello authenticates.
pub struct JlsQuicFlight {
    pub user: Arc<str>,
    pub alpn: Option<Vec<u8>>,
    pub peer_transport_params: Vec<u8>,
    pub suite: JlsQuicSuite,
    /// JLS-sealed ServerHello handshake message (sent at QUIC Initial encryption level).
    pub server_hello: Vec<u8>,
    /// Concatenated EncryptedExtensions, Certificate, CertificateVerify, and Server Finished
    /// (sent at QUIC Handshake encryption level).
    pub handshake_flight: Vec<u8>,
    pub client_handshake_secret: Vec<u8>,
    pub server_handshake_secret: Vec<u8>,
    pub client_app_secret: Vec<u8>,
    pub server_app_secret: Vec<u8>,
}

/// Immutable QUIC JLS TLS 1.3 server configuration shared across connections.
pub struct JlsQuicServer {
    users: Vec<(Arc<str>, JlsAuth)>,
    server_name: String,
    alpn: Vec<String>,
    cert: JlsCert,
    replays: Arc<JlsReplays>,
}

impl JlsQuicServer {
    pub fn new(options: JlsQuicOptions, replays: Arc<JlsReplays>) -> io::Result<Arc<Self>> {
        if options.users.is_empty() {
            return Err(invalid_data("JLS QUIC: at least one user is required"));
        }
        let cert = JlsCert::new(options.cert_der, &options.cert_key)?;
        let users = options
            .users
            .into_iter()
            .map(|auth| (Arc::<str>::from(auth.username.as_str()), auth))
            .collect();
        Ok(Arc::new(Self {
            users,
            server_name: options.server_name,
            alpn: options.alpn,
            cert,
            replays,
        }))
    }

    pub fn start_handshake(self: &Arc<Self>, server_transport_params: Vec<u8>) -> JlsQuicHandshake {
        JlsQuicHandshake {
            server: self.clone(),
            ticket_extra_entry_len: 0,
            state: State::AwaitClientHello {
                buf: Vec::new(),
                server_tp: server_transport_params,
            },
        }
    }

    fn process_client_hello(
        &self,
        message: &[u8],
        server_tp: &[u8],
    ) -> Result<(JlsQuicFlight, AwaitingFinished), JlsQuicError> {
        let hello = ParsedClientHello::parse(message).ok_or(JlsQuicError::Unauthenticated)?;
        if !hello.offers_tls13()
            || hello.compression_methods != [0]
            || hello.renegotiation_info_non_empty
        {
            return Err(JlsQuicError::Unauthenticated);
        }
        let peer_tp = hello
            .quic_transport_parameters
            .ok_or(JlsQuicError::Unauthenticated)?;
        if !self.server_name.is_empty() && hello.server_name.as_deref() != Some(&self.server_name) {
            return Err(JlsQuicError::Unauthenticated);
        }
        let (user, auth) = self
            .users
            .iter()
            .find(|(_, auth)| {
                auth.verify_client_hello(message, &hello.psk_binder_ranges)
                    .unwrap_or(false)
            })
            .ok_or(JlsQuicError::Unauthenticated)?;
        if !hello.signature_algorithms.contains(&SIG_ECDSA_P256_SHA256) {
            return Err(JlsQuicError::Unauthenticated);
        }
        let suite = pick_suite(&hello.cipher_suites).ok_or(JlsQuicError::Unauthenticated)?;
        let (group, client_share) = pick_group(&hello).ok_or(JlsQuicError::Unauthenticated)?;
        let alpn = negotiate_alpn(&self.alpn, &hello.alpn).ok_or(JlsQuicError::Unauthenticated)?;

        if !self.replays.record_authenticated(hello.random) {
            return Err(JlsQuicError::Unauthenticated);
        }
        let (share, shared) =
            server_share(group, client_share).map_err(|_| JlsQuicError::Unauthenticated)?;
        let mut server_hello = build_server_hello(hello.session_id, suite.id(), group, &share)
            .map_err(|e| JlsQuicError::Protocol(e.to_string()))?;
        auth.seal_server_hello(&mut server_hello)
            .map_err(|e| JlsQuicError::Protocol(e.to_string()))?;

        let flight = ServerFlight::new(suite, &shared, message, &server_hello);
        let (client_hs, server_hs) = {
            let (c, s) = flight.handshake_secrets();
            (c.to_vec(), s.to_vec())
        };
        let ee = build_encrypted_extensions(
            alpn.as_deref(),
            Some(server_tp),
            hello.server_name.is_some(),
        )
        .map_err(|e| JlsQuicError::Protocol(e.to_string()))?;
        let (messages, awaiting) = flight
            .messages(&ee, self.cert.der(), &self.cert)
            .map_err(|e| JlsQuicError::Protocol(e.to_string()))?;
        let app = awaiting.application_secrets();
        let mut handshake_flight = Vec::new();
        for msg in messages {
            handshake_flight.extend_from_slice(&msg);
        }

        let out = JlsQuicFlight {
            user: user.clone(),
            alpn: alpn.map(String::into_bytes),
            peer_transport_params: peer_tp.to_vec(),
            suite: JlsQuicSuite::from_tls(suite),
            server_hello,
            handshake_flight,
            client_handshake_secret: client_hs,
            server_handshake_secret: server_hs,
            client_app_secret: app.client,
            server_app_secret: app.server,
        };
        Ok((out, awaiting))
    }
}

enum State {
    AwaitClientHello {
        buf: Vec<u8>,
        server_tp: Vec<u8>,
    },
    AwaitClientFinished {
        awaiting: AwaitingFinished,
        hash_len: usize,
        buf: Vec<u8>,
    },
    Established {
        pending_ticket: Option<Vec<u8>>,
    },
    Failed,
}

/// Per-connection QUIC JLS TLS 1.3 handshake state machine.
pub struct JlsQuicHandshake {
    server: Arc<JlsQuicServer>,
    ticket_extra_entry_len: usize,
    state: State,
}

impl JlsQuicHandshake {
    /// Sets the byte length of the single `SessionState.Extra` entry carried in the
    /// post-handshake QUIC `NewSessionTicket` (`jls-quic-go` `crypto_setup.go:381-383`).
    pub fn with_ticket_extra(mut self, extra_entry_len: usize) -> Self {
        self.ticket_extra_entry_len = extra_entry_len;
        self
    }

    pub fn is_handshaking(&self) -> bool {
        !matches!(self.state, State::Established { .. })
    }

    /// Takes the post-handshake 1-RTT `NewSessionTicket` produced once Client Finished
    /// confirms the handshake (`jls-quic-go` `connection.go:1006-1016`).
    pub fn take_post_handshake_ticket(&mut self) -> Option<Vec<u8>> {
        match &mut self.state {
            State::Established { pending_ticket } => pending_ticket.take(),
            _ => None,
        }
    }

    /// Feeds raw TLS handshake bytes from QUIC `CRYPTO` frames.
    /// Returns `Ok(Some(flight))` once the ClientHello authenticates, `Ok(None)` when waiting
    /// for more bytes or once Client Finished completes the handshake.
    pub fn read_handshake(&mut self, data: &[u8]) -> Result<Option<JlsQuicFlight>, JlsQuicError> {
        let state = std::mem::replace(&mut self.state, State::Failed);
        match state {
            State::AwaitClientHello { mut buf, server_tp } => {
                if buf.len().saturating_add(data.len()) > MAX_HANDSHAKE + 4 {
                    return Err(JlsQuicError::Unauthenticated);
                }
                buf.extend_from_slice(data);
                let Some(total) = next_message_len(&buf, HS_CLIENT_HELLO)
                    .map_err(|()| JlsQuicError::Unauthenticated)?
                else {
                    self.state = State::AwaitClientHello { buf, server_tp };
                    return Ok(None);
                };
                if buf.len() != total {
                    return Err(JlsQuicError::Unauthenticated);
                }
                let (flight, awaiting) = self.server.process_client_hello(&buf, &server_tp)?;
                let hash_len = flight.suite.to_tls().hash().len();
                self.state = State::AwaitClientFinished {
                    awaiting,
                    hash_len,
                    buf: Vec::new(),
                };
                Ok(Some(flight))
            }
            State::AwaitClientFinished {
                awaiting,
                hash_len,
                mut buf,
            } => {
                if buf.len().saturating_add(data.len()) > MAX_HANDSHAKE + 4 {
                    return Err(JlsQuicError::Protocol("ClientFinished too large".into()));
                }
                buf.extend_from_slice(data);
                let Some(total) = next_message_len(&buf, HS_FINISHED)
                    .map_err(|()| JlsQuicError::Protocol("unexpected handshake message".into()))?
                else {
                    self.state = State::AwaitClientFinished {
                        awaiting,
                        hash_len,
                        buf,
                    };
                    return Ok(None);
                };
                if buf.len() != total {
                    return Err(JlsQuicError::Protocol(
                        "trailing bytes after ClientFinished".into(),
                    ));
                }
                awaiting
                    .client_finished(&buf)
                    .map_err(|e| JlsQuicError::Protocol(e.to_string()))?;
                let extra_bytes = if self.ticket_extra_entry_len > 0 {
                    3 + self.ticket_extra_entry_len
                } else {
                    0
                };
                let ticket = build_new_session_ticket_with_extra(hash_len, extra_bytes)
                    .map_err(|e| JlsQuicError::Protocol(e.to_string()))?;
                self.state = State::Established {
                    pending_ticket: Some(ticket),
                };
                Ok(None)
            }
            State::Established { pending_ticket } => {
                self.state = State::Established { pending_ticket };
                if data.is_empty() {
                    Ok(None)
                } else {
                    Err(JlsQuicError::Protocol(
                        "unexpected post-handshake CRYPTO data".into(),
                    ))
                }
            }
            State::Failed => Err(JlsQuicError::Protocol("handshake already failed".into())),
        }
    }
}

/// Checks the 4-byte TLS handshake header at the start of `buf`:
/// - `Ok(None)` if fewer than `4 + body_len` bytes are buffered yet
/// - `Ok(Some(4 + body_len))` if a full message of `expected_kind` is present
/// - `Err(())` if the kind does not match or body length exceeds `MAX_HANDSHAKE`.
fn next_message_len(buf: &[u8], expected_kind: u8) -> Result<Option<usize>, ()> {
    let Some(&[kind, a, b, c]) = buf.first_chunk::<4>() else {
        return Ok(None);
    };
    if kind != expected_kind {
        return Err(());
    }
    let body_len = (usize::from(a) << 16) | (usize::from(b) << 8) | usize::from(c);
    if body_len > MAX_HANDSHAKE {
        return Err(());
    }
    let total = 4 + body_len;
    if buf.len() < total {
        Ok(None)
    } else {
        Ok(Some(total))
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
    use aws_lc_rs::rand::SystemRandom;
    use rcgen::{
        CertificateParams, DistinguishedName, KeyPair, PKCS_ECDSA_P256_SHA256, SerialNumber,
    };

    use super::*;
    use crate::tls13::schedule::{finished_verify_data, handshake_secrets};
    use crate::tls13::wire::put_u24;

    fn test_server(users: Vec<JlsAuth>, sni: &str) -> Arc<JlsQuicServer> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.serial_number = Some(SerialNumber::from(vec![1]));
        let cert = params.self_signed(&key).unwrap();
        JlsQuicServer::new(
            JlsQuicOptions {
                users,
                server_name: sni.to_owned(),
                alpn: vec!["h3".into()],
                cert_der: cert.der().to_vec(),
                cert_key: key.serialize_der(),
            },
            Arc::default(),
        )
        .unwrap()
    }

    fn build_quic_client_hello(
        sni: &str,
        x25519_pub: &[u8],
        quic_tp: Option<&[u8]>,
        tls13: bool,
    ) -> Vec<u8> {
        let mut exts = Vec::new();
        // SNI (0x0000)
        if !sni.is_empty() {
            let mut list = vec![0u8];
            list.extend_from_slice(&(sni.len() as u16).to_be_bytes());
            list.extend_from_slice(sni.as_bytes());
            exts.extend_from_slice(&0u16.to_be_bytes());
            exts.extend_from_slice(&((2 + list.len()) as u16).to_be_bytes());
            exts.extend_from_slice(&(list.len() as u16).to_be_bytes());
            exts.extend_from_slice(&list);
        }
        // supported_groups (0x000a): X25519
        exts.extend_from_slice(&10u16.to_be_bytes());
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&0x001du16.to_be_bytes());
        // signature_algorithms (0x000d): ecdsa_secp256r1_sha256
        exts.extend_from_slice(&13u16.to_be_bytes());
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&SIG_ECDSA_P256_SHA256.to_be_bytes());
        // ALPN (0x0010): h3
        exts.extend_from_slice(&16u16.to_be_bytes());
        exts.extend_from_slice(&5u16.to_be_bytes());
        exts.extend_from_slice(&3u16.to_be_bytes());
        exts.push(2);
        exts.extend_from_slice(b"h3");
        // supported_versions (0x002b)
        if tls13 {
            exts.extend_from_slice(&43u16.to_be_bytes());
            exts.extend_from_slice(&3u16.to_be_bytes());
            exts.push(2);
            exts.extend_from_slice(&0x0304u16.to_be_bytes());
        }
        // key_share (0x0033)
        let entry_len = 4 + x25519_pub.len();
        exts.extend_from_slice(&51u16.to_be_bytes());
        exts.extend_from_slice(&((2 + entry_len) as u16).to_be_bytes());
        exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
        exts.extend_from_slice(&0x001du16.to_be_bytes());
        exts.extend_from_slice(&(x25519_pub.len() as u16).to_be_bytes());
        exts.extend_from_slice(x25519_pub);
        // quic_transport_parameters (0x0039)
        if let Some(tp) = quic_tp {
            exts.extend_from_slice(&0x0039u16.to_be_bytes());
            exts.extend_from_slice(&(tp.len() as u16).to_be_bytes());
            exts.extend_from_slice(tp);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&[0u8; 32]);
        body.push(0); // empty legacy session id in QUIC
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut msg = vec![HS_CLIENT_HELLO];
        put_u24(&mut msg, body.len());
        msg.extend_from_slice(&body);
        msg
    }

    #[tokio::test]
    async fn quic_jls_handshake_completes_including_fragmented_hello_and_key_update() {
        let auth = JlsAuth {
            username: "alice".into(),
            password: "secret".into(),
        };
        let server = test_server(vec![auth.clone()], "sq.test");
        let client_sk = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
        let client_pub = client_sk.compute_public_key().unwrap();
        let mut ch =
            build_quic_client_hello("sq.test", client_pub.as_ref(), Some(b"\x01\x02"), true);
        auth.seal(&mut ch).unwrap();

        let mut hs = server
            .start_handshake(b"\x03\x04\x05".to_vec())
            .with_ticket_extra(48);
        assert!(hs.is_handshaking());
        assert!(hs.take_post_handshake_ticket().is_none());
        assert!(hs.read_handshake(&ch[..7]).unwrap().is_none());
        assert!(hs.read_handshake(&ch[7..25]).unwrap().is_none());
        let flight = hs.read_handshake(&ch[25..]).unwrap().unwrap();
        assert_eq!(&*flight.user, "alice");
        assert_eq!(flight.alpn.as_deref(), Some(b"h3".as_slice()));
        assert_eq!(flight.peer_transport_params, b"\x01\x02");
        assert_eq!(flight.suite, JlsQuicSuite::Aes128Gcm);
        assert!(auth.verify(&flight.server_hello).unwrap());

        // Extract server X25519 share from ServerHello and derive client Finished.
        let server_pub = &flight.server_hello[flight.server_hello.len() - 32..];
        let shared = agree_ephemeral(
            client_sk,
            UnparsedPublicKey::new(&X25519, server_pub),
            (),
            |k| Ok(k.to_vec()),
        )
        .unwrap();
        let mut transcript = Vec::new();
        transcript.extend_from_slice(&ch);
        transcript.extend_from_slice(&flight.server_hello);
        let hs_sec = handshake_secrets(flight.suite.to_tls().hash(), &shared, &transcript);
        assert_eq!(hs_sec.client, flight.client_handshake_secret);
        assert_eq!(hs_sec.server, flight.server_handshake_secret);
        transcript.extend_from_slice(&flight.handshake_flight);
        let verify_data =
            finished_verify_data(flight.suite.to_tls().hash(), &hs_sec.client, &transcript);
        let mut client_fin = vec![HS_FINISHED];
        put_u24(&mut client_fin, verify_data.len());
        client_fin.extend_from_slice(&verify_data);

        assert!(hs.read_handshake(&client_fin).unwrap().is_none());
        assert!(!hs.is_handshaking());
        let nst = hs
            .take_post_handshake_ticket()
            .expect("post-handshake NewSessionTicket emitted after ClientFinished");
        assert!(hs.take_post_handshake_ticket().is_none());
        // HS_NEW_SESSION_TICKET (4), 7d lifetime, 0-byte nonce, label = 73 + 32 + (3 + 48) = 156, empty exts.
        assert_eq!(nst[0], 4);
        assert_eq!(
            u32::from_be_bytes([nst[4], nst[5], nst[6], nst[7]]),
            7 * 24 * 3600
        );
        assert_eq!(nst[12], 0);
        let label_len = usize::from(u16::from_be_bytes([nst[13], nst[14]]));
        assert_eq!(label_len, 73 + 32 + 3 + 48);
        assert_eq!(&nst[15 + label_len..], &[0, 0]);

        let next = flight.suite.next_secret(&flight.server_app_secret);
        assert_eq!(next.len(), flight.server_app_secret.len());
        assert_ne!(next, flight.server_app_secret);

        // Replaying the same ClientHello random is rejected without emitting a flight.
        assert!(matches!(
            server
                .start_handshake(b"\x03\x04\x05".to_vec())
                .read_handshake(&ch),
            Err(JlsQuicError::Unauthenticated)
        ));
    }

    #[tokio::test]
    async fn unauthenticated_clients_are_rejected_without_protocol_alert() {
        let auth = JlsAuth {
            username: "alice".into(),
            password: "secret".into(),
        };
        let wrong = JlsAuth {
            username: "eve".into(),
            password: "wrong".into(),
        };
        let server = test_server(vec![auth.clone()], "sq.test");
        let client_sk = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).unwrap();
        let pub_bytes = client_sk.compute_public_key().unwrap();

        // Wrong user
        let mut ch_wrong =
            build_quic_client_hello("sq.test", pub_bytes.as_ref(), Some(b"\x01"), true);
        wrong.seal(&mut ch_wrong).unwrap();
        assert!(matches!(
            server.start_handshake(Vec::new()).read_handshake(&ch_wrong),
            Err(JlsQuicError::Unauthenticated)
        ));

        // Wrong SNI
        let mut ch_sni =
            build_quic_client_hello("other.test", pub_bytes.as_ref(), Some(b"\x01"), true);
        auth.seal(&mut ch_sni).unwrap();
        assert!(matches!(
            server.start_handshake(Vec::new()).read_handshake(&ch_sni),
            Err(JlsQuicError::Unauthenticated)
        ));

        // Missing quic_transport_parameters
        let mut ch_notp = build_quic_client_hello("sq.test", pub_bytes.as_ref(), None, true);
        auth.seal(&mut ch_notp).unwrap();
        assert!(matches!(
            server.start_handshake(Vec::new()).read_handshake(&ch_notp),
            Err(JlsQuicError::Unauthenticated)
        ));

        // Non-JLS TLS 1.3 stranger
        let ch_stranger =
            build_quic_client_hello("sq.test", pub_bytes.as_ref(), Some(b"\x01"), true);
        assert!(matches!(
            server
                .start_handshake(Vec::new())
                .read_handshake(&ch_stranger),
            Err(JlsQuicError::Unauthenticated)
        ));

        // Fragmented ClientHello exceeding MAX_HANDSHAKE + 4 is rejected without protocol alert.
        let mut oversized = server.start_handshake(Vec::new());
        let mut head = vec![HS_CLIENT_HELLO, 0x01, 0x00, 0x01]; // claims 65537 B > MAX_HANDSHAKE
        head.resize(16, 0);
        assert!(matches!(
            oversized.read_handshake(&head),
            Err(JlsQuicError::Unauthenticated)
        ));
        let mut chunked = server.start_handshake(Vec::new());
        let mut valid_len_head = vec![HS_CLIENT_HELLO, 0x00, 0xff, 0xff]; // 65535 B <= MAX_HANDSHAKE
        valid_len_head.resize(MAX_HANDSHAKE + 4, 0);
        assert!(
            chunked
                .read_handshake(&valid_len_head[..4096])
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            chunked.read_handshake(&vec![0u8; MAX_HANDSHAKE + 5]),
            Err(JlsQuicError::Unauthenticated)
        ));
    }
}
