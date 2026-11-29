use std::io;

use aws_lc_rs::agreement::{self, X25519};
use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_768};
use concord_common::BoxStream;
use rustls_pki_types::ServerName;

use super::super::hello::{HelloParams, SESSION_ID_LEN, SESSION_ID_OFFSET, build_client_hello};
use super::{
    HS_FINISHED, MLKEM768_CIPHERTEXT_LEN, RealityClient, SessionIdSealer, parse_server_hello,
    read_server_hello, seal_reality, x25519_agree,
};
use crate::error::invalid_data;
use crate::fingerprints::{GROUP_X25519, GROUP_X25519_MLKEM768};
use crate::record_io::RecordIo;
use crate::tls13::schedule::{
    HandshakeSecrets, Hash, RecordKey, Suite, finished_verify_data, handshake_secrets,
};
use crate::tls13::wire::put_u24;

impl RealityClient {
    /// The ClientHello, sealed for a server whose clock reads `unix`.
    pub(crate) fn hello(
        &self,
        name: &ServerName<'static>,
        sealer: Option<SessionIdSealer<'_>>,
        unix: u64,
    ) -> io::Result<Hello> {
        let sni = match name {
            ServerName::DnsName(dns) => Some(dns.as_ref().to_owned()),
            _ => None,
        };

        let x25519 = agreement::PrivateKey::generate(&X25519)
            .map_err(|_| invalid_data("REALITY: x25519 keygen"))?;
        let x25519_public: [u8; 32] = x25519
            .compute_public_key()
            .map_err(|_| invalid_data("REALITY: x25519 public key"))?
            .as_ref()
            .try_into()
            .map_err(|_| invalid_data("REALITY: x25519 public key length"))?;
        let mlkem = if (self.decoy_hybrid
            || self
                .options
                .as_ref()
                .is_some_and(|o| o.support_x25519mlkem768))
            && self.spec.offers_mlkem()
        {
            Some(
                DecapsulationKey::generate(&ML_KEM_768)
                    .map_err(|_| invalid_data("REALITY: ml-kem keygen"))?,
            )
        } else {
            None
        };
        let mlkem_public = match &mlkem {
            Some(key) => Some(
                key.encapsulation_key()
                    .and_then(|ek| ek.key_bytes())
                    .map_err(|_| invalid_data("REALITY: ml-kem public key"))?,
            ),
            None => None,
        };
        let mut random = [0u8; 32];
        aws_lc_rs::rand::fill(&mut random).map_err(|_| invalid_data("REALITY: random"))?;

        let mut message = build_client_hello(
            self.spec,
            &HelloParams {
                jls: self.jls.is_some(),
                server_name: sni.as_deref(),
                alpn: (self.jls.is_some() || !self.alpn.is_empty()).then_some(self.alpn.as_slice()),
                random: &random,
                x25519_public: &x25519_public,
                mlkem_encapsulation_key: mlkem_public.as_ref().map(|key| key.as_ref()),
            },
        )?;

        let (session_id, auth_key) = match (&self.options, sealer) {
            (Some(options), None) => {
                let (session_id, auth_key) =
                    seal_reality(options, &x25519, &random, &message, unix)?;
                (session_id, Some(auth_key))
            }
            (None, Some(sealer)) => (sealer(&message)?, None),
            (None, None) if self.jls.is_some() => (rand::random(), None),
            _ => return Err(invalid_data("TLS: handshake mode mismatch")),
        };
        message
            .get_mut(SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN)
            .ok_or_else(|| invalid_data("REALITY: hello layout"))?
            .copy_from_slice(&session_id);
        if let Some(auth) = &self.jls {
            auth.seal(&mut message)?;
        }
        Ok(Hello {
            message,
            session_id,
            auth_key,
            x25519,
            mlkem,
        })
    }

    /// Reads the server's answer to `hello`, which the caller has sent, up to its Finished.
    pub(crate) async fn handshake(
        &self,
        mut io: RecordIo<BoxStream>,
        name: &ServerName<'static>,
        hello: Hello,
    ) -> io::Result<Handshake> {
        let Hello {
            message,
            session_id,
            auth_key,
            x25519,
            mlkem,
        } = hello;
        let server_hello_raw = read_server_hello(&mut io).await?;
        let server_hello = parse_server_hello(&server_hello_raw)?;
        if server_hello.session_id != session_id {
            return Err(invalid_data("REALITY: server did not echo the session id"));
        }
        let suite = Suite::from_id(server_hello.cipher)
            .ok_or_else(|| invalid_data("REALITY: unsupported cipher suite"))?;
        let hash = suite.hash();

        let shared = match (server_hello.group, &mlkem) {
            (GROUP_X25519, _) => x25519_agree(&x25519, &server_hello.key_share)?,
            (GROUP_X25519_MLKEM768, Some(key)) => {
                let (ciphertext, x_share) = server_hello
                    .key_share
                    .split_at_checked(MLKEM768_CIPHERTEXT_LEN)
                    .filter(|(_, x)| x.len() == 32)
                    .ok_or_else(|| invalid_data("REALITY: bad hybrid key share"))?;
                let mut shared = key
                    .decapsulate(ciphertext.into())
                    .map_err(|_| invalid_data("REALITY: ml-kem decapsulation failed"))?
                    .as_ref()
                    .to_vec();
                shared.extend_from_slice(&x25519_agree(&x25519, x_share)?);
                shared
            }
            _ => {
                return Err(invalid_data(
                    "REALITY: server selected an unoffered key share",
                ));
            }
        };

        let mut transcript = message;
        transcript.extend_from_slice(&server_hello_raw);
        let secrets = handshake_secrets(hash, &shared, &transcript);
        let mut server_key = RecordKey::new(suite, &secrets.server)?;
        let client_key = RecordKey::new(suite, &secrets.client)?;

        let flight = self
            .read_flight(
                &mut io,
                &mut server_key,
                &mut transcript,
                hash,
                &secrets.server,
            )
            .await?;

        let authenticated =
            self.authenticate(&flight, &server_hello_raw, auth_key.as_deref(), name)?;
        Ok(Handshake {
            io,
            suite,
            hash,
            group: server_hello.group,
            secrets,
            transcript,
            client_key,
            alpn: flight.alpn,
            authenticated,
        })
    }
}

pub(crate) struct Hello {
    pub(crate) message: Vec<u8>,
    session_id: [u8; SESSION_ID_LEN],
    auth_key: Option<Vec<u8>>,
    x25519: agreement::PrivateKey,
    mlkem: Option<DecapsulationKey>,
}

impl Hello {
    pub(crate) fn record(&self) -> io::Result<Vec<u8>> {
        let mut record = vec![22, 3, 1];
        record.extend_from_slice(
            &u16::try_from(self.message.len())
                .map_err(|_| invalid_data("REALITY: hello too large"))?
                .to_be_bytes(),
        );
        record.extend_from_slice(&self.message);
        Ok(record)
    }
}

/// A handshake read up to the server's Finished, with the client's Finished still to send.
pub(crate) struct Handshake {
    pub(crate) io: RecordIo<BoxStream>,
    pub(crate) suite: Suite,
    pub(crate) hash: Hash,
    pub(super) group: u16,
    pub(crate) secrets: HandshakeSecrets,
    pub(crate) transcript: Vec<u8>,
    pub(crate) client_key: RecordKey,
    pub(super) alpn: Option<Vec<u8>>,
    pub(crate) authenticated: bool,
}

impl Handshake {
    pub(crate) fn client_finished(&self) -> Vec<u8> {
        let mut finished = vec![HS_FINISHED];
        let verify_data = finished_verify_data(self.hash, &self.secrets.client, &self.transcript);
        put_u24(&mut finished, verify_data.len());
        finished.extend_from_slice(&verify_data);
        finished
    }
}
