use std::io;
use std::sync::Arc;

use aws_lc_rs::agreement::{self, X25519};
use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_768};
use concord_common::BoxStream;
use rustls_pki_types::ServerName;
use tokio::io::AsyncWriteExt;

use super::super::auth::{AUTH_KEY_LEN, x25519_agree};
use super::super::hello::{HelloAlpn, HelloParams, SESSION_ID_LEN, build_client_hello};
use super::{
    Flight, HS_FINISHED, HandshakeCore, HybridShare, MLKEM768_CIPHERTEXT_LEN, SessionIdSealer,
    parse_server_hello, read_server_hello, seal_reality,
};
use crate::RealityOptions;
use crate::error::invalid_data;
use crate::fingerprints::{GROUP_X25519, GROUP_X25519_MLKEM768};
use crate::record_io::RecordIo;
use crate::tls13::schedule::{
    CT_HANDSHAKE, HandshakeSecrets, Hash, RecordKey, Suite, finished_verify_data, handshake_secrets,
};
use crate::tls13::wire::put_u24;

/// Private privacy boundary for ClientHello SessionID commitment and post-write JLS sealing.
/// Outside this module, neither `SealedSessionId` nor `SealedJlsAuth` can be constructed directly:
/// `SealedSessionId` can only be produced by `SessionIdSlot::commit`, and `SealedJlsAuth` requires
/// the `JlsSealProof` token returned exclusively by `JlsAuth::seal`.
mod slot {
    use std::io;
    use std::sync::Arc;

    use super::super::super::hello::{SESSION_ID_LEN, SESSION_ID_OFFSET};
    use crate::error::invalid_data;
    use crate::jls::JlsSealProof;

    /// Proof that a 32-byte SessionID was written into the ClientHello wire buffer by
    /// [`SessionIdSlot::commit`]; `Hello` and ServerHello echo validation read only from this.
    pub(super) struct SealedSessionId([u8; SESSION_ID_LEN]);

    impl SealedSessionId {
        pub(super) fn as_bytes(&self) -> &[u8; SESSION_ID_LEN] {
            &self.0
        }
    }

    /// Proof that `JlsAuth::seal` succeeded on the post-SessionID ClientHello inside
    /// [`SessionIdSlot::commit`].
    pub(crate) struct SealedJlsAuth {
        auth: Arc<crate::JlsAuth>,
        _proof: JlsSealProof,
    }

    impl SealedJlsAuth {
        pub(in crate::reality::handshake) fn verify(
            &self,
            server_hello_raw: &[u8],
        ) -> io::Result<bool> {
            self.auth.verify(server_hello_raw)
        }
    }

    /// Mutable view of the ClientHello handed exclusively to the [`SessionIdSlot::commit`]
    /// callback after the 32-byte SessionID slot has been written.
    pub(in crate::reality::handshake) struct PostWriteHello<'a>(&'a mut [u8]);

    impl PostWriteHello<'_> {
        pub(super) fn seal_jls(self, auth: Arc<crate::JlsAuth>) -> io::Result<SealedJlsAuth> {
            let proof = auth.seal(self.0)?;
            Ok(SealedJlsAuth {
                auth,
                _proof: proof,
            })
        }
    }

    /// Single-use writer for the ClientHello's 32-byte SessionID slot.
    pub(super) struct SessionIdSlot<'a>(&'a mut [u8]);

    impl<'a> SessionIdSlot<'a> {
        pub(super) fn new(message: &'a mut [u8]) -> Self {
            Self(message)
        }

        /// Writes `session_id` into the wire slot once, executes `seal` on the post-write
        /// ClientHello, and returns the bound [`SealedSessionId`] alongside `seal`'s output.
        pub(super) fn commit<T>(
            self,
            session_id: [u8; SESSION_ID_LEN],
            seal: impl FnOnce(PostWriteHello<'_>) -> io::Result<T>,
        ) -> io::Result<(SealedSessionId, T)> {
            self.0
                .get_mut(SESSION_ID_OFFSET..SESSION_ID_OFFSET + SESSION_ID_LEN)
                .ok_or_else(|| invalid_data("REALITY: hello layout"))?
                .copy_from_slice(&session_id);
            let output = seal(PostWriteHello(self.0))?;
            Ok((SealedSessionId(session_id), output))
        }
    }
}

use slot::{PostWriteHello, SealedJlsAuth, SealedSessionId, SessionIdSlot};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JlsFallback {
    Browser,
    Native,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClientAuthOutcome {
    Authenticated,
    RealityFallback,
    JlsFallback(JlsFallback),
}

pub(crate) enum ClientHelloAuth {
    Reality { auth_key: [u8; AUTH_KEY_LEN] },
    Jls { auth: SealedJlsAuth },
}

/// Committed REALITY authentication key produced exclusively by [`RealityHelloSpec`].
pub(super) struct RealityAuth {
    auth_key: [u8; AUTH_KEY_LEN],
}

impl From<RealityAuth> for ClientHelloAuth {
    fn from(auth: RealityAuth) -> Self {
        Self::Reality {
            auth_key: auth.auth_key,
        }
    }
}

impl From<SealedJlsAuth> for ClientHelloAuth {
    fn from(auth: SealedJlsAuth) -> Self {
        Self::Jls { auth }
    }
}

/// Decoy authentication marker kept separate from `ClientHelloAuth` so decoy handshakes
/// stay `Hello<'_, DecoyHelloAuth>` all the way to `DecoyClient::connect` / `finish`.
pub(super) struct DecoyHelloAuth;

/// Mode-specific handshake build specification for REALITY.
pub(super) struct RealityHelloSpec<'a> {
    pub(super) options: &'a RealityOptions,
    pub(super) unix: u64,
}

/// Mode-specific handshake build specification for JLS; its commit output type is exclusively
/// `SealedJlsAuth`, making it impossible to finish a JLS build with a REALITY auth variant.
pub(super) struct JlsHelloSpec<'a> {
    pub(super) auth: &'a Arc<crate::JlsAuth>,
}

/// Mode-specific handshake build specification for decoy TLS 1.3 handshakes.
pub(super) struct DecoyHelloSpec<'a> {
    pub(super) hybrid: HybridShare,
    pub(super) sealer: SessionIdSealer<'a>,
}

/// Couples hybrid-share policy, ALPN encoding, pre-write SessionID preparation, and mode-specific
/// post-write finalization while `HandshakeCore::build_hello` commits the SessionID slot through a
/// single [`SessionIdSlot::commit`] call.
pub(super) trait HelloBuild {
    type Pending;
    type Auth;

    fn hybrid_share(&self) -> HybridShare;

    fn alpn_policy<'a>(&self, alpn: &'a [String]) -> HelloAlpn<'a>;

    fn prepare(
        self,
        x25519: &agreement::PrivateKey,
        random: &[u8; 32],
        zeroed_hello: &[u8],
    ) -> io::Result<([u8; SESSION_ID_LEN], Self::Pending)>;

    fn commit_auth(pending: Self::Pending, hello: PostWriteHello<'_>) -> io::Result<Self::Auth>;
}

impl HelloBuild for RealityHelloSpec<'_> {
    type Pending = RealityAuth;
    type Auth = RealityAuth;

    fn hybrid_share(&self) -> HybridShare {
        HybridShare::from_enabled(self.options.support_x25519mlkem768)
    }

    fn alpn_policy<'a>(&self, alpn: &'a [String]) -> HelloAlpn<'a> {
        HelloAlpn::Standard(alpn)
    }

    fn prepare(
        self,
        x25519: &agreement::PrivateKey,
        random: &[u8; 32],
        zeroed_hello: &[u8],
    ) -> io::Result<([u8; SESSION_ID_LEN], Self::Pending)> {
        let (session_id, auth_key) =
            seal_reality(self.options, x25519, random, zeroed_hello, self.unix)?;
        Ok((session_id, RealityAuth { auth_key }))
    }

    fn commit_auth(auth: Self::Pending, _hello: PostWriteHello<'_>) -> io::Result<Self::Auth> {
        Ok(auth)
    }
}

impl HelloBuild for JlsHelloSpec<'_> {
    type Pending = Arc<crate::JlsAuth>;
    type Auth = SealedJlsAuth;

    fn hybrid_share(&self) -> HybridShare {
        HybridShare::Enabled
    }

    fn alpn_policy<'a>(&self, alpn: &'a [String]) -> HelloAlpn<'a> {
        HelloAlpn::Jls(alpn)
    }

    fn prepare(
        self,
        _x25519: &agreement::PrivateKey,
        _random: &[u8; 32],
        _zeroed_hello: &[u8],
    ) -> io::Result<([u8; SESSION_ID_LEN], Self::Pending)> {
        Ok((rand::random(), Arc::clone(self.auth)))
    }

    fn commit_auth(auth: Self::Pending, hello: PostWriteHello<'_>) -> io::Result<Self::Auth> {
        hello.seal_jls(auth)
    }
}

impl HelloBuild for DecoyHelloSpec<'_> {
    type Pending = ();
    type Auth = DecoyHelloAuth;

    fn hybrid_share(&self) -> HybridShare {
        self.hybrid
    }

    fn alpn_policy<'a>(&self, alpn: &'a [String]) -> HelloAlpn<'a> {
        HelloAlpn::Standard(alpn)
    }

    fn prepare(
        self,
        _x25519: &agreement::PrivateKey,
        _random: &[u8; 32],
        zeroed_hello: &[u8],
    ) -> io::Result<([u8; SESSION_ID_LEN], Self::Pending)> {
        Ok(((self.sealer)(zeroed_hello)?, ()))
    }

    fn commit_auth((): Self::Pending, _hello: PostWriteHello<'_>) -> io::Result<Self::Auth> {
        Ok(DecoyHelloAuth)
    }
}

fn agree_x25519(private: &agreement::PrivateKey, peer: &[u8]) -> io::Result<[u8; 32]> {
    x25519_agree(private, peer).ok_or_else(|| invalid_data("REALITY: x25519 agreement failed"))
}

impl HandshakeCore {
    pub(super) fn build_hello<'a, B: HelloBuild>(
        &'a self,
        name: &'a ServerName<'static>,
        spec: B,
    ) -> io::Result<Hello<'a, B::Auth>> {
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
        let mlkem = match spec.hybrid_share() {
            HybridShare::Enabled if self.spec.offers_mlkem() => Some(
                DecapsulationKey::generate(&ML_KEM_768)
                    .map_err(|_| invalid_data("REALITY: ml-kem keygen"))?,
            ),
            HybridShare::Enabled | HybridShare::Disabled => None,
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
                server_name: sni.as_deref(),
                alpn: spec.alpn_policy(&self.alpn),
                random: &random,
                x25519_public: &x25519_public,
                mlkem_encapsulation_key: mlkem_public.as_ref().map(|key| key.as_ref()),
            },
        )?;

        let (raw_session_id, pending) = spec.prepare(&x25519, &random, &message)?;
        let (session_id, auth) = SessionIdSlot::new(&mut message)
            .commit(raw_session_id, |post_write| {
                B::commit_auth(pending, post_write)
            })?;
        Ok(Hello {
            core: self,
            name,
            message,
            session_id,
            auth,
            x25519,
            mlkem,
        })
    }
}

/// A built ClientHello bound to the exact client context (`HandshakeCore`), server name,
/// immutable committed message, committed SessionID, and authentication mode that created it.
pub(crate) struct Hello<'a, M> {
    core: &'a HandshakeCore,
    name: &'a ServerName<'static>,
    message: Vec<u8>,
    session_id: SealedSessionId,
    auth: M,
    x25519: agreement::PrivateKey,
    mlkem: Option<DecapsulationKey>,
}

impl<'a, M: Into<ClientHelloAuth>> Hello<'a, M> {
    /// Converts a mode-specific authenticated `Hello` (`RealityAuth` or `SealedJlsAuth`) into
    /// `Hello<'a, ClientHelloAuth>` strictly according to its proof type.
    pub(super) fn into_client(self) -> Hello<'a, ClientHelloAuth> {
        Hello {
            core: self.core,
            name: self.name,
            message: self.message,
            session_id: self.session_id,
            auth: self.auth.into(),
            x25519: self.x25519,
            mlkem: self.mlkem,
        }
    }
}

impl<'a, M> Hello<'a, M> {
    #[cfg(test)]
    pub(crate) fn message(&self) -> &[u8] {
        &self.message
    }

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

    async fn run_handshake<O>(
        self,
        mut io: RecordIo<BoxStream>,
        authenticate: impl FnOnce(
            &HandshakeCore,
            &Flight,
            &[u8],
            M,
            &ServerName<'static>,
        ) -> io::Result<O>,
    ) -> io::Result<Handshake<'a, O>> {
        let Self {
            core,
            name,
            message,
            session_id,
            auth,
            x25519,
            mlkem,
        } = self;
        let server_hello_raw = read_server_hello(&mut io).await?;
        let server_hello = parse_server_hello(&server_hello_raw)?;
        if server_hello.session_id != session_id.as_bytes() {
            return Err(invalid_data("REALITY: server did not echo the session id"));
        }
        let suite = Suite::from_id(server_hello.cipher)
            .ok_or_else(|| invalid_data("REALITY: unsupported cipher suite"))?;
        let hash = suite.hash();

        let shared = match (server_hello.group, &mlkem) {
            (GROUP_X25519, _) => agree_x25519(&x25519, server_hello.key_share)?.to_vec(),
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
                let x_secret = agree_x25519(&x25519, x_share)?;
                shared.extend_from_slice(&x_secret);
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

        let flight = core
            .read_flight(
                &mut io,
                &mut server_key,
                &mut transcript,
                hash,
                &secrets.server,
            )
            .await?;

        let outcome = authenticate(core, &flight, &server_hello_raw, auth, name)?;
        Ok(Handshake {
            io,
            name,
            suite,
            hash,
            group: server_hello.group,
            secrets,
            transcript,
            client_key,
            alpn: flight.alpn,
            outcome,
        })
    }

    async fn run_finish<O>(
        self,
        io: BoxStream,
        authenticate: impl FnOnce(
            &HandshakeCore,
            &Flight,
            &[u8],
            M,
            &ServerName<'static>,
        ) -> io::Result<O>,
    ) -> io::Result<Handshake<'a, O>> {
        let mut io = RecordIo::new(io);
        io.write_all(&self.record()?).await?;
        io.flush().await?;
        let mut handshake = self.run_handshake(io, authenticate).await?;
        let finished = handshake.client_finished();
        handshake
            .io
            .write_all(&handshake.client_key.seal(CT_HANDSHAKE, &finished)?)
            .await?;
        handshake.io.flush().await?;
        Ok(handshake)
    }
}

impl<'a> Hello<'a, ClientHelloAuth> {
    /// Reads the server's answer to this `Hello`, which the caller has sent, up to its Finished,
    /// authenticating against the context and server name bound into this `Hello`.
    #[cfg(test)]
    pub(crate) async fn handshake(
        self,
        io: RecordIo<BoxStream>,
    ) -> io::Result<Handshake<'a, ClientAuthOutcome>> {
        self.run_handshake(io, HandshakeCore::authenticate_client)
            .await
    }

    /// Sends this `Hello`, reads and verifies the server flight, and sends the client's Finished.
    pub(super) async fn finish(
        self,
        io: BoxStream,
    ) -> io::Result<Handshake<'a, ClientAuthOutcome>> {
        self.run_finish(io, HandshakeCore::authenticate_client)
            .await
    }

    #[cfg(test)]
    pub(crate) fn reality_auth_key(&self) -> Option<[u8; AUTH_KEY_LEN]> {
        match self.auth {
            ClientHelloAuth::Reality { auth_key } => Some(auth_key),
            ClientHelloAuth::Jls { .. } => None,
        }
    }

    #[cfg(test)]
    pub(super) fn bound_context(&self) -> (&HandshakeCore, &ServerName<'static>) {
        (self.core, self.name)
    }

    #[cfg(test)]
    pub(super) fn into_auth(self) -> ClientHelloAuth {
        self.auth
    }
}

impl<'a> Hello<'a, DecoyHelloAuth> {
    /// Sends this decoy `Hello`, verifies the server's PKI chain, and sends the client's Finished.
    pub(super) async fn finish(self, io: BoxStream) -> io::Result<Handshake<'a, ()>> {
        self.run_finish(io, HandshakeCore::authenticate_decoy).await
    }
}

/// A handshake read up to the server's Finished, with the client's Finished still to send.
pub(crate) struct Handshake<'a, O> {
    pub(crate) io: RecordIo<BoxStream>,
    pub(super) name: &'a ServerName<'static>,
    pub(crate) suite: Suite,
    pub(crate) hash: Hash,
    pub(super) group: u16,
    pub(crate) secrets: HandshakeSecrets,
    pub(crate) transcript: Vec<u8>,
    pub(crate) client_key: RecordKey,
    pub(super) alpn: Option<Vec<u8>>,
    pub(super) outcome: O,
}

impl<O> Handshake<'_, O> {
    pub(crate) fn client_finished(&self) -> Vec<u8> {
        let mut finished = vec![HS_FINISHED];
        let verify_data = finished_verify_data(self.hash, &self.secrets.client, &self.transcript);
        put_u24(&mut finished, verify_data.len());
        finished.extend_from_slice(&verify_data);
        finished
    }
}

impl Handshake<'_, ClientAuthOutcome> {
    #[cfg(test)]
    pub(crate) fn is_authenticated(&self) -> bool {
        self.outcome == ClientAuthOutcome::Authenticated
    }
}
