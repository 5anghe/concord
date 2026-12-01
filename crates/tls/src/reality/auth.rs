use std::marker::PhantomData;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, UnparsedPublicKey, X25519};

use super::hello::SESSION_ID_LEN;
use crate::tls13::schedule::{Hash, expand_into, extract};

pub(crate) const AUTH_KEY_LEN: usize = 32;
/// Client version bytes sealed ahead of timestamp and short ID (mihomo `component/tls/reality.go:74-76`).
pub(crate) const CLIENT_VERSION: [u8; 3] = [1, 8, 2];
const SALT_LEN: usize = 20;
const NONCE_LEN: usize = 12;
const PLAINTEXT_LEN: usize = 16;
const TAG_LEN: usize = SESSION_ID_LEN - PLAINTEXT_LEN;

/// Non-allocating initialization failure stages for `SessionIdAuth::derive`, preserving
/// separate outbound error diagnostics while letting inbound return `None` directly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuthInitError {
    KeyAgreement,
    KeyRejected,
}

/// X25519 agreement rejecting the all-zero low-order shared secret without allocating an `io::Error`.
pub(crate) fn x25519_agree(private: &agreement::PrivateKey, peer: &[u8]) -> Option<[u8; 32]> {
    let secret: [u8; 32] =
        agreement::agree(private, UnparsedPublicKey::new(&X25519, peer), (), |s| {
            s.try_into().map_err(|_| ())
        })
        .ok()?;
    if secret.iter().all(|byte| *byte == 0) {
        return None;
    }
    Some(secret)
}

/// 16-byte plaintext sealed into the TLS ClientHello `session_id`:
/// `[version[0..3], 0, unix_secs (u32 BE), short_id[0..8]]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AuthPayload {
    pub(crate) version: [u8; 3],
    pub(crate) unix_secs: u32,
    pub(crate) short_id: [u8; 8],
}

impl AuthPayload {
    pub(crate) fn for_client(unix: u64, short_id: [u8; 8]) -> Self {
        let [_, _, _, _, t4, t5, t6, t7] = unix.to_be_bytes();
        Self {
            version: CLIENT_VERSION,
            unix_secs: u32::from_be_bytes([t4, t5, t6, t7]),
            short_id,
        }
    }

    pub(crate) fn encode(self) -> [u8; PLAINTEXT_LEN] {
        let [v0, v1, v2] = self.version;
        let [t0, t1, t2, t3] = self.unix_secs.to_be_bytes();
        let [s0, s1, s2, s3, s4, s5, s6, s7] = self.short_id;
        [
            v0, v1, v2, 0, t0, t1, t2, t3, s0, s1, s2, s3, s4, s5, s6, s7,
        ]
    }

    pub(crate) fn decode(bytes: [u8; PLAINTEXT_LEN]) -> Self {
        let [v0, v1, v2, _, t0, t1, t2, t3, short_id @ ..] = bytes;
        Self {
            version: [v0, v1, v2],
            unix_secs: u32::from_be_bytes([t0, t1, t2, t3]),
            short_id,
        }
    }
}

/// Zero-sized cryptographic provider seam for `SessionIdAuth`, monomorphized to `AwsLcAuth` in
/// production and allowing deterministic fault-injection tests for provider error paths.
pub(super) trait AuthCrypto {
    type Aead;

    fn new_aead(key: &[u8; AUTH_KEY_LEN]) -> Option<Self::Aead>;

    fn seal(
        aead: &Self::Aead,
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        plain: &mut [u8; PLAINTEXT_LEN],
    ) -> Option<[u8; TAG_LEN]>;

    fn open(
        aead: &Self::Aead,
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        tag: &[u8],
        buf: &mut [u8; PLAINTEXT_LEN],
    ) -> Option<()>;
}

pub(super) struct AwsLcAuth;

impl AuthCrypto for AwsLcAuth {
    type Aead = LessSafeKey;

    fn new_aead(key: &[u8; AUTH_KEY_LEN]) -> Option<Self::Aead> {
        UnboundKey::new(&AES_256_GCM, key)
            .map(LessSafeKey::new)
            .ok()
    }

    fn seal(
        aead: &Self::Aead,
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        plain: &mut [u8; PLAINTEXT_LEN],
    ) -> Option<[u8; TAG_LEN]> {
        let tag = aead
            .seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), plain)
            .ok()?;
        let mut out = [0u8; TAG_LEN];
        out.copy_from_slice(tag.as_ref());
        Some(out)
    }

    fn open(
        aead: &Self::Aead,
        nonce: [u8; NONCE_LEN],
        aad: &[u8],
        tag: &[u8],
        buf: &mut [u8; PLAINTEXT_LEN],
    ) -> Option<()> {
        aead.open_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            tag,
            buf,
        )
        .ok()?;
        Some(())
    }
}

/// Single-owner REALITY SessionID key derivation and AES-256-GCM sealing/opening.
/// Uses fixed stack buffers in Concord (without adding Concord-side heap allocations on
/// success or failure; AWS-LC allocates its own internal crypto contexts as before).
pub(super) struct SessionIdAuth<C: AuthCrypto = AwsLcAuth> {
    key: [u8; AUTH_KEY_LEN],
    nonce: [u8; NONCE_LEN],
    aead: C::Aead,
    _provider: PhantomData<C>,
}

#[cfg(test)]
impl SessionIdAuth<AwsLcAuth> {
    pub(super) fn derive(
        private: &agreement::PrivateKey,
        peer_public: &[u8],
        random: &[u8; 32],
    ) -> Result<Self, AuthInitError> {
        Self::derive_with(private, peer_public, random)
    }
}

impl<C: AuthCrypto> SessionIdAuth<C> {
    pub(super) fn derive_with(
        private: &agreement::PrivateKey,
        peer_public: &[u8],
        random: &[u8; 32],
    ) -> Result<Self, AuthInitError> {
        let secret = x25519_agree(private, peer_public).ok_or(AuthInitError::KeyAgreement)?;
        let (salt, nonce_src) = random.split_at(SALT_LEN);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(nonce_src);
        let prk = extract(Hash::Sha256, salt, &secret);
        let mut key = [0u8; AUTH_KEY_LEN];
        expand_into(&prk, b"REALITY", &mut key);
        let aead = C::new_aead(&key).ok_or(AuthInitError::KeyRejected)?;
        Ok(Self {
            key,
            nonce,
            aead,
            _provider: PhantomData,
        })
    }

    pub(crate) fn auth_key(&self) -> [u8; AUTH_KEY_LEN] {
        self.key
    }

    pub(crate) fn seal(
        &self,
        payload: AuthPayload,
        hello_zeroed: &[u8],
    ) -> Option<[u8; SESSION_ID_LEN]> {
        let mut sealed = payload.encode();
        let tag = C::seal(&self.aead, self.nonce, hello_zeroed, &mut sealed)?;
        let mut session_id = [0u8; SESSION_ID_LEN];
        let (sealed_part, tag_part) = session_id.split_at_mut(PLAINTEXT_LEN);
        sealed_part.copy_from_slice(&sealed);
        tag_part.copy_from_slice(&tag);
        Some(session_id)
    }

    pub(crate) fn open(
        &self,
        session_id: &[u8; SESSION_ID_LEN],
        hello_zeroed: &[u8],
    ) -> Option<AuthPayload> {
        let (cipher_src, tag) = session_id.split_at(PLAINTEXT_LEN);
        let mut plain = [0u8; PLAINTEXT_LEN];
        plain.copy_from_slice(cipher_src);
        C::open(&self.aead, self.nonce, hello_zeroed, tag, &mut plain)?;
        Some(AuthPayload::decode(plain))
    }
}
