use std::error::Error;
use std::fmt::{self, Debug};
use std::io;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD};
use boring::error::ErrorStack;
use boring::hpke::HpkeKey;
use boring::pkey::{Id, PKey};
use boring::ssl::SslEchKeys;
use concord_common::sync::lock;
use rustls::PeerIncompatible;
use rustls::internal::msgs::codec::Codec;

use crate::TlsError;

const ECH_VERSION: u16 = 0xfe0d;
const KEM_X25519_HKDF_SHA256: u16 = 0x0020;
const KDF_HKDF_SHA256: u16 = 0x0001;
const AEAD_AES_128_GCM: u16 = 0x0001;
const AEAD_AES_256_GCM: u16 = 0x0002;
const AEAD_CHACHA20_POLY1305: u16 = 0x0003;
const ECH_CONFIG_HEADER_LEN: usize = 7;
const PEM_LINE_LEN: usize = 64;
const X25519_KEY_LEN: usize = 32;
const PEM_BEGIN_PREFIX: &[u8] = b"-----BEGIN ";
const PEM_END_PREFIX: &[u8] = b"\n-----END ";
const PEM_TRAILER: &[u8] = b"-----";
const ECH_KEYS_TYPE: &[u8] = b"ECH KEYS";
const PEM_BEGIN: &str = "-----BEGIN ECH KEYS-----";
const PEM_END: &str = "-----END ECH KEYS-----";
const GO_PEM_BASE64: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
);

#[derive(Debug, thiserror::Error)]
pub enum EchKeyError {
    #[error("invalid ECH keys pem")]
    InvalidPem,
    #[error("parse ECH keys: {0}")]
    Malformed(&'static str),
    #[error(
        "unsupported ECH HPKE KEM 0x{0:04x}: only DHKEM(X25519, HKDF-SHA256) (0x0020) is supported"
    )]
    UnsupportedKem(u16),
    #[error("boringssl ech key: {0}")]
    Boring(#[from] ErrorStack),
}

pub(crate) struct RawEchKey {
    pub(crate) private_key: Vec<u8>,
    pub(crate) config: Vec<u8>,
    pub(crate) kem_id: u16,
}

fn read_u16_prefixed<'a>(input: &mut &'a [u8], err: &'static str) -> Result<&'a [u8], EchKeyError> {
    let (head, rest) = input
        .split_first_chunk::<2>()
        .ok_or(EchKeyError::Malformed(err))?;
    let len = usize::from(u16::from_be_bytes(*head));
    let (body, tail) = rest
        .split_at_checked(len)
        .ok_or(EchKeyError::Malformed(err))?;
    *input = tail;
    Ok(body)
}

fn parse_config_kem(config: &[u8]) -> Result<u16, EchKeyError> {
    let Some((header, _)) = config.split_first_chunk::<ECH_CONFIG_HEADER_LEN>() else {
        return Err(EchKeyError::Malformed("error parsing config"));
    };
    let [v0, v1, l0, l1, _, k0, k1] = *header;
    let version = u16::from_be_bytes([v0, v1]);
    let body_len = usize::from(u16::from_be_bytes([l0, l1]));
    if version != ECH_VERSION || body_len + 4 != config.len() {
        return Err(EchKeyError::Malformed("error parsing config"));
    }
    Ok(u16::from_be_bytes([k0, k1]))
}

fn get_line(data: &[u8]) -> (&[u8], &[u8], usize) {
    let (line_end, next_start) = match data.iter().position(|&b| b == b'\n') {
        Some(nl) => {
            let trimmed = if nl > 0 && data.get(nl - 1) == Some(&b'\r') {
                nl - 1
            } else {
                nl
            };
            (trimmed, nl + 1)
        }
        None => (data.len(), data.len()),
    };
    let mut line = data.get(..line_end).unwrap_or_default();
    while let Some((&last, prefix)) = line.split_last() {
        if matches!(last, b' ' | b'\t') {
            line = prefix;
        } else {
            break;
        }
    }
    let rest = data.get(next_start..).unwrap_or_default();
    (line, rest, next_start)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn rfind_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

/// Decodes the first valid PEM block in `data`, matching Go's `encoding/pem.Decode`
/// (`encoding/pem/pem.go:89-198`).
fn decode_pem_block(data: &[u8]) -> Option<(&[u8], Vec<u8>, &[u8])> {
    let mut rest = data;
    let mut end_trailer_index: isize = 0;
    loop {
        let skip = usize::try_from(end_trailer_index).ok()?;
        rest = rest.get(skip..)?;

        let end_pos = find_bytes(rest, PEM_END_PREFIX)?;
        end_trailer_index = isize::try_from(end_pos + PEM_END_PREFIX.len()).ok()?;
        let before_end = rest.get(..end_pos)?;
        let Some(begin_pos) = rfind_bytes(before_end, PEM_BEGIN_PREFIX) else {
            continue;
        };
        if begin_pos > 0 && rest.get(begin_pos - 1) != Some(&b'\n') {
            continue;
        }
        let advance = begin_pos + PEM_BEGIN_PREFIX.len();
        rest = rest.get(advance..)?;
        let mut end_index = isize::try_from(end_pos).ok()? - isize::try_from(advance).ok()?;
        end_trailer_index -= isize::try_from(advance).ok()?;

        let (type_line, next, consumed) = get_line(rest);
        rest = next;
        let consumed_i = isize::try_from(consumed).ok()?;
        end_index -= consumed_i;
        end_trailer_index -= consumed_i;
        let Some(block_type) = type_line.strip_suffix(PEM_TRAILER) else {
            continue;
        };

        let mut has_headers = false;
        loop {
            if rest.is_empty() {
                return None;
            }
            let (line, next, consumed) = get_line(rest);
            if !line.contains(&b':') {
                break;
            }
            has_headers = true;
            rest = next;
            let consumed_i = isize::try_from(consumed).ok()?;
            end_index -= consumed_i;
            end_trailer_index -= consumed_i;
        }
        if has_headers && end_index < 0 {
            continue;
        }

        let Ok(trailer_off) = usize::try_from(end_trailer_index) else {
            continue;
        };
        let Some(end_trailer) = rest.get(trailer_off..) else {
            continue;
        };
        let Some(after_type) = end_trailer.strip_prefix(block_type) else {
            continue;
        };
        let Some(rest_of_end_line) = after_type.strip_prefix(PEM_TRAILER) else {
            continue;
        };
        if !get_line(rest_of_end_line).0.is_empty() {
            continue;
        }

        let decoded = if end_index > 0 {
            let body_len = usize::try_from(end_index).ok()?;
            let body = rest.get(..body_len)?;
            let clean: Vec<u8> = body
                .iter()
                .copied()
                .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                .collect();
            let Ok(bytes) = GO_PEM_BASE64.decode(&clean) else {
                continue;
            };
            bytes
        } else {
            Vec::new()
        };

        let end_line_start =
            usize::try_from(end_index + isize::try_from(PEM_END_PREFIX.len()).ok()? - 1).ok()?;
        let (_, tail, _) = get_line(rest.get(end_line_start..)?);
        return Some((block_type, decoded, tail));
    }
}

pub(crate) fn parse_ech_keys_pem(pem_bytes: &[u8]) -> Result<Vec<RawEchKey>, EchKeyError> {
    let Some((block_type, raw, rest)) = decode_pem_block(pem_bytes) else {
        return Err(EchKeyError::InvalidPem);
    };
    if block_type != ECH_KEYS_TYPE || !rest.is_empty() {
        return Err(EchKeyError::InvalidPem);
    }
    let mut cursor = raw.as_slice();
    let mut keys = Vec::new();
    while !cursor.is_empty() {
        let private_key = read_u16_prefixed(&mut cursor, "error parsing private key")?;
        let config = read_u16_prefixed(&mut cursor, "error parsing config")?;
        let kem_id = parse_config_kem(config)?;
        keys.push(RawEchKey {
            private_key: private_key.to_vec(),
            config: config.to_vec(),
            kem_id,
        });
    }
    if keys.is_empty() {
        return Err(EchKeyError::Malformed("empty ECH keys"));
    }
    Ok(keys)
}

pub(crate) fn build_ssl_ech_keys(pem_bytes: &[u8]) -> Result<SslEchKeys, EchKeyError> {
    let entries = parse_ech_keys_pem(pem_bytes)?;
    let mut builder = SslEchKeys::builder()?;
    for entry in entries {
        if entry.kem_id != KEM_X25519_HKDF_SHA256 {
            return Err(EchKeyError::UnsupportedKem(entry.kem_id));
        }
        // vendor/boring 5.4.0 names its EVP_hpke_x25519_hkdf_sha256 wrapper `dhkem_p256_sha256`.
        let key = HpkeKey::dhkem_p256_sha256(&entry.private_key)?;
        builder.add_key(true, &entry.config, key)?;
    }
    Ok(builder.build())
}

fn push_u16_prefixed(out: &mut Vec<u8>, body: &[u8]) -> Result<(), EchKeyError> {
    let len = u16::try_from(body.len()).map_err(|_| EchKeyError::Malformed("length overflow"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    Ok(())
}

fn marshal_ech_config(
    config_id: u8,
    public_key: &[u8],
    public_name: &str,
) -> Result<Vec<u8>, EchKeyError> {
    let name_len =
        u8::try_from(public_name.len()).map_err(|_| EchKeyError::Malformed("public_name"))?;
    let mut contents = Vec::new();
    contents.push(config_id);
    contents.extend_from_slice(&KEM_X25519_HKDF_SHA256.to_be_bytes());
    push_u16_prefixed(&mut contents, public_key)?;
    let mut suites = Vec::new();
    for aead in [AEAD_AES_128_GCM, AEAD_AES_256_GCM, AEAD_CHACHA20_POLY1305] {
        suites.extend_from_slice(&KDF_HKDF_SHA256.to_be_bytes());
        suites.extend_from_slice(&aead.to_be_bytes());
    }
    push_u16_prefixed(&mut contents, &suites)?;
    contents.push(0);
    contents.push(name_len);
    contents.extend_from_slice(public_name.as_bytes());
    contents.extend_from_slice(&0u16.to_be_bytes());

    let mut out = Vec::with_capacity(4 + contents.len());
    out.extend_from_slice(&ECH_VERSION.to_be_bytes());
    push_u16_prefixed(&mut out, &contents)?;
    Ok(out)
}

/// Generates an X25519 ECH keypair in mihomo's format: `(ech_config_list_base64, ech_keys_pem)`.
pub fn generate_ech_keypair(public_name: &str) -> Result<(String, String), EchKeyError> {
    generate_ech_keypair_with_id(0, public_name)
}

pub fn generate_ech_keypair_with_id(
    config_id: u8,
    public_name: &str,
) -> Result<(String, String), EchKeyError> {
    let key = PKey::generate(Id::X25519)?;
    let mut priv_buf = [0u8; X25519_KEY_LEN];
    let mut pub_buf = [0u8; X25519_KEY_LEN];
    let priv_key = key.raw_private_key(&mut priv_buf)?;
    let pub_key = key.raw_public_key(&mut pub_buf)?;
    let ech_config = marshal_ech_config(config_id, pub_key, public_name)?;

    let mut config_list = Vec::new();
    push_u16_prefixed(&mut config_list, &ech_config)?;
    let mut key_raw = Vec::new();
    push_u16_prefixed(&mut key_raw, priv_key)?;
    push_u16_prefixed(&mut key_raw, &ech_config)?;

    let mut pem = String::from(PEM_BEGIN);
    pem.push('\n');
    let encoded = STANDARD.encode(&key_raw);
    for chunk in encoded.as_bytes().chunks(PEM_LINE_LEN) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str(PEM_END);
    pem.push('\n');
    Ok((STANDARD.encode(&config_list), pem))
}

/// Where the `ECHConfigList` of a server comes from when the node does not carry one.
#[async_trait]
pub trait EchLookup: Send + Sync + Debug {
    async fn config_list(&self, server_name: &str) -> io::Result<Vec<u8>>;
}

/// BoringSSL's rejection of a handshake that sent ECH, with the `ECHConfigList` the server
/// answered with.
#[derive(Debug)]
pub(crate) struct BoringRejection {
    pub(crate) text: String,
    pub(crate) retry: Vec<u8>,
}

impl fmt::Display for BoringRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl Error for BoringRejection {}

/// The `ECHConfigList` a server answered a rejected ECH offer with, from either backend's error.
pub(crate) fn retry_list(err: &io::Error) -> Option<Vec<u8>> {
    let source = err.get_ref()?;
    if let Some(rejection) = source.downcast_ref::<BoringRejection>() {
        return Some(rejection.retry.clone());
    }
    match source.downcast_ref::<rustls::Error>()? {
        rustls::Error::PeerIncompatible(PeerIncompatible::ServerRejectedEncryptedClientHello(
            Some(configs),
        )) if !configs.is_empty() => Some(configs.get_encoding()),
        _ => None,
    }
}

/// The last thing built for a looked-up list; a handshake builds again only when the list changed.
pub(crate) struct ByList<T> {
    last: Mutex<Option<(Vec<u8>, Arc<T>)>>,
}

impl<T> ByList<T> {
    pub(crate) fn new() -> Self {
        ByList {
            last: Mutex::new(None),
        }
    }

    pub(crate) async fn get(
        &self,
        lookup: &dyn EchLookup,
        server_name: &str,
        build: impl FnOnce(&[u8]) -> Result<Arc<T>, TlsError>,
    ) -> io::Result<Arc<T>> {
        let list = lookup.config_list(server_name).await.map_err(|err| {
            io::Error::new(err.kind(), format!("resolve ECH config error: {err}"))
        })?;
        let cached = lock(&self.last).clone();
        if let Some((seen, built)) = cached
            && seen == list
        {
            return Ok(built);
        }
        let built = build(&list)?;
        {
            let mut last = lock(&self.last);
            *last = Some((list, built.clone()));
        }
        Ok(built)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[derive(Debug)]
    struct Fixed(Mutex<io::Result<Vec<u8>>>);

    #[async_trait]
    impl EchLookup for Fixed {
        async fn config_list(&self, _: &str) -> io::Result<Vec<u8>> {
            match &*lock(&self.0) {
                Ok(list) => Ok(list.clone()),
                Err(err) => Err(io::Error::new(err.kind(), err.to_string())),
            }
        }
    }

    #[tokio::test]
    async fn a_build_is_reused_until_the_list_changes() {
        let lookup = Fixed(Mutex::new(Ok(vec![1])));
        let builds = AtomicUsize::new(0);
        let cache = ByList::<u8>::new();
        let get = || {
            cache.get(&lookup, "a.test", |list| {
                builds.fetch_add(1, Ordering::SeqCst);
                Ok(Arc::new(list[0]))
            })
        };
        assert_eq!(*get().await.unwrap(), 1);
        assert_eq!(*get().await.unwrap(), 1);
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        *lock(&lookup.0) = Ok(vec![2]);
        assert_eq!(*get().await.unwrap(), 2);
        assert_eq!(builds.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_failed_lookup_names_the_step() {
        let lookup = Fixed(Mutex::new(Err(io::Error::other(
            "no ECH config found in DNS records",
        ))));
        let err = ByList::<u8>::new()
            .get(&lookup, "a.test", |_| Ok(Arc::new(0)))
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "resolve ECH config error: no ECH config found in DNS records"
        );
    }
}
