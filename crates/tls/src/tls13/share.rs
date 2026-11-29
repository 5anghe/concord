use std::io;

use aws_lc_rs::agreement::{self, ECDH_P256, ECDH_P384, ECDH_P521, UnparsedPublicKey, X25519};
use aws_lc_rs::kem::{EncapsulationKey, ML_KEM_768};

use crate::error::invalid_data;
use crate::fingerprints::{GROUP_P256, GROUP_X25519, GROUP_X25519_MLKEM768};

pub(crate) const X25519_KEY: usize = 32;
pub(crate) const MLKEM768_KEY: usize = 1184;
pub(crate) const GROUP_SECP384R1: u16 = 0x0018;
pub(crate) const GROUP_SECP521R1: u16 = 0x0019;

/// Computes the server's key share and shared secret for `group` and `client_share`,
/// placing ML-KEM first in both for X25519MLKEM768 (`reality.go:236-259`).
pub(crate) fn server_share(group: u16, client_share: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let missing = || invalid_data("TLS 1.3: invalid client key share");
    match group {
        GROUP_P256 => ecdhe_share(&ECDH_P256, client_share),
        GROUP_SECP384R1 => ecdhe_share(&ECDH_P384, client_share),
        GROUP_SECP521R1 => ecdhe_share(&ECDH_P521, client_share),
        GROUP_X25519 => ecdhe_share(&X25519, client_share),
        GROUP_X25519_MLKEM768 => {
            let (key, peer) = client_share
                .split_at_checked(MLKEM768_KEY)
                .ok_or_else(missing)?;
            let (public, x25519) = ecdhe_share(&X25519, peer)?;
            let (ciphertext, secret) = EncapsulationKey::new(&ML_KEM_768, key)
                .map_err(encapsulation_failed)?
                .encapsulate()
                .map_err(encapsulation_failed)?;
            let mut share = ciphertext.as_ref().to_vec();
            share.extend_from_slice(&public);
            let mut shared = secret.as_ref().to_vec();
            shared.extend_from_slice(&x25519);
            Ok((share, shared))
        }
        _ => Err(invalid_data("TLS 1.3: unsupported key exchange group")),
    }
}

fn ecdhe_share(alg: &'static agreement::Algorithm, peer: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let private = agreement::PrivateKey::generate(alg)
        .map_err(|_| invalid_data("TLS 1.3: key generation"))?;
    let public = private
        .compute_public_key()
        .map_err(|_| invalid_data("TLS 1.3: key generation"))?;
    let shared = agreement::agree(&private, UnparsedPublicKey::new(alg, peer), (), |s| {
        Ok(s.to_vec())
    })
    .map_err(|()| invalid_data("TLS 1.3: key agreement"))?;
    Ok((public.as_ref().to_vec(), shared))
}

fn encapsulation_failed<E>(_: E) -> io::Error {
    invalid_data("TLS 1.3: ML-KEM encapsulation")
}
