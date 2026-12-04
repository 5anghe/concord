use std::io;

use aws_lc_rs::agreement::{self, ECDH_P256, ECDH_P384, ECDH_P521, UnparsedPublicKey, X25519};
use aws_lc_rs::kem::{self, EncapsulationKey, ML_KEM_768, ML_KEM_1024};

use crate::error::invalid_data;
use crate::fingerprints::{GROUP_P256, GROUP_X25519, GROUP_X25519_MLKEM768};

pub(crate) const X25519_KEY: usize = 32;
pub(crate) const MLKEM768_KEY: usize = 1184;
pub(crate) const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
const MLKEM1024_KEY: usize = 1568;
pub(crate) const GROUP_SECP384R1: u16 = 0x0018;
pub(crate) const GROUP_SECP521R1: u16 = 0x0019;
pub(crate) const GROUP_SECP256R1_MLKEM768: u16 = 0x11eb;
pub(crate) const GROUP_SECP384R1_MLKEM1024: u16 = 0x11ed;

/// An ECDHE curve with the length of its key share: a raw X25519 key or an uncompressed NIST
/// point (RFC 8446 §4.2.8.2).
struct Curve {
    algorithm: &'static agreement::Algorithm,
    share_len: usize,
}

static CURVE_X25519: Curve = Curve {
    algorithm: &X25519,
    share_len: X25519_KEY,
};
static CURVE_P256: Curve = Curve {
    algorithm: &ECDH_P256,
    share_len: 65,
};
static CURVE_P384: Curve = Curve {
    algorithm: &ECDH_P384,
    share_len: 97,
};
static CURVE_P521: Curve = Curve {
    algorithm: &ECDH_P521,
    share_len: 133,
};

/// Which half leads an ECDHE + ML-KEM hybrid's client share, server share and secret.
enum Order {
    KemFirst,
    EcdhFirst,
}

/// An ECDHE + ML-KEM hybrid (draft-ietf-tls-ecdhe-mlkem; rustls `pq/hybrid.rs` `Layout`,
/// `jls-tls` `key_schedule.go:96-107,166-251`).
pub(crate) struct Hybrid {
    curve: &'static Curve,
    kem: &'static kem::Algorithm,
    kem_key_len: usize,
    order: Order,
}

static X25519_MLKEM768: Hybrid = Hybrid {
    curve: &CURVE_X25519,
    kem: &ML_KEM_768,
    kem_key_len: MLKEM768_KEY,
    order: Order::KemFirst,
};
static SECP256R1_MLKEM768: Hybrid = Hybrid {
    curve: &CURVE_P256,
    kem: &ML_KEM_768,
    kem_key_len: MLKEM768_KEY,
    order: Order::EcdhFirst,
};
static SECP384R1_MLKEM1024: Hybrid = Hybrid {
    curve: &CURVE_P384,
    kem: &ML_KEM_1024,
    kem_key_len: MLKEM1024_KEY,
    order: Order::EcdhFirst,
};

/// The ML-KEM hybrid `group` names, which is also what makes a group post-quantum.
pub(crate) fn hybrid(group: u16) -> Option<&'static Hybrid> {
    match group {
        GROUP_X25519_MLKEM768 => Some(&X25519_MLKEM768),
        GROUP_SECP256R1_MLKEM768 => Some(&SECP256R1_MLKEM768),
        GROUP_SECP384R1_MLKEM1024 => Some(&SECP384R1_MLKEM1024),
        _ => None,
    }
}

/// Computes the server's key share and shared secret for `group` and `client_share`.
pub(crate) fn server_share(group: u16, client_share: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
    if let Some(hybrid) = hybrid(group) {
        return hybrid.server_share(client_share);
    }
    let curve = match group {
        GROUP_X25519 => &CURVE_X25519,
        GROUP_P256 => &CURVE_P256,
        GROUP_SECP384R1 => &CURVE_P384,
        GROUP_SECP521R1 => &CURVE_P521,
        _ => return Err(invalid_data("TLS 1.3: unsupported key exchange group")),
    };
    curve.server_share(client_share)
}

impl Curve {
    /// Like Go's `crypto/ecdh`, takes only the wire encoding, where aws-lc-rs would also parse
    /// SubjectPublicKeyInfo and, for NIST curves, compressed and hybrid points.
    fn server_share(&self, peer: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let wire_form = *self.algorithm == X25519 || peer.first() == Some(&4);
        if peer.len() != self.share_len || !wire_form {
            return Err(invalid_data("TLS 1.3: invalid client key share"));
        }
        let private = agreement::PrivateKey::generate(self.algorithm)
            .map_err(|_| invalid_data("TLS 1.3: key generation"))?;
        let public = private
            .compute_public_key()
            .map_err(|_| invalid_data("TLS 1.3: key generation"))?;
        let peer = UnparsedPublicKey::new(self.algorithm, peer);
        let shared = agreement::agree(&private, peer, (), |s| Ok(s.to_vec()))
            .map_err(|()| invalid_data("TLS 1.3: key agreement"))?;
        Ok((public.as_ref().to_vec(), shared))
    }
}

impl Hybrid {
    fn server_share(&self, client_share: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let ecdh_len = self.curve.share_len;
        if client_share.len() != ecdh_len + self.kem_key_len {
            return Err(invalid_data("TLS 1.3: invalid client key share"));
        }
        let (ecdh_key, kem_key) = self.order.split(client_share, ecdh_len);
        let (ecdh_public, ecdh_secret) = self.curve.server_share(ecdh_key)?;
        let (ciphertext, kem_secret) = EncapsulationKey::new(self.kem, kem_key)
            .map_err(encapsulation_failed)?
            .encapsulate()
            .map_err(encapsulation_failed)?;
        Ok((
            self.order.join(&ecdh_public, ciphertext.as_ref()),
            self.order.join(&ecdh_secret, kem_secret.as_ref()),
        ))
    }
}

impl Order {
    /// Splits `bytes`, whose ECDH half is `ecdh_len` long, into its ECDH and ML-KEM halves.
    fn split<'a>(&self, bytes: &'a [u8], ecdh_len: usize) -> (&'a [u8], &'a [u8]) {
        match self {
            Self::EcdhFirst => bytes.split_at(ecdh_len),
            Self::KemFirst => {
                let (kem, ecdh) = bytes.split_at(bytes.len() - ecdh_len);
                (ecdh, kem)
            }
        }
    }

    fn join(&self, ecdh: &[u8], kem: &[u8]) -> Vec<u8> {
        match self {
            Self::EcdhFirst => [ecdh, kem].concat(),
            Self::KemFirst => [kem, ecdh].concat(),
        }
    }
}

fn encapsulation_failed<E>(_: E) -> io::Error {
    invalid_data("TLS 1.3: ML-KEM encapsulation")
}

#[cfg(test)]
pub(crate) mod testing {
    use aws_lc_rs::kem::{Ciphertext, DecapsulationKey};
    use rustls::crypto::SupportedKxGroup;
    use rustls::crypto::aws_lc_rs::kx_group;

    use super::*;

    pub(crate) type Complete = Box<dyn FnOnce(&[u8]) -> Vec<u8>>;

    /// A client key share for `group` and how that client turns the server's share into the
    /// shared secret, from implementations other than [`server_share`].
    pub(crate) fn client(group: u16) -> (Vec<u8>, Complete) {
        if group == GROUP_SECP384R1_MLKEM1024 {
            return secp384r1_mlkem1024_client();
        }
        let kx: &dyn SupportedKxGroup = match group {
            GROUP_X25519 => kx_group::X25519,
            GROUP_P256 => kx_group::SECP256R1,
            GROUP_SECP384R1 => kx_group::SECP384R1,
            GROUP_X25519_MLKEM768 => kx_group::X25519MLKEM768,
            GROUP_SECP256R1_MLKEM768 => kx_group::SECP256R1MLKEM768,
            _ => unreachable!("{group:#x}"),
        };
        let active = kx.start().unwrap();
        let share = active.pub_key().to_vec();
        let complete =
            move |server: &[u8]| active.complete(server).unwrap().secret_bytes().to_vec();
        (share, Box::new(complete))
    }

    /// rustls has no SecP384r1MLKEM1024, so this follows `jls-tls`
    /// `key_schedule.go:166-189,224-251` with fixed offsets: the P-384 point leads.
    fn secp384r1_mlkem1024_client() -> (Vec<u8>, Complete) {
        let ecdh = agreement::PrivateKey::generate(&ECDH_P384).unwrap();
        let kem = DecapsulationKey::generate(&ML_KEM_1024).unwrap();
        let encapsulation_key = kem.encapsulation_key().unwrap().key_bytes().unwrap();
        let point = ecdh.compute_public_key().unwrap();
        let share = [point.as_ref(), encapsulation_key.as_ref()].concat();
        let complete = move |server: &[u8]| {
            let (point, ciphertext) = server.split_at(97);
            let peer = UnparsedPublicKey::new(&ECDH_P384, point);
            let ecdh_secret = agreement::agree(&ecdh, peer, (), |s| Ok(s.to_vec())).unwrap();
            let kem_secret = kem.decapsulate(Ciphertext::from(ciphertext)).unwrap();
            [&ecdh_secret[..], kem_secret.as_ref()].concat()
        };
        (share, Box::new(complete))
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::encoding::{AsBigEndian, AsDer, EcPublicKeyCompressedBin, PublicKeyX509Der};

    use super::testing::client;
    use super::*;

    const HYBRIDS: [u16; 3] = [
        GROUP_X25519_MLKEM768,
        GROUP_SECP256R1_MLKEM768,
        GROUP_SECP384R1_MLKEM1024,
    ];

    #[test]
    fn hybrid_shares_agree_with_independent_clients() {
        for (group, share_len, secret_len) in [
            (GROUP_X25519_MLKEM768, 1088 + 32, 32 + 32),
            (GROUP_SECP256R1_MLKEM768, 65 + 1088, 32 + 32),
            (GROUP_SECP384R1_MLKEM1024, 97 + 1568, 48 + 32),
        ] {
            let (share, complete) = client(group);
            let (server, secret) = server_share(group, &share).unwrap();
            assert_eq!((server.len(), secret.len()), (share_len, secret_len));
            assert_eq!(complete(&server[..]), secret, "{group:#x}");
        }
    }

    /// `jls-tls` `key_schedule.go:192-194`, including inputs shorter than either half.
    #[test]
    fn hybrid_shares_must_have_the_exact_length() {
        for group in HYBRIDS {
            let (share, _) = client(group);
            let mut longer = share.clone();
            longer.push(0);
            for wrong in [&share[..share.len() - 1], &longer[..], &share[..1], &[][..]] {
                assert!(server_share(group, wrong).is_err(), "{group:#x}");
            }
        }
    }

    #[test]
    fn x25519_shares_take_only_the_raw_key() {
        let (raw, _) = client(GROUP_X25519);
        assert!(server_share(GROUP_X25519, &raw).is_ok());
        let public = agreement::PrivateKey::generate(&X25519)
            .unwrap()
            .compute_public_key()
            .unwrap();
        let spki: PublicKeyX509Der<'_> = public.as_der().unwrap();
        assert!(server_share(GROUP_X25519, spki.as_ref()).is_err());
        let (hybrid, _) = client(GROUP_X25519_MLKEM768);
        let with_spki = [&hybrid[..MLKEM768_KEY], spki.as_ref()].concat();
        assert!(server_share(GROUP_X25519_MLKEM768, &with_spki).is_err());
    }

    #[test]
    fn nist_shares_must_be_uncompressed_points() {
        for (group, alg) in [
            (GROUP_P256, &ECDH_P256),
            (GROUP_SECP384R1, &ECDH_P384),
            (GROUP_SECP521R1, &ECDH_P521),
        ] {
            let public = agreement::PrivateKey::generate(alg)
                .unwrap()
                .compute_public_key()
                .unwrap();
            let uncompressed = public.as_ref().to_vec();
            assert!(server_share(group, &uncompressed).is_ok(), "{group:#x}");
            let compressed: EcPublicKeyCompressedBin<'_> = public.as_be_bytes().unwrap();
            let spki: PublicKeyX509Der<'_> = public.as_der().unwrap();
            let mut hybrid = uncompressed.clone();
            hybrid[0] = 6 | (uncompressed[uncompressed.len() - 1] & 1);
            for encoded in [compressed.as_ref(), spki.as_ref(), &hybrid] {
                assert!(server_share(group, encoded).is_err(), "{group:#x}");
            }
        }
    }
}
