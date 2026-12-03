use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256, Block};
use bytes::Bytes;
use chacha20::R20;
use chacha20poly1305::ChaCha8Poly1305;
use chacha20poly1305::aead::AeadInOut;
use concord_common::{Address, PacketBuf};
use rand::RngExt;
use shadowsocks::crypto::CipherKind;
use shadowsocks::crypto::v1::Cipher;

use crate::addr_codec::SOCKS;
use crate::util::invalid_data;

pub(super) const MAX_SALT: usize = 32;
pub(crate) const NONCE_2022: usize = 24;
const MAX_SKEW_SECS: u64 = 30;
pub(crate) const TYPE_CLIENT: u8 = 0;
pub(crate) const TYPE_SERVER: u8 = 1;
pub(crate) const MAX_DNS_PADDING: usize = 900;
const TAG_LEN: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scheme {
    Plain,
    Aead,
    Stream,
    Aes2022,
    Chacha2022,
}

impl Scheme {
    pub(crate) fn of(kind: CipherKind) -> Self {
        if kind.is_none() {
            Scheme::Plain
        } else if kind.is_aead() {
            Scheme::Aead
        } else if kind.is_stream() {
            Scheme::Stream
        } else if matches!(
            kind,
            CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305
                | CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305
        ) {
            Scheme::Chacha2022
        } else {
            Scheme::Aes2022
        }
    }

    #[cfg(feature = "server")]
    pub(crate) fn is_2022(self) -> bool {
        matches!(self, Scheme::Aes2022 | Scheme::Chacha2022)
    }
}

pub(crate) enum EcbKey {
    Aes128(Box<Aes128>),
    Aes256(Box<Aes256>),
}

impl EcbKey {
    pub(crate) fn new(key: &[u8]) -> io::Result<Self> {
        match key.len() {
            16 => Aes128::new_from_slice(key)
                .map(|cipher| EcbKey::Aes128(Box::new(cipher)))
                .map_err(|_| invalid_data("bad key length")),
            32 => Aes256::new_from_slice(key)
                .map(|cipher| EcbKey::Aes256(Box::new(cipher)))
                .map_err(|_| invalid_data("bad key length")),
            _ => Err(invalid_data("bad key length")),
        }
    }

    pub(crate) fn encrypt(&self, header: &mut [u8]) -> io::Result<()> {
        let array =
            <[u8; 16]>::try_from(&*header).map_err(|_| invalid_data("bad header length"))?;
        let mut block = Block::from(array);
        match self {
            EcbKey::Aes128(cipher) => cipher.encrypt_block(&mut block),
            EcbKey::Aes256(cipher) => cipher.encrypt_block(&mut block),
        }
        header.copy_from_slice(block.as_slice());
        Ok(())
    }

    pub(crate) fn decrypt(&self, header: &mut [u8]) -> io::Result<()> {
        let array =
            <[u8; 16]>::try_from(&*header).map_err(|_| invalid_data("bad header length"))?;
        let mut block = Block::from(array);
        match self {
            EcbKey::Aes128(cipher) => cipher.decrypt_block(&mut block),
            EcbKey::Aes256(cipher) => cipher.decrypt_block(&mut block),
        }
        header.copy_from_slice(block.as_slice());
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct PacketIds {
    pub(crate) session: u64,
    pub(crate) packet: u64,
}

impl PacketIds {
    pub(crate) fn read(header: &[u8]) -> io::Result<Self> {
        Ok(PacketIds {
            session: u64::from_be_bytes(first8(header)?),
            packet: u64::from_be_bytes(first8(header.get(8..).unwrap_or_default())?),
        })
    }

    fn to_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        let (sid, pid) = out.split_at_mut(8);
        sid.copy_from_slice(&self.session.to_be_bytes());
        pid.copy_from_slice(&self.packet.to_be_bytes());
        out
    }
}

/// sing-shadowsocks2 seals 2022-blake3-chacha8-poly1305 datagrams with an XChaCha8 whose
/// subkey comes from a full 20-round HChaCha; RustCrypto's XChaCha8 uses an 8-round
/// HChaCha, which the server cannot open.
pub(crate) enum Cipher2022 {
    Crate(shadowsocks::crypto::v2::udp::UdpCipher),
    Chacha8(chacha20::Key),
}

impl Cipher2022 {
    pub(crate) fn new(kind: CipherKind, key: &[u8], session: u64) -> io::Result<Self> {
        if key.len() != kind.key_len() {
            return Err(invalid_data("bad key length"));
        }
        if kind == CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305 {
            let key = <[u8; 32]>::try_from(key).map_err(|_| invalid_data("bad key length"))?;
            return Ok(Cipher2022::Chacha8(key.into()));
        }
        Ok(Cipher2022::Crate(
            shadowsocks::crypto::v2::udp::UdpCipher::new(kind, key, session),
        ))
    }

    fn chacha8(key: &chacha20::Key, nonce: &[u8]) -> Option<(ChaCha8Poly1305, [u8; 12])> {
        let &head = nonce.first_chunk::<16>()?;
        let tail = nonce.get(16..24)?;
        let subkey = chacha20::hchacha::<R20>(key, &head.into());
        let mut short = [0u8; 12];
        short.get_mut(4..)?.copy_from_slice(tail);
        Some((ChaCha8Poly1305::new(&subkey), short))
    }

    pub(crate) fn encrypt_packet(&self, nonce: &[u8], buf: &mut [u8]) {
        match self {
            Cipher2022::Crate(cipher) => cipher.encrypt_packet(nonce, buf),
            Cipher2022::Chacha8(key) => {
                let Some((cipher, short)) = Self::chacha8(key, nonce) else {
                    return;
                };
                let plain_len = buf.len().saturating_sub(TAG_LEN);
                let (plain, tag_out) = buf.split_at_mut(plain_len);
                if let Ok(tag) = cipher.encrypt_inout_detached(&short.into(), &[], plain.into()) {
                    tag_out.copy_from_slice(&tag);
                }
            }
        }
    }

    pub(crate) fn decrypt_packet(&self, nonce: &[u8], buf: &mut [u8]) -> bool {
        match self {
            Cipher2022::Crate(cipher) => cipher.decrypt_packet(nonce, buf),
            Cipher2022::Chacha8(key) => {
                let Some((cipher, short)) = Self::chacha8(key, nonce) else {
                    return false;
                };
                let Some(plain_len) = buf.len().checked_sub(TAG_LEN) else {
                    return false;
                };
                let (body, tag) = buf.split_at_mut(plain_len);
                let Ok(tag) = chacha20poly1305::Tag::try_from(&*tag) else {
                    return false;
                };
                cipher
                    .decrypt_inout_detached(&short.into(), &[], body.into(), &tag)
                    .is_ok()
            }
        }
    }
}

pub(super) fn seal_addr(pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
    let len = SOCKS.len(dst);
    SOCKS.write_into(dst, pkt.prepend(len))?;
    Ok(())
}

pub(super) fn open_addr(pkt: &mut PacketBuf) -> io::Result<Address> {
    let (addr, used) = SOCKS
        .parse(pkt.as_slice())?
        .ok_or_else(|| invalid_data("short shadowsocks udp packet"))?;
    pkt.consume(used);
    Ok(addr)
}

fn v1_overhead(kind: CipherKind, scheme: Scheme) -> (usize, usize) {
    if scheme == Scheme::Aead {
        (kind.salt_len(), kind.tag_len())
    } else {
        (kind.iv_len(), 0)
    }
}

pub(super) fn seal_v1(
    kind: CipherKind,
    scheme: Scheme,
    key: &[u8],
    pkt: &mut PacketBuf,
    dst: &Address,
) -> io::Result<()> {
    seal_addr(pkt, dst)?;
    let (prefix, tag) = v1_overhead(kind, scheme);
    if pkt.spare_mut().len() < tag {
        return Err(invalid_data("udp packet too large"));
    }
    let mut salt = [0u8; MAX_SALT];
    let salt = salt
        .get_mut(..prefix)
        .ok_or_else(|| invalid_data("salt too long"))?;
    rand::rng().fill(&mut *salt);
    pkt.advance(tag);
    let mut cipher = Cipher::new(kind, key, salt);
    cipher.encrypt_packet(pkt.as_mut_slice());
    pkt.prepend(prefix).copy_from_slice(salt);
    Ok(())
}

pub(super) fn open_v1(
    kind: CipherKind,
    scheme: Scheme,
    key: &[u8],
    pkt: &mut PacketBuf,
) -> io::Result<Address> {
    let (prefix, tag) = v1_overhead(kind, scheme);
    let total = pkt.len();
    if total < prefix + tag {
        return Err(invalid_data("short shadowsocks udp packet"));
    }
    let (salt, body) = pkt.as_mut_slice().split_at_mut(prefix);
    let mut cipher = Cipher::new(kind, key, salt);
    if !cipher.decrypt_packet(body) {
        return Err(invalid_data("decrypt payload failed"));
    }
    pkt.truncate(total - tag);
    pkt.consume(prefix);
    open_addr(pkt)
}

#[cfg(feature = "server")]
pub(crate) fn seal_stateless(
    kind: CipherKind,
    scheme: Scheme,
    key: &[u8],
    payload: &[u8],
    from: &Address,
) -> io::Result<PacketBuf> {
    let (prefix, tag) = if scheme == Scheme::Plain {
        (0, 0)
    } else {
        v1_overhead(kind, scheme)
    };
    let hdr_len = prefix + SOCKS.len(from);
    let mut pkt = PacketBuf::with_headroom(hdr_len);
    if payload.len() + tag > pkt.spare_mut().len() {
        return Err(invalid_data("udp packet too large"));
    }
    pkt.extend_from_slice(payload);
    if scheme == Scheme::Plain {
        seal_addr(&mut pkt, from)?;
    } else {
        seal_v1(kind, scheme, key, &mut pkt, from)?;
    }
    Ok(pkt)
}

#[cfg(feature = "server")]
pub(crate) fn open_stateless(
    kind: CipherKind,
    scheme: Scheme,
    key: &[u8],
    pkt: &mut PacketBuf,
) -> io::Result<Address> {
    match scheme {
        Scheme::Plain => open_addr(pkt),
        Scheme::Aead | Scheme::Stream => open_v1(kind, scheme, key, pkt),
        Scheme::Aes2022 | Scheme::Chacha2022 => Err(invalid_data("expected legacy cipher")),
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Header2022 {
    Client,
    Server { client_session: u64 },
}

impl Header2022 {
    const fn wire_type(self) -> u8 {
        match self {
            Header2022::Client => TYPE_CLIENT,
            Header2022::Server { .. } => TYPE_SERVER,
        }
    }

    pub(crate) fn next_packet_id(self, counter: &AtomicU64) -> io::Result<u64> {
        let prev = if counter.load(Ordering::Relaxed) <= i64::MAX as u64 {
            counter.fetch_add(1, Ordering::Relaxed)
        } else {
            counter
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
                .map_err(|_| invalid_data("shadowsocks 2022 packet id exhausted"))?
        };
        Ok(match self {
            Header2022::Client => prev,
            Header2022::Server { .. } => prev + 1,
        })
    }
}

pub(super) fn write_2022_header(
    pkt: &mut PacketBuf,
    addr: &Address,
    now: u64,
    header: Header2022,
    padding: usize,
) -> io::Result<()> {
    seal_addr(pkt, addr)?;
    pkt.prepend(padding).fill(0);
    pkt.prepend(2)
        .copy_from_slice(&(padding as u16).to_be_bytes());
    if let Header2022::Server { client_session } = header {
        pkt.prepend(8)
            .copy_from_slice(&client_session.to_be_bytes());
    }
    pkt.prepend(8).copy_from_slice(&now.to_be_bytes());
    pkt.prepend(1).fill(header.wire_type());
    Ok(())
}

fn parse_2022_header(
    plain: &[u8],
    start: usize,
    expected: Header2022,
    now: u64,
) -> io::Result<(Address, usize)> {
    let mut cursor = Cursor {
        buf: plain,
        pos: start,
    };
    let kind = cursor.take(1)?.first().copied().unwrap_or(0);
    if kind != expected.wire_type() {
        return Err(invalid_data("invalid socket type"));
    }
    let stamp = u64::from_be_bytes(first8(cursor.take(8)?)?);
    if now.abs_diff(stamp) > MAX_SKEW_SECS {
        return Err(invalid_data("invalid timestamp"));
    }
    if let Header2022::Server { client_session } = expected {
        let client = u64::from_be_bytes(first8(cursor.take(8)?)?);
        if client != client_session {
            return Err(invalid_data("unexpected client session id"));
        }
    }
    let pad = cursor.take(2)?;
    let pad = usize::from(u16::from_be_bytes([
        pad.first().copied().unwrap_or(0),
        pad.get(1).copied().unwrap_or(0),
    ]));
    cursor.take(pad)?;
    let (addr, used) = SOCKS
        .parse(plain.get(cursor.pos..).unwrap_or_default())?
        .ok_or_else(|| invalid_data("short shadowsocks 2022 udp packet"))?;
    Ok((addr, cursor.pos + used))
}

pub(super) fn seal_2022_envelope(
    scheme: Scheme,
    tag: usize,
    ids: PacketIds,
    cipher: &Cipher2022,
    header_ecb: Option<&EcbKey>,
    identity: &[(EcbKey, [u8; 16])],
    pkt: &mut PacketBuf,
) -> io::Result<()> {
    if pkt.spare_mut().len() < tag {
        return Err(invalid_data("udp packet too large"));
    }
    let mut id_bytes = ids.to_bytes();
    if scheme == Scheme::Chacha2022 {
        pkt.prepend(16).copy_from_slice(&id_bytes);
        pkt.advance(tag);
        let mut nonce = [0u8; NONCE_2022];
        rand::rng().fill(&mut nonce);
        cipher.encrypt_packet(&nonce, pkt.as_mut_slice());
        pkt.prepend(NONCE_2022).copy_from_slice(&nonce);
        return Ok(());
    }
    pkt.advance(tag);
    let (_, nonce) = id_bytes.split_at(4);
    cipher.encrypt_packet(nonce, pkt.as_mut_slice());
    for (ecb_key, hash) in identity.iter().rev() {
        let mut header = [0u8; 16];
        for ((out, h), id) in header.iter_mut().zip(hash).zip(&id_bytes) {
            *out = h ^ id;
        }
        ecb_key.encrypt(&mut header)?;
        pkt.prepend(16).copy_from_slice(&header);
    }
    let first = identity
        .first()
        .map(|(key, _)| key)
        .or(header_ecb)
        .ok_or_else(|| invalid_data("missing aes key"))?;
    first.encrypt(&mut id_bytes)?;
    pkt.prepend(16).copy_from_slice(&id_bytes);
    Ok(())
}

pub(crate) struct Open2022<'a> {
    pub(crate) kind: CipherKind,
    pub(crate) scheme: Scheme,
    pub(crate) psk: &'a [u8],
    pub(crate) ecb: Option<&'a EcbKey>,
    pub(crate) chacha: Option<&'a Cipher2022>,
    pub(crate) now: u64,
    pub(crate) expected: Header2022,
}

pub(crate) struct Opened2022<U> {
    pub(crate) ids: PacketIds,
    pub(crate) dst: Address,
    #[cfg(feature = "server")]
    pub(crate) user: Option<U>,
    #[cfg(feature = "server")]
    pub(crate) user_key: Option<Bytes>,
    pub(crate) cipher: Option<Cipher2022>,
    #[cfg(not(feature = "server"))]
    _user: std::marker::PhantomData<U>,
}

pub(crate) fn open_2022_packet<U>(
    params: &Open2022<'_>,
    pkt: &mut PacketBuf,
    lookup_user: Option<impl FnOnce(&[u8; 16]) -> Option<(U, Bytes)>>,
    cached_cipher: impl FnOnce(PacketIds, Option<&Bytes>) -> io::Result<Option<Arc<Cipher2022>>>,
) -> io::Result<Opened2022<U>> {
    let tag = params.kind.tag_len();
    let aes = params.scheme == Scheme::Aes2022;
    let eih_len = if aes && lookup_user.is_some() { 16 } else { 0 };
    let prefix = if aes { 16 + eih_len } else { NONCE_2022 };
    let extra_client_id = match params.expected {
        Header2022::Client => 0,
        Header2022::Server { .. } => 8,
    };
    let min_plain = if aes { 0 } else { 16 } + 1 + 8 + extra_client_id + 2;
    if pkt.len() < prefix + tag + min_plain {
        return Err(invalid_data("short shadowsocks 2022 udp packet"));
    }
    let (prefix_bytes, body) = pkt.as_mut_slice().split_at_mut(prefix);
    let (ids, user, user_key, fresh) = if aes {
        let ecb = params.ecb.ok_or_else(|| invalid_data("missing aes key"))?;
        let (head, eih_slot) = prefix_bytes.split_at_mut(16);
        ecb.decrypt(head)?;
        let ids = PacketIds::read(head)?;
        let (user, user_key) = match lookup_user {
            Some(lookup) => {
                ecb.decrypt(eih_slot)?;
                let mut hash = [0u8; 16];
                for ((out, eih), id) in hash.iter_mut().zip(eih_slot.iter()).zip(head.iter()) {
                    *out = eih ^ id;
                }
                let (user, key) = lookup(&hash).ok_or_else(|| invalid_data("invalid user"))?;
                (Some(user), Some(key))
            }
            None => (None, None),
        };
        let cached = cached_cipher(ids, user_key.as_ref())?;
        let body_key = user_key.as_deref().unwrap_or(params.psk);
        let fresh = if cached.is_none() {
            Some(Cipher2022::new(params.kind, body_key, ids.session)?)
        } else {
            None
        };
        let nonce = head
            .get(4..16)
            .ok_or_else(|| invalid_data("short header"))?;
        let opened = match cached.as_deref().or(fresh.as_ref()) {
            Some(cipher) => cipher.decrypt_packet(nonce, body),
            None => false,
        };
        if !opened {
            return Err(invalid_data("decrypt payload failed"));
        }
        (ids, user, user_key, fresh)
    } else {
        let chacha = params
            .chacha
            .ok_or_else(|| invalid_data("missing chacha cipher"))?;
        if !chacha.decrypt_packet(prefix_bytes, body) {
            return Err(invalid_data("decrypt payload failed"));
        }
        (PacketIds::read(body)?, None, None, None)
    };
    let plain_len = body.len() - tag;
    let plain = body
        .get(..plain_len)
        .ok_or_else(|| invalid_data("short packet"))?;
    let (dst, consumed) =
        parse_2022_header(plain, if aes { 0 } else { 16 }, params.expected, params.now)?;
    pkt.truncate(prefix + plain_len);
    pkt.consume(prefix + consumed);
    #[cfg(not(feature = "server"))]
    let _ = (user, user_key);
    Ok(Opened2022 {
        ids,
        dst,
        #[cfg(feature = "server")]
        user,
        #[cfg(feature = "server")]
        user_key,
        cipher: fresh,
        #[cfg(not(feature = "server"))]
        _user: std::marker::PhantomData,
    })
}

#[cfg(feature = "server")]
pub(crate) struct ServerSeal2022<'a> {
    pub(crate) scheme: Scheme,
    pub(crate) tag: usize,
    pub(crate) server_session_id: u64,
    pub(crate) packet_id: &'a AtomicU64,
    pub(crate) client_session_id: u64,
    pub(crate) cipher: &'a Cipher2022,
    pub(crate) header_ecb: Option<&'a EcbKey>,
    pub(crate) now: u64,
}

#[cfg(feature = "server")]
pub(crate) fn seal_server_2022(
    seal: &ServerSeal2022<'_>,
    payload: &[u8],
    from: &Address,
) -> io::Result<PacketBuf> {
    let header = Header2022::Server {
        client_session: seal.client_session_id,
    };
    let packet = header.next_packet_id(seal.packet_id)?;
    let padding = dns_padding(from, payload.len());
    let prefix = if seal.scheme == Scheme::Chacha2022 {
        NONCE_2022 + 16
    } else {
        16
    };
    let hdr_len = prefix + 1 + 8 + 8 + 2 + padding + SOCKS.len(from);
    let mut pkt = PacketBuf::with_headroom(hdr_len);
    if payload.len() + seal.tag > pkt.spare_mut().len() {
        return Err(invalid_data("udp packet too large"));
    }
    pkt.extend_from_slice(payload);
    write_2022_header(&mut pkt, from, seal.now, header, padding)?;
    let ids = PacketIds {
        session: seal.server_session_id,
        packet,
    };
    seal_2022_envelope(
        seal.scheme,
        seal.tag,
        ids,
        seal.cipher,
        seal.header_ecb,
        &[],
        &mut pkt,
    )?;
    Ok(pkt)
}

/// sing-shadowsocks2 pads a small packet to port 53 so a DNS query does not show by its size.
pub(super) fn dns_padding(dst: &Address, payload: usize) -> usize {
    if dst.port() == 53 && payload < MAX_DNS_PADDING {
        rand::rng().random_range(1..=MAX_DNS_PADDING - payload)
    } else {
        0
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| invalid_data("short shadowsocks 2022 udp packet"))?;
        let out = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| invalid_data("short shadowsocks 2022 udp packet"))?;
        self.pos = end;
        Ok(out)
    }
}

fn first8(data: &[u8]) -> io::Result<[u8; 8]> {
    data.get(..8)
        .and_then(|head| <[u8; 8]>::try_from(head).ok())
        .ok_or_else(|| invalid_data("short packet"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "unit tests")]
mod tests {
    use super::*;

    #[test]
    fn endpoint_packet_id_numbering_and_exhaustion() {
        let client = AtomicU64::new(0);
        assert_eq!(Header2022::Client.next_packet_id(&client).unwrap(), 0);
        assert_eq!(Header2022::Client.next_packet_id(&client).unwrap(), 1);
        client.store(u64::MAX - 1, Ordering::Relaxed);
        assert_eq!(
            Header2022::Client.next_packet_id(&client).unwrap(),
            u64::MAX - 1
        );
        assert!(Header2022::Client.next_packet_id(&client).is_err());

        let server = AtomicU64::new(0);
        let server_hdr = Header2022::Server { client_session: 42 };
        assert_eq!(server_hdr.next_packet_id(&server).unwrap(), 1);
        assert_eq!(server_hdr.next_packet_id(&server).unwrap(), 2);
        server.store(u64::MAX - 1, Ordering::Relaxed);
        assert_eq!(server_hdr.next_packet_id(&server).unwrap(), u64::MAX);
        assert!(server_hdr.next_packet_id(&server).is_err());
    }

    #[test]
    fn header_2022_enum_round_trips_and_rejects_role_mismatch() {
        let addr = Address::new("1.1.1.1", 443);
        let now = 1_700_000_000;

        let mut client_pkt = PacketBuf::with_headroom(64);
        client_pkt.extend_from_slice(b"hi");
        write_2022_header(&mut client_pkt, &addr, now, Header2022::Client, 0).unwrap();
        let (parsed, used) =
            parse_2022_header(client_pkt.as_slice(), 0, Header2022::Client, now).unwrap();
        assert_eq!(parsed, addr);
        assert_eq!(&client_pkt.as_slice()[used..], b"hi");
        assert!(
            parse_2022_header(
                client_pkt.as_slice(),
                0,
                Header2022::Server { client_session: 42 },
                now
            )
            .is_err()
        );

        let mut server_pkt = PacketBuf::with_headroom(64);
        server_pkt.extend_from_slice(b"yo");
        write_2022_header(
            &mut server_pkt,
            &addr,
            now,
            Header2022::Server { client_session: 42 },
            0,
        )
        .unwrap();
        let (parsed, used) = parse_2022_header(
            server_pkt.as_slice(),
            0,
            Header2022::Server { client_session: 42 },
            now,
        )
        .unwrap();
        assert_eq!(parsed, addr);
        assert_eq!(&server_pkt.as_slice()[used..], b"yo");
        assert!(parse_2022_header(server_pkt.as_slice(), 0, Header2022::Client, now).is_err());
        assert!(
            parse_2022_header(
                server_pkt.as_slice(),
                0,
                Header2022::Server { client_session: 43 },
                now
            )
            .is_err()
        );
    }
}
