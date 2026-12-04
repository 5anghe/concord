use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256, Block};
#[cfg(feature = "server")]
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
    Legacy(Legacy),
    Aes2022,
    Chacha2022,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Legacy {
    Plain,
    Aead,
    Stream,
}

impl Scheme {
    pub(crate) fn of(kind: CipherKind) -> Self {
        if kind.is_none() {
            Scheme::Legacy(Legacy::Plain)
        } else if kind.is_aead() {
            Scheme::Legacy(Legacy::Aead)
        } else if kind.is_stream() {
            Scheme::Legacy(Legacy::Stream)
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

/// metacubex/sing-shadowsocks seals 2022-blake3-chacha8-poly1305 datagrams with an XChaCha8 whose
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

fn v1_overhead(kind: CipherKind, scheme: Legacy) -> (usize, usize) {
    match scheme {
        Legacy::Plain => (0, 0),
        Legacy::Aead => (kind.salt_len(), kind.tag_len()),
        Legacy::Stream => (kind.iv_len(), 0),
    }
}

pub(super) fn seal_legacy(
    kind: CipherKind,
    scheme: Legacy,
    key: &[u8],
    pkt: &mut PacketBuf,
    dst: &Address,
) -> io::Result<()> {
    seal_addr(pkt, dst)?;
    if scheme == Legacy::Plain {
        return Ok(());
    }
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

pub(crate) fn open_stateless(
    kind: CipherKind,
    scheme: Legacy,
    key: &[u8],
    pkt: &mut PacketBuf,
) -> io::Result<Address> {
    if scheme == Legacy::Plain {
        return open_addr(pkt);
    }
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
    scheme: Legacy,
    key: &[u8],
    payload: &[u8],
    from: &Address,
) -> io::Result<PacketBuf> {
    let (prefix, tag) = v1_overhead(kind, scheme);
    let hdr_len = prefix + SOCKS.len(from);
    let mut pkt = PacketBuf::with_headroom(hdr_len);
    if payload.len() + tag > pkt.spare_mut().len() {
        return Err(invalid_data("udp packet too large"));
    }
    pkt.extend_from_slice(payload);
    seal_legacy(kind, scheme, key, &mut pkt, from)?;
    Ok(pkt)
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

    pub(crate) fn next_packet_id(self, counter: &AtomicU64) -> u64 {
        let prev = counter.fetch_add(1, Ordering::Relaxed);
        match self {
            Header2022::Client => prev,
            Header2022::Server { .. } => prev.wrapping_add(1),
        }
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

/// What one direction's packets are sealed with. Under the AES ciphers the ids travel apart,
/// in a header block that identity headers follow; the ChaCha ciphers seal them with the
/// body.
pub(crate) enum Seal2022 {
    Aes {
        body: Cipher2022,
        header: EcbKey,
        identity: Vec<(EcbKey, [u8; 16])>,
    },
    Chacha(Cipher2022),
}

impl Seal2022 {
    /// `key` is the one the ids' session subkey and the header block use.
    /// sing-shadowsocks2 EIH: with `ipsks` the packet header goes out under the first, and
    /// after it one identity header per iPSK, the next key's hash XOR the plain header.
    pub(crate) fn aes(
        kind: CipherKind,
        key: &[u8],
        session: u64,
        ipsks: &[bytes::Bytes],
    ) -> io::Result<Self> {
        let identity = ipsks
            .iter()
            .enumerate()
            .map(|(index, ipsk)| {
                let next = ipsks.get(index + 1).map_or(key, |next| &next[..]);
                let mut hash = [0u8; 16];
                hash.copy_from_slice(&blake3::hash(next).as_bytes()[..16]);
                Ok((EcbKey::new(ipsk)?, hash))
            })
            .collect::<io::Result<_>>()?;
        Ok(Seal2022::Aes {
            body: Cipher2022::new(kind, key, session)?,
            header: EcbKey::new(key)?,
            identity,
        })
    }

    pub(crate) fn chacha(kind: CipherKind, key: &[u8], session: u64) -> io::Result<Self> {
        Cipher2022::new(kind, key, session).map(Seal2022::Chacha)
    }

    /// The envelope ahead of the body on the wire, and what a client reserves for it. A
    /// `PacketBuf` loses the reservation from what it can hold, so AES alone keeps the
    /// nonce's room that its envelope does not use.
    pub(super) fn headroom(&self) -> (usize, usize) {
        match self {
            Seal2022::Aes { identity, .. } => {
                let wire = 16 * (1 + identity.len());
                (wire, NONCE_2022 + wire)
            }
            Seal2022::Chacha(_) => (NONCE_2022 + 16, NONCE_2022 + 16),
        }
    }
}

pub(super) fn seal_2022_envelope(
    tag: usize,
    ids: PacketIds,
    seal: &Seal2022,
    pkt: &mut PacketBuf,
) -> io::Result<()> {
    if pkt.spare_mut().len() < tag {
        return Err(invalid_data("udp packet too large"));
    }
    let mut id_bytes = ids.to_bytes();
    let (body, header, identity) = match seal {
        Seal2022::Aes {
            body,
            header,
            identity,
        } => (body, header, identity),
        Seal2022::Chacha(body) => {
            pkt.prepend(16).copy_from_slice(&id_bytes);
            pkt.advance(tag);
            let mut nonce = [0u8; NONCE_2022];
            rand::rng().fill(&mut nonce);
            body.encrypt_packet(&nonce, pkt.as_mut_slice());
            pkt.prepend(NONCE_2022).copy_from_slice(&nonce);
            return Ok(());
        }
    };
    pkt.advance(tag);
    let (_, nonce) = id_bytes.split_at(4);
    body.encrypt_packet(nonce, pkt.as_mut_slice());
    for (ecb_key, hash) in identity.iter().rev() {
        let mut block = [0u8; 16];
        for ((out, h), id) in block.iter_mut().zip(hash).zip(&id_bytes) {
            *out = h ^ id;
        }
        ecb_key.encrypt(&mut block)?;
        pkt.prepend(16).copy_from_slice(&block);
    }
    let first = identity.first().map_or(header, |(key, _)| key);
    first.encrypt(&mut id_bytes)?;
    pkt.prepend(16).copy_from_slice(&id_bytes);
    Ok(())
}

pub(crate) struct Open2022 {
    pub(crate) kind: CipherKind,
    pub(crate) now: u64,
    pub(crate) expected: Header2022,
}

pub(crate) struct Opened2022 {
    pub(crate) ids: PacketIds,
    pub(crate) dst: Address,
}

/// An AES packet under the one key, with the session cipher that opened it.
pub(crate) fn open_2022_aes(
    params: &Open2022,
    ecb: &EcbKey,
    psk: &[u8],
    pkt: &mut PacketBuf,
    cached_cipher: impl FnOnce(PacketIds) -> io::Result<Option<Arc<Cipher2022>>>,
) -> io::Result<(Opened2022, Arc<Cipher2022>)> {
    let layout = Layout {
        prefix: 16,
        body_ids: 0,
    };
    let ids = open_aes_ids(params, ecb, pkt, layout)?;
    let cached = cached_cipher(ids)?;
    open_aes_body(params, ids, psk, cached, pkt, layout)
}

/// An AES packet whose identity header names the user, whose key seals the body.
#[cfg(feature = "server")]
pub(crate) fn open_2022_aes_identified<U>(
    params: &Open2022,
    ecb: &EcbKey,
    pkt: &mut PacketBuf,
    lookup_user: impl FnOnce(&[u8; 16]) -> Option<(U, Bytes)>,
    cached_cipher: impl FnOnce(PacketIds, &Bytes) -> io::Result<Option<Arc<Cipher2022>>>,
) -> io::Result<(Opened2022, Arc<Cipher2022>, U, Bytes)> {
    let layout = Layout {
        prefix: 32,
        body_ids: 0,
    };
    let ids = open_aes_ids(params, ecb, pkt, layout)?;
    let eih = pkt
        .as_mut_slice()
        .get_mut(16..layout.prefix)
        .ok_or_else(|| invalid_data("short header"))?;
    ecb.decrypt(eih)?;
    let mut hash = [0u8; 16];
    for ((out, eih), id) in hash.iter_mut().zip(eih.iter()).zip(ids.to_bytes()) {
        *out = eih ^ id;
    }
    let (user, key) = lookup_user(&hash).ok_or_else(|| invalid_data("invalid user"))?;
    let cached = cached_cipher(ids, &key)?;
    let (opened, cipher) = open_aes_body(params, ids, &key, cached, pkt, layout)?;
    Ok((opened, cipher, user, key))
}

/// Checks the length and decrypts the header block in place.
fn open_aes_ids(
    params: &Open2022,
    ecb: &EcbKey,
    pkt: &mut PacketBuf,
    layout: Layout,
) -> io::Result<PacketIds> {
    check_2022_len(params, pkt, layout)?;
    let head = pkt
        .as_mut_slice()
        .get_mut(..16)
        .ok_or_else(|| invalid_data("short header"))?;
    ecb.decrypt(head)?;
    PacketIds::read(head)
}

fn open_aes_body(
    params: &Open2022,
    ids: PacketIds,
    key: &[u8],
    cached: Option<Arc<Cipher2022>>,
    pkt: &mut PacketBuf,
    layout: Layout,
) -> io::Result<(Opened2022, Arc<Cipher2022>)> {
    let id_bytes = ids.to_bytes();
    let (_, nonce) = id_bytes.split_at(4);
    let mut open = |cipher: &Cipher2022| {
        let body = pkt
            .as_mut_slice()
            .get_mut(layout.prefix..)
            .ok_or_else(|| invalid_data("short packet"))?;
        if !cipher.decrypt_packet(nonce, body) {
            return Err(invalid_data("decrypt payload failed"));
        }
        strip_2022(params, pkt, layout)
    };
    let (dst, cipher) = match cached {
        Some(cipher) => (open(&cipher)?, cipher),
        None => {
            let cipher = Cipher2022::new(params.kind, key, ids.session)?;
            (open(&cipher)?, Arc::new(cipher))
        }
    };
    Ok((Opened2022 { ids, dst }, cipher))
}

/// A ChaCha packet: a nonce, then the ids and the body under the one key.
pub(crate) fn open_2022_chacha(
    params: &Open2022,
    cipher: &Cipher2022,
    pkt: &mut PacketBuf,
) -> io::Result<Opened2022> {
    check_2022_len(params, pkt, CHACHA_LAYOUT)?;
    let (nonce, body) = pkt.as_mut_slice().split_at_mut(CHACHA_LAYOUT.prefix);
    if !cipher.decrypt_packet(nonce, body) {
        return Err(invalid_data("decrypt payload failed"));
    }
    let ids = PacketIds::read(body)?;
    let dst = strip_2022(params, pkt, CHACHA_LAYOUT)?;
    Ok(Opened2022 { ids, dst })
}

/// The clear bytes ahead of the sealed body, and the bytes of packet ids it starts with.
#[derive(Clone, Copy)]
struct Layout {
    prefix: usize,
    body_ids: usize,
}

const CHACHA_LAYOUT: Layout = Layout {
    prefix: NONCE_2022,
    body_ids: 16,
};

fn check_2022_len(params: &Open2022, pkt: &PacketBuf, layout: Layout) -> io::Result<()> {
    let client_id = match params.expected {
        Header2022::Client => 0,
        Header2022::Server { .. } => 8,
    };
    let min_plain = layout.body_ids + 1 + 8 + client_id + 2;
    if pkt.len() < layout.prefix + params.kind.tag_len() + min_plain {
        return Err(invalid_data("short shadowsocks 2022 udp packet"));
    }
    Ok(())
}

/// Parses the header of the decrypted body at `prefix` and leaves `pkt` holding the payload.
fn strip_2022(params: &Open2022, pkt: &mut PacketBuf, layout: Layout) -> io::Result<Address> {
    let end = pkt.len().saturating_sub(params.kind.tag_len());
    let plain = pkt
        .as_slice()
        .get(layout.prefix..end)
        .ok_or_else(|| invalid_data("short packet"))?;
    let (dst, consumed) = parse_2022_header(plain, layout.body_ids, params.expected, params.now)?;
    pkt.truncate(end);
    pkt.consume(layout.prefix + consumed);
    Ok(dst)
}

#[cfg(feature = "server")]
pub(crate) struct ServerSeal2022<'a> {
    pub(crate) tag: usize,
    pub(crate) server_session_id: u64,
    pub(crate) packet_id: &'a AtomicU64,
    pub(crate) client_session_id: u64,
    pub(crate) seal: &'a Seal2022,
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
    let packet = header.next_packet_id(seal.packet_id);
    let padding = dns_padding(from, payload.len());
    let (prefix, _) = seal.seal.headroom();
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
    seal_2022_envelope(seal.tag, ids, seal.seal, &mut pkt)?;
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
    fn endpoint_packet_id_numbering() {
        let client = AtomicU64::new(0);
        assert_eq!(Header2022::Client.next_packet_id(&client), 0);
        assert_eq!(Header2022::Client.next_packet_id(&client), 1);

        let server = AtomicU64::new(0);
        let server_hdr = Header2022::Server { client_session: 42 };
        assert_eq!(server_hdr.next_packet_id(&server), 1);
        assert_eq!(server_hdr.next_packet_id(&server), 2);

        let client = AtomicU64::new(u64::MAX);
        assert_eq!(Header2022::Client.next_packet_id(&client), u64::MAX);
        assert_eq!(Header2022::Client.next_packet_id(&client), 0);
        let server = AtomicU64::new(u64::MAX - 1);
        assert_eq!(server_hdr.next_packet_id(&server), u64::MAX);
        assert_eq!(server_hdr.next_packet_id(&server), 0);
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
