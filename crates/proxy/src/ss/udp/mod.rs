#[cfg(test)]
pub(crate) mod vendor_test;
pub(crate) mod wire;

use std::io;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

use concord_common::sync::lock;
use concord_common::{Address, PacketBuf};
use rand::RngExt;
use shadowsocks::crypto::CipherKind;

use self::wire::{
    Cipher2022, EcbKey, Header2022, MAX_SALT, NONCE_2022, Open2022, PacketIds, Scheme, dns_padding,
    open_2022_packet, open_addr, open_v1, seal_2022_envelope, seal_addr, seal_v1,
    write_2022_header,
};
#[cfg(test)]
use self::wire::{TYPE_CLIENT, TYPE_SERVER};
use super::window::SlidingWindow;
use crate::addr_codec::MAX_ADDR_LEN;
use crate::ctx::Clock;
use crate::dgram::{Encoder, Opener};
use crate::util::invalid_data;

/// A new server session replaces the current one only once the previous has been silent this long.
const SERVER_SESSION_SECS: u64 = 60;

struct Session2022 {
    id: u64,
    packet: AtomicU64,
    cipher: Cipher2022,
    server: Mutex<ServerSessions>,
}

struct ServerSession {
    id: u64,
    window: SlidingWindow,
    /// `None` for the ChaCha ciphers, which seal every session with the key itself.
    cipher: Option<Arc<Cipher2022>>,
}

/// The server session replies come from and the one before it, as sing-shadowsocks2 keeps
/// them (`shadowaead_2022/method.go:539-547`, `:589-608`). A session is taken on only after
/// one of its packets passed every check.
#[derive(Default)]
struct ServerSessions {
    current: Option<ServerSession>,
    previous: Option<ServerSession>,
    previous_seen: u64,
}

impl ServerSessions {
    fn get(&self, id: u64) -> Option<&ServerSession> {
        [&self.current, &self.previous]
            .into_iter()
            .flatten()
            .find(|session| session.id == id)
    }

    fn check(&self, ids: PacketIds) -> io::Result<()> {
        match self.get(ids.session) {
            Some(session) if !session.window.check(ids.packet) => {
                Err(invalid_data("packet id not unique"))
            }
            _ => Ok(()),
        }
    }

    fn accept(
        &mut self,
        ids: PacketIds,
        fresh: Option<Arc<Cipher2022>>,
        now: u64,
    ) -> io::Result<()> {
        if let Some(current) = self.current.as_mut().filter(|s| s.id == ids.session) {
            current.window.add(ids.packet);
            return Ok(());
        }
        if let Some(previous) = self.previous.as_mut().filter(|s| s.id == ids.session) {
            previous.window.add(ids.packet);
            self.previous_seen = now;
            return Ok(());
        }
        if self.current.is_some() {
            if now.saturating_sub(self.previous_seen) < SERVER_SESSION_SECS {
                return Err(invalid_data("too many server sessions"));
            }
            self.previous = self.current.take();
            self.previous_seen = now;
        }
        let mut window = SlidingWindow::default();
        window.add(ids.packet);
        self.current = Some(ServerSession {
            id: ids.session,
            window,
            cipher: fresh,
        });
        Ok(())
    }
}

pub(crate) struct SsUdp {
    kind: CipherKind,
    key: Box<[u8]>,
    ecb: Option<EcbKey>,
    /// Each iPSK's AES-ECB schedule with the 16-byte BLAKE3 prefix of the key after it, for 2022 EIH.
    identity: Vec<(EcbKey, [u8; 16])>,
    scheme: Scheme,
    session: Option<Session2022>,
    clock: Clock,
}

impl SsUdp {
    pub(crate) fn new(kind: CipherKind, key: &[u8], clock: Clock) -> io::Result<Self> {
        let scheme = Scheme::of(kind);
        let ecb = if scheme == Scheme::Aes2022 {
            Some(EcbKey::new(key)?)
        } else {
            None
        };
        let session = if matches!(scheme, Scheme::Aes2022 | Scheme::Chacha2022) {
            let id: u64 = rand::rng().random();
            Some(Session2022 {
                id,
                packet: AtomicU64::new(0),
                cipher: Cipher2022::new(kind, key, id)?,
                server: Mutex::new(ServerSessions::default()),
            })
        } else {
            None
        };
        Ok(SsUdp {
            kind,
            key: key.into(),
            ecb,
            identity: Vec::new(),
            scheme,
            session,
            clock,
        })
    }

    /// sing-shadowsocks2 EIH: the packet header goes out under the first iPSK, and after
    /// it one identity header per iPSK, the next key's hash XOR the plain header.
    pub(crate) fn with_identity(mut self, keys: &[bytes::Bytes]) -> io::Result<Self> {
        let user = self.key.clone();
        self.identity = keys
            .iter()
            .enumerate()
            .map(|(index, key)| {
                let next = keys.get(index + 1).map_or(&*user, |next| &next[..]);
                let mut hash = [0u8; 16];
                hash.copy_from_slice(&blake3::hash(next).as_bytes()[..16]);
                Ok((EcbKey::new(key)?, hash))
            })
            .collect::<io::Result<_>>()?;
        Ok(self)
    }

    fn now(&self) -> u64 {
        (self.clock)()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs())
    }

    fn seal_2022(
        &self,
        pkt: &mut PacketBuf,
        dst: &Address,
        session: &Session2022,
    ) -> io::Result<()> {
        let header = Header2022::Client;
        let packet = header.next_packet_id(&session.packet)?;
        let padding = dns_padding(dst, pkt.len());
        write_2022_header(pkt, dst, self.now(), header, padding)?;
        let ids = PacketIds {
            session: session.id,
            packet,
        };
        seal_2022_envelope(
            self.scheme,
            self.kind.tag_len(),
            ids,
            &session.cipher,
            self.ecb.as_ref(),
            &self.identity,
            pkt,
        )
    }

    fn open_2022(&self, pkt: &mut PacketBuf, session: &Session2022) -> io::Result<Address> {
        let now = self.now();
        let params = Open2022 {
            kind: self.kind,
            scheme: self.scheme,
            psk: &self.key,
            ecb: self.ecb.as_ref(),
            chacha: (self.scheme == Scheme::Chacha2022).then_some(&session.cipher),
            now,
            expected: Header2022::Server {
                client_session: session.id,
            },
        };
        let mut servers = lock(&session.server);
        let opened = open_2022_packet(
            &params,
            pkt,
            None::<fn(&[u8; 16]) -> Option<((), bytes::Bytes)>>,
            |ids, _| {
                servers.check(ids)?;
                Ok(servers.get(ids.session).and_then(|s| s.cipher.clone()))
            },
        )?;
        if self.scheme == Scheme::Chacha2022 {
            servers.check(opened.ids)?;
        }
        servers.accept(opened.ids, opened.cipher.map(Arc::new), now)?;
        Ok(opened.dst)
    }
}

impl Encoder for SsUdp {
    fn headroom(&self) -> usize {
        NONCE_2022 + 16 * (1 + self.identity.len()) + 11 + MAX_ADDR_LEN + MAX_SALT
    }

    fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
        match (&self.session, self.scheme) {
            (_, Scheme::Plain) => seal_addr(pkt, dst),
            (Some(session), Scheme::Aes2022 | Scheme::Chacha2022) => {
                self.seal_2022(pkt, dst, session)
            }
            _ => seal_v1(self.kind, self.scheme, &self.key, pkt, dst),
        }
    }
}

impl Opener for SsUdp {
    fn open(&self, pkt: &mut PacketBuf) -> io::Result<Address> {
        match (&self.session, self.scheme) {
            (_, Scheme::Plain) => open_addr(pkt),
            (Some(session), Scheme::Aes2022 | Scheme::Chacha2022) => self.open_2022(pkt, session),
            _ => open_v1(self.kind, self.scheme, &self.key, pkt),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, SystemTime};

    use super::wire::MAX_DNS_PADDING;
    use super::*;

    fn clock() -> Clock {
        Arc::new(SystemTime::now)
    }

    fn at(secs: &Arc<AtomicU64>) -> Clock {
        let secs = secs.clone();
        Arc::new(move || UNIX_EPOCH + Duration::from_secs(secs.load(Ordering::Relaxed)))
    }

    /// A reply as a Shadowsocks 2022 server seals it in server session `server`.
    fn from_server(codec: &SsUdp, server: u64, packet: u64) -> Vec<u8> {
        let session = codec.session.as_ref().unwrap();
        let tag = codec.kind.tag_len();
        let mut pkt = PacketBuf::with_headroom(codec.headroom());
        pkt.extend_from_slice(b"answer");
        seal_addr(&mut pkt, &Address::new("203.0.113.5", 53)).unwrap();
        pkt.prepend(2).fill(0);
        pkt.prepend(8).copy_from_slice(&session.id.to_be_bytes());
        pkt.prepend(8).copy_from_slice(&codec.now().to_be_bytes());
        pkt.prepend(1).fill(TYPE_SERVER);
        let mut ids = [0u8; 16];
        ids[..8].copy_from_slice(&server.to_be_bytes());
        ids[8..].copy_from_slice(&packet.to_be_bytes());
        if codec.scheme == Scheme::Chacha2022 {
            pkt.prepend(16).copy_from_slice(&ids);
            pkt.advance(tag);
            let mut nonce = [0u8; NONCE_2022];
            rand::rng().fill(&mut nonce);
            session.cipher.encrypt_packet(&nonce, pkt.as_mut_slice());
            pkt.prepend(NONCE_2022).copy_from_slice(&nonce);
        } else {
            pkt.advance(tag);
            Cipher2022::new(codec.kind, &codec.key, server)
                .unwrap()
                .encrypt_packet(&ids[4..], pkt.as_mut_slice());
            EcbKey::new(&codec.key).unwrap().encrypt(&mut ids).unwrap();
            pkt.prepend(16).copy_from_slice(&ids);
        }
        pkt.as_slice().to_vec()
    }

    fn open(codec: &SsUdp, bytes: &[u8]) -> io::Result<Address> {
        codec.open(&mut PacketBuf::from_slice(bytes))
    }

    const AES: CipherKind = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;

    #[test]
    fn a_replayed_server_packet_is_dropped() {
        for kind in [
            AES,
            CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
            CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305,
        ] {
            let codec = SsUdp::new(kind, &key_for(kind), clock()).unwrap();
            let first = from_server(&codec, 1, 0);
            assert!(open(&codec, &first).is_ok());
            assert!(open(&codec, &first).is_err());
            assert!(open(&codec, &from_server(&codec, 1, 1)).is_ok());
        }
    }

    #[test]
    fn chacha8_rejects_bad_key_length_and_tampered_packet() {
        let kind = CipherKind::AEAD2022_BLAKE3_CHACHA8_POLY1305;
        assert!(SsUdp::new(kind, &[7u8; 16], clock()).is_err());
        let codec = SsUdp::new(kind, &key_for(kind), clock()).unwrap();
        let mut packet = from_server(&codec, 1, 0);
        *packet.last_mut().unwrap() ^= 1;
        assert!(open(&codec, &packet).is_err());
    }

    #[test]
    fn a_third_server_session_within_a_minute_is_refused() {
        let secs = Arc::new(AtomicU64::new(1_000_000));
        let codec = SsUdp::new(AES, &key_for(AES), at(&secs)).unwrap();
        assert!(open(&codec, &from_server(&codec, 1, 0)).is_ok());
        assert!(open(&codec, &from_server(&codec, 2, 0)).is_ok());
        assert!(open(&codec, &from_server(&codec, 1, 1)).is_ok());
        assert!(open(&codec, &from_server(&codec, 3, 0)).is_err());
        secs.fetch_add(60, Ordering::Relaxed);
        assert!(open(&codec, &from_server(&codec, 3, 0)).is_ok());
        assert!(open(&codec, &from_server(&codec, 2, 1)).is_ok());
        assert!(open(&codec, &from_server(&codec, 1, 2)).is_err());
    }

    #[test]
    fn a_packet_that_fails_does_not_take_a_server_session_slot() {
        let codec = SsUdp::new(AES, &key_for(AES), clock()).unwrap();
        assert!(open(&codec, &from_server(&codec, 1, 0)).is_ok());
        let mut forged = from_server(&codec, 2, 0);
        *forged.last_mut().unwrap() ^= 1;
        assert!(open(&codec, &forged).is_err());
        assert!(open(&codec, &from_server(&codec, 3, 0)).is_ok());
        assert!(open(&codec, &from_server(&codec, 1, 1)).is_ok());
    }

    fn key_for(kind: CipherKind) -> Vec<u8> {
        vec![7u8; kind.key_len()]
    }

    fn round_trip_v1(kind: CipherKind) {
        let key = key_for(kind);
        let client = SsUdp::new(kind, &key, clock()).unwrap();
        let dst = Address::new("203.0.113.5", 53);
        let mut pkt = PacketBuf::with_headroom(client.headroom());
        pkt.extend_from_slice(b"query");
        client.encode(&mut pkt, &dst).unwrap();
        if !kind.is_none() {
            assert_ne!(pkt.as_slice().get(pkt.len() - 5..), Some(&b"query"[..]));
        }
        let from = client.open(&mut pkt).unwrap();
        assert_eq!(from, dst);
        assert_eq!(pkt.as_slice(), b"query");
    }

    #[test]
    fn v1_ciphers_round_trip_in_place() {
        for kind in [
            CipherKind::AES_128_GCM,
            CipherKind::AES_256_GCM,
            CipherKind::CHACHA20_POLY1305,
            CipherKind::AES_256_CTR,
            CipherKind::NONE,
        ] {
            round_trip_v1(kind);
        }
    }

    #[test]
    fn a_tampered_packet_is_rejected() {
        let kind = CipherKind::AES_128_GCM;
        let codec = SsUdp::new(kind, &key_for(kind), clock()).unwrap();
        let mut pkt = PacketBuf::with_headroom(codec.headroom());
        pkt.extend_from_slice(b"query");
        codec
            .encode(&mut pkt, &Address::new("1.1.1.1", 53))
            .unwrap();
        let last = pkt.len() - 1;
        pkt.as_mut_slice()[last] ^= 1;
        assert!(codec.open(&mut pkt).is_err());
    }

    fn to_ss_addr(addr: &Address) -> shadowsocks::relay::socks5::Address {
        match addr {
            Address::Socket(addr) => shadowsocks::relay::socks5::Address::SocketAddress(*addr),
            Address::Domain(host, port) => {
                shadowsocks::relay::socks5::Address::DomainNameAddress(host.to_string(), *port)
            }
        }
    }

    fn from_ss_addr(addr: shadowsocks::relay::socks5::Address) -> Address {
        match addr {
            shadowsocks::relay::socks5::Address::SocketAddress(addr) => Address::Socket(addr),
            shadowsocks::relay::socks5::Address::DomainNameAddress(host, port) => {
                Address::new(&host, port)
            }
        }
    }

    #[test]
    fn client_codec_interoperates_with_vendor_wire_format() {
        use bytes::Bytes;
        use shadowsocks::config::{ServerType, ServerUser, ServerUserManager};
        use shadowsocks::context::Context as SsContext;
        use shadowsocks::relay::udprelay::crypto_io::decrypt_client_payload;
        use shadowsocks::relay::udprelay::options::UdpSocketControlData;

        let ctx = SsContext::new_shared(ServerType::Server);
        let dst = Address::new("example.test", 443);
        let from = Address::new("203.0.113.5", 53);

        for kind in [
            CipherKind::NONE,
            CipherKind::AES_128_GCM,
            CipherKind::AES_256_GCM,
            CipherKind::CHACHA20_POLY1305,
            CipherKind::AES_256_CTR,
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
            CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
        ] {
            let key = key_for(kind);
            let client = SsUdp::new(kind, &key, clock()).unwrap();
            let mut pkt = PacketBuf::with_headroom(client.headroom());
            pkt.extend_from_slice(b"hello-wire");
            client.encode(&mut pkt, &dst).unwrap();

            let mut wire = pkt.as_slice().to_vec();
            let (len, got_dst, control) =
                decrypt_client_payload(&ctx, kind, &key, &mut wire, None).unwrap();
            assert_eq!(from_ss_addr(got_dst), dst, "{kind:?}");
            assert_eq!(&wire[..len], b"hello-wire", "{kind:?}");

            let mut reply_ctl = UdpSocketControlData::default();
            if let Some(ctl) = control {
                reply_ctl.client_session_id = ctl.client_session_id;
                reply_ctl.server_session_id = 42;
                reply_ctl.packet_id = 1;
            }
            let reply = vendor_test::encrypt_server(
                &ctx,
                kind,
                &key,
                &to_ss_addr(&from),
                &reply_ctl,
                b"reply-wire",
            );
            let mut reply_pkt = PacketBuf::from_slice(&reply);
            let got_from = client.open(&mut reply_pkt).unwrap();
            assert_eq!(got_from, from, "{kind:?}");
            assert_eq!(reply_pkt.as_slice(), b"reply-wire", "{kind:?}");
        }

        // AEAD-2022 AES with EIH multi-user.
        for kind in [
            CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
        ] {
            let ipsk = vec![1u8; kind.key_len()];
            let upsk = vec![2u8; kind.key_len()];
            let mut manager = ServerUserManager::new();
            manager.add_user(ServerUser::new("alice", upsk.clone()));

            let client = SsUdp::new(kind, &upsk, clock())
                .unwrap()
                .with_identity(&[Bytes::from(ipsk.clone())])
                .unwrap();
            let mut pkt = PacketBuf::with_headroom(client.headroom());
            pkt.extend_from_slice(b"eih-query");
            client.encode(&mut pkt, &dst).unwrap();

            let mut wire = pkt.as_slice().to_vec();
            let (len, got_dst, control) =
                decrypt_client_payload(&ctx, kind, &ipsk, &mut wire, Some(&manager)).unwrap();
            let ctl = control.unwrap();
            assert_eq!(ctl.user.as_deref().map(ServerUser::name), Some("alice"));
            assert_eq!(from_ss_addr(got_dst), dst);
            assert_eq!(&wire[..len], b"eih-query");

            let mut reply_ctl = UdpSocketControlData::default();
            reply_ctl.client_session_id = ctl.client_session_id;
            reply_ctl.server_session_id = 99;
            reply_ctl.packet_id = 1;
            let reply = vendor_test::encrypt_server(
                &ctx,
                kind,
                &upsk,
                &to_ss_addr(&from),
                &reply_ctl,
                b"eih-reply",
            );
            let mut reply_pkt = PacketBuf::from_slice(&reply);
            assert_eq!(client.open(&mut reply_pkt).unwrap(), from);
            assert_eq!(reply_pkt.as_slice(), b"eih-reply");
        }
    }

    #[test]
    fn aead_2022_port_53_is_zero_padded_and_other_ports_unpadded() {
        let key = key_for(AES);
        let client = SsUdp::new(AES, &key, clock()).unwrap();
        let session = client.session.as_ref().unwrap();

        for (dst, expect_padded) in [
            (Address::new("1.1.1.1", 53), true),
            (Address::new("1.1.1.1", 443), false),
        ] {
            let mut pkt = PacketBuf::with_headroom(client.headroom());
            pkt.extend_from_slice(b"dns-payload");
            client.encode(&mut pkt, &dst).unwrap();

            let mut wire = pkt.as_slice().to_vec();
            let (head, body) = wire.split_at_mut(16);
            EcbKey::new(&key).unwrap().decrypt(head).unwrap();
            let ids = PacketIds::read(head).unwrap();
            assert_eq!(ids.session, session.id);
            assert!(session.cipher.decrypt_packet(&head[4..16], body));
            let plain = &body[..body.len() - AES.tag_len()];
            assert_eq!(plain[0], TYPE_CLIENT);
            let pad_len = usize::from(u16::from_be_bytes([plain[9], plain[10]]));
            if expect_padded {
                assert!((1..=MAX_DNS_PADDING - b"dns-payload".len()).contains(&pad_len));
                assert!(plain[11..11 + pad_len].iter().all(|&b| b == 0));
            } else {
                assert_eq!(pad_len, 0);
            }
        }
    }

    #[test]
    fn aead_2022_rejects_bad_timestamp_type_and_client_session_id() {
        let secs = Arc::new(AtomicU64::new(1_000_000));
        let codec = SsUdp::new(AES, &key_for(AES), at(&secs)).unwrap();

        let seal_custom = |header_type: u8, stamp: u64, client_id: u64, pad_claim: u16| {
            let mut pkt = PacketBuf::with_headroom(codec.headroom());
            pkt.extend_from_slice(b"answer");
            seal_addr(&mut pkt, &Address::new("203.0.113.5", 53)).unwrap();
            pkt.prepend(2).copy_from_slice(&pad_claim.to_be_bytes());
            pkt.prepend(8).copy_from_slice(&client_id.to_be_bytes());
            pkt.prepend(8).copy_from_slice(&stamp.to_be_bytes());
            pkt.prepend(1).fill(header_type);
            let mut ids = [0u8; 16];
            ids[..8].copy_from_slice(&7u64.to_be_bytes());
            ids[8..].copy_from_slice(&1u64.to_be_bytes());
            pkt.advance(AES.tag_len());
            Cipher2022::new(AES, &codec.key, 7)
                .unwrap()
                .encrypt_packet(&ids[4..], pkt.as_mut_slice());
            EcbKey::new(&codec.key).unwrap().encrypt(&mut ids).unwrap();
            pkt.prepend(16).copy_from_slice(&ids);
            pkt
        };

        let cid = codec.session.as_ref().unwrap().id;
        assert!(
            codec
                .open(&mut seal_custom(TYPE_CLIENT, 1_000_000, cid, 0))
                .is_err()
        );
        assert!(
            codec
                .open(&mut seal_custom(TYPE_SERVER, 1_000_031, cid, 0))
                .is_err()
        );
        assert!(
            codec
                .open(&mut seal_custom(TYPE_SERVER, 1_000_000 - 31, cid, 0))
                .is_err()
        );
        assert!(
            codec
                .open(&mut seal_custom(TYPE_SERVER, 1_000_000, cid ^ 1, 0))
                .is_err()
        );
        assert!(
            codec
                .open(&mut seal_custom(TYPE_SERVER, 1_000_000, cid, 500))
                .is_err()
        );
        assert!(
            codec
                .open(&mut seal_custom(TYPE_SERVER, 1_000_000, cid, 0))
                .is_ok()
        );
    }

    #[test]
    fn client_2022_packet_counter_starts_at_zero_and_refuses_exhaustion() {
        let key = key_for(AES);
        let client = SsUdp::new(AES, &key, clock()).unwrap();
        let session = client.session.as_ref().unwrap();
        let dst = Address::new("1.1.1.1", 443);
        let ecb = EcbKey::new(&key).unwrap();

        let encode_packet_id = || -> io::Result<u64> {
            let mut pkt = PacketBuf::with_headroom(client.headroom());
            pkt.extend_from_slice(b"probe");
            client.encode(&mut pkt, &dst)?;
            let mut head = [0u8; 16];
            head.copy_from_slice(&pkt.as_slice()[..16]);
            ecb.decrypt(&mut head).unwrap();
            Ok(PacketIds::read(&head).unwrap().packet)
        };

        assert_eq!(encode_packet_id().unwrap(), 0);
        assert_eq!(encode_packet_id().unwrap(), 1);

        session.packet.store(u64::MAX - 1, Ordering::Relaxed);
        assert_eq!(encode_packet_id().unwrap(), u64::MAX - 1);
        assert!(encode_packet_id().is_err());
        assert_eq!(session.packet.load(Ordering::Relaxed), u64::MAX);
    }

    #[test]
    fn existing_aes_session_ignores_bad_tag_higher_packet_id() {
        let secs = Arc::new(AtomicU64::new(1_000_000));
        let codec = SsUdp::new(AES, &key_for(AES), at(&secs)).unwrap();

        let mut establish = PacketBuf::from_slice(&from_server(&codec, 9, 5));
        assert!(codec.open(&mut establish).is_ok());

        for higher in [50u64, 10_000] {
            let mut forged = from_server(&codec, 9, higher);
            *forged.last_mut().unwrap() ^= 1;
            assert!(codec.open(&mut PacketBuf::from_slice(&forged)).is_err());
        }

        for lower in [6u64, 4, 50] {
            let mut valid = PacketBuf::from_slice(&from_server(&codec, 9, lower));
            assert!(codec.open(&mut valid).is_ok(), "packet id {lower}");
            assert_eq!(valid.as_slice(), b"answer");
        }
        let servers = lock(&codec.session.as_ref().unwrap().server);
        assert_eq!(servers.current.as_ref().map(|s| s.id), Some(9));
        assert!(servers.previous.is_none());
    }

    #[test]
    fn vendor_2022_fixture_zero_fills_padding_and_detects_dirty_backing() {
        use shadowsocks::config::ServerType;
        use shadowsocks::context::Context as SsContext;
        use shadowsocks::relay::udprelay::options::UdpSocketControlData;

        let ctx = SsContext::new_shared(ServerType::Server);
        let key = key_for(AES);
        let ecb = EcbKey::new(&key).unwrap();
        let addr = to_ss_addr(&Address::new("1.1.1.1", 53));
        let mut control = UdpSocketControlData::default();
        control.client_session_id = 7;
        control.server_session_id = 42;
        control.packet_id = 1;

        let extract_padding = |mut wire: Vec<u8>, is_server: bool| -> Vec<u8> {
            let (head, body) = wire.split_at_mut(16);
            ecb.decrypt(head).unwrap();
            let ids = PacketIds::read(head).unwrap();
            let dec = Cipher2022::new(AES, &key, ids.session).unwrap();
            assert!(dec.decrypt_packet(&head[4..16], body));
            let plain = &body[..body.len() - AES.tag_len()];
            let pad_at = if is_server { 17 } else { 9 };
            let pad_len = usize::from(u16::from_be_bytes([plain[pad_at], plain[pad_at + 1]]));
            plain[pad_at + 2..pad_at + 2 + pad_len].to_vec()
        };

        let assert_zero_padding =
            |pad: &[u8]| -> bool { !pad.is_empty() && pad.iter().all(|&b| b == 0) };

        let client_zero = extract_padding(
            vendor_test::encrypt_client(&ctx, AES, &key, &addr, &control, &[], b"query"),
            false,
        );
        assert!(assert_zero_padding(&client_zero));
        let client_dirty = extract_padding(
            vendor_test::encrypt_client_with_fill(
                0xaa,
                &ctx,
                AES,
                &key,
                &addr,
                &control,
                &[],
                b"query",
            ),
            false,
        );
        assert!(!client_dirty.is_empty());
        assert!(!assert_zero_padding(&client_dirty));

        let server_zero = extract_padding(
            vendor_test::encrypt_server(&ctx, AES, &key, &addr, &control, b"reply"),
            true,
        );
        assert!(assert_zero_padding(&server_zero));
        let server_dirty = extract_padding(
            vendor_test::encrypt_server_with_fill(0xaa, &ctx, AES, &key, &addr, &control, b"reply"),
            true,
        );
        assert!(!server_dirty.is_empty());
        assert!(!assert_zero_padding(&server_dirty));
    }
}
