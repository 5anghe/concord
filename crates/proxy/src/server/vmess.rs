//! sing-vmess's `Service.NewConnection` for AEAD requests.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use concord_common::serve::{InboundCx, Peer, ServeFuture};
use concord_common::{Address, BoxStream, ClockOffset, InboundKind};
use concord_config::listener::VmessUser;
use tokio::io::{AsyncReadExt, BufReader};

use super::flows;
use super::front::Conn;
use super::mux::{Mux, MuxServe};
use super::muxcool;
use super::{bounded, packets, unread, user};
use crate::util::lock;
use crate::v2ray::{PACKET_ADDR_MAGIC, user_id};
use crate::vmess::VmessPackets;
use crate::vmess::crypto::{CMD_TCP, CMD_UDP, OVERHEAD, command_key};
use crate::vmess::header::{
    AuthIdCipher, Request, RequestHeaderOpener, SEALED_LENGTH, seal_response_header,
};
use crate::vmess::stream::VmessStream;

/// How far a request's timestamp may stray from the clock.
const WINDOW: Duration = Duration::from_secs(120);

struct Account {
    user: Option<Arc<str>>,
    cmd_key: [u8; 16],
    auth: AuthIdCipher,
}

pub(super) struct Vmess {
    accounts: Vec<Account>,
    seen: Arc<AuthIds>,
    clock: Arc<ClockOffset>,
    mux: Arc<MuxServe>,
}

/// The auth ids a listener has accepted, each kept until its own timestamp leaves the
/// window, so an id passes once in all the time it could pass at all. sing-vmess keeps one
/// for 120 s from its arrival (`service.go:70`, sing `common/replay/simple.go`), v2ray for
/// 120–240 s in two swapped pools (`aead/authid.go:69`), xray likewise (`aead/authid.go:71`);
/// either lets an id stamped ahead of the clock pass again within its 240 s of validity.
#[derive(Default)]
pub(super) struct AuthIds(Mutex<Seen>);

#[derive(Default)]
struct Seen {
    until: HashMap<[u8; 16], u64>,
    swept: u64,
}

impl AuthIds {
    /// Whether `id`, stamped `stamp`, is new at `now`, both in Unix seconds.
    fn fresh(&self, id: [u8; 16], stamp: u64, now: u64) -> bool {
        let mut seen = lock(&self.0);
        if now.saturating_sub(seen.swept) >= WINDOW.as_secs() {
            seen.until.retain(|_, until| *until >= now);
            seen.swept = now;
        }
        let until = stamp.saturating_add(WINDOW.as_secs());
        match seen.until.get(&id) {
            Some(kept) if *kept >= now => false,
            _ => {
                seen.until.insert(id, until);
                true
            }
        }
    }
}

impl Vmess {
    pub(super) fn new(users: &[VmessUser], seen: Arc<AuthIds>, clock: Arc<ClockOffset>) -> Self {
        let accounts = users
            .iter()
            .map(|entry| {
                let cmd_key = command_key(&user_id(&entry.uuid));
                let auth = AuthIdCipher::new(&cmd_key);
                Account {
                    user: user(&entry.username),
                    cmd_key,
                    auth,
                }
            })
            .collect();
        Vmess {
            accounts,
            seen,
            clock,
            mux: Arc::default(),
        }
    }

    /// The listener's `mux-option`; without it, sing-mux sessions neither pad nor run Brutal.
    pub(super) fn with_mux(mut self, mux: Arc<MuxServe>) -> Self {
        self.mux = mux;
        self
    }

    fn account(&self, auth_id: &[u8; 16]) -> Option<&Account> {
        let now = self
            .clock
            .now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        self.account_at(auth_id, now)
    }

    /// The account whose key opens `auth_id` to a checksummed timestamp within the window
    /// of `now`, an id not seen before.
    fn account_at(&self, auth_id: &[u8; 16], now: u64) -> Option<&Account> {
        let (account, plain, stamp) = self.accounts.iter().find_map(|account| {
            let (plain, stamp) = account.auth.open(auth_id)?;
            Some((account, plain, stamp))
        })?;
        if stamp.abs_diff(now) > WINDOW.as_secs() {
            return None;
        }
        self.seen.fresh(plain, stamp, now).then_some(account)
    }

    async fn request(
        &self,
        buffered: &mut BufReader<BoxStream>,
    ) -> Option<(Option<Arc<str>>, Request, Option<Address>)> {
        let mut auth_id = [0u8; 16];
        buffered.read_exact(&mut auth_id).await.ok()?;
        let account = self.account(&auth_id)?;
        let mut sealed_length = [0u8; SEALED_LENGTH];
        buffered.read_exact(&mut sealed_length).await.ok()?;
        let mut nonce = [0u8; 8];
        buffered.read_exact(&mut nonce).await.ok()?;
        let opener = RequestHeaderOpener::new(&account.cmd_key, &auth_id, &nonce);
        let length = opener.open_length(&mut sealed_length)?;
        let mut header = vec![0u8; usize::from(length) + OVERHEAD];
        buffered.read_exact(&mut header).await.ok()?;
        let (request, dst) = opener.open_header(&mut header)?;
        Some((account.user.clone(), request, dst))
    }
}

impl Conn for Vmess {
    fn mux(&self) -> &Arc<MuxServe> {
        &self.mux
    }

    fn handle(
        self: Arc<Self>,
        stream: BoxStream,
        peer: Peer,
        cx: Arc<InboundCx>,
        mux: Mux,
    ) -> ServeFuture {
        Box::pin(async move {
            let mut buffered = BufReader::with_capacity(512, stream);
            let Some((user, request, dst)) = bounded(self.request(&mut buffered)).await else {
                return;
            };
            let (key, iv) = request.response_aead_keys();
            let Some(head) = seal_response_header(&request, &key, &iv) else {
                return;
            };
            let command = request.command;
            let Ok(stream) = VmessStream::server(unread(buffered), request, head, &key, &iv) else {
                return;
            };
            let inbound = cx.inbound(InboundKind::Vmess, peer.local, user);
            match (command, dst) {
                (CMD_TCP, Some(dst)) => {
                    flows::tcp(Box::new(stream), dst, inbound, peer, &cx, &mux);
                }
                (CMD_UDP, Some(dst)) => {
                    let packet_addr = matches!(&dst, Address::Domain(host, _) if host.as_str() == PACKET_ADDR_MAGIC);
                    let session = Arc::new(VmessPackets::new(stream, dst, packet_addr));
                    cx.tasks.spawn(packets::serve_session(
                        session,
                        inbound.over_tcp(),
                        peer.src,
                        cx.clone(),
                    ));
                }
                _ => {
                    let session =
                        muxcool::serve(Box::new(stream), inbound, peer, cx.clone(), mux.nested());
                    cx.tasks.spawn(session);
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use tokio::io::AsyncWriteExt;

    use super::*;
    use crate::vmess::crypto::{CMD_MUX, Security, VERSION, kdf};
    use crate::vmess::header::{ResponseOpener, test_rng::SeqRng};
    use crate::vmess::stream::VmessCfg;

    async fn replay(wire: &[u8]) -> BoxStream {
        let (mut near, far) = tokio::io::duplex(wire.len() + 1);
        near.write_all(wire).await.unwrap();
        Box::new(far)
    }

    async fn exchange(security: Security, command: u8, global_padding: bool, authenticated: bool) {
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let server = Vmess::new(
            &[VmessUser {
                username: "alice".into(),
                uuid: uuid.into(),
                alter_id: 0,
            }],
            Arc::default(),
            Arc::default(),
        );
        let cfg = Arc::new(VmessCfg::new(
            uuid,
            0,
            security,
            global_padding,
            authenticated,
            Arc::new(SystemTime::now),
        ));
        let (near, far) = tokio::io::duplex(256 * 1024);
        let dst = Address::new("example.com", 443);
        let request = Request::new(security, command, global_padding, authenticated);
        let mut client = VmessStream::new(near, cfg, request, dst.clone()).unwrap();
        client.write_all(b"ping").await.unwrap();
        client.flush().await.unwrap();

        let mut buffered = BufReader::new(Box::new(far) as BoxStream);
        let (user, request, got) = server.request(&mut buffered).await.unwrap();
        assert_eq!(user.as_deref(), Some("alice"));
        assert_eq!(got, Some(dst));
        let (key, iv) = request.response_aead_keys();
        let head = seal_response_header(&request, &key, &iv).unwrap();
        let mut served = VmessStream::server(unread(buffered), request, head, &key, &iv).unwrap();
        let mut ping = [0u8; 4];
        served.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"ping");
        served.write_all(b"pong").await.unwrap();
        served.flush().await.unwrap();
        let mut pong = [0u8; 4];
        client.read_exact(&mut pong).await.unwrap();
        assert_eq!(
            &pong, b"pong",
            "{security:?} {command} {global_padding} {authenticated}"
        );
    }

    #[tokio::test]
    async fn the_client_and_the_server_carry_both_directions() {
        for security in [
            Security::Aes128Gcm,
            Security::Chacha20Poly1305,
            Security::None,
            Security::Legacy,
        ] {
            for (padding, authenticated) in
                [(false, false), (true, false), (false, true), (true, true)]
            {
                exchange(security, CMD_TCP, padding, authenticated).await;
            }
        }
        exchange(Security::Aes128Gcm, CMD_UDP, true, true).await;
    }

    #[tokio::test]
    async fn a_replayed_request_and_a_stranger_are_refused() {
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let server = Vmess::new(
            &[VmessUser {
                username: String::new(),
                uuid: uuid.into(),
                alter_id: 0,
            }],
            Arc::default(),
            Arc::default(),
        );
        let cfg = Arc::new(VmessCfg::new(
            uuid,
            0,
            Security::Aes128Gcm,
            false,
            false,
            Arc::new(SystemTime::now),
        ));
        let request = Request::new(Security::Aes128Gcm, CMD_TCP, false, false);
        let (near, far) = tokio::io::duplex(64 * 1024);
        let mut client =
            VmessStream::new(near, cfg, request, Address::new("example.com", 443)).unwrap();
        client.write_all(b"x").await.unwrap();
        client.flush().await.unwrap();
        drop(client);
        let mut wire = Vec::new();
        let mut far = far;
        far.read_to_end(&mut wire).await.unwrap();
        for fresh in [true, false] {
            let mut buffered = BufReader::new(replay(&wire).await);
            assert_eq!(server.request(&mut buffered).await.is_some(), fresh);
        }
        let users = [VmessUser {
            username: "renamed".into(),
            uuid: uuid.into(),
            alter_id: 0,
        }];
        for (seen, fresh) in [(server.seen.clone(), false), (Arc::default(), true)] {
            let reloaded = Vmess::new(&users, seen, Arc::default());
            let mut buffered = BufReader::new(replay(&wire).await);
            assert_eq!(reloaded.request(&mut buffered).await.is_some(), fresh);
        }
        let other = Vmess::new(
            &[VmessUser {
                username: String::new(),
                uuid: "00000000-0000-0000-0000-000000000001".into(),
                alter_id: 0,
            }],
            Arc::default(),
            Arc::default(),
        );
        let mut buffered = BufReader::new(replay(&wire).await);
        assert!(other.request(&mut buffered).await.is_none());
    }

    #[tokio::test]
    async fn the_time_window_is_the_engines_clock() {
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let ahead = Duration::from_secs(300);
        let cfg = Arc::new(VmessCfg::new(
            uuid,
            0,
            Security::Aes128Gcm,
            false,
            false,
            Arc::new(move || SystemTime::now() + ahead),
        ));
        let request = Request::new(Security::Aes128Gcm, CMD_TCP, false, false);
        let (near, mut far) = tokio::io::duplex(64 * 1024);
        let mut client =
            VmessStream::new(near, cfg, request, Address::new("example.com", 443)).unwrap();
        client.write_all(b"x").await.unwrap();
        client.flush().await.unwrap();
        drop(client);
        let mut wire = Vec::new();
        far.read_to_end(&mut wire).await.unwrap();
        for (offset, accepted) in [(Duration::ZERO, false), (ahead, true)] {
            let clock = Arc::new(ClockOffset::default());
            clock.set(i64::try_from(offset.as_nanos()).unwrap());
            let users = [VmessUser {
                username: String::new(),
                uuid: uuid.into(),
                alter_id: 0,
            }];
            let server = Vmess::new(&users, Arc::default(), clock);
            let mut buffered = BufReader::new(replay(&wire).await);
            assert_eq!(server.request(&mut buffered).await.is_some(), accepted);
        }
    }

    #[test]
    fn an_auth_id_is_refused_for_as_long_as_its_timestamp_is_accepted() {
        let t = 1_800_000_000;
        let window = WINDOW.as_secs();
        let seen = AuthIds::default();
        assert!(seen.fresh([1; 16], t, t - window));
        assert!(!seen.fresh([1; 16], t, t + window - 1));
        assert!(seen.fresh([2; 16], t + window, t + window));
        assert!(!seen.fresh([1; 16], t, t + window));
        assert!(seen.fresh([1; 16], t, t + window + 1));
    }

    fn decode_hex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn response_head_locks_exact_wire_bytes_and_echoes_option() {
        // Known-answer 38-byte AEAD response captured directly from upstream
        // github.com/metacubex/sing-vmess v0.2.5 Service.NewConnection -> rawServerConn.writeResponse()
        // for req_key = [0x11; 16], req_nonce = [0x22; 16], response_header = 0xab, option = 0x0d.
        // Reproducer: `GOPROXY=off go build -o ./gen . && ./gen` in archived `vmess-vectors/`.
        const EXPECTED_HEX: &str =
            "1ed5e218e618e8c5350363b980c93de5efa09118b5dc49316195e0f26d6da5354edd045808ef";

        let request = Request {
            key: [0x11; 16],
            nonce: [0x22; 16],
            response_header: 0xab,
            security: Security::Aes128Gcm,
            option: 0x0d,
            command: CMD_TCP,
        };
        let (key, iv) = request.response_aead_keys();
        let head = seal_response_header(&request, &key, &iv).unwrap();
        assert_eq!(head, decode_hex(EXPECTED_HEX));
        assert_eq!(head.len(), SEALED_LENGTH + 4 + OVERHEAD);

        let opener = ResponseOpener::new(key, iv);
        let mut len_part = head[..SEALED_LENGTH].to_vec();
        let mut hdr_part = head[SEALED_LENGTH..].to_vec();
        assert_eq!(opener.open_length(&mut len_part).unwrap(), 4);
        opener.open_header(&mut hdr_part).unwrap();
        assert_eq!(&hdr_part[..4], &[0xab, 0x0d, 0, 0]);
    }

    #[test]
    fn parse_header_locks_sing_vmess_acceptance_and_rejection_boundaries() {
        let dst = Address::new("example.com", 443);
        for security in [
            Security::Legacy,
            Security::Aes128Gcm,
            Security::Chacha20Poly1305,
            Security::None,
        ] {
            let req = Request::new_with_rng(security, CMD_TCP, true, false, &mut SeqRng(0x21));
            let wire = req.encode_with_rng(&dst, &mut SeqRng(0x51)).unwrap();
            let (parsed, parsed_dst) = Request::decode_header(&wire).unwrap();
            assert_eq!(parsed.key, req.key);
            assert_eq!(parsed.nonce, req.nonce);
            assert_eq!(parsed.response_header, req.response_header);
            assert_eq!(parsed.security, req.security);
            assert_eq!(parsed.option, req.option);
            assert_eq!(parsed.command, CMD_TCP);
            assert_eq!(parsed_dst, Some(dst.clone()));

            // sing-vmess skips the trailing FNV1a checksum unchecked.
            let mut bad_fnv = wire.clone();
            let last = bad_fnv.len() - 1;
            bad_fnv[last] ^= 0xff;
            assert!(Request::decode_header(&bad_fnv).is_some());
        }

        // CMD_MUX carries no address and returns dst = None.
        let mux_req = Request::new_with_rng(
            Security::Aes128Gcm,
            CMD_MUX,
            false,
            false,
            &mut SeqRng(0x31),
        );
        let mux_wire = mux_req.encode_with_rng(&dst, &mut SeqRng(0x61)).unwrap();
        let (parsed_mux, mux_dst) = Request::decode_header(&mux_wire).unwrap();
        assert_eq!(parsed_mux.command, CMD_MUX);
        assert!(mux_dst.is_none());

        // CMD_UDP with non-zero option succeeds; CMD_UDP with option == 0 is rejected.
        let udp_req = Request::new_with_rng(Security::None, CMD_UDP, false, false, &mut SeqRng(1));
        let mut udp_wire = udp_req.encode_with_rng(&dst, &mut SeqRng(0x41)).unwrap();
        assert!(Request::decode_header(&udp_wire).is_some());
        udp_wire[34] = 0;
        assert!(Request::decode_header(&udp_wire).is_none());

        // Short header, wrong version, invalid security nibble, invalid command are rejected.
        assert!(Request::decode_header(&[VERSION; 38]).is_none());
        let base =
            Request::new_with_rng(Security::Aes128Gcm, CMD_TCP, false, false, &mut SeqRng(3))
                .encode_with_rng(&dst, &mut SeqRng(0x41))
                .unwrap();
        let mut bad_ver = base.clone();
        bad_ver[0] = 2;
        assert!(Request::decode_header(&bad_ver).is_none());
        for bad_sec in [0u8, 2, 6, 15] {
            let mut w = base.clone();
            w[35] = (w[35] & 0xf0) | bad_sec;
            assert!(Request::decode_header(&w).is_none(), "security={bad_sec}");
        }
        for bad_cmd in [0u8, 4, 255] {
            let mut w = base.clone();
            w[37] = bad_cmd;
            assert!(Request::decode_header(&w).is_none(), "command={bad_cmd}");
        }
    }

    #[tokio::test]
    async fn server_request_opens_fixed_rng_client_aead_wire() {
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let cmd_key = command_key(&user_id(uuid));
        let server = Vmess::new(
            &[VmessUser {
                username: "alice".into(),
                uuid: uuid.into(),
                alter_id: 0,
            }],
            Arc::default(),
            Arc::default(),
        );
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let dst = Address::new("example.com", 443);
        let request = Request::new_with_rng(
            Security::Chacha20Poly1305,
            CMD_TCP,
            true,
            true,
            &mut SeqRng(7),
        );
        let wire = request
            .seal_aead_with_rng(
                &cmd_key,
                i64::try_from(now).unwrap(),
                &dst,
                &mut SeqRng(0x41),
            )
            .unwrap();
        let mut buffered = BufReader::new(replay(&wire).await);
        let (got_user, got_req, got_dst) = server.request(&mut buffered).await.unwrap();
        assert_eq!(got_user.as_deref(), Some("alice"));
        assert_eq!(got_req.key, request.key);
        assert_eq!(got_req.nonce, request.nonce);
        assert_eq!(got_req.response_header, request.response_header);
        assert_eq!(got_req.security, request.security);
        assert_eq!(got_req.option, request.option);
        assert_eq!(got_req.command, CMD_TCP);
        assert_eq!(got_dst, Some(dst));
    }

    #[tokio::test]
    async fn inbound_rejects_bad_crc_window_edges_and_staged_aead_failures() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use aes::cipher::{BlockCipherEncrypt, KeyInit};
        use concord_common::{FlowHandler, FlowMeta, Tasks, UdpFlow, UdpPayload, UdpReply};

        struct CountingHandler(Arc<AtomicUsize>);

        impl FlowHandler for CountingHandler {
            fn handle_tcp(&self, _: FlowMeta, _: BoxStream) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }

            fn handle_udp(&self, _: UdpFlow<'_>, _: UdpPayload<'_>, _: &Arc<dyn UdpReply>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
        let cmd_key = command_key(&user_id(uuid));
        let users = [VmessUser {
            username: "alice".into(),
            uuid: uuid.into(),
            alter_id: 0,
        }];
        let dst = Address::new("example.com", 443);

        // 1. Controlled clock ±120 s (accepted) vs ±121 s (rejected) on both sides.
        let fixed_now: u64 = 1_800_000_000;
        let auth_cipher = AuthIdCipher::new(&cmd_key);
        let win_server = Vmess::new(&users, Arc::default(), Arc::default());
        for (delta, accepted, rnd) in [
            (-121i64, false, [1, 0, 0, 1]),
            (-120i64, true, [1, 0, 0, 2]),
            (120i64, true, [1, 0, 0, 3]),
            (121i64, false, [1, 0, 0, 4]),
        ] {
            let stamp = i64::try_from(fixed_now).unwrap() + delta;
            let auth_id = auth_cipher.seal(stamp, rnd);
            assert_eq!(
                win_server.account_at(&auth_id, fixed_now).is_some(),
                accepted,
                "delta={delta}"
            );
        }

        let dispatches = Arc::new(AtomicUsize::new(0));
        let cx = Arc::new(InboundCx {
            name: "vmess-in".into(),
            special: None,
            handler: Arc::new(CountingHandler(dispatches.clone())),
            tasks: Tasks::default(),
        });
        let peer = Peer {
            src: "10.0.0.2:4000".parse().unwrap(),
            local: "10.0.0.1:443".parse().unwrap(),
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let server = Arc::new(Vmess::new(&users, Arc::default(), Arc::default()));

        // Helper running production Vmess::handle without closing the client write half,
        // proving early stop, zero response bytes, and zero flow dispatches.
        let run_handle_reject = |server: Arc<Vmess>, prefix: Vec<u8>| {
            let cx = cx.clone();
            let dispatches = dispatches.clone();
            async move {
                let (mut c, s) = tokio::io::duplex(4096);
                let task =
                    tokio::spawn(server.handle(Box::new(s), peer, cx, Mux::new(&Arc::default())));
                c.write_all(&prefix).await.unwrap();
                tokio::time::timeout(Duration::from_secs(1), task)
                    .await
                    .expect("handle must reject without reading further bytes")
                    .unwrap();
                let mut reply_bytes = Vec::new();
                c.read_to_end(&mut reply_bytes).await.unwrap();
                assert!(reply_bytes.is_empty(), "rejected handle must send 0 bytes");
                assert_eq!(dispatches.load(Ordering::SeqCst), 0);
            }
        };

        // 2. Bad CRC32 with valid timestamp: production handle rejects immediately after 16 bytes
        //    with zero response bytes and zero dispatches.
        let mut bad_crc_plain = [0u8; 16];
        bad_crc_plain[..8].copy_from_slice(&i64::try_from(now).unwrap().to_be_bytes());
        bad_crc_plain[8..12].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        let mut crc = crc32fast::hash(&bad_crc_plain[..12]).to_be_bytes();
        crc[3] ^= 0x01;
        bad_crc_plain[12..16].copy_from_slice(&crc);
        let auth_key: [u8; 16] = kdf(&cmd_key, "AES Auth ID Encryption", &[])[..16]
            .try_into()
            .unwrap();
        let mut block = aes::Block::from(bad_crc_plain);
        aes::Aes128::new(&auth_key.into()).encrypt_block(&mut block);
        let bad_crc_auth_id: [u8; 16] = block.into();
        run_handle_reject(server.clone(), bad_crc_auth_id.to_vec()).await;

        // 3. Bad length GCM tag only (byte 33, leaving 2-byte length ciphertext untouched):
        //    paired control proves the unmodified wire succeeds on a fresh empty replay table,
        //    bad-tag prefix stops at byte 42 with 0 response bytes via handle, and retrying the
        //    exact same unmodified wire on the same replay table is rejected.
        let req1 =
            Request::new_with_rng(Security::Aes128Gcm, CMD_TCP, false, false, &mut SeqRng(9));
        let valid_wire1 = req1
            .seal_aead_with_rng(
                &cmd_key,
                i64::try_from(now).unwrap(),
                &dst,
                &mut SeqRng(0x41),
            )
            .unwrap();
        let fresh1 = Vmess::new(&users, Arc::default(), Arc::default());
        let mut ok_ctrl1 = BufReader::new(replay(&valid_wire1).await);
        assert!(fresh1.request(&mut ok_ctrl1).await.is_some());

        let mut bad_len_prefix = valid_wire1[..16 + SEALED_LENGTH + 8].to_vec();
        bad_len_prefix[16 + SEALED_LENGTH - 1] ^= 0x01; // flip only the length GCM tag
        run_handle_reject(server.clone(), bad_len_prefix).await;
        run_handle_reject(server.clone(), valid_wire1).await;

        // 4. Bad header body GCM tag only (final tag byte, leaving all header ciphertext bytes
        //    intact so an unauthenticated decryption would otherwise parse cleanly):
        //    paired control proves unmodified wire succeeds on a fresh empty replay table,
        //    bad-tag wire is rejected with 0 response bytes via handle, and retrying the exact
        //    same unmodified wire on the same replay table is rejected.
        let req2 =
            Request::new_with_rng(Security::Aes128Gcm, CMD_TCP, false, false, &mut SeqRng(15));
        let valid_wire2 = req2
            .seal_aead_with_rng(
                &cmd_key,
                i64::try_from(now).unwrap(),
                &dst,
                &mut SeqRng(0x61),
            )
            .unwrap();
        let fresh2 = Vmess::new(&users, Arc::default(), Arc::default());
        let mut ok_ctrl2 = BufReader::new(replay(&valid_wire2).await);
        assert!(fresh2.request(&mut ok_ctrl2).await.is_some());

        let mut bad_body_wire = valid_wire2.clone();
        let last = bad_body_wire.len() - 1;
        bad_body_wire[last] ^= 0x01; // flip only the header body GCM tag
        run_handle_reject(server.clone(), bad_body_wire).await;
        run_handle_reject(server, valid_wire2).await;
    }
}
