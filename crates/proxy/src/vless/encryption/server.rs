use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use concord_common::BoxStream;
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey};
use ml_kem::{Decapsulate, KeyExport, Seed};
use rand::{Rng, RngExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};

use super::crypto::{Aead, Ctr};
use super::padding::Padding;
use super::record::{Encrypted, Session};
use super::{Mode, decode_raw_url_base64, invalid, parse_mlkem_public, parse_mode};
use crate::ctx::BuildError;

const TICKET_GRACE: Duration = Duration::from_secs(120);
const MAX_SESSIONS: usize = 16_384;
const MAX_REPLAY_KEYS: usize = 16_384;

mod wire {
    pub(super) const IV_LEN: usize = 16;
    pub(super) const X25519_KEY_LEN: usize = 32;
    pub(super) const MLKEM768_SEED_LEN: usize = 64;
    pub(super) const MLKEM768_EK_LEN: usize = 1184;
    pub(super) const MLKEM768_CT_LEN: usize = 1088;
    pub(super) const HASH32_LEN: usize = 32;
    pub(super) const TAG_LEN: usize = 16;
    pub(super) const SEALED_LEN_SIZE: usize = 2 + TAG_LEN;
    pub(super) const TICKET_LEN: usize = 16;
    pub(super) const SEALED_TICKET_SIZE: usize = TICKET_LEN + TAG_LEN;
    pub(super) const MIN_PFS_LEN: usize = MLKEM768_EK_LEN + X25519_KEY_LEN + TAG_LEN;
    pub(super) const PFS_EXCHANGE_LEN: usize = MLKEM768_CT_LEN + X25519_KEY_LEN + TAG_LEN;
    pub(super) const MAX_NONCE: [u8; 12] = [255; 12];
    pub(super) const EXPIRED_NOISE_MIN: usize = 1279;
    pub(super) const EXPIRED_NOISE_MAX: usize = 2279;
    pub(super) const MIN_RECORD_BODY: usize = 17;
    pub(super) const MAX_RECORD_BODY: usize = 17000;
}

use wire::*;

enum SecretKey {
    X25519(StaticSecret),
    MlKem(Box<DecapsulationKey>),
}

struct ServerRelay {
    key: SecretKey,
    public_bytes: Vec<u8>,
    hash: [u8; HASH32_LEN],
}

struct ServerSession {
    pfs_key: [u8; 64],
    expires: Instant,
    nfs_keys: HashSet<[u8; 32]>,
}

#[derive(Debug, PartialEq, Eq)]
enum ResumeOutcome {
    Accepted([u8; 64]),
    Expired,
    Replay,
}

struct SessionStore {
    sessions: HashMap<[u8; TICKET_LEN], ServerSession>,
    order: VecDeque<[u8; TICKET_LEN]>,
    total_replays: usize,
    max_sessions: usize,
    max_replays: usize,
}

impl SessionStore {
    fn new(max_sessions: usize, max_replays: usize) -> Self {
        Self {
            sessions: HashMap::new(),
            order: VecDeque::new(),
            total_replays: 0,
            max_sessions,
            max_replays,
        }
    }

    fn remove_ticket(&mut self, ticket: &[u8; TICKET_LEN]) -> bool {
        if let Some(session) = self.sessions.remove(ticket) {
            self.total_replays = self.total_replays.saturating_sub(session.nfs_keys.len());
            true
        } else {
            false
        }
    }

    fn sweep_expired(&mut self, now: Instant) {
        while let Some(&ticket) = self.order.front() {
            match self.sessions.get(&ticket) {
                Some(session) if session.expires > now => break,
                Some(_) => {
                    self.order.pop_front();
                    self.remove_ticket(&ticket);
                }
                None => {
                    self.order.pop_front();
                }
            }
        }
    }

    fn evict_oldest(&mut self) -> bool {
        while let Some(ticket) = self.order.pop_front() {
            if self.remove_ticket(&ticket) {
                return true;
            }
        }
        false
    }

    fn insert(&mut self, ticket: [u8; TICKET_LEN], pfs_key: [u8; 64], now: Instant, ttl: Duration) {
        self.sweep_expired(now);
        if self.max_sessions == 0 {
            return;
        }
        while self.sessions.len() >= self.max_sessions && self.evict_oldest() {}
        self.remove_ticket(&ticket);
        self.sessions.insert(
            ticket,
            ServerSession {
                pfs_key,
                expires: now + ttl,
                nfs_keys: HashSet::new(),
            },
        );
        self.order.push_back(ticket);
        if self.order.len() > self.max_sessions.saturating_mul(2) {
            self.order.retain(|t| self.sessions.contains_key(t));
        }
    }

    fn resume(
        &mut self,
        ticket: &[u8; TICKET_LEN],
        nfs_key: [u8; 32],
        now: Instant,
    ) -> ResumeOutcome {
        self.sweep_expired(now);
        match self.sessions.get(ticket) {
            None => return ResumeOutcome::Expired,
            Some(session) if session.expires <= now => {
                self.remove_ticket(ticket);
                return ResumeOutcome::Expired;
            }
            Some(session) if session.nfs_keys.contains(&nfs_key) => return ResumeOutcome::Replay,
            Some(_) => {}
        }
        while self.total_replays >= self.max_replays {
            let Some(victim) = self.order.pop_front() else {
                break;
            };
            if victim == *ticket {
                self.remove_ticket(ticket);
                return ResumeOutcome::Expired;
            }
            self.remove_ticket(&victim);
        }
        if self.total_replays >= self.max_replays {
            self.remove_ticket(ticket);
            return ResumeOutcome::Expired;
        }
        if let Some(session) = self.sessions.get_mut(ticket) {
            session.nfs_keys.insert(nfs_key);
            self.total_replays += 1;
            ResumeOutcome::Accepted(session.pfs_key)
        } else {
            ResumeOutcome::Expired
        }
    }
}

pub(crate) struct Server {
    relays: Vec<ServerRelay>,
    relays_length: usize,
    mode: Mode,
    seconds_from: u16,
    seconds_to: u16,
    padding: Padding,
    sessions: Mutex<SessionStore>,
}

impl Server {
    pub(crate) fn parse(value: &str) -> Result<Option<Arc<Self>>, BuildError> {
        if matches!(value, "" | "none") {
            return Ok(None);
        }
        Self::parse_enabled(value)
            .map(|s| Some(Arc::new(s)))
            .map_err(|e| BuildError::invalid(e.to_string()))
    }

    fn parse_enabled(value: &str) -> io::Result<Self> {
        let parts: Vec<_> = value.split('.').collect();
        let ["mlkem768x25519plus", mode, seconds, segments @ ..] = parts.as_slice() else {
            return Err(invalid("invalid decryption value"));
        };
        if segments.is_empty() {
            return Err(invalid("invalid decryption value"));
        }
        let mode = parse_mode(mode)?;
        let (seconds_from, seconds_to) = parse_seconds(seconds)?;
        let mut relays = Vec::new();
        let mut padding = Vec::new();
        let mut relays_length = 0usize;
        for part in segments {
            if part.len() < 20 {
                padding.push(*part);
                continue;
            }
            let bytes = decode_raw_url_base64(part)?;
            let (key, public_bytes, wire_len) = match bytes.len() {
                X25519_KEY_LEN => {
                    let raw: [u8; X25519_KEY_LEN] = bytes.as_slice().try_into().map_err(invalid)?;
                    let secret = StaticSecret::from(raw);
                    let public = XPublic::from(&secret).as_bytes().to_vec();
                    (
                        SecretKey::X25519(secret),
                        public,
                        X25519_KEY_LEN + HASH32_LEN,
                    )
                }
                MLKEM768_SEED_LEN => {
                    let seed = Seed::try_from(bytes.as_slice()).map_err(invalid)?;
                    let dk = DecapsulationKey::from_seed(seed);
                    let public = dk.encapsulation_key().to_bytes().to_vec();
                    (
                        SecretKey::MlKem(Box::new(dk)),
                        public,
                        MLKEM768_CT_LEN + HASH32_LEN,
                    )
                }
                _ => return Err(invalid("invalid secret key length")),
            };
            relays_length = relays_length
                .checked_add(wire_len)
                .ok_or_else(|| invalid("relay length overflow"))?;
            let hash = *blake3::hash(&public_bytes).as_bytes();
            relays.push(ServerRelay {
                key,
                public_bytes,
                hash,
            });
        }
        if relays.is_empty() {
            return Err(invalid("empty secret keys"));
        }
        Ok(Self {
            relays,
            relays_length: relays_length - HASH32_LEN,
            mode,
            seconds_from,
            seconds_to,
            padding: Padding::parse(&padding)?,
            sessions: Mutex::new(SessionStore::new(MAX_SESSIONS, MAX_REPLAY_KEYS)),
        })
    }

    fn allows_0rtt(&self) -> bool {
        self.seconds_from > 0 || self.seconds_to > 0
    }

    fn session_ttl(&self) -> Duration {
        Duration::from_secs(u64::from(self.seconds_from.max(self.seconds_to))) + TICKET_GRACE
    }

    fn draw_ticket_seconds(&self) -> u16 {
        let mut rng = rand::rng();
        if self.seconds_to == 0 {
            let pct = rng.random_range(50u32..100);
            ((u32::from(self.seconds_from) * pct) / 100) as u16
        } else if self.seconds_from == self.seconds_to {
            self.seconds_from
        } else {
            let lo = self.seconds_from.min(self.seconds_to);
            let hi = self.seconds_from.max(self.seconds_to);
            rng.random_range(lo..hi)
        }
    }

    fn open_relays(&self, buf: &mut [u8]) -> io::Result<([u8; IV_LEN], [u8; 32])> {
        let (iv_slice, mut relays) = buf
            .split_at_mut_checked(IV_LEN)
            .ok_or_else(|| invalid("short relay hello"))?;
        let iv: [u8; IV_LEN] = (&*iv_slice).try_into().map_err(invalid)?;
        let mut nfs_key = [0u8; 32];
        let mut last_ctr: Option<Ctr> = None;
        for (j, relay) in self.relays.iter().enumerate() {
            if let Some(ctr) = &mut last_ctr {
                let first = relays
                    .get_mut(..HASH32_LEN)
                    .ok_or_else(|| invalid("short relay exchange"))?;
                ctr.apply(first);
            }
            let exchange_len = match &relay.key {
                SecretKey::X25519(_) => X25519_KEY_LEN,
                SecretKey::MlKem(_) => MLKEM768_CT_LEN,
            };
            let (exchange, rest) = relays
                .split_at_mut_checked(exchange_len)
                .ok_or_else(|| invalid("short relay exchange"))?;
            if self.mode != Mode::Native {
                Ctr::new(&relay.public_bytes, iv).apply(exchange);
            }
            match &relay.key {
                SecretKey::X25519(secret) => {
                    let raw: [u8; X25519_KEY_LEN] = (&*exchange).try_into().map_err(invalid)?;
                    if raw[31] > 127 {
                        return Err(invalid(
                            "the highest bit of the last byte of the peer-sent X25519 public key is not 0",
                        ));
                    }
                    let shared = secret.diffie_hellman(&XPublic::from(raw));
                    if !shared.was_contributory() {
                        return Err(invalid("invalid peer X25519 public key"));
                    }
                    nfs_key.copy_from_slice(shared.as_bytes());
                }
                SecretKey::MlKem(dk) => {
                    let ct = Ciphertext::try_from(&*exchange).map_err(invalid)?;
                    let shared = dk.decapsulate(&ct);
                    nfs_key.copy_from_slice(shared.as_slice());
                }
            }
            let Some(next) = self.relays.get(j + 1) else {
                break;
            };
            let (hash_bytes, after) = rest
                .split_at_mut_checked(HASH32_LEN)
                .ok_or_else(|| invalid("short relay hash"))?;
            let mut ctr = Ctr::new(&nfs_key, iv);
            ctr.apply(hash_bytes);
            if hash_bytes != next.hash {
                return Err(invalid("unexpected hash32"));
            }
            last_ctr = Some(ctr);
            relays = after;
        }
        Ok((iv, nfs_key))
    }

    fn open_length(
        iv: &[u8; IV_LEN],
        nfs_key: &[u8; 32],
        sealed: &[u8; SEALED_LEN_SIZE],
    ) -> io::Result<(Aead, bool, usize)> {
        for use_aes in [true, false] {
            let mut aead = Aead::new(iv, nfs_key, use_aes)?;
            let mut buf = sealed.to_vec();
            if aead.open(&mut buf, &[]).is_ok() {
                let raw: [u8; 2] = buf.as_slice().try_into().map_err(invalid)?;
                return Ok((aead, use_aes, usize::from(u16::from_be_bytes(raw))));
            }
        }
        Err(invalid("failed to authenticate handshake length"))
    }

    pub(crate) async fn handshake(&self, mut io: BoxStream) -> io::Result<Encrypted> {
        let mut iv_and_relays = vec![0u8; IV_LEN + self.relays_length];
        io.read_exact(&mut iv_and_relays).await?;
        let (iv, nfs_key) = self.open_relays(&mut iv_and_relays)?;
        let mut sealed_len = [0u8; SEALED_LEN_SIZE];
        io.read_exact(&mut sealed_len).await?;
        let (mut nfs_aead, use_aes, length) = Self::open_length(&iv, &nfs_key, &sealed_len)?;
        if length == SEALED_TICKET_SIZE {
            self.handshake_0rtt(io, iv, nfs_key, &mut nfs_aead, use_aes)
                .await
        } else {
            self.handshake_1rtt(io, iv, nfs_key, &mut nfs_aead, use_aes, length)
                .await
        }
    }

    async fn handshake_0rtt(
        &self,
        mut io: BoxStream,
        iv: [u8; IV_LEN],
        nfs_key: [u8; 32],
        nfs_aead: &mut Aead,
        use_aes: bool,
    ) -> io::Result<Encrypted> {
        if !self.allows_0rtt() {
            return Err(invalid("0-RTT is not allowed"));
        }
        let mut sealed_ticket = [0u8; SEALED_TICKET_SIZE];
        io.read_exact(&mut sealed_ticket).await?;
        let mut opened = sealed_ticket.to_vec();
        nfs_aead.open(&mut opened, &[])?;
        let ticket: [u8; TICKET_LEN] = opened.as_slice().try_into().map_err(invalid)?;
        let outcome =
            concord_common::sync::lock(&self.sessions).resume(&ticket, nfs_key, Instant::now());
        let pfs_key = match outcome {
            ResumeOutcome::Accepted(pfs_key) => pfs_key,
            ResumeOutcome::Replay => return Err(invalid("replay detected")),
            ResumeOutcome::Expired => {
                // Invalid-header noise tells mihomo and Concord clients to drop the cached ticket.
                let noise = expired_ticket_noise();
                let _ = io.write_all(&noise).await;
                let _ = io.flush().await;
                return Err(invalid("expired ticket"));
            }
        };
        let mut united = Vec::with_capacity(pfs_key.len() + nfs_key.len());
        united.extend_from_slice(&pfs_key);
        united.extend_from_slice(&nfs_key);
        let server_random: [u8; IV_LEN] = rand::rng().random();
        let send = Aead::new(&server_random, &united, use_aes)?;
        let recv = Aead::new(&sealed_ticket, &united, use_aes)?;
        Ok(Encrypted::new(
            io,
            Session {
                united: Arc::from(united),
                send,
                recv: Some(recv),
                aes: use_aes,
                iv: server_random,
                recv_iv: Some(iv),
                padding: None,
                prewrite: server_random.to_vec(),
                resume: None,
                random: self.mode == Mode::Random,
            },
        ))
    }

    async fn handshake_1rtt(
        &self,
        mut io: BoxStream,
        iv: [u8; IV_LEN],
        nfs_key: [u8; 32],
        nfs_aead: &mut Aead,
        use_aes: bool,
        length: usize,
    ) -> io::Result<Encrypted> {
        if length < MIN_PFS_LEN {
            return Err(invalid("too short length"));
        }
        let mut pfs_pub = vec![0u8; length];
        io.read_exact(&mut pfs_pub).await?;
        nfs_aead.open(&mut pfs_pub, &[])?;
        let (ek_bytes, rest) = pfs_pub
            .split_at_checked(MLKEM768_EK_LEN)
            .ok_or_else(|| invalid("short PFS public key"))?;
        let peer_x_bytes: [u8; X25519_KEY_LEN] = rest
            .get(..X25519_KEY_LEN)
            .ok_or_else(|| invalid("short PFS public key"))?
            .try_into()
            .map_err(invalid)?;
        let (ct, mlkem_shared) = parse_mlkem_public(ek_bytes)?
            .encapsulate()
            .map_err(invalid)?;
        let server_x = StaticSecret::from(rand::rng().random::<[u8; X25519_KEY_LEN]>());
        let x_shared = server_x.diffie_hellman(&XPublic::from(peer_x_bytes));
        if !x_shared.was_contributory() {
            return Err(invalid("invalid peer ephemeral X25519 key"));
        }
        let mut pfs_key = [0u8; 64];
        pfs_key[..32].copy_from_slice(mlkem_shared.as_ref());
        pfs_key[32..].copy_from_slice(x_shared.as_bytes());
        let mut server_pfs_pub = Vec::with_capacity(MLKEM768_CT_LEN + X25519_KEY_LEN);
        server_pfs_pub.extend_from_slice(ct.as_ref());
        server_pfs_pub.extend_from_slice(XPublic::from(&server_x).as_bytes());
        let mut united = Vec::with_capacity(pfs_key.len() + nfs_key.len());
        united.extend_from_slice(&pfs_key);
        united.extend_from_slice(&nfs_key);
        let mut send = Aead::new(&server_pfs_pub, &united, use_aes)?;
        let client_pfs_ctx = pfs_pub
            .get(..MLKEM768_EK_LEN + X25519_KEY_LEN)
            .ok_or_else(|| invalid("short PFS public key"))?;
        let recv = Aead::new(client_pfs_ctx, &united, use_aes)?;

        let mut ticket: [u8; TICKET_LEN] = rand::rng().random();
        let seconds = self.draw_ticket_seconds();
        ticket[..2].copy_from_slice(&seconds.to_be_bytes());
        if seconds > 0 {
            concord_common::sync::lock(&self.sessions).insert(
                ticket,
                pfs_key,
                Instant::now(),
                self.session_ttl(),
            );
        }

        self.write_server_hello(&mut io, nfs_aead, &mut send, &server_pfs_pub, &ticket)
            .await?;

        let mut pad_len_sealed = [0u8; SEALED_LEN_SIZE];
        io.read_exact(&mut pad_len_sealed).await?;
        let mut pad_len_plain = pad_len_sealed.to_vec();
        nfs_aead.open(&mut pad_len_plain, &[])?;
        let pad_len_raw: [u8; 2] = pad_len_plain.as_slice().try_into().map_err(invalid)?;
        let pad_len = usize::from(u16::from_be_bytes(pad_len_raw));
        if pad_len < TAG_LEN {
            return Err(invalid("short client padding"));
        }
        let mut pad_body = vec![0u8; pad_len];
        io.read_exact(&mut pad_body).await?;
        nfs_aead.open(&mut pad_body, &[])?;

        Ok(Encrypted::new(
            io,
            Session {
                united: Arc::from(united),
                send,
                recv: Some(recv),
                aes: use_aes,
                iv: ticket,
                recv_iv: Some(iv),
                padding: None,
                prewrite: Vec::new(),
                resume: None,
                random: self.mode == Mode::Random,
            },
        ))
    }

    async fn write_server_hello(
        &self,
        io: &mut BoxStream,
        nfs_aead: &Aead,
        send: &mut Aead,
        server_pfs_pub: &[u8],
        ticket: &[u8; TICKET_LEN],
    ) -> io::Result<()> {
        let (lens, gaps) = self.padding.sample();
        let padding_len: usize = lens.iter().sum();
        let body_plain_len = padding_len
            .checked_sub(SEALED_LEN_SIZE + TAG_LEN)
            .ok_or_else(|| invalid("padding shorter than header and tag"))?;
        let pad_body_len = u16::try_from(padding_len - SEALED_LEN_SIZE).map_err(invalid)?;

        let mut hello = Vec::with_capacity(PFS_EXCHANGE_LEN + SEALED_TICKET_SIZE + padding_len);
        let mut sealed_pfs = server_pfs_pub.to_vec();
        nfs_aead.seal_nonce(&mut sealed_pfs, &[], MAX_NONCE)?;
        hello.extend_from_slice(&sealed_pfs);

        let mut sealed_ticket = ticket.to_vec();
        send.seal(&mut sealed_ticket, &[])?;
        hello.extend_from_slice(&sealed_ticket);

        let mut sealed_pad_len = pad_body_len.to_be_bytes().to_vec();
        send.seal(&mut sealed_pad_len, &[])?;
        hello.extend_from_slice(&sealed_pad_len);

        let mut sealed_pad_body = vec![0u8; body_plain_len];
        send.seal(&mut sealed_pad_body, &[])?;
        hello.extend_from_slice(&sealed_pad_body);

        let mut remaining = hello.as_slice();
        for (i, &len) in lens.iter().enumerate() {
            let take = len
                + if i == 0 {
                    PFS_EXCHANGE_LEN + SEALED_TICKET_SIZE
                } else {
                    0
                };
            if take > 0 {
                let (part, rest) = remaining
                    .split_at_checked(take)
                    .ok_or_else(|| invalid("padding split out of range"))?;
                io.write_all(part).await?;
                remaining = rest;
            }
            if let Some(gap) = gaps.get(i).filter(|g| !g.is_zero()) {
                io.flush().await?;
                tokio::time::sleep(*gap).await;
            }
        }
        io.flush().await
    }
}

fn parse_seconds(token: &str) -> io::Result<(u16, u16)> {
    let trimmed = token.strip_suffix('s').unwrap_or(token);
    let mut parts = trimmed.splitn(2, '-');
    let from: i64 = parts
        .next()
        .ok_or_else(|| invalid("invalid decryption seconds"))?
        .parse()
        .map_err(invalid)?;
    let to: i64 = match parts.next() {
        Some(part) => part.parse().map_err(invalid)?,
        None => 0,
    };
    if from < 0 || to < 0 || from > i64::from(u16::MAX) || to > i64::from(u16::MAX) {
        return Err(invalid("decryption ticket seconds must be in 0..=65535"));
    }
    Ok((from as u16, to as u16))
}

fn valid_record_header(h: &[u8]) -> bool {
    let Some(&[b0, b1, b2, b3, b4]) = h.get(..5) else {
        return false;
    };
    if b0 != 23 || b1 != 3 || b2 != 3 {
        return false;
    }
    let len = usize::from(u16::from_be_bytes([b3, b4]));
    (MIN_RECORD_BODY..=MAX_RECORD_BODY).contains(&len)
}

fn expired_ticket_noise() -> Vec<u8> {
    let mut rng = rand::rng();
    let len = rng.random_range(EXPIRED_NOISE_MIN..EXPIRED_NOISE_MAX);
    let mut noise = vec![0u8; len];
    loop {
        rng.fill_bytes(&mut noise);
        if !valid_record_header(&noise)
            && noise
                .get(IV_LEN..)
                .is_some_and(|tail| !valid_record_header(tail))
        {
            return noise;
        }
    }
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
