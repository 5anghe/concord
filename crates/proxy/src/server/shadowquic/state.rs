//! Pure per-socket state machine, per-client/global rate & capture budgets, two-tier
//! tentative/formal routing decisions, and QUIC header classifiers (`jls_forwarder.go`).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use aws_lc_rs::{constant_time, hmac};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Signs an 8-byte random nonce into a 16-byte server CID (`nonce || HMAC-SHA256(key, nonce)[..8]`).
pub(super) fn sign_cid(key: &hmac::Key, nonce: &[u8; CID_NONCE_LEN]) -> [u8; LOCAL_CID_LEN] {
    let tag = hmac::sign(key, nonce);
    let mut out = [0u8; LOCAL_CID_LEN];
    let (head, tail) = out.split_at_mut(CID_NONCE_LEN);
    head.copy_from_slice(nonce);
    if let Some(mac) = tag.as_ref().get(..CID_TAG_LEN) {
        tail.copy_from_slice(mac);
    }
    out
}

fn verify_cid_mac(key: &hmac::Key, cid: &[u8; LOCAL_CID_LEN]) -> bool {
    let (Some(nonce), Some(mac)) = (cid.get(..CID_NONCE_LEN), cid.get(CID_NONCE_LEN..)) else {
        return false;
    };
    let tag = hmac::sign(key, nonce);
    let Some(expected) = tag.as_ref().get(..CID_TAG_LEN) else {
        return false;
    };
    constant_time::verify_slices_are_equal(expected, mac).is_ok()
}

use super::forwarder::{
    AUTH_CAPTURE_TTL, AUTH_DRAIN_TTL, AUTH_PER_CLIENT_RATE_PER_SEC, AUTH_RATE_PER_SEC,
    CID_NONCE_LEN, CID_TAG_LEN, FALLBACK_QUEUE, FORWARD_PER_CLIENT_RATE_PER_SEC,
    FORWARD_RATE_PER_SEC, LOCAL_CID_LEN, MAX_AUTHENTICATING_CONNS,
    MAX_AUTHENTICATING_CONNS_PER_CLIENT, MAX_CAPTURE_BYTES_PER_CLIENT, MAX_CAPTURE_BYTES_PER_CONN,
    MAX_CAPTURE_BYTES_PER_SERVER, MAX_DCID_LEN, MAX_DRAINING_CIDS, MAX_FORWARD_CONNS,
    MAX_FORWARD_CONNS_PER_CLIENT, MAX_TENTATIVE_CLIENTS, MAX_TENTATIVE_FORWARDS,
    MAX_TENTATIVE_PATHS_PER_CLIENT, MIN_DCID_LEN, MIN_QUIC_INITIAL_LEN, QUIC_V1_BYTES,
    TENTATIVE_PER_CLIENT_RATE_PER_SEC, TENTATIVE_RATE_PER_SEC, UpstreamTarget,
};

pub(super) struct SpawnJob {
    pub(super) peer: SocketAddr,
    pub(super) initial: Vec<Vec<u8>>,
    pub(super) rx: mpsc::Receiver<Vec<u8>>,
    pub(super) upstream: UpstreamTarget,
    pub(super) tentative: Option<(u64, CancellationToken, mpsc::Sender<Vec<u8>>)>,
}

#[derive(Clone, Copy)]
struct TokenBucket {
    tokens: f64,
    updated: Instant,
}

impl TokenBucket {
    fn new(burst: f64, now: Instant) -> Self {
        Self {
            tokens: burst,
            updated: now,
        }
    }

    fn refill(&mut self, rate: f64, burst: f64, now: Instant) {
        if let Some(elapsed) = now.checked_duration_since(self.updated) {
            self.tokens = (self.tokens + elapsed.as_secs_f64() * rate).min(burst);
            self.updated = now;
        }
    }

    fn has_token(&mut self, rate: f64, burst: f64, now: Instant) -> bool {
        self.refill(rate, burst, now);
        self.tokens >= 1.0
    }

    fn allow(&mut self, rate: f64, burst: f64, now: Instant) -> bool {
        self.refill(rate, burst, now);
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

pub(super) struct ClientBudget {
    pub(super) authenticating: usize,
    captured_bytes: usize,
    pub(super) tentatives: usize,
    pub(super) fallbacks: usize,
    auth_rate: TokenBucket,
    tentative_rate: TokenBucket,
    fallback_rate: TokenBucket,
    pub(super) last_seen: Instant,
}

impl ClientBudget {
    fn new(now: Instant) -> Self {
        Self {
            authenticating: 0,
            captured_bytes: 0,
            tentatives: 0,
            fallbacks: 0,
            auth_rate: TokenBucket::new(AUTH_PER_CLIENT_RATE_PER_SEC, now),
            tentative_rate: TokenBucket::new(TENTATIVE_PER_CLIENT_RATE_PER_SEC, now),
            fallback_rate: TokenBucket::new(FORWARD_PER_CLIENT_RATE_PER_SEC, now),
            last_seen: now,
        }
    }

    pub(super) fn is_idle(&self) -> bool {
        self.authenticating == 0
            && self.captured_bytes == 0
            && self.tentatives == 0
            && self.fallbacks == 0
    }
}

pub(super) struct AuthenticatingFlow {
    pub(super) peer: SocketAddr,
    /// Client's Initial SCID (becomes the DCID of a post-auth `Endpoint::initial_close`).
    pub(super) client_scid: Vec<u8>,
    pub(super) packets: Vec<Vec<u8>>,
    pub(super) bytes: usize,
    pub(super) overflow: bool,
    pub(super) started: Instant,
}

pub(super) struct TentativeEntry {
    pub(super) seq: u64,
    pub(super) tx: mpsc::Sender<Vec<u8>>,
    pub(super) cancel: CancellationToken,
}

pub(super) struct ForwardState {
    /// Authenticated server local CIDs (initial SCID of each live authenticated session).
    pub(super) authenticated_cids: HashMap<[u8; LOCAL_CID_LEN], usize>,
    /// Client original DCIDs of live authenticated sessions (so retransmitted Initials stay in quinn).
    pub(super) authenticated_orig_dcids: HashMap<Vec<u8>, usize>,
    /// Per-socket HMAC key used to recognize statelessly tagged CIDs (including `NEW_CONNECTION_ID`).
    cid_mac_key: hmac::Key,
    pub(super) authenticated_count: usize,
    /// When `authenticated_count` last dropped to 0, so migrated extra CIDs drain for `AUTH_DRAIN_TTL`.
    pub(super) last_auth_closed: Option<Instant>,
    /// Recently closed authenticated `initial_scid`s kept for `AUTH_DRAIN_TTL` to absorb late `CONNECTION_CLOSE`.
    pub(super) draining_cids: HashMap<[u8; LOCAL_CID_LEN], Instant>,
    /// One-shot outgoing Initial close permits keyed by client SCID (the close packet's DCID)
    /// for authenticated ClientHellos rejected post-auth (`Endpoint::initial_close` uses a fresh SCID).
    pub(super) close_permits: HashMap<Vec<u8>, Instant>,
    /// Pre-authentication QUIC v1 Initial captures keyed by client `orig_dcid`.
    pub(super) authenticating: HashMap<Vec<u8>, AuthenticatingFlow>,
    pub(super) captured_bytes_total: usize,
    /// Tier-1 tentative forwards (evictable when full, promoted on first verified upstream reply).
    pub(super) tentatives: HashMap<SocketAddr, TentativeEntry>,
    pub(super) tentative_seq: u64,
    /// Tier-2 formal camouflage forwards (120 s idle lifetime).
    pub(super) fallbacks: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>,
    /// Per-client-IP counts, byte caps, and rate buckets (`jls_forwarder.go:137-147`).
    pub(super) clients: HashMap<IpAddr, ClientBudget>,
    auth_rate: TokenBucket,
    tentative_rate: TokenBucket,
    fallback_rate: TokenBucket,
    pub(super) upstream: UpstreamTarget,
}

impl ForwardState {
    pub(super) fn new(upstream: UpstreamTarget, cid_mac_key: hmac::Key, now: Instant) -> Self {
        Self {
            authenticated_cids: HashMap::new(),
            authenticated_orig_dcids: HashMap::new(),
            cid_mac_key,
            authenticated_count: 0,
            last_auth_closed: None,
            draining_cids: HashMap::new(),
            close_permits: HashMap::new(),
            authenticating: HashMap::new(),
            captured_bytes_total: 0,
            tentatives: HashMap::new(),
            tentative_seq: 0,
            fallbacks: HashMap::new(),
            clients: HashMap::new(),
            auth_rate: TokenBucket::new(AUTH_RATE_PER_SEC, now),
            tentative_rate: TokenBucket::new(TENTATIVE_RATE_PER_SEC, now),
            fallback_rate: TokenBucket::new(FORWARD_RATE_PER_SEC, now),
            upstream,
        }
    }

    fn client_mut(&mut self, ip: IpAddr, now: Instant) -> Option<&mut ClientBudget> {
        if self.clients.contains_key(&ip) {
            let entry = self.clients.get_mut(&ip)?;
            entry.last_seen = now;
            return Some(entry);
        }
        if self.clients.len() >= MAX_TENTATIVE_CLIENTS {
            let victim = self
                .clients
                .iter()
                .filter(|(_, c)| c.is_idle())
                .min_by_key(|(_, c)| c.last_seen)
                .map(|(k, _)| *k);
            let k = victim?;
            self.clients.remove(&k);
        }
        self.clients.insert(ip, ClientBudget::new(now));
        self.clients.get_mut(&ip)
    }

    pub(super) fn drop_authenticating(&mut self, orig_dcid: &[u8]) -> Option<AuthenticatingFlow> {
        let flow = self.authenticating.remove(orig_dcid)?;
        self.captured_bytes_total = self.captured_bytes_total.saturating_sub(flow.bytes);
        if let Some(client) = self.clients.get_mut(&flow.peer.ip()) {
            client.authenticating = client.authenticating.saturating_sub(1);
            client.captured_bytes = client.captured_bytes.saturating_sub(flow.bytes);
        }
        Some(flow)
    }

    pub(super) fn insert_draining_cid(&mut self, cid: [u8; LOCAL_CID_LEN], now: Instant) {
        self.draining_cids.retain(|_, until| *until > now);
        if self.draining_cids.len() >= MAX_DRAINING_CIDS
            && let Some(oldest) = self
                .draining_cids
                .iter()
                .min_by_key(|(_, until)| **until)
                .map(|(k, _)| *k)
        {
            self.draining_cids.remove(&oldest);
        }
        self.draining_cids.insert(cid, now + AUTH_DRAIN_TTL);
    }

    pub(super) fn insert_close_permit(
        &mut self,
        client_scid: Vec<u8>,
        started: Instant,
        now: Instant,
    ) {
        self.close_permits.retain(|_, until| *until > now);
        if !self.close_permits.contains_key(&client_scid)
            && self.close_permits.len() >= MAX_AUTHENTICATING_CONNS
        {
            return;
        }
        let until = started + AUTH_CAPTURE_TTL;
        if until > now {
            self.close_permits.insert(client_scid, until);
        }
    }

    pub(super) fn take_close_permit(&mut self, dcid: &[u8], now: Instant) -> bool {
        self.close_permits
            .remove(dcid)
            .is_some_and(|until| until > now)
    }

    fn is_known_server_cid(&self, cid: &[u8; LOCAL_CID_LEN], now: Instant) -> bool {
        if self.authenticated_cids.contains_key(cid)
            || self
                .draining_cids
                .get(cid)
                .is_some_and(|until| *until > now)
        {
            return true;
        }
        let mac_window_active = self.authenticated_count > 0
            || self
                .last_auth_closed
                .is_some_and(|closed| now.saturating_duration_since(closed) < AUTH_DRAIN_TTL);
        mac_window_active && verify_cid_mac(&self.cid_mac_key, cid)
    }

    fn reserve_capture(&mut self, ip: IpAddr, len: usize, now: Instant) -> bool {
        if len > MAX_CAPTURE_BYTES_PER_CONN
            || self.captured_bytes_total.saturating_add(len) > MAX_CAPTURE_BYTES_PER_SERVER
        {
            return false;
        }
        let Some(client) = self.client_mut(ip, now) else {
            return false;
        };
        if client.captured_bytes.saturating_add(len) > MAX_CAPTURE_BYTES_PER_CLIENT {
            return false;
        }
        client.captured_bytes += len;
        self.captured_bytes_total += len;
        true
    }

    fn capture_more(&mut self, orig_dcid: &[u8], data: &[u8], now: Instant) {
        let Some((peer_ip, overflow, cur_bytes)) = self
            .authenticating
            .get(orig_dcid)
            .map(|f| (f.peer.ip(), f.overflow, f.bytes))
        else {
            return;
        };
        if overflow {
            return;
        }
        let ok = cur_bytes.saturating_add(data.len()) <= MAX_CAPTURE_BYTES_PER_CONN
            && self.reserve_capture(peer_ip, data.len(), now);
        if let Some(flow) = self.authenticating.get_mut(orig_dcid) {
            if ok {
                flow.packets.push(data.to_vec());
                flow.bytes += data.len();
            } else {
                let release = flow.bytes;
                flow.packets.clear();
                flow.bytes = 0;
                flow.overflow = true;
                self.captured_bytes_total = self.captured_bytes_total.saturating_sub(release);
                if let Some(client) = self.clients.get_mut(&peer_ip) {
                    client.captured_bytes = client.captured_bytes.saturating_sub(release);
                }
            }
        }
    }
}

pub(super) fn classify_datagram(
    guard: &mut ForwardState,
    peer: SocketAddr,
    data: &[u8],
    now: Instant,
) -> (bool, Option<SpawnJob>, Option<CancellationToken>) {
    let Some(&first) = data.first() else {
        return (false, None, None);
    };

    // 1. Short-header QUIC packet (bit 7 == 0; bit 6 may be 0 under RFC 9287 QUIC Bit Greasing):
    // check authenticated/draining CID first (`transport.go:622`), allowing passive NAT rebinding
    // and active migration without leaking 1-RTT traffic upstream.
    if first & 0x80 == 0 {
        if let Some(cid) = parse_short_header_dcid(data)
            && guard.is_known_server_cid(&cid, now)
        {
            return (true, None, None);
        }
        return route_camouflage(guard, peer, data, now);
    }

    // 2. Existing promoted fallback flow for this peer (`transport.go:591-594`).
    if let Some(tx) = guard.fallbacks.get(&peer) {
        let _ = tx.try_send(data.to_vec());
        return (false, None, None);
    }

    // 3. QUIC v1 Initial: recognize known server CID first (RFC 9000 §7.2: client's second flight
    // such as jls-quic-go's coalesced `Initial(ACK) + Handshake(ClientFinished)` carries
    // `DCID = initial_scid`), then authenticated `orig_dcid`, else capture for JLS authentication.
    if let Some(orig_dcid) = parse_quic_v1_initial(data) {
        if let Ok(cid) = <[u8; LOCAL_CID_LEN]>::try_from(orig_dcid.as_slice())
            && guard.is_known_server_cid(&cid, now)
        {
            return (true, None, None);
        }
        if guard.authenticated_orig_dcids.contains_key(&orig_dcid) {
            return (true, None, None);
        }
        if guard.authenticating.contains_key(&orig_dcid) {
            guard.capture_more(&orig_dcid, data, now);
            return (true, None, None);
        }
        if start_authenticating(guard, peer, orig_dcid, data, now) {
            return (true, None, None);
        }
        // Authentication slots/rate exhausted: drop silently (`jls_forwarder.go:671-675`).
        return (false, None, None);
    }

    // 4. Long-header non-Initial (or RFC 9287 greased v1 Initial/Handshake) belonging to a known
    // CID or authenticating flow. Non-v1 versions are never delivered to `quinn` (preventing
    // `Endpoint::handle` `UnsupportedVersion` -> `VersionNegotiate` reflection): a known server
    // CID silently drops non-v1 packets (`jls-quic-go` `connection.go:1168-1179`) while still
    // accepting RFC 9287 greased v1 Handshake/Initial packets (`packet_builder.rs:127`, where
    // `version == QUIC_V1_BYTES` can never trigger `UnsupportedVersion`); pre-auth `authenticating`
    // flows have not sent `EncryptedExtensions` yet so they require both Fixed Bit = 1 and v1,
    // with everything else falling through to step 5 `route_camouflage`.
    if first & 0x80 != 0
        && let Some(dcid) = parse_long_header_dcid(data)
    {
        let is_v1 = data.get(1..5) == Some(&QUIC_V1_BYTES);
        if let Ok(cid) = <[u8; LOCAL_CID_LEN]>::try_from(dcid)
            && guard.is_known_server_cid(&cid, now)
        {
            return (is_v1, None, None);
        }
        if first & 0x40 != 0 && is_v1 && guard.authenticating.contains_key(dcid) {
            guard.capture_more(dcid, data, now);
            return (true, None, None);
        }
    }

    // 5. Everything else (QUIC v2, greased fixed bit, non-QUIC UDP): tentative camouflage forward.
    route_camouflage(guard, peer, data, now)
}

fn start_authenticating(
    guard: &mut ForwardState,
    peer: SocketAddr,
    orig_dcid: Vec<u8>,
    data: &[u8],
    now: Instant,
) -> bool {
    if guard.authenticating.len() >= MAX_AUTHENTICATING_CONNS {
        return false;
    }
    let ip = peer.ip();
    if guard
        .clients
        .get(&ip)
        .is_some_and(|c| c.authenticating >= MAX_AUTHENTICATING_CONNS_PER_CLIENT)
    {
        return false;
    }
    if !guard
        .auth_rate
        .allow(AUTH_RATE_PER_SEC, AUTH_RATE_PER_SEC, now)
    {
        return false;
    }
    let Some(client) = guard.client_mut(ip, now) else {
        return false;
    };
    if !client.auth_rate.allow(
        AUTH_PER_CLIENT_RATE_PER_SEC,
        AUTH_PER_CLIENT_RATE_PER_SEC,
        now,
    ) {
        return false;
    }
    client.authenticating += 1;
    let reserved = guard.reserve_capture(ip, data.len(), now);
    let flow = AuthenticatingFlow {
        peer,
        client_scid: parse_long_header_scid_bytes(data)
            .unwrap_or_default()
            .to_vec(),
        packets: if reserved {
            vec![data.to_vec()]
        } else {
            Vec::new()
        },
        bytes: if reserved { data.len() } else { 0 },
        overflow: !reserved,
        started: now,
    };
    guard.authenticating.insert(orig_dcid, flow);
    true
}

fn route_camouflage(
    guard: &mut ForwardState,
    peer: SocketAddr,
    data: &[u8],
    now: Instant,
) -> (bool, Option<SpawnJob>, Option<CancellationToken>) {
    if let Some(tx) = guard.fallbacks.get(&peer) {
        let _ = tx.try_send(data.to_vec());
        return (false, None, None);
    }
    if let Some(entry) = guard.tentatives.get(&peer) {
        let _ = entry.tx.try_send(data.to_vec());
        return (false, None, None);
    }

    let ip = peer.ip();
    // Enforce global + per-client creation rate BEFORE evicting an existing tentative
    // (`jls_forwarder.go:951-979`), so rate-limited packets never cancel a live entry.
    if !guard
        .tentative_rate
        .has_token(TENTATIVE_RATE_PER_SEC, TENTATIVE_RATE_PER_SEC, now)
    {
        return (false, None, None);
    }
    let Some(client) = guard.client_mut(ip, now) else {
        return (false, None, None);
    };
    if !client.tentative_rate.has_token(
        TENTATIVE_PER_CLIENT_RATE_PER_SEC,
        TENTATIVE_PER_CLIENT_RATE_PER_SEC,
        now,
    ) {
        return (false, None, None);
    }

    let per_client_full = guard
        .clients
        .get(&ip)
        .is_some_and(|c| c.tentatives >= MAX_TENTATIVE_PATHS_PER_CLIENT);
    let global_full = guard.tentatives.len() >= MAX_TENTATIVE_FORWARDS;

    let mut evicted = None;
    if per_client_full || global_full {
        let victim = guard
            .tentatives
            .iter()
            .filter(|(addr, _)| !per_client_full || addr.ip() == ip)
            .min_by_key(|(_, e)| e.seq)
            .map(|(addr, _)| *addr);
        if let Some(victim_addr) = victim
            && let Some(old) = guard.tentatives.remove(&victim_addr)
        {
            if let Some(c) = guard.clients.get_mut(&victim_addr.ip()) {
                c.tentatives = c.tentatives.saturating_sub(1);
            }
            evicted = Some(old.cancel);
        } else {
            return (false, None, None);
        }
    }

    let _ = guard
        .tentative_rate
        .allow(TENTATIVE_RATE_PER_SEC, TENTATIVE_RATE_PER_SEC, now);
    if let Some(client) = guard.clients.get_mut(&ip) {
        let _ = client.tentative_rate.allow(
            TENTATIVE_PER_CLIENT_RATE_PER_SEC,
            TENTATIVE_PER_CLIENT_RATE_PER_SEC,
            now,
        );
        client.tentatives += 1;
    }

    guard.tentative_seq = guard.tentative_seq.wrapping_add(1);
    let seq = guard.tentative_seq;
    let (tx, rx) = mpsc::channel(FALLBACK_QUEUE);
    let cancel = CancellationToken::new();
    guard.tentatives.insert(
        peer,
        TentativeEntry {
            seq,
            tx: tx.clone(),
            cancel: cancel.clone(),
        },
    );
    let job = SpawnJob {
        peer,
        initial: vec![data.to_vec()],
        rx,
        upstream: guard.upstream.clone(),
        tentative: Some((seq, cancel, tx)),
    };
    (false, Some(job), evicted)
}

pub(super) fn reserve_formal_slot(guard: &mut ForwardState, ip: IpAddr, now: Instant) -> bool {
    if guard.fallbacks.len() >= MAX_FORWARD_CONNS {
        return false;
    }
    if guard
        .clients
        .get(&ip)
        .is_some_and(|c| c.fallbacks >= MAX_FORWARD_CONNS_PER_CLIENT)
    {
        return false;
    }
    if !guard
        .fallback_rate
        .allow(FORWARD_RATE_PER_SEC, FORWARD_RATE_PER_SEC, now)
    {
        return false;
    }
    let Some(client) = guard.client_mut(ip, now) else {
        return false;
    };
    if !client.fallback_rate.allow(
        FORWARD_PER_CLIENT_RATE_PER_SEC,
        FORWARD_PER_CLIENT_RATE_PER_SEC,
        now,
    ) {
        return false;
    }
    client.fallbacks += 1;
    true
}

pub(super) fn prepare_formal_fallback(
    guard: &mut ForwardState,
    peer: SocketAddr,
    initial: Vec<Vec<u8>>,
    now: Instant,
) -> Option<SpawnJob> {
    if let Some(existing) = guard.fallbacks.get(&peer) {
        for pkt in initial {
            let _ = existing.try_send(pkt);
        }
        return None;
    }
    if !reserve_formal_slot(guard, peer.ip(), now) {
        return None;
    }
    let (tx, rx) = mpsc::channel(FALLBACK_QUEUE);
    guard.fallbacks.insert(peer, tx);
    Some(SpawnJob {
        peer,
        initial,
        rx,
        upstream: guard.upstream.clone(),
        tentative: None,
    })
}

/// Returns the client's original DCID if `data` is a well-formed QUIC v1 Initial datagram
/// (>= 1200 bytes, Long Header, Fixed Bit = 1, Initial packet type, version 0x00000001,
/// DCID length 8..=20). Everything else goes to camouflage forwarding.
pub(super) fn parse_quic_v1_initial(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < MIN_QUIC_INITIAL_LEN {
        return None;
    }
    let first = *data.first()?;
    if first & 0xf0 != 0xc0 {
        return None;
    }
    if data.get(1..5)? != QUIC_V1_BYTES {
        return None;
    }
    let dcid_len = usize::from(*data.get(5)?);
    if !(MIN_DCID_LEN..=MAX_DCID_LEN).contains(&dcid_len) {
        return None;
    }
    Some(data.get(6..6 + dcid_len)?.to_vec())
}

pub(super) fn parse_long_header_dcid(data: &[u8]) -> Option<&[u8]> {
    let dcid_len = usize::from(*data.get(5)?);
    data.get(6..6 + dcid_len)
}

fn parse_long_header_scid_bytes(data: &[u8]) -> Option<&[u8]> {
    if data.get(1..5) != Some(&QUIC_V1_BYTES) {
        return None;
    }
    let dcid_len = usize::from(*data.get(5)?);
    let scid_len_pos = 6 + dcid_len;
    let scid_len = usize::from(*data.get(scid_len_pos)?);
    if scid_len > MAX_DCID_LEN {
        return None;
    }
    data.get(scid_len_pos + 1..scid_len_pos + 1 + scid_len)
}

pub(super) fn parse_long_header_scid(data: &[u8]) -> Option<[u8; LOCAL_CID_LEN]> {
    parse_long_header_scid_bytes(data)?.try_into().ok()
}

fn parse_short_header_dcid(data: &[u8]) -> Option<[u8; LOCAL_CID_LEN]> {
    data.get(1..1 + LOCAL_CID_LEN)?.try_into().ok()
}
