//! Pure per-socket state machine, per-client/global rate & capture budgets, two-tier
//! tentative/formal routing decisions, and QUIC header classifiers (`jls_forwarder.go`).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};

use aws_lc_rs::{constant_time, hmac};
use quinn_proto::ConnectionId;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Canonicalizes a peer UDP address: unmaps IPv4-mapped IPv6 with zero `scope_id` to IPv4
/// and zeroes IPv6 `flowinfo` while preserving non-zero `scope_id` (`net/udpsock.go:48-52`).
pub(super) fn canonical_peer(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) if v6.scope_id() == 0 => SocketAddr::from((v4, v6.port())),
            _ => SocketAddr::V6(SocketAddrV6::new(*v6.ip(), v6.port(), 0, v6.scope_id())),
        },
        SocketAddr::V4(_) => addr,
    }
}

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
    CID_NONCE_LEN, CID_TAG_LEN, FALLBACK_QUEUE, FORWARD_IDLE_TIMEOUT,
    FORWARD_PER_CLIENT_RATE_PER_SEC, FORWARD_RATE_PER_SEC, LOCAL_CID_LEN, MAX_AUTHENTICATING_CONNS,
    MAX_AUTHENTICATING_CONNS_PER_CLIENT, MAX_CAPTURE_BYTES_PER_CLIENT, MAX_CAPTURE_BYTES_PER_CONN,
    MAX_CAPTURE_BYTES_PER_SERVER, MAX_DCID_LEN, MAX_FORWARD_CONNS, MAX_FORWARD_CONNS_PER_CLIENT,
    MAX_TENTATIVE_CLIENTS, MAX_TENTATIVE_FORWARDS, MAX_TENTATIVE_PATHS_PER_CLIENT, MIN_DCID_LEN,
    MIN_QUIC_INITIAL_LEN, QUIC_V1_BYTES, TENTATIVE_PER_CLIENT_RATE_PER_SEC, TENTATIVE_RATE_PER_SEC,
    UpstreamTarget,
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
    pub(super) id: u64,
    pub(super) claimed: bool,
    /// Set when a second distinct SCID is seen for `(peer, orig_dcid)` before claim (fail-closed).
    pub(super) ambiguous: bool,
    pub(super) peer: SocketAddr,
    /// Client's Initial SCID (becomes the DCID of a post-auth `Endpoint::initial_close`).
    pub(super) client_scid: ConnectionId,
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
    /// When `authenticated_count` last dropped to 0, so closed HMAC-signed server CIDs drain for `AUTH_DRAIN_TTL`.
    pub(super) last_auth_closed: Option<Instant>,
    /// One-shot outgoing Initial close permits keyed by `(canonical peer, client SCID)`
    /// for authenticated ClientHellos rejected post-auth (`Endpoint::initial_close` uses a fresh SCID).
    pub(super) close_permits: HashMap<(SocketAddr, ConnectionId), Instant>,
    /// Pre-authentication QUIC v1 Initial captures keyed by client `orig_dcid`.
    pub(super) authenticating: HashMap<Vec<u8>, AuthenticatingFlow>,
    /// Recently swept unclaimed `(peer, orig_dcid)` entries (`Some(scid)` or `None` if already ambiguous).
    unclaimed_swept: HashMap<(SocketAddr, ConnectionId), (Option<ConnectionId>, Instant)>,
    capture_seq: u64,
    pub(super) captured_bytes_total: usize,
    /// Tier-1 tentative forwards (evictable when full, promoted on first verified upstream reply).
    pub(super) tentatives: HashMap<SocketAddr, TentativeEntry>,
    pub(super) tentative_seq: u64,
    /// Tier-2 formal camouflage forwards (120 s idle lifetime).
    pub(super) fallbacks: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>,
    /// Per-client-IP counts, byte caps, and rate buckets (`jls_forwarder.go:137-147`).
    clients: HashMap<IpAddr, ClientBudget>,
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
            close_permits: HashMap::new(),
            authenticating: HashMap::new(),
            unclaimed_swept: HashMap::new(),
            capture_seq: 0,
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

    fn client_key(peer: SocketAddr) -> IpAddr {
        peer.ip().to_canonical()
    }

    fn client(&self, peer: SocketAddr) -> Option<&ClientBudget> {
        self.clients.get(&Self::client_key(peer))
    }

    pub(super) fn client_get_mut(&mut self, peer: SocketAddr) -> Option<&mut ClientBudget> {
        self.clients.get_mut(&Self::client_key(peer))
    }

    fn client_mut(&mut self, peer: SocketAddr, now: Instant) -> Option<&mut ClientBudget> {
        let ip = Self::client_key(peer);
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

    pub(super) fn retain_active_clients(&mut self, now: Instant) {
        self.unclaimed_swept.retain(|_, (_, until)| *until > now);
        self.clients.retain(|_, c| {
            !c.is_idle() || now.saturating_duration_since(c.last_seen) < FORWARD_IDLE_TIMEOUT
        });
    }

    #[cfg(test)]
    pub(super) fn client_count(&self) -> usize {
        self.clients.len()
    }

    fn remove_capture(&mut self, dcid: &[u8]) -> Option<AuthenticatingFlow> {
        let flow = self.authenticating.remove(dcid)?;
        self.captured_bytes_total = self.captured_bytes_total.saturating_sub(flow.bytes);
        if let Some(client) = self.client_get_mut(flow.peer) {
            client.authenticating = client.authenticating.saturating_sub(1);
            client.captured_bytes = client.captured_bytes.saturating_sub(flow.bytes);
        }
        Some(flow)
    }

    pub(super) fn drop_claimed(&mut self, dcid: &[u8], id: u64) -> Option<AuthenticatingFlow> {
        (self.authenticating.get(dcid)?.id == id).then(|| self.remove_capture(dcid))?
    }

    pub(super) fn drop_expired(&mut self, dcid: &[u8], now: Instant) -> Option<AuthenticatingFlow> {
        let flow = self.remove_capture(dcid)?;
        if !flow.claimed && dcid.len() <= MAX_DCID_LEN {
            let swept = &mut self.unclaimed_swept;
            swept.retain(|_, (_, u)| *u > now);
            let key = (flow.peer, ConnectionId::new(dcid));
            let seen = (!flow.ambiguous).then_some(flow.client_scid);
            let until = flow.started + FORWARD_IDLE_TIMEOUT;
            if let Some((prev, u)) = swept.get_mut(&key) {
                *prev = (*prev == seen).then_some(seen).flatten();
                *u = (*u).max(until);
            } else {
                if swept.len() >= MAX_AUTHENTICATING_CONNS
                    && let Some(old) = swept.iter().min_by_key(|e| e.1.1).map(|e| *e.0)
                {
                    swept.remove(&old);
                }
                swept.insert(key, (seen, until));
            }
        }
        Some(flow)
    }

    pub(super) fn insert_close_permit(
        &mut self,
        peer: SocketAddr,
        client_scid: ConnectionId,
        started: Instant,
        now: Instant,
    ) {
        let key = (canonical_peer(peer), client_scid);
        self.close_permits.retain(|_, until| *until > now);
        if !self.close_permits.contains_key(&key)
            && self.close_permits.len() >= MAX_AUTHENTICATING_CONNS
        {
            return;
        }
        let until = started + AUTH_CAPTURE_TTL;
        if until > now {
            self.close_permits.insert(key, until);
        }
    }

    pub(super) fn take_close_permit(
        &mut self,
        peer: SocketAddr,
        dcid: ConnectionId,
        now: Instant,
    ) -> bool {
        self.close_permits
            .remove(&(canonical_peer(peer), dcid))
            .is_some_and(|until| until > now)
    }

    fn is_known_server_cid(&self, cid: &[u8; LOCAL_CID_LEN], now: Instant) -> bool {
        if self.authenticated_cids.contains_key(cid) {
            return true;
        }
        let mac_window_active = self.authenticated_count > 0
            || self
                .last_auth_closed
                .is_some_and(|closed| now.saturating_duration_since(closed) < AUTH_DRAIN_TTL);
        mac_window_active && verify_cid_mac(&self.cid_mac_key, cid)
    }

    fn reserve_capture(&mut self, peer: SocketAddr, len: usize, now: Instant) -> bool {
        if len > MAX_CAPTURE_BYTES_PER_CONN
            || self.captured_bytes_total.saturating_add(len) > MAX_CAPTURE_BYTES_PER_SERVER
        {
            return false;
        }
        let Some(client) = self.client_mut(peer, now) else {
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
        let Some((peer, overflow, cur_bytes)) = self
            .authenticating
            .get(orig_dcid)
            .map(|f| (f.peer, f.overflow, f.bytes))
        else {
            return;
        };
        if overflow {
            return;
        }
        let ok = cur_bytes.saturating_add(data.len()) <= MAX_CAPTURE_BYTES_PER_CONN
            && self.reserve_capture(peer, data.len(), now);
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
                if let Some(client) = self.client_get_mut(peer) {
                    client.captured_bytes = client.captured_bytes.saturating_sub(release);
                }
            }
        }
    }
}

fn handle_authenticating_match(
    guard: &mut ForwardState,
    cids: LongHeaderCids,
    peer: SocketAddr,
    data: &[u8],
    now: Instant,
) -> Option<bool> {
    let f = guard.authenticating.get_mut(&*cids.dcid)?;
    let owned = cids
        .scid
        .is_some_and(|s| f.peer == peer && f.client_scid == s);
    if !owned && f.peer == peer && !f.claimed {
        f.ambiguous = true;
    }
    if owned {
        guard.capture_more(&cids.dcid, data, now);
    }
    Some(owned)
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

    // 2. Existing promoted fallback flow for this peer takes priority (`transport.go:590-594`).
    if let Some(tx) = guard.fallbacks.get(&peer) {
        let _ = tx.try_send(data.to_vec());
        return (false, None, None);
    }

    // Parse long-header DCID/SCID once at the packet boundary.
    let Some(cids) = parse_long_header_cids(data) else {
        return route_camouflage(guard, peer, data, now);
    };

    // 3. QUIC v1 Initial: recognize known server CID first (RFC 9000 §7.2: client's second flight
    // such as jls-quic-go's coalesced `Initial(ACK) + Handshake(ClientFinished)` carries
    // `DCID = initial_scid`), then authenticated `orig_dcid`, else capture for JLS authentication.
    if cids.is_v1
        && data.len() >= MIN_QUIC_INITIAL_LEN
        && first & 0xf0 == 0xc0
        && cids.dcid.len() >= MIN_DCID_LEN
    {
        // Invalid SCID length (> 20 B) on a QUIC v1 Initial: drop silently (`server.go:512`).
        let Some(scid) = cids.scid else {
            return (false, None, None);
        };
        if let Ok(cid) = <[u8; LOCAL_CID_LEN]>::try_from(&*cids.dcid)
            && guard.is_known_server_cid(&cid, now)
        {
            return (true, None, None);
        }
        if guard.authenticated_orig_dcids.contains_key(&*cids.dcid) {
            return (true, None, None);
        }
        if let Some(deliver) = handle_authenticating_match(guard, cids, peer, data, now) {
            return (deliver, None, None);
        }
        if start_authenticating(guard, peer, cids.dcid, scid, data, now) {
            return (true, None, None);
        }
        // Authentication slots/rate exhausted: drop silently (`jls_forwarder.go:671-675`).
        return (false, None, None);
    }

    // 4. Long-header non-Initial (or RFC 9287 greased v1 Initial/Handshake) belonging to a known
    // CID or authenticating flow. Non-v1 versions are never delivered to `quinn`; pre-auth
    // `authenticating` flows require Fixed Bit = 1 and v1, dropping peer/SCID conflicts and
    // forwarding unmatched packets to step 5 `route_camouflage`.
    if let Ok(cid) = <[u8; LOCAL_CID_LEN]>::try_from(&*cids.dcid)
        && guard.is_known_server_cid(&cid, now)
    {
        return (cids.is_v1, None, None);
    }
    if first & 0x40 != 0
        && cids.is_v1
        && let Some(deliver) = handle_authenticating_match(guard, cids, peer, data, now)
    {
        return (deliver, None, None);
    }

    // 5. Everything else (QUIC v2, greased fixed bit, non-QUIC UDP): tentative camouflage forward.
    route_camouflage(guard, peer, data, now)
}

fn start_authenticating(
    guard: &mut ForwardState,
    peer: SocketAddr,
    orig_dcid: ConnectionId,
    client_scid: ConnectionId,
    data: &[u8],
    now: Instant,
) -> bool {
    if guard.authenticating.len() >= MAX_AUTHENTICATING_CONNS {
        return false;
    }
    if guard
        .client(peer)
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
    let Some(client) = guard.client_mut(peer, now) else {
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
    let reserved = guard.reserve_capture(peer, data.len(), now);
    let ambiguous = guard
        .unclaimed_swept
        .get(&(peer, orig_dcid))
        .is_some_and(|&(prev, until)| until > now && prev != Some(client_scid));
    guard.capture_seq = guard.capture_seq.wrapping_add(1);
    let flow = AuthenticatingFlow {
        id: guard.capture_seq,
        claimed: false,
        ambiguous,
        peer,
        client_scid,
        packets: if reserved {
            vec![data.to_vec()]
        } else {
            Vec::new()
        },
        bytes: if reserved { data.len() } else { 0 },
        overflow: !reserved,
        started: now,
    };
    guard.authenticating.insert(orig_dcid.to_vec(), flow);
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

    // Enforce global + per-client creation rate BEFORE evicting an existing tentative
    // (`jls_forwarder.go:951-979`), so rate-limited packets never cancel a live entry.
    if !guard
        .tentative_rate
        .has_token(TENTATIVE_RATE_PER_SEC, TENTATIVE_RATE_PER_SEC, now)
    {
        return (false, None, None);
    }
    let Some(client) = guard.client_mut(peer, now) else {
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
        .client(peer)
        .is_some_and(|c| c.tentatives >= MAX_TENTATIVE_PATHS_PER_CLIENT);
    let global_full = guard.tentatives.len() >= MAX_TENTATIVE_FORWARDS;

    let mut evicted = None;
    if per_client_full || global_full {
        let victim = guard
            .tentatives
            .iter()
            .filter(|(addr, _)| {
                !per_client_full
                    || ForwardState::client_key(**addr) == ForwardState::client_key(peer)
            })
            .min_by_key(|(_, e)| e.seq)
            .map(|(addr, _)| *addr);
        if let Some(victim_addr) = victim
            && let Some(old) = guard.tentatives.remove(&victim_addr)
        {
            if let Some(c) = guard.client_get_mut(victim_addr) {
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
    if let Some(client) = guard.client_get_mut(peer) {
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

pub(super) fn reserve_formal_slot(
    guard: &mut ForwardState,
    peer: SocketAddr,
    now: Instant,
) -> bool {
    if guard.fallbacks.len() >= MAX_FORWARD_CONNS {
        return false;
    }
    if guard
        .client(peer)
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
    let Some(client) = guard.client_mut(peer, now) else {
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
    if !reserve_formal_slot(guard, peer, now) {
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

#[derive(Clone, Copy)]
pub(super) struct LongHeaderCids {
    pub(super) is_v1: bool,
    pub(super) dcid: ConnectionId,
    pub(super) scid: Option<ConnectionId>,
}

/// Parses bounded long-header `dcid` (<= 20 B) and, for QUIC v1, bounded `scid` (<= 20 B) once.
pub(super) fn parse_long_header_cids(data: &[u8]) -> Option<LongHeaderCids> {
    let is_v1 = data.get(1..5) == Some(&QUIC_V1_BYTES);
    let dcid_len = usize::from(*data.get(5)?);
    let dcid = (dcid_len <= MAX_DCID_LEN)
        .then(|| data.get(6..6 + dcid_len))?
        .map(ConnectionId::new)?;
    let scid = is_v1
        .then(|| {
            let pos = 6 + dcid_len;
            let len = usize::from(*data.get(pos)?);
            (len <= MAX_DCID_LEN)
                .then(|| data.get(pos + 1..pos + 1 + len))?
                .map(ConnectionId::new)
        })
        .flatten();
    Some(LongHeaderCids { is_v1, dcid, scid })
}

#[cfg(test)]
pub(super) fn parse_quic_v1_initial(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < MIN_QUIC_INITIAL_LEN || *data.first()? & 0xf0 != 0xc0 {
        return None;
    }
    let cids = parse_long_header_cids(data)?;
    (cids.is_v1 && cids.dcid.len() >= MIN_DCID_LEN && cids.scid.is_some())
        .then(|| cids.dcid.to_vec())
}

fn parse_short_header_dcid(data: &[u8]) -> Option<[u8; LOCAL_CID_LEN]> {
    data.get(1..1 + LOCAL_CID_LEN)?.try_into().ok()
}
