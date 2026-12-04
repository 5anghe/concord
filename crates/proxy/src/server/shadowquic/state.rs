//! Pure per-socket state machine, per-client/global rate & capture budgets, and two-tier
//! tentative/formal lifecycle (`jls_forwarder.go`).

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

use aws_lc_rs::hmac;
use quinn_proto::ConnectionId;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::classify::{canonical_peer, verify_cid_mac};
use super::forwarder::{
    AUTH_CAPTURE_TTL, AUTH_DRAIN_TTL, AUTH_PER_CLIENT_RATE_PER_SEC, AUTH_RATE_PER_SEC,
    FALLBACK_QUEUE, FORWARD_IDLE_TIMEOUT, FORWARD_PER_CLIENT_RATE_PER_SEC, FORWARD_RATE_PER_SEC,
    LOCAL_CID_LEN, MAX_AUTHENTICATING_CONNS, MAX_AUTHENTICATING_CONNS_PER_CLIENT,
    MAX_CAPTURE_BYTES_PER_CLIENT, MAX_CAPTURE_BYTES_PER_CONN, MAX_CAPTURE_BYTES_PER_SERVER,
    MAX_DCID_LEN, MAX_FORWARD_CONNS, MAX_FORWARD_CONNS_PER_CLIENT, MAX_TENTATIVE_CLIENTS,
    TENTATIVE_PER_CLIENT_RATE_PER_SEC, TENTATIVE_RATE_PER_SEC, UpstreamTarget,
};
use crate::util::lock;

fn decrement_count<K: Eq + Hash>(map: &mut HashMap<K, usize>, key: &K) {
    if let Some(count) = map.get_mut(key) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            map.remove(key);
        }
    }
}

fn ensure_client(
    clients: &mut HashMap<IpAddr, ClientBudget>,
    peer: SocketAddr,
    now: Instant,
) -> Option<&mut ClientBudget> {
    let ip = ForwardState::client_key(peer);
    if clients.contains_key(&ip) {
        let entry = clients.get_mut(&ip)?;
        entry.last_seen = now;
        return Some(entry);
    }
    if clients.len() >= MAX_TENTATIVE_CLIENTS {
        let k = clients
            .iter()
            .filter(|(_, c)| c.is_idle())
            .min_by_key(|(_, c)| c.last_seen)
            .map(|(k, _)| *k)?;
        clients.remove(&k);
    }
    clients.insert(ip, ClientBudget::new(now));
    clients.get_mut(&ip)
}

pub(super) fn take_tokens<'a>(
    global: &mut TokenBucket,
    clients: &'a mut HashMap<IpAddr, ClientBudget>,
    peer: SocketAddr,
    now: Instant,
    pick: Option<fn(&mut ClientBudget) -> &mut TokenBucket>,
) -> Option<&'a mut ClientBudget> {
    if !global.has_token(now) {
        return None;
    }
    let client = ensure_client(clients, peer, now)?;
    if let Some(pick) = pick {
        let bucket = pick(client);
        if !bucket.has_token(now) {
            return None;
        }
        bucket.spend();
    }
    global.spend();
    Some(client)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CaptureClaim(pub(super) ConnectionId, u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IncomingAction {
    Drop,
    Direct,
}

/// RAII lease keeping captured byte budget charged while packets sit in a replay job or queue.
pub(super) struct CaptureByteLease {
    state: Weak<Mutex<ForwardState>>,
    peer: SocketAddr,
    bytes: usize,
}

impl Drop for CaptureByteLease {
    fn drop(&mut self) {
        if self.bytes > 0
            && let Some(state) = self.state.upgrade()
        {
            lock(&state).release_capture_bytes(self.peer, self.bytes);
        }
    }
}

pub(super) enum PacketTag {
    Plain,
    Captured { _lease: CaptureByteLease },
    PathAfterResponse,
}

pub(super) struct QueuedPacket(pub(super) Vec<u8>, pub(super) PacketTag);

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) enum TentativeKind {
    Path,
    VersionProbe { version: u32, scid: Box<[u8]> },
}

pub(super) type TentativeKey = (SocketAddr, TentativeKind);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TentativeStage {
    VersionProbe,
    PathInitial,
    PathResponseRelayed,
    PathRoundTripSeen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReplyOutcome {
    Stay,
    Promoted,
    Stop,
}

pub(super) enum ForwardPhase {
    Tentative {
        key: TentativeKey,
        seq: u64,
        cancel: CancellationToken,
    },
    Formal,
}

impl ForwardPhase {
    pub(super) async fn cancelled(&self) {
        match self {
            Self::Tentative { cancel, .. } => cancel.cancelled().await,
            Self::Formal => std::future::pending().await,
        }
    }

    /// Advances tentative `Path` state only when a post-response packet was locally submitted,
    /// avoiding acquiring `ForwardState`'s lock for `Formal`, `Plain`, or `Captured` uploads.
    pub(super) fn on_upload_submitted(&self, state: &Mutex<ForwardState>, tag: &PacketTag) {
        if matches!(tag, PacketTag::PathAfterResponse)
            && let Self::Tentative { key, seq, .. } = self
            && let Some(entry) = lock(state).tentatives.get_mut(key)
            && entry.seq == *seq
            && entry.stage == TentativeStage::PathResponseRelayed
        {
            entry.stage = TentativeStage::PathRoundTripSeen;
        }
    }
}

pub(super) struct SpawnJob {
    pub(super) peer: SocketAddr,
    pub(super) initial: Vec<Vec<u8>>,
    pub(super) initial_budget: Option<CaptureByteLease>,
    pub(super) rx: mpsc::Receiver<QueuedPacket>,
    pub(super) upstream: UpstreamTarget,
    pub(super) phase: ForwardPhase,
}

#[derive(Clone, Copy)]
pub(super) struct TokenBucket {
    rate: f64,
    tokens: f64,
    updated: Instant,
}

impl TokenBucket {
    fn new(rate: f64, now: Instant) -> Self {
        Self {
            rate,
            tokens: rate,
            updated: now,
        }
    }

    fn has_token(&mut self, now: Instant) -> bool {
        if let Some(elapsed) = now.checked_duration_since(self.updated) {
            self.tokens = (self.tokens + elapsed.as_secs_f64() * self.rate).min(self.rate);
            self.updated = now;
        }
        self.tokens >= 1.0
    }

    fn spend(&mut self) {
        self.tokens -= 1.0;
    }
}

pub(super) struct ClientBudget {
    authenticating: usize,
    captured_bytes: usize,
    pub(super) tentatives: usize,
    pub(super) tentative_paths: usize,
    fallbacks: usize,
    auth_rate: TokenBucket,
    pub(super) tentative_rate: TokenBucket,
    fallback_rate: TokenBucket,
    last_seen: Instant,
}

impl ClientBudget {
    fn new(now: Instant) -> Self {
        Self {
            authenticating: 0,
            captured_bytes: 0,
            tentatives: 0,
            tentative_paths: 0,
            fallbacks: 0,
            auth_rate: TokenBucket::new(AUTH_PER_CLIENT_RATE_PER_SEC, now),
            tentative_rate: TokenBucket::new(TENTATIVE_PER_CLIENT_RATE_PER_SEC, now),
            fallback_rate: TokenBucket::new(FORWARD_PER_CLIENT_RATE_PER_SEC, now),
            last_seen: now,
        }
    }

    fn is_idle(&self) -> bool {
        self.authenticating == 0
            && self.captured_bytes == 0
            && self.tentatives == 0
            && self.fallbacks == 0
    }
}

pub(super) struct AuthenticatingFlow {
    id: u64,
    claimed: bool,
    peer: SocketAddr,
    client_scid: ConnectionId,
    /// `None` once capture bytes overflowed; `Some` always holds at least one captured packet.
    pub(super) packets: Option<Vec<Vec<u8>>>,
    bytes: usize,
    started: Instant,
}

impl AuthenticatingFlow {
    fn matches_owner(&self, peer: SocketAddr, scid: ConnectionId) -> bool {
        self.peer == peer && self.client_scid == scid
    }
}

pub(super) struct TentativeEntry {
    pub(super) seq: u64,
    pub(super) tx: mpsc::Sender<QueuedPacket>,
    pub(super) cancel: CancellationToken,
    pub(super) stage: TentativeStage,
}

pub(super) struct ForwardState {
    self_weak: Weak<Mutex<ForwardState>>,
    authenticated_cids: HashMap<[u8; LOCAL_CID_LEN], usize>,
    pub(super) authenticated_orig_dcids: HashMap<ConnectionId, usize>,
    cid_mac_key: hmac::Key,
    authenticated_count: Arc<AtomicUsize>,
    last_auth_closed: Option<Instant>,
    pub(super) close_permits: HashMap<(SocketAddr, ConnectionId), Instant>,
    pub(super) authenticating: HashMap<ConnectionId, AuthenticatingFlow>,
    capture_seq: u64,
    pub(super) captured_bytes_total: usize,
    pub(super) tentatives: HashMap<TentativeKey, TentativeEntry>,
    pub(super) tentative_seq: u64,
    pub(super) fallbacks: HashMap<SocketAddr, mpsc::Sender<QueuedPacket>>,
    pub(super) clients: HashMap<IpAddr, ClientBudget>,
    auth_rate: TokenBucket,
    pub(super) tentative_rate: TokenBucket,
    fallback_rate: TokenBucket,
    pub(super) upstream: UpstreamTarget,
}

impl ForwardState {
    pub(super) fn new(
        self_weak: Weak<Mutex<ForwardState>>,
        upstream: UpstreamTarget,
        cid_mac_key: hmac::Key,
        authenticated_count: Arc<AtomicUsize>,
        now: Instant,
    ) -> Self {
        Self {
            self_weak,
            authenticated_cids: HashMap::new(),
            authenticated_orig_dcids: HashMap::new(),
            cid_mac_key,
            authenticated_count,
            last_auth_closed: None,
            close_permits: HashMap::new(),
            authenticating: HashMap::new(),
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

    fn mint_byte_lease(&self, peer: SocketAddr, bytes: usize) -> CaptureByteLease {
        CaptureByteLease {
            state: self.self_weak.clone(),
            peer,
            bytes,
        }
    }

    pub(super) fn cid_mac_key(&self) -> hmac::Key {
        self.cid_mac_key.clone()
    }

    pub(super) fn client_key(peer: SocketAddr) -> IpAddr {
        peer.ip().to_canonical()
    }

    pub(super) fn client(&self, peer: SocketAddr) -> Option<&ClientBudget> {
        self.clients.get(&Self::client_key(peer))
    }

    pub(super) fn client_get_mut(&mut self, peer: SocketAddr) -> Option<&mut ClientBudget> {
        self.clients.get_mut(&Self::client_key(peer))
    }

    fn retain_active_clients(&mut self, now: Instant) {
        self.clients.retain(|_, c| {
            !c.is_idle() || now.saturating_duration_since(c.last_seen) < FORWARD_IDLE_TIMEOUT
        });
    }

    #[cfg(test)]
    pub(super) fn client_count(&self) -> usize {
        self.clients.len()
    }

    pub(super) fn remove_tentative(&mut self, key: &TentativeKey) -> Option<TentativeEntry> {
        let entry = self.tentatives.remove(key)?;
        if let Some(client) = self.client_get_mut(key.0) {
            client.tentatives = client.tentatives.saturating_sub(1);
            if matches!(key.1, TentativeKind::Path) {
                client.tentative_paths = client.tentative_paths.saturating_sub(1);
            }
        }
        Some(entry)
    }

    pub(super) fn on_tentative_reply(
        &mut self,
        key: &TentativeKey,
        seq: u64,
        pkt: &[u8],
        relayed: bool,
        now: Instant,
    ) -> ReplyOutcome {
        let Some(entry) = self.tentatives.get_mut(key).filter(|e| e.seq == seq) else {
            return ReplyOutcome::Stop;
        };
        let promote = match entry.stage {
            // `jls_forwarder.go:1039-1055`: VersionProbe promotes on non-VN even if limited/failed.
            TentativeStage::VersionProbe => {
                !(pkt.first().is_some_and(|b| b & 0x80 != 0)
                    && pkt.get(1..5) == Some(&[0, 0, 0, 0]))
            }
            // `jls_forwarder.go:1074-1092`: Path requires relayed round trip.
            TentativeStage::PathInitial if relayed => {
                entry.stage = TentativeStage::PathResponseRelayed;
                false
            }
            TentativeStage::PathRoundTripSeen => relayed,
            TentativeStage::PathInitial | TentativeStage::PathResponseRelayed => false,
        };
        if !promote {
            return ReplyOutcome::Stay;
        }
        let tx = entry.tx.clone();
        if !self.try_insert_fallback(key.0, tx, now) {
            return ReplyOutcome::Stop;
        }
        self.remove_tentative(key);
        ReplyOutcome::Promoted
    }

    fn try_insert_fallback(
        &mut self,
        peer: SocketAddr,
        tx: mpsc::Sender<QueuedPacket>,
        now: Instant,
    ) -> bool {
        if self.fallbacks.contains_key(&peer)
            || self.fallbacks.len() >= MAX_FORWARD_CONNS
            || self
                .client(peer)
                .is_some_and(|c| c.fallbacks >= MAX_FORWARD_CONNS_PER_CLIENT)
        {
            return false;
        }
        let Some(client) = take_tokens(
            &mut self.fallback_rate,
            &mut self.clients,
            peer,
            now,
            Some(|c| &mut c.fallback_rate),
        ) else {
            return false;
        };
        client.fallbacks += 1;
        self.fallbacks.insert(peer, tx);
        true
    }

    pub(super) fn remove_fallback(
        &mut self,
        peer: SocketAddr,
    ) -> Option<mpsc::Sender<QueuedPacket>> {
        let tx = self.fallbacks.remove(&peer)?;
        if let Some(client) = self.client_get_mut(peer) {
            client.fallbacks = client.fallbacks.saturating_sub(1);
        }
        Some(tx)
    }

    pub(super) fn finish_tentative(
        &mut self,
        key: &TentativeKey,
        seq: u64,
    ) -> Option<mpsc::Sender<QueuedPacket>> {
        self.tentatives
            .get(key)
            .is_some_and(|t| t.seq == seq)
            .then(|| self.remove_tentative(key).map(|e| e.tx))
            .flatten()
    }

    fn release_capture_bytes(&mut self, peer: SocketAddr, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.captured_bytes_total = self.captured_bytes_total.saturating_sub(bytes);
        if let Some(client) = self.client_get_mut(peer) {
            client.captured_bytes = client.captured_bytes.saturating_sub(bytes);
        }
    }

    fn remove_capture(&mut self, dcid: &ConnectionId) -> Option<AuthenticatingFlow> {
        let flow = self.authenticating.remove(dcid)?;
        if let Some(client) = self.client_get_mut(flow.peer) {
            client.authenticating = client.authenticating.saturating_sub(1);
        }
        Some(flow)
    }

    fn drop_claimed(&mut self, claim: CaptureClaim) -> Option<AuthenticatingFlow> {
        (self.authenticating.get(&claim.0)?.id == claim.1).then(|| self.remove_capture(&claim.0))?
    }

    pub(super) fn claim_capture(
        &mut self,
        peer: SocketAddr,
        orig_dcid: ConnectionId,
        client_scid: ConnectionId,
    ) -> Option<CaptureClaim> {
        let peer = canonical_peer(peer);
        let flow = self.authenticating.get_mut(&orig_dcid)?;
        (!flow.claimed && flow.matches_owner(peer, client_scid)).then(|| {
            flow.claimed = true;
            CaptureClaim(orig_dcid, flow.id)
        })
    }

    pub(super) fn authenticate_claimed(
        &mut self,
        claim: CaptureClaim,
        initial_scid: [u8; LOCAL_CID_LEN],
    ) -> bool {
        let Some(flow) = self.drop_claimed(claim) else {
            return false;
        };
        self.release_capture_bytes(flow.peer, flow.bytes);
        *self.authenticated_cids.entry(initial_scid).or_insert(0) += 1;
        *self.authenticated_orig_dcids.entry(claim.0).or_insert(0) += 1;
        let next = self.authenticated_count.load(Ordering::Relaxed) + 1;
        self.authenticated_count.store(next, Ordering::Release);
        true
    }

    pub(super) fn release_authenticated(
        &mut self,
        orig_dcid: ConnectionId,
        initial_scid: [u8; LOCAL_CID_LEN],
        now: Instant,
    ) {
        decrement_count(&mut self.authenticated_cids, &initial_scid);
        decrement_count(&mut self.authenticated_orig_dcids, &orig_dcid);
        let next = self
            .authenticated_count
            .load(Ordering::Relaxed)
            .saturating_sub(1);
        self.authenticated_count.store(next, Ordering::Release);
        if next == 0 {
            self.last_auth_closed = Some(now);
        }
    }

    pub(super) fn permit_rejected_close(&mut self, claim: CaptureClaim, now: Instant) {
        if let Some(flow) = self.drop_claimed(claim) {
            self.release_capture_bytes(flow.peer, flow.bytes);
            let key = (flow.peer, flow.client_scid);
            self.close_permits.retain(|_, until| *until > now);
            if !self.close_permits.contains_key(&key)
                && self.close_permits.len() >= MAX_AUTHENTICATING_CONNS
            {
                return;
            }
            let until = flow.started + AUTH_CAPTURE_TTL;
            if until > now {
                self.close_permits.insert(key, until);
            }
        }
    }

    pub(super) fn fallback_claimed(
        &mut self,
        claim: CaptureClaim,
        now: Instant,
    ) -> Option<SpawnJob> {
        let flow = self.drop_claimed(claim)?;
        self.fallback_capture(flow, now)
    }

    pub(super) fn sweep_expired(&mut self, now: Instant) -> Vec<SpawnJob> {
        self.close_permits.retain(|_, until| *until > now);
        let expired: Vec<ConnectionId> = self
            .authenticating
            .iter()
            .filter(|(_, f)| now.saturating_duration_since(f.started) >= AUTH_CAPTURE_TTL)
            .map(|(&dcid, _)| dcid)
            .collect();
        let mut jobs = Vec::new();
        for dcid in expired {
            if let Some(job) = self
                .remove_capture(&dcid)
                .and_then(|flow| self.fallback_capture(flow, now))
            {
                jobs.push(job);
            }
        }
        self.retain_active_clients(now);
        jobs
    }

    pub(super) fn is_authenticated_cid(&self, scid: &[u8; LOCAL_CID_LEN]) -> bool {
        self.authenticated_cids.contains_key(scid)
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

    pub(super) fn is_known_server_cid(&self, cid: &[u8; LOCAL_CID_LEN], now: Instant) -> bool {
        if self.authenticated_cids.contains_key(cid) {
            return true;
        }
        let mac_window_active = self.authenticated_count.load(Ordering::Relaxed) > 0
            || self
                .last_auth_closed
                .is_some_and(|closed| now.saturating_duration_since(closed) < AUTH_DRAIN_TTL);
        mac_window_active && verify_cid_mac(&self.cid_mac_key, cid)
    }

    pub(super) fn match_authenticating(
        &mut self,
        peer: SocketAddr,
        dcid: ConnectionId,
        raw_scid: &[u8],
        data: &[u8],
    ) -> Option<IncomingAction> {
        let flow = self.authenticating.get_mut(&dcid)?;
        if raw_scid.len() > MAX_DCID_LEN || !flow.matches_owner(peer, ConnectionId::new(raw_scid)) {
            return Some(IncomingAction::Drop);
        }
        if let Some(packets) = &mut flow.packets {
            let ok = self
                .clients
                .get_mut(&Self::client_key(peer))
                .is_some_and(|client| {
                    try_reserve_capture_bytes(
                        &mut self.captured_bytes_total,
                        client,
                        flow.bytes,
                        data.len(),
                    )
                });
            if ok {
                packets.push(data.to_vec());
                flow.bytes += data.len();
            } else {
                let release = flow.bytes;
                flow.packets = None;
                flow.bytes = 0;
                self.release_capture_bytes(peer, release);
            }
        }
        Some(IncomingAction::Direct)
    }

    pub(super) fn admit_v1_initial(
        &mut self,
        peer: SocketAddr,
        orig_dcid: ConnectionId,
        client_scid: ConnectionId,
        data: &[u8],
        now: Instant,
    ) -> bool {
        if self.authenticating.len() >= MAX_AUTHENTICATING_CONNS
            || self
                .client(peer)
                .is_some_and(|c| c.authenticating >= MAX_AUTHENTICATING_CONNS_PER_CLIENT)
        {
            return false;
        }
        let Some(client) = take_tokens(
            &mut self.auth_rate,
            &mut self.clients,
            peer,
            now,
            Some(|c| &mut c.auth_rate),
        ) else {
            return false;
        };
        let len = data.len();
        let reserved = try_reserve_capture_bytes(&mut self.captured_bytes_total, client, 0, len);
        client.authenticating += 1;
        self.capture_seq = self.capture_seq.wrapping_add(1);
        let flow = AuthenticatingFlow {
            id: self.capture_seq,
            claimed: false,
            peer,
            client_scid,
            packets: reserved.then(|| vec![data.to_vec()]),
            bytes: if reserved { len } else { 0 },
            started: now,
        };
        self.authenticating.insert(orig_dcid, flow);
        true
    }

    fn fallback_capture(&mut self, flow: AuthenticatingFlow, now: Instant) -> Option<SpawnJob> {
        let packets = flow.packets?;
        if let Some(existing) = self.fallbacks.get(&flow.peer) {
            let mut unqueued = 0usize;
            for pkt in packets {
                if let Ok(permit) = existing.try_reserve() {
                    let _lease = self.mint_byte_lease(flow.peer, pkt.len());
                    permit.send(QueuedPacket(pkt, PacketTag::Captured { _lease }));
                } else {
                    unqueued += pkt.len();
                }
            }
            self.release_capture_bytes(flow.peer, unqueued);
            return None;
        }
        let (tx, rx) = mpsc::channel(FALLBACK_QUEUE);
        if !self.try_insert_fallback(flow.peer, tx, now) {
            self.release_capture_bytes(flow.peer, flow.bytes);
            return None;
        }
        Some(SpawnJob {
            peer: flow.peer,
            initial: packets,
            initial_budget: Some(self.mint_byte_lease(flow.peer, flow.bytes)),
            rx,
            upstream: self.upstream.clone(),
            phase: ForwardPhase::Formal,
        })
    }
}

fn try_reserve_capture_bytes(
    total: &mut usize,
    client: &mut ClientBudget,
    conn_bytes: usize,
    add: usize,
) -> bool {
    let ok = conn_bytes.saturating_add(add) <= MAX_CAPTURE_BYTES_PER_CONN
        && total.saturating_add(add) <= MAX_CAPTURE_BYTES_PER_SERVER
        && client.captured_bytes.saturating_add(add) <= MAX_CAPTURE_BYTES_PER_CLIENT;
    if ok {
        client.captured_bytes += add;
        *total += add;
    }
    ok
}
