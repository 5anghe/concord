//! Per-socket QUIC JLS UDP camouflage forwarder (`metacubex/jls-quic-go 732f2fc9a34d`
//! `jls_forwarder.go` and `transport.go`).
//!
//! Each bound UDP socket owns its own [`JlsForwarder`], custom [`JlsCidGenerator`], and
//! [`JlsUdpSocket`] wrapper. Authenticated sessions are tracked per connection by CID
//! (supporting multi-connection 4-tuples, leak-free teardown, and NAT rebinding), pre-auth
//! output is blocked per connection in `try_send`, Linux GRO batches are split per `stride`
//! without disabling GSO, and unauthenticated flows use two-tier tentative + formal forwarding
//! with source-verified replies and drop-on-exceed rate limiting.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use aws_lc_rs::hmac;
use concord_common::Address;
use concord_common::serve::InboundCx;
use quinn::AsyncUdpSocket;
use quinn_proto::{ConnectionId, ConnectionIdGenerator, InvalidCid};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::super::inner::{self, response_from_upstream};
use super::socket::{UdpRateLimiter, send_raw};
use super::state::{
    ForwardState, SpawnJob, canonical_peer, classify_datagram, parse_long_header_cids,
    prepare_formal_fallback, reserve_formal_slot, sign_cid,
};
use crate::util::lock;

/// `metacubex/jls-quic-go 732f2fc9a34d` `jls_forwarder.go:23` (`jlsForwardIdleTimeout`).
pub(super) const FORWARD_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// `jls_forwarder.go:26` (`jlsMaxTentativeForwards = 64`).
pub(super) const MAX_TENTATIVE_FORWARDS: usize = 64;
/// `jls_forwarder.go:29` (`jlsMaxTentativePathsPerClient = 64 / 4`).
pub(super) const MAX_TENTATIVE_PATHS_PER_CLIENT: usize = 16;
/// `jls_forwarder.go:30` (`jlsMaxTentativeClients = 1024`).
pub(super) const MAX_TENTATIVE_CLIENTS: usize = 1024;
/// `jls_forwarder.go:32-33` (`jlsTentativeForwardsPerSecond` / `Burst`).
pub(super) const TENTATIVE_RATE_PER_SEC: f64 = 64.0;
/// `jls_forwarder.go:34-35` (`jlsTentativePathsPerClientPerSecond` / `Burst`).
pub(super) const TENTATIVE_PER_CLIENT_RATE_PER_SEC: f64 = 16.0;
/// `jls_forwarder.go:39` (`jlsMaxForwardConns = 4 * 64`).
pub(super) const MAX_FORWARD_CONNS: usize = 256;
/// `jls_forwarder.go:40` (`jlsMaxForwardConnsPerClient = 64 / 4`).
pub(super) const MAX_FORWARD_CONNS_PER_CLIENT: usize = 16;
/// `jls_forwarder.go:41-42` (`jlsForwardConnsPerSecond` / `Burst`).
pub(super) const FORWARD_RATE_PER_SEC: f64 = 64.0;
/// `jls_forwarder.go:43-44` (`jlsForwardConnsPerClientPerSecond` / `Burst`).
pub(super) const FORWARD_PER_CLIENT_RATE_PER_SEC: f64 = 16.0;
/// `jls_forwarder.go:47` (`jlsMaxAuthenticatingConns = 256`).
pub(super) const MAX_AUTHENTICATING_CONNS: usize = 256;
/// `jls_forwarder.go:48` (`jlsMaxAuthenticatingConnsPerClient = 16`).
pub(super) const MAX_AUTHENTICATING_CONNS_PER_CLIENT: usize = 16;
/// `jls_forwarder.go:49-50` (`jlsAuthenticatingConnsPerSecond` / `Burst`).
pub(super) const AUTH_RATE_PER_SEC: f64 = 256.0;
/// `jls_forwarder.go:51-52` (`jlsAuthenticatingConnsPerClientPerSecond` / `Burst`).
pub(super) const AUTH_PER_CLIENT_RATE_PER_SEC: f64 = 16.0;
/// `jls_forwarder.go:54` (`jlsMaxAuthenticationCaptureBytes = 10 << 20`).
pub(super) const MAX_CAPTURE_BYTES_PER_CONN: usize = 10 << 20;
/// `jls_forwarder.go:57` (`jlsMaxAuthenticationCaptureBytesPerClient = 20 << 20`).
pub(super) const MAX_CAPTURE_BYTES_PER_CLIENT: usize = 20 << 20;
/// `jls_forwarder.go:58` (`jlsMaxAuthenticationCaptureBytesPerServer = 100 << 20`).
pub(super) const MAX_CAPTURE_BYTES_PER_SERVER: usize = 100 << 20;
/// `jls-quic-go` `config.go:67` (`DefaultHandshakeIdleTimeout = 5 s`): how long an
/// authenticating capture waits before sweeping to `jls-upstream` fallback.
pub(super) const AUTH_CAPTURE_TTL: Duration = Duration::from_secs(5);
/// `jls-quic-go` `connection.go:2369` & `config.go:67`: retention window for closed
/// authenticated CIDs so trailing `CONNECTION_CLOSE` packets never leak to `jls-upstream`.
pub(super) const AUTH_DRAIN_TTL: Duration = Duration::from_secs(5);
/// Periodic background sweep cadence for expired captures and close permits.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);
/// Per-flow upload queue depth for tentative and formal camouflage forwarders.
pub(super) const FALLBACK_QUEUE: usize = 64;

pub(super) const QUIC_V1_BYTES: [u8; 4] = [0x00, 0x00, 0x00, 0x01];
pub(super) const MIN_QUIC_INITIAL_LEN: usize = 1200;
pub(super) const MIN_DCID_LEN: usize = 8;
pub(super) const MAX_DCID_LEN: usize = 20;
/// Random nonce prefix of a stateless HMAC-SHA256 server CID (`8 B` -> `2^32` birthday bound,
/// deduplicated against live connections by `quinn_proto::Endpoint::new_cid`).
pub(super) const CID_NONCE_LEN: usize = 8;
/// Truncated per-socket HMAC-SHA256 tag suffix of a server CID (`8 B` -> `2^-64` blind forgery bound).
pub(super) const CID_TAG_LEN: usize = 8;
/// 16-byte stateless server CID (`CID_NONCE_LEN + CID_TAG_LEN`, RFC 9000 §5.1 permits 1..=20 B).
/// Recognizes every CID issued by this socket (including `NEW_CONNECTION_ID` active migration)
/// without maintaining an evictable `extra_cids` table or recording unauthenticated `initial_close` CIDs.
pub(super) const LOCAL_CID_LEN: usize = CID_NONCE_LEN + CID_TAG_LEN;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct UpstreamTarget {
    pub(super) addr: String,
    pub(super) proxy: Option<Arc<str>>,
    pub(super) rate_limit: u64,
}

/// Connection-scoped authentication lease owned by `JlsQuicSession`.
/// Dropping it (handshake failure, timeout, `accept_with` error, or normal close) immediately
/// revokes local CID output permission while the stateless HMAC drain window absorbs trailing packets.
pub(super) struct AuthHandle {
    fwd: Arc<JlsForwarder>,
    orig_dcid: Option<Vec<u8>>,
    initial_scid: [u8; LOCAL_CID_LEN],
}

impl Drop for AuthHandle {
    fn drop(&mut self) {
        self.fwd
            .release_authenticated(self.orig_dcid.as_deref(), self.initial_scid);
    }
}

/// Per-socket QUIC JLS forwarder and connection-scoped auth registry.
pub(in crate::server) struct JlsForwarder {
    raw: Weak<dyn AsyncUdpSocket>,
    local_v6: bool,
    cx: Arc<InboundCx>,
    stop: CancellationToken,
    cid_mac_key: hmac::Key,
    authenticated_atomic: AtomicUsize,
    state: Mutex<ForwardState>,
}

impl JlsForwarder {
    pub(super) fn new(
        raw: &Arc<dyn AsyncUdpSocket>,
        upstream: UpstreamTarget,
        cx: Arc<InboundCx>,
        stop: CancellationToken,
    ) -> Arc<Self> {
        let local_v6 = raw.local_addr().is_ok_and(|a| a.is_ipv6());
        let mut key_bytes = [0u8; 32];
        rand::fill(&mut key_bytes[..]);
        let cid_mac_key = hmac::Key::new(hmac::HMAC_SHA256, &key_bytes);
        let fwd = Arc::new(Self {
            raw: Arc::downgrade(raw),
            local_v6,
            cx: cx.clone(),
            stop: stop.clone(),
            cid_mac_key: cid_mac_key.clone(),
            authenticated_atomic: AtomicUsize::new(0),
            state: Mutex::new(ForwardState::new(upstream, cid_mac_key, Instant::now())),
        });
        let sweeper = fwd.clone();
        cx.tasks.spawn(async move {
            let mut interval = tokio::time::interval(SWEEP_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = stop.cancelled() => break,
                    _ = interval.tick() => sweeper.sweep_expired(Instant::now()),
                }
            }
        });
        fwd
    }

    pub(super) fn cid_generator(self: &Arc<Self>) -> JlsCidGenerator {
        JlsCidGenerator {
            cid_mac_key: self.cid_mac_key.clone(),
        }
    }

    /// Claims the active capture for `(peer, dcid)` once per session; ambiguous keys fail closed.
    pub(super) fn claim_capture(&self, dcid: &[u8], peer: SocketAddr) -> Option<u64> {
        let mut guard = lock(&self.state);
        let flow = guard.authenticating.get_mut(dcid)?;
        (!flow.claimed && !flow.ambiguous && flow.peer == canonical_peer(peer)).then(|| {
            flow.claimed = true;
            flow.id
        })
    }

    /// Marks `(orig_dcid, initial_scid)` authenticated and discards the claimed capture.
    pub(super) fn authenticate_claimed(
        self: &Arc<Self>,
        orig_dcid: &[u8],
        initial_scid: [u8; LOCAL_CID_LEN],
        capture_id: Option<u64>,
    ) -> AuthHandle {
        let tracked = self.register_auth(orig_dcid, initial_scid, capture_id);
        AuthHandle {
            fwd: self.clone(),
            orig_dcid: tracked.then(|| orig_dcid.to_vec()),
            initial_scid,
        }
    }

    #[cfg(test)]
    pub(super) fn authenticate(
        self: &Arc<Self>,
        peer: SocketAddr,
        orig_dcid: &[u8],
        initial_scid: [u8; LOCAL_CID_LEN],
    ) -> AuthHandle {
        let id = self.claim_capture(orig_dcid, peer);
        self.authenticate_claimed(orig_dcid, initial_scid, id)
    }

    fn register_auth(&self, dcid: &[u8], scid: [u8; LOCAL_CID_LEN], id: Option<u64>) -> bool {
        let mut guard = lock(&self.state);
        if let Some(id) = id {
            let _ = guard.drop_claimed(dcid, id);
        }
        *guard.authenticated_cids.entry(scid).or_insert(0) += 1;
        let tracked = !guard.authenticating.contains_key(dcid);
        if tracked {
            *guard
                .authenticated_orig_dcids
                .entry(dcid.to_vec())
                .or_insert(0) += 1;
        }
        guard.authenticated_count += 1;
        self.authenticated_atomic
            .store(guard.authenticated_count, Ordering::Release);
        tracked
    }

    fn release_authenticated(&self, orig_dcid: Option<&[u8]>, initial_scid: [u8; LOCAL_CID_LEN]) {
        self.release_authenticated_with(orig_dcid, initial_scid, Instant::now);
    }

    fn release_authenticated_with(
        &self,
        orig_dcid: Option<&[u8]>,
        initial_scid: [u8; LOCAL_CID_LEN],
        now: impl FnOnce() -> Instant,
    ) {
        let mut guard = lock(&self.state);
        if let Some(count) = guard.authenticated_cids.get_mut(&initial_scid) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.authenticated_cids.remove(&initial_scid);
            }
        }
        if let Some(dcid) = orig_dcid
            && let Some(c) = guard.authenticated_orig_dcids.get_mut(dcid)
        {
            *c = c.saturating_sub(1);
            if *c == 0 {
                guard.authenticated_orig_dcids.remove(dcid);
            }
        }
        guard.authenticated_count = guard.authenticated_count.saturating_sub(1);
        self.authenticated_atomic
            .store(guard.authenticated_count, Ordering::Release);
        if guard.authenticated_count == 0 {
            guard.last_auth_closed = Some(now());
        }
    }

    /// Discards the claimed capture and installs a one-shot `(canonical_peer, client_scid)` close
    /// permit for `Endpoint::initial_close` (fresh SCID after draining the endpoint's route).
    pub(super) fn permit_rejected_close(&self, orig_dcid: &[u8], capture_id: u64) {
        let now = Instant::now();
        let mut guard = lock(&self.state);
        if let Some(flow) = guard.drop_claimed(orig_dcid, capture_id) {
            guard.insert_close_permit(flow.peer, flow.client_scid, flow.started, now);
        }
    }

    /// Activates formal camouflage forwarding for the claimed unauthenticated capture.
    pub(super) fn fallback_claimed(self: &Arc<Self>, orig_dcid: &[u8], capture_id: u64) {
        let now = Instant::now();
        let job = {
            let mut guard = lock(&self.state);
            let Some(flow) = guard.drop_claimed(orig_dcid, capture_id) else {
                return;
            };
            if flow.overflow || flow.packets.is_empty() {
                return;
            }
            prepare_formal_fallback(&mut guard, flow.peer, flow.packets, now)
        };
        if let Some(job) = job {
            self.spawn_forwarder(job);
        }
    }

    #[cfg(test)]
    pub(super) fn fallback(self: &Arc<Self>, peer: SocketAddr, orig_dcid: &[u8]) {
        if let Some(id) = self.claim_capture(orig_dcid, peer) {
            self.fallback_claimed(orig_dcid, id);
        }
    }

    /// Sweeps expired authenticating captures (sending them to fallback) and expired close permits.
    pub(super) fn sweep_expired(self: &Arc<Self>, now: Instant) {
        let jobs = {
            let mut guard = lock(&self.state);
            guard.close_permits.retain(|_, until| *until > now);
            let expired: Vec<Vec<u8>> = guard
                .authenticating
                .iter()
                .filter(|(_, f)| now.saturating_duration_since(f.started) >= AUTH_CAPTURE_TTL)
                .map(|(dcid, _)| dcid.clone())
                .collect();
            let mut jobs = Vec::new();
            for dcid in expired {
                if let Some(flow) = guard.drop_expired(&dcid, now)
                    && !flow.overflow
                    && !flow.packets.is_empty()
                    && let Some(job) =
                        prepare_formal_fallback(&mut guard, flow.peer, flow.packets, now)
                {
                    jobs.push(job);
                }
            }
            guard.retain_active_clients(now);
            jobs
        };
        for job in jobs {
            self.spawn_forwarder(job);
        }
    }

    /// Gates outgoing `quinn` packets before JLS authentication.
    /// Long headers check `authenticated_cids` or consume a one-shot post-auth close permit
    /// for a QUIC v1 Initial packet addressed to `(canonical destination, client_scid)` (never
    /// HMAC, so unmatched unauthenticated `Endpoint::initial_close` is dropped); 1-RTT short
    /// headers check an atomic counter.
    pub(super) fn allow_outgoing(&self, destination: SocketAddr, contents: &[u8]) -> bool {
        let Some(&first) = contents.first() else {
            return false;
        };
        if first & 0x80 != 0 {
            let Some(cids) = parse_long_header_cids(contents) else {
                return false;
            };
            let Some(scid) = cids
                .scid
                .and_then(|s| <[u8; LOCAL_CID_LEN]>::try_from(&*s).ok())
            else {
                return false;
            };
            let mut guard = lock(&self.state);
            if guard.authenticated_cids.contains_key(&scid) {
                return true;
            }
            if first & 0xf0 == 0xc0 {
                return guard.take_close_permit(destination, cids.dcid, Instant::now());
            }
            false
        } else {
            // Short header (1-RTT; bit 6 may be 0 under RFC 9287 QUIC Bit Greasing):
            // `JlsCidGenerator::validate` disables Stateless Resets, and 1-RTT keys are only
            // installed after JLS authentication.
            self.authenticated_atomic.load(Ordering::Acquire) > 0
        }
    }

    /// Classifies one incoming UDP datagram (after GRO segment splitting). Returns `true` to
    /// deliver to `quinn`, or `false` if intercepted by camouflage forwarding or dropped.
    pub(super) fn on_incoming(self: &Arc<Self>, peer: SocketAddr, data: &[u8]) -> bool {
        let now = Instant::now();
        let (deliver, job, evicted) = {
            let mut guard = lock(&self.state);
            classify_datagram(&mut guard, peer, data, now)
        };
        if let Some(cancel) = evicted {
            cancel.cancel();
        }
        if let Some(job) = job {
            self.spawn_forwarder(job);
        }
        deliver
    }

    fn promote_tentative(
        &self,
        peer: SocketAddr,
        seq: u64,
        tx: mpsc::Sender<Vec<u8>>,
        now: Instant,
    ) -> bool {
        let mut guard = lock(&self.state);
        let matches = guard.tentatives.get(&peer).is_some_and(|t| t.seq == seq);
        if !matches || guard.fallbacks.contains_key(&peer) {
            return false;
        }
        if !reserve_formal_slot(&mut guard, peer, now) {
            return false;
        }
        guard.tentatives.remove(&peer);
        if let Some(client) = guard.client_get_mut(peer) {
            client.tentatives = client.tentatives.saturating_sub(1);
        }
        guard.fallbacks.insert(peer, tx);
        true
    }

    fn finish_tentative(&self, peer: SocketAddr, seq: u64) {
        let mut guard = lock(&self.state);
        if guard.tentatives.get(&peer).is_some_and(|t| t.seq == seq) {
            guard.tentatives.remove(&peer);
            if let Some(client) = guard.client_get_mut(peer) {
                client.tentatives = client.tentatives.saturating_sub(1);
            }
        }
    }

    fn finish_fallback(&self, peer: SocketAddr) {
        let mut guard = lock(&self.state);
        if guard.fallbacks.remove(&peer).is_some()
            && let Some(client) = guard.client_get_mut(peer)
        {
            client.fallbacks = client.fallbacks.saturating_sub(1);
        }
    }

    fn spawn_forwarder(self: &Arc<Self>, mut job: SpawnJob) {
        let fwd = self.clone();
        self.cx.tasks.spawn(async move {
            let Some(dst) = Address::parse(&job.upstream.addr) else {
                if let Some((seq, _, _)) = job.tentative {
                    fwd.finish_tentative(job.peer, seq);
                } else {
                    fwd.finish_fallback(job.peer);
                }
                return;
            };
            let mut udp = inner::dial_udp(&fwd.cx, dst.clone(), job.upstream.proxy, Some(job.peer));
            let mut up_limiter = UdpRateLimiter::new(job.upstream.rate_limit);
            let mut down_limiter = UdpRateLimiter::new(job.upstream.rate_limit);

            // Initial captured packets are replayed verbatim (`jls_forwarder.go:1116-1118`, `:1288-1290`).
            for pkt in job.initial {
                udp.send(&pkt);
            }

            let mut promoted = job.tentative.is_none();
            let cancel = job
                .tentative
                .as_ref()
                .map_or_else(|| fwd.stop.clone(), |(_, c, _)| c.clone());
            let idle = tokio::time::sleep(FORWARD_IDLE_TIMEOUT);
            tokio::pin!(idle);

            loop {
                tokio::select! {
                    _ = fwd.stop.cancelled() => break,
                    _ = cancel.cancelled(), if !promoted => break,
                    _ = &mut idle => break,
                    maybe_up = job.rx.recv() => {
                        let Some(pkt) = maybe_up else { break; };
                        idle.as_mut().reset(Instant::now() + FORWARD_IDLE_TIMEOUT);
                        if up_limiter.allow(pkt.len()) {
                            udp.send(&pkt);
                        }
                    }
                    maybe_down = udp.recv() => {
                        let Some((pkt, from)) = maybe_down else { break; };
                        if !response_from_upstream(&from, &dst) {
                            continue;
                        }
                        idle.as_mut().reset(Instant::now() + FORWARD_IDLE_TIMEOUT);
                        if down_limiter.allow(pkt.len())
                            && send_raw(&fwd.raw, fwd.local_v6, job.peer, &pkt).await.is_err()
                        {
                            break;
                        }
                        if !promoted
                            && let Some((seq, _, tx)) = job.tentative.take()
                        {
                            if fwd.promote_tentative(job.peer, seq, tx, Instant::now()) {
                                promoted = true;
                            } else {
                                fwd.finish_tentative(job.peer, seq);
                                return;
                            }
                        }
                    }
                }
            }
            if promoted {
                fwd.finish_fallback(job.peer);
            } else if let Some((seq, _, _)) = job.tentative {
                fwd.finish_tentative(job.peer, seq);
            }
        });
    }
}

/// Custom stateless 16-byte `ConnectionIdGenerator` (8 B nonce + 8 B per-socket HMAC-SHA256)
/// whose `validate()` rejects unknown short-header CIDs so `quinn-proto` never emits Stateless
/// Resets (`vendor/quinn-proto/src/endpoint.rs:259-272`) and writes zero state on `generate_cid`.
pub(super) struct JlsCidGenerator {
    cid_mac_key: hmac::Key,
}

impl ConnectionIdGenerator for JlsCidGenerator {
    fn generate_cid(&mut self) -> ConnectionId {
        let mut nonce = [0u8; CID_NONCE_LEN];
        rand::fill(&mut nonce[..]);
        let bytes = sign_cid(&self.cid_mac_key, &nonce);
        ConnectionId::new(&bytes)
    }

    fn validate(&self, _cid: &ConnectionId) -> Result<(), InvalidCid> {
        Err(InvalidCid)
    }

    fn cid_len(&self) -> usize {
        LOCAL_CID_LEN
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

#[cfg(test)]
impl JlsForwarder {
    pub(super) fn authenticating_count(&self) -> usize {
        lock(&self.state).authenticating.len()
    }

    pub(super) fn authenticating_bytes(&self) -> usize {
        lock(&self.state).captured_bytes_total
    }

    pub(super) fn authenticating_overflow(&self, orig_dcid: &[u8]) -> Option<bool> {
        lock(&self.state)
            .authenticating
            .get(orig_dcid)
            .map(|f| f.overflow)
    }

    pub(super) fn authenticated_count(&self) -> usize {
        lock(&self.state).authenticated_count
    }

    pub(super) fn tentative_count(&self) -> usize {
        lock(&self.state).tentatives.len()
    }

    pub(super) fn fallback_count(&self) -> usize {
        lock(&self.state).fallbacks.len()
    }

    pub(super) fn client_count(&self) -> usize {
        lock(&self.state).client_count()
    }

    pub(super) fn has_tentative(&self, peer: SocketAddr) -> bool {
        lock(&self.state).tentatives.contains_key(&peer)
    }

    pub(super) fn has_fallback(&self, peer: SocketAddr) -> bool {
        lock(&self.state).fallbacks.contains_key(&peer)
    }

    pub(super) fn release_fallback_for_test(&self, peer: SocketAddr) {
        self.finish_fallback(peer);
    }

    pub(super) fn register_authenticated_for_test(
        &self,
        peer: SocketAddr,
        orig_dcid: &[u8],
        initial_scid: [u8; LOCAL_CID_LEN],
    ) {
        let id = self.claim_capture(orig_dcid, peer);
        let _ = self.register_auth(orig_dcid, initial_scid, id);
    }

    pub(super) fn release_authenticated_with_for_test(
        &self,
        orig_dcid: &[u8],
        initial_scid: [u8; LOCAL_CID_LEN],
        now: impl FnOnce() -> Instant,
    ) {
        self.release_authenticated_with(Some(orig_dcid), initial_scid, now);
    }

    pub(super) fn state_is_locked_for_test(&self) -> bool {
        matches!(
            self.state.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        )
    }

    pub(super) fn last_auth_closed_for_test(&self) -> Option<Instant> {
        lock(&self.state).last_auth_closed
    }

    pub(super) fn has_close_permit(&self, peer: SocketAddr, client_scid: &[u8]) -> bool {
        client_scid.len() <= MAX_DCID_LEN
            && lock(&self.state).close_permits.contains_key(&(
                super::state::canonical_peer(peer),
                ConnectionId::new(client_scid),
            ))
    }
}
