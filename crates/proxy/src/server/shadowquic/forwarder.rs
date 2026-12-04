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
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::super::inner::{self, response_from_upstream};
use super::classify::{classify_datagram, parse_raw_long_header, sign_cid};
use super::socket::{UdpRateLimiter, send_raw};
use super::state::{
    CaptureClaim, ForwardPhase, ForwardState, IncomingAction, ReplyOutcome, SpawnJob,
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
    orig_dcid: ConnectionId,
    initial_scid: [u8; LOCAL_CID_LEN],
}

impl Drop for AuthHandle {
    fn drop(&mut self) {
        lock(&self.fwd.state).release_authenticated(
            self.orig_dcid,
            self.initial_scid,
            Instant::now(),
        );
    }
}

/// Per-socket QUIC JLS forwarder and connection-scoped auth registry.
pub(in crate::server) struct JlsForwarder {
    raw: Weak<dyn AsyncUdpSocket>,
    local_v6: bool,
    cx: Arc<InboundCx>,
    stop: CancellationToken,
    authenticated_count: Arc<AtomicUsize>,
    state: Arc<Mutex<ForwardState>>,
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
        let authenticated_count = Arc::new(AtomicUsize::new(0));
        let state = Arc::new_cyclic(|weak| {
            Mutex::new(ForwardState::new(
                weak.clone(),
                upstream,
                cid_mac_key,
                authenticated_count.clone(),
                Instant::now(),
            ))
        });
        let fwd = Arc::new(Self {
            raw: Arc::downgrade(raw),
            local_v6,
            cx: cx.clone(),
            stop: stop.clone(),
            authenticated_count,
            state,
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

    pub(super) fn cid_generator(&self) -> JlsCidGenerator {
        JlsCidGenerator {
            cid_mac_key: lock(&self.state).cid_mac_key(),
        }
    }

    /// Claims the active capture for `(peer, orig_dcid, client_scid)` once per generation.
    pub(super) fn claim_capture(
        &self,
        peer: SocketAddr,
        orig_dcid: ConnectionId,
        client_scid: ConnectionId,
    ) -> Option<CaptureClaim> {
        lock(&self.state).claim_capture(peer, orig_dcid, client_scid)
    }

    /// Atomically consumes the claimed capture and registers `(orig_dcid, initial_scid)`.
    /// Returns `None` if TTL sweep already won the capture.
    pub(super) fn authenticate_claimed(
        self: &Arc<Self>,
        claim: CaptureClaim,
        initial_scid: [u8; LOCAL_CID_LEN],
    ) -> Option<AuthHandle> {
        lock(&self.state)
            .authenticate_claimed(claim, initial_scid)
            .then(|| AuthHandle {
                fwd: self.clone(),
                orig_dcid: claim.0,
                initial_scid,
            })
    }

    /// Discards the claimed capture and installs a one-shot `(canonical_peer, client_scid)` close
    /// permit for `Endpoint::initial_close` (fresh SCID after draining the endpoint's route).
    pub(super) fn permit_rejected_close(&self, claim: CaptureClaim) {
        lock(&self.state).permit_rejected_close(claim, Instant::now());
    }

    /// Activates formal camouflage forwarding for the claimed unauthenticated capture.
    pub(super) fn fallback_claimed(self: &Arc<Self>, claim: CaptureClaim) {
        let job = lock(&self.state).fallback_claimed(claim, Instant::now());
        if let Some(job) = job {
            self.spawn_forwarder(job);
        }
    }

    /// Sweeps expired authenticating captures (sending them to fallback) and expired close permits.
    pub(super) fn sweep_expired(self: &Arc<Self>, now: Instant) {
        let jobs = lock(&self.state).sweep_expired(now);
        for job in jobs {
            self.spawn_forwarder(job);
        }
    }

    /// Gates outgoing `quinn` packets before JLS authentication.
    pub(super) fn allow_outgoing(&self, destination: SocketAddr, contents: &[u8]) -> bool {
        let Some(&first) = contents.first() else {
            return false;
        };
        if first & 0x80 != 0 {
            let Some(hdr) = parse_raw_long_header(contents).filter(|h| {
                h.version == u32::from_be_bytes(QUIC_V1_BYTES) && h.dcid.len() <= MAX_DCID_LEN
            }) else {
                return false;
            };
            let Ok(scid) = <[u8; LOCAL_CID_LEN]>::try_from(hdr.scid) else {
                return false;
            };
            let mut guard = lock(&self.state);
            guard.is_authenticated_cid(&scid)
                || (first & 0xf0 == 0xc0
                    && guard.take_close_permit(
                        destination,
                        ConnectionId::new(hdr.dcid),
                        Instant::now(),
                    ))
        } else {
            self.authenticated_count.load(Ordering::Acquire) > 0
        }
    }

    /// Classifies one incoming UDP datagram (after GRO segment splitting).
    pub(super) fn on_incoming(self: &Arc<Self>, peer: SocketAddr, data: &[u8]) -> IncomingAction {
        let (action, job, evicted) =
            classify_datagram(&mut lock(&self.state), peer, data, Instant::now());
        if let Some(cancel) = evicted {
            cancel.cancel();
        }
        if let Some(job) = job {
            self.spawn_forwarder(job);
        }
        action
    }

    fn release_forward(&self, peer: SocketAddr, phase: &ForwardPhase) {
        let _dropped_tx = {
            let mut guard = lock(&self.state);
            match phase {
                ForwardPhase::Formal => guard.remove_fallback(peer),
                ForwardPhase::Tentative { key, seq, .. } => guard.finish_tentative(key, *seq),
            }
        };
    }

    fn spawn_forwarder(self: &Arc<Self>, mut job: SpawnJob) {
        let fwd = self.clone();
        self.cx.tasks.spawn(async move {
            if let Some(dst) = Address::parse(&job.upstream.addr) {
                let mut udp =
                    inner::dial_udp(&fwd.cx, dst.clone(), job.upstream.proxy, Some(job.peer));
                let mut up_limiter = UdpRateLimiter::new(job.upstream.rate_limit);
                let mut down_limiter = UdpRateLimiter::new(job.upstream.rate_limit);

                // Initial captured packets are replayed verbatim (`jls_forwarder.go:1116-1118`, `:1288-1290`).
                for pkt in job.initial {
                    udp.send(&pkt);
                }
                drop(job.initial_budget);

                let idle = tokio::time::sleep(FORWARD_IDLE_TIMEOUT);
                tokio::pin!(idle);

                loop {
                    tokio::select! {
                        _ = fwd.stop.cancelled() => break,
                        _ = job.phase.cancelled() => break,
                        _ = &mut idle => break,
                        maybe_up = job.rx.recv() => {
                            let Some(pkt) = maybe_up else { break; };
                            idle.as_mut().reset(Instant::now() + FORWARD_IDLE_TIMEOUT);
                            if up_limiter.allow(pkt.0.len()) {
                                udp.send(&pkt.0);
                                job.phase.on_upload_submitted(&fwd.state, &pkt.1);
                            }
                        }
                        maybe_down = udp.recv() => {
                            let Some((pkt, from)) = maybe_down else { break; };
                            if !response_from_upstream(&from, &dst) {
                                continue;
                            }
                            idle.as_mut().reset(Instant::now() + FORWARD_IDLE_TIMEOUT);
                            let allowed = down_limiter.allow(pkt.len());
                            let sent = allowed && send_raw(&fwd.raw, fwd.local_v6, job.peer, &pkt).await.is_ok();
                            match &job.phase {
                                ForwardPhase::Formal => {
                                    if allowed && !sent {
                                        break;
                                    }
                                }
                                ForwardPhase::Tentative { key, seq, .. } => {
                                    match lock(&fwd.state).on_tentative_reply(
                                        key,
                                        *seq,
                                        &pkt,
                                        sent,
                                        Instant::now(),
                                    ) {
                                        ReplyOutcome::Stay => {}
                                        ReplyOutcome::Promoted => job.phase = ForwardPhase::Formal,
                                        ReplyOutcome::Stop => break,
                                    }
                                }
                            }
                        }
                    }
                }
            }
            fwd.release_forward(job.peer, &job.phase);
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

    pub(super) fn authenticating_overflow(&self, orig_dcid: ConnectionId) -> Option<bool> {
        lock(&self.state)
            .authenticating
            .get(&orig_dcid)
            .map(|f| f.packets.is_none())
    }

    pub(super) fn authenticated_count(&self) -> usize {
        self.authenticated_count.load(Ordering::Acquire)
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
        let peer = super::classify::canonical_peer(peer);
        lock(&self.state).tentatives.keys().any(|k| k.0 == peer)
    }

    pub(super) fn has_fallback(&self, peer: SocketAddr) -> bool {
        lock(&self.state)
            .fallbacks
            .contains_key(&super::classify::canonical_peer(peer))
    }

    pub(super) fn has_close_permit(&self, peer: SocketAddr, client_scid: ConnectionId) -> bool {
        lock(&self.state)
            .close_permits
            .contains_key(&(super::classify::canonical_peer(peer), client_scid))
    }
}
