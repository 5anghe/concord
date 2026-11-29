use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use concord_common::{Address, Initiator, IpVersion};
use tokio::sync::mpsc;
use tokio::time::timeout_at;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use super::{RealmRuntime, SSE_BACKOFF_MAX, SSE_BACKOFF_MIN, STUN_CACHE_TTL};
use crate::hysteria2::realm::{DEFAULT_STUN_PORT, stun};
use crate::util::lock;

pub(super) struct StunState {
    pub(super) rx: mpsc::Receiver<Vec<u8>>,
    pub(super) servers: Option<Vec<SocketAddr>>,
    pub(super) addresses: Vec<SocketAddr>,
    pub(super) fetched_at: Option<Instant>,
}

impl RealmRuntime {
    async fn resolve_stun_servers(&self) -> io::Result<Vec<SocketAddr>> {
        let mut out = Vec::new();
        for entry in &self.cfg.stun_servers {
            let (host, port) = match Address::parse(entry) {
                Some(Address::Socket(addr)) => {
                    out.push(addr);
                    continue;
                }
                Some(Address::Domain(host, port)) => (host.to_string(), port),
                None => (entry.clone(), DEFAULT_STUN_PORT),
            };
            if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
                out.push(SocketAddr::new(ip.to_canonical(), port));
                continue;
            }
            let Some(resolver) = &self.cfg.resolver else {
                continue;
            };
            if let Ok(found) = resolver
                .lookup(&host, IpVersion::Dual, Initiator::Proxy)
                .await
            {
                for ip in found.v4.into_iter().chain(found.v6) {
                    out.push(SocketAddr::new(ip, port));
                }
            }
        }
        if out.is_empty() {
            return Err(io::Error::other("no STUN servers resolved"));
        }
        Ok(out)
    }

    pub(super) async fn discover_addresses(
        &self,
        use_cache: bool,
        stop: &CancellationToken,
    ) -> io::Result<Vec<SocketAddr>> {
        let mut state = tokio::select! {
            () = stop.cancelled() => return Err(io::ErrorKind::Interrupted.into()),
            guard = self.stun.lock() => guard,
        };
        if use_cache
            && !state.addresses.is_empty()
            && state
                .fetched_at
                .is_some_and(|at| at.elapsed() < STUN_CACHE_TTL)
        {
            return Ok(state.addresses.clone());
        }
        let servers = match &state.servers {
            Some(s) => s.clone(),
            None => {
                let resolved = tokio::select! {
                    () = stop.cancelled() => return Err(io::ErrorKind::Interrupted.into()),
                    res = self.resolve_stun_servers() => res?,
                };
                state.servers = Some(resolved.clone());
                resolved
            }
        };
        while state.rx.try_recv().is_ok() {}
        let probes: Vec<stun::Probe> = servers.iter().copied().map(stun::probe).collect();
        let mut pending: HashSet<stun::TransactionId> = probes.iter().map(|p| p.id).collect();
        let mut seen = HashSet::new();
        let mut found = Vec::new();
        for wait in stun::ATTEMPTS {
            if pending.is_empty() || stop.is_cancelled() {
                break;
            }
            for probe in probes.iter().filter(|p| pending.contains(&p.id)) {
                let _ = self.shared.send_raw(probe.server, &probe.raw).await;
            }
            let deadline = tokio::time::Instant::now() + wait;
            while !pending.is_empty() {
                let pkt = tokio::select! {
                    () = stop.cancelled() => return Err(io::ErrorKind::Interrupted.into()),
                    res = timeout_at(deadline, state.rx.recv()) => match res {
                        Ok(Some(pkt)) => pkt,
                        _ => break,
                    }
                };
                let Some(id) = stun::transaction_id(&pkt) else {
                    continue;
                };
                if !pending.remove(&id) {
                    continue;
                }
                if let Some(addr) = stun::mapped_address(&pkt, &id)
                    && seen.insert(addr)
                {
                    found.push(addr);
                }
            }
        }
        if stop.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if found.is_empty() {
            if !state.addresses.is_empty() {
                return Ok(state.addresses.clone());
            }
            return Err(io::Error::other("no STUN responses received"));
        }
        state.addresses = found.clone();
        state.fetched_at = Some(Instant::now());
        Ok(found)
    }

    pub(super) async fn register_once(
        &self,
        stop: &CancellationToken,
    ) -> Result<u64, super::control::ControlError> {
        let addrs = self.discover_addresses(false, stop).await?;
        let (sid, ttl) = self.control.register(&addrs).await?;
        {
            let mut s = lock(&self.session);
            s.session_id = sid.clone();
            s.ttl_secs = ttl;
            s.last_published = addrs;
        }
        let _ = self.session_tx.send(sid);
        Ok(ttl)
    }

    pub(super) async fn heartbeat_once(
        &self,
        stop: &CancellationToken,
    ) -> Result<u64, super::control::ControlError> {
        let (sid, prev) = {
            let s = lock(&self.session);
            (s.session_id.clone(), s.last_published.clone())
        };
        if sid.is_empty() {
            return self.register_once(stop).await;
        }
        let updated = match self.discover_addresses(false, stop).await {
            Ok(fresh) if fresh != prev => Some(fresh),
            _ => None,
        };
        let ttl = self.control.heartbeat(&sid, updated.as_deref()).await?;
        let mut s = lock(&self.session);
        s.ttl_secs = ttl;
        if let Some(addrs) = updated {
            s.last_published = addrs;
        }
        Ok(ttl)
    }

    async fn deregister(&self) {
        let sid = lock(&self.session).session_id.clone();
        self.control.deregister(&sid).await;
    }

    pub(super) async fn run_lifecycle(self: Arc<Self>, stop: CancellationToken) {
        let mut backoff = SSE_BACKOFF_MIN;
        loop {
            match tokio::select! {
                () = stop.cancelled() => {
                    self.deregister().await;
                    return;
                }
                res = self.register_once(&stop) => res,
            } {
                Ok(ttl) => {
                    backoff = SSE_BACKOFF_MIN;
                    if !self.run_heartbeats(ttl, &stop).await {
                        self.deregister().await;
                        return;
                    }
                }
                Err(err) => {
                    warn!("hysteria2 realm register failed: {err}");
                    tokio::select! {
                        () = stop.cancelled() => {
                            self.deregister().await;
                            return;
                        }
                        () = tokio::time::sleep(backoff) => {
                            backoff = (backoff * 2).min(SSE_BACKOFF_MAX);
                        }
                    }
                }
            }
        }
    }

    /// Returns `false` if cancelled by `stop`, `true` if re-registration is needed.
    /// Matches `sing-quic/hysteria2/realm/server.go:336-348`: only HTTP 401/404 clears
    /// the session and re-registers; other errors keep the session and retry next tick.
    async fn run_heartbeats(&self, initial_ttl: u64, stop: &CancellationToken) -> bool {
        let mut wait = Duration::from_secs((initial_ttl / 2).max(1));
        loop {
            tokio::select! {
                () = stop.cancelled() => return false,
                () = tokio::time::sleep(wait) => {}
            }
            match tokio::select! {
                () = stop.cancelled() => return false,
                res = self.heartbeat_once(stop) => res,
            } {
                Ok(ttl) => wait = Duration::from_secs((ttl / 2).max(1)),
                Err(err) if err.is_session_lost() => {
                    warn!("hysteria2 realm session lost ({err}), re-registering");
                    lock(&self.session).session_id.clear();
                    let _ = self.session_tx.send(String::new());
                    return true;
                }
                Err(err) => {
                    warn!("hysteria2 realm heartbeat failed (keeping session): {err}");
                }
            }
        }
    }
}
