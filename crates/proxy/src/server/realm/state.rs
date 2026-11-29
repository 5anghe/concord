use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use regex::Regex;
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use crate::util::lock;

pub(super) const SESSION_TTL: Duration = Duration::from_secs(60);
pub(super) const REAPER_INTERVAL: Duration = Duration::from_secs(1);
pub(super) const EVENTS_BUFFER: usize = 16;
pub(super) const MAX_PENDING: usize = 16;
pub(super) const MAX_ADDRESSES: usize = 8;
pub(super) const NONCE_HEX_LEN: usize = 32;
pub(super) const OBFS_HEX_LEN: usize = 64;

pub(super) struct SessionEvent {
    pub(super) kind: &'static str,
    pub(super) data: Value,
}

pub(super) struct Session {
    pub(super) id: String,
    pub(super) realm_id: String,
    addresses: Vec<String>,
    expires: Instant,
    events_tx: mpsc::Sender<SessionEvent>,
    events_rx: Option<mpsc::Receiver<SessionEvent>>,
    events_gen: u64,
    pub(super) done: CancellationToken,
    closed: bool,
    client_ip: String,
    pending: HashMap<String, oneshot::Sender<Vec<String>>>,
}

#[derive(Debug)]
pub(super) enum RegisterError {
    RealmTaken,
    RealmLimit,
    IpLimit,
}

struct Inner {
    realms: HashMap<String, Arc<Mutex<Session>>>,
    sessions: HashMap<String, Arc<Mutex<Session>>>,
    ip_counts: HashMap<String, usize>,
}

pub(super) struct RealmState {
    inner: Mutex<Inner>,
    realm_token: String,
    max_realms: usize,
    max_realms_per_ip: usize,
    pub(super) proxy_header: String,
    pattern: Regex,
}

impl RealmState {
    pub(super) fn new(
        realm_token: String,
        max_realms: usize,
        max_realms_per_ip: usize,
        proxy_header: String,
        pattern: Regex,
    ) -> Self {
        RealmState {
            inner: Mutex::new(Inner {
                realms: HashMap::new(),
                sessions: HashMap::new(),
                ip_counts: HashMap::new(),
            }),
            realm_token,
            max_realms,
            max_realms_per_ip,
            proxy_header,
            pattern,
        }
    }

    pub(super) fn valid_realm_id(&self, id: &str) -> bool {
        self.pattern.is_match(id)
    }

    pub(super) fn check_realm_token(&self, token: &str) -> bool {
        !self.realm_token.is_empty()
            && verify_slices_are_equal(token.as_bytes(), self.realm_token.as_bytes()).is_ok()
    }

    pub(super) fn register(
        &self,
        realm_id: String,
        addresses: Vec<String>,
        client_ip: String,
        now: Instant,
    ) -> Result<String, RegisterError> {
        let mut inner = lock(&self.inner);
        if inner.realms.contains_key(&realm_id) {
            return Err(RegisterError::RealmTaken);
        }
        if self.max_realms > 0 && inner.realms.len() >= self.max_realms {
            return Err(RegisterError::RealmLimit);
        }
        let ip_count = inner.ip_counts.get(&client_ip).copied().unwrap_or(0);
        if self.max_realms_per_ip > 0 && ip_count >= self.max_realms_per_ip {
            return Err(RegisterError::IpLimit);
        }
        let id = rand_token();
        let (events_tx, events_rx) = mpsc::channel(EVENTS_BUFFER);
        let sess = Arc::new(Mutex::new(Session {
            id: id.clone(),
            realm_id: realm_id.clone(),
            addresses,
            expires: now + SESSION_TTL,
            events_tx,
            events_rx: Some(events_rx),
            events_gen: 0,
            done: CancellationToken::new(),
            closed: false,
            client_ip: client_ip.clone(),
            pending: HashMap::new(),
        }));
        inner.realms.insert(realm_id, sess.clone());
        inner.sessions.insert(id.clone(), sess);
        *inner.ip_counts.entry(client_ip).or_insert(0) += 1;
        Ok(id)
    }

    pub(super) fn session_for(
        &self,
        realm_id: &str,
        token: &str,
        now: Instant,
    ) -> Option<Arc<Mutex<Session>>> {
        let inner = lock(&self.inner);
        let sess = inner.sessions.get(token)?.clone();
        drop(inner);
        let guard = lock(&sess);
        if guard.closed || guard.realm_id != realm_id || now > guard.expires {
            return None;
        }
        drop(guard);
        Some(sess)
    }

    pub(super) fn deregister(&self, sess: &Arc<Mutex<Session>>) {
        let mut inner = lock(&self.inner);
        remove_locked(&mut inner, sess);
    }

    pub(super) fn heartbeat(
        &self,
        sess: &Arc<Mutex<Session>>,
        addresses: Option<Vec<String>>,
        now: Instant,
    ) -> bool {
        let tx = {
            let mut guard = lock(sess);
            if guard.closed {
                return false;
            }
            guard.expires = now + SESSION_TTL;
            if let Some(addrs) = addresses {
                guard.addresses = addrs;
            }
            guard.events_tx.clone()
        };
        let _ = tx.try_send(SessionEvent {
            kind: "heartbeat_ack",
            data: json!({ "ttl": SESSION_TTL.as_secs() }),
        });
        true
    }

    /// Subscribes to a session's SSE channel. A single active events stream owns the
    /// receiver; a second concurrent call replaces it with a fresh channel so the previous
    /// stream closes cleanly (deliberate difference from mihomo, where concurrent `/events`
    /// streams compete on one channel; see `.agents/reference-choices.md`).
    pub(super) fn take_events(
        &self,
        sess: &Arc<Mutex<Session>>,
    ) -> Option<(u64, mpsc::Receiver<SessionEvent>, CancellationToken)> {
        let mut guard = lock(sess);
        if guard.closed {
            return None;
        }
        let rx = match guard.events_rx.take() {
            Some(rx) => rx,
            None => {
                guard.events_gen = guard.events_gen.wrapping_add(1);
                let (tx, rx) = mpsc::channel(EVENTS_BUFFER);
                guard.events_tx = tx;
                rx
            }
        };
        Some((guard.events_gen, rx, guard.done.clone()))
    }

    pub(super) fn return_events(
        &self,
        sess: &Arc<Mutex<Session>>,
        epoch: u64,
        rx: mpsc::Receiver<SessionEvent>,
    ) {
        let mut guard = lock(sess);
        if guard.closed || guard.events_gen != epoch {
            return;
        }
        if guard.events_rx.is_none() {
            guard.events_rx = Some(rx);
        }
    }

    pub(super) fn start_connect(
        &self,
        realm_id: &str,
        client_addresses: Vec<String>,
        nonce: &str,
        obfs: &str,
        now: Instant,
    ) -> Result<StartedConnect, ConnectStartError> {
        let sess = {
            let inner = lock(&self.inner);
            inner.realms.get(realm_id).cloned()
        }
        .ok_or(ConnectStartError::NotFound)?;
        let mut guard = lock(&sess);
        if guard.closed || now > guard.expires {
            return Err(ConnectStartError::NotFound);
        }
        if guard.pending.len() >= MAX_PENDING || guard.pending.contains_key(nonce) {
            return Err(ConnectStartError::RateLimited(
                "too many in-flight connect attempts",
            ));
        }
        let addresses = guard.addresses.clone();
        let (tx, rx) = oneshot::channel();
        guard.pending.insert(nonce.to_owned(), tx);
        let ev = SessionEvent {
            kind: "punch",
            data: json!({
                "addresses": client_addresses,
                "nonce": nonce,
                "obfs": obfs,
            }),
        };
        if guard.events_tx.try_send(ev).is_err() {
            guard.pending.remove(nonce);
            return Err(ConnectStartError::RateLimited("server event buffer full"));
        }
        let done = guard.done.clone();
        drop(guard);
        Ok(StartedConnect {
            sess,
            addresses,
            rx,
            done,
        })
    }

    pub(super) fn cancel_pending(&self, sess: &Arc<Mutex<Session>>, nonce: &str) {
        lock(sess).pending.remove(nonce);
    }

    pub(super) fn deliver_pending(
        &self,
        sess: &Arc<Mutex<Session>>,
        nonce: &str,
        addresses: Vec<String>,
    ) -> bool {
        let mut guard = lock(sess);
        if guard.closed {
            return false;
        }
        let Some(tx) = guard.pending.remove(nonce) else {
            return false;
        };
        let _ = tx.send(addresses);
        true
    }

    pub(super) fn reap_expired(&self, now: Instant) {
        let mut inner = lock(&self.inner);
        let expired: Vec<Arc<Mutex<Session>>> = inner
            .sessions
            .values()
            .filter(|sess| {
                let g = lock(sess);
                !g.closed && now > g.expires
            })
            .cloned()
            .collect();
        for sess in expired {
            remove_locked(&mut inner, &sess);
        }
    }

    pub(super) fn close_all(&self) {
        let mut inner = lock(&self.inner);
        let all: Vec<Arc<Mutex<Session>>> = inner.sessions.values().cloned().collect();
        for sess in all {
            remove_locked(&mut inner, &sess);
        }
    }
}

pub(super) struct StartedConnect {
    pub(super) sess: Arc<Mutex<Session>>,
    pub(super) addresses: Vec<String>,
    pub(super) rx: oneshot::Receiver<Vec<String>>,
    pub(super) done: CancellationToken,
}

#[derive(Debug)]
pub(super) enum ConnectStartError {
    NotFound,
    RateLimited(&'static str),
}

fn remove_locked(inner: &mut Inner, sess: &Arc<Mutex<Session>>) {
    let mut guard = lock(sess);
    if guard.closed {
        return;
    }
    guard.closed = true;
    guard.done.cancel();
    guard.pending.clear();
    if inner
        .realms
        .get(&guard.realm_id)
        .is_some_and(|cur| Arc::ptr_eq(cur, sess))
    {
        inner.realms.remove(&guard.realm_id);
    }
    if inner.sessions.remove(&guard.id).is_some()
        && let Some(count) = inner.ip_counts.get_mut(&guard.client_ip)
    {
        *count = count.saturating_sub(1);
        if *count == 0 {
            inner.ip_counts.remove(&guard.client_ip);
        }
    }
}

fn rand_token() -> String {
    let mut bytes = [0u8; 16];
    rand::fill(&mut bytes[..]);
    hex::encode(bytes)
}

pub(super) fn validate_addresses(addrs: &[String]) -> Option<String> {
    if addrs.is_empty() {
        return Some("at least one address required".to_owned());
    }
    if addrs.len() > MAX_ADDRESSES {
        return Some(format!("too many addresses (max {MAX_ADDRESSES})"));
    }
    for addr in addrs {
        if addr.parse::<SocketAddr>().is_err() {
            return Some(format!("invalid address: {addr}"));
        }
    }
    None
}

pub(super) fn validate_hex(name: &str, value: &str, length: usize) -> Option<String> {
    if value.len() != length {
        return Some(format!("{name} must be {length} hex characters"));
    }
    if !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Some(format!("{name} must be valid hex"));
    }
    None
}

pub(super) fn extract_client_ip(header_value: Option<&str>, remote: SocketAddr) -> String {
    if let Some(raw) = header_value.filter(|s| !s.is_empty()) {
        let first = raw.split(',').next().unwrap_or(raw).trim();
        if let Ok(addr) = first.parse::<SocketAddr>() {
            return addr.ip().to_canonical().to_string();
        }
        if let Ok(ip) = first.parse::<IpAddr>() {
            return ip.to_canonical().to_string();
        }
    }
    remote.ip().to_canonical().to_string()
}
