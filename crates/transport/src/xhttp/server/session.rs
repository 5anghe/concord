use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use bytes::Bytes;
use concord_common::Tasks;
use concord_common::serve::HANDSHAKE_TIMEOUT;
use concord_common::sync::lock;
use tokio::time::{Instant, timeout};

use super::upload_queue::{PushError, UploadQueue};
use super::{ORPHAN_TIMEOUT, PRE_AUTH_SESSION_OVERHEAD};

pub(crate) struct HttpSession {
    key: Arc<str>,
    seq_id: u64,
    pub queue: UploadQueue,
    authenticated: AtomicBool,
}

impl HttpSession {
    pub(crate) fn is_authenticated(&self) -> bool {
        self.authenticated.load(Ordering::Acquire)
    }
}

#[derive(Clone, Copy)]
enum SessionPhase {
    Pending(Instant),
    Orphan(Instant),
    Connected,
}

impl SessionPhase {
    fn deadline(self) -> Option<Instant> {
        match self {
            Self::Pending(deadline) | Self::Orphan(deadline) => Some(deadline),
            Self::Connected => None,
        }
    }

    fn adopt(&mut self) {
        if let Self::Pending(deadline) = *self {
            *self = Self::Orphan(deadline);
        }
    }
}

enum Upload {
    Stream(usize),
    Packet(usize),
}

enum Reservation {
    NewSession,
    Existing(u64),
}

struct PreAuthEntry {
    session: Arc<HttpSession>,
    bytes: usize,
    phase: SessionPhase,
}

type Evicted = Arc<HttpSession>;

#[derive(Default)]
struct Sessions {
    next_id: u64,
    map: HashMap<Arc<str>, Arc<HttpSession>>,
    pre_auth: BTreeMap<u64, PreAuthEntry>,
    orphan_expiries: BTreeSet<(Instant, u64)>,
    pre_auth_bytes: usize,
    reaper_running: bool,
}

impl Sessions {
    fn contains(&self, session: &Arc<HttpSession>) -> bool {
        self.map
            .get(&session.key)
            .is_some_and(|current| Arc::ptr_eq(current, session))
    }

    fn entry_for(&mut self, session: &Arc<HttpSession>) -> Option<&mut PreAuthEntry> {
        self.pre_auth
            .get_mut(&session.seq_id)
            .filter(|entry| Arc::ptr_eq(&entry.session, session))
    }

    fn refund(&mut self, id: u64, bytes: usize) {
        if let Some(entry) = self.pre_auth.get_mut(&id) {
            entry.bytes -= bytes;
            self.pre_auth_bytes -= bytes;
        }
    }

    fn release(&mut self, id: u64) -> Option<PreAuthEntry> {
        let entry = self.pre_auth.remove(&id)?;
        self.pre_auth_bytes -= entry.bytes;
        if let Some(deadline) = entry.phase.deadline() {
            self.orphan_expiries.remove(&(deadline, id));
        }
        Some(entry)
    }

    fn evict(&mut self, id: u64) -> Option<Evicted> {
        let entry = self.release(id)?;
        self.map.remove(&entry.session.key);
        Some(entry.session)
    }

    fn expired_orphan(&self, now: Instant) -> Option<u64> {
        let &(deadline, id) = self.orphan_expiries.first()?;
        (deadline <= now).then_some(id)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConnectError {
    AlreadyConnected,
    BudgetTooSmall,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChargeError {
    BudgetExceeded,
    Evicted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PacketPushError {
    Queue(PushError),
    Evicted,
    TimedOut,
}

impl std::fmt::Display for PacketPushError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Queue(err) => err.fmt(f),
            Self::Evicted => write!(f, "xhttp pre-auth buffer exceeded"),
            Self::TimedOut => write!(f, "xhttp upload queue timed out"),
        }
    }
}

pub(crate) struct SessionStore {
    sessions: Mutex<Sessions>,
    max_packets: usize,
    max_pre_auth_bytes: usize,
    max_pre_auth_sessions: usize,
}

impl Drop for SessionStore {
    fn drop(&mut self) {
        let sessions = std::mem::take(&mut lock(&self.sessions).map);
        for (_, session) in sessions {
            session.queue.close_discard();
        }
    }
}

impl SessionStore {
    pub(crate) fn new(
        max_packets: usize,
        max_pre_auth_bytes: usize,
        max_pre_auth_sessions: usize,
    ) -> Arc<Self> {
        Arc::new(Self {
            sessions: Mutex::default(),
            max_packets,
            max_pre_auth_bytes,
            max_pre_auth_sessions,
        })
    }

    fn with_lock<T>(&self, op: impl FnOnce(&mut Sessions, &mut Vec<Evicted>) -> T) -> T {
        let mut evicted = Vec::new();
        let result = op(&mut lock(&self.sessions), &mut evicted);
        for session in evicted {
            session.queue.close_discard();
        }
        result
    }

    fn reserve_locked(
        &self,
        s: &mut Sessions,
        evicted: &mut Vec<Evicted>,
        target: Reservation,
        bytes: usize,
    ) -> bool {
        let (slots, older_than) = match target {
            Reservation::NewSession => (1, None),
            Reservation::Existing(id) => (0, Some(id)),
        };
        let reject = |s: &mut Sessions, evicted: &mut Vec<Evicted>| {
            evicted.extend(older_than.and_then(|id| s.evict(id)));
            false
        };
        let own = older_than.and_then(|id| s.pre_auth.get(&id));
        if slots > self.max_pre_auth_sessions
            || bytes > self.max_pre_auth_bytes
            || own.is_some_and(|entry| entry.bytes > self.max_pre_auth_bytes - bytes)
        {
            return reject(s, evicted);
        }
        while let Some((&oldest, _)) = s.pre_auth.first_key_value() {
            if s.pre_auth.len() + slots <= self.max_pre_auth_sessions
                && s.pre_auth_bytes <= self.max_pre_auth_bytes - bytes
            {
                break;
            }
            if let Some(id) = s.expired_orphan(Instant::now()) {
                evicted.extend(s.evict(id));
                if older_than == Some(id) {
                    return false;
                }
                continue;
            }
            if older_than.is_some_and(|limit| oldest >= limit) {
                return reject(s, evicted);
            }
            evicted.extend(s.evict(oldest));
        }
        s.pre_auth_bytes += bytes;
        if let Some(entry) = older_than.and_then(|id| s.pre_auth.get_mut(&id)) {
            entry.bytes += bytes;
        }
        true
    }

    fn insert_locked(
        &self,
        s: &mut Sessions,
        evicted: &mut Vec<Evicted>,
        key: Arc<str>,
        phase: SessionPhase,
        bytes: usize,
    ) -> Option<Arc<HttpSession>> {
        let bytes = base_charge(&key).saturating_add(bytes);
        if !self.reserve_locked(s, evicted, Reservation::NewSession, bytes) {
            return None;
        }
        s.next_id = s.next_id.wrapping_add(1);
        let seq_id = s.next_id;
        let session = Arc::new(HttpSession {
            key,
            seq_id,
            queue: UploadQueue::new(self.max_packets),
            authenticated: AtomicBool::new(false),
        });
        s.map.insert(session.key.clone(), session.clone());
        s.pre_auth.insert(
            seq_id,
            PreAuthEntry {
                session: session.clone(),
                bytes,
                phase,
            },
        );
        if let Some(deadline) = phase.deadline() {
            s.orphan_expiries.insert((deadline, seq_id));
        }
        Some(session)
    }

    fn upsert_upload(
        self: &Arc<Self>,
        key: Arc<str>,
        upload: Upload,
        tasks: &Tasks,
    ) -> Option<(Arc<HttpSession>, usize)> {
        let (session, start_reaper) = self.with_lock(|s, evicted| {
            if let Some(session) = s.map.get(&key).cloned() {
                let mut head_bytes = 0;
                if let Some(entry) = s.entry_for(&session) {
                    match upload {
                        Upload::Stream(bytes) => {
                            entry.phase.adopt();
                            head_bytes = bytes;
                        }
                        Upload::Packet(bytes) => {
                            if !self.reserve_locked(
                                s,
                                evicted,
                                Reservation::Existing(session.seq_id),
                                bytes,
                            ) {
                                return (None, false);
                            }
                        }
                    }
                }
                return (Some((session, head_bytes)), false);
            }
            let deadline = Instant::now() + ORPHAN_TIMEOUT;
            let (phase, bytes) = match upload {
                Upload::Stream(bytes) => (SessionPhase::Orphan(deadline), bytes),
                Upload::Packet(bytes) => (SessionPhase::Pending(deadline), bytes),
            };
            let session = self.insert_locked(s, evicted, key, phase, bytes);
            let start_reaper = session.is_some() && !s.reaper_running;
            s.reaper_running |= start_reaper;
            (session.map(|session| (session, 0)), start_reaper)
        });
        if start_reaper {
            tasks.spawn(reap_loop(Arc::downgrade(self)));
        }
        session
    }

    pub(crate) fn upsert_for_upload(
        self: &Arc<Self>,
        session_id: Arc<str>,
        head_bytes: usize,
        tasks: &Tasks,
    ) -> Option<(Arc<HttpSession>, usize)> {
        self.upsert_upload(session_id, Upload::Stream(head_bytes), tasks)
    }

    pub(crate) fn connect(
        &self,
        key: Arc<str>,
        head_bytes: usize,
    ) -> Result<Arc<HttpSession>, ConnectError> {
        self.with_lock(|s, evicted| {
            if let Some(session) = s.map.get(&key).cloned() {
                let Some(deadline) = s.entry_for(&session).and_then(|entry| {
                    std::mem::replace(&mut entry.phase, SessionPhase::Connected).deadline()
                }) else {
                    return Err(ConnectError::AlreadyConnected);
                };
                s.orphan_expiries.remove(&(deadline, session.seq_id));
                if head_bytes != 0
                    && !self.reserve_locked(
                        s,
                        evicted,
                        Reservation::Existing(session.seq_id),
                        head_bytes,
                    )
                {
                    return Err(ConnectError::BudgetTooSmall);
                }
                return Ok(session);
            }
            self.insert_locked(s, evicted, key, SessionPhase::Connected, head_bytes)
                .ok_or(ConnectError::BudgetTooSmall)
        })
    }

    pub(crate) fn mark_authenticated(&self, session: &Arc<HttpSession>) {
        let mut s = lock(&self.sessions);
        if s.contains(session) {
            s.release(session.seq_id);
            session.authenticated.store(true, Ordering::Release);
        }
    }

    pub(crate) fn begin_packet_up(
        self: &Arc<Self>,
        key: Arc<str>,
        initial_bytes: usize,
        prepaid: usize,
        tasks: &Tasks,
    ) -> Option<PacketUpload<'_>> {
        let bytes = initial_bytes.saturating_add(prepaid);
        let (session, _) = self.upsert_upload(key, Upload::Packet(bytes), tasks)?;
        let reserved = if session.is_authenticated() { 0 } else { bytes };
        Some(PacketUpload {
            store: self,
            session,
            reserved,
            prepaid,
        })
    }

    pub(crate) fn reserve_response_head(&self, session: &Arc<HttpSession>, bytes: usize) -> bool {
        self.reserve_for(session, bytes).is_ok()
    }

    fn reserve_for(&self, session: &Arc<HttpSession>, bytes: usize) -> Result<bool, ChargeError> {
        if session.is_authenticated() {
            return if session.queue.closed_token().is_cancelled() {
                Err(ChargeError::Evicted)
            } else {
                Ok(false)
            };
        }
        self.with_lock(|s, evicted| {
            if s.entry_for(session).is_none() {
                return s
                    .contains(session)
                    .then_some(false)
                    .ok_or(ChargeError::Evicted);
            }
            if self.reserve_locked(s, evicted, Reservation::Existing(session.seq_id), bytes) {
                Ok(true)
            } else {
                Err(ChargeError::BudgetExceeded)
            }
        })
    }

    pub(crate) fn delete_if_same(&self, session: &Arc<HttpSession>) {
        {
            let mut s = lock(&self.sessions);
            if s.contains(session) {
                s.map.remove(&session.key);
                s.release(session.seq_id);
            }
        }
        session.queue.close();
    }

    #[cfg(test)]
    pub(crate) fn pre_auth_snapshot(&self) -> (usize, usize, usize) {
        let s = lock(&self.sessions);
        (s.pre_auth.len(), s.pre_auth_bytes, s.orphan_expiries.len())
    }

    #[cfg(test)]
    pub(crate) fn session_count(&self) -> usize {
        lock(&self.sessions).map.len()
    }
}

fn base_charge(key: &str) -> usize {
    PRE_AUTH_SESSION_OVERHEAD.saturating_add(key.len())
}

pub(crate) struct PacketUpload<'a> {
    store: &'a SessionStore,
    session: Arc<HttpSession>,
    reserved: usize,
    prepaid: usize,
}

impl PacketUpload<'_> {
    pub(crate) async fn cancelled(&self) {
        self.session.queue.closed_token().cancelled().await;
    }

    pub(crate) fn charge(&mut self, bytes: usize) -> Result<(), ChargeError> {
        let extra = bytes.saturating_sub(self.prepaid);
        self.prepaid = self.prepaid.saturating_sub(bytes);
        if extra != 0 && self.store.reserve_for(&self.session, extra)? {
            self.reserved += extra;
        }
        Ok(())
    }

    pub(crate) async fn push(mut self, seq: u64, payload: Bytes) -> Result<(), PacketPushError> {
        let len = payload.len();
        let authenticated = self.session.is_authenticated();
        if !authenticated && !lock(&self.store.sessions).contains(&self.session) {
            return Err(PacketPushError::Evicted);
        }
        let push = self.session.queue.push_packet(seq, payload);
        let replaced = if authenticated {
            push.await
        } else {
            timeout(HANDSHAKE_TIMEOUT, push)
                .await
                .map_err(|_| PacketPushError::TimedOut)?
        }
        .map_err(PacketPushError::Queue)?;
        self.commit(len, replaced);
        Ok(())
    }

    fn commit(&mut self, len: usize, replaced: usize) {
        let reserved = std::mem::take(&mut self.reserved);
        if reserved == 0 || self.session.is_authenticated() {
            return;
        }
        let mut s = lock(&self.store.sessions);
        if let Some(entry) = s.entry_for(&self.session) {
            entry.phase.adopt();
            s.refund(self.session.seq_id, reserved - len + replaced);
        }
    }
}

impl Drop for PacketUpload<'_> {
    fn drop(&mut self) {
        if self.reserved == 0 || self.session.is_authenticated() {
            return;
        }
        self.store.with_lock(|s, evicted| {
            let Some(entry) = s.entry_for(&self.session) else {
                return;
            };
            let orphan = matches!(entry.phase, SessionPhase::Pending(_))
                && entry.bytes - self.reserved == base_charge(&self.session.key);
            if orphan {
                evicted.extend(s.evict(self.session.seq_id));
            } else {
                s.refund(self.session.seq_id, self.reserved);
            }
        });
    }
}

async fn reap_loop(weak: Weak<SessionStore>) {
    while let Some(store) = weak.upgrade() {
        let next = store.with_lock(|s, evicted| {
            let now = Instant::now();
            while let Some(id) = s.expired_orphan(now) {
                evicted.extend(s.evict(id));
            }
            let next = s.orphan_expiries.first().map(|&(deadline, _)| deadline);
            s.reaper_running = next.is_some();
            next
        });
        drop(store);
        let Some(deadline) = next else { return };
        tokio::time::sleep_until(deadline).await;
    }
}
