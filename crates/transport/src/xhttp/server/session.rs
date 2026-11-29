use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use bytes::Bytes;
use concord_common::Tasks;
use concord_common::serve::HANDSHAKE_TIMEOUT;
use concord_common::sync::lock;
use tokio::time::{Instant, timeout};
use tokio_util::sync::CancellationToken;

use super::upload_queue::{PushError, UploadQueue};
use super::{ORPHAN_TIMEOUT, PRE_AUTH_SESSION_OVERHEAD};

pub(crate) struct HttpSession {
    seq_id: u64,
    pub queue: UploadQueue,
    connected: AtomicBool,
    authenticated: AtomicBool,
}

impl HttpSession {
    fn new(seq_id: u64, max_packets: usize, connected: bool) -> Self {
        HttpSession {
            seq_id,
            queue: UploadQueue::new(max_packets),
            connected: AtomicBool::new(connected),
            authenticated: AtomicBool::new(false),
        }
    }

    pub(crate) fn is_authenticated(&self) -> bool {
        self.authenticated.load(Ordering::Acquire)
    }
}

enum PreAuthKind {
    Session {
        key: Arc<str>,
        session: Arc<HttpSession>,
        buffered_bytes: usize,
        orphan_deadline: Option<Instant>,
    },
    InFlight {
        cancel: CancellationToken,
    },
}

struct PreAuthEntry {
    bytes: usize,
    kind: PreAuthKind,
}

enum Evicted {
    Session(Arc<HttpSession>),
    InFlight(CancellationToken),
}

impl Evicted {
    fn cancel(self) {
        match self {
            Evicted::Session(session) => session.queue.close_discard(),
            Evicted::InFlight(token) => token.cancel(),
        }
    }
}

#[derive(Default)]
struct Sessions {
    next_id: u64,
    map: HashMap<Arc<str>, Arc<HttpSession>>,
    pre_auth: BTreeMap<u64, PreAuthEntry>,
    orphan_expiries: BTreeMap<(Instant, u64), Arc<HttpSession>>,
    pre_auth_bytes: usize,
    reaper_running: bool,
}

impl Sessions {
    fn remove_map_if_same(&mut self, key: &str, session: &Arc<HttpSession>) {
        if self
            .map
            .get(key)
            .is_some_and(|cur| Arc::ptr_eq(cur, session))
        {
            self.map.remove(key);
        }
    }

    fn remove_pre_auth(&mut self, id: u64) -> Option<PreAuthEntry> {
        let entry = self.pre_auth.remove(&id)?;
        self.pre_auth_bytes = self.pre_auth_bytes.saturating_sub(entry.bytes);
        if let PreAuthKind::Session {
            orphan_deadline: Some(deadline),
            ..
        } = entry.kind
        {
            self.orphan_expiries.remove(&(deadline, id));
        }
        Some(entry)
    }

    fn evict_entry_by_id(&mut self, id: u64, to_cancel: &mut Vec<Evicted>) {
        if let Some(entry) = self.remove_pre_auth(id) {
            match entry.kind {
                PreAuthKind::Session { key, session, .. } => {
                    self.remove_map_if_same(&key, &session);
                    to_cancel.push(Evicted::Session(session));
                }
                PreAuthKind::InFlight { cancel } => {
                    to_cancel.push(Evicted::InFlight(cancel));
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConnectError {
    AlreadyConnected,
    BudgetTooSmall,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PacketPushError {
    Queue(PushError),
    BudgetExceeded,
    Evicted,
    TimedOut,
}

impl std::fmt::Display for PacketPushError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PacketPushError::Queue(err) => err.fmt(f),
            PacketPushError::BudgetExceeded | PacketPushError::Evicted => {
                write!(f, "xhttp pre-auth buffer exceeded")
            }
            PacketPushError::TimedOut => write!(f, "xhttp upload queue timed out"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChargeOutcome {
    Ok,
    Evicted,
    BudgetExceeded,
}

pub(crate) struct PreAuthLease {
    store: Arc<SessionStore>,
    session_id: Arc<str>,
    id: Option<u64>,
    cancel: Option<CancellationToken>,
}

impl PreAuthLease {
    pub(crate) async fn cancelled(&self) {
        match &self.cancel {
            Some(token) => token.cancelled().await,
            None => std::future::pending().await,
        }
    }

    pub(crate) fn charge(&mut self, amount: usize) -> ChargeOutcome {
        self.store
            .charge_in_flight(&self.session_id, &mut self.id, amount)
    }
}

impl Drop for PreAuthLease {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            let mut s = lock(&self.store.sessions);
            let _ = s.remove_pre_auth(id);
        }
    }
}

pub(crate) struct SessionBytesGuard {
    store: Arc<SessionStore>,
    session: Arc<HttpSession>,
    amount: usize,
}

impl SessionBytesGuard {
    fn disarm(&mut self) {
        self.amount = 0;
    }
}

impl Drop for SessionBytesGuard {
    fn drop(&mut self) {
        if self.amount > 0 {
            self.store.refund_pre_auth_bytes(&self.session, self.amount);
            self.amount = 0;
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
        let mut to_cancel = Vec::new();
        {
            let mut s = lock(&self.sessions);
            s.orphan_expiries.clear();
            for (_, entry) in std::mem::take(&mut s.pre_auth) {
                if let PreAuthKind::InFlight { cancel } = entry.kind {
                    to_cancel.push(Evicted::InFlight(cancel));
                }
            }
            s.pre_auth_bytes = 0;
            for (_, session) in s.map.drain() {
                to_cancel.push(Evicted::Session(session));
            }
        }
        for item in to_cancel {
            item.cancel();
        }
    }
}

impl SessionStore {
    pub(crate) fn new(
        max_packets: usize,
        max_pre_auth_bytes: usize,
        max_pre_auth_sessions: usize,
    ) -> Arc<Self> {
        Arc::new(SessionStore {
            sessions: Mutex::new(Sessions::default()),
            max_packets,
            max_pre_auth_bytes,
            max_pre_auth_sessions,
        })
    }

    fn prune_expired_locked(&self, s: &mut Sessions, now: Instant) -> Vec<Evicted> {
        let mut reaped = Vec::new();
        while let Some((&(deadline, seq_id), _)) = s.orphan_expiries.first_key_value() {
            if deadline > now {
                break;
            }
            s.orphan_expiries.remove(&(deadline, seq_id));
            if let Some(entry) = s.remove_pre_auth(seq_id)
                && let PreAuthKind::Session { key, session, .. } = entry.kind
            {
                s.remove_map_if_same(&key, &session);
                reaped.push(Evicted::Session(session));
            }
        }
        reaped
    }

    /// Evicts entries strictly older than `older_than` (or any entry if `None`) in strict
    /// FIFO order until `need_entries` and `need_bytes` fit within the pre-auth budget.
    fn evict_pre_auth_locked(
        &self,
        s: &mut Sessions,
        need_entries: usize,
        need_bytes: usize,
        older_than: Option<u64>,
    ) -> Vec<Evicted> {
        let mut evicted = Vec::new();
        while s.pre_auth.len().saturating_add(need_entries) > self.max_pre_auth_sessions
            || s.pre_auth_bytes.saturating_add(need_bytes) > self.max_pre_auth_bytes
        {
            let Some(&oldest) = s.pre_auth.keys().next() else {
                break;
            };
            if older_than.is_some_and(|cap| oldest >= cap) {
                break;
            }
            s.evict_entry_by_id(oldest, &mut evicted);
        }
        evicted
    }

    fn push_new_pre_auth_locked(
        &self,
        s: &mut Sessions,
        key: Arc<str>,
        connected: bool,
        buffered_bytes: usize,
        now: Instant,
    ) -> (Arc<HttpSession>, bool) {
        let overhead = PRE_AUTH_SESSION_OVERHEAD.saturating_add(key.len());
        let total = overhead.saturating_add(buffered_bytes);
        s.next_id = s.next_id.wrapping_add(1);
        let seq_id = s.next_id;
        let session = Arc::new(HttpSession::new(seq_id, self.max_packets, connected));
        let orphan_deadline = (!connected).then_some(now + ORPHAN_TIMEOUT);
        s.map.insert(key.clone(), session.clone());
        s.pre_auth.insert(
            seq_id,
            PreAuthEntry {
                bytes: total,
                kind: PreAuthKind::Session {
                    key,
                    session: session.clone(),
                    buffered_bytes,
                    orphan_deadline,
                },
            },
        );
        s.pre_auth_bytes = s.pre_auth_bytes.saturating_add(total);
        let mut spawn_reaper = false;
        if let Some(deadline) = orphan_deadline {
            s.orphan_expiries
                .insert((deadline, seq_id), session.clone());
            if !s.reaper_running {
                s.reaper_running = true;
                spawn_reaper = true;
            }
        }
        (session, spawn_reaper)
    }

    fn insert_pre_auth_locked(
        &self,
        s: &mut Sessions,
        key: Arc<str>,
        connected: bool,
        buffered_bytes: usize,
        now: Instant,
    ) -> (Option<Arc<HttpSession>>, Vec<Evicted>, bool) {
        let need = PRE_AUTH_SESSION_OVERHEAD
            .saturating_add(key.len())
            .saturating_add(buffered_bytes);
        if self.max_pre_auth_sessions == 0 || need > self.max_pre_auth_bytes {
            return (None, Vec::new(), false);
        }
        let evicted = self.evict_pre_auth_locked(s, 1, need, None);
        if s.pre_auth.len().saturating_add(1) > self.max_pre_auth_sessions
            || s.pre_auth_bytes.saturating_add(need) > self.max_pre_auth_bytes
        {
            return (None, evicted, false);
        }
        let (session, spawn_reaper) =
            self.push_new_pre_auth_locked(s, key, connected, buffered_bytes, now);
        (Some(session), evicted, spawn_reaper)
    }

    pub(crate) fn upsert_for_upload(
        self: &Arc<Self>,
        session_id: Arc<str>,
        tasks: &Tasks,
    ) -> Option<Arc<HttpSession>> {
        let now = Instant::now();
        let (result, to_cancel, spawn_reaper) = {
            let mut s = lock(&self.sessions);
            let mut to_cancel = self.prune_expired_locked(&mut s, now);
            if let Some(existing) = s.map.get(session_id.as_ref()) {
                (Some(existing.clone()), to_cancel, false)
            } else {
                let (session, evicted, need_reaper) =
                    self.insert_pre_auth_locked(&mut s, session_id, false, 0, now);
                to_cancel.extend(evicted);
                (session, to_cancel, need_reaper)
            }
        };
        for item in to_cancel {
            item.cancel();
        }
        if spawn_reaper {
            let weak = Arc::downgrade(self);
            tasks.spawn(reap_loop(weak));
        }
        result
    }

    pub(crate) fn connect(
        self: &Arc<Self>,
        session_id: Arc<str>,
    ) -> Result<Arc<HttpSession>, ConnectError> {
        let now = Instant::now();
        let (result, to_cancel) = {
            let mut s = lock(&self.sessions);
            let mut to_cancel = self.prune_expired_locked(&mut s, now);
            if let Some(existing) = s.map.get(session_id.as_ref()).cloned() {
                if existing.connected.swap(true, Ordering::AcqRel) {
                    (Err(ConnectError::AlreadyConnected), to_cancel)
                } else {
                    if let Some(entry) = s.pre_auth.get_mut(&existing.seq_id)
                        && let PreAuthKind::Session {
                            orphan_deadline, ..
                        } = &mut entry.kind
                        && let Some(deadline) = orphan_deadline.take()
                    {
                        s.orphan_expiries.remove(&(deadline, existing.seq_id));
                    }
                    (Ok(existing), to_cancel)
                }
            } else {
                let (session, evicted, _) =
                    self.insert_pre_auth_locked(&mut s, session_id, true, 0, now);
                to_cancel.extend(evicted);
                match session {
                    Some(session) => (Ok(session), to_cancel),
                    None => (Err(ConnectError::BudgetTooSmall), to_cancel),
                }
            }
        };
        for item in to_cancel {
            item.cancel();
        }
        result
    }

    pub(crate) fn mark_authenticated(&self, session: &Arc<HttpSession>) {
        let mut s = lock(&self.sessions);
        let _ = s.remove_pre_auth(session.seq_id);
        session.authenticated.store(true, Ordering::Release);
    }

    pub(crate) fn begin_packet_up(
        self: &Arc<Self>,
        session_id: Arc<str>,
        initial_bytes: usize,
    ) -> Option<PreAuthLease> {
        let now = Instant::now();
        let (lease, to_cancel) = {
            let mut s = lock(&self.sessions);
            let mut to_cancel = self.prune_expired_locked(&mut s, now);
            let existing_id = if let Some(existing) = s.map.get(session_id.as_ref()) {
                if existing.authenticated.load(Ordering::Acquire) {
                    drop(s);
                    for item in to_cancel {
                        item.cancel();
                    }
                    return Some(PreAuthLease {
                        store: Arc::clone(self),
                        session_id,
                        id: None,
                        cancel: None,
                    });
                }
                Some(existing.seq_id)
            } else {
                None
            };
            let existing_bytes = existing_id
                .and_then(|eid| s.pre_auth.get(&eid))
                .map_or(0, |e| e.bytes);
            if self.max_pre_auth_sessions == 0
                || existing_bytes.saturating_add(initial_bytes) > self.max_pre_auth_bytes
            {
                if let Some(eid) = existing_id {
                    s.evict_entry_by_id(eid, &mut to_cancel);
                }
                (None, to_cancel)
            } else {
                let evicted = self.evict_pre_auth_locked(&mut s, 1, initial_bytes, existing_id);
                to_cancel.extend(evicted);
                if s.pre_auth.len().saturating_add(1) > self.max_pre_auth_sessions
                    || s.pre_auth_bytes.saturating_add(initial_bytes) > self.max_pre_auth_bytes
                {
                    if let Some(eid) = existing_id {
                        s.evict_entry_by_id(eid, &mut to_cancel);
                    }
                    (None, to_cancel)
                } else {
                    s.next_id = s.next_id.wrapping_add(1);
                    let id = s.next_id;
                    let cancel = CancellationToken::new();
                    s.pre_auth.insert(
                        id,
                        PreAuthEntry {
                            bytes: initial_bytes,
                            kind: PreAuthKind::InFlight {
                                cancel: cancel.clone(),
                            },
                        },
                    );
                    s.pre_auth_bytes = s.pre_auth_bytes.saturating_add(initial_bytes);
                    (
                        Some(PreAuthLease {
                            store: Arc::clone(self),
                            session_id,
                            id: Some(id),
                            cancel: Some(cancel),
                        }),
                        to_cancel,
                    )
                }
            }
        };
        for item in to_cancel {
            item.cancel();
        }
        lease
    }

    fn charge_in_flight(
        &self,
        session_id: &str,
        lease_id: &mut Option<u64>,
        amount: usize,
    ) -> ChargeOutcome {
        let Some(id) = *lease_id else {
            return ChargeOutcome::Ok;
        };
        if amount == 0 {
            return ChargeOutcome::Ok;
        }
        let now = Instant::now();
        let (outcome, to_cancel) = {
            let mut s = lock(&self.sessions);
            let mut to_cancel = self.prune_expired_locked(&mut s, now);
            let Some(lease_bytes) = s.pre_auth.get(&id).map(|e| e.bytes) else {
                *lease_id = None;
                drop(s);
                for item in to_cancel {
                    item.cancel();
                }
                return ChargeOutcome::Evicted;
            };
            let existing_id = if let Some(existing) = s.map.get(session_id) {
                if existing.authenticated.load(Ordering::Acquire) {
                    let _ = s.remove_pre_auth(id);
                    *lease_id = None;
                    drop(s);
                    for item in to_cancel {
                        item.cancel();
                    }
                    return ChargeOutcome::Ok;
                }
                Some(existing.seq_id)
            } else {
                None
            };
            let existing_bytes = existing_id
                .and_then(|eid| s.pre_auth.get(&eid))
                .map_or(0, |e| e.bytes);
            let self_total = existing_bytes
                .saturating_add(lease_bytes)
                .saturating_add(amount);
            let older_than = Some(existing_id.map_or(id, |eid| id.min(eid)));
            if self_total > self.max_pre_auth_bytes {
                let _ = s.remove_pre_auth(id);
                *lease_id = None;
                if let Some(eid) = existing_id {
                    s.evict_entry_by_id(eid, &mut to_cancel);
                }
                (ChargeOutcome::BudgetExceeded, to_cancel)
            } else {
                let evicted = self.evict_pre_auth_locked(&mut s, 0, amount, older_than);
                to_cancel.extend(evicted);
                if s.pre_auth_bytes.saturating_add(amount) > self.max_pre_auth_bytes {
                    let _ = s.remove_pre_auth(id);
                    *lease_id = None;
                    if let Some(eid) = existing_id {
                        s.evict_entry_by_id(eid, &mut to_cancel);
                    }
                    (ChargeOutcome::BudgetExceeded, to_cancel)
                } else {
                    if let Some(entry) = s.pre_auth.get_mut(&id) {
                        entry.bytes = entry.bytes.saturating_add(amount);
                        s.pre_auth_bytes = s.pre_auth_bytes.saturating_add(amount);
                    }
                    (ChargeOutcome::Ok, to_cancel)
                }
            }
        };
        for item in to_cancel {
            item.cancel();
        }
        outcome
    }

    pub(crate) fn charge_session_temp(
        self: &Arc<Self>,
        session: &Arc<HttpSession>,
        amount: usize,
    ) -> Option<SessionBytesGuard> {
        if amount == 0 || session.authenticated.load(Ordering::Acquire) {
            return Some(SessionBytesGuard {
                store: Arc::clone(self),
                session: Arc::clone(session),
                amount: 0,
            });
        }
        let now = Instant::now();
        let (ok, to_cancel) = {
            let mut s = lock(&self.sessions);
            let mut to_cancel = self.prune_expired_locked(&mut s, now);
            let Some(existing_bytes) = s.pre_auth.get(&session.seq_id).map(|e| e.bytes) else {
                drop(s);
                for item in to_cancel {
                    item.cancel();
                }
                return Some(SessionBytesGuard {
                    store: Arc::clone(self),
                    session: Arc::clone(session),
                    amount: 0,
                });
            };
            if existing_bytes.saturating_add(amount) > self.max_pre_auth_bytes {
                s.evict_entry_by_id(session.seq_id, &mut to_cancel);
                (None, to_cancel)
            } else {
                let evicted = self.evict_pre_auth_locked(&mut s, 0, amount, Some(session.seq_id));
                to_cancel.extend(evicted);
                if s.pre_auth_bytes.saturating_add(amount) > self.max_pre_auth_bytes {
                    s.evict_entry_by_id(session.seq_id, &mut to_cancel);
                    (None, to_cancel)
                } else {
                    if let Some(entry) = s.pre_auth.get_mut(&session.seq_id)
                        && let PreAuthKind::Session { buffered_bytes, .. } = &mut entry.kind
                    {
                        *buffered_bytes = buffered_bytes.saturating_add(amount);
                        entry.bytes = entry.bytes.saturating_add(amount);
                        s.pre_auth_bytes = s.pre_auth_bytes.saturating_add(amount);
                    }
                    (Some(amount), to_cancel)
                }
            }
        };
        for item in to_cancel {
            item.cancel();
        }
        ok.map(|charged| SessionBytesGuard {
            store: Arc::clone(self),
            session: Arc::clone(session),
            amount: charged,
        })
    }

    fn refund_pre_auth_bytes(&self, session: &Arc<HttpSession>, amount: usize) {
        if amount == 0 {
            return;
        }
        let mut s = lock(&self.sessions);
        if let Some(entry) = s.pre_auth.get_mut(&session.seq_id)
            && let PreAuthKind::Session { buffered_bytes, .. } = &mut entry.kind
        {
            let refund = amount.min(*buffered_bytes);
            *buffered_bytes -= refund;
            entry.bytes = entry.bytes.saturating_sub(refund);
            s.pre_auth_bytes = s.pre_auth_bytes.saturating_sub(refund);
        }
    }

    pub(crate) async fn commit_packet_up(
        self: &Arc<Self>,
        session_id: Arc<str>,
        seq: u64,
        payload: Bytes,
        mut lease: PreAuthLease,
        tasks: &Tasks,
    ) -> Result<(), PacketPushError> {
        let len = payload.len();
        let now = Instant::now();
        let (res, to_cancel, spawn_reaper) = {
            let mut s = lock(&self.sessions);
            let mut to_cancel = self.prune_expired_locked(&mut s, now);
            if let Some(id) = lease.id.take()
                && s.remove_pre_auth(id).is_none()
            {
                (Err(PacketPushError::Evicted), to_cancel, false)
            } else if let Some(existing) = s.map.get(session_id.as_ref()).cloned() {
                if existing.authenticated.load(Ordering::Acquire) {
                    (Ok((existing, false)), to_cancel, false)
                } else if let Some(existing_bytes) =
                    s.pre_auth.get(&existing.seq_id).map(|e| e.bytes)
                {
                    if existing_bytes.saturating_add(len) > self.max_pre_auth_bytes {
                        s.evict_entry_by_id(existing.seq_id, &mut to_cancel);
                        (Err(PacketPushError::BudgetExceeded), to_cancel, false)
                    } else {
                        let evicted =
                            self.evict_pre_auth_locked(&mut s, 0, len, Some(existing.seq_id));
                        to_cancel.extend(evicted);
                        if s.pre_auth_bytes.saturating_add(len) > self.max_pre_auth_bytes {
                            s.evict_entry_by_id(existing.seq_id, &mut to_cancel);
                            (Err(PacketPushError::BudgetExceeded), to_cancel, false)
                        } else {
                            if let Some(entry) = s.pre_auth.get_mut(&existing.seq_id)
                                && let PreAuthKind::Session { buffered_bytes, .. } = &mut entry.kind
                            {
                                *buffered_bytes = buffered_bytes.saturating_add(len);
                                entry.bytes = entry.bytes.saturating_add(len);
                                s.pre_auth_bytes = s.pre_auth_bytes.saturating_add(len);
                            }
                            (Ok((existing, true)), to_cancel, false)
                        }
                    }
                } else {
                    (Ok((existing, false)), to_cancel, false)
                }
            } else {
                let (session, evicted, need_reaper) =
                    self.insert_pre_auth_locked(&mut s, session_id, false, len, now);
                to_cancel.extend(evicted);
                match session {
                    Some(session) => (Ok((session, true)), to_cancel, need_reaper),
                    None => (Err(PacketPushError::BudgetExceeded), to_cancel, false),
                }
            }
        };
        drop(lease);
        for item in to_cancel {
            item.cancel();
        }
        if spawn_reaper {
            let weak = Arc::downgrade(self);
            tasks.spawn(reap_loop(weak));
        }
        let (session, charged) = res?;
        let mut guard = SessionBytesGuard {
            store: Arc::clone(self),
            session: Arc::clone(&session),
            amount: if charged { len } else { 0 },
        };
        let pushed = if charged {
            match timeout(HANDSHAKE_TIMEOUT, session.queue.push_packet(seq, payload)).await {
                Ok(res) => res,
                Err(_) => {
                    drop(guard);
                    return Err(PacketPushError::TimedOut);
                }
            }
        } else {
            session.queue.push_packet(seq, payload).await
        };
        match pushed {
            Ok(prev_len) => {
                guard.disarm();
                if charged && prev_len > 0 {
                    self.refund_pre_auth_bytes(&session, prev_len);
                }
                Ok(())
            }
            Err(err) => {
                drop(guard);
                Err(PacketPushError::Queue(err))
            }
        }
    }

    pub(crate) fn delete_if_same(&self, session_id: &str, session: &Arc<HttpSession>) {
        {
            let mut s = lock(&self.sessions);
            s.remove_map_if_same(session_id, session);
            let _ = s.remove_pre_auth(session.seq_id);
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

async fn reap_loop(weak: Weak<SessionStore>) {
    loop {
        let Some(store) = weak.upgrade() else {
            return;
        };
        let (next_deadline, reaped) = {
            let now = Instant::now();
            let mut s = lock(&store.sessions);
            let reaped = store.prune_expired_locked(&mut s, now);
            let next = s.orphan_expiries.first_key_value().map(|(&(d, _), _)| d);
            if next.is_none() {
                s.reaper_running = false;
            }
            (next, reaped)
        };
        for item in reaped {
            item.cancel();
        }
        let Some(deadline) = next_deadline else {
            return;
        };
        tokio::time::sleep_until(deadline).await;
    }
}
