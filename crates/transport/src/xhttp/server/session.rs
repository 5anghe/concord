use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use bytes::Bytes;
use concord_common::Tasks;
use concord_common::serve::HANDSHAKE_TIMEOUT;
use concord_common::sync::lock;
use tokio::time::{Instant, timeout};

use super::super::BoxRead;
use super::SessionId;
use super::upload_queue::{PushError, UploadQueue};
use super::{ORPHAN_TIMEOUT, PRE_AUTH_SESSION_OVERHEAD};

pub(crate) struct HttpSession {
    key: SessionId,
    seq_id: u64,
    pub queue: UploadQueue,
    authenticated: AtomicBool,
}

impl HttpSession {
    pub(crate) fn is_authenticated(&self) -> bool {
        self.authenticated.load(Ordering::Acquire)
    }
}

enum SessionState {
    PreAuth,
    Authenticated,
    Gone,
}

enum Download {
    /// None yet: the reaper removes the session at this deadline.
    Awaited(Instant),
    Connected,
}

struct PreAuthEntry {
    session: Arc<HttpSession>,
    bytes: usize,
    download: Download,
}

impl PreAuthEntry {
    fn set_charge(&mut self, total: &mut usize, bytes: usize) {
        *total = *total - self.bytes + bytes;
        self.bytes = bytes;
    }
}

#[derive(Default)]
struct Sessions {
    next_id: u64,
    map: HashMap<SessionId, Arc<HttpSession>>,
    pre_auth: BTreeMap<u64, PreAuthEntry>,
    orphan_expiries: BTreeSet<(Instant, u64)>,
    pre_auth_bytes: usize,
    reaper_running: bool,
    max_packets: usize,
    max_pre_auth_bytes: usize,
}

impl Sessions {
    fn contains(&self, session: &Arc<HttpSession>) -> bool {
        self.map
            .get(&session.key)
            .is_some_and(|current| Arc::ptr_eq(current, session))
    }

    fn state_of(&self, session: &Arc<HttpSession>) -> SessionState {
        if !self.contains(session) {
            SessionState::Gone
        } else if session.is_authenticated() {
            SessionState::Authenticated
        } else {
            SessionState::PreAuth
        }
    }

    fn release(&mut self, id: u64) {
        if let Some(mut entry) = self.pre_auth.remove(&id) {
            entry.set_charge(&mut self.pre_auth_bytes, 0);
            if let Download::Awaited(deadline) = entry.download {
                self.orphan_expiries.remove(&(deadline, id));
            }
        }
    }

    fn detach(&mut self, session: &HttpSession) {
        self.map.remove(&session.key);
        self.release(session.seq_id);
    }

    fn evict(&mut self, id: u64) -> Option<Arc<HttpSession>> {
        let session = self.pre_auth.get(&id)?.session.clone();
        self.detach(&session);
        Some(session)
    }

    fn evict_expired(&mut self, now: Instant) -> Option<Arc<HttpSession>> {
        let &(deadline, id) = self.orphan_expiries.first()?;
        (deadline <= now).then(|| self.evict(id)).flatten()
    }

    fn make_room(
        &mut self,
        evicted: &mut Vec<Arc<HttpSession>>,
        existing: Option<(u64, usize)>,
        bytes: usize,
    ) -> bool {
        let (target, own) = existing.map_or((None, 0), |(id, bytes)| (Some(id), bytes));
        if let Some(remaining) = self.max_pre_auth_bytes.checked_sub(bytes)
            && own <= remaining
        {
            loop {
                if self.pre_auth_bytes <= remaining {
                    return true;
                }
                let Some(victim) = self
                    .pre_auth
                    .first_key_value()
                    .map(|(&oldest, _)| oldest)
                    .filter(|&oldest| target.is_none_or(|id| oldest < id))
                    .and_then(|oldest| self.evict(oldest))
                else {
                    break;
                };
                evicted.push(victim);
            }
        }
        evicted.extend(target.and_then(|id| self.evict(id)));
        false
    }

    fn charge_entry(
        &mut self,
        evicted: &mut Vec<Arc<HttpSession>>,
        id: u64,
        bytes: usize,
    ) -> Option<()> {
        let own = self.pre_auth.get(&id)?.bytes;
        self.make_room(evicted, Some((id, own)), bytes)
            .then_some(())?;
        let entry = self.pre_auth.get_mut(&id)?;
        entry.set_charge(&mut self.pre_auth_bytes, entry.bytes + bytes);
        Some(())
    }

    fn insert(
        &mut self,
        evicted: &mut Vec<Arc<HttpSession>>,
        key: SessionId,
        bytes: usize,
        download: Download,
    ) -> Option<&mut PreAuthEntry> {
        let bytes = PRE_AUTH_SESSION_OVERHEAD
            .saturating_add(key.len())
            .saturating_add(bytes);
        self.make_room(evicted, None, bytes).then_some(())?;
        self.next_id = self.next_id.wrapping_add(1);
        let seq_id = self.next_id;
        let session = Arc::new(HttpSession {
            key,
            seq_id,
            queue: UploadQueue::new(self.max_packets),
            authenticated: AtomicBool::new(false),
        });
        self.map.insert(session.key.clone(), session.clone());
        if let Download::Awaited(deadline) = download {
            self.orphan_expiries.insert((deadline, seq_id));
        }
        let mut entry = PreAuthEntry {
            session,
            bytes: 0,
            download,
        };
        entry.set_charge(&mut self.pre_auth_bytes, bytes);
        Some(self.pre_auth.entry(seq_id).insert_entry(entry).into_mut())
    }

    fn insert_orphan(
        &mut self,
        evicted: &mut Vec<Arc<HttpSession>>,
        key: SessionId,
        bytes: usize,
    ) -> Option<Arc<HttpSession>> {
        let download = Download::Awaited(Instant::now() + ORPHAN_TIMEOUT);
        self.insert(evicted, key, bytes, download)
            .map(|entry| entry.session.clone())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConnectError {
    AlreadyConnected,
    BudgetTooSmall,
}

pub(crate) enum StreamUpError {
    BudgetExceeded,
    Queue(PushError),
}

impl From<PushError> for StreamUpError {
    fn from(error: PushError) -> Self {
        Self::Queue(error)
    }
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

pub(crate) struct SessionStore {
    sessions: Mutex<Sessions>,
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
    pub(crate) fn new(max_packets: usize, max_pre_auth_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            sessions: Mutex::new(Sessions {
                max_packets,
                max_pre_auth_bytes,
                ..Sessions::default()
            }),
        })
    }

    fn change<T>(&self, op: impl FnOnce(&mut Sessions, &mut Vec<Arc<HttpSession>>) -> T) -> T {
        let mut evicted = Vec::new();
        let result = op(&mut lock(&self.sessions), &mut evicted);
        for session in evicted {
            session.queue.close_discard();
        }
        result
    }

    /// [`Self::change`] for an upload, which may leave the reaper a session to expire.
    fn admit<T>(
        self: &Arc<Self>,
        tasks: &Tasks,
        op: impl FnOnce(&mut Sessions, &mut Vec<Arc<HttpSession>>) -> T,
    ) -> T {
        let (result, start) = self.change(|s, evicted| {
            let result = op(s, evicted);
            let start = !s.reaper_running && !s.orphan_expiries.is_empty();
            s.reaper_running |= start;
            (result, start)
        });
        if start {
            tasks.spawn(reap_loop(Arc::downgrade(self)));
        }
        result
    }

    pub(crate) fn admit_stream_up(
        self: &Arc<Self>,
        session_id: SessionId,
        reader: BoxRead,
        tasks: &Tasks,
    ) -> Result<Arc<HttpSession>, StreamUpError> {
        let (session, waker) = self.admit(tasks, |s, evicted| {
            let session = match s.map.get(&session_id) {
                Some(current) => current.clone(),
                None => s
                    .insert_orphan(evicted, session_id, 0)
                    .ok_or(StreamUpError::BudgetExceeded)?,
            };
            let waker = session.queue.install_reader(reader)?;
            Ok::<_, StreamUpError>((session, waker))
        })?;
        if let Some(waker) = waker {
            waker.wake();
        }
        Ok(session)
    }

    pub(crate) fn connect(&self, key: SessionId) -> Result<Arc<HttpSession>, ConnectError> {
        self.change(|s, evicted| {
            if let Some(session) = s.map.get(&key).cloned() {
                let Some(Download::Awaited(deadline)) = s
                    .pre_auth
                    .get_mut(&session.seq_id)
                    .map(|entry| std::mem::replace(&mut entry.download, Download::Connected))
                else {
                    return Err(ConnectError::AlreadyConnected);
                };
                s.orphan_expiries.remove(&(deadline, session.seq_id));
                return Ok(session);
            }
            s.insert(evicted, key, 0, Download::Connected)
                .map(|entry| entry.session.clone())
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
        key: SessionId,
        request_overhead: usize,
        header_and_cookie: [Vec<u8>; 2],
        prepaid: usize,
        tasks: &Tasks,
    ) -> Option<PacketUpload<'_>> {
        let [mut payload, cookie] = header_and_cookie;
        let bytes = request_overhead
            .saturating_add(payload.len())
            .saturating_add(cookie.len())
            .saturating_add(prepaid);
        let (session, reserved) = self.admit(tasks, |s, evicted| {
            if let Some(session) = s.map.get(&key).cloned() {
                if session.is_authenticated() {
                    return Some((session, None));
                }
                s.charge_entry(evicted, session.seq_id, bytes)?;
                return Some((session, Some(bytes)));
            }
            let session = s.insert_orphan(evicted, key, bytes)?;
            Some((session, Some(bytes)))
        })?;
        if payload.is_empty() {
            payload = cookie;
        } else {
            payload.extend_from_slice(&cookie);
        }
        Some(PacketUpload {
            store: self,
            session,
            reserved,
            prepaid,
            payload,
        })
    }

    fn packet_push_state(&self, session: &Arc<HttpSession>) -> SessionState {
        // A previously authenticated upload finishes against its original queue.
        if session.is_authenticated() {
            SessionState::Authenticated
        } else {
            lock(&self.sessions).state_of(session)
        }
    }

    pub(crate) fn delete_if_same(&self, session: &Arc<HttpSession>) {
        {
            let mut s = lock(&self.sessions);
            if s.contains(session) {
                s.detach(session);
            }
        }
        session.queue.close();
    }

    /// `reserved` covers `stored` only while the entry exists: authentication releases it and
    /// the upload then grows unreserved.
    fn settle_packet(
        &self,
        session: &Arc<HttpSession>,
        reserved: usize,
        stored: usize,
        replaced: usize,
    ) {
        let s = &mut *lock(&self.sessions);
        if s.contains(session)
            && let Some(entry) = s.pre_auth.get_mut(&session.seq_id)
        {
            let refund = reserved - stored + replaced;
            entry.set_charge(&mut s.pre_auth_bytes, entry.bytes - refund);
        }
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

pub(crate) struct PacketUpload<'a> {
    store: &'a SessionStore,
    session: Arc<HttpSession>,
    reserved: Option<usize>,
    prepaid: usize,
    payload: Vec<u8>,
}

impl PacketUpload<'_> {
    pub(crate) async fn cancelled(&self) {
        self.session.queue.closed_token().cancelled().await;
    }

    pub(super) fn len(&self) -> usize {
        self.payload.len()
    }

    pub(super) fn append(&mut self, bytes: &[u8]) -> Result<(), ChargeError> {
        let extra = bytes.len().saturating_sub(self.prepaid);
        self.prepaid = self.prepaid.saturating_sub(bytes.len());
        if let Some(reserved) = self.reserved.as_mut().filter(|_| extra != 0) {
            self.store
                .change(|s, evicted| match s.state_of(&self.session) {
                    SessionState::Gone => Err(ChargeError::Evicted),
                    SessionState::Authenticated => Ok(()),
                    SessionState::PreAuth => s
                        .charge_entry(evicted, self.session.seq_id, extra)
                        .map(|_| *reserved += extra)
                        .ok_or(ChargeError::BudgetExceeded),
                })?;
        }
        self.payload.extend_from_slice(bytes);
        Ok(())
    }

    pub(super) async fn push(mut self, seq: u64) -> Result<(), PacketPushError> {
        let payload = Bytes::from(std::mem::take(&mut self.payload));
        let len = payload.len();
        let state = self.store.packet_push_state(&self.session);
        let push = self.session.queue.push_packet(seq, payload);
        let replaced = match state {
            SessionState::Gone => return Err(PacketPushError::Evicted),
            SessionState::Authenticated => push.await,
            SessionState::PreAuth => timeout(HANDSHAKE_TIMEOUT, push)
                .await
                .map_err(|_| PacketPushError::TimedOut)?,
        }
        .map_err(PacketPushError::Queue)?;
        if let Some(reserved) = self.reserved.take() {
            self.store
                .settle_packet(&self.session, reserved, len, replaced);
        }
        Ok(())
    }
}

impl Drop for PacketUpload<'_> {
    fn drop(&mut self) {
        if let Some(reserved) = self.reserved {
            self.store.settle_packet(&self.session, reserved, 0, 0);
        }
    }
}

async fn reap_loop(weak: Weak<SessionStore>) {
    while let Some(deadline) = weak.upgrade().and_then(|store| {
        store.change(|s, evicted| {
            let now = Instant::now();
            while let Some(session) = s.evict_expired(now) {
                evicted.push(session);
            }
            let next = s.orphan_expiries.first().map(|&(deadline, _)| deadline);
            s.reaper_running = next.is_some();
            next
        })
    }) {
        tokio::time::sleep_until(deadline).await;
    }
}

#[cfg(test)]
mod tests {
    use super::super::XhttpServer;
    use super::*;
    use concord_common::xhttp::XhttpServerOptions;

    #[test]
    fn listener_defaults_reach_the_session_store() {
        let server = XhttpServer::new(XhttpServerOptions::default());
        let sessions = lock(&server.store.sessions);
        assert_eq!(sessions.max_pre_auth_bytes, 32 * 1024 * 1024);
        assert_eq!(sessions.max_packets, 30);
    }

    #[tokio::test(start_paused = true)]
    async fn orphan_deadline_is_thirty_seconds_from_creation() {
        let server = XhttpServer::new(XhttpServerOptions::default());
        let tasks = Tasks::current(Default::default(), Default::default());
        let _upload = server
            .store
            .begin_packet_up(
                b"orphan"[..].into(),
                PRE_AUTH_SESSION_OVERHEAD,
                Default::default(),
                0,
                &tasks,
            )
            .unwrap();
        let deadline = lock(&server.store.sessions)
            .orphan_expiries
            .first()
            .unwrap()
            .0;
        assert_eq!(
            deadline - Instant::now(),
            std::time::Duration::from_secs(30)
        );
    }
}
