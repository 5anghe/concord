use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use concord_common::CoreError;
use concord_common::stream_buffer::{ReadBufferOptions, StreamBuffer};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::reader::FrameReader;
use super::session::{CONTROL_WRITE_TIMEOUT, ClientSide, Role, Session};
use crate::util::lock;

pub(super) struct SessionCloseGuard(Option<Arc<Session>>);

impl SessionCloseGuard {
    pub(super) fn new(session: Arc<Session>) -> Self {
        Self(Some(session))
    }

    pub(super) fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for SessionCloseGuard {
    fn drop(&mut self) {
        if let Some(session) = self.0.take() {
            session.close();
        }
    }
}

#[derive(Default)]
pub(super) struct OpenWatch(Mutex<Option<JoinHandle<()>>>);

impl OpenWatch {
    pub(super) fn replace(&self, watch: Option<JoinHandle<()>>) {
        let old = std::mem::replace(&mut *lock(&self.0), watch);
        if let Some(old) = old {
            old.abort();
        }
    }

    pub(super) fn disarm(&self) {
        self.replace(None);
    }
}

/// Session-owned reader slot carrying the borrower's `Arc<Flow>` identity so a stale reader or
/// shutdown can never read from or return another stream's lent reader.
#[derive(Default)]
pub(super) enum LentReader {
    #[default]
    Home,
    Lent {
        flow: Arc<Flow>,
        reader: Box<FrameReader>,
    },
    Returned(Box<FrameReader>),
}

impl LentReader {
    pub(super) fn give_back(&mut self, flow: &Arc<Flow>) -> bool {
        match std::mem::take(self) {
            Self::Lent { flow: lent, reader } if Arc::ptr_eq(&lent, flow) => {
                *self = Self::Returned(reader);
                true
            }
            Self::Lent { flow: lent, reader } => {
                *self = Self::Lent { flow: lent, reader };
                false
            }
            Self::Home => {
                *self = Self::Home;
                false
            }
            Self::Returned(reader) => {
                *self = Self::Returned(reader);
                false
            }
        }
    }

    pub(super) fn take_returned(&mut self) -> Option<Box<FrameReader>> {
        match std::mem::take(self) {
            Self::Returned(reader) => Some(reader),
            Self::Home => {
                *self = Self::Home;
                None
            }
            Self::Lent { flow, reader } => {
                *self = Self::Lent { flow, reader };
                None
            }
        }
    }
}

pub(super) enum Chunk {
    Data(StreamBuffer),
    /// The session's reader is lent to the stream, holding the stream's next frame.
    Lent,
}

/// RAII lease on one outbound frame a server `sid` still owes, counted in its `StreamSlot`.
pub(super) struct QueuedLease(Option<(u32, Weak<Session>)>);

impl QueuedLease {
    pub(super) const NONE: Self = Self(None);

    /// Clients never reuse a `sid`, so only a server stream's frames hold its slot.
    fn claim(sid: u32, session: &Arc<Session>, queued: &mut usize) -> QueuedLease {
        if matches!(&session.role, Role::Client(_)) {
            return QueuedLease::NONE;
        }
        *queued += 1;
        QueuedLease(Some((sid, Arc::downgrade(session))))
    }
}

impl Drop for QueuedLease {
    fn drop(&mut self) {
        if let Some((sid, session)) = self.0.take()
            && let Some(session) = session.upgrade()
        {
            lock(&session.streams).release_queued(sid);
        }
    }
}

pub(super) struct MatchedSlot<'a> {
    sid: u32,
    session: &'a Arc<Session>,
    queued: &'a mut usize,
}

impl MatchedSlot<'_> {
    pub(super) fn claim(self) -> QueuedLease {
        QueuedLease::claim(self.sid, self.session, self.queued)
    }
}

pub(super) struct Entry {
    pub(super) tx: mpsc::Sender<Chunk>,
    pub(super) flow: Arc<Flow>,
}

impl Entry {
    pub(super) fn new(tx: mpsc::Sender<Chunk>, flow: Arc<Flow>) -> Self {
        Entry { tx, flow }
    }
}

pub(super) enum StreamSlot {
    Open {
        entry: Entry,
        queued: usize,
    },
    /// A closed stream whose queued frames still hold its `sid` and admission slot.
    Draining(usize),
}

impl StreamSlot {
    pub(super) fn open(entry: Entry) -> Self {
        Self::Open { entry, queued: 0 }
    }

    pub(super) fn entry(&self) -> Option<&Entry> {
        match self {
            Self::Open { entry, .. } => Some(entry),
            Self::Draining(_) => None,
        }
    }
}

pub(super) enum RemoteClose {
    Fin,
    Refused(String),
}

pub(super) enum FlowClose {
    Local,
    Remote(RemoteClose),
    SessionAbort,
}

#[derive(Default)]
enum FlowState {
    #[default]
    Open,
    CleanEnd,
    RemoteRefused(String),
    Aborted,
}

impl FlowState {
    fn is_open(&self) -> bool {
        matches!(self, Self::Open)
    }
}

/// Single owner of per-stream close state and RX-enqueue commitment.
#[derive(Default)]
pub(super) struct Flow {
    gate: Mutex<FlowState>,
    cancel: CancellationToken,
    pub(super) reads: OnceLock<ReadBufferOptions>,
    wrote: AtomicBool,
    pub(super) draining: AtomicBool,
}

impl Flow {
    pub(super) fn is_closed(&self) -> bool {
        !lock(&self.gate).is_open()
    }

    pub(super) fn cancelled(&self) -> tokio_util::sync::WaitForCancellationFuture<'_> {
        self.cancel.cancelled()
    }

    pub(super) fn close(&self, reason: FlowClose) {
        let next = match reason {
            FlowClose::Local | FlowClose::Remote(RemoteClose::Fin) => FlowState::CleanEnd,
            FlowClose::Remote(RemoteClose::Refused(message)) => FlowState::RemoteRefused(message),
            FlowClose::SessionAbort => FlowState::Aborted,
        };
        *lock(&self.gate) = next;
        self.cancel.cancel();
    }

    pub(super) fn commit_chunk(&self, permit: mpsc::OwnedPermit<Chunk>, chunk: Chunk) -> bool {
        let gate = lock(&self.gate);
        if !gate.is_open() {
            return false;
        }
        permit.send(chunk);
        true
    }

    pub(super) fn read_eof(&self) -> io::Result<()> {
        match &*lock(&self.gate) {
            FlowState::RemoteRefused(message) => {
                Err(CoreError::TargetRefused(message.clone()).into())
            }
            FlowState::CleanEnd => Ok(()),
            FlowState::Open | FlowState::Aborted => Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "anytls session closed",
            )),
        }
    }

    pub(super) fn wrote(&self) {
        if !self.wrote.load(Ordering::Relaxed) {
            self.wrote.store(true, Ordering::Relaxed);
        }
    }

    /// Records a data frame the stream took; true when it has not written since the one before.
    pub(super) fn took(&self) -> bool {
        let draining = !self.wrote.swap(false, Ordering::Relaxed);
        self.draining.store(draining, Ordering::Relaxed);
        draining
    }
}

/// Post-close lifecycle obligation produced directly by `StreamTable` removal.
pub(super) enum ReleaseAction {
    #[cfg(feature = "server")]
    None,
    Close,
    Pool(Arc<ClientSide>),
}

/// Completed stream removal carrying the exact post-unlock obligations owned by `StreamTable`.
pub(super) struct ClosePlan {
    pub(super) entry: Entry,
    pub(super) release: ReleaseAction,
}

#[cfg(feature = "server")]
pub(super) enum AcceptStream<R> {
    Accepted(R),
    Ignored,
    Rejected,
}

pub(super) type FinRequest = (u32, tokio::time::Instant, QueuedLease);

/// Server FIN bound: each queued FIN holds one admission slot until it drains.
/// The FIN channel's fixed capacity caps all open and draining server slots.
pub(super) struct StreamTable {
    pub(super) map: HashMap<u32, StreamSlot>,
    pub(super) next_sid: Option<u32>,
    fin_tx: mpsc::Sender<FinRequest>,
}

impl StreamTable {
    pub(super) fn new(fin_tx: mpsc::Sender<FinRequest>) -> Self {
        StreamTable {
            map: HashMap::new(),
            next_sid: Some(1),
            fin_tx,
        }
    }

    pub(super) fn open_entry(&self, sid: u32) -> Option<&Entry> {
        self.map.get(&sid).and_then(StreamSlot::entry)
    }

    pub(super) fn match_open<'a>(
        &'a mut self,
        sid: u32,
        flow: &Arc<Flow>,
        session: &'a Arc<Session>,
    ) -> Option<MatchedSlot<'a>> {
        match self.map.get_mut(&sid)? {
            StreamSlot::Open { entry, queued } if Arc::ptr_eq(&entry.flow, flow) => {
                Some(MatchedSlot {
                    sid,
                    session,
                    queued,
                })
            }
            _ => None,
        }
    }

    fn release_queued(&mut self, sid: u32) {
        match self.map.get_mut(&sid) {
            Some(StreamSlot::Open { queued, .. }) => *queued = queued.saturating_sub(1),
            Some(StreamSlot::Draining(queued)) => {
                *queued = queued.saturating_sub(1);
                if *queued == 0 {
                    self.map.remove(&sid);
                }
            }
            None => {}
        }
    }

    pub(super) fn reserve_write(
        &mut self,
        sid: u32,
        flow: &Arc<Flow>,
        session: &Arc<Session>,
    ) -> Option<QueuedLease> {
        Some(self.match_open(sid, flow, session)?.claim())
    }

    /// Allocates the next strictly monotonic client stream ID using checked arithmetic;
    /// returns `None` once `u32::MAX` has already been issued so IDs never wrap around.
    pub(super) fn alloc_sid(&mut self) -> Option<u32> {
        let sid = self.next_sid?;
        self.next_sid = sid.checked_add(1);
        Some(sid)
    }

    fn release_action(&self, role: &Role) -> ReleaseAction {
        match role {
            Role::Client(_) if self.next_sid.is_none() => ReleaseAction::Close,
            Role::Client(side) => ReleaseAction::Pool(side.clone()),
            #[cfg(feature = "server")]
            Role::Server(_) => ReleaseAction::None,
        }
    }

    #[cfg(feature = "server")]
    pub(super) fn accept_server_stream<R>(
        &mut self,
        sid: u32,
        make: impl FnOnce() -> (Entry, R),
    ) -> AcceptStream<R> {
        match self.map.get(&sid) {
            Some(StreamSlot::Open { .. }) => {
                tracing::debug!(sid, "anytls: ignoring duplicate active SYN");
                return AcceptStream::Ignored;
            }
            Some(StreamSlot::Draining(_)) => return AcceptStream::Rejected,
            None => {}
        }
        if self.map.len() >= self.fin_tx.max_capacity() {
            return AcceptStream::Rejected;
        }
        let (entry, out) = make();
        self.map.insert(sid, StreamSlot::open(entry));
        AcceptStream::Accepted(out)
    }

    /// Removes an open `sid`, holding `Entry` alive until AFTER `FlowState` is published so no
    /// reader observes an aborted channel before clean EOF, enqueues any FIN at this same close
    /// commit point, and retains the server admission slot as `Draining` until all queued frames
    /// finish.
    fn finish(&mut self, sid: u32, close: FlowClose, session: &Arc<Session>) -> Option<ClosePlan> {
        let (entry, mut queued) = match self.map.remove(&sid)? {
            StreamSlot::Open { entry, queued } => (entry, queued),
            draining @ StreamSlot::Draining(_) => {
                self.map.insert(sid, draining);
                return None;
            }
        };
        let send_fin = matches!(
            close,
            FlowClose::Local | FlowClose::Remote(RemoteClose::Refused(_))
        );
        entry.flow.close(close);
        let mut release = self.release_action(&session.role);
        if send_fin && !matches!(release, ReleaseAction::Close) {
            let deadline = tokio::time::Instant::now() + CONTROL_WRITE_TIMEOUT;
            if let Ok(permit) = self.fin_tx.try_reserve() {
                permit.send((sid, deadline, QueuedLease::claim(sid, session, &mut queued)));
            } else {
                release = ReleaseAction::Close;
            }
        }
        if queued > 0 && !matches!(release, ReleaseAction::Close) {
            self.map.insert(sid, StreamSlot::Draining(queued));
        }
        Some(ClosePlan { entry, release })
    }

    pub(super) fn finish_local(
        &mut self,
        sid: u32,
        flow: &Arc<Flow>,
        session: &Arc<Session>,
    ) -> Option<ClosePlan> {
        self.match_open(sid, flow, session)?;
        self.finish(sid, FlowClose::Local, session)
    }

    pub(super) fn finish_remote(
        &mut self,
        sid: u32,
        close: RemoteClose,
        session: &Arc<Session>,
    ) -> Option<ClosePlan> {
        self.finish(sid, FlowClose::Remote(close), session)
    }

    pub(super) fn close_all(&mut self) -> Vec<Entry> {
        let mut removed = Vec::with_capacity(self.map.len());
        for (_, slot) in self.map.drain() {
            match slot {
                StreamSlot::Open { entry, .. } => {
                    entry.flow.close(FlowClose::SessionAbort);
                    removed.push(entry);
                }
                StreamSlot::Draining(_) => {}
            }
        }
        removed
    }
}
