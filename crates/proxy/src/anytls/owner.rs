use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use concord_common::CoreError;
use concord_common::stream_buffer::{ReadBufferOptions, StreamBuffer};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::pool::Pool;
use super::reader::FrameReader;
use super::session::{CONTROL_WRITE_TIMEOUT, Session};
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

pub(super) struct Entry {
    pub(super) tx: mpsc::Sender<Chunk>,
    pub(super) flow: Arc<Flow>,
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

#[cfg(test)]
pub(super) type SyncPause = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

/// Single owner of per-stream close state and RX-enqueue commitment.
///
/// Lock order: `Session.streams` -> leaf locks (`Flow.gate`, `Session.reader`, `Session.writer`).
/// Callers reserve mpsc capacity outside locks, then commit through `Session::commit_rx` under
/// `Session.streams` -> `Flow.gate`, serializing all RX deliveries with `Session::close`.
#[derive(Default)]
pub(super) struct Flow {
    gate: Mutex<FlowState>,
    cancel: CancellationToken,
    pub(super) reads: OnceLock<ReadBufferOptions>,
    wrote: AtomicBool,
    pub(super) draining: AtomicBool,
    #[cfg(test)]
    pub(super) before_permit_send: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(test)]
    pub(super) after_read_half_give_back: Mutex<Option<SyncPause>>,
    #[cfg(test)]
    pub(super) before_queued_write_send: Mutex<Option<SyncPause>>,
    #[cfg(test)]
    pub(super) before_owned_write_commit: Mutex<Option<SyncPause>>,
    #[cfg(test)]
    pub(super) after_partial_owned_write: Mutex<Option<SyncPause>>,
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
        #[cfg(test)]
        if let Some(hook) = lock(&self.before_permit_send).take() {
            hook();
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
    Pool(Weak<Pool>),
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
    LimitExceeded,
}

pub(super) enum Owner {
    Pooled(Weak<Pool>),
    #[cfg(feature = "server")]
    Server,
}

impl Owner {
    pub(super) fn pool(&self) -> Option<&Weak<Pool>> {
        match self {
            Self::Pooled(pool) => Some(pool),
            #[cfg(feature = "server")]
            Self::Server => None,
        }
    }
}

pub(super) type FinRequest = (u32, tokio::time::Instant);

/// Single authoritative table of open streams, client monotonic `sid` allocator, server `sid`
/// watermark, session ownership, and SYNACK timeout watch, guarded by `Session.streams`.
pub(super) struct StreamTable {
    pub(super) map: HashMap<u32, Entry>,
    pub(super) next_sid: Option<u32>,
    #[cfg(feature = "server")]
    max_accepted_sid: Option<u32>,
    fin_tx: mpsc::Sender<FinRequest>,
    fin_in_flight: usize,
    pub(super) owner: Owner,
    pub(super) synack_watch: Option<JoinHandle<()>>,
    #[cfg(test)]
    pub(super) before_local_close: Option<Box<dyn FnOnce() + Send>>,
}

impl StreamTable {
    pub(super) fn new(owner: Owner, fin_tx: mpsc::Sender<FinRequest>) -> Self {
        StreamTable {
            map: HashMap::new(),
            next_sid: Some(1),
            #[cfg(feature = "server")]
            max_accepted_sid: None,
            fin_tx,
            fin_in_flight: 0,
            owner,
            synack_watch: None,
            #[cfg(test)]
            before_local_close: None,
        }
    }

    pub(super) fn fin_done(&mut self) {
        self.fin_in_flight = self.fin_in_flight.saturating_sub(1);
    }

    #[cfg(test)]
    pub(super) fn fin_channel_empty(&self) -> bool {
        self.fin_tx.capacity() == concord_transport::MAX_INCOMING_STREAMS
    }

    /// Allocates the next strictly monotonic client stream ID using checked arithmetic;
    /// returns `None` once `u32::MAX` has already been issued so IDs never wrap around.
    pub(super) fn alloc_sid(&mut self) -> Option<u32> {
        let sid = self.next_sid?;
        self.next_sid = sid.checked_add(1);
        Some(sid)
    }

    fn release_action(&self) -> ReleaseAction {
        match &self.owner {
            Owner::Pooled(_) if self.next_sid.is_none() => ReleaseAction::Close,
            Owner::Pooled(pool) => ReleaseAction::Pool(pool.clone()),
            #[cfg(feature = "server")]
            Owner::Server => ReleaseAction::None,
        }
    }

    #[cfg(feature = "server")]
    pub(super) fn accept_server_stream<R>(
        &mut self,
        sid: u32,
        make: impl FnOnce() -> (Entry, R),
    ) -> AcceptStream<R> {
        if let Some(max) = self.max_accepted_sid
            && sid <= max
        {
            tracing::debug!(sid, max, "anytls: ignoring non-monotonic SYN");
            return AcceptStream::Ignored;
        }
        self.max_accepted_sid = Some(sid);
        if self.map.len() >= concord_transport::MAX_INCOMING_STREAMS {
            return AcceptStream::LimitExceeded;
        }
        let (entry, out) = make();
        self.map.insert(sid, entry);
        AcceptStream::Accepted(out)
    }

    /// Removes `sid`, holding `Entry` alive until AFTER `FlowState` is published so no reader
    /// observes an aborted channel before clean EOF, and enqueues any FIN with its deadline at
    /// this same close commit point.
    fn finish(&mut self, sid: u32, close: FlowClose) -> Option<ClosePlan> {
        let entry = self.map.remove(&sid)?;
        let send_fin = matches!(
            close,
            FlowClose::Local | FlowClose::Remote(RemoteClose::Refused(_))
        );
        #[cfg(test)]
        if matches!(close, FlowClose::Local)
            && let Some(hook) = self.before_local_close.take()
        {
            hook();
        }
        entry.flow.close(close);
        let mut release = self.release_action();
        if send_fin && !matches!(release, ReleaseAction::Close) {
            let deadline = tokio::time::Instant::now() + CONTROL_WRITE_TIMEOUT;
            if self.fin_in_flight < concord_transport::MAX_INCOMING_STREAMS
                && self.fin_tx.try_send((sid, deadline)).is_ok()
            {
                self.fin_in_flight += 1;
            } else {
                release = ReleaseAction::Close;
            }
        }
        Some(ClosePlan { entry, release })
    }

    pub(super) fn finish_local(&mut self, sid: u32) -> Option<ClosePlan> {
        self.finish(sid, FlowClose::Local)
    }

    pub(super) fn finish_remote(&mut self, sid: u32, close: RemoteClose) -> Option<ClosePlan> {
        self.finish(sid, FlowClose::Remote(close))
    }

    pub(super) fn close_all(&mut self) -> (Vec<Entry>, Option<JoinHandle<()>>, Option<Weak<Pool>>) {
        let mut removed = Vec::with_capacity(self.map.len());
        for (_, entry) in self.map.drain() {
            entry.flow.close(FlowClose::SessionAbort);
            removed.push(entry);
        }
        self.fin_in_flight = 0;
        let watch = self.synack_watch.take();
        let pool = self.owner.pool().cloned();
        (removed, watch, pool)
    }
}
