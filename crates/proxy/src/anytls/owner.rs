use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use concord_common::CoreError;
use concord_common::stream_buffer::{ReadBufferOptions, StreamBuffer};
use tokio::sync::{Notify, mpsc};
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

#[repr(u8)]
enum TicketState {
    Pending = 0,
    Started = 1,
    Cancelled = 2,
}

pub(super) struct WriteTicket {
    state: AtomicU8,
    notify: Notify,
}

impl WriteTicket {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: AtomicU8::new(TicketState::Pending as u8),
            notify: Notify::new(),
        })
    }

    pub(super) fn is_pending(&self) -> bool {
        self.state.load(Ordering::Acquire) == TicketState::Pending as u8
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.state.load(Ordering::Acquire) == TicketState::Cancelled as u8
    }

    fn cas(&self, to: TicketState) -> bool {
        self.state
            .compare_exchange(
                TicketState::Pending as u8,
                to as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    pub(super) fn start(&self) -> bool {
        self.cas(TicketState::Started)
    }

    pub(super) fn cancel(&self) {
        if self.cas(TicketState::Cancelled) {
            self.notify.notify_waiters();
        }
    }

    pub(super) async fn cancelled(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.state.load(Ordering::Acquire) == TicketState::Cancelled as u8 {
                return;
            }
            notified.await;
        }
    }
}

fn cancel_tickets(tickets: impl IntoIterator<Item = Arc<WriteTicket>>) {
    for ticket in tickets {
        ticket.cancel();
    }
}

pub(super) struct Entry {
    pub(super) tx: mpsc::Sender<Chunk>,
    pub(super) flow: Arc<Flow>,
    data_writes: Vec<Arc<WriteTicket>>,
    #[cfg(feature = "server")]
    synack: Option<Arc<WriteTicket>>,
}

impl Entry {
    pub(super) fn new(tx: mpsc::Sender<Chunk>, flow: Arc<Flow>) -> Self {
        Entry {
            tx,
            flow,
            data_writes: Vec::new(),
            #[cfg(feature = "server")]
            synack: None,
        }
    }

    fn cancel_synack(&mut self) {
        #[cfg(feature = "server")]
        if let Some(ticket) = self.synack.take() {
            ticket.cancel();
        }
    }

    pub(super) fn add_data(&mut self) -> Arc<WriteTicket> {
        self.data_writes.retain(|t| t.is_pending());
        let ticket = WriteTicket::new();
        self.data_writes.push(ticket.clone());
        ticket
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

#[cfg(test)]
pub(super) type SyncPause = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

/// Single owner of per-stream close state and RX-enqueue commitment.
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

pub(super) type FinRequest = (u32, tokio::time::Instant, Arc<WriteTicket>);

/// Single authoritative table of open streams, client monotonic `sid` allocator,
/// and session ownership, guarded by `Session.streams`.
pub(super) struct StreamTable {
    pub(super) map: HashMap<u32, Entry>,
    pub(super) next_sid: Option<u32>,
    fin_tx: mpsc::Sender<FinRequest>,
    pub(super) fin_in_flight: usize,
    pub(super) closing: HashMap<u32, (Vec<Arc<WriteTicket>>, Arc<WriteTicket>)>,
    pub(super) owner: Owner,
    #[cfg(test)]
    pub(super) before_local_close: Option<Box<dyn FnOnce() + Send>>,
}

impl StreamTable {
    pub(super) fn new(owner: Owner, fin_tx: mpsc::Sender<FinRequest>) -> Self {
        StreamTable {
            map: HashMap::new(),
            next_sid: Some(1),
            fin_tx,
            fin_in_flight: 0,
            closing: HashMap::new(),
            owner,
            #[cfg(test)]
            before_local_close: None,
        }
    }

    pub(super) fn is_current(&self, sid: u32, flow: &Arc<Flow>) -> bool {
        self.map
            .get(&sid)
            .is_some_and(|entry| Arc::ptr_eq(&entry.flow, flow))
    }

    pub(super) fn current_entry_mut(&mut self, sid: u32, flow: &Arc<Flow>) -> Option<&mut Entry> {
        self.map
            .get_mut(&sid)
            .filter(|entry| Arc::ptr_eq(&entry.flow, flow))
    }

    pub(super) fn register_data(&mut self, sid: u32, flow: &Arc<Flow>) -> Option<Arc<WriteTicket>> {
        self.current_entry_mut(sid, flow).map(Entry::add_data)
    }

    #[cfg(feature = "server")]
    pub(super) fn register_synack(
        &mut self,
        sid: u32,
        flow: &Arc<Flow>,
    ) -> Option<Arc<WriteTicket>> {
        let entry = self.current_entry_mut(sid, flow)?;
        let ticket = WriteTicket::new();
        entry.synack = Some(ticket.clone());
        Some(ticket)
    }

    pub(super) fn fin_done(&mut self, sid: u32, ticket: &Arc<WriteTicket>) {
        self.fin_in_flight = self.fin_in_flight.saturating_sub(1);
        if self
            .closing
            .get(&sid)
            .is_some_and(|(_, fin)| Arc::ptr_eq(fin, ticket))
        {
            self.closing.remove(&sid);
        }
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
        if self.map.contains_key(&sid) {
            tracing::debug!(sid, "anytls: ignoring duplicate active SYN");
            return AcceptStream::Ignored;
        }
        if self.map.len() >= concord_transport::MAX_INCOMING_STREAMS {
            return AcceptStream::LimitExceeded;
        }
        if let Some((data, fin)) = self.closing.remove(&sid) {
            cancel_tickets(data);
            fin.cancel();
        }
        let (entry, out) = make();
        self.map.insert(sid, entry);
        AcceptStream::Accepted(out)
    }

    /// Removes `sid`, holding `Entry` alive until AFTER `FlowState` is published so no reader
    /// observes an aborted channel before clean EOF, and enqueues any FIN with its deadline at
    /// this same close commit point.
    fn finish(&mut self, sid: u32, close: FlowClose) -> Option<ClosePlan> {
        let mut entry = self.map.remove(&sid)?;
        let is_local = matches!(close, FlowClose::Local);
        let send_fin = is_local || matches!(close, FlowClose::Remote(RemoteClose::Refused(_)));
        #[cfg(test)]
        if is_local && let Some(hook) = self.before_local_close.take() {
            hook();
        }
        entry.flow.close(close);
        entry.cancel_synack();
        let mut release = self.release_action();
        let mut drain_data = std::mem::take(&mut entry.data_writes);
        if is_local {
            drain_data.retain(|t| t.is_pending());
        } else {
            cancel_tickets(drain_data.drain(..));
        }
        if send_fin && !matches!(release, ReleaseAction::Close) {
            let deadline = tokio::time::Instant::now() + CONTROL_WRITE_TIMEOUT;
            let fin = WriteTicket::new();
            if self.fin_in_flight < concord_transport::MAX_INCOMING_STREAMS
                && self.fin_tx.try_send((sid, deadline, fin.clone())).is_ok()
            {
                self.fin_in_flight += 1;
                self.closing
                    .insert(sid, (std::mem::take(&mut drain_data), fin));
            } else {
                release = ReleaseAction::Close;
            }
        }
        cancel_tickets(drain_data);
        Some(ClosePlan { entry, release })
    }

    pub(super) fn finish_local(&mut self, sid: u32, flow: &Arc<Flow>) -> Option<ClosePlan> {
        self.is_current(sid, flow)
            .then(|| self.finish(sid, FlowClose::Local))
            .flatten()
    }

    pub(super) fn finish_remote(&mut self, sid: u32, close: RemoteClose) -> Option<ClosePlan> {
        let plan = self.finish(sid, FlowClose::Remote(close));
        if plan.is_none()
            && let Some((data, _)) = self.closing.get_mut(&sid)
        {
            cancel_tickets(data.drain(..));
        }
        plan
    }

    pub(super) fn close_all(&mut self) -> (Vec<Entry>, Option<Weak<Pool>>) {
        let mut removed = Vec::with_capacity(self.map.len());
        for (_, mut entry) in self.map.drain() {
            entry.cancel_synack();
            cancel_tickets(entry.data_writes.drain(..));
            entry.flow.close(FlowClose::SessionAbort);
            removed.push(entry);
        }
        self.fin_in_flight = 0;
        for (_, (data, fin)) in self.closing.drain() {
            cancel_tickets(data);
            fin.cancel();
        }
        (removed, self.owner.pool().cloned())
    }
}
