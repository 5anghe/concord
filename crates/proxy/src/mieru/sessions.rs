use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use tokio::sync::{Notify, mpsc};
use tokio_util::sync::PollSender;

use super::{meta, underlay::broken};
use crate::util::lock;

/// An underlay's sessions and the closes they owe the writer. An id stays taken until its
/// stream lets go and the close this end owes is flushed; frames the peer already sent are
/// not covered.
pub(crate) struct Sessions<V> {
    table: Mutex<Table<V>>,
    wake: Notify,
}

struct Table<V> {
    slots: HashMap<u32, Slot<V>>,
    marked: Vec<(u32, CloseFrame)>,
    ended: bool,
}

struct Slot<V> {
    events: Option<V>,
    held: bool,
    pending: u8,
}

impl<V> Slot<V> {
    fn target(&self) -> Option<&V> {
        self.held.then_some(self.events.as_ref()).flatten()
    }
}

/// What a stream's end leaves its peer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Farewell {
    Close,
    Silent,
    ReadEnded,
}

impl Farewell {
    pub(crate) fn after_read(ended: bool) -> Self {
        if ended { Self::ReadEnded } else { Self::Close }
    }

    pub(crate) fn packet_close(self) -> bool {
        self == Self::Close
    }
}

/// How a stream's explicit close goes out.
pub(crate) enum CloseBy {
    /// The stream queues the frame behind its data.
    Queue,
    /// The underlay took it, or refused.
    Handled(io::Result<()>),
}

impl CloseBy {
    pub(crate) fn for_packet(farewell: Farewell) -> Self {
        if farewell.packet_close() {
            Self::Queue
        } else {
            Self::Handled(Ok(()))
        }
    }
}

enum SlotEvent {
    Shutdown,
    PeerClosed(CloseFrame),
    Released(Farewell),
    Flushed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloseFrame {
    Request,
    Response,
}

impl CloseFrame {
    pub(crate) fn decode(kind: u8) -> Option<Self> {
        match kind {
            meta::CLOSE_REQUEST => Some(Self::Request),
            meta::CLOSE_RESPONSE => Some(Self::Response),
            _ => None,
        }
    }
}

impl<V> Sessions<V> {
    fn settle(&self, table: &mut Table<V>, id: u32, event: SlotEvent) -> Option<V> {
        let Entry::Occupied(mut entry) = table.slots.entry(id) else {
            return None;
        };
        let slot = entry.get_mut();
        let mut receiver = None;
        let frame = match event {
            SlotEvent::Shutdown => slot.events.is_some().then_some(CloseFrame::Request),
            SlotEvent::PeerClosed(received) => {
                receiver = slot.events.take();
                (receiver.is_some() && received == CloseFrame::Request)
                    .then_some(CloseFrame::Response)
            }
            SlotEvent::Released(farewell) => {
                slot.held = false;
                let live = slot.events.is_some();
                (live && slot.pending == 0 && farewell != Farewell::Silent)
                    .then_some(CloseFrame::Request)
            }
            SlotEvent::Flushed => {
                slot.pending -= 1;
                None
            }
        };
        if let Some(frame) = frame {
            slot.pending += 1;
            table.marked.push((id, frame));
            self.wake.notify_one();
        } else if !slot.held && slot.pending == 0 {
            entry.remove();
        }
        receiver
    }

    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Sessions {
            table: Mutex::new(Table {
                slots: HashMap::new(),
                marked: Vec::new(),
                ended: false,
            }),
            wake: Notify::new(),
        })
    }

    pub(crate) fn insert(&self, id: u32, events: V) -> io::Result<()> {
        let mut table = lock(&self.table);
        if table.ended {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        match table.slots.entry(id) {
            Entry::Occupied(_) => Err(io::ErrorKind::AlreadyExists.into()),
            Entry::Vacant(slot) => {
                slot.insert(Slot {
                    events: Some(events),
                    held: true,
                    pending: 0,
                });
                Ok(())
            }
        }
    }

    pub(crate) fn get(&self, id: u32) -> Option<V>
    where
        V: Clone,
    {
        lock(&self.table).slots.get(&id)?.target().cloned()
    }

    pub(crate) fn none_live(&self) -> bool {
        !lock(&self.table)
            .slots
            .values()
            .any(|slot| slot.target().is_some())
    }

    pub(crate) fn peer_close(&self, id: u32, received: CloseFrame) -> Option<V> {
        self.settle(&mut lock(&self.table), id, SlotEvent::PeerClosed(received))
    }

    /// A held stream's explicit close, left to the writer.
    pub(crate) fn close(&self, id: u32, farewell: Farewell) -> io::Result<()> {
        let mut table = lock(&self.table);
        if table.ended {
            return if farewell == Farewell::ReadEnded {
                Ok(())
            } else {
                Err(io::ErrorKind::BrokenPipe.into())
            };
        }
        self.settle(&mut table, id, SlotEvent::Shutdown);
        Ok(())
    }

    /// The stream is gone. A close it owes is left to the writer, since `Drop` cannot wait
    /// for room in the writer's queue.
    pub(crate) fn release(&self, id: u32, farewell: Farewell) {
        self.settle(&mut lock(&self.table), id, SlotEvent::Released(farewell));
    }

    pub(crate) fn end(&self) {
        let mut table = lock(&self.table);
        table.ended = true;
        table.slots.clear();
        table.marked.clear();
    }
}

/// What an underlay's writer takes: its queue, and each marked close after what was queued
/// when the writer picked the mark up. Dropping it ends the sessions, also when the writer
/// is cancelled before its first poll.
pub(crate) struct Outbox<T, V> {
    queue: mpsc::Receiver<T>,
    sessions: Arc<Sessions<V>>,
    frame: fn(u32, CloseFrame) -> T,
    due: VecDeque<(u32, CloseFrame)>,
    ahead: usize,
    unflushed: Vec<u32>,
}

impl<T, V> Outbox<T, V> {
    pub(crate) fn new(
        queue: mpsc::Receiver<T>,
        sessions: Arc<Sessions<V>>,
        frame: fn(u32, CloseFrame) -> T,
    ) -> Self {
        Outbox {
            queue,
            sessions,
            frame,
            due: VecDeque::new(),
            ahead: 0,
            unflushed: Vec::new(),
        }
    }

    pub(crate) fn try_next(&mut self) -> Option<T> {
        if self.due.is_empty() {
            self.due.extend(lock(&self.sessions.table).marked.drain(..));
            self.ahead = self.queue.len();
        }
        if self.ahead > 0 || self.due.is_empty() {
            if let Ok(frame) = self.queue.try_recv() {
                self.ahead = self.ahead.saturating_sub(1);
                return Some(frame);
            }
            self.ahead = 0;
        }
        let (id, frame) = self.due.pop_front()?;
        self.unflushed.push(id);
        Some((self.frame)(id, frame))
    }

    /// The closes taken since the last flush are on the wire.
    pub(crate) fn flushed(&mut self) {
        if self.unflushed.is_empty() {
            return;
        }
        let mut table = lock(&self.sessions.table);
        for id in self.unflushed.drain(..) {
            self.sessions.settle(&mut table, id, SlotEvent::Flushed);
        }
    }

    pub(crate) async fn next(&mut self) -> Option<T> {
        loop {
            if let Some(frame) = self.try_next() {
                return Some(frame);
            }
            tokio::select! {
                frame = self.queue.recv() => return frame.or_else(|| self.try_next()),
                () = self.sessions.wake.notified() => {}
            }
        }
    }
}

impl<T, V> Drop for Outbox<T, V> {
    fn drop(&mut self) {
        self.sessions.end();
    }
}

pub(crate) trait SendGate<T: Send> {
    fn submit(&self, _id: u32, sink: &mut PollSender<T>, frame: Option<T>) -> io::Result<()> {
        send_reserved(sink, frame)
    }
}

impl<T: Send, V> SendGate<T> for Sessions<V> {
    fn submit(&self, id: u32, sink: &mut PollSender<T>, frame: Option<T>) -> io::Result<()> {
        let table = lock(&self.table);
        if table.slots.get(&id).and_then(Slot::target).is_none() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        send_reserved(sink, frame)
    }
}

fn send_reserved<T: Send>(sink: &mut PollSender<T>, frame: Option<T>) -> io::Result<()> {
    frame.map_or(Ok(()), |frame| sink.send_item(frame).map_err(broken))
}

pub(crate) fn poll_send<T: Send>(
    gate: &(impl SendGate<T> + ?Sized),
    id: u32,
    sink: &mut PollSender<T>,
    cx: &mut Context<'_>,
    frame: Option<impl FnOnce() -> T>,
) -> Poll<io::Result<()>> {
    let Some(frame) = frame else {
        return Poll::Ready(gate.submit(id, sink, None));
    };
    let reserved = sink.poll_reserve(cx).map_err(broken)?;
    gate.submit(id, sink, reserved.is_ready().then(frame))?;
    reserved.map(Ok)
}

pub(crate) fn finish_write<T: Send>(
    sink: &mut PollSender<T>,
    sent: io::Result<()>,
    bytes: usize,
) -> Poll<io::Result<usize>> {
    if sent.is_err() {
        sink.abort_send();
    }
    Poll::Ready(sent.map(|()| bytes))
}

pub(crate) fn poll_close<T: Send>(
    by: CloseBy,
    sink: &mut PollSender<T>,
    frame: impl FnOnce() -> T,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    let done = match by {
        CloseBy::Handled(done) => done,
        CloseBy::Queue => {
            return Poll::Ready(match ready!(sink.poll_reserve(cx)) {
                Ok(()) => sink.send_item(frame()).map_err(broken),
                // The session stopped sending, so nothing is left to close; mieru's repeated
                // `Close` returns nil too.
                Err(_) => Ok(()),
            });
        }
    };
    sink.abort_send();
    Poll::Ready(done)
}
