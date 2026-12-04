use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker, ready};

use concord_common::BoxWrite;
use concord_common::sync::lock;
use tokio::io::AsyncWrite;

use super::VERSION;

const FIN_QUEUE: usize = super::ACCEPT_BACKLOG;

pub(super) fn put_frame(out: &mut Vec<u8>, cmd: u8, sid: u32, payload: &[u8]) {
    let len = u16::try_from(payload.len())
        .unwrap_or(u16::MAX)
        .to_le_bytes();
    let [s0, s1, s2, s3] = sid.to_le_bytes();
    out.extend_from_slice(&[VERSION, cmd, len[0], len[1], s0, s1, s2, s3]);
    out.extend_from_slice(payload);
}

/// The session's write half. A stream writes its frame itself, in its own task, as
/// metacubex/smux's writeFrameInternal hands its frame to the connection writer
/// (session.go:671-695), and streams waiting for their turn queue in arrival order.
/// Waiting is the only time a write is pending, so a cancelled write has handed over
/// nothing. A taken frame belongs to the session: the next writer finishes it before its
/// own, and if no one comes the session's driver does, so no write leaves half a frame on
/// the wire or holds up the streams behind it. A writer waiting for its turn drives the
/// frame ahead of it itself; one that stops polling while it waits keeps its place, and
/// the rest of that frame, until it polls again or is dropped.
pub(super) struct FrameWriter(Mutex<WriterState>);

enum WriterIo {
    Open(BoxWrite),
    Closed(Option<io::Error>),
}

fn clone_err(err: &io::Error) -> io::Error {
    io::Error::new(err.kind(), err.to_string())
}

impl WriterIo {
    fn as_mut(&mut self) -> io::Result<&mut BoxWrite> {
        match self {
            Self::Open(io) => Ok(io),
            Self::Closed(Some(err)) => Err(clone_err(err)),
            Self::Closed(None) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
}

struct WriterState {
    io: WriterIo,
    frame: Vec<u8>,
    off: usize,
    unflushed: bool,
    waiting: VecDeque<(u64, Waker)>,
    next_ticket: u64,
    driver: Option<Waker>,
    fins: VecDeque<u32>,
    fin_unflushed: bool,
}

pub(super) struct Turn {
    writer: Arc<FrameWriter>,
    ticket: Option<u64>,
}

impl Turn {
    pub(super) fn new(writer: Arc<FrameWriter>) -> Self {
        Turn {
            writer,
            ticket: None,
        }
    }

    pub(super) fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        make: impl FnOnce(&mut Vec<u8>),
    ) -> Poll<io::Result<()>> {
        let writer = self.writer.clone();
        writer.poll_send(cx, &mut self.ticket, make)
    }

    pub(super) fn leave(&mut self) {
        if let Some(ticket) = self.ticket.take() {
            self.writer.leave(ticket);
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.leave();
    }
}

struct WakeAll([Waker; 2]);

impl Wake for WakeAll {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        for waker in &self.0 {
            waker.wake_by_ref();
        }
    }
}

/// One waker that wakes both, for a connection that keeps only its last poller's.
fn both(first: Waker, second: Waker) -> Waker {
    Waker::from(Arc::new(WakeAll([first, second])))
}

impl WriterState {
    fn busy(&self) -> bool {
        self.off < self.frame.len()
    }

    /// The connection wakes only its last poller, who may be a writer dropped since; the
    /// head of the queue is woken with it, so a frame left half written still finishes.
    fn poll_progress(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.busy() {
            return Poll::Ready(Ok(()));
        }
        let head = self
            .waiting
            .front()
            .map(|(_, waker)| waker)
            .filter(|w| !w.will_wake(cx.waker()))
            .cloned();
        let Some(head) = head else {
            return self.write_rest(cx);
        };
        let waker = both(cx.waker().clone(), head);
        self.write_rest(&mut Context::from_waker(&waker))
    }

    fn write_rest(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let io = self.io.as_mut()?;
        while let Some(rest) = self.frame.get(self.off..).filter(|rest| !rest.is_empty()) {
            match ready!(Pin::new(&mut *io).poll_write(cx, rest)) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(n) => self.off += n,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
        self.unflushed = true;
        Poll::Ready(Ok(()))
    }

    fn write_taken(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.write_rest(cx) {
            Poll::Ready(Ok(())) if self.waiting.is_empty() => self.poll_flush(cx),
            other => other,
        }
    }

    fn drain_fins(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io.as_mut()?;
        ready!(self.poll_progress(cx))?;
        while let Some(sid) = self.fins.pop_front() {
            self.frame.clear();
            put_frame(&mut self.frame, super::CMD_FIN, sid, &[]);
            self.off = 0;
            self.fin_unflushed = true;
            ready!(self.poll_progress(cx))?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.drain_fins(cx))?;
        let io = self.io.as_mut()?;
        ready!(Pin::new(io).poll_flush(cx))?;
        self.unflushed = false;
        self.fin_unflushed = false;
        Poll::Ready(Ok(()))
    }

    /// Returns a combined waker for `cx` and the driver whenever queued or unflushed FINs remain.
    fn fin_waker(&self, cx: &Context<'_>) -> Option<Waker> {
        let driver = (!self.fins.is_empty() || self.fin_unflushed)
            .then(|| self.driver.as_ref().filter(|w| !w.will_wake(cx.waker())))
            .flatten()?
            .clone();
        Some(both(cx.waker().clone(), driver))
    }

    fn head(&self) -> Option<u64> {
        self.waiting.front().map(|(ticket, _)| *ticket)
    }

    fn wait(&mut self, cx: &mut Context<'_>, ticket: &mut Option<u64>) {
        let queued = ticket.and_then(|ticket| self.waiting.iter_mut().find(|(t, _)| *t == ticket));
        match queued {
            Some((_, waker)) => waker.clone_from(cx.waker()),
            None => {
                let next = self.next_ticket;
                self.next_ticket += 1;
                *ticket = Some(next);
                self.waiting.push_back((next, cx.waker().clone()));
            }
        }
    }

    fn fail_with(&mut self, err: &io::Error) -> Vec<Waker> {
        self.retire(Some(clone_err(err)))
    }

    /// Retires the underlying writer once, storing the first write error so no later writer
    /// polls the failed I/O or overwrites the cause, and returns all waiters + driver to wake.
    fn retire(&mut self, err: Option<io::Error>) -> Vec<Waker> {
        if matches!(self.io, WriterIo::Closed(_)) {
            return Vec::new();
        }
        self.io = WriterIo::Closed(err);
        self.frame.clear();
        self.off = 0;
        self.fins.clear();
        self.fin_unflushed = false;
        self.waiting
            .drain(..)
            .map(|(_, waker)| waker)
            .chain(self.driver.take())
            .collect()
    }
}

impl FrameWriter {
    pub(super) fn new(io: BoxWrite) -> Arc<Self> {
        Arc::new(FrameWriter(Mutex::new(WriterState {
            io: WriterIo::Open(io),
            frame: Vec::new(),
            off: 0,
            unflushed: false,
            waiting: VecDeque::new(),
            next_ticket: 0,
            driver: None,
            fins: VecDeque::new(),
            fin_unflushed: false,
        })))
    }

    /// Non-blocking handoff for a rejection/unclaimed `CMD_FIN`. Returns `Ok(true)` once
    /// queued, `Ok(false)` when the bounded queue is full, or `Err` when the writer is closed.
    pub(super) fn try_queue_fin(&self, sid: u32) -> io::Result<bool> {
        let driver = {
            let mut state = lock(&self.0);
            state.io.as_mut()?;
            if state.fins.len() >= FIN_QUEUE {
                return Ok(false);
            }
            state.fins.push_back(sid);
            state.driver.clone()
        };
        if let Some(driver) = driver {
            driver.wake();
        }
        Ok(true)
    }

    /// Waits for `ticket`'s turn behind the frame in progress and the writers that came
    /// first, then takes the frame `make` builds and writes what the connection accepts
    /// now; the last writer in line also flushes. Waiting holds no lock, and only the
    /// connection itself not taking bytes stops every stream, as it stops smux's sendLoop.
    pub(super) fn poll_send(
        &self,
        cx: &mut Context<'_>,
        ticket: &mut Option<u64>,
        make: impl FnOnce(&mut Vec<u8>),
    ) -> Poll<io::Result<()>> {
        let mut wake = Vec::new();
        let result = {
            let mut state = lock(&self.0);
            Self::poll_send_locked(&mut state, cx, ticket, make, &mut wake)
        };
        for waker in wake {
            waker.wake();
        }
        result
    }

    fn poll_send_locked(
        state: &mut WriterState,
        cx: &mut Context<'_>,
        ticket: &mut Option<u64>,
        make: impl FnOnce(&mut Vec<u8>),
        wake: &mut Vec<Waker>,
    ) -> Poll<io::Result<()>> {
        match state.drain_fins(cx) {
            Poll::Pending => {
                state.wait(cx, ticket);
                return Poll::Pending;
            }
            Poll::Ready(Err(err)) => {
                *ticket = None;
                wake.extend(state.fail_with(&err));
                return Poll::Ready(Err(err));
            }
            Poll::Ready(Ok(())) => {}
        }
        let head = state.head();
        if head.is_some() && head != *ticket {
            state.wait(cx, ticket);
            wake.extend(state.waiting.front().map(|(_, waker)| waker.clone()));
            return Poll::Pending;
        }
        if head.is_some() {
            state.waiting.pop_front();
        }
        *ticket = None;
        state.frame.clear();
        make(&mut state.frame);
        state.off = 0;
        // The writer returns once its frame is taken, so the connection wakes the driver,
        // not the writer; a writer that comes back first registers itself instead.
        let written = match state.driver.clone() {
            Some(driver) => state.write_taken(&mut Context::from_waker(&driver)),
            None => state.write_taken(cx),
        };
        if let Poll::Ready(Err(err)) = written {
            wake.extend(state.fail_with(&err));
            return Poll::Ready(Err(err));
        }
        wake.extend(state.waiting.front().map(|(_, waker)| waker.clone()));
        Poll::Ready(Ok(()))
    }

    pub(super) fn leave(&self, ticket: u64) {
        let waker = {
            let mut state = lock(&self.0);
            let was_head = state.head() == Some(ticket);
            state.waiting.retain(|(t, _)| *t != ticket);
            match state.waiting.front() {
                Some((_, head)) if was_head => Some(head.clone()),
                None if state.busy() || state.unflushed || !state.fins.is_empty() => {
                    state.driver.clone()
                }
                _ => None,
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// The session's driver: finishes a frame its writer left half written and flushes
    /// what the last writer could not, and otherwise sleeps.
    pub(super) fn poll_drive(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = lock(&self.0);
        if let WriterIo::Closed(err) = &state.io {
            return Poll::Ready(err.as_ref().map_or(Ok(()), |e| Err(clone_err(e))));
        }
        state
            .driver
            .get_or_insert_with(|| cx.waker().clone())
            .clone_from(cx.waker());
        let done = match ready!(state.drain_fins(cx)) {
            Ok(()) if state.unflushed && state.waiting.is_empty() => ready!(state.poll_flush(cx)),
            other => other,
        };
        let wake = match &done {
            Err(err) => state.fail_with(err),
            Ok(()) => Vec::from_iter(state.waiting.front().map(|(_, w)| w.clone())),
        };
        drop(state);
        wake.into_iter().for_each(Waker::wake);
        done.map_or_else(|e| Poll::Ready(Err(e)), |()| Poll::Pending)
    }

    fn poll_with_fin_waker(
        &self,
        cx: &mut Context<'_>,
        f: impl FnOnce(&mut WriterState, &mut Context<'_>) -> Poll<io::Result<()>>,
    ) -> Poll<io::Result<()>> {
        let mut state = lock(&self.0);
        let fin = state.fin_waker(cx);
        let mut cx = Context::from_waker(fin.as_ref().unwrap_or_else(|| cx.waker()));
        let res = ready!(f(&mut state, &mut cx));
        let wake = res.as_ref().err().map(|e| state.fail_with(e));
        drop(state);
        wake.into_iter().flatten().for_each(Waker::wake);
        Poll::Ready(res)
    }

    pub(super) fn poll_flush(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_with_fin_waker(cx, WriterState::poll_flush)
    }

    pub(super) fn poll_shutdown(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_with_fin_waker(cx, |state, cx| {
            ready!(state.poll_flush(cx))?;
            Pin::new(state.io.as_mut()?).poll_shutdown(cx)
        })
    }

    pub(super) fn retire(&self, err: Option<io::Error>) -> Vec<Waker> {
        lock(&self.0).retire(err)
    }

    pub(super) fn error(&self) -> Option<io::Error> {
        match &lock(&self.0).io {
            WriterIo::Closed(Some(err)) => Some(clone_err(err)),
            _ => None,
        }
    }

    pub(super) fn close(&self) {
        self.retire(None).into_iter().for_each(Waker::wake);
    }
}
