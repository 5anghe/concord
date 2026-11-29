// Concord: shared outbound FramedWrite state for opt-in split-I/O client connections.
// Any in-flight frame in `sink` is owned by `sink` (tracked by `flush_pending` + `flush_seq`)
// and driven through a connection-scoped `IoFanout` waker so abandoned callers never stall
// `SplitConnection` or sibling streams.

use crate::codec::FrameSink;
use crate::proto::streams::{Prioritized, StoreKey};

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};

/// Connection-scoped fan-out waker so `SplitConnection` and direct-writing streams sharing one
/// `AsyncWrite` never clobber each other's single readiness waker.
struct IoFanout {
    epoch: AtomicU64,
    has_waiters: AtomicBool,
    wakers: Mutex<Vec<Waker>>,
}

impl IoFanout {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            epoch: AtomicU64::new(0),
            has_waiters: AtomicBool::new(false),
            wakers: Mutex::new(Vec::new()),
        })
    }

    fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    fn register(&self, waker: &Waker, seen_epoch: u64) {
        let mut guard = self.wakers.lock().unwrap_or_else(PoisonError::into_inner);
        if self.epoch.load(Ordering::Acquire) != seen_epoch {
            drop(guard);
            waker.wake_by_ref();
            return;
        }
        if !guard.iter().any(|existing| existing.will_wake(waker)) {
            guard.push(waker.clone());
        }
        self.has_waiters.store(true, Ordering::Release);
    }

    fn drain_waiters(&self, out: &mut Vec<Waker>) {
        if !self.has_waiters.load(Ordering::Acquire) {
            return;
        }
        let mut guard = self.wakers.lock().unwrap_or_else(PoisonError::into_inner);
        self.epoch.fetch_add(1, Ordering::Release);
        self.has_waiters.store(false, Ordering::Release);
        out.append(&mut *guard);
    }

    fn wake_all_registered(&self) {
        let mut wakers = Vec::new();
        {
            let mut guard = self.wakers.lock().unwrap_or_else(PoisonError::into_inner);
            self.epoch.fetch_add(1, Ordering::Release);
            self.has_waiters.store(false, Ordering::Release);
            std::mem::swap(&mut wakers, &mut *guard);
        }
        wake_all(wakers);
    }
}

impl Wake for IoFanout {
    fn wake(self: Arc<Self>) {
        self.wake_all_registered();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wake_all_registered();
    }
}

pub(crate) struct DirectWriter<B> {
    state: Mutex<DirectWriterState<B>>,
}

pub(crate) struct DirectWriterState<B> {
    // Concord: Option so fail/drop releases the outbound write half immediately instead of
    // keeping the socket open until every SendRequest/SendStream drops its Arc<DirectWriter>.
    pub(crate) sink: Option<Box<dyn FrameSink<Prioritized<B>>>>,
    io_fanout: Arc<IoFanout>,
    io_waker: Waker,
    conn_io_epoch: u64,
    /// Stays true even after `FramedWrite`'s buffer empties while the inner `AsyncWrite::poll_flush`
    /// is still `Pending`.
    pub(crate) flush_pending: bool,
    pub(crate) flush_seq: u64,
    /// Rejects new direct writes during `State::Closing` while letting buffered frames finish.
    pub(crate) closing: bool,
    /// Set on fatal write I/O error, connection protocol error (`fail_keep_sink`), or close.
    pub(crate) broken: bool,
    /// Set only while `SplitConnection` is parked waiting for an in-flight flush to drain.
    pub(crate) conn_waker: Option<Waker>,
    /// Unified stream waiters: `target > 0` waits for `flush_seq >= target` (`poll_flush_direct`);
    /// `target == 0` waits for the sink to become idle (`poll_write_direct`).
    pub(crate) waiters: VecDeque<(StoreKey, u64, Waker)>,
}

impl<B> fmt::Debug for DirectWriter<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectWriter").finish_non_exhaustive()
    }
}

impl<B> DirectWriter<B> {
    pub(crate) fn new(sink: Box<dyn FrameSink<Prioritized<B>>>) -> Self {
        let io_fanout = IoFanout::new();
        let io_waker = Waker::from(io_fanout.clone());
        DirectWriter {
            state: Mutex::new(DirectWriterState {
                sink: Some(sink),
                io_fanout,
                io_waker,
                conn_io_epoch: u64::MAX,
                flush_pending: false,
                flush_seq: 0,
                closing: false,
                broken: false,
                conn_waker: None,
                waiters: VecDeque::new(),
            }),
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, DirectWriterState<B>> {
        self.state.lock().unwrap()
    }

    pub(crate) fn needs_flush(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .needs_flush()
    }

    pub(crate) fn wake_all_on_close(&self) {
        let (sink, waiters) = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .fail_and_take();
        drop(sink);
        wake_all(waiters);
    }

    /// Removes waiters on stream drop (recovering poisoned locks), wakes queued writers if `sink`
    /// is idle, and reports whether `SplitConnection` must finish an in-flight flush.
    pub(crate) fn on_stream_drop(&self, key: StoreKey) -> bool {
        match self.state.lock() {
            Ok(mut state) => {
                state.waiters.retain(|(k, _, _)| *k != key);
                let needs_flush = state.needs_flush();
                let wakers = if !needs_flush && !state.broken && state.conn_waker.is_none() {
                    state.drain_write_waiters()
                } else {
                    Vec::new()
                };
                drop(state);
                wake_all(wakers);
                needs_flush
            }
            Err(poisoned) => {
                let (sink, waiters) = poisoned.into_inner().fail_and_take();
                drop(sink);
                wake_all(waiters);
                true
            }
        }
    }
}

pub(crate) fn wake_all(wakers: Vec<Waker>) {
    for waker in wakers {
        waker.wake();
    }
}

impl<B> DirectWriterState<B> {
    pub(crate) fn sink_mut(
        &mut self,
    ) -> io::Result<&mut (dyn FrameSink<Prioritized<B>> + 'static)> {
        self.sink
            .as_deref_mut()
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    pub(crate) fn is_sink_empty(&self) -> bool {
        self.sink.as_ref().is_none_or(|sink| sink.is_write_empty())
    }

    pub(crate) fn needs_flush(&self) -> bool {
        self.sink.is_some() && (self.flush_pending || !self.is_sink_empty())
    }

    pub(crate) fn conn_is_watching_io(&self) -> bool {
        self.conn_io_epoch == self.io_fanout.epoch()
    }

    pub(crate) fn register_waiter(&mut self, key: StoreKey, target: u64, waker: &Waker) {
        for (existing, seq, slot) in &mut self.waiters {
            if *existing == key {
                *seq = target;
                slot.clone_from(waker);
                return;
            }
        }
        self.waiters.push_back((key, target, waker.clone()));
    }

    pub(crate) fn poll_with_sink<T>(
        &mut self,
        cx: &mut Context,
        f: impl FnOnce(&mut Context, &mut dyn FrameSink<Prioritized<B>>) -> Poll<T>,
    ) -> io::Result<Poll<T>> {
        let epoch = self.io_fanout.epoch();
        let mut io_cx = Context::from_waker(&self.io_waker);
        let sink = self
            .sink
            .as_deref_mut()
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
        let poll = f(&mut io_cx, sink);
        if poll.is_pending() {
            self.flush_pending = true;
            self.conn_io_epoch = epoch;
            self.io_fanout.register(cx.waker(), epoch);
        }
        Ok(poll)
    }

    pub(crate) fn poll_flush_sink(
        &mut self,
        cx: &mut Context,
        is_conn: bool,
        reclaim: impl FnOnce(&mut dyn FrameSink<Prioritized<B>>),
    ) -> Poll<io::Result<()>> {
        if !self.needs_flush() {
            return Poll::Ready(Ok(()));
        }
        self.flush_pending = true;
        let epoch = self.io_fanout.epoch();
        let mut io_cx = Context::from_waker(&self.io_waker);
        let res = match self.sink.as_deref_mut() {
            Some(sink) => sink.flush(&mut io_cx),
            None => {
                self.flush_pending = false;
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
            }
        };
        match res {
            Poll::Pending => {
                if is_conn {
                    self.conn_io_epoch = epoch;
                }
                self.io_fanout.register(cx.waker(), epoch);
                Poll::Pending
            }
            Poll::Ready(Err(err)) => {
                self.flush_pending = false;
                self.conn_io_epoch = u64::MAX;
                Poll::Ready(Err(err))
            }
            Poll::Ready(Ok(())) => {
                self.flush_pending = false;
                self.conn_io_epoch = u64::MAX;
                if let Some(sink) = self.sink.as_deref_mut() {
                    reclaim(sink);
                }
                self.flush_seq = self.flush_seq.wrapping_add(1);
                Poll::Ready(Ok(()))
            }
        }
    }

    fn drain_waiters_matching(&mut self, mut pred: impl FnMut(u64) -> bool, out: &mut Vec<Waker>) {
        let mut i = 0;
        while i < self.waiters.len() {
            if pred(self.waiters[i].1) {
                if let Some((_, _, w)) = self.waiters.remove(i) {
                    out.push(w);
                }
            } else {
                i += 1;
            }
        }
    }

    pub(crate) fn drain_write_waiters(&mut self) -> Vec<Waker> {
        let mut out = Vec::new();
        self.drain_waiters_matching(|t| t == 0, &mut out);
        out
    }

    /// Wakes satisfied flush waiters and, once `sink` becomes idle, wakes any parked
    /// `SplitConnection` along with queued write waiters so neither an abandoned write future
    /// ahead in the queue nor an idle early-return on the connection task can strand siblings.
    pub(crate) fn release(mut state: MutexGuard<'_, Self>) {
        let seq = state.flush_seq;
        let mut wakers = Vec::new();
        state.drain_waiters_matching(|t| t > 0 && t <= seq, &mut wakers);
        if !state.needs_flush() {
            state.io_fanout.drain_waiters(&mut wakers);
            if let Some(w) = state.conn_waker.take() {
                wakers.push(w);
            }
            state.drain_waiters_matching(|t| t == 0, &mut wakers);
        }
        drop(state);
        wake_all(wakers);
    }

    pub(crate) fn unlock_pending(mut state: MutexGuard<'_, Self>) {
        let seq = state.flush_seq;
        let mut wakers = Vec::new();
        state.drain_waiters_matching(|t| t > 0 && t <= seq, &mut wakers);
        drop(state);
        wake_all(wakers);
    }

    pub(crate) fn fail(mut state: MutexGuard<'_, Self>) {
        let (sink, waiters) = state.fail_and_take();
        drop(state);
        drop(sink);
        wake_all(waiters);
    }

    pub(crate) fn fail_keep_sink(mut state: MutexGuard<'_, Self>) {
        let waiters = state.fail_and_take_wakers();
        drop(state);
        wake_all(waiters);
    }

    pub(crate) fn poll_acquire_for_connection(
        &mut self,
        cx: &mut Context,
        reclaim: impl FnOnce(&mut dyn FrameSink<Prioritized<B>>),
    ) -> Poll<io::Result<()>> {
        match self.poll_flush_sink(cx, true, reclaim) {
            Poll::Pending => {
                self.conn_waker = Some(cx.waker().clone());
                Poll::Pending
            }
            Poll::Ready(Err(err)) => {
                self.conn_waker = None;
                Poll::Ready(Err(err))
            }
            Poll::Ready(Ok(())) => {
                self.conn_waker = None;
                Poll::Ready(self.sink_mut().map(|_| ()))
            }
        }
    }

    pub(crate) fn fail_and_take_wakers(&mut self) -> Vec<Waker> {
        self.broken = true;
        self.conn_io_epoch = u64::MAX;
        let mut out = Vec::with_capacity(self.waiters.len() + 1);
        if let Some(w) = self.conn_waker.take() {
            out.push(w);
        }
        while let Some((_, _, w)) = self.waiters.pop_front() {
            out.push(w);
        }
        self.io_fanout.drain_waiters(&mut out);
        out
    }

    pub(crate) fn fail_and_take(
        &mut self,
    ) -> (Option<Box<dyn FrameSink<Prioritized<B>>>>, Vec<Waker>) {
        self.flush_pending = false;
        let sink = self.sink.take();
        let out = self.fail_and_take_wakers();
        (sink, out)
    }
}
