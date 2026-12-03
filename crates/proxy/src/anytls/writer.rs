use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Poll, ready};

use concord_common::BoxWrite;
use concord_common::stream_buffer::StreamBuffer;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use super::frame::{
    CMD_FIN, CMD_PSH, CMD_SYN, Framer, HEADER, MAX_FRAME, data_frames, frame, header,
};
use super::owner::{FinRequest, SessionCloseGuard, StreamTable, WriteTicket};
use super::session::Session;
use crate::util::lock;

pub(super) enum OwnedWrite {
    First,
    Continued,
}

pub(super) enum OwnedWriteTry {
    Done,
    NotStarted(Arc<WriteTicket>),
    Partial,
    Stale,
}

/// Generation commit gate; lock order: `Session.streams` -> (`Flow.gate`, `Session.reader`, `Session.writer`) -> leaves (`Session.open_watch`, transport); non-blocking `poll_write` under `Session.streams` -> `Session.writer` (never across `.await` or `poll_flush`).
pub(super) type StreamGate = Option<Arc<WriteTicket>>;

async fn ticket_cancelled(ticket: Option<&WriteTicket>) {
    match ticket {
        Some(ticket) => ticket.cancelled().await,
        None => std::future::pending().await,
    }
}

pub(super) enum ControlEnd {
    KeepOpen,
    CloseSession,
}

#[derive(Clone, Copy)]
pub(super) enum WriteOutcome {
    Sent,
    Stale,
}

pub(super) struct ControlOut {
    bytes: Vec<u8>,
    deadline: Instant,
    done: oneshot::Sender<WriteOutcome>,
    end: ControlEnd,
    gate: StreamGate,
}

pub(super) enum Payload {
    Open {
        sid: u32,
        head: Vec<u8>,
    },
    Data(Vec<u8>, Arc<WriteTicket>),
    OwnedFrame {
        frame: StreamBuffer,
        kind: OwnedWrite,
        ticket: Arc<WriteTicket>,
    },
    OwnedTail(StreamBuffer),
}

pub(super) enum Out {
    Payload(Payload),
    Control(ControlOut),
}

pub(super) struct FrameWriter {
    pub(super) sink: BoxWrite,
    pub(super) framer: Framer,
}

async fn write_all_slices(sink: &mut BoxWrite, mut parts: [&[u8]; 3]) -> io::Result<()> {
    let mut start = 0;
    while start < parts.len() {
        let slices = [
            IoSlice::new(parts.get(start).copied().unwrap_or_default()),
            IoSlice::new(parts.get(start + 1).copied().unwrap_or_default()),
            IoSlice::new(parts.get(start + 2).copied().unwrap_or_default()),
        ];
        let count = parts.len() - start;
        let mut written = poll_fn(|cx| {
            Pin::new(&mut *sink).poll_write_vectored(cx, slices.get(..count).unwrap_or_default())
        })
        .await?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        while written > 0 && start < parts.len() {
            let part = parts.get_mut(start).ok_or(io::ErrorKind::InvalidInput)?;
            if written < part.len() {
                *part = part.get(written..).unwrap_or_default();
                break;
            }
            written -= part.len();
            start += 1;
        }
    }
    Ok(())
}

impl FrameWriter {
    async fn send_open(&mut self, sid: u32, head: Vec<u8>) -> io::Result<()> {
        let syn = header(CMD_SYN, sid, 0);
        if self.framer.buffering {
            self.framer.buffer.extend_from_slice(&syn);
            self.framer.buffering = false;
            if head.is_empty() {
                return Ok(());
            }
            let body = if head.len() <= MAX_FRAME {
                frame(CMD_PSH, sid, &head)
            } else {
                data_frames(sid, &head)
            };
            for write in self.framer.push(body) {
                self.sink.write_all(&write).await?;
            }
            return self.sink.flush().await;
        }
        if self.framer.passes_through() && head.len() <= MAX_FRAME {
            if head.is_empty() {
                self.sink.write_all(&syn).await?;
                return self.sink.flush().await;
            }
            let psh = header(CMD_PSH, sid, head.len());
            if self.sink.is_write_vectored() {
                write_all_slices(&mut self.sink, [&syn, &psh, &head]).await?;
            } else {
                let mut combined = Vec::with_capacity(2 * HEADER + head.len());
                combined.extend_from_slice(&syn);
                combined.extend_from_slice(&psh);
                combined.extend_from_slice(&head);
                self.sink.write_all(&combined).await?;
            }
            return self.sink.flush().await;
        }
        for write in self.framer.push(syn.to_vec()) {
            self.sink.write_all(&write).await?;
        }
        if !head.is_empty() {
            let body = if head.len() <= MAX_FRAME {
                frame(CMD_PSH, sid, &head)
            } else {
                data_frames(sid, &head)
            };
            for write in self.framer.push(body) {
                self.sink.write_all(&write).await?;
            }
        }
        self.sink.flush().await
    }

    async fn write_first_slice(
        &mut self,
        bytes: &[u8],
        ticket: Option<&WriteTicket>,
        streams: &Mutex<StreamTable>,
    ) -> io::Result<WriteOutcome> {
        if bytes.is_empty() {
            return Ok(WriteOutcome::Sent);
        }
        let first = match ticket {
            None => 0,
            Some(ticket) => tokio::select! {
                biased;
                () = ticket.cancelled() => return Ok(WriteOutcome::Stale),
                res = poll_fn(|cx| {
                    let _table = lock(streams);
                    if !ticket.is_pending() {
                        return Poll::Ready(Ok(None));
                    }
                    match Pin::new(&mut *self.sink).poll_write(cx, bytes) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(Ok(0)) => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                        Poll::Ready(Ok(n)) => {
                            let _ = ticket.start();
                            Poll::Ready(Ok(Some(n)))
                        }
                        Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                    }
                }) => match res? {
                    Some(n) => n,
                    None => return Ok(WriteOutcome::Stale),
                },
            },
        };
        if let Some(rest) = bytes.get(first..).filter(|rest| !rest.is_empty()) {
            self.sink.write_all(rest).await?;
        }
        Ok(WriteOutcome::Sent)
    }

    async fn write_passthrough(
        &mut self,
        bytes: &[u8],
        ticket: Option<&WriteTicket>,
        streams: &Mutex<StreamTable>,
    ) -> io::Result<WriteOutcome> {
        let outcome = self.write_first_slice(bytes, ticket, streams).await?;
        if matches!(outcome, WriteOutcome::Sent) {
            self.sink.flush().await?;
        }
        Ok(outcome)
    }

    async fn write_framed(
        &mut self,
        bytes: Vec<u8>,
        ticket: Option<&WriteTicket>,
        streams: &Mutex<StreamTable>,
        flush_buffer: bool,
    ) -> io::Result<WriteOutcome> {
        if ticket.is_some_and(|t| !t.is_pending()) {
            return Ok(WriteOutcome::Stale);
        }
        let saved = self.framer.clone();
        if flush_buffer {
            self.framer.buffering = false;
        }
        let mut writes = self.framer.push(bytes);
        if let Some(head) = writes.next() {
            if matches!(
                self.write_first_slice(&head, ticket, streams).await?,
                WriteOutcome::Stale
            ) {
                self.framer = saved;
                return Ok(WriteOutcome::Stale);
            }
            for write in writes {
                self.sink.write_all(&write).await?;
            }
        }
        if !self.framer.buffering {
            self.sink.flush().await?;
        }
        Ok(WriteOutcome::Sent)
    }

    pub(super) async fn send_payload(
        &mut self,
        payload: Payload,
        session: &Arc<Session>,
    ) -> io::Result<WriteOutcome> {
        let streams = &session.streams;
        let (bytes, ticket) = match payload {
            Payload::Open { sid, head } => {
                if !session.arm_synack_watch(sid) {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                self.send_open(sid, head).await?;
                return Ok(WriteOutcome::Sent);
            }
            Payload::OwnedFrame { frame, ticket, .. } if self.framer.passes_through() => {
                return self
                    .write_passthrough(frame.as_slice(), Some(&ticket), streams)
                    .await;
            }
            Payload::OwnedTail(frame) if self.framer.passes_through() => {
                return self
                    .write_passthrough(frame.as_slice(), None, streams)
                    .await;
            }
            Payload::Data(bytes, ticket) if self.framer.passes_through() => {
                return self.write_passthrough(&bytes, Some(&ticket), streams).await;
            }
            Payload::OwnedFrame { frame, ticket, .. } => (frame.as_slice().to_vec(), Some(ticket)),
            Payload::OwnedTail(frame) => (frame.as_slice().to_vec(), None),
            Payload::Data(bytes, ticket) => (bytes, Some(ticket)),
        };
        self.write_framed(bytes, ticket.as_deref(), streams, false)
            .await
    }
}

impl Session {
    pub(super) async fn send_control(
        self: &Arc<Self>,
        bytes: Vec<u8>,
        end: ControlEnd,
        gate: StreamGate,
        deadline: Instant,
    ) -> Option<WriteOutcome> {
        if gate.as_deref().is_some_and(WriteTicket::is_cancelled) {
            return Some(WriteOutcome::Stale);
        }
        let guard = SessionCloseGuard::new(self.clone());
        if Instant::now() >= deadline {
            return None;
        }
        let ticket = gate.clone();
        let (done_tx, done_rx) = oneshot::channel();
        let out = Out::Control(ControlOut {
            bytes,
            deadline,
            done: done_tx,
            end,
            gate,
        });
        let outcome = tokio::time::timeout_at(deadline, async {
            let permit = tokio::select! {
                biased;
                () = self.die.cancelled() => return None,
                () = ticket_cancelled(ticket.as_deref()) => return Some(WriteOutcome::Stale),
                permit = async {
                    match self.out.try_reserve() {
                        Ok(permit) => Some(permit),
                        Err(mpsc::error::TrySendError::Closed(())) => None,
                        Err(mpsc::error::TrySendError::Full(())) => {
                            #[cfg(test)]
                            self.control_send_parked.notify_waiters();
                            self.out.reserve().await.ok()
                        }
                    }
                } => permit?,
            };
            permit.send(out);
            #[cfg(test)]
            self.control_queued.notify_waiters();
            tokio::select! {
                biased;
                res = done_rx => res.ok(),
                () = ticket_cancelled(ticket.as_deref()) => Some(WriteOutcome::Stale),
            }
        })
        .await
        .ok()
        .flatten()
        .or_else(|| {
            ticket
                .as_deref()
                .is_some_and(WriteTicket::is_cancelled)
                .then_some(WriteOutcome::Stale)
        });
        if outcome.is_some() {
            guard.disarm();
        }
        outcome
    }
}

async fn write_control(writer: &mut FrameWriter, ctrl: ControlOut, session: &Session) -> bool {
    let ControlOut {
        bytes,
        deadline,
        done,
        end,
        gate,
    } = ctrl;
    let outcome = tokio::select! {
        biased;
        () = session.die.cancelled() => None,
        res = tokio::time::timeout_at(deadline, async {
            let outcome = if writer.framer.passes_through() {
                writer
                    .write_passthrough(&bytes, gate.as_deref(), &session.streams)
                    .await?
            } else {
                writer
                    .write_framed(bytes, gate.as_deref(), &session.streams, true)
                    .await?
            };
            if matches!(outcome, WriteOutcome::Sent) && matches!(end, ControlEnd::CloseSession) {
                writer.sink.shutdown().await?;
            }
            io::Result::Ok(outcome)
        }) => res.ok().and_then(Result::ok),
    };
    let outcome = outcome.or_else(|| {
        (!session.die.is_cancelled() && gate.as_deref().is_some_and(WriteTicket::is_cancelled))
            .then_some(WriteOutcome::Stale)
    });
    match outcome {
        Some(result) => {
            let _ = done.send(result);
            matches!(end, ControlEnd::KeepOpen)
        }
        None => false,
    }
}

pub(super) async fn next_write(
    queue: &mut mpsc::Receiver<Out>,
    local: &mut Option<FrameWriter>,
    shared: &Mutex<Option<FrameWriter>>,
) -> Option<(Out, FrameWriter)> {
    if local.is_some() {
        let out = queue.recv().await?;
        return local.take().map(|writer| (out, writer));
    }
    poll_fn(|cx| {
        let mut slot = lock(shared);
        let out = ready!(queue.poll_recv(cx));
        Poll::Ready(out.and_then(|out| slot.take().map(|writer| (out, writer))))
    })
    .await
}

pub(super) async fn run_fin_loop(session: Arc<Session>, mut fin_rx: mpsc::Receiver<FinRequest>) {
    loop {
        let next = tokio::select! {
            biased;
            () = session.die.cancelled() => None,
            next = fin_rx.recv() => next,
        };
        let Some((sid, deadline, ticket)) = next else {
            return;
        };
        let outcome = session
            .send_control(
                frame(CMD_FIN, sid, &[]),
                ControlEnd::KeepOpen,
                Some(ticket.clone()),
                deadline,
            )
            .await;
        lock(&session.streams).fin_done(sid, &ticket);
        #[cfg(test)]
        session.fin_settled.notify_waiters();
        if outcome.is_none() {
            return;
        }
    }
}

pub(super) async fn run_write_loop(
    session: Arc<Session>,
    mut queue: mpsc::Receiver<Out>,
    writer: FrameWriter,
    _guard: SessionCloseGuard,
) {
    let mut local = Some(writer);
    loop {
        let next = tokio::select! {
            () = session.die.cancelled() => None,
            next = next_write(&mut queue, &mut local, &session.writer) => next,
        };
        let Some((out, mut writer)) = next else {
            drop(local.or_else(|| lock(&session.writer).take()));
            return;
        };
        match out {
            Out::Control(ctrl) => {
                if !write_control(&mut writer, ctrl, &session).await {
                    return;
                }
                local = Some(writer);
            }
            Out::Payload(payload) => {
                let continued = matches!(
                    payload,
                    Payload::OwnedFrame {
                        kind: OwnedWrite::Continued,
                        ..
                    } | Payload::OwnedTail(_)
                );
                let sent = tokio::select! {
                    biased;
                    () = session.die.cancelled() => Err(io::ErrorKind::BrokenPipe.into()),
                    res = writer.send_payload(payload, &session) => res,
                };
                let Ok(outcome) = sent else {
                    return;
                };
                if matches!(outcome, WriteOutcome::Sent)
                    && continued
                    && writer.framer.passes_through()
                {
                    let _table = lock(&session.streams);
                    if !session.die.is_cancelled() {
                        *lock(&session.writer) = Some(writer);
                    }
                } else {
                    local = Some(writer);
                }
            }
        }
    }
}
