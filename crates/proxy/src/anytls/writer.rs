use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use concord_common::BoxWrite;
use concord_common::stream_buffer::StreamBuffer;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::frame::{
    CMD_FIN, CMD_PSH, CMD_SYN, Framer, HEADER, MAX_FRAME, data_frames, frame, header,
};
use super::owner::{FinRequest, SessionCloseGuard};
use super::session::Session;
use crate::util::lock;

pub(super) enum OwnedWrite {
    First,
    Continued,
}

pub(super) enum ControlEnd {
    KeepOpen,
    CloseSession,
}

pub(super) struct ControlOut {
    pub(super) bytes: Vec<u8>,
    pub(super) deadline: Instant,
    pub(super) done: oneshot::Sender<()>,
    pub(super) end: ControlEnd,
}

pub(super) enum Payload {
    Open {
        sid: u32,
        head: Vec<u8>,
    },
    Data(Vec<u8>),
    Owned {
        frame: StreamBuffer,
        kind: OwnedWrite,
    },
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
    pub(super) fn try_owned(
        &mut self,
        cx: &mut Context<'_>,
        frame: &mut StreamBuffer,
    ) -> io::Result<bool> {
        let Poll::Ready(written) = Pin::new(&mut self.sink).poll_write(cx, frame.as_slice()) else {
            return Ok(false);
        };
        let written = written?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        frame.consume(written)?;
        if !frame.is_empty() {
            return Ok(false);
        }
        match Pin::new(&mut self.sink).poll_flush(cx) {
            Poll::Ready(result) => result.map(|()| true),
            Poll::Pending => Ok(false),
        }
    }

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

    pub(super) async fn send_payload(&mut self, payload: Payload) -> io::Result<()> {
        let writes = match payload {
            Payload::Open { sid, head } => return self.send_open(sid, head).await,
            Payload::Owned { frame, .. } if self.framer.passes_through() => {
                self.sink.write_all(frame.as_slice()).await?;
                return self.sink.flush().await;
            }
            Payload::Owned { frame, .. } => self.framer.push(frame.as_slice().to_vec()),
            Payload::Data(bytes) => self.framer.push(bytes),
        };
        for write in writes {
            self.sink.write_all(&write).await?;
        }
        if !self.framer.buffering {
            self.sink.flush().await?;
        }
        Ok(())
    }

    async fn send_control(&mut self, bytes: Vec<u8>) -> io::Result<()> {
        self.framer.buffering = false;
        for write in self.framer.push(bytes) {
            self.sink.write_all(&write).await?;
        }
        self.sink.flush().await
    }
}

async fn write_control(
    writer: &mut FrameWriter,
    ctrl: ControlOut,
    die: &CancellationToken,
) -> bool {
    let ControlOut {
        bytes,
        deadline,
        done,
        end,
    } = ctrl;
    let completed = tokio::select! {
        biased;
        () = die.cancelled() => false,
        res = tokio::time::timeout_at(deadline, async {
            writer.send_control(bytes).await?;
            if matches!(end, ControlEnd::CloseSession) {
                writer.sink.shutdown().await?;
            }
            io::Result::Ok(())
        }) => matches!(res, Ok(Ok(()))),
    };
    if completed {
        let _ = done.send(());
    }
    completed && matches!(end, ControlEnd::KeepOpen)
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
        let Some((sid, deadline)) = next else {
            return;
        };
        let sent = session
            .send_control(frame(CMD_FIN, sid, &[]), ControlEnd::KeepOpen, deadline)
            .await;
        lock(&session.streams).fin_done();
        if !sent {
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
                if !write_control(&mut writer, ctrl, &session.die).await {
                    return;
                }
                local = Some(writer);
            }
            Out::Payload(payload) => {
                let continued = matches!(
                    payload,
                    Payload::Owned {
                        kind: OwnedWrite::Continued,
                        ..
                    }
                );
                let sent = tokio::select! {
                    biased;
                    () = session.die.cancelled() => Err(io::ErrorKind::BrokenPipe.into()),
                    res = writer.send_payload(payload) => res,
                };
                if sent.is_err() {
                    return;
                }
                if continued && writer.framer.passes_through() {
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
