use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use concord_common::BoxRead;
use concord_common::stream_buffer::{ReadBufferOptions, StreamBuffer};
use tokio::io::{AsyncRead, ReadBuf};

use super::frame::{
    CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS,
    CMD_SETTINGS, CMD_SYN, CMD_SYNACK, CMD_UPDATE_PADDING, HEADER,
};
use super::session::Role;

pub(super) enum Frame {
    Data { sid: u32, payload: StreamBuffer },
    Control { cmd: u8, sid: u32, payload: Vec<u8> },
}

enum AfterDiscard {
    Skip,
    Control { cmd: u8, sid: u32 },
}

enum Body {
    Data {
        sid: u32,
        payload: StreamBuffer,
        len: usize,
    },
    Control {
        cmd: u8,
        sid: u32,
        payload: Vec<u8>,
        filled: usize,
    },
    Discard {
        remaining: usize,
        after: AfterDiscard,
    },
}

/// The session's read half. A frame read partly before `Pending` resumes in whichever task
/// polls next, so the session task and a stream can take turns at it.
pub(super) struct FrameReader {
    source: BoxRead,
    header: [u8; HEADER],
    filled: usize,
    body: Option<Body>,
    held: Option<Frame>,
}

impl FrameReader {
    pub(super) fn new(source: BoxRead) -> Self {
        FrameReader {
            source,
            header: [0; HEADER],
            filled: 0,
            body: None,
            held: None,
        }
    }

    /// Puts a frame back to be returned by the next `poll_frame`.
    pub(super) fn hold(&mut self, frame: Frame) {
        self.held = Some(frame);
    }

    /// The next frame. A data frame is read into a buffer with the room `options` gives for its
    /// stream, so that stream can hand it on whole.
    pub(super) fn poll_frame(
        &mut self,
        cx: &mut Context<'_>,
        role: &Role,
        options: impl Fn(u32) -> Option<ReadBufferOptions>,
    ) -> Poll<io::Result<Frame>> {
        if let Some(frame) = self.held.take() {
            return Poll::Ready(Ok(frame));
        }
        loop {
            match &mut self.body {
                None => {
                    while self.filled < HEADER {
                        let rest = self.header.get_mut(self.filled..).unwrap_or_default();
                        self.filled += ready!(poll_fill(&mut self.source, cx, rest))?;
                    }
                    self.filled = 0;
                    if let Some(watch) = role.open_watch() {
                        watch.disarm();
                    }
                    self.body = start(self.header, role, &options)?;
                }
                Some(Body::Data { payload, len, .. }) => {
                    while payload.len() < *len {
                        let want = *len - payload.len();
                        let spare = payload
                            .spare_mut()
                            .get_mut(..want)
                            .ok_or(io::ErrorKind::InvalidInput)?;
                        let read = ready!(poll_fill(&mut self.source, cx, spare))?;
                        payload.advance(read)?;
                    }
                    if let Some(Body::Data { sid, payload, .. }) = self.body.take() {
                        return Poll::Ready(Ok(Frame::Data { sid, payload }));
                    }
                }
                Some(Body::Control {
                    payload, filled, ..
                }) => {
                    while *filled < payload.len() {
                        let rest = payload.get_mut(*filled..).unwrap_or_default();
                        *filled += ready!(poll_fill(&mut self.source, cx, rest))?;
                    }
                    if let Some(Body::Control {
                        cmd, sid, payload, ..
                    }) = self.body.take()
                    {
                        return Poll::Ready(Ok(Frame::Control { cmd, sid, payload }));
                    }
                }
                Some(Body::Discard { remaining, .. }) => {
                    let mut scratch = [0u8; 4096];
                    while *remaining > 0 {
                        let want = (*remaining).min(scratch.len());
                        let rest = scratch.get_mut(..want).unwrap_or_default();
                        *remaining -= ready!(poll_fill(&mut self.source, cx, rest))?;
                    }
                    if let Some(Body::Discard {
                        after: AfterDiscard::Control { cmd, sid },
                        ..
                    }) = self.body.take()
                    {
                        return Poll::Ready(Ok(Frame::Control {
                            cmd,
                            sid,
                            payload: Vec::new(),
                        }));
                    }
                }
            }
        }
    }
}

fn start(
    header: [u8; HEADER],
    role: &Role,
    options: &impl Fn(u32) -> Option<ReadBufferOptions>,
) -> io::Result<Option<Body>> {
    let [cmd, a, b, c, d, hi, lo] = header;
    let sid = u32::from_be_bytes([a, b, c, d]);
    let len = usize::from(u16::from_be_bytes([hi, lo]));
    if cmd == CMD_PSH {
        if len == 0 {
            return Ok(None);
        }
        let options = match options(sid) {
            Some(options) => options,
            None => ReadBufferOptions::for_copy(Default::default(), Default::default())?,
        };
        let payload = options.take_for_read(len, 0)?;
        return Ok(Some(Body::Data { sid, payload, len }));
    }
    let body = match cmd {
        CMD_SETTINGS | CMD_ALERT | CMD_UPDATE_PADDING | CMD_SERVER_SETTINGS | CMD_SYNACK
            if cmd != CMD_SYNACK || matches!(role, Role::Client(_)) =>
        {
            Body::Control {
                cmd,
                sid,
                payload: vec![0; len],
                filled: 0,
            }
        }
        CMD_SYN | CMD_FIN | CMD_HEART_REQUEST | CMD_HEART_RESPONSE => Body::Discard {
            remaining: len,
            after: AfterDiscard::Control { cmd, sid },
        },
        _ if len == 0 => return Ok(None),
        _ => Body::Discard {
            remaining: len,
            after: AfterDiscard::Skip,
        },
    };
    Ok(Some(body))
}

fn poll_fill(
    source: &mut BoxRead,
    cx: &mut Context<'_>,
    into: &mut [u8],
) -> Poll<io::Result<usize>> {
    let mut read = ReadBuf::new(into);
    ready!(Pin::new(source).poll_read(cx, &mut read))?;
    match read.filled().len() {
        0 => Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())),
        filled => Poll::Ready(Ok(filled)),
    }
}

#[cfg(all(test, feature = "server"))]
mod tests {
    use std::future::poll_fn;
    use std::task::Poll;

    use tokio::io::AsyncWriteExt;

    use super::*;
    use crate::anytls::frame::{CMD_PSH, CMD_SYNACK, frame, header};
    use crate::anytls::session::Role;

    #[tokio::test]
    async fn server_role_discards_synack_via_body_discard_chunks_before_next_frame() {
        let (mut tx, rx) = tokio::io::duplex(16 * 1024);
        let role = Role::test_server();
        let mut reader = FrameReader::new(Box::new(rx));

        // Header-only 5 KiB CMD_SYNACK must transition to Body::Discard(Skip) without allocation.
        tx.write_all(&header(CMD_SYNACK, 1, 5120)).await.unwrap();
        poll_fn(|cx| {
            assert!(reader.poll_frame(cx, &role, |_| None).is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(matches!(
            reader.body,
            Some(Body::Discard {
                remaining: 5120,
                after: AfterDiscard::Skip,
            })
        ));

        // Partial payload advances remaining monotonically while staying in Body::Discard.
        tx.write_all(&[0xbb; 2000]).await.unwrap();
        poll_fn(|cx| {
            assert!(reader.poll_frame(cx, &role, |_| None).is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(matches!(
            reader.body,
            Some(Body::Discard {
                remaining: 3120,
                after: AfterDiscard::Skip,
            })
        ));

        // Finish remaining bytes, plus an empty CMD_SYNACK, then verify following CMD_PSH.
        let mut tail = vec![0xbb; 3120];
        tail.extend_from_slice(&frame(CMD_SYNACK, 1, &[]));
        tail.extend_from_slice(&frame(CMD_PSH, 1, b"after-discard"));
        tx.write_all(&tail).await.unwrap();
        drop(tx);

        let next = poll_fn(|cx| reader.poll_frame(cx, &role, |_| None))
            .await
            .unwrap();
        assert!(matches!(
            next,
            Frame::Data { sid: 1, ref payload } if payload.as_slice() == b"after-discard"
        ));
    }
}
