use bytes::{Buf, Bytes};
use concord_common::stream_buffer::StreamBuffer;
use concord_common::{BoxRead, BoxStream, BoxWrite, Stream};
use h2::client::ResponseFuture;
use h2::{RecvStream, SendStream};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use tokio::time::{Instant, Sleep, sleep, sleep_until};

use crate::ended::Ended;

mod checked;
mod drive;
mod opening;
mod slot;
pub use checked::checked_handshake;
pub(crate) use drive::spawn_checked_connection;
pub use drive::{Activity, spawn_connection};
pub(crate) use slot::{ClientSlot, SafeSender, StreamGuard, reserve_stream};
#[cfg(test)]
use slot::{Live, sender_max_streams};

/// Least and most padding of the empty END_STREAM DATA frame ahead of the reset, as Chromium's
/// `SpdySession::EnqueueResetStreamFrame` picks it.
const END_PADDING_LEAST: u8 = 26;
const END_PADDING_MOST: u8 = 50;

fn end_padding() -> u8 {
    rand::random_range(END_PADDING_LEAST..=END_PADDING_MOST)
}
pub(crate) const STREAM_WINDOW: u32 = 4 * 1024 * 1024;
pub(crate) const CONN_WINDOW: u32 = 65_535 + (1 << 30);
pub(crate) const MAX_FRAME_SIZE: u32 = 1 << 20;
pub(crate) const MAX_HEADER_LIST_SIZE: u32 = 10 << 20;
pub(crate) const INITIAL_MAX_SEND_STREAMS: usize = 100;
pub(crate) const DEFAULT_MAX_SEND_STREAMS: usize = 1000;

pub fn h2_io_error(err: h2::Error) -> io::Error {
    if err.is_io() {
        return err.into_io().unwrap_or_else(|| io::ErrorKind::Other.into());
    }
    let kind = if err.is_go_away() {
        io::ErrorKind::BrokenPipe
    } else if err.is_reset() {
        io::ErrorKind::ConnectionReset
    } else {
        io::ErrorKind::Other
    };
    io::Error::new(kind, err)
}

pub fn client_builder() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONN_WINDOW)
        .max_frame_size(MAX_FRAME_SIZE)
        .max_header_list_size(MAX_HEADER_LIST_SIZE)
        .initial_max_send_streams(INITIAL_MAX_SEND_STREAMS)
        .enable_push(false);
    builder
}

/// Splits `io` into directional halves and runs a split-I/O HTTP/2 client handshake so
/// inbound frame reads stay on the connection task while `H2Writer` writes DATA frames
/// directly to the outbound write half under peer flow control.
pub async fn handshake_split(
    builder: &h2::client::Builder,
    io: BoxStream,
) -> io::Result<(
    h2::client::SendRequest<Bytes>,
    h2::client::SplitConnection<BoxRead, Bytes>,
)> {
    let (read, write) = io.into_split();
    builder
        .handshake_split(read, write)
        .await
        .map_err(h2_io_error)
}

pub enum Incoming {
    Response(ResponseFuture),
    /// A CONNECT's body, from the task that owns its open.
    Opening(Opening),
    Body(RecvStream),
    Done,
}

/// A CONNECT's body as the task that owns its open hands it over, or why the open failed.
pub struct Opening(oneshot::Receiver<io::Result<RecvStream>>);

impl Opening {
    fn poll_body(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<RecvStream>> {
        Poll::Ready(ready!(Pin::new(&mut self.0).poll(cx)).unwrap_or_else(|_| Err(stopped())))
    }
}

/// A CONNECT's open as its write half sees it; until it is decided, the write half's waker.
enum Open {
    Waiting(Option<Waker>),
    Opened,
    Failed(io::ErrorKind, String),
}

fn stopped() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "the stream's open was stopped")
}

/// `future`'s output if it is ready before `deadline`; the deadline wins a tie and a late poll.
pub(crate) async fn by_deadline<F: Future>(deadline: Instant, future: F) -> Option<F::Output> {
    tokio::select! {
        biased;
        () = sleep_until(deadline) => None,
        output = future => (Instant::now() < deadline).then_some(output),
    }
}

pub(crate) fn open_timed_out(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!("no {what} before the open timeout"),
    )
}

/// Judges a response's head in place of the default non-2xx rejection.
pub type ResponseCheck = Box<dyn FnOnce(&http::response::Parts) -> io::Result<()> + Send>;

/// The response side of a request stream: waits for the headers, rejects a non-2xx
/// status, then yields the body.
pub(crate) struct H2Reader {
    incoming: Incoming,
    pending: Bytes,
    pending_err: Option<io::Error>,
    activity: Option<Arc<Activity>>,
    check: Option<ResponseCheck>,
    ended: Option<Arc<Ended>>,
}

impl H2Reader {
    pub fn new(incoming: Incoming) -> Self {
        H2Reader {
            incoming,
            pending: Bytes::new(),
            pending_err: None,
            activity: None,
            check: None,
            ended: None,
        }
    }

    /// None once the tunnel has ended: the error is the stream's own reset.
    fn read_error(&self, cx: &Context<'_>, err: h2::Error) -> Option<io::Error> {
        match &self.ended {
            Some(ended) if ended.poll_ended(cx) => None,
            _ => Some(h2_io_error(err)),
        }
    }

    fn release_pending(&mut self) {
        let unread = self.pending.len();
        self.pending = Bytes::new();
        if unread > 0
            && let Incoming::Body(recv) = &mut self.incoming
        {
            let _ = recv.flow_control().release_capacity(unread);
        }
    }

    /// The response's body once its head has passed the check; none once the tunnel has ended.
    fn take_response(
        &mut self,
        cx: &Context<'_>,
        response: Result<http::Response<RecvStream>, h2::Error>,
    ) -> io::Result<Option<RecvStream>> {
        let response = match response {
            Ok(response) => response,
            Err(err) => return self.read_error(cx, err).map_or(Ok(None), Err),
        };
        let (head, body) = response.into_parts();
        match self.check.take() {
            Some(check) => check(&head)?,
            None if head.status.is_success() => {}
            None => {
                return Err(io::Error::other(format!(
                    "unexpected HTTP status {}",
                    head.status
                )));
            }
        }
        Ok(Some(body))
    }

    fn finish_read(&mut self, released: usize, saw_data: bool) {
        if released > 0
            && let Incoming::Body(recv) = &mut self.incoming
        {
            let _ = recv.flow_control().release_capacity(released);
        }
        if saw_data && let Some(activity) = &self.activity {
            activity.touch();
        }
    }
}

impl Drop for H2Reader {
    fn drop(&mut self) {
        self.release_pending();
    }
}

impl AsyncRead for H2Reader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(ended) = &this.ended
            && ended.poll_ended(cx)
        {
            this.release_pending();
            this.incoming = Incoming::Done;
            this.pending_err = None;
            return Poll::Ready(Ok(()));
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let mut copied = 0usize;
        let mut released = 0usize;
        if !this.pending.is_empty() {
            let take = this.pending.len().min(buf.remaining());
            let chunk = this.pending.get(..take).ok_or(io::ErrorKind::InvalidData)?;
            buf.put_slice(chunk);
            copied += take;
            released += take;
            if take == this.pending.len() {
                this.pending = Bytes::new();
            } else {
                this.pending.advance(take);
                this.finish_read(released, false);
                return Poll::Ready(Ok(()));
            }
        }

        if let Some(err) = this.pending_err.take() {
            return Poll::Ready(Err(err));
        }

        let mut saw_data = false;
        while buf.remaining() > 0 {
            match &mut this.incoming {
                Incoming::Done => break,
                Incoming::Response(future) => {
                    let response = ready!(Pin::new(future).poll(cx));
                    this.incoming = Incoming::Done;
                    let Some(body) = this.take_response(cx, response)? else {
                        return Poll::Ready(Ok(()));
                    };
                    this.incoming = Incoming::Body(body);
                }
                Incoming::Opening(opening) => match ready!(opening.poll_body(cx)) {
                    Ok(body) => this.incoming = Incoming::Body(body),
                    Err(err) => {
                        this.incoming = Incoming::Done;
                        return Poll::Ready(Err(err));
                    }
                },
                Incoming::Body(recv) => match recv.poll_data(cx) {
                    Poll::Pending => {
                        if copied > 0 {
                            break;
                        }
                        this.finish_read(released, saw_data);
                        return Poll::Pending;
                    }
                    Poll::Ready(None) => {
                        this.finish_read(released, saw_data);
                        this.incoming = Incoming::Done;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Some(Err(err))) => {
                        this.finish_read(released, saw_data);
                        this.incoming = Incoming::Done;
                        let Some(err) = this.read_error(cx, err) else {
                            return Poll::Ready(Ok(()));
                        };
                        if copied > 0 {
                            this.pending_err = Some(err);
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(err));
                    }
                    Poll::Ready(Some(Ok(mut data))) => {
                        saw_data = true;
                        if data.is_empty() {
                            continue;
                        }
                        let take = data.len().min(buf.remaining());
                        let chunk = data.get(..take).ok_or(io::ErrorKind::InvalidData)?;
                        buf.put_slice(chunk);
                        copied += take;
                        released += take;
                        if take < data.len() {
                            data.advance(take);
                            this.pending = data;
                            break;
                        }
                    }
                },
            }
        }

        this.finish_read(released, saw_data);
        Poll::Ready(Ok(()))
    }
}

/// The request side: writes become DATA frames, shutdown ends the stream with END_STREAM, or
/// with RST_STREAM once its DATA is out when `end` takes the reader down with it.
pub(crate) struct H2Writer {
    send: SendStream<Bytes>,
    ending: bool,
    ended: bool,
    end: Option<Arc<Ended>>,
    drain: Option<Pin<Box<Sleep>>>,
    /// A CONNECT's open while it may still fail, which the writer reports in place of writing.
    opening: Option<Arc<Mutex<Open>>>,
}

struct OwnedData(StreamBuffer);

impl AsRef<[u8]> for OwnedData {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl H2Writer {
    pub fn new(send: SendStream<Bytes>) -> Self {
        H2Writer {
            send,
            ending: false,
            ended: false,
            end: None,
            drain: None,
            opening: None,
        }
    }

    /// Runs a write step, failing it with the open's own error once the open has failed, also
    /// when the failure lands while the step is in h2.
    fn while_open<T>(
        &mut self,
        cx: &mut Context<'_>,
        step: impl FnOnce(&mut Self, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        self.poll_opened(cx)?;
        match step(self, cx) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(self.poll_opened(cx).err().unwrap_or(err))),
            polled => polled,
        }
    }

    fn poll_opened(&mut self, cx: &Context<'_>) -> io::Result<()> {
        let Some(open) = &self.opening else {
            return Ok(());
        };
        match &mut *concord_common::sync::lock(open) {
            Open::Waiting(waker) => {
                *waker = Some(cx.waker().clone());
                return Ok(());
            }
            Open::Failed(kind, text) => return Err(io::Error::new(*kind, text.clone())),
            Open::Opened => {}
        }
        self.opening = None;
        Ok(())
    }

    pub(crate) fn poll_reset(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<h2::Reason, h2::Error>> {
        self.send.poll_reset(cx)
    }

    pub(crate) fn send_reset(&mut self, reason: h2::Reason) {
        if !self.ended {
            self.ended = true;
            self.send.send_reset(reason);
        }
    }

    fn poll_owned_data(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut StreamBuffer,
    ) -> Poll<io::Result<usize>> {
        self.while_open(cx, |this, cx| this.write_owned(cx, buffer))
    }

    fn write_owned(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut StreamBuffer,
    ) -> Poll<io::Result<usize>> {
        if self.ended || self.ending {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if self.send.has_direct_writer() {
            let length = buffer.len();
            if length == 0 {
                return Poll::Ready(Ok(0));
            }
            let written = ready!(self.send.poll_write_direct(cx, length, false, |take| {
                if take == length {
                    Bytes::from_owner(OwnedData(buffer.take_owned()))
                } else {
                    let bytes =
                        Bytes::copy_from_slice(buffer.as_slice().get(..take).unwrap_or(&[]));
                    let _ = buffer.consume(take);
                    bytes
                }
            }))
            .map_err(h2_io_error)?;
            return Poll::Ready(Ok(written));
        }
        let length = buffer.len();
        if length == 0 {
            return Poll::Ready(Ok(0));
        }
        self.send.reserve_capacity(length);
        match ready!(self.send.poll_capacity(cx)) {
            None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Some(Err(error)) => Poll::Ready(Err(h2_io_error(error))),
            Some(Ok(capacity)) => {
                let take = capacity.min(length);
                let data = if take == length {
                    Bytes::from_owner(OwnedData(buffer.take_owned()))
                } else {
                    let Some(chunk) = buffer.as_slice().get(..take) else {
                        return Poll::Ready(Ok(0));
                    };
                    let bytes = Bytes::copy_from_slice(chunk);
                    buffer.consume(take)?;
                    bytes
                };
                self.send.send_data(data, false).map_err(h2_io_error)?;
                Poll::Ready(Ok(take))
            }
        }
    }
}

/// A tunnel dropped before its shutdown still ends as Chromium cancels a stream, and its reader,
/// which may sit in the other half of a split, ends without an error; the connection finishes any
/// in-flight frame in `sink` before sending the queued padded reset.
impl Drop for H2Writer {
    fn drop(&mut self) {
        let Some(end) = &self.end else {
            return;
        };
        if self.ended {
            return;
        }
        end.end();
        self.send
            .send_reset_padded(h2::Reason::CANCEL, end_padding());
    }
}

impl AsyncWrite for H2Writer {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.while_open(cx, |this, cx| {
            if this.ended || this.ending {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if this.send.has_direct_writer() {
                if data.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                let written = ready!(this.send.poll_write_direct(cx, data.len(), false, |take| {
                    Bytes::copy_from_slice(data.get(..take).unwrap_or(&[]))
                }))
                .map_err(h2_io_error)?;
                return Poll::Ready(Ok(written));
            }
            if data.is_empty() {
                return Poll::Ready(Ok(0));
            }
            this.send.reserve_capacity(data.len());
            match ready!(this.send.poll_capacity(cx)) {
                None => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Some(Err(err)) => Poll::Ready(Err(h2_io_error(err))),
                Some(Ok(capacity)) => {
                    let take = capacity.min(data.len());
                    let Some(chunk) = data.get(..take) else {
                        return Poll::Ready(Ok(0));
                    };
                    this.send
                        .send_data(Bytes::copy_from_slice(chunk), false)
                        .map_err(h2_io_error)?;
                    Poll::Ready(Ok(take))
                }
            }
        })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.while_open(cx, |this, cx| {
            if this.send.has_direct_writer() {
                ready!(this.send.poll_flush_direct(cx)).map_err(h2_io_error)?;
            }
            Poll::Ready(Ok(()))
        })
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.while_open(cx, |this, cx| {
            if this.ended {
                return Poll::Ready(Ok(()));
            }
            if let Some(end) = &this.end {
                if this.send.has_direct_writer() {
                    ready!(this.send.poll_flush_direct(cx)).map_err(h2_io_error)?;
                }
                if this.send.poll_drained(cx).is_pending() {
                    let deadline = this
                        .drain
                        .get_or_insert_with(|| Box::pin(sleep(crate::RESET_DRAIN)));
                    if deadline.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                }
                // Ended before the reset, so a reader that sees the reset as an error also sees it ended.
                end.end();
                this.send
                    .send_reset_padded(h2::Reason::CANCEL, end_padding());
                this.ended = true;
                return Poll::Ready(Ok(()));
            }
            if this.send.has_direct_writer() {
                if !this.ending {
                    ready!(this.send.poll_flush_direct(cx)).map_err(h2_io_error)?;
                    ready!(this.send.poll_write_direct(cx, 0, true, |_| Bytes::new()))
                        .map_err(h2_io_error)?;
                    this.ending = true;
                }
                ready!(this.send.poll_flush_direct(cx)).map_err(h2_io_error)?;
                this.ended = true;
                return Poll::Ready(Ok(()));
            }
            this.ended = true;
            this.send
                .send_data(Bytes::new(), true)
                .map_err(h2_io_error)?;
            Poll::Ready(Ok(()))
        })
    }
}

/// Hooks run in the order they were set; a whole body owns them alone and shares them only
/// once it splits.
#[derive(Default)]
struct DropHook(Vec<Box<dyn FnOnce() + Send>>);

impl Drop for DropHook {
    fn drop(&mut self) {
        for hook in self.0.drain(..) {
            hook();
        }
    }
}

/// A request stream as a byte stream in both directions.
pub struct H2Body {
    reader: H2Reader,
    writer: H2Writer,
    hook: DropHook,
}

impl H2Body {
    pub fn new(send: SendStream<Bytes>, incoming: Incoming) -> Self {
        H2Body {
            reader: H2Reader::new(incoming),
            writer: H2Writer::new(send),
            hook: DropHook::default(),
        }
    }

    pub fn with_activity(mut self, activity: Arc<Activity>) -> Self {
        self.reader.activity = Some(activity);
        self
    }

    pub fn with_response_check(mut self, check: ResponseCheck) -> Self {
        self.reader.check = Some(check);
        self
    }

    /// Shutdown ends the whole stream rather than half of it, as a Chromium tunnel does: it waits
    /// up to `RESET_DRAIN` for the queued DATA, sends an empty padded END_STREAM DATA frame when
    /// the windows allow, resets the stream, and reads end.
    pub fn without_half_close(mut self) -> Self {
        let ended = Arc::new(Ended::default());
        self.reader.ended = Some(ended.clone());
        self.writer.end = Some(ended);
        self
    }

    /// Runs `hook` once both halves are gone, after any hook set before.
    pub fn on_drop(mut self, hook: impl FnOnce() + Send + 'static) -> Self {
        self.hook.0.push(Box::new(hook));
        self
    }
}

impl AsyncRead for H2Body {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for H2Body {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

impl Stream for H2Body {
    concord_common::stream_policy!(own: into_split, poll_write_buffer;
        default: read_requirements, write_requirements, poll_read_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn poll_write_buffer(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut StreamBuffer,
    ) -> Poll<io::Result<usize>> {
        self.writer.poll_owned_data(cx, buffer)
    }

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let H2Body {
            reader,
            writer,
            hook,
        } = *self;
        let hook = Arc::new(Mutex::new(hook));
        (
            Box::new(Held {
                io: reader,
                _hook: Arc::clone(&hook),
            }),
            Box::new(Held {
                io: writer,
                _hook: hook,
            }),
        )
    }
}

/// A half that keeps the drop hook alive, so it runs once both halves are gone.
struct Held<T> {
    io: T,
    _hook: Arc<Mutex<DropHook>>,
}

impl<T: AsyncRead + Unpin> AsyncRead for Held<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Held<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
pub(crate) mod tests;
