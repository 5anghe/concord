use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Wake, Waker, ready};

use bytes::{Buf, BytesMut};
use concord_common::sync::lock;
use concord_common::{BoxRead, BoxWrite, Stream};
use futures_util::task::AtomicWaker;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const READ_CHUNK: usize = 32 * 1024;

/// One SSR layer. `encode` frames outbound bytes; `decode` turns inbound bytes into
/// payload and may ask for bytes to be sent back, which the TLS and random-head
/// obfuscations need to finish their handshakes.
pub(super) trait Layer: Send + Unpin + 'static {
    fn encode(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()>;

    fn decode(
        &mut self,
        input: &mut BytesMut,
        decoded: &mut BytesMut,
        reply: &mut Vec<u8>,
    ) -> io::Result<()>;

    /// True while `decode` may still ask for a reply and `encode` depends on the answer.
    fn handshaking(&self) -> bool {
        false
    }

    /// The decode half and the encode half of a layer that is not handshaking.
    fn split(self) -> (BoxLayer, BoxLayer)
    where
        Self: Sized;
}

pub(super) type BoxLayer = Box<dyn Layer>;

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum ReplyPhase {
    #[default]
    Idle,
    /// Decode-produced reply bytes occupy `buf[..end]` and must be written then flushed
    /// before any later upload reaches the inner writer or the reader waits for peer input.
    Draining(usize),
    /// Reply bytes reached the inner writer; its `poll_flush` must complete before any
    /// later upload is handed to the inner writer.
    Flushing,
}

#[derive(Default)]
struct PendingOut {
    buf: Vec<u8>,
    sent: usize,
    reply: ReplyPhase,
}

impl PendingOut {
    fn queue_reply(&mut self, reply: &[u8]) {
        if !reply.is_empty() {
            self.buf.extend_from_slice(reply);
            self.reply = ReplyPhase::Draining(self.buf.len());
        }
    }

    fn has_reply_barrier(&self) -> bool {
        self.reply != ReplyPhase::Idle
    }

    fn drain_up_to<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
        limit: usize,
    ) -> Poll<io::Result<()>> {
        let target = limit.min(self.buf.len());
        while self.sent < target {
            let rest = self.buf.get(self.sent..target).unwrap_or_default();
            let n = ready!(Pin::new(&mut *io).poll_write(cx, rest))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
        if self.sent >= self.buf.len() {
            self.buf.clear();
            self.sent = 0;
        }
        Poll::Ready(Ok(()))
    }

    fn drain_all<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let len = self.buf.len();
        self.drain_up_to(io, cx, len)
    }

    fn poll_reply_barrier<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match self.reply {
                ReplyPhase::Idle => return Poll::Ready(Ok(())),
                ReplyPhase::Draining(end) => {
                    ready!(self.drain_up_to(io, cx, end))?;
                    self.reply = ReplyPhase::Flushing;
                }
                ReplyPhase::Flushing => {
                    ready!(Pin::new(&mut *io).poll_flush(cx))?;
                    self.reply = ReplyPhase::Idle;
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }

    fn poll_write<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
        layer: &mut dyn Layer,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Keep later uploads out of the inner writer until any queued decode reply is flushed,
        // so an inner buffered writer cannot stall the reader's flush behind ordinary uploads.
        ready!(self.poll_reply_barrier(io, cx))?;
        ready!(self.drain_all(io, cx))?;
        layer.encode(&mut self.buf, data)?;
        if let Poll::Ready(Err(err)) = self.drain_all(io, cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.has_reply_barrier() {
            return self.poll_reply_barrier(io, cx);
        }
        ready!(self.drain_all(io, cx))?;
        Pin::new(io).poll_flush(cx)
    }

    fn poll_shutdown<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        io: &mut W,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.poll_reply_barrier(io, cx))?;
        ready!(self.drain_all(io, cx))?;
        Pin::new(io).poll_shutdown(cx)
    }
}

pub(super) struct CodecStream<S, L> {
    inner: S,
    layer: L,
    out: PendingOut,
    input: BytesMut,
    decoded: BytesMut,
}

impl<S, L> CodecStream<S, L> {
    pub(super) fn new(inner: S, layer: L) -> Self {
        CodecStream {
            inner,
            layer,
            out: PendingOut::default(),
            input: BytesMut::new(),
            decoded: BytesMut::new(),
        }
    }

    pub(super) fn layer(&self) -> &L {
        &self.layer
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin, L: Layer> AsyncRead for CodecStream<S, L> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.decoded.is_empty() {
                let take = this.decoded.len().min(buf.remaining());
                buf.put_slice(this.decoded.get(..take).unwrap_or_default());
                this.decoded.advance(take);
                return Poll::Ready(Ok(()));
            }
            ready!(this.out.poll_reply_barrier(&mut this.inner, cx))?;
            let mut chunk = [0u8; READ_CHUNK];
            let mut read = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
            this.input.extend_from_slice(read.filled());
            let mut reply = Vec::new();
            this.layer
                .decode(&mut this.input, &mut this.decoded, &mut reply)?;
            if !reply.is_empty() {
                this.out.queue_reply(&reply);
                if let Poll::Ready(Err(err)) = this.out.poll_reply_barrier(&mut this.inner, cx) {
                    return Poll::Ready(Err(err));
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin, L: Layer> AsyncWrite for CodecStream<S, L> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.out
            .poll_write(&mut this.inner, cx, &mut this.layer, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.out.poll_flush(&mut this.inner, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.out.poll_shutdown(&mut this.inner, cx)
    }
}

impl<S: Stream, L: Layer> Stream for CodecStream<S, L> {
    concord_common::stream_policy!(inner;
        forward: peer_addr;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
            tcp, needs_handshake, direct, into_tcp;
        own: into_split);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let CodecStream {
            inner,
            layer,
            out,
            input,
            decoded,
        } = *self;
        let (io_read, io_write) = Box::new(inner).into_split();
        let side = WriteSide { io: io_write, out };
        if layer.handshaking() || side.out.has_reply_barrier() {
            let shared = Arc::new(Shared {
                settled: AtomicBool::new(false),
                slot: Mutex::new(Slot {
                    layer: Some(layer),
                    write: Some(side),
                    encode: None,
                }),
                wakers: Arc::new(Wakers {
                    read: AtomicWaker::new(),
                    write: AtomicWaker::new(),
                }),
            });
            return (
                Box::new(ReadPart {
                    io: io_read,
                    mode: ReadMode::Shared(shared.clone()),
                    input,
                    decoded,
                }),
                Box::new(WritePart {
                    mode: WriteMode::Shared(shared),
                }),
            );
        }
        let (decode, encode) = layer.split();
        (
            Box::new(ReadPart::<L> {
                io: io_read,
                mode: ReadMode::Free(decode),
                input,
                decoded,
            }),
            Box::new(WritePart::<L> {
                mode: WriteMode::Free(Free {
                    side,
                    layer: encode,
                }),
            }),
        )
    }
}

struct WriteSide {
    io: BoxWrite,
    out: PendingOut,
}

/// Fan-out waker held separately from `Shared` so an inner writer that retains a waker
/// cannot keep the shared write side or its buffers alive after both halves are dropped.
struct Wakers {
    read: AtomicWaker,
    write: AtomicWaker,
}

impl Wake for Wakers {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.read.wake();
        self.write.wake();
    }
}

/// While a layer handshakes, its reply has to leave in order with the writer's bytes, so
/// the layer and the write side stay together behind a lock that the read half takes to
/// decode and the write half takes to encode. Once the layer is settled it is split, the
/// write half takes its side out and neither half locks again.
struct Shared<L> {
    settled: AtomicBool,
    slot: Mutex<Slot<L>>,
    wakers: Arc<Wakers>,
}

struct Slot<L> {
    layer: Option<L>,
    write: Option<WriteSide>,
    encode: Option<BoxLayer>,
}

impl<L> Shared<L> {
    fn slot(&self) -> MutexGuard<'_, Slot<L>> {
        lock(&self.slot)
    }
}

impl<L: Layer> Shared<L> {
    fn try_settle_locked(&self, slot: &mut Slot<L>) -> Option<BoxLayer> {
        match slot.layer.take() {
            Some(layer) if !layer.handshaking() => {
                let (decode, enc) = layer.split();
                slot.encode = Some(enc);
                self.settled.store(true, Ordering::Release);
                Some(decode)
            }
            other => {
                slot.layer = other;
                None
            }
        }
    }

    /// Advances any pending decode reply barrier and settles the layer once the barrier is clear.
    /// Returns `(outcome, wake_writer)`.
    fn advance_reply_and_settle_locked(
        &self,
        slot: &mut Slot<L>,
        cx: &mut Context<'_>,
    ) -> (Poll<io::Result<Option<BoxLayer>>>, bool) {
        let Some(write) = slot.write.as_mut() else {
            return (Poll::Ready(Ok(None)), false);
        };
        let had_barrier = write.out.has_reply_barrier();
        match write.out.poll_reply_barrier(&mut write.io, cx) {
            Poll::Pending => (Poll::Pending, false),
            Poll::Ready(Err(err)) => (Poll::Ready(Err(err)), had_barrier),
            Poll::Ready(Ok(())) => {
                let decode = self.try_settle_locked(slot);
                let wake_writer = had_barrier || decode.is_some();
                (Poll::Ready(Ok(decode)), wake_writer)
            }
        }
    }

    fn poll_settle(&self, cx: &mut Context<'_>) -> Poll<io::Result<Option<BoxLayer>>> {
        self.wakers.read.register(cx.waker());
        let waker = Waker::from(self.wakers.clone());
        let mut both = Context::from_waker(&waker);
        let mut guard = self.slot();
        let (result, wake_writer) = self.advance_reply_and_settle_locked(&mut guard, &mut both);
        drop(guard);
        if wake_writer {
            self.wakers.write.wake();
        }
        result
    }
}

enum ReadMode<L> {
    Shared(Arc<Shared<L>>),
    Free(BoxLayer),
}

struct ReadPart<L> {
    io: BoxRead,
    mode: ReadMode<L>,
    input: BytesMut,
    decoded: BytesMut,
}

impl<L: Layer> ReadPart<L> {
    fn decode(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let mut reply = Vec::new();
        let shared = match &mut self.mode {
            ReadMode::Free(layer) => {
                layer.decode(&mut self.input, &mut self.decoded, &mut reply)?;
                if reply.is_empty() {
                    return Ok(());
                }
                return Err(io::Error::other("a settled ssr layer asked to reply"));
            }
            ReadMode::Shared(shared) => shared.clone(),
        };
        shared.wakers.read.register(cx.waker());
        let waker = Waker::from(shared.wakers.clone());
        let mut both = Context::from_waker(&waker);
        let (result, wake_writer) = {
            let mut guard = shared.slot();
            let slot = &mut *guard;
            if let (Some(layer), Some(write)) = (slot.layer.as_mut(), slot.write.as_mut()) {
                layer.decode(&mut self.input, &mut self.decoded, &mut reply)?;
                write.out.queue_reply(&reply);
                shared.advance_reply_and_settle_locked(slot, &mut both)
            } else {
                (Poll::Ready(Ok(None)), false)
            }
        };
        if wake_writer {
            shared.wakers.write.wake();
        }
        match result {
            Poll::Ready(Err(err)) => Err(err),
            Poll::Ready(Ok(Some(layer))) => {
                self.mode = ReadMode::Free(layer);
                Ok(())
            }
            Poll::Ready(Ok(None)) | Poll::Pending => Ok(()),
        }
    }
}

impl<L: Layer> AsyncRead for ReadPart<L> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.decoded.is_empty() {
                let take = this.decoded.len().min(buf.remaining());
                buf.put_slice(this.decoded.get(..take).unwrap_or_default());
                this.decoded.advance(take);
                return Poll::Ready(Ok(()));
            }
            if let ReadMode::Shared(shared) = &this.mode {
                let shared = shared.clone();
                if let Some(layer) = ready!(shared.poll_settle(cx))? {
                    this.mode = ReadMode::Free(layer);
                }
            }
            let mut chunk = [0u8; READ_CHUNK];
            let mut read = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut this.io).poll_read(cx, &mut read))?;
            if read.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
            this.input.extend_from_slice(read.filled());
            this.decode(cx)?;
        }
    }
}

struct Free {
    side: WriteSide,
    layer: BoxLayer,
}

enum WriteMode<L> {
    Shared(Arc<Shared<L>>),
    Free(Free),
}

struct WritePart<L> {
    mode: WriteMode<L>,
}

impl<L: Layer> WritePart<L> {
    fn with<T>(
        &mut self,
        cx: &mut Context<'_>,
        f: impl FnOnce(&mut WriteSide, &mut dyn Layer, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if let WriteMode::Shared(shared) = &self.mode {
            let shared = shared.clone();
            if shared.settled.load(Ordering::Acquire) {
                let mut slot = shared.slot();
                if let (Some(side), Some(layer)) = (slot.write.take(), slot.encode.take()) {
                    self.mode = WriteMode::Free(Free { side, layer });
                }
            } else {
                shared.wakers.write.register(cx.waker());
                let waker = Waker::from(shared.wakers.clone());
                let mut both = Context::from_waker(&waker);
                let mut guard = shared.slot();
                let slot = &mut *guard;
                if let (Some(layer), Some(side)) = (slot.layer.as_mut(), slot.write.as_mut()) {
                    let had_barrier = side.out.has_reply_barrier();
                    let out = f(side, layer, &mut both);
                    let wake_reader = had_barrier
                        && (!side.out.has_reply_barrier() || matches!(out, Poll::Ready(Err(_))));
                    drop(guard);
                    if wake_reader {
                        shared.wakers.read.wake();
                    }
                    return out;
                }
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
        }
        match &mut self.mode {
            WriteMode::Free(free) => f(&mut free.side, &mut *free.layer, cx),
            WriteMode::Shared(_) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
}

impl<L: Layer> AsyncWrite for WritePart<L> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().with(cx, |side, layer, cx| {
            side.out.poll_write(&mut side.io, cx, layer, data)
        })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .with(cx, |side, _, cx| side.out.poll_flush(&mut side.io, cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .with(cx, |side, _, cx| side.out.poll_shutdown(&mut side.io, cx))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    /// Answers the first input with a reply larger than the test transport takes at once.
    struct Replying {
        handshaking: bool,
    }

    impl Layer for Replying {
        fn encode(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
            out.extend_from_slice(data);
            Ok(())
        }

        fn decode(
            &mut self,
            input: &mut BytesMut,
            decoded: &mut BytesMut,
            reply: &mut Vec<u8>,
        ) -> io::Result<()> {
            if self.handshaking {
                reply.extend_from_slice(&[9; 100]);
                self.handshaking = false;
            }
            decoded.extend_from_slice(&input.split());
            Ok(())
        }

        fn handshaking(&self) -> bool {
            self.handshaking
        }

        fn split(self) -> (BoxLayer, BoxLayer) {
            (
                Box::new(Replying { handshaking: false }),
                Box::new(Replying { handshaking: false }),
            )
        }
    }

    #[tokio::test]
    async fn a_failed_handshake_reply_fails_the_read_on_both_shapes() {
        for split in [false, true] {
            let (near, mut far) = duplex(16);
            let stream = CodecStream::new(near, Replying { handshaking: true });
            let mut read: BoxRead = if split {
                Box::new(stream).into_split().0
            } else {
                Box::new(stream)
            };
            far.write_all(b"x").await.unwrap();
            let mut buf = [0u8; 1];
            read.read_exact(&mut buf).await.unwrap();
            drop(far);
            let err = read.read(&mut buf).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::BrokenPipe, "split {split}");
        }
    }

    struct BufferedReplyIo {
        read_buf: Vec<u8>,
        read_off: usize,
        staged: Vec<u8>,
        flushed: Vec<u8>,
        flush_pending: bool,
        reply_after_flush: Vec<u8>,
    }

    impl BufferedReplyIo {
        fn new(initial: &[u8], reply_after_flush: &[u8]) -> Self {
            Self {
                read_buf: initial.to_vec(),
                read_off: 0,
                staged: Vec::new(),
                flushed: Vec::new(),
                flush_pending: true,
                reply_after_flush: reply_after_flush.to_vec(),
            }
        }
    }

    struct SharedBufferedIo(Arc<Mutex<BufferedReplyIo>>);

    impl AsyncRead for SharedBufferedIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let mut inner = lock(&self.0);
            let rem = &inner.read_buf[inner.read_off..];
            if rem.is_empty() {
                return Poll::Pending;
            }
            let take = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..take]);
            inner.read_off += take;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for SharedBufferedIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            lock(&self.0).staged.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut inner = lock(&self.0);
            if inner.flush_pending {
                return Poll::Pending;
            }
            let staged = std::mem::take(&mut inner.staged);
            inner.flushed.extend_from_slice(&staged);
            if !inner.flushed.is_empty() && !inner.reply_after_flush.is_empty() {
                let next = std::mem::take(&mut inner.reply_after_flush);
                inner.read_buf.extend_from_slice(&next);
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Stream for SharedBufferedIo {
        concord_common::stream_policy!(own: into_split;
            default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
                tcp, peer_addr, needs_handshake, direct, into_tcp);

        fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
            (
                Box::new(SharedBufferedIo(self.0.clone())),
                Box::new(SharedBufferedIo(self.0)),
            )
        }
    }

    /// Consumes a handshake server message with no decoded plaintext and emits a reply.
    struct HandshakeOnly {
        handshaking: bool,
    }

    impl Layer for HandshakeOnly {
        fn encode(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
            out.extend_from_slice(data);
            Ok(())
        }

        fn decode(
            &mut self,
            input: &mut BytesMut,
            decoded: &mut BytesMut,
            reply: &mut Vec<u8>,
        ) -> io::Result<()> {
            if self.handshaking {
                let _ = input.split();
                reply.extend_from_slice(b"FINISHED");
                self.handshaking = false;
                return Ok(());
            }
            decoded.extend_from_slice(&input.split());
            Ok(())
        }

        fn handshaking(&self) -> bool {
            self.handshaking
        }

        fn split(self) -> (BoxLayer, BoxLayer) {
            (
                Box::new(HandshakeOnly { handshaking: false }),
                Box::new(HandshakeOnly { handshaking: false }),
            )
        }
    }

    #[test]
    fn handshake_reply_flushes_inner_stream_before_waiting_for_next_input_on_both_shapes() {
        let mut cx = Context::from_waker(Waker::noop());
        for split in [false, true] {
            let state = Arc::new(Mutex::new(BufferedReplyIo::new(b"SH", b"DATA")));
            let stream = CodecStream::new(
                SharedBufferedIo(state.clone()),
                HandshakeOnly { handshaking: true },
            );
            let mut read: BoxRead = if split {
                Box::new(stream).into_split().0
            } else {
                Box::new(stream)
            };
            let mut dst = [0u8; 4];
            let mut rb = ReadBuf::new(&mut dst);
            // Reads "SH", writes "FINISHED" into staged buffer, then blocks on inner poll_flush.
            assert!(Pin::new(&mut read).poll_read(&mut cx, &mut rb).is_pending());
            assert_eq!(lock(&state).staged, b"FINISHED", "split={split}");
            assert!(lock(&state).flushed.is_empty(), "split={split}");

            // Unblocking inner poll_flush delivers "FINISHED" and lets peer's "DATA" arrive.
            lock(&state).flush_pending = false;
            assert!(matches!(
                Pin::new(&mut read).poll_read(&mut cx, &mut rb),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(lock(&state).flushed, b"FINISHED", "split={split}");
            assert_eq!(rb.filled(), b"DATA", "split={split}");
        }
    }

    #[test]
    fn read_proceeds_while_normal_upload_is_backpressured_on_both_shapes() {
        struct BlockedWriteIo {
            read_ready: Vec<u8>,
            write_open: bool,
            written: Vec<u8>,
        }

        struct Handle(Arc<Mutex<BlockedWriteIo>>);

        impl AsyncRead for Handle {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let mut inner = lock(&self.0);
                if inner.read_ready.is_empty() {
                    return Poll::Pending;
                }
                let take = inner.read_ready.len().min(buf.remaining());
                buf.put_slice(&inner.read_ready[..take]);
                inner.read_ready.drain(..take);
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for Handle {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let mut inner = lock(&self.0);
                if !inner.write_open {
                    return Poll::Pending;
                }
                inner.written.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl Stream for Handle {
            concord_common::stream_policy!(own: into_split;
                default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
                    tcp, peer_addr, needs_handshake, direct, into_tcp);

            fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
                (Box::new(Handle(self.0.clone())), Box::new(Handle(self.0)))
            }
        }

        /// Stays in `handshaking = true` without emitting any decode reply so `Shared` stays active.
        struct QuietHandshake;
        impl Layer for QuietHandshake {
            fn encode(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
                out.extend_from_slice(data);
                Ok(())
            }
            fn decode(
                &mut self,
                input: &mut BytesMut,
                decoded: &mut BytesMut,
                _reply: &mut Vec<u8>,
            ) -> io::Result<()> {
                decoded.extend_from_slice(&input.split());
                Ok(())
            }
            fn handshaking(&self) -> bool {
                true
            }
            fn split(self) -> (BoxLayer, BoxLayer) {
                (Box::new(QuietHandshake), Box::new(QuietHandshake))
            }
        }

        let mut cx = Context::from_waker(Waker::noop());
        for split in [false, true] {
            let state = Arc::new(Mutex::new(BlockedWriteIo {
                read_ready: b"DOWN".to_vec(),
                write_open: false,
                written: Vec::new(),
            }));
            let stream = CodecStream::new(Handle(state.clone()), QuietHandshake);
            let mut dst = [0u8; 4];
            let mut rb = ReadBuf::new(&mut dst);
            if split {
                let (mut read, mut write) = Box::new(stream).into_split();
                // Upload is accepted into PendingOut, then inner poll_write returns Pending.
                assert_eq!(
                    Pin::new(&mut write)
                        .poll_write(&mut cx, b"UP")
                        .map(|r| r.unwrap()),
                    Poll::Ready(2)
                );
                assert!(lock(&state).written.is_empty());
                // Read must still succeed immediately instead of blocking on normal upload drain.
                assert!(matches!(
                    Pin::new(&mut read).poll_read(&mut cx, &mut rb),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(rb.filled(), b"DOWN");
                lock(&state).write_open = true;
                assert!(matches!(
                    Pin::new(&mut write).poll_flush(&mut cx),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(lock(&state).written, b"UP");
            } else {
                let mut stream = stream;
                assert_eq!(
                    Pin::new(&mut stream)
                        .poll_write(&mut cx, b"UP")
                        .map(|r| r.unwrap()),
                    Poll::Ready(2)
                );
                assert!(lock(&state).written.is_empty());
                assert!(matches!(
                    Pin::new(&mut stream).poll_read(&mut cx, &mut rb),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(rb.filled(), b"DOWN");
                lock(&state).write_open = true;
                assert!(matches!(
                    Pin::new(&mut stream).poll_flush(&mut cx),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(lock(&state).written, b"UP");
            }
        }
    }

    #[test]
    fn dropping_both_halves_releases_writer_even_when_inner_retains_waker() {
        struct RetainingWriter {
            saved_waker: Arc<Mutex<Option<Waker>>>,
            dropped: Arc<AtomicBool>,
        }

        impl Drop for RetainingWriter {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::Release);
            }
        }

        impl AsyncWrite for RetainingWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                *lock(&self.saved_waker) = Some(cx.waker().clone());
                Poll::Pending
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                *lock(&self.saved_waker) = Some(cx.waker().clone());
                Poll::Pending
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        struct MockRead {
            data: Vec<u8>,
        }

        impl AsyncRead for MockRead {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.data.is_empty() {
                    return Poll::Pending;
                }
                let take = self.data.len().min(buf.remaining());
                buf.put_slice(&self.data[..take]);
                self.data.drain(..take);
                Poll::Ready(Ok(()))
            }
        }

        struct SplitPair {
            read: MockRead,
            write: RetainingWriter,
        }

        impl AsyncRead for SplitPair {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().read).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for SplitPair {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Pin::new(&mut self.get_mut().write).poll_write(cx, buf)
            }

            fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().write).poll_flush(cx)
            }

            fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
            }
        }

        impl Stream for SplitPair {
            concord_common::stream_policy!(own: into_split;
                default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
                    tcp, peer_addr, needs_handshake, direct, into_tcp);

            fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
                let SplitPair { read, write } = *self;
                (Box::new(read), Box::new(write))
            }
        }

        let saved_waker = Arc::new(Mutex::new(None));
        let writer_dropped = Arc::new(AtomicBool::new(false));
        let stream = CodecStream::new(
            SplitPair {
                read: MockRead {
                    data: b"SH".to_vec(),
                },
                write: RetainingWriter {
                    saved_waker: saved_waker.clone(),
                    dropped: writer_dropped.clone(),
                },
            },
            HandshakeOnly { handshaking: true },
        );
        let (mut read, write) = Box::new(stream).into_split();
        let mut cx = Context::from_waker(Waker::noop());
        let mut dst = [0u8; 4];
        let mut rb = ReadBuf::new(&mut dst);
        // Triggers decode reply -> inner writer saves the fan-out waker and returns Pending.
        assert!(Pin::new(&mut read).poll_read(&mut cx, &mut rb).is_pending());
        assert!(
            lock(&saved_waker).is_some(),
            "inner writer should retain the waker"
        );
        assert!(!writer_dropped.load(Ordering::Acquire));

        // Dropping both halves must release the inner writer even while the saved waker is held.
        drop(read);
        drop(write);
        assert!(
            writer_dropped.load(Ordering::Acquire),
            "inner writer must be dropped when both SSR halves drop, even if its waker is retained"
        );
        // Keep saved_waker alive past the assertion to prove it holds no reference to Shared.
        assert!(lock(&saved_waker).is_some());
    }

    #[test]
    fn upload_during_pending_reply_flush_does_not_block_reader_behind_inner_buffer() {
        /// Simulates a buffered inner writer (like `Outgoing`): accepts any `poll_write`
        /// immediately, and `poll_flush` succeeds only while `staged.len() <= max_flush_bytes`.
        struct CappedFlushIo {
            read_buf: Vec<u8>,
            staged: Vec<u8>,
            flushed: Vec<u8>,
            flush_limit: usize,
        }

        struct Handle(Arc<Mutex<CappedFlushIo>>);

        impl AsyncRead for Handle {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let mut inner = lock(&self.0);
                if inner.read_buf.is_empty() {
                    return Poll::Pending;
                }
                let take = inner.read_buf.len().min(buf.remaining());
                buf.put_slice(&inner.read_buf[..take]);
                inner.read_buf.drain(..take);
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for Handle {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                lock(&self.0).staged.extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                let mut inner = lock(&self.0);
                if inner.staged.len() > inner.flush_limit {
                    return Poll::Pending;
                }
                let staged = std::mem::take(&mut inner.staged);
                inner.flushed.extend_from_slice(&staged);
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl Stream for Handle {
            concord_common::stream_policy!(own: into_split;
                default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer,
                    tcp, peer_addr, needs_handshake, direct, into_tcp);

            fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
                (Box::new(Handle(self.0.clone())), Box::new(Handle(self.0)))
            }
        }

        let mut cx = Context::from_waker(Waker::noop());
        for split in [false, true] {
            // Initially flush_limit = 0 so reply "FINISHED" (8 bytes) is accepted by inner
            // poll_write but its poll_flush returns Pending.
            let state = Arc::new(Mutex::new(CappedFlushIo {
                read_buf: b"SH".to_vec(),
                staged: Vec::new(),
                flushed: Vec::new(),
                flush_limit: 0,
            }));
            let stream =
                CodecStream::new(Handle(state.clone()), HandshakeOnly { handshaking: true });
            let mut dst = [0u8; 4];
            let mut rb = ReadBuf::new(&mut dst);

            if split {
                let (mut read, mut write) = Box::new(stream).into_split();
                assert!(Pin::new(&mut read).poll_read(&mut cx, &mut rb).is_pending());
                assert_eq!(lock(&state).staged, b"FINISHED");

                // Attempt upload U while reply R is still Flushing: U must NOT be handed to inner.
                assert!(
                    Pin::new(&mut write)
                        .poll_write(&mut cx, b"UPLOAD-BIG")
                        .is_pending()
                );
                assert_eq!(lock(&state).staged, b"FINISHED");

                // Now R (8 bytes) is flushable, U (10 bytes) would exceed flush_limit = 8,
                // and downlink "DATA" is ready. Reader must finish flushing R and read "DATA".
                {
                    let mut g = lock(&state);
                    g.flush_limit = 8;
                    g.read_buf.extend_from_slice(b"DATA");
                }
                assert!(matches!(
                    Pin::new(&mut read).poll_read(&mut cx, &mut rb),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(lock(&state).flushed, b"FINISHED");
                assert_eq!(rb.filled(), b"DATA");
            } else {
                let mut stream = stream;
                assert!(
                    Pin::new(&mut stream)
                        .poll_read(&mut cx, &mut rb)
                        .is_pending()
                );
                assert_eq!(lock(&state).staged, b"FINISHED");

                assert!(
                    Pin::new(&mut stream)
                        .poll_write(&mut cx, b"UPLOAD-BIG")
                        .is_pending()
                );
                assert_eq!(lock(&state).staged, b"FINISHED");

                {
                    let mut g = lock(&state);
                    g.flush_limit = 8;
                    g.read_buf.extend_from_slice(b"DATA");
                }
                assert!(matches!(
                    Pin::new(&mut stream).poll_read(&mut cx, &mut rb),
                    Poll::Ready(Ok(()))
                ));
                assert_eq!(lock(&state).flushed, b"FINISHED");
                assert_eq!(rb.filled(), b"DATA");
            }
        }
    }
}
