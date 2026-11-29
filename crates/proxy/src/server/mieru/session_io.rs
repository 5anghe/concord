use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use concord_common::{BoxRead, BoxWrite, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio_util::sync::PollSender;

use crate::mieru::underlay::Event;

pub(super) enum ServerOut {
    OpenResp { id: u32 },
    Data { id: u32, data: Vec<u8> },
    Close { id: u32 },
    CloseAck { id: u32 },
}

pub(super) trait ServerSink: Send + Sync {
    fn sender(&self) -> mpsc::Sender<ServerOut>;
    fn queue_close(&self, id: u32);
    fn forget(&self, id: u32);
}

struct Shared {
    id: u32,
    sink: Arc<dyn ServerSink>,
    closed: AtomicBool,
    ended: AtomicBool,
}

impl Shared {
    fn send_close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.sink.queue_close(self.id);
        }
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        if !*self.ended.get_mut() {
            self.send_close();
        }
        self.sink.forget(self.id);
    }
}

fn broken<T>(_: T) -> io::Error {
    io::ErrorKind::BrokenPipe.into()
}

struct ReadPart {
    shared: Arc<Shared>,
    events: mpsc::Receiver<Event>,
    pending: Bytes,
}

struct WritePart {
    shared: Arc<Shared>,
    sink: PollSender<ServerOut>,
    fragment: usize,
}

pub(super) struct ServerStream {
    read: ReadPart,
    write: WritePart,
}

impl ServerStream {
    pub(super) fn new(
        id: u32,
        sink: Arc<dyn ServerSink>,
        events: mpsc::Receiver<Event>,
        fragment: usize,
    ) -> Self {
        let sender = PollSender::new(sink.sender());
        let shared = Arc::new(Shared {
            id,
            sink,
            closed: AtomicBool::new(false),
            ended: AtomicBool::new(false),
        });
        ServerStream {
            read: ReadPart {
                shared: shared.clone(),
                events,
                pending: Bytes::new(),
            },
            write: WritePart {
                shared,
                sink: sender,
                fragment: fragment.max(1),
            },
        }
    }
}

impl AsyncRead for ReadPart {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.pending.is_empty() {
                let take = this.pending.len().min(out.remaining());
                out.put_slice(&this.pending.split_to(take));
                return Poll::Ready(Ok(()));
            }
            if this.shared.ended.load(Ordering::Acquire) {
                return Poll::Ready(Ok(()));
            }
            match ready!(this.events.poll_recv(cx)) {
                Some(Event::Data(bytes)) => this.pending = bytes,
                Some(Event::Closed) | None => {
                    this.shared.ended.store(true, Ordering::Release);
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for WritePart {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.shared.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(this.sink.poll_reserve(cx)).map_err(broken)?;
        let take = data.len().min(this.fragment);
        let body = data.get(..take).unwrap_or_default().to_vec();
        this.sink
            .send_item(ServerOut::Data {
                id: this.shared.id,
                data: body,
            })
            .map_err(broken)?;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shared.closed.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        if !this.shared.ended.load(Ordering::Acquire) {
            ready!(this.sink.poll_reserve(cx)).map_err(broken)?;
            let _ = this.sink.send_item(ServerOut::Close { id: this.shared.id });
        }
        this.shared.closed.store(true, Ordering::Release);
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for ServerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().read).poll_read(cx, out)
    }
}

impl AsyncWrite for ServerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().write).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().write).poll_shutdown(cx)
    }
}

impl Stream for ServerStream {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let ServerStream { read, write } = *self;
        (Box::new(read), Box::new(write))
    }
}
