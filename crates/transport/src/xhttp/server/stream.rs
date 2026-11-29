use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use concord_common::Stream;
use concord_common::sync::lock;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::super::{BoxRead, BoxWrite};

struct DropHook(Mutex<Option<Box<dyn FnOnce() + Send>>>);

impl Drop for DropHook {
    fn drop(&mut self) {
        if let Some(f) = lock(&self.0).take() {
            f();
        }
    }
}

struct Half<T> {
    io: T,
    _hook: Arc<DropHook>,
}

impl<T: AsyncRead + Unpin> AsyncRead for Half<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Half<T> {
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

pub(crate) struct XhttpServerStream {
    reader: BoxRead,
    writer: BoxWrite,
    hook: Arc<DropHook>,
}

impl XhttpServerStream {
    pub(crate) fn new(
        reader: BoxRead,
        writer: BoxWrite,
        on_drop: impl FnOnce() + Send + 'static,
    ) -> Self {
        XhttpServerStream {
            reader,
            writer,
            hook: Arc::new(DropHook(Mutex::new(Some(Box::new(on_drop))))),
        }
    }
}

impl AsyncRead for XhttpServerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for XhttpServerStream {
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

impl Stream for XhttpServerStream {
    concord_common::stream_policy!(own: into_split;
        default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp);

    fn into_split(self: Box<Self>) -> (concord_common::BoxRead, concord_common::BoxWrite) {
        let XhttpServerStream {
            reader,
            writer,
            hook,
        } = *self;
        (
            Box::new(Half {
                io: reader,
                _hook: hook.clone(),
            }),
            Box::new(Half {
                io: writer,
                _hook: hook,
            }),
        )
    }
}
