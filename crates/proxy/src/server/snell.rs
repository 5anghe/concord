use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BytesMut};
use concord_common::serve::{InboundCx, Peer, ServeFuture, StreamService};
use concord_common::{Address, BoxStream, FlowMeta, InboundKind, Network, Stream};
use concord_config::listener::SnellServer;
use concord_transport::{ObfsMode, wrap_simple_obfs_server};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

use super::front::AuthFront;
use super::salt::SaltFilter;
use super::{ServerError, bounded, obfs_mode, packets, user};
use crate::snell::{
    CONNECT, CONNECT_V2, Chunk, Decode, Encode, MAX_CHUNK, Opener, PING, PONG, PROTOCOL,
    READ_CHUNK, REPLY_ERROR, REPLY_TUNNEL, Scheme, Sealer, SnellPackets, UDP, V6Mode, V6Opener,
    V6Profile, V6Sealer,
};
use crate::util::invalid_data;

const ERR_REMOTE_EOF: u8 = 0x65;

/// What a Snell listener keeps across reloads: its bounded AEAD salt replay filter.
#[derive(Default)]
pub(super) struct Kept(Arc<SaltFilter>);

enum CodecSpec {
    Legacy(Scheme),
    V6 {
        mode: V6Mode,
        profile: Option<Arc<V6Profile>>,
    },
}

pub(super) struct Snell {
    psk: Vec<u8>,
    codec: CodecSpec,
    udp: bool,
    simple_obfs: Option<ObfsMode>,
    front: Option<AuthFront>,
    salts: Arc<SaltFilter>,
}

pub(super) fn build(
    server: &SnellServer,
    kept: &Kept,
    front: Option<AuthFront>,
) -> Result<Arc<Snell>, ServerError> {
    let psk = server.psk.as_bytes().to_vec();
    let codec = match server.version {
        1 => CodecSpec::Legacy(Scheme::Chacha),
        2 | 3 => CodecSpec::Legacy(Scheme::Aes),
        4 | 5 => CodecSpec::Legacy(Scheme::V4),
        6 => {
            let mode =
                V6Mode::parse(&server.mode).map_err(|err| ServerError::Invalid(err.to_string()))?;
            let profile = (mode == V6Mode::Default).then(|| Arc::new(V6Profile::new(&psk)));
            CodecSpec::V6 { mode, profile }
        }
        other => {
            return Err(ServerError::Invalid(format!(
                "snell inbound version {other} is not supported"
            )));
        }
    };
    Ok(Arc::new(Snell {
        psk,
        codec,
        udp: server.udp,
        simple_obfs: server.simple_obfs.map(obfs_mode),
        front,
        salts: kept.0.clone(),
    }))
}

impl StreamService for Snell {
    fn serve(self: Arc<Self>, stream: TcpStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture {
        if let Some(front) = &self.front {
            let snell = self.clone();
            front.serve(stream, peer.src, cx, move |stream, signed, cx| {
                snell.serve_stream(stream, signed, peer, cx)
            });
            return Box::pin(async {});
        }
        Box::pin(async move {
            self.serve_stream(Box::new(stream), None, peer, cx).await;
        })
    }
}

impl Snell {
    async fn serve_stream(
        self: Arc<Self>,
        stream: BoxStream,
        signed: Option<Arc<str>>,
        peer: Peer,
        cx: Arc<InboundCx>,
    ) {
        let stream = match self.simple_obfs {
            Some(mode) => wrap_simple_obfs_server(stream, mode),
            None => stream,
        };
        match &self.codec {
            CodecSpec::Legacy(scheme) => {
                let conn = SnellConn::new(
                    stream,
                    Sealer::new(*scheme, &self.psk),
                    Opener::new(*scheme, &self.psk),
                    self.salts.clone(),
                );
                self.serve_conn(conn, signed, peer, cx).await;
            }
            CodecSpec::V6 { mode, profile } => {
                let Ok(sealer) = V6Sealer::new(*mode, &self.psk, profile.clone()) else {
                    return;
                };
                let conn = SnellConn::new(
                    stream,
                    sealer,
                    V6Opener::new(*mode, &self.psk, profile.clone()),
                    self.salts.clone(),
                );
                self.serve_conn(conn, signed, peer, cx).await;
            }
        }
    }

    async fn serve_conn<E: Encode, D: Decode>(
        self: Arc<Self>,
        mut conn: SnellConn<E, D>,
        signed: Option<Arc<str>>,
        peer: Peer,
        cx: Arc<InboundCx>,
    ) {
        let Some(first) = bounded(async { conn.read_request().await.ok().flatten() }).await else {
            return;
        };
        cx.tasks
            .spawn(self.run_requests(conn, first, signed, peer, cx.clone()));
    }

    async fn run_requests<E: Encode, D: Decode>(
        self: Arc<Self>,
        mut conn: SnellConn<E, D>,
        mut req: Request,
        signed: Option<Arc<str>>,
        peer: Peer,
        cx: Arc<InboundCx>,
    ) {
        loop {
            match req {
                Request::Ping => {
                    let _ = conn.write_plain(&[PONG]).await;
                    return;
                }
                Request::Udp { client_id } => {
                    if !self.udp {
                        return;
                    }
                    if conn.write_plain(&[REPLY_TUNNEL]).await.is_err() {
                        return;
                    }
                    let inbound = cx.inbound(InboundKind::Snell, peer.local, client_id.or(signed));
                    let session = Arc::new(conn.into_packets(&cx.tasks));
                    packets::serve_session(session, inbound.over_tcp(), peer.src, cx).await;
                    return;
                }
                Request::Tcp {
                    dst,
                    client_id,
                    reuse,
                } => {
                    let inbound =
                        cx.inbound(InboundKind::Snell, peer.local, client_id.or(signed.clone()));
                    let (tx, rx) = oneshot::channel();
                    let flow = SnellFlowStream::new(conn, reuse, tx);
                    cx.handler.handle_tcp(
                        FlowMeta {
                            network: Network::Tcp,
                            inbound,
                            src: peer.src,
                            dst,
                            dscp: 0,
                        },
                        Box::new(flow),
                    );
                    let Ok(done) = rx.await else {
                        return;
                    };
                    conn = done.conn;
                    if done.failed {
                        return;
                    }
                    if !done.reply_written {
                        if conn
                            .write_error(ERR_REMOTE_EOF, "Remote EOF")
                            .await
                            .is_err()
                        {
                            return;
                        }
                    } else if reuse && !done.zero_sent && conn.write_zero().await.is_err() {
                        return;
                    }
                    if !reuse || !done.peer_zero {
                        return;
                    }
                }
            }
            match conn.read_next_request().await {
                Ok(Some(next)) => req = next,
                Ok(None) | Err(_) => return,
            }
        }
    }
}

enum Request {
    Ping,
    Tcp {
        dst: Address,
        client_id: Option<Arc<str>>,
        reuse: bool,
    },
    Udp {
        client_id: Option<Arc<str>>,
    },
}

struct SnellConn<E, D> {
    io: BoxStream,
    sealer: E,
    opener: D,
    input: BytesMut,
    plain: BytesMut,
    salt_checked: bool,
    salts: Arc<SaltFilter>,
}

impl<E: Encode, D: Decode> SnellConn<E, D> {
    fn new(io: BoxStream, sealer: E, opener: D, salts: Arc<SaltFilter>) -> Self {
        SnellConn {
            io,
            sealer,
            opener,
            input: BytesMut::new(),
            plain: BytesMut::new(),
            salt_checked: false,
            salts,
        }
    }

    fn into_packets(self, tasks: &concord_common::Tasks) -> SnellPackets<E, D> {
        SnellPackets::server(
            self.io,
            self.sealer,
            self.opener,
            self.input,
            self.plain,
            tasks,
        )
    }

    fn check_salt(&mut self) -> io::Result<()> {
        if self.salt_checked {
            return Ok(());
        }
        self.salt_checked = true;
        if let Some(salt) = self.opener.salt()
            && !self.salts.record(&salt)
        {
            return Err(invalid_data("replayed snell salt"));
        }
        Ok(())
    }

    async fn fill_plain(&mut self) -> io::Result<bool> {
        loop {
            if !self.plain.is_empty() {
                return Ok(true);
            }
            match self.opener.open(&mut self.input, &mut self.plain)? {
                Some(Chunk::Data) => {
                    self.check_salt()?;
                    continue;
                }
                Some(Chunk::Zero) => {
                    self.check_salt()?;
                    return Ok(false);
                }
                None => {}
            }
            let cap = if self.salt_checked {
                READ_CHUNK
            } else {
                self.opener.wanted(self.input.len()).min(READ_CHUNK)
            };
            let mut buf = [0u8; READ_CHUNK];
            let slice = if cap < buf.len() {
                buf.split_at_mut(cap).0
            } else {
                &mut buf[..]
            };
            let n = self.io.read(slice).await?;
            if n == 0 {
                if self.input.is_empty() && self.opener.at_chunk_boundary() {
                    return Ok(false);
                }
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.input
                .extend_from_slice(slice.get(..n).unwrap_or_default());
        }
    }

    async fn read_byte_opt(&mut self) -> io::Result<Option<u8>> {
        if !self.fill_plain().await? {
            return Ok(None);
        }
        let byte = self.plain.first().copied().unwrap_or(0);
        self.plain.advance(1);
        Ok(Some(byte))
    }

    async fn read_exact(&mut self, mut dst: &mut [u8]) -> io::Result<()> {
        while !dst.is_empty() {
            if !self.fill_plain().await? {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let take = self.plain.len().min(dst.len());
            if let (Some(src), Some(out)) = (self.plain.get(..take), dst.get_mut(..take)) {
                out.copy_from_slice(src);
            }
            self.plain.advance(take);
            dst = dst.get_mut(take..).unwrap_or_default();
        }
        Ok(())
    }

    async fn read_u8(&mut self) -> io::Result<u8> {
        let mut byte = [0u8; 1];
        self.read_exact(&mut byte).await?;
        Ok(byte[0])
    }

    async fn read_request(&mut self) -> io::Result<Option<Request>> {
        let Some(version) = self.read_byte_opt().await? else {
            return Ok(None);
        };
        self.read_request_after_version(version).await.map(Some)
    }

    /// Waits without timeout for the first byte of the next reused request, then bounds
    /// the remainder of the header with [`HANDSHAKE_TIMEOUT`].
    async fn read_next_request(&mut self) -> io::Result<Option<Request>> {
        let Some(version) = self.read_byte_opt().await? else {
            return Ok(None);
        };
        bounded(async { self.read_request_after_version(version).await.ok() })
            .await
            .map(Some)
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "snell request timeout"))
    }

    async fn read_request_after_version(&mut self, version: u8) -> io::Result<Request> {
        if version != PROTOCOL {
            return Err(invalid_data("snell invalid protocol version"));
        }
        let command = self.read_u8().await?;
        if command == PING {
            return Ok(Request::Ping);
        }
        let id_len = usize::from(self.read_u8().await?);
        let client_id = if id_len == 0 {
            None
        } else {
            let mut id = vec![0u8; id_len];
            self.read_exact(&mut id).await?;
            user(&String::from_utf8_lossy(&id))
        };
        match command {
            CONNECT | CONNECT_V2 => {
                let host_len = usize::from(self.read_u8().await?);
                if host_len == 0 {
                    return Err(invalid_data("snell connect host is empty"));
                }
                let mut host_bytes = vec![0u8; host_len];
                self.read_exact(&mut host_bytes).await?;
                let mut port_bytes = [0u8; 2];
                self.read_exact(&mut port_bytes).await?;
                let port = u16::from_be_bytes(port_bytes);
                let host = String::from_utf8_lossy(&host_bytes);
                let dst = match host.parse::<IpAddr>() {
                    Ok(ip) => Address::Socket(SocketAddr::new(ip.to_canonical(), port)),
                    Err(_) => Address::new(host.as_ref(), port),
                };
                Ok(Request::Tcp {
                    dst,
                    client_id,
                    reuse: command == CONNECT_V2,
                })
            }
            UDP => Ok(Request::Udp { client_id }),
            _ => Err(invalid_data("snell unknown command")),
        }
    }

    async fn write_plain(&mut self, data: &[u8]) -> io::Result<()> {
        let mut out = Vec::new();
        self.sealer.seal_stream(&mut out, data)?;
        self.io.write_all(&out).await?;
        self.io.flush().await
    }

    async fn write_zero(&mut self) -> io::Result<()> {
        let mut out = Vec::new();
        self.sealer.seal_zero(&mut out)?;
        self.io.write_all(&out).await?;
        self.io.flush().await
    }

    async fn write_error(&mut self, code: u8, message: &str) -> io::Result<()> {
        self.write_plain(&error_frame(code, message)).await
    }
}

fn error_frame(code: u8, message: &str) -> Vec<u8> {
    let msg = message.as_bytes();
    let len = msg.len().min(255);
    let mut plain = Vec::with_capacity(3 + len);
    plain.push(REPLY_ERROR);
    plain.push(code);
    plain.push(len as u8);
    plain.extend_from_slice(msg.get(..len).unwrap_or_default());
    plain
}

struct FlowDone<E, D> {
    conn: SnellConn<E, D>,
    reply_written: bool,
    zero_sent: bool,
    peer_zero: bool,
    failed: bool,
}

struct SnellFlowStream<E, D> {
    conn: Option<SnellConn<E, D>>,
    reuse: bool,
    reply_written: bool,
    zero_sent: bool,
    peer_zero: bool,
    failed: bool,
    out: Vec<u8>,
    sent: usize,
    return_tx: Option<oneshot::Sender<FlowDone<E, D>>>,
}

impl<E, D> SnellFlowStream<E, D> {
    fn new(conn: SnellConn<E, D>, reuse: bool, return_tx: oneshot::Sender<FlowDone<E, D>>) -> Self {
        SnellFlowStream {
            conn: Some(conn),
            reuse,
            reply_written: false,
            zero_sent: false,
            peer_zero: false,
            failed: false,
            out: Vec::new(),
            sent: 0,
            return_tx: Some(return_tx),
        }
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(conn) = self.conn.as_mut() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        while let Some(rest) = self.out.get(self.sent..).filter(|rest| !rest.is_empty()) {
            let n = match ready!(Pin::new(&mut conn.io).poll_write(cx, rest)) {
                Ok(n) => n,
                Err(err) => {
                    self.failed = true;
                    return Poll::Ready(Err(err));
                }
            };
            if n == 0 {
                self.failed = true;
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
        }
        self.out.clear();
        self.sent = 0;
        Poll::Ready(Ok(()))
    }
}

impl<E, D> Drop for SnellFlowStream<E, D> {
    fn drop(&mut self) {
        if let (Some(conn), Some(tx)) = (self.conn.take(), self.return_tx.take()) {
            let _ = tx.send(FlowDone {
                conn,
                reply_written: self.reply_written,
                zero_sent: self.zero_sent,
                peer_zero: self.peer_zero,
                failed: self.failed || !self.out.is_empty(),
            });
        }
    }
}

impl<E: Encode, D: Decode> AsyncRead for SnellFlowStream<E, D> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.peer_zero {
            return Poll::Ready(Ok(()));
        }
        let Some(conn) = this.conn.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        loop {
            if !conn.plain.is_empty() {
                let take = conn.plain.len().min(buf.remaining());
                buf.put_slice(conn.plain.get(..take).unwrap_or_default());
                conn.plain.advance(take);
                return Poll::Ready(Ok(()));
            }
            match conn.opener.open(&mut conn.input, &mut conn.plain) {
                Ok(Some(Chunk::Data)) => continue,
                Ok(Some(Chunk::Zero)) => {
                    this.peer_zero = true;
                    return Poll::Ready(Ok(()));
                }
                Ok(None) => {}
                Err(err) => {
                    this.failed = true;
                    return Poll::Ready(Err(err));
                }
            }
            let mut chunk = [0u8; READ_CHUNK];
            let mut read = ReadBuf::new(&mut chunk);
            match ready!(Pin::new(&mut conn.io).poll_read(cx, &mut read)) {
                Ok(()) => {}
                Err(err) => {
                    this.failed = true;
                    return Poll::Ready(Err(err));
                }
            }
            if read.filled().is_empty() {
                if conn.input.is_empty() && conn.opener.at_chunk_boundary() {
                    return Poll::Ready(Ok(()));
                }
                this.failed = true;
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            conn.input.extend_from_slice(read.filled());
        }
    }
}

impl<E: Encode, D: Decode> AsyncWrite for SnellFlowStream<E, D> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        let take = data.len().min(4 * MAX_CHUNK);
        let slice = data.get(..take).unwrap_or_default();
        let Some(conn) = this.conn.as_mut() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let sealed = if !this.reply_written {
            let mut prefixed = Vec::with_capacity(1 + slice.len());
            prefixed.push(REPLY_TUNNEL);
            prefixed.extend_from_slice(slice);
            this.reply_written = true;
            conn.sealer.seal_stream(&mut this.out, &prefixed)
        } else {
            conn.sealer.seal_stream(&mut this.out, slice)
        };
        if let Err(err) = sealed {
            this.failed = true;
            return Poll::Ready(Err(err));
        }
        if let Poll::Ready(Err(err)) = this.drain(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        let Some(conn) = this.conn.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(&mut conn.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        if !this.reply_written {
            let Some(conn) = this.conn.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            let plain = error_frame(ERR_REMOTE_EOF, "Remote EOF");
            if let Err(err) = conn.sealer.seal_stream(&mut this.out, &plain) {
                this.failed = true;
                return Poll::Ready(Err(err));
            }
            this.reply_written = true;
        } else if this.reuse && !this.zero_sent {
            let Some(conn) = this.conn.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            if let Err(err) = conn.sealer.seal_zero(&mut this.out) {
                this.failed = true;
                return Poll::Ready(Err(err));
            }
            this.zero_sent = true;
        }
        ready!(this.drain(cx))?;
        let Some(conn) = this.conn.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        if this.reuse {
            Pin::new(&mut conn.io).poll_flush(cx)
        } else {
            Pin::new(&mut conn.io).poll_shutdown(cx)
        }
    }
}

impl<E: Encode, D: Decode> Stream for SnellFlowStream<E, D> {
    concord_common::stream_policy!(default: all);
}

#[cfg(test)]
#[path = "snell_tests.rs"]
mod tests;
