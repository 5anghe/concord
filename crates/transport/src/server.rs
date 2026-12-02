//! The accepting ends of the HTTP carriers a profile's listeners serve, as mihomo's
//! listeners mount them on one HTTP server: a websocket upgrade at `ws-path`, gun streams
//! at the `grpc-service-name` path over HTTP/2, either with or without TLS beneath.

use std::future::Future;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use aws_lc_rs::digest;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use concord_common::serve::HANDSHAKE_TIMEOUT;
use concord_common::{BoxStream, PeekedStream, Tasks};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::watch;
use tokio::time::{Instant, Sleep, timeout, timeout_at};
use tokio_util::sync::CancellationToken;

use crate::gun::{gun_framed, service_path};
use crate::h2io::{H2Body, Incoming};
use crate::http1::HeadReader;
use crate::ws::WsStream;
use crate::xhttp::XhttpServer;
use crate::xhttp::server::h1::serve_h1;
use crate::xhttp::server::h2::{decode_h2_path, handle_h2_request};

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const SETTINGS_FRAME: u8 = 0x4;

/// Go's `firstSettingsTimeout` (`net/http/internal/http2/server.go:59`): how long the
/// client's SETTINGS may trail its preface.
pub(crate) const FIRST_SETTINGS: Duration = Duration::from_secs(2);
/// mihomo's `http.Server{IdleTimeout}` for these carriers (`listener/sing_vmess/server.go:96`,
/// `listener/sing_vless/server.go:86`, `listener/trojan/server.go:82`), which Go's HTTP/2
/// server runs from the last stream's close (`server.go:804-806`, `:1590-1595`).
pub const IDLE: Duration = Duration::from_secs(30);
/// Go's `defaultMaxStreams` (`server.go:61`), the SETTINGS a Go server advertises.
const MAX_STREAMS: u32 = 250;
/// The HTTP/2 server receive buffers of metacubex/http `v0.1.8`, which mihomo's gun and ws
/// servers run on, per connection and per stream (`http2/config.go:104`, `:109`): what a
/// client may send that the server has not read. The client's larger windows
/// (`h2io::STREAM_WINDOW`, `h2io::CONN_WINDOW`) would let one user park a gigabyte.
const CONN_WINDOW: u32 = 1 << 20;
const STREAM_WINDOW: u32 = 1 << 20;
/// metacubex/http `v0.1.8`'s `DefaultMaxHeaderBytes` and the 4096 bytes past it its
/// `http.Server` reads before refusing a request head (`server.go:896`, `:905-906`).
pub(crate) const MAX_REQUEST_HEAD: usize = (1 << 20) + 4096;
/// Go's `goAwayTimeout` (`server.go:1345`): how long a connection told to go away lingers.
pub(crate) const GOAWAY_GRACE: Duration = Duration::from_secs(1);

#[derive(Clone, Default)]
pub struct HttpCarriers {
    pub ws_path: Option<String>,
    pub grpc_service_name: Option<String>,
    pub xhttp: Option<Arc<XhttpServer>>,
}

impl HttpCarriers {
    pub fn is_empty(&self) -> bool {
        self.ws_path.is_none() && self.grpc_service_name.is_none() && self.xhttp.is_none()
    }

    /// What TLS offers in ALPN for these carriers, as mihomo sets `NextProtos`.
    pub fn alpn(&self) -> Vec<Vec<u8>> {
        let mut alpn = Vec::new();
        if self.grpc_service_name.is_some() || self.xhttp.is_some() {
            alpn.push(b"h2".to_vec());
        }
        if self.ws_path.is_some() || self.xhttp.is_some() {
            alpn.push(b"http/1.1".to_vec());
        }
        alpn
    }
}

/// Callback invoked by the inner protocol once its own header authentication succeeds, so
/// stateful carriers (xhttp) can release per-listener pre-auth budget immediately.
#[derive(Clone, Default)]
pub struct AuthHandle(Option<Arc<dyn Fn() + Send + Sync>>);

impl AuthHandle {
    pub fn noop() -> Self {
        AuthHandle(None)
    }

    pub(crate) fn from_fn(f: impl Fn() + Send + Sync + 'static) -> Self {
        AuthHandle(Some(Arc::new(f)))
    }

    pub fn mark_authenticated(&self) {
        if let Some(f) = &self.0 {
            f();
        }
    }
}

pub type OnStream = Arc<dyn Fn(BoxStream, AuthHandle) + Send + Sync>;

/// Serves the carriers on one accepted connection. A websocket hands its one stream to
/// `on_stream` before this returns; an HTTP/2 or xhttp HTTP/1.1 connection runs on
/// `tasks` and hands on a stream for each tunnel request.
pub async fn accept(
    mut stream: BoxStream,
    carriers: &HttpCarriers,
    tasks: &Tasks,
    on_stream: OnStream,
) -> io::Result<()> {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let mut head = vec![0u8; H2_PREFACE.len()];
    let mut have = 0;
    timeout_at(deadline, async {
        while have < head.len() {
            let n = stream
                .read(head.get_mut(have..).unwrap_or_default())
                .await?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            have += n;
            if head.get(..have) != H2_PREFACE.get(..have) {
                break;
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "carrier handshake timed out"))??;
    head.truncate(have);
    if head.as_slice() == H2_PREFACE {
        if carriers.grpc_service_name.is_none() && carriers.xhttp.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/2 is not served",
            ));
        }
        let settings_deadline = deadline.min(Instant::now() + FIRST_SETTINGS);
        first_settings(&mut stream, &mut head, settings_deadline).await?;
        let stream: BoxStream = Box::new(PeekedStream::new(head, stream));
        let grpc_path = carriers.grpc_service_name.as_deref().map(service_path);
        tasks.spawn(serve_h2(
            stream,
            grpc_path,
            carriers.xhttp.clone(),
            tasks.clone(),
            on_stream,
            settings_deadline,
        ));
        return Ok(());
    }
    let mut stream: BoxStream = Box::new(PeekedStream::new(head, stream));
    if let Some(xhttp) = carriers.xhttp.clone() {
        let mut reader = HeadReader::with_limit(MAX_REQUEST_HEAD);
        let first_head = timeout_at(deadline, reader.read_head(&mut stream))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "HTTP/1 request head timed out")
            })??;
        let rest = reader.into_rest();
        tasks.spawn(serve_h1(
            stream,
            first_head,
            rest,
            xhttp,
            carriers.ws_path.clone(),
            tasks.clone(),
            on_stream,
            deadline,
        ));
        return Ok(());
    }
    match &carriers.ws_path {
        Some(path) => {
            let upgraded = timeout_at(deadline, upgrade(stream, path))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "websocket upgrade timed out")
                })??;
            on_stream(upgraded, AuthHandle::noop());
            Ok(())
        }
        None => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP/1 is not served",
        )),
    }
}

struct RequestHead<'a> {
    path: &'a str,
    headers: Vec<(&'a str, &'a str)>,
}

impl<'a> RequestHead<'a> {
    fn parse(text: &'a str) -> io::Result<Self> {
        let mut lines = text.split("\r\n");
        let line = lines.next().unwrap_or_default();
        let mut parts = line.split(' ');
        let (_method, target) = (parts.next(), parts.next().unwrap_or_default());
        let path = target.split(['?', '#']).next().unwrap_or_default();
        if !path.starts_with('/') {
            return Err(invalid("not an HTTP request"));
        }
        let headers = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(key, value)| (key.trim(), value.trim()))
            .collect();
        Ok(RequestHead { path, headers })
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

/// Go's `ServeMux`: a pattern ending in `/` takes the paths under it, any other only itself.
fn path_matches(pattern: &str, path: &str) -> bool {
    if pattern.ends_with('/') {
        path.starts_with(pattern)
    } else {
        path == pattern
    }
}

/// mihomo's `StreamUpgradedWebsocketConn`: any request at the path is upgraded; one
/// without `Sec-WebSocket-Key` is v2ray's HTTP upgrade and carries raw bytes after, and
/// `Sec-WebSocket-Protocol` may carry the first bytes as Xray's early data.
async fn upgrade(mut stream: BoxStream, pattern: &str) -> io::Result<BoxStream> {
    let mut reader = HeadReader::with_limit(MAX_REQUEST_HEAD);
    let raw = reader.read_head(&mut stream).await?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let head = RequestHead::parse(&text)?;
    let headers: Vec<(String, String)> = head
        .headers
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    upgrade_parsed(stream, head.path, &headers, reader.into_rest(), pattern).await
}

pub(crate) async fn write_all_timed<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
) -> io::Result<()> {
    timeout(HANDSHAKE_TIMEOUT, async {
        writer.write_all(bytes).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http1 write timed out"))?
}

pub(crate) async fn upgrade_parsed(
    mut stream: BoxStream,
    path: &str,
    headers: &[(String, String)],
    rest: Vec<u8>,
    pattern: &str,
) -> io::Result<BoxStream> {
    if !path_matches(pattern, path) {
        let _ = write_all_timed(
            &mut stream,
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 19\r\nConnection: close\r\n\r\n404 page not found\n",
        )
        .await;
        return Err(invalid("no websocket at this path"));
    }
    let header = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };
    let key = header("Sec-WebSocket-Key").filter(|key| !key.is_empty());
    let mut response = String::from(
        "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n",
    );
    if let Some(key) = key {
        response.push_str(&format!("Sec-Websocket-Accept: {}\r\n", accept_key(key)));
    }
    response.push_str("\r\n");
    write_all_timed(&mut stream, response.as_bytes()).await?;
    let early = header("Sec-WebSocket-Protocol")
        .and_then(decode_early_data)
        .unwrap_or_default();
    let inner: BoxStream = if rest.is_empty() {
        stream
    } else {
        Box::new(PeekedStream::new(rest, stream))
    };
    let carried: BoxStream = if key.is_some() {
        Box::new(WsStream::new(inner, false))
    } else {
        inner
    };
    Ok(if early.is_empty() {
        carried
    } else {
        Box::new(PeekedStream::new(early, carried))
    })
}

fn accept_key(key: &str) -> String {
    let mut context = digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY);
    context.update(key.as_bytes());
    context.update(WS_GUID);
    STANDARD.encode(context.finish().as_ref())
}

fn decode_early_data(value: &str) -> Option<Vec<u8>> {
    let url_safe: String = value
        .chars()
        .filter(|c| *c != '=')
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect();
    URL_SAFE_NO_PAD.decode(url_safe).ok()
}

/// Reads the frame header after the preface, which must open a SETTINGS frame
/// (RFC 9113 §3.4), as Go refuses any other first frame (`server.go:1442-1446`).
async fn first_settings(
    stream: &mut BoxStream,
    head: &mut Vec<u8>,
    settings_deadline: Instant,
) -> io::Result<()> {
    let mut frame = [0u8; 9];
    timeout_at(settings_deadline, stream.read_exact(&mut frame))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no HTTP/2 SETTINGS"))??;
    let [.., kind, _, a, b, c, d] = frame;
    if kind != SETTINGS_FRAME || [a, b, c, d] != [0; 4] {
        return Err(invalid("the first HTTP/2 frame is not SETTINGS"));
    }
    head.extend_from_slice(&frame);
    Ok(())
}

pub(crate) fn server_builder() -> h2::server::Builder {
    let mut builder = h2::server::Builder::new();
    builder
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONN_WINDOW)
        .max_concurrent_streams(MAX_STREAMS)
        .max_header_list_size(u32::try_from(MAX_REQUEST_HEAD).unwrap_or(u32::MAX));
    builder
}

/// Resolves once no stream has been open for [`IDLE`].
pub(crate) async fn idle(open: &mut watch::Receiver<usize>) {
    loop {
        if *open.borrow_and_update() == 0 {
            if timeout(IDLE, open.changed()).await.is_err() {
                return;
            }
        } else {
            let _ = open.changed().await;
        }
    }
}

/// Bounds stalled writes on an HTTP/2 server transport: if `poll_write` or `poll_flush`
/// makes no forward progress for [`HANDSHAKE_TIMEOUT`], fail with `TimedOut` so `serve_h2`
/// tears down the connection and drops any queued response frames in `h2`'s send buffer.
struct WriteTimeoutStream {
    inner: BoxStream,
    stall: Option<Pin<Box<Sleep>>>,
}

impl WriteTimeoutStream {
    fn new(inner: BoxStream) -> Self {
        WriteTimeoutStream { inner, stall: None }
    }

    fn poll_stall(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let timer = self
            .stall
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(HANDSHAKE_TIMEOUT)));
        match timer.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "http2 write stalled",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
    fn finish_write(
        &mut self,
        cx: &mut Context<'_>,
        poll: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        match poll {
            Poll::Ready(res) => {
                self.stall = None;
                Poll::Ready(res)
            }
            Poll::Pending => match self.poll_stall(cx) {
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                _ => Poll::Pending,
            },
        }
    }
}

impl AsyncRead for WriteTimeoutStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for WriteTimeoutStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
        this.finish_write(cx, poll)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        this.finish_write(cx, poll)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(res) => {
                this.stall = None;
                Poll::Ready(res)
            }
            Poll::Pending => this.poll_stall(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

async fn serve_h2(
    stream: BoxStream,
    grpc_path: Option<String>,
    xhttp: Option<Arc<XhttpServer>>,
    tasks: Tasks,
    on_stream: OnStream,
    handshake_deadline: Instant,
) {
    let handshake = server_builder().handshake::<_, Bytes>(WriteTimeoutStream::new(stream));
    let Ok(Ok(mut connection)) = timeout_at(handshake_deadline, handshake).await else {
        return;
    };
    let (count, mut open) = watch::channel(0usize);
    let count = Arc::new(count);
    let conn_cancel = CancellationToken::new();
    let _cancel_guard = conn_cancel.clone().drop_guard();
    loop {
        let accepted = tokio::select! {
            accepted = connection.accept() => accepted,
            () = idle(&mut open) => break,
        };
        let Some(Ok((request, mut respond))) = accepted else {
            return;
        };
        if let Some(xhttp) = &xhttp {
            let take_xhttp = grpc_path.is_none()
                || decode_h2_path(&request).is_some_and(|p| xhttp.matches_path(&p));
            if take_xhttp {
                count.send_modify(|n| *n += 1);
                let closed = Arc::clone(&count);
                tasks.spawn(handle_h2_request(
                    request,
                    respond,
                    xhttp.clone(),
                    tasks.clone(),
                    on_stream.clone(),
                    conn_cancel.clone(),
                    move || closed.send_modify(|n| *n = n.saturating_sub(1)),
                ));
                continue;
            }
        }
        let (parts, body) = request.into_parts();
        let grpc = grpc_path.as_deref().is_some_and(|path| {
            parts.method == http::Method::POST
                && parts.uri.path() == path
                && parts
                    .headers
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|value| value.starts_with("application/grpc"))
        });
        if !grpc {
            if let Ok(response) = http::Response::builder().status(404).body(()) {
                let _ = respond.send_response(response, true);
            }
            continue;
        }
        let Ok(response) = http::Response::builder()
            .status(200)
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .header("te", "trailers")
            .body(())
        else {
            continue;
        };
        let Ok(send) = respond.send_response(response, false) else {
            continue;
        };
        count.send_modify(|n| *n += 1);
        let closed = Arc::clone(&count);
        let body = H2Body::new(send, Incoming::Body(body))
            .on_drop(move || closed.send_modify(|n| *n = n.saturating_sub(1)));
        on_stream(gun_framed(body), AuthHandle::noop());
    }
    connection.graceful_shutdown();
    let _ = timeout(
        GOAWAY_GRACE,
        std::future::poll_fn(|cx| connection.poll_closed(cx)),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_accept_key_is_rfc_6455s() {
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn paths_match_as_gos_serve_mux_does() {
        assert!(path_matches("/ws", "/ws"));
        assert!(!path_matches("/ws", "/ws/x"));
        assert!(path_matches("/ws/", "/ws/x"));
    }

    fn grpc(name: &str) -> HttpCarriers {
        HttpCarriers {
            ws_path: None,
            grpc_service_name: Some(name.to_owned()),
            xhttp: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_sends_only_the_preface_is_closed() {
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(H2_PREFACE).await.unwrap();
        let on_stream: OnStream = Arc::new(|_, _| panic!("no stream was opened"));
        let err = accept(
            Box::new(server),
            &grpc("g"),
            &Tasks::current(Default::default(), Default::default()),
            on_stream,
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn an_http2_connection_closes_once_no_stream_has_been_open_for_the_idle_timeout() {
        let (client, server) = tokio::io::duplex(1 << 16);
        let (streams, mut opened) = tokio::sync::mpsc::unbounded_channel();
        let on_stream: OnStream = Arc::new(move |stream, _| drop(streams.send(stream)));
        let tasks = Tasks::current(Default::default(), Default::default());
        let (mut requests, connection) = h2::client::handshake(client).await.unwrap();
        let driver = tokio::spawn(connection);
        accept(Box::new(server), &grpc("g"), &tasks, on_stream)
            .await
            .unwrap();
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri(format!("http://x{}", service_path("g")))
            .header(http::header::CONTENT_TYPE, "application/grpc")
            .body(())
            .unwrap();
        let (response, _upload) = requests.send_request(request, false).unwrap();
        assert_eq!(response.await.unwrap().status(), 200);
        let stream = opened.recv().await.unwrap();

        tokio::time::sleep(IDLE * 3).await;
        assert!(!driver.is_finished());
        drop(stream);
        let quiet = tokio::time::Instant::now();
        driver.await.unwrap().unwrap();
        assert!(quiet.elapsed() >= IDLE);
        assert!(quiet.elapsed() < IDLE + GOAWAY_GRACE * 2);
    }

    #[tokio::test]
    async fn an_upgrade_head_past_gos_limit_is_refused() {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let writer = tokio::spawn(async move {
            let filler = format!("X-Pad: {}\r\n", "a".repeat(1000));
            let _ = client.write_all(b"GET /ws HTTP/1.1\r\nHost: x\r\n").await;
            for _ in 0..MAX_REQUEST_HEAD / filler.len() + 1 {
                if client.write_all(filler.as_bytes()).await.is_err() {
                    break;
                }
            }
            client
        });
        let Err(err) = upgrade(Box::new(server), "/ws").await else {
            panic!("an oversized head was upgraded");
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        drop(writer.await.unwrap());
    }

    #[test]
    fn early_data_decodes_either_base64_alphabet() {
        assert_eq!(decode_early_data("aGk"), Some(b"hi".to_vec()));
        assert_eq!(decode_early_data("+/8="), Some(vec![0xfb, 0xff]));
    }

    #[tokio::test(start_paused = true)]
    async fn write_timeout_stream_forwards_vectored_writes_and_times_out_when_stalled() {
        struct VectoredStallStream {
            block: bool,
            vectored_calls: usize,
        }
        impl AsyncRead for VectoredStallStream {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for VectoredStallStream {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn is_write_vectored(&self) -> bool {
                true
            }
            fn poll_write_vectored(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                bufs: &[IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                let this = self.get_mut();
                this.vectored_calls += 1;
                if this.block {
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(bufs.iter().map(|b| b.len()).sum()))
                }
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        impl concord_common::Stream for VectoredStallStream {
            concord_common::stream_policy!(default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp, into_split);
        }

        let mut ok_stream = WriteTimeoutStream::new(Box::new(VectoredStallStream {
            block: false,
            vectored_calls: 0,
        }));
        assert!(ok_stream.is_write_vectored());
        let bufs = [IoSlice::new(b"head"), IoSlice::new(b"payload")];
        let written =
            std::future::poll_fn(|cx| Pin::new(&mut ok_stream).poll_write_vectored(cx, &bufs))
                .await
                .unwrap();
        assert_eq!(written, 11);

        let mut stalled = WriteTimeoutStream::new(Box::new(VectoredStallStream {
            block: true,
            vectored_calls: 0,
        }));
        assert!(stalled.is_write_vectored());
        let start = tokio::time::Instant::now();
        let err = std::future::poll_fn(|cx| Pin::new(&mut stalled).poll_write_vectored(cx, &bufs))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= HANDSHAKE_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn ws_accept_shares_a_single_handshake_deadline_across_preface_and_head() {
        let (mut client, server) = tokio::io::duplex(4096);
        let carriers = HttpCarriers {
            ws_path: Some("/ws".to_owned()),
            grpc_service_name: None,
            xhttp: None,
        };
        let on_stream: OnStream = Arc::new(|_, _| panic!("timed-out upgrade must not open stream"));
        let tasks = Tasks::current(Default::default(), Default::default());
        let start = tokio::time::Instant::now();
        let accept_task =
            tokio::spawn(
                async move { accept(Box::new(server), &carriers, &tasks, on_stream).await },
            );

        // Spend 10 s before sending the first non-H2 bytes, then stall the rest of the HTTP head.
        // With a single shared HANDSHAKE_TIMEOUT (15 s) deadline, accept must time out at 15 s
        // rather than granting a fresh 15 s window (25 s total) for the HTTP head phase.
        tokio::time::sleep(Duration::from_secs(10)).await;
        client.write_all(b"GET /ws HTTP/1.1\r\n").await.unwrap();
        let err = accept_task.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            start.elapsed() < HANDSHAKE_TIMEOUT + Duration::from_secs(1),
            "accept stacked separate deadlines: elapsed {:?}",
            start.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn xhttp_cohosted_first_ws_upgrade_shares_accept_deadline() {
        use tokio_util::sync::CancellationToken;
        use tokio_util::task::TaskTracker;

        let xhttp = XhttpServer::new(crate::XhttpServerOptions {
            path: "/xhttp".into(),
            ..Default::default()
        })
        .unwrap();
        let carriers = HttpCarriers {
            ws_path: Some("/ws".to_owned()),
            grpc_service_name: None,
            xhttp: Some(xhttp),
        };
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let on_stream: OnStream = Arc::new(|_, _| panic!("timed-out upgrade must not open stream"));

        // Tiny 32 B duplex stalls upgrade_parsed's 101 Switching Protocols reply write.
        let (mut client, server) = tokio::io::duplex(32);
        let accept_task = tokio::spawn({
            let tasks = tasks.clone();
            async move { accept(Box::new(server), &carriers, &tasks, on_stream).await }
        });

        // Let accept() start at t=0 and arm its 15 s deadline before advancing 10 s.
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(10)).await;
        let ws_head = b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        let writer = tokio::spawn(async move {
            client.write_all(ws_head).await.unwrap();
            client
        });
        accept_task.await.unwrap().unwrap();
        let _client = writer.await.unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(tracker.len(), 1, "serve_h1 should be blocked writing 101");

        tokio::time::advance(Duration::from_millis(4900)).await;
        tokio::task::yield_now().await;
        assert_eq!(tracker.len(), 1, "first WS upgrade closed too early");

        tokio::time::advance(Duration::from_millis(200)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            tracker.is_empty(),
            "xhttp-cohosted first WS upgrade must share accept's 15 s deadline (not reset to 25 s)"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn h2_handshake_shares_first_settings_and_accept_deadline() {
        use tokio_util::sync::CancellationToken;
        use tokio_util::task::TaskTracker;

        // Case 1: 1.5 s before 9-byte SETTINGS header + stalled server SETTINGS flush -> closes at 2 s.
        let carriers = HttpCarriers {
            ws_path: None,
            grpc_service_name: Some("grpc".to_owned()),
            xhttp: None,
        };
        let tracker = TaskTracker::new();
        let token = CancellationToken::new();
        let tasks = Tasks::current(tracker.clone(), token.clone());
        let on_stream: OnStream = Arc::new(|_, _| panic!("timed-out H2 must not open stream"));

        // Tiny 8 B duplex stalls h2::server::handshake's server SETTINGS flush while client never reads.
        let (mut client, server) = tokio::io::duplex(8);
        let accept_task = tokio::spawn({
            let carriers = carriers.clone();
            let tasks = tasks.clone();
            let on_stream = on_stream.clone();
            async move { accept(Box::new(server), &carriers, &tasks, on_stream).await }
        });

        let preface_writer = tokio::spawn(async move {
            client.write_all(H2_PREFACE).await.unwrap();
            client
        });
        let mut client = preface_writer.await.unwrap();
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_millis(1500)).await;
        let settings_writer = tokio::spawn(async move {
            client
                .write_all(&[0, 0, 0, SETTINGS_FRAME, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            client
        });
        accept_task.await.unwrap().unwrap();
        let _client = settings_writer.await.unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(tracker.len(), 1);

        tokio::time::advance(Duration::from_millis(400)).await;
        tokio::task::yield_now().await;
        assert_eq!(tracker.len(), 1, "H2 handshake closed too early");

        tokio::time::advance(Duration::from_millis(200)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            tracker.is_empty(),
            "H2 handshake must share FIRST_SETTINGS deadline with first_settings header read"
        );
        drop(_client);

        // Case 2: 14 s spent before preface + SETTINGS header -> only 1 s left under 15 s cap.
        let (mut client, server) = tokio::io::duplex(8);
        let accept_task =
            tokio::spawn(
                async move { accept(Box::new(server), &carriers, &tasks, on_stream).await },
            );
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(14)).await;
        let writer = tokio::spawn(async move {
            client.write_all(H2_PREFACE).await.unwrap();
            client
                .write_all(&[0, 0, 0, SETTINGS_FRAME, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            client
        });
        accept_task.await.unwrap().unwrap();
        let _client = writer.await.unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(tracker.len(), 1);

        tokio::time::advance(Duration::from_millis(900)).await;
        tokio::task::yield_now().await;
        assert_eq!(tracker.len(), 1, "H2 handshake closed before 15 s cap");

        tokio::time::advance(Duration::from_millis(200)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            tracker.is_empty(),
            "H2 handshake must respect outer 15 s HANDSHAKE_TIMEOUT cap"
        );
        drop(_client);
    }
}
