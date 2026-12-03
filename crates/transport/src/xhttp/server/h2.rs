use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};

use bytes::Bytes;
use concord_common::Tasks;
use concord_common::serve::HANDSHAKE_TIMEOUT;
use concord_common::sync::lock;
use h2::RecvStream;
use h2::server::SendResponse;
use http::header::{HeaderName, HeaderValue};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::dispatch::{
    BodyRead, RequestRejection, Route, SimpleResponse, classify, prepare_download,
    prepare_stream_up, process_packet_up, push_date_if_absent, simple_route_response,
    write_keepalive,
};
use super::parse::RequestView;
use super::{ChargeError, HttpSession, PacketUpload, XhttpServer, XhttpServerStream};
use crate::h2io::{H2Body, H2Reader, H2Writer, Incoming};
use crate::http1::percent_decode;
use crate::server::{AuthHandle, OnStream};

pub(crate) fn decode_h2_path(request: &http::Request<RecvStream>) -> Option<String> {
    let decoded = percent_decode(request.uri().path()).ok()?;
    Some(String::from_utf8_lossy(&decoded).into_owned())
}

struct H2Meta {
    method: String,
    decoded_path: String,
    raw_query: String,
    host: String,
    headers: Vec<(String, String)>,
    content_length: Option<u64>,
}

fn h2_request_meta(parts: &http::request::Parts) -> Option<H2Meta> {
    let decoded_path = percent_decode(parts.uri.path())
        .ok()
        .map(|b| String::from_utf8_lossy(&b).into_owned())?;
    let raw_query = parts.uri.query().unwrap_or_default().to_string();
    let host = parts
        .uri
        .authority()
        .map(|a| a.as_str().to_string())
        .or_else(|| {
            parts
                .headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string)
        })
        .unwrap_or_default();
    let headers = parts
        .headers
        .iter()
        .filter_map(|(k, v)| Some((k.as_str().to_string(), v.to_str().ok()?.to_string())))
        .collect();
    let content_length = parts
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    Some(H2Meta {
        method: parts.method.as_str().to_string(),
        decoded_path,
        raw_query,
        host,
        headers,
        content_length,
    })
}

struct H2Ctx {
    server: Arc<XhttpServer>,
    tasks: Tasks,
    on_stream: OnStream,
    conn_cancel: CancellationToken,
}

pub(crate) async fn handle_h2_request(
    request: http::Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    server: Arc<XhttpServer>,
    tasks: Tasks,
    on_stream: OnStream,
    conn_cancel: CancellationToken,
    on_close: impl FnOnce() + Send + 'static,
) {
    let (body, classified) = {
        let (parts, body) = request.into_parts();
        let Some(meta) = h2_request_meta(&parts) else {
            let resp = SimpleResponse::error(400, "Bad Request", Vec::new(), b"bad request\n");
            send_h2_simple(&mut respond, resp);
            on_close();
            return;
        };
        let view = RequestView {
            method: &meta.method,
            decoded_path: &meta.decoded_path,
            raw_query: &meta.raw_query,
            host: &meta.host,
            headers: &meta.headers,
        };
        let classified = classify(&view, &server, meta.content_length);
        (body, classified)
    };
    let ctx = H2Ctx {
        server,
        tasks,
        on_stream,
        conn_cancel,
    };

    match classified.route {
        Route::StreamOne => {
            let mut resp_headers = classified.resp_headers;
            resp_headers.push(("X-Accel-Buffering".to_string(), "no".to_string()));
            resp_headers.push(("Cache-Control".to_string(), "no-store".to_string()));
            push_date_if_absent(&mut resp_headers);
            let response = build_h2_response(200, &resp_headers);
            drop(resp_headers);
            if let Ok(response) = response
                && let Ok(send) = respond.send_response(response, false)
            {
                let h2_body = H2Body::new(send, Incoming::Body(body)).on_drop(on_close);
                (ctx.on_stream)(Box::new(h2_body), AuthHandle::noop());
            } else {
                on_close();
            }
        }
        Route::Download { session_id } => {
            handle_h2_download(respond, session_id, classified.resp_headers, ctx, on_close).await;
        }
        Route::StreamUp {
            session_id,
            keepalive,
        } => {
            handle_h2_stream_up(
                body,
                respond,
                session_id,
                keepalive,
                classified.resp_headers,
                ctx,
                on_close,
            )
            .await;
        }
        Route::PacketUp(data) => {
            let outcome = tokio::select! {
                biased;
                () = ctx.conn_cancel.cancelled() => Err(ChargeError::Evicted),
                outcome = process_packet_up(
                    data,
                    classified.resp_headers,
                    &ctx.server,
                    &ctx.tasks,
                    async move |body_limit, upload| read_h2_body_bounded(body, body_limit, upload).await,
                ) => outcome,
            };
            match outcome {
                Ok(resp) => send_h2_simple(&mut respond, resp),
                Err(ChargeError::BudgetExceeded) => {
                    send_h2_rejection(&mut respond, RequestRejection::BudgetExceeded);
                }
                Err(ChargeError::Evicted) => respond.send_reset(h2::Reason::CANCEL),
            }
            on_close();
        }
        other => {
            if let Some(resp) = simple_route_response(&other, classified.resp_headers) {
                send_h2_simple(&mut respond, resp);
            }
            on_close();
        }
    }
}

/// Fan-out waker so both `H2DownloadWriter` (waiting on flow-control capacity) and
/// `handle_h2_download` (watching `SendStream::poll_reset` for client `RST_STREAM`)
/// receive every send-side wake from `h2` without clobbering each other's waker.
#[derive(Default)]
struct SendWakers {
    writer: Mutex<Option<Waker>>,
    watcher: Mutex<Option<Waker>>,
}

impl Wake for SendWakers {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if let Some(w) = lock(&self.writer).take() {
            w.wake();
        }
        if let Some(w) = lock(&self.watcher).take() {
            w.wake();
        }
    }
}

struct H2DownloadWriter {
    inner: Arc<Mutex<H2Writer>>,
    wakers: Arc<SendWakers>,
    shared_waker: Waker,
}

impl AsyncWrite for H2DownloadWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        *lock(&self.wakers.writer) = Some(cx.waker().clone());
        let mut wcx = Context::from_waker(&self.shared_waker);
        let mut guard = lock(&self.inner);
        let poll = Pin::new(&mut *guard).poll_write(&mut wcx, data);
        if poll.is_ready() {
            *lock(&self.wakers.writer) = None;
        }
        poll
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        *lock(&self.wakers.writer) = Some(cx.waker().clone());
        let mut wcx = Context::from_waker(&self.shared_waker);
        let mut guard = lock(&self.inner);
        let poll = Pin::new(&mut *guard).poll_flush(&mut wcx);
        if poll.is_ready() {
            *lock(&self.wakers.writer) = None;
        }
        poll
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        *lock(&self.wakers.writer) = Some(cx.waker().clone());
        let mut wcx = Context::from_waker(&self.shared_waker);
        let mut guard = lock(&self.inner);
        let poll = Pin::new(&mut *guard).poll_shutdown(&mut wcx);
        if poll.is_ready() {
            *lock(&self.wakers.writer) = None;
        }
        poll
    }
}

async fn watch_h2_reset(writer: &Arc<Mutex<H2Writer>>, wakers: &Arc<SendWakers>) {
    let shared_waker = Waker::from(Arc::clone(wakers));
    let _ = std::future::poll_fn(|cx| {
        *lock(&wakers.watcher) = Some(cx.waker().clone());
        let mut wcx = Context::from_waker(&shared_waker);
        let mut guard = lock(writer);
        let poll = guard.poll_reset(&mut wcx);
        if poll.is_ready() {
            *lock(&wakers.watcher) = None;
        }
        poll
    })
    .await;
}

async fn handle_h2_download(
    respond: SendResponse<Bytes>,
    session_id: Arc<str>,
    resp_headers: Vec<(String, String)>,
    ctx: H2Ctx,
    on_close: impl FnOnce() + Send + 'static,
) {
    let ready = prepare_download(session_id, resp_headers, &ctx.server, encode_h2_stream_head);
    let Some((session, send)) = send_session_head(respond, ready, &ctx.server) else {
        on_close();
        return;
    };
    let done = CancellationToken::new();
    let done_drop = done.clone();
    let cleanup_server = ctx.server.clone();
    let cleanup_session = session.clone();
    let shared_writer = Arc::new(Mutex::new(H2Writer::new(send)));
    let wakers = Arc::new(SendWakers::default());
    let auth = ctx.server.auth_handle(&session);
    let reader = Box::new(session.queue.reader());
    let writer = Box::new(H2DownloadWriter {
        inner: Arc::clone(&shared_writer),
        wakers: Arc::clone(&wakers),
        shared_waker: Waker::from(Arc::clone(&wakers)),
    });
    (ctx.on_stream)(
        Box::new(XhttpServerStream::new(reader, writer, move || {
            done_drop.cancel();
            cleanup_server.delete_session_if_same(&cleanup_session);
            on_close();
        })),
        auth,
    );
    let stop = session.queue.closed_token();
    tokio::select! {
        () = ctx.conn_cancel.cancelled() => {
            lock(&shared_writer).send_reset(h2::Reason::CANCEL);
            ctx.server.delete_session_if_same(&session);
        }
        () = stop.cancelled() => {
            if !session.is_authenticated() {
                lock(&shared_writer).send_reset(h2::Reason::CANCEL);
            }
        }
        () = watch_h2_reset(&shared_writer, &wakers) => {
            ctx.server.delete_session_if_same(&session);
        }
        () = done.cancelled() => {
            if !session.is_authenticated() {
                lock(&shared_writer).send_reset(h2::Reason::CANCEL);
            }
        }
    }
}

async fn handle_h2_stream_up(
    body: RecvStream,
    respond: SendResponse<Bytes>,
    session_id: Arc<str>,
    keepalive: bool,
    resp_headers: Vec<(String, String)>,
    ctx: H2Ctx,
    on_close: impl FnOnce() + Send + 'static,
) {
    let reader = Box::new(H2Reader::new(Incoming::Body(body)));
    let ready = prepare_stream_up(
        session_id,
        reader,
        resp_headers,
        &ctx.server,
        &ctx.tasks,
        encode_h2_stream_head,
    );
    let Some((session, mut send)) = send_session_head(respond, ready, &ctx.server) else {
        on_close();
        return;
    };
    let stop = session.queue.closed_token();
    if keepalive {
        let shared_writer = Arc::new(Mutex::new(H2Writer::new(send)));
        let wakers = Arc::new(SendWakers::default());
        let mut writer = H2DownloadWriter {
            inner: Arc::clone(&shared_writer),
            wakers: Arc::clone(&wakers),
            shared_waker: Waker::from(Arc::clone(&wakers)),
        };
        tokio::select! {
            biased;
            () = stop.cancelled() => {}
            () = write_keepalive(
                &mut writer,
                ctx.server.config.x_padding_bytes,
                ctx.server.config.sc_stream_up_server_secs,
                stop,
            ) => {}
            () = watch_h2_reset(&shared_writer, &wakers) => {}
            () = ctx.conn_cancel.cancelled() => {}
        }
        if !session.is_authenticated() || ctx.conn_cancel.is_cancelled() {
            lock(&shared_writer).send_reset(h2::Reason::CANCEL);
        } else {
            let _ = writer.shutdown().await;
        }
    } else {
        tokio::select! {
            () = stop.cancelled() => {}
            () = ctx.conn_cancel.cancelled() => {}
            _ = std::future::poll_fn(|cx| send.poll_reset(cx)) => {}
        }
        if !session.is_authenticated() || ctx.conn_cancel.is_cancelled() {
            send.send_reset(h2::Reason::CANCEL);
        } else {
            let _ = send.send_data(Bytes::new(), true);
        }
    }
    on_close();
}

async fn read_h2_body_bounded(
    mut body: RecvStream,
    max_bytes: usize,
    upload: &mut PacketUpload<'_>,
) -> BodyRead {
    let mut out = Vec::new();
    timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            let next = tokio::select! {
                biased;
                () = upload.cancelled() => return BodyRead::Charge(ChargeError::Evicted),
                next = body.data() => next,
            };
            let Some(chunk) = next else {
                return BodyRead::Ok(out);
            };
            let Ok(chunk) = chunk else {
                return BodyRead::Err;
            };
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return BodyRead::TooLarge;
            }
            if let Err(err) = upload.charge(chunk.len()) {
                return BodyRead::Charge(err);
            }
            out.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(chunk.len());
        }
    })
    .await
    .unwrap_or(BodyRead::Err)
}

type H2Head = Result<http::Response<()>, http::Error>;

fn send_session_head(
    mut respond: SendResponse<Bytes>,
    ready: Result<(Arc<HttpSession>, H2Head), RequestRejection>,
    server: &XhttpServer,
) -> Option<(Arc<HttpSession>, h2::SendStream<Bytes>)> {
    let (session, response) = ready
        .map_err(|err| send_h2_rejection(&mut respond, err))
        .ok()?;
    let send = response
        .ok()
        .and_then(|head| respond.send_response(head, false).ok());
    if send.is_none() {
        server.delete_session_if_same(&session);
    }
    send.map(|send| (session, send))
}

fn encode_h2_stream_head(headers: &[(String, String)]) -> (H2Head, usize) {
    (build_h2_response(200, headers), 0)
}

fn build_h2_response(
    status: u16,
    headers: &[(String, String)],
) -> Result<http::Response<()>, http::Error> {
    let mut builder = http::Response::builder().status(status);
    for (k, v) in headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(name, val);
        }
    }
    builder.body(())
}

fn send_h2_simple(respond: &mut SendResponse<Bytes>, mut resp: SimpleResponse) {
    push_date_if_absent(&mut resp.headers);
    let end_stream = resp.body.is_empty();
    let Ok(response) = build_h2_response(resp.status, &resp.headers) else {
        return;
    };
    if let Ok(mut send) = respond.send_response(response, end_stream)
        && !end_stream
    {
        let _ = send.send_data(Bytes::from(resp.body), true);
    }
}

fn send_h2_rejection(respond: &mut SendResponse<Bytes>, rejection: RequestRejection) {
    match rejection {
        RequestRejection::Response(resp) => send_h2_simple(respond, resp),
        RequestRejection::BudgetExceeded => send_h2_simple(
            respond,
            SimpleResponse::error(
                500,
                "Internal Server Error",
                Vec::new(),
                b"xhttp pre-auth buffer exceeded\n",
            ),
        ),
    }
}
