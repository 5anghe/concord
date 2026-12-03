use std::io;
use std::sync::Arc;

use concord_common::serve::HANDSHAKE_TIMEOUT;
use concord_common::{BoxStream, Tasks};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout, timeout_at};
use tokio_util::task::AbortOnDropHandle;

use super::super::h1::{Chunked, H1Body, RequestFraming};
use super::dispatch::{
    BodyRead, Classified, PacketUpData, RequestRejection, Route, SimpleResponse, classify,
    headers_bytes, prepare_download, prepare_stream_up, process_packet_up, push_date_if_absent,
    simple_route_response, write_keepalive,
};
use super::parse::{HeadError, parse_h1_head};
use super::{ChargeError, HttpSession, PacketUpload, XhttpServer, XhttpServerStream};
use crate::http1::{HeadReader, READ_CHUNK};
use crate::server::{
    AuthHandle, GOAWAY_GRACE, IDLE, MAX_REQUEST_HEAD, OnStream, upgrade_parsed, write_all_timed,
};

struct H1Meta {
    framing: RequestFraming,
    expect_continue: bool,
    keep_alive: bool,
}

enum HeadDecision {
    Classified(Classified, H1Meta),
    WsUpgraded,
    Error(SimpleResponse),
}

async fn classify_or_upgrade_h1(
    raw_head: &[u8],
    stream: &mut Option<BoxStream>,
    rest: &mut Vec<u8>,
    server: &XhttpServer,
    ws_path: Option<&str>,
    on_stream: &OnStream,
    ws_deadline: Instant,
) -> HeadDecision {
    let head = match parse_h1_head(raw_head) {
        Ok(head) => head,
        Err(HeadError::BadRequest) => {
            return HeadDecision::Error(SimpleResponse::error(
                400,
                "Bad Request",
                Vec::new(),
                b"bad request\n",
            ));
        }
        Err(HeadError::NotImplemented) => {
            return HeadDecision::Error(SimpleResponse::error(
                501,
                "Not Implemented",
                Vec::new(),
                b"not implemented\n",
            ));
        }
    };
    if let Some(ws_pattern) = ws_path
        && !server.matches_path(&head.decoded_path)
    {
        if let Some(s) = stream.take()
            && let Ok(Ok(upgraded)) = timeout_at(
                ws_deadline,
                upgrade_parsed(
                    s,
                    &head.decoded_path,
                    &head.headers,
                    std::mem::take(rest),
                    ws_pattern,
                ),
            )
            .await
        {
            on_stream(upgraded, AuthHandle::noop());
        }
        return HeadDecision::WsUpgraded;
    }
    let content_length = match head.framing {
        RequestFraming::Length(size) => Some(size),
        _ => None,
    };
    let classified = classify(&head.view(), server, content_length);
    let meta = H1Meta {
        framing: head.framing,
        expect_continue: head.expect_continue,
        keep_alive: head.keep_alive,
    };
    HeadDecision::Classified(classified, meta)
}

struct H1Conn {
    stream: BoxStream,
    rest: Vec<u8>,
    meta: H1Meta,
}

async fn dispatch_h1_route(
    mut conn: H1Conn,
    classified: Classified,
    server: &Arc<XhttpServer>,
    tasks: &Tasks,
    on_stream: &OnStream,
) -> Option<(BoxStream, Vec<u8>)> {
    if conn.meta.expect_continue
        && classified.route.reads_body()
        && write_all_timed(&mut conn.stream, b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .is_err()
    {
        return None;
    }
    match classified.route {
        Route::StreamOne => {
            serve_h1_stream_one(conn, classified.resp_headers, on_stream.clone()).await;
            None
        }
        Route::Download { session_id } => {
            serve_h1_download(
                conn.stream,
                session_id,
                classified.resp_headers,
                server.clone(),
                tasks.clone(),
                on_stream.clone(),
            )
            .await;
            None
        }
        Route::StreamUp {
            session_id,
            keepalive,
        } => {
            serve_h1_stream_up(
                conn,
                session_id,
                keepalive,
                classified.resp_headers,
                server.clone(),
                tasks.clone(),
            )
            .await;
            None
        }
        Route::PacketUp(data) => {
            serve_h1_packet_up(conn, data, classified.resp_headers, server, tasks).await
        }
        other => {
            serve_h1_simple_route(
                conn,
                Classified {
                    route: other,
                    resp_headers: classified.resp_headers,
                },
            )
            .await
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "initial HTTP/1 handoff carries the accept deadline for the first WS upgrade"
)]
pub(crate) async fn serve_h1(
    stream: BoxStream,
    first_head: Vec<u8>,
    mut rest: Vec<u8>,
    server: Arc<XhttpServer>,
    ws_path: Option<String>,
    tasks: Tasks,
    on_stream: OnStream,
    first_deadline: Instant,
) {
    let mut stream_slot = Some(stream);
    let mut head = (first_head, first_deadline);
    loop {
        let decision = {
            let (cur_head, ws_deadline) = head;
            classify_or_upgrade_h1(
                &cur_head,
                &mut stream_slot,
                &mut rest,
                &server,
                ws_path.as_deref(),
                &on_stream,
                ws_deadline,
            )
            .await
        };
        let (classified, meta) = match decision {
            HeadDecision::Classified(c, m) => (c, m),
            HeadDecision::WsUpgraded => return,
            HeadDecision::Error(resp) => {
                if let Some(mut s) = stream_slot.take() {
                    let _ = write_h1_simple(&mut s, resp, false).await;
                }
                return;
            }
        };
        let Some(stream) = stream_slot.take() else {
            return;
        };
        let conn = H1Conn {
            stream,
            rest: std::mem::take(&mut rest),
            meta,
        };
        let Some((next_stream, next_rest)) =
            dispatch_h1_route(conn, classified, &server, &tasks, &on_stream).await
        else {
            return;
        };
        let Some((s, next_head, r)) = read_next_h1_head(next_stream, next_rest).await else {
            return;
        };
        stream_slot = Some(s);
        head = (next_head, Instant::now() + HANDSHAKE_TIMEOUT);
        rest = r;
    }
}

async fn read_next_h1_head(
    mut stream: BoxStream,
    rest: Vec<u8>,
) -> Option<(BoxStream, Vec<u8>, Vec<u8>)> {
    let mut reader = HeadReader::with_limit(MAX_REQUEST_HEAD).with_initial(rest);
    let head = timeout(IDLE, reader.read_head(&mut stream))
        .await
        .ok()?
        .ok()?;
    Some((stream, head, reader.into_rest()))
}

async fn serve_h1_stream_one(
    mut conn: H1Conn,
    mut resp_headers: Vec<(String, String)>,
    on_stream: OnStream,
) {
    resp_headers.push(("X-Accel-Buffering".to_string(), "no".to_string()));
    resp_headers.push(("Cache-Control".to_string(), "no-store".to_string()));
    push_date_if_absent(&mut resp_headers);
    let (head, _) = encode_h1_stream_head(&resp_headers);
    drop(resp_headers);
    if write_all_timed(&mut conn.stream, &head).await.is_err() {
        return;
    }
    let (read_half, write_half) = conn.stream.into_split();
    let reader = Box::new(H1Body::for_request(read_half, conn.rest, conn.meta.framing));
    let writer = Box::new(Chunked::per_chunk(write_half));
    on_stream(
        Box::new(XhttpServerStream::new(reader, writer, || {})),
        AuthHandle::noop(),
    );
}

async fn serve_h1_download(
    mut stream: BoxStream,
    session_id: Arc<str>,
    resp_headers: Vec<(String, String)>,
    server: Arc<XhttpServer>,
    tasks: Tasks,
    on_stream: OnStream,
) {
    let (session, head) =
        match prepare_download(session_id, resp_headers, &server, encode_h1_stream_head) {
            Ok(ready) => ready,
            Err(rejection) => {
                write_h1_rejection(&mut stream, rejection).await;
                return;
            }
        };
    if !write_session_head(&mut stream, head, &server, &session).await {
        return;
    }
    let (mut read_half, write_half) = stream.into_split();
    let watch_server = server.clone();
    let watch_session = session.clone();
    let watcher = AbortOnDropHandle::new(tasks.spawn(async move {
        let mut sink = [0u8; 64];
        while matches!(read_half.read(&mut sink).await, Ok(n) if n > 0) {}
        watch_server.delete_session_if_same(&watch_session);
    }));
    let auth = server.auth_handle(&session);
    let cleanup_server = server.clone();
    let cleanup_session = session.clone();
    let reader = Box::new(session.queue.reader());
    let writer = Box::new(Chunked::per_chunk(write_half));
    on_stream(
        Box::new(XhttpServerStream::new(reader, writer, move || {
            drop(watcher);
            cleanup_server.delete_session_if_same(&cleanup_session);
        })),
        auth,
    );
}

async fn serve_h1_stream_up(
    conn: H1Conn,
    session_id: Arc<str>,
    keepalive: bool,
    resp_headers: Vec<(String, String)>,
    server: Arc<XhttpServer>,
    tasks: Tasks,
) {
    let (read_half, mut writer) = conn.stream.into_split();
    let body = Box::new(H1Body::for_request(read_half, conn.rest, conn.meta.framing));
    let (session, head) = match prepare_stream_up(
        session_id,
        body,
        resp_headers,
        &server,
        &tasks,
        encode_h1_stream_head,
    ) {
        Ok(ready) => ready,
        Err(rejection) => {
            write_h1_rejection(&mut writer, rejection).await;
            return;
        }
    };
    if !write_session_head(&mut writer, head, &server, &session).await {
        return;
    }
    let stop = session.queue.closed_token();
    let mut chunked = Chunked::per_chunk(writer);
    if keepalive {
        write_keepalive(
            &mut chunked,
            server.config.x_padding_bytes,
            server.config.sc_stream_up_server_secs,
            stop,
        )
        .await;
    } else {
        stop.cancelled().await;
    }
    let _ = timeout(GOAWAY_GRACE, chunked.shutdown()).await;
}

async fn write_session_head(
    writer: &mut (impl AsyncWrite + Unpin),
    head: Box<[u8]>,
    server: &XhttpServer,
    session: &Arc<HttpSession>,
) -> bool {
    let written = tokio::select! {
        biased;
        () = session.queue.closed_token().cancelled() => false,
        res = write_all_timed(writer, &head) => res.is_ok(),
    };
    if !written {
        server.delete_session_if_same(session);
    }
    written
}

async fn write_h1_rejection(writer: &mut (impl AsyncWrite + Unpin), rejection: RequestRejection) {
    if let RequestRejection::Response(resp) = rejection {
        let _ = write_h1_simple(writer, resp, false).await;
    }
}

async fn serve_h1_simple_route(
    mut conn: H1Conn,
    classified: Classified,
) -> Option<(BoxStream, Vec<u8>)> {
    let resp = simple_route_response(&classified.route, classified.resp_headers)?;
    let can_keep = conn.meta.keep_alive && is_empty_body(conn.meta.framing);
    write_h1_simple(&mut conn.stream, resp, can_keep)
        .await
        .ok()?;
    can_keep.then_some((conn.stream, conn.rest))
}

async fn serve_h1_packet_up(
    conn: H1Conn,
    data: PacketUpData,
    resp_headers: Vec<(String, String)>,
    server: &XhttpServer,
    tasks: &Tasks,
) -> Option<(BoxStream, Vec<u8>)> {
    let mut body = H1Body::for_request(conn.stream, conn.rest, conn.meta.framing);
    let resp = process_packet_up(data, resp_headers, server, tasks, async |limit, upload| {
        read_h1_body_bounded(&mut body, limit, upload).await
    })
    .await
    .ok()?;
    let (mut stream, rest) = body.into_parts();
    let rest = rest.filter(|_| conn.meta.keep_alive && resp.status == 200);
    write_h1_simple(&mut stream, resp, rest.is_some())
        .await
        .ok()?;
    rest.map(|rest| (stream, rest))
}

fn is_empty_body(framing: RequestFraming) -> bool {
    matches!(framing, RequestFraming::Empty | RequestFraming::Length(0))
}

async fn read_h1_body_bounded(
    body: &mut H1Body<BoxStream>,
    max_bytes: usize,
    upload: &mut PacketUpload<'_>,
) -> BodyRead {
    let mut out = Vec::new();
    let mut chunk = [0u8; READ_CHUNK];
    timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            let read = tokio::select! {
                biased;
                () = upload.cancelled() => return BodyRead::Charge(ChargeError::Evicted),
                res = body.read(&mut chunk) => res,
            };
            let Ok(n) = read else {
                return BodyRead::Err;
            };
            if n == 0 {
                return BodyRead::Ok(out);
            }
            if out.len().saturating_add(n) > max_bytes {
                return BodyRead::TooLarge;
            }
            if let Err(err) = upload.charge(n) {
                return BodyRead::Charge(err);
            }
            if let Some(slice) = chunk.get(..n) {
                out.extend_from_slice(slice);
            }
        }
    })
    .await
    .unwrap_or(BodyRead::Err)
}

fn format_h1_headers(out: &mut Vec<u8>, headers: &[(String, String)]) {
    for (k, v) in headers {
        if k.bytes().any(|b| b == b'\r' || b == b'\n')
            || v.bytes().any(|b| b == b'\r' || b == b'\n')
        {
            continue;
        }
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
}

async fn write_h1_simple<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut resp: SimpleResponse,
    keep_alive: bool,
) -> io::Result<()> {
    push_date_if_absent(&mut resp.headers);
    let mut out = Vec::with_capacity(256 + resp.body.len());
    out.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", resp.status, resp.reason).as_bytes());
    format_h1_headers(&mut out, &resp.headers);
    out.extend_from_slice(format!("Content-Length: {}\r\n", resp.body.len()).as_bytes());
    if !keep_alive {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&resp.body);
    write_all_timed(writer, &out).await
}

pub(super) fn encode_h1_stream_head(headers: &[(String, String)]) -> (Box<[u8]>, usize) {
    let status = b"HTTP/1.1 200 OK\r\n";
    let framing = b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
    let mut out = Vec::with_capacity(
        status.len() + headers_bytes(headers) + headers.len() * 4 + framing.len(),
    );
    out.extend_from_slice(status);
    format_h1_headers(&mut out, headers);
    out.extend_from_slice(framing);
    let bytes = out.len();
    (out.into_boxed_slice(), bytes)
}
