use std::io;
use std::sync::Arc;

use concord_common::serve::HANDSHAKE_TIMEOUT;
use concord_common::{BoxStream, Tasks};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout, timeout_at};
use tokio_util::task::AbortOnDropHandle;

use super::super::h1::{Chunked, H1Body, RequestFraming};
use super::dispatch::{
    BodyRead, Classified, PacketUpData, PacketUpOutcome, Route, SimpleResponse, classify,
    headers_bytes, prepare_download, prepare_stream_up, process_packet_up, push_date_if_absent,
    simple_route_response, write_keepalive,
};
use super::parse::{HeadError, parse_h1_head};
use super::{ChargeOutcome, PreAuthLease, XhttpServer, XhttpServerStream};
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
    let classified = classify(&head.view(), server);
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
    if write_h1_stream_head(&mut conn.stream, resp_headers)
        .await
        .is_err()
    {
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
    let ready = match prepare_download(Arc::clone(&session_id), resp_headers, &server) {
        Ok(ready) => ready,
        Err(resp) => {
            let _ = write_h1_simple(&mut stream, resp, false).await;
            return;
        }
    };
    let session = ready.session;
    let stop = session.queue.closed_token();
    let hdr_bytes = headers_bytes(&ready.resp_headers);
    let Some(hdr_guard) = server.charge_session_temp(&session, hdr_bytes) else {
        server.delete_session_if_same(&session_id, &session);
        return;
    };
    let wrote_head = tokio::select! {
        biased;
        () = stop.cancelled() => false,
        res = write_h1_stream_head(&mut stream, ready.resp_headers) => res.is_ok(),
    };
    drop(hdr_guard);
    if !wrote_head {
        server.delete_session_if_same(&session_id, &session);
        return;
    }
    let (mut read_half, write_half) = stream.into_split();
    let watch_server = server.clone();
    let watch_sid = Arc::clone(&session_id);
    let watch_session = session.clone();
    let watcher = AbortOnDropHandle::new(tasks.spawn(async move {
        let mut sink = [0u8; 64];
        while matches!(read_half.read(&mut sink).await, Ok(n) if n > 0) {}
        watch_server.delete_session_if_same(&watch_sid, &watch_session);
    }));
    let auth = server.auth_handle(&session);
    let cleanup_server = server.clone();
    let cleanup_session = session.clone();
    let reader = Box::new(session.queue.reader());
    let writer = Box::new(Chunked::per_chunk(write_half));
    on_stream(
        Box::new(XhttpServerStream::new(reader, writer, move || {
            drop(watcher);
            cleanup_server.delete_session_if_same(&session_id, &cleanup_session);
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
    let ready = match prepare_stream_up(
        Arc::clone(&session_id),
        keepalive,
        body,
        resp_headers,
        &server,
        &tasks,
    ) {
        Ok(ready) => ready,
        Err(resp) => {
            let _ = write_h1_simple(&mut writer, resp, false).await;
            return;
        }
    };
    let stop = ready.session.queue.closed_token();
    let hdr_bytes = headers_bytes(&ready.resp_headers);
    let Some(hdr_guard) = server.charge_session_temp(&ready.session, hdr_bytes) else {
        server.delete_session_if_same(&session_id, &ready.session);
        return;
    };
    let wrote_head = tokio::select! {
        biased;
        () = stop.cancelled() => false,
        res = write_h1_stream_head(&mut writer, ready.resp_headers) => res.is_ok(),
    };
    drop(hdr_guard);
    if !wrote_head {
        return;
    }
    let mut chunked = Chunked::per_chunk(writer);
    if ready.keepalive {
        write_keepalive(
            &mut chunked,
            server.config.x_padding_bytes,
            server.config.sc_stream_up_server_secs,
            &stop,
        )
        .await;
    } else {
        stop.cancelled().await;
    }
    let _ = timeout(GOAWAY_GRACE, chunked.shutdown()).await;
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

struct H1Carry {
    stream: Option<BoxStream>,
    rest: Vec<u8>,
    reusable: bool,
    body_consumed: bool,
}

async fn serve_h1_packet_up(
    conn: H1Conn,
    data: PacketUpData,
    resp_headers: Vec<(String, String)>,
    server: &XhttpServer,
    tasks: &Tasks,
) -> Option<(BoxStream, Vec<u8>)> {
    let framing = conn.meta.framing;
    let keep_alive = conn.meta.keep_alive;
    let content_length = match framing {
        RequestFraming::Length(n) => Some(n),
        _ => None,
    };
    let mut carry = H1Carry {
        stream: Some(conn.stream),
        rest: conn.rest,
        reusable: true,
        body_consumed: false,
    };
    let carry_ref = &mut carry;
    let resp = process_packet_up(
        data,
        content_length,
        resp_headers,
        server,
        tasks,
        |body_limit, mut lease| async move {
            let Some(s) = carry_ref.stream.take() else {
                carry_ref.reusable = false;
                return (BodyRead::Err, lease);
            };
            let buf = std::mem::take(&mut carry_ref.rest);
            let res = match read_h1_body_bounded(s, buf, framing, body_limit, &mut lease).await {
                H1BodyResult::Ok(bytes, s, r) => {
                    carry_ref.stream = Some(s);
                    carry_ref.rest = r;
                    carry_ref.body_consumed = true;
                    BodyRead::Ok(bytes)
                }
                H1BodyResult::TooLarge(s) => {
                    carry_ref.stream = Some(s);
                    carry_ref.reusable = false;
                    BodyRead::TooLarge
                }
                H1BodyResult::BudgetExceeded(s) => {
                    carry_ref.stream = Some(s);
                    carry_ref.reusable = false;
                    BodyRead::BudgetExceeded
                }
                H1BodyResult::Evicted => {
                    carry_ref.reusable = false;
                    BodyRead::Evicted
                }
                H1BodyResult::Err(s) => {
                    carry_ref.stream = Some(s);
                    carry_ref.reusable = false;
                    BodyRead::Err
                }
                H1BodyResult::Closed => {
                    carry_ref.reusable = false;
                    BodyRead::Err
                }
            };
            (res, lease)
        },
    )
    .await;
    let resp = match resp {
        PacketUpOutcome::Response(resp) => resp,
        PacketUpOutcome::Evicted => return None,
    };
    let mut stream = carry.stream?;
    let can_keep = keep_alive
        && carry.reusable
        && (carry.body_consumed || is_empty_body(framing))
        && resp.status == 200;
    write_h1_simple(&mut stream, resp, can_keep).await.ok()?;
    can_keep.then_some((stream, carry.rest))
}

fn is_empty_body(framing: RequestFraming) -> bool {
    matches!(framing, RequestFraming::Empty | RequestFraming::Length(0))
}

enum H1BodyResult {
    Ok(Vec<u8>, BoxStream, Vec<u8>),
    TooLarge(BoxStream),
    BudgetExceeded(BoxStream),
    Evicted,
    Err(BoxStream),
    Closed,
}

enum H1ReadStop {
    Eof,
    TooLarge,
    BudgetExceeded,
    Evicted,
}

async fn read_h1_body_bounded(
    stream: BoxStream,
    rest: Vec<u8>,
    framing: RequestFraming,
    max_bytes: usize,
    lease: &mut PreAuthLease,
) -> H1BodyResult {
    let mut body = H1Body::for_request(stream, rest, framing);
    let mut out = Vec::new();
    let mut chunk = [0u8; READ_CHUNK];
    let res = timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            let n = tokio::select! {
                biased;
                () = lease.cancelled() => return Ok::<H1ReadStop, io::Error>(H1ReadStop::Evicted),
                res = body.read(&mut chunk) => res?,
            };
            if n == 0 {
                return Ok(H1ReadStop::Eof);
            }
            if out.len().saturating_add(n) > max_bytes {
                return Ok(H1ReadStop::TooLarge);
            }
            match lease.charge(n) {
                ChargeOutcome::Ok => {}
                ChargeOutcome::Evicted => return Ok(H1ReadStop::Evicted),
                ChargeOutcome::BudgetExceeded => return Ok(H1ReadStop::BudgetExceeded),
            }
            if let Some(slice) = chunk.get(..n) {
                out.extend_from_slice(slice);
            }
        }
    })
    .await;
    match res {
        Ok(Ok(H1ReadStop::Eof)) => match body.into_parts() {
            Some((s, r)) => H1BodyResult::Ok(out, s, r),
            None => H1BodyResult::Closed,
        },
        Ok(Ok(H1ReadStop::TooLarge)) => H1BodyResult::TooLarge(body.into_inner()),
        Ok(Ok(H1ReadStop::BudgetExceeded)) => H1BodyResult::BudgetExceeded(body.into_inner()),
        Ok(Ok(H1ReadStop::Evicted)) => H1BodyResult::Evicted,
        Ok(Err(_)) | Err(_) => H1BodyResult::Err(body.into_inner()),
    }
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

async fn write_h1_stream_head<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut headers: Vec<(String, String)>,
) -> io::Result<()> {
    push_date_if_absent(&mut headers);
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    format_h1_headers(&mut out, &headers);
    out.extend_from_slice(b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
    write_all_timed(writer, &out).await
}
