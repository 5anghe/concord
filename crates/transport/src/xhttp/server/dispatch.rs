use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use concord_common::Tasks;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use super::super::BoxRead;
use super::super::config::Range;
use super::super::padding;
use super::parse::{
    PayloadError, RequestView, ResolvedConfig, append_response_padding, base_response_headers,
    equal_host, extract_header_cookie_payload, extract_meta, extract_x_padding, needs_body_payload,
};
use super::upload_queue::PushError;
use super::{
    ChargeError, ConnectError, HttpSession, PRE_AUTH_SESSION_OVERHEAD, PacketPushError,
    PacketUpload, XhttpServer,
};

pub(crate) enum Route {
    NotFound,
    Options,
    BadPadding,
    StreamUp {
        session_id: Arc<str>,
        keepalive: bool,
    },
    PacketUp(PacketUpData),
    Download {
        session_id: Arc<str>,
    },
    StreamOne,
    BadRequest(&'static str),
    PayloadTooLarge,
}

pub(crate) struct PacketUpData {
    pub session_id: Arc<str>,
    pub seq: u64,
    pub header_payload: Vec<u8>,
    pub cookie_payload: Vec<u8>,
    body_limit: Option<usize>,
    prepaid: usize,
}

pub(crate) struct Classified {
    pub route: Route,
    pub resp_headers: Vec<(String, String)>,
}

impl Route {
    pub(crate) fn reads_body(&self) -> bool {
        match self {
            Route::StreamOne | Route::StreamUp { .. } => true,
            Route::PacketUp(data) => data.body_limit.is_some(),
            _ => false,
        }
    }
}

pub(crate) struct SimpleResponse {
    pub status: u16,
    pub reason: &'static str,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl SimpleResponse {
    pub(crate) fn ok(headers: Vec<(String, String)>) -> Self {
        SimpleResponse {
            status: 200,
            reason: "OK",
            headers,
            body: Vec::new(),
        }
    }

    pub(crate) fn error(
        status: u16,
        reason: &'static str,
        mut headers: Vec<(String, String)>,
        body: impl Into<Vec<u8>>,
    ) -> Self {
        headers.push((
            "Content-Type".to_string(),
            "text/plain; charset=utf-8".to_string(),
        ));
        headers.push(("X-Content-Type-Options".to_string(), "nosniff".to_string()));
        SimpleResponse {
            status,
            reason,
            headers,
            body: body.into(),
        }
    }
}

pub(crate) enum BodyRead {
    Ok(Vec<u8>),
    TooLarge,
    Charge(ChargeError),
    Err,
}

pub(crate) enum RequestRejection {
    Response(SimpleResponse),
    BudgetExceeded,
}

pub(crate) fn headers_bytes(headers: &[(String, String)]) -> usize {
    headers.iter().fold(0usize, |acc, (k, v)| {
        acc.saturating_add(k.len()).saturating_add(v.len())
    })
}

pub(crate) fn classify(
    req: &RequestView<'_>,
    server: &XhttpServer,
    content_length: Option<u64>,
) -> Classified {
    let cfg = &server.config;
    if !cfg.host.is_empty() && !equal_host(req.host, &cfg.host) {
        return Classified {
            route: Route::NotFound,
            resp_headers: Vec::new(),
        };
    }
    if !server.matches_path(req.decoded_path) {
        return Classified {
            route: Route::NotFound,
            resp_headers: Vec::new(),
        };
    }
    let route = classify_route(req, cfg, content_length);
    let mut resp_headers = base_response_headers(req, cfg);
    if matches!(
        route,
        Route::Options | Route::StreamOne | Route::PacketUp(_)
    ) {
        append_response_padding(&mut resp_headers, cfg);
    }
    Classified {
        route,
        resp_headers,
    }
}

fn classify_route(
    req: &RequestView<'_>,
    cfg: &ResolvedConfig,
    content_length: Option<u64>,
) -> Route {
    if req.method == "OPTIONS" {
        return Route::Options;
    }
    let padding_value = extract_x_padding(req, cfg);
    if !padding::is_valid(
        &padding_value,
        cfg.x_padding_bytes.min,
        cfg.x_padding_bytes.max,
        &cfg.x_padding_method,
    ) {
        return Route::BadPadding;
    }
    let obfs_accepted = cfg.x_padding_obfs_mode && !padding_value.is_empty();
    let (session_id, seq_str) = extract_meta(req, cfg);
    let is_get = req.method == "GET";

    if !is_get && !session_id.is_empty() && seq_str.is_empty() && cfg.mode.allow_stream_up_upload()
    {
        let has_referer = req.header("Referer").is_some_and(|v| !v.is_empty());
        let keepalive = (has_referer || obfs_accepted) && cfg.sc_stream_up_server_secs.max > 0;
        Route::StreamUp {
            session_id: Arc::from(session_id),
            keepalive,
        }
    } else if !is_get
        && !session_id.is_empty()
        && !seq_str.is_empty()
        && cfg.mode.allow_packet_up_upload()
    {
        classify_packet_up(req, cfg, Arc::from(session_id), &seq_str, content_length)
    } else if is_get
        && !session_id.is_empty()
        && seq_str.is_empty()
        && cfg.mode.allow_session_download()
    {
        Route::Download {
            session_id: Arc::from(session_id),
        }
    } else if !is_get && session_id.is_empty() && seq_str.is_empty() && cfg.mode.allow_stream_one()
    {
        Route::StreamOne
    } else {
        Route::NotFound
    }
}

fn classify_packet_up(
    req: &RequestView<'_>,
    cfg: &ResolvedConfig,
    session_id: Arc<str>,
    seq_str: &str,
    content_length: Option<u64>,
) -> Route {
    let (header_payload, cookie_payload) = match extract_header_cookie_payload(req, cfg) {
        Ok(pair) => pair,
        Err(PayloadError::BadHeaderBase64) => {
            return Route::BadRequest("invalid base64 in header's payload\n");
        }
        Err(PayloadError::BadCookieBase64) => {
            return Route::BadRequest("invalid base64 in cookies' payload\n");
        }
        Err(PayloadError::TooLarge) => return Route::PayloadTooLarge,
    };
    let (body_limit, prepaid) = if needs_body_payload(cfg) {
        let limit = cfg.sc_max_each_post_bytes.max - header_payload.len() - cookie_payload.len();
        let Ok(prepaid) = usize::try_from(content_length.unwrap_or_default()) else {
            return Route::PayloadTooLarge;
        };
        if prepaid > limit {
            return Route::PayloadTooLarge;
        }
        (Some(limit), prepaid)
    } else {
        (None, 0)
    };
    if seq_str.is_empty() || !seq_str.bytes().all(|b| b.is_ascii_digit()) {
        return Route::BadRequest("invalid xhttp seq\n");
    }
    let Ok(seq) = seq_str.parse::<u64>() else {
        return Route::BadRequest("invalid xhttp seq\n");
    };
    Route::PacketUp(PacketUpData {
        session_id,
        seq,
        header_payload,
        cookie_payload,
        body_limit,
        prepaid,
    })
}

pub(crate) fn simple_route_response(
    route: &Route,
    resp_headers: Vec<(String, String)>,
) -> Option<SimpleResponse> {
    match route {
        Route::NotFound => Some(SimpleResponse::error(
            404,
            "Not Found",
            resp_headers,
            b"404 page not found\n",
        )),
        Route::Options => Some(SimpleResponse::ok(resp_headers)),
        Route::BadPadding => Some(SimpleResponse::error(
            400,
            "Bad Request",
            resp_headers,
            b"invalid xpadding\n",
        )),
        Route::BadRequest(msg) => Some(SimpleResponse::error(
            400,
            "Bad Request",
            resp_headers,
            msg.as_bytes(),
        )),
        Route::PayloadTooLarge => Some(SimpleResponse::error(
            413,
            "Payload Too Large",
            resp_headers,
            b"body too large\n",
        )),
        _ => None,
    }
}

/// Protocol-agnostic `packet-up` pipeline shared by HTTP/1.1 and HTTP/2.
pub(crate) async fn process_packet_up(
    data: PacketUpData,
    mut resp_headers: Vec<(String, String)>,
    server: &XhttpServer,
    tasks: &Tasks,
    read_body: impl AsyncFnOnce(usize, &mut PacketUpload<'_>) -> BodyRead,
) -> Result<SimpleResponse, ChargeError> {
    let hc_len = data
        .header_payload
        .len()
        .saturating_add(data.cookie_payload.len());
    let initial_bytes = PRE_AUTH_SESSION_OVERHEAD
        .saturating_add(hc_len)
        .saturating_add(headers_bytes(&resp_headers));
    let Some(mut upload) =
        server.begin_packet_up(data.session_id, initial_bytes, data.prepaid, tasks)
    else {
        return Err(ChargeError::BudgetExceeded);
    };
    let body_payload = if let Some(body_limit) = data.body_limit {
        match read_body(body_limit, &mut upload).await {
            BodyRead::Ok(bytes) => bytes,
            BodyRead::TooLarge => {
                return Ok(SimpleResponse::error(
                    413,
                    "Payload Too Large",
                    resp_headers,
                    b"body too large\n",
                ));
            }
            BodyRead::Charge(err) => return Err(err),
            BodyRead::Err => {
                return Ok(SimpleResponse::error(
                    400,
                    "Bad Request",
                    resp_headers,
                    b"failed to read body\n",
                ));
            }
        }
    } else {
        Vec::new()
    };
    let payload = combine_payload(data.header_payload, data.cookie_payload, body_payload);
    let empty_payload = payload.is_empty();
    match upload.push(data.seq, Bytes::from(payload)).await {
        Ok(()) => {}
        Err(PacketPushError::Evicted) => return Err(ChargeError::Evicted),
        Err(err) => {
            return Ok(SimpleResponse::error(
                500,
                "Internal Server Error",
                resp_headers,
                format!("{err}\n").into_bytes(),
            ));
        }
    }
    if empty_payload {
        resp_headers.push(("Cache-Control".to_string(), "no-store".to_string()));
    }
    Ok(SimpleResponse::ok(resp_headers))
}

pub(crate) fn prepare_stream_up<H>(
    session_id: Arc<str>,
    reader: BoxRead,
    mut resp_headers: Vec<(String, String)>,
    server: &XhttpServer,
    tasks: &Tasks,
    encode: impl FnOnce(&[(String, String)]) -> (H, usize),
) -> Result<(Arc<HttpSession>, H), RequestRejection> {
    let (head, head_bytes) = prepare_session_head(&mut resp_headers, server, encode);
    let Some((session, pending)) = server.upsert_for_upload(session_id, head_bytes, tasks) else {
        return Err(RequestRejection::BudgetExceeded);
    };
    if let Err(err) = session.queue.push_reader(reader) {
        let (status, reason) = match err {
            PushError::ReaderExists => (409, "Conflict"),
            PushError::Closed => (500, "Internal Server Error"),
        };
        return Err(RequestRejection::Response(SimpleResponse::error(
            status,
            reason,
            resp_headers,
            format!("{err}\n").into_bytes(),
        )));
    }
    if pending != 0 && !server.reserve_response_head(&session, pending) {
        return Err(RequestRejection::BudgetExceeded);
    }
    Ok((session, head))
}

pub(crate) fn prepare_download<H>(
    session_id: Arc<str>,
    mut resp_headers: Vec<(String, String)>,
    server: &XhttpServer,
    encode: impl FnOnce(&[(String, String)]) -> (H, usize),
) -> Result<(Arc<HttpSession>, H), RequestRejection> {
    let (head, head_bytes) = prepare_session_head(&mut resp_headers, server, encode);
    match server.connect_session(session_id, head_bytes) {
        Ok(session) => Ok((session, head)),
        Err(ConnectError::AlreadyConnected) => {
            Err(RequestRejection::Response(SimpleResponse::error(
                409,
                "Conflict",
                resp_headers,
                b"session already connected\n",
            )))
        }
        Err(ConnectError::BudgetTooSmall) => Err(RequestRejection::BudgetExceeded),
    }
}

fn prepare_session_head<H>(
    headers: &mut Vec<(String, String)>,
    server: &XhttpServer,
    encode: impl FnOnce(&[(String, String)]) -> (H, usize),
) -> (H, usize) {
    let original_len = headers.len();
    append_response_padding(headers, &server.config);
    append_sse_headers(headers, server.config.no_sse_header);
    push_date_if_absent(headers);
    let head = encode(headers);
    headers.truncate(original_len);
    head
}

pub(crate) fn append_sse_headers(headers: &mut Vec<(String, String)>, no_sse_header: bool) {
    headers.push(("X-Accel-Buffering".to_string(), "no".to_string()));
    headers.push(("Cache-Control".to_string(), "no-store".to_string()));
    if !no_sse_header {
        headers.push(("Content-Type".to_string(), "text/event-stream".to_string()));
    }
}

pub(crate) fn combine_payload(mut header: Vec<u8>, cookie: Vec<u8>, body: Vec<u8>) -> Vec<u8> {
    if header.is_empty() && cookie.is_empty() {
        return body;
    }
    header.extend_from_slice(&cookie);
    header.extend_from_slice(&body);
    header
}

pub(crate) fn push_date_if_absent(headers: &mut Vec<(String, String)>) {
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("date")) {
        headers.push(("Date".to_string(), http_date_now()));
    }
}

fn http_date_now() -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let dow = usize::try_from(days.rem_euclid(7)).unwrap_or(0);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let day_name = DAYS.get(dow).copied().unwrap_or("Thu");
    let month_name = MONTHS
        .get(usize::try_from(month - 1).unwrap_or(0))
        .copied()
        .unwrap_or("Jan");
    format!("{day_name}, {day:02} {month_name} {year:04} {hour:02}:{min:02}:{sec:02} GMT")
}

pub(crate) async fn write_keepalive<W: AsyncWrite + Unpin>(
    writer: &mut W,
    padding_bytes: Range,
    interval_secs: Range,
    stop: &CancellationToken,
) {
    loop {
        if stop.is_cancelled() {
            return;
        }
        let len = padding_bytes.rand();
        if len > 0 {
            let chunk = vec![b'X'; len];
            let write_fut = async {
                writer.write_all(&chunk).await?;
                writer.flush().await
            };
            tokio::select! {
                biased;
                () = stop.cancelled() => return,
                res = write_fut => {
                    if res.is_err() {
                        return;
                    }
                }
            }
        }
        let wait = Duration::from_secs(interval_secs.rand() as u64);
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            () = tokio::time::sleep(wait) => {}
        }
    }
}
