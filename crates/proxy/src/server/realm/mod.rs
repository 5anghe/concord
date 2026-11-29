mod state;
#[cfg(test)]
mod tests;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use concord_common::serve::{InboundCx, Peer, ServeFuture, StreamService};
use concord_config::listener::Hysteria2RealmServer;
use concord_tls::server::TlsServer;
use futures_util::Stream;
use http::header::{AUTHORIZATION, CACHE_CONTROL, CONNECTION, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use percent_encoding::percent_decode_str;
use regex::Regex;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

use self::state::{
    ConnectStartError, NONCE_HEX_LEN, OBFS_HEX_LEN, REAPER_INTERVAL, RealmState, RegisterError,
    SESSION_TTL, Session, SessionEvent, StartedConnect, extract_client_ip, validate_addresses,
    validate_hex,
};
use super::certs::ServerCerts;
use super::{ServerEnv, ServerError, TlsSetup};
use crate::util::lock;

const MAX_BODY: usize = 4 << 10;
const READ_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

type RespBody = BoxBody<Bytes, Infallible>;
type Resp = Response<RespBody>;

#[derive(Clone, PartialEq, Eq)]
struct RealmKey {
    token: String,
    max_realms: usize,
    max_realms_per_ip: usize,
    trusted_proxy_header: String,
    realm_name_pattern: String,
}

impl RealmKey {
    fn from_config(config: &Hysteria2RealmServer) -> Self {
        RealmKey {
            token: config.token.clone(),
            max_realms: config.max_realms,
            max_realms_per_ip: config.max_realms_per_ip,
            trusted_proxy_header: config.trusted_proxy_header.clone(),
            realm_name_pattern: config.realm_name_pattern.clone(),
        }
    }
}

struct RealmCore {
    state: Arc<RealmState>,
    stop: CancellationToken,
}

impl Drop for RealmCore {
    fn drop(&mut self) {
        self.stop.cancel();
        self.state.close_all();
    }
}

/// Carries a realm listener's live state across profile reloads when its state-owning
/// configuration is unchanged, while letting the state shut down as soon as the last
/// active `Realm` service drops.
#[derive(Default)]
pub(super) struct Kept(Mutex<Option<(RealmKey, Weak<RealmCore>)>>);

pub(super) struct Realm {
    core: Arc<RealmCore>,
    tls: Option<(TlsServer, ServerCerts)>,
}

impl Realm {
    pub(super) fn new(
        config: &Hysteria2RealmServer,
        kept: &Kept,
        env: &ServerEnv<'_>,
    ) -> Result<Arc<Self>, ServerError> {
        let pattern = Regex::new(&config.realm_name_pattern).map_err(|err| {
            ServerError::Invalid(format!(
                "invalid realm name pattern {:?}: {err}",
                config.realm_name_pattern
            ))
        })?;
        let tls = match &config.tls {
            Some(tls) => {
                let setup = TlsSetup::new(tls, None, env)?;
                // mihomo `listener/hysteria2_realm/server.go:59` never sets `NextProtos`,
                // so the realm server negotiates HTTP/1.1 without advertising ALPN.
                let server = TlsServer::new(&setup.options(Vec::new()))?;
                Some((server, setup.certs))
            }
            None => None,
        };
        let key = RealmKey::from_config(config);
        let core = {
            let mut slot = lock(&kept.0);
            if let Some((prev_key, prev_core)) = slot.as_ref()
                && prev_key == &key
                && let Some(core) = prev_core.upgrade()
            {
                core
            } else {
                let state = Arc::new(RealmState::new(
                    config.token.clone(),
                    config.max_realms,
                    config.max_realms_per_ip,
                    config.trusted_proxy_header.clone(),
                    pattern,
                ));
                let stop = CancellationToken::new();
                let reaper_state = state.clone();
                let reaper_stop = stop.clone();
                env.tasks.spawn(async move {
                    let mut ticker = tokio::time::interval(REAPER_INTERVAL);
                    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        tokio::select! {
                            () = reaper_stop.cancelled() => return,
                            _ = ticker.tick() => reaper_state.reap_expired(Instant::now()),
                        }
                    }
                });
                let core = Arc::new(RealmCore { state, stop });
                *slot = Some((key, Arc::downgrade(&core)));
                core
            }
        };
        Ok(Arc::new(Realm { core, tls }))
    }
}

impl StreamService for Realm {
    fn serve(self: Arc<Self>, stream: TcpStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture {
        Box::pin(async move {
            let state = self.core.state.clone();
            let stop = self.core.stop.clone();
            match &self.tls {
                Some((tls, _)) => {
                    let Ok(tls_stream) = tls.accept(stream).await else {
                        return;
                    };
                    cx.tasks
                        .spawn(serve_conn(tls_stream, peer.src, state, stop));
                }
                None => {
                    cx.tasks.spawn(serve_conn(stream, peer.src, state, stop));
                }
            }
        })
    }
}

async fn serve_conn<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    io: S,
    remote: SocketAddr,
    state: Arc<RealmState>,
    stop: CancellationToken,
) {
    let service = service_fn(move |req: Request<Incoming>| {
        let state = state.clone();
        async move { Ok::<Resp, Infallible>(route(req, remote, &state).await) }
    });
    let conn = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(READ_HEADER_TIMEOUT)
        .title_case_headers(true)
        .serve_connection(TokioIo::new(io), service);
    tokio::pin!(conn);
    tokio::select! {
        _ = &mut conn => {}
        () = stop.cancelled() => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}

fn json_resp(status: StatusCode, value: Value) -> Resp {
    let mut body = serde_json::to_vec(&value).unwrap_or_default();
    body.push(b'\n');
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)).boxed())
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).boxed()))
}

fn err_resp(status: StatusCode, code: &str, msg: &str) -> Resp {
    json_resp(status, json!({ "error": code, "message": msg }))
}

fn empty_resp(status: StatusCode) -> Resp {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::new()).boxed())
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()).boxed()))
}

fn bearer(req: &Request<Incoming>) -> &str {
    req.headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("")
}

fn decode_seg(seg: &str) -> Option<String> {
    percent_decode_str(seg).decode_utf8().ok().map(Into::into)
}

async fn read_json(body: Incoming, allow_empty: bool) -> Option<Option<Value>> {
    let bytes = Limited::new(body, MAX_BODY)
        .collect()
        .await
        .ok()?
        .to_bytes();
    if bytes.is_empty() {
        return allow_empty.then_some(None);
    }
    let val = serde_json::from_slice(&bytes).ok()?;
    Some(Some(val))
}

fn parse_string_list(val: &Value, key: &str) -> Option<Vec<String>> {
    let arr = val.get(key)?.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(item.as_str()?.to_owned());
    }
    Some(out)
}

fn method_not_allowed() -> Resp {
    err_resp(
        StatusCode::METHOD_NOT_ALLOWED,
        "bad_request",
        "method not allowed",
    )
}

async fn route(req: Request<Incoming>, remote: SocketAddr, state: &Arc<RealmState>) -> Resp {
    let path = req.uri().path().to_owned();
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let method = req.method().clone();
    match segs.as_slice() {
        ["v1", id] => match method {
            Method::POST => handle_register(req, id, remote, state).await,
            Method::DELETE => handle_deregister(&req, id, state),
            _ => method_not_allowed(),
        },
        ["v1", id, "events"] => match method {
            Method::GET => handle_events(&req, id, state),
            _ => method_not_allowed(),
        },
        ["v1", id, "heartbeat"] => match method {
            Method::POST => handle_heartbeat(req, id, state).await,
            _ => method_not_allowed(),
        },
        ["v1", id, "connect"] => match method {
            Method::POST => handle_connect(req, id, state).await,
            _ => method_not_allowed(),
        },
        ["v1", id, "connects", nonce] => match method {
            Method::POST => handle_connect_response(req, id, nonce, state).await,
            _ => method_not_allowed(),
        },
        _ => err_resp(StatusCode::NOT_FOUND, "not_found", "unknown path"),
    }
}

fn parse_realm_id(raw_id: &str, state: &RealmState) -> Option<String> {
    let id = decode_seg(raw_id)?;
    state.valid_realm_id(&id).then_some(id)
}

fn invalid_realm_resp() -> Resp {
    err_resp(StatusCode::BAD_REQUEST, "bad_request", "invalid realm name")
}

async fn handle_register(
    req: Request<Incoming>,
    raw_id: &str,
    remote: SocketAddr,
    state: &RealmState,
) -> Resp {
    let Some(id) = parse_realm_id(raw_id, state) else {
        return invalid_realm_resp();
    };
    if !state.check_realm_token(bearer(&req)) {
        return err_resp(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "invalid realm token",
        );
    }
    let header_val = (!state.proxy_header.is_empty())
        .then(|| {
            req.headers()
                .get(state.proxy_header.as_str())
                .and_then(|v| v.to_str().ok())
        })
        .flatten();
    let ip = extract_client_ip(header_val, remote);
    let Some(Some(body)) = read_json(req.into_body(), false).await else {
        return err_resp(StatusCode::BAD_REQUEST, "bad_request", "invalid json");
    };
    let addrs = parse_string_list(&body, "addresses").unwrap_or_default();
    if let Some(msg) = validate_addresses(&addrs) {
        return err_resp(StatusCode::BAD_REQUEST, "bad_request", &msg);
    }
    match state.register(id, addrs, ip, Instant::now()) {
        Ok(session_id) => json_resp(
            StatusCode::OK,
            json!({ "session_id": session_id, "ttl": SESSION_TTL.as_secs() }),
        ),
        Err(RegisterError::RealmTaken) => err_resp(
            StatusCode::CONFLICT,
            "realm_taken",
            "realm already registered",
        ),
        Err(RegisterError::RealmLimit) => err_resp(
            StatusCode::TOO_MANY_REQUESTS,
            "realm_limit_reached",
            "global realm limit reached",
        ),
        Err(RegisterError::IpLimit) => err_resp(
            StatusCode::TOO_MANY_REQUESTS,
            "ip_limit_reached",
            "per-ip realm limit reached",
        ),
    }
}

fn handle_deregister(req: &Request<Incoming>, raw_id: &str, state: &RealmState) -> Resp {
    let Some(id) = parse_realm_id(raw_id, state) else {
        return invalid_realm_resp();
    };
    let Some(sess) = state.session_for(&id, bearer(req), Instant::now()) else {
        return err_resp(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "invalid session token",
        );
    };
    state.deregister(&sess);
    empty_resp(StatusCode::NO_CONTENT)
}

async fn handle_heartbeat(req: Request<Incoming>, raw_id: &str, state: &RealmState) -> Resp {
    let Some(id) = parse_realm_id(raw_id, state) else {
        return invalid_realm_resp();
    };
    let now = Instant::now();
    let Some(sess) = state.session_for(&id, bearer(&req), now) else {
        return err_resp(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "invalid session token",
        );
    };
    let Some(body) = read_json(req.into_body(), true).await else {
        return err_resp(StatusCode::BAD_REQUEST, "bad_request", "invalid json");
    };
    let addresses = match body {
        Some(val) if val.get("addresses").is_some_and(|v| !v.is_null()) => {
            let Some(addrs) = parse_string_list(&val, "addresses") else {
                return err_resp(StatusCode::BAD_REQUEST, "bad_request", "invalid json");
            };
            if let Some(msg) = validate_addresses(&addrs) {
                return err_resp(StatusCode::BAD_REQUEST, "bad_request", &msg);
            }
            Some(addrs)
        }
        _ => None,
    };
    if !state.heartbeat(&sess, addresses, Instant::now()) {
        return err_resp(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "invalid session token",
        );
    }
    json_resp(StatusCode::OK, json!({ "ttl": SESSION_TTL.as_secs() }))
}

struct SseStream {
    state: Arc<RealmState>,
    sess: Arc<Mutex<Session>>,
    epoch: u64,
    rx: Option<mpsc::Receiver<SessionEvent>>,
    done: CancellationToken,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl Drop for SseStream {
    fn drop(&mut self) {
        if let Some(rx) = self.rx.take() {
            self.state.return_events(&self.sess, self.epoch, rx);
        }
    }
}

impl Stream for SseStream {
    type Item = Result<Frame<Bytes>, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.done.is_cancelled() || self.cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        let Some(rx) = self.rx.as_mut() else {
            return Poll::Ready(None);
        };
        match rx.poll_recv(cx) {
            Poll::Ready(Some(ev)) => {
                let data = serde_json::to_string(&ev.data).unwrap_or_default();
                let chunk = format!("event: {}\ndata: {data}\n\n", ev.kind);
                Poll::Ready(Some(Ok(Frame::data(Bytes::from(chunk)))))
            }
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn handle_events(req: &Request<Incoming>, raw_id: &str, state: &Arc<RealmState>) -> Resp {
    let Some(id) = parse_realm_id(raw_id, state) else {
        return invalid_realm_resp();
    };
    let Some(sess) = state.session_for(&id, bearer(req), Instant::now()) else {
        return err_resp(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "invalid session token",
        );
    };
    let Some((epoch, rx, done)) = state.take_events(&sess) else {
        return err_resp(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "invalid session token",
        );
    };
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/event-stream")
        .header(CACHE_CONTROL, "no-cache");
    if req.version() == Version::HTTP_11 {
        builder = builder.header(CONNECTION, "keep-alive");
    }
    let cancelled = Box::pin(done.clone().cancelled_owned());
    let stream = SseStream {
        state: state.clone(),
        sess,
        epoch,
        rx: Some(rx),
        done,
        cancelled,
    };
    builder
        .body(StreamBody::new(stream).boxed())
        .unwrap_or_else(|_| empty_resp(StatusCode::INTERNAL_SERVER_ERROR))
}

struct PendingGuard<'a> {
    state: &'a RealmState,
    sess: &'a Arc<Mutex<Session>>,
    nonce: &'a str,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.state.cancel_pending(self.sess, self.nonce);
    }
}

async fn handle_connect(req: Request<Incoming>, raw_id: &str, state: &RealmState) -> Resp {
    let Some(id) = parse_realm_id(raw_id, state) else {
        return invalid_realm_resp();
    };
    if !state.check_realm_token(bearer(&req)) {
        return err_resp(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "invalid realm token",
        );
    }
    let Some(Some(body)) = read_json(req.into_body(), false).await else {
        return err_resp(StatusCode::BAD_REQUEST, "bad_request", "invalid json");
    };
    let client_addrs = parse_string_list(&body, "addresses").unwrap_or_default();
    if let Some(msg) = validate_addresses(&client_addrs) {
        return err_resp(StatusCode::BAD_REQUEST, "bad_request", &msg);
    }
    let nonce = body
        .get("nonce")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    if let Some(msg) = validate_hex("nonce", &nonce, NONCE_HEX_LEN) {
        return err_resp(StatusCode::BAD_REQUEST, "bad_request", &msg);
    }
    let obfs = body
        .get("obfs")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    if let Some(msg) = validate_hex("obfs", &obfs, OBFS_HEX_LEN) {
        return err_resp(StatusCode::BAD_REQUEST, "bad_request", &msg);
    }
    let StartedConnect {
        sess,
        addresses: mut server_addrs,
        rx,
        done,
    } = match state.start_connect(&id, client_addrs, &nonce, &obfs, Instant::now()) {
        Ok(started) => started,
        Err(ConnectStartError::NotFound) => {
            return err_resp(
                StatusCode::NOT_FOUND,
                "realm_not_found",
                "realm not registered",
            );
        }
        Err(ConnectStartError::RateLimited(msg)) => {
            return err_resp(StatusCode::SERVICE_UNAVAILABLE, "rate_limited", msg);
        }
    };
    let _pending_guard = PendingGuard {
        state,
        sess: &sess,
        nonce: &nonce,
    };
    let waited = tokio::select! {
        res = rx => match res {
            Ok(fresh) => Some(fresh),
            Err(_) => {
                return err_resp(StatusCode::NOT_FOUND, "realm_not_found", "realm not registered");
            }
        },
        () = done.cancelled() => {
            return err_resp(StatusCode::NOT_FOUND, "realm_not_found", "realm not registered");
        }
        () = tokio::time::sleep(CONNECT_TIMEOUT) => None,
    };
    if let Some(fresh) = waited
        && !fresh.is_empty()
    {
        server_addrs = fresh;
    }
    json_resp(
        StatusCode::OK,
        json!({ "addresses": server_addrs, "nonce": nonce, "obfs": obfs }),
    )
}

async fn handle_connect_response(
    req: Request<Incoming>,
    raw_id: &str,
    raw_nonce: &str,
    state: &RealmState,
) -> Resp {
    let Some(id) = parse_realm_id(raw_id, state) else {
        return invalid_realm_resp();
    };
    let nonce = decode_seg(raw_nonce).unwrap_or_default();
    if let Some(msg) = validate_hex("nonce", &nonce, NONCE_HEX_LEN) {
        return err_resp(StatusCode::BAD_REQUEST, "bad_request", &msg);
    }
    let Some(sess) = state.session_for(&id, bearer(&req), Instant::now()) else {
        return err_resp(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "invalid session token",
        );
    };
    let Some(Some(body)) = read_json(req.into_body(), false).await else {
        return err_resp(StatusCode::BAD_REQUEST, "bad_request", "invalid json");
    };
    let addrs = parse_string_list(&body, "addresses").unwrap_or_default();
    if let Some(msg) = validate_addresses(&addrs) {
        return err_resp(StatusCode::BAD_REQUEST, "bad_request", &msg);
    }
    if !state.deliver_pending(&sess, &nonce, addrs) {
        return err_resp(
            StatusCode::NOT_FOUND,
            "attempt_not_found",
            "no pending attempt for nonce",
        );
    }
    empty_resp(StatusCode::NO_CONTENT)
}
