use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use concord_common::HttpFacts;
use concord_common::intercept::{Reject, Route, RuleLabel, UpstreamRequest};
use concord_config::builtin::Reject as RejectPolicy;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, HOST, LOCATION, UPGRADE, USER_AGENT};
use http::{Extensions, HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Version};
use http_body_util::BodyExt;
use hyper::body::{Body as HttpBody, Incoming};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::body::{
    Body, DataHook, EndHook, ExchangeBody, Tap, empty, file_body, from_incoming, full,
};
use crate::body_pool::BodyLease;
use crate::capture::{AnsweredBy, Cap};
use crate::forward::request_text;
use crate::headers::{
    is_streamed_request, remove_hop_by_hop, text, to_list, version_text, with_host,
};
use crate::heads::Heads;
use crate::rules::{LocalBody, RequestScan, UrlAction, tiny_gif};
use crate::session::{ActivityGuard, Routed, Session};
use crate::target::{TargetUrl, default_port};

pub(crate) const RULE_URL_REWRITE: &str = "URL-REWRITE";
pub(crate) const RULE_MAP_LOCAL: &str = "MAP-LOCAL";
pub(crate) const RULE_SCRIPT: &str = "SCRIPT";

#[derive(Debug)]
pub(crate) struct Abort;

impl std::fmt::Display for Abort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("aborted by a script")
    }
}

impl std::error::Error for Abort {}

/// Why a response could not be passed on.
pub(crate) enum ReplyError {
    Abort,
    Failed(String),
}

impl From<std::io::Error> for ReplyError {
    fn from(err: std::io::Error) -> Self {
        ReplyError::Failed(err.to_string())
    }
}

pub(crate) struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

/// One exchange as it passes the rules.
pub(crate) struct Target {
    pub url: TargetUrl,
    pub rewritten: bool,
    /// An upgrade, a WebSocket, which HTTP/2 cannot carry upstream.
    pub http1: bool,
    /// The version the client spoke, as a head's first line writes it.
    pub version: &'static str,
    pub id: String,
    pub answer: Option<Answer>,
    pub abort: bool,
    /// Set once a request body a rewrite limits proves longer than the limit.
    pub over_limit: Option<Arc<AtomicBool>>,
    pub cap: Cap,
}

impl Target {
    fn past_limit(&self) -> bool {
        let over = self.over_limit.as_ref();
        over.is_some_and(|over| over.load(Ordering::Relaxed))
    }

    pub(crate) fn request_id(&mut self) -> String {
        if self.id.is_empty() {
            self.id = new_request_id();
        }
        self.id.clone()
    }
}

/// The request about to go upstream.
pub(crate) struct OutRequest {
    pub method: Method,
    pub headers: HeaderMap,
    pub host: Option<String>,
    pub url: TargetUrl,
    pub body: ExchangeBody,
    pub has_body: bool,
    /// Chunked or awaiting 100 Continue as it arrived: never overwritten, whatever the head says since.
    pub streamed: bool,
}

impl OutRequest {
    pub fn host_header(&self) -> String {
        self.host
            .clone()
            .unwrap_or_else(|| self.url.authority.clone())
    }
}

/// What the response phase needs to know of the request that was sent.
pub(crate) struct Sent {
    pub method: Method,
    pub url: TargetUrl,
    pub headers: HeaderMap,
    pub host: String,
}

impl Sent {
    /// The request as sent, with its headers only when a response rule reads them.
    fn of(out: &OutRequest, with_headers: bool) -> Sent {
        Sent {
            method: out.method.clone(),
            url: out.url.clone(),
            headers: if with_headers {
                out.headers.clone()
            } else {
                HeaderMap::new()
            },
            host: if with_headers {
                out.host_header()
            } else {
                String::new()
            },
        }
    }
}

/// Keeps `Content-Length` true to the body, which has a length only when it is known.
pub(crate) fn set_length(headers: &mut HeaderMap, length: Option<u64>) {
    match length {
        Some(length) => {
            headers.insert(CONTENT_LENGTH, HeaderValue::from(length));
            headers.remove(http::header::TRANSFER_ENCODING);
        }
        None => {
            headers.remove(CONTENT_LENGTH);
        }
    }
}

pub(crate) fn new_request_id() -> String {
    let mut id = [0u8; 8];
    rand::rng().fill_bytes(&mut id);
    hex::encode(id)
}

pub(crate) fn has_response_body(method: &Method, status: StatusCode) -> bool {
    method != Method::HEAD
        && status.as_u16() >= 200
        && status != StatusCode::NO_CONTENT
        && status != StatusCode::NOT_MODIFIED
}

fn request_host(parts: &http::request::Parts) -> String {
    let header = text(&parts.headers, HOST);
    if !header.is_empty() {
        return header.to_string();
    }
    parts
        .uri
        .authority()
        .map(|authority| authority.as_str().to_string())
        .unwrap_or_default()
}

/// A local answer whose body may be a file, sent as it is read.
async fn answer_local(
    cap: &Cap,
    status: StatusCode,
    mut headers: HeaderMap,
    body: LocalBody,
    guard: ActivityGuard,
    tasks: &concord_common::Tasks,
) -> Response<Body> {
    let (home, path) = match body {
        LocalBody::Bytes(bytes) => return local(cap, status, headers, bytes, guard),
        LocalBody::File { home, path } => (home, path),
    };
    let (body, len) = match file_body(home, path.clone(), tasks).await {
        Ok(opened) => opened,
        Err(err) => {
            let message = format!("map-local {} cannot be read: {err}", path.display());
            tracing::warn!("[MITM] {message}");
            cap.fail(&message);
            return local(
                cap,
                StatusCode::BAD_GATEWAY,
                HeaderMap::new(),
                Bytes::new(),
                guard,
            );
        }
    };
    headers.insert(CONTENT_LENGTH, HeaderValue::from(len));
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    tap_response(cap, response, move || drop(guard))
}

/// Records the answer's head and counts and keeps its body as it passes; `done` runs after the
/// exchange finishes, once the body ends however it ends.
fn tap_response(
    cap: &Cap,
    response: Response<Body>,
    done: impl FnOnce() + Send + 'static,
) -> Response<Body> {
    cap.responded(response.status().as_u16(), || to_list(response.headers()));
    let on_data = cap.is_some().then(|| {
        let counter = cap.clone();
        Box::new(move |data: &Bytes| {
            counter.add_response_size(data.len());
            counter.keep_response(data);
        }) as DataHook
    });
    let finisher = cap.clone();
    response.map(|body| {
        let on_end: EndHook = Box::new(move || {
            finisher.finish();
            done();
        });
        Tap::new(body, on_data, Some(on_end)).boxed_unsync()
    })
}

fn bare(status: StatusCode) -> Response<Body> {
    let mut response = Response::new(empty());
    *response.status_mut() = status;
    response
}

fn aborted(cap: &Cap, error: &str) -> Abort {
    cap.fail(error);
    cap.finish();
    Abort
}

fn local(
    cap: &Cap,
    status: StatusCode,
    mut headers: HeaderMap,
    body: impl Into<Bytes>,
    guard: ActivityGuard,
) -> Response<Body> {
    let body = body.into();
    headers.insert(CONTENT_LENGTH, HeaderValue::from(body.len()));
    cap.responded(status.as_u16(), || to_list(&headers));
    cap.add_response_size(body.len());
    cap.keep_response(&body);
    cap.finish();
    drop(guard);
    let mut response = Response::new(full(body));
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}

/// The reply a REJECT variant asks for, by the name it leaves in the chain.
fn reject_action(route: &Route) -> UrlAction {
    match route
        .chain
        .first()
        .and_then(|exit| RejectPolicy::named(exit))
    {
        Some(RejectPolicy::TinyGif) => UrlAction::RejectImg,
        Some(RejectPolicy::Dict) => UrlAction::RejectDict,
        Some(RejectPolicy::Array) => UrlAction::RejectArray,
        Some(RejectPolicy::Ok200) => UrlAction::Reject200,
        Some(RejectPolicy::Reject | RejectPolicy::Drop | RejectPolicy::NoDrop) | None => {
            UrlAction::Reject
        }
    }
}

/// What the request shows the rules once the rules before the dial have run.
fn http_facts(out: &OutRequest) -> Arc<HttpFacts> {
    Arc::new(HttpFacts {
        url: out.url.raw.as_str().into(),
        host: out.url.host.to_ascii_lowercase().into(),
        user_agent: out
            .headers
            .get(USER_AGENT)
            .and_then(|agent| agent.to_str().ok())
            .map(Into::into),
    })
}

/// Why a request did not go upstream.
pub(crate) enum Unsent {
    /// The rules rejected it with this reply.
    Answer(StatusCode, HeaderMap, Vec<u8>),
    /// The rules rejected it without one.
    Drop,
    Failed(String),
}

fn reject_response(action: UrlAction) -> (StatusCode, Option<&'static str>, Vec<u8>) {
    match action {
        UrlAction::Reject => (StatusCode::NOT_FOUND, None, Vec::new()),
        UrlAction::RejectImg => (StatusCode::OK, Some("image/gif"), tiny_gif()),
        UrlAction::RejectDict => (StatusCode::OK, Some("application/json"), b"{}".to_vec()),
        UrlAction::RejectArray => (StatusCode::OK, Some("application/json"), b"[]".to_vec()),
        _ => (StatusCode::OK, None, Vec::new()),
    }
}

impl Session {
    fn request_url(&self, parts: &http::request::Parts, host: &str) -> Option<TargetUrl> {
        let authority = if let Some(authority) = parts.uri.authority() {
            authority.as_str().to_string()
        } else if !host.is_empty() {
            host.to_string()
        } else if self.flow.port == default_port(self.https()) {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.flow.port)
        };
        let path = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
        TargetUrl::from_request(self.https(), &authority, path)
    }

    /// Lists a request that went out on no connection, as one closed at once, under the
    /// rule that answered it.
    pub(crate) fn answered(&self, target: &Target, answer: AnsweredBy, rule: &str, payload: &str) {
        if !target.cap.is_some() {
            return;
        }
        target.cap.answered(answer);
        let flow = self.upstream_flow(&target.url.host, target.url.port);
        let chain = [Arc::<str>::from(match answer {
            AnsweredBy::Reject => "REJECT",
            AnsweredBy::Redirect => "REDIRECT",
            AnsweredBy::MapLocal => "MAP-LOCAL",
            AnsweredBy::Script => "SCRIPT",
        })];
        let rule = RuleLabel {
            name: rule.into(),
            payload: payload.into(),
            index: None,
        };
        target.cap.routed(&chain, Some(&rule));
        if let Some(id) = self
            .core
            .shared
            .dialer
            .record_closed(&flow, &chain, Some(&rule))
        {
            target.cap.attach(Some(&id));
        }
    }

    /// Routes a request the session's route may not hold for; `None` leaves it to the
    /// session's.
    pub(crate) fn route_request<'a>(
        &'a self,
        out: &OutRequest,
        target: &'a Target,
    ) -> impl Future<Output = Result<Option<Routed>, Unsent>> + Send + 'a {
        let apart = self
            .routes_apart(&out.url.host, out.url.port)
            .then(|| (out.url.clone(), http_facts(out)));
        async move {
            match apart {
                Some((url, http)) => self.routed(&url, http, target).await,
                None => Ok(None),
            }
        }
    }

    async fn routed(
        &self,
        url: &TargetUrl,
        http: Arc<HttpFacts>,
        target: &Target,
    ) -> Result<Option<Routed>, Unsent> {
        let flow = self.upstream_flow(&url.host, url.port);
        let dialer = &self.core.shared.dialer;
        let request = UpstreamRequest {
            flow: flow.clone(),
            hold: false,
            http: Some(http.clone()),
        };
        let route = match dialer.route(&request).await {
            Ok(route) => route,
            Err(failure) => {
                if !failure.chain.is_empty() {
                    target.cap.routed(&failure.chain, failure.rule.as_ref());
                    if let Some(id) =
                        dialer.record_closed(&flow, &failure.chain, failure.rule.as_ref())
                    {
                        target.cap.attach(Some(&id));
                    }
                }
                return Err(Unsent::Failed(failure.error.to_string()));
            }
        };
        let Some(reject) = route.reject_kind() else {
            return Ok(Some(Routed {
                route: Some(route),
                http,
            }));
        };
        target.cap.answered(AnsweredBy::Reject);
        target.cap.routed(&route.chain, route.rule.as_ref());
        if let Some(id) = dialer.record_closed(&flow, &route.chain, route.rule.as_ref()) {
            target.cap.attach(Some(&id));
        }
        let exit = route.chain.first().map_or("", |exit| &**exit);
        match &route.rule {
            Some(rule) => tracing::info!(
                "[MITM] {exit} {} (match {}/{})",
                url.raw,
                rule.name,
                rule.payload
            ),
            None => tracing::info!("[MITM] {exit} {}", url.raw),
        }
        if reject == Reject::Drop {
            return Err(Unsent::Drop);
        }
        let (status, content_type, data) = reject_response(reject_action(&route));
        let mut headers = HeaderMap::new();
        if let Some(content_type) = content_type {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
        }
        Err(Unsent::Answer(status, headers, data))
    }

    fn unsent(
        &self,
        unsent: Unsent,
        cap: &Cap,
        guard: ActivityGuard,
    ) -> Result<Response<Body>, Abort> {
        match unsent {
            Unsent::Answer(status, headers, data) => Ok(local(cap, status, headers, data, guard)),
            Unsent::Drop => Err(aborted(cap, "rejected by the rules")),
            Unsent::Failed(message) => self.proxy_error(cap, &message, guard),
        }
    }

    /// Header rewrites, then a URL rewrite and Map Local, in Surge's order: the answer the
    /// last two give in place of the server's, or `None` when the request goes on.
    fn rewrite_head(
        &self,
        out: &mut OutRequest,
        target: &mut Target,
        scan: &mut RequestScan,
    ) -> Option<(StatusCode, HeaderMap, LocalBody)> {
        if self.rewrite_request_headers(out, target, scan) {
            *scan = self.core.config.rules.scan_request(&out.url.raw);
        }
        target.url = out.url.clone();
        let answer = if scan.url_rewrites.is_empty() && scan.map_locals.is_empty() {
            None
        } else {
            let version = target.version;
            let head = || request_text(out, version);
            self.answer_locally(&Heads::new(Some(&head), None), target, scan)
        };
        if answer.is_none() && target.rewritten {
            out.url = target.url.clone();
            out.host = None;
        }
        answer
    }

    /// The answer a URL rewrite or Map Local gives in place of the server's, or `None` when
    /// the request goes on, perhaps to the URL a rewrite moved it to.
    fn answer_locally(
        &self,
        heads: &Heads<'_>,
        target: &mut Target,
        scan: &mut RequestScan,
    ) -> Option<(StatusCode, HeaderMap, LocalBody)> {
        let rules = &self.core.config.rules;
        if let Some((rule, replaced)) = rules.rewrite_url_from(scan, &target.url.raw, heads) {
            match rule.action {
                UrlAction::Redirect302 | UrlAction::Redirect307 => {
                    target.cap.note(
                        "url-rewrite",
                        "",
                        rule.action.name(),
                        rule.module.as_deref(),
                    );
                    self.answered(
                        target,
                        AnsweredBy::Redirect,
                        RULE_URL_REWRITE,
                        rule.source(),
                    );
                    tracing::info!(
                        "[MITM] {} {} --> {replaced}",
                        rule.action.name(),
                        target.url.raw
                    );
                    let mut headers = HeaderMap::new();
                    if let Ok(location) = HeaderValue::from_str(&replaced) {
                        headers.insert(LOCATION, location);
                    }
                    let status = if rule.action == UrlAction::Redirect307 {
                        StatusCode::TEMPORARY_REDIRECT
                    } else {
                        StatusCode::FOUND
                    };
                    return Some((status, headers, LocalBody::Bytes(Bytes::new())));
                }
                UrlAction::Header => match TargetUrl::parse_http(&replaced) {
                    Some(rewritten) => {
                        target.cap.note(
                            "url-rewrite",
                            "",
                            rule.action.name(),
                            rule.module.as_deref(),
                        );
                        tracing::info!("[MITM] rewrite {} --> {}", target.url.raw, rewritten.raw);
                        target.url = rewritten;
                        target.rewritten = true;
                        *scan = rules.scan_request(&target.url.raw);
                    }
                    None => tracing::warn!(
                        "[MITM] rewrite of {} gave {replaced:?}, which is not an http or https URL",
                        target.url.raw
                    ),
                },
                action => {
                    target
                        .cap
                        .note("url-rewrite", "", action.name(), rule.module.as_deref());
                    self.answered(target, AnsweredBy::Reject, RULE_URL_REWRITE, rule.source());
                    tracing::info!("[MITM] {} {}", action.name(), target.url.raw);
                    let (status, content_type, data) = reject_response(action);
                    let mut headers = HeaderMap::new();
                    if let Some(content_type) = content_type {
                        headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
                    }
                    return Some((status, headers, LocalBody::Bytes(data.into())));
                }
            }
        }
        let rule = rules.map_local_from(scan, &target.url.raw, heads)?;
        target.cap.note("map-local", "", "", rule.module.as_deref());
        self.answered(target, AnsweredBy::MapLocal, RULE_MAP_LOCAL, rule.source());
        tracing::info!("[MITM] map local {}", target.url.raw);
        Some((rule.status, rule.header.clone(), rule.body.clone()))
    }

    pub(crate) async fn handle(
        self: Arc<Self>,
        mut request: Request<Incoming>,
        guard: ActivityGuard,
    ) -> Result<Response<Body>, Abort> {
        if request.method() == Method::CONNECT {
            return Ok(bare(StatusCode::METHOD_NOT_ALLOWED));
        }
        let upgrading = !text(request.headers(), UPGRADE).is_empty();
        let client_upgrade = upgrading.then(|| hyper::upgrade::on(&mut request));
        let (mut parts, incoming) = request.into_parts();
        let in_host = request_host(&parts);
        let Some(url) = self.request_url(&parts, &in_host) else {
            return Ok(bare(StatusCode::BAD_REQUEST));
        };
        let cap = self.core.shared.captures.begin(
            parts.method.as_str(),
            &url.raw,
            version_text(parts.version),
            || with_host(&parts.headers, &in_host),
        );
        let has_body = !incoming.is_end_stream();
        let length = incoming.size_hint().exact();
        let mut body = from_incoming(incoming);
        if has_body && cap.is_some() {
            let counter = cap.clone();
            body = Tap::new(
                body,
                Some(Box::new(move |data| counter.add_request_size(data.len()))),
                None,
            )
            .boxed_unsync();
        }
        parts.headers.remove(HOST);
        let mut target = Target {
            url,
            rewritten: false,
            http1: upgrading,
            version: version_text(parts.version),
            id: String::new(),
            answer: None,
            abort: false,
            over_limit: None,
            cap: cap.clone(),
        };
        let mut out = OutRequest {
            method: parts.method.clone(),
            streamed: is_streamed_request(&parts.headers),
            headers: std::mem::take(&mut parts.headers),
            host: Some(in_host),
            url: target.url.clone(),
            body: self.exchange_body(body, length),
            has_body,
        };
        let mut scan = self.core.config.rules.scan_request(&out.url.raw);
        if let Some((status, headers, data)) = self.rewrite_head(&mut out, &mut target, &mut scan) {
            return Ok(answer_local(&cap, status, headers, data, guard, &self.core.tasks).await);
        }
        tracing::debug!("[MITM] {} {}", out.method, target.url.raw);
        let resp_plan = self.rewrite_request(&mut out, &mut target, &scan).await;
        if target.abort || target.past_limit() {
            return Err(aborted(&cap, "aborted while rewriting the request"));
        }
        let (response, upgrades) = if let Some(answer) = target.answer.take() {
            drop(out);
            let mut res = Response::new(self.exchange_body(full(answer.body), None));
            *res.status_mut() = answer.status;
            *res.headers_mut() = answer.headers;
            (res, None)
        } else {
            let sent = Sent::of(&out, resp_plan.needs_sent_headers);
            let (response, upstream_upgrade) = match self.round_trip(out, &target).await {
                Ok(reply) => reply,
                Err(_) if target.past_limit() => {
                    return Err(aborted(&cap, "the request body is past the limit"));
                }
                Err(unsent) => return self.unsent(unsent, &cap, guard),
            };
            let (mut head, incoming) = response.into_parts();
            let length = incoming.size_hint().exact();
            let mut body = self.exchange_body(from_incoming(incoming), length);
            match self
                .rewrite_response(&mut head, &mut body, &sent, &mut target, &resp_plan)
                .await
            {
                Ok(()) => {}
                Err(ReplyError::Abort) => return Err(aborted(&cap, "aborted by a script")),
                Err(ReplyError::Failed(message)) => return self.proxy_error(&cap, &message, guard),
            }
            (
                Response::from_parts(head, body),
                client_upgrade.zip(upstream_upgrade),
            )
        };
        self.finalize_response(response, upgrades, &cap, guard)
    }

    /// One direction's body, holding no quota until something of it is buffered.
    fn exchange_body(&self, stream: Body, length: Option<u64>) -> ExchangeBody {
        let lease = BodyLease::empty(self.core.shared.bodies.clone());
        ExchangeBody::open(stream, length, lease)
    }

    fn finalize_response(
        &self,
        response: Response<ExchangeBody>,
        upgrades: Option<(OnUpgrade, OnUpgrade)>,
        cap: &Cap,
        guard: ActivityGuard,
    ) -> Result<Response<Body>, Abort> {
        let (mut head, body) = response.into_parts();
        let body = if head.status == StatusCode::SWITCHING_PROTOCOLS {
            let Some((client, upstream)) = upgrades else {
                return self.proxy_error(cap, "unexpected 101 Switching Protocols", guard);
            };
            self.spawn_relay(relay(client, upstream));
            empty()
        } else {
            remove_hop_by_hop(&mut head.headers, false);
            crate::rewrite::finalize_outbound_headers(&mut head.headers, &body.framing);
            body.into_body()
        };
        head.version = Version::HTTP_11;
        head.extensions = Extensions::new();
        Ok(tap_response(
            cap,
            Response::from_parts(head, body),
            move || drop(guard),
        ))
    }

    fn proxy_error(
        &self,
        cap: &Cap,
        message: &str,
        guard: ActivityGuard,
    ) -> Result<Response<Body>, Abort> {
        cap.fail(message);
        tracing::warn!("[MITM] request failed: {message}");
        Ok(local(
            cap,
            StatusCode::BAD_GATEWAY,
            HeaderMap::new(),
            Vec::new(),
            guard,
        ))
    }
}

async fn relay(client: OnUpgrade, upstream: OnUpgrade) {
    let (client, upstream) = tokio::join!(client, upstream);
    let (Ok(client), Ok(upstream)) = (client, upstream) else {
        return;
    };
    let _ = splice(TokioIo::new(client), TokioIo::new(upstream)).await;
}

/// Copies both ways until each side has ended, or either fails to be read or written.
pub(crate) async fn splice(
    client: impl AsyncRead + AsyncWrite,
    upstream: impl AsyncRead + AsyncWrite,
) -> io::Result<()> {
    let (mut from_client, mut to_client) = tokio::io::split(client);
    let (mut from_upstream, mut to_upstream) = tokio::io::split(upstream);
    tokio::try_join!(
        forward(&mut from_client, &mut to_upstream),
        forward(&mut from_upstream, &mut to_client),
    )?;
    Ok(())
}

async fn forward(
    from: &mut (impl AsyncRead + Unpin),
    to: &mut (impl AsyncWrite + Unpin),
) -> io::Result<()> {
    tokio::io::copy(from, to).await?;
    // A peer already gone cannot be told of the end, and the other direction may still have
    // data to deliver.
    let _ = to.shutdown().await;
    Ok(())
}
