use std::io;
use std::sync::Arc;

#[cfg(test)]
use bytes::Bytes;

use http::header::{
    ACCEPT_ENCODING, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, HOST, TRANSFER_ENCODING, UPGRADE,
};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, Version};
use hyper::body::Incoming;
use hyper::upgrade::OnUpgrade;

use crate::body::{Body, BodyLease, Tap, empty, failing, file_body, full};
use crate::body_pool::BodyPermit;
use crate::capture::{Cap, PHASE_REQUEST, PHASE_RESPONSE};
use crate::exchange::{OutRequest, ReplyError, Sent, Target, Unsent, has_response_body};
use crate::headers::{
    head_text, is_grpc, parse_head, remove_hop_by_hop, response_head, text, version_text, with_host,
};
use crate::heads::Heads;
use crate::limits::{BODY_WAIT, PRESSURE_NO_BODIES};
use crate::pattern::Pattern;
use crate::rewrite::{PhaseBody, RewriteInput, ScriptDemand, rewrite_body};
#[cfg(test)]
use crate::rewrite::{RewriteOutcome, RewriteWork, run_work_off_runtime};
use crate::rules::{BodyRewrite, HeaderRewrite, LocalBody, RequestScan, ResponsePlan};
use crate::script::DEFAULT_SCRIPT_TIMEOUT;
use crate::session::{PoolKey, Routed, Sender, Session};
use crate::target::TargetUrl;
use http_body_util::BodyExt;

impl Session {
    /// Applies the rules to a request about to go upstream and prepares the response-phase plan
    /// for the final sent URL.
    pub(crate) async fn rewrite_request(
        self: &Arc<Self>,
        out: &mut OutRequest,
        target: &mut Target,
        scan: &RequestScan,
    ) -> ResponsePlan {
        let plan = self.apply_request_rules(out, target, scan).await;
        let cap = &target.cap;
        if !cap.is_some() {
            return plan;
        }
        cap.set_request_length(
            out.length
                .and_then(|length| i64::try_from(length).ok())
                .unwrap_or(-1),
        );
        if out.has_body {
            let kept = cap.clone();
            let body = std::mem::replace(&mut out.body, empty());
            out.body = Tap::new(
                body,
                Some(Box::new(move |data| kept.keep_request(data))),
                None,
            )
            .boxed_unsync();
        }
        cap.sent(&out.url.raw, || with_host(&out.headers, &out.host_header()));
        plan
    }

    /// Header Rewrite comes first, as in Surge, so a URL rewrite and Map Local see its result.
    /// Returns `true` when a whole-head rewrite may have changed `out.url`.
    pub(crate) fn rewrite_request_headers(
        &self,
        out: &mut OutRequest,
        target: &Target,
        scan: &RequestScan,
    ) -> bool {
        if scan.headers.is_empty() {
            return false;
        }
        let header_rules = {
            let request = || request_text(out, target.version);
            let heads = Heads::new(Some(&request), None);
            self.core
                .config
                .rules
                .request_header_rewrites_from(scan, &out.url.raw, &heads)
        };
        if header_rules.is_empty() {
            return false;
        }
        let mut url_changed = false;
        let rewritten =
            apply_header_rules(header_rules, &target.cap, PHASE_REQUEST, |rule| match rule
                .whole_head()
            {
                Some((pattern, with)) => {
                    let changed = replace_request_head(out, target.version, pattern, with);
                    url_changed |= changed;
                    changed
                }
                None => rule.apply(&mut out.headers),
            });
        if rewritten {
            tracing::info!("[MITM] rewrite request headers of {}", out.url.raw);
        }
        url_changed
    }

    async fn apply_request_rules(
        self: &Arc<Self>,
        out: &mut OutRequest,
        target: &mut Target,
        scan: &RequestScan,
    ) -> ResponsePlan {
        let rules = &self.core.config.rules;
        let max_body = self.core.config.limits.max_body_size;
        let address = out.url.raw.clone();
        let (mock, body_rules, script) =
            if scan.request_mocks.is_empty() && scan.bodies.is_empty() && scan.scripts.is_empty() {
                (None, Vec::new(), None)
            } else {
                let request = || request_text(out, target.version);
                let heads = Heads::new(Some(&request), None);
                (
                    rules.request_mock_from(scan, &address, &heads),
                    rules.request_body_rewrites_from(scan, &address, &heads),
                    rules.request_script_from(scan, &address, &heads),
                )
            };
        if let Some(mock) = mock {
            mock_body(out, &mock.header, &mock.body, &self.core.tasks).await;
            target.cap.note(
                "request-body-mock",
                PHASE_REQUEST,
                "",
                mock.module.as_deref(),
            );
            tracing::info!("[MITM] mock the request body of {address}");
        }
        let grpc = is_grpc(&out.headers);
        let mut phase_body =
            PhaseBody::Stream(std::mem::replace(&mut out.body, empty()), out.length);
        if !body_rules.is_empty()
            && !grpc
            && out.has_body
            && self.core.shared.pressure.level() < PRESSURE_NO_BODIES
            && let Some(lease) = self
                .reserve_body_lease(&address, &out.headers, out.length, max_body)
                .await
        {
            let (body, length) = phase_body.into_body();
            let notes = body_notes(&target.cap, &body_rules);
            match rewrite_body(
                &mut out.headers,
                RewriteInput {
                    body,
                    length,
                    limit: max_body,
                    rules: body_rules,
                    script_demand: ScriptDemand::for_script(script),
                    lease,
                    jq_slots: self.core.shared.jq_slots.clone(),
                },
                &mut out.reserved,
                &self.core.tasks,
                DEFAULT_SCRIPT_TIMEOUT,
            )
            .await
            {
                Ok(outcome) => {
                    if outcome.rewritten {
                        note_body(&target.cap, PHASE_REQUEST, notes);
                        tracing::info!("[MITM] rewrite request body of {address}");
                    }
                    if let Some(meta) = outcome.meta {
                        out.body_meta = meta;
                    }
                    phase_body = outcome.body;
                }
                Err(err) => {
                    out.body = failing(err);
                    return rules.prepare_response(&out.url.raw);
                }
            }
        }
        if let Some(script) = script {
            self.run_request_script(out, target, script, phase_body)
                .await;
        } else {
            let (body, length) = phase_body.into_body();
            out.set_body(body, length);
        }
        let plan = rules.prepare_response(&out.url.raw);
        if !grpc && rules.response_plan_rewrites_body(&plan) {
            out.headers
                .insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        }
        plan
    }

    /// Reserves a fresh [`BodyLease`] to cover a body about to be read whole.
    pub(crate) async fn reserve_body_lease(
        &self,
        address: &str,
        headers: &HeaderMap,
        length: Option<u64>,
        limit: i64,
    ) -> Option<BodyLease> {
        let lease = BodyLease::empty(self.core.shared.bodies.clone());
        self.top_up_body_lease(lease, address, headers, length, limit)
            .await
            .ok()
    }

    /// Tops up an existing [`BodyLease`] by only the delta needed for `limit`, checking `want`
    /// against the pool's current limit under lock; returns `Err(lease)` unchanged on failure.
    pub(crate) async fn top_up_body_lease(
        &self,
        mut lease: BodyLease,
        address: &str,
        headers: &HeaderMap,
        length: Option<u64>,
        limit: i64,
    ) -> Result<BodyLease, BodyLease> {
        let cap = u64::try_from(limit).unwrap_or(0);
        if length.is_some_and(|length| length > cap) {
            return Ok(lease);
        }
        let encoding = text(headers, CONTENT_ENCODING).trim().to_ascii_lowercase();
        let want = match length {
            Some(length) if encoding.is_empty() || encoding == "identity" => length,
            _ => cap,
        };
        let held = lease.accounted();
        if want <= held as u64 {
            return Ok(lease);
        }
        let target = usize::try_from(want).unwrap_or(usize::MAX);
        match tokio::time::timeout(
            BODY_WAIT,
            self.core.shared.bodies.acquire_up_to(held, target),
        )
        .await
        {
            Ok(Some(permit)) => {
                lease.add_permit(permit);
                Ok(lease)
            }
            Ok(None) | Err(_) => {
                tracing::info!(
                    "[MITM] the body of {address} passes on as it came: the bodies being worked on fill the buffer"
                );
                Err(lease)
            }
        }
    }

    pub(crate) async fn rewrite_response(
        self: &Arc<Self>,
        head: &mut http::response::Parts,
        body: &mut Body,
        sent: &Sent,
        target: &mut Target,
        plan: &ResponsePlan,
        permits: &mut Vec<Arc<BodyPermit>>,
    ) -> Result<crate::rewrite::OutboundBodyMeta, ReplyError> {
        if plan.headers.is_empty() && plan.bodies.is_empty() && plan.scripts.is_empty() {
            return Ok(crate::rewrite::OutboundBodyMeta::default());
        }
        let rules = &self.core.config.rules;
        let max_body = self.core.config.limits.max_body_size;
        let address = sent.url.raw.clone();
        let (header_rules, body_rules, script) = {
            let request = || {
                request_head_text(
                    &sent.method,
                    &sent.url,
                    target.version,
                    &sent.host,
                    &sent.headers,
                )
            };
            let response = || response_head(head.status, version_text(head.version), &head.headers);
            let heads = Heads::new(Some(&request), Some(&response));
            rules.response_rules_from(plan, &heads)
        };
        let rewritten =
            apply_header_rules(header_rules, &target.cap, PHASE_RESPONSE, |rule| match rule
                .whole_head()
            {
                Some((pattern, with)) => replace_response_head(head, pattern, with),
                None => rule.apply(&mut head.headers),
            });
        if rewritten {
            tracing::info!("[MITM] rewrite response headers of {address}");
        }
        if head.status == StatusCode::SWITCHING_PROTOCOLS {
            return Ok(crate::rewrite::OutboundBodyMeta::default());
        }
        let length = hyper::body::Body::size_hint(body).exact();
        let mut phase_body = PhaseBody::Stream(std::mem::replace(body, empty()), length);
        let mut meta = crate::rewrite::OutboundBodyMeta::default();
        if !body_rules.is_empty()
            && has_response_body(&sent.method, head.status)
            && !is_grpc(&head.headers)
            && self.core.shared.pressure.level() < PRESSURE_NO_BODIES
            && let Some(lease) = self
                .reserve_body_lease(&address, &head.headers, length, max_body)
                .await
        {
            let (source, length) = phase_body.into_body();
            let notes = body_notes(&target.cap, &body_rules);
            let outcome = rewrite_body(
                &mut head.headers,
                RewriteInput {
                    body: source,
                    length,
                    limit: max_body,
                    rules: body_rules,
                    script_demand: ScriptDemand::for_script(script),
                    lease,
                    jq_slots: self.core.shared.jq_slots.clone(),
                },
                permits,
                &self.core.tasks,
                DEFAULT_SCRIPT_TIMEOUT,
            )
            .await?;
            if outcome.rewritten {
                note_body(&target.cap, PHASE_RESPONSE, notes);
                tracing::info!("[MITM] rewrite response body of {address}");
            }
            if let Some(next_meta) = outcome.meta {
                meta = next_meta;
            }
            phase_body = outcome.body;
        }
        if let Some(script) = script {
            self.run_response_script(
                crate::session_script::ResponseScriptState {
                    head,
                    body,
                    meta: &mut meta,
                    permits,
                },
                sent,
                target,
                script,
                phase_body,
            )
            .await?;
        } else {
            *body = phase_body.into_body().0;
        }
        Ok(meta)
    }

    /// Sends a request upstream by its own route when it needs one.
    pub(crate) async fn round_trip(
        &self,
        out: OutRequest,
        target: &Target,
    ) -> Result<(Response<Incoming>, Option<OnUpgrade>), Unsent> {
        let routed = self.route_request(&out, target).await?;
        self.send_upstream(out, target, routed)
            .await
            .map_err(|err| Unsent::Failed(err.to_string()))
    }

    /// Sends the request to its server on a connection from the pool, a fresh
    /// one if a reused one turns out to be gone.
    async fn send_upstream(
        &self,
        out: OutRequest,
        target: &Target,
        mut routed: Option<Routed>,
    ) -> io::Result<(Response<Incoming>, Option<OnUpgrade>)> {
        let key = PoolKey {
            https: out.url.https,
            host: out.url.host.to_ascii_lowercase(),
            port: out.url.port,
            route: routed
                .as_ref()
                .and_then(|routed| routed.route.as_ref())
                .map(|route| route.chain.clone()),
        };
        let cap = &target.cap;
        let authority = out.host_header();
        let path = out.url.path_and_query.clone();
        let https = out.url.https;
        let has_body = out.has_body;
        let mut request = build_request(out, target.http1)?;
        let mut attempt = 0;
        loop {
            let (mut conn, reused) = self
                .connection_for(&key, target.http1, cap, routed.as_mut())
                .await?;
            adapt(
                &mut request,
                conn.is_h2(),
                https,
                &authority,
                &path,
                has_body,
            )?;
            let sent = match &mut conn.sender {
                Sender::H1(sender) => sender.try_send_request(request).await,
                Sender::H2(sender) => {
                    sender.ready().await.map_err(io::Error::other)?;
                    sender.try_send_request(request).await
                }
            };
            match sent {
                Ok(mut response) => {
                    let upgrade = (response.status() == StatusCode::SWITCHING_PROTOCOLS)
                        .then(|| hyper::upgrade::on(&mut response));
                    if upgrade.is_none() {
                        self.give_back(&key, conn);
                    }
                    return Ok((response, upgrade));
                }
                Err(mut err) => match err.take_message() {
                    Some(returned) if reused && attempt == 0 => {
                        request = returned;
                        attempt += 1;
                    }
                    _ => return Err(io::Error::other(err.into_error())),
                },
            }
        }
    }
}

/// Sends `body` in place of the request's own, a request that had none included.
async fn mock_body(
    out: &mut OutRequest,
    header: &HeaderMap,
    body: &LocalBody,
    tasks: &concord_common::Tasks,
) {
    let (body, len) = match body {
        LocalBody::Bytes(bytes) => (full(bytes.clone()), bytes.len() as u64),
        LocalBody::File { home, path } => {
            match file_body(home.clone(), path.clone(), tasks).await {
                Ok(opened) => opened,
                Err(err) => {
                    tracing::warn!(
                        "[MITM] request-body-mock {} cannot be read: {err}",
                        path.display()
                    );
                    return;
                }
            }
        }
    };
    for name in header.keys() {
        out.headers.remove(name);
    }
    for (name, value) in header {
        out.headers.append(name.clone(), value.clone());
    }
    out.headers.remove(CONTENT_ENCODING);
    out.headers.remove(TRANSFER_ENCODING);
    out.body_meta.set_known_body(len, None);
    out.set_body(body, Some(len));
    out.has_body = true;
}

/// The head of a request as Quantumult X's `url-and-header` reads it: the request line, the
/// host, then every header as `Name: value`, each line ending in CRLF, and the blank line.
pub(crate) fn request_text(out: &OutRequest, version: &str) -> String {
    request_head_text(
        &out.method,
        &out.url,
        version,
        &out.host_header(),
        &out.headers,
    )
}

fn request_head_text(
    method: &Method,
    url: &TargetUrl,
    version: &str,
    host: &str,
    headers: &HeaderMap,
) -> String {
    let line = format!("{method} {} {version}", url.path_and_query);
    head_text(&line, host, headers)
}

/// The rewritten request line moves the request to another method and path on the same
/// host, which a `Host` line cannot change: one that names another host is put back.
fn replace_request_head(
    out: &mut OutRequest,
    version: &str,
    pattern: &Pattern,
    with: &str,
) -> bool {
    let Some((line, mut headers)) = rewritten_head(&request_text(out, version), pattern, with)
    else {
        return false;
    };
    let mut words = line.split(' ');
    let method = words
        .next()
        .and_then(|word| Method::from_bytes(word.as_bytes()).ok());
    let url = words
        .next()
        .filter(|path| path.starts_with('/'))
        .and_then(|path| TargetUrl::from_request(out.url.https, &out.url.authority, path));
    let (Some(method), Some(url)) = (method, url) else {
        tracing::debug!("[MITM] the rewritten request line {line:?} is not one; the head is kept");
        return false;
    };
    let host = out.host_header();
    if let Some(named) = headers.remove(HOST)
        && named.as_bytes() != host.as_bytes()
    {
        tracing::debug!(
            "[MITM] a head rewrite named the host {named:?}; the request keeps going to {host}"
        );
    }
    keep_framing(&out.headers, &mut headers);
    out.method = method;
    out.url = url;
    out.headers = headers;
    true
}

fn replace_response_head(head: &mut http::response::Parts, pattern: &Pattern, with: &str) -> bool {
    let text = response_head(head.status, version_text(head.version), &head.headers);
    let Some((line, mut headers)) = rewritten_head(&text, pattern, with) else {
        return false;
    };
    let Some(status) = line
        .split(' ')
        .nth(1)
        .and_then(|code| StatusCode::from_bytes(code.as_bytes()).ok())
    else {
        tracing::debug!("[MITM] the rewritten status line {line:?} is not one; the head is kept");
        return false;
    };
    keep_framing(&head.headers, &mut headers);
    head.status = status;
    head.headers = headers;
    true
}

/// `None` when the rule changes nothing or leaves what is not a head.
fn rewritten_head(text: &str, pattern: &Pattern, with: &str) -> Option<(String, HeaderMap)> {
    let replaced = pattern
        .replace(text, with, true)
        .filter(|replaced| replaced != text)?;
    let parsed = parse_head(&replaced);
    if parsed.is_none() {
        tracing::debug!("[MITM] a head rewrite gave {replaced:?}, which is not a head; it is kept");
    }
    parsed
}

/// What frames the message stays the body's, as a header rewrite cannot change it.
fn keep_framing(from: &HeaderMap, to: &mut HeaderMap) {
    for name in [CONTENT_LENGTH, TRANSFER_ENCODING] {
        to.remove(&name);
        for value in from.get_all(&name) {
            to.append(name.clone(), value.clone());
        }
    }
}

/// A request with an absolute URI and a `Host` header, which `adapt` fits to the
/// connection it goes out on.
fn build_request(out: OutRequest, upgrading: bool) -> io::Result<Request<Body>> {
    let mut headers = out.headers;
    let upgrade_type = text(&headers, UPGRADE).to_string();
    remove_hop_by_hop(&mut headers, false);
    crate::rewrite::finalize_outbound_headers(&mut headers, &out.body_meta);
    if upgrading && !upgrade_type.is_empty() {
        headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
        if let Ok(value) = HeaderValue::from_str(&upgrade_type) {
            headers.insert(UPGRADE, value);
        }
    }
    let body = if out.reserved.is_empty() {
        out.body
    } else {
        let permits = out.reserved;
        Tap::new(out.body, None, Some(Box::new(move || drop(permits)))).boxed_unsync()
    };
    let mut request = Request::new(body);
    *request.method_mut() = out.method;
    *request.headers_mut() = headers;
    Ok(request)
}

fn adapt(
    request: &mut Request<Body>,
    h2: bool,
    https: bool,
    authority: &str,
    path: &str,
    has_body: bool,
) -> io::Result<()> {
    let exact_zero = hyper::body::Body::size_hint(request.body()).exact() == Some(0);
    let headers = request.headers_mut();
    let uri = if h2 {
        headers.remove(HOST);
        headers.remove(TRANSFER_ENCODING);
        Uri::builder()
            .scheme(if https { "https" } else { "http" })
            .authority(authority)
            .path_and_query(path)
            .build()
    } else {
        let host = HeaderValue::from_str(authority).map_err(io::Error::other)?;
        headers.insert(HOST, host);
        let needs_chunked = headers.contains_key(http::header::TRAILER)
            || (has_body && !exact_zero && !headers.contains_key(CONTENT_LENGTH));
        if needs_chunked && !headers.contains_key(TRANSFER_ENCODING) {
            headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        }
        path.parse::<Uri>().map_err(Into::into)
    }
    .map_err(io::Error::other)?;
    *request.uri_mut() = uri;
    *request.version_mut() = if h2 {
        Version::HTTP_2
    } else {
        Version::HTTP_11
    };
    Ok(())
}

/// Applies each rule with `apply`, noting the ones that changed the head; true if any did.
fn apply_header_rules(
    rules: Vec<&HeaderRewrite>,
    cap: &Cap,
    phase: &str,
    mut apply: impl FnMut(&HeaderRewrite) -> bool,
) -> bool {
    let mut rewritten = false;
    for rule in rules {
        if apply(rule) {
            rewritten = true;
            if cap.is_some() {
                cap.note(
                    "header-rewrite",
                    phase,
                    &rule.note(),
                    rule.module.as_deref(),
                );
            }
        }
    }
    rewritten
}

/// Read before the rules go to the rewrite, and only while capture is on.
fn body_notes(cap: &Cap, rules: &[Arc<BodyRewrite>]) -> Vec<(String, Option<Arc<str>>)> {
    if !cap.is_some() {
        return Vec::new();
    }
    rules
        .iter()
        .map(|rule| (rule.note(), rule.module.clone()))
        .collect()
}

fn note_body(cap: &Cap, phase: &str, notes: Vec<(String, Option<Arc<str>>)>) {
    for (detail, module) in notes {
        cap.note("body-rewrite", phase, &detail, module.as_deref());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::parse_body_rewrite;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    async fn apply_off_runtime(
        data: Bytes,
        rules: Vec<Arc<BodyRewrite>>,
        max_bytes: usize,
        budget: Duration,
    ) -> Bytes {
        let pool = crate::body_pool::BodyPool::new(max_bytes.max(1));
        let initial = data.len().min(max_bytes);
        let lease = match pool.try_acquire(initial) {
            Some(permit) if initial > 0 => BodyLease::from_permit(permit),
            _ => BodyLease::empty(pool),
        };
        let work = RewriteWork {
            lease: lease.into_work().0,
            raw: std::collections::VecDeque::from([data.clone()]),
            decoded: None,
            trailers: None,
            was_encoded: false,
            orig_length: Some(data.len() as u64),
            max_bytes,
        };
        let jq_slots = crate::limits::JqSlots::new(2);
        let tasks = concord_common::Tasks::current(
            tokio_util::task::TaskTracker::new(),
            tokio_util::sync::CancellationToken::new(),
        );
        match run_work_off_runtime(work, rules, budget, jq_slots, &tasks).await {
            Some((RewriteOutcome::Rewritten(out), _)) => out,
            _ => data,
        }
    }

    fn rules(lines: &[&str]) -> Vec<Arc<BodyRewrite>> {
        lines
            .iter()
            .map(|line| Arc::new(parse_body_rewrite(line).unwrap()))
            .collect()
    }

    const SLOW: &str =
        r"http-response-jq ^http:// '.n = (reduce range(3000000) as $i (0; . + $i))'";

    #[tokio::test]
    async fn a_long_rewrite_leaves_the_runtime_free() {
        let ticks = Arc::new(AtomicUsize::new(0));
        let ticker = tokio::spawn({
            let ticks = ticks.clone();
            async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    ticks.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        let started = Instant::now();
        let out = apply_off_runtime(
            Bytes::from_static(b"{}"),
            rules(&[SLOW]),
            1 << 20,
            Duration::from_secs(600),
        )
        .await;
        ticker.abort();
        assert_eq!(&out[..], br#"{"n":4499998500000}"#);
        assert!(
            ticks.load(Ordering::Relaxed) > 0,
            "the ticker on the same thread never ran in {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn a_rewrite_past_its_budget_keeps_the_body() {
        let out = apply_off_runtime(
            Bytes::from_static(b"{}"),
            rules(&[SLOW]),
            1 << 20,
            Duration::from_millis(1),
        )
        .await;
        assert_eq!(&out[..], b"{}");
        let out = apply_off_runtime(
            Bytes::from_static(b"{\"ad\":1}"),
            rules(&[
                r"http-response ^http:// ad noad",
                "http-response-jq ^http:// '.x = 1'",
            ]),
            1 << 20,
            Duration::from_secs(600),
        )
        .await;
        assert_eq!(&out[..], br#"{"noad":1,"x":1}"#);
        let raw = Bytes::from_static(&[0xff, 0xfe]);
        assert_eq!(
            apply_off_runtime(
                raw.clone(),
                rules(&[SLOW]),
                1 << 20,
                Duration::from_secs(600)
            )
            .await,
            raw
        );

        // Replacement and jq outputs exceeding max_bytes are rejected without growing past the cap.
        let regex_over = apply_off_runtime(
            Bytes::from_static(b"aaaa"),
            rules(&[r"http-response ^http:// a bbbbbbbb"]),
            16,
            Duration::from_secs(10),
        )
        .await;
        assert_eq!(&regex_over[..], b"aaaa");
        let jq_over = apply_off_runtime(
            Bytes::from_static(br#"{"a":"1234"}"#),
            rules(&[r#"http-response-jq ^http:// '.a = "01234567890123456789"'"#]),
            16,
            Duration::from_secs(10),
        )
        .await;
        assert_eq!(&jq_over[..], br#"{"a":"1234"}"#);
    }

    #[test]
    fn a_request_adapts_to_http1_and_http2() {
        let mut out = http::Request::new(empty());
        *out.method_mut() = http::Method::GET;
        adapt(&mut out, true, true, "example.test:8443", "/p?q=1", false).unwrap();
        assert_eq!(out.uri().to_string(), "https://example.test:8443/p?q=1");
        assert!(out.headers().get(HOST).is_none());
        adapt(&mut out, false, true, "example.test:8443", "/p?q=1", false).unwrap();
        assert_eq!(out.uri().to_string(), "/p?q=1");
        assert_eq!(out.headers().get(HOST).unwrap(), "example.test:8443");
        assert_eq!(out.version(), Version::HTTP_11);
    }

    #[tokio::test]
    async fn zero_hit_body_rewrite_reuses_input_bytes() {
        let input = Bytes::from("plain text without any token".repeat(64));
        let ptr = input.as_ptr();
        let out = apply_off_runtime(
            input.clone(),
            rules(&[
                r"http-response ^http:// never_matches replaced",
                "http-response-jq ^http:// '.x = 1'",
            ]),
            1 << 20,
            Duration::from_secs(10),
        )
        .await;
        assert_eq!(out, input);
        assert_eq!(out.as_ptr(), ptr);

        let chained = apply_off_runtime(
            Bytes::from_static(b"alpha beta"),
            rules(&[
                r"http-response ^http:// missing hit",
                r"http-response ^http:// beta gamma",
                r"http-response ^http:// also_missing hit",
            ]),
            1 << 20,
            Duration::from_secs(10),
        )
        .await;
        assert_eq!(&chained[..], b"alpha gamma");
    }

    #[tokio::test]
    async fn small_known_length_concurrent_growth_and_chained_overflow_and_timeout_lease() {
        // 1. Small known-length bodies growing concurrently charge the shared body pool.
        let pool = crate::body_pool::BodyPool::new(64);
        let make_work =
            |pool: &Arc<crate::body_pool::BodyPool>, text: &'static [u8], max: usize| {
                let p = pool.try_acquire(text.len()).unwrap();
                let mut raw = std::collections::VecDeque::new();
                raw.push_back(Bytes::from_static(text));
                RewriteWork {
                    lease: BodyLease::from_permit(p).into_work().0,
                    raw,
                    decoded: None,
                    trailers: None,
                    was_encoded: false,
                    orig_length: Some(text.len() as u64),
                    max_bytes: max,
                }
            };
        let expand_rule = rules(&[r"http-response ^http:// a bbbbbbbbbbbb"]);
        let (first_outcome, first_lease) = make_work(&pool, b"aaaa", 64).run(expand_rule.clone());
        match first_outcome {
            RewriteOutcome::Rewritten(out) => assert_eq!(out.len(), 48),
            _ => panic!("first small body must acquire extra permits and expand"),
        }
        assert!(first_lease.accounted() >= 48);
        assert!(pool.available_permits() <= 16);

        let (second_outcome, second_lease) = make_work(&pool, b"aaaa", 64).run(expand_rule);
        assert!(
            matches!(second_outcome, RewriteOutcome::Overflow),
            "second concurrent growth must overflow once shared pool cannot cover capacity"
        );
        drop((first_lease, second_lease));
        assert_eq!(pool.available_permits(), 64);

        // 2. Chained rules: rule 1 rewrites, rule 2 overflows -> entire exchange overflows and
        // discards rule 1's partial rewrite.
        let (chained_over, _) = make_work(&pool, b"alpha beta", 16).run(rules(&[
            r"http-response ^http:// alpha ALPHA",
            r"http-response ^http:// beta 01234567890123456789",
        ]));
        assert!(matches!(chained_over, RewriteOutcome::Overflow));

        // 3. Timeout abandons waiting only; RewriteWork keeps BOTH its BodyLease permits AND its
        //    jq_slots concurrency permit until the dedicated "mitm-jq" thread actually exits.
        let timeout_pool = crate::body_pool::BodyPool::new(1024);
        let jq_slots = crate::limits::JqSlots::new(1);
        let p = timeout_pool.try_acquire(512).unwrap();
        let mut raw = std::collections::VecDeque::new();
        raw.push_back(Bytes::from_static(b"{}"));
        let work = RewriteWork {
            lease: BodyLease::from_permit(p).into_work().0,
            raw,
            decoded: None,
            trailers: None,
            was_encoded: false,
            orig_length: Some(2),
            max_bytes: 1024,
        };
        let test_tasks = concord_common::Tasks::current(
            tokio_util::task::TaskTracker::new(),
            tokio_util::sync::CancellationToken::new(),
        );
        let timed = run_work_off_runtime(
            work,
            rules(&[SLOW]),
            Duration::from_millis(1),
            jq_slots.clone(),
            &test_tasks,
        )
        .await;
        assert!(timed.is_none());
        assert!(
            timeout_pool.available_permits() <= 512,
            "body permits must remain held while timed-out jq thread is still running"
        );
        assert_eq!(
            jq_slots.in_flight(),
            1,
            "timed-out jq job must keep occupying its jq_slots permit until thread exit"
        );

        // While the timed-out job still holds the sole jq slot, a second jq rewrite bypasses
        // without spawning another thread.
        let busy = run_work_off_runtime(
            make_work(&timeout_pool, b"{}", 64),
            rules(&[r"http-response-jq ^http:// '.'"]),
            Duration::from_millis(20),
            jq_slots.clone(),
            &test_tasks,
        )
        .await;
        assert!(
            busy.is_none(),
            "second jq rewrite must bypass when jq_slots are saturated"
        );

        tokio::time::timeout(Duration::from_secs(10), async {
            while timeout_pool.available_permits() < 1024 || jq_slots.in_flight() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("both body and jq_slots permits released once jq thread actually finished");

        // 4. Production jq dispatcher spawns `"mitm-jq"` with explicit `JQ_THREAD_STACK_BYTES`
        //    stack (verified from OS thread stack size) and evaluates full accepted depth (127).
        crate::rewrite::tests::LAST_JQ_THREAD_STACK_BYTES
            .store(0, std::sync::atomic::Ordering::SeqCst);
        let ok_arr = format!(
            "{}1{}",
            "[".repeat(crate::jq::MAX_PARSE_DEPTH - 1),
            "]".repeat(crate::jq::MAX_PARSE_DEPTH - 1)
        );
        let ok_obj = format!(
            "{}1{}",
            r#"{"a":"#.repeat(crate::jq::MAX_PARSE_DEPTH - 1),
            "}".repeat(crate::jq::MAX_PARSE_DEPTH - 1)
        );
        let deep_pool = crate::body_pool::BodyPool::new(64 * 1024);
        for deep in [ok_arr, ok_obj] {
            let expected = Bytes::from(deep);
            let permit = deep_pool.try_acquire(expected.len()).unwrap();
            let mut raw = std::collections::VecDeque::new();
            raw.push_back(expected.clone());
            let work = RewriteWork {
                lease: BodyLease::from_permit(permit).into_work().0,
                raw,
                decoded: None,
                trailers: None,
                was_encoded: false,
                orig_length: Some(expected.len() as u64),
                max_bytes: 16 * 1024,
            };
            let done = run_work_off_runtime(
                work,
                rules(&[r"http-response-jq ^http:// '.'"]),
                Duration::from_secs(5),
                jq_slots.clone(),
                &test_tasks,
            )
            .await
            .expect("full accepted depth must succeed through production jq dispatcher");
            assert!(matches!(done.0, RewriteOutcome::Rewritten(ref bytes) if bytes == &expected));
        }
        assert_eq!(jq_slots.in_flight(), 0);
        if concord_platform::current_thread_stack_size().is_some() {
            let observed = crate::rewrite::tests::LAST_JQ_THREAD_STACK_BYTES
                .load(std::sync::atomic::Ordering::SeqCst);
            assert!(
                observed >= crate::jq::JQ_THREAD_STACK_BYTES,
                "production mitm-jq thread stack ({observed} B) must be >= JQ_THREAD_STACK_BYTES ({} B)",
                crate::jq::JQ_THREAD_STACK_BYTES
            );
        }
    }

    #[tokio::test]
    async fn rewrite_body_retains_raw_permit_on_overflow_and_timeout_until_permits_drop() {
        use http_body_util::BodyExt;

        let tasks = concord_common::Tasks::current(
            tokio_util::task::TaskTracker::new(),
            tokio_util::sync::CancellationToken::new(),
        );
        let jq_slots = crate::limits::JqSlots::new(1);

        // 1. Overflow: raw_permit stays pinned in permits until dropped (while discarded
        //    expansion headroom is released immediately).
        let pool = crate::body_pool::BodyPool::new(64);
        let raw_bytes = Bytes::from_static(b"aaaaaaaaaaaaaaaa");
        let permit = pool.try_acquire(raw_bytes.len()).unwrap();
        let mut headers = HeaderMap::new();
        let mut permits = Vec::new();
        let outcome = rewrite_body(
            &mut headers,
            RewriteInput {
                body: full(raw_bytes.clone()),
                length: Some(raw_bytes.len() as u64),
                limit: 64,
                rules: rules(&[r"http-response ^http:// a bbbbbbbbbbbb"]),
                script_demand: ScriptDemand::KeepBody,
                lease: BodyLease::from_permit(permit),
                jq_slots: jq_slots.clone(),
            },
            &mut permits,
            &tasks,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(!outcome.rewritten);
        assert!(matches!(outcome.body, PhaseBody::Bypass(..)));
        assert_eq!(
            pool.used(),
            raw_bytes.len(),
            "overflow must retain raw-frame permit until exchange finishes sending"
        );
        let collected = outcome
            .body
            .into_body()
            .0
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(collected, raw_bytes);
        drop(permits);
        assert_eq!(pool.used(), 0);

        // 2. Timeout: even AFTER the timed-out background worker exits, raw_permit stays held
        //    until permits drop after fallback_raw finishes sending.
        let tpool = crate::body_pool::BodyPool::new(1024);
        let tpermit = tpool.try_acquire(128).unwrap();
        let mut theaders = HeaderMap::new();
        let mut tpermits = Vec::new();
        let toutcome = rewrite_body(
            &mut theaders,
            RewriteInput {
                body: full(Bytes::from_static(b"{}")),
                length: Some(2),
                limit: 1024,
                rules: rules(&[SLOW]),
                script_demand: ScriptDemand::KeepBody,
                lease: BodyLease::from_permit(tpermit),
                jq_slots: jq_slots.clone(),
            },
            &mut tpermits,
            &tasks,
            Duration::from_millis(5),
        )
        .await
        .unwrap();
        assert!(!toutcome.rewritten);
        assert!(matches!(toutcome.body, PhaseBody::Bypass(..)));
        tokio::time::timeout(Duration::from_secs(10), async {
            while jq_slots.in_flight() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("timed-out jq thread exited");
        assert_eq!(
            tpool.used(),
            128,
            "raw-frame permit must stay accounted after worker exit while fallback_raw is held"
        );
        let collected = toutcome
            .body
            .into_body()
            .0
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(&collected[..], b"{}");
        drop(tpermits);
        assert_eq!(tpool.used(), 0);

        // 3. Unchanged with KeepBody assembles PreBuffered without pre-copying before rewrite,
        //    and retains permits until dropped.
        let upool = crate::body_pool::BodyPool::new(256);
        let ubytes = Bytes::from_static(b"unchanged-body");
        let upermit = upool.try_acquire(ubytes.len()).unwrap();
        let mut uheaders = HeaderMap::new();
        let mut upermits = Vec::new();
        let uoutcome = rewrite_body(
            &mut uheaders,
            RewriteInput {
                body: full(ubytes.clone()),
                length: Some(ubytes.len() as u64),
                limit: 256,
                rules: rules(&[r"http-response ^http:// no-match replacement"]),
                script_demand: ScriptDemand::KeepBody,
                lease: BodyLease::from_permit(upermit),
                jq_slots,
            },
            &mut upermits,
            &tasks,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(!uoutcome.rewritten);
        match uoutcome.body {
            PhaseBody::PreBuffered(_, _, data, _) => assert_eq!(data, ubytes),
            _ => panic!("expected PreBuffered on Unchanged with KeepBody"),
        }
        assert_eq!(upool.used(), ubytes.len());
        drop(upermits);
        assert_eq!(upool.used(), 0);
    }

    #[test]
    fn run_work_off_runtime_non_jq_registers_blocking_work_in_tasks_tracker() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // Occupy the sole blocking worker so the non-jq Tasks::spawn_blocking rewrite stays
            // deterministically queued in the tracker across timeout with zero timing race.
            let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || {
                let _ = entered_tx.send(());
                let _ = release_rx.recv();
            });
            entered_rx.await.unwrap();

            let tracker = tokio_util::task::TaskTracker::new();
            let tasks = concord_common::Tasks::current(
                tracker.clone(),
                tokio_util::sync::CancellationToken::new(),
            );
            let pool = crate::body_pool::BodyPool::new(1024);
            let payload = Bytes::from_static(b"hello world");
            let permit = pool.try_acquire(payload.len()).unwrap();
            let mut raw = std::collections::VecDeque::new();
            raw.push_back(payload.clone());
            let work = RewriteWork {
                lease: BodyLease::from_permit(permit).into_work().0,
                raw,
                decoded: None,
                trailers: None,
                was_encoded: false,
                orig_length: Some(payload.len() as u64),
                max_bytes: 1024,
            };
            let timed = run_work_off_runtime(
                work,
                rules(&[r"http-response ^http:// hello hi"]),
                Duration::from_millis(5),
                crate::limits::JqSlots::new(1),
                &tasks,
            )
            .await;
            assert!(timed.is_none());
            assert_eq!(
                tracker.len(),
                1,
                "non-jq spawn_blocking work must stay tracked by Tasks::tracker"
            );

            drop(release_tx);
            blocker.await.unwrap();
            tracker.close();
            tokio::time::timeout(Duration::from_secs(5), tracker.wait())
                .await
                .expect("tracked blocking rewrite drained cleanly");
            assert_eq!(tracker.len(), 0);
        });
    }

    #[tokio::test]
    async fn body_lease_accounting_and_multiframe_rewritten_without_precopy() {
        use futures_util::stream;
        use http_body_util::BodyExt;
        use hyper::body::Frame;

        // 1. BodyLease -> WorkLease accounted() always equals live BodyPool::used().
        let pool = crate::body_pool::BodyPool::new(256);
        let mut lease = BodyLease::empty(pool.clone());
        assert_eq!(lease.accounted(), 0);
        assert_eq!(pool.used(), 0);
        assert!(lease.ensure(24));
        assert_eq!(lease.accounted(), 24);
        assert_eq!(pool.used(), 24);
        let (mut work_lease, shared_raw) = lease.into_work();
        let shared_raw = shared_raw.expect("raw permit frozen");
        assert_eq!(shared_raw.bytes(), 24);
        assert!(work_lease.ensure(60));
        assert_eq!(work_lease.accounted(), 60);
        assert_eq!(pool.used(), 60);
        // Dropping WorkLease releases rewrite-phase extra (36 B) while shared_raw retains 24 B.
        drop(work_lease);
        assert_eq!(pool.used(), 24);
        drop(shared_raw);
        assert_eq!(pool.used(), 0);

        // 2. Real multi-frame Rewritten through the single production rewrite_body entry point.
        let frames = vec![
            Ok::<Frame<Bytes>, io::Error>(Frame::data(Bytes::from_static(b"alpha "))),
            Ok(Frame::data(Bytes::from_static(b"beta "))),
            Ok(Frame::data(Bytes::from_static(b"gamma"))),
        ];
        let body: Body = http_body_util::StreamBody::new(stream::iter(frames)).boxed_unsync();
        let initial = pool.try_acquire(16).unwrap();
        let tasks = concord_common::Tasks::current(
            tokio_util::task::TaskTracker::new(),
            tokio_util::sync::CancellationToken::new(),
        );
        let mut headers = HeaderMap::new();
        let mut permits = Vec::new();
        let outcome = rewrite_body(
            &mut headers,
            RewriteInput {
                body,
                length: Some(16),
                limit: 128,
                rules: rules(&[r"http-response ^http:// beta BETA"]),
                script_demand: ScriptDemand::KeepBody,
                lease: BodyLease::from_permit(initial),
                jq_slots: crate::limits::JqSlots::new(1),
            },
            &mut permits,
            &tasks,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(outcome.rewritten);
        let PhaseBody::PreBuffered(body, _, data, _) = outcome.body else {
            panic!("expected PreBuffered handoff");
        };
        assert_eq!(&data[..], b"alpha BETA gamma");
        assert_eq!(pool.used(), 16);
        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(&collected[..], b"alpha BETA gamma");
        assert_eq!(
            collected.as_ptr(),
            data.as_ptr(),
            "Rewritten output and PreBuffered handoff must share the same Bytes allocation"
        );
        drop(permits);
        assert_eq!(pool.used(), 0);
    }

    #[test]
    #[should_panic(expected = "BodyPermit belongs to a different BodyPool")]
    fn body_lease_rejects_cross_pool_permit() {
        let pool_a = crate::body_pool::BodyPool::new(64);
        let pool_b = crate::body_pool::BodyPool::new(64);
        let mut lease = BodyLease::from_permit(pool_a.try_acquire(16).unwrap());
        lease.add_permit(pool_b.try_acquire(16).unwrap());
    }
}
