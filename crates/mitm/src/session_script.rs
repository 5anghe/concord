use std::sync::Arc;

use bytes::Bytes;
use http::header::HOST;
use http::{HeaderMap, StatusCode};

use crate::body::{BodyState, Coding, Content, ExchangeBody, failing};
use crate::capture::{AnsweredBy, PHASE_REQUEST, PHASE_RESPONSE};
use crate::exchange::{
    Answer, OutRequest, RULE_SCRIPT, ReplyError, Sent, Target, has_response_body,
};
use crate::headers::{from_list, is_grpc, parse_header_list, script_header, to_list, with_host};
use crate::limits::PRESSURE_NO_SCRIPTS;
use crate::rewrite::{Framing, TrailersState};
use crate::script::{Script, ScriptInvocation, ScriptRequest, ScriptResponse, ScriptResult};
use crate::session::{Session, SessionDial};
use crate::target::TargetUrl;

/// A body read whole for a script, and the trailers that followed it.
struct ScriptBody {
    data: Bytes,
    trailers: Option<HeaderMap>,
}

fn non_empty(data: &Bytes) -> Option<Bytes> {
    (!data.is_empty()).then(|| data.clone())
}

fn script_answer(answer: ScriptResponse) -> Answer {
    let status = StatusCode::from_u16(answer.status).unwrap_or(StatusCode::OK);
    let mut headers = script_header(from_list(&answer.header));
    let body = answer.body.unwrap_or_default();
    headers.insert(
        http::header::CONTENT_LENGTH,
        http::HeaderValue::from(body.len()),
    );
    Answer {
        status,
        headers,
        body,
    }
}

impl Session {
    fn scripts_paused(&self) -> bool {
        self.core.shared.pressure.level() >= PRESSURE_NO_SCRIPTS
    }

    /// Leaves what it was to change as it was when the script fails, runs out
    /// of time or finds no slot within its timeout.
    async fn run_script(
        self: &Arc<Self>,
        script: &Script,
        address: &str,
        invocation: ScriptInvocation,
    ) -> Option<ScriptResult> {
        let dial = Arc::new(SessionDial {
            session: self.clone(),
        });
        match self.core.invoke(script, invocation, dial).await {
            Ok(result) => Some(result),
            Err(err) => {
                tracing::warn!("[MITM] script {} on {address}: {err}", script.name);
                None
            }
        }
    }

    fn base_invocation(self: &Arc<Self>, target: &Target) -> ScriptInvocation {
        let mut invocation = ScriptInvocation::base(Arc::new(SessionDial {
            session: self.clone(),
        }));
        invocation.connection = target
            .cap
            .connection()
            .or_else(|| self.opened_for(&target.url.host, target.url.port));
        invocation.exchange = target.cap.exchange();
        invocation
    }

    pub(crate) async fn run_request_script(
        self: &Arc<Self>,
        out: &mut OutRequest,
        target: &mut Target,
        script: &Arc<Script>,
    ) {
        // Whether or not the script gets to run, a body it requires goes on from its wire
        // bytes with the quota it has.
        if script.requires_body {
            out.body.reopen_encoded();
        }
        if target.http1 || self.scripts_paused() {
            return;
        }
        let address = out.url.raw.clone();
        let wants_body = script.requires_body && out.has_body && !out.streamed;
        let read = if wants_body {
            self.buffer_for_script(script, &address, &mut out.headers, &mut out.body)
                .await
        } else {
            None
        };
        let mut request = ScriptRequest {
            id: target.request_id(),
            url: address.clone(),
            method: out.method.to_string(),
            header: with_host(&out.headers, &out.host_header()),
            body: None,
        };
        let mut buffered = None;
        if wants_body {
            let Some(read) = read else { return };
            request.body = non_empty(&read.data);
            buffered = Some(read.trailers);
        }
        let mut invocation = self.base_invocation(target);
        invocation.request = Some(request);
        let Some(result) = self.run_script(script, &address, invocation).await else {
            return;
        };
        target.cap.note(
            "script",
            PHASE_REQUEST,
            &script.name,
            script.module.as_deref(),
        );
        if result.abort {
            target.abort = true;
            self.answered(target, AnsweredBy::Script, RULE_SCRIPT, &script.name);
            tracing::info!("[MITM] script {} aborted {address}", script.name);
            return;
        }
        if let Some(response) = result.response {
            target.answer = Some(script_answer(response));
            self.answered(target, AnsweredBy::Script, RULE_SCRIPT, &script.name);
            tracing::info!("[MITM] script {} answered {address}", script.name);
            return;
        }
        apply_request_script_result(out, target, script, &address, buffered, result);
    }

    pub(crate) async fn run_response_script(
        self: &Arc<Self>,
        head: &mut http::response::Parts,
        body: &mut ExchangeBody,
        sent: &Sent,
        target: &mut Target,
        script: &Arc<Script>,
    ) -> Result<(), ReplyError> {
        if script.requires_body {
            body.reopen_encoded();
        }
        if self.scripts_paused() {
            return Ok(());
        }
        let address = sent.url.raw.clone();
        let wants_body = script.requires_body && has_response_body(&sent.method, head.status);
        let data_seen = if wants_body {
            self.buffer_for_script(script, &address, &mut head.headers, body)
                .await
        } else {
            None
        };
        if wants_body && data_seen.is_none() {
            return Ok(());
        }
        let request = ScriptRequest {
            id: target.request_id(),
            url: address.clone(),
            method: sent.method.to_string(),
            header: with_host(&sent.headers, &sent.host),
            body: None,
        };
        let response = ScriptResponse {
            status: head.status.as_u16(),
            header: to_list(&head.headers),
            body: data_seen.as_ref().and_then(|read| non_empty(&read.data)),
            trailers: data_seen
                .as_ref()
                .and_then(|read| read.trailers.as_ref().map(to_list)),
        };
        let mut invocation = self.base_invocation(target);
        invocation.request = Some(request);
        invocation.response = Some(response);
        let Some(result) = self.run_script(script, &address, invocation).await else {
            return Ok(());
        };
        target.cap.note(
            "script",
            PHASE_RESPONSE,
            &script.name,
            script.module.as_deref(),
        );
        apply_response_script_result(head, body, &address, script, data_seen, result)
    }

    /// Reads the body for a script that requires it, or leaves it to go on and the script
    /// unrun when the body is too large, cannot be decoded or is not text for a script that
    /// takes text.
    async fn buffer_for_script(
        &self,
        script: &Script,
        address: &str,
        headers: &mut HeaderMap,
        body: &mut ExchangeBody,
    ) -> Option<ScriptBody> {
        if is_grpc(headers) && !script.binary_body {
            return None;
        }
        let limit = script.body_limit(&self.core.config.limits);
        let cap = u64::try_from(limit).unwrap_or(0);
        let skip = || {
            tracing::info!(
                "[MITM] script {} skips {address}, whose body is too large or in an unknown encoding",
                script.name
            );
        };
        let coding = match &mut body.state {
            BodyState::Whole {
                content: Content::Plain(data),
                trailers,
                ..
            } => {
                if data.len() as u64 > cap {
                    skip();
                    return None;
                }
                let (data, trailers) = (data.clone(), trailers.clone());
                return finish_script_body(script, body, data, trailers);
            }
            BodyState::Open(source) => {
                let length = source.length;
                let Some(coding) = Coding::for_body(headers, length, cap) else {
                    skip();
                    return None;
                };
                if !self
                    .top_up_body_lease(&mut source.lease, address, coding, length, limit)
                    .await
                {
                    return None;
                }
                coding
            }
            BodyState::Whole { .. } | BodyState::Sealed { .. } => return None,
        };
        if let Err(err) = body.read_whole(coding, limit).await {
            body.set_stream(failing(err), None);
            return None;
        }
        match body.take_state() {
            BodyState::Whole {
                content,
                trailers,
                lease,
                ..
            } => {
                *body.lease_mut() = lease;
                let data = content.into_plain(headers);
                finish_script_body(script, body, data, trailers)
            }
            state => {
                body.state = state;
                skip();
                None
            }
        }
    }
}

/// Makes the decoded bytes the body that goes on, whether or not the script can take them.
fn finish_script_body(
    script: &Script,
    body: &mut ExchangeBody,
    data: Bytes,
    trailers: Option<HeaderMap>,
) -> Option<ScriptBody> {
    body.replace(data.clone(), trailers.clone());
    if !script.binary_body && std::str::from_utf8(&data).is_err() {
        return None;
    }
    Some(ScriptBody { data, trailers })
}

fn apply_request_script_result(
    out: &mut OutRequest,
    target: &mut Target,
    script: &Script,
    address: &str,
    buffered: Option<Option<HeaderMap>>,
    result: crate::script::ScriptResult,
) {
    let mut changed = false;
    if !result.url.is_empty() {
        match TargetUrl::parse_http(&result.url) {
            Some(rewritten) => {
                out.url = rewritten;
                changed = true;
            }
            None => tracing::warn!(
                "[MITM] script {} gave {:?} for {address}, which is not an http or https URL",
                script.name,
                result.url
            ),
        }
    }
    let unread = buffered.is_none();
    if let Some((data, trailers)) = result.body.zip(buffered) {
        out.body.replace(data, trailers);
        changed = true;
    }
    if let Some(list) = &result.header {
        let (given, invalid_framing) = parse_header_list(list);
        let mut header = script_header(given.clone());
        let script_host = header
            .remove(HOST)
            .and_then(|value| value.to_str().ok().map(str::to_string))
            .filter(|host| !host.is_empty());
        if script_host.is_some() {
            out.host = script_host;
        }
        if unread {
            keep_body_framing(&out.headers, &mut header, &mut out.body.framing);
        }
        let length = out.body.length();
        out.body.framing.settle_script_framing(&header, length);
        if invalid_framing
            || ambiguous_framing(&given, &out.headers, out.body.framing.exact_length())
        {
            target.abort = true;
            tracing::warn!(
                "[MITM] script {} framed {address} ambiguously; the request is rejected",
                script.name
            );
            return;
        }
        out.headers = header;
        changed = true;
    }
    if changed {
        tracing::info!(
            "[MITM] script {} rewrote the request of {address}",
            script.name
        );
    }
}

/// Whether the framing `given` fails to frame a body of `length` in one way. Handed back
/// whole as the script saw it, it is not framing the script gave.
fn ambiguous_framing(given: &HeaderMap, seen: &HeaderMap, length: Option<u64>) -> bool {
    use http::header::{CONTENT_LENGTH, TRANSFER_ENCODING};
    let mut matches_length = true;
    for value in given.get_all(CONTENT_LENGTH) {
        let Some(stated) = value
            .to_str()
            .ok()
            .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|value| value.parse().ok())
        else {
            return true;
        };
        matches_length &= Some(stated) == length;
    }
    let mut framing = [CONTENT_LENGTH, TRANSFER_ENCODING].into_iter();
    if framing.all(|name| given.get_all(&name).iter().eq(seen.get_all(&name))) {
        return false;
    }
    let mut codings = given.get_all(TRANSFER_ENCODING).iter();
    match (codings.next(), codings.next()) {
        (None, _) => !matches_length,
        (Some(only), None) => {
            length.is_some()
                || given.contains_key(CONTENT_LENGTH)
                || !only.as_bytes().eq_ignore_ascii_case(b"chunked")
        }
        _ => true,
    }
}

/// For a body no script read, what the replacement head names of it stands over what was
/// recorded, and what it names nothing of is kept.
fn keep_body_framing(from: &HeaderMap, to: &mut HeaderMap, framing: &mut Framing) {
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, TRAILER, TRANSFER_ENCODING};
    if to.contains_key(CONTENT_ENCODING) {
        framing.locked_encoding = None;
    }
    if to.contains_key(TRAILER) {
        framing.trailers = TrailersState::Unobserved;
    }
    for name in [CONTENT_ENCODING, CONTENT_LENGTH, TRAILER, TRANSFER_ENCODING] {
        if !to.contains_key(&name) {
            for value in from.get_all(&name) {
                to.append(&name, value.clone());
            }
        }
    }
}

fn apply_response_script_result(
    head: &mut http::response::Parts,
    body: &mut ExchangeBody,
    address: &str,
    script: &Script,
    data_seen: Option<ScriptBody>,
    result: crate::script::ScriptResult,
) -> Result<(), ReplyError> {
    if result.abort {
        tracing::info!(
            "[MITM] script {} aborted the response of {address}",
            script.name
        );
        return Err(ReplyError::Abort);
    }
    let mut changed = false;
    if result.status != 0 {
        match StatusCode::from_u16(result.status).ok() {
            Some(status) => {
                head.status = status;
                changed = true;
            }
            None => tracing::warn!(
                "[MITM] script {} gave status {} for {address}",
                script.name,
                result.status
            ),
        }
    }
    if let Some(list) = &result.header {
        let mut header = script_header(from_list(list));
        if data_seen.is_none() {
            keep_body_framing(&head.headers, &mut header, &mut body.framing);
        }
        let length = body.length();
        body.framing.settle_script_framing(&header, length);
        head.headers = header;
        changed = true;
    }
    if let Some(read) = data_seen
        && (result.body.is_some() || result.trailers.is_some())
    {
        let data = result.body.map(Bytes::from).unwrap_or(read.data);
        let trailers = match &result.trailers {
            Some(list) => Some(from_list(list)).filter(|map| !map.is_empty()),
            None => read.trailers,
        };
        body.replace(data, trailers);
        changed = true;
    }
    if changed {
        tracing::info!(
            "[MITM] script {} rewrote the response of {address}",
            script.name
        );
    }
    Ok(())
}

#[cfg(test)]
#[path = "session_script_tests.rs"]
mod tests;
