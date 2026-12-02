use std::sync::Arc;

use bytes::Bytes;
use http::header::HOST;
use http::{HeaderMap, StatusCode};

use crate::body::{Body, Buffered, buffer_body, empty, failing, full_with};
use crate::capture::{AnsweredBy, PHASE_REQUEST, PHASE_RESPONSE};
use crate::exchange::{
    Answer, OutRequest, RULE_SCRIPT, ReplyError, Sent, Target, has_response_body,
};
use crate::headers::{from_list, is_grpc, script_header, to_list, with_host};
use crate::limits::PRESSURE_NO_SCRIPTS;
use crate::script::{Script, ScriptInvocation, ScriptRequest, ScriptResponse, ScriptResult};
use crate::session::{Session, SessionDial};
use crate::target::TargetUrl;

/// A body read whole for a script, and the trailers that followed it.
struct ScriptBody {
    data: Bytes,
    trailers: Option<HeaderMap>,
}

struct ScriptBodyInput {
    body: Body,
    length: Option<u64>,
    handoff: crate::rewrite::ScriptBodyHandoff,
}

fn non_empty(data: &Bytes) -> Option<Bytes> {
    (!data.is_empty()).then(|| data.clone())
}

fn script_answer(answer: ScriptResponse) -> Answer {
    let status = StatusCode::from_u16(answer.status).unwrap_or(StatusCode::OK);
    let mut headers = script_header(&answer.header);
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

pub(crate) struct ResponseScriptState<'a> {
    pub(crate) head: &'a mut http::response::Parts,
    pub(crate) body: &'a mut Body,
    pub(crate) meta: &'a mut crate::rewrite::OutboundBodyMeta,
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
        handoff: crate::rewrite::ScriptBodyHandoff,
    ) {
        if target.http1 || self.scripts_paused() {
            return;
        }
        let address = out.url.raw.clone();
        let mut request = ScriptRequest {
            id: target.request_id(),
            url: address.clone(),
            method: out.method.to_string(),
            header: with_host(&out.headers, &out.host_header()),
            body: None,
        };
        let mut buffered = None;
        if script.requires_body && out.has_body {
            let body = std::mem::replace(&mut out.body, empty());
            let (body, length, data) = self
                .buffer_for_script(
                    target,
                    script,
                    &address,
                    &mut out.headers,
                    &mut out.body_meta,
                    ScriptBodyInput {
                        body,
                        length: out.length,
                        handoff,
                    },
                )
                .await;
            out.set_body(body, length);
            let Some(read) = data else { return };
            request.header = with_host(&out.headers, &out.host_header());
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
        if let Some(list) = &result.header {
            let mut header = script_header(list);
            let script_host = header
                .remove(HOST)
                .and_then(|value| value.to_str().ok().map(str::to_string))
                .filter(|host| !host.is_empty());
            if script_host.is_some() {
                out.host = script_host;
            }
            out.headers = header;
            changed = true;
            out.body_meta.set_preserved_length_if_unset(out.length);
        }
        if let Some(trailers) = buffered
            && let Some(data) = result.body
        {
            out.body_meta
                .set_known_body(data.len() as u64, trailers.as_ref());
            let length = out.body_meta.exact_length();
            out.set_body(full_with(data, trailers), length);
            changed = true;
        }
        if changed {
            tracing::info!(
                "[MITM] script {} rewrote the request of {address}",
                script.name
            );
        }
    }

    pub(crate) async fn run_response_script(
        self: &Arc<Self>,
        state: ResponseScriptState<'_>,
        sent: &Sent,
        target: &mut Target,
        script: &Arc<Script>,
        handoff: crate::rewrite::ScriptBodyHandoff,
    ) -> Result<(), ReplyError> {
        let ResponseScriptState { head, body, meta } = state;
        if self.scripts_paused() {
            return Ok(());
        }
        let address = sent.url.raw.clone();
        let request = ScriptRequest {
            id: target.request_id(),
            url: address.clone(),
            method: sent.method.to_string(),
            header: with_host(&sent.headers, &sent.host),
            body: None,
        };
        let length = hyper::body::Body::size_hint(body).exact();
        let mut data_seen = None;
        if script.requires_body && has_response_body(&sent.method, head.status) {
            let source = std::mem::replace(body, empty());
            let (replaced, _length, data) = self
                .buffer_for_script(
                    target,
                    script,
                    &address,
                    &mut head.headers,
                    meta,
                    ScriptBodyInput {
                        body: source,
                        length,
                        handoff,
                    },
                )
                .await;
            *body = replaced;
            if data.is_none() {
                return Ok(());
            }
            data_seen = data;
        }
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
        apply_response_script_result(head, body, &address, script, data_seen, result, meta)
    }

    /// Reads the body for a script that requires it, or leaves it to stream on
    /// and the script unrun when the body is too large, cannot be decoded or is
    /// not text for a script that takes text.
    async fn buffer_for_script(
        &self,
        target: &mut Target,
        script: &Script,
        address: &str,
        headers: &mut HeaderMap,
        meta: &mut crate::rewrite::OutboundBodyMeta,
        input: ScriptBodyInput,
    ) -> (Body, Option<u64>, Option<ScriptBody>) {
        let ScriptBodyInput {
            body,
            length,
            handoff,
        } = input;
        if is_grpc(headers) && !script.binary_body {
            return (body, length, None);
        }
        let limit = script.body_limit(&self.core.config.limits);
        let buffered = match handoff {
            crate::rewrite::ScriptBodyHandoff::Bypass => return (body, length, None),
            crate::rewrite::ScriptBodyHandoff::PreBuffered(pre) => {
                let cap = u64::try_from(limit).unwrap_or(0);
                let size = pre.data.len() as u64;
                if size > cap {
                    Buffered::Rest { body, length }
                } else {
                    let extra = size.saturating_sub(pre.reserved);
                    if extra > 0
                        && self
                            .reserve_extra_body(target, address, extra)
                            .await
                            .is_none()
                    {
                        return (body, length, None);
                    }
                    Buffered::Whole(pre.data, pre.trailers)
                }
            }
            crate::rewrite::ScriptBodyHandoff::Read => {
                if self
                    .reserve_body(target, address, headers, length, limit)
                    .await
                    .is_none()
                {
                    return (body, length, None);
                }
                match buffer_body(headers, body, length, limit).await {
                    Ok(buffered) => buffered,
                    Err(err) => return (failing(err), None, None),
                }
            }
        };
        match buffered {
            Buffered::Rest { body, length } => {
                tracing::info!(
                    "[MITM] script {} skips {address}, whose body is too large or in an unknown encoding",
                    script.name
                );
                (body, length, None)
            }
            Buffered::Whole(data, trailers) => {
                meta.set_known_body(data.len() as u64, trailers.as_ref());
                let size = meta.exact_length();
                let body = full_with(data.clone(), trailers.clone());
                if !script.binary_body && std::str::from_utf8(&data).is_err() {
                    return (body, size, None);
                }
                (body, size, Some(ScriptBody { data, trailers }))
            }
        }
    }
}

fn apply_response_script_result(
    head: &mut http::response::Parts,
    body: &mut Body,
    address: &str,
    script: &Script,
    data_seen: Option<ScriptBody>,
    result: crate::script::ScriptResult,
    meta: &mut crate::rewrite::OutboundBodyMeta,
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
        head.headers = script_header(list);
        changed = true;
        meta.set_preserved_length_if_unset(hyper::body::Body::size_hint(body).exact());
    }
    if let Some(read) = data_seen
        && (result.body.is_some() || result.trailers.is_some())
    {
        let data = result.body.map(Bytes::from).unwrap_or(read.data);
        let trailers = match &result.trailers {
            Some(list) => Some(from_list(list)).filter(|map| !map.is_empty()),
            None => read.trailers,
        };
        meta.set_known_body(data.len() as u64, trailers.as_ref());
        *body = full_with(data, trailers);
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
