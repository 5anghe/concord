use std::collections::VecDeque;
use std::io;
use std::sync::Arc;

use bytes::Bytes;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, HeaderName, TRAILER};
use http::{HeaderMap, HeaderValue};

use crate::body::{Body, ResumedBody, buffer_for_rewrite, full_with, raw_frames};
use crate::body_pool::{BodyPermit, BodyPool};
use crate::exchange::set_length;
use crate::limits::{BODY_WAIT, JqSlots};
use crate::rules::{BodyRewrite, RuleRewrite};

fn merge_permit(pool: &Arc<BodyPool>, slot: &mut Option<BodyPermit>, permit: BodyPermit) {
    match slot {
        Some(existing) => existing.merge(permit),
        None => {
            assert!(
                Arc::ptr_eq(pool, permit.pool()),
                "BodyPermit belongs to a different BodyPool"
            );
            *slot = Some(permit);
        }
    }
}

fn ensure_slot(
    pool: &Arc<BodyPool>,
    current: usize,
    needed: usize,
    slot: &mut Option<BodyPermit>,
) -> bool {
    if needed <= current {
        return true;
    }
    let Some(acquired) = pool.try_acquire(needed - current) else {
        return false;
    };
    merge_permit(pool, slot, acquired);
    true
}

/// Exclusive collecting-phase owner of body-pool permits.
pub(crate) struct BodyLease {
    pool: Arc<BodyPool>,
    permit: Option<BodyPermit>,
}

impl BodyLease {
    pub(crate) fn empty(pool: Arc<BodyPool>) -> Self {
        Self { pool, permit: None }
    }

    pub(crate) fn from_permit(permit: BodyPermit) -> Self {
        Self {
            pool: Arc::clone(permit.pool()),
            permit: Some(permit),
        }
    }

    pub(crate) fn accounted(&self) -> usize {
        self.permit.as_ref().map_or(0, BodyPermit::bytes)
    }

    pub(crate) fn add_permit(&mut self, permit: BodyPermit) {
        merge_permit(&self.pool, &mut self.permit, permit);
    }

    pub(crate) fn ensure(&mut self, needed: usize) -> bool {
        ensure_slot(&self.pool, self.accounted(), needed, &mut self.permit)
    }

    pub(crate) fn into_permit(self) -> Option<BodyPermit> {
        self.permit
    }

    pub(crate) fn into_work(self) -> (WorkLease, Option<Arc<BodyPermit>>) {
        let raw = self.permit.map(Arc::new);
        let fallback = raw.clone();
        (
            WorkLease {
                pool: self.pool,
                raw,
                extra: None,
            },
            fallback,
        )
    }
}

/// Post-buffering rewrite-phase permit owner moved into off-runtime execution.
pub(crate) struct WorkLease {
    pool: Arc<BodyPool>,
    raw: Option<Arc<BodyPermit>>,
    extra: Option<BodyPermit>,
}

impl WorkLease {
    pub(crate) fn accounted(&self) -> usize {
        self.raw.as_ref().map_or(0, |p| p.bytes())
            + self.extra.as_ref().map_or(0, BodyPermit::bytes)
    }

    pub(crate) fn ensure(&mut self, needed: usize) -> bool {
        ensure_slot(&self.pool, self.accounted(), needed, &mut self.extra)
    }

    pub(crate) fn into_permits(self) -> impl Iterator<Item = Arc<BodyPermit>> {
        [self.raw, self.extra.map(Arc::new)].into_iter().flatten()
    }

    pub(crate) fn into_permit(self, fallback: Option<Arc<BodyPermit>>) -> Option<BodyPermit> {
        drop(fallback);
        let mut permit = self.raw.and_then(Arc::into_inner);
        if let Some(extra) = self.extra {
            merge_permit(&self.pool, &mut permit, extra);
        }
        permit
    }
}

/// Shared capacity-capped string builder used by both regex and jq rewriters so output length
/// and buffer capacity never exceed `max`, and every capacity expansion charges `lease` first.
pub(crate) struct BoundedText<'a> {
    buf: Vec<u8>,
    max: usize,
    lease: Option<&'a mut WorkLease>,
}

impl<'a> BoundedText<'a> {
    pub(crate) fn new(initial: usize, max: usize, lease: &'a mut WorkLease) -> Result<Self, ()> {
        let initial = initial.min(max);
        if initial > 0 && !lease.ensure(initial) {
            return Err(());
        }
        Ok(Self {
            buf: Vec::with_capacity(initial),
            max,
            lease: Some(lease),
        })
    }

    /// Unbudgeted builder strictly for HTTP header/URL regex replacement (never body text).
    pub(crate) fn for_header(initial: usize) -> Self {
        Self {
            buf: Vec::with_capacity(initial),
            max: usize::MAX,
            lease: None,
        }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.max.saturating_sub(self.buf.len())
    }

    pub(crate) fn ensure_extra(&mut self, extra: usize) -> Result<(), ()> {
        let next = self.buf.len().checked_add(extra).ok_or(())?;
        if next > self.max {
            return Err(());
        }
        if next > self.buf.capacity() {
            let target = self
                .buf
                .capacity()
                .saturating_mul(2)
                .max(next)
                .min(self.max);
            if let Some(lease) = self.lease.as_deref_mut()
                && !lease.ensure(target)
            {
                return Err(());
            }
            self.buf.reserve_exact(target - self.buf.len());
        }
        Ok(())
    }

    pub(crate) fn push_str(&mut self, text: &str) -> Result<(), ()> {
        self.ensure_extra(text.len())?;
        self.buf.extend_from_slice(text.as_bytes());
        Ok(())
    }

    pub(crate) fn push(&mut self, ch: char) -> Result<(), ()> {
        let mut encoded = [0u8; 4];
        self.push_str(ch.encode_utf8(&mut encoded))
    }

    pub(crate) fn reverse_tail_ascii(&mut self, start: usize) {
        self.buf[start..].reverse();
    }

    pub(crate) fn len(&self) -> usize {
        self.buf.len()
    }

    pub(crate) fn into_string(self) -> String {
        String::from_utf8(self.buf).unwrap_or_default()
    }
}

impl std::fmt::Write for BoundedText<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.push_str(s).map_err(|()| std::fmt::Error)
    }
}

pub(crate) enum RewriteOutcome {
    Unchanged,
    Rewritten(Bytes),
    Overflow,
}

/// Single owner of the body-pool lease, retained raw wire frames, and decoded payload for one
/// body rewrite. Moved into `spawn_blocking` so permits stay accounted until work exits.
pub(crate) struct RewriteWork {
    pub(crate) lease: WorkLease,
    pub(crate) raw: VecDeque<Bytes>,
    pub(crate) decoded: Option<Vec<u8>>,
    pub(crate) trailers: Option<HeaderMap>,
    pub(crate) was_encoded: bool,
    pub(crate) orig_length: Option<u64>,
    pub(crate) max_bytes: usize,
}

fn assemble_raw_bytes(raw: &VecDeque<Bytes>) -> Bytes {
    if raw.len() <= 1 {
        return raw.front().cloned().unwrap_or_default();
    }
    let mut out = Vec::with_capacity(raw.iter().map(Bytes::len).sum());
    for chunk in raw {
        out.extend_from_slice(chunk);
    }
    Bytes::from(out)
}

fn select_input<'a>(decoded: &'a Option<Vec<u8>>, raw: &'a VecDeque<Bytes>) -> &'a [u8] {
    decoded
        .as_deref()
        .or_else(|| raw.front().map(Bytes::as_ref))
        .unwrap_or(&[])
}

impl RewriteWork {
    pub(crate) fn run(self, rules: Vec<Arc<BodyRewrite>>) -> (RewriteOutcome, WorkLease) {
        let Self {
            mut lease,
            raw,
            mut decoded,
            max_bytes,
            ..
        } = self;
        let mut current: Option<String> = None;
        for rule in &rules {
            let text = match &current {
                Some(owned) => owned.as_str(),
                None => match std::str::from_utf8(select_input(&decoded, &raw)) {
                    Ok(text) => text,
                    Err(_) => return (RewriteOutcome::Unchanged, lease),
                },
            };
            match rule.apply(text, max_bytes, &mut lease) {
                RuleRewrite::Unchanged => {}
                RuleRewrite::Rewritten(next) => {
                    decoded = None;
                    current = Some(next);
                }
                RuleRewrite::Overflow => return (RewriteOutcome::Overflow, lease),
            }
        }
        match current {
            Some(out) => (RewriteOutcome::Rewritten(Bytes::from(out)), lease),
            None => (RewriteOutcome::Unchanged, lease),
        }
    }
}

pub(crate) enum BufferedWork {
    Ready(RewriteWork, Option<Arc<BodyPermit>>),
    Rest(ResumedBody),
}

/// Whether a downstream script in the same phase wants the buffered body handed off.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScriptDemand {
    Skip,
    KeepBody,
}

impl ScriptDemand {
    pub(crate) fn for_script(script: Option<&Arc<crate::script::Script>>) -> Self {
        if script.is_some_and(|s| s.requires_body) {
            Self::KeepBody
        } else {
            Self::Skip
        }
    }
}

pub(crate) struct RewriteInput {
    pub body: Body,
    pub length: Option<u64>,
    pub limit: i64,
    pub rules: Vec<Arc<BodyRewrite>>,
    pub script_demand: ScriptDemand,
    pub lease: BodyLease,
    pub jq_slots: Arc<JqSlots>,
}

/// Single owner of an exchange phase's body between body-rewrite and script execution.
pub(crate) enum PhaseBody {
    Stream(Body, Option<u64>),
    /// Rewrite buffered a prefix or raw encoded frames covered by an existing permit; downstream
    /// script collection resumes from it and tops up only the delta.
    Resumed(ResumedBody),
    PreBuffered(Body, Option<u64>, Bytes, Option<HeaderMap>),
    Bypass(Body, Option<u64>),
}

impl PhaseBody {
    pub(crate) fn into_body(self) -> (Body, Option<u64>) {
        match self {
            Self::Stream(b, l) | Self::PreBuffered(b, l, ..) | Self::Bypass(b, l) => (b, l),
            Self::Resumed(r) => {
                let l = r.length;
                (r.into_body(), l)
            }
        }
    }
}

/// Distinguishes streaming bodies whose trailers were never observed from buffered/replaced bodies
/// whose exact final trailer names (possibly empty) are known.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum TrailersState {
    #[default]
    Unobserved,
    Known(Vec<HeaderName>),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum LengthState {
    #[default]
    Preserve,
    Exact(u64),
    Unknown,
}

/// Outbound body framing state applied once by [`finalize_outbound_headers`] after
/// `remove_hop_by_hop` and all scripts.
#[derive(Default)]
pub(crate) struct OutboundBodyMeta {
    pub trailers: TrailersState,
    pub length: LengthState,
    pub locked_encoding: Option<Vec<HeaderValue>>,
}

impl OutboundBodyMeta {
    pub(crate) fn set_known_body(&mut self, len: u64, trailers: Option<&HeaderMap>) {
        let names = trailer_names(trailers);
        self.length = if names.is_empty() {
            LengthState::Exact(len)
        } else {
            LengthState::Unknown
        };
        self.trailers = TrailersState::Known(names);
        self.locked_encoding = None;
    }

    pub(crate) fn exact_length(&self) -> Option<u64> {
        match self.length {
            LengthState::Exact(len) => Some(len),
            LengthState::Preserve | LengthState::Unknown => None,
        }
    }

    pub(crate) fn set_preserved_length_if_unset(&mut self, exact: Option<u64>) {
        if self.length == LengthState::Preserve
            && let Some(len) = exact
        {
            self.length = LengthState::Exact(len);
        }
    }
}

pub(crate) fn trailer_names(trailers: Option<&HeaderMap>) -> Vec<HeaderName> {
    trailers
        .map(|map| map.keys().cloned().collect())
        .unwrap_or_default()
}

pub(crate) struct RewrittenBody {
    pub body: PhaseBody,
    pub rewritten: bool,
    pub meta: Option<OutboundBodyMeta>,
}

/// Single writer reconciling outbound `Content-Encoding`, `Trailer`, and `Content-Length` with
/// the actual outbound body frames. Must run once AFTER `remove_hop_by_hop` and all scripts.
pub(crate) fn finalize_outbound_headers(headers: &mut HeaderMap, meta: &OutboundBodyMeta) {
    if let Some(encoding) = &meta.locked_encoding {
        headers.remove(CONTENT_ENCODING);
        for val in encoding {
            headers.append(CONTENT_ENCODING, val.clone());
        }
    }
    let has_trailers = match &meta.trailers {
        TrailersState::Known(names) => {
            headers.remove(TRAILER);
            let mut declared: Vec<String> = Vec::new();
            for name in names {
                let key = name.as_str().to_ascii_lowercase();
                if !declared.iter().any(|existing| existing == &key)
                    && let Ok(val) = HeaderValue::from_str(name.as_str())
                {
                    headers.append(TRAILER, val);
                    declared.push(key);
                }
            }
            !declared.is_empty()
        }
        TrailersState::Unobserved => headers.contains_key(TRAILER),
    };
    if has_trailers {
        headers.remove(CONTENT_LENGTH);
    } else {
        match meta.length {
            LengthState::Preserve => {}
            LengthState::Exact(len) => set_length(headers, Some(len)),
            LengthState::Unknown => set_length(headers, None),
        }
    }
}

fn wrap_buffered(
    demand: ScriptDemand,
    body: Body,
    length: Option<u64>,
    data: impl FnOnce() -> Bytes,
    trailers: Option<HeaderMap>,
    lease: WorkLease,
    permits: &mut Vec<Arc<BodyPermit>>,
) -> PhaseBody {
    permits.extend(lease.into_permits());
    match demand {
        ScriptDemand::KeepBody => PhaseBody::PreBuffered(body, length, data(), trailers),
        ScriptDemand::Skip => PhaseBody::Stream(body, length),
    }
}

/// Buffers a body into a single-owner [`RewriteWork`] and runs all rules off-runtime within
/// `budget`. Any rule overflow, jq concurrency saturation, or timeout discards all partial
/// rewrites and forwards the untouched original wire frames, `Content-Encoding`, framing, and
/// trailers; downstream scripts in the same direction receive [`PhaseBody::Bypass`].
pub(crate) async fn rewrite_body(
    headers: &mut HeaderMap,
    input: RewriteInput,
    permits: &mut Vec<Arc<BodyPermit>>,
    tasks: &concord_common::Tasks,
    budget: std::time::Duration,
) -> io::Result<RewrittenBody> {
    let demand = input.script_demand;
    match buffer_for_rewrite(headers, input.body, input.length, input.limit, input.lease).await? {
        BufferedWork::Rest(resumed) => {
            let body = if demand == ScriptDemand::KeepBody && resumed.permit.is_some() {
                PhaseBody::Resumed(resumed)
            } else {
                let len = resumed.length;
                PhaseBody::Stream(resumed.into_body(), len)
            };
            Ok(RewrittenBody {
                body,
                rewritten: false,
                meta: None,
            })
        }
        BufferedWork::Ready(work, fallback_permit) => {
            let raw = work.raw.clone();
            let trailers = work.trailers.clone().filter(|t| !t.is_empty());
            let length = trailers.is_none().then_some(work.orig_length).flatten();
            let was_encoded = work.was_encoded;
            let orig_encoding: Vec<HeaderValue> =
                headers.get_all(CONTENT_ENCODING).iter().cloned().collect();
            match run_work_off_runtime(work, input.rules, budget, input.jq_slots, tasks).await {
                Some((RewriteOutcome::Rewritten(data), lease)) => {
                    if was_encoded {
                        headers.remove(CONTENT_ENCODING);
                    }
                    let mut meta = OutboundBodyMeta::default();
                    meta.set_known_body(data.len() as u64, trailers.as_ref());
                    let new_len = meta.exact_length();
                    let body = wrap_buffered(
                        demand,
                        full_with(data.clone(), trailers.clone()),
                        new_len,
                        || data,
                        trailers,
                        lease,
                        permits,
                    );
                    Ok(RewrittenBody {
                        body,
                        rewritten: true,
                        meta: Some(meta),
                    })
                }
                other => {
                    let names = trailer_names(trailers.as_ref());
                    let (body, locked_encoding) = match other {
                        Some((RewriteOutcome::Unchanged, lease))
                            if was_encoded && demand == ScriptDemand::KeepBody =>
                        {
                            let permit = lease.into_permit(fallback_permit);
                            (
                                PhaseBody::Resumed(ResumedBody::from_buffered(
                                    raw, permit, trailers, length,
                                )),
                                None,
                            )
                        }
                        Some((RewriteOutcome::Unchanged, lease)) => {
                            let out = raw_frames(raw.clone(), trailers.clone(), length);
                            (
                                wrap_buffered(
                                    demand,
                                    out,
                                    length,
                                    || assemble_raw_bytes(&raw),
                                    trailers,
                                    lease,
                                    permits,
                                ),
                                None,
                            )
                        }
                        fallback => {
                            drop(fallback);
                            permits.extend(fallback_permit);
                            (
                                PhaseBody::Bypass(raw_frames(raw, trailers, length), length),
                                Some(orig_encoding),
                            )
                        }
                    };
                    Ok(RewrittenBody {
                        body,
                        rewritten: false,
                        meta: Some(OutboundBodyMeta {
                            trailers: TrailersState::Known(names),
                            length: length.map_or(LengthState::Unknown, LengthState::Exact),
                            locked_encoding,
                        }),
                    })
                }
            }
        }
    }
}

/// Runs `work` off-runtime while `work` retains ownership of its [`WorkLease`] and buffers.
/// Any chain containing a `jq` rule acquires a slot from `jq_slots` (bounded engine-wide across
/// reloads to `script_concurrency`) and runs on a dedicated `"mitm-jq"` thread with an explicit
/// [`crate::jq::JQ_THREAD_STACK_BYTES`] stack. Timing out abandons waiting only; both `WorkLease`
/// permits and the `jq_slots` permit remain held inside the thread until it exits.
pub(crate) async fn run_work_off_runtime(
    work: RewriteWork,
    rules: Vec<Arc<BodyRewrite>>,
    budget: std::time::Duration,
    jq_slots: Arc<JqSlots>,
    tasks: &concord_common::Tasks,
) -> Option<(RewriteOutcome, WorkLease)> {
    let result = if rules.iter().any(|rule| rule.uses_jq()) {
        let wait = budget.min(BODY_WAIT);
        let Ok(jq_permit) = tokio::time::timeout(wait, jq_slots.acquire()).await else {
            tracing::warn!(
                "[MITM] jq evaluation slots full for {wait:?}, the body passes on as it came"
            );
            return None;
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let spawned = std::thread::Builder::new()
            .name("mitm-jq".to_string())
            .stack_size(crate::jq::JQ_THREAD_STACK_BYTES)
            .spawn(move || {
                let _jq_permit = jq_permit;
                #[cfg(test)]
                if let Some(size) = concord_platform::current_thread_stack_size() {
                    tests::LAST_JQ_THREAD_STACK_BYTES
                        .store(size, std::sync::atomic::Ordering::SeqCst);
                }
                let _ = tx.send(std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                    || work.run(rules),
                )));
            });
        if let Err(err) = spawned {
            tracing::warn!("[MITM] failed to start jq evaluation thread: {err}");
            return None;
        }
        tokio::time::timeout(budget, rx).await.map(|r| match r {
            Ok(Ok(done)) => Ok(done),
            Ok(Err(_)) => Err("a jq body rewrite panicked".to_string()),
            Err(_) => Err("a jq body rewrite ended unexpectedly".to_string()),
        })
    } else {
        let task = tasks.spawn_blocking(move || work.run(rules));
        tokio::time::timeout(budget, task)
            .await
            .map(|r| r.map_err(|err| format!("a body rewrite failed: {err}")))
    };
    match result {
        Ok(Ok(done)) => Some(done),
        Ok(Err(msg)) => {
            tracing::warn!("[MITM] {msg}");
            None
        }
        Err(_) => {
            tracing::warn!(
                "[MITM] a body rewrite ran past {budget:?}, the body passes on as it came"
            );
            None
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) static LAST_JQ_THREAD_STACK_BYTES: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    impl WorkLease {
        pub(crate) fn for_test(cap: usize) -> Self {
            BodyLease::empty(BodyPool::new(cap.max(1))).into_work().0
        }
    }

    impl RewriteWork {
        pub(crate) fn input_bytes(&self) -> &[u8] {
            select_input(&self.decoded, &self.raw)
        }
    }
}
