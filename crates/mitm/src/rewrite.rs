use std::collections::VecDeque;
use std::io;
use std::sync::Arc;

use bytes::Bytes;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, HeaderName, TRAILER};
use http::{HeaderMap, HeaderValue};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::body::{Body, buffer_for_rewrite, full_with, raw_frames};
use crate::exchange::{Target, set_length};
use crate::forward::PreBuffered;
use crate::limits::{BODY_WAIT, JqSlots};
use crate::rules::{BodyRewrite, RuleRewrite};
use crate::script::DEFAULT_SCRIPT_TIMEOUT;

/// Single owner of body-pool permits for one buffered/rewritten body. Any buffer growth
/// (decoded bytes or rewrite output capacity) must call [`Self::ensure`] before allocating;
/// failure turns the rewrite into `Overflow`.
pub(crate) struct BodyLease {
    pool: Arc<Semaphore>,
    permit: Option<OwnedSemaphorePermit>,
    accounted: usize,
}

impl BodyLease {
    pub(crate) fn new(
        pool: Arc<Semaphore>,
        permit: Option<OwnedSemaphorePermit>,
        accounted: usize,
    ) -> Self {
        Self {
            pool,
            permit,
            accounted,
        }
    }

    /// Ensures at least `needed` permit bytes are held, acquiring the difference non-blockingly
    /// from the body semaphore before the caller allocates capacity.
    pub(crate) fn ensure(&mut self, needed: usize) -> bool {
        if needed <= self.accounted {
            return true;
        }
        let delta = needed - self.accounted;
        let Ok(want) = u32::try_from(delta) else {
            return false;
        };
        let Ok(extra) = self.pool.clone().try_acquire_many_owned(want) else {
            return false;
        };
        match &mut self.permit {
            Some(existing) => existing.merge(extra),
            None => self.permit = Some(extra),
        }
        self.accounted = needed;
        true
    }

    pub(crate) fn accounted(&self) -> usize {
        self.accounted
    }

    pub(crate) fn into_permit(self) -> Option<OwnedSemaphorePermit> {
        self.permit
    }
}

/// Shared capacity-capped string builder used by both regex and jq rewriters so output length
/// and buffer capacity never exceed `max`, and every capacity expansion charges `lease` first.
pub(crate) struct BoundedText<'a> {
    buf: Vec<u8>,
    max: usize,
    lease: Option<&'a mut BodyLease>,
}

impl<'a> BoundedText<'a> {
    pub(crate) fn new(
        initial: usize,
        max: usize,
        mut lease: Option<&'a mut BodyLease>,
    ) -> Result<Self, ()> {
        let initial = initial.min(max);
        if initial > 0
            && let Some(l) = lease.as_deref_mut()
            && !l.ensure(initial)
        {
            return Err(());
        }
        Ok(Self {
            buf: Vec::with_capacity(initial),
            max,
            lease,
        })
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
    pub(crate) lease: BodyLease,
    pub(crate) raw: VecDeque<Bytes>,
    pub(crate) decoded: Option<Vec<u8>>,
    pub(crate) trailers: Option<HeaderMap>,
    pub(crate) was_encoded: bool,
    pub(crate) orig_length: Option<u64>,
    pub(crate) max_bytes: usize,
}

impl RewriteWork {
    pub(crate) fn input_bytes(&self) -> &[u8] {
        if let Some(decoded) = &self.decoded {
            decoded.as_slice()
        } else if let Some(single) = self.raw.front() {
            single.as_ref()
        } else {
            &[]
        }
    }

    pub(crate) fn clone_unencoded_bytes(&self) -> Option<Bytes> {
        if self.was_encoded {
            return None;
        }
        if let Some(decoded) = &self.decoded {
            Some(Bytes::copy_from_slice(decoded))
        } else {
            Some(self.raw.front().cloned().unwrap_or_default())
        }
    }

    pub(crate) fn run(mut self, rules: Vec<Arc<BodyRewrite>>) -> (RewriteOutcome, BodyLease) {
        let mut current: Option<String> = None;
        if std::str::from_utf8(self.input_bytes()).is_err() {
            return (RewriteOutcome::Unchanged, self.lease);
        }
        for rule in &rules {
            let outcome = {
                let raw_slice = if let Some(decoded) = &self.decoded {
                    decoded.as_slice()
                } else if let Some(single) = self.raw.front() {
                    single.as_ref()
                } else {
                    &[]
                };
                let text = match &current {
                    Some(owned) => owned.as_str(),
                    None => {
                        let Ok(text) = std::str::from_utf8(raw_slice) else {
                            return (RewriteOutcome::Unchanged, self.lease);
                        };
                        text
                    }
                };
                rule.apply(text, self.max_bytes, Some(&mut self.lease))
            };
            match outcome {
                RuleRewrite::Unchanged => {}
                RuleRewrite::Rewritten(next) => {
                    // Release decoded input once replaced so at most (raw, current, next_out) live.
                    self.decoded = None;
                    current = Some(next);
                }
                RuleRewrite::Overflow => {
                    drop(current);
                    self.decoded = None;
                    return (RewriteOutcome::Overflow, self.lease);
                }
            }
        }
        match current {
            Some(out) => (RewriteOutcome::Rewritten(Bytes::from(out)), self.lease),
            None => (RewriteOutcome::Unchanged, self.lease),
        }
    }
}

pub(crate) enum BufferedWork {
    Ready(RewriteWork),
    Rest { body: Body, length: Option<u64> },
}

pub(crate) struct RewriteInput {
    pub body: Body,
    pub length: Option<u64>,
    pub limit: i64,
    pub rules: Vec<Arc<BodyRewrite>>,
    pub keep_buffered: bool,
    pub lease: BodyLease,
    pub jq_slots: Arc<JqSlots>,
}

pub(crate) enum ScriptBodyHandoff {
    Read,
    PreBuffered(PreBuffered),
    Bypass,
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
    pub body: Body,
    pub length: Option<u64>,
    pub rewritten: bool,
    pub handoff: ScriptBodyHandoff,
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

/// Buffers a body into a single-owner [`RewriteWork`] and runs all rules off-runtime. Any rule
/// overflow, jq concurrency saturation, or timeout discards all partial rewrites and forwards the
/// untouched original wire frames, `Content-Encoding`, framing, and trailers; downstream scripts
/// in the same direction receive [`ScriptBodyHandoff::Bypass`].
pub(crate) async fn rewrite_body(
    headers: &mut HeaderMap,
    input: RewriteInput,
    target: &mut Target,
) -> io::Result<RewrittenBody> {
    let RewriteInput {
        body,
        length,
        limit,
        rules,
        keep_buffered,
        lease,
        jq_slots,
    } = input;
    match buffer_for_rewrite(headers, body, length, limit, lease).await? {
        BufferedWork::Rest { body, length } => Ok(RewrittenBody {
            body,
            length,
            rewritten: false,
            handoff: ScriptBodyHandoff::Read,
            meta: None,
        }),
        BufferedWork::Ready(work) => {
            let fallback_raw = work.raw.clone();
            let fallback_trailers = work.trailers.clone().filter(|t| !t.is_empty());
            let trailers = trailer_names(fallback_trailers.as_ref());
            let orig_encoding: Vec<HeaderValue> =
                headers.get_all(CONTENT_ENCODING).iter().cloned().collect();
            let orig_length = if trailers.is_empty() {
                work.orig_length
            } else {
                None
            };
            let was_encoded = work.was_encoded;
            let script_bytes = keep_buffered
                .then(|| work.clone_unencoded_bytes())
                .flatten();
            match run_work_off_runtime(work, rules, DEFAULT_SCRIPT_TIMEOUT, jq_slots).await {
                Some((RewriteOutcome::Rewritten(data), lease)) => {
                    if was_encoded {
                        headers.remove(CONTENT_ENCODING);
                    }
                    let reserved = lease.accounted() as u64;
                    if let Some(permit) = lease.into_permit() {
                        target.reserved.push(permit);
                    }
                    let mut meta = OutboundBodyMeta::default();
                    meta.set_known_body(data.len() as u64, fallback_trailers.as_ref());
                    let new_length = meta.exact_length();
                    let handoff = if keep_buffered {
                        ScriptBodyHandoff::PreBuffered(PreBuffered {
                            data: data.clone(),
                            trailers: fallback_trailers.clone(),
                            reserved,
                        })
                    } else {
                        ScriptBodyHandoff::Read
                    };
                    Ok(RewrittenBody {
                        body: full_with(data, fallback_trailers),
                        length: new_length,
                        rewritten: true,
                        handoff,
                        meta: Some(meta),
                    })
                }
                Some((RewriteOutcome::Unchanged, lease)) => {
                    let reserved = lease.accounted() as u64;
                    if let Some(permit) = lease.into_permit() {
                        target.reserved.push(permit);
                    }
                    let handoff = match script_bytes {
                        Some(data) => ScriptBodyHandoff::PreBuffered(PreBuffered {
                            data,
                            trailers: fallback_trailers.clone(),
                            reserved,
                        }),
                        None => ScriptBodyHandoff::Read,
                    };
                    Ok(RewrittenBody {
                        body: raw_frames(fallback_raw, fallback_trailers, orig_length),
                        length: orig_length,
                        rewritten: false,
                        handoff,
                        meta: Some(OutboundBodyMeta {
                            trailers: TrailersState::Known(trailers),
                            length: orig_length.map_or(LengthState::Unknown, LengthState::Exact),
                            locked_encoding: None,
                        }),
                    })
                }
                // Overflow, jq slot saturation, or timeout: forward untouched raw wire frames and
                // lock encoding/framing so downstream `requires-body=false` scripts cannot desync.
                Some((RewriteOutcome::Overflow, _)) | None => Ok(RewrittenBody {
                    body: raw_frames(fallback_raw, fallback_trailers, orig_length),
                    length: orig_length,
                    rewritten: false,
                    handoff: ScriptBodyHandoff::Bypass,
                    meta: Some(OutboundBodyMeta {
                        trailers: TrailersState::Known(trailers),
                        length: orig_length.map_or(LengthState::Unknown, LengthState::Exact),
                        locked_encoding: Some(orig_encoding),
                    }),
                }),
            }
        }
    }
}

#[cfg(test)]
pub(crate) static LAST_JQ_THREAD_STACK_BYTES: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Runs `work` off-runtime while `work` retains ownership of its [`BodyLease`] and buffers.
/// Any chain containing a `jq` rule acquires a slot from `jq_slots` (bounded engine-wide across
/// reloads to `script_concurrency`) and runs on a dedicated `"mitm-jq"` thread with an explicit
/// [`crate::jq::JQ_THREAD_STACK_BYTES`] stack. Timing out abandons waiting only; both `BodyLease`
/// permits and the `jq_slots` permit remain held inside the thread until it exits.
pub(crate) async fn run_work_off_runtime(
    work: RewriteWork,
    rules: Vec<Arc<BodyRewrite>>,
    budget: std::time::Duration,
    jq_slots: Arc<JqSlots>,
) -> Option<(RewriteOutcome, BodyLease)> {
    if rules.iter().any(|rule| rule.uses_jq()) {
        let wait = budget.min(BODY_WAIT);
        let jq_permit = match tokio::time::timeout(wait, jq_slots.acquire()).await {
            Ok(permit) => permit,
            Err(_) => {
                tracing::warn!(
                    "[MITM] jq evaluation slots full for {wait:?}, the body passes on as it came"
                );
                return None;
            }
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let spawned = std::thread::Builder::new()
            .name("mitm-jq".to_string())
            .stack_size(crate::jq::JQ_THREAD_STACK_BYTES)
            .spawn(move || {
                let _jq_permit = jq_permit;
                #[cfg(test)]
                if let Some(size) = concord_platform::current_thread_stack_size() {
                    LAST_JQ_THREAD_STACK_BYTES.store(size, std::sync::atomic::Ordering::SeqCst);
                }
                let res =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work.run(rules)));
                let _ = tx.send(res);
            });
        if let Err(err) = spawned {
            tracing::warn!("[MITM] failed to start jq evaluation thread: {err}");
            return None;
        }
        return match tokio::time::timeout(budget, rx).await {
            Ok(Ok(Ok(done))) => Some(done),
            Ok(Ok(Err(_))) => {
                tracing::warn!("[MITM] a jq body rewrite panicked");
                None
            }
            Ok(Err(_)) => {
                tracing::warn!("[MITM] a jq body rewrite ended unexpectedly");
                None
            }
            Err(_) => {
                tracing::warn!(
                    "[MITM] a body rewrite ran past {budget:?}, the body passes on as it came"
                );
                None
            }
        };
    }
    let task = tokio::task::spawn_blocking(move || work.run(rules));
    match tokio::time::timeout(budget, task).await {
        Ok(Ok(done)) => Some(done),
        Ok(Err(err)) => {
            tracing::warn!("[MITM] a body rewrite failed: {err}");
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
