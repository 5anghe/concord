use std::collections::VecDeque;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::sync::lock;
use tokio::sync::{Semaphore, oneshot};

pub(crate) const DEFAULT_SCRIPT_CONCURRENCY: i64 = 2;
pub(crate) const DESKTOP_MAX_BODY_SIZE: i64 = 10 << 20;
pub(crate) const ANDROID_MAX_BODY_SIZE: i64 = 1 << 20;

pub(crate) const DESKTOP_MEMORY_BUDGET: i64 = 486 << 20;
pub(crate) const ANDROID_MEMORY_BUDGET: i64 = 97_021_184;
pub(crate) const DESKTOP_CERTIFICATE_CACHE: i64 = 1024;
pub(crate) const ANDROID_MAX_SESSIONS: i64 = 256;
pub(crate) const DESKTOP_CAPTURE_ENTRIES: i64 = 2000;
pub(crate) const ANDROID_CAPTURE_ENTRIES: i64 = 500;

const BODY_PERMITS_PER_SCRIPT: i64 = 2;
const BODY_REWRITE_PEAK_FACTOR: i64 = 3;
const SCRIPT_HEAP_PER_BODY: i64 = 12;
const SCRIPT_RUST_NUMERATOR: i64 = 7;
const SCRIPT_RUST_DENOMINATOR: i64 = 2;
const CAPTURE_ENTRY_OVERHEAD: i64 = 2 << 10;
const LEAF_CERT_OVERHEAD: i64 = 2253;
const SESSION_OVERHEAD: i64 = 96 << 10;
const STORE_MEMORY_RESERVE: i64 = 8 << 20;

pub(crate) const BODY_WAIT: Duration = Duration::from_secs(5);

pub use concord_config::mitm::MitmLimits as RawLimits;

/// Platform memory profile for MITM default limits (single source of truth in the Core).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitsProfile {
    Desktop,
    Android,
}

impl LimitsProfile {
    pub const fn current() -> Self {
        if cfg!(target_os = "android") {
            LimitsProfile::Android
        } else {
            LimitsProfile::Desktop
        }
    }

    pub const fn from_android(android: bool) -> Self {
        if android {
            LimitsProfile::Android
        } else {
            LimitsProfile::Desktop
        }
    }

    const fn default_budget(self) -> i64 {
        match self {
            LimitsProfile::Desktop => DESKTOP_MEMORY_BUDGET,
            LimitsProfile::Android => ANDROID_MEMORY_BUDGET,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LimitError {
    #[error("mitm.limits.{field} ({value}) exceeds platform limit ({max})")]
    OutOfRange {
        field: &'static str,
        value: i64,
        max: u64,
    },
    #[error(
        "mitm.limits.script-memory ({script_memory}) is smaller than script-concurrency ({concurrency})"
    )]
    ScriptPoolTooSmall {
        script_memory: u64,
        concurrency: usize,
    },
    #[error(
        "mitm.limits.memory-budget ({budget} bytes) is smaller than fixed MITM allocations ({required} bytes)"
    )]
    BudgetExceeded { budget: i64, required: i64 },
    #[error("mitm.limits.{field} overflows 64-bit byte accounting")]
    Overflow { field: &'static str },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_body_size: i64,
    pub body_buffer: i64,
    pub certificate_cache: usize,
    pub max_sessions: usize,
    pub script_concurrency: usize,
    pub script_memory: u64,
    pub capture_entries: usize,
    pub capture_bytes: i64,
}

/// Fixed non-capture memory footprint of the effective MITM limits (in bytes).
const fn fixed_footprint_checked(
    max_body_size: i64,
    body_buffer: i64,
    script_concurrency: i64,
    script_memory: u64,
    certificate_cache: i64,
    max_sessions: i64,
    capture_entries: i64,
) -> Option<i64> {
    let Some(m_body) = BODY_REWRITE_PEAK_FACTOR.checked_mul(body_buffer) else {
        return None;
    };
    if script_memory > i64::MAX as u64 {
        return None;
    }
    let m_script = script_memory as i64;
    let Some(cb) = script_concurrency.checked_mul(max_body_size) else {
        return None;
    };
    let Some(m_rust_num) = SCRIPT_RUST_NUMERATOR.checked_mul(cb) else {
        return None;
    };
    let m_rust = m_rust_num / SCRIPT_RUST_DENOMINATOR;
    let Some(m_cert) = certificate_cache.checked_mul(LEAF_CERT_OVERHEAD) else {
        return None;
    };
    let Some(m_sessions) = max_sessions.checked_mul(SESSION_OVERHEAD) else {
        return None;
    };
    let Some(m_capture_meta) = capture_entries.checked_mul(CAPTURE_ENTRY_OVERHEAD) else {
        return None;
    };
    let Some(total) = m_body.checked_add(m_script) else {
        return None;
    };
    let Some(total) = total.checked_add(m_rust) else {
        return None;
    };
    let Some(total) = total.checked_add(m_cert) else {
        return None;
    };
    let Some(total) = total.checked_add(STORE_MEMORY_RESERVE) else {
        return None;
    };
    let Some(total) = total.checked_add(m_sessions) else {
        return None;
    };
    total.checked_add(m_capture_meta)
}

impl Limits {
    /// Platform default limits derived from the platform memory budget and the unified footprint
    /// formula.
    pub const fn defaults_for(profile: LimitsProfile) -> Self {
        let (budget, max_body_size, max_sessions, certificate_cache, capture_entries) =
            match profile {
                LimitsProfile::Desktop => (
                    DESKTOP_MEMORY_BUDGET,
                    DESKTOP_MAX_BODY_SIZE,
                    0,
                    DESKTOP_CERTIFICATE_CACHE,
                    DESKTOP_CAPTURE_ENTRIES,
                ),
                LimitsProfile::Android => (
                    ANDROID_MEMORY_BUDGET,
                    ANDROID_MAX_BODY_SIZE,
                    ANDROID_MAX_SESSIONS,
                    ANDROID_MAX_SESSIONS,
                    ANDROID_CAPTURE_ENTRIES,
                ),
            };
        let c = DEFAULT_SCRIPT_CONCURRENCY;
        let body_buffer = BODY_PERMITS_PER_SCRIPT * c * max_body_size;
        let script_memory = (SCRIPT_HEAP_PER_BODY * c * max_body_size) as u64;
        let fixed = match fixed_footprint_checked(
            max_body_size,
            body_buffer,
            c,
            script_memory,
            certificate_cache,
            max_sessions,
            capture_entries,
        ) {
            Some(v) => v,
            None => panic!("default MITM limits overflow"),
        };
        let capture_bytes = budget - fixed;
        assert!(capture_bytes >= 0, "default MITM budget below fixed costs");
        Limits {
            max_body_size,
            body_buffer,
            certificate_cache: certificate_cache as usize,
            max_sessions: max_sessions as usize,
            script_concurrency: c as usize,
            script_memory,
            capture_entries: capture_entries as usize,
            capture_bytes,
        }
    }

    /// Per-runtime QuickJS heap share (`script_memory / script_concurrency`).
    pub fn script_memory_per_slot(&self) -> u64 {
        if self.script_memory == 0 {
            0
        } else {
            self.script_memory / (self.script_concurrency.max(1) as u64)
        }
    }
}

fn check_usize_bound(field: &'static str, value: i64, max: usize) -> Result<usize, LimitError> {
    let max_u64 = max as u64;
    if value < 0 || (value as u64) > max_u64 {
        return Err(LimitError::OutOfRange {
            field,
            value,
            max: max_u64,
        });
    }
    Ok(value as usize)
}

fn resolve_capture_bytes(
    raw_budget: Option<i64>,
    raw_capture: i64,
    fixed: i64,
    profile: LimitsProfile,
    max_usize: usize,
) -> Result<i64, LimitError> {
    match raw_budget {
        Some(budget) => {
            if budget <= 0 {
                return Err(LimitError::OutOfRange {
                    field: "memory-budget",
                    value: budget,
                    max: max_usize as u64,
                });
            }
            if raw_capture > 0 {
                check_usize_bound("capture-bytes", raw_capture, max_usize)?;
                let required = fixed.checked_add(raw_capture).ok_or(LimitError::Overflow {
                    field: "memory-budget",
                })?;
                if required > budget {
                    return Err(LimitError::BudgetExceeded { budget, required });
                }
                Ok(raw_capture)
            } else {
                if fixed > budget {
                    return Err(LimitError::BudgetExceeded {
                        budget,
                        required: fixed,
                    });
                }
                let residual = budget - fixed;
                check_usize_bound("capture-bytes", residual, max_usize)?;
                Ok(residual)
            }
        }
        None if raw_capture > 0 => {
            check_usize_bound("capture-bytes", raw_capture, max_usize)?;
            Ok(raw_capture)
        }
        None => {
            let effective_budget = profile.default_budget();
            if fixed > effective_budget {
                return Err(LimitError::BudgetExceeded {
                    budget: effective_budget,
                    required: fixed,
                });
            }
            let residual = effective_budget - fixed;
            check_usize_bound("capture-bytes", residual, max_usize)?;
            Ok(residual)
        }
    }
}

/// Resolves written limits against `profile`, enforcing injectable `max_usize` and `max_permits`
/// (matching the platform's `usize::MAX` and `Semaphore::MAX_PERMITS`, e.g. `armv7` `u32::MAX`
/// and `u32::MAX >> 3`).
pub fn resolve_checked_with(
    raw: RawLimits,
    profile: LimitsProfile,
    max_usize: usize,
    max_permits: usize,
) -> Result<Limits, LimitError> {
    let base = Limits::defaults_for(profile);
    let sem_max = max_permits.min(max_usize);
    // `body-buffer` and `max-body-size` use `Semaphore::acquire_many_owned(u32)` permits, bounded
    // by `min(sem_max, u32::MAX)`; `script-memory` is accounted in `usize` inside `ScriptPool`.
    let u32_sem_max = sem_max.min(u32::MAX as usize);
    let pick = |value: i64, default: i64| if value <= 0 { default } else { value };

    let max_body_size = pick(raw.max_body_size, base.max_body_size);
    check_usize_bound("max-body-size", max_body_size, u32_sem_max)?;

    let concurrency_i64 = pick(raw.script_concurrency, base.script_concurrency as i64);
    let script_concurrency = check_usize_bound("script-concurrency", concurrency_i64, sem_max)?;

    let max_sessions_i64 = if raw.max_sessions > 0 {
        raw.max_sessions
    } else {
        base.max_sessions as i64
    };
    let max_sessions = check_usize_bound("max-sessions", max_sessions_i64, max_usize)?;

    let cert_cache_i64 = pick(raw.certificate_cache, base.certificate_cache as i64);
    let certificate_cache = check_usize_bound("certificate-cache", cert_cache_i64, max_usize)?;

    let capture_entries_i64 = pick(raw.capture_entries, base.capture_entries as i64);
    let capture_entries = check_usize_bound("capture-entries", capture_entries_i64, max_usize)?;

    let derived_body_buffer = BODY_PERMITS_PER_SCRIPT
        .checked_mul(concurrency_i64)
        .and_then(|v| v.checked_mul(max_body_size))
        .ok_or(LimitError::Overflow {
            field: "body-buffer",
        })?;
    let body_buffer = pick(raw.body_buffer, derived_body_buffer).max(max_body_size);
    check_usize_bound("body-buffer", body_buffer, u32_sem_max)?;

    let derived_script_memory = SCRIPT_HEAP_PER_BODY
        .checked_mul(concurrency_i64)
        .and_then(|v| v.checked_mul(max_body_size))
        .ok_or(LimitError::Overflow {
            field: "script-memory",
        })?;
    let script_memory_i64 = pick(raw.script_memory, derived_script_memory);
    check_usize_bound("script-memory", script_memory_i64, max_usize)?;
    let script_memory = script_memory_i64 as u64;
    if script_memory < script_concurrency as u64 {
        return Err(LimitError::ScriptPoolTooSmall {
            script_memory,
            concurrency: script_concurrency,
        });
    }

    let fixed = fixed_footprint_checked(
        max_body_size,
        body_buffer,
        concurrency_i64,
        script_memory,
        cert_cache_i64,
        max_sessions_i64,
        capture_entries_i64,
    )
    .ok_or(LimitError::Overflow {
        field: "memory-budget",
    })?;

    let capture_bytes = resolve_capture_bytes(
        raw.memory_budget,
        raw.capture_bytes,
        fixed,
        profile,
        max_usize,
    )?;

    Ok(Limits {
        max_body_size,
        body_buffer,
        certificate_cache,
        max_sessions,
        script_concurrency,
        script_memory,
        capture_entries,
        capture_bytes,
    })
}

pub fn resolve_limits(raw: RawLimits, android: bool) -> Result<Limits, LimitError> {
    raw.resolve_for(LimitsProfile::from_android(android))
}

pub fn default_limits(android: bool) -> Limits {
    Limits::defaults_for(LimitsProfile::from_android(android))
}

/// The limits in force for those written, each default standing in for one left out.
pub trait Resolve {
    #[cfg(test)]
    fn resolve(self) -> Result<Limits, LimitError>;
    fn resolve_for(self, profile: LimitsProfile) -> Result<Limits, LimitError>;
}

impl Resolve for RawLimits {
    #[cfg(test)]
    fn resolve(self) -> Result<Limits, LimitError> {
        self.resolve_for(LimitsProfile::current())
    }

    fn resolve_for(self, profile: LimitsProfile) -> Result<Limits, LimitError> {
        resolve_checked_with(self, profile, usize::MAX, Semaphore::MAX_PERMITS)
    }
}

pub const PRESSURE_NONE: u8 = 0;
pub const PRESSURE_NO_SCRIPTS: u8 = 1;
pub const PRESSURE_NO_BODIES: u8 = 2;
pub const PRESSURE_RELAY: u8 = 3;

/// Effective MITM memory pressure level (`0..=3`), computed and pushed by the engine arbiter.
#[derive(Default)]
pub struct Pressure {
    level: AtomicU8,
}

impl Pressure {
    pub fn set(&self, level: u8) -> bool {
        let after = level.min(PRESSURE_RELAY);
        let before = self.level.swap(after, Ordering::Relaxed);
        if after > before {
            tracing::warn!("[MITM] memory is short, pressure level {after}");
        } else if after == PRESSURE_NONE && before != PRESSURE_NONE {
            tracing::info!("[MITM] memory pressure eased");
        }
        after >= PRESSURE_NO_BODIES && before < PRESSURE_NO_BODIES
    }

    pub fn level(&self) -> u8 {
        self.level.load(Ordering::Relaxed)
    }
}

struct PoolState {
    pool_bytes: usize,
    concurrency: usize,
    slot_bytes: usize,
    used_bytes: usize,
    active: usize,
    queue: VecDeque<oneshot::Sender<ScriptPermit>>,
}

struct PoolInner {
    state: Mutex<PoolState>,
}

/// Engine-wide script pool shared across live HTTP, task, and hook QuickJS runtimes across
/// config reloads. A single `Mutex` owns capacity, concurrency `C`, per-slot quota, in-flight
/// accounting, and FIFO waiters. Config-time compilation is serialized outside this pool.
#[derive(Clone)]
pub(crate) struct ScriptPool {
    inner: Arc<PoolInner>,
}

/// Permit held for the full lifetime of a QuickJS runtime (including cancellation unwind),
/// releasing its byte quota and slot only after the runtime has been destroyed.
pub struct ScriptPermit {
    inner: Arc<PoolInner>,
    bytes: usize,
    accounted: bool,
}

impl ScriptPermit {
    pub fn memory_limit(&self) -> u64 {
        self.bytes as u64
    }
}

impl Drop for ScriptPermit {
    fn drop(&mut self) {
        if self.accounted {
            self.accounted = false;
            let mut state = lock(&self.inner.state);
            state.active = state.active.saturating_sub(1);
            state.used_bytes = state.used_bytes.saturating_sub(self.bytes);
            drain_queue_locked(&self.inner, &mut state);
        }
    }
}

pub(crate) fn script_slot_bytes(pool_bytes: usize, concurrency: usize) -> usize {
    slot_for(pool_bytes, concurrency).2
}

fn slot_for(pool_bytes: usize, concurrency: usize) -> (usize, usize, usize) {
    let pool = pool_bytes.max(1);
    let c = concurrency.max(1);
    let slot = (pool / c).max(1).min(pool);
    (pool, c, slot)
}

/// Single admission check shared by immediate acquire, non-blocking try, and FIFO drain.
fn try_admit_locked(inner: &Arc<PoolInner>, state: &mut PoolState) -> Option<ScriptPermit> {
    let next_used = state.used_bytes.checked_add(state.slot_bytes)?;
    if state.active >= state.concurrency || next_used > state.pool_bytes {
        return None;
    }
    state.active += 1;
    state.used_bytes = next_used;
    Some(ScriptPermit {
        inner: Arc::clone(inner),
        bytes: state.slot_bytes,
        accounted: true,
    })
}

fn drain_queue_locked(inner: &Arc<PoolInner>, state: &mut PoolState) {
    while let Some(front) = state.queue.front() {
        if front.is_closed() {
            state.queue.pop_front();
            continue;
        }
        let Some(permit) = try_admit_locked(inner, state) else {
            break;
        };
        let Some(tx) = state.queue.pop_front() else {
            break;
        };
        if let Err(mut returned) = tx.send(permit) {
            returned.accounted = false;
            state.active -= 1;
            state.used_bytes -= returned.bytes;
        }
    }
}

struct WaitCleanup<'a> {
    inner: &'a Arc<PoolInner>,
    armed: bool,
}

impl Drop for WaitCleanup<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut state = lock(&self.inner.state);
            state.queue.retain(|tx| !tx.is_closed());
            drain_queue_locked(self.inner, &mut state);
        }
    }
}

impl ScriptPool {
    pub fn new(pool_bytes: usize, concurrency: usize) -> Self {
        let (pool_bytes, concurrency, slot_bytes) = slot_for(pool_bytes, concurrency);
        Self {
            inner: Arc::new(PoolInner {
                state: Mutex::new(PoolState {
                    pool_bytes,
                    concurrency,
                    slot_bytes,
                    used_bytes: 0,
                    active: 0,
                    queue: VecDeque::new(),
                }),
            }),
        }
    }

    pub fn configure(&self, new_pool_bytes: usize, new_concurrency: usize) {
        let (pool_bytes, concurrency, slot_bytes) = slot_for(new_pool_bytes, new_concurrency);
        let mut state = lock(&self.inner.state);
        state.pool_bytes = pool_bytes;
        state.concurrency = concurrency;
        state.slot_bytes = slot_bytes;
        drain_queue_locked(&self.inner, &mut state);
    }

    pub async fn enter(&self, wait: Duration) -> Option<ScriptPermit> {
        let rx = {
            let mut state = lock(&self.inner.state);
            while state.queue.front().is_some_and(oneshot::Sender::is_closed) {
                state.queue.pop_front();
            }
            if state.queue.is_empty()
                && let Some(permit) = try_admit_locked(&self.inner, &mut state)
            {
                return Some(permit);
            }
            let (tx, rx) = oneshot::channel();
            state.queue.push_back(tx);
            rx
        };
        let mut cleanup = WaitCleanup {
            inner: &self.inner,
            armed: true,
        };
        match tokio::time::timeout(wait, rx).await {
            Ok(Ok(permit)) => {
                cleanup.armed = false;
                Some(permit)
            }
            Ok(Err(_)) | Err(_) => None,
        }
    }

    #[cfg(test)]
    pub fn try_enter(&self) -> Option<ScriptPermit> {
        let mut state = lock(&self.inner.state);
        while state.queue.front().is_some_and(oneshot::Sender::is_closed) {
            state.queue.pop_front();
        }
        if state.queue.is_empty() {
            try_admit_locked(&self.inner, &mut state)
        } else {
            None
        }
    }

    #[cfg(test)]
    pub fn in_flight_bytes(&self) -> usize {
        lock(&self.inner.state).used_bytes
    }

    #[cfg(test)]
    pub fn active_count(&self) -> usize {
        lock(&self.inner.state).active
    }

    #[cfg(test)]
    pub fn queued_waiters(&self) -> usize {
        lock(&self.inner.state).queue.len()
    }
}

struct JqSlotsState {
    in_flight: usize,
    limit: usize,
}

/// Cross-reload concurrency gate for dedicated `"mitm-jq"` threads.
/// Timed-out threads from earlier engine generations continue to occupy slots until exit,
/// including when a reload tightens `script_concurrency`.
pub(crate) struct JqSlots {
    state: Mutex<JqSlotsState>,
    freed: tokio::sync::Notify,
}

pub(crate) struct JqSlotGuard {
    gate: Arc<JqSlots>,
}

impl Drop for JqSlotGuard {
    fn drop(&mut self) {
        let mut state = lock(&self.gate.state);
        state.in_flight = state.in_flight.saturating_sub(1);
        drop(state);
        self.gate.freed.notify_one();
    }
}

impl JqSlots {
    pub(crate) fn new(limit: usize) -> Arc<Self> {
        Arc::new(JqSlots {
            state: Mutex::new(JqSlotsState {
                in_flight: 0,
                limit: limit.max(1),
            }),
            freed: tokio::sync::Notify::new(),
        })
    }

    pub(crate) fn set_limit(&self, limit: usize) {
        let mut state = lock(&self.state);
        state.limit = limit.max(1);
        drop(state);
        self.freed.notify_waiters();
    }

    pub(crate) async fn acquire(self: &Arc<Self>) -> JqSlotGuard {
        loop {
            let notified = self.freed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut state = lock(&self.state);
                if state.in_flight < state.limit {
                    state.in_flight += 1;
                    return JqSlotGuard {
                        gate: Arc::clone(self),
                    };
                }
            }
            notified.await;
        }
    }

    #[cfg(test)]
    pub(crate) fn in_flight(&self) -> usize {
        lock(&self.state).in_flight
    }

    #[cfg(test)]
    pub(crate) fn limit(&self) -> usize {
        lock(&self.state).limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_defaults_follow_combo_1_budget_and_formulas() {
        let limits = RawLimits::default()
            .resolve_for(LimitsProfile::Desktop)
            .unwrap();
        assert_eq!(limits.max_body_size, 10 << 20);
        assert_eq!(limits.script_concurrency, 2);
        assert_eq!(limits.body_buffer, 40 << 20);
        assert_eq!(limits.script_memory, 240 << 20);
        assert_eq!(limits.script_memory_per_slot(), 120 << 20);
        assert_eq!(limits.certificate_cache, 1024);
        assert_eq!(limits.capture_entries, 2000);
        assert_eq!(limits.max_sessions, 0);
        assert_eq!(limits.capture_bytes, 43_928_576);
    }

    #[test]
    fn android_defaults_follow_combo_1_and_keep_16_mib_capture() {
        let limits = RawLimits::default()
            .resolve_for(LimitsProfile::Android)
            .unwrap();
        assert_eq!(limits.max_body_size, 1 << 20);
        assert_eq!(limits.script_concurrency, 2);
        assert_eq!(limits.body_buffer, 4 << 20);
        assert_eq!(limits.script_memory, 24 << 20);
        assert_eq!(limits.script_memory_per_slot(), 12 << 20);
        assert_eq!(limits.certificate_cache, 256);
        assert_eq!(limits.max_sessions, 256);
        assert_eq!(limits.capture_entries, 500);
        assert_eq!(limits.capture_bytes, 16 << 20);
    }

    #[test]
    fn capture_residual_uses_effective_overrides_and_rejects_invalid_or_insufficient_budget() {
        for budget in [None, Some(ANDROID_MEMORY_BUDGET)] {
            let limits = RawLimits {
                memory_budget: budget,
                body_buffer: 8 << 20,
                ..RawLimits::default()
            }
            .resolve_for(LimitsProfile::Android)
            .unwrap();
            assert_eq!(limits.body_buffer, 8 << 20);
            assert_eq!(limits.capture_bytes, 4 << 20);
        }

        let err = RawLimits {
            memory_budget: Some(ANDROID_MEMORY_BUDGET),
            body_buffer: 16 << 20,
            ..RawLimits::default()
        }
        .resolve_for(LimitsProfile::Android)
        .unwrap_err();
        assert!(matches!(err, LimitError::BudgetExceeded { .. }));

        // Real YAML distinguishes omitted key (legacy host path) from explicit 0, negative,
        // and positive-but-insufficient memory-budget values.
        let parse_limits = |yaml: &str| -> RawLimits {
            let raw = concord_config::parse_raw_str(yaml).unwrap();
            let section: concord_config::mitm::MitmSection =
                serde_json::from_value(serde_json::Value::Object(raw.mitm)).unwrap();
            concord_config::mitm::MitmDef::read(&section).limits
        };

        let legacy_yaml = parse_limits(
            "mitm:\n  enable: true\n  limits:\n    max-body-size: 2097152\n    body-buffer: 8388608\n    script-memory: 67108864\n    capture-bytes: 16777216\n",
        );
        assert_eq!(legacy_yaml.memory_budget, None);
        let legacy_resolved = legacy_yaml.resolve_for(LimitsProfile::Android).unwrap();
        assert_eq!(legacy_resolved.body_buffer, 8 << 20);
        assert_eq!(legacy_resolved.script_memory, 64 << 20);
        assert_eq!(legacy_resolved.capture_bytes, 16 << 20);

        let zero_yaml = parse_limits(
            "mitm:\n  enable: true\n  limits:\n    memory-budget: 0\n    capture-bytes: 16777216\n",
        );
        assert_eq!(zero_yaml.memory_budget, Some(0));
        assert!(matches!(
            zero_yaml.resolve_for(LimitsProfile::Android).unwrap_err(),
            LimitError::OutOfRange {
                field: "memory-budget",
                value: 0,
                ..
            }
        ));

        let neg_yaml = parse_limits(
            "mitm:\n  enable: true\n  limits:\n    memory-budget: -1\n    capture-bytes: 16777216\n",
        );
        assert_eq!(neg_yaml.memory_budget, Some(-1));
        assert!(matches!(
            neg_yaml.resolve_for(LimitsProfile::Android).unwrap_err(),
            LimitError::OutOfRange {
                field: "memory-budget",
                value: -1,
                ..
            }
        ));

        let small_yaml = parse_limits(
            "mitm:\n  enable: true\n  limits:\n    memory-budget: 1024\n    capture-bytes: 16777216\n",
        );
        assert_eq!(small_yaml.memory_budget, Some(1024));
        assert!(matches!(
            small_yaml.resolve_for(LimitsProfile::Android).unwrap_err(),
            LimitError::BudgetExceeded { budget: 1024, .. }
        ));
    }

    #[test]
    fn rejects_armv7_usize_overflow_semaphore_overflow_and_small_script_pool() {
        let armv7_max = u32::MAX as usize;
        let armv7_sem_max = armv7_max >> 3;

        let err = resolve_checked_with(
            RawLimits {
                max_sessions: 1i64 << 32,
                ..RawLimits::default()
            },
            LimitsProfile::Android,
            armv7_max,
            armv7_sem_max,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            LimitError::OutOfRange {
                field: "max-sessions",
                ..
            }
        ));

        let err = resolve_checked_with(
            RawLimits {
                body_buffer: 600 << 20,
                capture_bytes: 1 << 20,
                ..RawLimits::default()
            },
            LimitsProfile::Android,
            armv7_max,
            armv7_sem_max,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            LimitError::OutOfRange {
                field: "body-buffer",
                ..
            }
        ));

        let err = resolve_checked_with(
            RawLimits {
                script_memory: 1i64 << 32,
                capture_bytes: 1 << 20,
                ..RawLimits::default()
            },
            LimitsProfile::Android,
            armv7_max,
            armv7_sem_max,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            LimitError::OutOfRange {
                field: "script-memory",
                ..
            }
        ));

        let err = resolve_checked_with(
            RawLimits {
                body_buffer: i64::from(u32::MAX) + 1,
                capture_bytes: 1 << 20,
                ..RawLimits::default()
            },
            LimitsProfile::Desktop,
            usize::MAX,
            Semaphore::MAX_PERMITS,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            LimitError::OutOfRange {
                field: "body-buffer",
                ..
            }
        ));

        let err = resolve_checked_with(
            RawLimits {
                memory_budget: Some(8i64 << 30),
                ..RawLimits::default()
            },
            LimitsProfile::Android,
            armv7_max,
            armv7_sem_max,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            LimitError::OutOfRange {
                field: "capture-bytes",
                ..
            }
        ));

        let err = RawLimits {
            script_concurrency: 4,
            script_memory: 2,
            ..RawLimits::default()
        }
        .resolve_for(LimitsProfile::Desktop)
        .unwrap_err();
        assert!(matches!(
            err,
            LimitError::ScriptPoolTooSmall {
                script_memory: 2,
                concurrency: 4
            }
        ));

        let err = RawLimits {
            script_concurrency: i64::MAX,
            ..RawLimits::default()
        }
        .resolve_for(LimitsProfile::Desktop)
        .unwrap_err();
        assert!(matches!(
            err,
            LimitError::OutOfRange {
                field: "script-concurrency",
                ..
            }
        ));
    }

    #[test]
    fn pressure_tracks_effective_level_and_reports_body_shed_crossing() {
        let pressure = Pressure::default();
        assert_eq!(pressure.level(), PRESSURE_NONE);
        assert!(!pressure.set(PRESSURE_NO_SCRIPTS));
        assert_eq!(pressure.level(), PRESSURE_NO_SCRIPTS);
        assert!(pressure.set(PRESSURE_NO_BODIES));
        assert!(!pressure.set(PRESSURE_RELAY));
        assert_eq!(pressure.level(), PRESSURE_RELAY);
        assert!(!pressure.set(PRESSURE_NO_SCRIPTS));
        assert_eq!(pressure.level(), PRESSURE_NO_SCRIPTS);
        assert!(!pressure.set(PRESSURE_NONE));
        assert_eq!(pressure.level(), PRESSURE_NONE);
    }

    #[tokio::test]
    async fn script_pool_enforces_bytes_concurrency_shrink_reconfigure_and_cancellation() {
        // Indivisible pool / C (5 / 3 -> slot = 1) still enforces C = 3 concurrency cap.
        let indiv = ScriptPool::new(5, 3);
        let i1 = indiv.try_enter().unwrap();
        let i2 = indiv.try_enter().unwrap();
        let i3 = indiv.try_enter().unwrap();
        assert_eq!(indiv.active_count(), 3);
        assert_eq!(indiv.in_flight_bytes(), 3);
        assert!(indiv.try_enter().is_none());
        drop((i1, i2, i3));
        assert_eq!(indiv.active_count(), 0);
        assert_eq!(indiv.in_flight_bytes(), 0);

        // Shrink with a queued waiter that gets cancelled (no partial-permit leak):
        // 64 MiB/C=2 (p1=32 MiB) -> 48 MiB/C=2 (w1 queues for 24 MiB) -> 16 MiB/C=2 -> cancel w1.
        let pool = ScriptPool::new(64 << 20, 2);
        let p1 = pool.enter(Duration::from_millis(50)).await.unwrap();
        assert_eq!(p1.memory_limit(), 32 << 20);
        pool.configure(48 << 20, 2);
        let w_cancel = tokio::spawn({
            let pool = pool.clone();
            async move { pool.enter(Duration::from_secs(5)).await }
        });
        while pool.queued_waiters() < 1 {
            tokio::task::yield_now().await;
        }
        pool.configure(16 << 20, 2);
        w_cancel.abort();
        let _ = w_cancel.await;
        assert!(pool.try_enter().is_none());
        assert_eq!(pool.in_flight_bytes(), 32 << 20);

        drop(p1);
        assert_eq!(pool.in_flight_bytes(), 0);
        let g2_a = pool.enter(Duration::from_millis(50)).await.unwrap();
        let g2_b = pool.enter(Duration::from_millis(50)).await.unwrap();
        assert_eq!(g2_a.memory_limit(), 8 << 20);
        assert_eq!(g2_b.memory_limit(), 8 << 20);
        assert_eq!(pool.in_flight_bytes(), 16 << 20);

        // Dual waiters + dual release wake both deterministically.
        let w1 = tokio::spawn({
            let pool = pool.clone();
            async move { pool.enter(Duration::from_secs(1)).await }
        });
        let w2 = tokio::spawn({
            let pool = pool.clone();
            async move { pool.enter(Duration::from_secs(1)).await }
        });
        while pool.queued_waiters() < 2 {
            tokio::task::yield_now().await;
        }
        drop(g2_a);
        drop(g2_b);
        let r1 = w1.await.unwrap().expect("waiter 1 woken");
        let r2 = w2.await.unwrap().expect("waiter 2 woken");
        assert_eq!(r1.memory_limit(), 8 << 20);
        assert_eq!(r2.memory_limit(), 8 << 20);
        drop((r1, r2));

        // Simultaneous pool + C change while old runtimes and a queued waiter are active:
        // 64 MiB/C=2 (a=32, b=32), w_grow queues, reconfigure to 48 MiB/C=4 (slot=12).
        pool.configure(64 << 20, 2);
        let old_a = pool.try_enter().unwrap();
        let old_b = pool.try_enter().unwrap();
        let w_grow = tokio::spawn({
            let pool = pool.clone();
            async move { pool.enter(Duration::from_secs(1)).await }
        });
        while pool.queued_waiters() < 1 {
            tokio::task::yield_now().await;
        }
        pool.configure(48 << 20, 4);
        assert!(!w_grow.is_finished());
        drop(old_a);
        let new_1 = w_grow
            .await
            .unwrap()
            .expect("waiter woke with new 12 MiB slot");
        assert_eq!(new_1.memory_limit(), 12 << 20);
        assert_eq!(pool.in_flight_bytes(), 44 << 20);
        assert!(pool.try_enter().is_none());
        drop(old_b);
        let new_2 = pool.try_enter().unwrap();
        let new_3 = pool.try_enter().unwrap();
        let new_4 = pool.try_enter().unwrap();
        assert_eq!(pool.active_count(), 4);
        assert_eq!(pool.in_flight_bytes(), 48 << 20);
        assert!(pool.try_enter().is_none());

        // Reconfigure (shrink then expand) before/around waiter registration wakes queued waiter.
        let w_expand = tokio::spawn({
            let pool = pool.clone();
            async move { pool.enter(Duration::from_secs(1)).await }
        });
        while pool.queued_waiters() < 1 {
            tokio::task::yield_now().await;
        }
        pool.configure(80 << 20, 5);
        let new_5 = w_expand
            .await
            .unwrap()
            .expect("configure immediately woke waiter");
        assert_eq!(new_5.memory_limit(), 16 << 20);
        drop((new_1, new_2, new_3, new_4, new_5));
        assert_eq!(pool.active_count(), 0);
        assert_eq!(pool.in_flight_bytes(), 0);
    }

    #[tokio::test]
    async fn script_pool_checked_add_rejects_usize_max_overflow_and_cancel_head_advances_fifo() {
        let max_pool = ScriptPool::new(usize::MAX, 1);
        let p1 = max_pool.try_enter().expect("single usize::MAX slot");
        assert_eq!(p1.memory_limit(), usize::MAX as u64);
        max_pool.configure(usize::MAX, 2);
        assert!(
            max_pool.try_enter().is_none(),
            "used_bytes + slot_bytes overflow must be rejected instead of wrapping"
        );
        drop(p1);
        let a = max_pool.try_enter().unwrap();
        let b = max_pool.try_enter().unwrap();
        assert!(max_pool.try_enter().is_none());
        drop((a, b));

        // Cancelling the head waiter must advance the FIFO queue to the second waiter cleanly.
        let pool = ScriptPool::new(16 << 20, 1);
        let held = pool.try_enter().unwrap();
        let w1 = tokio::spawn({
            let pool = pool.clone();
            async move { pool.enter(Duration::from_secs(5)).await }
        });
        while pool.queued_waiters() < 1 {
            tokio::task::yield_now().await;
        }
        let w2 = tokio::spawn({
            let pool = pool.clone();
            async move { pool.enter(Duration::from_secs(5)).await }
        });
        while pool.queued_waiters() < 2 {
            tokio::task::yield_now().await;
        }
        w1.abort();
        let _ = w1.await;
        drop(held);
        let p2 = tokio::time::timeout(Duration::from_secs(2), w2)
            .await
            .expect("second FIFO waiter woke after head cancelled")
            .unwrap()
            .expect("second FIFO waiter got permit");
        assert_eq!(p2.memory_limit(), 16 << 20);
        drop(p2);
        assert_eq!(pool.active_count(), 0);
        assert_eq!(pool.in_flight_bytes(), 0);
    }
}
