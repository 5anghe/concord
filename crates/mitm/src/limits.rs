use std::collections::VecDeque;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::sync::lock;
use tokio::sync::{Semaphore, oneshot};

pub(crate) const DEFAULT_SCRIPT_CONCURRENCY: i64 = 2;
pub(crate) const DESKTOP_MAX_BODY_SIZE: i64 = 10 << 20;
pub(crate) const REQUEST_REWRITE_LIMIT: usize = 32 << 20;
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

    /// A counting gate: one byte per slot.
    pub fn slots(limit: usize) -> Self {
        let pool = Self::new(1, 1);
        pool.set_slots(limit);
        pool
    }

    pub fn set_slots(&self, limit: usize) {
        self.configure(limit, limit);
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

#[cfg(test)]
#[path = "limits_tests.rs"]
mod tests;
