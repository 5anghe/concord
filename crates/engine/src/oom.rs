//! Process-level memory watchdog aligned with `sing-box v1.15.0-alpha.13`
//! `service/oomkiller/{policy,timer,timer_darwin}.go`.
//!
//! Disabled by default (matching `sing-box` CLI requiring explicit `services: oom-killer`).
//! Enabled when configured via `memory-watchdog`, `memory-limit`, `memory-safety-margin`, or
//! `memory-report-only`, and active only while the engine is running.
//!
//! Deliberate Rust runtime difference: `sing-box` `timer.go:269-307` checks Go GC cycles
//! (`runtime/metrics` `/gc/cycles/total:gc-cycles`), goroutine count shrinkage, and connection
//! count shrinkage before idle memory release; Rust has neither Go GC cycles nor goroutines, so
//! idle release triggers on connection-count shrinkage within the `resume` zone.

use std::time::Duration;

use concord_common::pressure::MemoryPressure;
use concord_platform::AvailableSupport;
use tokio::time::Instant;

#[cfg(test)]
use concord_common::Tasks;
#[cfg(test)]
use concord_common::sync::lock;
#[cfg(test)]
use host::EngineWatchdogHost;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(test)]
use std::sync::{Arc, Mutex};
#[cfg(test)]
use tokio_util::sync::CancellationToken;

mod arbiter;
mod host;
mod phase;
mod sampler;
mod watchdog;
pub(crate) use arbiter::{InitGuard, PressureArbiter};
#[cfg(test)]
use host::ActionGuard;
#[cfg(test)]
pub(crate) use host::EngineTestHooks;
#[cfg(test)]
use host::WatchdogHost;
#[cfg(test)]
use phase::{ArbiterState, InitRollback, PhaseKind, ShutdownEnd};
#[cfg(test)]
use sampler::{SampleOutcome, apply_outcome};
pub(crate) use watchdog::MemoryWatchdog;

// Adaptive timer and threshold constants from `sing-box v1.15.0-alpha.13`
// `service/oomkiller/timer.go:22-30` (each registered in `.agents/reference-choices.md`).
pub(crate) const MIN_INTERVAL: Duration = Duration::from_millis(100);
pub(crate) const MAX_INTERVAL: Duration = Duration::from_secs(10);
pub(crate) const RELEASE_INTERVAL: Duration = Duration::from_secs(1);
pub(crate) const RELEASE_SHRINK_FLOOR: usize = 16;
pub(crate) const RELEASE_SHRINK_DIVISOR: usize = 10;
pub(crate) const MAX_RATE_LOOKAHEAD: Duration = Duration::from_secs(1);
pub(crate) const DEFAULT_SAFETY_MARGIN: u64 = 5 * 1024 * 1024;
pub(crate) const AVAILABLE_TRIGGER_MARGIN_MIN: u64 = 32 * 1024 * 1024;
pub(crate) const AVAILABLE_TRIGGER_MARGIN_MAX: u64 = 128 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WatchdogConfig {
    pub enabled: bool,
    pub memory_limit: u64,
    pub safety_margin: u64,
    pub report_only: bool,
}

impl WatchdogConfig {
    /// Precedence: host explicit patch > startup CLI > profile YAML.
    pub fn from_sources(
        host: &concord_common::CoreOptions,
        cli: &concord_common::CoreOptions,
        general: &concord_config::general::General,
    ) -> Self {
        fn pick<T: Copy>(h: Option<T>, c: Option<T>, y: T, ok: fn(T) -> bool) -> T {
            [h, c].into_iter().flatten().find(|&v| ok(v)).unwrap_or(y)
        }
        let pos = |h, c, y| pick(h, c, y, |v: u64| v > 0);
        let on = |h, c, y| pick(h, c, y, |v: bool| v);
        let memory_limit = pos(host.memory_limit, cli.memory_limit, general.memory_limit);
        let safety_margin = pos(
            host.memory_safety_margin,
            cli.memory_safety_margin,
            general.memory_safety_margin,
        );
        let report_only = on(
            host.memory_report_only,
            cli.memory_report_only,
            general.memory_report_only,
        );
        let explicit = on(
            host.memory_watchdog,
            cli.memory_watchdog,
            general.memory_watchdog,
        );
        Self {
            enabled: explicit || memory_limit > 0 || safety_margin > 0 || report_only,
            memory_limit,
            safety_margin,
            report_only,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StoppedCause {
    Explicit,
    Unsupported(WatchdogConfig),
    RetryAfterUnknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PolicyResolution {
    Disable(StoppedCause),
    Run(ActivePolicy),
    ProbeUnknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ActivePolicy {
    MemoryLimit(u64),
    Available,
}

impl ActivePolicy {
    /// `sing-box v1.15.0-alpha.13` `service/oomkiller/policy.go:44-62` (iOS NetworkExtension
    /// 50 MiB mode is not supported because Concord has no iOS host).
    pub(crate) fn select(
        config: WatchdogConfig,
        probe: impl FnOnce() -> AvailableSupport,
    ) -> PolicyResolution {
        if !config.enabled {
            return PolicyResolution::Disable(StoppedCause::Explicit);
        }
        if config.memory_limit > 0 {
            return PolicyResolution::Run(ActivePolicy::MemoryLimit(config.memory_limit));
        }
        match probe() {
            AvailableSupport::Supported => PolicyResolution::Run(ActivePolicy::Available),
            AvailableSupport::Unsupported => {
                PolicyResolution::Disable(StoppedCause::Unsupported(config))
            }
            AvailableSupport::Unknown => PolicyResolution::ProbeUnknown,
        }
    }

    pub(crate) fn limit(self) -> Option<u64> {
        match self {
            ActivePolicy::MemoryLimit(limit) => Some(limit),
            ActivePolicy::Available => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WatchdogState {
    Normal,
    Armed,
    Triggered,
}

impl WatchdogState {
    fn pressure(self) -> MemoryPressure {
        match self {
            WatchdogState::Normal => MemoryPressure::None,
            WatchdogState::Armed => MemoryPressure::Warning,
            WatchdogState::Triggered => MemoryPressure::Critical,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TriggerReason {
    Threshold,
    Rate,
}

impl TriggerReason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            TriggerReason::Threshold => "threshold",
            TriggerReason::Rate => "rate",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MemorySample {
    pub usage: Option<u64>,
    pub available: Option<u64>,
}

pub(crate) trait MemorySource: Send + Sync {
    fn available_support(&self) -> AvailableSupport;
    fn sample(&self) -> MemorySample;
}

struct PlatformMemory;

impl MemorySource for PlatformMemory {
    fn available_support(&self) -> AvailableSupport {
        concord_platform::available_memory_support()
    }

    fn sample(&self) -> MemorySample {
        MemorySample {
            usage: concord_platform::process_memory_footprint(),
            available: concord_platform::available_memory(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TriggerAction {
    Report(TriggerReason),
    Enforce(TriggerReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TickOutcome {
    pub prev_pressure: MemoryPressure,
    pub pressure: MemoryPressure,
    pub trigger: Option<TriggerAction>,
    pub idle_release: bool,
    pub next_interval: Duration,
}

/// Pure, clock-injected watchdog state machine (`sing-box` `service/oomkiller/timer.go`).
pub(crate) struct WatchdogCore {
    config: WatchdogConfig,
    policy: ActivePolicy,
    state: WatchdogState,
    interval: Duration,
    baseline: Option<(Instant, u64)>,
    force_min_interval: bool,
    pending_pressure_baseline: bool,
    last_release: Option<Instant>,
    prev_connections: usize,
}

impl WatchdogCore {
    pub(crate) fn with_policy(config: WatchdogConfig, policy: ActivePolicy) -> Self {
        Self {
            config,
            policy,
            state: WatchdogState::Normal,
            interval: Duration::ZERO,
            baseline: None,
            force_min_interval: false,
            pending_pressure_baseline: false,
            last_release: None,
            prev_connections: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn new(config: WatchdogConfig, available_supported: bool) -> Self {
        let support = if available_supported {
            AvailableSupport::Supported
        } else {
            AvailableSupport::Unsupported
        };
        let PolicyResolution::Run(policy) = ActivePolicy::select(config, || support) else {
            panic!("test WatchdogCore::new requires a runnable policy");
        };
        Self::with_policy(config, policy)
    }

    pub(crate) fn policy(&self) -> ActivePolicy {
        self.policy
    }

    #[cfg(test)]
    pub(crate) fn state(&self) -> WatchdogState {
        self.state
    }

    /// External pressure signal (`core.setPressure(>= 2)`), matching `sing-box`
    /// `service/oomkiller/timer_darwin.go:5-16`.
    pub(crate) fn notify_external_pressure(&mut self) {
        self.force_min_interval = true;
        self.pending_pressure_baseline = true;
    }

    pub(crate) fn tick(
        &mut self,
        now: Instant,
        sample: MemorySample,
        connections: usize,
    ) -> TickOutcome {
        if self.pending_pressure_baseline {
            self.baseline = sample.usage.map(|usage| (now, usage));
            self.pending_pressure_baseline = false;
        }
        let prev_state = self.state;
        self.state = self.next_state(sample);
        if self.state == WatchdogState::Normal {
            self.force_min_interval = false;
            if let Some((base_at, _)) = self.baseline
                && now.saturating_duration_since(base_at) > MAX_INTERVAL
            {
                self.baseline = None;
            }
        }
        let next_interval = self.interval_for_state();
        let mut triggered =
            prev_state != WatchdogState::Triggered && self.state == WatchdogState::Triggered;
        let mut rate_triggered = false;
        if !triggered
            && let (Some(limit), Some(usage)) = (self.policy.limit(), sample.usage)
            && self.rate_exceeds(now, usage, limit, next_interval)
        {
            triggered = true;
            rate_triggered = true;
            self.state = WatchdogState::Triggered;
        }
        let pressure = self.state.pressure();
        let trigger = triggered.then(|| {
            let reason = if rate_triggered {
                TriggerReason::Rate
            } else {
                TriggerReason::Threshold
            };
            if self.config.report_only {
                TriggerAction::Report(reason)
            } else {
                TriggerAction::Enforce(reason)
            }
        });
        let idle_release = trigger.is_none() && self.check_idle_release(now, sample, connections);
        TickOutcome {
            prev_pressure: prev_state.pressure(),
            pressure,
            trigger,
            idle_release,
            next_interval,
        }
    }

    fn next_state(&self, sample: MemorySample) -> WatchdogState {
        let (should_trigger, should_arm) = match self.policy {
            ActivePolicy::MemoryLimit(limit) => {
                let Some(usage) = sample.usage else {
                    return self.state;
                };
                let (trigger, armed, _) = self.limit_thresholds(limit);
                (usage >= trigger, usage >= armed)
            }
            ActivePolicy::Available => {
                let Some(available) = sample.available else {
                    return self.state;
                };
                let (trigger, armed, _) = self.available_thresholds(sample.usage.unwrap_or(0));
                (available <= trigger, available <= armed)
            }
        };
        if self.state == WatchdogState::Triggered {
            if should_arm {
                WatchdogState::Triggered
            } else {
                WatchdogState::Normal
            }
        } else if should_trigger {
            WatchdogState::Triggered
        } else if should_arm {
            WatchdogState::Armed
        } else {
            WatchdogState::Normal
        }
    }

    fn below_resume(&self, sample: MemorySample) -> bool {
        match self.policy {
            ActivePolicy::MemoryLimit(limit) => {
                let Some(usage) = sample.usage else {
                    return true;
                };
                let (_, _, resume) = self.limit_thresholds(limit);
                usage < resume
            }
            ActivePolicy::Available => match sample.available {
                Some(available) => {
                    let (_, _, resume) = self.available_thresholds(sample.usage.unwrap_or(0));
                    available > resume
                }
                None => true,
            },
        }
    }

    fn limit_thresholds(&self, limit: u64) -> (u64, u64, u64) {
        let raw_margin = if self.config.safety_margin > 0 {
            self.config.safety_margin
        } else {
            DEFAULT_SAFETY_MARGIN
        };
        let margin = raw_margin.min(limit);
        let trigger = limit.saturating_sub(margin);
        let armed = limit.saturating_sub(margin.saturating_mul(2));
        let resume = limit.saturating_sub(margin.saturating_mul(4));
        (trigger, armed, resume)
    }

    fn available_thresholds(&self, usage: u64) -> (u64, u64, u64) {
        let margin = if self.config.safety_margin > 0 {
            self.config.safety_margin
        } else if usage == 0 {
            AVAILABLE_TRIGGER_MARGIN_MIN
        } else {
            (usage / 4).clamp(AVAILABLE_TRIGGER_MARGIN_MIN, AVAILABLE_TRIGGER_MARGIN_MAX)
        };
        (margin, margin.saturating_mul(2), margin.saturating_mul(4))
    }

    /// `sing-box v1.15.0-alpha.13` `service/oomkiller/timer.go:210-225`:
    /// `(limit - usage) / ((usage - baseline) / elapsed) < min(2 * interval, 1 s)`.
    fn rate_exceeds(&self, now: Instant, usage: u64, limit: u64, interval: Duration) -> bool {
        let Some((base_at, base_usage)) = self.baseline else {
            return false;
        };
        let elapsed = now.saturating_duration_since(base_at);
        if elapsed < MIN_INTERVAL / 2 {
            return false;
        }
        if usage <= base_usage || usage >= limit {
            return false;
        }
        let delta = u128::from(usage - base_usage);
        let remaining = u128::from(limit - usage);
        let lookahead = interval.saturating_mul(2).min(MAX_RATE_LOOKAHEAD);
        remaining.saturating_mul(elapsed.as_nanos()) < delta.saturating_mul(lookahead.as_nanos())
    }

    /// `sing-box v1.15.0-alpha.13` `service/oomkiller/timer.go:269-298` (connection-shrink path;
    /// Rust has neither Go GC cycles nor goroutines).
    fn check_idle_release(
        &mut self,
        now: Instant,
        sample: MemorySample,
        connections: usize,
    ) -> bool {
        let previous = self.prev_connections;
        self.prev_connections = connections;
        let shrank = previous.checked_sub(connections).is_some_and(|dropped| {
            dropped >= RELEASE_SHRINK_FLOOR.max(previous / RELEASE_SHRINK_DIVISOR)
        });
        if self.below_resume(sample)
            || self
                .last_release
                .is_some_and(|last| now.saturating_duration_since(last) < RELEASE_INTERVAL)
            || !shrank
        {
            return false;
        }
        self.last_release = Some(now);
        true
    }

    /// `sing-box v1.15.0-alpha.13` `service/oomkiller/timer.go:406-418`.
    fn interval_for_state(&mut self) -> Duration {
        if self.force_min_interval || self.state != WatchdogState::Normal || self.baseline.is_some()
        {
            self.interval = MIN_INTERVAL;
        } else if self.interval.is_zero() {
            self.interval = MAX_INTERVAL;
        } else {
            self.interval = self.interval.saturating_mul(2).min(MAX_INTERVAL);
        }
        self.interval
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicUsize;
    use std::thread::ThreadId;

    use async_trait::async_trait;
    use concord_common::{
        Address, BoxStream, CoreOptions, DialCx, EventSink, HostResolver, IpVersion, Outbound,
        OutboundInfo, OutboundKind, PacketSession,
    };
    use concord_group::{
        BuildFailure, Built, Builtin, GroupDeps, NodeFactory, Outbounds, RouteMoved,
    };
    use concord_platform::Platform;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::host::ActionAdmission;
    use super::phase::ShutdownStatus;
    use super::*;
    use crate::engine::{Engine, EngineConfig, SetupRequest, UpdateRequest};

    async fn poll_once<F: std::future::Future + Unpin>(fut: &mut F) -> std::task::Poll<F::Output> {
        std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(std::pin::Pin::new(&mut *fut), cx))
        })
        .await
    }

    /// Polls `pressure.phase_kind()` on a blocking thread so synchronous mutex waits in a
    /// concurrent `shutdown`/`drop` task cannot stall Tokio's timer driver.
    async fn wait_for_phase(pressure: &Arc<PressureArbiter>, target: PhaseKind, msg: &'static str) {
        let p = Arc::clone(pressure);
        tokio::task::spawn_blocking(move || {
            let deadline = std::time::Instant::now() + GATE_TIMEOUT;
            while p.phase_kind() != target {
                assert!(
                    std::time::Instant::now() < deadline,
                    "{msg}; observed phase={:?}",
                    p.phase_kind()
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        })
        .await
        .unwrap();
    }

    const MIB: u64 = 1024 * 1024;
    static PROCESS_PRESSURE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn sample(usage: u64, available: Option<u64>) -> MemorySample {
        MemorySample {
            usage: Some(usage),
            available,
        }
    }

    struct SpyHost {
        connections: AtomicUsize,
        pressure: Mutex<Vec<MemoryPressure>>,
        closed: AtomicUsize,
        reset_outbounds: AtomicUsize,
        cleared_dns: AtomicUsize,
        released_pools: AtomicUsize,
        purged_alloc: AtomicUsize,
    }

    impl SpyHost {
        fn new(connections: usize) -> Arc<Self> {
            Arc::new(Self {
                connections: AtomicUsize::new(connections),
                pressure: Mutex::new(Vec::new()),
                closed: AtomicUsize::new(0),
                reset_outbounds: AtomicUsize::new(0),
                cleared_dns: AtomicUsize::new(0),
                released_pools: AtomicUsize::new(0),
                purged_alloc: AtomicUsize::new(0),
            })
        }

        fn last_pressure(&self) -> Option<MemoryPressure> {
            lock(&self.pressure).last().copied()
        }
    }

    impl WatchdogHost for SpyHost {
        fn enter_action(&self) -> ActionAdmission {
            ActionAdmission::Admitted(ActionGuard::unchecked())
        }
        fn connection_count(&self) -> usize {
            self.connections.load(Ordering::Relaxed)
        }
        fn set_watchdog_pressure(&self, level: MemoryPressure) {
            lock(&self.pressure).push(level);
        }
        fn clear_watchdog_pressure(&self, _permit: &ActionGuard) {
            lock(&self.pressure).push(MemoryPressure::None);
        }
        fn close_all_connections(&self) {
            self.closed.fetch_add(1, Ordering::Relaxed);
        }
        fn reset_outbound_sessions(&self) {
            self.reset_outbounds.fetch_add(1, Ordering::Relaxed);
        }
        fn reset_resolver_and_clear_dns(&self) {
            self.cleared_dns.fetch_add(1, Ordering::Relaxed);
        }
        fn release_shared_pools(&self) {
            self.released_pools.fetch_add(1, Ordering::Relaxed);
        }
        fn spawn_allocator_release(&self) {
            self.purged_alloc.fetch_add(1, Ordering::Relaxed);
        }
    }

    struct CountingSource {
        support: Mutex<AvailableSupport>,
        probes: AtomicUsize,
        samples: AtomicUsize,
        current: Mutex<MemorySample>,
    }

    impl CountingSource {
        fn new(supported: bool, initial: MemorySample) -> Arc<Self> {
            let support = if supported {
                AvailableSupport::Supported
            } else {
                AvailableSupport::Unsupported
            };
            Arc::new(Self {
                support: Mutex::new(support),
                probes: AtomicUsize::new(0),
                samples: AtomicUsize::new(0),
                current: Mutex::new(initial),
            })
        }
    }

    impl MemorySource for CountingSource {
        fn available_support(&self) -> AvailableSupport {
            self.probes.fetch_add(1, Ordering::Relaxed);
            *lock(&self.support)
        }

        fn sample(&self) -> MemorySample {
            self.samples.fetch_add(1, Ordering::Relaxed);
            *lock(&self.current)
        }
    }

    const GATE_TIMEOUT: Duration = Duration::from_secs(2);

    struct OneShotGate {
        flag: Mutex<bool>,
        cv: std::sync::Condvar,
    }

    impl OneShotGate {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                flag: Mutex::new(false),
                cv: std::sync::Condvar::new(),
            })
        }

        fn signal(&self) {
            *lock(&self.flag) = true;
            self.cv.notify_all();
        }

        fn wait_timeout(&self) -> bool {
            let guard = lock(&self.flag);
            let (guard, _) = self
                .cv
                .wait_timeout_while(guard, GATE_TIMEOUT, |done| !*done)
                .unwrap_or_else(|e| e.into_inner());
            *guard
        }
    }

    struct BlockHandle {
        entered: Arc<OneShotGate>,
        released: Arc<OneShotGate>,
        timed_out: Arc<AtomicBool>,
    }

    impl BlockHandle {
        async fn wait_entered(&self) {
            let entered = Arc::clone(&self.entered);
            let hit = tokio::task::spawn_blocking(move || entered.wait_timeout())
                .await
                .unwrap();
            assert!(hit, "blocking source sample did not enter within timeout");
        }

        fn release(&self) {
            self.released.signal();
        }

        fn assert_explicitly_released(&self) {
            assert!(
                !self.timed_out.load(Ordering::SeqCst),
                "BlockingSource auto-timed out instead of waiting for explicit release()"
            );
        }
    }

    impl Drop for BlockHandle {
        fn drop(&mut self) {
            self.release();
        }
    }

    struct BlockingSource {
        skip: AtomicUsize,
        armed: AtomicBool,
        entered: Arc<OneShotGate>,
        released: Arc<OneShotGate>,
        timed_out: Arc<AtomicBool>,
        sample: MemorySample,
    }

    impl BlockingSource {
        fn new(sample: MemorySample) -> (Arc<Self>, BlockHandle) {
            Self::with_skip(sample, 0)
        }

        fn block_on_second(sample: MemorySample) -> (Arc<Self>, BlockHandle) {
            Self::with_skip(sample, 1)
        }

        fn with_skip(sample: MemorySample, skip: usize) -> (Arc<Self>, BlockHandle) {
            let entered = OneShotGate::new();
            let released = OneShotGate::new();
            let timed_out = Arc::new(AtomicBool::new(false));
            let source = Arc::new(Self {
                skip: AtomicUsize::new(skip),
                armed: AtomicBool::new(true),
                entered: Arc::clone(&entered),
                released: Arc::clone(&released),
                timed_out: Arc::clone(&timed_out),
                sample,
            });
            (
                source,
                BlockHandle {
                    entered,
                    released,
                    timed_out,
                },
            )
        }
    }

    impl MemorySource for BlockingSource {
        fn available_support(&self) -> AvailableSupport {
            AvailableSupport::Supported
        }

        fn sample(&self) -> MemorySample {
            let skipped = self
                .skip
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
                .is_ok();
            if skipped {
                return self.sample;
            }
            if self.armed.swap(false, Ordering::AcqRel) {
                self.entered.signal();
                if !self.released.wait_timeout() {
                    self.timed_out.store(true, Ordering::SeqCst);
                    return MemorySample {
                        usage: Some(0),
                        available: None,
                    };
                }
            }
            self.sample
        }
    }

    struct QuietSink;

    impl EventSink for QuietSink {
        fn enabled(&self) -> bool {
            false
        }
        fn publish(&self, _: concord_common::CoreEvent) {}
    }

    struct SpyOutbound {
        info: OutboundInfo,
        resets: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Outbound for SpyOutbound {
        fn info(&self) -> &OutboundInfo {
            &self.info
        }
        async fn connect(&self, _: &DialCx<'_>, _: &Address) -> std::io::Result<BoxStream> {
            Err(std::io::Error::other("unused"))
        }
        async fn associate(
            &self,
            _: &DialCx<'_>,
            _: &Address,
        ) -> std::io::Result<Arc<dyn PacketSession>> {
            Err(std::io::Error::other("unused"))
        }
        fn reset_sessions(&self) {
            self.resets.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct SpyFactory(Arc<AtomicUsize>);

    impl NodeFactory for SpyFactory {
        fn builtin(&self, which: Builtin) -> Arc<dyn Outbound> {
            let name = match which {
                Builtin::Direct => "DIRECT",
                Builtin::Reject => "REJECT",
                Builtin::RejectReply(name) => name,
                Builtin::RejectDrop => "REJECT-DROP",
                Builtin::Compatible => "COMPATIBLE",
                Builtin::Pass => "PASS",
                Builtin::PassRule => "PASS-RULE",
            };
            Arc::new(SpyOutbound {
                info: OutboundInfo {
                    name: Arc::from(name),
                    kind: OutboundKind::Direct,
                    addr: Arc::from(""),
                    udp: false,
                    provider: None,
                    ip_version: IpVersion::Dual,
                },
                resets: self.0.clone(),
            })
        }
        fn build_def(
            &self,
            _: &concord_config::proxy::ProxyDef,
        ) -> Result<Arc<dyn Outbound>, BuildFailure> {
            Err(BuildFailure {
                message: "unused".into(),
            })
        }
        fn build_map(
            &self,
            _: &serde_json::Map<String, serde_json::Value>,
        ) -> Result<Built, String> {
            Err("unused".into())
        }
    }

    struct NoopRoute;
    impl RouteMoved for NoopRoute {
        fn moved(&self) {}
    }

    struct EngineFixture {
        dir: tempfile::TempDir,
        engine: Arc<Engine>,
    }

    impl EngineFixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let engine = Engine::new(EngineConfig {
                android: false,
                platform: Arc::new(concord_platform::NativePlatform::default())
                    as Arc<dyn Platform>,
                sink: Arc::new(QuietSink) as Arc<dyn EventSink>,
            });
            engine.init(dir.path().to_str().unwrap(), 0).unwrap();
            Self { dir, engine }
        }

        fn write_yaml(&self, yaml: &str) {
            std::fs::write(self.dir.path().join("config.yaml"), yaml).unwrap();
        }

        async fn setup_yaml(&self, yaml: &str, options: CoreOptions) {
            self.write_yaml(yaml);
            self.engine
                .setup(SetupRequest {
                    base: None,
                    selected: Default::default(),
                    options,
                })
                .await
                .unwrap();
        }

        fn register_conn(
            &self,
        ) -> (
            Arc<concord_common::ConnRecord>,
            concord_tunnel::Registration,
        ) {
            Self::register_conn_on(&self.engine.table)
        }

        fn register_conn_on(
            table: &Arc<concord_tunnel::ConnTable>,
        ) -> (
            Arc<concord_common::ConnRecord>,
            concord_tunnel::Registration,
        ) {
            let record = Arc::new(concord_common::ConnRecord::new(
                concord_common::ConnMeta {
                    network: concord_common::Network::Tcp,
                    inbound: concord_common::InboundInfo::new(concord_common::InboundKind::Http),
                    src: "127.0.0.1:12345".parse().unwrap(),
                    dst_ip: Some("1.1.1.1".parse().unwrap()),
                    dst_port: 443,
                    host: concord_common::Host::default(),
                    sniff_host: concord_common::Host::default(),
                    dns_mode: None,
                    uid: None,
                    process: String::new(),
                    process_path: String::new(),
                    remote_destination: String::new(),
                    src_geoip: None,
                    dst_geoip: None,
                    src_asn: String::new(),
                    dst_asn: String::new(),
                    rematch_name: String::new(),
                    special_rules: String::new(),
                    special_proxy: String::new(),
                },
                Box::new([Arc::from("DIRECT")]),
                Box::new([]),
                Arc::from("MATCH"),
                Arc::from(""),
                true,
                0,
            ));
            let reg = table.register(record.clone(), 0);
            (record, reg)
        }

        fn install_spy_outbounds(&self) -> Arc<AtomicUsize> {
            let runtime = self.engine.shared.tunnel.runtime().unwrap();
            let resets = Arc::new(AtomicUsize::new(0));
            let mut profile = concord_config::Profile::rejected_empty();
            let base_env = runtime.outbounds.env();
            let deps = GroupDeps {
                selections: Arc::default(),
                env: Arc::new(move |_| (*base_env).clone()),
                fetcher: self.engine.shared.fetcher.clone(),
                events: self.engine.shared.events.clone(),
                route: Arc::new(NoopRoute),
                options: self.engine.shared.options.clone(),
                home: self.engine.home().unwrap(),
                trust: concord_tls::TrustStore::new(&[], Vec::new()),
                tasks: self.engine.own.clone(),
                factory: Arc::new(SpyFactory(resets.clone())),
            };
            let spy_outbounds = Outbounds::build(&mut profile, deps).unwrap();
            let compile_env = concord_rules::CompileEnv::new(runtime.geo.clone(), Arc::default());
            let program =
                concord_rules::RouteProgram::compile(&[], &Default::default(), &compile_env)
                    .unwrap();
            let spy_runtime = concord_tunnel::Runtime::new(concord_tunnel::RuntimeParts {
                program,
                outbounds: spy_outbounds,
                dns: runtime.dns.clone(),
                sniffer: runtime.sniffer.clone(),
                geo: runtime.geo.clone(),
                platform: runtime.platform.clone(),
                scripts: runtime.scripts.clone(),
                mesh: None,
                upstreams: self.engine.shared.tunnel.dns_upstreams(),
                live: concord_tunnel::LiveOptions::default(),
            });
            self.engine.shared.tunnel.install(spy_runtime);
            resets
        }
    }

    fn seed_all_pools(tun_pool: &concord_tun::testing::ChunkPool) {
        std::thread::spawn(|| {
            let packets: Vec<_> = (0..96).map(|_| concord_common::PacketBuf::take()).collect();
            drop(packets);
            let layout = concord_common::stream_buffer::ReadBufferOptions::for_copy(
                Default::default(),
                Default::default(),
            )
            .unwrap();
            let streams: Vec<_> = (0..40).map(|_| layout.take()).collect();
            drop(streams);
        })
        .join()
        .unwrap();
        tun_pool.seed_cached_chunk();
        assert!(concord_common::PacketBuf::shared_cached() > 0);
        assert!(concord_common::stream_buffer::StreamBuffer::shared_cached() > 0);
        assert!(tun_pool.cached() > 0);
    }

    fn assert_all_pools_drained(tun_pool: &concord_tun::testing::ChunkPool) {
        assert_eq!(concord_common::PacketBuf::shared_cached(), 0);
        assert_eq!(
            concord_common::stream_buffer::StreamBuffer::shared_cached(),
            0
        );
        assert_eq!(tun_pool.cached(), 0);
    }

    fn empty_setup() -> SetupRequest {
        SetupRequest {
            base: None,
            selected: Default::default(),
            options: Default::default(),
        }
    }

    #[test]
    fn default_config_is_disabled_and_policy_selection_matches_upstream() {
        let yaml = concord_config::general::General::default();
        let cfg =
            WatchdogConfig::from_sources(&CoreOptions::default(), &CoreOptions::default(), &yaml);
        assert!(!cfg.enabled);
        let mut probed = false;
        assert_eq!(
            ActivePolicy::select(cfg, || {
                probed = true;
                AvailableSupport::Supported
            }),
            PolicyResolution::Disable(StoppedCause::Explicit)
        );
        assert!(!probed, "disabled config must not probe available_support");

        let yaml_set = concord_config::general::General {
            memory_limit: 512 * MIB,
            memory_safety_margin: 8 * MIB,
            memory_report_only: true,
            ..Default::default()
        };
        let cli = CoreOptions {
            memory_limit: Some(256 * MIB),
            memory_safety_margin: Some(16 * MIB),
            ..Default::default()
        };
        let host = CoreOptions {
            memory_limit: Some(128 * MIB),
            memory_watchdog: Some(false),
            ..Default::default()
        };
        let resolved = WatchdogConfig::from_sources(&host, &cli, &yaml_set);
        assert!(resolved.enabled);
        assert_eq!(resolved.memory_limit, 128 * MIB);
        assert_eq!(resolved.safety_margin, 16 * MIB);
        assert!(resolved.report_only);
        let cleared = WatchdogConfig::from_sources(
            &CoreOptions {
                memory_limit: Some(0),
                ..Default::default()
            },
            &cli,
            &yaml_set,
        );
        assert_eq!(cleared.memory_limit, 256 * MIB);

        let enabled_no_limit = WatchdogConfig {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(
            ActivePolicy::select(enabled_no_limit, || AvailableSupport::Supported),
            PolicyResolution::Run(ActivePolicy::Available)
        );
        assert_eq!(
            ActivePolicy::select(enabled_no_limit, || AvailableSupport::Unsupported),
            PolicyResolution::Disable(StoppedCause::Unsupported(enabled_no_limit))
        );
        assert_eq!(
            ActivePolicy::select(enabled_no_limit, || AvailableSupport::Unknown),
            PolicyResolution::ProbeUnknown
        );

        let with_limit = WatchdogConfig {
            enabled: true,
            memory_limit: 200 * MIB,
            ..Default::default()
        };
        let mut probed_limit = false;
        assert_eq!(
            ActivePolicy::select(with_limit, || {
                probed_limit = true;
                AvailableSupport::Unsupported
            }),
            PolicyResolution::Run(ActivePolicy::MemoryLimit(200 * MIB))
        );
        assert!(
            !probed_limit,
            "positive memory_limit must not probe available_support"
        );
    }

    #[test]
    fn continuous_above_trigger_fires_only_on_edge_and_holds_critical() {
        let cfg = WatchdogConfig {
            enabled: true,
            memory_limit: 100 * MIB,
            ..Default::default()
        };
        let mut core = WatchdogCore::new(cfg, false);
        let t0 = Instant::now();

        let armed = core.tick(t0, sample(90 * MIB, None), 10);
        assert_eq!(armed.pressure, MemoryPressure::Warning);
        assert_eq!(armed.trigger, None);
        assert_eq!(armed.next_interval, MIN_INTERVAL);

        let edge = core.tick(t0 + Duration::from_millis(100), sample(95 * MIB, None), 10);
        assert_eq!(
            edge.trigger,
            Some(TriggerAction::Enforce(TriggerReason::Threshold))
        );
        assert_eq!(edge.pressure, MemoryPressure::Critical);
        assert_eq!(core.state(), WatchdogState::Triggered);

        for step in 2..=5 {
            let sustained = core.tick(
                t0 + Duration::from_millis(100 * step),
                sample(98 * MIB, None),
                10,
            );
            assert_eq!(sustained.trigger, None);
            assert_eq!(sustained.pressure, MemoryPressure::Critical);
            assert_eq!(sustained.next_interval, MIN_INTERVAL);
        }

        let eased = core.tick(t0 + Duration::from_millis(600), sample(85 * MIB, None), 10);
        assert_eq!(eased.pressure, MemoryPressure::None);
        assert_eq!(eased.trigger, None);
        assert_eq!(core.state(), WatchdogState::Normal);
    }

    #[test]
    fn external_baseline_survives_in_normal_expires_after_max_interval_and_triggers_rate() {
        let cfg = WatchdogConfig {
            enabled: true,
            memory_limit: 100 * MIB,
            ..Default::default()
        };
        let mut core = WatchdogCore::new(cfg, false);
        let t0 = Instant::now();

        core.tick(t0, sample(90 * MIB, None), 5);
        let no_ext = core.tick(t0 + Duration::from_millis(100), sample(94 * MIB, None), 5);
        assert_eq!(no_ext.trigger, None);

        core.tick(t0 + Duration::from_millis(200), sample(60 * MIB, None), 5);
        core.notify_external_pressure();
        let base_tick = core.tick(t0 + Duration::from_millis(300), sample(60 * MIB, None), 5);
        assert_eq!(base_tick.pressure, MemoryPressure::None);
        assert_eq!(base_tick.next_interval, MIN_INTERVAL);

        let spike = core.tick(t0 + Duration::from_millis(400), sample(92 * MIB, None), 5);
        assert_eq!(
            spike.trigger,
            Some(TriggerAction::Enforce(TriggerReason::Rate))
        );
        assert_eq!(spike.pressure, MemoryPressure::Critical);

        let cool = core.tick(t0 + Duration::from_secs(12), sample(50 * MIB, None), 5);
        assert_eq!(cool.pressure, MemoryPressure::None);
        assert_eq!(cool.next_interval, Duration::from_millis(200));
        let backoff = core.tick(t0 + Duration::from_secs(13), sample(50 * MIB, None), 5);
        assert_eq!(backoff.next_interval, Duration::from_millis(400));
    }

    #[test]
    fn interval_switches_match_upstream_backoff() {
        let cfg = WatchdogConfig {
            enabled: true,
            memory_limit: 100 * MIB,
            ..Default::default()
        };
        let mut core = WatchdogCore::new(cfg, false);
        let t0 = Instant::now();

        assert_eq!(
            core.tick(t0, sample(50 * MIB, None), 0).next_interval,
            MAX_INTERVAL
        );
        assert_eq!(
            core.tick(t0 + Duration::from_secs(10), sample(91 * MIB, None), 0)
                .next_interval,
            MIN_INTERVAL
        );
        assert_eq!(
            core.tick(t0 + Duration::from_secs(11), sample(50 * MIB, None), 0)
                .next_interval,
            Duration::from_millis(200)
        );
        assert_eq!(
            core.tick(t0 + Duration::from_secs(12), sample(50 * MIB, None), 0)
                .next_interval,
            Duration::from_millis(400)
        );
    }

    #[test]
    fn idle_release_runs_on_non_triggered_transitions_and_trigger_skips_accounting() {
        let cfg = WatchdogConfig {
            enabled: true,
            memory_limit: 100 * MIB,
            ..Default::default()
        };
        let mut core = WatchdogCore::new(cfg, false);
        let t0 = Instant::now();

        assert!(!core.tick(t0, sample(82 * MIB, None), 200).idle_release);
        let trig = core.tick(t0 + Duration::from_millis(100), sample(96 * MIB, None), 50);
        assert!(trig.trigger.is_some());
        assert!(!trig.idle_release);

        let back = core.tick(t0 + Duration::from_millis(200), sample(82 * MIB, None), 50);
        assert_eq!(back.pressure, MemoryPressure::None);
        assert!(back.idle_release);

        let throttled = core.tick(t0 + Duration::from_millis(500), sample(82 * MIB, None), 10);
        assert!(!throttled.idle_release);

        core.tick(t0 + Duration::from_millis(900), sample(82 * MIB, None), 200);
        let again = core.tick(
            t0 + Duration::from_millis(1300),
            sample(82 * MIB, None),
            100,
        );
        assert!(again.idle_release);
    }

    #[test]
    fn available_mode_hysteresis_zero_and_transient_read_failure() {
        let cfg = WatchdogConfig {
            enabled: true,
            ..Default::default()
        };
        let mut core = WatchdogCore::new(cfg, true);
        assert_eq!(core.policy(), ActivePolicy::Available);
        let t0 = Instant::now();

        let miss = core.tick(t0, sample(100 * MIB, None), 0);
        assert_eq!(miss.pressure, MemoryPressure::None);
        assert_eq!(core.policy(), ActivePolicy::Available);

        let armed = core.tick(
            t0 + Duration::from_millis(100),
            sample(100 * MIB, Some(50 * MIB)),
            0,
        );
        assert_eq!(armed.pressure, MemoryPressure::Warning);
        assert_eq!(armed.trigger, None);

        let armed_miss = core.tick(t0 + Duration::from_millis(200), sample(100 * MIB, None), 0);
        assert_eq!(armed_miss.pressure, MemoryPressure::Warning);
        assert_eq!(armed_miss.next_interval, MIN_INTERVAL);

        let trig = core.tick(
            t0 + Duration::from_millis(300),
            sample(100 * MIB, Some(20 * MIB)),
            0,
        );
        assert_eq!(
            trig.trigger,
            Some(TriggerAction::Enforce(TriggerReason::Threshold))
        );
        assert_eq!(trig.pressure, MemoryPressure::Critical);

        let crit_miss = core.tick(t0 + Duration::from_millis(400), sample(100 * MIB, None), 0);
        assert_eq!(crit_miss.pressure, MemoryPressure::Critical);
        assert_eq!(crit_miss.trigger, None);
        assert_eq!(crit_miss.next_interval, MIN_INTERVAL);

        let still_low = core.tick(
            t0 + Duration::from_millis(500),
            sample(100 * MIB, Some(20 * MIB)),
            0,
        );
        assert_eq!(still_low.pressure, MemoryPressure::Critical);
        assert_eq!(still_low.trigger, None);

        let mid = core.tick(
            t0 + Duration::from_millis(600),
            sample(100 * MIB, Some(50 * MIB)),
            0,
        );
        assert_eq!(mid.pressure, MemoryPressure::Critical);
        assert_eq!(mid.trigger, None);

        let ok = core.tick(
            t0 + Duration::from_millis(700),
            sample(100 * MIB, Some(70 * MIB)),
            0,
        );
        assert_eq!(ok.pressure, MemoryPressure::None);
        assert_eq!(ok.trigger, None);

        let zero = core.tick(t0 + Duration::from_secs(2), sample(100 * MIB, Some(0)), 0);
        assert_eq!(
            zero.trigger,
            Some(TriggerAction::Enforce(TriggerReason::Threshold))
        );
        assert_eq!(zero.pressure, MemoryPressure::Critical);
    }

    #[test]
    fn active_and_report_only_actions_are_observable_through_spy() {
        let active_cfg = WatchdogConfig {
            enabled: true,
            memory_limit: 100 * MIB,
            report_only: false,
            ..Default::default()
        };
        let mut active_core = WatchdogCore::new(active_cfg, false);
        let active_spy = SpyHost::new(12);
        let t0 = Instant::now();
        let outcome = active_core.tick(t0, sample(96 * MIB, None), 12);
        apply_outcome(
            &*active_spy,
            &active_core,
            sample(96 * MIB, None),
            12,
            outcome,
        );
        assert_eq!(active_spy.last_pressure(), Some(MemoryPressure::Critical));
        assert_eq!(active_spy.closed.load(Ordering::Relaxed), 1);
        assert_eq!(active_spy.reset_outbounds.load(Ordering::Relaxed), 1);
        assert_eq!(active_spy.cleared_dns.load(Ordering::Relaxed), 1);
        assert_eq!(active_spy.released_pools.load(Ordering::Relaxed), 1);
        assert_eq!(active_spy.purged_alloc.load(Ordering::Relaxed), 1);

        let report_cfg = WatchdogConfig {
            enabled: true,
            memory_limit: 100 * MIB,
            report_only: true,
            ..Default::default()
        };
        let mut report_core = WatchdogCore::new(report_cfg, false);
        let report_spy = SpyHost::new(12);
        let outcome = report_core.tick(t0, sample(96 * MIB, None), 12);
        apply_outcome(
            &*report_spy,
            &report_core,
            sample(96 * MIB, None),
            12,
            outcome,
        );
        assert_eq!(report_spy.last_pressure(), Some(MemoryPressure::Critical));
        assert_eq!(report_spy.closed.load(Ordering::Relaxed), 0);
        assert_eq!(report_spy.reset_outbounds.load(Ordering::Relaxed), 0);
        assert_eq!(report_spy.cleared_dns.load(Ordering::Relaxed), 0);
        assert_eq!(report_spy.released_pools.load(Ordering::Relaxed), 1);
        assert_eq!(report_spy.purged_alloc.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn disabled_samples_zero_and_lifecycle_follows_start_stop_start_and_patch() {
        let fx = EngineFixture::new();
        let source = CountingSource::new(true, sample(96 * MIB, Some(256 * MIB)));
        let spy = SpyHost::new(5);
        fx.engine.set_watchdog_source(source.clone());
        fx.engine.set_watchdog_host(spy.clone());

        fx.setup_yaml("mixed-port: 0\n", CoreOptions::default())
            .await;
        fx.engine.start_listeners().await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(source.probes.load(Ordering::Relaxed), 0);
        assert_eq!(source.samples.load(Ordering::Relaxed), 0);

        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(100 * MIB),
                    memory_report_only: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while spy.last_pressure() != Some(MemoryPressure::Critical) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("patch enabled watchdog and reached Critical");
        assert_eq!(spy.closed.load(Ordering::Relaxed), 0);

        let before_cfg = fx.engine.watchdog_config();
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    test_url: "https://example.test".into(),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(fx.engine.watchdog_config(), before_cfg);

        fx.engine.stop_listeners().await;
        assert_eq!(spy.last_pressure(), Some(MemoryPressure::None));
        let count_at_stop = source.samples.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(source.samples.load(Ordering::Relaxed), count_at_stop);

        fx.engine.start_listeners().await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while source.samples.load(Ordering::Relaxed) <= count_at_stop {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("start_listeners restarted watchdog");

        fx.engine.shutdown().await;
    }

    #[tokio::test]
    async fn same_runtime_patch_and_repeated_start_preserve_watchdog_state() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        let source = CountingSource::new(false, sample(99 * MIB, None));
        fx.engine.set_watchdog_source(source.clone());
        fx.setup_yaml(
            &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
            CoreOptions::default(),
        )
        .await;
        fx.engine.start_listeners().await;

        let (conn1, _reg1) = fx.register_conn();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !conn1.is_closed() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("first active crossing closed conn1");
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Critical
        );

        let (conn2, _reg2) = fx.register_conn();
        fx.engine
            .update(UpdateRequest {
                log_level: Some("debug".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Critical
        );
        fx.engine.start_listeners().await;
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Critical
        );

        let samples_after = source.samples.load(Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(2), async {
            while source.samples.load(Ordering::Relaxed) < samples_after + 3 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("watchdog kept sampling on same runtime");
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Critical
        );
        assert!(
            !conn2.is_closed(),
            "unrelated patch and repeated start must not reset hysteresis or kill conn2"
        );
        fx.engine.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn late_sample_after_stop_or_reload_cannot_overwrite_or_close() {
        let tasks = Tasks::current(
            tokio_util::task::TaskTracker::new(),
            CancellationToken::new(),
        );
        let (blocking, gate1) = BlockingSource::new(sample(99 * MIB, None));
        let spy = SpyHost::new(8);
        let watchdog = MemoryWatchdog::new(spy.clone(), blocking, tasks);
        let mut receipt_rx = watchdog.subscribe_receipts();

        watchdog.configure(WatchdogConfig {
            enabled: true,
            memory_limit: 100 * MIB,
            report_only: false,
            ..Default::default()
        });
        gate1.wait_entered().await;
        let gen1 = watchdog.current_generation();

        let gen2_source = CountingSource::new(false, sample(90 * MIB, None));
        watchdog.replace_source_without_stop(gen2_source);
        let gen1_exit = watchdog.exited_notify();
        let gen1_exited = gen1_exit.notified();
        tokio::pin!(gen1_exited);
        gen1_exited.as_mut().enable();
        watchdog.configure(WatchdogConfig {
            enabled: true,
            memory_limit: 100 * MIB,
            report_only: true,
            ..Default::default()
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while spy.last_pressure() != Some(MemoryPressure::Warning) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("gen 2 reached Warning");

        gate1.assert_explicitly_released();
        gate1.release();
        tokio::time::timeout(Duration::from_secs(2), gen1_exited)
            .await
            .expect("revoked gen 1 exited after sample");
        gate1.assert_explicitly_released();
        let mut gen1_revoked = false;
        while let Ok(r) = receipt_rx.try_recv() {
            if r.generation == gen1 {
                assert_eq!(r.outcome, SampleOutcome::Revoked);
                gen1_revoked = true;
            }
        }
        assert!(gen1_revoked, "revoked gen 1 must emit Revoked receipt");
        assert_eq!(spy.closed.load(Ordering::Relaxed), 0);
        assert_eq!(spy.last_pressure(), Some(MemoryPressure::Warning));

        watchdog.stop_for_listeners();
        assert_eq!(spy.last_pressure(), Some(MemoryPressure::None));

        let (blocking2, gate2) = BlockingSource::new(sample(99 * MIB, None));
        watchdog.replace_source_without_stop(blocking2);
        watchdog.configure(WatchdogConfig {
            enabled: true,
            memory_limit: 100 * MIB,
            report_only: false,
            ..Default::default()
        });
        gate2.wait_entered().await;
        let gen3 = watchdog.current_generation();
        let stop_exited = gen1_exit.notified();
        tokio::pin!(stop_exited);
        stop_exited.as_mut().enable();
        watchdog.stop_for_listeners();
        gate2.assert_explicitly_released();
        gate2.release();
        tokio::time::timeout(Duration::from_secs(2), stop_exited)
            .await
            .expect("stopped loop exited after sample");
        gate2.assert_explicitly_released();
        let mut gen3_revoked = false;
        while let Ok(r) = receipt_rx.try_recv() {
            if r.generation == gen3 {
                assert_eq!(r.outcome, SampleOutcome::Revoked);
                gen3_revoked = true;
            }
        }
        assert!(gen3_revoked, "stopped gen must emit Revoked receipt");
        assert_eq!(spy.closed.load(Ordering::Relaxed), 0);
        assert_eq!(spy.last_pressure(), Some(MemoryPressure::None));
    }

    #[tokio::test]
    async fn report_only_keeps_live_connection_and_active_mode_closes_it() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        fx.engine
            .set_watchdog_source(CountingSource::new(false, sample(96 * MIB, None)));
        fx.setup_yaml(
            &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
            CoreOptions {
                memory_report_only: Some(true),
                ..Default::default()
            },
        )
        .await;
        fx.engine.start_listeners().await;

        let (record, _reg) = fx.register_conn();
        let closing = fx.engine.table.closing();

        tokio::time::timeout(Duration::from_secs(2), async {
            while concord_common::pressure::memory_pressure() != MemoryPressure::Critical {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("report-only reached Critical");
        assert!(!closing.is_cancelled());
        assert!(!record.is_closed());

        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_report_only: Some(false),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), closing.cancelled())
            .await
            .expect("active watchdog closed the live connection");
        assert!(record.is_closed());
        fx.engine.shutdown().await;
    }

    #[tokio::test]
    async fn concurrent_engine_without_watchdog_shutdown_does_not_clear_other_engine_pressure() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx_a = EngineFixture::new();
        let fx_b = EngineFixture::new();
        fx_a.engine
            .set_watchdog_source(CountingSource::new(false, sample(91 * MIB, None)));
        fx_a.setup_yaml(
            &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
            CoreOptions::default(),
        )
        .await;
        fx_a.engine.start_listeners().await;
        fx_b.setup_yaml("mixed-port: 0\n", CoreOptions::default())
            .await;
        fx_b.engine.start_listeners().await;

        tokio::time::timeout(Duration::from_secs(2), async {
            while concord_common::pressure::memory_pressure() != MemoryPressure::Warning {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("engine A published Warning");

        fx_b.engine.shutdown().await;
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Warning
        );

        fx_a.engine.shutdown().await;
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
    }

    #[tokio::test(start_paused = true)]
    async fn arbiter_separates_host_hold_and_watchdog_continuous_state() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();

        fx.engine.pressure.set_watchdog(MemoryPressure::Warning);
        tokio::time::advance(Duration::from_secs(120)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Warning
        );

        fx.engine.set_pressure(3);
        tokio::time::advance(Duration::from_secs(30)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Critical
        );
        tokio::time::advance(Duration::from_secs(31)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Warning
        );

        fx.engine.pressure.set_watchdog(MemoryPressure::None);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        fx.engine.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn host_pressure_hold_expires_without_watchdog_and_renews_monotonically() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        fx.setup_yaml("mixed-port: 0\n", CoreOptions::default())
            .await;
        assert!(fx.engine.watchdog_config().is_none());

        // Pure state-boundary check for monotonic non-shortening under out-of-order timestamps.
        let t0 = Instant::now();
        let hold = Duration::from_secs(60);
        let mut state = ArbiterState::default();
        state.apply_host(2, t0 + Duration::from_secs(30), hold);
        state.apply_host(2, t0 + Duration::from_secs(10), hold);
        state.expire_host(t0 + Duration::from_secs(85));
        assert_eq!(state.effective_pool(), MemoryPressure::Warning);
        state.expire_host(t0 + Duration::from_secs(91));
        assert_eq!(state.effective_pool(), MemoryPressure::None);
        state.apply_host(2, t0 + Duration::from_secs(130), hold);
        state.apply_host(3, t0 + Duration::from_secs(110), hold);
        state.expire_host(t0 + Duration::from_secs(185));
        assert_eq!(state.effective_pool(), MemoryPressure::Critical);
        state.expire_host(t0 + Duration::from_secs(191));
        assert_eq!(state.effective_pool(), MemoryPressure::None);

        fx.engine.set_pressure(2);
        assert_eq!(fx.engine.pressure.timer_spawns(), 1);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Warning
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 2);

        tokio::time::advance(Duration::from_secs(50)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Warning
        );

        fx.engine.set_pressure(2);
        assert_eq!(fx.engine.pressure.timer_spawns(), 1);
        tokio::time::advance(Duration::from_secs(55)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Warning
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 2);

        fx.engine.set_pressure(3);
        assert_eq!(fx.engine.pressure.timer_spawns(), 1);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Critical
        );
        tokio::time::advance(Duration::from_secs(55)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Critical
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 3);

        tokio::time::advance(Duration::from_secs(6)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 0);
        fx.engine.shutdown().await;
    }

    async fn run_direct_drop_check(hold_strong_across_select: bool) {
        let fx_drop = EngineFixture::new();
        assert!(fx_drop.engine.watchdog_config().is_none());
        fx_drop
            .engine
            .pressure
            .hooks
            .hold_strong_across_select
            .store(hold_strong_across_select, Ordering::Relaxed);
        let waiting = Arc::clone(&fx_drop.engine.pressure.hooks.timer_waiting);
        let is_waiting = waiting.notified();
        tokio::pin!(is_waiting);
        is_waiting.as_mut().enable();
        fx_drop.engine.set_pressure(3);
        tokio::time::timeout(GATE_TIMEOUT, is_waiting)
            .await
            .expect("host hold timer entered wait loop");
        let exited = Arc::clone(&fx_drop.engine.pressure.hooks.timer_exited);
        let is_exited = exited.notified();
        tokio::pin!(is_exited);
        is_exited.as_mut().enable();
        let weak_arbiter = Arc::downgrade(&fx_drop.engine.pressure);
        drop(fx_drop);
        // Assert Weak synchronously BEFORE the first await so a timer holding a strong Arc across
        // `select!` cannot hide behind cancellation during the exit await.
        assert_eq!(
            weak_arbiter.upgrade().is_none(),
            !hold_strong_across_select,
            "direct Engine drop weak reclamation check before first await (hold_strong={hold_strong_across_select})"
        );
        tokio::time::timeout(GATE_TIMEOUT, is_exited)
            .await
            .expect("host hold timer exited on direct Engine drop");
        assert!(weak_arbiter.upgrade().is_none());
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
    }

    #[tokio::test]
    async fn shutdown_closes_arbiter_against_late_host_pressure_and_drop_reclaims_arbiter() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        fx.setup_yaml("mixed-port: 0\n", CoreOptions::default())
            .await;
        fx.engine.set_pressure(3);
        assert_eq!(fx.engine.pressure.timer_spawns(), 1);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Critical
        );

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        *lock(&fx.engine.test_hooks.after_pressure_clear) = Some((entered_tx, resume_rx));
        let started = std::time::Instant::now();
        let shutdown_engine = fx.engine.clone();
        let shutdown_task = tokio::spawn(async move { shutdown_engine.shutdown().await });
        tokio::time::timeout(GATE_TIMEOUT, entered_rx)
            .await
            .expect("shutdown reached post-close sync point")
            .unwrap();

        fx.engine.set_pressure(2);
        fx.engine.set_pressure(3);
        assert_eq!(fx.engine.pressure.timer_spawns(), 1);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 0);

        let _ = resume_tx.send(());
        tokio::time::timeout(Duration::from_secs(1), shutdown_task)
            .await
            .expect("shutdown must finish quickly without waiting SHUTDOWN_GRACE")
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(fx.engine.task_count(), 0);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 0);

        fx.engine.init(fx.dir.path().to_str().unwrap(), 0).unwrap();
        fx.engine.set_pressure(2);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Warning
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 2);
        fx.engine.shutdown().await;

        run_direct_drop_check(false).await;
        run_direct_drop_check(true).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_waits_for_admitted_host_signal_and_serializes_concurrent_init() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        let tun_pool = concord_tun::testing::registered_chunk_pool();
        let source = CountingSource::new(false, sample(40 * MIB, None));
        fx.engine.set_watchdog_source(source.clone());
        fx.setup_yaml(
            &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
            CoreOptions::default(),
        )
        .await;
        fx.engine.start_listeners().await;
        tokio::time::timeout(GATE_TIMEOUT, async {
            while source.samples.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("watchdog started before host signal");
        let samples_before_host = source.samples.load(Ordering::SeqCst);

        seed_all_pools(&tun_pool);
        let (alloc_tx, alloc_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.test_hooks.on_host_allocator_release) = Some(Arc::new(move || {
            let _ = alloc_tx.send(());
        }));
        let (mid_entered_tx, mid_entered_rx) = std::sync::mpsc::channel();
        let (mid_resume_tx, mid_resume_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.pressure.hooks.before_tail_end) = Some((mid_entered_tx, mid_resume_rx));
        let timer_waiting = Arc::clone(&fx.engine.pressure.hooks.timer_waiting);
        let wait_timer = timer_waiting.notified();
        tokio::pin!(wait_timer);
        wait_timer.as_mut().enable();
        let timer_exited = Arc::clone(&fx.engine.pressure.hooks.timer_exited);
        let exited = timer_exited.notified();
        tokio::pin!(exited);
        exited.as_mut().enable();

        let signal_engine = fx.engine.clone();
        let signal_thread = std::thread::spawn(move || {
            signal_engine.set_pressure(3);
        });
        assert!(
            tokio::task::spawn_blocking(move || mid_entered_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap(),
            "admitted host signal reached end-of-tail pause"
        );
        assert_eq!(fx.engine.pressure.timer_spawns(), 1);
        tokio::time::timeout(GATE_TIMEOUT, wait_timer)
            .await
            .expect("hold timer entered select before shutdown");
        assert_all_pools_drained(&tun_pool);
        assert!(
            tokio::task::spawn_blocking(move || alloc_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap(),
            "host allocator release ran before tail end"
        );
        tokio::time::timeout(GATE_TIMEOUT, async {
            while source.samples.load(Ordering::SeqCst) <= samples_before_host {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("watchdog woke on external pressure before tail end");

        let (post_close_entered_tx, mut post_close_entered_rx) = tokio::sync::oneshot::channel();
        let (post_close_resume_tx, post_close_resume_rx) = tokio::sync::oneshot::channel();
        *lock(&fx.engine.test_hooks.after_pressure_clear) =
            Some((post_close_entered_tx, post_close_resume_rx));
        let drain_wait = fx.engine.pressure.hooks.drain_waiting.notified();
        tokio::pin!(drain_wait);
        drain_wait.as_mut().enable();
        let shutdown_engine = fx.engine.clone();
        let shutdown_task = tokio::spawn(async move { shutdown_engine.shutdown().await });

        tokio::time::timeout(GATE_TIMEOUT, drain_wait)
            .await
            .expect("shutdown entered drain wait while tail-end guard held");
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Draining(1));
        assert_eq!(fx.engine.pressure.clear_count(), 0);
        assert!(post_close_entered_rx.try_recv().is_err());
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Critical
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 3);

        let _ = mid_resume_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, &mut post_close_entered_rx)
            .await
            .expect("shutdown passed wait_drained once admitted signal tail finished")
            .unwrap();
        tokio::time::timeout(GATE_TIMEOUT, exited)
            .await
            .expect("hold timer exited via stop.cancelled once drain completed");
        tokio::task::spawn_blocking(move || signal_thread.join().unwrap())
            .await
            .unwrap();
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TearingDown);
        assert_eq!(fx.engine.pressure.clear_count(), 1);
        let publishes_after_drain = fx.engine.pressure.publish_count();
        assert_eq!(fx.engine.pressure.timer_spawns(), 1);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 0);

        let home_dir = fx.dir.path().to_str().unwrap().to_string();
        let sync_err = fx
            .engine
            .init(&home_dir, 0)
            .expect_err("sync init must return busy error while shutdown is in progress");
        assert!(
            matches!(sync_err, crate::Failure::EngineBusy("shutting_down")),
            "{sync_err:?}"
        );
        #[cfg(unix)]
        {
            let bad_home = concord_platform::HomeDir::with_owner(
                "/nonexistent/concord-oom-busy-before-validate",
                u32::MAX - 1,
                u32::MAX - 1,
            );
            let bad_err = fx
                .engine
                .init_with_home(bad_home, 0)
                .expect_err("busy check must precede home.validate_root");
            assert!(
                matches!(bad_err, crate::Failure::EngineBusy("shutting_down")),
                "{bad_err:?}"
            );
        }

        let init_wait = fx.engine.pressure.hooks.init_waiting.notified();
        tokio::pin!(init_wait);
        init_wait.as_mut().enable();
        let init_engine = fx.engine.clone();
        let home_async = home_dir.clone();
        let mut init_task =
            tokio::spawn(async move { init_engine.init_async(&home_async, 0).await });
        tokio::time::timeout(GATE_TIMEOUT, init_wait)
            .await
            .expect("init_async entered observable wait");
        assert!(!init_task.is_finished());

        fx.engine.set_pressure(3);
        assert_eq!(fx.engine.pressure.timer_spawns(), 1);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 0);

        let _ = post_close_resume_tx.send(());
        tokio::time::timeout(Duration::from_secs(1), shutdown_task)
            .await
            .expect("shutdown finished cleanly after draining admitted host signal tasks")
            .unwrap();
        assert_eq!(fx.engine.pressure.clear_count(), 1);
        assert_eq!(fx.engine.pressure.publish_count(), publishes_after_drain);
        assert_eq!(fx.engine.task_count(), 0);

        tokio::time::timeout(GATE_TIMEOUT, &mut init_task)
            .await
            .expect("waiting init_async unblocked once shutdown finished")
            .unwrap()
            .expect("re-init succeeded after shutdown");
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 0);

        let wait_timer2 = fx.engine.pressure.hooks.timer_waiting.notified();
        tokio::pin!(wait_timer2);
        wait_timer2.as_mut().enable();
        fx.engine.set_pressure(2);
        tokio::time::timeout(GATE_TIMEOUT, wait_timer2)
            .await
            .expect("second hold timer parked in select before shutdown");
        let clears_before = fx.engine.pressure.clear_count();
        let publishes_before = fx.engine.pressure.publish_count();
        fx.engine.shutdown().await;
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
        assert_eq!(fx.engine.pressure.clear_count(), clears_before + 1);
        assert_eq!(fx.engine.pressure.publish_count(), publishes_before + 1);
        assert_eq!(fx.engine.task_count(), 0);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 0);
    }

    fn free_loopback_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_cancel_at_all_three_points_marks_teardown_owed_and_retry_completes() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        let home_dir = fx.dir.path().to_str().unwrap().to_string();

        // Point 1: cancel while actually queued on an occupied Engine::state lock.
        let port1 = free_loopback_port();
        let (blocking1, gate1) = BlockingSource::new(sample(98 * MIB, None));
        let mut receipts = fx.engine.watchdog.subscribe_receipts();
        fx.engine.set_watchdog_source(blocking1);
        fx.setup_yaml(
            &format!("mixed-port: {port1}\nmemory-limit: {}\n", 100 * MIB),
            CoreOptions::default(),
        )
        .await;
        fx.engine.start_listeners().await;
        assert!(std::net::TcpListener::bind(("127.0.0.1", port1)).is_err());
        let (record1, _reg1) = fx.register_conn();
        gate1.wait_entered().await;

        let clears_before1 = fx.engine.pressure.clear_count();
        let publishes_before1 = fx.engine.pressure.publish_count();
        let state_guard = fx.engine.lock_state_for_test().await;
        let sd1 = tokio::spawn({
            let e = fx.engine.clone();
            async move { e.shutdown().await }
        });
        tokio::time::timeout(GATE_TIMEOUT, async {
            while fx.engine.pressure.phase_kind() != PhaseKind::TearingDown
                || fx.engine.watchdog.active_config().is_some()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("shutdown sealed, stopped watchdog, and queued on Engine::state");
        assert!(!sd1.is_finished());
        assert_eq!(fx.engine.pressure.clear_count(), clears_before1 + 1);
        assert_eq!(fx.engine.pressure.publish_count(), publishes_before1 + 1);
        sd1.abort();
        let _ = sd1.await;
        drop(state_guard);

        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TeardownOwed(0));
        gate1.release();
        let receipt1 = tokio::time::timeout(GATE_TIMEOUT, receipts.recv())
            .await
            .expect("revoked sample receipt arrived")
            .expect("channel open");
        assert_eq!(receipt1.outcome, SampleOutcome::Revoked);
        gate1.assert_explicitly_released();
        assert!(!record1.is_closed());
        assert!(matches!(
            fx.engine.init(&home_dir, 0),
            Err(crate::Failure::EngineBusy("teardown_owed"))
        ));
        assert!(matches!(
            fx.engine.init_async(&home_dir, 0).await,
            Err(crate::Failure::TeardownOwed)
        ));

        fx.engine.shutdown().await;
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
        assert_eq!(fx.engine.pressure.clear_count(), clears_before1 + 1);
        assert_eq!(fx.engine.pressure.publish_count(), publishes_before1 + 1);
        assert!(record1.is_closed());
        assert!(!fx.engine.is_initialized());
        assert_eq!(fx.engine.task_count(), 0);
        drop(std::net::TcpListener::bind(("127.0.0.1", port1)).expect("port1 released"));
        fx.engine.init_async(&home_dir, 0).await.unwrap();
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));

        // Point 2: cancel while actually waiting in wait_drained; verify revoked sample, rejected
        // level=3 signal, timer suspended in select!, and single clear/publish.
        let port2 = free_loopback_port();
        let (blocking2, gate2) = BlockingSource::new(sample(98 * MIB, None));
        let mut receipts2 = fx.engine.watchdog.subscribe_receipts();
        fx.engine.set_watchdog_source(blocking2);
        fx.setup_yaml(
            &format!("mixed-port: {port2}\nmemory-limit: {}\n", 100 * MIB),
            CoreOptions::default(),
        )
        .await;
        fx.engine.start_listeners().await;
        let (record2, _reg2) = fx.register_conn();
        gate2.wait_entered().await;

        let (mid_tx, mid_rx) = std::sync::mpsc::channel();
        let (res_tx, res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.pressure.hooks.before_tail_end) = Some((mid_tx, res_rx));
        let timer_waiting = Arc::clone(&fx.engine.pressure.hooks.timer_waiting);
        let wait_timer = timer_waiting.notified();
        tokio::pin!(wait_timer);
        wait_timer.as_mut().enable();
        let timer_exited = Arc::clone(&fx.engine.pressure.hooks.timer_exited);
        let exited = timer_exited.notified();
        tokio::pin!(exited);
        exited.as_mut().enable();

        let sig_engine = fx.engine.clone();
        let sig_thread = std::thread::spawn(move || sig_engine.set_pressure(1));
        assert!(
            tokio::task::spawn_blocking(move || mid_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );
        tokio::time::timeout(GATE_TIMEOUT, wait_timer)
            .await
            .expect("hold timer suspended in select before shutdown");

        let drain_wait = fx.engine.pressure.hooks.drain_waiting.notified();
        tokio::pin!(drain_wait);
        drain_wait.as_mut().enable();
        let sd2 = tokio::spawn({
            let e = fx.engine.clone();
            async move { e.shutdown().await }
        });
        tokio::time::timeout(GATE_TIMEOUT, drain_wait)
            .await
            .expect("shutdown entered wait_drained");
        let clears_before_drain_drop = fx.engine.pressure.clear_count();
        let publishes_before_drain_drop = fx.engine.pressure.publish_count();
        sd2.abort();
        let _ = sd2.await;

        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TeardownOwed(1));
        gate2.release();
        let receipt2 = tokio::time::timeout(GATE_TIMEOUT, receipts2.recv())
            .await
            .expect("point-2 revoked receipt arrived")
            .expect("channel open");
        assert_eq!(receipt2.outcome, SampleOutcome::Revoked);
        gate2.assert_explicitly_released();
        assert!(!record2.is_closed());

        fx.engine.set_pressure(3);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 1);
        assert!(matches!(
            fx.engine.init(&home_dir, 0),
            Err(crate::Failure::EngineBusy("teardown_owed"))
        ));
        assert!(matches!(
            fx.engine.init_async(&home_dir, 0).await,
            Err(crate::Failure::TeardownOwed)
        ));

        let _ = res_tx.send(());
        tokio::task::spawn_blocking(move || sig_thread.join().unwrap())
            .await
            .unwrap();
        tokio::time::timeout(GATE_TIMEOUT, exited)
            .await
            .expect("last in-flight guard drop cancelled hold timer in select");
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TeardownOwed(0));
        assert_eq!(
            fx.engine.pressure.clear_count(),
            clears_before_drain_drop + 1
        );
        assert_eq!(
            fx.engine.pressure.publish_count(),
            publishes_before_drain_drop + 1
        );
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 0);
        assert!(matches!(
            fx.engine.init(&home_dir, 0),
            Err(crate::Failure::EngineBusy("teardown_owed"))
        ));
        assert!(matches!(
            fx.engine.init_async(&home_dir, 0).await,
            Err(crate::Failure::TeardownOwed)
        ));

        fx.engine.shutdown().await;
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
        assert_eq!(
            fx.engine.pressure.clear_count(),
            clears_before_drain_drop + 1
        );
        assert_eq!(
            fx.engine.pressure.publish_count(),
            publishes_before_drain_drop + 1
        );
        assert!(record2.is_closed());
        assert!(!fx.engine.is_initialized());
        drop(std::net::TcpListener::bind(("127.0.0.1", port2)).expect("port2 released"));
        fx.engine.init_async(&home_dir, 0).await.unwrap();

        // Point 3: cancel mid-teardown AFTER mitm.shutdown and listeners.stop_all have already
        // executed, while genuinely blocked on Engine::tun lock.
        let port3 = free_loopback_port();
        let (blocking3, gate3) = BlockingSource::new(sample(98 * MIB, None));
        let mut receipts3 = fx.engine.watchdog.subscribe_receipts();
        fx.engine.set_watchdog_source(blocking3);
        fx.setup_yaml(
            &format!("mixed-port: {port3}\nmemory-limit: {}\n", 100 * MIB),
            CoreOptions::default(),
        )
        .await;
        fx.engine.start_listeners().await;
        assert!(std::net::TcpListener::bind(("127.0.0.1", port3)).is_err());
        let (record3, _reg3) = fx.register_conn();
        gate3.wait_entered().await;

        let clears_before3 = fx.engine.pressure.clear_count();
        let publishes_before3 = fx.engine.pressure.publish_count();
        fx.engine
            .test_hooks
            .reached_tun_lock
            .store(false, Ordering::SeqCst);
        let tun_guard = fx.engine.lock_tun_for_test().await;
        let mut sd3 = Box::pin(fx.engine.shutdown());
        let deadline = tokio::time::Instant::now() + GATE_TIMEOUT;
        let mut reached_tun = false;
        while tokio::time::Instant::now() < deadline {
            let polled = poll_once(&mut sd3).await;
            assert!(
                polled.is_pending(),
                "sd3 must stay Pending while Engine.tun lock is held"
            );
            if fx.engine.test_hooks.reached_tun_lock.load(Ordering::SeqCst) {
                reached_tun = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            reached_tun,
            "sd3 must finish listeners.stop_all() and suspend directly on Engine.tun.lock()"
        );
        let rebound = std::net::TcpListener::bind(("127.0.0.1", port3))
            .expect("listeners.stop_all() must have released port3 before Engine.tun.lock()");
        drop(rebound);
        assert!(fx.engine.is_initialized());
        assert!(!record3.is_closed());
        assert_eq!(fx.engine.pressure.clear_count(), clears_before3 + 1);
        assert_eq!(fx.engine.pressure.publish_count(), publishes_before3 + 1);
        drop(sd3);
        drop(tun_guard);

        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TeardownOwed(0));
        gate3.release();
        let receipt3 = tokio::time::timeout(GATE_TIMEOUT, receipts3.recv())
            .await
            .expect("point-3 revoked receipt arrived")
            .expect("channel open");
        assert_eq!(receipt3.outcome, SampleOutcome::Revoked);
        gate3.assert_explicitly_released();
        assert!(!record3.is_closed());
        assert!(matches!(
            fx.engine.init(&home_dir, 0),
            Err(crate::Failure::EngineBusy("teardown_owed"))
        ));
        assert!(matches!(
            fx.engine.init_async(&home_dir, 0).await,
            Err(crate::Failure::TeardownOwed)
        ));

        fx.engine.shutdown().await;
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
        assert_eq!(fx.engine.pressure.clear_count(), clears_before3 + 1);
        assert_eq!(fx.engine.pressure.publish_count(), publishes_before3 + 1);
        assert!(record3.is_closed());
        assert!(!fx.engine.is_initialized());
        fx.engine.init_async(&home_dir, 0).await.unwrap();
        fx.engine.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn watchdog_seal_configure_and_initializing_interleavings() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        let home_dir = fx.dir.path().to_str().unwrap().to_string();

        // Interleaving 1: sampler passed generation check, pauses before enter_action; shutdown
        // seals meanwhile; released sampler gets Revoked and cannot close active connection.
        let critical = CountingSource::new(false, sample(98 * MIB, None));
        let mut receipts = fx.engine.watchdog.subscribe_receipts();
        fx.engine.set_watchdog_source(critical);
        let (auth_tx, auth_rx) = std::sync::mpsc::channel();
        let (auth_res_tx, auth_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.watchdog.hooks.pause_after_auth) = Some((auth_tx, auth_res_rx));
        fx.setup_yaml(
            &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
            CoreOptions::default(),
        )
        .await;
        fx.engine.start_listeners().await;
        let (record, _reg) = fx.register_conn();

        assert!(
            tokio::task::spawn_blocking(move || auth_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap(),
            "sampler passed generation check and paused before enter_action"
        );
        let state_guard = fx.engine.lock_state_for_test().await;
        let sd1 = tokio::spawn({
            let e = fx.engine.clone();
            async move { e.shutdown().await }
        });
        wait_for_phase(
            &fx.engine.pressure,
            PhaseKind::TearingDown,
            "shutdown sealed phase while sampler held authority",
        )
        .await;

        let _ = auth_res_tx.send(());
        let receipt = tokio::time::timeout(GATE_TIMEOUT, receipts.recv())
            .await
            .expect("post-auth sampler receipt arrived")
            .expect("channel open");
        assert_eq!(receipt.outcome, SampleOutcome::Revoked);
        assert!(
            !record.is_closed(),
            "sampler past generation check must not close connections after seal"
        );
        drop(state_guard);
        tokio::time::timeout(GATE_TIMEOUT, sd1)
            .await
            .unwrap()
            .unwrap();
        assert!(record.is_closed());
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);

        // Interleaving 2: update holds Engine.state and pauses right before watchdog.configure
        // acquires slot; shutdown seals the arbiter, completes watchdog.stop(), and queues on
        // Engine.state; configure must then refuse to start an orphan watchdog task.
        fx.engine.init_async(&home_dir, 0).await.unwrap();
        let quiet = CountingSource::new(false, sample(20 * MIB, None));
        fx.engine.set_watchdog_source(quiet.clone());
        fx.setup_yaml("mixed-port: 0\n", CoreOptions::default())
            .await;
        fx.engine.start_listeners().await;

        let gen_before_sd2 = fx.engine.watchdog.current_generation();
        let epoch_before_sd2 = fx.engine.watchdog.slot_epoch();
        let (cfg_tx, cfg_rx) = std::sync::mpsc::channel();
        let (cfg_res_tx, cfg_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.watchdog.hooks.pause_before_configure_enter) = Some((cfg_tx, cfg_res_rx));
        let upd = tokio::spawn({
            let e = fx.engine.clone();
            async move {
                e.update(UpdateRequest {
                    options: Some(CoreOptions {
                        memory_limit: Some(100 * MIB),
                        ..Default::default()
                    }),
                    ..Default::default()
                })
                .await
            }
        });
        assert!(
            tokio::task::spawn_blocking(move || cfg_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap(),
            "configure paused holding Engine.state before acquiring watchdog slot"
        );
        let sd2 = tokio::spawn({
            let e = fx.engine.clone();
            async move { e.shutdown().await }
        });
        tokio::time::timeout(GATE_TIMEOUT, async {
            while fx.engine.pressure.phase_kind() != PhaseKind::TearingDown
                || fx.engine.watchdog.slot_epoch() <= epoch_before_sd2
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect(
            "shutdown sealed phase and finished watchdog.stop() while update held Engine.state",
        );
        assert_eq!(fx.engine.watchdog.current_generation(), gen_before_sd2);
        let _ = cfg_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, upd)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        tokio::time::timeout(GATE_TIMEOUT, sd2)
            .await
            .unwrap()
            .unwrap();
        assert!(
            fx.engine.watchdog_config().is_none(),
            "configure after shutdown seal and watchdog.stop() must not spawn an orphan watchdog"
        );
        assert_eq!(fx.engine.task_count(), 0);
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);

        // Bare init_async BEFORE touching watchdog source or setup_yaml must NOT resurrect the
        // rejected post-seal 100 MiB configuration.
        let quiet_samples_before_reinit = quiet.samples.load(Ordering::SeqCst);
        fx.engine.init_async(&home_dir, 0).await.unwrap();
        assert!(
            fx.engine.watchdog_config().is_none(),
            "bare init_async after shutdown must not resurrect a rejected post-seal configure"
        );
        assert_eq!(
            fx.engine.task_count(),
            0,
            "bare init_async after shutdown must not spawn any watchdog sampler task"
        );
        assert_eq!(
            quiet.samples.load(Ordering::SeqCst),
            quiet_samples_before_reinit
        );

        // Interleaving 3: configure during Initializing defers without premature revoke;
        // finish_init commits back to Open and applies the deferred config under permit.
        let live_src = CountingSource::new(false, sample(20 * MIB, None));
        fx.engine.set_watchdog_source(live_src.clone());
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_limit: Some(100 * MIB),
                ..Default::default()
            },
        )
        .await;
        fx.engine.start_listeners().await;
        assert_eq!(
            fx.engine.watchdog_config().map(|c| c.memory_limit),
            Some(100 * MIB)
        );
        let gen_before_reinit = fx.engine.watchdog.current_generation();

        let (mid_tx, mid_rx) = std::sync::mpsc::channel();
        let (mid_res_tx, mid_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.test_hooks.mid_init) = Some((mid_tx, mid_res_rx));
        let reinit = tokio::spawn({
            let e = fx.engine.clone();
            let h = home_dir.clone();
            async move { e.init_async(&h, 7).await }
        });
        assert!(
            tokio::task::spawn_blocking(move || mid_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );
        assert_eq!(
            fx.engine.pressure.phase_kind(),
            PhaseKind::Initializing(0, InitRollback::Open)
        );
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(120 * MIB),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(
            fx.engine.watchdog_config().map(|c| c.memory_limit),
            Some(100 * MIB),
            "configure during Initializing must defer rather than revoke prematurely"
        );
        assert_eq!(fx.engine.watchdog.current_generation(), gen_before_reinit);
        let samples_before_resync = live_src.samples.load(Ordering::SeqCst);
        let _ = mid_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, reinit)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            fx.engine.watchdog_config().map(|c| c.memory_limit),
            Some(120 * MIB),
            "finish_init must resync deferred watchdog config once back in Open"
        );
        assert!(fx.engine.watchdog.current_generation() > gen_before_reinit);
        tokio::time::timeout(GATE_TIMEOUT, async {
            while live_src.samples.load(Ordering::SeqCst) <= samples_before_resync {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("resynced watchdog resumed sampling after init commit");

        // Interleaving 4a: both `enabled == false` and enabled-with-no-runnable-policy take permit.
        for (label, disable_opts) in [
            (
                "disabled",
                CoreOptions {
                    memory_limit: Some(0),
                    ..Default::default()
                },
            ),
            (
                "enabled_policy_none",
                CoreOptions {
                    memory_watchdog: Some(true),
                    memory_limit: Some(0),
                    ..Default::default()
                },
            ),
        ] {
            fx.engine
                .update(UpdateRequest {
                    options: Some(CoreOptions {
                        memory_limit: Some(120 * MIB),
                        ..Default::default()
                    }),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert_eq!(
                fx.engine.watchdog_config().map(|c| c.memory_limit),
                Some(120 * MIB),
                "{label}: active before disable"
            );
            let (dis_tx, dis_rx) = std::sync::mpsc::channel();
            let (dis_res_tx, dis_res_rx) = std::sync::mpsc::channel();
            *lock(&fx.engine.watchdog.hooks.pause_configure_with_permit) =
                Some((dis_tx, dis_res_rx));
            let disable_upd = tokio::spawn({
                let e = fx.engine.clone();
                async move {
                    e.update(UpdateRequest {
                        options: Some(disable_opts),
                        ..Default::default()
                    })
                    .await
                }
            });
            assert!(
                tokio::task::spawn_blocking(move || dis_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                    .await
                    .unwrap(),
                "{label}: disable configure paused inside slot while holding action permit"
            );
            assert_eq!(
                fx.engine.pressure.phase_kind(),
                PhaseKind::Open(1),
                "{label}"
            );
            let _ = dis_res_tx.send(());
            tokio::time::timeout(GATE_TIMEOUT, disable_upd)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert!(fx.engine.watchdog_config().is_none(), "{label}");
        }

        // Interleaving 4b: permit stays held through the single real commit boundary.
        let (perm_tx, perm_rx) = std::sync::mpsc::channel();
        let (perm_res_tx, perm_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.watchdog.hooks.pause_configure_with_permit) = Some((perm_tx, perm_res_rx));
        let commit_observations = Arc::new(Mutex::new(Vec::new()));
        {
            let obs = commit_observations.clone();
            let pressure = fx.engine.pressure.clone();
            *lock(&fx.engine.watchdog.hooks.on_commit_boundary) = Some(Arc::new(move || {
                lock(&obs).push((pressure.phase_kind(), pressure.clear_count()));
            }));
        }
        let enable_upd = tokio::spawn({
            let e = fx.engine.clone();
            async move {
                e.update(UpdateRequest {
                    options: Some(CoreOptions {
                        memory_limit: Some(110 * MIB),
                        ..Default::default()
                    }),
                    ..Default::default()
                })
                .await
            }
        });
        assert!(
            tokio::task::spawn_blocking(move || perm_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap(),
            "enable configure paused inside slot while holding action permit before commit"
        );
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(1));
        let clears_before4 = fx.engine.pressure.clear_count();
        let publishes_before4 = fx.engine.pressure.publish_count();
        let sd4 = tokio::spawn({
            let e = fx.engine.clone();
            async move { e.shutdown().await }
        });
        wait_for_phase(
            &fx.engine.pressure,
            PhaseKind::Draining(1),
            "shutdown saw in-flight configure permit and entered Draining(1)",
        )
        .await;
        assert_eq!(
            fx.engine.pressure.clear_count(),
            clears_before4,
            "pressure clear must wait while configure holds its action permit"
        );
        assert_eq!(fx.engine.pressure.publish_count(), publishes_before4);

        let _ = perm_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, enable_upd)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        tokio::time::timeout(GATE_TIMEOUT, sd4)
            .await
            .unwrap()
            .unwrap();
        *lock(&fx.engine.watchdog.hooks.on_commit_boundary) = None;
        assert_eq!(
            *lock(&commit_observations),
            vec![(PhaseKind::Draining(1), clears_before4)],
            "action permit must stay held through the single real commit boundary before draining"
        );
        assert_eq!(fx.engine.pressure.clear_count(), clears_before4 + 1);
        assert_eq!(fx.engine.pressure.publish_count(), publishes_before4 + 1);
        assert!(fx.engine.watchdog_config().is_none());
        assert_eq!(fx.engine.task_count(), 0);
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bare_reinit_preserves_running_watchdog_generation_wake_and_clean_stop() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        let home_dir = fx.dir.path().to_str().unwrap().to_string();
        let src = CountingSource::new(false, sample(20 * MIB, None));
        let mut receipts = fx.engine.watchdog.subscribe_receipts();
        fx.engine.set_watchdog_source(src.clone());
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_limit: Some(100 * MIB),
                ..Default::default()
            },
        )
        .await;
        fx.engine.start_listeners().await;

        let gen0 = fx.engine.watchdog.current_generation();
        let first = tokio::time::timeout(GATE_TIMEOUT, receipts.recv())
            .await
            .expect("initial watchdog sample ran")
            .unwrap();
        assert_eq!(first.generation, gen0);
        assert_eq!(first.outcome, SampleOutcome::Applied { triggered: false });

        // Bare init and init_async must preserve the running watchdog generation and handles.
        fx.engine.init(&home_dir, 0).unwrap();
        fx.engine.init_async(&home_dir, 0).await.unwrap();
        assert_eq!(
            fx.engine.watchdog_config().map(|c| c.memory_limit),
            Some(100 * MIB),
            "bare re-init must keep running watchdog config intact"
        );
        assert_eq!(
            fx.engine.watchdog.current_generation(),
            gen0,
            "bare re-init must preserve the exact running generation"
        );

        // Host pressure (level 2) wakes gen0; after short host hold expires, gen0 holds Warning.
        fx.engine.set_pressure_hold(Duration::from_millis(30));
        while receipts.try_recv().is_ok() {}
        *lock(&src.current) = sample(92 * MIB, None);
        fx.engine.set_pressure(2);
        tokio::time::timeout(GATE_TIMEOUT, async {
            loop {
                let r = receipts.recv().await.unwrap();
                if r.generation == gen0
                    && matches!(r.outcome, SampleOutcome::Applied { triggered: false })
                {
                    break;
                }
            }
        })
        .await
        .expect("same running watchdog generation woke on host pressure");
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Warning,
            "running watchdog generation must hold Warning pressure after host hold expires"
        );

        // Disabling the watchdog must cancel the running loop immediately and clear Warning.
        let exited = fx.engine.watchdog.exited_notify();
        let wait_exit = exited.notified();
        tokio::pin!(wait_exit);
        wait_exit.as_mut().enable();
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(0),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        tokio::time::timeout(GATE_TIMEOUT, wait_exit)
            .await
            .expect("disabling running watchdog cancelled loop immediately");
        assert!(fx.engine.watchdog_config().is_none());
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None,
            "disabling active watchdog must clear published Warning pressure"
        );
        fx.engine.shutdown().await;
        assert_eq!(fx.engine.task_count(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn deferred_disable_and_policy_none_during_reinit_clear_active_watchdog_pressure() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        for (label, disable_opts) in [
            (
                "disabled",
                CoreOptions {
                    memory_limit: Some(0),
                    ..Default::default()
                },
            ),
            (
                "enabled_policy_none",
                CoreOptions {
                    memory_watchdog: Some(true),
                    memory_limit: Some(0),
                    ..Default::default()
                },
            ),
        ] {
            let fx = EngineFixture::new();
            let home_dir = fx.dir.path().to_str().unwrap().to_string();
            let src = CountingSource::new(false, sample(92 * MIB, None));
            let mut receipts = fx.engine.watchdog.subscribe_receipts();
            fx.engine.set_watchdog_source(src);
            fx.setup_yaml(
                "mixed-port: 0\n",
                CoreOptions {
                    memory_limit: Some(100 * MIB),
                    ..Default::default()
                },
            )
            .await;
            fx.engine.start_listeners().await;

            // Wait for the running sampler to publish Warning pressure into the arbiter.
            tokio::time::timeout(GATE_TIMEOUT, async {
                loop {
                    let r = receipts.recv().await.unwrap();
                    if matches!(r.outcome, SampleOutcome::Applied { triggered: false })
                        && concord_common::pressure::memory_pressure() == MemoryPressure::Warning
                    {
                        break;
                    }
                }
            })
            .await
            .expect("active watchdog armed Warning before re-init");
            let gen0 = fx.engine.watchdog.current_generation();

            let (mid_tx, mid_rx) = std::sync::mpsc::channel();
            let (mid_res_tx, mid_res_rx) = std::sync::mpsc::channel();
            *lock(&fx.engine.test_hooks.mid_init) = Some((mid_tx, mid_res_rx));
            let reinit = tokio::spawn({
                let e = fx.engine.clone();
                let h = home_dir.clone();
                async move { e.init_async(&h, 7).await }
            });
            assert!(
                tokio::task::spawn_blocking(move || mid_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                    .await
                    .unwrap(),
                "{label}: reinit paused mid-init"
            );
            assert_eq!(
                fx.engine.pressure.phase_kind(),
                PhaseKind::Initializing(0, InitRollback::Open),
                "{label}"
            );

            // Configure disable / enabled-with-no-runnable-policy during Initializing: must record
            // intent without premature revocation.
            fx.engine
                .update(UpdateRequest {
                    options: Some(disable_opts),
                    ..Default::default()
                })
                .await
                .unwrap();
            assert_eq!(
                fx.engine.watchdog.current_generation(),
                gen0,
                "{label}: deferred disable must not revoke before leaving Initializing"
            );

            let commit_phases = Arc::new(Mutex::new(Vec::new()));
            {
                let obs = commit_phases.clone();
                let pressure = fx.engine.pressure.clone();
                *lock(&fx.engine.watchdog.hooks.on_commit_boundary) = Some(Arc::new(move || {
                    lock(&obs).push(pressure.phase_kind());
                }));
            }
            let exited = fx.engine.watchdog.exited_notify();
            let wait_exit = exited.notified();
            tokio::pin!(wait_exit);
            wait_exit.as_mut().enable();

            let _ = mid_res_tx.send(());
            tokio::time::timeout(GATE_TIMEOUT, reinit)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            *lock(&fx.engine.watchdog.hooks.on_commit_boundary) = None;

            tokio::time::timeout(GATE_TIMEOUT, wait_exit)
                .await
                .expect("deferred disable cancelled running watchdog on commit");
            assert_eq!(
                *lock(&commit_phases),
                vec![PhaseKind::Open(1)],
                "{label}: deferred disable must commit exactly once under permit after returning to Open"
            );
            assert!(fx.engine.watchdog_config().is_none(), "{label}");
            assert_eq!(
                concord_common::pressure::memory_pressure(),
                MemoryPressure::None,
                "{label}: stale Warning pressure must be cleared by the permitted commit in Open"
            );
            fx.engine.shutdown().await;
            assert_eq!(fx.engine.task_count(), 0, "{label}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reinit_a_b_a_keeps_running_a_and_never_starts_b() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        let home_dir = fx.dir.path().to_str().unwrap().to_string();
        let src = CountingSource::new(false, sample(20 * MIB, None));
        let mut receipts = fx.engine.watchdog.subscribe_receipts();
        fx.engine.set_watchdog_source(src.clone());
        fx.setup_yaml("mixed-port: 0\n", CoreOptions::default())
            .await;
        fx.engine.start_listeners().await;

        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(100 * MIB),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(
            fx.engine.watchdog_config().map(|c| c.memory_limit),
            Some(100 * MIB)
        );
        let gen_a = fx.engine.watchdog.current_generation();

        let commit_count = Arc::new(AtomicUsize::new(0));
        {
            let count = commit_count.clone();
            *lock(&fx.engine.watchdog.hooks.on_commit_boundary) = Some(Arc::new(move || {
                count.fetch_add(1, Ordering::SeqCst);
            }));
        }

        let (mid_tx, mid_rx) = std::sync::mpsc::channel();
        let (mid_res_tx, mid_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.test_hooks.mid_init) = Some((mid_tx, mid_res_rx));
        let reinit = tokio::spawn({
            let e = fx.engine.clone();
            let h = home_dir.clone();
            async move { e.init_async(&h, 7).await }
        });
        assert!(
            tokio::task::spawn_blocking(move || mid_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );
        assert_eq!(
            fx.engine.pressure.phase_kind(),
            PhaseKind::Initializing(0, InitRollback::Open)
        );

        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(150 * MIB),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(
            fx.engine.watchdog_config().map(|c| c.memory_limit),
            Some(100 * MIB)
        );
        assert_eq!(fx.engine.watchdog.current_generation(), gen_a);

        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(100 * MIB),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(
            fx.engine.watchdog_config().map(|c| c.memory_limit),
            Some(100 * MIB)
        );
        assert_eq!(fx.engine.watchdog.current_generation(), gen_a);

        let _ = mid_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, reinit)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        *lock(&fx.engine.watchdog.hooks.on_commit_boundary) = None;

        assert_eq!(
            fx.engine.watchdog_config().map(|c| c.memory_limit),
            Some(100 * MIB),
            "returning to Open after A -> B -> A must keep A active"
        );
        assert_eq!(
            fx.engine.watchdog.current_generation(),
            gen_a,
            "B must never start and A must continue on the same generation"
        );
        assert_eq!(
            commit_count.load(Ordering::SeqCst),
            0,
            "no stale B commit may execute"
        );

        fx.engine.set_pressure(2);
        let receipt = tokio::time::timeout(GATE_TIMEOUT, receipts.recv())
            .await
            .expect("original A sampler remains responsive after returning to Open")
            .unwrap();
        assert_eq!(receipt.generation, gen_a);
        fx.engine.shutdown().await;
        assert_eq!(fx.engine.task_count(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn permitted_deferred_disable_clears_warning_across_overlapping_second_reinit() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        let home_dir = fx.dir.path().to_str().unwrap().to_string();
        let src = CountingSource::new(false, sample(92 * MIB, None));
        let mut receipts = fx.engine.watchdog.subscribe_receipts();
        fx.engine.set_watchdog_source(src.clone());
        fx.engine.set_pressure_hold(Duration::from_millis(20));
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_limit: Some(100 * MIB),
                ..Default::default()
            },
        )
        .await;
        fx.engine.start_listeners().await;

        fx.engine.set_pressure(2);
        tokio::time::timeout(GATE_TIMEOUT, async {
            loop {
                let r = receipts.recv().await.expect("receipt channel open");
                if matches!(r.outcome, SampleOutcome::Applied { .. })
                    && concord_common::pressure::memory_pressure() == MemoryPressure::Warning
                {
                    break;
                }
            }
        })
        .await
        .expect("active watchdog armed Warning before re-init #1");
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Warning,
            "Warning is held by watchdog after short host hold expires"
        );

        let (mid1_tx, mid1_rx) = std::sync::mpsc::channel();
        let (mid1_res_tx, mid1_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.test_hooks.mid_init) = Some((mid1_tx, mid1_res_rx));
        let reinit1 = tokio::spawn({
            let e = fx.engine.clone();
            let h = home_dir.clone();
            async move { e.init_async(&h, 7).await }
        });
        assert!(
            tokio::task::spawn_blocking(move || mid1_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );
        assert_eq!(
            fx.engine.pressure.phase_kind(),
            PhaseKind::Initializing(0, InitRollback::Open)
        );

        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(0),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(
            fx.engine.watchdog_config().map(|c| c.memory_limit),
            Some(100 * MIB)
        );

        let (perm_tx, perm_rx) = std::sync::mpsc::channel();
        let (perm_res_tx, perm_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.watchdog.hooks.pause_configure_with_permit) = Some((perm_tx, perm_res_rx));

        let _ = mid1_res_tx.send(());
        assert!(
            tokio::task::spawn_blocking(move || perm_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap(),
            "resync acquired ActionGuard and paused before commit"
        );
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(1));

        let (mid2_tx, mid2_rx) = std::sync::mpsc::channel();
        let (mid2_res_tx, mid2_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.test_hooks.mid_init) = Some((mid2_tx, mid2_res_rx));
        let reinit2 = tokio::spawn({
            let e = fx.engine.clone();
            let h = home_dir.clone();
            async move { e.init_async(&h, 7).await }
        });
        assert!(
            tokio::task::spawn_blocking(move || mid2_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap(),
            "second production re-init entered Initializing(1, Open) while resync held ActionGuard"
        );
        assert_eq!(
            fx.engine.pressure.phase_kind(),
            PhaseKind::Initializing(1, InitRollback::Open)
        );

        let exited = fx.engine.watchdog.exited_notify();
        let wait_exit = exited.notified();
        tokio::pin!(wait_exit);
        wait_exit.as_mut().enable();

        let _ = perm_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, reinit1)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let _ = mid2_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, reinit2)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        tokio::time::timeout(GATE_TIMEOUT, wait_exit)
            .await
            .expect("revoked watchdog sampler exited after permitted disable");
        assert!(fx.engine.watchdog_config().is_none());
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None,
            "permitted disable commit must clear Warning even when overlapped by a second re-init"
        );
        fx.engine.shutdown().await;
        assert_eq!(fx.engine.task_count(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_receipt_binds_lifecycle_and_rejects_stale_or_premature_end() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        let home_dir = fx.dir.path().to_str().unwrap().to_string();
        fx.setup_yaml("mixed-port: 0\n", CoreOptions::default())
            .await;

        // 1. Late-waking Cancelled waiter: A cancelled, B takes over and finishes, new init opens
        //    Open(0); C wakes late from A's Cancelled receipt and must NOT shut down the new engine.
        let (a_tx, a_rx) = tokio::sync::oneshot::channel();
        let (_a_res_tx, a_res_rx) = tokio::sync::oneshot::channel();
        *lock(&fx.engine.test_hooks.after_pressure_clear) = Some((a_tx, a_res_rx));
        let owner_a = tokio::spawn({
            let e = fx.engine.clone();
            async move { e.shutdown().await }
        });
        tokio::time::timeout(GATE_TIMEOUT, a_rx)
            .await
            .unwrap()
            .unwrap();

        let (c_wait_tx, c_wait_rx) = tokio::sync::oneshot::channel();
        let (c_res_tx, c_res_rx) = tokio::sync::oneshot::channel();
        *lock(&fx.engine.pressure.hooks.after_receipt_wait) = Some((c_wait_tx, c_res_rx));
        let joined_c = fx.engine.pressure.hooks.shutdown_joined.notified();
        tokio::pin!(joined_c);
        joined_c.as_mut().enable();
        let waiter_c = tokio::spawn({
            let e = fx.engine.clone();
            async move { e.shutdown().await }
        });
        tokio::time::timeout(GATE_TIMEOUT, joined_c)
            .await
            .expect("C joined A's receipt");

        owner_a.abort();
        let _ = owner_a.await;
        tokio::time::timeout(GATE_TIMEOUT, c_wait_rx)
            .await
            .expect("C observed Cancelled and paused before takeover")
            .unwrap();
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TeardownOwed(0));
        let epoch_a = fx.engine.pressure.current_epoch().unwrap();

        // B completes teardown, re-initializes, and a NEXT lifecycle shutdown ALSO cancels into
        // TeardownOwed with a DIFFERENT epoch while C is still paused. Releasing old C must not
        // touch the newer TeardownOwed phase, epoch, pressure, or teardown count.
        fx.engine.shutdown().await;
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
        fx.engine.init_async(&home_dir, 9).await.unwrap();
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));

        let (next_tx, next_rx) = tokio::sync::oneshot::channel();
        let (_next_res_tx, next_res_rx) = tokio::sync::oneshot::channel();
        *lock(&fx.engine.test_hooks.after_pressure_clear) = Some((next_tx, next_res_rx));
        let owner_next = tokio::spawn({
            let e = fx.engine.clone();
            async move { e.shutdown().await }
        });
        tokio::time::timeout(GATE_TIMEOUT, next_rx)
            .await
            .unwrap()
            .unwrap();
        owner_next.abort();
        let _ = owner_next.await;
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TeardownOwed(0));
        let epoch_next = fx.engine.pressure.current_epoch().unwrap();
        assert_ne!(epoch_next, epoch_a);
        let clears_before_c = fx.engine.pressure.clear_count();
        let publishes_before_c = fx.engine.pressure.publish_count();
        let teardowns_before_c = fx.engine.test_hooks.teardown_count.load(Ordering::SeqCst);

        let _ = c_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, waiter_c)
            .await
            .expect("late-waking C returned cleanly")
            .unwrap();
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TeardownOwed(0));
        assert_eq!(fx.engine.pressure.current_epoch(), Some(epoch_next));
        assert_eq!(fx.engine.pressure.clear_count(), clears_before_c);
        assert_eq!(fx.engine.pressure.publish_count(), publishes_before_c);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        assert_eq!(
            fx.engine.test_hooks.teardown_count.load(Ordering::SeqCst),
            teardowns_before_c
        );

        // A legitimate fresh shutdown still takes over the newer TeardownOwed and finishes cleanly.
        fx.engine.shutdown().await;
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
        fx.engine.init_async(&home_dir, 9).await.unwrap();
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));

        // 2. Late-waking Completed waiter after re-init returns without touching new Open(0).
        let (a2_tx, a2_rx) = tokio::sync::oneshot::channel();
        let (a2_res_tx, a2_res_rx) = tokio::sync::oneshot::channel();
        *lock(&fx.engine.test_hooks.after_pressure_clear) = Some((a2_tx, a2_res_rx));
        let owner_a2 = tokio::spawn({
            let e = fx.engine.clone();
            async move { e.shutdown().await }
        });
        tokio::time::timeout(GATE_TIMEOUT, a2_rx)
            .await
            .unwrap()
            .unwrap();
        let (c2_wait_tx, c2_wait_rx) = tokio::sync::oneshot::channel();
        let (c2_res_tx, c2_res_rx) = tokio::sync::oneshot::channel();
        *lock(&fx.engine.pressure.hooks.after_receipt_wait) = Some((c2_wait_tx, c2_res_rx));
        let joined_c2 = fx.engine.pressure.hooks.shutdown_joined.notified();
        tokio::pin!(joined_c2);
        joined_c2.as_mut().enable();
        let waiter_c2 = tokio::spawn({
            let e = fx.engine.clone();
            async move { e.shutdown().await }
        });
        tokio::time::timeout(GATE_TIMEOUT, joined_c2).await.unwrap();
        let _ = a2_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, owner_a2)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(GATE_TIMEOUT, c2_wait_rx)
            .await
            .expect("C2 observed Completed and paused")
            .unwrap();

        fx.engine.init_async(&home_dir, 10).await.unwrap();
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));
        let _ = c2_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, waiter_c2)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));
        assert!(fx.engine.is_initialized());

        // 3. Stale-epoch end_shutdown and premature Draining + Completed are rejected in release
        //    and leave the active receipt InProgress until the legitimate guard finishes.
        let hold = Duration::from_secs(60);
        let (g, _) = fx.engine.pressure.admit_host_signal(2, hold).unwrap();
        let sg = fx.engine.pressure.begin_shutdown().await.unwrap();
        let epoch = fx.engine.pressure.current_epoch().unwrap();
        let (sub_epoch, active_rx) = fx.engine.pressure.subscribe_active_receipt().unwrap();
        assert_eq!(sub_epoch, epoch);
        let joined_waiter = fx.engine.pressure.hooks.shutdown_joined.notified();
        tokio::pin!(joined_waiter);
        joined_waiter.as_mut().enable();
        let active_waiter = tokio::spawn({
            let p = Arc::clone(&fx.engine.pressure);
            async move { p.begin_shutdown().await.is_some() }
        });
        tokio::time::timeout(GATE_TIMEOUT, joined_waiter)
            .await
            .expect("active waiter joined receipt");
        let clears_draining = fx.engine.pressure.clear_count();
        let publishes_draining = fx.engine.pressure.publish_count();

        fx.engine
            .pressure
            .end_shutdown_for_test(epoch, ShutdownEnd::Completed);
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Draining(1));
        assert_eq!(*active_rx.borrow(), ShutdownStatus::InProgress);
        assert!(!active_waiter.is_finished());
        assert_eq!(fx.engine.pressure.clear_count(), clears_draining);
        assert_eq!(fx.engine.pressure.publish_count(), publishes_draining);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Warning
        );

        fx.engine
            .pressure
            .end_shutdown_for_test(epoch + 1, ShutdownEnd::Cancelled);
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Draining(1));
        assert_eq!(*active_rx.borrow(), ShutdownStatus::InProgress);
        assert!(!active_waiter.is_finished());

        drop(g);
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TearingDown);
        assert_eq!(fx.engine.pressure.clear_count(), clears_draining + 1);
        fx.engine
            .pressure
            .end_shutdown_for_test(epoch.saturating_sub(1), ShutdownEnd::Completed);
        fx.engine
            .pressure
            .end_shutdown_for_test(epoch.saturating_sub(1), ShutdownEnd::Cancelled);
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::TearingDown);
        assert_eq!(*active_rx.borrow(), ShutdownStatus::InProgress);
        assert!(!active_waiter.is_finished());
        assert_eq!(fx.engine.pressure.clear_count(), clears_draining + 1);

        sg.finish();
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
        assert_eq!(*active_rx.borrow(), ShutdownStatus::Completed);
        assert!(
            !tokio::time::timeout(GATE_TIMEOUT, active_waiter)
                .await
                .expect("legitimate finish unblocked active receipt waiter")
                .unwrap()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn engine_drop_with_active_watchdog_publishes_clear_once() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;

        // Case A: Open(0) drop with an active watchdog deterministically idle between samples.
        let fx = EngineFixture::new();
        let (source, gate2) = BlockingSource::block_on_second(sample(92 * MIB, None));
        let mut receipts = fx.engine.watchdog.subscribe_receipts();
        fx.engine.set_watchdog_source(source);
        fx.setup_yaml(
            &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
            CoreOptions::default(),
        )
        .await;
        fx.engine.start_listeners().await;
        let r1 = tokio::time::timeout(GATE_TIMEOUT, receipts.recv())
            .await
            .expect("first watchdog sample completed")
            .expect("channel open");
        assert_eq!(r1.outcome, SampleOutcome::Applied { triggered: false });
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Warning
        );
        gate2.wait_entered().await;
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));

        let pressure = Arc::clone(&fx.engine.pressure);
        let clears_before = pressure.clear_count();
        let publishes_before = pressure.publish_count();
        drop(fx);

        assert_eq!(pressure.phase_kind(), PhaseKind::Closed);
        assert_eq!(pressure.clear_count(), clears_before + 1);
        assert_eq!(pressure.publish_count(), publishes_before + 1);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        gate2.release();
        let r2 = tokio::time::timeout(GATE_TIMEOUT, receipts.recv())
            .await
            .expect("second sample revoked after Engine::drop")
            .expect("channel open");
        assert_eq!(r2.outcome, SampleOutcome::Revoked);
        gate2.assert_explicitly_released();

        // Case B: Open(1) drop while sampler holds a live ActionGuard transitions to
        // TeardownOwed(1) without premature clear, and dropping the last permit clears once.
        let fx2 = EngineFixture::new();
        let (src2, gate_b) = BlockingSource::new(sample(92 * MIB, None));
        fx2.engine.set_watchdog_source(src2);
        let (perm_tx, perm_rx) = std::sync::mpsc::channel();
        let (perm_res_tx, perm_res_rx) = std::sync::mpsc::channel();
        *lock(&fx2.engine.watchdog.hooks.pause_after_action_permit) = Some((perm_tx, perm_res_rx));
        fx2.setup_yaml(
            &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
            CoreOptions::default(),
        )
        .await;
        fx2.engine.start_listeners().await;
        gate_b.wait_entered().await;
        gate_b.release();
        assert!(
            tokio::task::spawn_blocking(move || perm_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap(),
            "sampler paused while holding live ActionGuard"
        );
        let pressure2 = Arc::clone(&fx2.engine.pressure);
        assert_eq!(Arc::strong_count(&fx2.engine), 1);
        assert_eq!(pressure2.phase_kind(), PhaseKind::Open(1));
        let clears2 = pressure2.clear_count();
        let publishes2 = pressure2.publish_count();
        // Run Engine::drop on an OS thread because watchdog.stop() serializes behind the sampler's
        // authority lock while close_on_drop() runs first and transitions Open(1) -> TeardownOwed(1).
        let drop_thread = std::thread::spawn(move || drop(fx2));
        wait_for_phase(
            &pressure2,
            PhaseKind::TeardownOwed(1),
            "Engine::drop did not transition Open(1) -> TeardownOwed(1)",
        )
        .await;
        assert_eq!(pressure2.clear_count(), clears2);
        assert_eq!(pressure2.publish_count(), publishes2);

        let _ = perm_res_tx.send(());
        tokio::time::timeout(
            GATE_TIMEOUT,
            tokio::task::spawn_blocking(move || drop_thread.join().unwrap()),
        )
        .await
        .expect("Engine::drop finished once sampler released authority and ActionGuard")
        .unwrap();
        assert_eq!(pressure2.phase_kind(), PhaseKind::TeardownOwed(0));
        assert_eq!(pressure2.clear_count(), clears2 + 1);
        assert_eq!(pressure2.publish_count(), publishes2 + 1);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        gate_b.assert_explicitly_released();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_shutdown_joins_same_receipt_and_tears_down_once() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        fx.setup_yaml("mixed-port: 0\n", CoreOptions::default())
            .await;

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        *lock(&fx.engine.test_hooks.after_pressure_clear) = Some((entered_tx, resume_rx));
        let first = tokio::spawn({
            let e = fx.engine.clone();
            async move { e.shutdown().await }
        });
        tokio::time::timeout(GATE_TIMEOUT, entered_rx)
            .await
            .expect("first shutdown paused in teardown")
            .unwrap();

        let joined = fx.engine.pressure.hooks.shutdown_joined.notified();
        tokio::pin!(joined);
        joined.as_mut().enable();
        let second = tokio::spawn({
            let e = fx.engine.clone();
            async move { e.shutdown().await }
        });
        tokio::time::timeout(GATE_TIMEOUT, joined)
            .await
            .expect("second shutdown joined first shutdown's receipt");
        assert!(!second.is_finished());

        let _ = resume_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, first)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(GATE_TIMEOUT, second)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            fx.engine.test_hooks.teardown_count.load(Ordering::SeqCst),
            1
        );
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);

        let home_dir = fx.dir.path().to_str().unwrap().to_string();
        fx.engine.init_async(&home_dir, 0).await.unwrap();
        let (entered2_tx, entered2_rx) = tokio::sync::oneshot::channel();
        let (_resume2_tx, resume2_rx) = tokio::sync::oneshot::channel();
        *lock(&fx.engine.test_hooks.after_pressure_clear) = Some((entered2_tx, resume2_rx));
        let owner = tokio::spawn({
            let e = fx.engine.clone();
            async move { e.shutdown().await }
        });
        tokio::time::timeout(GATE_TIMEOUT, entered2_rx)
            .await
            .unwrap()
            .unwrap();
        let joined2 = fx.engine.pressure.hooks.shutdown_joined.notified();
        tokio::pin!(joined2);
        joined2.as_mut().enable();
        let takeover = tokio::spawn({
            let e = fx.engine.clone();
            async move { e.shutdown().await }
        });
        tokio::time::timeout(GATE_TIMEOUT, joined2)
            .await
            .expect("takeover caller joined owner's receipt");
        owner.abort();
        let _ = owner.await;
        tokio::time::timeout(GATE_TIMEOUT, takeover)
            .await
            .expect("joined waiter took over cancelled shutdown and finished teardown")
            .unwrap();
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
        assert_eq!(fx.engine.task_count(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_init_is_exclusive_and_never_mixes_home_and_sdk() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let home_a = dir_a.path().to_str().unwrap().to_string();
        let home_b = dir_b.path().to_str().unwrap().to_string();

        let (mid_tx, mid_rx) = std::sync::mpsc::channel();
        let (res_tx, res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.test_hooks.mid_init) = Some((mid_tx, res_rx));

        let init_a = tokio::spawn({
            let e = fx.engine.clone();
            let h = home_a.clone();
            async move { e.init_async(&h, 11).await }
        });
        assert!(
            tokio::task::spawn_blocking(move || mid_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap(),
            "init A paused mid-commit under Initializing"
        );
        assert_eq!(
            fx.engine.pressure.phase_kind(),
            PhaseKind::Initializing(0, InitRollback::Open)
        );

        fx.engine.set_pressure(3);
        assert_eq!(fx.engine.pressure.timer_spawns(), 0);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 0);

        assert!(matches!(
            fx.engine.init(&home_b, 22),
            Err(crate::Failure::EngineBusy("initializing"))
        ));
        #[cfg(unix)]
        {
            let bad = concord_platform::HomeDir::with_owner(
                "/nonexistent/concord-oom-init-busy",
                u32::MAX - 1,
                u32::MAX - 1,
            );
            assert!(matches!(
                fx.engine.init_with_home(bad, 22),
                Err(crate::Failure::EngineBusy("initializing"))
            ));
        }

        let init_wait = fx.engine.pressure.hooks.init_waiting.notified();
        tokio::pin!(init_wait);
        init_wait.as_mut().enable();
        let init_b = tokio::spawn({
            let e = fx.engine.clone();
            let h = home_b.clone();
            async move { e.init_async(&h, 22).await }
        });
        tokio::time::timeout(GATE_TIMEOUT, init_wait)
            .await
            .expect("init B waited for init A's Initializing phase");
        assert!(!init_b.is_finished());

        let _ = res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, init_a)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        tokio::time::timeout(GATE_TIMEOUT, init_b)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));
        assert_eq!(fx.engine.sdk_version(), 22);
        let expected_b = std::fs::canonicalize(dir_b.path()).unwrap();
        let committed_home = std::fs::canonicalize(fx.engine.home().unwrap().root()).unwrap();
        assert_eq!(committed_home, expected_b);

        fx.engine.set_pressure(2);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Warning
        );
        fx.engine.shutdown().await;
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);

        #[cfg(unix)]
        {
            let bad = concord_platform::HomeDir::with_owner(
                "/nonexistent/concord-oom-closed-rollback",
                u32::MAX - 1,
                u32::MAX - 1,
            );
            let err = fx
                .engine
                .init_with_home(bad, 33)
                .expect_err("invalid home must fail validate_root");
            assert!(matches!(err, crate::Failure::Io(_)), "{err:?}");
            assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn arbiter_phase_transition_matrix() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let hold = Duration::from_secs(60);

        #[derive(Clone, Copy, Debug)]
        enum CellPhase {
            Open0,
            Open1,
            Init0Open,
            Init1Open,
            Init0Closed,
            Draining1,
            TearingDown,
            Owed0,
            Owed1,
            Closed,
        }

        #[derive(Clone, Copy, Debug)]
        enum CellEvent {
            SetHost,
            EnterAction,
            SetWatchdog,
            SyncInit,
            AsyncInit,
            BeginShutdown,
            LastInFlightDrop,
            CloseOnDrop,
        }

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Outcome {
            None,
            HostSpawn,
            HostWake,
            HostRejected,
            ActionAdmitted,
            ActionDefer,
            ActionRejected,
            InitAcquired,
            InitBusy(&'static str),
            InitWaits,
            InitTeardownOwed,
            ShutdownAcquired,
            ShutdownAlreadyClosed,
            ShutdownWaitsInit,
            ShutdownJoinsReceipt,
        }

        #[derive(Clone, Copy, Debug)]
        struct Expected {
            next: PhaseKind,
            clear_delta: usize,
            publish_delta: usize,
            pressure: MemoryPressure,
            outcome: Outcome,
        }

        const fn exp(
            next: PhaseKind,
            clear_delta: usize,
            publish_delta: usize,
            pressure: MemoryPressure,
            outcome: Outcome,
        ) -> Expected {
            Expected {
                next,
                clear_delta,
                publish_delta,
                pressure,
                outcome,
            }
        }

        use CellEvent::*;
        use CellPhase::*;
        use MemoryPressure as MP;
        use Outcome as O;
        use PhaseKind as PK;

        // Complete reachable 74-cell (Phase, Event) matrix matching DESIGN-ARC-OOM-WATCHDOG.md §9.2.
        let table: &[(CellPhase, CellEvent, Expected)] = &[
            // Open(0)
            (
                Open0,
                SetHost,
                exp(PK::Open(1), 0, 2, MP::Warning, O::HostSpawn),
            ),
            (
                Open0,
                EnterAction,
                exp(PK::Open(1), 0, 0, MP::None, O::ActionAdmitted),
            ),
            (
                Open0,
                SetWatchdog,
                exp(PK::Open(0), 0, 1, MP::Critical, O::None),
            ),
            (
                Open0,
                SyncInit,
                exp(
                    PK::Initializing(0, InitRollback::Open),
                    0,
                    0,
                    MP::None,
                    O::InitAcquired,
                ),
            ),
            (
                Open0,
                AsyncInit,
                exp(
                    PK::Initializing(0, InitRollback::Open),
                    0,
                    0,
                    MP::None,
                    O::InitAcquired,
                ),
            ),
            (
                Open0,
                BeginShutdown,
                exp(PK::TearingDown, 1, 1, MP::None, O::ShutdownAcquired),
            ),
            (Open0, CloseOnDrop, exp(PK::Closed, 1, 1, MP::None, O::None)),
            // Open(1) (seeded with host level 1 -> MP::None and parked hold timer)
            (
                Open1,
                SetHost,
                exp(PK::Open(2), 0, 2, MP::Warning, O::HostWake),
            ),
            (
                Open1,
                EnterAction,
                exp(PK::Open(2), 0, 0, MP::None, O::ActionAdmitted),
            ),
            (
                Open1,
                SetWatchdog,
                exp(PK::Open(1), 0, 1, MP::Critical, O::None),
            ),
            (
                Open1,
                SyncInit,
                exp(
                    PK::Initializing(1, InitRollback::Open),
                    0,
                    0,
                    MP::None,
                    O::InitAcquired,
                ),
            ),
            (
                Open1,
                AsyncInit,
                exp(
                    PK::Initializing(1, InitRollback::Open),
                    0,
                    0,
                    MP::None,
                    O::InitAcquired,
                ),
            ),
            (
                Open1,
                BeginShutdown,
                exp(PK::Draining(1), 0, 0, MP::None, O::ShutdownAcquired),
            ),
            (
                Open1,
                LastInFlightDrop,
                exp(PK::Open(0), 0, 0, MP::None, O::None),
            ),
            (
                Open1,
                CloseOnDrop,
                exp(PK::TeardownOwed(1), 0, 0, MP::None, O::None),
            ),
            // Initializing(0, Open)
            (
                Init0Open,
                SetHost,
                exp(
                    PK::Initializing(0, InitRollback::Open),
                    0,
                    0,
                    MP::None,
                    O::HostRejected,
                ),
            ),
            (
                Init0Open,
                EnterAction,
                exp(
                    PK::Initializing(0, InitRollback::Open),
                    0,
                    0,
                    MP::None,
                    O::ActionDefer,
                ),
            ),
            (
                Init0Open,
                SetWatchdog,
                exp(
                    PK::Initializing(0, InitRollback::Open),
                    0,
                    0,
                    MP::None,
                    O::None,
                ),
            ),
            (
                Init0Open,
                SyncInit,
                exp(
                    PK::Initializing(0, InitRollback::Open),
                    0,
                    0,
                    MP::None,
                    O::InitBusy("initializing"),
                ),
            ),
            (
                Init0Open,
                AsyncInit,
                exp(
                    PK::Initializing(0, InitRollback::Open),
                    0,
                    0,
                    MP::None,
                    O::InitWaits,
                ),
            ),
            (
                Init0Open,
                BeginShutdown,
                exp(
                    PK::Initializing(0, InitRollback::Open),
                    0,
                    0,
                    MP::None,
                    O::ShutdownWaitsInit,
                ),
            ),
            (
                Init0Open,
                CloseOnDrop,
                exp(PK::Closed, 1, 1, MP::None, O::None),
            ),
            // Initializing(1, Open)
            (
                Init1Open,
                SetHost,
                exp(
                    PK::Initializing(1, InitRollback::Open),
                    0,
                    0,
                    MP::None,
                    O::HostRejected,
                ),
            ),
            (
                Init1Open,
                EnterAction,
                exp(
                    PK::Initializing(1, InitRollback::Open),
                    0,
                    0,
                    MP::None,
                    O::ActionDefer,
                ),
            ),
            (
                Init1Open,
                SetWatchdog,
                exp(
                    PK::Initializing(1, InitRollback::Open),
                    0,
                    0,
                    MP::None,
                    O::None,
                ),
            ),
            (
                Init1Open,
                SyncInit,
                exp(
                    PK::Initializing(1, InitRollback::Open),
                    0,
                    0,
                    MP::None,
                    O::InitBusy("initializing"),
                ),
            ),
            (
                Init1Open,
                AsyncInit,
                exp(
                    PK::Initializing(1, InitRollback::Open),
                    0,
                    0,
                    MP::None,
                    O::InitWaits,
                ),
            ),
            (
                Init1Open,
                BeginShutdown,
                exp(
                    PK::Initializing(1, InitRollback::Open),
                    0,
                    0,
                    MP::None,
                    O::ShutdownWaitsInit,
                ),
            ),
            (
                Init1Open,
                LastInFlightDrop,
                exp(
                    PK::Initializing(0, InitRollback::Open),
                    0,
                    0,
                    MP::None,
                    O::None,
                ),
            ),
            (
                Init1Open,
                CloseOnDrop,
                exp(PK::TeardownOwed(1), 0, 0, MP::None, O::None),
            ),
            // Initializing(0, Closed)
            (
                Init0Closed,
                SetHost,
                exp(
                    PK::Initializing(0, InitRollback::Closed),
                    0,
                    0,
                    MP::None,
                    O::HostRejected,
                ),
            ),
            (
                Init0Closed,
                EnterAction,
                exp(
                    PK::Initializing(0, InitRollback::Closed),
                    0,
                    0,
                    MP::None,
                    O::ActionRejected,
                ),
            ),
            (
                Init0Closed,
                SetWatchdog,
                exp(
                    PK::Initializing(0, InitRollback::Closed),
                    0,
                    0,
                    MP::None,
                    O::None,
                ),
            ),
            (
                Init0Closed,
                SyncInit,
                exp(
                    PK::Initializing(0, InitRollback::Closed),
                    0,
                    0,
                    MP::None,
                    O::InitBusy("initializing"),
                ),
            ),
            (
                Init0Closed,
                AsyncInit,
                exp(
                    PK::Initializing(0, InitRollback::Closed),
                    0,
                    0,
                    MP::None,
                    O::InitWaits,
                ),
            ),
            (
                Init0Closed,
                BeginShutdown,
                exp(
                    PK::Initializing(0, InitRollback::Closed),
                    0,
                    0,
                    MP::None,
                    O::ShutdownWaitsInit,
                ),
            ),
            (
                Init0Closed,
                CloseOnDrop,
                exp(PK::Closed, 0, 0, MP::None, O::None),
            ),
            // Draining(1)
            (
                Draining1,
                SetHost,
                exp(PK::Draining(1), 0, 0, MP::None, O::HostRejected),
            ),
            (
                Draining1,
                EnterAction,
                exp(PK::Draining(1), 0, 0, MP::None, O::ActionRejected),
            ),
            (
                Draining1,
                SetWatchdog,
                exp(PK::Draining(1), 0, 0, MP::None, O::None),
            ),
            (
                Draining1,
                SyncInit,
                exp(
                    PK::Draining(1),
                    0,
                    0,
                    MP::None,
                    O::InitBusy("shutting_down"),
                ),
            ),
            (
                Draining1,
                AsyncInit,
                exp(PK::Draining(1), 0, 0, MP::None, O::InitWaits),
            ),
            (
                Draining1,
                BeginShutdown,
                exp(PK::Draining(1), 0, 0, MP::None, O::ShutdownJoinsReceipt),
            ),
            (
                Draining1,
                LastInFlightDrop,
                exp(PK::TearingDown, 1, 1, MP::None, O::None),
            ),
            (
                Draining1,
                CloseOnDrop,
                exp(PK::Draining(1), 0, 0, MP::None, O::None),
            ),
            // TearingDown
            (
                TearingDown,
                SetHost,
                exp(PK::TearingDown, 0, 0, MP::None, O::HostRejected),
            ),
            (
                TearingDown,
                EnterAction,
                exp(PK::TearingDown, 0, 0, MP::None, O::ActionRejected),
            ),
            (
                TearingDown,
                SetWatchdog,
                exp(PK::TearingDown, 0, 0, MP::None, O::None),
            ),
            (
                TearingDown,
                SyncInit,
                exp(
                    PK::TearingDown,
                    0,
                    0,
                    MP::None,
                    O::InitBusy("shutting_down"),
                ),
            ),
            (
                TearingDown,
                AsyncInit,
                exp(PK::TearingDown, 0, 0, MP::None, O::InitWaits),
            ),
            (
                TearingDown,
                BeginShutdown,
                exp(PK::TearingDown, 0, 0, MP::None, O::ShutdownJoinsReceipt),
            ),
            (
                TearingDown,
                CloseOnDrop,
                exp(PK::TearingDown, 0, 0, MP::None, O::None),
            ),
            // TeardownOwed(0)
            (
                Owed0,
                SetHost,
                exp(PK::TeardownOwed(0), 0, 0, MP::None, O::HostRejected),
            ),
            (
                Owed0,
                EnterAction,
                exp(PK::TeardownOwed(0), 0, 0, MP::None, O::ActionRejected),
            ),
            (
                Owed0,
                SetWatchdog,
                exp(PK::TeardownOwed(0), 0, 0, MP::None, O::None),
            ),
            (
                Owed0,
                SyncInit,
                exp(
                    PK::TeardownOwed(0),
                    0,
                    0,
                    MP::None,
                    O::InitBusy("teardown_owed"),
                ),
            ),
            (
                Owed0,
                AsyncInit,
                exp(PK::TeardownOwed(0), 0, 0, MP::None, O::InitTeardownOwed),
            ),
            (
                Owed0,
                BeginShutdown,
                exp(PK::TearingDown, 0, 0, MP::None, O::ShutdownAcquired),
            ),
            (Owed0, CloseOnDrop, exp(PK::Closed, 0, 0, MP::None, O::None)),
            // TeardownOwed(1)
            (
                Owed1,
                SetHost,
                exp(PK::TeardownOwed(1), 0, 0, MP::None, O::HostRejected),
            ),
            (
                Owed1,
                EnterAction,
                exp(PK::TeardownOwed(1), 0, 0, MP::None, O::ActionRejected),
            ),
            (
                Owed1,
                SetWatchdog,
                exp(PK::TeardownOwed(1), 0, 0, MP::None, O::None),
            ),
            (
                Owed1,
                SyncInit,
                exp(
                    PK::TeardownOwed(1),
                    0,
                    0,
                    MP::None,
                    O::InitBusy("teardown_owed"),
                ),
            ),
            (
                Owed1,
                AsyncInit,
                exp(PK::TeardownOwed(1), 0, 0, MP::None, O::InitTeardownOwed),
            ),
            (
                Owed1,
                BeginShutdown,
                exp(PK::Draining(1), 0, 0, MP::None, O::ShutdownAcquired),
            ),
            (
                Owed1,
                LastInFlightDrop,
                exp(PK::TeardownOwed(0), 1, 1, MP::None, O::None),
            ),
            (
                Owed1,
                CloseOnDrop,
                exp(PK::TeardownOwed(1), 0, 0, MP::None, O::None),
            ),
            // Closed
            (
                Closed,
                SetHost,
                exp(PK::Closed, 0, 0, MP::None, O::HostRejected),
            ),
            (
                Closed,
                EnterAction,
                exp(PK::Closed, 0, 0, MP::None, O::ActionRejected),
            ),
            (
                Closed,
                SetWatchdog,
                exp(PK::Closed, 0, 0, MP::None, O::None),
            ),
            (
                Closed,
                SyncInit,
                exp(
                    PK::Initializing(0, InitRollback::Closed),
                    0,
                    0,
                    MP::None,
                    O::InitAcquired,
                ),
            ),
            (
                Closed,
                AsyncInit,
                exp(
                    PK::Initializing(0, InitRollback::Closed),
                    0,
                    0,
                    MP::None,
                    O::InitAcquired,
                ),
            ),
            (
                Closed,
                BeginShutdown,
                exp(PK::Closed, 0, 0, MP::None, O::ShutdownAlreadyClosed),
            ),
            (
                Closed,
                CloseOnDrop,
                exp(PK::Closed, 0, 0, MP::None, O::None),
            ),
        ];
        assert_eq!(table.len(), 74);

        for &(phase, event, exp) in table {
            let fx = EngineFixture::new();
            let a = Arc::clone(&fx.engine.pressure);
            let mut held_in_flight = None;
            let mut held_init = None;
            let mut held_shutdown = None;
            match phase {
                Open0 => {}
                Open1 => {
                    let waiting = a.hooks.timer_waiting.notified();
                    tokio::pin!(waiting);
                    waiting.as_mut().enable();
                    held_in_flight = Some(a.enter_host_with_timer(1, hold).unwrap());
                    tokio::time::timeout(GATE_TIMEOUT, waiting)
                        .await
                        .expect("Open1 hold timer parked");
                }
                Init0Open => {
                    held_init = Some(a.try_begin_init().unwrap());
                }
                Init1Open => {
                    held_in_flight = Some(a.admit_host_signal(1, hold).unwrap().0);
                    held_init = Some(a.try_begin_init().unwrap());
                }
                Init0Closed => {
                    a.begin_shutdown().await.unwrap().finish();
                    held_init = Some(a.try_begin_init().unwrap());
                }
                Draining1 => {
                    held_in_flight = Some(a.admit_host_signal(1, hold).unwrap().0);
                    held_shutdown = Some(a.begin_shutdown().await.unwrap());
                }
                TearingDown => {
                    held_shutdown = Some(a.begin_shutdown().await.unwrap());
                }
                Owed0 => {
                    drop(a.begin_shutdown().await.unwrap());
                }
                Owed1 => {
                    held_in_flight = Some(a.admit_host_signal(1, hold).unwrap().0);
                    drop(a.begin_shutdown().await.unwrap());
                }
                Closed => {
                    a.begin_shutdown().await.unwrap().finish();
                }
            }

            let clears0 = a.clear_count();
            let publishes0 = a.publish_count();
            let spawns0 = a.timer_spawns();
            let wakes0 = a.timer_wakes();
            let mut spawned_guard_host = None;
            let mut spawned_guard_action = None;
            let mut spawned_guard_init = None;
            let mut spawned_guard_sd = None;
            let mut pending_init = None;
            let mut pending_sd = None;
            let mut joined_receipt_fut = None;

            let got_outcome = match event {
                SetHost => {
                    let timer_wait = a.hooks.timer_waiting.notified();
                    let wake_seen = a.hooks.timer_wake_seen.notified();
                    tokio::pin!(timer_wait);
                    tokio::pin!(wake_seen);
                    timer_wait.as_mut().enable();
                    wake_seen.as_mut().enable();
                    match a.enter_host_with_timer(2, hold) {
                        Some(g) => {
                            spawned_guard_host = Some(g);
                            if a.timer_spawns() == spawns0 + 1 {
                                tokio::time::timeout(GATE_TIMEOUT, timer_wait)
                                    .await
                                    .expect("spawned host timer reached wait");
                                assert_eq!(a.timer_wakes(), wakes0);
                                O::HostSpawn
                            } else {
                                tokio::time::timeout(GATE_TIMEOUT, wake_seen)
                                    .await
                                    .expect("existing host timer observed Wake");
                                tokio::time::timeout(GATE_TIMEOUT, timer_wait)
                                    .await
                                    .expect("woken host timer re-parked");
                                assert_eq!(a.timer_wakes(), wakes0 + 1);
                                O::HostWake
                            }
                        }
                        None => {
                            assert_eq!(a.timer_spawns(), spawns0);
                            assert_eq!(a.timer_wakes(), wakes0);
                            O::HostRejected
                        }
                    }
                }
                EnterAction => match a.enter_action() {
                    ActionAdmission::Admitted(g) => {
                        spawned_guard_action = Some(g);
                        O::ActionAdmitted
                    }
                    ActionAdmission::DeferForOpenInit => O::ActionDefer,
                    ActionAdmission::Rejected => O::ActionRejected,
                },
                SetWatchdog => {
                    a.set_watchdog(MemoryPressure::Critical);
                    O::None
                }
                SyncInit => match a.try_begin_init() {
                    Ok(g) => {
                        spawned_guard_init = Some(g);
                        O::InitAcquired
                    }
                    Err(crate::Failure::EngineBusy(reason)) => O::InitBusy(reason),
                    Err(other) => panic!("unexpected err {other:?} for ({phase:?}, {event:?})"),
                },
                AsyncInit => {
                    let mut fut = Box::pin(a.begin_init_async());
                    match poll_once(&mut fut).await {
                        std::task::Poll::Ready(Ok(g)) => {
                            spawned_guard_init = Some(g);
                            O::InitAcquired
                        }
                        std::task::Poll::Ready(Err(crate::Failure::TeardownOwed)) => {
                            O::InitTeardownOwed
                        }
                        std::task::Poll::Ready(Err(other)) => {
                            panic!("unexpected async init err {other:?} for ({phase:?}, {event:?})")
                        }
                        std::task::Poll::Pending => {
                            pending_init = Some(fut);
                            O::InitWaits
                        }
                    }
                }
                BeginShutdown => {
                    let active_epoch = a.current_epoch();
                    let mut fut = Box::pin(a.begin_shutdown());
                    match poll_once(&mut fut).await {
                        std::task::Poll::Ready(Some(g)) => {
                            spawned_guard_sd = Some(g);
                            O::ShutdownAcquired
                        }
                        std::task::Poll::Ready(None) => O::ShutdownAlreadyClosed,
                        std::task::Poll::Pending => {
                            if let Some(ep) = active_epoch {
                                assert_eq!(
                                    a.hooks.last_joined_epoch.load(Ordering::SeqCst),
                                    ep,
                                    "JoinsReceipt must subscribe active epoch for ({phase:?}, {event:?})"
                                );
                                joined_receipt_fut = Some(fut);
                                O::ShutdownJoinsReceipt
                            } else {
                                pending_sd = Some(fut);
                                O::ShutdownWaitsInit
                            }
                        }
                    }
                }
                LastInFlightDrop => {
                    drop(held_in_flight.take().unwrap());
                    O::None
                }
                CloseOnDrop => {
                    a.close_on_drop();
                    O::None
                }
            };

            // Unified assertions executed for EVERY cell (zero early `continue`) while phase is stable.
            assert_eq!(
                got_outcome, exp.outcome,
                "outcome mismatch for ({phase:?}, {event:?})"
            );
            assert_eq!(
                a.phase_kind(),
                exp.next,
                "phase mismatch for ({phase:?}, {event:?})"
            );
            assert_eq!(
                a.clear_count() - clears0,
                exp.clear_delta,
                "clear_delta mismatch for ({phase:?}, {event:?})"
            );
            assert_eq!(
                a.publish_count() - publishes0,
                exp.publish_delta,
                "publish_delta mismatch for ({phase:?}, {event:?})"
            );
            assert_eq!(
                concord_common::pressure::memory_pressure(),
                exp.pressure,
                "pressure mismatch for ({phase:?}, {event:?})"
            );

            // Post-assertion unblocking proof for ALL waiting futures (AsyncInit, WaitsInit, JoinsReceipt).
            if let Some(mut fut) = pending_init.take() {
                let expected_init_phase = match phase {
                    Init0Open => {
                        held_init.take().unwrap().commit();
                        PhaseKind::Initializing(0, InitRollback::Open)
                    }
                    Init1Open => {
                        held_init.take().unwrap().commit();
                        PhaseKind::Initializing(1, InitRollback::Open)
                    }
                    Init0Closed => {
                        drop(held_init.take().unwrap());
                        PhaseKind::Initializing(0, InitRollback::Closed)
                    }
                    Draining1 => {
                        drop(held_in_flight.take());
                        held_shutdown.take().unwrap().finish();
                        PhaseKind::Initializing(0, InitRollback::Closed)
                    }
                    TearingDown => {
                        held_shutdown.take().unwrap().finish();
                        PhaseKind::Initializing(0, InitRollback::Closed)
                    }
                    other => panic!("unexpected AsyncInit::Waits phase {other:?}"),
                };
                let init_guard = tokio::time::timeout(GATE_TIMEOUT, &mut fut)
                    .await
                    .expect("AsyncInit waiter unblocked once blocker completed")
                    .expect("unblocked AsyncInit acquired InitGuard");
                assert_eq!(
                    a.phase_kind(),
                    expected_init_phase,
                    "unblocked AsyncInit phase mismatch for {phase:?}"
                );
                init_guard.commit();
                assert_eq!(
                    a.phase_kind(),
                    if held_in_flight.is_some() {
                        PhaseKind::Open(1)
                    } else {
                        PhaseKind::Open(0)
                    },
                    "committed AsyncInit must return to Open for {phase:?}"
                );
            }
            if let Some(mut fut) = pending_sd.take() {
                held_init.take().unwrap().commit();
                drop(held_in_flight.take());
                let guard = tokio::time::timeout(GATE_TIMEOUT, &mut fut)
                    .await
                    .expect("WaitsInit shutdown unblocked once Initializing committed")
                    .expect("unblocked shutdown acquired guard");
                guard.finish();
                assert_eq!(a.phase_kind(), PhaseKind::Closed);
            }
            if let Some(mut fut) = joined_receipt_fut.take() {
                drop(held_in_flight.take());
                held_shutdown.take().unwrap().finish();
                let res = tokio::time::timeout(GATE_TIMEOUT, &mut fut)
                    .await
                    .expect("JoinsReceipt waiter unblocked after legitimate finish");
                assert!(res.is_none());
            }
            drop((
                pending_init,
                spawned_guard_host,
                spawned_guard_action,
                spawned_guard_init,
                spawned_guard_sd,
                held_shutdown,
                held_init,
                held_in_flight,
            ));
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn watchdog_critical_resets_production_smux_under_permit_and_keeps_post_reset_session() {
        use std::pin::Pin;
        use std::task::{Context, Poll, Waker};
        use tokio::io::ReadBuf;

        let _guard = PROCESS_PRESSURE_LOCK.lock().await;

        let accepted = Arc::new(AtomicUsize::new(0));
        let closed = Arc::new(AtomicUsize::new(0));
        let conn2_rx = Arc::new(Mutex::new(Vec::<u8>::new()));
        let (dial1_entered_tx, dial1_entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (dial1_release_tx, dial1_release_rx) = tokio::sync::oneshot::channel::<()>();
        let (conn0_cleanup_tx, conn0_cleanup_rx) = tokio::sync::oneshot::channel::<()>();
        let dial1_entered = Arc::new(Mutex::new(Some(dial1_entered_tx)));
        let dial1_release = Arc::new(Mutex::new(Some(dial1_release_rx)));
        let conn0_cleanup = Arc::new(Mutex::new(Some(conn0_cleanup_rx)));

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let socks_port = listener.local_addr().unwrap().port();
        let server_task = tokio::spawn({
            let accepted = accepted.clone();
            let closed = closed.clone();
            let conn2_rx = conn2_rx.clone();
            let dial1_entered = dial1_entered.clone();
            let dial1_release = dial1_release.clone();
            let conn0_cleanup = conn0_cleanup.clone();
            async move {
                for _ in 0..3 {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let idx = accepted.fetch_add(1, Ordering::SeqCst);
                    let closed = closed.clone();
                    let conn2_rx = conn2_rx.clone();
                    let dial1_entered = dial1_entered.clone();
                    let dial1_release = dial1_release.clone();
                    let conn0_cleanup = conn0_cleanup.clone();
                    tokio::spawn(async move {
                        if idx == 1 {
                            let tx = lock(&dial1_entered).take();
                            if let Some(tx) = tx {
                                let _ = tx.send(());
                            }
                            let rx = lock(&dial1_release).take();
                            if let Some(rx) = rx {
                                let _ = rx.await;
                            }
                        }
                        let mut greet = [0u8; 3];
                        if sock.read_exact(&mut greet).await.is_err() {
                            closed.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        if sock.write_all(&[0x05, 0x00]).await.is_err() {
                            closed.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        let mut hdr = [0u8; 5];
                        if sock.read_exact(&mut hdr).await.is_err() {
                            closed.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        let rest = match hdr[3] {
                            0x01 => 4 + 2 - 1,
                            0x03 => usize::from(hdr[4]) + 2,
                            0x04 => 16 + 2 - 1,
                            _ => 0,
                        };
                        let mut tail = vec![0u8; rest];
                        if sock.read_exact(&mut tail).await.is_err() {
                            closed.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        let reply = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0];
                        if sock.write_all(&reply).await.is_err() {
                            closed.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        let mut sink = [0u8; 256];
                        while let Ok(n) = sock.read(&mut sink).await {
                            if n == 0 {
                                break;
                            }
                            if idx == 2 {
                                lock(&conn2_rx).extend_from_slice(&sink[..n]);
                            }
                        }
                        if idx == 0 {
                            // Delay server-side resource cleanup of evicted session #0 until
                            // after post-reset session #2 is established and verified live.
                            let rx = lock(&conn0_cleanup).take();
                            if let Some(rx) = rx {
                                let _ = rx.await;
                            }
                        }
                        closed.fetch_add(1, Ordering::SeqCst);
                    });
                }
            }
        });

        let fx = EngineFixture::new();
        let src = CountingSource::new(false, sample(20 * MIB, None));
        let mut receipts = fx.engine.watchdog.subscribe_receipts();
        fx.engine.set_watchdog_source(src.clone());
        fx.setup_yaml(
            &format!(
                "mixed-port: 0\nmemory-limit: {}\nproxies:\n  - name: muxnode\n    type: socks5\n    server: 127.0.0.1\n    port: {socks_port}\n    smux:\n      enabled: true\n      protocol: smux\n      max-streams: 1\nrules:\n  - MATCH,muxnode\n",
                100 * MIB
            ),
            CoreOptions::default(),
        )
        .await;
        fx.engine.start_listeners().await;

        let tunnel = fx.engine.shared.tunnel.clone();
        let runtime = tunnel.runtime().unwrap();
        let mux_outbound = match runtime.outbounds.node("muxnode").unwrap() {
            concord_group::Node::Leaf(leaf) => leaf.outbound().clone(),
            concord_group::Node::Group(_) => panic!("muxnode must be a leaf"),
        };
        let dial_env = runtime.outbounds.env();
        let dst = Address::new("1.2.3.4", 80);

        // Open raw production smux stream #0 directly on `Muxed` (outside ConnTable so
        // `close_all_connections` cannot mask whether `SingMuxClient::reset` evicted session #0).
        let mut stream0 = mux_outbound
            .connect(
                &DialCx::new(&dial_env, concord_common::Initiator::Proxy, None),
                &dst,
            )
            .await
            .unwrap();
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        assert_eq!(closed.load(Ordering::SeqCst), 0);
        assert_eq!(mux_outbound.pooled_sessions(), Some(1));
        {
            let mut probe = [0u8; 1];
            let mut read_buf = ReadBuf::new(&mut probe);
            let mut poll_cx = Context::from_waker(Waker::noop());
            assert!(
                Pin::new(stream0.as_mut())
                    .poll_read(&mut poll_cx, &mut read_buf)
                    .is_pending(),
                "stream0 must be live (Pending) before watchdog Critical reset"
            );
        }
        let stream0_slot = Arc::new(Mutex::new(Some(stream0)));

        // Start second connect (max-streams=1 forces dial #1) which pauses on our SOCKS5 server.
        let second_connect = tokio::spawn({
            let tunnel = tunnel.clone();
            let dst = dst.clone();
            async move { tunnel.dial_inner(&dst, Some("muxnode")).await }
        });
        tokio::time::timeout(GATE_TIMEOUT, dial1_entered_rx)
            .await
            .expect("second smux dial entered SOCKS5 server")
            .unwrap();

        // Pause shutdown after pressure clear before tunnel teardown to verify post-reset session #2.
        let (sd_teardown_tx, sd_teardown_rx) = tokio::sync::oneshot::channel();
        let (sd_resume_tx, sd_resume_rx) = tokio::sync::oneshot::channel();
        *lock(&fx.engine.test_hooks.after_pressure_clear) = Some((sd_teardown_tx, sd_resume_rx));

        let (perm_tx, perm_rx) = std::sync::mpsc::channel();
        let (perm_res_tx, perm_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.watchdog.hooks.pause_after_action_permit) = Some((perm_tx, perm_res_rx));

        let clears_before = fx.engine.pressure.clear_count();
        let evicted_under_permit = Arc::new(AtomicBool::new(false));
        {
            let engine = fx.engine.clone();
            let mux_outbound = mux_outbound.clone();
            let stream0_slot = stream0_slot.clone();
            let evicted_under_permit = evicted_under_permit.clone();
            let closed = closed.clone();
            *lock(&fx.engine.watchdog.hooks.on_after_apply_outcome) = Some(Arc::new(move || {
                assert_eq!(
                    engine.pressure.phase_kind(),
                    PhaseKind::Draining(1),
                    "shutdown seal must overlap the admitted reset before ActionGuard drops"
                );
                assert_eq!(
                    engine.pressure.clear_count(),
                    clears_before,
                    "pressure clear must wait until ActionGuard drops after reset"
                );
                assert_eq!(
                    closed.load(Ordering::SeqCst),
                    0,
                    "server-side cleanup of connection #0 is still delayed"
                );
                assert_eq!(
                    mux_outbound.pooled_sessions(),
                    Some(0),
                    "smux session #0 must be evicted from pool synchronously before ActionGuard drops"
                );
                let mut guard = lock(&stream0_slot);
                let s0 = guard.as_mut().expect("stream0 present");
                let mut probe = [0u8; 1];
                let mut read_buf = ReadBuf::new(&mut probe);
                let mut cx = Context::from_waker(Waker::noop());
                let poll = Pin::new(s0.as_mut()).poll_read(&mut cx, &mut read_buf);
                assert!(
                    matches!(poll, Poll::Ready(Ok(())) if read_buf.filled().is_empty())
                        || matches!(poll, Poll::Ready(Err(_))),
                    "smux pool eviction and stream #0 close must commit synchronously under ActionGuard (background task reset would leave stream0 Pending): {poll:?}"
                );
                evicted_under_permit.store(true, Ordering::SeqCst);
            }));
        }

        let sd_thread = std::thread::spawn({
            let engine = fx.engine.clone();
            move || {
                assert!(
                    perm_rx.recv_timeout(GATE_TIMEOUT).is_ok(),
                    "watchdog acquired ActionGuard and paused"
                );
                let watcher = std::thread::spawn({
                    let pressure = engine.pressure.clone();
                    move || {
                        let deadline = std::time::Instant::now() + GATE_TIMEOUT;
                        while pressure.phase_kind() != PhaseKind::Draining(1) {
                            assert!(
                                std::time::Instant::now() < deadline,
                                "shutdown failed to seal into Draining(1) while ActionGuard was held"
                            );
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        let _ = perm_res_tx.send(());
                    }
                });
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(engine.shutdown());
                watcher.join().unwrap();
            }
        });

        // Trigger Critical sample immediately via external wake.
        *lock(&src.current) = sample(98 * MIB, None);
        fx.engine.watchdog.notify_external_pressure();

        let receipt = tokio::time::timeout(GATE_TIMEOUT, async {
            loop {
                let r = receipts.recv().await.expect("receipt channel open");
                if matches!(r.outcome, SampleOutcome::Applied { triggered: true }) {
                    break r;
                }
            }
        })
        .await
        .expect("watchdog Critical sample completed synchronously despite paused smux dial");
        *lock(&fx.engine.watchdog.hooks.on_after_apply_outcome) = None;
        assert_eq!(receipt.outcome, SampleOutcome::Applied { triggered: true });
        assert!(
            evicted_under_permit.load(Ordering::SeqCst),
            "synchronous pool eviction must have completed under ActionGuard before release"
        );

        // Shutdown has now drained the permit, cleared pressure once, and paused before teardown.
        tokio::time::timeout(GATE_TIMEOUT, sd_teardown_rx)
            .await
            .expect("shutdown entered TearingDown after ActionGuard dropped")
            .unwrap();
        assert_eq!(fx.engine.pressure.clear_count(), clears_before + 1);

        // Release paused pre-reset dial #1 while connection #0's server cleanup is STILL delayed:
        // stale session #1 sees mismatched epoch and closes without installing; retry dials
        // post-reset session #2 (`accepted == 3`) and carries real traffic.
        let _ = dial1_release_tx.send(());
        let mut stream2 = tokio::time::timeout(GATE_TIMEOUT, second_connect)
            .await
            .expect("post-reset retry dial succeeded")
            .unwrap()
            .unwrap();
        assert_eq!(accepted.load(Ordering::SeqCst), 3);
        assert_eq!(mux_outbound.pooled_sessions(), Some(1));
        let pre_cleanup_payload = b"post-reset-pre-cleanup-marker";
        stream2.write_all(pre_cleanup_payload).await.unwrap();
        stream2.flush().await.unwrap();
        tokio::time::timeout(GATE_TIMEOUT, async {
            while !lock(&conn2_rx)
                .windows(pre_cleanup_payload.len())
                .any(|w| w == pre_cleanup_payload)
                || closed.load(Ordering::SeqCst) < 1
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("stale #1 closed and post-reset session #2 delivered pre-cleanup payload");
        assert_eq!(
            closed.load(Ordering::SeqCst),
            1,
            "connection #0 delayed cleanup has not finished yet while #2 is already live"
        );

        let _ = conn0_cleanup_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, async {
            while closed.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("delayed cleanup of pre-reset smux connection #0 completed");
        let post_cleanup_payload = b"post-cleanup-distinct-payload";
        stream2.write_all(post_cleanup_payload).await.unwrap();
        stream2.flush().await.unwrap();
        tokio::time::timeout(GATE_TIMEOUT, async {
            while !lock(&conn2_rx)
                .windows(post_cleanup_payload.len())
                .any(|w| w == post_cleanup_payload)
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("post-reset session #2 delivered distinct post-cleanup payload to peer");
        assert_eq!(
            closed.load(Ordering::SeqCst),
            2,
            "post-reset smux connection #2 must remain open"
        );

        drop(lock(&stream0_slot).take());
        drop(stream2);
        let _ = sd_resume_tx.send(());
        tokio::time::timeout(
            GATE_TIMEOUT,
            tokio::task::spawn_blocking(move || sd_thread.join().unwrap()),
        )
        .await
        .expect("overlapping shutdown completed")
        .unwrap();
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Closed);
        assert_eq!(fx.engine.pressure.clear_count(), clears_before + 1);
        server_task.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn single_thread_sync_init_returns_busy_while_init_async_progresses_with_shutdown() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        fx.setup_yaml("mixed-port: 0\n", CoreOptions::default())
            .await;

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        *lock(&fx.engine.test_hooks.after_pressure_clear) = Some((entered_tx, resume_rx));

        let sd_task = tokio::spawn({
            let e = fx.engine.clone();
            async move { e.shutdown().await }
        });
        tokio::time::timeout(GATE_TIMEOUT, entered_rx)
            .await
            .expect("shutdown paused on single-thread runtime")
            .unwrap();

        // Sync init on the SAME single-thread executor must return busy immediately instead of
        // deadlocking the executor.
        let home_dir = fx.dir.path().to_str().unwrap().to_string();
        assert!(matches!(
            fx.engine.init(&home_dir, 0),
            Err(crate::Failure::EngineBusy("shutting_down"))
        ));

        // Async init on the SAME single-thread executor waits cooperatively and succeeds once
        // shutdown finishes.
        let init_wait = fx.engine.pressure.hooks.init_waiting.notified();
        tokio::pin!(init_wait);
        init_wait.as_mut().enable();
        let init_task = tokio::spawn({
            let e = fx.engine.clone();
            let h = home_dir.clone();
            async move { e.init_async(&h, 0).await }
        });
        tokio::time::timeout(GATE_TIMEOUT, init_wait)
            .await
            .expect("init_async waited cooperatively on single-thread runtime");
        let _ = resume_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, sd_task)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(GATE_TIMEOUT, init_task)
            .await
            .unwrap()
            .unwrap()
            .expect("init_async succeeded on single-thread runtime");
        fx.engine.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn first_poll_waits_min_interval_and_set_pressure_wakes_and_drains_all_pools() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        let tun_pool = concord_tun::testing::registered_chunk_pool();
        let source = CountingSource::new(false, sample(40 * MIB, None));
        fx.engine.set_watchdog_source(source.clone());
        fx.setup_yaml(
            &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
            CoreOptions::default(),
        )
        .await;
        fx.engine.start_listeners().await;
        tokio::task::yield_now().await;

        tokio::time::advance(Duration::from_millis(99)).await;
        tokio::task::yield_now().await;
        assert_eq!(source.samples.load(Ordering::Relaxed), 0);
        tokio::time::advance(Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(source.samples.load(Ordering::Relaxed), 1);

        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        let before_wake = source.samples.load(Ordering::Relaxed);

        // core.releaseMemory keeps outbound + allocator release without draining shared/TUN pools.
        seed_all_pools(&tun_pool);
        fx.engine.release_memory();
        assert!(concord_common::PacketBuf::shared_cached() > 0);
        assert!(concord_common::stream_buffer::StreamBuffer::shared_cached() > 0);
        assert!(tun_pool.cached() > 0);

        fx.engine.set_pressure(2);
        assert_all_pools_drained(&tun_pool);
        tokio::time::advance(Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert!(source.samples.load(Ordering::Relaxed) > before_wake);

        fx.engine.shutdown().await;
    }

    async fn run_reload_window(
        skip_reload_handover: bool,
    ) -> (EngineFixture, BlockHandle, SampleOutcome, bool, usize) {
        let fx = EngineFixture::new();
        let mut receipt_rx = fx.engine.watchdog.subscribe_receipts();
        let (blocking1, gate1) = BlockingSource::new(sample(99 * MIB, None));
        fx.engine.set_watchdog_source(blocking1);
        fx.setup_yaml(
            &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
            CoreOptions::default(),
        )
        .await;
        fx.engine.start_listeners().await;
        gate1.wait_entered().await;
        let gen1 = fx.engine.watchdog.current_generation();
        assert!(
            receipt_rx.try_recv().is_err(),
            "blocked gen 1 sample must not produce a receipt before release"
        );

        let (blocking2, gate2) = BlockingSource::new(sample(99 * MIB, None));
        fx.engine.watchdog.replace_source_without_stop(blocking2);
        fx.write_yaml(&format!(
            "mixed-port: 0\nmemory-limit: {}\nmemory-report-only: true\n",
            100 * MIB
        ));
        let (hook_entered_tx, hook_entered_rx) = tokio::sync::oneshot::channel();
        let (hook_resume_tx, hook_resume_rx) = tokio::sync::oneshot::channel();
        fx.engine
            .test_hooks
            .skip_reload_handover
            .store(skip_reload_handover, Ordering::Relaxed);
        *lock(&fx.engine.test_hooks.after_install) = Some((hook_entered_tx, hook_resume_rx));

        let reload_engine = fx.engine.clone();
        let reload = tokio::spawn(async move { reload_engine.setup(empty_setup()).await });
        tokio::time::timeout(GATE_TIMEOUT, hook_entered_rx)
            .await
            .expect("setup_as reached post-install sync point")
            .unwrap();

        let new_resets = fx.install_spy_outbounds();
        let (new_record, _new_reg) = fx.register_conn();
        gate1.assert_explicitly_released();
        assert!(
            receipt_rx.try_recv().is_err(),
            "gen 1 sample must still be blocked when entering post-install window"
        );
        gate1.release();
        let receipt = tokio::time::timeout(GATE_TIMEOUT, receipt_rx.recv())
            .await
            .expect("gen 1 sample produced explicit verdict receipt")
            .expect("receipt channel stayed open");
        gate1.assert_explicitly_released();
        assert_eq!(receipt.generation, gen1);
        assert_eq!(receipt.sample_seq, 1);
        let closed = new_record.is_closed();
        let resets = new_resets.load(Ordering::SeqCst);

        let _ = hook_resume_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, reload)
            .await
            .expect("reload finished after releasing post-install sync point")
            .unwrap()
            .unwrap();
        fx.engine
            .test_hooks
            .skip_reload_handover
            .store(false, Ordering::Relaxed);
        (fx, gate2, receipt.outcome, closed, resets)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn setup_as_reload_revokes_old_watchdog_before_install_and_drop_stops_task() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let (fx, gate2, outcome, closed, resets) = run_reload_window(false).await;
        assert_eq!(outcome, SampleOutcome::Revoked);
        assert!(!closed && resets == 0);

        gate2.wait_entered().await;
        let gen3_source = CountingSource::new(false, sample(40 * MIB, None));
        fx.engine
            .watchdog
            .replace_source_without_stop(gen3_source.clone());
        let gen_exit = fx.engine.watchdog.exited_notify();
        let gen2_exited = gen_exit.notified();
        tokio::pin!(gen2_exited);
        gen2_exited.as_mut().enable();
        fx.engine.setup(empty_setup()).await.unwrap();
        gate2.assert_explicitly_released();
        gate2.release();
        tokio::time::timeout(GATE_TIMEOUT, gen2_exited)
            .await
            .expect("same-config reload revoked gen 2");
        gate2.assert_explicitly_released();
        tokio::time::timeout(GATE_TIMEOUT, async {
            while gen3_source.samples.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("same-config reload started gen 3");
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        fx.engine.shutdown().await;

        let fx_drop = EngineFixture::new();
        let warn_source = CountingSource::new(false, sample(91 * MIB, None));
        fx_drop.engine.set_watchdog_source(warn_source.clone());
        fx_drop
            .setup_yaml(
                &format!("mixed-port: 0\nmemory-limit: {}\n", 100 * MIB),
                CoreOptions::default(),
            )
            .await;
        fx_drop.engine.start_listeners().await;
        tokio::time::timeout(GATE_TIMEOUT, async {
            while concord_common::pressure::memory_pressure() != MemoryPressure::Warning {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("temp engine published Warning");

        drop(fx_drop);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        let at_drop = warn_source.samples.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(warn_source.samples.load(Ordering::Relaxed), at_drop);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn setup_as_reload_negative_control_fails_within_timeout_without_pre_install_stop() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let (fx, gate2, outcome, closed, resets) = run_reload_window(true).await;
        assert_eq!(outcome, SampleOutcome::Applied { triggered: true });
        let positive_invariant = !closed && resets == 0;
        assert!(
            !positive_invariant && closed && resets > 0,
            "without pre-install stop, stale gen 1 must break (!closed && resets == 0); got closed={closed}, resets={resets}"
        );
        gate2.release();
        gate2.assert_explicitly_released();
        fx.engine.shutdown().await;
        gate2.assert_explicitly_released();
    }

    #[cfg(feature = "mitm")]
    #[tokio::test]
    async fn mitm_rebuild_inherits_arbiter_pressure_without_resurrecting_or_downgrading() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let dir2 = tempfile::tempdir().unwrap();
        let dir3 = tempfile::tempdir().unwrap();
        let fx = EngineFixture::new();
        fx.engine.set_pressure_hold(Duration::from_millis(80));

        fx.engine.set_pressure(3);
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 3);

        fx.engine.set_pressure(1);
        fx.engine.init(dir2.path().to_str().unwrap(), 0).unwrap();
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 3);

        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 0);
        fx.engine.init(dir3.path().to_str().unwrap(), 0).unwrap();
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 0);

        fx.engine.shutdown().await;
    }

    #[tokio::test]
    async fn production_host_actions_close_reset_clear_dns_drain_pools_and_schedule_allocator() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let dns_queries = Arc::new(AtomicUsize::new(0));
        let dns_closes = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dns_port = listener.local_addr().unwrap().port();
        let q_clone = dns_queries.clone();
        let c_clone = dns_closes.clone();
        let dns_srv = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let q = q_clone.clone();
                let c = c_clone.clone();
                tokio::spawn(async move {
                    let mut len = [0u8; 2];
                    while stream.read_exact(&mut len).await.is_ok() {
                        let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
                        if stream.read_exact(&mut query).await.is_err() {
                            break;
                        }
                        q.fetch_add(1, Ordering::SeqCst);
                        let end = 12 + query[12..].iter().position(|b| *b == 0).unwrap() + 5;
                        let mut answer = query[..end].to_vec();
                        answer[2..4].copy_from_slice(&[0x81, 0x80]);
                        answer[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
                        answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4]);
                        answer.extend_from_slice(&[10, 0, 0, 42]);
                        let framed = [&(answer.len() as u16).to_be_bytes()[..], &answer].concat();
                        if stream.write_all(&framed).await.is_err() {
                            break;
                        }
                    }
                    c.fetch_add(1, Ordering::SeqCst);
                });
            }
        });

        let fx = EngineFixture::new();
        fx.setup_yaml(
            &format!(
                "mixed-port: 0\ndns:\n  enable: true\n  nameserver:\n    - tcp://127.0.0.1:{dns_port}\n"
            ),
            CoreOptions::default(),
        )
        .await;

        let runtime = fx.engine.shared.tunnel.runtime().unwrap();
        let ips1 = runtime
            .dns
            .lookup(
                "cached.example",
                IpVersion::Ipv4,
                concord_common::Initiator::Rule,
            )
            .await
            .unwrap();
        assert_eq!(
            ips1.first(IpVersion::Ipv4).unwrap().to_string(),
            "10.0.0.42"
        );
        assert_eq!(dns_queries.load(Ordering::SeqCst), 1);
        let _ = runtime
            .dns
            .lookup(
                "cached.example",
                IpVersion::Ipv4,
                concord_common::Initiator::Rule,
            )
            .await
            .unwrap();
        assert_eq!(dns_queries.load(Ordering::SeqCst), 1);

        let resets = fx.install_spy_outbounds();
        let tun_pool = concord_tun::testing::registered_chunk_pool();
        let caller_tid = std::thread::current().id();
        let alloc_runs = Arc::new(AtomicUsize::new(0));
        let alloc_tids = Arc::new(Mutex::new(Vec::<ThreadId>::new()));
        let tracker = tokio_util::task::TaskTracker::new();
        let host = EngineWatchdogHost {
            table: fx.engine.table.clone(),
            tunnel: fx.engine.shared.tunnel.clone(),
            pressure: fx.engine.pressure.clone(),
            tasks: Tasks::current(tracker.clone(), CancellationToken::new()),
            on_allocator_release: Some(Arc::new({
                let alloc_runs = alloc_runs.clone();
                let alloc_tids = alloc_tids.clone();
                move |tid| {
                    alloc_runs.fetch_add(1, Ordering::SeqCst);
                    lock(&alloc_tids).push(tid);
                }
            })),
        };

        let cfg = WatchdogConfig {
            enabled: true,
            memory_limit: 100 * MIB,
            ..Default::default()
        };
        let mut core = WatchdogCore::new(cfg, false);
        let t0 = Instant::now();

        seed_all_pools(&tun_pool);
        let warn = core.tick(t0, sample(91 * MIB, None), 0);
        apply_outcome(&host, &core, sample(91 * MIB, None), 0, warn);
        assert_all_pools_drained(&tun_pool);
        assert_eq!(alloc_runs.load(Ordering::SeqCst), 0);

        let eased = core.tick(t0 + Duration::from_millis(100), sample(82 * MIB, None), 200);
        apply_outcome(&host, &core, sample(82 * MIB, None), 200, eased);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        seed_all_pools(&tun_pool);
        let idle = core.tick(t0 + Duration::from_millis(200), sample(82 * MIB, None), 50);
        assert!(idle.idle_release);
        apply_outcome(&host, &core, sample(82 * MIB, None), 50, idle);
        assert_all_pools_drained(&tun_pool);

        let (record, _reg) = fx.register_conn();
        seed_all_pools(&tun_pool);
        let trig = core.tick(t0 + Duration::from_millis(300), sample(96 * MIB, None), 1);
        assert!(trig.trigger.is_some());
        apply_outcome(&host, &core, sample(96 * MIB, None), 1, trig);
        assert!(record.is_closed());
        assert!(resets.load(Ordering::SeqCst) > 0);
        assert_all_pools_drained(&tun_pool);

        tokio::time::timeout(Duration::from_secs(2), async {
            while dns_closes.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("DNS TCP upstream connection must be reset");
        let _ = runtime
            .dns
            .lookup(
                "cached.example",
                IpVersion::Ipv4,
                concord_common::Initiator::Rule,
            )
            .await
            .unwrap();
        assert_eq!(dns_queries.load(Ordering::SeqCst), 2);

        tracker.close();
        tracker.wait().await;
        assert_eq!(alloc_runs.load(Ordering::SeqCst), 2);
        {
            let tids = lock(&alloc_tids);
            assert_eq!(tids.len(), 2);
            assert!(
                tids.iter().all(|&tid| tid != caller_tid),
                "allocator release must execute on the Tokio blocking pool"
            );
        }

        dns_srv.abort();
        fx.engine.shutdown().await;
    }

    #[test]
    fn apply_outcome_releases_shared_pools_once_when_warning_and_idle_release_coincide() {
        let spy = SpyHost::new(10);
        let core = WatchdogCore::new(
            WatchdogConfig {
                enabled: true,
                memory_limit: 100 * MIB,
                ..Default::default()
            },
            false,
        );
        let outcome = TickOutcome {
            prev_pressure: MemoryPressure::None,
            pressure: MemoryPressure::Warning,
            trigger: None,
            idle_release: true,
            next_interval: MIN_INTERVAL,
        };
        apply_outcome(&*spy, &core, sample(92 * MIB, None), 10, outcome);
        assert_eq!(spy.released_pools.load(Ordering::Relaxed), 1);
        assert_eq!(spy.purged_alloc.load(Ordering::Relaxed), 1);
    }

    struct ControllableSource {
        support: Mutex<AvailableSupport>,
        probes: AtomicUsize,
        current: Mutex<MemorySample>,
        pause: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    }

    impl ControllableSource {
        fn new(support: AvailableSupport, initial: MemorySample) -> Arc<Self> {
            Arc::new(Self {
                support: Mutex::new(support),
                probes: AtomicUsize::new(0),
                current: Mutex::new(initial),
                pause: Mutex::new(None),
            })
        }

        fn set_support(&self, support: AvailableSupport) {
            *lock(&self.support) = support;
        }

        fn set_sample(&self, next: MemorySample) {
            *lock(&self.current) = next;
        }

        fn arm_pause(&self) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (resume_tx, resume_rx) = std::sync::mpsc::channel();
            *lock(&self.pause) = Some((entered_tx, resume_rx));
            (entered_rx, resume_tx)
        }
    }

    impl MemorySource for ControllableSource {
        fn available_support(&self) -> AvailableSupport {
            self.probes.fetch_add(1, Ordering::Relaxed);
            *lock(&self.support)
        }

        fn sample(&self) -> MemorySample {
            let hook = lock(&self.pause).take();
            if let Some((entered, resume)) = hook {
                let _ = entered.send(());
                let _ = resume.recv();
            }
            *lock(&self.current)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_listeners_revokes_before_false_blocks_open_window_and_clears_before_b_sample() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        let home_dir = fx.dir.path().to_str().unwrap().to_string();
        let src = ControllableSource::new(AvailableSupport::Unsupported, sample(92 * MIB, None));
        let mut receipts = fx.engine.watchdog.subscribe_receipts();
        fx.engine.set_watchdog_source(src.clone());
        fx.engine.set_pressure_hold(Duration::from_millis(20));
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_limit: Some(100 * MIB),
                ..Default::default()
            },
        )
        .await;
        fx.engine.start_listeners().await;

        fx.engine.watchdog.notify_external_pressure();
        tokio::time::timeout(GATE_TIMEOUT, async {
            loop {
                let r = receipts.recv().await.expect("receipt channel open");
                if matches!(r.outcome, SampleOutcome::Applied { .. })
                    && concord_common::pressure::memory_pressure() == MemoryPressure::Warning
                {
                    break;
                }
            }
        })
        .await
        .expect("A armed Warning");
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Warning
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 2);

        // Part A: mid_init + A paused in sample() + stop_listeners + Open before resync.
        let (mid_tx, mid_rx) = std::sync::mpsc::channel();
        let (mid_res_tx, mid_res_rx) = std::sync::mpsc::channel();
        let (pre_resync_tx, pre_resync_rx) = std::sync::mpsc::channel();
        let (pre_resync_res_tx, pre_resync_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.test_hooks.mid_init) = Some((mid_tx, mid_res_rx));
        *lock(&fx.engine.test_hooks.before_resync) = Some((pre_resync_tx, pre_resync_res_rx));
        let reinit = tokio::spawn({
            let e = fx.engine.clone();
            let h = home_dir.clone();
            async move { e.init_async(&h, 7).await }
        });
        assert!(
            tokio::task::spawn_blocking(move || mid_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );

        src.set_sample(sample(98 * MIB, None));
        let (sample_entered, sample_resume) = src.arm_pause();
        fx.engine.watchdog.notify_external_pressure();
        assert!(
            tokio::task::spawn_blocking(move || sample_entered.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );

        let exited = fx.engine.watchdog.exited_notify();
        let wait_exit = exited.notified();
        tokio::pin!(wait_exit);
        wait_exit.as_mut().enable();

        fx.engine.stop_listeners().await;
        assert!(!fx.engine.is_running());
        assert!(fx.engine.watchdog_config().is_none());

        let _ = mid_res_tx.send(());
        assert!(
            tokio::task::spawn_blocking(move || pre_resync_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));

        let (conn, _conn_reg) = fx.register_conn();
        let _ = sample_resume.send(());
        tokio::time::timeout(GATE_TIMEOUT, wait_exit)
            .await
            .expect("revoked A exited after sample returned");
        assert!(
            !conn.is_closed(),
            "revoked A must not execute Critical action in Open before resync"
        );

        let _ = pre_resync_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, reinit)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 0);
        assert!(fx.engine.watchdog_config().is_none());

        // Part B (T3): write B during mid_init deferred window (running=false -> stays PendingClear),
        // verify pool & MITM stay Warning before start_listeners, then start_listeners(B) consumes
        // PendingClear and clears pool & MITM before B's first sample writes pressure.
        src.set_sample(sample(92 * MIB, None));
        fx.engine.start_listeners().await;
        fx.engine.watchdog.notify_external_pressure();
        tokio::time::timeout(GATE_TIMEOUT, async {
            loop {
                let r = receipts.recv().await.expect("receipt channel open");
                if matches!(r.outcome, SampleOutcome::Applied { .. })
                    && concord_common::pressure::memory_pressure() == MemoryPressure::Warning
                {
                    break;
                }
            }
        })
        .await
        .expect("restarted A armed Warning");
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Warning
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 2);

        let (mid2_tx, mid2_rx) = std::sync::mpsc::channel();
        let (mid2_res_tx, mid2_res_rx) = std::sync::mpsc::channel();
        let (pre2_tx, pre2_rx) = std::sync::mpsc::channel();
        let (pre2_res_tx, pre2_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.test_hooks.mid_init) = Some((mid2_tx, mid2_res_rx));
        *lock(&fx.engine.test_hooks.before_resync) = Some((pre2_tx, pre2_res_rx));
        let reinit2 = tokio::spawn({
            let e = fx.engine.clone();
            let h = home_dir.clone();
            async move { e.init_async(&h, 7).await }
        });
        assert!(
            tokio::task::spawn_blocking(move || mid2_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );
        fx.engine.stop_listeners().await;
        // Write B while still inside the deferred mid_init window (running == false).
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(130 * MIB),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        let _ = mid2_res_tx.send(());
        assert!(
            tokio::task::spawn_blocking(move || pre2_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Warning,
            "deferred update(B) with running=false must leave PendingClear unconsumed until start_listeners"
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 2);

        src.set_sample(sample(20 * MIB, None));
        let (b_entered, b_resume) = src.arm_pause();
        let gen_before_start = fx.engine.watchdog.current_generation();
        fx.engine.start_listeners().await;
        fx.engine.watchdog.notify_external_pressure();
        assert!(
            tokio::task::spawn_blocking(move || b_entered.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap(),
            "B must actually enter its first sample"
        );
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None,
            "start_listeners(B) consuming PendingClear must clear pool pressure before B's first sample"
        );
        #[cfg(feature = "mitm")]
        assert_eq!(
            fx.engine.mitm().pressure(),
            0,
            "start_listeners(B) consuming PendingClear must clear MITM pressure before B's first sample"
        );
        assert_eq!(
            fx.engine.watchdog_config().map(|c| c.memory_limit),
            Some(130 * MIB)
        );
        assert!(fx.engine.watchdog.current_generation() > gen_before_start);
        let _ = pre2_res_tx.send(());
        let _ = b_resume.send(());
        tokio::time::timeout(GATE_TIMEOUT, reinit2)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        fx.engine.shutdown().await;

        // Part C (T4): real authority lock-contention handshake (zero sleep) + sequence ordering
        // + cross-drop idempotent generation check when no live sampler remains.
        let fx3 = EngineFixture::new();
        let src3 = ControllableSource::new(AvailableSupport::Unsupported, sample(98 * MIB, None));
        fx3.engine.set_watchdog_source(src3.clone());
        fx3.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_limit: Some(100 * MIB),
                ..Default::default()
            },
        )
        .await;
        fx3.engine.start_listeners().await;
        let (conn3, _conn3_reg) = fx3.register_conn();

        let (perm_tx, perm_rx) = std::sync::mpsc::channel();
        let (perm_res_tx, perm_res_rx) = std::sync::mpsc::channel();
        *lock(&fx3.engine.watchdog.hooks.pause_after_action_permit) = Some((perm_tx, perm_res_rx));
        let apply_count = Arc::new(AtomicUsize::new(0));
        let seq = Arc::new(AtomicUsize::new(0));
        let action_done_seq = Arc::new(AtomicUsize::new(0));
        let running_false_seq = Arc::new(AtomicUsize::new(0));
        let count_at_false = Arc::new(AtomicUsize::new(usize::MAX));
        {
            let count = apply_count.clone();
            let seq = seq.clone();
            let done_seq = action_done_seq.clone();
            *lock(&fx3.engine.watchdog.hooks.on_after_apply_outcome) = Some(Arc::new(move || {
                count.fetch_add(1, Ordering::SeqCst);
                done_seq.store(seq.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            }));
        }
        {
            let count = apply_count.clone();
            let seq = seq.clone();
            let false_seq = running_false_seq.clone();
            let at_false = count_at_false.clone();
            *lock(&fx3.engine.test_hooks.on_running_change) = Some(Arc::new(move |running| {
                if !running {
                    at_false.store(count.load(Ordering::SeqCst), Ordering::SeqCst);
                    false_seq.store(seq.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                }
            }));
        }
        let (contend_tx, contend_rx) = std::sync::mpsc::channel();
        *lock(&fx3.engine.watchdog.hooks.on_authority_contended) = Some(Arc::new(move || {
            let _ = contend_tx.send(());
        }));
        let gen_obs = fx3.engine.watchdog.observe_generations();
        let exited = fx3.engine.watchdog.exited_notify();
        let loop_exit = exited.notified();
        tokio::pin!(loop_exit);

        fx3.engine.watchdog.notify_external_pressure();
        assert!(
            tokio::task::spawn_blocking(move || perm_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );
        assert_eq!(fx3.engine.pressure.phase_kind(), PhaseKind::Open(1));

        let sd_guard = fx3.engine.pressure.begin_shutdown().await.expect(
            "enter Draining(1) before seal_discard so stop_listeners hits Rejected with live A",
        );
        assert_eq!(fx3.engine.pressure.phase_kind(), PhaseKind::Draining(1));

        let stop_task = tokio::spawn({
            let e = fx3.engine.clone();
            async move { e.stop_listeners().await }
        });
        assert!(
            tokio::task::spawn_blocking(move || contend_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap(),
            "stop_listeners Rejected branch must genuinely contend on authority held by A"
        );
        assert!(
            fx3.engine.is_running(),
            "stop_listeners must not publish running=false while A still holds authority under Draining"
        );
        assert_eq!(apply_count.load(Ordering::SeqCst), 0);

        let _ = perm_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, stop_task)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(GATE_TIMEOUT, &mut loop_exit)
            .await
            .expect("revoked watchdog sampler loop must exit promptly");
        let snapshot_at_false = count_at_false.load(Ordering::SeqCst);
        assert_eq!(action_done_seq.load(Ordering::SeqCst), 1);
        assert_eq!(running_false_seq.load(Ordering::SeqCst), 2);
        assert_eq!(snapshot_at_false, 1);
        assert!(!fx3.engine.is_running());
        assert!(conn3.is_closed());
        fx3.engine.pressure.wait_drained().await;
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        sd_guard.finish();
        assert_eq!(
            apply_count.load(Ordering::SeqCst),
            snapshot_at_false,
            "cumulative action count must stay unchanged after running=false through old loop exit"
        );
        let gen_after_stop = gen_obs.load(Ordering::SeqCst);
        fx3.engine.watchdog.seal_discard();
        assert_eq!(
            gen_obs.load(Ordering::SeqCst),
            gen_after_stop,
            "redundant seal_discard with no live sampler must not advance generation"
        );
        drop(fx3);
        assert_eq!(
            gen_obs.load(Ordering::SeqCst),
            gen_after_stop,
            "Engine::drop and MemoryWatchdog::drop with no live sampler must not advance generation"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reload_handover_isolates_blocked_sample_preserves_proven_and_publishes_applied_unlocked()
     {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;

        struct AppliedConfigSink {
            engine: Mutex<Option<std::sync::Weak<Engine>>>,
            observed: Mutex<Vec<Option<WatchdogConfig>>>,
        }

        impl EventSink for AppliedConfigSink {
            fn enabled(&self) -> bool {
                true
            }
            fn publish(&self, event: concord_common::CoreEvent) {
                if let concord_common::CoreEvent::State(change) = event
                    && change.change == concord_common::Change::Applied
                    && let Some(engine) = lock(&self.engine).as_ref().and_then(|w| w.upgrade())
                {
                    lock(&self.observed).push(engine.watchdog_config());
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let home_dir = dir.path().to_str().unwrap().to_string();
        let sink = Arc::new(AppliedConfigSink {
            engine: Mutex::new(None),
            observed: Mutex::new(Vec::new()),
        });
        let engine = Engine::new(EngineConfig {
            android: false,
            platform: Arc::new(concord_platform::NativePlatform::default()) as Arc<dyn Platform>,
            sink: sink.clone() as Arc<dyn EventSink>,
        });
        *lock(&sink.engine) = Some(Arc::downgrade(&engine));
        engine.init(&home_dir, 0).unwrap();

        let src = ControllableSource::new(
            AvailableSupport::Supported,
            sample(20 * MIB, Some(40 * MIB)),
        );
        let mut receipts = engine.watchdog.subscribe_receipts();
        engine.set_watchdog_source(src.clone());
        engine.set_pressure_hold(Duration::from_millis(20));

        std::fs::write(dir.path().join("config.yaml"), "mixed-port: 0\n").unwrap();
        engine
            .setup(SetupRequest {
                base: None,
                selected: Default::default(),
                options: CoreOptions {
                    memory_watchdog: Some(true),
                    ..Default::default()
                },
            })
            .await
            .unwrap();
        engine.start_listeners().await;
        let orig_cfg = engine.watchdog_config().expect("Available active");
        assert!(orig_cfg.enabled && orig_cfg.memory_limit == 0);
        let probes_initial = src.probes.load(Ordering::Relaxed);
        assert_eq!(probes_initial, 1);

        // Arm Warning in Available mode (40 MiB available <= 2 * 32 MiB = 64 MiB).
        engine.watchdog.notify_external_pressure();
        tokio::time::timeout(GATE_TIMEOUT, async {
            loop {
                let r = receipts.recv().await.expect("receipt channel open");
                if matches!(r.outcome, SampleOutcome::Applied { .. })
                    && concord_common::pressure::memory_pressure() == MemoryPressure::Warning
                {
                    break;
                }
            }
        })
        .await
        .expect("Available watchdog armed Warning");
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Warning
        );

        // Sub-scenario A: mid_init + A blocked in sample() + consecutive reloads & interleaved
        // Unknown update preserve `PendingClear.proven` and publish Applied outside slot lock.
        let (mid_tx, mid_rx) = std::sync::mpsc::channel();
        let (mid_res_tx, mid_res_rx) = std::sync::mpsc::channel();
        *lock(&engine.test_hooks.mid_init) = Some((mid_tx, mid_res_rx));
        let reinit = tokio::spawn({
            let e = engine.clone();
            let h = home_dir.clone();
            async move { e.init_async(&h, 7).await }
        });
        assert!(
            tokio::task::spawn_blocking(move || mid_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );

        src.set_sample(sample(20 * MIB, Some(10 * MIB)));
        let (sample_entered, sample_resume) = src.arm_pause();
        engine.watchdog.notify_external_pressure();
        assert!(
            tokio::task::spawn_blocking(move || sample_entered.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );

        let exited = engine.watchdog.exited_notify();
        let wait_exit = exited.notified();
        tokio::pin!(wait_exit);
        wait_exit.as_mut().enable();

        // Reload #1 with identical Available config: zero probe, does not block on A's sample().
        lock(&sink.observed).clear();
        engine
            .setup(SetupRequest {
                base: None,
                selected: Default::default(),
                options: CoreOptions {
                    memory_watchdog: Some(true),
                    ..Default::default()
                },
            })
            .await
            .unwrap();
        assert_eq!(
            src.probes.load(Ordering::Relaxed),
            probes_initial,
            "same-config reload must reuse proven Available policy without re-probing"
        );
        assert_eq!(
            *lock(&sink.observed),
            vec![None],
            "Applied sink must read watchdog_config() outside slot lock without self-deadlock"
        );

        // Unblock A's Critical sample: A must observe revocation and exit without affecting new runtime.
        let _ = sample_resume.send(());
        tokio::time::timeout(GATE_TIMEOUT, wait_exit)
            .await
            .expect("blocked old sampler exited on revocation");

        // Now probe fails (Unknown): interleaved update + Reload #2 must both keep `proven`.
        src.set_support(AvailableSupport::Unknown);
        engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_safety_margin: Some(16 * MIB),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        engine
            .setup(SetupRequest {
                base: None,
                selected: Default::default(),
                options: CoreOptions {
                    memory_safety_margin: Some(24 * MIB),
                    ..Default::default()
                },
            })
            .await
            .unwrap();

        let _ = mid_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, reinit)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            engine.watchdog_config(),
            Some(orig_cfg),
            "consecutive reloads + Unknown update must preserve proven Available policy"
        );

        // Verify live Open reload publishes committed config to Applied sink outside slot lock.
        lock(&sink.observed).clear();
        src.set_support(AvailableSupport::Supported);
        engine
            .setup(SetupRequest {
                base: None,
                selected: Default::default(),
                options: CoreOptions {
                    memory_limit: Some(100 * MIB),
                    memory_safety_margin: Some(0),
                    ..Default::default()
                },
            })
            .await
            .unwrap();
        assert_eq!(
            lock(&sink.observed)
                .last()
                .and_then(|c| c.map(|x| x.memory_limit)),
            Some(100 * MIB),
            "Open reload Applied sink must observe post-commit watchdog config"
        );

        // Sub-scenario B (T6): Warning -> block Critical sample on A -> mid_init -> disable reload
        // -> register new-runtime connection -> Unknown update C -> Open before resync: release A,
        // verify old generation exits and new connection stays open, then resync clears pressure
        // and keeps disabled, then C re-probes and starts.
        src.set_sample(sample(92 * MIB, None));
        engine.watchdog.notify_external_pressure();
        tokio::time::timeout(GATE_TIMEOUT, async {
            loop {
                let r = receipts.recv().await.expect("receipt channel open");
                if matches!(r.outcome, SampleOutcome::Applied { .. })
                    && concord_common::pressure::memory_pressure() == MemoryPressure::Warning
                {
                    break;
                }
            }
        })
        .await
        .expect("100 MiB watchdog armed Warning");
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Warning
        );

        src.set_sample(sample(98 * MIB, None));
        let (crit_entered, crit_resume) = src.arm_pause();
        engine.watchdog.notify_external_pressure();
        assert!(
            tokio::task::spawn_blocking(move || crit_entered.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );
        let exited_b = engine.watchdog.exited_notify();
        let wait_exit_b = exited_b.notified();
        tokio::pin!(wait_exit_b);
        wait_exit_b.as_mut().enable();

        let (mid2_tx, mid2_rx) = std::sync::mpsc::channel();
        let (mid2_res_tx, mid2_res_rx) = std::sync::mpsc::channel();
        let (pre_resync_b_tx, pre_resync_b_rx) = std::sync::mpsc::channel();
        let (pre_resync_b_res_tx, pre_resync_b_res_rx) = std::sync::mpsc::channel();
        *lock(&engine.test_hooks.mid_init) = Some((mid2_tx, mid2_res_rx));
        *lock(&engine.test_hooks.before_resync) = Some((pre_resync_b_tx, pre_resync_b_res_rx));
        let reinit2 = tokio::spawn({
            let e = engine.clone();
            let h = home_dir.clone();
            async move { e.init_async(&h, 7).await }
        });
        assert!(
            tokio::task::spawn_blocking(move || mid2_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );

        // Reload to explicit disabled -> PendingClear { proven: None, next: Disable(Explicit) }.
        engine
            .setup(SetupRequest {
                base: None,
                selected: Default::default(),
                options: CoreOptions {
                    memory_watchdog: Some(false),
                    memory_limit: Some(0),
                    memory_safety_margin: Some(0),
                    memory_report_only: Some(false),
                    ..Default::default()
                },
            })
            .await
            .unwrap();
        let (conn_new, _conn_new_reg) = EngineFixture::register_conn_on(&engine.table);

        // Update C requiring probe, probe returns Unknown: must keep outer PendingClear!
        src.set_support(AvailableSupport::Unknown);
        engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_watchdog: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();

        let _ = mid2_res_tx.send(());
        assert!(
            tokio::task::spawn_blocking(move || pre_resync_b_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );
        assert_eq!(engine.pressure.phase_kind(), PhaseKind::Open(0));
        let _ = crit_resume.send(());
        tokio::time::timeout(GATE_TIMEOUT, wait_exit_b)
            .await
            .expect("revoked A exited during disable reload");
        assert!(
            !conn_new.is_closed(),
            "revoked A must not close new runtime connection after Open transition"
        );

        let _ = pre_resync_b_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, reinit2)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None,
            "PendingClear with proven=None followed by Unknown update must still clear old Warning"
        );
        #[cfg(feature = "mitm")]
        assert_eq!(engine.mitm().pressure(), 0);
        assert!(
            engine.watchdog_config().is_none(),
            "C must not start while probe was Unknown"
        );

        // Retry same C after probe recovers: must re-probe and start C.
        src.set_support(AvailableSupport::Supported);
        let probes_before_retry = src.probes.load(Ordering::Relaxed);
        engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_watchdog: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(src.probes.load(Ordering::Relaxed), probes_before_retry + 1);
        assert!(engine.watchdog_config().is_some());
        engine.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn update_unknown_preserves_available_cancels_pending_start_and_dedups_unsupported_and_repeat_b()
     {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        let home_dir = fx.dir.path().to_str().unwrap().to_string();
        let src = ControllableSource::new(
            AvailableSupport::Supported,
            sample(20 * MIB, Some(200 * MIB)),
        );
        fx.engine.set_watchdog_source(src.clone());
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_watchdog: Some(true),
                ..Default::default()
            },
        )
        .await;
        fx.engine.start_listeners().await;
        let gen_avail = fx.engine.watchdog.current_generation();
        let cfg_avail = fx.engine.watchdog_config().unwrap();
        assert_eq!(src.probes.load(Ordering::Relaxed), 1);

        // 1. Live Available + Unknown: unchanged update skips probe; changed update keeps gen.
        src.set_support(AvailableSupport::Unknown);
        fx.engine
            .update(UpdateRequest {
                log_level: Some("warning".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(src.probes.load(Ordering::Relaxed), 1);
        assert_eq!(fx.engine.watchdog.current_generation(), gen_avail);

        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_safety_margin: Some(16 * MIB),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(src.probes.load(Ordering::Relaxed), 2);
        assert_eq!(fx.engine.watchdog.current_generation(), gen_avail);
        assert_eq!(fx.engine.watchdog_config(), Some(cfg_avail));

        // 2. Disable -> Stopped -> PendingStart(B) + C(Unknown) cancels B, next C retries.
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_watchdog: Some(false),
                    memory_safety_margin: Some(0),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(fx.engine.watchdog_config().is_none());

        let (mid_tx, mid_rx) = std::sync::mpsc::channel();
        let (mid_res_tx, mid_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.test_hooks.mid_init) = Some((mid_tx, mid_res_rx));
        let reinit = tokio::spawn({
            let e = fx.engine.clone();
            let h = home_dir.clone();
            async move { e.init_async(&h, 7).await }
        });
        assert!(
            tokio::task::spawn_blocking(move || mid_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(120 * MIB),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        src.set_support(AvailableSupport::Unknown);
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(0),
                    memory_watchdog: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        let _ = mid_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, reinit)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            fx.engine.watchdog_config().is_none(),
            "superseded PendingStart(B) must be cancelled on Unknown C"
        );

        // 3. Definitive Unsupported(cfg): repeating identical cfg must NOT re-probe.
        src.set_support(AvailableSupport::Unsupported);
        let probes_before_unsup = src.probes.load(Ordering::Relaxed);
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_watchdog: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(src.probes.load(Ordering::Relaxed), probes_before_unsup + 1);
        assert!(fx.engine.watchdog_config().is_none());
        fx.engine
            .update(UpdateRequest {
                log_level: Some("info".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(
            src.probes.load(Ordering::Relaxed),
            probes_before_unsup + 1,
            "repeated identical Unsupported config must not re-probe"
        );

        // 4. mid_init repeated B skips re-probe; Open-before-resync update(A) restores A same gen,
        // while resync-first commits B and subsequent update(A) switches back cleanly.
        src.set_support(AvailableSupport::Supported);
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(100 * MIB),
                    memory_watchdog: Some(false),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        let gen_a = fx.engine.watchdog.current_generation();

        let (m2_tx, m2_rx) = std::sync::mpsc::channel();
        let (m2_res_tx, m2_res_rx) = std::sync::mpsc::channel();
        let (pr_tx, pr_rx) = std::sync::mpsc::channel();
        let (pr_res_tx, pr_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.test_hooks.mid_init) = Some((m2_tx, m2_res_rx));
        *lock(&fx.engine.test_hooks.before_resync) = Some((pr_tx, pr_res_rx));
        let reinit2 = tokio::spawn({
            let e = fx.engine.clone();
            let h = home_dir.clone();
            async move { e.init_async(&h, 7).await }
        });
        assert!(
            tokio::task::spawn_blocking(move || m2_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );
        let probes_before_b = src.probes.load(Ordering::Relaxed);
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(0),
                    memory_watchdog: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(src.probes.load(Ordering::Relaxed), probes_before_b + 1);
        fx.engine
            .update(UpdateRequest {
                log_level: Some("debug".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(
            src.probes.load(Ordering::Relaxed),
            probes_before_b + 1,
            "repeating identical pending B must not re-probe"
        );

        let _ = m2_res_tx.send(());
        assert!(
            tokio::task::spawn_blocking(move || pr_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(0));
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(100 * MIB),
                    memory_watchdog: Some(false),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(fx.engine.watchdog.current_generation(), gen_a);
        assert_eq!(
            fx.engine.watchdog_config().map(|c| c.memory_limit),
            Some(100 * MIB)
        );
        let _ = pr_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, reinit2)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(fx.engine.watchdog.current_generation(), gen_a);

        // Opposite order: resync wins first (commits B), then update(A) commits new generation.
        let (m3_tx, m3_rx) = std::sync::mpsc::channel();
        let (m3_res_tx, m3_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.test_hooks.mid_init) = Some((m3_tx, m3_res_rx));
        let reinit3 = tokio::spawn({
            let e = fx.engine.clone();
            let h = home_dir.clone();
            async move { e.init_async(&h, 7).await }
        });
        assert!(
            tokio::task::spawn_blocking(move || m3_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(0),
                    memory_watchdog: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        let _ = m3_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, reinit3)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let gen_b = fx.engine.watchdog.current_generation();
        assert!(gen_b > gen_a);
        assert_eq!(fx.engine.watchdog_config().map(|c| c.memory_limit), Some(0));
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(100 * MIB),
                    memory_watchdog: Some(false),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(fx.engine.watchdog.current_generation() > gen_b);
        assert_eq!(
            fx.engine.watchdog_config().map(|c| c.memory_limit),
            Some(100 * MIB)
        );
        fx.engine.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn t1_open_reload_from_warning_clears_pressure_once_before_successor_writes() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        let src = ControllableSource::new(AvailableSupport::Unsupported, sample(92 * MIB, None));
        let mut receipts = fx.engine.watchdog.subscribe_receipts();
        fx.engine.set_watchdog_source(src.clone());
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_limit: Some(100 * MIB),
                ..Default::default()
            },
        )
        .await;
        fx.engine.start_listeners().await;
        fx.engine.watchdog.notify_external_pressure();
        tokio::time::timeout(GATE_TIMEOUT, async {
            loop {
                let r = receipts.recv().await.expect("receipt channel open");
                if matches!(r.outcome, SampleOutcome::Applied { .. })
                    && concord_common::pressure::memory_pressure() == MemoryPressure::Warning
                {
                    break;
                }
            }
        })
        .await
        .expect("A armed Warning");
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Warning
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 2);

        let pub_before = fx.engine.pressure.publish_count();
        src.set_sample(sample(20 * MIB, None));
        let (b_entered, b_resume) = src.arm_pause();
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_limit: Some(140 * MIB),
                ..Default::default()
            },
        )
        .await;
        fx.engine.watchdog.notify_external_pressure();
        assert!(
            tokio::task::spawn_blocking(move || b_entered.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap(),
            "successor B must enter its first sample"
        );
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None,
            "Open reload must clear pool Warning before B writes pressure"
        );
        #[cfg(feature = "mitm")]
        assert_eq!(
            fx.engine.mitm().pressure(),
            0,
            "Open reload must clear MITM pressure before B writes pressure"
        );
        assert_eq!(
            fx.engine.pressure.publish_count(),
            pub_before + 1,
            "Open reload must publish pressure clear exactly once"
        );
        assert_eq!(
            fx.engine.watchdog_config().map(|c| c.memory_limit),
            Some(140 * MIB)
        );
        let _ = b_resume.send(());
        fx.engine.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn t2a_consecutive_reload_keeps_proven_over_uncommissioned_b_and_dedups_b() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        let home_dir = fx.dir.path().to_str().unwrap().to_string();
        let src = ControllableSource::new(
            AvailableSupport::Supported,
            sample(20 * MIB, Some(200 * MIB)),
        );
        fx.engine.set_watchdog_source(src.clone());
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_watchdog: Some(true),
                ..Default::default()
            },
        )
        .await;
        fx.engine.start_listeners().await;
        let cfg_a = fx.engine.watchdog_config().expect("A active");
        assert_eq!(src.probes.load(Ordering::Relaxed), 1);

        let (mid_tx, mid_rx) = std::sync::mpsc::channel();
        let (mid_res_tx, mid_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.test_hooks.mid_init) = Some((mid_tx, mid_res_rx));
        let reinit = tokio::spawn({
            let e = fx.engine.clone();
            let h = home_dir.clone();
            async move { e.init_async(&h, 7).await }
        });
        assert!(
            tokio::task::spawn_blocking(move || mid_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );

        // Reload to runnable candidate B (not commissioned yet): probes once.
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_watchdog: Some(true),
                memory_safety_margin: Some(16 * MIB),
                ..Default::default()
            },
        )
        .await;
        let probes_after_b = src.probes.load(Ordering::Relaxed);
        assert_eq!(probes_after_b, 2);

        // Repeat B via both production setup and update: zero extra probes.
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_watchdog: Some(true),
                memory_safety_margin: Some(16 * MIB),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(src.probes.load(Ordering::Relaxed), probes_after_b);
        fx.engine
            .update(UpdateRequest {
                log_level: Some("debug".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(src.probes.load(Ordering::Relaxed), probes_after_b);

        // Now C probes Unknown via both update and setup: must fall back to proven A, not B.
        src.set_support(AvailableSupport::Unknown);
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_safety_margin: Some(24 * MIB),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_watchdog: Some(true),
                memory_safety_margin: Some(28 * MIB),
                ..Default::default()
            },
        )
        .await;

        let _ = mid_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, reinit)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            fx.engine.watchdog_config(),
            Some(cfg_a),
            "uncommissioned candidate B must not replace proven A when C probes Unknown"
        );
        fx.engine.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn t2b_staged_unsupported_b_dedups_and_preserves_proven_across_setup_and_update() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        let home_dir = fx.dir.path().to_str().unwrap().to_string();
        let src = ControllableSource::new(
            AvailableSupport::Supported,
            sample(20 * MIB, Some(200 * MIB)),
        );
        fx.engine.set_watchdog_source(src.clone());
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_watchdog: Some(true),
                ..Default::default()
            },
        )
        .await;
        fx.engine.start_listeners().await;
        let cfg_a = fx.engine.watchdog_config().expect("A active");

        let (mid_tx, mid_rx) = std::sync::mpsc::channel();
        let (mid_res_tx, mid_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.test_hooks.mid_init) = Some((mid_tx, mid_res_rx));
        let reinit = tokio::spawn({
            let e = fx.engine.clone();
            let h = home_dir.clone();
            async move { e.init_async(&h, 7).await }
        });
        assert!(
            tokio::task::spawn_blocking(move || mid_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );

        src.set_support(AvailableSupport::Unsupported);
        let probes_before_b = src.probes.load(Ordering::Relaxed);
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_watchdog: Some(true),
                memory_safety_margin: Some(16 * MIB),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(src.probes.load(Ordering::Relaxed), probes_before_b + 1);

        // Repeat staged Unsupported(B) via both setup and update: zero extra probes.
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_watchdog: Some(true),
                memory_safety_margin: Some(16 * MIB),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(src.probes.load(Ordering::Relaxed), probes_before_b + 1);
        fx.engine
            .update(UpdateRequest {
                log_level: Some("warning".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(src.probes.load(Ordering::Relaxed), probes_before_b + 1);

        // Unknown C via setup and update must still restore proven A.
        src.set_support(AvailableSupport::Unknown);
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_watchdog: Some(true),
                memory_safety_margin: Some(24 * MIB),
                ..Default::default()
            },
        )
        .await;
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_safety_margin: Some(28 * MIB),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();

        let _ = mid_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, reinit)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            fx.engine.watchdog_config(),
            Some(cfg_a),
            "staged Unsupported(B) must not clear proven A"
        );
        fx.engine.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn t2c_deferred_update_preserves_proven_and_pending_start_dedups_repeat_b() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        let home_dir = fx.dir.path().to_str().unwrap().to_string();
        let src = ControllableSource::new(
            AvailableSupport::Supported,
            sample(20 * MIB, Some(200 * MIB)),
        );
        fx.engine.set_watchdog_source(src.clone());
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_watchdog: Some(true),
                ..Default::default()
            },
        )
        .await;
        fx.engine.start_listeners().await;
        let cfg_a = fx.engine.watchdog_config().expect("A active");

        // (i) PendingClear { proven: Some(A) } -> ordinary update(Unsupported B) -> update(Unknown C) -> A.
        let (mid_tx, mid_rx) = std::sync::mpsc::channel();
        let (mid_res_tx, mid_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.test_hooks.mid_init) = Some((mid_tx, mid_res_rx));
        let reinit = tokio::spawn({
            let e = fx.engine.clone();
            let h = home_dir.clone();
            async move { e.init_async(&h, 7).await }
        });
        assert!(
            tokio::task::spawn_blocking(move || mid_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_watchdog: Some(true),
                ..Default::default()
            },
        )
        .await;
        src.set_support(AvailableSupport::Unsupported);
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_safety_margin: Some(16 * MIB),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        src.set_support(AvailableSupport::Unknown);
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_safety_margin: Some(24 * MIB),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        let _ = mid_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, reinit)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            fx.engine.watchdog_config(),
            Some(cfg_a),
            "ordinary deferred update(Unsupported B) must preserve proven A"
        );

        // (ii) PendingStart(B) repeated via setup and update: zero extra probes.
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_watchdog: Some(false),
                    memory_safety_margin: Some(0),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(fx.engine.watchdog_config().is_none());

        let (mid2_tx, mid2_rx) = std::sync::mpsc::channel();
        let (mid2_res_tx, mid2_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.test_hooks.mid_init) = Some((mid2_tx, mid2_res_rx));
        let reinit2 = tokio::spawn({
            let e = fx.engine.clone();
            let h = home_dir.clone();
            async move { e.init_async(&h, 7).await }
        });
        assert!(
            tokio::task::spawn_blocking(move || mid2_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );
        src.set_support(AvailableSupport::Supported);
        let probes_before_ps = src.probes.load(Ordering::Relaxed);
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_watchdog: Some(true),
                    memory_safety_margin: Some(16 * MIB),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(src.probes.load(Ordering::Relaxed), probes_before_ps + 1);
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_watchdog: Some(true),
                memory_safety_margin: Some(16 * MIB),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(src.probes.load(Ordering::Relaxed), probes_before_ps + 1);
        fx.engine
            .update(UpdateRequest {
                log_level: Some("info".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(src.probes.load(Ordering::Relaxed), probes_before_ps + 1);

        let _ = mid2_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, reinit2)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            fx.engine.watchdog_config().map(|c| c.safety_margin),
            Some(16 * MIB)
        );
        fx.engine.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn t5_draining_rejects_permitted_clear_and_clears_once_on_final_guard_drop() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;
        let fx = EngineFixture::new();
        let home_dir = fx.dir.path().to_str().unwrap().to_string();
        let src = ControllableSource::new(AvailableSupport::Unsupported, sample(92 * MIB, None));
        let mut receipts = fx.engine.watchdog.subscribe_receipts();
        fx.engine.set_watchdog_source(src.clone());
        fx.setup_yaml(
            "mixed-port: 0\n",
            CoreOptions {
                memory_limit: Some(100 * MIB),
                ..Default::default()
            },
        )
        .await;
        fx.engine.start_listeners().await;
        fx.engine.watchdog.notify_external_pressure();
        tokio::time::timeout(GATE_TIMEOUT, async {
            loop {
                let r = receipts.recv().await.expect("receipt channel open");
                if matches!(r.outcome, SampleOutcome::Applied { .. })
                    && concord_common::pressure::memory_pressure() == MemoryPressure::Warning
                {
                    break;
                }
            }
        })
        .await
        .expect("A armed Warning");
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::Warning
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 2);

        let (mid_tx, mid_rx) = std::sync::mpsc::channel();
        let (mid_res_tx, mid_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.test_hooks.mid_init) = Some((mid_tx, mid_res_rx));
        let reinit = tokio::spawn({
            let e = fx.engine.clone();
            let h = home_dir.clone();
            async move { e.init_async(&h, 7).await }
        });
        assert!(
            tokio::task::spawn_blocking(move || mid_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );
        // Defer explicit disable onto live Warning watchdog.
        fx.engine
            .update(UpdateRequest {
                options: Some(CoreOptions {
                    memory_limit: Some(0),
                    memory_watchdog: Some(false),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();

        let (perm_tx, perm_rx) = std::sync::mpsc::channel();
        let (perm_res_tx, perm_res_rx) = std::sync::mpsc::channel();
        *lock(&fx.engine.watchdog.hooks.pause_configure_with_permit) = Some((perm_tx, perm_res_rx));
        let _ = mid_res_tx.send(());
        assert!(
            tokio::task::spawn_blocking(move || perm_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap()
        );
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Open(1));

        let pub_before = fx.engine.pressure.publish_count();
        let clear_before = fx.engine.pressure.clear_count();
        let observed = Arc::new(Mutex::new(
            None::<(PhaseKind, MemoryPressure, i32, usize, usize)>,
        ));
        {
            let obs = observed.clone();
            let engine = fx.engine.clone();
            *lock(&fx.engine.watchdog.hooks.on_commit_boundary) = Some(Arc::new(move || {
                #[cfg(feature = "mitm")]
                let mitm = engine.mitm().pressure();
                #[cfg(not(feature = "mitm"))]
                let mitm = 0;
                *lock(&obs) = Some((
                    engine.pressure.phase_kind(),
                    concord_common::pressure::memory_pressure(),
                    mitm,
                    engine.pressure.publish_count(),
                    engine.pressure.clear_count(),
                ));
            }));
        }

        let sd_guard = fx
            .engine
            .pressure
            .begin_shutdown()
            .await
            .expect("seal into Draining(1)");
        assert_eq!(fx.engine.pressure.phase_kind(), PhaseKind::Draining(1));

        let _ = perm_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, reinit)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        *lock(&fx.engine.watchdog.hooks.on_commit_boundary) = None;

        let (phase_mid, pool_mid, mitm_mid, pub_mid, clear_mid) =
            lock(&observed).expect("on_commit_boundary ran after clear_watchdog_with_permit");
        assert_eq!(phase_mid, PhaseKind::Draining(1));
        assert_eq!(
            pool_mid,
            MemoryPressure::Warning,
            "clear_watchdog_with_permit must NOT write pressure while Draining"
        );
        #[cfg(feature = "mitm")]
        assert_eq!(mitm_mid, 2);
        let _ = mitm_mid;
        assert_eq!(pub_mid, pub_before);
        assert_eq!(clear_mid, clear_before);

        fx.engine.pressure.wait_drained().await;
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
        #[cfg(feature = "mitm")]
        assert_eq!(fx.engine.mitm().pressure(), 0);
        assert_eq!(fx.engine.pressure.clear_count(), clear_before + 1);
        assert_eq!(fx.engine.pressure.publish_count(), pub_before + 1);
        sd_guard.finish();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn t7_off_lock_probe_discards_stale_result_on_concurrent_slot_epoch_change() {
        let _guard = PROCESS_PRESSURE_LOCK.lock().await;

        struct StagedProbeSource {
            answers: Mutex<std::collections::VecDeque<AvailableSupport>>,
            pause_first:
                Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
            probes: AtomicUsize,
        }

        impl MemorySource for StagedProbeSource {
            fn available_support(&self) -> AvailableSupport {
                self.probes.fetch_add(1, Ordering::SeqCst);
                let answer = lock(&self.answers)
                    .pop_front()
                    .unwrap_or(AvailableSupport::Unsupported);
                let hook = lock(&self.pause_first).take();
                if let Some((entered, resume)) = hook {
                    let _ = entered.send(());
                    assert!(
                        resume.recv_timeout(GATE_TIMEOUT).is_ok(),
                        "staged probe pause timed out waiting for test resume"
                    );
                }
                answer
            }

            fn sample(&self) -> MemorySample {
                sample(20 * MIB, Some(200 * MIB))
            }
        }

        // Sub-case A: configure(C) pauses off-lock with stale Supported while another thread
        // mutates slot_epoch; upon resume, stale Supported is discarded and fresh Unsupported wins.
        let fx = EngineFixture::new();
        let (p_tx, p_rx) = std::sync::mpsc::channel();
        let (p_res_tx, p_res_rx) = std::sync::mpsc::channel();
        let src = Arc::new(StagedProbeSource {
            answers: Mutex::new(std::collections::VecDeque::from([
                AvailableSupport::Supported,
                AvailableSupport::Unsupported,
                AvailableSupport::Unsupported,
            ])),
            pause_first: Mutex::new(Some((p_tx, p_res_rx))),
            probes: AtomicUsize::new(0),
        });
        fx.engine.set_watchdog_source(src.clone());
        fx.setup_yaml(
            "mixed-port: 0\nproxy-groups:\n  - {name: G, type: select, proxies: [DIRECT, REJECT]}\nrules:\n  - MATCH,G\n",
            CoreOptions::default(),
        )
        .await;
        fx.engine.start_listeners().await;

        let cfg_c = WatchdogConfig {
            enabled: true,
            memory_limit: 0,
            safety_margin: 16 * MIB,
            report_only: false,
        };
        let cfg_d = WatchdogConfig {
            enabled: true,
            memory_limit: 0,
            safety_margin: 24 * MIB,
            report_only: false,
        };
        let t1 = std::thread::spawn({
            let e = fx.engine.clone();
            move || e.watchdog.configure(cfg_c)
        });
        assert!(
            tokio::task::spawn_blocking(move || p_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap(),
            "t1 must pause inside off-lock probe"
        );
        // Slot lock is NOT held while probing: concurrent configure(D) advances slot_epoch immediately.
        fx.engine.watchdog.configure(cfg_d);
        assert!(fx.engine.watchdog_config().is_none());

        let _ = p_res_tx.send(());
        tokio::task::spawn_blocking(move || t1.join().unwrap())
            .await
            .unwrap();
        assert!(
            fx.engine.watchdog_config().is_none(),
            "stale Supported probe from superseded slot_epoch must be discarded"
        );
        assert_eq!(src.probes.load(Ordering::SeqCst), 3);

        // Sub-case B: real setup reload pauses off-lock in Open phase with stale Supported;
        // peer acquires Engine.intent and mutates slot_epoch while remaining Open; reload must
        // discard stale Supported, re-probe fresh Unsupported, and install Stopped(Unsupported).
        let cfg_e = WatchdogConfig {
            enabled: true,
            memory_limit: 0,
            safety_margin: 40 * MIB,
            report_only: false,
        };
        let probes_before_b = src.probes.load(Ordering::SeqCst);
        let (rp_tx, rp_rx) = std::sync::mpsc::channel();
        let (rp_res_tx, rp_res_rx) = std::sync::mpsc::channel();
        *lock(&src.answers) = std::collections::VecDeque::from([
            AvailableSupport::Supported,
            AvailableSupport::Unsupported,
            AvailableSupport::Unsupported,
        ]);
        *lock(&src.pause_first) = Some((rp_tx, rp_res_rx));
        let reload_open = tokio::spawn({
            let e = fx.engine.clone();
            async move {
                e.setup(SetupRequest {
                    base: None,
                    selected: Default::default(),
                    options: CoreOptions {
                        memory_watchdog: Some(true),
                        memory_safety_margin: Some(32 * MIB),
                        ..Default::default()
                    },
                })
                .await
            }
        });
        assert!(
            tokio::task::spawn_blocking(move || rp_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap(),
            "setup reload must pause inside off-lock probe before Engine.intent"
        );
        // Peer actually acquires Engine.intent via real Engine::select (proving intent is unlocked
        // during probe) and mutates slot_epoch while arbiter stays Open.
        tokio::time::timeout(GATE_TIMEOUT, fx.engine.select("G", "REJECT"))
            .await
            .expect("Engine::select (Engine.intent) must not block during reload off-lock probe")
            .unwrap();
        fx.engine.watchdog.configure(cfg_e);
        assert!(fx.engine.watchdog_config().is_none());

        let _ = rp_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, reload_open)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            fx.engine.watchdog_config().is_none(),
            "reload must discard stale Supported from superseded epoch in Open phase"
        );
        assert_eq!(
            src.probes.load(Ordering::SeqCst),
            probes_before_b + 3,
            "reload stale probe + peer configure + reload fresh re-probe = +3 probes"
        );

        // Sub-case C: once shutdown seals arbiter to Rejected during reload's off-lock probe,
        // reload and subsequent configure must seal immediately with ZERO additional probes.
        let (seal_tx, seal_rx) = std::sync::mpsc::channel();
        let (seal_res_tx, seal_res_rx) = std::sync::mpsc::channel();
        *lock(&src.answers) = std::collections::VecDeque::from([
            AvailableSupport::Supported,
            AvailableSupport::Supported,
        ]);
        *lock(&src.pause_first) = Some((seal_tx, seal_res_rx));
        let reload_sealed = tokio::spawn({
            let e = fx.engine.clone();
            async move {
                e.setup(SetupRequest {
                    base: None,
                    selected: Default::default(),
                    options: CoreOptions {
                        memory_watchdog: Some(true),
                        memory_safety_margin: Some(48 * MIB),
                        ..Default::default()
                    },
                })
                .await
            }
        });
        assert!(
            tokio::task::spawn_blocking(move || seal_rx.recv_timeout(GATE_TIMEOUT).is_ok())
                .await
                .unwrap(),
            "sealed reload must pause inside off-lock probe"
        );
        let probes_at_seal = src.probes.load(Ordering::SeqCst);
        let sd_guard = fx
            .engine
            .pressure
            .begin_shutdown()
            .await
            .expect("shutdown sealing must not block on reload probe");
        fx.engine.watchdog.seal_discard();
        let _ = seal_res_tx.send(());
        tokio::time::timeout(GATE_TIMEOUT, reload_sealed)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(fx.engine.watchdog_config().is_none());
        assert_eq!(
            src.probes.load(Ordering::SeqCst),
            probes_at_seal,
            "sealed reload must NOT re-probe after Rejected"
        );
        fx.engine.watchdog.configure(WatchdogConfig {
            enabled: true,
            memory_limit: 0,
            safety_margin: 56 * MIB,
            report_only: false,
        });
        assert_eq!(
            src.probes.load(Ordering::SeqCst),
            probes_at_seal,
            "sealed configure must NOT probe after Rejected"
        );
        fx.engine.pressure.wait_drained().await;
        sd_guard.finish();
    }
}
