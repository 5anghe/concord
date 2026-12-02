use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use concord_common::pressure::MemoryPressure;
use concord_common::sync::lock;
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::host::{ActionAdmission, WatchdogHost};
#[cfg(test)]
use super::watchdog::{WatchdogTestHooks, wait_pause_hook};
use super::{
    ActivePolicy, MIN_INTERVAL, MemorySample, MemorySource, TickOutcome, TriggerAction,
    TriggerReason, WatchdogConfig, WatchdogCore,
};

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SampleOutcome {
    Revoked,
    Applied { triggered: bool },
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SampleReceipt {
    pub(super) generation: u64,
    pub(super) sample_seq: u64,
    pub(super) outcome: SampleOutcome,
}

pub(super) struct RunArgs {
    pub(super) host: Arc<dyn WatchdogHost>,
    pub(super) source: Arc<dyn MemorySource>,
    pub(super) config: WatchdogConfig,
    pub(super) policy: ActivePolicy,
    pub(super) authority: Arc<Mutex<u64>>,
    pub(super) generation: u64,
    pub(super) stop: CancellationToken,
    pub(super) wake: Arc<Notify>,
    pub(super) external_pressure: Arc<AtomicBool>,
    #[cfg(test)]
    pub(super) hooks: Arc<WatchdogTestHooks>,
}

#[cfg(test)]
impl RunArgs {
    fn emit_receipt(&self, sample_seq: u64, outcome: SampleOutcome) {
        if let Some(tx) = lock(&self.hooks.receipt_tx).as_ref() {
            let _ = tx.send(SampleReceipt {
                generation: self.generation,
                sample_seq,
                outcome,
            });
        }
    }
}

pub(super) async fn run_loop(args: RunArgs) {
    #[cfg(test)]
    struct ExitSignal(Arc<Notify>);
    #[cfg(test)]
    impl Drop for ExitSignal {
        fn drop(&mut self) {
            self.0.notify_waiters();
        }
    }
    #[cfg(test)]
    let _exit = ExitSignal(Arc::clone(&args.hooks.loop_exited));

    let mut core = WatchdogCore::with_policy(args.config, args.policy);
    tracing::info!(
        policy = ?core.policy(),
        report_only = args.config.report_only,
        "[OOM] memory watchdog started"
    );
    let mut wait = MIN_INTERVAL;
    #[cfg(test)]
    let mut sample_seq = 0u64;
    loop {
        tokio::select! {
            biased;
            () = args.stop.cancelled() => break,
            () = args.wake.notified() => {}
            () = tokio::time::sleep(wait) => {}
        }
        if args.stop.is_cancelled() {
            break;
        }
        if args.external_pressure.swap(false, Ordering::AcqRel) {
            core.notify_external_pressure();
        }
        #[cfg(test)]
        {
            sample_seq += 1;
        }
        let sample = args.source.sample();
        let active = lock(&args.authority);
        if *active != args.generation || args.stop.is_cancelled() {
            drop(active);
            #[cfg(test)]
            args.emit_receipt(sample_seq, SampleOutcome::Revoked);
            break;
        }
        #[cfg(test)]
        wait_pause_hook(&args.hooks.pause_after_auth);
        let ActionAdmission::Admitted(_permit) = args.host.enter_action() else {
            drop(active);
            #[cfg(test)]
            args.emit_receipt(sample_seq, SampleOutcome::Revoked);
            wait = MIN_INTERVAL;
            continue;
        };
        #[cfg(test)]
        wait_pause_hook(&args.hooks.pause_after_action_permit);
        let connections = args.host.connection_count();
        let outcome = core.tick(Instant::now(), sample, connections);
        let log = apply_outcome(&*args.host, &core, sample, connections, outcome);
        #[cfg(test)]
        if let Some(cb) = lock(&args.hooks.on_after_apply_outcome).clone() {
            cb();
        }
        drop(_permit);
        drop(active);
        if let Some(log) = log {
            log.emit();
        }
        #[cfg(test)]
        args.emit_receipt(
            sample_seq,
            SampleOutcome::Applied {
                triggered: outcome.trigger.is_some(),
            },
        );
        wait = outcome.next_interval;
    }
}

pub(super) enum OutcomeLog {
    Report {
        reason: TriggerReason,
        sample: MemorySample,
        limit: Option<u64>,
        connections: usize,
    },
    Enforce {
        reason: TriggerReason,
        sample: MemorySample,
        limit: Option<u64>,
        closed_connections: usize,
    },
    ArmedWarning {
        sample: MemorySample,
        limit: Option<u64>,
        connections: usize,
    },
    Eased {
        sample: MemorySample,
    },
}

impl OutcomeLog {
    pub(super) fn emit(self) {
        match self {
            OutcomeLog::Report {
                reason,
                sample,
                limit,
                connections,
            } => tracing::warn!(
                reason = reason.as_str(),
                usage = ?sample.usage,
                available = ?sample.available,
                limit = ?limit,
                connections,
                "[OOM] memory limit triggered (report-only); keeping active connections"
            ),
            OutcomeLog::Enforce {
                reason,
                sample,
                limit,
                closed_connections,
            } => tracing::error!(
                reason = reason.as_str(),
                usage = ?sample.usage,
                available = ?sample.available,
                limit = ?limit,
                closed_connections,
                "[OOM] memory watchdog triggered; closed connections and released caches"
            ),
            OutcomeLog::ArmedWarning {
                sample,
                limit,
                connections,
            } => tracing::warn!(
                usage = ?sample.usage,
                available = ?sample.available,
                limit = ?limit,
                connections,
                "[OOM] memory pressure armed; shedding shared pools and MITM bodies"
            ),
            OutcomeLog::Eased { sample } => tracing::info!(
                usage = ?sample.usage,
                available = ?sample.available,
                "[OOM] memory pressure eased"
            ),
        }
    }
}

pub(super) fn apply_outcome(
    host: &dyn WatchdogHost,
    core: &WatchdogCore,
    sample: MemorySample,
    connections: usize,
    outcome: TickOutcome,
) -> Option<OutcomeLog> {
    host.set_watchdog_pressure(outcome.pressure);
    let mut release_pools = false;
    let mut release_allocator = false;
    let mut log = None;
    if let Some(action) = outcome.trigger {
        match action {
            TriggerAction::Report(reason) => {
                log = Some(OutcomeLog::Report {
                    reason,
                    sample,
                    limit: core.policy().limit(),
                    connections,
                });
            }
            TriggerAction::Enforce(reason) => {
                host.close_all_connections();
                host.reset_outbound_sessions();
                host.reset_resolver_and_clear_dns();
                log = Some(OutcomeLog::Enforce {
                    reason,
                    sample,
                    limit: core.policy().limit(),
                    closed_connections: connections,
                });
            }
        }
        release_pools = true;
        release_allocator = true;
    } else {
        if outcome.pressure != outcome.prev_pressure {
            match outcome.pressure {
                MemoryPressure::Warning => {
                    release_pools = true;
                    log = Some(OutcomeLog::ArmedWarning {
                        sample,
                        limit: core.policy().limit(),
                        connections,
                    });
                }
                MemoryPressure::None => {
                    log = Some(OutcomeLog::Eased { sample });
                }
                MemoryPressure::Critical => {}
            }
        }
        if outcome.idle_release {
            release_pools = true;
            release_allocator = true;
        }
    }
    if release_pools {
        host.release_shared_pools();
    }
    if release_allocator {
        host.spawn_allocator_release();
    }
    log
}
