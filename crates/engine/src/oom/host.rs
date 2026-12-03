use std::sync::Arc;
#[cfg(test)]
use std::sync::Mutex;
#[cfg(test)]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(test)]
use std::time::Duration;

use concord_common::pressure::MemoryPressure;
use concord_common::stream_buffer::StreamBuffer;
#[cfg(test)]
use concord_common::sync::lock;
use concord_common::{PacketBuf, Tasks};
use concord_tunnel::{ConnTable, Tunnel};

#[cfg(test)]
use super::MemorySource;
use super::WatchdogConfig;
use super::arbiter::{InFlightGuard, PressureArbiter};
use crate::engine::Engine;

#[cfg(test)]
type PauseHook = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

#[cfg(test)]
type SyncPauseHook = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);
#[cfg(test)]
type RunningCallback = Arc<dyn Fn(bool) + Send + Sync>;

#[cfg(test)]
#[derive(Default)]
pub(crate) struct EngineTestHooks {
    pub(crate) after_install: Mutex<Option<PauseHook>>,
    pub(crate) after_ticket: Mutex<Option<PauseHook>>,
    pub(crate) after_admit: Mutex<Option<PauseHook>>,
    pub(crate) before_commit: Mutex<Option<PauseHook>>,
    /// Where a reload has planned its watchdog step but not yet handed it over.
    pub(crate) after_reload_plan: Mutex<Option<PauseHook>>,
    /// The teardown task that holds the shutdown guard, for tests that drop it the way a
    /// runtime going away would.
    pub(crate) teardown_task: Mutex<Option<tokio::task::AbortHandle>>,
    pub(crate) after_pressure_clear: Mutex<Option<PauseHook>>,
    /// Where an init holds Initializing but not yet the config guard.
    pub(crate) init_before_config: Mutex<Option<SyncPauseHook>>,
    /// Notified as an init starts to wait for the config guard.
    pub(crate) init_queued: tokio::sync::Notify,
    pub(crate) before_resync: Mutex<Option<SyncPauseHook>>,
    /// Where a sync init is about to try the config guard.
    pub(crate) sync_init_before_config: Mutex<Option<SyncPauseHook>>,
    pub(crate) after_sync_watchdog: Mutex<Option<PauseHook>>,
    /// Where a shutdown's task is about to wait for the lifetime its request ends.
    pub(crate) before_shutdown_wait: Mutex<Option<PauseHook>>,
    pub(crate) on_host_allocator_release: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    pub(crate) on_running_change: Mutex<Option<RunningCallback>>,
    pub(crate) teardown_count: AtomicUsize,
    pub(crate) reached_tun_lock: AtomicBool,
}

#[cfg(test)]
impl EngineTestHooks {
    async fn pause(slot: &Mutex<Option<PauseHook>>) {
        let hook = lock(slot).take();
        if let Some((entered, resume)) = hook {
            let _ = entered.send(());
            let _ = resume.await;
        }
    }

    pub(crate) fn abort_teardown(&self) {
        lock(&self.teardown_task)
            .take()
            .expect("a teardown holds the shutdown guard")
            .abort();
    }

    pub(crate) async fn pause_before_commit(&self) {
        Self::pause(&self.before_commit).await;
    }

    pub(crate) async fn pause_after_admit(&self) {
        Self::pause(&self.after_admit).await;
    }

    pub(crate) async fn pause_after_reload_plan(&self) {
        Self::pause(&self.after_reload_plan).await;
    }

    pub(crate) async fn pause_after_ticket(&self) {
        Self::pause(&self.after_ticket).await;
    }

    pub(crate) async fn pause_after_install(&self) {
        Self::pause(&self.after_install).await;
    }

    pub(crate) async fn begin_teardown(&self) {
        self.teardown_count.fetch_add(1, Ordering::SeqCst);
        Self::pause(&self.after_pressure_clear).await;
    }

    fn pause_sync(slot: &Mutex<Option<SyncPauseHook>>) {
        if let Some((entered, resume)) = lock(slot).take() {
            let _ = entered.send(());
            let _ = resume.recv();
        }
    }

    /// Notifies `init_queued` if `lock` does not take the guard at once.
    pub(crate) fn queued<'a, T: 'a>(
        &'a self,
        lock: impl std::future::Future<Output = T> + 'a,
    ) -> impl std::future::Future<Output = T> + 'a {
        let mut lock = Box::pin(lock);
        let mut told = false;
        std::future::poll_fn(move |cx| {
            let polled = lock.as_mut().poll(cx);
            if polled.is_pending() && !told {
                told = true;
                self.init_queued.notify_waiters();
            }
            polled
        })
    }

    pub(crate) fn pause_init_before_config(&self) {
        Self::pause_sync(&self.init_before_config);
    }

    pub(crate) fn pause_before_resync(&self) {
        Self::pause_sync(&self.before_resync);
    }

    pub(crate) fn pause_sync_init_before_config(&self) {
        Self::pause_sync(&self.sync_init_before_config);
    }

    pub(crate) async fn pause_after_sync_watchdog(&self) {
        Self::pause(&self.after_sync_watchdog).await;
    }

    pub(crate) async fn pause_before_shutdown_wait(&self) {
        Self::pause(&self.before_shutdown_wait).await;
    }
}

pub(crate) fn release_shared_pools() {
    PacketBuf::release_shared();
    StreamBuffer::release_shared();
    concord_tun::trim_pools();
}

enum ActionPermit {
    Arbiter {
        permit: InFlightGuard,
    },
    #[cfg(test)]
    TestOnly,
}

/// Active permit keeping the arbiter from completing drain until a watchdog action or configure
/// commit finishes. In production builds this type can only hold a real [`InFlightGuard`].
pub(crate) struct ActionGuard {
    permit: ActionPermit,
}

impl ActionGuard {
    pub(crate) fn from_arbiter(permit: InFlightGuard) -> Self {
        Self {
            permit: ActionPermit::Arbiter { permit },
        }
    }

    pub(super) fn belongs_to(&self, arbiter: &Arc<PressureArbiter>) -> bool {
        match &self.permit {
            ActionPermit::Arbiter { permit } => permit.belongs_to(arbiter),
            #[cfg(test)]
            ActionPermit::TestOnly => false,
        }
    }

    #[cfg(test)]
    pub(crate) fn unchecked() -> Self {
        Self {
            permit: ActionPermit::TestOnly,
        }
    }
}

/// Outcome of requesting watchdog action or configure admission from the arbiter.
pub(crate) enum ActionAdmission {
    Admitted(ActionGuard),
    /// Same Open lifecycle is currently re-initializing; configure may record a pending config
    /// to resync once `finish_init` returns to `Open`, while samplers treat this as revoked.
    DeferForOpenInit,
    Rejected,
}

pub(crate) trait WatchdogHost: Send + Sync {
    fn enter_action(&self) -> ActionAdmission;
    fn connection_count(&self) -> usize;
    fn set_watchdog_pressure(&self, level: MemoryPressure);
    fn clear_watchdog_pressure(&self, permit: &ActionGuard);
    fn close_all_connections(&self);
    fn reset_outbound_sessions(&self);
    fn reset_resolver_and_clear_dns(&self);
    fn release_shared_pools(&self);
    fn spawn_allocator_release(&self);
}

pub(super) struct EngineWatchdogHost {
    pub(super) table: Arc<ConnTable>,
    pub(super) tunnel: Tunnel,
    pub(super) pressure: Arc<PressureArbiter>,
    pub(super) tasks: Tasks,
    #[cfg(test)]
    pub(super) on_allocator_release: Option<Arc<dyn Fn(std::thread::ThreadId) + Send + Sync>>,
}

impl WatchdogHost for EngineWatchdogHost {
    fn enter_action(&self) -> ActionAdmission {
        self.pressure.enter_action()
    }

    fn connection_count(&self) -> usize {
        self.table.len()
    }

    fn set_watchdog_pressure(&self, level: MemoryPressure) {
        self.pressure.set_watchdog(level);
    }

    fn clear_watchdog_pressure(&self, permit: &ActionGuard) {
        self.pressure.clear_watchdog_with_permit(permit);
    }

    fn close_all_connections(&self) {
        self.table.close_all();
    }

    fn reset_outbound_sessions(&self) {
        if let Some(runtime) = self.tunnel.runtime() {
            runtime.outbounds.reset_sessions();
        }
    }

    fn reset_resolver_and_clear_dns(&self) {
        if let Some(runtime) = self.tunnel.runtime() {
            runtime.dns.reset_connections_and_clear_cache();
        }
    }

    fn release_shared_pools(&self) {
        release_shared_pools();
    }

    fn spawn_allocator_release(&self) {
        #[cfg(test)]
        let hook = self.on_allocator_release.clone();
        self.tasks.spawn_blocking(move || {
            concord_platform::release_free_memory();
            #[cfg(test)]
            if let Some(hook) = hook {
                hook(std::thread::current().id());
            }
        });
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.pressure.close_on_drop();
        self.watchdog.seal_discard();
    }
}

impl Engine {
    pub fn release_memory(&self) {
        self.reset_outbound_sessions();
        concord_platform::release_free_memory();
    }

    pub(crate) fn reset_outbound_sessions(&self) {
        if let Some(outbounds) = self.outbounds() {
            outbounds.reset_sessions();
        }
    }

    pub fn set_pressure(&self, level: i32) {
        self.pressure.set_host_with_actions(level, || {
            release_shared_pools();
            #[cfg(test)]
            let alloc_hook = lock(&self.test_hooks.on_host_allocator_release).clone();
            self.own.spawn_blocking(move || {
                concord_platform::release_free_memory();
                #[cfg(test)]
                if let Some(hook) = alloc_hook {
                    hook();
                }
            });
            self.watchdog.notify_external_pressure();
        });
    }

    pub fn watchdog_config(&self) -> Option<WatchdogConfig> {
        self.watchdog.active_config()
    }

    #[cfg(test)]
    pub(crate) fn set_watchdog_source(&self, source: Arc<dyn MemorySource>) {
        self.watchdog.set_source(source);
    }

    #[cfg(test)]
    pub(crate) fn set_watchdog_host(&self, host: Arc<dyn WatchdogHost>) {
        self.watchdog.set_host(host);
    }

    #[cfg(test)]
    pub(crate) fn set_pressure_hold(&self, hold: Duration) {
        self.pressure.set_hold_for_test(hold);
    }
}
