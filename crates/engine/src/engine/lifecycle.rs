use std::sync::Arc;
use std::sync::atomic::Ordering;

use concord_common::Tasks;
use concord_common::sync::lock;
use concord_platform::HomeDir;
use concord_tunnel::TunnelStatus;

use super::{Engine, LifeTicket, SHUTDOWN_GRACE};
use crate::error::Failure;
use crate::oom::{ShutdownGuard, ShutdownRequest};

impl Engine {
    fn home_for(&self, home_dir: &str) -> HomeDir {
        #[cfg(windows)]
        if self.profile_controller.load(Ordering::Relaxed) {
            return HomeDir::unprivileged(home_dir);
        }
        HomeDir::new(home_dir)
    }
    pub fn init(self: &Arc<Self>, home_dir: &str, sdk_version: i32) -> Result<(), Failure> {
        self.init_with_home(self.home_for(home_dir), sdk_version)
    }
    pub fn init_with_home(
        self: &Arc<Self>,
        home: HomeDir,
        sdk_version: i32,
    ) -> Result<(), Failure> {
        if Tasks::is_current_thread() {
            return Err(Failure::core(
                "synchronous init cannot run on a current_thread runtime; use init_async",
            ));
        }
        #[cfg(test)]
        self.test_hooks.pause_sync_init_before_config();
        let state =
            self.state
                .clone()
                .try_lock_owned()
                .map_err(|_| match self.pressure.life_ticket() {
                    Err(failure) => failure,
                    Ok(_) => Failure::EngineBusy("config_apply"),
                })?;
        let guard = self.pressure.try_begin_init()?;
        let engine = Arc::clone(self);
        self.own
            .block_on(engine.run_init_switch(guard, state, home, sdk_version))
    }
    /// Initializes (or switches) the engine's home directory asynchronously, once the config
    /// commit in progress, if any, has finished.
    ///
    /// Requires the engine's Tokio runtime to stay alive until initialization finishes; runtime
    /// shutdown mid-switch is a process-exit path and surfaces as an `init switch task aborted`
    /// error without guaranteeing restoration of the previous active home.
    pub async fn init_async(
        self: &Arc<Self>,
        home_dir: &str,
        sdk_version: i32,
    ) -> Result<(), Failure> {
        let guard = self.pressure.begin_init_async().await?;
        let engine = Arc::clone(self);
        let home = self.home_for(home_dir);
        self.own
            .spawn_independent(async move {
                #[cfg(test)]
                engine.test_hooks.pause_init_before_config();
                let state = engine.state.clone().lock_owned();
                #[cfg(test)]
                let state = engine.test_hooks.queued(state);
                let state = state.await;
                engine
                    .run_init_switch(guard, state, home, sdk_version)
                    .await
            })
            .await
            .map_err(|_| Failure::core("init switch task aborted"))?
    }

    pub(super) fn set_running(&self, running: bool) {
        self.running.store(running, Ordering::SeqCst);
        #[cfg(test)]
        if let Some(cb) = lock(&self.test_hooks.on_running_change).as_ref() {
            cb(running);
        }
        self.mitm.set_running(running);
    }

    /// Called by the work that applies a config, starts, stops or tears the engine down, once it
    /// has, so a host hears of it even when the request that asked for it has gone; a committed
    /// config comes with the ticket of the request that applied it.
    pub fn observe_lifecycle(&self, observer: impl Fn(Option<LifeTicket>) + Send + Sync + 'static) {
        *lock(&self.lifecycle_observer) = Some(Arc::new(observer));
    }

    pub(super) fn lifecycle_changed(&self, applied: Option<LifeTicket>) {
        let observer = lock(&self.lifecycle_observer).clone();
        if let Some(observer) = observer {
            observer(applied);
        }
    }

    /// Seals the lifetime here when its phase allows, and otherwise leaves the request to a task
    /// that joins the shutdown ending it or ends it once an init settles. The teardown runs on
    /// that task too, so a caller that stops waiting, such as one bounded by a timeout at exit,
    /// leaves it to finish.
    pub async fn shutdown(self: &Arc<Self>) {
        let request = self.pressure.request_shutdown();
        if matches!(request, ShutdownRequest::Closed) {
            return;
        }
        let engine = Arc::clone(self);
        #[cfg(test)]
        let owns_teardown = matches!(request, ShutdownRequest::Sealed(_));
        #[cfg(test)]
        let (registered_tx, registered_rx) = tokio::sync::oneshot::channel::<()>();
        let teardown = self.own.spawn_independent(async move {
            #[cfg(test)]
            let _ = registered_rx.await;
            #[cfg(test)]
            if !owns_teardown {
                engine.test_hooks.pause_before_shutdown_wait().await;
            }
            if let Some(guard) = engine.pressure.shutdown_of(request).await {
                engine.teardown(guard).await;
            }
        });
        #[cfg(test)]
        {
            if owns_teardown {
                *lock(&self.test_hooks.teardown_task) = Some(teardown.abort_handle());
            }
            let _ = registered_tx.send(());
        }
        if let Err(err) = teardown.await {
            tracing::error!("[Engine] shutdown ended before its teardown finished: {err}");
        }
    }

    async fn teardown(&self, shutdown_guard: ShutdownGuard) {
        self.watchdog.seal_discard();
        let mut state = self.state.lock().await;
        self.shared.mesh.halt();
        self.set_running(false);
        self.pressure.wait_drained().await;
        #[cfg(test)]
        self.test_hooks.begin_teardown().await;
        self.mitm.shutdown().await;
        self.route.watch(false);
        self.listeners.stop_all().await;
        #[cfg(test)]
        self.test_hooks
            .reached_tun_lock
            .store(true, Ordering::SeqCst);
        self.close_tun_for_shutdown().await;
        if let Some(stopped) = self.dns_server.lock().await.take() {
            stopped.stop().await;
        }
        self.shared.mesh.drained().await;
        self.shared.geo.close();
        self.shared.rule_providers.store(None);
        if let Some(applied) = state.take() {
            applied.stop.cancel();
        }
        self.shared.proxy_tasks.stop();
        self.table.close_all();
        self.shared.tunnel.set_status(TunnelStatus::Suspended);
        {
            let _seq = self.intent.lock().await;
            self.shared.tunnel.clear();
        }
        self.selected_file.close().await;
        self.tasks.close();
        if tokio::time::timeout(SHUTDOWN_GRACE, self.tasks.wait())
            .await
            .is_err()
        {
            tracing::warn!(
                "[Engine] {} background tasks still running {SHUTDOWN_GRACE:?} into shutdown",
                self.tasks.len()
            );
        }
        self.tasks.reopen();
        #[cfg(not(feature = "mitm"))]
        self.home.store(None);
        self.initialized.store(false, Ordering::SeqCst);
        self.configured.store(false, Ordering::SeqCst);
        self.lifecycle_changed(None);
        drop(state);
        shutdown_guard.finish();
    }
}
