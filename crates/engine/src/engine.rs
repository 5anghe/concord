use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use arc_swap::{ArcSwap, ArcSwapOption};
use concord_common::mesh::MeshClaims;
use concord_common::sync::lock;
use concord_common::{
    Change, ClockOffset, CoreEvent, CoreOptions, EventSink, Origin, RouteView, StateChange, Tasks,
};
use concord_config::Profile;
use concord_config::tun::TunConfig;
use concord_dns::{QueryError, QueryView};
use concord_group::{Outbounds, SelectionStore};
use concord_inbound::Listeners;
use concord_net::{LoopbackGuard, Sockets};
use concord_platform::{HomeDir, Platform};
use concord_rules::geo::GeoStore;
use concord_tls::TrustStore;
use concord_tun::{Prefix, TunRunner};
use concord_tunnel::{ConnTable, Tunnel, TunnelStatus};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::{CancellationToken, DropGuard};
use tokio_util::task::TaskTracker;

use crate::apply::{self, Applied, Options, Shared};
use crate::dns_server::DnsServer;
use crate::error::Failure;
use crate::fake_ip_store;
use crate::faults::Faults;
use crate::ntp::{self, NtpSettings};
use crate::oom::{InitGuard, MemoryWatchdog, PressureArbiter};
use crate::ops;
use crate::probe::Prober;
use crate::probe_env::TunnelProbes;
use crate::proxy_tasks::ProxyTasks;
use crate::resources::{BoundedGeoOpener, GeoUpdater, Identity, TunnelFetcher};
use crate::route::RouteCounters;
use crate::trust::TrustCache;
use crate::views::*;

mod connections;
#[cfg(test)]
mod dns_reload_tests;
#[cfg(test)]
mod fetch_tests;
#[cfg(test)]
mod lifecycle_tests;
#[cfg(test)]
mod mesh_tests;
#[cfg_attr(not(feature = "mitm"), path = "engine/mitm_disabled.rs")]
mod mitm;
mod providers;
mod proxies;
mod reconcile;
mod resource_ops;
mod selected_file;
#[cfg(test)]
mod tests;
mod tun;
mod update;
mod views;

pub use mitm::MitmService;
#[cfg(feature = "mitm")]
pub use mitm::{
    ConnectionExchanges, FailureReason, FetchFailure, ModuleStatus, ResourceState, ResourceStatus,
};
pub use providers::Providers;

pub struct EngineConfig {
    pub sink: Arc<dyn EventSink>,
    pub android: bool,
    pub platform: Arc<dyn Platform>,
}

pub struct SetupRequest {
    pub base: Option<(String, String)>,
    pub selected: BTreeMap<String, String>,
    pub options: CoreOptions,
}

pub struct TunPatch {
    pub enable: bool,
    pub device: Option<String>,
    pub auto_route: Option<bool>,
}

#[derive(Default)]
pub struct UpdateRequest {
    pub tun: Option<TunPatch>,
    pub allow_lan: Option<bool>,
    pub bind_address: Option<String>,
    pub lan_allowed_ips: Option<Vec<String>>,
    pub lan_disallowed_ips: Option<Vec<String>>,
    pub mixed_port: Option<u16>,
    pub find_process_mode: Option<String>,
    pub mode: Option<String>,
    pub log_level: Option<String>,
    pub ipv6: Option<bool>,
    pub tcp_concurrent: Option<bool>,
    pub unified_delay: Option<bool>,
    pub authentication: Option<Vec<String>>,
    /// `user:pass`; empty clears it.
    pub host_credential: Option<String>,
    pub geo_auto_update: Option<bool>,
    pub geo_update_interval: Option<i64>,
    pub geox_url: BTreeMap<String, String>,
    pub options: Option<CoreOptions>,
}

pub struct Engine {
    home: ArcSwapOption<HomeDir>,
    initialized: AtomicBool,
    running: AtomicBool,
    sdk_version: AtomicI32,
    route: Arc<RouteCounters>,
    pub(crate) shared: Shared,
    pub(crate) table: Arc<ConnTable>,
    listeners: Listeners,
    /// `configMu`: one apply or update at a time, with what is in force.
    state: AsyncMutex<Option<Applied>>,
    /// Taken after `state`, never the other way round.
    tun: AsyncMutex<Option<TunRunner>>,
    tun_config: StdMutex<Option<(TunConfig, Option<Prefix>, bool)>>,
    dns_server: AsyncMutex<Option<DnsServer>>,
    faults: Faults,
    warnings: ArcSwap<Vec<WarningView>>,
    system_dns: StdMutex<Option<Vec<SocketAddr>>>,
    dns_update_seq: AtomicU64,
    pub(crate) mitm: Arc<MitmService>,
    pub(crate) pressure: Arc<PressureArbiter>,
    pub(crate) watchdog: MemoryWatchdog,
    pub(super) cli_watchdog: ArcSwap<CoreOptions>,
    /// The engine's own tasks on its tracker, which only the end of the work they do stops.
    pub(crate) own: Tasks,
    prober: Prober,
    /// Every background task the engine starts; shutdown ends them and waits, so nothing
    /// outlives the engine.
    tasks: TaskTracker,
    /// The last change of state a host keeps. Taken after `state`; held only to
    /// set a value and publish its change, never across a probe or a load.
    intent: Arc<AsyncMutex<u64>>,
    /// Whether the profile's `external-controller` and `secret` count, as they do
    /// when the core runs on its own; a host sets them through `config.patch`.
    profile_controller: AtomicBool,
    /// True while the external controller is configured; gates per-rule stats allocation
    /// and serializes controller toggles against `tunnel.install` during reload.
    rule_stats_enabled: StdMutex<bool>,
    selected_file: selected_file::SelectedFile,
    /// The credential the host's own requests carry through the proxy listeners. A host
    /// sets it through `config.patch` and an apply keeps it, as with the controller.
    host_credential: StdMutex<Option<(String, String)>>,
    /// Released once the apply in progress has answered; until then each
    /// provider's first load keeps its outcome to itself. Released when no
    /// apply holds it.
    answered: StdMutex<CancellationToken>,
    #[cfg(test)]
    pub(crate) test_hooks: crate::oom::EngineTestHooks,
}

const NOT_INITIALIZED: &str = "not initialized";

/// Past this, shutdown reports the tasks still running and returns rather than hang on one.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

impl Engine {
    /// Call inside the runtime that should carry the flows.
    pub fn new(config: EngineConfig) -> Arc<Self> {
        let loopback_enabled = !config.android;
        Self::build(config, loopback_enabled, None)
    }

    /// For integration tests only: like [`Engine::new`], with the loopback guard off for
    /// localhost harness setups where unrelated local sockets share a port number with DIRECT.
    #[doc(hidden)]
    pub fn without_loopback_guard(config: EngineConfig) -> Arc<Self> {
        Self::build(config, false, None)
    }

    /// For integration tests only: like [`Engine::new`], joined to a network whose claims the
    /// test writes.
    #[doc(hidden)]
    pub fn with_mesh(config: EngineConfig, mesh: Arc<dyn MeshClaims>) -> Arc<Self> {
        let loopback_enabled = !config.android;
        Self::build(config, loopback_enabled, Some(mesh))
    }

    fn build(
        config: EngineConfig,
        loopback_enabled: bool,
        mesh: Option<Arc<dyn MeshClaims>>,
    ) -> Arc<Self> {
        let events = config.sink;
        let route = Arc::new(RouteCounters::new(events.clone()));
        let loopback_guard = LoopbackGuard::new(loopback_enabled);
        let loopback = loopback_enabled.then(|| loopback_guard.clone());
        let sockets = Arc::new(Sockets::new(config.platform.clone()));
        let tasks = TaskTracker::new();
        let own = Tasks::current(tasks.clone(), CancellationToken::new());
        let table = ConnTable::new(events.clone(), own.clone());
        let tunnel = Tunnel::new(table.clone(), loopback_guard, own.clone());
        let options = Arc::new(ArcSwap::from_pointee(CoreOptions::default()));
        let fetcher = Arc::new(TunnelFetcher {
            tunnel: tunnel.clone(),
            options: options.clone(),
            identity: ArcSwap::from_pointee(Identity {
                user_agent: "clash.meta".to_string(),
                trust: TrustStore::from_parts(Vec::new(), &[], Vec::new()),
            }),
        });
        let geo_store = Arc::new(GeoStore::new(".").with_opener(BoundedGeoOpener::direct()));
        let proxy_tasks = Arc::new(ProxyTasks::new(own.clone()));
        let prober = Prober::new(Arc::new(TunnelProbes {
            tunnel: tunnel.clone(),
            tasks: proxy_tasks.clone(),
            route: route.clone(),
            fetcher: fetcher.clone(),
        }));
        let clock = Arc::new(ClockOffset::default());
        let mitm = Arc::new(MitmService::new(
            table.clone(),
            fetcher.clone(),
            events.clone(),
            config.android,
        ));
        let pressure = Arc::new(PressureArbiter::new(mitm.clone(), own.clone()));
        let watchdog = MemoryWatchdog::for_engine(
            table.clone(),
            tunnel.clone(),
            pressure.clone(),
            own.clone(),
        );
        let shared = Shared {
            platform: config.platform,
            sockets,
            loopback,
            tunnel,
            route: route.clone(),
            options: Arc::new(Options {
                current: options,
                unified_delay: AtomicBool::new(false),
            }),
            trust: TrustCache::new(clock.clone()),
            clock,
            geo: GeoUpdater::new(geo_store, events.clone(), route.clone()),
            events,
            fetcher,
            rule_providers: ArcSwapOption::empty(),
            fake_ip_store: Arc::default(),
            android: config.android,
            proxy_tasks,
            scripts: Arc::default(),
            carried: Arc::default(),
            mesh,
        };
        Arc::new(Engine {
            home: ArcSwapOption::empty(),
            initialized: AtomicBool::new(false),
            running: AtomicBool::new(false),
            sdk_version: AtomicI32::new(0),
            route,
            shared,
            table: table.clone(),
            listeners: Listeners::native(),
            state: AsyncMutex::new(None),
            tun: AsyncMutex::new(None),
            tun_config: StdMutex::new(None),
            dns_server: AsyncMutex::new(None),
            faults: Faults::default(),
            warnings: ArcSwap::from_pointee(Vec::new()),
            system_dns: StdMutex::new(None),
            dns_update_seq: AtomicU64::new(0),
            mitm,
            pressure,
            watchdog,
            cli_watchdog: ArcSwap::from_pointee(CoreOptions::default()),
            own,
            prober,
            tasks,
            intent: Arc::new(AsyncMutex::new(0)),
            profile_controller: AtomicBool::new(false),
            rule_stats_enabled: StdMutex::new(false),
            selected_file: Default::default(),
            host_credential: StdMutex::new(None),
            answered: StdMutex::new(released()),
            #[cfg(test)]
            test_hooks: Default::default(),
        })
    }

    pub fn home(&self) -> Option<Arc<HomeDir>> {
        self.home.load_full()
    }

    pub fn is_android(&self) -> bool {
        self.shared.android
    }

    fn runtime(&self) -> Option<Arc<concord_tunnel::Runtime>> {
        self.shared.tunnel.runtime()
    }

    pub(crate) fn outbounds(&self) -> Option<Arc<Outbounds>> {
        self.runtime().map(|runtime| runtime.outbounds.clone())
    }

    fn home_for(&self, home_dir: &str) -> HomeDir {
        #[cfg(windows)]
        if self.profile_controller.load(Ordering::Relaxed) {
            return HomeDir::unprivileged(home_dir);
        }
        HomeDir::new(home_dir)
    }
    pub fn init(&self, home_dir: &str, sdk_version: i32) -> Result<(), Failure> {
        self.init_with_home(self.home_for(home_dir), sdk_version)
    }
    pub fn init_with_home(&self, home: HomeDir, sdk_version: i32) -> Result<(), Failure> {
        self.finish_init(self.pressure.try_begin_init()?, home, sdk_version)
    }
    pub async fn init_async(&self, home_dir: &str, sdk_version: i32) -> Result<(), Failure> {
        let guard = self.pressure.begin_init_async().await?;
        self.finish_init(guard, self.home_for(home_dir), sdk_version)
    }
    fn finish_init(
        &self,
        guard: InitGuard<'_>,
        mut home: HomeDir,
        sdk: i32,
    ) -> Result<(), Failure> {
        let result = match home.validate_root() {
            Err(err) => {
                drop(guard);
                Err(err.into())
            }
            Ok(()) => {
                let home = Arc::new(home);
                self.sdk_version.store(sdk, Ordering::SeqCst);
                #[cfg(test)]
                self.test_hooks.pause_mid_init();
                self.shared.geo.set_home(home.clone());
                self.shared.geo.reopen();
                self.shared.geo.store.set_dir(home.root());
                home.reclaim();
                self.start_mitm(&home);
                self.home.store(Some(home));
                self.initialized.store(true, Ordering::SeqCst);
                guard.commit();
                Ok(())
            }
        };
        #[cfg(test)]
        self.test_hooks.pause_before_resync();
        self.watchdog.resync();
        result
    }

    /// The CA and the script store live under the home directory, so this waits for
    /// `core.init`; a repeat with the same directory keeps the engine and its captures.
    fn start_mitm(&self, home: &Arc<HomeDir>) {
        let same_home = self
            .home
            .load()
            .as_ref()
            .is_some_and(|current| current.root() == home.root());
        if same_home && self.mitm.is_started() {
            return;
        }
        self.mitm.start(
            home,
            &self.shared.tunnel,
            self.is_running(),
            self.shared.proxy_tasks.tasks(),
            &self.pressure,
        );
        if let Some(hooks) = self.mitm.script_hooks() {
            self.shared.scripts.set(hooks);
        }
    }

    pub fn mitm(&self) -> &MitmService {
        &self.mitm
    }
    fn set_running(&self, running: bool) {
        self.running.store(running, Ordering::SeqCst);
        #[cfg(test)]
        if let Some(cb) = lock(&self.test_hooks.on_running_change).as_ref() {
            cb(running);
        }
        self.mitm.set_running(running);
    }

    #[cfg(test)]
    pub(crate) fn task_count(&self) -> usize {
        self.tasks.len()
    }
    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }
    pub fn sdk_version(&self) -> i32 {
        self.sdk_version.load(Ordering::SeqCst)
    }

    /// The first download a config needs goes through the tunnel, so there must be
    /// a route before the first config is in force.
    async fn ensure_bootstrap(&self, home: &Arc<HomeDir>) -> Result<(), Failure> {
        if self.runtime().is_some() {
            return Ok(());
        }
        let built = apply::build(
            &self.shared,
            home,
            Profile::rejected_empty(),
            Arc::new(SelectionStore::new()),
        )
        .await
        .map_err(|err| Failure::core(err.to_string()))?;
        built.globals.put_in_force(&self.shared);
        self.shared.tunnel.install(built.runtime);
        self.shared.tunnel.set_status(TunnelStatus::Inner);
        Ok(())
    }

    pub async fn setup(self: &Arc<Self>, request: SetupRequest) -> Result<(), Failure> {
        self.setup_as(Origin::Host, request).await
    }

    pub async fn setup_as(
        self: &Arc<Self>,
        origin: Origin,
        request: SetupRequest,
    ) -> Result<(), Failure> {
        if !self.is_initialized() {
            return Err(Failure::core(NOT_INITIALIZED));
        }
        let mut state = self.state.lock().await;
        let home = self.home().ok_or_else(|| Failure::core(NOT_INITIALIZED))?;
        self.apply_options(&request.options);
        self.ensure_bootstrap(&home).await?;

        let selections = Arc::new(SelectionStore::new());
        let standalone = self.profile_controller.load(Ordering::Relaxed);
        if !standalone {
            selections.replace_all(request.selected);
        }
        let built = match apply::load_profile(&self.shared, &home, request.base).await {
            Ok(profile) => apply::build(&self.shared, &home, profile, selections.clone()).await,
            Err(err) => Err(err),
        };
        let (built, rejected) = self.built_or_default(&home, built, &selections).await?;
        let apply::Built {
            runtime,
            mut applied,
            outbounds,
            rule_providers,
            deferred_geo,
            mut warnings,
            mitm,
            modules,
            trust,
            globals,
        } = built;
        applied.fell_back = rejected.is_some();
        let selected_file = if standalone && applied.store_selected && rejected.is_none() {
            self.selected_file.open(&home).await
        } else {
            None
        };
        if !standalone {
            update::host_owns_controller(&mut applied.general, &mut warnings);
        }

        let resolver = runtime.dns.clone();
        let next_watchdog = self
            .is_running()
            .then(|| self.watchdog_config_for(&applied));
        self.reload_watchdog_and_install(origin, next_watchdog, || {
            if let Some(old) = state.take() {
                old.stop.cancel();
            }
            globals.put_in_force(&self.shared);
            self.warnings.store(Arc::new(warnings));
            if let Some(servers) = lock(&self.system_dns).clone() {
                resolver.set_system_servers(servers);
            }
            self.selected_file.install(selected_file, &outbounds);
            let stats_enabled = lock(&self.rule_stats_enabled);
            self.shared.tunnel.install(runtime.clone());
            runtime.program.set_stats_enabled(*stats_enabled);
        })
        .await;
        #[cfg(test)]
        self.test_hooks.pause_after_install().await;
        self.shared.tunnel.set_status(TunnelStatus::Running);
        self.mitm
            .apply(&mitm, modules, trust, self.shared.proxy_tasks.tasks());
        if applied.store_fake_ip {
            fake_ip_store::start(
                self.shared.fake_ip_store.clone(),
                &self.own,
                home.clone(),
                resolver,
                applied.stop.clone(),
            );
        }
        self.sync_dns_server(&applied).await;
        self.start_ntp(&applied, &outbounds);
        let answered = lock(&self.answered).clone();
        outbounds.start_background(applied.stop.clone(), answered.clone());
        self.own.spawn_to_end(proxies::report_selection_changes(
            selections,
            self.intent.clone(),
            self.shared.events.clone(),
            applied.stop.clone(),
        ));
        self.shared.geo.fetch_deferred(
            &deferred_geo,
            self.shared.fetcher.clone(),
            &applied.stop,
            &answered,
            &self.tasks,
        );
        rule_providers.start(applied.stop.clone(), answered, &self.tasks);
        self.shared.rule_providers.store(Some(rule_providers));
        self.reconcile_listeners(&applied).await;
        self.route.reset(self.is_running());
        self.shared.geo.sync_auto(
            applied.general.geo_auto_update,
            applied.general.geo_update_interval,
            self.shared.fetcher.clone(),
            &self.tasks,
        );
        *state = Some(applied);
        drop(state);
        self.own
            .spawn_blocking(concord_platform::release_free_memory);
        match rejected {
            Some(err) => Err(Failure::config_rejected(err)),
            None => Ok(()),
        }
    }

    async fn built_or_default(
        &self,
        home: &Arc<HomeDir>,
        built: Result<apply::Built, apply::ApplyError>,
        selections: &Arc<SelectionStore>,
    ) -> Result<(apply::Built, Option<apply::ApplyError>), Failure> {
        match built {
            Ok(built) => Ok((built, None)),
            Err(err) => {
                tracing::error!(
                    "config apply failed, falling back to the built-in default - no proxies will be available: {err}"
                );
                match apply::build(
                    &self.shared,
                    home,
                    Profile::rejected_empty(),
                    selections.clone(),
                )
                .await
                {
                    Ok(built) => Ok((built, Some(err))),
                    Err(_) => Err(Failure::config_rejected(err)),
                }
            }
        }
    }

    fn start_ntp(&self, applied: &Applied, outbounds: &Outbounds) {
        let ntp = &applied.ntp;
        if !ntp.enable || ntp.server.is_empty() || ntp.interval == 0 {
            return;
        }
        let mut write_to_system = ntp.write_to_system;
        if write_to_system && self.shared.android {
            tracing::warn!(
                "ntp write-to-system ignored: Android does not let apps set the system time"
            );
            write_to_system = false;
        }
        ntp::start(
            &self.own,
            NtpSettings {
                server: ntp.server.clone(),
                port: ntp.port,
                interval: Duration::from_secs(u64::from(ntp.interval) * 60),
                dialer_proxy: ntp.dialer_proxy.clone(),
                write_to_system,
            },
            outbounds.env(),
            self.shared.clock.clone(),
            applied.stop.clone(),
        );
    }

    /// Where work the host starts for the engine runs, such as a delay run; shutdown stops it.
    pub fn tasks(&self) -> Tasks {
        self.shared.proxy_tasks.tasks()
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// `handleUpdateDns`: the newest value wins however the tasks interleave.
    pub fn update_system_dns(self: &Arc<Self>, value: String) {
        let seq = self.dns_update_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let engine = self.clone();
        let update = async move {
            if engine.dns_update_seq.load(Ordering::SeqCst) != seq {
                return;
            }
            tracing::info!("[DNS] updateDns {value}");
            let servers: Vec<SocketAddr> = value
                .split(',')
                .filter(|server| !server.is_empty())
                .filter_map(|server| {
                    let parsed = server.parse().ok();
                    if parsed.is_none() {
                        tracing::warn!("[DNS] updateDns: invalid address {server}");
                    }
                    parsed
                })
                .collect();
            {
                let mut held = lock(&engine.system_dns);
                *held = Some(servers.clone());
            }
            if let Some(runtime) = engine.runtime() {
                runtime.dns.set_system_servers(servers);
            }
        };
        self.own.spawn_to_end(update);
    }

    fn publish_change(&self, seq: &mut u64, origin: Origin, change: Change) {
        publish_change(&*self.shared.events, seq, origin, change);
    }

    /// Holds back the outcome of the first load of every provider the next
    /// apply makes until the guard drops, so a host that answers its own caller
    /// after the apply hears of a provider only once it knows of it.
    pub fn hold_first_loads(&self) -> DropGuard {
        let token = CancellationToken::new();
        {
            let mut answered = lock(&self.answered);
            answered.cancel();
            *answered = token.clone();
        }
        token.drop_guard()
    }

    pub fn set_profile_controller(&self, owned: bool) {
        self.profile_controller.store(owned, Ordering::Relaxed);
    }

    pub async fn dns_query(&self, name: &str, qtype: &str) -> Result<QueryView, Failure> {
        let runtime = self
            .runtime()
            .ok_or_else(|| Failure::core("config is not applied"))?;
        runtime
            .dns
            .query(name, qtype)
            .await
            .map_err(|err| match err {
                QueryError::Exchange(err) => Failure::Io(err),
                other => Failure::InvalidQuery(other),
            })
    }

    pub fn flush_fake_ip(&self) {
        if let Some(runtime) = self.runtime() {
            runtime.dns.flush_fake_ip();
        }
    }

    pub fn clear_effect(&self, profile_id: i64) -> Result<(), Failure> {
        let home = self.home().ok_or_else(|| Failure::core(NOT_INITIALIZED))?;
        ops::clear_effect(&home, profile_id)
    }

    pub fn providers(&self) -> Providers<'_> {
        Providers { engine: self }
    }

    pub fn reset_resolver_connections(&self) {
        if let Some(runtime) = self.runtime() {
            runtime.dns.reset_connections();
        }
    }

    pub fn clear_dns_cache(&self) {
        if let Some(runtime) = self.runtime() {
            runtime.dns.clear_cache();
        }
    }

    /// A DNS connection opened over the network the device left may stay open and never answer,
    /// so the upstream connections go with the cached answers.
    pub fn network_changed(&self) {
        self.shared.platform.network_changed();
        self.reset_resolver_connections();
        self.clear_dns_cache();
        self.mitm.network_changed();
        if let Some(outbounds) = self.outbounds() {
            outbounds.network_changed();
        }
    }

    /// `handleResetNetwork`: connections over a network the device has left would
    /// hang until TCP gives up on them, the probes among them, so the epoch moves.
    pub fn reset_network(&self) {
        self.close_all_connections();
        self.network_changed();
        if let Some(outbounds) = self.outbounds() {
            outbounds.reset_sessions();
            outbounds.link_changed();
        }
        self.route.reset(self.is_running());
    }

    pub fn watch_route(&self, watched: bool) -> RouteView {
        self.route.watch(watched)
    }

    pub async fn shutdown(&self) {
        let Some(shutdown_guard) = self.pressure.begin_shutdown().await else {
            return;
        };
        self.watchdog.seal_discard();
        let mut state = self.state.lock().await;
        self.set_running(false);
        self.pressure.wait_drained().await;
        #[cfg(test)]
        self.test_hooks.begin_teardown().await;
        self.mitm.shutdown();
        self.route.watch(false);
        self.listeners.stop_all().await;
        #[cfg(test)]
        self.test_hooks
            .reached_tun_lock
            .store(true, Ordering::SeqCst);
        self.close_tun(&mut *self.tun.lock().await).await;
        if let Some(stopped) = self.dns_server.lock().await.take() {
            stopped.stop().await;
        }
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
        self.initialized.store(false, Ordering::SeqCst);
        drop(state);
        shutdown_guard.finish();
    }
}

fn publish_change(events: &dyn EventSink, seq: &mut u64, origin: Origin, change: Change) {
    *seq += 1;
    if events.enabled() {
        events.publish(CoreEvent::State(StateChange {
            seq: *seq,
            origin,
            change,
        }));
    }
}

fn released() -> CancellationToken {
    let token = CancellationToken::new();
    token.cancel();
    token
}
