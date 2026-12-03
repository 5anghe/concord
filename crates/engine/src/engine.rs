use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use arc_swap::{ArcSwap, ArcSwapOption};
use concord_common::mesh::{MeshClaims, MeshControl};
use concord_common::sync::lock;
use concord_common::{Change, ClockOffset, CoreOptions, EventSink, Origin, RouteView, Tasks};
use concord_config::Profile;
use concord_config::tun::TunConfig;
use concord_dns::{QueryError, QueryView};
use concord_group::{Outbounds, SelectionStore};
use concord_inbound::Listeners;
use concord_net::{LoopbackGuard, Sockets};
use concord_platform::{HomeDir, Platform};
use concord_rules::geo::GeoStore;
use concord_tls::TrustStore;
use concord_tun::Prefix;
use concord_tunnel::{ConnTable, Tunnel, TunnelStatus};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::{CancellationToken, DropGuard};
use tokio_util::task::TaskTracker;

use crate::apply::{self, Applied, Options, Shared};
use crate::dns_server::DnsServer;
use crate::error::Failure;
use crate::faults::Faults;
use crate::oom::{LifeTicket, MemoryWatchdog, PressureArbiter};
use crate::ops;
use crate::probe::Prober;
use crate::probe_env::TunnelProbes;
use crate::proxy_tasks::ProxyTasks;
use crate::resources::{BoundedGeoOpener, GeoUpdater, Identity, TunnelFetcher};
use crate::route::RouteCounters;
use crate::trust::TrustCache;
use crate::views::*;

mod commit;
#[cfg(test)]
pub(crate) mod commit_tests;
mod connections;
#[cfg(test)]
mod dns_reload_tests;
mod events;
#[cfg(test)]
mod fetch_tests;
mod lifecycle;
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
#[cfg(all(test, unix))]
mod tun_tests;
use tun::TunSlot;
mod update;
mod views;

pub use mitm::MitmService;
#[cfg(feature = "mitm")]
pub use mitm::{
    ConnectionExchanges, FailureReason, FetchFailure, ModuleStatus, ResourceState, ResourceStatus,
};
pub use providers::Providers;
pub use update::{TunPatch, UpdateRequest};

pub struct EngineConfig {
    pub sink: Arc<dyn EventSink>,
    pub android: bool,
    pub platform: Arc<dyn Platform>,
}

/// Where an apply reads its profile.
pub enum ProfileSource {
    /// The working profile; one that cannot be read or loaded leaves the built-in default.
    Working,
    /// The working profile as a core running on its own reloads it: one that cannot be read,
    /// is empty or does not load changes nothing, and it is not written back.
    Started,
    /// A host's profile with its overlay merged over it, saved as the working profile once
    /// installed.
    Merged { path: String, overlay: String },
    /// A whole profile that replaces the working one once installed. One that is empty or does
    /// not load changes nothing.
    Text(Vec<u8>),
    /// As `Text`, from [`Engine::read_profile_file`].
    File(ProfileFile),
}

/// A profile file read before its apply waited for the config, and the home it was read in.
pub struct ProfileFile {
    pub(crate) bytes: Vec<u8>,
    home: Arc<HomeDir>,
}

pub struct SetupRequest {
    pub source: ProfileSource,
    pub selected: BTreeMap<String, String>,
    pub options: CoreOptions,
}

type LifecycleObserver = Arc<dyn Fn() + Send + Sync>;

/// How a commit a request handed over ended.
pub enum Outcome<'a> {
    /// The request's own profile or patch is in force.
    Installed { log_level: concord_common::LogLevel },
    /// The built-in default is in force in place of the request's rejected profile.
    InstalledDefault { log_level: concord_common::LogLevel },
    /// The commit stopped before it installed anything.
    Failed(&'a Failure),
}

/// Run by the task that commits a config once the commit has ended, while the config guard is
/// still held, so callbacks run in commit order whether or not their request still waits. It
/// may change its caller's own state and make synchronous engine calls; an engine method that
/// waits for the config guard never returns.
pub type OnCommitted = Box<dyn FnOnce(Outcome<'_>) + Send>;

pub struct Engine {
    #[cfg(not(feature = "mitm"))]
    home: ArcSwapOption<HomeDir>,
    initialized: AtomicBool,
    configured: AtomicBool,
    running: AtomicBool,
    lifecycle_observer: StdMutex<Option<LifecycleObserver>>,
    sdk_version: AtomicI32,
    route: Arc<RouteCounters>,
    pub(crate) shared: Shared,
    pub(crate) table: Arc<ConnTable>,
    listeners: Listeners,
    /// `configMu`: one apply or update at a time, with what is in force.
    state: Arc<AsyncMutex<Option<Applied>>>,
    /// Taken after `state`, never the other way round.
    tun: AsyncMutex<TunSlot>,
    /// Read and closed under `tun`; init opens it again after a shutdown.
    tun_open: AtomicBool,
    tun_config: StdMutex<Option<(TunConfig, Option<Prefix>, bool)>>,
    dns_server: AsyncMutex<Option<DnsServer>>,
    faults: Faults,
    warnings: ArcSwap<Vec<WarningView>>,
    system_dns: StdMutex<Option<Vec<SocketAddr>>>,
    dns_update_seq: AtomicU64,
    pub(crate) mitm: Arc<MitmService>,
    pub(crate) ordered_events: events::OrderedEvents,
    pub(crate) pressure: Arc<PressureArbiter>,
    pub(crate) watchdog: MemoryWatchdog,
    pub(super) cli_watchdog: ArcSwap<CoreOptions>,
    #[cfg(test)]
    pub(crate) pause_after_apply_before_dns: StdMutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
    #[cfg(test)]
    pub(crate) pause_after_setup_read_before_prepare: StdMutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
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
    #[cfg(test)]
    before_install: StdMutex<Option<Box<dyn FnOnce() + Send>>>,
}

pub(crate) const NOT_INITIALIZED: &str = "not initialized";

/// Past this, shutdown reports the tasks still running and returns rather than hang on one.
pub(crate) const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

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

    /// The device's mesh controller for `mesh.*` status, watch, and runtime controls.
    /// Always available: reports `Stopped` when `mesh.tailscale` is not enabled.
    pub fn mesh_control(&self) -> Arc<dyn MeshControl> {
        self.shared.mesh.clone()
    }

    fn build(
        config: EngineConfig,
        loopback_enabled: bool,
        mesh: Option<Arc<dyn MeshClaims>>,
    ) -> Arc<Self> {
        Self::build_with(config, loopback_enabled, mesh, concord_mesh::Mesh::new)
    }

    pub(crate) fn build_with(
        config: EngineConfig,
        loopback_enabled: bool,
        mesh: Option<Arc<dyn MeshClaims>>,
        make_mesh: impl FnOnce(Arc<dyn Platform>, Tasks) -> Arc<concord_mesh::Mesh>,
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
        let ordered_events = events::OrderedEvents::new(events.clone(), own.clone());
        let mitm = Arc::new(MitmService::new(
            table.clone(),
            fetcher.clone(),
            ordered_events.clone(),
            config.android,
        ));
        let pressure = Arc::new(PressureArbiter::new(mitm.clone(), own.clone()));
        let watchdog = MemoryWatchdog::for_engine(
            table.clone(),
            tunnel.clone(),
            pressure.clone(),
            own.clone(),
        );
        let trust = TrustCache::new(clock.clone());
        let shared = Shared {
            mesh: make_mesh(config.platform.clone(), own.clone()),
            platform: config.platform,
            sockets,
            loopback,
            tunnel,
            route: route.clone(),
            options: Arc::new(Options {
                current: options,
                unified_delay: AtomicBool::new(false),
            }),
            trust,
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
            test_mesh: mesh,
        };
        Arc::new(Engine {
            #[cfg(not(feature = "mitm"))]
            home: ArcSwapOption::empty(),
            initialized: AtomicBool::new(false),
            configured: AtomicBool::new(false),
            running: AtomicBool::new(false),
            lifecycle_observer: StdMutex::new(None),
            sdk_version: AtomicI32::new(0),
            route,
            shared,
            table: table.clone(),
            listeners: Listeners::native(),
            state: Arc::new(AsyncMutex::new(None)),
            tun: AsyncMutex::default(),
            tun_open: AtomicBool::new(true),
            tun_config: StdMutex::new(None),
            dns_server: AsyncMutex::new(None),
            faults: Faults::default(),
            warnings: ArcSwap::from_pointee(Vec::new()),
            system_dns: StdMutex::new(None),
            dns_update_seq: AtomicU64::new(0),
            mitm,
            ordered_events,
            pressure,
            watchdog,
            cli_watchdog: ArcSwap::from_pointee(CoreOptions::default()),
            #[cfg(test)]
            pause_after_apply_before_dns: StdMutex::new(None),
            #[cfg(test)]
            pause_after_setup_read_before_prepare: StdMutex::new(None),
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
            #[cfg(test)]
            before_install: StdMutex::new(None),
        })
    }

    /// Reads a file inside the home directory for [`ProfileSource::File`]. The apply waits for
    /// no file under the config guard, and refuses the file if the home has changed since.
    pub async fn read_profile_file(&self, path: String) -> Result<ProfileFile, Failure> {
        let home = self
            .home()
            .ok_or_else(|| Failure::core("the engine is not initialized"))?;
        let reader = home.clone();
        let bytes = self
            .shared
            .proxy_tasks
            .tasks()
            .spawn_blocking_independent(move || reader.read(&path).map_err(|source| (path, source)))
            .await
            .map_err(|err| Failure::core(err.to_string()))?
            .map_err(|(path, source)| Failure::Open { path, source })?;
        Ok(ProfileFile { bytes, home })
    }

    pub fn home(&self) -> Option<Arc<HomeDir>> {
        #[cfg(feature = "mitm")]
        {
            self.mitm.current_home()
        }
        #[cfg(not(feature = "mitm"))]
        {
            self.home.load_full()
        }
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

    pub fn mitm(&self) -> &MitmService {
        &self.mitm
    }
    #[cfg(test)]
    pub(crate) fn task_count(&self) -> usize {
        self.tasks.len()
    }
    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::SeqCst)
    }

    /// Whether a config, the one applied or the fallback for one rejected, is in force.
    pub fn is_configured(&self) -> bool {
        self.configured.load(Ordering::SeqCst)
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
            false,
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
        let ticket = self.life_ticket()?;
        self.setup_with(ticket, origin, request, None, None)
            .await
            .map(drop)
    }

    /// Returns the warnings of the profile it installed. `host_credential` takes effect with
    /// the request's own profile, before its listeners start.
    pub async fn setup_with(
        self: &Arc<Self>,
        ticket: LifeTicket,
        origin: Origin,
        request: SetupRequest,
        host_credential: Option<String>,
        on_committed: Option<OnCommitted>,
    ) -> Result<Vec<crate::views::WarningView>, Failure> {
        #[cfg(test)]
        self.test_hooks.pause_after_ticket().await;
        let state = self.admitted(ticket).await?;
        let (home, mitm_term) = self.snapshot_setup_target()?;
        let selections = Arc::new(SelectionStore::new());
        let standalone = self.profile_controller.load(Ordering::Relaxed);
        if !standalone {
            selections.replace_all(request.selected);
        }
        let skip_cert_verify = request.options.skip_cert_verify;
        let (built, mitm_limits, save) = self
            .load_and_build(&home, request.source, &selections, skip_cert_verify)
            .await?;
        let keep_running = standalone && state.is_some();
        let (built, rejected) = self
            .built_or_default(&home, built, &selections, skip_cert_verify, keep_running)
            .await?;
        let save = save.filter(|_| rejected.is_none());
        let mitm_limits = match (mitm_limits, rejected.is_some()) {
            (Some(limits), false) => limits,
            _ => self.mitm.default_limits(),
        };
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
        applied.inbound_tls = reconcile::InboundTls::from_trust(trust.clone());
        let selected_file = if standalone && applied.store_selected && rejected.is_none() {
            self.selected_file.open(&home).await
        } else {
            None
        };
        if !standalone {
            crate::views::host_owns_controller(&mut applied.general, &mut warnings);
        }
        #[cfg(test)]
        self.pause_after_setup_read().await;
        let apply_guard = self.mitm.lock_apply_owned().await;
        let prepared_mitm = self
            .mitm
            .prepare_apply(
                mitm_term,
                &mitm,
                modules,
                mitm_limits,
                trust,
                self.shared.proxy_tasks.tasks(),
            )
            .await?;
        let publish_guard = self.mitm.lock_publish_for(&prepared_mitm).await;

        let engine = Arc::clone(self);
        let options = request.options;
        let host_credential = host_credential.filter(|_| rejected.is_none());
        let returned = warnings.clone();
        self.hand_over(async move {
            let committed = Arc::clone(&engine)
                .commit_prepared_setup(
                    state,
                    home,
                    origin,
                    options,
                    globals,
                    warnings,
                    selected_file,
                    outbounds,
                    runtime,
                    selections,
                    deferred_geo,
                    rule_providers,
                    apply_guard,
                    prepared_mitm,
                    publish_guard,
                    applied,
                    save,
                    host_credential,
                    on_committed,
                )
                .await;
            engine.lifecycle_changed();
            committed
        })
        .await?;
        match rejected {
            Some(err) => Err(Failure::config_rejected(err)),
            None => Ok(returned),
        }
    }

    /// Reads and builds the request's profile in `home`, which a file it names must have been
    /// read in.
    async fn load_and_build(
        &self,
        home: &Arc<HomeDir>,
        source: ProfileSource,
        selections: &Arc<SelectionStore>,
        skip_cert_verify: bool,
    ) -> Result<
        (
            Result<apply::Built, apply::ApplyError>,
            Option<mitm::ResolvedLimits>,
            Option<Vec<u8>>,
        ),
        Failure,
    > {
        if let ProfileSource::File(file) = &source
            && !Arc::ptr_eq(&file.home, home)
        {
            return Err(Failure::core("the home changed after the profile was read"));
        }
        let loaded = apply::load_profile_checked(&self.shared, home, source, |section| {
            self.mitm.resolve_limits(section)
        })
        .await?;
        self.ensure_bootstrap(home).await?;
        Ok(match loaded {
            Ok((profile, limits, save)) => (
                apply::build(
                    &self.shared,
                    home,
                    profile,
                    selections.clone(),
                    skip_cert_verify,
                )
                .await,
                Some(limits),
                save,
            ),
            Err(err) => (Err(err), None, None),
        })
    }

    /// A core that owns its profile keeps the config it runs, as mihomo does; a host, or a core
    /// running nothing, gets the built-in default.
    async fn built_or_default(
        &self,
        home: &Arc<HomeDir>,
        built: Result<apply::Built, apply::ApplyError>,
        selections: &Arc<SelectionStore>,
        skip_cert_verify: bool,
        keep_running: bool,
    ) -> Result<(apply::Built, Option<apply::ApplyError>), Failure> {
        match built {
            Ok(built) => Ok((built, None)),
            Err(err) if keep_running => Err(Failure::config_kept(err)),
            Err(err) => {
                tracing::error!(
                    "config apply failed, falling back to the built-in default - no proxies will be available: {err}"
                );
                match apply::build(
                    &self.shared,
                    home,
                    Profile::rejected_empty(),
                    selections.clone(),
                    skip_cert_verify,
                )
                .await
                {
                    Ok(built) => Ok((built, Some(err))),
                    Err(_) => Err(Failure::config_rejected(err)),
                }
            }
        }
    }

    /// Where work the host starts for the engine runs, such as a delay run; shutdown stops it.
    pub fn tasks(&self) -> Tasks {
        self.shared.proxy_tasks.tasks()
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// `handleUpdateDns`: the newest value wins however the tasks interleave, and a config
    /// installed meanwhile starts with it.
    pub fn update_system_dns(self: &Arc<Self>, value: String) {
        let seq = self.dns_update_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let engine = self.clone();
        let update = async move {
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
            let mut held = lock(&engine.system_dns);
            if engine.dns_update_seq.load(Ordering::SeqCst) != seq {
                return;
            }
            tracing::info!("[DNS] updateDns {value}");
            *held = Some(servers.clone());
            if let Some(runtime) = engine.runtime() {
                runtime.dns.set_system_servers(servers);
            }
        };
        self.own.spawn_to_end(update);
    }

    fn publish_change(&self, seq: &mut u64, origin: Origin, change: Change) {
        self.ordered_events.enqueue_state(seq, origin, change);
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
}

fn released() -> CancellationToken {
    let token = CancellationToken::new();
    token.cancel();
    token
}
