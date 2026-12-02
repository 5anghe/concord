use std::collections::BTreeMap;
use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;

use arc_swap::ArcSwapOption;
use concord_common::Tasks;
use concord_common::exchange_query::ExchangeQuery;
use concord_config::MitmDef;
use concord_config::mitm::module::{Environment, ModuleInput};
use concord_config::mitm::modules::AppliedModule;
use concord_group::Fetcher;
use concord_mitm::{
    Body, CaError, CertificateInfo, EVENT_NETWORK_CHANGED, Exchange, ExchangeList, Limits,
    LocalClock, Mitm, MitmEnv, ModuleView, PrepareTarget, PreparedMitm, QueryAnswer,
    RawConfig as MitmConfig, ScriptOutput, SnapshotPin, Validation,
};
use concord_platform::HomeDir;
use concord_tls::TrustStore;
use concord_tunnel::{ConnTable, Tunnel};
use serde_json::Value;

use self::lease::PublishGateGuard;
#[cfg(test)]
pub(crate) use self::lease::set_dir_lease_wait_hook;
#[cfg(not(test))]
use self::store::StoreHandles;
use self::store::{
    Applied, CommitInput, PostCommitWork, ProfilePersistOutcome, Refetch, ResourceStore,
};
#[cfg(test)]
pub(crate) use self::store::{ResourceStore as ModuleResources, StoreHandles};
use super::NOT_INITIALIZED;
use super::events::OrderedEvents;
use crate::error::Failure;

mod disk;
mod index;
mod lease;
mod status;
mod store;

pub use self::status::{FailureReason, FetchFailure, ModuleStatus, ResourceState, ResourceStatus};

/// The exchanges of one connection, and whether it had closed when they were read.
pub struct ConnectionExchanges {
    pub list: ExchangeList,
    pub closed: bool,
}

struct ActiveMitm {
    mitm: Arc<Mitm>,
    store: Arc<ResourceStore>,
}

/// Captured active MITM term bound to its own `HomeDir` snapshot at `setup_as` entry.
pub(crate) struct ActiveTerm(Arc<ActiveMitm>);

impl ActiveTerm {
    pub(crate) fn home(&self) -> &Arc<HomeDir> {
        self.0.store.home()
    }
}

#[derive(Default)]
struct HostSettings {
    capture: bool,
    trusted_ca: Option<String>,
    running: bool,
}

/// The MITM engine and the host settings that outlive it.
pub struct MitmService {
    settings: std::sync::Mutex<HostSettings>,
    active: ArcSwapOption<ActiveMitm>,
    table: Arc<ConnTable>,
    fetcher: Arc<dyn Fetcher>,
    events: OrderedEvents,
    apply_gate: Arc<tokio::sync::Mutex<()>>,
    android: bool,
    #[cfg(test)]
    lease_wait_override: std::sync::Mutex<Option<Duration>>,
    #[cfg(test)]
    pause_in_open_new_store: std::sync::Mutex<Option<self::disk::SyncPauseHook>>,
    #[cfg(test)]
    on_active_published: std::sync::Mutex<Option<self::disk::TimelineEventHook>>,
}

/// A prepared MITM candidate staged off-lock before acquiring `publish_gate`.
pub(crate) struct PreparedApply {
    mitm: Arc<Mitm>,
    store: Arc<ResourceStore>,
    prepared: PreparedMitm,
    pin: Arc<SnapshotPin>,
    candidate_rev: u64,
    adopted: Vec<(String, String)>,
    section: MitmDef,
    modules: Vec<AppliedModule>,
    limits: Limits,
    trust: Arc<TrustStore>,
    tasks: Tasks,
}

/// A MITM candidate whose index persistence has already succeeded inside `publish_gate`.
pub(crate) struct PersistedApply {
    mitm: Arc<Mitm>,
    store: Arc<ResourceStore>,
    prepared: PreparedMitm,
    pin: Arc<SnapshotPin>,
    candidate_rev: u64,
    persisted: ProfilePersistOutcome,
    section: MitmDef,
    modules: Vec<AppliedModule>,
    limits: Limits,
    trust: Arc<TrustStore>,
    tasks: Tasks,
    publish: PublishGateGuard,
}

pub(crate) struct AppliedPostCommit {
    work: PostCommitWork,
}

pub(crate) type ResolvedLimits = Limits;
pub(crate) type PreparedApplyOpt = PreparedApply;
pub(crate) type PersistedApplyOpt = PersistedApply;
pub(crate) type PublishGuardOpt = PublishGateGuard;
pub(crate) type AppliedPostCommitOpt = AppliedPostCommit;

impl MitmService {
    pub(crate) const ENABLED: bool = true;

    pub(crate) fn new(
        table: Arc<ConnTable>,
        fetcher: Arc<dyn Fetcher>,
        events: OrderedEvents,
        android: bool,
    ) -> Self {
        MitmService {
            settings: std::sync::Mutex::new(HostSettings::default()),
            active: ArcSwapOption::empty(),
            table,
            fetcher,
            events,
            apply_gate: Arc::new(tokio::sync::Mutex::new(())),
            android,
            #[cfg(test)]
            lease_wait_override: std::sync::Mutex::new(None),
            #[cfg(test)]
            pause_in_open_new_store: std::sync::Mutex::new(None),
            #[cfg(test)]
            on_active_published: std::sync::Mutex::new(None),
        }
    }

    pub(crate) fn current_home(&self) -> Option<Arc<HomeDir>> {
        self.active
            .load()
            .as_ref()
            .map(|active| Arc::clone(active.store.home()))
    }

    pub(crate) fn script_hooks(&self) -> Option<Arc<dyn concord_common::scripts::ScriptHooks>> {
        self.active
            .load()
            .as_ref()
            .map(|active| active.mitm.script_hooks())
    }

    async fn close_active_async(active: &ActiveMitm) {
        active.store.shutdown_async(&active.mitm).await;
        active.mitm.flush_scripts();
    }

    fn lease_wait(&self) -> std::time::Duration {
        #[cfg(test)]
        {
            concord_common::sync::lock(&self.lease_wait_override)
                .unwrap_or(self::lease::DIR_LEASE_WAIT)
        }
        #[cfg(not(test))]
        {
            self::lease::DIR_LEASE_WAIT
        }
    }

    /// Two-step home switch: (1) prepares target home B (directory lease, store open, Mitm
    /// construction) BEFORE touching active home A so any failure preserves A intact; (2) once B
    /// is ready, drains and marks A `Closed` inside A's `publish_gate` and atomically publishes B.
    pub(crate) async fn start(
        &self,
        home: &Arc<HomeDir>,
        tunnel: &Tunnel,
        tasks: Tasks,
        pressure: &crate::oom::PressureArbiter,
    ) -> Result<(), Failure> {
        let wait = self.lease_wait();
        let lease_home = Arc::clone(home);
        let lease = tasks
            .spawn_blocking_independent(move || ResourceStore::acquire_lease(&lease_home, wait))
            .await
            .map_err(|err| Failure::core(format!("MITM lease acquisition aborted: {err}")))??;

        let handles = StoreHandles {
            home: home.clone(),
            fetcher: self.fetcher.clone(),
            events: self.events.clone(),
            table: self.table.clone(),
            io_tasks: tasks.clone(),
            apply_gate: self.apply_gate.clone(),
        };
        #[cfg(test)]
        let pause_open = concord_common::sync::lock(&self.pause_in_open_new_store).take();
        let new_store = tasks
            .spawn_blocking_independent(move || {
                #[cfg(test)]
                if let Some((entered, release)) = pause_open {
                    let _ = entered.send(());
                    let _ = release.recv();
                }
                ResourceStore::open_with_lease(
                    handles,
                    lease,
                    #[cfg(test)]
                    self::store::OpenFaults::default(),
                )
            })
            .await
            .map_err(|err| Failure::core(format!("MITM store open aborted: {err}")))?;

        let mitm = Arc::new(Mitm::new(MitmEnv {
            home: home.clone(),
            trust: TrustStore::from_parts(Vec::new(), &[], Vec::new()),
            dialer: tunnel.upstream_dialer(),
            clock: Arc::new(DeviceClock),
            runtime: None,
            events: self.events.sink().clone(),
            tasks,
            android: self.android,
        }));

        let prev = self.active.load_full();
        if let Some(prev) = prev.as_deref() {
            prev.store.close_async(&prev.mitm).await;
        }

        // Read capture/trusted_ca/running inside the same mutex boundary as publishing `active`,
        // so concurrent host setting updates either precede this snapshot or observe the new `mitm`.
        let settings = concord_common::sync::lock(&self.settings);
        mitm.set_capture(settings.capture);
        mitm.set_trusted_ca(settings.trusted_ca.clone());
        mitm.set_running(settings.running);
        tunnel.set_interceptor(mitm.interceptor());
        pressure.install_mitm(|effective| {
            mitm.set_pressure(effective);
            self.active.store(Some(Arc::new(ActiveMitm {
                mitm,
                store: new_store,
            })));
            #[cfg(test)]
            if let Some(cb) = concord_common::sync::lock(&self.on_active_published).take() {
                cb("home_published");
            }
        });
        drop(settings);
        drop(prev);
        Ok(())
    }

    pub(crate) fn snapshot_active(&self) -> Result<ActiveTerm, Failure> {
        self.active
            .load_full()
            .map(ActiveTerm)
            .ok_or_else(|| Failure::core("MITM resource store is closed"))
    }

    fn active(&self) -> Result<Arc<ActiveMitm>, Failure> {
        self.active
            .load_full()
            .ok_or_else(|| Failure::core(NOT_INITIALIZED))
    }

    fn started(&self) -> Result<Arc<Mitm>, Failure> {
        Ok(self.active()?.mitm.clone())
    }

    pub fn certificate(&self) -> Result<Option<CertificateInfo>, Failure> {
        self.started()?.certificate().map_err(ca_failure)
    }

    pub fn generate_certificate(&self) -> Result<CertificateInfo, Failure> {
        self.started()?.generate_certificate().map_err(ca_failure)
    }

    pub fn issue_certificate(&self, host: &str) -> Result<String, Failure> {
        if host.is_empty() {
            return Err(Failure::InvalidArguments("missing host".to_string()));
        }
        self.started()?.issue_certificate(host).map_err(ca_failure)
    }

    pub fn validate(&self, raw: Value) -> Result<Validation, Failure> {
        let raw: MitmConfig = serde_json::from_value(raw)
            .map_err(|err| Failure::InvalidArguments(err.to_string()))?;
        Ok(self.started()?.validate(&raw))
    }

    pub fn read_module(
        &self,
        text: &str,
        arguments: &BTreeMap<String, String>,
        attachments: &BTreeMap<String, String>,
        language: String,
    ) -> Result<ModuleView, Failure> {
        let environment = Environment::current(language);
        let input = ModuleInput {
            arguments,
            attachments,
            environment: &environment,
        };
        let active = self.active()?;
        Ok(active
            .mitm
            .read_module(text, &input, |url| active.store.stored(url)))
    }

    pub async fn run_script(&self, name: &str) -> Result<ScriptOutput, Failure> {
        self.started()?
            .run_script(name)
            .await
            .map_err(|err| Failure::core(err.to_string()))
    }

    pub fn exchanges(&self, id: &str) -> Result<ConnectionExchanges, Failure> {
        let closed = !self.table.is_open(id);
        let list = self.started()?.exchanges(id);
        Ok(ConnectionExchanges { list, closed })
    }

    pub fn query(&self, query: &ExchangeQuery) -> Result<QueryAnswer, Failure> {
        Ok(self.started()?.query(query))
    }

    pub fn exchange(&self, id: i64) -> Result<Option<Exchange>, Failure> {
        Ok(self.started()?.exchange(id))
    }

    pub fn body(&self, id: i64, response: bool) -> Result<Option<Body>, Failure> {
        Ok(self.started()?.body(id, response))
    }

    pub(crate) fn resolve_limits(&self, section: &MitmDef) -> Result<ResolvedLimits, Failure> {
        concord_mitm::resolve_limits(section.limits, self.android)
            .map_err(|err| Failure::InvalidArguments(err.to_string()))
    }

    pub(crate) fn default_limits(&self) -> ResolvedLimits {
        concord_mitm::default_limits(self.android)
    }

    pub(crate) async fn lock_apply_owned(&self) -> tokio::sync::OwnedMutexGuard<()> {
        self.apply_gate.clone().lock_owned().await
    }

    pub(crate) async fn lock_publish_for(&self, prepared: &PreparedApply) -> PublishGateGuard {
        prepared.store.publish_gate.lock_owned().await
    }

    /// Prepares the MITM section and stages resource files off-runtime before any profile state is
    /// published. Cancelling this future leaves active MITM state, trust, status, and files intact.
    pub(crate) async fn prepare_apply(
        &self,
        term: ActiveTerm,
        section: &MitmDef,
        modules: Vec<AppliedModule>,
        limits: ResolvedLimits,
        trust: Arc<TrustStore>,
        tasks: Tasks,
    ) -> Result<PreparedApply, Failure> {
        let active = term.0;
        let staged = active
            .store
            .stage_profile_prepare(section.clone(), modules.clone(), &tasks)
            .await?;
        let target = PrepareTarget::from_def(
            staged.composed,
            limits,
            trust.clone(),
            Arc::clone(&staged.pin),
            staged.inline_files,
        );
        let prepared = active
            .mitm
            .prepare(target, &tasks)
            .await
            .map_err(|err| match err {
                concord_mitm::PrepareError::Aborted(detail) => Failure::core(detail),
            })?;
        Ok(PreparedApply {
            mitm: active.mitm.clone(),
            store: active.store.clone(),
            prepared,
            pin: staged.pin,
            candidate_rev: staged.candidate_rev,
            adopted: staged.adopted,
            section: section.clone(),
            modules,
            limits,
            trust,
            tasks,
        })
    }

    /// Persists any candidate index change under `publish_gate` BEFORE the engine retires the
    /// previous profile, mutates options, or emits `Change::Applied`.
    pub(crate) async fn persist_prepared(
        &self,
        prep: PreparedApply,
        publish: PublishGateGuard,
    ) -> Result<PersistedApply, Failure> {
        let (publish, persisted) = prep
            .store
            .persist_profile_candidate(
                prep.section.clone(),
                prep.modules.clone(),
                prep.candidate_rev,
                prep.adopted,
                publish,
            )
            .await?;
        Ok(PersistedApply {
            mitm: prep.mitm,
            store: prep.store,
            prepared: prep.prepared,
            pin: prep.pin,
            candidate_rev: prep.candidate_rev,
            persisted,
            section: prep.section,
            modules: prep.modules,
            limits: prep.limits,
            trust: prep.trust,
            tasks: prep.tasks,
            publish,
        })
    }

    /// Atomically commits a persisted MITM candidate in memory alongside the main profile under
    /// `apply_gate -> publish_gate -> Engine.intent`.
    pub(crate) fn commit_apply_locked(&self, prep: PersistedApply) -> AppliedPostCommit {
        let applied = Arc::new(Applied {
            section: prep.section,
            modules: prep.modules,
            limits: prep.limits,
            trust: prep.trust,
            tasks: prep.tasks,
        });
        let work = prep.store.commit_profile_locked(
            &prep.mitm,
            CommitInput {
                prepared: prep.prepared,
                pin: prep.pin,
                candidate_rev: prep.candidate_rev,
                persisted: prep.persisted,
                applied,
            },
            prep.publish,
        );
        AppliedPostCommit { work }
    }

    pub(crate) async fn finish_post_commit(&self, post: AppliedPostCommit) {
        ResourceStore::finish_post_commit(post.work).await;
    }

    /// `mitm.moduleStatus`: the modules of the profile in force, in the order it names them.
    pub fn module_status(&self) -> Result<Vec<ModuleStatus>, Failure> {
        let active = self.active()?;
        let applied = active.store.applied().map(|(_, a)| a);
        Ok(applied
            .iter()
            .flat_map(|applied| &applied.modules)
            .map(|module| status::module_status(module, &active.store))
            .collect())
    }

    /// Fetches again the remote files of the module `name`, or of every module.
    pub fn fetch_module(&self, name: Option<String>) -> Result<(), Failure> {
        let active = self.active()?;
        let Some((generation, applied)) = active.store.applied() else {
            return Ok(());
        };
        let which = match name {
            Some(name)
                if !applied
                    .modules
                    .iter()
                    .any(|module| module.spec.name == name) =>
            {
                return Err(Failure::InvalidArguments(format!("no module named {name}")));
            }
            Some(name) => Refetch::Module(name),
            None => Refetch::All,
        };
        active
            .store
            .fill(active.mitm.clone(), generation, applied, which);
        Ok(())
    }

    pub(crate) fn set_running(&self, running: bool) {
        let mut settings = concord_common::sync::lock(&self.settings);
        settings.running = running;
        if let Some(active) = self.active.load_full() {
            active.mitm.set_running(running);
        }
    }

    pub(crate) fn apply_effective_pressure(&self, level: u8) {
        if let Some(active) = self.active.load_full() {
            active.mitm.set_pressure(level);
        }
    }

    #[cfg(test)]
    pub(crate) fn pressure(&self) -> i32 {
        i32::from(
            self.active
                .load()
                .as_ref()
                .map_or(0, |active| active.mitm.pressure_level()),
        )
    }

    pub(crate) fn set_capture(&self, on: bool) {
        let mut settings = concord_common::sync::lock(&self.settings);
        settings.capture = on;
        if let Some(active) = self.active.load_full() {
            active.mitm.set_capture(on);
        }
    }

    pub(crate) fn set_trusted_ca(&self, fingerprint: Option<String>) {
        let mut settings = concord_common::sync::lock(&self.settings);
        settings.trusted_ca.clone_from(&fingerprint);
        if let Some(active) = self.active.load_full() {
            active.mitm.set_trusted_ca(fingerprint);
        }
    }

    #[cfg(test)]
    pub(crate) fn set_lease_wait_for_test(&self, wait: Option<Duration>) {
        *concord_common::sync::lock(&self.lease_wait_override) = wait;
    }

    #[cfg(test)]
    pub(crate) fn set_pause_in_open_new_store(&self, hook: Option<self::disk::SyncPauseHook>) {
        *concord_common::sync::lock(&self.pause_in_open_new_store) = hook;
    }

    #[cfg(test)]
    pub(crate) fn set_on_active_published(&self, hook: Option<self::disk::TimelineEventHook>) {
        *concord_common::sync::lock(&self.on_active_published) = hook;
    }

    #[cfg(test)]
    pub(crate) fn interceptor(
        &self,
    ) -> Option<Arc<dyn concord_common::intercept::ConnInterceptor>> {
        self.active
            .load_full()
            .map(|active| active.mitm.interceptor())
    }

    #[cfg(test)]
    pub(crate) fn resource_store(&self) -> Option<Arc<ResourceStore>> {
        self.active.load_full().map(|active| active.store.clone())
    }

    #[cfg(test)]
    pub(crate) fn current_mitm(&self) -> Option<Arc<Mitm>> {
        self.active.load_full().map(|active| active.mitm.clone())
    }

    #[cfg(test)]
    pub(crate) fn capture_option(&self) -> bool {
        concord_common::sync::lock(&self.settings).capture
    }

    #[cfg(test)]
    pub(crate) fn trusted_ca_option(&self) -> Option<String> {
        concord_common::sync::lock(&self.settings)
            .trusted_ca
            .clone()
    }

    pub(crate) fn network_changed(&self) {
        if let Some(active) = self.active.load_full() {
            active.mitm.notify(EVENT_NETWORK_CHANGED);
        }
    }

    /// Seals new external admission, waits for any in-flight `publish_gate` commit to finish,
    /// closes `store` and `mitm`, and releases `MitmService`'s strong refs to both so `DirLease`
    /// can be reacquired once external pins and blocking tasks finish.
    pub(crate) async fn shutdown(&self) {
        let active = self.active.load_full();
        if let Some(active) = active.as_deref() {
            Self::close_active_async(active).await;
        }
        self.active.store(None);
        drop(active);
    }
}

struct DeviceClock;

impl LocalClock for DeviceClock {
    fn offset_at(&self, unix: i64) -> i32 {
        concord_platform::local_utc_offset(unix)
    }
}

fn ca_failure(err: CaError) -> Failure {
    Failure::core(err.to_string())
}

#[cfg(test)]
#[path = "mitm/service_tests.rs"]
mod tests;
