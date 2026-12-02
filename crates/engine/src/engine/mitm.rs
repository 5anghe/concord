use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use arc_swap::ArcSwapOption;
use concord_common::exchange_query::ExchangeQuery;
use concord_common::{
    CoreEvent, EventSink, Fetch, ResourceKind, ResourcePhase, ResourceUpdate, Tasks,
};
use concord_config::MitmDef;
use concord_config::mitm::module::{Environment, ModuleInput};
use concord_config::mitm::modules::{AppliedModule, compose};
use concord_group::Fetcher;
use concord_mitm::{
    Body, CaError, CertificateInfo, EVENT_NETWORK_CHANGED, Exchange, ExchangeList, LocalClock,
    Mitm, MitmEnv, ModuleView, QueryAnswer, RawConfig as MitmConfig, ScriptOutput, Validation,
};
use concord_platform::HomeDir;
use concord_tls::TrustStore;
use concord_tunnel::{ConnTable, Tunnel};
use serde_json::Value;

pub(crate) use self::store::ModuleResources;
use super::NOT_INITIALIZED;
use crate::error::Failure;

mod status;
mod store;

pub use self::status::{FailureReason, FetchFailure, ModuleStatus, ResourceState, ResourceStatus};

/// The exchanges of one connection, and whether it had closed when they were read.
pub struct ConnectionExchanges {
    pub list: ExchangeList,
    pub closed: bool,
}

/// The MITM engine and the host settings that outlive it.
pub struct MitmService {
    capture: AtomicBool,
    trusted_ca: ArcSwapOption<String>,
    current: ArcSwapOption<Mitm>,
    table: Arc<ConnTable>,
    fetcher: Arc<dyn Fetcher>,
    events: Arc<dyn EventSink>,
    modules: ArcSwapOption<Modules>,
    android: bool,
}

/// What the latest apply put in force, kept to compose again when a module's file arrives.
struct Applied {
    section: MitmDef,
    modules: Vec<AppliedModule>,
    tasks: Tasks,
}

/// The modules' remote files and the section that reads them, shared with the tasks that
/// fetch them.
struct Modules {
    resources: ModuleResources,
    applied: ArcSwapOption<Applied>,
    events: Arc<dyn EventSink>,
    table: Arc<ConnTable>,
}

/// Which of the modules' files a fill fetches.
enum Refetch {
    Missing,
    All,
    Module(String),
}

impl Modules {
    fn install(&self, mitm: &Mitm, applied: &Applied) {
        let section = compose(&applied.section, &applied.modules, |url| {
            self.resources.stored(url)
        });
        for line in mitm.apply_section(Some(section), applied.tasks.clone()) {
            tracing::warn!("[MITM] {line}");
        }
        self.table.set_closed_capacity(mitm.capture_entries());
    }

    fn fill(self: &Arc<Self>, mitm: Arc<Mitm>, applied: Arc<Applied>, which: Refetch) {
        let modules = self.clone();
        let tasks = applied.tasks.clone();
        tasks.spawn(async move { modules.fetch(&mitm, &applied, &which).await });
    }

    /// Fetches each module's files in turn, reporting each module as one fetch, then composes
    /// the section again when a file in force changed and the apply is still the latest.
    async fn fetch(&self, mitm: &Mitm, applied: &Arc<Applied>, which: &Refetch) {
        let mut changed = false;
        let mut batch: HashMap<String, Result<bool, FetchFailure>> = HashMap::new();
        for module in applied.modules.iter().filter(|module| module.in_force()) {
            let name = module.spec.name.as_str();
            if matches!(which, Refetch::Module(only) if only != name) {
                continue;
            }
            let urls: Vec<&str> = module
                .def
                .resources
                .iter()
                .map(|resource| resource.url.as_str())
                .filter(|url| {
                    !matches!(which, Refetch::Missing) || self.resources.stored(url).is_none()
                })
                .collect();
            if urls.is_empty() {
                continue;
            }
            let fetch = Fetch::start(|phase| self.report(name, phase));
            let mut updated = false;
            let mut failed = None;
            for url in urls {
                let outcome = match batch.get(url) {
                    Some(cached) => cached.clone(),
                    None => {
                        let outcome = self.resources.fetch(url).await;
                        batch.insert(url.to_string(), outcome.clone());
                        outcome
                    }
                };
                match outcome {
                    Ok(stored) => updated |= stored,
                    Err(failure) => failed = Some(failure),
                }
            }
            changed |= updated;
            fetch.finish(match failed {
                Some(failure) => ResourcePhase::Failed(failure.to_string()),
                None if updated => ResourcePhase::Updated,
                None => ResourcePhase::Unchanged,
            });
        }
        let latest = self
            .applied
            .load()
            .as_ref()
            .is_some_and(|latest| Arc::ptr_eq(latest, applied));
        if changed && latest {
            self.install(mitm, applied);
        }
    }

    fn report(&self, name: &str, phase: ResourcePhase) {
        if self.events.enabled() {
            self.events.publish(CoreEvent::Resource(ResourceUpdate {
                kind: ResourceKind::MitmModule,
                name: Arc::from(name),
                phase,
            }));
        }
    }
}

impl MitmService {
    pub(crate) const ENABLED: bool = true;

    pub(crate) fn new(
        table: Arc<ConnTable>,
        fetcher: Arc<dyn Fetcher>,
        events: Arc<dyn EventSink>,
        android: bool,
    ) -> Self {
        MitmService {
            capture: AtomicBool::new(false),
            trusted_ca: ArcSwapOption::empty(),
            current: ArcSwapOption::empty(),
            table,
            fetcher,
            events,
            modules: ArcSwapOption::empty(),
            android,
        }
    }

    pub(crate) fn is_started(&self) -> bool {
        self.current.load().is_some()
    }

    pub(crate) fn script_hooks(&self) -> Option<Arc<dyn concord_common::scripts::ScriptHooks>> {
        self.current.load().as_ref().map(|mitm| mitm.script_hooks())
    }

    pub(crate) fn start(
        &self,
        home: &Arc<HomeDir>,
        tunnel: &Tunnel,
        running: bool,
        tasks: Tasks,
        pressure: &crate::oom::PressureArbiter,
    ) {
        let mitm = Arc::new(Mitm::new(MitmEnv {
            home: home.clone(),
            trust: TrustStore::from_parts(Vec::new(), &[], Vec::new()),
            dialer: tunnel.upstream_dialer(),
            clock: Arc::new(DeviceClock),
            runtime: None,
            events: self.events.clone(),
            tasks,
            android: self.android,
        }));
        mitm.set_capture(self.capture.load(Ordering::Relaxed));
        mitm.set_trusted_ca(self.trusted_ca.load_full().as_deref().cloned());
        mitm.set_running(running);
        tunnel.set_interceptor(mitm.interceptor());
        self.modules.store(Some(Arc::new(Modules {
            resources: ModuleResources::open(home.clone(), self.fetcher.clone()),
            applied: ArcSwapOption::empty(),
            events: self.events.clone(),
            table: self.table.clone(),
        })));
        let previous = pressure.install_mitm(|effective| {
            mitm.set_pressure(effective);
            self.current.swap(Some(mitm))
        });
        if let Some(previous) = previous {
            previous.apply(None);
        }
    }

    fn started(&self) -> Result<Arc<Mitm>, Failure> {
        self.current
            .load_full()
            .ok_or_else(|| Failure::core(NOT_INITIALIZED))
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

    /// How `text` reads as a module with these argument values and attachments, on this system
    /// in the host's `language`, each remote file it reads named by the file the core stored.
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
        let store = self.modules.load_full();
        Ok(self.started()?.read_module(text, &input, |url| {
            store.as_ref().and_then(|store| store.resources.stored(url))
        }))
    }

    pub async fn run_script(&self, name: &str) -> Result<ScriptOutput, Failure> {
        self.started()?
            .run_script(name)
            .await
            .map_err(|err| Failure::core(err.to_string()))
    }

    /// Closed is read first, so a closed connection's list already holds every request
    /// it carried.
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

    /// `tunnel.UpdateMITM`: the profile's section, followed by its modules' lines, each remote
    /// file a line reads named by the file it is stored in. The files not stored yet are
    /// fetched in the background, and the section is composed again when they arrive. The
    /// section outlives a rejected config only as "off". With MITM on and the modules listed,
    /// the files the core stored that none of them reads any longer are removed.
    pub(crate) fn apply(
        &self,
        section: &MitmDef,
        modules: Vec<AppliedModule>,
        trust: Arc<TrustStore>,
        tasks: Tasks,
    ) {
        let (Some(mitm), Some(store)) = (self.current.load_full(), self.modules.load_full()) else {
            return;
        };
        mitm.set_trust(trust);
        store.resources.adopt(&modules);
        store.resources.write_inline(&modules);
        if section.enable && section.modules_listed {
            store.resources.collect(&modules);
        }
        let applied = Arc::new(Applied {
            section: section.clone(),
            modules,
            tasks,
        });
        store.applied.store(Some(applied.clone()));
        store.install(&mitm, &applied);
        store.fill(mitm, applied, Refetch::Missing);
    }

    /// `mitm.moduleStatus`: the modules of the profile in force, in the order it names them.
    pub fn module_status(&self) -> Result<Vec<ModuleStatus>, Failure> {
        let store = self
            .modules
            .load_full()
            .ok_or_else(|| Failure::core(NOT_INITIALIZED))?;
        let applied = store.applied.load_full();
        Ok(applied
            .iter()
            .flat_map(|applied| &applied.modules)
            .map(|module| status::module_status(module, &store.resources))
            .collect())
    }

    /// Fetches again the remote files of the module `name`, or of every module.
    pub fn fetch_module(&self, name: Option<String>) -> Result<(), Failure> {
        let mitm = self.started()?;
        let store = self
            .modules
            .load_full()
            .ok_or_else(|| Failure::core(NOT_INITIALIZED))?;
        let Some(applied) = store.applied.load_full() else {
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
        store.fill(mitm, applied, which);
        Ok(())
    }

    /// `setMITMRunning`, on every start and stop: scripts run only while started.
    pub(crate) fn set_running(&self, running: bool) {
        if let Some(mitm) = self.current.load_full() {
            mitm.set_running(running);
        }
    }

    pub(crate) fn apply_effective_pressure(&self, level: u8) {
        if let Some(mitm) = self.current.load_full() {
            mitm.set_pressure(level);
        }
    }

    #[cfg(test)]
    pub(crate) fn pressure(&self) -> i32 {
        i32::from(
            self.current
                .load()
                .as_ref()
                .map_or(0, |mitm| mitm.pressure_level()),
        )
    }

    pub(crate) fn set_capture(&self, on: bool) {
        self.capture.store(on, Ordering::Relaxed);
        if let Some(mitm) = self.current.load_full() {
            mitm.set_capture(on);
        }
    }

    pub(crate) fn set_trusted_ca(&self, fingerprint: Option<String>) {
        self.trusted_ca.store(fingerprint.clone().map(Arc::new));
        if let Some(mitm) = self.current.load_full() {
            mitm.set_trusted_ca(fingerprint);
        }
    }

    pub(crate) fn network_changed(&self) {
        if let Some(mitm) = self.current.load_full() {
            mitm.notify(EVENT_NETWORK_CHANGED);
        }
    }

    pub(crate) fn shutdown(&self) {
        if let Some(mitm) = self.current.load_full() {
            mitm.apply(None);
            mitm.flush_scripts();
        }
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
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use async_trait::async_trait;
    use concord_common::budget::DEFAULT_RESOURCE_LIMIT;
    use concord_common::intercept::{
        ConnTag, DialFailure, InterceptFlow, Route, RuleLabel, Upstream, UpstreamDialer,
        UpstreamRequest,
    };
    use concord_common::sync::lock;
    use concord_config::mitm::module::{ResourceDef, ResourceKind as ModResKind};
    use concord_config::mitm::modules::{AppliedModule, ModuleSpec};
    use concord_group::{FetchError, FetchErrorKind, FetchHead, FetchRequest};
    use tokio::io::AsyncWriteExt as _;
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;

    use super::*;

    struct NoDial;

    #[async_trait]
    impl UpstreamDialer for NoDial {
        async fn route(&self, _: &UpstreamRequest) -> Result<Route, DialFailure> {
            Err(std::io::Error::other("unused").into())
        }

        async fn dial_routed(&self, _: UpstreamRequest, _: Route) -> Result<Upstream, DialFailure> {
            Err(std::io::Error::other("unused").into())
        }

        fn record_closed(
            &self,
            _: &InterceptFlow,
            _: &[Arc<str>],
            _: Option<&RuleLabel>,
        ) -> Option<Arc<ConnTag>> {
            None
        }
    }

    #[tokio::test]
    async fn aggregated_module_fetch_over_64_mib_emits_failed_keeps_old_file_and_cleans_temps() {
        const URL: &str = "https://example.test/mod.js";

        struct OversizedAfterFirst(AtomicBool);

        #[async_trait]
        impl Fetcher for OversizedAfterFirst {
            async fn get_into(
                &self,
                _request: FetchRequest,
                sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
            ) -> Result<FetchHead, FetchError> {
                if !self.0.load(Ordering::SeqCst) {
                    sink.write_all(b"kept-module-script")
                        .await
                        .map_err(|err| FetchError::with_source(FetchErrorKind::Other, err))?;
                } else {
                    let chunk = vec![b'm'; 64 * 1024];
                    let mut left = DEFAULT_RESOURCE_LIMIT + 1;
                    while left > 0 {
                        let take = usize::try_from(left.min(chunk.len() as u64)).unwrap();
                        sink.write_all(&chunk[..take])
                            .await
                            .map_err(|err| FetchError::with_source(FetchErrorKind::Other, err))?;
                        left -= take as u64;
                    }
                }
                Ok(FetchHead {
                    status: 200,
                    headers: Vec::new(),
                })
            }
        }

        struct RecordingEvents(Mutex<Vec<(ResourceKind, String, ResourcePhase)>>);
        impl EventSink for RecordingEvents {
            fn enabled(&self) -> bool {
                true
            }
            fn publish(&self, event: CoreEvent) {
                if let CoreEvent::Resource(update) = event {
                    lock(&self.0).push((update.kind, update.name.to_string(), update.phase));
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        let fetcher = Arc::new(OversizedAfterFirst(AtomicBool::new(false)));
        let events = Arc::new(RecordingEvents(Mutex::new(Vec::new())));
        let tasks = Tasks::new(
            TaskTracker::new(),
            CancellationToken::new(),
            tokio::runtime::Handle::current(),
        );
        let table = ConnTable::new(events.clone(), tasks.clone());
        let modules = Modules {
            resources: ModuleResources::open(home.clone(), fetcher.clone()),
            applied: ArcSwapOption::empty(),
            events: events.clone(),
            table,
        };
        let mitm = Mitm::new(MitmEnv {
            home: home.clone(),
            trust: TrustStore::from_parts(Vec::new(), &[], Vec::new()),
            dialer: Arc::new(NoDial),
            clock: Arc::new(DeviceClock),
            runtime: None,
            events: events.clone(),
            tasks: tasks.clone(),
            android: false,
        });
        let mut module = AppliedModule {
            spec: ModuleSpec {
                name: "m1".to_string(),
                path: Some("m1.sgmodule".to_string()),
                enabled: true,
                ..ModuleSpec::default()
            },
            ..AppliedModule::default()
        };
        module.def.resources = vec![ResourceDef {
            url: URL.to_string(),
            kind: ModResKind::Script,
            lines: vec![1],
        }];
        let applied = Arc::new(Applied {
            section: MitmDef::default(),
            modules: vec![module],
            tasks,
        });
        modules.applied.store(Some(applied.clone()));

        modules.fetch(&mitm, &applied, &Refetch::All).await;
        let stored_name = modules.resources.stored(URL).expect("stored after first");
        let stored_path = dir.path().join("mitm/resources").join(&stored_name);
        assert_eq!(std::fs::read(&stored_path).unwrap(), b"kept-module-script");

        fetcher.0.store(true, Ordering::SeqCst);
        modules.fetch(&mitm, &applied, &Refetch::All).await;
        assert_eq!(
            modules.resources.stored(URL).as_deref(),
            Some(stored_name.as_str())
        );
        assert_eq!(std::fs::read(&stored_path).unwrap(), b"kept-module-script");
        let seen = lock(&events.0).clone();
        assert!(
            seen.iter().any(|(kind, name, phase)| {
                *kind == ResourceKind::MitmModule
                    && name == "m1"
                    && matches!(phase, ResourcePhase::Failed(msg) if msg.contains(&DEFAULT_RESOURCE_LIMIT.to_string()))
            }),
            "expected MitmModule Failed event with 64 MiB limit, got {seen:?}"
        );
        let temps: Vec<_> = std::fs::read_dir(dir.path().join("mitm/resources"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(temps.is_empty(), "leftover temps: {temps:?}");
    }
}
