use std::any::Any;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use arc_swap::{ArcSwap, ArcSwapOption};
use async_trait::async_trait;
use concord_common::exchange_query::ExchangeQuery;
use concord_common::intercept::{ConnInterceptor, InterceptFlow, Offer, UpstreamDialer};
use concord_common::{BoxStream, EventSink, Tasks};
use concord_config::mitm::MitmDef;
use concord_config::mitm::module::ModuleInput;
use concord_platform::HomeDir;
use concord_tls::TrustStore;

use crate::ca::{Authority, CaError, CertificateInfo, PreparedCa};
use crate::capture::{Body, CaptureStore, Exchange, ExchangeList, QueryAnswer};
use crate::config::{
    Applied, CompiledSection, ParseEnv, PreparedCandidate, RawConfig, Validation, check_def_for,
    normalize_fingerprint,
};
use crate::cron::LocalClock;
use crate::engine::{MitmEngine, Shared};
use crate::limits::{JqSlots, Limits, LimitsProfile, Pressure, ScriptPool};
use crate::module_view::{ModuleView, view_module};
use crate::rules::PreparedResources;
use crate::script::{EVENT_ENGINE_STARTED, EVENT_PROFILE_RELOADED, ScriptHost, ScriptRuntime};
use crate::task::{ScriptOutput, ScriptRunError};

/// Callback implemented by the engine's resource store so [`SnapshotPin`] releases pinned files
/// once every candidate and live [`MitmEngine`] referencing them has been dropped.
pub trait FilePinOwner: Send + Sync {
    fn release_files(&self, files: &[String]);
}

struct EmptyPinOwner;

impl FilePinOwner for EmptyPinOwner {
    fn release_files(&self, _files: &[String]) {}
}

/// Concrete RAII handle keeping a set of resource filenames pinned on disk (and the owning
/// directory lease alive) for the lifetime of a prepared candidate and its active [`MitmEngine`].
pub struct SnapshotPin {
    owner: Weak<dyn FilePinOwner>,
    files: Vec<String>,
    _lease: Option<Arc<dyn Any + Send + Sync>>,
}

impl SnapshotPin {
    pub fn empty() -> Arc<Self> {
        Arc::new(Self {
            owner: Weak::<EmptyPinOwner>::new(),
            files: Vec::new(),
            _lease: None,
        })
    }

    pub fn new(owner: Weak<dyn FilePinOwner>, files: Vec<String>) -> Arc<Self> {
        Self::new_with_lease(owner, files, None)
    }

    pub fn new_with_lease(
        owner: Weak<dyn FilePinOwner>,
        files: Vec<String>,
        lease: Option<Arc<dyn Any + Send + Sync>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            owner,
            files,
            _lease: lease,
        })
    }

    pub fn files(&self) -> &[String] {
        &self.files
    }
}

impl Drop for SnapshotPin {
    fn drop(&mut self) {
        if !self.files.is_empty()
            && let Some(owner) = self.owner.upgrade()
        {
            owner.release_files(&self.files);
        }
    }
}

/// Input to the single [`Mitm::prepare`] transition path. Construct via [`PrepareTarget::from_def`]
/// so enable/disable branching has one owner and resolved [`Limits`] are supplied up front.
pub enum PrepareTarget {
    Disable,
    Enable {
        def: Box<MitmDef>,
        limits: Limits,
        trust: Arc<TrustStore>,
        pin: Arc<SnapshotPin>,
        inline_files: HashMap<String, Vec<u8>>,
    },
}

impl PrepareTarget {
    pub fn from_def(
        def: MitmDef,
        limits: Limits,
        trust: Arc<TrustStore>,
        pin: Arc<SnapshotPin>,
        inline_files: HashMap<String, Vec<u8>>,
    ) -> Self {
        if def.enable {
            PrepareTarget::Enable {
                def: Box::new(def),
                limits,
                trust,
                pin,
                inline_files,
            }
        } else {
            PrepareTarget::Disable
        }
    }
}

pub struct MitmEnv {
    pub home: Arc<HomeDir>,
    pub trust: Arc<TrustStore>,
    pub dialer: Arc<dyn UpstreamDialer>,
    pub clock: Arc<dyn LocalClock>,
    pub runtime: Option<Arc<dyn ScriptRuntime>>,
    /// Where scripts' notifications go.
    pub events: Arc<dyn EventSink>,
    /// Where the engines of the sections committed before the next `commit` run.
    pub tasks: Tasks,
    /// Selects the platform default MITM memory profile (`Android` vs `Desktop`).
    pub android: bool,
}

#[derive(Default)]
struct State {
    running: bool,
    applied: Option<Arc<Applied>>,
}

/// Error returned by [`Mitm::prepare`].
#[derive(Debug, thiserror::Error)]
pub enum PrepareError {
    #[error("MITM prepare task aborted: {0}")]
    Aborted(String),
}

/// A fully validated and compiled MITM section ready for atomic [`Mitm::commit`].
/// Dropping a `PreparedMitm` without committing leaves the active engine, trust store, script
/// cache, and pools completely untouched.
pub struct PreparedMitm(PreparedKind);

enum PreparedKind {
    Disable,
    KeepUnchanged {
        applied: Arc<Applied>,
        trust: Arc<TrustStore>,
        pin: Arc<SnapshotPin>,
    },
    Enable {
        compiled: Box<CompiledSection>,
        trust: Arc<TrustStore>,
        pin: Arc<SnapshotPin>,
        prepared_ca: Option<Box<PreparedCa>>,
    },
}

impl PreparedMitm {
    pub fn disable() -> Self {
        Self(PreparedKind::Disable)
    }
}

/// Returned by [`Mitm::commit`] when a `KeepUnchanged` candidate was prepared against an active
/// engine that another commit replaced before this commit ran. Carries the unused [`SnapshotPin`]
/// out so callers holding an outer resource lock drop it after unlocking.
pub struct StaleBase {
    _retired_pin: Arc<SnapshotPin>,
}

impl std::fmt::Debug for StaleBase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaleBase").finish_non_exhaustive()
    }
}

/// Result of [`Mitm::commit`] / [`Mitm::close`]. Carries any retired engine or unused
/// [`SnapshotPin`] out to the caller so pins are never dropped while holding an outer store lock.
#[must_use]
pub struct CommitOutcome {
    pub errors: Vec<String>,
    pub all_errors: Vec<String>,
    _retired_engine: Option<Arc<MitmEngine>>,
    _retired_pin: Option<Arc<SnapshotPin>>,
}

pub struct Mitm {
    #[cfg(feature = "script")]
    quickjs: Option<Arc<crate::quickjs::QuickJs>>,
    profile: LimitsProfile,
    shared: Arc<Shared>,
    tasks: Mutex<Tasks>,
    state: Mutex<State>,
    current: Arc<ArcSwapOption<MitmEngine>>,
    #[cfg(test)]
    read_hook: Mutex<Option<crate::rules::ResourceReadHook>>,
}

struct Router {
    current: Arc<ArcSwapOption<MitmEngine>>,
}

#[async_trait]
impl ConnInterceptor for Router {
    async fn offer(&self, flow: &InterceptFlow, stream: BoxStream, head: Vec<u8>) -> Offer {
        let engine = self.current.load_full();
        match engine {
            Some(engine) => engine.offer(flow, stream, head).await,
            None => Offer::Declined { stream, head },
        }
    }

    fn drop_quic(&self, flow: &InterceptFlow) -> bool {
        self.current
            .load()
            .as_ref()
            .is_some_and(|engine| engine.drop_quic(flow))
    }
}

fn lock(mutex: &Mutex<State>) -> MutexGuard<'_, State> {
    concord_common::sync::lock(mutex)
}

#[expect(
    clippy::too_many_arguments,
    reason = "blocking prepare step assembling single-read resources, candidate compilation, and CA"
)]
fn prepare_blocking(
    def: MitmDef,
    limits: Limits,
    profile: LimitsProfile,
    trust: Arc<TrustStore>,
    pin: Arc<SnapshotPin>,
    inline_files: HashMap<String, Vec<u8>>,
    previous: Option<(Arc<Applied>, Arc<TrustStore>)>,
    env: &ParseEnv,
    authority: &Authority,
) -> PreparedMitm {
    let prepared = PreparedResources::read(&def, &env.resources, &inline_files);
    if let Some((applied, prev_trust)) = previous
        && Arc::ptr_eq(&prev_trust, &trust)
        && applied.compiles_from(&def, env, &prepared)
    {
        return PreparedMitm(PreparedKind::KeepUnchanged {
            applied,
            trust,
            pin,
        });
    }
    let candidate =
        PreparedCandidate::prepare_with_resolved(def, profile, Ok(limits), env, &prepared);
    let compiled = candidate.compiled;
    let prepared_ca = if compiled.config.enable && compiled.config.decrypt_tls {
        authority
            .prepare_ca_for(&compiled.config.ca_fingerprint)
            .map(Box::new)
    } else {
        None
    };
    PreparedMitm(PreparedKind::Enable {
        compiled: Box::new(compiled),
        trust,
        pin,
        prepared_ca,
    })
}

impl Mitm {
    pub fn new(env: MitmEnv) -> Mitm {
        let trust = Arc::new(ArcSwap::new(env.trust));
        let profile = LimitsProfile::from_android(env.android);
        let defaults = Limits::defaults_for(profile);
        let script_pool =
            ScriptPool::new(defaults.script_memory as usize, defaults.script_concurrency);
        #[cfg(feature = "script")]
        let quickjs = env
            .runtime
            .is_none()
            .then(|| crate::quickjs::QuickJs::new(env.home.clone(), trust.clone()));
        #[cfg(feature = "script")]
        let runtime = env
            .runtime
            .or_else(|| quickjs.clone().map(|js| js as Arc<dyn ScriptRuntime>));
        #[cfg(not(feature = "script"))]
        let runtime = env.runtime;
        let pressure = Arc::new(Pressure::default());
        let shared = Arc::new(Shared {
            authority: Arc::new(Authority::new(env.home)),
            captures: CaptureStore::new_for(pressure.clone(), profile),
            pressure,
            trust,
            dialer: env.dialer,
            scripts: Arc::new(ScriptHost::new(runtime)),
            clock: env.clock,
            events: env.events,
            trusted_ca: ArcSwapOption::empty(),
            script_pool,
            jq_slots: JqSlots::new(defaults.script_concurrency),
            bodies: crate::body_pool::BodyPool::new(
                usize::try_from(defaults.body_buffer).unwrap_or(1),
            ),
        });
        Mitm {
            #[cfg(feature = "script")]
            quickjs,
            profile,
            shared,
            tasks: Mutex::new(env.tasks),
            state: Mutex::default(),
            current: Arc::new(ArcSwapOption::empty()),
            #[cfg(test)]
            read_hook: Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_resource_read_hook(&self, hook: Option<crate::rules::ResourceReadHook>) {
        *concord_common::sync::lock(&self.read_hook) = hook;
    }

    pub fn current_trust(&self) -> Arc<TrustStore> {
        self.shared.trust.load_full()
    }

    pub fn interceptor(&self) -> Arc<dyn ConnInterceptor> {
        Arc::new(Router {
            current: self.current.clone(),
        })
    }

    /// Runs the `rule` and `dns` scripts of whichever section is in force.
    pub fn script_hooks(&self) -> Arc<dyn concord_common::scripts::ScriptHooks> {
        Arc::new(crate::hooks::Hooks {
            current: self.current.clone(),
        })
    }

    pub fn authority(&self) -> &Arc<Authority> {
        &self.shared.authority
    }

    fn parse_env(&self) -> ParseEnv {
        let resources = crate::rules::ResourceDir::new(
            self.shared.authority.home().clone(),
            self.shared.authority.resources_dir(),
        );
        #[cfg(test)]
        let resources =
            resources.with_read_hook(concord_common::sync::lock(&self.read_hook).clone());
        ParseEnv {
            resources,
            scripts: self.shared.scripts.clone(),
        }
    }

    pub fn certificate(&self) -> Result<Option<CertificateInfo>, CaError> {
        match self.shared.authority.current() {
            Ok(ca) => Ok(Some(ca.info())),
            Err(CaError::Missing) => Ok(None),
            Err(err) => Err(err),
        }
    }

    pub fn generate_certificate(&self) -> Result<CertificateInfo, CaError> {
        Ok(self.shared.authority.renew()?.info())
    }

    pub fn issue_certificate(&self, host: &str) -> Result<String, CaError> {
        self.shared.authority.current()?.issue_pem(host)
    }

    pub fn validate(&self, raw: &RawConfig) -> Validation {
        check_def_for(&MitmDef::read(raw), &self.parse_env(), self.profile)
    }

    pub fn read_module(
        &self,
        text: &str,
        input: &ModuleInput<'_>,
        stored: impl Fn(&str) -> Option<String>,
    ) -> ModuleView {
        view_module(text, input, &self.parse_env(), &stored)
    }

    fn snapshot_applied(&self) -> Option<(Arc<Applied>, Arc<TrustStore>)> {
        let state = lock(&self.state);
        let applied = state.applied.clone()?;
        let engine = self.current.load_full()?;
        Some((applied, engine.trust_store()))
    }

    /// Validates limits, reads all referenced resources once, and compiles rules and scripts on a
    /// blocking thread without mutating any live MITM state. Cancelling this future leaves the
    /// active engine, trust store, script cache, and pools untouched.
    pub async fn prepare(
        &self,
        target: PrepareTarget,
        tasks: &Tasks,
    ) -> Result<PreparedMitm, PrepareError> {
        let PrepareTarget::Enable {
            def,
            limits,
            trust,
            pin,
            inline_files,
        } = target
        else {
            return Ok(PreparedMitm::disable());
        };
        let def = *def;
        let profile = self.profile;
        let previous = self.snapshot_applied();
        let env = self.parse_env();
        let authority = Arc::clone(&self.shared.authority);
        tasks
            .spawn_blocking(move || {
                prepare_blocking(
                    def,
                    limits,
                    profile,
                    trust,
                    pin,
                    inline_files,
                    previous,
                    &env,
                    &authority,
                )
            })
            .await
            .map_err(|err| PrepareError::Aborted(err.to_string()))
    }

    /// Atomically installs a prepared section (or disables MITM when given
    /// [`PreparedMitm::disable`]). Returns `Err(StaleBase)` if a `KeepUnchanged` candidate was
    /// prepared against a different active engine. Retired engines and unused pins are returned so
    /// callers holding an outer resource lock can drop them after unlocking.
    pub fn commit(&self, prepared: PreparedMitm, tasks: Tasks) -> Result<CommitOutcome, StaleBase> {
        let mut state = lock(&self.state);
        *concord_common::sync::lock(&self.tasks) = tasks.clone();
        let previous = self.current.load_full();
        match prepared.0 {
            PreparedKind::Disable => {
                self.disable_locked(&mut state, previous.as_deref());
                Ok(CommitOutcome {
                    errors: Vec::new(),
                    all_errors: Vec::new(),
                    _retired_engine: previous,
                    _retired_pin: None,
                })
            }
            PreparedKind::KeepUnchanged {
                applied,
                trust,
                pin,
            } => {
                let still_same_base = state
                    .applied
                    .as_ref()
                    .is_some_and(|cur| Arc::ptr_eq(cur, &applied))
                    && previous
                        .as_ref()
                        .is_some_and(|previous| previous.trusts(&trust));
                if !still_same_base {
                    return Err(StaleBase { _retired_pin: pin });
                }
                if let Some(previous) = previous.as_ref()
                    && state.running
                {
                    previous.notify(EVENT_PROFILE_RELOADED);
                }
                Ok(CommitOutcome {
                    errors: applied.errors(false),
                    all_errors: applied.errors(true),
                    _retired_engine: None,
                    _retired_pin: Some(pin),
                })
            }
            PreparedKind::Enable {
                compiled,
                trust,
                pin,
                prepared_ca,
            } => {
                let CompiledSection {
                    config,
                    applied,
                    newly_compiled,
                } = *compiled;
                self.shared.trust.store(trust.clone());
                self.shared
                    .scripts
                    .commit_programs(newly_compiled, &config.rules.scripts);
                let errors = applied.errors(false);
                let all_errors = applied.errors(true);
                let applied = Arc::new(applied);
                if let Some(previous) = previous.as_ref().filter(|previous| previous.trusts(&trust))
                    && previous.config().same(&config)
                {
                    self.shared
                        .authority
                        .install_prepared(prepared_ca.map(|ca| *ca));
                    state.applied = Some(applied);
                    if state.running {
                        previous.notify(EVENT_PROFILE_RELOADED);
                    }
                    return Ok(CommitOutcome {
                        errors,
                        all_errors,
                        _retired_engine: None,
                        _retired_pin: Some(pin),
                    });
                }
                state.applied = Some(applied);
                let engine = Arc::new(MitmEngine::new(
                    config,
                    self.shared.clone(),
                    trust,
                    pin,
                    prepared_ca.map(|ca| *ca),
                    tasks,
                ));
                self.current.store(Some(engine.clone()));
                if let Some(previous) = &previous {
                    previous.stop();
                    previous.wind_down();
                }
                if state.running {
                    engine.start();
                    engine.notify(if previous.is_some() {
                        EVENT_PROFILE_RELOADED
                    } else {
                        EVENT_ENGINE_STARTED
                    });
                }
                Ok(CommitOutcome {
                    errors,
                    all_errors,
                    _retired_engine: previous,
                    _retired_pin: None,
                })
            }
        }
    }

    /// Disables MITM by committing `Disable`, returning any retired engine so callers can drop it
    /// outside outer resource locks.
    pub fn close(&self) -> CommitOutcome {
        let tasks = concord_common::sync::lock(&self.tasks).clone();
        self.commit(PreparedMitm::disable(), tasks)
            .expect("disable commit never hits StaleBase")
    }

    fn disable_locked(&self, state: &mut State, previous: Option<&MitmEngine>) {
        state.applied = None;
        self.current.store(None);
        self.shared.captures.clear();
        if let Some(previous) = previous {
            previous.stop();
            previous.wind_down();
        }
    }

    #[cfg(test)]
    pub(crate) fn cached_script_count(&self) -> usize {
        self.shared.scripts.cached_count()
    }

    pub fn set_running(&self, running: bool) {
        let mut state = lock(&self.state);
        if state.running == running {
            return;
        }
        state.running = running;
        if !running {
            self.shared.captures.clear();
        }
        let Some(engine) = self.current.load_full() else {
            return;
        };
        if running {
            engine.start();
            engine.notify(EVENT_ENGINE_STARTED);
        } else {
            engine.stop();
        }
    }

    pub fn notify(&self, event: &str) {
        if let Some(engine) = self.current.load_full() {
            engine.notify(event);
        }
    }

    pub async fn run_script(&self, name: &str) -> Result<ScriptOutput, ScriptRunError> {
        let Some(engine) = self.current.load_full() else {
            return Err(ScriptRunError::Off);
        };
        engine.run_script(name).await
    }

    pub fn set_capture(&self, on: bool) {
        self.shared.captures.set_capture(on);
    }

    pub fn capture_enabled(&self) -> bool {
        self.shared.captures.is_on()
    }

    pub fn is_running(&self) -> bool {
        lock(&self.state).running
    }

    /// What the `mitmTrustedCa` option of the API describes; `None` leaves the config's pin alone.
    pub fn set_trusted_ca(&self, fingerprint: Option<String>) {
        self.shared
            .trusted_ca
            .store(fingerprint.map(|text| Arc::new(normalize_fingerprint(&text))));
    }

    pub fn trusted_ca_fingerprint(&self) -> Option<String> {
        self.shared.trusted_ca.load_full().map(|v| (*v).clone())
    }

    pub fn exchanges(&self, connection: &str) -> ExchangeList {
        self.shared.captures.exchanges(connection)
    }

    /// Exchanges the capture may hold, none while MITM is off.
    pub fn capture_entries(&self) -> usize {
        if self.current.load().is_some() {
            self.shared.captures.max_entries()
        } else {
            0
        }
    }

    pub fn query(&self, query: &ExchangeQuery) -> QueryAnswer {
        self.shared.captures.query(query)
    }

    pub fn exchange(&self, id: i64) -> Option<Exchange> {
        self.shared.captures.find(id)
    }

    pub fn body(&self, id: i64, response: bool) -> Option<Body> {
        self.shared.captures.find_body(id, response)
    }

    pub fn set_pressure(&self, level: u8) {
        if self.shared.pressure.set(level) {
            self.shared.captures.shed();
        }
    }

    #[cfg(any(test, feature = "testing"))]
    pub fn pressure_level(&self) -> u8 {
        self.shared.pressure.level()
    }

    pub fn flush_scripts(&self) {
        #[cfg(feature = "script")]
        if let Some(quickjs) = &self.quickjs {
            quickjs.flush();
        }
    }

    #[cfg(test)]
    pub(crate) fn engine(&self) -> Option<Arc<MitmEngine>> {
        self.current.load_full()
    }
}
