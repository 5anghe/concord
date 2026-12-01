use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use concord_common::backoff::{Attempt, retry_until_loaded};
use concord_common::budget::{DEFAULT_MRS_INFLATE_LIMIT, DEFAULT_RESOURCE_LIMIT};
use concord_common::sync::lock;
use concord_common::{
    CoreEvent, EventSink, Fetch, Refresh, ResourceKind, ResourcePhase, ResourceUpdate,
};
use concord_config::provider::{RuleBehavior, RuleProviderDef, RuleSource};
use concord_group::{CacheSync, FetchBudget, FetchRequest, Fetcher, PayloadRef, PayloadSource};
use concord_platform::HomeDir;
use concord_rules::{
    Behavior, CompileEnv, Format, GeoFault, ParsedRuleSet, RuleSet, RuleSetHandle, RuleSetStore,
};
use md5::{Digest, Md5};
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::fetch::download_spilled_ok;
use super::geo::{GEO_REPARSES, GeoUpdater};
use crate::error::{ResourceError, RuleLoadError};
use crate::route::RouteCounters;

const PROVIDER_TIMEOUT: Duration = Duration::from_secs(20);

type Hash = [u8; 16];

pub(crate) fn rule_set_request(url: &str) -> FetchRequest {
    FetchRequest {
        url: url.to_string(),
        headers: Vec::new(),
        via_proxy: None,
        budget: FetchBudget::for_provider(0),
        timeout: PROVIDER_TIMEOUT,
    }
}

fn parse_rule_source(
    source: &PayloadRef,
    behavior: Behavior,
    format: Format,
    env: &CompileEnv,
    read_limit: u64,
    mrs_limit: u64,
) -> Result<ParsedRuleSet, RuleLoadError> {
    source
        .with_bytes(read_limit, |bytes| {
            RuleSet::parse_bounded(behavior, format, bytes, env, mrs_limit)
        })
        .map_err(RuleLoadError::from_io)?
        .map_err(RuleLoadError::from)
}

fn md5_of(bytes: &[u8]) -> Hash {
    Md5::digest(bytes).into()
}

fn hex(hash: &Hash) -> String {
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn default_cache_path(url: &str) -> String {
    format!("rules/{}", hex(&md5_of(url.as_bytes())))
}

pub(crate) struct RuleProvider {
    pub def: RuleProviderDef,
    pub handle: Arc<RuleSetHandle>,
    path: Option<PathBuf>,
    updated_at: Mutex<Option<SystemTime>>,
    hash: Mutex<Option<Hash>>,
    updating: AtomicBool,
    gate: Arc<tokio::sync::Mutex<()>>,
}

pub(crate) fn behavior_of(behavior: RuleBehavior) -> Behavior {
    match behavior {
        RuleBehavior::Domain => Behavior::Domain,
        RuleBehavior::IpCidr => Behavior::IpCidr,
        RuleBehavior::Classical => Behavior::Classical,
    }
}

impl RuleProvider {
    pub fn vehicle(&self) -> &'static str {
        match self.def.source {
            RuleSource::File { .. } => "File",
            RuleSource::Http(_) => "HTTP",
            RuleSource::Inline { .. } => "Inline",
        }
    }

    pub fn path_text(&self) -> String {
        self.path
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    pub fn updated_at(&self) -> Option<SystemTime> {
        *lock(&self.updated_at)
    }

    /// An inline provider is reachable by name but not listed, as in `toExternalProvider`.
    pub fn is_listed(&self) -> bool {
        !matches!(self.def.source, RuleSource::Inline { .. })
    }

    fn remember(&self, hash: Option<Hash>, at: SystemTime) {
        if let Some(hash) = hash {
            *lock(&self.hash) = Some(hash);
        }
        {
            let mut updated = lock(&self.updated_at);
            *updated = Some(at);
        }
    }

    fn current_hash(&self) -> Option<Hash> {
        *lock(&self.hash)
    }

    fn since_update(&self) -> Duration {
        self.updated_at()
            .and_then(|at| at.elapsed().ok())
            .unwrap_or(Duration::ZERO)
    }

    fn budget(&self) -> FetchBudget {
        match &self.def.source {
            RuleSource::Http(http) => FetchBudget::for_provider(http.size_limit),
            RuleSource::File { .. } | RuleSource::Inline { .. } => {
                FetchBudget::uniform(DEFAULT_RESOURCE_LIMIT)
            }
        }
    }

    fn mrs_inflate_limit(&self) -> u64 {
        match &self.def.source {
            RuleSource::Http(http) => {
                FetchBudget::normalize_limit(http.size_limit).unwrap_or(DEFAULT_MRS_INFLATE_LIMIT)
            }
            _ => DEFAULT_MRS_INFLATE_LIMIT,
        }
    }
}

/// The rule providers of one config. Their sets live in `RuleSetHandle`s the
/// route program already holds, so an update needs no recompile.
pub(crate) struct RuleProviders {
    pub list: Vec<Arc<RuleProvider>>,
    env: Arc<CompileEnv>,
    geo: Arc<GeoUpdater>,
    home: Arc<HomeDir>,
    fetcher: Arc<dyn Fetcher>,
    events: Arc<dyn EventSink>,
    route: Arc<RouteCounters>,
}

impl RuleProviders {
    pub fn new(
        defs: &[RuleProviderDef],
        store: &Arc<RuleSetStore>,
        geo: &Arc<GeoUpdater>,
        home: Arc<HomeDir>,
        fetcher: Arc<dyn Fetcher>,
        events: Arc<dyn EventSink>,
        route: Arc<RouteCounters>,
    ) -> Result<Self, RuleLoadError> {
        let mut list = Vec::with_capacity(defs.len());
        for def in defs {
            let handle = store.declare(&def.name, behavior_of(def.behavior));
            let confine = |path: &str| home.confine(path).map_err(RuleLoadError::path(def, path));
            let path = match &def.source {
                RuleSource::File { path } => Some(confine(path)?),
                RuleSource::Http(http) => {
                    let relative = if http.path.is_empty() {
                        default_cache_path(&http.url)
                    } else {
                        http.path.clone()
                    };
                    Some(confine(&relative)?)
                }
                RuleSource::Inline { .. } => None,
            };
            list.push(Arc::new(RuleProvider {
                def: def.clone(),
                handle,
                path,
                updated_at: Mutex::new(None),
                hash: Mutex::new(None),
                updating: AtomicBool::new(false),
                gate: Arc::new(tokio::sync::Mutex::new(())),
            }));
        }
        Ok(RuleProviders {
            list,
            env: Arc::new(CompileEnv::new(geo.store.clone(), store.clone())),
            geo: geo.clone(),
            home,
            fetcher,
            events,
            route,
        })
    }

    pub fn get(&self, name: &str) -> Option<&Arc<RuleProvider>> {
        self.list.iter().find(|provider| provider.def.name == name)
    }

    /// Downloads the geo files that classical entries needed and did not find, as mihomo does while
    /// parsing them. True when every file arrived, so parsing again can keep those entries.
    async fn fetch_geo_faults(&self, faults: &[GeoFault]) -> bool {
        if faults.is_empty() {
            return false;
        }
        let urls = self.geo.urls.load_full();
        for fault in faults {
            let fetched = match *fault {
                GeoFault::Missing(file) => {
                    self.geo.fetch_missing(file, &urls, &*self.fetcher).await
                }
                GeoFault::Invalid(file) => {
                    self.geo.replace_invalid(file, &urls, &*self.fetcher).await
                }
            };
            if let Err(err) = fetched {
                tracing::warn!("[Provider] {err}");
                return false;
            }
        }
        true
    }

    async fn parse_entries(&self, provider: &RuleProvider, entries: &[String]) -> ParsedRuleSet {
        let behavior = behavior_of(provider.def.behavior);
        let mut rounds = 0;
        loop {
            let parsed = RuleSet::from_entries(behavior, entries, &self.env);
            if rounds < GEO_REPARSES && self.fetch_geo_faults(&parsed.geo_faults).await {
                rounds += 1;
                continue;
            }
            return parsed;
        }
    }

    /// Parses a rule payload without publishing it; the caller commits to disk first and
    /// publishes only after commit succeeds.
    async fn parse(
        &self,
        provider: &RuleProvider,
        source: PayloadRef,
    ) -> Result<ParsedRuleSet, RuleLoadError> {
        let behavior = behavior_of(provider.def.behavior);
        let format = Format::from(provider.def.format);
        let read_limit = provider.budget().decoded_bytes;
        let mrs_limit = provider.mrs_inflate_limit();
        let mut rounds = 0;
        loop {
            let env = self.env.clone();
            let src = source.clone();
            let parsed = tokio::task::spawn_blocking(move || {
                parse_rule_source(&src, behavior, format, &env, read_limit, mrs_limit)
            })
            .await??;
            if rounds < GEO_REPARSES && self.fetch_geo_faults(&parsed.geo_faults).await {
                rounds += 1;
                continue;
            }
            return Ok(parsed);
        }
    }

    /// mihomo's `Fetcher.loadBuf`.
    async fn load_source(
        &self,
        provider: &RuleProvider,
        source: PayloadSource,
    ) -> Result<Refresh, RuleLoadError> {
        let gate = provider.gate.clone().lock_owned().await;
        let (_gate, outcome) = source
            .sync_cache(
                &provider.def.name,
                gate,
                provider.current_hash(),
                &self.home,
                async |source| self.parse(provider, source).await,
                RuleLoadError::from_io,
            )
            .await?;
        match outcome {
            CacheSync::Unchanged => {
                provider.remember(None, SystemTime::now());
                Ok(Refresh::Unchanged)
            }
            CacheSync::Updated {
                hash,
                value: parsed,
            } => {
                for warning in &parsed.warnings {
                    tracing::warn!("[Provider] {}: {warning}", provider.def.name);
                }
                provider.handle.store(parsed.set);
                provider.remember(Some(hash), SystemTime::now());
                self.route.moved();
                Ok(Refresh::Updated)
            }
        }
    }

    /// True means what is on disk is older than the update interval.
    pub(crate) async fn initial(&self, provider: &RuleProvider) -> Result<bool, RuleLoadError> {
        if let RuleSource::Inline { payload } = &provider.def.source {
            let parsed = self.parse_entries(provider, payload).await;
            for warning in &parsed.warnings {
                tracing::warn!("[Provider] {}: {warning}", provider.def.name);
            }
            provider.handle.store(parsed.set);
            provider.remember(None, SystemTime::now());
            return Ok(false);
        }
        if !provider.def.fallback.is_empty() {
            let parsed = self.parse_entries(provider, &provider.def.fallback).await;
            for warning in &parsed.warnings {
                tracing::warn!("[Provider] {}: {warning}", provider.def.name);
            }
            provider.handle.store(parsed.set);
        }
        if let Some(path) = &provider.path {
            let home = self.home.clone();
            let read_path = path.clone();
            let limit = provider.budget().decoded_bytes;
            let local = tokio::task::spawn_blocking(move || {
                home.read_bounded_with_mtime(&read_path, limit)
            })
            .await;
            match local {
                Ok(Ok((bytes, modified))) => {
                    let loaded = self
                        .load_source(provider, PayloadSource::local(bytes))
                        .await;
                    if let Some(at) = modified {
                        provider.remember(None, at);
                    }
                    match loaded {
                        Ok(_) => {
                            let interval = Duration::from_secs(u64::from(provider.def.interval));
                            return Ok(provider.since_update() > interval);
                        }
                        Err(err) => {
                            tracing::warn!(
                                "[Provider] {} read local file: {err}",
                                provider.def.name
                            );
                        }
                    }
                }
                Ok(Err(err)) if err.kind() == std::io::ErrorKind::NotFound => {}
                Ok(Err(err)) => {
                    tracing::warn!(
                        "[Provider] {} local cache unreadable ({}): {err}",
                        provider.def.name,
                        path.display()
                    );
                }
                Err(err) => {
                    tracing::warn!("[Provider] {} read local file: {err}", provider.def.name);
                }
            }
        }
        Ok(self.pull(provider).await.map(|_| false)?)
    }

    /// mihomo's `Fetcher.Update`.
    pub async fn pull(&self, provider: &RuleProvider) -> Result<Refresh, ResourceError> {
        let source = match &provider.def.source {
            RuleSource::Inline { .. } => {
                provider.remember(None, SystemTime::now());
                return Ok(Refresh::Unchanged);
            }
            RuleSource::File { .. } => {
                let path = provider
                    .path
                    .clone()
                    .ok_or_else(|| ResourceError::Other("no path".to_string()))?;
                let home = self.home.clone();
                let limit = provider.budget().decoded_bytes;
                let bytes = tokio::task::spawn_blocking(move || home.read_bounded(&path, limit))
                    .await
                    .map_err(|err| ResourceError::Load(Box::new(RuleLoadError::from(err))))?
                    .map_err(|err| ResourceError::Load(Box::new(RuleLoadError::from_io(err))))?;
                PayloadSource::local(bytes)
            }
            RuleSource::Http(http) => {
                let path = provider
                    .path
                    .clone()
                    .ok_or_else(|| ResourceError::Other("no path".to_string()))?;
                let headers = http
                    .header
                    .iter()
                    .flat_map(|(name, values)| {
                        values
                            .iter()
                            .map(move |value| (name.clone(), value.clone()))
                    })
                    .collect();
                let spilled = download_spilled_ok(
                    &*self.fetcher,
                    FetchRequest {
                        url: http.url.clone(),
                        headers,
                        via_proxy: Some(http.proxy.clone()).filter(|proxy| !proxy.is_empty()),
                        budget: provider.budget(),
                        timeout: PROVIDER_TIMEOUT,
                    },
                    &self.home,
                    self.home.root(),
                )
                .await?;
                PayloadSource::downloaded(spilled, path)
            }
        };
        self.load_source(provider, source)
            .await
            .map_err(|err| ResourceError::Load(Box::new(err)))
    }

    pub async fn side_load(
        &self,
        provider: &RuleProvider,
        bytes: Vec<u8>,
    ) -> Result<(), RuleLoadError> {
        let Some(dest) = provider.path.clone() else {
            return Err(RuleLoadError::Write(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not external provider",
            )));
        };
        let limit = provider.budget().decoded_bytes;
        self.reported(provider, async {
            let source =
                PayloadSource::side_load(bytes, limit, dest).map_err(RuleLoadError::Budget)?;
            self.load_source(provider, source).await
        })
        .await
        .map(|_| ())
    }

    fn report(&self, provider: &RuleProvider, phase: ResourcePhase) {
        if self.events.enabled() {
            self.events.publish(CoreEvent::Resource(ResourceUpdate {
                kind: ResourceKind::RuleProvider,
                name: Arc::from(provider.def.name.as_str()),
                phase,
            }));
        }
    }

    pub async fn reported<E: std::fmt::Display>(
        &self,
        provider: &RuleProvider,
        work: impl Future<Output = Result<Refresh, E>>,
    ) -> Result<Refresh, E> {
        let fetch = Fetch::start(|phase| self.report(provider, phase));
        let outcome = work.await;
        fetch.finish(ResourcePhase::of(&outcome));
        outcome
    }

    pub fn claim(&self, provider: &RuleProvider) -> bool {
        !provider.updating.swap(true, Ordering::AcqRel)
    }

    pub fn release(&self, provider: &RuleProvider) {
        provider.updating.store(false, Ordering::Release);
    }

    /// `answered` holds back every step of each first load, as
    /// `Outbounds::start_background` does for proxy providers.
    pub fn start(
        self: &Arc<Self>,
        stop: CancellationToken,
        answered: CancellationToken,
        tasks: &TaskTracker,
    ) {
        let loading = Arc::new(AtomicUsize::new(self.list.len()));
        for provider in self.list.clone() {
            let providers = self.clone();
            let stop = stop.clone();
            let answered = answered.clone();
            let loading = loading.clone();
            tasks.spawn(async move {
                tokio::select! {
                    () = stop.cancelled() => {}
                    () = providers.run(&provider, &answered, &loading, &stop) => {}
                }
            });
        }
    }

    async fn run(
        &self,
        provider: &RuleProvider,
        answered: &CancellationToken,
        loading: &AtomicUsize,
        stop: &CancellationToken,
    ) {
        let watch = match (&provider.def.source, &provider.path) {
            (RuleSource::File { .. }, Some(path)) => {
                Some(concord_platform::FileWatch::new(path.clone()))
            }
            _ => None,
        };
        let report = |phase| self.report(provider, phase);
        let (fetch, initial) = {
            let load = self.initial(provider);
            tokio::pin!(load);
            tokio::select! {
                initial = &mut load => (None, initial),
                () = answered.cancelled() => (Some(Fetch::start(report)), load.await),
            }
        };
        let fetch = match fetch {
            Some(fetch) => fetch,
            None => {
                answered.cancelled().await;
                Fetch::start(report)
            }
        };
        let stale = match initial {
            Ok(stale) => {
                fetch.finish(ResourcePhase::Updated);
                stale
            }
            Err(err) => {
                tracing::error!("initial rule provider {} error: {err}", provider.def.name);
                fetch.finish(ResourcePhase::Failed(err.to_string()));
                if matches!(provider.def.source, RuleSource::Http(_)) && provider.def.interval > 0 {
                    let interval = Duration::from_secs(u64::from(provider.def.interval));
                    retry_until_loaded(interval, stop, || async {
                        if self.pull_with_log(provider).await {
                            Attempt::Loaded
                        } else {
                            Attempt::Retry
                        }
                    })
                    .await;
                }
                false
            }
        };
        // mihomo collects garbage once every provider it waits for has loaded.
        if loading.fetch_sub(1, Ordering::AcqRel) == 1 {
            tokio::task::spawn_blocking(concord_platform::release_free_memory);
        }
        if let Some(mut watch) = watch {
            loop {
                watch.changed().await;
                self.pull_with_log(provider).await;
            }
        }
        if provider.def.interval == 0 || !matches!(provider.def.source, RuleSource::Http(_)) {
            return;
        }
        let interval = Duration::from_secs(u64::from(provider.def.interval));
        if stale {
            tracing::warn!(
                "[Provider] {} not updated for a long time, force refresh",
                provider.def.name
            );
            self.pull_with_log(provider).await;
        }
        sleep(interval.saturating_sub(provider.since_update())).await;
        loop {
            self.pull_with_log(provider).await;
            sleep(interval).await;
        }
    }

    async fn pull_with_log(&self, provider: &RuleProvider) -> bool {
        if !self.claim(provider) {
            return false;
        }
        let pulled = self.reported(provider, self.pull(provider)).await;
        if let Err(err) = &pulled {
            tracing::warn!("[Provider] {} pull error: {err}", provider.def.name);
        }
        self.release(provider);
        pulled.is_ok()
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use concord_common::sync::lock;
    use concord_common::{CoreEvent, EventSink, ResourcePhase};
    use concord_config::provider::{RuleBehavior, RuleFormat, RuleProviderDef, RuleSource};
    use concord_group::{FetchError, FetchErrorKind, FetchHead, FetchRequest, Fetcher};
    use concord_platform::HomeDir;
    use concord_rules::RuleSetStore;
    use concord_rules::geo::GeoStore;
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;

    use super::{RuleProviders, default_cache_path};
    use crate::resources::geo::GeoUpdater;
    use crate::route::RouteCounters;

    struct NoFetch;

    #[async_trait]
    impl Fetcher for NoFetch {
        async fn get_into(
            &self,
            _: FetchRequest,
            _: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
        ) -> Result<FetchHead, FetchError> {
            Err(FetchError::new(FetchErrorKind::Connection, "unused"))
        }
    }

    struct WriteOnFailure {
        path: PathBuf,
        body: &'static str,
        phases: Mutex<Vec<ResourcePhase>>,
    }

    impl EventSink for WriteOnFailure {
        fn enabled(&self) -> bool {
            true
        }

        fn publish(&self, event: CoreEvent) {
            if let CoreEvent::Resource(update) = event {
                if matches!(update.phase, ResourcePhase::Failed(_)) {
                    let _ = std::fs::write(&self.path, self.body);
                }
                lock(&self.phases).push(update.phase);
            }
        }
    }

    #[test]
    fn default_cache_path_uses_lowercase_md5_hex() {
        assert_eq!(
            default_cache_path(""),
            "rules/d41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(
            default_cache_path("abc"),
            "rules/900150983cd24fb0d6963f7d28e17f72"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_file_written_as_initial_load_reports_failure_is_still_noticed() {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        let events = Arc::new(WriteOnFailure {
            path: dir.path().join("r.txt"),
            body: "10.0.0.0/8\n",
            phases: Mutex::new(Vec::new()),
        });
        let route = Arc::new(RouteCounters::new(events.clone()));
        let geo_store = Arc::new(GeoStore::new(dir.path()));
        let geo = GeoUpdater::new(geo_store.clone(), events.clone(), route.clone());
        let store = Arc::new(RuleSetStore::default());
        let defs = vec![RuleProviderDef {
            name: "local".to_string(),
            behavior: RuleBehavior::IpCidr,
            format: RuleFormat::Text,
            interval: 0,
            source: RuleSource::File {
                path: "r.txt".to_string(),
            },
            fallback: vec!["127.0.0.1/32".to_string()],
            path_in_bundle: String::new(),
            raw: Default::default(),
        }];
        let providers = Arc::new(
            RuleProviders::new(
                &defs,
                &store,
                &geo,
                home,
                Arc::new(NoFetch),
                events.clone(),
                route,
            )
            .unwrap(),
        );
        let stop = CancellationToken::new();
        let answered = CancellationToken::new();
        answered.cancel();
        let tasks = TaskTracker::new();
        providers.start(stop.clone(), answered, &tasks);

        tokio::time::sleep(Duration::from_secs(5)).await;
        let seen = lock(&events.phases).clone();
        assert!(
            seen.contains(&ResourcePhase::Updated),
            "file written during initial failure report was missed: {seen:?}"
        );
        let set = providers.get("local").unwrap().handle.load();
        assert!(set.match_ip(std::net::Ipv4Addr::new(10, 0, 0, 1).into(), &geo_store));
        assert!(!set.match_ip(std::net::Ipv4Addr::LOCALHOST.into(), &geo_store));
        stop.cancel();
        tasks.close();
        tasks.wait().await;
    }

    #[tokio::test]
    async fn write_failure_keeps_live_rules_hash_and_disk_untouched() {
        use concord_common::NullSink;
        use concord_config::provider::HttpSource;
        use tokio::io::AsyncWriteExt as _;

        struct SwitchFetch(Mutex<&'static [u8]>);
        #[async_trait]
        impl Fetcher for SwitchFetch {
            async fn get_into(
                &self,
                _: FetchRequest,
                sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
            ) -> Result<FetchHead, FetchError> {
                let body = *lock(&self.0);
                sink.write_all(body).await.map_err(FetchError::from_io)?;
                Ok(FetchHead {
                    status: 200,
                    headers: Vec::new(),
                })
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        let sink: Arc<dyn EventSink> = Arc::new(NullSink);
        let route = Arc::new(RouteCounters::new(sink.clone()));
        let geo_store = Arc::new(GeoStore::new(dir.path()));
        let geo = GeoUpdater::new(geo_store.clone(), sink.clone(), route.clone());
        let store = Arc::new(RuleSetStore::default());
        let fetcher = Arc::new(SwitchFetch(Mutex::new(b"kept.example\n")));
        let defs = vec![RuleProviderDef {
            name: "rp".to_string(),
            behavior: RuleBehavior::Domain,
            format: RuleFormat::Text,
            interval: 0,
            source: RuleSource::Http(HttpSource {
                url: "http://rules.test/rp.txt".to_string(),
                path: "rules/rp.txt".to_string(),
                proxy: String::new(),
                header: Default::default(),
                size_limit: 0,
            }),
            fallback: Vec::new(),
            path_in_bundle: String::new(),
            raw: Default::default(),
        }];
        let providers =
            RuleProviders::new(&defs, &store, &geo, home, fetcher.clone(), sink, route).unwrap();
        let rp = providers.get("rp").unwrap();
        providers.pull(rp).await.unwrap();
        let initial_hash = rp.current_hash();
        let target = dir.path().join("rules/rp.txt");
        assert_eq!(std::fs::read(&target).unwrap(), b"kept.example\n");
        assert!(rp.handle.match_domain("kept.example", &geo_store));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            use tracing::instrument::WithSubscriber as _;

            #[derive(Clone, Default)]
            struct WarnCapture(Arc<Mutex<Vec<String>>>);

            impl WarnCapture {
                fn messages(&self) -> Vec<String> {
                    lock(&self.0).clone()
                }
            }

            impl tracing::Subscriber for WarnCapture {
                fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
                    meta.level() <= &tracing::Level::WARN
                }
                fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                    tracing::span::Id::from_u64(1)
                }
                fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
                fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
                fn event(&self, event: &tracing::Event<'_>) {
                    struct Msg(String);
                    impl tracing::field::Visit for Msg {
                        fn record_debug(
                            &mut self,
                            field: &tracing::field::Field,
                            value: &dyn std::fmt::Debug,
                        ) {
                            if field.name() == "message" {
                                self.0 = format!("{value:?}");
                            }
                        }
                    }
                    let mut msg = Msg(String::new());
                    event.record(&mut msg);
                    if !msg.0.is_empty() {
                        lock(&self.0).push(msg.0);
                    }
                }
                fn enter(&self, _: &tracing::span::Id) {}
                fn exit(&self, _: &tracing::span::Id) {}
            }

            let parent = target.parent().unwrap();
            // 1. Pre-rename failure while the old file stays at the target path: make parent
            //    read-only (0o555) so temp file creation fails with ReplaceError::Kept.
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o555)).unwrap();
            let probe = std::fs::File::create(parent.join(".perm-probe"));
            if probe.is_err() {
                *lock(&fetcher.0) = b"new.example\n";
                let err = providers.pull(rp).await.unwrap_err();
                assert!(
                    matches!(
                        &err,
                        super::ResourceError::Load(inner)
                            if matches!(inner.as_ref(), super::RuleLoadError::Write(_))
                    ),
                    "Kept failure must happen during commit, not download: {err:?}"
                );

                // Live rule matcher, cached hash, and original target file must stay untouched.
                assert!(rp.handle.match_domain("kept.example", &geo_store));
                assert!(!rp.handle.match_domain("new.example", &geo_store));
                assert_eq!(rp.current_hash(), initial_hash);
                assert_eq!(std::fs::read(&target).unwrap(), b"kept.example\n");

                // 2. Post-rename parent-dir sync failure: mode 0o300 allows temp create + rename
                //    over target while File::open(parent) in sync_parent_dir fails (Unsynced).
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o300)).unwrap();
                let warns = WarnCapture::default();
                let outcome = providers
                    .pull(rp)
                    .with_subscriber(warns.clone())
                    .await
                    .unwrap();
                assert_eq!(outcome, concord_common::Refresh::Updated);
                assert!(!rp.handle.match_domain("kept.example", &geo_store));
                assert!(rp.handle.match_domain("new.example", &geo_store));
                assert_eq!(rp.current_hash(), Some(super::md5_of(b"new.example\n")));
                assert_eq!(std::fs::read(&target).unwrap(), b"new.example\n");
                let persist_warns: Vec<_> = warns
                    .messages()
                    .into_iter()
                    .filter(|m| m.contains("[Provider] rp ") && m.contains("directory sync failed"))
                    .collect();
                assert_eq!(
                    persist_warns.len(),
                    1,
                    "expected exactly 1 directory sync persistence warning, got {:?}",
                    warns.messages()
                );

                // Retrying the identical body sees the recorded digest and does not republish.
                let retry = providers.pull(rp).await.unwrap();
                assert_eq!(retry, concord_common::Refresh::Unchanged);
            } else {
                let _ = std::fs::remove_file(parent.join(".perm-probe"));
            }
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
}
