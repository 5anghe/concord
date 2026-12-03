use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use concord_common::backoff::{Attempt, retry_until_loaded};
use concord_common::budget::{DEFAULT_MRS_INFLATE_LIMIT, DEFAULT_RESOURCE_LIMIT};
use concord_common::sync::lock;
use concord_common::{
    CoreEvent, EventSink, Fetch, Refresh, ResourceKind, ResourcePhase, ResourceUpdate,
};
use concord_config::provider::{HttpSource, RuleBehavior, RuleProviderDef, RuleSource};
use concord_group::{
    CacheGate, CacheGuard, CacheSync, FetchBudget, FetchRequest, Fetcher, LocalMiss, PayloadRef,
    PayloadSource, is_stale, with_cache_gate,
};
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
use crate::error::{GeoUpdateError, ResourceError, RuleLoadError};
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
    gate: Arc<tokio::sync::Mutex<CacheGate>>,
}

enum RuleLoad<'a> {
    InitialCache(&'a Path, Option<ParsedRuleSet>),
    InitialDownload(PayloadSource),
    FileRefresh(&'a Path),
    Update(PayloadSource),
}

struct RuleSnapshot {
    body: PayloadSource,
    modified: Option<SystemTime>,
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

    fn publish(&self, parsed: ParsedRuleSet) {
        for warning in &parsed.warnings {
            tracing::warn!("[Provider] {}: {warning}", self.def.name);
        }
        self.handle.store(parsed.set);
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
                gate: Arc::new(tokio::sync::Mutex::new(CacheGate::default())),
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
    /// parsing them.
    async fn fetch_geo_faults(&self, faults: &[GeoFault]) -> Result<(), GeoUpdateError> {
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
                return Err(err);
            }
        }
        Ok(())
    }

    async fn parse_entries(&self, provider: &RuleProvider, entries: &[String]) -> ParsedRuleSet {
        let behavior = behavior_of(provider.def.behavior);
        let mut rounds = 0;
        loop {
            let parsed = RuleSet::from_entries(behavior, entries, &self.env);
            if parsed.geo_faults.is_empty() || rounds == GEO_REPARSES {
                return parsed;
            }
            if self.fetch_geo_faults(&parsed.geo_faults).await.is_err() {
                return parsed;
            }
            rounds += 1;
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
        let env = self.env.clone();
        tokio::task::spawn_blocking(move || {
            parse_rule_source(&source, behavior, format, &env, read_limit, mrs_limit)
        })
        .await?
    }

    /// mihomo's `Fetcher.loadBuf`.
    async fn load(
        &self,
        provider: &RuleProvider,
        mut load: RuleLoad<'_>,
    ) -> Result<(Refresh, Option<SystemTime>), LocalMiss<RuleLoadError>> {
        let initial = matches!(
            load,
            RuleLoad::InitialCache(..) | RuleLoad::InitialDownload(_)
        );
        let mut gate = provider.gate.clone().lock_owned().await;
        let mut rounds = 0;
        let mut total = 0;
        let mut last_repair: Option<(Hash, Result<(), GeoUpdateError>)> = None;
        let (prepared, modified) = loop {
            let current = provider.current_hash();
            if initial && current.is_some() {
                return Ok((Refresh::Unchanged, None));
            }
            if let RuleLoad::InitialCache(_, fallback) = &mut load
                && let Some(parsed) = fallback.take()
            {
                provider.publish(parsed);
            }
            let snapshot = match &load {
                RuleLoad::InitialCache(path, _) | RuleLoad::FileRefresh(path) => {
                    let (held, local) = self
                        .read_local(provider, gate, path)
                        .await
                        .map_err(|err| LocalMiss::Unreadable(std::io::Error::other(err)))?;
                    gate = held;
                    let (bytes, modified) = local.map_err(LocalMiss::from_io)?;
                    RuleSnapshot {
                        body: PayloadSource::local(bytes),
                        modified,
                    }
                }
                RuleLoad::InitialDownload(body) | RuleLoad::Update(body) => RuleSnapshot {
                    body: body.clone(),
                    modified: None,
                },
            };
            let hash = snapshot.body.hash();
            let prepared = snapshot
                .body
                .prepare(current, async |payload| self.parse(provider, payload).await)
                .await
                .map_err(LocalMiss::Failed)?;
            let Some(parsed) = prepared
                .parsed()
                .filter(|parsed| !parsed.geo_faults.is_empty())
            else {
                break (prepared, snapshot.modified);
            };
            if let Some((previous, repair)) = last_repair.take() {
                if previous == hash {
                    repair
                        .map_err(RuleLoadError::Geo)
                        .map_err(LocalMiss::Failed)?;
                } else {
                    rounds = 0;
                }
            }
            // Allow the original body and a replacement their full repair budgets.
            if rounds == GEO_REPARSES || total == 2 * GEO_REPARSES {
                return Err(LocalMiss::Failed(RuleLoadError::GeoRepairExhausted(
                    parsed.geo_faults.clone(),
                )));
            }
            rounds += 1;
            total += 1;
            drop(gate);
            last_repair = Some((hash, self.fetch_geo_faults(&parsed.geo_faults).await));
            gate = provider.gate.clone().lock_owned().await;
        };
        prepared
            .sync_cache(
                &provider.def.name,
                gate,
                &self.home,
                |outcome| match outcome {
                    CacheSync::Unchanged => {
                        provider.remember(None, SystemTime::now());
                        Refresh::Unchanged
                    }
                    CacheSync::Updated {
                        hash,
                        value: parsed,
                    } => {
                        provider.publish(parsed);
                        provider.remember(
                            Some(hash),
                            modified.filter(|_| initial).unwrap_or_else(SystemTime::now),
                        );
                        self.route.moved();
                        Refresh::Updated
                    }
                },
                RuleLoadError::from_io,
            )
            .await
            .map(|refresh| (refresh, modified))
            .map_err(LocalMiss::Failed)
    }

    async fn read_local(
        &self,
        provider: &RuleProvider,
        gate: CacheGuard,
        path: &Path,
    ) -> Result<(CacheGuard, std::io::Result<(Vec<u8>, Option<SystemTime>)>), tokio::task::JoinError>
    {
        let (home, limit, path) = (
            self.home.clone(),
            provider.budget().decoded_bytes,
            path.to_path_buf(),
        );
        with_cache_gate(gate, move || home.read_bounded_with_mtime(path, limit)).await
    }

    /// True means what is on disk is older than the update interval.
    pub(crate) async fn initial(&self, provider: &RuleProvider) -> Result<bool, RuleLoadError> {
        if let RuleSource::Inline { payload } = &provider.def.source {
            let parsed = self.parse_entries(provider, payload).await;
            let _gate = provider.gate.clone().lock_owned().await;
            provider.publish(parsed);
            provider.remember(None, SystemTime::now());
            return Ok(false);
        }
        // Parse fallback outside `gate` only so geo-fault fetches do not block concurrent commits.
        let fallback = if !provider.def.fallback.is_empty() && provider.current_hash().is_none() {
            Some(self.parse_entries(provider, &provider.def.fallback).await)
        } else {
            None
        };
        if let Some(path) = provider.path.as_deref() {
            match self
                .load(provider, RuleLoad::InitialCache(path, fallback))
                .await
            {
                Ok((refresh, modified)) => {
                    let interval = Duration::from_secs(u64::from(provider.def.interval));
                    return Ok(matches!(refresh, Refresh::Updated) && is_stale(modified, interval));
                }
                Err(miss) => {
                    miss.warn(&provider.def.name, path);
                    if matches!(provider.def.source, RuleSource::File { .. }) {
                        return Err(miss.into_error(RuleLoadError::from_io));
                    }
                }
            }
        }
        let RuleSource::Http(http) = &provider.def.source else {
            return Err(ResourceError::Other("no path".to_string()).into());
        };
        let body = self.download(provider, http).await?;
        self.load(provider, RuleLoad::InitialDownload(body))
            .await
            .map_err(|miss| miss.into_error(RuleLoadError::from_io))?;
        Ok(false)
    }

    /// mihomo's `Fetcher.Update`.
    pub async fn pull(&self, provider: &RuleProvider) -> Result<Refresh, ResourceError> {
        let load = match &provider.def.source {
            RuleSource::Inline { .. } => {
                let _gate = provider.gate.clone().lock_owned().await;
                provider.remember(None, SystemTime::now());
                return Ok(Refresh::Unchanged);
            }
            RuleSource::File { .. } => RuleLoad::FileRefresh(
                provider
                    .path
                    .as_deref()
                    .ok_or_else(|| ResourceError::Other("no path".to_string()))?,
            ),
            RuleSource::Http(http) => RuleLoad::Update(self.download(provider, http).await?),
        };
        self.load(provider, load)
            .await
            .map(|(refresh, _)| refresh)
            .map_err(|miss| ResourceError::Load(Box::new(miss.into_error(RuleLoadError::from_io))))
    }

    async fn download(
        &self,
        provider: &RuleProvider,
        http: &HttpSource,
    ) -> Result<PayloadSource, ResourceError> {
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
        Ok(PayloadSource::downloaded(spilled, path))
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
            self.load(provider, RuleLoad::Update(source))
                .await
                .map(|(refresh, _)| refresh)
                .map_err(|miss| miss.into_error(RuleLoadError::from_io))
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

    pub fn claim<'a>(&self, provider: &'a RuleProvider) -> Option<RuleClaim<'a>> {
        if provider.updating.swap(true, Ordering::AcqRel) {
            return None;
        }
        Some(RuleClaim(&provider.updating))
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
        let Some(_claim) = self.claim(provider) else {
            return false;
        };
        let pulled = self.reported(provider, self.pull(provider)).await;
        if let Err(err) = &pulled {
            tracing::warn!("[Provider] {} pull error: {err}", provider.def.name);
        }
        pulled.is_ok()
    }
}

pub(crate) struct RuleClaim<'a>(&'a AtomicBool);

impl Drop for RuleClaim<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use concord_common::sync::lock;
    use concord_common::{CoreEvent, EventSink, ResourceKind, ResourcePhase};
    use concord_config::provider::{RuleBehavior, RuleFormat, RuleProviderDef, RuleSource};
    use concord_group::{FetchError, FetchErrorKind, FetchHead, FetchRequest, Fetcher};
    use concord_platform::HomeDir;
    use concord_rules::RuleSetStore;
    use concord_rules::geo::GeoStore;
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;

    use super::{GEO_REPARSES, RuleProviders, default_cache_path};
    use crate::resources::geo::{GeoUpdater, GeoUrls, minimal_mmdb_bytes};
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

    const SITE_BYTES: &[u8] = b"\x0a\x16\x0a\x02CN\x12\x10\x08\x03\x12\x0csite.example";
    const SITE_URL: &str = "http://geo.test/site.dat";
    const COUNTRY_URL: &str = "http://geo.test/country.mmdb";
    const TEST_WAIT: Duration = Duration::from_secs(5);

    async fn send_geo_fixture(
        sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
        bytes: Option<Vec<u8>>,
    ) -> Result<FetchHead, FetchError> {
        use tokio::io::AsyncWriteExt as _;

        let bytes = bytes
            .ok_or_else(|| FetchError::new(FetchErrorKind::Connection, "fixture unavailable"))?;
        sink.write_all(&bytes).await.unwrap();
        Ok(FetchHead {
            status: 200,
            headers: Vec::new(),
        })
    }

    type GeoReply = tokio::sync::oneshot::Sender<Option<Vec<u8>>>;

    struct GeoFetch(tokio::sync::mpsc::UnboundedSender<(String, GeoReply)>);

    #[async_trait]
    impl Fetcher for GeoFetch {
        async fn get_into(
            &self,
            req: FetchRequest,
            sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
        ) -> Result<FetchHead, FetchError> {
            let (reply, body) = tokio::sync::oneshot::channel();
            self.0.send((req.url, reply)).unwrap();
            send_geo_fixture(sink, body.await.unwrap()).await
        }
    }

    #[derive(Default)]
    struct RemoveSiteOnUpdate(Mutex<Option<PathBuf>>);

    impl EventSink for RemoveSiteOnUpdate {
        fn enabled(&self) -> bool {
            true
        }

        fn publish(&self, event: CoreEvent) {
            if let CoreEvent::Resource(update) = event
                && matches!(update.kind, ResourceKind::Geo)
                && update.name.as_ref() == "GEOSITE"
                && matches!(update.phase, ResourcePhase::Updated)
                && let Some(path) = lock(&self.0).take()
            {
                std::fs::remove_file(path).unwrap();
            }
        }
    }

    struct GeoProviderTest {
        dir: tempfile::TempDir,
        events: Arc<RemoveSiteOnUpdate>,
        providers: Arc<RuleProviders>,
        geo: Arc<GeoStore>,
        target: PathBuf,
        requests: tokio::sync::mpsc::UnboundedReceiver<(String, GeoReply)>,
    }

    impl GeoProviderTest {
        fn new(cached: &[u8]) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("rules/p.txt");
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::write(&target, cached).unwrap();
            let home = Arc::new(HomeDir::new(dir.path()));
            let events = Arc::new(RemoveSiteOnUpdate::default());
            let sink: Arc<dyn EventSink> = events.clone();
            let route = Arc::new(RouteCounters::new(sink.clone()));
            let geo = Arc::new(GeoStore::new(dir.path()));
            let updater = GeoUpdater::new(geo.clone(), sink.clone(), route.clone());
            updater.set_home(home.clone());
            updater.urls.store(Arc::new(GeoUrls {
                mmdb: COUNTRY_URL.into(),
                geosite: SITE_URL.into(),
                ..Default::default()
            }));
            let (sender, requests) = tokio::sync::mpsc::unbounded_channel();
            let defs = [RuleProviderDef {
                name: "p".into(),
                behavior: RuleBehavior::Classical,
                format: RuleFormat::Text,
                interval: 0,
                source: RuleSource::File {
                    path: "rules/p.txt".into(),
                },
                fallback: Vec::new(),
                path_in_bundle: String::new(),
                raw: Default::default(),
            }];
            let providers = Arc::new(
                RuleProviders::new(
                    &defs,
                    &Arc::new(RuleSetStore::default()),
                    &updater,
                    home,
                    Arc::new(GeoFetch(sender)),
                    sink,
                    route,
                )
                .unwrap(),
            );
            Self {
                dir,
                events,
                providers,
                geo,
                target,
                requests,
            }
        }

        fn replace_file(&self, bytes: &[u8]) {
            let replacement = self.target.with_extension("new");
            std::fs::write(&replacement, bytes).unwrap();
            std::fs::rename(replacement, &self.target).unwrap();
        }

        async fn request(&mut self, expected_url: &str) -> GeoReply {
            let (url, reply) = tokio::time::timeout(TEST_WAIT, self.requests.recv())
                .await
                .unwrap_or_else(|_| panic!("expected a Geo repair request for {expected_url}"))
                .unwrap();
            assert_eq!(url, expected_url);
            reply
        }

        fn assert_published(&self, expected: &[u8], domain: &str, count: usize) {
            let provider = self.providers.get("p").unwrap();
            assert_eq!(provider.current_hash(), Some(super::md5_of(expected)));
            assert!(provider.handle.match_domain(domain, &self.geo));
            assert_eq!(provider.handle.count(), count);
        }

        fn assert_no_more_requests(&mut self) {
            assert!(matches!(
                self.requests.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ));
        }
    }

    #[tokio::test]
    async fn rule_provider_side_load_reparses_after_its_geo_fetch_fails() {
        let a = b"GEOSITE,CN\nDOMAIN,a.example\n";
        let b = b"GEOSITE,CN\nDOMAIN,b.example\n";
        let mut fixture = GeoProviderTest::new(a);
        let providers = fixture.providers.clone();
        let side_load = tokio::spawn(async move {
            providers
                .side_load(providers.get("p").unwrap(), b.to_vec())
                .await
        });
        let explicit = fixture.request(SITE_URL).await;
        let providers = fixture.providers.clone();
        let initial =
            tokio::spawn(async move { providers.initial(providers.get("p").unwrap()).await });
        fixture
            .request(SITE_URL)
            .await
            .send(Some(SITE_BYTES.to_vec()))
            .unwrap();
        tokio::time::timeout(TEST_WAIT, initial)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        explicit.send(None).unwrap();
        tokio::time::timeout(TEST_WAIT, side_load)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        assert_eq!(std::fs::read(&fixture.target).unwrap(), b);
        fixture.assert_published(b, "site.example", 2);
        fixture
            .providers
            .side_load(fixture.providers.get("p").unwrap(), b.to_vec())
            .await
            .unwrap();
        fixture.assert_published(b, "b.example", 2);
        fixture.assert_no_more_requests();
    }

    #[tokio::test]
    async fn rule_provider_failed_initial_does_not_claim_a_side_loads_digest() {
        let body = b"GEOSITE,CN\nDOMAIN,b.example\n";
        let mut fixture = GeoProviderTest::new(body);
        let providers = fixture.providers.clone();
        let side_load = tokio::spawn(async move {
            providers
                .side_load(providers.get("p").unwrap(), body.to_vec())
                .await
        });
        let explicit = fixture.request(SITE_URL).await;
        let providers = fixture.providers.clone();
        let initial =
            tokio::spawn(async move { providers.initial(providers.get("p").unwrap()).await });
        fixture.request(SITE_URL).await.send(None).unwrap();
        let initial_result = tokio::time::timeout(TEST_WAIT, initial)
            .await
            .unwrap()
            .unwrap();
        explicit.send(Some(SITE_BYTES.to_vec())).unwrap();
        tokio::time::timeout(TEST_WAIT, side_load)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        fixture.assert_published(body, "site.example", 2);
        assert!(initial_result.is_err());
        fixture.assert_no_more_requests();
    }

    #[tokio::test]
    async fn rule_provider_failed_geo_repair_keeps_live_body_and_can_retry() {
        let a = b"DOMAIN,a.example\n";
        let b = b"GEOSITE,CN\nDOMAIN,b.example\n";
        let mut fixture = GeoProviderTest::new(a);
        let provider = fixture.providers.get("p").unwrap();
        fixture.providers.initial(provider).await.unwrap();
        let updated_at = provider.updated_at();

        for body in [None, Some(SITE_BYTES.to_vec())] {
            let expected_success = body.is_some();
            let providers = fixture.providers.clone();
            let side_load = tokio::spawn(async move {
                providers
                    .side_load(providers.get("p").unwrap(), b.to_vec())
                    .await
            });
            fixture.request(SITE_URL).await.send(body).unwrap();
            let result = tokio::time::timeout(TEST_WAIT, side_load)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(result.is_ok(), expected_success);
            if !expected_success {
                assert_eq!(std::fs::read(&fixture.target).unwrap(), a);
                assert_eq!(fixture.providers.get("p").unwrap().updated_at(), updated_at);
                fixture.assert_published(a, "a.example", 1);
            }
        }
        assert_eq!(std::fs::read(&fixture.target).unwrap(), b);
        fixture.assert_published(b, "site.example", 2);
        fixture.assert_no_more_requests();
    }

    #[tokio::test]
    async fn rule_provider_geo_retries_reset_for_a_replaced_file_body() {
        let a = b"GEOSITE,CN\nDOMAIN,a.example\n";
        let b = b"GEOIP,CN\nDOMAIN,b.example\n";
        let mut fixture = GeoProviderTest::new(a);
        let providers = fixture.providers.clone();
        let initial =
            tokio::spawn(async move { providers.initial(providers.get("p").unwrap()).await });
        *lock(&fixture.events.0) = Some(fixture.dir.path().join("GeoSite.dat"));
        fixture
            .request(SITE_URL)
            .await
            .send(Some(SITE_BYTES.to_vec()))
            .unwrap();
        let second_repair = fixture.request(SITE_URL).await;
        fixture.replace_file(b);
        second_repair.send(Some(SITE_BYTES.to_vec())).unwrap();
        fixture
            .request(COUNTRY_URL)
            .await
            .send(Some(minimal_mmdb_bytes()))
            .unwrap();
        tokio::time::timeout(TEST_WAIT, initial)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        fixture.assert_published(b, "b.example", 2);
        fixture.assert_no_more_requests();
    }

    #[tokio::test]
    async fn rule_provider_geo_repair_total_bound_keeps_previous_file_matcher() {
        let a = b"DOMAIN,a.example\n";
        let mut fixture = GeoProviderTest::new(a);
        fixture
            .providers
            .initial(fixture.providers.get("p").unwrap())
            .await
            .unwrap();
        fixture.replace_file(b"GEOSITE,CN\nDOMAIN,changed.example\n");
        let providers = fixture.providers.clone();
        let refresh =
            tokio::spawn(async move { providers.pull(providers.get("p").unwrap()).await });
        for attempt in 0..2 * GEO_REPARSES {
            let reply = fixture.request(SITE_URL).await;
            fixture
                .replace_file(format!("GEOSITE,CN\nDOMAIN,changed{attempt}.example\n").as_bytes());
            reply.send(None).unwrap();
        }
        let result = tokio::time::timeout(TEST_WAIT, refresh)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_err());
        fixture.assert_published(a, "a.example", 1);
        fixture.assert_no_more_requests();
    }

    struct BarrierFetcher {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        body: Option<&'static [u8]>,
    }

    #[async_trait]
    impl Fetcher for BarrierFetcher {
        async fn get_into(
            &self,
            _: FetchRequest,
            sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
        ) -> Result<FetchHead, FetchError> {
            self.entered.notify_one();
            self.release.notified().await;
            send_geo_fixture(sink, self.body.map(<[u8]>::to_vec)).await
        }
    }

    #[tokio::test]
    async fn rule_provider_initial_fallback_does_not_overwrite_concurrent_side_load() {
        check_geo_wait(GeoWait::Fallback).await;
    }

    #[test]
    fn cancelled_rule_replace_repairs_the_cache_when_the_live_body_is_retried() {
        use concord_common::NullSink;

        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let dir = tempfile::tempdir().unwrap();
                let rel = "rules/p.txt";
                let path = dir.path().join(rel);
                let home = Arc::new(HomeDir::new(dir.path()));
                let sink: Arc<dyn EventSink> = Arc::new(NullSink);
                let route = Arc::new(RouteCounters::new(sink.clone()));
                let geo_store = Arc::new(GeoStore::new(dir.path()));
                let geo = GeoUpdater::new(geo_store.clone(), sink.clone(), route.clone());
                let defs = [RuleProviderDef {
                    name: "p".into(),
                    behavior: RuleBehavior::Domain,
                    format: RuleFormat::Text,
                    interval: 0,
                    source: RuleSource::File { path: rel.into() },
                    fallback: Vec::new(),
                    path_in_bundle: String::new(),
                    raw: Default::default(),
                }];
                let make = || {
                    RuleProviders::new(
                        &defs,
                        &Arc::new(RuleSetStore::default()),
                        &geo,
                        home.clone(),
                        Arc::new(NoFetch),
                        sink.clone(),
                        route.clone(),
                    )
                    .unwrap()
                };
                let providers = make();
                let provider = providers.get("p").unwrap();
                let a = b"live.example\n";
                let b = b"cancelled.example\n";
                providers.side_load(provider, a.to_vec()).await.unwrap();
                let mut replace = Box::pin(providers.side_load(provider, b.to_vec()));
                concord_test_support::finish_blocking_steps(replace.as_mut(), 2).await;
                assert_eq!(std::fs::read(&path).unwrap(), b);
                assert_eq!(provider.current_hash(), Some(super::md5_of(a)));
                drop(replace);

                providers.side_load(provider, a.to_vec()).await.unwrap();
                assert_eq!(provider.current_hash(), Some(super::md5_of(a)));
                assert_eq!(std::fs::read(&path).unwrap(), a);
                let fresh = make();
                let reloaded = fresh.get("p").unwrap();
                fresh.initial(reloaded).await.unwrap();
                assert!(reloaded.handle.match_domain("live.example", &geo_store));
            });
    }

    #[tokio::test]
    async fn rule_provider_initial_geo_wait_allows_and_keeps_side_load() {
        check_geo_wait(GeoWait::Cached).await;
    }

    #[tokio::test]
    async fn rule_provider_initial_geo_wait_rechecks_the_local_file() {
        check_geo_wait(GeoWait::ReplacedCache).await;
    }

    #[tokio::test]
    async fn rule_provider_side_load_geo_wait_still_commits_after_initial() {
        check_geo_wait(GeoWait::SideLoad).await;
    }

    #[derive(Clone, Copy)]
    enum GeoWait {
        Fallback,
        Cached,
        ReplacedCache,
        SideLoad,
    }

    async fn check_geo_wait(waiting: GeoWait) {
        use concord_common::NullSink;
        use concord_config::provider::HttpSource;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("rules/rp.txt");
        let geo_body = b"GEOSITE,CN\nDOMAIN,geo.example\n";
        let real_body = b"DOMAIN,real.example\n";
        let cached = !matches!(waiting, GeoWait::Fallback);
        if cached {
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            let initial: &[u8] = if matches!(waiting, GeoWait::SideLoad) {
                real_body
            } else {
                geo_body
            };
            std::fs::write(&target, initial).unwrap();
        }
        let home = Arc::new(HomeDir::new(dir.path()));
        let sink: Arc<dyn EventSink> = Arc::new(NullSink);
        let route = Arc::new(RouteCounters::new(sink.clone()));
        let geo_store = Arc::new(GeoStore::new(dir.path()));
        let geo = GeoUpdater::new(geo_store.clone(), sink.clone(), route.clone());
        geo.set_home(home.clone());
        let store = Arc::new(RuleSetStore::default());
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let fetcher = Arc::new(BarrierFetcher {
            entered: entered.clone(),
            release: release.clone(),
            body: matches!(waiting, GeoWait::SideLoad).then_some(SITE_BYTES),
        });
        let defs = vec![RuleProviderDef {
            name: "rp".to_string(),
            behavior: RuleBehavior::Classical,
            format: RuleFormat::Text,
            interval: 3600,
            source: RuleSource::Http(HttpSource {
                url: "http://rules.test/rp.txt".to_string(),
                path: "rules/rp.txt".to_string(),
                proxy: String::new(),
                header: Default::default(),
                size_limit: 0,
            }),
            fallback: if cached {
                Vec::new()
            } else {
                vec!["GEOIP,CN".into(), "DOMAIN,fallback.example".into()]
            },
            path_in_bundle: String::new(),
            raw: Default::default(),
        }];
        let providers =
            Arc::new(RuleProviders::new(&defs, &store, &geo, home, fetcher, sink, route).unwrap());
        let rp = providers.get("rp").unwrap().clone();

        let loading = providers.clone();
        let loading_rp = rp.clone();
        let pending = tokio::spawn(async move {
            if matches!(waiting, GeoWait::SideLoad) {
                let _claim = loading.claim(&loading_rp).unwrap();
                loading
                    .side_load(&loading_rp, geo_body.to_vec())
                    .await
                    .unwrap();
            } else {
                loading.initial(&loading_rp).await.unwrap();
            }
        });
        tokio::time::timeout(Duration::from_secs(5), entered.notified())
            .await
            .expect("provider did not enter the Geo fetch");

        match waiting {
            GeoWait::ReplacedCache => {
                let replacement = target.with_extension("new");
                std::fs::write(&replacement, real_body).unwrap();
                std::fs::rename(replacement, &target).unwrap();
            }
            GeoWait::SideLoad => {
                tokio::time::timeout(Duration::from_secs(5), providers.initial(&rp))
                    .await
                    .expect("Geo fetch must release the commit gate")
                    .unwrap();
                assert!(rp.handle.match_domain("real.example", &geo_store));
            }
            GeoWait::Fallback | GeoWait::Cached => {
                tokio::time::timeout(
                    Duration::from_secs(5),
                    providers.side_load(&rp, real_body.to_vec()),
                )
                .await
                .expect("Geo fetch must release the commit gate")
                .unwrap();
            }
        }
        release.notify_one();
        tokio::time::timeout(Duration::from_secs(5), pending)
            .await
            .expect("provider did not finish")
            .unwrap();

        let (expected, domain): (&[u8], &str) = if matches!(waiting, GeoWait::SideLoad) {
            (geo_body, "geo.example")
        } else {
            (real_body, "real.example")
        };
        assert_eq!(std::fs::read(&target).unwrap(), expected);
        assert_eq!(rp.current_hash(), Some(super::md5_of(expected)));
        assert!(
            rp.handle.match_domain(domain, &geo_store),
            "live matcher must keep the latest authorized body"
        );
        assert!(
            !rp.handle.match_domain("fallback.example", &geo_store),
            "fallback must not overwrite an already-published ruleset"
        );
    }

    struct NotifyWaker(Arc<tokio::sync::Notify>);

    impl std::task::Wake for NotifyWaker {
        fn wake(self: Arc<Self>) {
            self.0.notify_one();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.notify_one();
        }
    }

    #[test]
    fn rule_provider_file_pull_and_initial_do_not_regress_concurrent_side_load() {
        use std::future::Future as _;
        use std::sync::Condvar;
        use std::sync::atomic::Ordering;

        use concord_common::NullSink;

        // Park every already-spawned blocking thread in a holder so `num_idle_threads == 0`.
        // Polling `file_fut` once then synchronously spawns a fresh blocking thread iff a pre-gate
        // file read ran (independent of locked vs sharded blocking queue); if so, wait via waker
        // handshake for the read of A to finish and advance `file_fut` onto `gate` before releasing
        // `side_load(B)`.
        for is_initial in [true, false] {
            let spawned = Arc::new(AtomicUsize::new(0));
            let spawned_cb = spawned.clone();
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .thread_name_fn(move || {
                    let n = spawned_cb.fetch_add(1, Ordering::SeqCst) + 1;
                    format!("prov-rule-test-{n}")
                })
                .build()
                .unwrap();

            rt.block_on(async move {
                let dir = tempfile::tempdir().unwrap();
                let target = dir.path().join("rules/rp.txt");
                std::fs::create_dir_all(target.parent().unwrap()).unwrap();
                let body_a = b"DOMAIN,old-a.example\n";
                let body_b = b"DOMAIN,new-b.example\n";
                std::fs::write(&target, body_a).unwrap();

                let home = Arc::new(HomeDir::new(dir.path()));
                let sink: Arc<dyn EventSink> = Arc::new(NullSink);
                let route = Arc::new(RouteCounters::new(sink.clone()));
                let geo_store = Arc::new(GeoStore::new(dir.path()));
                let geo = GeoUpdater::new(geo_store.clone(), sink.clone(), route.clone());
                geo.set_home(home.clone());
                let store = Arc::new(RuleSetStore::default());
                let fetcher = Arc::new(NoFetch);
                let defs = vec![RuleProviderDef {
                    name: "rp".to_string(),
                    behavior: RuleBehavior::Classical,
                    format: RuleFormat::Text,
                    interval: 0,
                    source: RuleSource::File {
                        path: "rules/rp.txt".to_string(),
                    },
                    fallback: Vec::new(),
                    path_in_bundle: String::new(),
                    raw: Default::default(),
                }];
                let providers = Arc::new(
                    RuleProviders::new(&defs, &store, &geo, home, fetcher, sink, route).unwrap(),
                );
                let rp = providers.get("rp").unwrap().clone();

                let held = rp.gate.clone().lock_owned().await;
                let side_load = providers.side_load(&rp, body_b.to_vec());
                tokio::pin!(side_load);
                let mut queue = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(side_load.as_mut().poll(&mut queue).is_pending());

                let hold_release = Arc::new((Mutex::new(false), Condvar::new()));
                let mut holders = Vec::new();
                while holders.len() < spawned.load(Ordering::SeqCst) {
                    let hold_entered = Arc::new(tokio::sync::Notify::new());
                    let ent = hold_entered.clone();
                    let rel = hold_release.clone();
                    holders.push(tokio::task::spawn_blocking(move || {
                        ent.notify_one();
                        let mut open = lock(&rel.0);
                        while !*open {
                            open = rel.1.wait(open).unwrap_or_else(|e| e.into_inner());
                        }
                    }));
                    hold_entered.notified().await;
                }

                let p_file = providers.clone();
                let rp_file = rp.clone();
                let file_fut = async move {
                    if is_initial {
                        p_file.initial(&rp_file).await.unwrap();
                    } else {
                        p_file.pull(&rp_file).await.unwrap();
                    }
                };
                tokio::pin!(file_fut);

                let woken = Arc::new(tokio::sync::Notify::new());
                let waker = std::task::Waker::from(Arc::new(NotifyWaker(woken.clone())));
                let mut cx = std::task::Context::from_waker(&waker);
                let before_poll = spawned.load(Ordering::SeqCst);
                assert!(file_fut.as_mut().poll(&mut cx).is_pending());
                if spawned.load(Ordering::SeqCst) > before_poll {
                    woken.notified().await;
                    assert!(file_fut.as_mut().poll(&mut cx).is_pending());
                }

                *lock(&hold_release.0) = true;
                hold_release.1.notify_all();
                for h in holders {
                    h.await.unwrap();
                }

                drop(held);
                side_load.await.unwrap();
                file_fut.await;

                assert_eq!(
                    std::fs::read(&target).unwrap(),
                    body_b,
                    "is_initial={is_initial}: disk must hold B"
                );
                assert_eq!(
                    rp.current_hash(),
                    Some(super::md5_of(body_b)),
                    "is_initial={is_initial}: hash must remain md5(B)"
                );
                assert!(
                    rp.handle.match_domain("new-b.example", &geo_store),
                    "is_initial={is_initial}: matcher must stay B"
                );
                assert!(
                    !rp.handle.match_domain("old-a.example", &geo_store),
                    "is_initial={is_initial}: matcher must not regress to A"
                );
            });
        }
    }

    #[tokio::test]
    async fn rule_provider_initial_skips_cache_and_network_when_already_published() {
        use concord_common::NullSink;
        use concord_config::provider::HttpSource;
        use tokio::io::AsyncWriteExt as _;

        struct CountingFetch(AtomicUsize);
        #[async_trait]
        impl Fetcher for CountingFetch {
            async fn get_into(
                &self,
                _: FetchRequest,
                sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
            ) -> Result<FetchHead, FetchError> {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                sink.write_all(b"DOMAIN,stale-a.example\n")
                    .await
                    .map_err(FetchError::from_io)?;
                Ok(FetchHead {
                    status: 200,
                    headers: Vec::new(),
                })
            }
        }

        let sources = [
            RuleSource::Http(HttpSource {
                url: "http://rules.test/rp.txt".to_string(),
                path: "rules/rp.txt".to_string(),
                proxy: String::new(),
                header: Default::default(),
                size_limit: 0,
            }),
            RuleSource::File {
                path: "rules/rp.txt".to_string(),
            },
        ];
        for source in sources {
            let dir = tempfile::tempdir().unwrap();
            let home = Arc::new(HomeDir::new(dir.path()));
            let sink: Arc<dyn EventSink> = Arc::new(NullSink);
            let route = Arc::new(RouteCounters::new(sink.clone()));
            let geo_store = Arc::new(GeoStore::new(dir.path()));
            let geo = GeoUpdater::new(geo_store.clone(), sink.clone(), route.clone());
            let store = Arc::new(RuleSetStore::default());
            let fetcher = Arc::new(CountingFetch(AtomicUsize::new(0)));
            let defs = vec![RuleProviderDef {
                name: "rp".to_string(),
                behavior: RuleBehavior::Classical,
                format: RuleFormat::Text,
                interval: 3600,
                source,
                fallback: vec!["DOMAIN,fallback.example".to_string()],
                path_in_bundle: String::new(),
                raw: Default::default(),
            }];
            let providers =
                RuleProviders::new(&defs, &store, &geo, home, fetcher.clone(), sink, route)
                    .unwrap();
            let rp = providers.get("rp").unwrap();

            let body_b = b"DOMAIN,real.example\n";
            providers.side_load(rp, body_b.to_vec()).await.unwrap();
            let hash_b = rp.current_hash();
            let updated_at_b = rp.updated_at();

            std::fs::remove_file(dir.path().join("rules/rp.txt")).unwrap();
            let stale = providers.initial(rp).await.unwrap();
            assert!(!stale, "already-published initial must return Ok(false)");
            assert_eq!(
                fetcher.0.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "already-published initial must not issue HTTP requests"
            );
            assert_eq!(rp.current_hash(), hash_b);
            assert_eq!(rp.updated_at(), updated_at_b);
            assert!(rp.handle.match_domain("real.example", &geo_store));
            assert!(!rp.handle.match_domain("fallback.example", &geo_store));
            assert!(!rp.handle.match_domain("stale-a.example", &geo_store));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rule_provider_fifo_read_fails_fast_and_releases_gate() {
        use concord_common::NullSink;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("rules/rp.txt");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(&target)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed: {status}");

        let home = Arc::new(HomeDir::new(dir.path()));
        let sink: Arc<dyn EventSink> = Arc::new(NullSink);
        let route = Arc::new(RouteCounters::new(sink.clone()));
        let geo_store = Arc::new(GeoStore::new(dir.path()));
        let geo = GeoUpdater::new(geo_store.clone(), sink.clone(), route.clone());
        let store = Arc::new(RuleSetStore::default());
        let defs = vec![RuleProviderDef {
            name: "rp".to_string(),
            behavior: RuleBehavior::Domain,
            format: RuleFormat::Text,
            interval: 0,
            source: RuleSource::File {
                path: "rules/rp.txt".to_string(),
            },
            fallback: Vec::new(),
            path_in_bundle: String::new(),
            raw: Default::default(),
        }];
        let providers =
            RuleProviders::new(&defs, &store, &geo, home, Arc::new(NoFetch), sink, route).unwrap();
        let rp = providers.get("rp").unwrap();

        let err = tokio::time::timeout(Duration::from_secs(2), providers.initial(rp))
            .await
            .expect("FIFO initial read must fail fast without hanging")
            .unwrap_err();
        assert!(
            matches!(&err, super::RuleLoadError::Write(io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied),
            "{err:?}"
        );

        let body_b = b"after-fifo.example\n";
        tokio::time::timeout(
            Duration::from_secs(2),
            providers.side_load(rp, body_b.to_vec()),
        )
        .await
        .expect("gate must remain available after FIFO rejection")
        .unwrap();
        assert!(rp.handle.match_domain("after-fifo.example", &geo_store));
        assert_eq!(std::fs::read(&target).unwrap(), body_b);
    }
}
