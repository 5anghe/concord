mod info;
mod nodes;
mod schedule;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use concord_common::backoff::provider_backoff as backoff;
use concord_common::budget::{ByteBudget, DEFAULT_RESOURCE_LIMIT};
use concord_common::sync::lock;
use concord_common::{CoreEvent, Fetch, Refresh, ResourceKind, ResourcePhase, ResourceUpdate};
use concord_config::provider::{ProxyProviderDef, ProxySource, parse_provider_content_bounded};
use md5::{Digest, Md5};
use serde_json::{Map, Value};

pub use info::SubscriptionInfo;
pub use nodes::ProviderNodes;
pub(crate) use schedule::run;

use crate::check::{Check, CheckParams, Source};
use crate::deps::{Built, NodeFactory};
use crate::error::{GroupError, ProviderError};
use crate::fetch::{
    CacheSync, FetchBudget, FetchRequest, LocalMiss, PayloadRef, PayloadSource, download_spilled,
    is_stale, read_local_locked,
};
use crate::health::StatusRanges;
use crate::node::{Ghost, Item, Leaf, Node};
use crate::outbounds::Outbounds;
use crate::shared::Shared;

const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const INFO_SUFFIX: &str = ".subscription-info";
const SUBSCRIPTION_INFO_LIMIT: u64 = 4096;

type Hash = [u8; 16];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VehicleType {
    File,
    Http,
    Inline,
}

impl VehicleType {
    pub fn as_str(self) -> &'static str {
        match self {
            VehicleType::File => "File",
            VehicleType::Http => "HTTP",
            VehicleType::Inline => "Inline",
        }
    }
}

enum Vehicle {
    File {
        path: PathBuf,
    },
    Http {
        url: String,
        path: PathBuf,
        proxy: String,
        headers: Vec<(String, String)>,
        budget: FetchBudget,
    },
    Inline {
        payload: Vec<Map<String, Value>>,
    },
}

#[derive(Default)]
struct State {
    updated_at: Option<SystemTime>,
    hash: Option<Hash>,
    info: Option<SubscriptionInfo>,
    failures: u32,
}

pub struct ProviderView {
    pub name: Arc<str>,
    pub vehicle: VehicleType,
    pub count: usize,
    pub updated_at: Option<SystemTime>,
    pub path: String,
    pub subscription: Option<SubscriptionInfo>,
}

pub struct ProxyProvider {
    name: Arc<str>,
    def: ProxyProviderDef,
    vehicle: Vehicle,
    nodes: ArcSwap<ProviderNodes>,
    state: Mutex<State>,
    gate: Arc<tokio::sync::Mutex<()>>,
    updating: AtomicBool,
    check: Arc<Check>,
    shared: Arc<Shared>,
}

fn md5(bytes: &[u8]) -> Hash {
    Md5::digest(bytes).into()
}

fn hex(hash: &Hash) -> String {
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ProviderError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|err| ProviderError::Io(err.to_string()))
}

pub(crate) fn items_from_maps(
    def: &ProxyProviderDef,
    factory: &dyn NodeFactory,
    provider: &Arc<str>,
    maps: Vec<Map<String, Value>>,
) -> Result<Vec<Item>, String> {
    let selected = def.select_proxies(maps).map_err(|err| err.to_string())?;
    let mut items = Vec::with_capacity(selected.len());
    for (index, map) in selected.iter().enumerate() {
        match factory
            .build_map(map)
            .map_err(|err| format!("proxy {index} error: {err}"))?
        {
            Built::Node(outbound) => items.push(Item::Live(Node::Leaf(Leaf::new(
                outbound,
                Some(provider.clone()),
            )))),
            Built::Quarantined { name, kind, reason } => items.push(Item::Ghost(Arc::new(Ghost {
                name: Arc::from(name),
                kind: Arc::from(kind),
                reason: Arc::from(reason),
                provider: Some(provider.clone()),
            }))),
        }
    }
    Ok(items)
}

fn items_from_bytes(
    def: &ProxyProviderDef,
    factory: &dyn NodeFactory,
    provider: &Arc<str>,
    bytes: &[u8],
    decrypt_limit: u64,
) -> Result<Vec<Item>, ProviderError> {
    let key = Some(def.age_secret_key.as_str()).filter(|key| !key.is_empty());
    let maps =
        parse_provider_content_bounded(bytes, key, decrypt_limit).map_err(ProviderError::Config)?;
    items_from_maps(def, factory, provider, maps).map_err(ProviderError::Content)
}

fn parse_provider_source(
    source: &PayloadRef,
    def: &ProxyProviderDef,
    factory: &dyn NodeFactory,
    name: &Arc<str>,
    limit: u64,
) -> Result<Vec<Item>, ProviderError> {
    source
        .with_bytes(limit, |bytes| {
            items_from_bytes(def, factory, name, bytes, limit)
        })
        .map_err(ProviderError::from_io)?
}

impl ProxyProvider {
    pub(crate) fn new(
        def: &ProxyProviderDef,
        shared: Arc<Shared>,
    ) -> Result<Arc<ProxyProvider>, GroupError> {
        let name: Arc<str> = Arc::from(def.name.as_str());
        let fail = |message: String| GroupError::Provider {
            provider: def.name.clone(),
            message,
        };
        let confine = |path: &str| {
            shared
                .home
                .confine(path)
                .map_err(|err| fail(format!("{err}: {path}")))
        };
        let vehicle = match &def.source {
            ProxySource::File { path } => Vehicle::File {
                path: confine(path)?,
            },
            ProxySource::Http(http) => {
                let path = if http.path.is_empty() {
                    confine(&format!("proxies/{}", hex(&md5(http.url.as_bytes()))))?
                } else {
                    confine(&http.path)?
                };
                Vehicle::Http {
                    url: http.url.clone(),
                    path,
                    proxy: http.proxy.clone(),
                    headers: http
                        .header
                        .iter()
                        .flat_map(|(key, values)| {
                            values.iter().map(move |value| (key.clone(), value.clone()))
                        })
                        .collect(),
                    budget: FetchBudget::for_provider(http.size_limit),
                }
            }
            ProxySource::Inline { payload } => Vehicle::Inline {
                payload: payload.clone(),
            },
        };
        let payload = match &vehicle {
            Vehicle::Inline { payload } => payload,
            _ => &def.fallback,
        };
        let initial = if def.override_.expr || payload.is_empty() {
            // Loading emptied an inline one with a warning: its nodes must not run without the expressions.
            Vec::new()
        } else {
            items_from_maps(def, shared.factory.as_ref(), &name, payload.clone()).map_err(fail)?
        };
        let health = &def.health_check;
        let params = CheckParams {
            id: format!("provider:{}", def.name),
            url: health.url.clone(),
            timeout_ms: health.timeout,
            interval_secs: if health.enable { health.interval } else { 0 },
            lazy: health.lazy,
            expected: StatusRanges::parse(&health.expected_status).unwrap_or_default(),
        };
        Ok(Arc::new_cyclic(|weak: &Weak<ProxyProvider>| {
            ProxyProvider {
                name,
                def: def.clone(),
                vehicle,
                nodes: ArcSwap::from_pointee(ProviderNodes::new(0, initial)),
                state: Mutex::new(State {
                    updated_at: matches!(def.source, ProxySource::Inline { .. })
                        .then(SystemTime::now),
                    ..State::default()
                }),
                gate: Arc::new(tokio::sync::Mutex::new(())),
                updating: AtomicBool::new(false),
                check: Check::new(params, Source::Provider(weak.clone())),
                shared,
            }
        }))
    }

    pub fn name(&self) -> &Arc<str> {
        &self.name
    }

    pub fn vehicle_type(&self) -> VehicleType {
        match self.vehicle {
            Vehicle::File { .. } => VehicleType::File,
            Vehicle::Http { .. } => VehicleType::Http,
            Vehicle::Inline { .. } => VehicleType::Inline,
        }
    }

    /// Inline providers are not offered to the host for updating.
    pub fn is_external(&self) -> bool {
        self.vehicle_type() != VehicleType::Inline
    }

    pub fn version(&self) -> u32 {
        self.nodes.load().version()
    }

    pub fn nodes(&self) -> Arc<ProviderNodes> {
        self.nodes.load_full()
    }

    pub fn count(&self) -> usize {
        self.nodes.load().len()
    }

    pub(crate) fn check(&self) -> &Arc<Check> {
        &self.check
    }

    pub fn health_check_url(&self) -> &str {
        self.check.url()
    }

    pub fn expected_text(&self) -> &str {
        &self.def.health_check.expected_status
    }

    pub async fn health_check(&self, owner: &Outbounds) {
        self.check.check(owner).await;
    }

    pub fn path(&self) -> String {
        match &self.vehicle {
            Vehicle::File { path } | Vehicle::Http { path, .. } => {
                path.to_string_lossy().into_owned()
            }
            Vehicle::Inline { .. } => String::new(),
        }
    }

    pub fn updated_at(&self) -> Option<SystemTime> {
        self.state().updated_at
    }

    pub fn subscription_info(&self) -> Option<SubscriptionInfo> {
        self.state().info
    }

    pub fn view(&self) -> ProviderView {
        ProviderView {
            name: self.name.clone(),
            vehicle: self.vehicle_type(),
            count: self.count(),
            updated_at: self.updated_at(),
            path: self.path(),
            subscription: self.subscription_info(),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        lock(&self.state)
    }

    fn file_path(&self) -> Option<&PathBuf> {
        match &self.vehicle {
            Vehicle::File { path } | Vehicle::Http { path, .. } => Some(path),
            Vehicle::Inline { .. } => None,
        }
    }

    fn budget(&self) -> FetchBudget {
        match &self.vehicle {
            Vehicle::Http { budget, .. } => *budget,
            Vehicle::File { .. } | Vehicle::Inline { .. } => {
                FetchBudget::uniform(DEFAULT_RESOURCE_LIMIT)
            }
        }
    }

    fn save_info(&self, userinfo: &str) {
        if let Err(err) = ByteBudget::ensure_len(userinfo.len(), SUBSCRIPTION_INFO_LIMIT) {
            tracing::warn!(
                "[Provider] {} ignore oversized subscription-userinfo: {err}",
                self.name
            );
            return;
        }
        self.state().info = Some(SubscriptionInfo::parse(userinfo));
        if let Some(path) = self.file_path() {
            let mut name = path.clone().into_os_string();
            name.push(INFO_SUFFIX);
            if let Err(err) = self
                .shared
                .home
                .write_atomic(PathBuf::from(name), userinfo.as_bytes())
            {
                tracing::debug!("[Provider] {} keep subscription info: {err}", self.name);
            }
        }
    }

    fn restore_info(&self) {
        let Some(path) = self.file_path() else {
            return;
        };
        let mut name = path.clone().into_os_string();
        name.push(INFO_SUFFIX);
        let bytes = match self
            .shared
            .home
            .read_bounded(PathBuf::from(name), SUBSCRIPTION_INFO_LIMIT)
        {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) => {
                tracing::warn!(
                    "[Provider] {} ignore unreadable subscription info: {err}",
                    self.name
                );
                return;
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        let mut state = self.state();
        if state.info.is_none() && !text.is_empty() {
            state.info = Some(SubscriptionInfo::parse(&text));
        }
    }

    async fn parse_source(&self, source: PayloadRef) -> Result<Vec<Item>, ProviderError> {
        let (def, factory, name, limit) = (
            self.def.clone(),
            self.shared.factory.clone(),
            self.name.clone(),
            self.budget().decoded_bytes,
        );
        blocking(move || parse_provider_source(&source, &def, factory.as_ref(), &name, limit))
            .await?
    }

    fn apply(&self, items: Vec<Item>) {
        let version = self.nodes.load().version().wrapping_add(1);
        self.nodes
            .store(Arc::new(ProviderNodes::new(version, items)));
        if self.check.is_auto() {
            self.check.kick();
        }
        self.shared.route.moved();
        self.shared.request_refresh();
    }

    async fn load_source(&self, source: PayloadSource) -> Result<Refresh, ProviderError> {
        let gate = self.gate.clone().lock_owned().await;
        self.load_source_locked(gate, source, None).await
    }

    async fn load_source_locked(
        &self,
        gate: tokio::sync::OwnedMutexGuard<()>,
        source: PayloadSource,
        updated_at: Option<SystemTime>,
    ) -> Result<Refresh, ProviderError> {
        let current = self.state().hash;
        let (_gate, outcome) = source
            .sync_cache(
                &self.name,
                gate,
                current,
                &self.shared.home,
                async |source| self.parse_source(source).await,
                ProviderError::from_io,
            )
            .await?;
        match outcome {
            CacheSync::Unchanged => {
                self.state().updated_at = Some(SystemTime::now());
                Ok(Refresh::Unchanged)
            }
            CacheSync::Updated { hash, value: items } => {
                self.apply(items);
                let mut state = self.state();
                state.updated_at = Some(updated_at.unwrap_or_else(SystemTime::now));
                state.hash = Some(hash);
                Ok(Refresh::Updated)
            }
        }
    }

    async fn pull(&self) -> Result<Refresh, ProviderError> {
        match &self.vehicle {
            Vehicle::File { path } => {
                let gate = self.gate.clone().lock_owned().await;
                let (home, path, limit) = (
                    self.shared.home.clone(),
                    path.clone(),
                    self.budget().decoded_bytes,
                );
                let (gate, res) = read_local_locked(gate, move || home.read_bounded(&path, limit))
                    .await
                    .map_err(|err| ProviderError::Io(err.to_string()))?;
                let bytes = res.map_err(ProviderError::from_io)?;
                self.load_source_locked(gate, PayloadSource::local(bytes), None)
                    .await
            }
            Vehicle::Inline { .. } => Err(ProviderError::Io(
                "an inline provider has no content to read".into(),
            )),
            Vehicle::Http {
                url,
                path,
                proxy,
                headers,
                budget,
            } => {
                let request = FetchRequest {
                    url: url.clone(),
                    headers: headers.clone(),
                    via_proxy: Some(proxy.clone()).filter(|proxy| !proxy.is_empty()),
                    budget: *budget,
                    timeout: HTTP_TIMEOUT,
                };
                let (head, spilled) = download_spilled(
                    &*self.shared.fetcher,
                    request,
                    &self.shared.home,
                    self.shared.home.root(),
                )
                .await
                .map_err(ProviderError::Fetch)?;
                if let Some(userinfo) = head
                    .header("subscription-userinfo")
                    .filter(|text| !text.is_empty())
                {
                    self.save_info(userinfo);
                }
                if !head.is_success() {
                    return Err(ProviderError::status(head.status));
                }
                self.load_source(PayloadSource::downloaded(spilled, path.clone()))
                    .await
            }
        }
    }

    /// Reads and publishes the local cache under `gate`. Blocking-task `JoinError` is treated as
    /// a local read failure (matching `RuleProviders`: `File` returns an error, `Http` falls back
    /// to network).
    async fn load_local_initial(
        &self,
        gate: tokio::sync::OwnedMutexGuard<()>,
        path: PathBuf,
    ) -> Result<bool, LocalMiss<ProviderError>> {
        let (home, limit) = (self.shared.home.clone(), self.budget().decoded_bytes);
        let (gate, local) =
            read_local_locked(gate, move || home.read_bounded_with_mtime(&path, limit))
                .await
                .map_err(|err| LocalMiss::Unreadable(std::io::Error::other(err)))?;
        let (bytes, modified) = local.map_err(LocalMiss::from_io)?;
        let refresh = self
            .load_source_locked(gate, PayloadSource::local(bytes), modified)
            .await
            .map_err(LocalMiss::Failed)?;
        Ok(matches!(refresh, Refresh::Updated) && is_stale(modified, self.interval()))
    }

    async fn initial_once(&self) -> Result<bool, ProviderError> {
        if let Some(path) = self.file_path().cloned() {
            let gate = self.gate.clone().lock_owned().await;
            if self.state().hash.is_some() {
                return Ok(false);
            }
            self.restore_info();
            match self.load_local_initial(gate, path.clone()).await {
                Ok(stale) => return Ok(stale),
                Err(miss) => {
                    if let LocalMiss::Unreadable(err) = &miss {
                        tracing::warn!(
                            "[Provider] {} local cache unreadable ({}): {err}",
                            self.name,
                            path.display()
                        );
                    }
                    if matches!(self.vehicle, Vehicle::File { .. }) {
                        return Err(miss.into_error(ProviderError::from_io));
                    }
                }
            }
        }
        self.pull().await.map(|_| false)
    }

    /// Loads what is on disk, then the network if there is nothing usable.
    /// True means the file is older than the update interval.
    pub async fn initial(&self) -> Result<bool, ProviderError> {
        if matches!(self.vehicle, Vehicle::Inline { .. }) {
            return Ok(false);
        }
        let outcome = self.initial_once().await;
        self.record_outcome(&outcome);
        outcome
    }

    pub fn interval(&self) -> Duration {
        Duration::from_secs(u64::from(self.def.interval))
    }

    /// The manual update the host asks for. Two at once are refused.
    pub async fn update(&self) -> Result<(), ProviderError> {
        let _claim = self.claim()?;
        self.reported(async {
            if let Vehicle::Inline { .. } = self.vehicle {
                self.state().updated_at = Some(SystemTime::now());
                return Ok(Refresh::Unchanged);
            }
            self.pull().await
        })
        .await
        .map(|_| ())
    }

    pub async fn side_load(
        &self,
        data: impl AsRef<[u8]> + Into<Vec<u8>>,
    ) -> Result<(), ProviderError> {
        let _claim = self.claim()?;
        let Some(dest) = self.file_path().cloned() else {
            return Err(ProviderError::Io(
                "an inline provider takes no side load".into(),
            ));
        };
        let limit = self.budget().decoded_bytes;
        self.reported(async {
            let source =
                PayloadSource::side_load(data, limit, dest).map_err(ProviderError::Budget)?;
            self.load_source(source).await
        })
        .await
        .map(|_| ())
    }

    fn report(&self, phase: ResourcePhase) {
        self.shared.emit(|| {
            CoreEvent::Resource(ResourceUpdate {
                kind: ResourceKind::ProxyProvider,
                name: self.name.clone(),
                phase,
            })
        });
    }

    fn record_outcome<T>(&self, outcome: &Result<T, ProviderError>) {
        let mut state = self.state();
        match outcome {
            Ok(_) => state.failures = 0,
            Err(_) => state.failures = state.failures.saturating_add(1),
        }
    }

    async fn reported(
        &self,
        work: impl Future<Output = Result<Refresh, ProviderError>>,
    ) -> Result<Refresh, ProviderError> {
        let fetch = Fetch::start(|phase| self.report(phase));
        let outcome = work.await;
        self.record_outcome(&outcome);
        fetch.finish(ResourcePhase::of(&outcome));
        outcome
    }

    fn claim(&self) -> Result<Claim<'_>, ProviderError> {
        if self.updating.swap(true, Ordering::AcqRel) {
            return Err(ProviderError::Updating);
        }
        Ok(Claim(&self.updating))
    }

    /// The mapping a node of this provider was built from, with the provider's
    /// `dialer-proxy` and `override` applied. Reads the content again, because
    /// positions are not kept.
    pub async fn definition(
        &self,
        name: &str,
    ) -> Result<Option<Map<String, Value>>, ProviderError> {
        let def = self.def.clone();
        let wanted = name.to_string();
        let limit = self.budget().decoded_bytes;
        let source = match &self.vehicle {
            Vehicle::Inline { payload } => Err(payload.clone()),
            Vehicle::File { path } | Vehicle::Http { path, .. } => {
                let (home, path) = (self.shared.home.clone(), path.clone());
                match blocking(move || home.read_bounded(&path, limit)).await? {
                    Ok(bytes) => Ok(bytes),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        Err(self.def.fallback.clone())
                    }
                    Err(err) => return Err(ProviderError::from_io(err)),
                }
            }
        };
        blocking(move || {
            let maps = match source {
                Ok(bytes) => {
                    let key = Some(def.age_secret_key.as_str()).filter(|key| !key.is_empty());
                    parse_provider_content_bounded(&bytes, key, limit)
                        .map_err(ProviderError::Config)?
                }
                Err(payload) => payload,
            };
            let Ok(selected) = def.select_proxies(maps) else {
                return Ok(None);
            };
            Ok(selected
                .into_iter()
                .find(|map| map.get("name").and_then(Value::as_str) == Some(wanted.as_str())))
        })
        .await?
    }

    pub(crate) async fn update_with_log(&self) {
        match self.reported(self.pull()).await {
            Ok(Refresh::Unchanged) => {
                tracing::debug!("[Provider] {}'s content doesn't change", self.name);
            }
            Ok(Refresh::Updated) => tracing::info!("[Provider] {}'s content update", self.name),
            Err(err) => tracing::warn!("[Provider] {} pull error: {err}", self.name),
        }
    }

    #[cfg(test)]
    pub(crate) fn failure_count(&self) -> u32 {
        self.state().failures
    }

    fn pull_delay(&self, interval: Duration) -> Duration {
        let failures = self.state().failures;
        if failures > 0 {
            backoff(failures, interval).min(interval)
        } else {
            interval
        }
    }

    fn since_update(&self) -> Duration {
        self.state()
            .updated_at
            .and_then(|at| at.elapsed().ok())
            .unwrap_or(Duration::MAX)
    }
}

struct Claim<'a>(&'a AtomicBool);

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
