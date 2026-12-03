use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use concord_common::backoff::{GEO_RETRY_CAP, provider_backoff};
use concord_common::budget::DEFAULT_GEO_LIMIT;
use concord_common::sync::lock;
use concord_common::{
    CoreEvent, EventSink, Fetch, Refresh, ResourceKind, ResourcePhase, ResourceUpdate,
};
use concord_config::geox::GeoConfig;
use concord_group::{FetchBudget, FetchRequest, Fetcher};
use concord_platform::HomeDir;
use concord_rules::geo::{GeoFile, GeoOpener, GeoStore};
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::fetch::{download_spilled_ok, file_digest};
use crate::error::{GeoUpdateError, WriteError};
use crate::route::RouteCounters;

const GEO_TIMEOUT: Duration = Duration::from_secs(90);
/// Rounds of fetching geo files and parsing again; each round can only add the files a rule-set needs.
pub(super) const GEO_REPARSES: usize = 2;

#[derive(Clone, Debug, Default)]
pub(crate) struct GeoUrls {
    pub mmdb: String,
    pub asn: String,
    pub geosite: String,
}

impl GeoUrls {
    pub fn from_config(config: &GeoConfig) -> Self {
        GeoUrls {
            mmdb: config.mmdb_url.clone(),
            asn: config.asn_url.clone(),
            geosite: config.geosite_url.clone(),
        }
    }

    /// Each URL under its `geox-url` key.
    pub fn entries(&self) -> [(&'static str, &str); 3] {
        [
            ("mmdb", &self.mmdb),
            ("asn", &self.asn),
            ("geosite", &self.geosite),
        ]
    }

    pub fn url(&self, file: GeoFile) -> &str {
        match file {
            GeoFile::Mmdb => &self.mmdb,
            GeoFile::Asn => &self.asn,
            GeoFile::GeoSite => &self.geosite,
        }
    }

    pub fn set(&mut self, kind: &str, link: String) -> bool {
        let slot = match kind.to_ascii_uppercase().as_str() {
            "MMDB" => &mut self.mmdb,
            "ASN" => &mut self.asn,
            "GEOSITE" => &mut self.geosite,
            _ => return false,
        };
        if !link.is_empty() {
            *slot = link;
        }
        true
    }
}

pub(crate) fn geo_file_of(kind: &str) -> Option<GeoFile> {
    match kind {
        "MMDB" => Some(GeoFile::Mmdb),
        "ASN" => Some(GeoFile::Asn),
        "GEOSITE" => Some(GeoFile::GeoSite),
        _ => None,
    }
}

fn geo_kind_of(file: GeoFile) -> &'static str {
    match file {
        GeoFile::Mmdb => "MMDB",
        GeoFile::Asn => "ASN",
        GeoFile::GeoSite => "GEOSITE",
    }
}

fn geo_label(file: GeoFile) -> &'static str {
    match file {
        GeoFile::Mmdb => "MMDB",
        GeoFile::Asn => "ASN",
        GeoFile::GeoSite => "GeoSite",
    }
}

fn geo_file_name(file: GeoFile) -> &'static str {
    match file {
        GeoFile::Mmdb => "MMDB",
        GeoFile::Asn => "ASN",
        GeoFile::GeoSite => "GeoSite.dat",
    }
}

fn geo_request(url: &str) -> FetchRequest {
    FetchRequest {
        url: url.to_string(),
        headers: Vec::new(),
        via_proxy: None,
        budget: FetchBudget::for_geo(),
        timeout: GEO_TIMEOUT,
    }
}

/// Geo data outlives configs, and one resource updates at a time.
pub(crate) struct GeoUpdater {
    pub store: Arc<GeoStore>,
    pub urls: ArcSwap<GeoUrls>,
    claims: Mutex<HashSet<&'static str>>,
    home: Mutex<Option<Arc<HomeDir>>>,
    events: Arc<dyn EventSink>,
    route: Arc<RouteCounters>,
    auto: Mutex<Option<(CancellationToken, u32)>>,
    /// Ends every update and the schedule; shutdown cancels it and init renews it, so
    /// none of them holds up shutdown or outlives the engine's task tracker.
    stop: Mutex<CancellationToken>,
}

/// One resource held for one update. Dropping it, when the update finishes or is
/// cancelled, gives the resource back.
pub(crate) struct Claim {
    updater: Arc<GeoUpdater>,
    file: GeoFile,
}

impl Drop for Claim {
    fn drop(&mut self) {
        lock(&self.updater.claims).remove(geo_kind_of(self.file));
    }
}

/// Opens Geo database files with a uniform read/mmap byte cap, optionally confined to `HomeDir`.
pub(crate) struct BoundedGeoOpener {
    home: Option<Arc<HomeDir>>,
    limit: u64,
}

impl BoundedGeoOpener {
    pub(crate) const fn direct() -> Self {
        BoundedGeoOpener {
            home: None,
            limit: DEFAULT_GEO_LIMIT,
        }
    }

    fn in_home(home: Arc<HomeDir>) -> Self {
        BoundedGeoOpener {
            home: Some(home),
            limit: DEFAULT_GEO_LIMIT,
        }
    }
}

impl GeoOpener for BoundedGeoOpener {
    fn open_file(&self, path: &std::path::Path) -> std::io::Result<std::fs::File> {
        match &self.home {
            Some(home) => home.open_caller(path),
            None => std::fs::File::open(path),
        }
    }

    fn open_bytes(
        &self,
        path: &std::path::Path,
    ) -> std::io::Result<Box<dyn AsRef<[u8]> + Send + Sync>> {
        let file = self.open_file(path)?;
        Ok(Box::new(
            concord_platform::mmap::MappedFile::from_file_bounded(&file, self.limit)?,
        ))
    }
}

impl GeoUpdater {
    pub fn new(
        store: Arc<GeoStore>,
        events: Arc<dyn EventSink>,
        route: Arc<RouteCounters>,
    ) -> Arc<Self> {
        Arc::new(GeoUpdater {
            store,
            urls: ArcSwap::from_pointee(GeoUrls::default()),
            claims: Mutex::new(HashSet::new()),
            home: Mutex::new(None),
            events,
            route,
            auto: Mutex::new(None),
            stop: Mutex::new(CancellationToken::new()),
        })
    }

    pub fn set_home(&self, home: Arc<HomeDir>) {
        self.store
            .set_opener(BoundedGeoOpener::in_home(home.clone()));
        {
            let mut slot = lock(&self.home);
            *slot = Some(home);
        }
    }

    pub fn claim(self: &Arc<Self>, file: GeoFile) -> Option<Claim> {
        lock(&self.claims).insert(geo_kind_of(file)).then(|| Claim {
            updater: self.clone(),
            file,
        })
    }

    fn report(&self, file: GeoFile, phase: ResourcePhase) {
        if self.events.enabled() {
            self.events.publish(CoreEvent::Resource(ResourceUpdate {
                kind: ResourceKind::Geo,
                name: Arc::from(geo_kind_of(file)),
                phase,
            }));
        }
    }

    /// The first download of a file a config needs: no events, no comparison.
    async fn reported(
        &self,
        file: GeoFile,
        work: impl Future<Output = Result<(), GeoUpdateError>>,
    ) -> Result<(), GeoUpdateError> {
        let fetch = Fetch::start(|phase| self.report(file, phase));
        let outcome = work.await;
        fetch.finish(match &outcome {
            Ok(()) => ResourcePhase::Updated,
            Err(err) => ResourcePhase::Failed(err.to_string()),
        });
        outcome
    }

    pub async fn fetch_missing(
        &self,
        file: GeoFile,
        urls: &GeoUrls,
        fetcher: &dyn Fetcher,
    ) -> Result<(), GeoUpdateError> {
        self.reported(file, self.download_missing(file, urls, fetcher))
            .await
    }

    async fn download_geo(
        &self,
        file: GeoFile,
        urls: &GeoUrls,
        what: String,
        fetcher: &dyn Fetcher,
    ) -> Result<(Arc<HomeDir>, concord_group::Spilled), GeoUpdateError> {
        let home = self.home()?;
        let spilled = download_spilled_ok(fetcher, geo_request(urls.url(file)), &home, home.root())
            .await
            .map_err(|source| GeoUpdateError::Download { what, source })?;
        Ok((home, spilled))
    }

    async fn download_and_store(
        &self,
        file: GeoFile,
        urls: &GeoUrls,
        fetcher: &dyn Fetcher,
    ) -> Result<(), GeoUpdateError> {
        let name = geo_file_name(file).to_string();
        let (home, spilled) = self.download_geo(file, urls, name, fetcher).await?;
        spilled
            .store(&home, self.store.path(file))
            .map_err(WriteError::from)?;
        Ok(())
    }

    async fn download_missing(
        &self,
        file: GeoFile,
        urls: &GeoUrls,
        fetcher: &dyn Fetcher,
    ) -> Result<(), GeoUpdateError> {
        tracing::info!("Can't find {}, start download", geo_file_name(file));
        self.download_and_store(file, urls, fetcher).await?;
        Ok(self.store.ensure(file)?)
    }

    /// Files the rules wait for instead of holding the apply, fetched once it has answered.
    pub fn fetch_deferred(
        self: &Arc<Self>,
        files: &[GeoFile],
        fetcher: Arc<dyn Fetcher>,
        stop: &CancellationToken,
        answered: &CancellationToken,
        tasks: &TaskTracker,
    ) {
        for &file in files {
            let updater = self.clone();
            let fetcher = fetcher.clone();
            let stop = stop.clone();
            let answered = answered.clone();
            tasks.spawn(async move {
                tokio::select! {
                    () = stop.cancelled() => {}
                    () = updater.fetch_until_loaded(file, &*fetcher, &answered) => {}
                }
            });
        }
    }

    async fn fetch_until_loaded(
        &self,
        file: GeoFile,
        fetcher: &dyn Fetcher,
        answered: &CancellationToken,
    ) {
        answered.cancelled().await;
        let mut failures = 0;
        while self.store.ensure(file).is_err() {
            let urls = self.urls.load_full();
            if let Err(err) = self.fetch_missing(file, &urls, fetcher).await {
                tracing::warn!("[GEO] {err}");
                sleep(provider_backoff(failures, GEO_RETRY_CAP)).await;
                failures = failures.saturating_add(1);
            }
        }
    }

    /// A file on disk that does not parse is replaced, as `geodata.InitGeoSite` does.
    pub async fn replace_invalid(
        &self,
        file: GeoFile,
        urls: &GeoUrls,
        fetcher: &dyn Fetcher,
    ) -> Result<(), GeoUpdateError> {
        self.reported(file, self.download_replacement(file, urls, fetcher))
            .await
    }

    async fn download_replacement(
        &self,
        file: GeoFile,
        urls: &GeoUrls,
        fetcher: &dyn Fetcher,
    ) -> Result<(), GeoUpdateError> {
        tracing::warn!("{} invalid, remove and download", geo_file_name(file));
        self.download_and_store(file, urls, fetcher).await?;
        Ok(self.store.reload(file)?)
    }

    fn home(&self) -> Result<Arc<HomeDir>, WriteError> {
        lock(&self.home).clone().ok_or(WriteError::NotInitialized)
    }

    pub fn spawn_update(
        self: &Arc<Self>,
        claim: Claim,
        fetcher: Arc<dyn Fetcher>,
        tasks: &TaskTracker,
    ) {
        let stop = lock(&self.stop).clone();
        let updater = self.clone();
        tasks.spawn(async move {
            tokio::select! {
                () = stop.cancelled() => {}
                () = updater.update(claim, &*fetcher) => {}
            }
        });
    }

    async fn update(&self, claim: Claim, fetcher: &dyn Fetcher) {
        let file = claim.file;
        let kind = geo_kind_of(file);
        let fetch = Fetch::start(|phase| self.report(file, phase));
        let outcome = self.update_inner(file, fetcher).await;
        drop(claim);
        match &outcome {
            Ok(Refresh::Updated) => {
                self.route.moved();
                let _ = tokio::task::spawn_blocking(concord_platform::release_free_memory).await;
            }
            Ok(Refresh::Unchanged) => {}
            Err(err) => tracing::error!("updateGeoData({kind}) error: {err}"),
        }
        fetch.finish(ResourcePhase::of(&outcome));
    }

    async fn update_inner(
        &self,
        file: GeoFile,
        fetcher: &dyn Fetcher,
    ) -> Result<Refresh, GeoUpdateError> {
        let label = geo_label(file);
        let path = self.store.path(file);
        let urls = self.urls.load_full();
        let (home, spilled) = self
            .download_geo(file, &urls, format!("{label} database file"), fetcher)
            .await?;
        let old = path.clone();
        let digest_home = home.clone();
        let existing =
            tokio::task::spawn_blocking(move || file_digest(&digest_home, &old, DEFAULT_GEO_LIMIT))
                .await?;
        let same = match existing {
            Ok(Some(digest)) => digest == spilled.sha256(),
            Ok(None) => false,
            Err(err) => {
                tracing::warn!("[GEO] existing {label} unreadable or over limit: {err}");
                false
            }
        };
        if same {
            let _ = tokio::task::spawn_blocking(move || home.touch(&path)).await;
            return Ok(Refresh::Unchanged);
        }
        let spilled = tokio::task::spawn_blocking(move || {
            if spilled.is_empty() {
                return Err(GeoUpdateError::NoData { label });
            }
            match file {
                GeoFile::GeoSite => {
                    let reader = spilled.reader().map_err(|err| GeoUpdateError::Invalid {
                        label,
                        source: Box::new(err),
                    })?;
                    GeoStore::validate_site_reader(reader, DEFAULT_GEO_LIMIT).map_err(|err| {
                        GeoUpdateError::Invalid {
                            label,
                            source: Box::new(err),
                        }
                    })?;
                }
                GeoFile::Mmdb | GeoFile::Asn => {
                    let bytes = spilled.bytes_bounded(DEFAULT_GEO_LIMIT).map_err(|err| {
                        let source: crate::error::BoxError =
                            match concord_common::budget::BudgetExceeded::from_io(&err) {
                                Some(exceeded) => Box::new(exceeded),
                                None => Box::new(err),
                            };
                        GeoUpdateError::Invalid { label, source }
                    })?;
                    GeoStore::validate_mmdb(file, bytes.as_ref()).map_err(|err| {
                        GeoUpdateError::Invalid {
                            label,
                            source: Box::new(err),
                        }
                    })?;
                }
            }
            Ok(spilled)
        })
        .await??;
        spilled
            .store(&home, &path)
            .map_err(|err| GeoUpdateError::Save {
                label,
                source: err.into(),
            })?;
        self.store.reload(file)?;
        Ok(Refresh::Updated)
    }

    pub fn sync_auto(
        self: &Arc<Self>,
        enabled: bool,
        hours: u32,
        fetcher: Arc<dyn Fetcher>,
        tasks: &TaskTracker,
    ) {
        let mut auto = lock(&self.auto);
        if enabled && auto.as_ref().is_some_and(|(_, current)| *current == hours) {
            return;
        }
        if let Some((stop, _)) = auto.take() {
            stop.cancel();
        }
        if !enabled {
            return;
        }
        if hours == 0 {
            tracing::info!("[GEO] Invalid update interval: {hours}");
            return;
        }
        let stop = lock(&self.stop).child_token();
        *auto = Some((stop.clone(), hours));
        let updater = self.clone();
        tasks.spawn(async move {
            tokio::select! {
                () = stop.cancelled() => {}
                () = updater.auto_loop(hours, fetcher) => {}
            }
        });
    }

    fn last_update(&self) -> Option<SystemTime> {
        [GeoFile::Mmdb, GeoFile::Asn, GeoFile::GeoSite]
            .into_iter()
            .find_map(|file| {
                std::fs::metadata(self.store.path(file))
                    .and_then(|meta| meta.modified())
                    .ok()
            })
    }

    async fn update_all(self: &Arc<Self>, fetcher: &dyn Fetcher) {
        tracing::info!("[GEO] Updating GEO database");
        for file in [GeoFile::Mmdb, GeoFile::Asn, GeoFile::GeoSite] {
            if self.store.in_use(file)
                && let Some(claim) = self.claim(file)
            {
                self.update(claim, fetcher).await;
            }
        }
    }

    /// mihomo gives up for good when the first update fails; this keeps its schedule.
    async fn auto_loop(self: &Arc<Self>, hours: u32, fetcher: Arc<dyn Fetcher>) {
        let interval = Duration::from_secs(u64::from(hours) * 3600);
        let Some(last) = self.last_update() else {
            tracing::info!("[GEO] Get GEO database update time error");
            return;
        };
        if last.elapsed().is_ok_and(|age| age > interval) {
            tracing::info!("[GEO] Database has not been updated for {hours}h, update now");
            self.update_all(&*fetcher).await;
        }
        loop {
            sleep(interval).await;
            self.update_all(&*fetcher).await;
        }
    }

    /// Ends the schedule and every update in flight; each gives its claim back.
    pub fn close(&self) {
        lock(&self.stop).cancel();
        lock(&self.auto).take();
    }

    pub fn reopen(&self) {
        let mut stop = lock(&self.stop);
        if stop.is_cancelled() {
            *stop = CancellationToken::new();
        }
    }
}

#[cfg(test)]
pub(crate) fn minimal_mmdb_bytes() -> Vec<u8> {
    fn ctrl(out: &mut Vec<u8>, kind: u8, size: usize) {
        let (ext, bits) = if kind > 7 { (kind - 7, 0) } else { (0, kind) };
        out.push((bits << 5) | (size as u8));
        if kind > 7 {
            out.push(ext);
        }
    }
    fn s(out: &mut Vec<u8>, text: &str) {
        ctrl(out, 2, text.len());
        out.extend_from_slice(text.as_bytes());
    }
    fn uint(out: &mut Vec<u8>, kind: u8, val: u64) {
        let bytes: Vec<u8> = val
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        ctrl(out, kind, bytes.len());
        out.extend_from_slice(&bytes);
    }

    // 1 node (6 bytes for 24-bit records pointing to node_count=1 = empty) + 16-byte separator.
    let mut out = vec![0, 0, 1, 0, 0, 1];
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
    ctrl(&mut out, 7, 9);
    s(&mut out, "binary_format_major_version");
    uint(&mut out, 5, 2);
    s(&mut out, "binary_format_minor_version");
    uint(&mut out, 5, 0);
    s(&mut out, "build_epoch");
    uint(&mut out, 9, 1);
    s(&mut out, "database_type");
    s(&mut out, "GeoLite2-Country");
    s(&mut out, "description");
    ctrl(&mut out, 7, 1);
    s(&mut out, "en");
    s(&mut out, "test");
    s(&mut out, "ip_version");
    uint(&mut out, 5, 4);
    s(&mut out, "languages");
    ctrl(&mut out, 11, 1);
    s(&mut out, "en");
    s(&mut out, "node_count");
    uint(&mut out, 6, 1);
    s(&mut out, "record_size");
    uint(&mut out, 5, 24);
    out
}

#[cfg(test)]
mod tests {
    use concord_common::NullSink;
    use concord_group::{FetchError, FetchHead};

    use super::*;

    struct Unanswered;

    #[async_trait::async_trait]
    impl Fetcher for Unanswered {
        async fn get_into(
            &self,
            _request: FetchRequest,
            _sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
        ) -> Result<FetchHead, FetchError> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn close_ends_the_schedule_and_an_update_in_flight_and_gives_the_claim_back() {
        let dir = tempfile::tempdir().unwrap();
        let sink: Arc<dyn EventSink> = Arc::new(NullSink);
        let geo = GeoUpdater::new(
            Arc::new(GeoStore::new(dir.path())),
            sink.clone(),
            Arc::new(RouteCounters::new(sink)),
        );
        geo.set_home(Arc::new(HomeDir::new(dir.path())));
        std::fs::write(geo.store.path(GeoFile::Mmdb), b"fresh").unwrap();
        let tasks = TaskTracker::new();
        let fetcher: Arc<dyn Fetcher> = Arc::new(Unanswered);
        geo.sync_auto(true, 1, fetcher.clone(), &tasks);
        let claim = geo.claim(GeoFile::Asn).unwrap();
        geo.spawn_update(claim, fetcher.clone(), &tasks);
        tokio::task::yield_now().await;
        assert_eq!(tasks.len(), 2);

        geo.close();
        tasks.close();
        tokio::time::timeout(Duration::from_secs(5), tasks.wait())
            .await
            .expect("the schedule or the update outlived close");
        assert!(geo.claim(GeoFile::Asn).is_some());

        tasks.reopen();
        geo.reopen();
        geo.sync_auto(true, 1, fetcher, &tasks);
        tokio::task::yield_now().await;
        assert_eq!(tasks.len(), 1, "the schedule runs again after reopen");
        geo.close();
    }

    #[test]
    fn a_panicked_holder_leaves_the_home_and_the_claims_usable() {
        let dir = tempfile::tempdir().unwrap();
        let sink: Arc<dyn EventSink> = Arc::new(NullSink);
        let geo = GeoUpdater::new(
            Arc::new(GeoStore::new(dir.path())),
            sink.clone(),
            Arc::new(RouteCounters::new(sink)),
        );
        concord_test_support::poison(&geo.home);
        geo.set_home(Arc::new(HomeDir::new(dir.path())));
        geo.home()
            .unwrap()
            .write_atomic(geo.store.path(GeoFile::Mmdb), b"written")
            .unwrap();
        assert_eq!(
            std::fs::read(geo.store.path(GeoFile::Mmdb)).unwrap(),
            b"written"
        );

        concord_test_support::poison(&geo.claims);
        let held = geo.claim(GeoFile::Mmdb).unwrap();
        assert!(geo.claim(GeoFile::Mmdb).is_none());
        drop(held);
        assert!(geo.claim(GeoFile::Mmdb).is_some());
    }

    #[tokio::test]
    async fn unconfigured_geo_update_over_128_mib_preserves_old_file_emits_failed_and_cleans_temps()
    {
        use concord_common::budget::BudgetExceeded;
        use tokio::io::AsyncWriteExt as _;

        struct StreamRepeat(u64);

        #[async_trait::async_trait]
        impl Fetcher for StreamRepeat {
            async fn get_into(
                &self,
                _request: FetchRequest,
                sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
            ) -> Result<FetchHead, FetchError> {
                let chunk = vec![b'g'; 64 * 1024];
                let mut left = self.0;
                while left > 0 {
                    let take = usize::try_from(left.min(chunk.len() as u64)).unwrap();
                    sink.write_all(&chunk[..take])
                        .await
                        .map_err(FetchError::from_io)?;
                    left -= take as u64;
                }
                Ok(FetchHead {
                    status: 200,
                    headers: Vec::new(),
                })
            }
        }

        struct RecordingEvents(Mutex<Vec<ResourcePhase>>);
        impl EventSink for RecordingEvents {
            fn enabled(&self) -> bool {
                true
            }
            fn publish(&self, event: CoreEvent) {
                if let CoreEvent::Resource(update) = event {
                    lock(&self.0).push(update.phase);
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let events = Arc::new(RecordingEvents(Mutex::new(Vec::new())));
        let sink: Arc<dyn EventSink> = events.clone();
        let geo = GeoUpdater::new(
            Arc::new(GeoStore::new(dir.path())),
            sink.clone(),
            Arc::new(RouteCounters::new(sink)),
        );
        let home = Arc::new(HomeDir::new(dir.path()));
        geo.set_home(home.clone());
        let existing_path = geo.store.path(GeoFile::GeoSite);
        std::fs::write(&existing_path, b"kept-geosite").unwrap();

        let claim = geo.claim(GeoFile::GeoSite).unwrap();
        let fetcher = StreamRepeat(DEFAULT_GEO_LIMIT + 1);
        geo.update(claim, &fetcher).await;

        assert_eq!(std::fs::read(&existing_path).unwrap(), b"kept-geosite");
        let seen = lock(&events.0).clone();
        assert!(
            seen.iter().any(|p| matches!(p, ResourcePhase::Failed(msg) if msg.contains(&DEFAULT_GEO_LIMIT.to_string()))),
            "expected Failed event with 128 MiB limit, got {seen:?}"
        );
        let temps: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(temps.is_empty(), "leftover temps: {temps:?}");

        // file_digest also enforces DEFAULT_GEO_LIMIT on existing files.
        let huge = dir.path().join("huge.dat");
        let f = std::fs::File::create(&huge).unwrap();
        f.set_len(DEFAULT_GEO_LIMIT + 1).unwrap();
        drop(f);
        let digest_err = file_digest(&home, &huge, DEFAULT_GEO_LIMIT).unwrap_err();
        assert_eq!(
            BudgetExceeded::from_io(&digest_err).unwrap().limit,
            DEFAULT_GEO_LIMIT
        );

        // Descriptor-level digest enforcement bypassing metadata pre-check.
        let grown = dir.path().join("grown.dat");
        std::fs::write(&grown, vec![b'g'; 4096]).unwrap();
        let fd_err =
            crate::resources::fetch::digest_open_stream(std::fs::File::open(&grown).unwrap(), 1024)
                .unwrap_err();
        assert_eq!(BudgetExceeded::from_io(&fd_err).unwrap().limit, 1024);

        // Error::source() preserves BudgetExceeded on download and DatError on GeoSite validation.
        let dl_err = geo
            .update_inner(GeoFile::GeoSite, &fetcher)
            .await
            .unwrap_err();
        let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(&dl_err);
        let mut found_budget = None;
        while let Some(e) = cur {
            if let Some(b) = e.downcast_ref::<BudgetExceeded>() {
                found_budget = Some(*b);
                break;
            }
            cur = e.source();
        }
        assert_eq!(found_budget.map(|b| b.limit), Some(DEFAULT_GEO_LIMIT));

        struct BadSite;
        #[async_trait::async_trait]
        impl Fetcher for BadSite {
            async fn get_into(
                &self,
                _request: FetchRequest,
                sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
            ) -> Result<FetchHead, FetchError> {
                sink.write_all(b"not-geosite")
                    .await
                    .map_err(FetchError::from_io)?;
                Ok(FetchHead {
                    status: 200,
                    headers: Vec::new(),
                })
            }
        }
        let inv_err = geo
            .update_inner(GeoFile::GeoSite, &BadSite)
            .await
            .unwrap_err();
        let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(&inv_err);
        let mut saw_dat = false;
        while let Some(e) = cur {
            if e.downcast_ref::<concord_rules::geo::DatError>().is_some() {
                saw_dat = true;
                break;
            }
            cur = e.source();
        }
        assert!(
            saw_dat,
            "GeoUpdateError::Invalid lost DatError source: {inv_err}"
        );
    }
}
