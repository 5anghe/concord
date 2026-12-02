use std::collections::BTreeMap;
use std::error::Error as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use concord_common::{CoreEvent, EventSink, ResourceKind, ResourcePhase, Tasks};
use concord_config::MitmDef;
use concord_config::mitm::module::{InlineFile, ResourceDef, ResourceKind as ModResourceKind};
use concord_config::mitm::modules::{
    AppliedModule, MANAGED_DIR, ModuleProblem, RESOURCES_DIR, stored_name,
};
use concord_group::{FetchError, FetchErrorKind, FetchHead, FetchRequest, Fetcher};
use concord_mitm::{Mitm, MitmEnv, PrepareTarget};
use concord_net::LoopbackGuard;
use concord_tls::TrustStore;
use concord_tunnel::{ConnTable, Tunnel};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::super::index::{index_path, managed_path, managed_rel, marker_path, staging_dir};
use super::super::lease::DIR_LEASE_WAIT;
use super::*;
use crate::engine::events::OrderedEvents;
use crate::engine::mitm::DeviceClock;
use crate::error::ResourceError;

impl ResourceStore {
    pub(crate) fn open(handles: StoreHandles) -> Result<Arc<ResourceStore>, Failure> {
        Self::open_for_test(handles, DIR_LEASE_WAIT, OpenFaults::default())
    }

    pub(crate) fn open_for_test(
        handles: StoreHandles,
        lease_wait: Duration,
        faults: OpenFaults,
    ) -> Result<Arc<ResourceStore>, Failure> {
        let lease = Self::acquire_lease(&handles.home, lease_wait)?;
        Ok(Self::open_with_lease(handles, lease, faults))
    }

    pub(crate) fn has_active_gen(&self) -> bool {
        matches!(lock(&self.state).lifecycle, Lifecycle::Active(_))
    }

    pub(crate) fn is_closed_for_test(&self) -> bool {
        matches!(lock(&self.state).lifecycle, Lifecycle::Closed)
    }

    pub(crate) fn pin_count(&self, file: &str) -> usize {
        lock(&self.state).pins.get(file).copied().unwrap_or(0)
    }

    pub(crate) fn hold_pin_for_test(self: &Arc<Self>, file: String) -> Arc<SnapshotPin> {
        let mut state = lock(&self.state);
        self.pin_files_locked(&mut state, vec![file])
    }

    pub(crate) fn url_committed_seq(&self, url: &str) -> u64 {
        lock(&self.state)
            .url_committed_seq
            .get(url)
            .copied()
            .unwrap_or(0)
    }

    pub(crate) fn index_rev(&self) -> u64 {
        lock(&self.state).index_rev
    }
}

#[derive(Default)]
struct RecordingSink {
    events: Mutex<Vec<CoreEvent>>,
}

impl RecordingSink {
    fn module_phases(&self, module: &str) -> Vec<ResourcePhase> {
        lock(&self.events)
            .iter()
            .filter_map(|ev| match ev {
                CoreEvent::Resource(u)
                    if u.kind == ResourceKind::MitmModule && &*u.name == module =>
                {
                    Some(u.phase.clone())
                }
                _ => None,
            })
            .collect()
    }
}

impl EventSink for RecordingSink {
    fn enabled(&self) -> bool {
        true
    }

    fn publish(&self, event: CoreEvent) {
        lock(&self.events).push(event);
    }
}

const URL: &str = "https://cdn.test/s.js";
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Default)]
struct Answers {
    entries: Mutex<BTreeMap<String, (u16, Vec<u8>)>>,
    hang: AtomicBool,
    calls: AtomicUsize,
    gate: Mutex<
        std::collections::VecDeque<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
}

impl Answers {
    fn set(&self, url: &str, status: u16, body: &[u8]) {
        lock(&self.entries).insert(url.to_string(), (status, body.to_vec()));
    }
}

#[async_trait]
impl Fetcher for Answers {
    async fn get_into(
        &self,
        request: FetchRequest,
        sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
    ) -> Result<FetchHead, FetchError> {
        use tokio::io::AsyncWriteExt as _;

        self.calls.fetch_add(1, Ordering::SeqCst);
        let gate = lock(&self.gate).pop_front();
        if let Some((entered, release)) = gate {
            let _ = entered.send(());
            let _ = release.await;
        }
        if self.hang.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        let (status, body) = lock(&self.entries)
            .get(&request.url)
            .cloned()
            .ok_or_else(|| FetchError::new(FetchErrorKind::Connection, "refused"))?;
        sink.write_all(&body)
            .await
            .map_err(|err| FetchError::new(FetchErrorKind::Other, err.to_string()))?;
        Ok(FetchHead {
            status,
            headers: Vec::new(),
        })
    }
}

struct Rig {
    dir: tempfile::TempDir,
    answers: Arc<Answers>,
    sink: Arc<RecordingSink>,
    store: Arc<ResourceStore>,
    mitm: Arc<Mitm>,
    tracker: TaskTracker,
    tasks: Tasks,
}

impl Rig {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        Self::at(dir)
    }

    fn at(dir: tempfile::TempDir) -> Self {
        Self::try_at_opts(dir, Duration::from_secs(5), OpenFaults::default()).unwrap()
    }

    fn try_at_opts(
        dir: tempfile::TempDir,
        lease_wait: Duration,
        faults: OpenFaults,
    ) -> Result<Self, (tempfile::TempDir, Failure)> {
        let answers = Arc::new(Answers::default());
        let home = Arc::new(HomeDir::new(dir.path()));
        let tracker = TaskTracker::new();
        let tasks = Tasks::current(tracker.clone(), CancellationToken::new());
        let sink = Arc::new(RecordingSink::default());
        let events_sink: Arc<dyn EventSink> = sink.clone();
        let ordered = OrderedEvents::new(events_sink.clone(), tasks.clone());
        let table = ConnTable::new(events_sink.clone(), tasks.clone());
        let tunnel = Tunnel::new(table.clone(), LoopbackGuard::new(false), tasks.clone());
        let apply_gate = Arc::new(tokio::sync::Mutex::new(()));
        let handles = StoreHandles {
            home: home.clone(),
            fetcher: answers.clone(),
            events: ordered,
            table,
            io_tasks: tasks.clone(),
            apply_gate,
        };
        let store = match ResourceStore::open_for_test(handles, lease_wait, faults) {
            Ok(store) => store,
            Err(err) => return Err((dir, err)),
        };
        let env = MitmEnv {
            home,
            trust: TrustStore::from_parts(Vec::new(), &[], Vec::new()),
            dialer: tunnel.upstream_dialer(),
            clock: Arc::new(DeviceClock),
            runtime: None,
            events: events_sink,
            tasks: tasks.clone(),
            android: false,
        };
        let mitm = Arc::new(Mitm::new(env));
        Ok(Self {
            dir,
            answers,
            sink,
            store,
            mitm,
            tracker,
            tasks,
        })
    }

    async fn try_apply_modules(&self, modules: Vec<AppliedModule>) -> Result<(), Failure> {
        let section = MitmDef {
            enable: true,
            modules_listed: true,
            ..Default::default()
        };
        let _apply = self.store.apply_gate.lock().await;
        let staged = self
            .store
            .stage_profile_prepare(section.clone(), modules.clone(), &self.tasks)
            .await?;
        let trust = TrustStore::from_parts(Vec::new(), &[], Vec::new());
        let limits = concord_mitm::default_limits(false);
        let prepared = self
            .mitm
            .prepare(
                PrepareTarget::from_def(
                    staged.composed,
                    limits,
                    trust.clone(),
                    Arc::clone(&staged.pin),
                    staged.inline_files,
                ),
                &self.tasks,
            )
            .await
            .map_err(|err| Failure::core(err.to_string()))?;
        let applied = Arc::new(Applied {
            section: section.clone(),
            modules: modules.clone(),
            limits,
            trust,
            tasks: self.tasks.clone(),
        });
        let publish = self.store.publish_gate.lock_owned().await;
        let (publish, persisted) = self
            .store
            .persist_profile_candidate(
                section,
                modules,
                staged.candidate_rev,
                staged.adopted,
                publish,
            )
            .await?;
        let work = self.store.commit_profile_locked(
            &self.mitm,
            CommitInput {
                prepared,
                pin: staged.pin,
                candidate_rev: staged.candidate_rev,
                persisted,
                applied,
            },
            publish,
        );
        ResourceStore::finish_post_commit(work).await;
        Ok(())
    }

    async fn apply_modules(&self, modules: Vec<AppliedModule>) {
        self.try_apply_modules(modules).await.unwrap();
    }

    async fn wait_idle(&self) {
        self.tracker.close();
        tokio::time::timeout(TIMEOUT, self.tracker.wait())
            .await
            .expect("background store tasks settled");
        self.tracker.reopen();
    }

    async fn shutdown_into_dir(self) -> tempfile::TempDir {
        self.store.shutdown_async(&self.mitm).await;
        self.wait_idle().await;
        let Self {
            dir,
            store,
            mitm,
            tracker,
            tasks,
            ..
        } = self;
        drop(mitm);
        drop(store);
        drop(tasks);
        drop(tracker);
        dir
    }

    fn read_resource(&self, rel: &str) -> Vec<u8> {
        std::fs::read(self.dir.path().join(RESOURCES_DIR).join(rel)).unwrap()
    }

    fn resource_exists(&self, rel: &str) -> bool {
        self.dir.path().join(RESOURCES_DIR).join(rel).is_file()
    }
}

fn reading_named(name: &str, urls: &[&str], scripts: &[&str]) -> AppliedModule {
    let mut module = AppliedModule::default();
    module.spec.name = name.into();
    module.spec.enabled = true;
    module.def.resources = urls
        .iter()
        .map(|url| ResourceDef {
            url: url.to_string(),
            kind: ModResourceKind::Script,
            lines: vec![1],
        })
        .collect();
    module.def.inline_files = scripts
        .iter()
        .map(|content| InlineFile {
            file: stored_name("inline.js", content.as_bytes()),
            content: content.to_string(),
        })
        .collect();
    module
}

fn reading(urls: &[&str], scripts: &[&str]) -> AppliedModule {
    reading_named("m", urls, scripts)
}

fn adopting(url: &str, file: &str) -> AppliedModule {
    let mut module = reading(&[url], &[]);
    module.spec.adopt_resources = BTreeMap::from([(url.to_string(), file.to_string())]);
    module
}

#[tokio::test]
async fn fresh_home_opens_twice_read_write_and_unknown_or_unclaimed_opens_read_only() {
    // 1. Fresh home opens ReadWrite twice; creates marker and v2 index.
    let rig1 = Rig::new();
    assert_eq!(rig1.store.access(), StoreAccess::ReadWrite);
    assert!(rig1.dir.path().join(marker_path()).is_file());
    let v2: serde_json::Value =
        serde_json::from_slice(&std::fs::read(rig1.dir.path().join(index_path())).unwrap())
            .unwrap();
    assert_eq!(v2["version"], 2);
    assert!(v2.get("inline").is_none());
    let dir = rig1.shutdown_into_dir().await;

    let rig2 = Rig::at(dir);
    assert_eq!(rig2.store.access(), StoreAccess::ReadWrite);
    drop(rig2.shutdown_into_dir().await);

    // 2. Parent dir sync failure on fresh init -> ReadOnly("dir_sync_failed"); reopening with
    //    missing JSON and existing empty managed/ -> ReadOnly("index_missing_with_data").
    let dir = tempfile::tempdir().unwrap();
    let rig_fail = Rig::try_at_opts(
        dir,
        TIMEOUT,
        OpenFaults {
            fail_parent_dir_sync: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        rig_fail.store.access(),
        StoreAccess::ReadOnly("dir_sync_failed")
    );
    assert!(rig_fail.dir.path().join(MANAGED_DIR).is_dir());
    assert!(!rig_fail.dir.path().join(marker_path()).exists());
    let dir = rig_fail.shutdown_into_dir().await;
    let rig_retry = Rig::try_at_opts(dir, TIMEOUT, OpenFaults::default()).unwrap();
    assert_eq!(
        rig_retry.store.access(),
        StoreAccess::ReadOnly("index_missing_with_data"),
        "missing JSON with existing empty managed/ must open ReadOnly"
    );
    assert!(!rig_retry.dir.path().join(index_path()).exists());
    drop(rig_retry.shutdown_into_dir().await);

    // 2c. Missing JSON + valid regular .concord-managed marker + no legacy resources ->
    //     MUST open ReadOnly("index_missing_with_data"), without writing index or deleting staging.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(MANAGED_DIR)).unwrap();
    std::fs::write(dir.path().join(marker_path()), b"concord-mitm-managed-v1\n").unwrap();
    std::fs::create_dir_all(dir.path().join(staging_dir())).unwrap();
    std::fs::write(dir.path().join(staging_dir()).join("keep.tmp"), b"keep").unwrap();
    let rig_marker_only = Rig::at(dir);
    assert_eq!(
        rig_marker_only.store.access(),
        StoreAccess::ReadOnly("index_missing_with_data"),
        "missing JSON with valid .concord-managed marker and no legacy data must open ReadOnly"
    );
    assert!(!rig_marker_only.dir.path().join(index_path()).exists());
    assert!(
        rig_marker_only
            .dir
            .path()
            .join(staging_dir())
            .join("keep.tmp")
            .is_file(),
        "ReadOnly open must not wipe .staging/"
    );
    drop(rig_marker_only.shutdown_into_dir().await);

    // 2b. Valid v2 JSON + empty managed/ where marker IS written but managed/ dir sync fails:
    // second open with same fault STILL fails (must re-verify durability), third without fault succeeds.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(MANAGED_DIR)).unwrap();
    std::fs::write(dir.path().join(index_path()), br#"{"version":2,"urls":{}}"#).unwrap();
    let managed_fault = OpenFaults {
        fail_managed_dir_sync: true,
        ..Default::default()
    };
    let rig_m1 = Rig::try_at_opts(dir, TIMEOUT, managed_fault).unwrap();
    assert_eq!(
        rig_m1.store.access(),
        StoreAccess::ReadOnly("dir_sync_failed")
    );
    assert!(
        rig_m1.dir.path().join(marker_path()).is_file(),
        "marker was written before managed/ sync failed"
    );
    let dir = rig_m1.shutdown_into_dir().await;
    let rig_m2 = Rig::try_at_opts(dir, TIMEOUT, managed_fault).unwrap();
    assert_eq!(
        rig_m2.store.access(),
        StoreAccess::ReadOnly("dir_sync_failed"),
        "reopen with visible marker must still re-verify managed/ durability"
    );
    let dir = rig_m2.shutdown_into_dir().await;
    let rig_m3 = Rig::try_at_opts(dir, TIMEOUT, OpenFaults::default()).unwrap();
    assert_eq!(rig_m3.store.access(), StoreAccess::ReadWrite);
    drop(rig_m3.shutdown_into_dir().await);

    // 3. Index missing with existing managed/ file -> ReadOnly, rejects at first admission with
    //    ZERO staging files and ZERO HTTP calls, preserves file.
    let dir = tempfile::tempdir().unwrap();
    let keep_name = stored_name(URL, b"keep-me");
    std::fs::create_dir_all(dir.path().join(MANAGED_DIR)).unwrap();
    std::fs::write(dir.path().join(managed_path(&keep_name)), b"keep-me").unwrap();
    let rig = Rig::at(dir);
    assert_eq!(
        rig.store.access(),
        StoreAccess::ReadOnly("index_missing_with_data")
    );
    rig.answers.set(URL, 200, b"overwrite");
    rig.apply_modules(vec![reading(&[URL], &[])]).await;
    rig.wait_idle().await;
    assert_eq!(
        rig.answers.calls.load(Ordering::SeqCst),
        0,
        "ReadOnly store must reject before any HTTP request"
    );
    assert!(
        !rig.dir.path().join(staging_dir()).exists(),
        "ReadOnly store must not create .staging/"
    );
    assert!(rig.dir.path().join(managed_path(&keep_name)).is_file());
    assert!(!rig.dir.path().join(index_path()).exists());
    assert!(
        rig.sink
            .module_phases("m")
            .iter()
            .any(|p| matches!(p, ResourcePhase::Failed(_))),
        "ReadOnly store must report Failed on first admission"
    );
    drop(rig.shutdown_into_dir().await);

    // 4. Index missing with legacy file -> ReadOnly, preserves legacy file.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(RESOURCES_DIR)).unwrap();
    std::fs::write(dir.path().join(RESOURCES_DIR).join("old.js"), b"legacy").unwrap();
    let rig = Rig::at(dir);
    assert_eq!(
        rig.store.access(),
        StoreAccess::ReadOnly("index_missing_with_data")
    );
    assert!(rig.dir.path().join(RESOURCES_DIR).join("old.js").is_file());
    drop(rig.shutdown_into_dir().await);

    // 5. Corrupt JSON -> ReadOnly, preserves corrupt file and managed/ files.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(MANAGED_DIR)).unwrap();
    std::fs::write(dir.path().join(index_path()), b"{not valid json").unwrap();
    std::fs::write(dir.path().join(managed_path(&keep_name)), b"keep-me").unwrap();
    let rig = Rig::at(dir);
    assert_eq!(rig.store.access(), StoreAccess::ReadOnly("index_corrupt"));
    assert_eq!(
        std::fs::read(rig.dir.path().join(index_path())).unwrap(),
        b"{not valid json"
    );
    assert!(rig.dir.path().join(managed_path(&keep_name)).is_file());
    drop(rig.shutdown_into_dir().await);

    // 6. Unreadable index (directory at index path) -> ReadOnly("index_unreadable").
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(index_path())).unwrap();
    let rig = Rig::at(dir);
    assert_eq!(
        rig.store.access(),
        StoreAccess::ReadOnly("index_unreadable")
    );
    drop(rig.shutdown_into_dir().await);

    // 7. Non-empty managed/ without .concord-managed marker (even with valid v2 index) -> ReadOnly.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(MANAGED_DIR)).unwrap();
    std::fs::write(dir.path().join(managed_path(&keep_name)), b"unclaimed").unwrap();
    std::fs::write(dir.path().join(index_path()), br#"{"version":2,"urls":{}}"#).unwrap();
    let rig = Rig::at(dir);
    assert_eq!(
        rig.store.access(),
        StoreAccess::ReadOnly("unclaimed_managed_dir")
    );
    assert!(rig.dir.path().join(managed_path(&keep_name)).is_file());
    drop(rig.shutdown_into_dir().await);
}

#[tokio::test]
async fn copy_only_v1_migration_preserves_legacy_files_and_inline_stays_in_memory() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(RESOURCES_DIR)).unwrap();
    std::fs::write(dir.path().join(RESOURCES_DIR).join("legacy.js"), b"v1-body").unwrap();
    std::fs::write(
        dir.path().join(index_path()),
        r#"{
            "urls": {
                "https://legacy.test/a.js": {"file": "legacy.js"},
                "https://evil.test/b.js": {"file": "../escape.js"}
            },
            "inline": ["old-inline.js"]
        }"#,
    )
    .unwrap();

    let rig = Rig::at(dir);
    assert_eq!(rig.store.access(), StoreAccess::ReadWrite);
    let expected = stored_name("https://legacy.test/a.js", b"v1-body");
    assert_eq!(
        rig.store.stored("https://legacy.test/a.js").as_deref(),
        Some(managed_rel(&expected).as_str())
    );
    assert_eq!(rig.store.stored("https://evil.test/b.js"), None);
    assert_eq!(rig.read_resource(&managed_rel(&expected)), b"v1-body");
    // Copy-only migration NEVER deletes legacy files in mitm/resources/.
    assert_eq!(
        std::fs::read(rig.dir.path().join(RESOURCES_DIR).join("legacy.js")).unwrap(),
        b"v1-body"
    );
    let v2: serde_json::Value =
        serde_json::from_slice(&std::fs::read(rig.dir.path().join(index_path())).unwrap()).unwrap();
    assert_eq!(v2["version"], 2);
    assert!(v2.get("inline").is_none());

    // Inline scripts stay in candidate memory only and are never written to disk.
    let mod_inline = reading(&[], &["$done({ inline: true });"]);
    let inline_name = mod_inline.def.inline_files[0].file.clone();
    rig.apply_modules(vec![mod_inline]).await;
    rig.wait_idle().await;
    assert!(!rig.resource_exists(&inline_name));
    assert!(!rig.resource_exists(&managed_rel(&inline_name)));
    drop(rig.shutdown_into_dir().await);
}

#[tokio::test(flavor = "current_thread")]
async fn fetched_file_persists_replacement_unlinks_after_index_unsynced_and_pin_drop_no_sweep() {
    let caller_tid = std::thread::current().id();
    let staging_tids = Arc::new(Mutex::new(Vec::<std::thread::ThreadId>::new()));

    let rig = Rig::new();
    *lock(&rig.store.hooks.on_staging_create) = Some({
        let staging_tids = Arc::clone(&staging_tids);
        Arc::new(move |tid| lock(&staging_tids).push(tid))
    });
    assert_eq!(
        rig.store.state_of_for_module("m", URL),
        (None, ResourceState::Missing, None)
    );

    rig.answers.set(URL, 200, b"one");
    rig.apply_modules(vec![reading(&[URL], &[])]).await;
    rig.wait_idle().await;

    let first_bare = stored_name(URL, b"one");
    let first_rel = managed_rel(&first_bare);
    assert_eq!(rig.store.stored(URL).as_deref(), Some(first_rel.as_str()));
    assert_eq!(rig.read_resource(&first_rel), b"one");
    assert_eq!(
        rig.store.state_of_for_module("m", URL),
        (Some(first_rel.clone()), ResourceState::Ok, None)
    );
    // Staging file creation must run on a blocking thread != async caller thread.
    let tids = lock(&staging_tids).clone();
    assert!(!tids.is_empty());
    assert!(tids.iter().all(|tid| *tid != caller_tid));

    // Pause before index persist during replacement; old file must stay on disk until new index persists.
    let (paused_tx, paused_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    *lock(&rig.store.hooks.pause_in_publish_before_index) = Some((paused_tx, resume_rx));

    // Hold an external SnapshotPin on `first_bare` to verify pin drop does NOT trigger sweep!
    let external_pin = {
        let mut state = lock(&rig.store.state);
        rig.store
            .pin_files_locked(&mut state, vec![first_bare.clone()])
    };
    assert!(rig.store.pin_count(&first_bare) >= 1);

    rig.answers.set(URL, 200, b"two");
    let (generation, applied) = rig.store.applied().unwrap();
    rig.store
        .fill(rig.mitm.clone(), generation, applied, Refetch::All);

    assert!(
        tokio::task::spawn_blocking(move || paused_rx.recv_timeout(TIMEOUT).is_ok())
            .await
            .unwrap(),
        "publish paused before index replace_atomic"
    );
    let second_bare = stored_name(URL, b"two");
    let second_rel = managed_rel(&second_bare);
    assert_ne!(second_bare, first_bare);
    assert_eq!(rig.read_resource(&second_rel), b"two");
    assert!(
        rig.resource_exists(&first_rel),
        "old file must stay on disk until new index persists"
    );

    let _ = resume_tx.send(());
    rig.wait_idle().await;
    assert_eq!(rig.store.stored(URL).as_deref(), Some(second_rel.as_str()));
    assert!(
        rig.resource_exists(&first_rel),
        "external SnapshotPin must protect old file during post-persist sweep"
    );

    // Dropping the last real SnapshotPin (via production MitmEngine commit replacement as well as
    // an external pin holder) must run outside store.state and must NOT trigger filesystem sweep.
    let (pin_done_tx, pin_done_rx) = tokio::sync::oneshot::channel();
    let pin_done_tx = Mutex::new(Some(pin_done_tx));
    let store_weak = Arc::downgrade(&rig.store);
    let target_name = first_bare.clone();
    *lock(&rig.store.hooks.on_last_pin_drop) = Some(Arc::new(move |files| {
        if files.iter().any(|f| f == &target_name)
            && let Some(store) = store_weak.upgrade()
            && store.pin_count(&target_name) == 0
            && let Some(tx) = lock(&pin_done_tx).take()
        {
            let _ = tx.send(());
        }
    }));
    drop(external_pin);
    tokio::time::timeout(TIMEOUT, pin_done_rx)
        .await
        .expect("on_last_pin_drop re-entered store.pin_count() cleanly")
        .unwrap();
    assert_eq!(rig.store.pin_count(&first_bare), 0);
    assert!(
        rig.resource_exists(&first_rel),
        "dropping last SnapshotPin must NOT trigger filesystem sweep"
    );

    // Also prove production retired MitmEngine last-pin drop on commit runs outside store.state.
    let (prod_pin_tx, prod_pin_rx) = tokio::sync::oneshot::channel();
    let prod_pin_tx = Mutex::new(Some(prod_pin_tx));
    let store_weak = Arc::downgrade(&rig.store);
    let prod_target = second_bare.clone();
    *lock(&rig.store.hooks.on_last_pin_drop) = Some(Arc::new(move |files| {
        if files.iter().any(|f| f == &prod_target)
            && let Some(store) = store_weak.upgrade()
            && store.pin_count(&prod_target) == 0
            && let Some(tx) = lock(&prod_pin_tx).take()
        {
            let _ = tx.send(());
        }
    }));
    let mut script_mod = AppliedModule::default();
    script_mod.spec.name = "m".into();
    script_mod.spec.enabled = true;
    script_mod.text = format!("[Script]\nS = type=generic, script-path={URL}\n");
    let empty_map = BTreeMap::new();
    let env = concord_config::mitm::module::Environment::current("en".into());
    script_mod.def = concord_config::mitm::module::read_module(
        &script_mod.text,
        &concord_config::mitm::module::ModuleInput {
            arguments: &empty_map,
            attachments: &empty_map,
            environment: &env,
        },
    );
    rig.apply_modules(vec![script_mod]).await;
    rig.wait_idle().await;
    assert!(
        rig.store.pin_count(&second_bare) >= 1,
        "composed script module must pin second_bare inside active MitmEngine"
    );
    rig.apply_modules(vec![reading(&[], &["$done({});"])]).await;
    tokio::time::timeout(TIMEOUT, prod_pin_rx)
        .await
        .expect("production retired MitmEngine pin drop must run outside store.state")
        .unwrap();
    rig.wait_idle().await;
    // Restore URL module with `two` for the NC6 index-persist fault check below.
    rig.answers.set(URL, 200, b"two");
    rig.apply_modules(vec![reading(&[URL], &[])]).await;
    rig.wait_idle().await;
    *lock(&rig.store.hooks.on_last_pin_drop) = None;

    // Simulate post-rename index dir sync failure (`ReplaceError::Unsynced`):
    // new file `three` must remain in `managed/`, memory index keeps `two`, module gets `Failed`.
    rig.store
        .hooks
        .fail_index_dir_sync_once
        .store(true, Ordering::SeqCst);
    rig.answers.set(URL, 200, b"three");
    let (generation, applied) = rig.store.applied().unwrap();
    rig.store
        .fill(rig.mitm.clone(), generation, applied, Refetch::All);
    rig.wait_idle().await;

    let third_bare = stored_name(URL, b"three");
    let third_rel = managed_rel(&third_bare);
    assert!(
        rig.resource_exists(&third_rel),
        "uncertain index persist must NEVER delete renamed new file"
    );
    assert_eq!(
        rig.store.stored(URL).as_deref(),
        Some(second_rel.as_str()),
        "memory index must retain old version on uncertain index persist"
    );
    assert!(
        matches!(
            rig.sink.module_phases("m").last(),
            Some(ResourcePhase::Failed(_))
        ),
        "module must receive Failed on uncertain index persist: {:?}",
        rig.sink.module_phases("m")
    );

    // Clean reopen sweeps unreferenced & unpinned `first_bare` (and sees `third_bare` from disk).
    let dir = rig.shutdown_into_dir().await;
    let reopened = Rig::at(dir);
    assert!(!reopened.resource_exists(&first_rel));
    assert_eq!(
        reopened.store.stored(URL).as_deref(),
        Some(third_rel.as_str())
    );
    drop(reopened.shutdown_into_dir().await);
}

#[tokio::test]
async fn shutdown_vs_active_publish_revokes_before_rename_and_waits_after_rename() {
    // Case (a): shutdown while publish paused BEFORE rename -> revocation wins, staging cleaned,
    // no new file in managed/.
    {
        let rig = Rig::new();
        rig.answers.set(URL, 200, b"before-rename");
        let (p_tx, p_rx) = std::sync::mpsc::channel();
        let (r_tx, r_rx) = std::sync::mpsc::channel();
        *lock(&rig.store.hooks.pause_in_publish_before_rename) = Some((p_tx, r_rx));

        rig.apply_modules(vec![reading(&[URL], &[])]).await;
        assert!(
            tokio::task::spawn_blocking(move || p_rx.recv_timeout(TIMEOUT).is_ok())
                .await
                .unwrap()
        );

        let store = Arc::clone(&rig.store);
        let mitm = Arc::clone(&rig.mitm);
        let sd = tokio::spawn(async move {
            store.shutdown_async(&mitm).await;
        });
        // Wait until shutdown has cancelled gen_cancel before releasing the publish hook.
        tokio::time::timeout(TIMEOUT, async {
            while rig.store.is_active_gen(1) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("shutdown cancelled gen_cancel");

        let _ = r_tx.send(());
        tokio::time::timeout(TIMEOUT, sd).await.unwrap().unwrap();
        rig.wait_idle().await;

        let target_rel = managed_rel(&stored_name(URL, b"before-rename"));
        assert!(!rig.resource_exists(&target_rel));
        assert_eq!(rig.store.stored(URL), None);
        let staging = rig.dir.path().join(staging_dir());
        let left = std::fs::read_dir(&staging)
            .map(|it| it.count())
            .unwrap_or(0);
        assert_eq!(left, 0, "private staging file must be cleaned on abort");
        drop(rig.shutdown_into_dir().await);
    }

    // Case (b): shutdown while publish paused AFTER rename and BEFORE index write ->
    // shutdown waits on publish_gate until commit succeeds & records, then closes.
    {
        let rig = Rig::new();
        rig.answers.set(URL, 200, b"after-rename");
        let (p_tx, p_rx) = std::sync::mpsc::channel();
        let (r_tx, r_rx) = std::sync::mpsc::channel();
        *lock(&rig.store.hooks.pause_in_publish_before_index) = Some((p_tx, r_rx));

        rig.apply_modules(vec![reading(&[URL], &[])]).await;
        assert!(
            tokio::task::spawn_blocking(move || p_rx.recv_timeout(TIMEOUT).is_ok())
                .await
                .unwrap()
        );

        let store = Arc::clone(&rig.store);
        let mitm = Arc::clone(&rig.mitm);
        let sd = tokio::spawn(async move {
            store.shutdown_async(&mitm).await;
        });
        tokio::time::timeout(TIMEOUT, async {
            while rig.store.is_active_gen(1) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("shutdown cancelled gen_cancel");
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !sd.is_finished(),
            "shutdown must wait on publish_gate until admitted post-rename commit finishes"
        );

        let _ = r_tx.send(());
        tokio::time::timeout(TIMEOUT, sd).await.unwrap().unwrap();
        rig.wait_idle().await;

        let target_rel = managed_rel(&stored_name(URL, b"after-rename"));
        assert!(rig.resource_exists(&target_rel));
        assert_eq!(rig.store.stored(URL).as_deref(), Some(target_rel.as_str()));
        let dir = rig.shutdown_into_dir().await;
        let reopened = Rig::at(dir);
        assert_eq!(
            reopened.store.stored(URL).as_deref(),
            Some(target_rel.as_str())
        );
        drop(reopened.shutdown_into_dir().await);
    }
}

#[tokio::test]
async fn reopen_succeeds_after_shutdown_and_waits_for_external_pin_lease() {
    let rig = Rig::new();
    rig.answers.set(URL, 200, b"pinned-body");
    rig.apply_modules(vec![reading(&[URL], &[])]).await;
    rig.wait_idle().await;
    let bare = stored_name(URL, b"pinned-body");
    let external_pin = {
        let mut state = lock(&rig.store.state);
        rig.store.pin_files_locked(&mut state, vec![bare])
    };

    let dir = rig.shutdown_into_dir().await;
    // External SnapshotPin still holds DirLease -> reopen with short timeout fails.
    let (dir, err) = match Rig::try_at_opts(dir, Duration::from_millis(80), OpenFaults::default()) {
        Ok(_) => panic!("reopen must fail while external SnapshotPin holds DirLease"),
        Err(pair) => pair,
    };
    assert!(
        err.to_string().contains("lease") || err.to_string().contains("busy"),
        "unexpected lease error: {err}"
    );

    // Once external pin drops, DirLease releases and reopen succeeds immediately.
    drop(external_pin);
    let reopened = Rig::try_at_opts(dir, Duration::from_secs(2), OpenFaults::default()).unwrap();
    assert_eq!(reopened.store.access(), StoreAccess::ReadWrite);
    drop(reopened.shutdown_into_dir().await);
}

#[tokio::test]
async fn per_module_single_refresh_isolates_fetching_view_and_supersedes_old_refresh() {
    let rig = Rig::new();
    rig.answers.set(URL, 200, b"v1");
    let m = reading_named("M", &[URL], &[]);
    let n = reading_named("N", &[URL], &[]);
    rig.apply_modules(vec![m, n]).await;
    rig.wait_idle().await;

    // Gate 1 for first refresh of M, Gate 2 for second refresh of M.
    let (g1_in, g1_in_rx) = tokio::sync::oneshot::channel();
    let (_g1_rel, g1_rel_rx) = tokio::sync::oneshot::channel();
    let (g2_in, g2_in_rx) = tokio::sync::oneshot::channel();
    let (g2_rel, g2_rel_rx) = tokio::sync::oneshot::channel();
    lock(&rig.answers.gate).push_back((g1_in, g1_rel_rx));
    lock(&rig.answers.gate).push_back((g2_in, g2_rel_rx));

    rig.answers.set(URL, 200, b"v2");
    let (generation, applied) = rig.store.applied().unwrap();
    rig.store.fill(
        rig.mitm.clone(),
        generation,
        applied.clone(),
        Refetch::Module("M".into()),
    );
    tokio::time::timeout(TIMEOUT, g1_in_rx)
        .await
        .unwrap()
        .unwrap();

    // Only M reports Fetching; N sharing the same URL must NOT report Fetching.
    assert_eq!(
        rig.store.state_of_for_module("M", URL).1,
        ResourceState::Fetching
    );
    assert_eq!(rig.store.state_of_for_module("N", URL).1, ResourceState::Ok);

    // Start a second refresh on M: cancels the first and keeps M in Fetching without old refresh
    // wiping the new refresh's view.
    rig.store.fill(
        rig.mitm.clone(),
        generation,
        applied,
        Refetch::Module("M".into()),
    );
    tokio::time::timeout(TIMEOUT, g2_in_rx)
        .await
        .unwrap()
        .unwrap();
    tokio::task::yield_now().await;
    assert_eq!(
        rig.store.state_of_for_module("M", URL).1,
        ResourceState::Fetching,
        "cancelled first refresh must not wipe second refresh's Fetching view"
    );
    assert_eq!(rig.store.state_of_for_module("N", URL).1, ResourceState::Ok);

    let _ = g2_rel.send(());
    rig.wait_idle().await;
    assert_eq!(rig.store.state_of_for_module("M", URL).1, ResourceState::Ok);
    assert_eq!(
        rig.store.stored(URL).as_deref(),
        Some(managed_rel(&stored_name(URL, b"v2")).as_str())
    );
    drop(rig.shutdown_into_dir().await);
}

#[tokio::test]
async fn failed_fetch_preserves_source_chain_and_keeps_existing_file_in_force() {
    let rig = Rig::new();
    rig.apply_modules(vec![reading(&[URL], &[])]).await;
    rig.wait_idle().await;
    let (stored, state, err) = rig.store.state_of_for_module("m", URL);
    assert_eq!(stored, None);
    assert_eq!(state, ResourceState::Failed);
    let failure = err.unwrap();
    assert_eq!(failure.reason, FailureReason::Connection);
    let src_res = failure
        .source()
        .expect("FetchFailure must preserve ResourceError as source");
    assert!(
        src_res.is::<ResourceError>(),
        "source must be ResourceError"
    );
    let src_fetch = src_res
        .source()
        .expect("ResourceError::Fetch must preserve FetchError as source");
    assert!(
        src_fetch.is::<FetchError>(),
        "inner source must be FetchError"
    );

    rig.answers.set(URL, 200, b"one");
    let (generation, applied) = rig.store.applied().unwrap();
    rig.store
        .fill(rig.mitm.clone(), generation, applied, Refetch::All);
    rig.wait_idle().await;
    let kept = managed_rel(&stored_name(URL, b"one"));
    assert_eq!(rig.store.stored(URL), Some(kept.clone()));

    rig.answers.set(URL, 404, b"");
    let (generation, applied) = rig.store.applied().unwrap();
    rig.store
        .fill(rig.mitm.clone(), generation, applied, Refetch::All);
    rig.wait_idle().await;
    let (stored, state, err) = rig.store.state_of_for_module("m", URL);
    assert_eq!(stored, Some(kept));
    assert_eq!(state, ResourceState::Failed);
    let failure = err.unwrap();
    assert_eq!(
        (failure.reason, failure.status),
        (FailureReason::Http, Some(404))
    );
    assert!(
        failure
            .source()
            .is_some_and(|src| src.is::<ResourceError>())
    );
    drop(rig.shutdown_into_dir().await);
}

#[tokio::test]
async fn adopt_copies_valid_legacy_file_ignores_traversal_and_broken_module_blocks_collect() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(RESOURCES_DIR)).unwrap();
    std::fs::write(dir.path().join(RESOURCES_DIR).join("host.js"), b"x").unwrap();
    // Write empty valid v2 index so opening with legacy host.js is ReadWrite (not index_missing_with_data).
    std::fs::write(dir.path().join(index_path()), br#"{"version":2,"urls":{}}"#).unwrap();
    let rig = Rig::at(dir);
    assert_eq!(rig.store.access(), StoreAccess::ReadWrite);

    rig.apply_modules(vec![adopting(URL, "../host.js")]).await;
    rig.wait_idle().await;
    assert_eq!(rig.store.stored(URL), None);

    rig.apply_modules(vec![adopting(URL, "host.js")]).await;
    rig.wait_idle().await;
    let expected = managed_rel(&stored_name(URL, b"x"));
    assert_eq!(rig.store.stored(URL).as_deref(), Some(expected.as_str()));
    assert_eq!(rig.read_resource(&expected), b"x");
    assert_eq!(
        std::fs::read(rig.dir.path().join(RESOURCES_DIR).join("host.js")).unwrap(),
        b"x",
        "adopt must copy without deleting legacy host file"
    );

    // Broken module prevents collection of existing URLs.
    let broken = AppliedModule {
        problem: Some(ModuleProblem::Duplicate),
        ..AppliedModule::default()
    };
    rig.apply_modules(vec![broken]).await;
    rig.wait_idle().await;
    assert_eq!(rig.store.stored(URL).as_deref(), Some(expected.as_str()));
    drop(rig.shutdown_into_dir().await);
}

#[tokio::test]
async fn persist_faults_across_managed_sync_profile_index_v1_migration_and_v2_prune_keep_safe_state()
 {
    // 1. Download managed/ dir sync failure keeps renamed file & old memory index, no sweep, Failed.
    let rig = Rig::new();
    rig.answers.set(URL, 200, b"v1");
    rig.apply_modules(vec![reading(&[URL], &[])]).await;
    rig.wait_idle().await;
    let v1_rel = managed_rel(&stored_name(URL, b"v1"));
    assert_eq!(rig.store.stored(URL).as_deref(), Some(v1_rel.as_str()));

    let managed_fail_count = rig.sink.module_phases("m").len();
    rig.store
        .hooks
        .fail_managed_dir_sync_once
        .store(true, Ordering::SeqCst);
    rig.answers.set(URL, 200, b"v2-managed-sync");
    let (generation, applied) = rig.store.applied().unwrap();
    rig.store
        .fill(rig.mitm.clone(), generation, applied, Refetch::All);
    rig.wait_idle().await;
    let v2_rel = managed_rel(&stored_name(URL, b"v2-managed-sync"));
    assert!(
        rig.resource_exists(&v2_rel),
        "managed/ sync failure must keep newly renamed file"
    );
    assert!(
        rig.resource_exists(&v1_rel),
        "managed/ sync failure must not sweep old file"
    );
    assert_eq!(
        rig.store.stored(URL).as_deref(),
        Some(v1_rel.as_str()),
        "managed/ sync failure must keep old memory index"
    );
    let managed_phases = &rig.sink.module_phases("m")[managed_fail_count..];
    assert!(
        matches!(
            managed_phases,
            [ResourcePhase::Updating, ResourcePhase::Failed(_)]
        ),
        "managed/ sync failure must emit exact [Updating, Failed]: {managed_phases:?}"
    );

    // 1b. Download staging sync_all failure aborts as transaction failure: keeps old memory index,
    //     does NOT record entry.error or advance watermark, does NOT sweep, emits [Updating, Failed].
    let sync_fail_count = rig.sink.module_phases("m").len();
    let seq_before_sync = lock(&rig.store.state).url_committed_seq.clone();
    let rev_before_sync = lock(&rig.store.state).index_rev;
    rig.store
        .hooks
        .fail_staging_sync_once
        .store(true, Ordering::SeqCst);
    rig.answers.set(URL, 200, b"v3-staging-sync-fail");
    let (generation, applied) = rig.store.applied().unwrap();
    rig.store
        .fill(rig.mitm.clone(), generation, applied, Refetch::All);
    rig.wait_idle().await;
    assert_eq!(
        rig.store.stored(URL).as_deref(),
        Some(v1_rel.as_str()),
        "staging sync_all failure must preserve old memory index"
    );
    assert_eq!(
        rig.store.state_of_for_module("m", URL).1,
        ResourceState::Ok,
        "staging sync_all failure must NOT write URL error into memory index"
    );
    assert_eq!(
        lock(&rig.store.state).url_committed_seq,
        seq_before_sync,
        "staging sync_all failure must not advance URL watermark"
    );
    assert_eq!(
        lock(&rig.store.state).index_rev,
        rev_before_sync,
        "staging sync_all failure must not bump index_rev"
    );
    assert!(
        rig.resource_exists(&v1_rel) && rig.resource_exists(&v2_rel),
        "staging sync_all failure must not sweep managed/ files"
    );
    let sync_phases = &rig.sink.module_phases("m")[sync_fail_count..];
    assert!(
        matches!(
            sync_phases,
            [ResourcePhase::Updating, ResourcePhase::Failed(_)]
        ),
        "staging sync_all failure must emit exact [Updating, Failed]: {sync_phases:?}"
    );

    // 2a. Adopt copy failure returns Err (never warns-and-continues), keeping old index & rev.
    std::fs::write(rig.dir.path().join(RESOURCES_DIR).join("adopt2.js"), b"ad2").unwrap();
    let adopt_url = "https://cdn.test/adopt2.js";
    let rev_before_adopt = lock(&rig.store.state).index_rev;
    rig.store
        .hooks
        .fail_adopt_copy_once
        .store(true, Ordering::SeqCst);
    let err = rig
        .try_apply_modules(vec![adopting(adopt_url, "adopt2.js")])
        .await
        .expect_err("adopt copy failure must abort transaction with Err");
    assert!(
        err.to_string().contains("adopt"),
        "unexpected adopt copy error: {err}"
    );
    assert_eq!(rig.store.stored(adopt_url), None);
    assert_eq!(rig.store.stored(URL).as_deref(), Some(v1_rel.as_str()));
    assert_eq!(lock(&rig.store.state).index_rev, rev_before_adopt);

    // Missing adopt source file (NotFound) also returns Err.
    let err = rig
        .try_apply_modules(vec![adopting(adopt_url, "missing-adopt.js")])
        .await
        .expect_err("missing adopt source file must abort transaction with Err");
    assert!(err.to_string().contains("adopt"));
    assert_eq!(rig.store.stored(URL).as_deref(), Some(v1_rel.as_str()));

    // 2b. Profile adopt index persist failure returns Err and keeps old memory index & rev.
    rig.store
        .hooks
        .fail_index_dir_sync_once
        .store(true, Ordering::SeqCst);
    let err = rig
        .try_apply_modules(vec![adopting(adopt_url, "adopt2.js")])
        .await
        .expect_err("profile index persist failure must return Err");
    assert!(err.to_string().contains("persistence"));
    assert_eq!(
        rig.store.stored(adopt_url),
        None,
        "profile index persist failure must not expose unadmitted entry in memory index"
    );
    assert_eq!(
        rig.store.stored(URL).as_deref(),
        Some(v1_rel.as_str()),
        "profile index persist failure must preserve previous memory index"
    );
    assert_eq!(lock(&rig.store.state).index_rev, rev_before_adopt);
    drop(rig.shutdown_into_dir().await);

    // 3a. v1 migration copy failure (real stream_copy_to_managed error) preserves v1 index on disk
    //     and cleans up staging; retry succeeds.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(RESOURCES_DIR)).unwrap();
    let large_body = vec![b'L'; 300 * 1024];
    std::fs::write(
        dir.path().join(RESOURCES_DIR).join("large-v1.js"),
        &large_body,
    )
    .unwrap();
    let v1_json = r#"{"urls":{"https://legacy.test/large.js":{"file":"large-v1.js"}}}"#;
    std::fs::write(dir.path().join(index_path()), v1_json).unwrap();
    let rig_fail = Rig::try_at_opts(
        dir,
        TIMEOUT,
        OpenFaults {
            fail_migration_copy: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        rig_fail.store.access(),
        StoreAccess::ReadOnly("migration_copy_failed")
    );
    assert_eq!(
        std::fs::read_to_string(rig_fail.dir.path().join(index_path())).unwrap(),
        v1_json,
        "failed v1 migration copy must leave v1 index untouched for retry"
    );
    let staging_left = std::fs::read_dir(rig_fail.dir.path().join(staging_dir()))
        .map(|it| it.count())
        .unwrap_or(0);
    assert_eq!(
        staging_left, 0,
        "failed stream_copy_to_managed must unlink private staging file"
    );

    // 3b. v1 migration source NotFound ALSO preserves v1 index untouched for retry (never writes
    //     a degraded v2 index dropping the mapping).
    let dir = rig_fail.shutdown_into_dir().await;
    let v1_missing_path = dir.path().join(RESOURCES_DIR).join("large-v1.js");
    let v1_backup = dir.path().join("large-v1.js.bak");
    std::fs::rename(&v1_missing_path, &v1_backup).unwrap();
    let rig_missing = Rig::at(dir);
    assert_eq!(
        rig_missing.store.access(),
        StoreAccess::ReadOnly("migration_copy_failed"),
        "v1 migration NotFound must fail transaction and open ReadOnly"
    );
    assert_eq!(
        std::fs::read_to_string(rig_missing.dir.path().join(index_path())).unwrap(),
        v1_json,
        "v1 migration NotFound must preserve v1 index untouched on disk"
    );
    let dir = rig_missing.shutdown_into_dir().await;
    std::fs::rename(
        dir.path().join("large-v1.js.bak"),
        dir.path().join(RESOURCES_DIR).join("large-v1.js"),
    )
    .unwrap();
    let rig_ok = Rig::at(dir);
    assert_eq!(rig_ok.store.access(), StoreAccess::ReadWrite);
    let expected_large = managed_rel(&stored_name("https://legacy.test/large.js", &large_body));
    assert_eq!(
        rig_ok
            .store
            .stored("https://legacy.test/large.js")
            .as_deref(),
        Some(expected_large.as_str())
    );
    assert_eq!(
        rig_ok.read_resource(&expected_large).len(),
        large_body.len()
    );

    // 4. v2 prune persist failure opens ReadOnly, preserves valid entries in memory index,
    //    continues to reject invalid paths, and does not sweep managed/ files.
    let dir = rig_ok.shutdown_into_dir().await;
    let mut v2: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join(index_path())).unwrap()).unwrap();
    v2["urls"]["https://invalid.test/bad.js"] = serde_json::json!({ "file": "../bad.js" });
    std::fs::write(
        dir.path().join(index_path()),
        serde_json::to_vec(&v2).unwrap(),
    )
    .unwrap();
    let rig_prune_fail = Rig::try_at_opts(
        dir,
        TIMEOUT,
        OpenFaults {
            fail_prune_persist: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        rig_prune_fail.store.access(),
        StoreAccess::ReadOnly("prune_persist_failed")
    );
    assert_eq!(
        rig_prune_fail
            .store
            .stored("https://legacy.test/large.js")
            .as_deref(),
        Some(expected_large.as_str()),
        "ReadOnly store after prune persist failure must preserve valid v2 entries"
    );
    assert_eq!(
        rig_prune_fail.store.stored("https://invalid.test/bad.js"),
        None,
        "ReadOnly store after prune persist failure must continue to reject invalid paths"
    );
    assert!(rig_prune_fail.resource_exists(&expected_large));
    drop(rig_prune_fail.shutdown_into_dir().await);
}

#[cfg(unix)]
#[tokio::test]
async fn non_regular_marker_and_managed_symlinks_are_rejected_and_staging_is_private_0600() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    // 1. Symlink at .concord-managed must be rejected as unclaimed.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(MANAGED_DIR)).unwrap();
    std::fs::write(dir.path().join("fake-marker"), b"concord-mitm-managed-v1\n").unwrap();
    std::fs::write(dir.path().join(index_path()), br#"{"version":2,"urls":{}}"#).unwrap();
    symlink(
        dir.path().join("fake-marker"),
        dir.path().join(marker_path()),
    )
    .unwrap();
    let rig = Rig::at(dir);
    assert_eq!(
        rig.store.access(),
        StoreAccess::ReadOnly("unclaimed_managed_dir")
    );
    drop(rig.shutdown_into_dir().await);

    // 2. Symlink inside managed/ matching <64-hex>.js is NEVER unlinked by sweep;
    //    private staging file has Unix mode 0o600 while download is in flight.
    let rig = Rig::new();
    let outside = rig.dir.path().join("outside-target.js");
    std::fs::write(&outside, b"keep-outside").unwrap();
    let link_name = stored_name("https://unreferenced.test/link.js", b"link");
    let link_path = rig.dir.path().join(managed_path(&link_name));
    symlink(&outside, &link_path).unwrap();

    let (g_in, g_in_rx) = tokio::sync::oneshot::channel();
    let (g_rel, g_rel_rx) = tokio::sync::oneshot::channel();
    lock(&rig.answers.gate).push_back((g_in, g_rel_rx));
    rig.answers.set(URL, 200, b"staged-private");
    rig.apply_modules(vec![reading(&[URL], &[])]).await;
    tokio::time::timeout(TIMEOUT, g_in_rx)
        .await
        .unwrap()
        .unwrap();

    let staging_entries: Vec<_> = std::fs::read_dir(rig.dir.path().join(staging_dir()))
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(staging_entries.len(), 1);
    let mode = staging_entries[0].metadata().unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o600,
        "staging file must be created with private 0600 mode"
    );
    let _ = g_rel.send(());
    rig.wait_idle().await;

    assert!(
        std::fs::symlink_metadata(&link_path).is_ok(),
        "sweep must never unlink non-regular symlink entries in managed/"
    );
    assert_eq!(std::fs::read(&outside).unwrap(), b"keep-outside");
    drop(rig.shutdown_into_dir().await);
}

#[tokio::test]
async fn url_seq_allocated_at_download_start_and_module_replace_serializes_with_publish_gate() {
    let url1 = "https://cdn.test/u1.js";
    let url2 = "https://cdn.test/u2.js";
    let rig = Rig::new();
    let m = reading_named("M", &[url1, url2], &[]);
    let n = reading_named("N", &[url2], &[]);
    rig.answers.set(url1, 200, b"init1");
    rig.answers.set(url2, 200, b"init2");
    rig.apply_modules(vec![m, n]).await;
    rig.wait_idle().await;

    // Start M (which starts url1 first and blocks in gate 1).
    let (m_u1_in, m_u1_in_rx) = tokio::sync::oneshot::channel();
    let (m_u1_rel, m_u1_rel_rx) = tokio::sync::oneshot::channel();
    lock(&rig.answers.gate).push_back((m_u1_in, m_u1_rel_rx));
    let (generation, applied) = rig.store.applied().unwrap();
    rig.answers.set(url1, 200, b"m-u1");
    rig.answers.set(url2, 200, b"from-N");
    rig.store.fill(
        rig.mitm.clone(),
        generation,
        applied.clone(),
        Refetch::Module("M".into()),
    );
    tokio::time::timeout(TIMEOUT, m_u1_in_rx)
        .await
        .unwrap()
        .unwrap();

    // While M is still on url1, N starts and finishes url2 ("from-N").
    rig.store.fill(
        rig.mitm.clone(),
        generation,
        applied.clone(),
        Refetch::Module("N".into()),
    );
    let n_rel = managed_rel(&stored_name(url2, b"from-N"));
    tokio::time::timeout(TIMEOUT, async {
        while rig.store.stored(url2).as_deref() != Some(n_rel.as_str()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("N published url2 before M started url2");

    // Now update answer for url2 to "from-M" and release M's url1 so M starts url2 AFTER N.
    // Because fetch_seq is allocated at actual download start, M must win url2 over N.
    rig.answers.set(url2, 200, b"from-M");
    let _ = m_u1_rel.send(());
    rig.wait_idle().await;
    let m_rel = managed_rel(&stored_name(url2, b"from-M"));
    assert_eq!(
        rig.store.stored(url2).as_deref(),
        Some(m_rel.as_str()),
        "M started url2 after N and must receive a higher fetch_seq"
    );

    // Module replacement while old M is paused in publish_batch_blocking must wait on publish_gate
    // and never emit a stale terminal event after the replacement's Updating.
    let (p_tx, p_rx) = std::sync::mpsc::channel();
    let (r_tx, r_rx) = std::sync::mpsc::channel();
    *lock(&rig.store.hooks.pause_in_publish_before_rename) = Some((p_tx, r_rx));
    let phase_count_before = rig.sink.module_phases("M").len();
    rig.answers.set(url1, 200, b"old-m-u1");
    rig.store.fill(
        rig.mitm.clone(),
        generation,
        applied.clone(),
        Refetch::Module("M".into()),
    );
    assert!(
        tokio::task::spawn_blocking(move || p_rx.recv_timeout(TIMEOUT).is_ok())
            .await
            .unwrap()
    );
    assert_eq!(
        &rig.sink.module_phases("M")[phase_count_before..],
        &[ResourcePhase::Updating],
        "old M must have emitted Updating before entering publish_gate"
    );

    // Pause old M's recompose_and_install while starting a replacement M refresh: because
    // old M's Updated terminal event is enqueued INSIDE publish_gate before releasing the gate,
    // replacement M emits Updating while old M is still paused in recompose, giving exact 4-event
    // order [Updating, Updated, Updating, Updated].
    let (rec_in_tx, rec_in_rx) = tokio::sync::oneshot::channel();
    let (rec_rel_tx, rec_rel_rx) = tokio::sync::oneshot::channel();
    lock(&rig.store.hooks.after_refresh_prepare).push_back((rec_in_tx, rec_rel_rx));

    let (wait_tx, wait_rx) = tokio::sync::oneshot::channel();
    rig.store.publish_gate.set_on_wait_enter(wait_tx);
    rig.answers.set(url1, 200, b"new-m-u1");
    rig.store.fill(
        rig.mitm.clone(),
        generation,
        applied,
        Refetch::Module("M".into()),
    );
    // Wait for a real receipt proving replacement M's fill task entered publish_gate wait.
    tokio::time::timeout(TIMEOUT, wait_rx)
        .await
        .expect("replacement M fill task must enter publish_gate wait")
        .unwrap();
    assert_eq!(
        &rig.sink.module_phases("M")[phase_count_before..],
        &[ResourcePhase::Updating],
        "replacement M must not emit Updating while old M holds publish_gate"
    );

    let _ = r_tx.send(());
    tokio::time::timeout(TIMEOUT, rec_in_rx)
        .await
        .unwrap()
        .unwrap();
    // While old M is still paused in recompose_and_install (before releasing rec_rel_tx),
    // replacement M must acquire publish_gate and emit Updating strictly AFTER old M's Updated.
    tokio::time::timeout(TIMEOUT, async {
        while rig.sink.module_phases("M").len() < phase_count_before + 3 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("replacement M must emit Updating while old M is paused in recompose_and_install");
    assert_eq!(
        &rig.sink.module_phases("M")[phase_count_before..phase_count_before + 3],
        &[
            ResourcePhase::Updating,
            ResourcePhase::Updated,
            ResourcePhase::Updating,
        ],
        "old M's Updated must precede replacement M's Updating while old M is still in recompose"
    );

    let _ = rec_rel_tx.send(());
    rig.wait_idle().await;
    let tail = &rig.sink.module_phases("M")[phase_count_before..];
    assert_eq!(
        tail,
        &[
            ResourcePhase::Updating,
            ResourcePhase::Updated,
            ResourcePhase::Updating,
            ResourcePhase::Updated,
        ],
        "complete 4-event sequence must preserve in-gate terminal event order: {tail:?}"
    );
    assert_eq!(
        rig.store.stored(url1).as_deref(),
        Some(managed_rel(&stored_name(url1, b"new-m-u1")).as_str())
    );
    drop(rig.shutdown_into_dir().await);
}

#[tokio::test]
async fn stale_failed_download_after_newer_success_does_not_report_failed_or_overwrite_index() {
    let rig = Rig::new();
    let m = reading_named("M", &[URL], &[]);
    let n = reading_named("N", &[URL], &[]);
    rig.answers.set(URL, 200, b"initial");
    rig.apply_modules(vec![m, n]).await;
    rig.wait_idle().await;

    let (generation, applied) = rig.store.applied().unwrap();
    // Pause M's seq=1 failing download right after download, before publish_gate.
    let (m_in, m_in_rx) = tokio::sync::oneshot::channel();
    let (m_rel, m_rel_rx) = tokio::sync::oneshot::channel();
    *lock(&rig.store.hooks.after_download_before_publish) = Some((m_in, m_rel_rx));
    rig.answers.set(URL, 500, b"");
    let m_phases_before = rig.sink.module_phases("M").len();
    rig.store.fill(
        rig.mitm.clone(),
        generation,
        applied.clone(),
        Refetch::Module("M".into()),
    );
    tokio::time::timeout(TIMEOUT, m_in_rx)
        .await
        .unwrap()
        .unwrap();

    // Now N starts (higher fetch_seq), succeeds with 200 ("fresh-ok"), and commits first.
    let n_phases_before = rig.sink.module_phases("N").len();
    rig.answers.set(URL, 200, b"fresh-ok");
    rig.store.fill(
        rig.mitm.clone(),
        generation,
        applied,
        Refetch::Module("N".into()),
    );
    let fresh_rel = managed_rel(&stored_name(URL, b"fresh-ok"));
    tokio::time::timeout(TIMEOUT, async {
        while rig.store.stored(URL).as_deref() != Some(fresh_rel.as_str()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("N committed newer success");

    // Release M's stale seq=1 failure: must be discarded before any side effect, keeping index
    // clean and reporting Unchanged (NOT Failed).
    let _ = m_rel.send(());
    rig.wait_idle().await;
    assert_eq!(rig.store.stored(URL).as_deref(), Some(fresh_rel.as_str()));
    assert_eq!(rig.store.state_of_for_module("M", URL).1, ResourceState::Ok);
    assert_eq!(rig.store.state_of_for_module("M", URL).2, None);
    assert_eq!(
        &rig.sink.module_phases("N")[n_phases_before..],
        &[ResourcePhase::Updating, ResourcePhase::Updated]
    );
    assert_eq!(
        &rig.sink.module_phases("M")[m_phases_before..],
        &[ResourcePhase::Updating, ResourcePhase::Unchanged],
        "stale failure superseded by newer success must not emit Failed"
    );
    drop(rig.shutdown_into_dir().await);
}

#[tokio::test]
async fn stale_success_after_newer_failure_does_not_emit_failed_or_overwrite_newer_error() {
    let rig = Rig::new();
    let m = reading_named("M", &[URL], &[]);
    let n = reading_named("N", &[URL], &[]);
    rig.answers.set(URL, 200, b"initial");
    rig.apply_modules(vec![m, n]).await;
    rig.wait_idle().await;
    let initial_rel = managed_rel(&stored_name(URL, b"initial"));
    assert_eq!(rig.store.stored(URL).as_deref(), Some(initial_rel.as_str()));

    let (generation, applied) = rig.store.applied().unwrap();
    // Pause M's older (seq=1) 200 OK download right after download, before publish_gate.
    let (m_in, m_in_rx) = tokio::sync::oneshot::channel();
    let (m_rel, m_rel_rx) = tokio::sync::oneshot::channel();
    *lock(&rig.store.hooks.after_download_before_publish) = Some((m_in, m_rel_rx));
    rig.answers.set(URL, 200, b"stale-m-ok");
    let m_phases_before = rig.sink.module_phases("M").len();
    rig.store.fill(
        rig.mitm.clone(),
        generation,
        applied.clone(),
        Refetch::Module("M".into()),
    );
    tokio::time::timeout(TIMEOUT, m_in_rx)
        .await
        .unwrap()
        .unwrap();

    // Now N starts (higher fetch_seq), gets HTTP 500, and commits its newer failure first.
    let n_phases_before = rig.sink.module_phases("N").len();
    rig.answers.set(URL, 500, b"");
    rig.store.fill(
        rig.mitm.clone(),
        generation,
        applied,
        Refetch::Module("N".into()),
    );
    tokio::time::timeout(TIMEOUT, async {
        while rig.store.state_of_for_module("N", URL).1 != ResourceState::Failed {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("N committed newer HTTP 500 failure");

    // Release M's stale seq=1 success: must be skipped by watermark check without overwriting N's
    // newer failure and without reading back N's failure from candidate_index into M's event.
    let _ = m_rel.send(());
    rig.wait_idle().await;
    assert_eq!(
        rig.store.stored(URL).as_deref(),
        Some(initial_rel.as_str()),
        "stale success must not overwrite stored file"
    );
    let (_, n_state, n_err) = rig.store.state_of_for_module("N", URL);
    assert_eq!(n_state, ResourceState::Failed);
    assert_eq!(n_err.and_then(|err| err.status), Some(500));
    let n_tail = &rig.sink.module_phases("N")[n_phases_before..];
    assert_eq!(n_tail.len(), 2);
    assert_eq!(n_tail[0], ResourcePhase::Updating);
    assert!(matches!(n_tail[1], ResourcePhase::Failed(_)));
    assert_eq!(
        &rig.sink.module_phases("M")[m_phases_before..],
        &[ResourcePhase::Updating, ResourcePhase::Unchanged],
        "stale success skipped by watermark must emit Unchanged, not read back N's Failed"
    );
    drop(rig.shutdown_into_dir().await);
}

#[tokio::test]
async fn staging_write_and_flush_failures_are_persist_failed_without_advancing_watermark() {
    use super::super::disk::StagingSinkFault;

    let rig = Rig::new();
    let m = reading_named("M", &[URL], &[]);
    rig.answers.set(URL, 200, b"initial-good");
    rig.apply_modules(vec![m]).await;
    rig.wait_idle().await;

    let old_rel = managed_rel(&stored_name(URL, b"initial-good"));
    assert_eq!(rig.store.stored(URL).as_deref(), Some(old_rel.as_str()));
    let index_before = std::fs::read(rig.dir.path().join(index_path())).unwrap();
    let seq_before = rig.store.url_committed_seq(URL);
    let rev_before = rig.store.index_rev();
    assert!(seq_before > 0);

    // Unreferenced managed canary detects any unintended sweep on local staging write/flush error.
    let canary_name = stored_name("https://canary.test/staging-fault.js", b"canary");
    let canary_path = rig.dir.path().join(managed_path(&canary_name));
    std::fs::write(&canary_path, b"canary").unwrap();

    let (generation, applied) = rig.store.applied().unwrap();
    for (fault, expected_msg) in [
        (
            StagingSinkFault::Write,
            "simulated staging write_all failure",
        ),
        (StagingSinkFault::Flush, "simulated staging flush failure"),
    ] {
        let phases_before = rig.sink.module_phases("M").len();
        rig.answers.set(URL, 200, b"new-payload");
        *lock(&rig.store.hooks.staging_sink_fault_once) = Some(fault);
        rig.store.fill(
            rig.mitm.clone(),
            generation,
            applied.clone(),
            Refetch::Module("M".into()),
        );
        rig.wait_idle().await;

        let tail = &rig.sink.module_phases("M")[phases_before..];
        assert_eq!(
            tail.len(),
            2,
            "expected Updating + Failed for {fault:?}: {tail:?}"
        );
        assert_eq!(tail[0], ResourcePhase::Updating);
        assert!(
            matches!(&tail[1], ResourcePhase::Failed(msg) if msg.contains(expected_msg)),
            "expected Failed({expected_msg}) for {fault:?}, got {tail:?}"
        );
        assert_eq!(rig.store.stored(URL).as_deref(), Some(old_rel.as_str()));
        let (_, state, err) = rig.store.state_of_for_module("M", URL);
        assert_eq!(
            state,
            ResourceState::Ok,
            "local {fault:?} must not mark URL Failed"
        );
        assert_eq!(
            err, None,
            "local {fault:?} must not persist error into index"
        );
        assert_eq!(
            rig.store.url_committed_seq(URL),
            seq_before,
            "local {fault:?} must not advance url_committed_seq watermark"
        );
        assert_eq!(
            rig.store.index_rev(),
            rev_before,
            "local {fault:?} must not advance index_rev"
        );
        assert_eq!(
            std::fs::read(rig.dir.path().join(index_path())).unwrap(),
            index_before,
            "local {fault:?} must not write module-resources.json"
        );
        assert!(
            canary_path.is_file(),
            "local {fault:?} must not trigger managed/ sweep"
        );
        let staging_entries: Vec<_> = std::fs::read_dir(rig.dir.path().join(staging_dir()))
            .map(|it| it.filter_map(|e| e.ok()).collect())
            .unwrap_or_default();
        assert!(
            staging_entries.is_empty(),
            "local {fault:?} must unlink staging temp file: {staging_entries:?}"
        );
    }

    drop(rig.shutdown_into_dir().await);
}

#[tokio::test(start_paused = true)]
async fn shutdown_keeps_waiting_past_grace_warning_on_same_publish_gate_future() {
    let rig = Rig::new();
    let held_publish = rig.store.publish_gate.clone().lock_owned().await;
    let store = Arc::clone(&rig.store);
    let mitm = Arc::clone(&rig.mitm);
    let sd = tokio::spawn(async move {
        store.shutdown_async(&mitm).await;
    });
    tokio::task::yield_now().await;
    assert!(!sd.is_finished());

    // Advance well past SHUTDOWN_GRACE: shutdown must keep waiting on the same pinned future.
    tokio::time::advance(SHUTDOWN_GRACE + Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    assert!(
        !sd.is_finished(),
        "shutdown must not return early after SHUTDOWN_GRACE warning"
    );

    drop(held_publish);
    tokio::time::timeout(TIMEOUT, sd).await.unwrap().unwrap();
    drop(rig.shutdown_into_dir().await);
}
