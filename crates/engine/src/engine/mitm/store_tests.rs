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
use concord_mitm::{Mitm, MitmEnv};
use concord_net::LoopbackGuard;
use concord_tls::TrustStore;
use concord_tunnel::{ConnTable, Tunnel};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::super::index::{index_path, managed_path, managed_rel, marker_path, staging_dir};
use super::*;
use crate::engine::events::OrderedEvents;
use crate::engine::mitm::DeviceClock;
use crate::engine::tests::{block_index, unblock_index};
use crate::error::ResourceError;

impl ResourceStore {
    pub(crate) fn has_active_profile(&self) -> bool {
        matches!(lock(&self.state).lifecycle, Lifecycle::Active(_))
    }

    pub(crate) fn is_closed_for_test(&self) -> bool {
        matches!(lock(&self.state).lifecycle, Lifecycle::Closed)
    }

    pub(crate) fn pin_count(&self, file: &str) -> usize {
        lock(&self.state).pins.get(file).copied().unwrap_or(0)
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
        let store = ResourceStore::open(handles);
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
        Self {
            dir,
            answers,
            sink,
            store,
            mitm,
            tracker,
            tasks,
        }
    }

    async fn prepare(
        &self,
        section: MitmDef,
        modules: Vec<AppliedModule>,
    ) -> Result<PreparedApply, Failure> {
        let applied = Arc::new(Applied {
            section,
            modules,
            limits: concord_mitm::default_limits(false),
            trust: TrustStore::from_parts(Vec::new(), &[], Vec::new()),
            tasks: self.tasks.clone(),
        });
        self.store.prepare_apply(self.mitm.clone(), applied).await
    }

    async fn try_apply_modules(&self, modules: Vec<AppliedModule>) -> Result<(), Failure> {
        let _apply = self.store.apply_gate.lock().await;
        let prepared = self.prepare(listing_modules(), modules).await?;
        prepared.persist().await?.commit().finish().await;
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
        self.store.close_async(&self.mitm).await;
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

fn listing_modules() -> MitmDef {
    MitmDef {
        enable: true,
        modules_listed: true,
        ..Default::default()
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

/// A module whose text runs one script from each URL.
fn scripting(urls: &[&str]) -> AppliedModule {
    let mut module = AppliedModule::default();
    module.spec.name = "m".into();
    module.spec.enabled = true;
    module.text = "[Script]\n".into();
    for (i, url) in urls.iter().enumerate() {
        module.text += &format!("S{i} = type=generic, script-path={url}\n");
    }
    let empty = BTreeMap::new();
    let env = concord_config::mitm::module::Environment::current("en".into());
    module.def = concord_config::mitm::module::read_module(
        &module.text,
        &concord_config::mitm::module::ModuleInput {
            arguments: &empty,
            attachments: &empty,
            environment: &env,
        },
    );
    module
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

    // 2. Missing JSON with an existing empty managed/ -> ReadOnly("index_missing_with_data").
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(MANAGED_DIR)).unwrap();
    let rig_empty = Rig::at(dir);
    assert_eq!(
        rig_empty.store.access(),
        StoreAccess::ReadOnly("index_missing_with_data"),
        "missing JSON with existing empty managed/ must open ReadOnly"
    );
    assert!(!rig_empty.dir.path().join(index_path()).exists());
    drop(rig_empty.shutdown_into_dir().await);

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
async fn fetched_file_persists_replacement_unlinks_after_a_failed_index_replace_and_pin_drop_no_sweep()
 {
    let rig = Rig::new();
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

    // Hold an external SnapshotPin on `first_bare` to verify pin drop does NOT trigger sweep.
    let external_pin = {
        let mut state = lock(&rig.store.state);
        rig.store
            .pin_files_locked(&mut state.pins, vec![first_bare.clone()])
    };
    assert!(rig.store.pin_count(&first_bare) >= 1);

    rig.answers.set(URL, 200, b"two");
    rig.store.fill(rig.mitm.clone(), Refetch::All).unwrap();
    rig.wait_idle().await;

    let second_bare = stored_name(URL, b"two");
    let second_rel = managed_rel(&second_bare);
    assert_ne!(second_bare, first_bare);
    assert_eq!(rig.store.stored(URL).as_deref(), Some(second_rel.as_str()));
    assert_eq!(rig.read_resource(&second_rel), b"two");
    assert!(
        rig.resource_exists(&first_rel),
        "external SnapshotPin must protect old file during post-persist sweep"
    );

    // Dropping the last SnapshotPin releases pin count to 0 without triggering filesystem sweep.
    drop(external_pin);
    assert_eq!(rig.store.pin_count(&first_bare), 0);
    assert!(
        rig.resource_exists(&first_rel),
        "dropping last SnapshotPin must NOT trigger filesystem sweep"
    );

    // Verify composed script module pins its managed file inside the active MitmEngine and
    // releases it cleanly on profile replacement without deadlock.
    rig.apply_modules(vec![scripting(&[URL])]).await;
    rig.wait_idle().await;
    assert!(
        rig.store.pin_count(&second_bare) >= 1,
        "composed script module must pin second_bare inside active MitmEngine"
    );
    rig.apply_modules(vec![reading(&[], &["$done({});"])]).await;
    rig.wait_idle().await;
    assert_eq!(rig.store.pin_count(&second_bare), 0);

    // Restore URL module with `two` for the index-persist fault check below.
    rig.answers.set(URL, 200, b"two");
    rig.apply_modules(vec![reading(&[URL], &[])]).await;
    rig.wait_idle().await;

    // The index cannot be written: new file `three` must remain in `managed/`, memory index
    // keeps `two`, module gets `Failed`.
    let index_file = rig.dir.path().join(index_path());
    let index_aside = block_index(&index_file);
    rig.answers.set(URL, 200, b"three");
    rig.store.fill(rig.mitm.clone(), Refetch::All).unwrap();
    rig.wait_idle().await;

    let third_bare = stored_name(URL, b"three");
    let third_rel = managed_rel(&third_bare);
    assert!(
        rig.resource_exists(&third_rel),
        "a failed index persist must not delete the renamed new file"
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

    // Clean reopen sweeps the unreferenced & unpinned `first_bare` and `third_bare`.
    unblock_index(&index_file, &index_aside);
    let dir = rig.shutdown_into_dir().await;
    let reopened = Rig::at(dir);
    assert!(!reopened.resource_exists(&first_rel));
    assert!(!reopened.resource_exists(&third_rel));
    assert_eq!(
        reopened.store.stored(URL).as_deref(),
        Some(second_rel.as_str())
    );
    drop(reopened.shutdown_into_dir().await);
}

#[tokio::test]
async fn shutdown_revokes_in_flight_fetch_and_waits_for_held_publish_gate() {
    // Case (a): shutdown while a fetch is blocked in the fetcher -> revocation wins, staging
    // cleaned, no new file in managed/ or index.
    {
        let rig = Rig::new();
        rig.answers.set(URL, 200, b"before-close");
        let (dl_in, dl_in_rx) = tokio::sync::oneshot::channel();
        let (dl_rel, dl_rel_rx) = tokio::sync::oneshot::channel();
        lock(&rig.answers.gate).push_back((dl_in, dl_rel_rx));

        rig.apply_modules(vec![reading(&[URL], &[])]).await;
        tokio::time::timeout(TIMEOUT, dl_in_rx)
            .await
            .unwrap()
            .unwrap();

        rig.store.close_async(&rig.mitm).await;
        let _ = dl_rel.send(());
        rig.wait_idle().await;

        let target_rel = managed_rel(&stored_name(URL, b"before-close"));
        assert!(!rig.resource_exists(&target_rel));
        assert_eq!(rig.store.stored(URL), None);
        let staging = rig.dir.path().join(staging_dir());
        let left = std::fs::read_dir(&staging)
            .map(|it| it.count())
            .unwrap_or(0);
        assert_eq!(left, 0, "private staging file must be cleaned on abort");
        drop(rig.shutdown_into_dir().await);
    }

    // Case (b): shutdown while publish_gate is held waits until the holder releases, then closes.
    // A profile candidate staged before close cannot persist after close_async finishes.
    {
        let rig = Rig::new();
        rig.answers.set(URL, 200, b"v1");
        rig.apply_modules(vec![reading(&[URL], &[])]).await;
        rig.wait_idle().await;
        // Lists no module, so persisting it would prune the entry from the index.
        let candidate = rig.prepare(listing_modules(), vec![]).await.unwrap();
        let canary_name = stored_name("https://canary.test/unreferenced.js", b"canary");
        let canary_path = rig.dir.path().join(MANAGED_DIR).join(&canary_name);
        std::fs::write(&canary_path, b"canary").unwrap();
        let index_before_close = std::fs::read(rig.dir.path().join(index_path())).unwrap();

        {
            let held = rig.store.publish_gate.clone().lock_owned().await;
            let close_fut = rig.store.close_async(&rig.mitm);
            tokio::pin!(close_fut);
            tokio::select! {
                biased;
                () = &mut close_fut => panic!("close_async must wait on held publish_gate"),
                () = tokio::task::yield_now() => {}
            }
            drop(held);
            tokio::time::timeout(TIMEOUT, close_fut).await.unwrap();
        }
        assert!(rig.store.is_closed_for_test());

        // Persisting the candidate prepared before close must fail without touching disk.
        let Err(err) = candidate.persist().await else {
            panic!("post-close persist must fail");
        };
        assert!(err.to_string().contains("closed"), "unexpected err: {err}");
        assert_eq!(
            std::fs::read(rig.dir.path().join(index_path())).unwrap(),
            index_before_close,
            "closed store must not overwrite index"
        );
        assert!(
            canary_path.is_file(),
            "closed store must not sweep managed/"
        );

        drop(rig.shutdown_into_dir().await);
    }

    // Case (c): shutdown after a refresh finished downloading and queued behind apply_gate -> it
    // never takes the gates, so nothing reaches managed/ or the index.
    {
        let rig = Rig::new();
        rig.answers.set(URL, 200, b"queued");
        let (dl_in, dl_in_rx) = tokio::sync::oneshot::channel();
        let (dl_rel, dl_rel_rx) = tokio::sync::oneshot::channel();
        lock(&rig.answers.gate).push_back((dl_in, dl_rel_rx));

        rig.apply_modules(vec![reading(&[URL], &[])]).await;
        tokio::time::timeout(TIMEOUT, dl_in_rx)
            .await
            .unwrap()
            .unwrap();
        let apply = rig.store.apply_gate.clone().lock_owned().await;
        let _ = dl_rel.send(());
        wait_queued_on_apply(&rig).await;

        rig.store.close_async(&rig.mitm).await;
        drop(apply);
        rig.wait_idle().await;

        let target_rel = managed_rel(&stored_name(URL, b"queued"));
        assert!(!rig.resource_exists(&target_rel));
        assert_eq!(rig.store.stored(URL), None);
        drop(rig.shutdown_into_dir().await);
    }
}

/// Returns once a refresh waits on `apply_gate`, which the caller holds: the refresh's wait
/// holds a clone of the gate.
async fn wait_queued_on_apply(rig: &Rig) {
    let held = Arc::strong_count(&rig.store.apply_gate);
    tokio::time::timeout(TIMEOUT, async {
        while Arc::strong_count(&rig.store.apply_gate) == held {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the refresh queued on apply_gate");
}

#[tokio::test]
async fn a_refresh_cancelled_before_it_takes_the_gates_never_publishes() {
    let rig = Rig::new();
    rig.answers.set(URL, 200, b"v1");
    rig.apply_modules(vec![reading(&[URL], &[])]).await;
    rig.wait_idle().await;
    let v1 = rig.store.stored(URL);

    rig.answers.set(URL, 200, b"v2");
    let apply = rig.store.apply_gate.clone().lock_owned().await;
    rig.store.fill(rig.mitm.clone(), Refetch::All).unwrap();
    wait_queued_on_apply(&rig).await;
    // A newer profile cancels the refresh and releases apply_gate before the refresh runs
    // again, so it finds both gates free and its token cancelled in the same poll.
    rig.store.cancel_active_profile();
    drop(apply);
    rig.wait_idle().await;

    assert_eq!(rig.store.stored(URL), v1);
    assert!(!rig.resource_exists(&managed_rel(&stored_name(URL, b"v2"))));
    drop(rig.shutdown_into_dir().await);
}

#[tokio::test]
async fn module_refreshes_download_at_most_download_concurrency_at_once() {
    let rig = Rig::new();
    let modules = DOWNLOAD_CONCURRENCY + 2;
    let mut entered = Vec::new();
    let mut releases = Vec::new();
    for _ in 0..modules {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        lock(&rig.answers.gate).push_back((entered_tx, release_rx));
        entered.push(entered_rx);
        releases.push(release_tx);
    }
    let urls: Vec<String> = (0..modules)
        .map(|i| format!("https://cap.test/{i}.js"))
        .collect();
    for url in &urls {
        rig.answers.set(url, 200, url.as_bytes());
    }
    rig.apply_modules(
        urls.iter()
            .enumerate()
            .map(|(i, url)| reading_named(&format!("m{i}"), &[url.as_str()], &[]))
            .collect(),
    )
    .await;

    let mut entered = entered.into_iter();
    let mut releases = releases.into_iter();
    for rx in entered.by_ref().take(DOWNLOAD_CONCURRENCY) {
        tokio::time::timeout(TIMEOUT, rx).await.unwrap().unwrap();
    }
    // The four in the fetcher hold every permit, so the others wait on the semaphore.
    assert_eq!(rig.store.downloads.available_permits(), 0);
    assert_eq!(
        rig.answers.calls.load(Ordering::SeqCst),
        DOWNLOAD_CONCURRENCY
    );

    let _ = releases.next().unwrap().send(());
    tokio::time::timeout(TIMEOUT, entered.next().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        rig.answers.calls.load(Ordering::SeqCst),
        DOWNLOAD_CONCURRENCY + 1
    );
    for release in releases {
        let _ = release.send(());
    }
    rig.wait_idle().await;
    for url in &urls {
        assert!(rig.store.stored(url).is_some(), "{url} fetched");
    }
    drop(rig.shutdown_into_dir().await);
}

#[tokio::test]
async fn repeated_refresh_while_a_gate_is_held_bounds_staging_and_tasks() {
    for hold_apply in [false, true] {
        let rig = Rig::new();
        rig.answers.set(URL, 200, b"initial");
        rig.apply_modules(vec![reading(&[URL], &[])]).await;
        rig.wait_idle().await;

        let staging = rig.dir.path().join(staging_dir());
        let list_staging = || -> Vec<String> {
            std::fs::read_dir(&staging)
                .map(|it| {
                    it.filter_map(|e| e.ok())
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default()
        };

        let gate = if hold_apply {
            &rig.store.apply_gate
        } else {
            &rig.store.publish_gate
        };
        let held_gate = gate.clone().lock_owned().await;
        let mut prev_staging_file: Option<String> = None;

        for round in 1..=4usize {
            let payload = format!("round-body-{round}");
            rig.answers.set(URL, 200, payload.as_bytes());
            let expected_calls = 1 + round;
            rig.store.fill(Arc::clone(&rig.mitm), Refetch::All).unwrap();
            let current_file = tokio::time::timeout(TIMEOUT, async {
                loop {
                    let files = list_staging();
                    if rig.answers.calls.load(Ordering::SeqCst) >= expected_calls
                        && files.len() == 1
                        && rig.tracker.len() == 1
                        && prev_staging_file.as_deref() != Some(files[0].as_str())
                    {
                        break files.into_iter().next().unwrap();
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect(
                "superseded refresh waiting on a gate must immediately drop its staging file and exit its tracked task",
            );
            prev_staging_file = Some(current_file);
        }

        drop(held_gate);
        rig.wait_idle().await;
        assert!(
            list_staging().is_empty(),
            "staging dir must be empty after the gate releases"
        );
        assert_eq!(rig.tracker.len(), 0);
        let expected_final = managed_rel(&stored_name(URL, b"round-body-4"));
        assert_eq!(
            rig.store.stored(URL).as_deref(),
            Some(expected_final.as_str()),
            "latest refresh must publish after the gate releases"
        );
        drop(rig.shutdown_into_dir().await);
    }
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
    rig.store
        .fill(rig.mitm.clone(), Refetch::Module("M".into()))
        .unwrap();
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
    rig.store
        .fill(rig.mitm.clone(), Refetch::Module("M".into()))
        .unwrap();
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
    rig.store.fill(rig.mitm.clone(), Refetch::All).unwrap();
    rig.wait_idle().await;
    let kept = managed_rel(&stored_name(URL, b"one"));
    assert_eq!(rig.store.stored(URL), Some(kept.clone()));

    rig.answers.set(URL, 404, b"");
    rig.store.fill(rig.mitm.clone(), Refetch::All).unwrap();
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
async fn persist_failures_across_profile_index_v1_migration_and_v2_prune_keep_safe_state() {
    let rig = Rig::new();
    rig.answers.set(URL, 200, b"v1");
    rig.apply_modules(vec![reading(&[URL], &[])]).await;
    rig.wait_idle().await;
    let v1_rel = managed_rel(&stored_name(URL, b"v1"));
    assert_eq!(rig.store.stored(URL).as_deref(), Some(v1_rel.as_str()));
    std::fs::write(rig.dir.path().join(RESOURCES_DIR).join("adopt2.js"), b"ad2").unwrap();
    let adopt_url = "https://cdn.test/adopt2.js";
    let index_before_adopt = lock(&rig.store.state).index.clone();

    // 1. A missing adopt source file returns Err (never warns-and-continues).
    let err = rig
        .try_apply_modules(vec![adopting(adopt_url, "missing-adopt.js")])
        .await
        .expect_err("missing adopt source file must abort transaction with Err");
    assert!(err.to_string().contains("adopt"));
    assert_eq!(rig.store.stored(URL).as_deref(), Some(v1_rel.as_str()));

    assert_eq!(lock(&rig.store.state).index, index_before_adopt);

    // 2. Profile adopt index persist failure returns Err and keeps the old memory index.
    let index_file = rig.dir.path().join(index_path());
    let index_aside = block_index(&index_file);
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
    assert_eq!(lock(&rig.store.state).index, index_before_adopt);
    unblock_index(&index_file, &index_aside);
    drop(rig.shutdown_into_dir().await);

    // 3. A v1 migration whose source is missing keeps the v1 index untouched for retry (never
    //    writes a degraded v2 index dropping the mapping); retry succeeds.
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(RESOURCES_DIR)).unwrap();
    let large_body = vec![b'L'; 300 * 1024];
    let v1_json = r#"{"urls":{"https://legacy.test/large.js":{"file":"large-v1.js"}}}"#;
    std::fs::write(dir.path().join(index_path()), v1_json).unwrap();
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
    std::fs::write(
        dir.path().join(RESOURCES_DIR).join("large-v1.js"),
        &large_body,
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
    let canary_name = stored_name("https://canary.test/unreferenced-prune.js", b"canary");
    let canary_path = dir.path().join(managed_path(&canary_name));
    std::fs::write(&canary_path, b"canary").unwrap();
    let mut v2: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join(index_path())).unwrap()).unwrap();
    v2["urls"]["https://invalid.test/bad.js"] = serde_json::json!({ "file": "../bad.js" });
    std::fs::write(
        dir.path().join(index_path()),
        serde_json::to_vec(&v2).unwrap(),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let index_dir = dir
            .path()
            .join(index_path())
            .parent()
            .unwrap()
            .to_path_buf();
        let writable = std::fs::metadata(&index_dir).unwrap().permissions();
        std::fs::set_permissions(&index_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        // A privileged user writes through the mode bits, and nothing fails to persist.
        let probe = index_dir.join("probe");
        if std::fs::write(&probe, b"").is_ok() {
            std::fs::remove_file(&probe).unwrap();
            std::fs::set_permissions(&index_dir, writable).unwrap();
            return;
        }
        let rig_prune_fail = Rig::at(dir);
        std::fs::set_permissions(&index_dir, writable).unwrap();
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
        assert!(
            canary_path.is_file(),
            "prune persist failure must skip sweep_managed_dir via production error branch"
        );

        // A profile that adopts a file and lists no module of the indexed one changes neither
        // managed/ nor the index of a read-only store.
        let root = rig_prune_fail.dir.path();
        std::fs::write(root.join(RESOURCES_DIR).join("adopt3.js"), b"ad3").unwrap();
        let on_disk = || {
            let mut names: Vec<_> = std::fs::read_dir(root.join(MANAGED_DIR))
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            (names, std::fs::read(root.join(index_path())).unwrap())
        };
        let before = on_disk();
        rig_prune_fail
            .apply_modules(vec![adopting("https://cdn.test/adopt3.js", "adopt3.js")])
            .await;
        rig_prune_fail.wait_idle().await;
        assert_eq!(on_disk(), before);
        drop(rig_prune_fail.shutdown_into_dir().await);
    }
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

#[tokio::test(start_paused = true)]
async fn shutdown_keeps_waiting_past_grace_warning_on_same_publish_gate_future() {
    let rig = Rig::new();
    let held_publish = rig.store.publish_gate.clone().lock_owned().await;
    let store = Arc::clone(&rig.store);
    let mitm = Arc::clone(&rig.mitm);
    let sd = tokio::spawn(async move {
        store.close_async(&mitm).await;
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

#[tokio::test]
async fn a_refresh_by_name_fails_for_an_unknown_name_and_skips_a_module_not_in_force() {
    let rig = Rig::new();
    rig.answers.set(URL, 200, b"v1");
    let mut off = reading_named("off", &[URL], &[]);
    off.spec.enabled = false;
    rig.apply_modules(vec![off]).await;
    rig.wait_idle().await;
    let calls = rig.answers.calls.load(Ordering::SeqCst);
    let phases = rig.sink.module_phases("off").len();

    let unknown = rig
        .store
        .fill(rig.mitm.clone(), Refetch::Module("nope".into()));
    assert!(matches!(
        unknown,
        Err(crate::error::Failure::InvalidArguments(_))
    ));
    rig.store
        .fill(rig.mitm.clone(), Refetch::Module("off".into()))
        .unwrap();
    rig.wait_idle().await;
    assert_eq!(rig.answers.calls.load(Ordering::SeqCst), calls);
    assert_eq!(rig.sink.module_phases("off").len(), phases);
    drop(rig.shutdown_into_dir().await);
}

#[tokio::test]
async fn a_refresh_installs_what_it_fetched_beside_a_failed_url_and_an_error_already_in_force() {
    const KEPT: &str = "https://cdn.test/kept.js";
    const NEVER: &str = "https://cdn.test/never.js";
    let rig = Rig::new();
    rig.answers.set(URL, 200, b"$done({ v: 1 });");
    rig.answers.set(KEPT, 200, b"$done({});");
    rig.apply_modules(vec![scripting(&[URL, KEPT, NEVER])])
        .await;
    rig.wait_idle().await;
    let kept = rig.store.stored(KEPT);
    assert!(kept.is_some());

    rig.answers.set(URL, 200, b"$done({ v: 2 });");
    rig.answers.set(KEPT, 404, b"");
    rig.store.fill(rig.mitm.clone(), Refetch::All).unwrap();
    rig.wait_idle().await;

    let new = stored_name(URL, b"$done({ v: 2 });");
    assert!(
        rig.store.pin_count(&new) >= 1,
        "the engine in force reads v2"
    );
    assert_eq!(rig.store.stored(KEPT), kept);
    assert!(matches!(
        rig.sink.module_phases("m").last(),
        Some(ResourcePhase::Failed(_))
    ));
    drop(rig.shutdown_into_dir().await);
}

#[tokio::test]
async fn a_file_that_cannot_be_staged_fails_the_refresh_and_records_nothing() {
    let rig = Rig::new();
    std::fs::write(rig.dir.path().join(staging_dir()), b"not a directory").unwrap();
    rig.answers.set(URL, 200, b"v1");
    rig.apply_modules(vec![reading(&[URL], &[])]).await;
    rig.wait_idle().await;

    assert_eq!(
        rig.store.state_of_for_module("m", URL),
        (None, ResourceState::Missing, None)
    );
    assert!(matches!(
        rig.sink.module_phases("m").last(),
        Some(ResourcePhase::Failed(_))
    ));
    assert_eq!(rig.answers.calls.load(Ordering::SeqCst), 0);
    drop(rig.shutdown_into_dir().await);
}

#[tokio::test]
async fn a_profile_with_mitm_off_or_listing_no_modules_keeps_the_index() {
    let rig = Rig::new();
    rig.answers.set(URL, 200, b"v1");
    rig.apply_modules(vec![reading(&[URL], &[])]).await;
    rig.wait_idle().await;
    let stored = rig.store.stored(URL);
    assert!(stored.is_some());

    let off = MitmDef {
        enable: false,
        ..listing_modules()
    };
    let unlisted = MitmDef {
        modules_listed: false,
        ..listing_modules()
    };
    for section in [off, unlisted] {
        let _apply = rig.store.apply_gate.lock().await;
        let prepared = rig.prepare(section, vec![]).await.unwrap();
        prepared.persist().await.unwrap().commit().finish().await;
        assert_eq!(rig.store.stored(URL), stored);
    }
    drop(rig.shutdown_into_dir().await);
}
