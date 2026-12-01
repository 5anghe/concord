use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use concord_config::mitm::module::{InlineFile, ResourceDef, ResourceKind};
use concord_config::mitm::modules::{AppliedModule, ModuleProblem, ModuleSpec, stored_name};
use concord_group::{FetchError, FetchErrorKind, FetchHead, FetchRequest, Fetcher};

use super::*;

/// Answers each URL from a table the test edits; a URL not in it fails to connect. While
/// `hang` is set, no request is answered.
#[derive(Default)]
struct Answers(
    Mutex<BTreeMap<String, (u16, Vec<u8>)>>,
    std::sync::atomic::AtomicBool,
);

impl Answers {
    fn set(&self, url: &str, status: u16, body: &[u8]) {
        lock(&self.0).insert(url.to_string(), (status, body.to_vec()));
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

        if self.1.load(std::sync::atomic::Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        let (status, body) = lock(&self.0)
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

const URL: &str = "https://cdn.test/s.js";

fn store(dir: &std::path::Path) -> (Arc<Answers>, ModuleResources) {
    let answers = Arc::new(Answers::default());
    let home = Arc::new(HomeDir::new(dir));
    (answers.clone(), ModuleResources::open(home, answers))
}

fn read(dir: &std::path::Path, file: &str) -> Vec<u8> {
    std::fs::read(dir.join(RESOURCES_DIR).join(file)).unwrap()
}

#[tokio::test]
async fn a_fetched_file_is_stored_by_its_content_and_outlives_the_store() {
    let dir = tempfile::tempdir().unwrap();
    let (answers, resources) = store(dir.path());
    assert_eq!(resources.state(URL), (ResourceState::Missing, None));
    answers.set(URL, 200, b"one");
    assert_eq!(resources.fetch(URL).await, Ok(true));
    let first = resources.stored(URL).unwrap();
    assert_eq!(first, stored_name(URL, b"one"));
    assert_eq!(read(dir.path(), &first), b"one");
    assert_eq!(resources.state(URL), (ResourceState::Ok, None));
    assert_eq!(resources.fetch(URL).await, Ok(false));

    answers.set(URL, 200, b"two");
    assert_eq!(resources.fetch(URL).await, Ok(true));
    let second = resources.stored(URL).unwrap();
    assert_eq!(read(dir.path(), &second), b"two");
    assert!(!dir.path().join(RESOURCES_DIR).join(&first).exists());

    let (_, reopened) = store(dir.path());
    assert_eq!(reopened.stored(URL), Some(second));
}

#[tokio::test]
async fn a_failed_fetch_names_its_reason_and_keeps_the_file_in_force() {
    let dir = tempfile::tempdir().unwrap();
    let (answers, resources) = store(dir.path());
    let failure = resources.fetch(URL).await.unwrap_err();
    assert_eq!(failure.reason, FailureReason::Connection);
    assert_eq!(resources.state(URL), (ResourceState::Failed, Some(failure)));
    assert_eq!(resources.stored(URL), None);

    answers.set(URL, 200, b"one");
    resources.fetch(URL).await.unwrap();
    answers.set(URL, 404, b"");
    let failure = resources.fetch(URL).await.unwrap_err();
    assert_eq!(
        (failure.reason, failure.status),
        (FailureReason::Http, Some(404))
    );
    assert_eq!(resources.state(URL).0, ResourceState::Failed);
    assert_eq!(resources.stored(URL), Some(stored_name(URL, b"one")));
}

#[tokio::test]
async fn a_file_one_url_shares_with_another_stays_when_either_changes() {
    let dir = tempfile::tempdir().unwrap();
    let (answers, resources) = store(dir.path());
    let other = "https://mirror.test/s.js";
    answers.set(URL, 200, b"same");
    answers.set(other, 200, b"same");
    resources.fetch(URL).await.unwrap();
    resources.fetch(other).await.unwrap();
    let shared = resources.stored(URL).unwrap();
    answers.set(URL, 200, b"new");
    resources.fetch(URL).await.unwrap();
    assert_eq!(read(dir.path(), &shared), b"same");
}

fn adopting(url: &str, file: &str) -> AppliedModule {
    AppliedModule {
        spec: ModuleSpec {
            name: "m".into(),
            adopt_resources: BTreeMap::from([(url.to_string(), file.to_string())]),
            ..ModuleSpec::default()
        },
        ..AppliedModule::default()
    }
}

#[test]
fn a_file_the_host_stored_is_adopted_only_while_it_is_there_and_unindexed() {
    let dir = tempfile::tempdir().unwrap();
    let (_, resources) = store(dir.path());
    assert!(!resources.adopt(&[adopting(URL, "host.js")]));
    std::fs::create_dir_all(dir.path().join(RESOURCES_DIR)).unwrap();
    std::fs::write(dir.path().join(RESOURCES_DIR).join("host.js"), "x").unwrap();
    assert!(!resources.adopt(&[adopting(URL, "../host.js")]));
    assert!(resources.adopt(&[adopting(URL, "host.js")]));
    assert_eq!(resources.stored(URL).as_deref(), Some("host.js"));
    assert!(!resources.adopt(&[adopting(URL, "host.js")]));
}

#[test]
fn a_script_a_module_carries_is_written_under_its_name_once() {
    let dir = tempfile::tempdir().unwrap();
    let (_, resources) = store(dir.path());
    let file = stored_name("inline.js", b"$done();");
    let mut module = AppliedModule::default();
    module.def.inline_files = vec![InlineFile {
        file: file.clone(),
        content: "$done();".into(),
    }];
    resources.write_inline(std::slice::from_ref(&module));
    assert_eq!(read(dir.path(), &file), b"$done();");

    module.def.inline_files[0].content = "changed".into();
    resources.write_inline(std::slice::from_ref(&module));
    assert_eq!(read(dir.path(), &file), b"$done();");

    module.def.inline_files[0].file = "../out.js".into();
    resources.write_inline(&[module]);
    assert!(!dir.path().join(MITM_DIR).join("out.js").exists());
}

#[tokio::test]
async fn a_fetch_dropped_halfway_leaves_the_url_free_to_fetch_again() {
    let dir = tempfile::tempdir().unwrap();
    let (answers, resources) = store(dir.path());
    answers.1.store(true, std::sync::atomic::Ordering::SeqCst);
    {
        let fetch = resources.fetch(URL);
        tokio::pin!(fetch);
        tokio::select! {
            _ = &mut fetch => panic!("the fetch was answered"),
            () = async {
                while resources.state(URL).0 != ResourceState::Fetching {
                    tokio::task::yield_now().await;
                }
            } => {}
        }
    }
    assert_eq!(resources.state(URL), (ResourceState::Missing, None));
    answers.1.store(false, std::sync::atomic::Ordering::SeqCst);
    answers.set(URL, 200, b"one");
    assert_eq!(resources.fetch(URL).await, Ok(true));
    assert_eq!(resources.state(URL), (ResourceState::Ok, None));
}

fn reading(urls: &[&str], scripts: &[&str]) -> AppliedModule {
    let mut module = AppliedModule::default();
    module.def.resources = urls
        .iter()
        .map(|url| ResourceDef {
            url: url.to_string(),
            kind: ResourceKind::Script,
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

#[tokio::test]
async fn what_no_module_reads_any_longer_goes_and_what_the_host_attached_stays() {
    let dir = tempfile::tempdir().unwrap();
    let (answers, resources) = store(dir.path());
    let gone = "https://cdn.test/gone.js";
    answers.set(URL, 200, b"kept");
    answers.set(gone, 200, b"gone");
    resources.fetch(URL).await.unwrap();
    resources.fetch(gone).await.unwrap();
    let all = reading(&[URL, gone], &["$done(1);", "$done(2);"]);
    resources.write_inline(std::slice::from_ref(&all));
    let file = |url| resources.stored(url).unwrap();
    let (kept, dropped) = (file(URL), file(gone));
    let [script, attached] = [0, 1].map(|at| all.def.inline_files[at].file.clone());
    let there = |file: &str| dir.path().join(RESOURCES_DIR).join(file).is_file();

    let mut off = reading(&[URL], &["$done(1);"]);
    off.spec.enabled = false;
    off.spec.attachments = BTreeMap::from([("a.js".to_string(), attached.clone())]);
    resources.collect(&[off]);
    assert_eq!(resources.stored(URL), Some(kept.clone()));
    assert_eq!(resources.state(gone), (ResourceState::Missing, None));
    assert!(there(&kept) && there(&script) && there(&attached));
    assert!(!there(&dropped));
    let (_, reopened) = store(dir.path());
    assert_eq!(reopened.stored(gone), None);

    resources.collect(&[]);
    assert_eq!(resources.stored(URL), None);
    assert!(!there(&kept) && !there(&script));
    assert!(there(&attached));
}

#[tokio::test]
async fn nothing_goes_while_a_module_cannot_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let (answers, resources) = store(dir.path());
    answers.set(URL, 200, b"one");
    resources.fetch(URL).await.unwrap();
    let broken = AppliedModule {
        problem: Some(ModuleProblem::Duplicate),
        ..AppliedModule::default()
    };
    resources.collect(&[broken]);
    let file = resources.stored(URL).unwrap();
    assert_eq!(read(dir.path(), &file), b"one");
}

#[test]
fn an_index_of_urls_alone_still_reads() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(MITM_DIR)).unwrap();
    std::fs::write(
        dir.path().join(index_path()),
        format!(r#"{{"{URL}": {{"file": "a.js"}}}}"#),
    )
    .unwrap();
    let (_, resources) = store(dir.path());
    assert_eq!(resources.stored(URL).as_deref(), Some("a.js"));
}

#[tokio::test]
async fn unconfigured_module_resource_over_64_mib_keeps_old_file_and_cleans_temps() {
    use concord_common::budget::DEFAULT_RESOURCE_LIMIT;
    use tokio::io::AsyncWriteExt as _;

    struct OversizedAfterFirst {
        big: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl Fetcher for OversizedAfterFirst {
        async fn get_into(
            &self,
            _request: FetchRequest,
            sink: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
        ) -> Result<FetchHead, FetchError> {
            if !self.big.load(std::sync::atomic::Ordering::SeqCst) {
                sink.write_all(b"kept-script")
                    .await
                    .map_err(|err| FetchError::new(FetchErrorKind::Other, err.to_string()))?;
            } else {
                let chunk = vec![b'm'; 64 * 1024];
                let mut left = DEFAULT_RESOURCE_LIMIT + 1;
                while left > 0 {
                    let take = usize::try_from(left.min(chunk.len() as u64)).unwrap();
                    sink.write_all(&chunk[..take])
                        .await
                        .map_err(|err| FetchError::new(FetchErrorKind::Other, err.to_string()))?;
                    left -= take as u64;
                }
            }
            Ok(FetchHead {
                status: 200,
                headers: Vec::new(),
            })
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let fetcher = Arc::new(OversizedAfterFirst {
        big: std::sync::atomic::AtomicBool::new(false),
    });
    let resources = ModuleResources::open(Arc::new(HomeDir::new(dir.path())), fetcher.clone());
    assert_eq!(resources.fetch(URL).await, Ok(true));
    let kept_file = resources.stored(URL).unwrap();
    assert_eq!(read(dir.path(), &kept_file), b"kept-script");

    fetcher.big.store(true, std::sync::atomic::Ordering::SeqCst);
    let err = resources.fetch(URL).await.unwrap_err();
    assert!(
        err.detail.contains("length limit exceeded")
            && err.detail.contains(&DEFAULT_RESOURCE_LIMIT.to_string()),
        "{err:?}"
    );
    assert_eq!(resources.stored(URL).as_deref(), Some(kept_file.as_str()));
    assert_eq!(read(dir.path(), &kept_file), b"kept-script");
    let temps: Vec<_> = std::fs::read_dir(dir.path().join(RESOURCES_DIR))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    assert!(temps.is_empty(), "leftover temps: {temps:?}");
}
