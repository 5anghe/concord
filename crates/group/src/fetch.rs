use std::io::{self, Seek as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use bytes::Bytes;
use concord_common::budget::{
    BudgetExceeded, ByteBudget, DEFAULT_GEO_LIMIT, DEFAULT_RESOURCE_LIMIT, read_chunks_bounded,
};
use concord_common::stream_buffer::COPY_BUFFER_SIZE;
use concord_platform::mmap::MappedFile;
use concord_platform::{HomeDir, ReplaceError};
use md5::{Digest as _, Md5};
use sha2::Sha256;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::error::FetchError;

/// Explicit `u64` byte budgets for one HTTP resource fetch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FetchBudget {
    /// Maximum raw response body bytes accepted off the wire (before gunzip).
    pub wire_bytes: u64,
    /// Maximum decoded response body bytes delivered to the sink (after gunzip).
    pub decoded_bytes: u64,
}

impl FetchBudget {
    pub const fn uniform(limit: u64) -> Self {
        FetchBudget {
            wire_bytes: limit,
            decoded_bytes: limit,
        }
    }

    pub fn normalize_limit(configured_size_limit: i64) -> Option<u64> {
        u64::try_from(configured_size_limit)
            .ok()
            .filter(|limit| *limit > 0)
    }

    pub fn for_provider(configured_size_limit: i64) -> Self {
        Self::uniform(
            Self::normalize_limit(configured_size_limit).unwrap_or(DEFAULT_RESOURCE_LIMIT),
        )
    }

    pub const fn for_geo() -> Self {
        Self::uniform(DEFAULT_GEO_LIMIT)
    }
}

pub struct FetchRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub via_proxy: Option<String>,
    pub budget: FetchBudget,
    pub timeout: Duration,
}

pub struct FetchHead {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

impl FetchHead {
    pub fn is_success(&self) -> bool {
        (200..=299).contains(&self.status)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Streams remote HTTP resources under explicit `u64` budgets; exceeding any budget is an error.
#[async_trait]
pub trait Fetcher: Send + Sync {
    /// Streams the decoded response body into `sink` as it arrives, whatever the status.
    async fn get_into(
        &self,
        request: FetchRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
    ) -> Result<FetchHead, FetchError>;
}

/// Read-only seekable view of a [`Spilled`] temporary file; prevents callers from mutating
/// the underlying descriptor.
pub struct SpilledReader<'a>(&'a std::fs::File);

impl io::Read for SpilledReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl io::Seek for SpilledReader<'_> {
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        self.0.seek(pos)
    }
}

/// A downloaded body written to an unnamed temporary file as it arrived, with incremental
/// MD5 and SHA-256 digests so a large resource is never held twice in memory.
pub struct Spilled {
    file: std::fs::File,
    len: u64,
    md5: [u8; 16],
    sha256: [u8; 32],
}

impl Spilled {
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn md5(&self) -> [u8; 16] {
        self.md5
    }

    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }

    /// Rewinds and returns a read-only seekable reader for streaming decoders such as `GeoSite.dat`.
    pub fn reader(&self) -> io::Result<SpilledReader<'_>> {
        (&self.file).rewind()?;
        Ok(SpilledReader(&self.file))
    }

    /// Maps the spilled body read-only (bounded heap read on Windows), refusing files over `limit`.
    pub fn bytes_bounded(&self, limit: u64) -> io::Result<MappedFile> {
        MappedFile::from_file_bounded(&self.file, limit)
    }

    /// Copies the spilled body atomically into `path`, distinguishing pre-rename failures
    /// ([`ReplaceError::Kept`]) from post-rename parent-directory sync failures
    /// ([`ReplaceError::Unsynced`]).
    pub fn replace(&self, home: &HomeDir, path: impl AsRef<Path>) -> Result<(), ReplaceError> {
        (&self.file).rewind().map_err(ReplaceError::Kept)?;
        home.replace_atomic_with(path, |out| io::copy(&mut &self.file, out).map(drop))
    }

    /// Copies the spilled body atomically into `path` via [`HomeDir::write_atomic_with`].
    pub fn store(&self, home: &HomeDir, path: impl AsRef<Path>) -> io::Result<()> {
        Ok(self.replace(home, path)?)
    }
}

/// Outcome of synchronizing a [`PayloadSource`] against the caller's cached content hash.
#[derive(Debug)]
pub enum CacheSync<T> {
    Unchanged,
    Updated { hash: [u8; 16], value: T },
}

#[derive(Default)]
pub struct CacheGate {
    needs_verification: bool,
}

pub type CacheGuard = tokio::sync::OwnedMutexGuard<CacheGate>;

enum PersistBody {
    Downloaded(Spilled),
    SideLoad(Bytes),
}

struct CommitPayload {
    body: PersistBody,
    dest: PathBuf,
}

impl CommitPayload {
    fn matches_cache(&self, home: &HomeDir, hash: [u8; 16]) -> io::Result<bool> {
        let file = match home.open_read(&self.dest) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err),
        };
        let len = match &self.body {
            PersistBody::Downloaded(spilled) => spilled.len,
            PersistBody::SideLoad(bytes) => bytes.len() as u64,
        };
        let mut digest = Md5::new();
        match read_chunks_bounded(file, len, COPY_BUFFER_SIZE, |chunk| digest.update(chunk)) {
            Ok(()) => Ok(<[u8; 16]>::from(digest.finalize()) == hash),
            Err(err) if BudgetExceeded::from_io(&err).is_some() => Ok(false),
            Err(err) => Err(err),
        }
    }

    fn with_bytes<R>(&self, limit: u64, parse: impl FnOnce(&[u8]) -> R) -> io::Result<R> {
        match &self.body {
            PersistBody::Downloaded(spilled) => {
                let mapped = spilled.bytes_bounded(limit)?;
                Ok(parse(&mapped))
            }
            PersistBody::SideLoad(bytes) => Ok(parse(bytes)),
        }
    }

    fn commit(&self, home: &HomeDir) -> Result<(), ReplaceError> {
        match &self.body {
            PersistBody::Downloaded(spilled) => spilled.replace(home, &self.dest),
            PersistBody::SideLoad(bytes) => home.replace_atomic(&self.dest, bytes),
        }
    }
}

#[derive(Clone)]
enum PayloadRefInner {
    Local(Bytes),
    Commit(Arc<CommitPayload>),
}

/// Read-only input for a parser while the source retains ownership of the cache write.
#[derive(Clone)]
pub struct PayloadRef(PayloadRefInner);

impl PayloadRef {
    pub fn with_bytes<R>(&self, limit: u64, parse: impl FnOnce(&[u8]) -> R) -> io::Result<R> {
        match &self.0 {
            PayloadRefInner::Local(bytes) => Ok(parse(bytes)),
            PayloadRefInner::Commit(payload) => payload.with_bytes(limit, parse),
        }
    }
}

#[derive(Clone)]
enum PayloadInner {
    Local {
        bytes: Bytes,
        hash: [u8; 16],
    },
    Commit {
        payload: Arc<CommitPayload>,
        hash: [u8; 16],
    },
}

/// A loaded provider payload whose constructors couple content bytes with their MD5 digest,
/// admission limit (for side-loads), and disk commit target (absent for read-only local reads).
#[derive(Clone)]
pub struct PayloadSource(PayloadInner);

impl PayloadSource {
    fn digest_md5(bytes: &[u8]) -> [u8; 16] {
        Md5::digest(bytes).into()
    }

    pub fn local(bytes: Vec<u8>) -> Self {
        let hash = Self::digest_md5(&bytes);
        PayloadSource(PayloadInner::Local {
            bytes: Bytes::from(bytes),
            hash,
        })
    }

    pub fn downloaded(spilled: Spilled, dest: PathBuf) -> Self {
        let hash = spilled.md5();
        PayloadSource(PayloadInner::Commit {
            payload: Arc::new(CommitPayload {
                body: PersistBody::Downloaded(spilled),
                dest,
            }),
            hash,
        })
    }

    pub fn side_load(
        data: impl AsRef<[u8]> + Into<Vec<u8>>,
        limit: u64,
        dest: PathBuf,
    ) -> Result<Self, BudgetExceeded> {
        ByteBudget::ensure_len(data.as_ref().len(), limit)?;
        let bytes: Vec<u8> = data.into();
        let hash = Self::digest_md5(&bytes);
        Ok(PayloadSource(PayloadInner::Commit {
            payload: Arc::new(CommitPayload {
                body: PersistBody::SideLoad(Bytes::from(bytes)),
                dest,
            }),
            hash,
        }))
    }

    pub fn hash(&self) -> [u8; 16] {
        match &self.0 {
            PayloadInner::Local { hash, .. } | PayloadInner::Commit { hash, .. } => *hash,
        }
    }

    pub async fn prepare<T, E>(
        self,
        current: Option<[u8; 16]>,
        parse: impl AsyncFnOnce(PayloadRef) -> Result<T, E>,
    ) -> Result<PreparedPayload<T>, E> {
        let hash = self.hash();
        let outcome = if current == Some(hash) {
            CacheSync::Unchanged
        } else {
            let source = PayloadRef(match &self.0 {
                PayloadInner::Local { bytes, .. } => PayloadRefInner::Local(bytes.clone()),
                PayloadInner::Commit { payload, .. } => PayloadRefInner::Commit(payload.clone()),
            });
            CacheSync::Updated {
                hash,
                value: parse(source).await?,
            }
        };
        Ok(PreparedPayload(self, outcome))
    }
}

/// A cache decision produced from a particular body.
pub struct PreparedPayload<T>(PayloadSource, CacheSync<T>);

impl<T> PreparedPayload<T> {
    pub fn parsed(&self) -> Option<&T> {
        match &self.1 {
            CacheSync::Unchanged => None,
            CacheSync::Updated { value, .. } => Some(value),
        }
    }

    /// Persists this body, then publishes the outcome through `finish` under the same gate.
    pub async fn sync_cache<E, R>(
        self,
        provider_name: &str,
        mut gate: CacheGuard,
        home: &Arc<HomeDir>,
        finish: impl FnOnce(CacheSync<T>) -> R,
        map_io: impl FnOnce(io::Error) -> E,
    ) -> Result<R, E> {
        let Self(source, outcome) = self;
        let PayloadInner::Commit { payload, hash } = source.0 else {
            return Ok(finish(outcome));
        };
        let unchanged = matches!(outcome, CacheSync::Unchanged);
        let verify = gate.needs_verification;
        gate.needs_verification = true;
        let home = home.clone();
        let (mut gate, committed) = match with_cache_gate(gate, move || {
            if unchanged
                && (!verify
                    || payload
                        .matches_cache(&home, hash)
                        .map_err(ReplaceError::Kept)?)
            {
                let _ = home.touch(&payload.dest);
                return Ok(());
            }
            payload.commit(&home)
        })
        .await
        {
            Ok(pair) => pair,
            Err(err) => {
                return Err(map_io(io::Error::other(format!(
                    "cache commit task failed (disk state unknown): {err}"
                ))));
            }
        };
        match committed {
            Ok(()) => {}
            Err(ReplaceError::Unsynced(err)) => tracing::warn!(
                "[Provider] {provider_name} cache replaced but directory sync failed: {err}"
            ),
            Err(ReplaceError::Kept(err)) => {
                gate.needs_verification = verify;
                return Err(map_io(err));
            }
        }
        let result = finish(outcome);
        gate.needs_verification = false;
        Ok(result)
    }
}

/// Keeps the gate in the blocking task until its I/O completes, including on cancellation.
pub async fn with_cache_gate<T: Send + 'static>(
    gate: CacheGuard,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<(CacheGuard, T), tokio::task::JoinError> {
    tokio::task::spawn_blocking(move || (gate, work())).await
}

/// True when a local cache file's modification time is older than `interval`.
pub fn is_stale(modified: Option<SystemTime>, interval: Duration) -> bool {
    modified
        .and_then(|at| at.elapsed().ok())
        .is_some_and(|age| age > interval)
}

/// Normalized failure from an initial local-cache load, letting callers decide once per source
/// type whether to return the error (`File`) or fall back to network (`Http`).
pub enum LocalMiss<E> {
    Missing(io::Error),
    Unreadable(io::Error),
    Failed(E),
}

impl<E> LocalMiss<E> {
    pub fn from_io(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::NotFound {
            LocalMiss::Missing(err)
        } else {
            LocalMiss::Unreadable(err)
        }
    }

    pub fn into_error(self, map_io: impl FnOnce(io::Error) -> E) -> E {
        match self {
            LocalMiss::Missing(err) | LocalMiss::Unreadable(err) => map_io(err),
            LocalMiss::Failed(err) => err,
        }
    }

    pub fn warn(&self, provider: &str, path: &Path)
    where
        E: std::fmt::Display,
    {
        match self {
            LocalMiss::Missing(_) => {}
            LocalMiss::Unreadable(err) => tracing::warn!(
                "[Provider] {provider} local cache unreadable ({}): {err}",
                path.display()
            ),
            LocalMiss::Failed(err) => {
                tracing::warn!("[Provider] {provider} read local file: {err}")
            }
        }
    }
}

struct SpillSink {
    file: tokio::fs::File,
    budget: ByteBudget,
    md5: Md5,
    sha256: Sha256,
}

impl AsyncWrite for SpillSink {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Err(err) = this.budget.check_write(buf.len()) {
            return Poll::Ready(Err(err.into_io()));
        }
        let written = ready!(Pin::new(&mut this.file).poll_write(cx, buf))?;
        let slice = buf.get(..written).unwrap_or_default();
        this.budget
            .charge_usize(written)
            .map_err(BudgetExceeded::into_io)?;
        this.md5.update(slice);
        this.sha256.update(slice);
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().file).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().file).poll_shutdown(cx)
    }
}

/// Streams a resource through `fetcher` into an unnamed temporary file under `dir`, enforcing
/// `request.budget.decoded_bytes` at the disk sink as well as in the fetcher.
pub async fn download_spilled(
    fetcher: &dyn Fetcher,
    request: FetchRequest,
    home: &HomeDir,
    dir: &Path,
) -> Result<(FetchHead, Spilled), FetchError> {
    let limit = request.budget.decoded_bytes;
    let file = home.create_temp_file(dir).map_err(FetchError::from_io)?;
    let mut sink = SpillSink {
        file: tokio::fs::File::from_std(file),
        budget: ByteBudget::new(limit),
        md5: Md5::new(),
        sha256: Sha256::new(),
    };
    let head = fetcher.get_into(request, &mut sink).await?;
    sink.flush().await.map_err(FetchError::from_io)?;
    let len = sink.budget.used();
    let mut file = sink.file.into_std().await;
    file.rewind().map_err(FetchError::from_io)?;
    Ok((
        head,
        Spilled {
            file,
            len,
            md5: sink.md5.finalize().into(),
            sha256: sink.sha256.finalize().into(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RawFetcher(Vec<u8>);

    #[async_trait]
    impl Fetcher for RawFetcher {
        async fn get_into(
            &self,
            _request: FetchRequest,
            sink: &mut (dyn AsyncWrite + Send + Unpin),
        ) -> Result<FetchHead, FetchError> {
            sink.write_all(&self.0).await.map_err(FetchError::from_io)?;
            Ok(FetchHead {
                status: 200,
                headers: Vec::new(),
            })
        }
    }

    #[tokio::test]
    async fn download_spilled_enforces_disk_sink_budget_and_hashes_stream() {
        let dir = tempfile::tempdir().unwrap();
        let home = HomeDir::new(dir.path());
        let ok_fetcher = RawFetcher(b"hello world".to_vec());
        let (head, spilled) = download_spilled(
            &ok_fetcher,
            FetchRequest {
                url: "http://example.test/a".into(),
                headers: Vec::new(),
                via_proxy: None,
                budget: FetchBudget::uniform(11),
                timeout: Duration::from_secs(5),
            },
            &home,
            home.root(),
        )
        .await
        .unwrap();
        assert_eq!(head.status, 200);
        assert!(!spilled.is_empty());
        assert_eq!(spilled.md5(), <[u8; 16]>::from(Md5::digest(b"hello world")));
        assert_eq!(
            spilled.sha256(),
            <[u8; 32]>::from(Sha256::digest(b"hello world"))
        );
        assert_eq!(&*spilled.bytes_bounded(11).unwrap(), b"hello world");

        let over = download_spilled(
            &ok_fetcher,
            FetchRequest {
                url: "http://example.test/a".into(),
                headers: Vec::new(),
                via_proxy: None,
                budget: FetchBudget::uniform(10),
                timeout: Duration::from_secs(5),
            },
            &home,
            home.root(),
        )
        .await
        .err()
        .unwrap();
        let text = over.to_string();
        assert!(text.contains("length limit exceeded"), "{over}");
        assert!(text.contains("10"), "{over}");
        let exceeded = std::error::Error::source(&over)
            .and_then(|src| src.downcast_ref::<BudgetExceeded>())
            .expect("BudgetExceeded source");
        assert_eq!(exceeded.limit, 10);
    }

    #[test]
    fn provider_budget_defaults_to_64_mib_and_respects_positive_override() {
        assert_eq!(
            FetchBudget::for_provider(0),
            FetchBudget::uniform(DEFAULT_RESOURCE_LIMIT)
        );
        assert_eq!(
            FetchBudget::for_provider(-1),
            FetchBudget::uniform(DEFAULT_RESOURCE_LIMIT)
        );
        assert_eq!(FetchBudget::for_provider(1024), FetchBudget::uniform(1024));
        let above_u32 = i64::from(u32::MAX) + 100;
        assert_eq!(
            FetchBudget::for_provider(above_u32),
            FetchBudget::uniform(above_u32 as u64)
        );
    }

    #[tokio::test]
    async fn payload_source_local_and_side_load_transfer_vec_without_copying() {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));

        let gate = Arc::new(tokio::sync::Mutex::new(CacheGate::default()));
        let local_vec = b"zero-copy local payload".to_vec();
        let local_ptr = local_vec.as_ptr();
        let local_source = PayloadSource::local(local_vec);
        let observed_local_ptr = match local_source
            .prepare(None, async |payload| {
                payload.with_bytes(1024, |bytes| bytes.as_ptr() as usize)
            })
            .await
            .unwrap()
            .sync_cache(
                "local",
                gate.clone().lock_owned().await,
                &home,
                std::convert::identity,
                std::convert::identity,
            )
            .await
            .unwrap()
        {
            CacheSync::Updated { value, .. } => value,
            CacheSync::Unchanged => panic!("expected Updated"),
        };
        assert_eq!(
            observed_local_ptr, local_ptr as usize,
            "PayloadSource::local must transfer Vec into Bytes without copying"
        );

        let side_vec = b"zero-copy side-load payload".to_vec();
        let side_ptr = side_vec.as_ptr();
        let side_source =
            PayloadSource::side_load(side_vec, 1024, PathBuf::from("providers/side.yaml")).unwrap();
        let observed_side_ptr = match side_source
            .prepare(None, async |payload| {
                payload.with_bytes(1024, |bytes| bytes.as_ptr() as usize)
            })
            .await
            .unwrap()
            .sync_cache(
                "side",
                gate.clone().lock_owned().await,
                &home,
                std::convert::identity,
                std::convert::identity,
            )
            .await
            .unwrap()
        {
            CacheSync::Updated { value, .. } => value,
            CacheSync::Unchanged => panic!("expected Updated"),
        };
        assert_eq!(
            observed_side_ptr, side_ptr as usize,
            "PayloadSource::side_load must transfer Vec into Bytes without copying"
        );
    }
}
