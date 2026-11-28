use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use concord_config::net::IpCidr;
use concord_platform::framed::{
    FramedRead, HomeLogStorage, LogStorage, decode_frames, encode_compacted, encode_frame,
};

use super::*;

const V4: &str = "fake-ip.cache";
const V6: &str = "fake-ip6.cache";

fn pool(cidr: &str) -> FakeIpPool {
    FakeIpPool::new(IpCidr::parse(cidr).unwrap()).unwrap()
}

fn pool_sized(cidr: &str, size: usize) -> FakeIpPool {
    FakeIpPool::with_size(IpCidr::parse(cidr).unwrap(), size).unwrap()
}

fn legacy_cfi1_bytes(pool: &FakeIpPool) -> Vec<u8> {
    let (_, frame) = pool.pending_snapshot();
    let mut out = Vec::with_capacity(4 + frame.len() - 1);
    out.extend_from_slice(b"CFI1");
    out.extend_from_slice(&frame[1..]);
    out
}

#[derive(Clone, Default)]
struct TestDisk {
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    compactions: Arc<AtomicUsize>,
    appends: Arc<AtomicUsize>,
    bytes_written: Arc<AtomicU64>,
    fail_next_compact: Arc<AtomicBool>,
    fail_next_append: Arc<AtomicBool>,
    corrupt_tail_on_append_err: Arc<AtomicBool>,
}

impl TestDisk {
    fn writes(&self) -> usize {
        self.compactions() + self.appends()
    }

    fn compactions(&self) -> usize {
        self.compactions.load(Ordering::SeqCst)
    }

    fn appends(&self) -> usize {
        self.appends.load(Ordering::SeqCst)
    }

    fn bytes_written(&self) -> u64 {
        self.bytes_written.load(Ordering::SeqCst)
    }

    fn reset_counters(&self) {
        self.compactions.store(0, Ordering::SeqCst);
        self.appends.store(0, Ordering::SeqCst);
        self.bytes_written.store(0, Ordering::SeqCst);
    }

    fn fail_next_compact(&self) {
        self.fail_next_compact.store(true, Ordering::SeqCst);
    }

    fn fail_next_append(&self, leave_partial: bool) {
        self.fail_next_append.store(true, Ordering::SeqCst);
        self.corrupt_tail_on_append_err
            .store(leave_partial, Ordering::SeqCst);
    }

    fn raw_bytes(&self, name: &str) -> Option<Vec<u8>> {
        lock(&self.files).get(name).cloned()
    }

    fn write_raw(&self, name: &str, bytes: Vec<u8>) {
        lock(&self.files).insert(name.into(), bytes);
    }

    fn restore_into(&self, name: &'static str, range: &str, size: usize) -> Option<FakeIpPool> {
        let restored = pool_sized(range, size);
        let store = FakeIpStore::default();
        store.restore_after_saving(
            Option::<(u64, [(&'static str, &FakeIpPool); 0])>::None,
            [(name, &restored)],
            self,
        );
        Some(restored)
    }

    fn maps(&self, name: &str, range: &str, ip: IpAddr, host: &str) -> bool {
        let Some(raw) = self.raw_bytes(name) else {
            return false;
        };
        let restored = pool(range);
        let ok = match decode_frames(&raw, CACHE_MAGIC) {
            FramedRead::Frames { frames, .. } => restored.restore_frames(&frames).is_some(),
            FramedRead::Raw(bytes) => restored.restore(&bytes),
        };
        ok && restored.look_back(ip).as_deref() == Some(host)
    }
}

impl LogStorage for TestDisk {
    fn read(&self, name: &str, magic: &[u8; 4]) -> io::Result<FramedRead> {
        let files = lock(&self.files);
        let Some(bytes) = files.get(name) else {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        };
        Ok(decode_frames(bytes, magic))
    }

    fn compact(&self, name: &str, magic: &[u8; 4], payload: &[u8]) -> io::Result<u64> {
        self.compactions.fetch_add(1, Ordering::SeqCst);
        if self.fail_next_compact.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("disk full"));
        }
        let encoded = encode_compacted(magic, payload)?;
        let len = encoded.len() as u64;
        self.bytes_written.fetch_add(len, Ordering::SeqCst);
        lock(&self.files).insert(name.into(), encoded);
        Ok(len)
    }

    fn append(&self, name: &str, payload: &[u8]) -> io::Result<u64> {
        self.appends.fetch_add(1, Ordering::SeqCst);
        let encoded = encode_frame(payload)?;
        if self.fail_next_append.swap(false, Ordering::SeqCst) {
            if self
                .corrupt_tail_on_append_err
                .swap(false, Ordering::SeqCst)
                && let Some(buf) = lock(&self.files).get_mut(name)
            {
                let half = (encoded.len() / 2).max(1);
                buf.extend_from_slice(&encoded[..half]);
            }
            return Err(io::Error::other("append failed"));
        }
        let len = encoded.len() as u64;
        self.bytes_written.fetch_add(len, Ordering::SeqCst);
        let mut files = lock(&self.files);
        let Some(buf) = files.get_mut(name) else {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        };
        buf.extend_from_slice(&encoded);
        Ok(len)
    }

    fn truncate(&self, name: &str, len: u64) -> io::Result<()> {
        let mut files = lock(&self.files);
        let Some(buf) = files.get_mut(name) else {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        };
        buf.truncate(len as usize);
        Ok(())
    }
}

struct BarrierStorage<F> {
    disk: TestDisk,
    on_compact: F,
}

impl<F: Fn()> LogStorage for BarrierStorage<F> {
    fn read(&self, name: &str, magic: &[u8; 4]) -> io::Result<FramedRead> {
        self.disk.read(name, magic)
    }

    fn compact(&self, name: &str, magic: &[u8; 4], payload: &[u8]) -> io::Result<u64> {
        (self.on_compact)();
        self.disk.compact(name, magic, payload)
    }

    fn append(&self, name: &str, payload: &[u8]) -> io::Result<u64> {
        self.disk.append(name, payload)
    }

    fn truncate(&self, name: &str, len: u64) -> io::Result<()> {
        self.disk.truncate(name, len)
    }
}

fn spawn_pool_saver(
    store: Arc<FakeIpStore>,
    pool: Arc<FakeIpPool>,
    disk: TestDisk,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let generation = store.begin();
    let version = {
        let pool = pool.clone();
        move || pool.version()
    };
    let changed = {
        let pool = pool.clone();
        move || {
            let pool = pool.clone();
            async move { pool.changed().await }
        }
    };
    let save = move |mode: CommitMode| {
        let (store, pool, disk) = (store.clone(), pool.clone(), disk.clone());
        async move {
            store.commit(generation, mode, [(V4, &*pool)], &disk);
        }
    };
    tokio::spawn(async move {
        run_coalesced(FLUSH_INTERVAL, stop.cancelled(), version, changed, save).await;
    })
}

async fn settle() {
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
}

/// Parses `FakeIpPool::pending_snapshot()` into `(offset, cycle, mappings)` without touching LRU.
fn inspect_pool(pool: &FakeIpPool) -> (u128, bool, Vec<(IpAddr, String)>) {
    let (_, frame) = pool.pending_snapshot();
    assert_eq!(frame[0], 1);
    let rest = &frame[1..];
    let first = u128::from_le_bytes(rest[0..16].try_into().unwrap());
    let offset = u128::from_le_bytes(rest[32..48].try_into().unwrap());
    let cycle = rest[48] != 0;
    let is_v6 = first > u128::from(u32::MAX);
    let mut tail = &rest[49..];
    let mut mappings = Vec::new();
    while !tail.is_empty() {
        let bits = u128::from_le_bytes(tail[0..16].try_into().unwrap());
        let len = u16::from_le_bytes(tail[16..18].try_into().unwrap()) as usize;
        let host = std::str::from_utf8(&tail[18..18 + len]).unwrap().to_owned();
        tail = &tail[18 + len..];
        let ip = if is_v6 {
            IpAddr::V6(Ipv6Addr::from(bits))
        } else {
            IpAddr::V4(Ipv4Addr::from(bits as u32))
        };
        mappings.push((ip, host));
    }
    (offset, cycle, mappings)
}

#[test]
fn a_write_that_failed_is_made_by_the_next_commit() {
    let store = FakeIpStore::default();
    let generation = store.begin();
    let pool = pool("198.18.0.1/16");
    let ip = pool.lookup("kept.test").unwrap();
    let disk = TestDisk::default();
    disk.fail_next_compact();
    store.commit(generation, CommitMode::Coalesced, [(V4, &pool)], &disk);
    assert!(!disk.maps(V4, "198.18.0.1/16", ip, "kept.test"));
    store.commit(generation, CommitMode::Coalesced, [(V4, &pool)], &disk);
    assert!(disk.maps(V4, "198.18.0.1/16", ip, "kept.test"));
}

#[test]
fn a_snapshot_never_lands_after_a_newer_one() {
    let store = Arc::new(FakeIpStore::default());
    let generation = store.begin();
    let pool = Arc::new(pool("198.18.0.1/16"));
    pool.lookup("first.test");
    let disk = TestDisk::default();
    let (entered, writing) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let slow = {
        let (store, pool, disk) = (store.clone(), pool.clone(), disk.clone());
        std::thread::spawn(move || {
            let barrier = BarrierStorage {
                disk,
                on_compact: || {
                    entered.send(()).unwrap();
                    released.recv().unwrap();
                },
            };
            store.commit(generation, CommitMode::Compact, [(V4, &*pool)], &barrier);
        })
    };
    writing.recv().unwrap();
    let newer = pool.lookup("newer.test").unwrap();
    let (done, finished) = mpsc::channel();
    let fast = {
        let (store, pool, disk) = (store.clone(), pool.clone(), disk.clone());
        std::thread::spawn(move || {
            store.commit(generation, CommitMode::Compact, [(V4, &*pool)], &disk);
            done.send(()).unwrap();
        })
    };
    let _ = finished.recv_timeout(Duration::from_millis(200));
    release.send(()).unwrap();
    slow.join().unwrap();
    fast.join().unwrap();
    assert!(disk.maps(V4, "198.18.0.1/16", newer, "newer.test"));
}

#[test]
fn a_config_reads_back_what_the_saving_config_holds_now() {
    let store = FakeIpStore::default();
    let generation = store.begin();
    let old = pool("198.18.0.1/16");
    old.lookup("flushed.test");
    let disk = TestDisk::default();
    store.commit(generation, CommitMode::Coalesced, [(V4, &old)], &disk);
    old.flush();
    let new = pool("198.18.0.1/16");
    store.restore_after_saving(Some((generation, [(V4, &old)])), [(V4, &new)], &disk);
    assert!(new.is_empty(), "a flushed mapping came back from the file");
}

#[test]
fn a_newer_config_supersedes_only_the_files_it_has_written() {
    let store = FakeIpStore::default();
    let old = store.begin();
    let (old4, old6) = (pool("198.18.0.1/16"), pool("fdfe:dcba:9876::1/64"));
    old4.lookup("old.test");
    let kept = old6.lookup("old.test").unwrap();
    let new = store.begin();
    let new4 = pool("198.19.0.1/16");
    let moved = new4.lookup("new.test").unwrap();
    let disk = TestDisk::default();
    store.commit(new, CommitMode::Coalesced, [(V4, &new4)], &disk);
    store.commit(
        old,
        CommitMode::Coalesced,
        [(V4, &old4), (V6, &old6)],
        &disk,
    );
    assert!(disk.maps(V4, "198.19.0.1/16", moved, "new.test"));
    assert!(disk.maps(V6, "fdfe:dcba:9876::1/64", kept, "old.test"));
}

#[tokio::test(start_paused = true)]
async fn multiple_allocations_within_a_window_write_once() {
    let store = Arc::new(FakeIpStore::default());
    let pool = Arc::new(pool("198.18.0.1/16"));
    let disk = TestDisk::default();
    let stop = CancellationToken::new();
    let task = spawn_pool_saver(store, pool.clone(), disk.clone(), stop.clone());
    settle().await;

    let a = pool.lookup("a.test").unwrap();
    settle().await;
    assert_eq!(disk.writes(), 0);

    tokio::time::advance(Duration::from_secs(5)).await;
    let b = pool.lookup("b.test").unwrap();
    settle().await;
    assert_eq!(disk.writes(), 0);

    tokio::time::advance(Duration::from_secs(24)).await;
    let c = pool.lookup("c.test").unwrap();
    settle().await;
    assert_eq!(disk.writes(), 0);

    tokio::time::advance(Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(disk.writes(), 1);
    assert_eq!(disk.compactions(), 1);
    assert_eq!(disk.appends(), 0);
    assert!(disk.maps(V4, "198.18.0.1/16", a, "a.test"));
    assert!(disk.maps(V4, "198.18.0.1/16", b, "b.test"));
    assert!(disk.maps(V4, "198.18.0.1/16", c, "c.test"));

    // Subsequent window appends a delta frame instead of rewriting the snapshot.
    let d = pool.lookup("d.test").unwrap();
    settle().await;
    tokio::time::advance(FLUSH_INTERVAL).await;
    settle().await;
    assert_eq!(disk.compactions(), 1);
    assert_eq!(disk.appends(), 1);
    assert!(disk.maps(V4, "198.18.0.1/16", d, "d.test"));

    // Idle time triggers no spurious writes.
    tokio::time::advance(Duration::from_secs(60)).await;
    settle().await;
    assert_eq!(disk.writes(), 2);

    // Graceful stop compacts because delta frames were appended.
    stop.cancel();
    task.await.unwrap();
    assert_eq!(disk.compactions(), 2);
    assert_eq!(disk.appends(), 1);
    assert!(disk.maps(V4, "198.18.0.1/16", d, "d.test"));
}

#[tokio::test(start_paused = true)]
async fn a_change_during_an_in_flight_write_lands_in_the_next_window() {
    let store = Arc::new(FakeIpStore::default());
    let generation = store.begin();
    let pool = Arc::new(pool("198.18.0.1/16"));
    let disk = TestDisk::default();
    let stop = CancellationToken::new();
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let gate_first = Arc::new(AtomicBool::new(true));

    let task = tokio::spawn({
        let stop = stop.clone();
        let version = {
            let pool = pool.clone();
            move || pool.version()
        };
        let changed = {
            let pool = pool.clone();
            move || {
                let pool = pool.clone();
                async move { pool.changed().await }
            }
        };
        let save = {
            let (store, pool, disk) = (store.clone(), pool.clone(), disk.clone());
            let (entered, release, gate_first) =
                (entered.clone(), release.clone(), gate_first.clone());
            move |mode: CommitMode| {
                let (store, pool, disk) = (store.clone(), pool.clone(), disk.clone());
                let (entered, release, gate_first) =
                    (entered.clone(), release.clone(), gate_first.clone());
                async move {
                    let first = gate_first.swap(false, Ordering::SeqCst);
                    store.commit(generation, mode, [(V4, &*pool)], &disk);
                    if first {
                        entered.notify_one();
                        release.notified().await;
                    }
                }
            }
        };
        async move {
            run_coalesced(FLUSH_INTERVAL, stop.cancelled(), version, changed, save).await;
        }
    });
    settle().await;

    let first = pool.lookup("first.test").unwrap();
    settle().await;
    tokio::time::advance(FLUSH_INTERVAL).await;
    entered.notified().await;
    let second = pool.lookup("second.test").unwrap();
    release.notify_one();
    settle().await;
    assert_eq!(disk.writes(), 1);
    assert!(disk.maps(V4, "198.18.0.1/16", first, "first.test"));
    assert!(!disk.maps(V4, "198.18.0.1/16", second, "second.test"));

    tokio::time::advance(FLUSH_INTERVAL - Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(disk.writes(), 1);

    tokio::time::advance(Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(disk.writes(), 2);
    assert_eq!(disk.compactions(), 1);
    assert_eq!(disk.appends(), 1);
    assert!(disk.maps(V4, "198.18.0.1/16", second, "second.test"));

    stop.cancel();
    task.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn stopping_flushes_pending_changes_immediately() {
    let store = Arc::new(FakeIpStore::default());
    let pool = Arc::new(pool("198.18.0.1/16"));
    let disk = TestDisk::default();
    let stop = CancellationToken::new();
    let task = spawn_pool_saver(store, pool.clone(), disk.clone(), stop.clone());
    settle().await;

    let a = pool.lookup("a.test").unwrap();
    tokio::time::advance(Duration::from_secs(5)).await;
    let b = pool.lookup("b.test").unwrap();
    // Promote `a.test` via hit; graceful stop writes a full snapshot preserving exact LRU order.
    assert_eq!(pool.lookup("a.test"), Some(a));
    settle().await;
    assert_eq!(disk.writes(), 0);

    stop.cancel();
    task.await.unwrap();
    assert_eq!(disk.compactions(), 1);
    assert_eq!(disk.appends(), 0);
    let restored = disk.restore_into(V4, "198.18.0.1/16", 1000).unwrap();
    let (_, _, entries) = inspect_pool(&restored);
    assert_eq!(entries, vec![(b, "b.test".into()), (a, "a.test".into())]);
}

#[tokio::test(start_paused = true)]
async fn a_failed_write_is_retried_on_the_next_change_or_stop() {
    let store = Arc::new(FakeIpStore::default());
    let pool = Arc::new(pool("198.18.0.1/16"));
    let disk = TestDisk::default();
    let stop = CancellationToken::new();
    let task = spawn_pool_saver(store, pool.clone(), disk.clone(), stop.clone());
    settle().await;

    disk.fail_next_compact();
    let first = pool.lookup("first.test").unwrap();
    settle().await;
    tokio::time::advance(Duration::from_secs(5)).await;
    let second = pool.lookup("second.test").unwrap();
    settle().await;
    tokio::time::advance(Duration::from_secs(25)).await;
    settle().await;
    assert_eq!(disk.writes(), 1);
    assert!(!disk.maps(V4, "198.18.0.1/16", first, "first.test"));

    tokio::time::advance(Duration::from_secs(60)).await;
    settle().await;
    assert_eq!(disk.writes(), 1);

    let third = pool.lookup("third.test").unwrap();
    settle().await;
    tokio::time::advance(FLUSH_INTERVAL - Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(disk.writes(), 1);

    tokio::time::advance(Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(disk.writes(), 2);
    assert!(disk.maps(V4, "198.18.0.1/16", first, "first.test"));
    assert!(disk.maps(V4, "198.18.0.1/16", second, "second.test"));
    assert!(disk.maps(V4, "198.18.0.1/16", third, "third.test"));

    disk.fail_next_append(true);
    let fourth = pool.lookup("fourth.test").unwrap();
    settle().await;
    tokio::time::advance(FLUSH_INTERVAL).await;
    settle().await;
    assert_eq!(disk.writes(), 3);
    assert!(!disk.maps(V4, "198.18.0.1/16", fourth, "fourth.test"));

    stop.cancel();
    task.await.unwrap();
    assert_eq!(disk.writes(), 4);
    assert!(disk.maps(V4, "198.18.0.1/16", fourth, "fourth.test"));
}

#[test]
fn legacy_cfi1_file_restores_and_upgrades_on_next_write() {
    let old = pool("198.18.0.1/16");
    let a = old.lookup("legacy-a.test").unwrap();
    let b = old.lookup("legacy-b.test").unwrap();
    let disk = TestDisk::default();
    disk.write_raw(V4, legacy_cfi1_bytes(&old));
    assert!(disk.raw_bytes(V4).unwrap().starts_with(b"CFI1"));

    let store = FakeIpStore::default();
    let gen1 = store.begin();
    let current = pool("198.18.0.1/16");
    store.restore_after_saving(
        Option::<(u64, [(&'static str, &FakeIpPool); 0])>::None,
        [(V4, &current)],
        &disk,
    );
    assert_eq!(current.look_back(a).as_deref(), Some("legacy-a.test"));
    assert_eq!(current.look_back(b).as_deref(), Some("legacy-b.test"));

    // First write after reading CFI1 compacts into CFI2; next write appends.
    let c = current.lookup("new-c.test").unwrap();
    store.commit(gen1, CommitMode::Coalesced, [(V4, &current)], &disk);
    assert_eq!(disk.compactions(), 1);
    assert_eq!(disk.appends(), 0);
    assert!(disk.raw_bytes(V4).unwrap().starts_with(CACHE_MAGIC));

    let d = current.lookup("new-d.test").unwrap();
    store.commit(gen1, CommitMode::Coalesced, [(V4, &current)], &disk);
    assert_eq!(disk.compactions(), 1);
    assert_eq!(disk.appends(), 1);

    assert!(disk.maps(V4, "198.18.0.1/16", a, "legacy-a.test"));
    assert!(disk.maps(V4, "198.18.0.1/16", c, "new-c.test"));
    assert!(disk.maps(V4, "198.18.0.1/16", d, "new-d.test"));
}

#[test]
fn crc_error_stops_replay_and_truncates_file() {
    let dir = tempfile::tempdir().unwrap();
    let home = HomeDir::new(dir.path());
    let storage = HomeLogStorage::new(&home);
    let store = FakeIpStore::default();
    let gen1 = store.begin();
    let p = pool("198.18.0.1/16");

    let a = p.lookup("a.test").unwrap();
    let b = p.lookup("b.test").unwrap();
    let c = p.lookup("c.test").unwrap();
    p.lookup("s1.test").unwrap();
    p.lookup("s2.test").unwrap();
    store.commit(gen1, CommitMode::Coalesced, [(V4, &p)], &storage);
    let d = p.lookup("d.test").unwrap();
    store.commit(gen1, CommitMode::Coalesced, [(V4, &p)], &storage);
    let good_len = std::fs::metadata(dir.path().join(V4)).unwrap().len();
    let e = p.lookup("e.test").unwrap();
    store.commit(gen1, CommitMode::Coalesced, [(V4, &p)], &storage);
    let f = p.lookup("f.test").unwrap();
    store.commit(gen1, CommitMode::Coalesced, [(V4, &p)], &storage);

    // Flip a bit inside the delta containing `e.test`; replay must stop before `e.test`
    // and never apply `f.test`, truncating the file back to `good_len`.
    let mut raw = std::fs::read(dir.path().join(V4)).unwrap();
    raw[good_len as usize + 9] ^= 0x80;
    std::fs::write(dir.path().join(V4), &raw).unwrap();

    let reopened = FakeIpStore::default();
    let restored = pool("198.18.0.1/16");
    reopened.restore_after_saving(
        Option::<(u64, [(&'static str, &FakeIpPool); 0])>::None,
        [(V4, &restored)],
        &storage,
    );
    assert_eq!(restored.look_back(a).as_deref(), Some("a.test"));
    assert_eq!(restored.look_back(b).as_deref(), Some("b.test"));
    assert_eq!(restored.look_back(c).as_deref(), Some("c.test"));
    assert_eq!(restored.look_back(d).as_deref(), Some("d.test"));
    assert_eq!(restored.look_back(e), None);
    assert_eq!(restored.look_back(f), None);
    assert_eq!(
        std::fs::metadata(dir.path().join(V4)).unwrap().len(),
        good_len
    );
}

#[test]
fn unparseable_delta_stops_replay_and_forces_compaction_on_next_write() {
    let dir = tempfile::tempdir().unwrap();
    let home = HomeDir::new(dir.path());
    let storage = HomeLogStorage::new(&home);
    let store = FakeIpStore::default();
    let gen1 = store.begin();
    let p = pool("198.18.0.1/16");

    let a = p.lookup("a.test").unwrap();
    let b = p.lookup("b.test").unwrap();
    store.commit(gen1, CommitMode::Coalesced, [(V4, &p)], &storage);
    let c = p.lookup("c.test").unwrap();
    store.commit(gen1, CommitMode::Coalesced, [(V4, &p)], &storage);

    // Append a valid-CRC frame whose delta payload is malformed, followed by another valid frame.
    storage.append(V4, &[2u8, 0, 0]).unwrap();
    let d = p.lookup("d.test").unwrap();
    store.commit(gen1, CommitMode::Coalesced, [(V4, &p)], &storage);

    let reopened = FakeIpStore::default();
    let gen2 = reopened.begin();
    let restored = pool("198.18.0.1/16");
    reopened.restore_after_saving(
        Option::<(u64, [(&'static str, &FakeIpPool); 0])>::None,
        [(V4, &restored)],
        &storage,
    );
    assert_eq!(restored.look_back(a).as_deref(), Some("a.test"));
    assert_eq!(restored.look_back(b).as_deref(), Some("b.test"));
    assert_eq!(restored.look_back(c).as_deref(), Some("c.test"));
    assert_eq!(restored.look_back(d), None);

    // The next coalesced write must compact instead of appending past the malformed delta frame.
    let e = restored.lookup("e.test").unwrap();
    reopened.commit(gen2, CommitMode::Coalesced, [(V4, &restored)], &storage);
    assert!(matches!(
        home.read_framed(home.join(V4), CACHE_MAGIC).unwrap(),
        FramedRead::Frames {
            ref frames,
            truncated: false,
            ..
        } if frames.len() == 1
    ));

    let verify = pool("198.18.0.1/16");
    FakeIpStore::default().restore_after_saving(
        Option::<(u64, [(&'static str, &FakeIpPool); 0])>::None,
        [(V4, &verify)],
        &storage,
    );
    for (ip, host) in [(a, "a.test"), (b, "b.test"), (c, "c.test"), (e, "e.test")] {
        assert_eq!(verify.look_back(ip).as_deref(), Some(host));
    }
}

#[test]
fn append_failure_forces_compaction_on_next_write() {
    let store = FakeIpStore::default();
    let gen1 = store.begin();
    let p = pool("198.18.0.1/16");
    let disk = TestDisk::default();

    let a = p.lookup("a.test").unwrap();
    let a2 = p.lookup("a2.test").unwrap();
    let a3 = p.lookup("a3.test").unwrap();
    store.commit(gen1, CommitMode::Coalesced, [(V4, &p)], &disk);
    assert_eq!((disk.compactions(), disk.appends()), (1, 0));

    let b = p.lookup("b.test").unwrap();
    store.commit(gen1, CommitMode::Coalesced, [(V4, &p)], &disk);
    assert_eq!((disk.compactions(), disk.appends()), (1, 1));

    // Append fails after leaving a partial half-frame at the tail.
    disk.fail_next_append(true);
    let c = p.lookup("c.test").unwrap();
    store.commit(gen1, CommitMode::Coalesced, [(V4, &p)], &disk);
    assert_eq!((disk.compactions(), disk.appends()), (1, 2));
    assert!(!disk.maps(V4, "198.18.0.1/16", c, "c.test"));

    // Next coalesced write must compact rather than append after the half-written frame.
    let d = p.lookup("d.test").unwrap();
    store.commit(gen1, CommitMode::Coalesced, [(V4, &p)], &disk);
    assert_eq!((disk.compactions(), disk.appends()), (2, 2));

    let raw = disk.raw_bytes(V4).unwrap();
    let decoded = decode_frames(&raw, CACHE_MAGIC);
    assert!(matches!(
        decoded,
        FramedRead::Frames {
            ref frames,
            truncated: false,
            ..
        } if frames.len() == 1
    ));
    for (ip, host) in [
        (a, "a.test"),
        (a2, "a2.test"),
        (a3, "a3.test"),
        (b, "b.test"),
        (c, "c.test"),
        (d, "d.test"),
    ] {
        assert!(disk.maps(V4, "198.18.0.1/16", ip, host));
    }
}

#[test]
fn write_volume_20k_pool_with_100_entry_windows() {
    const INITIAL: usize = 20_000;
    const WINDOWS: usize = 10;
    const PER_WINDOW: usize = 100;

    let store = FakeIpStore::default();
    let gen1 = store.begin();
    let p = pool_sized("198.18.0.1/16", 1 << 16);
    let disk = TestDisk::default();

    for i in 0..INITIAL {
        p.lookup(&format!("init-{i:05}.example.test"));
    }
    store.commit(gen1, CommitMode::Coalesced, [(V4, &p)], &disk);
    assert_eq!(disk.compactions(), 1);
    let initial_snapshot_bytes = disk.bytes_written();
    disk.reset_counters();

    let mut full_rewrite_bytes = 0u64;
    for w in 0..WINDOWS {
        for j in 0..PER_WINDOW {
            p.lookup(&format!("win-{w:02}-{j:03}.example.test"));
        }
        store.commit(gen1, CommitMode::Coalesced, [(V4, &p)], &disk);
        let (_, snap) = p.pending_snapshot();
        full_rewrite_bytes += encode_compacted(CACHE_MAGIC, &snap).unwrap().len() as u64;
    }

    let delta_written_bytes = disk.bytes_written();
    println!(
        "20k pool (snapshot={initial_snapshot_bytes} B), {WINDOWS}x{PER_WINDOW} windows: \
         append_log={delta_written_bytes} B (compactions={}, appends={}) vs full_rewrite={full_rewrite_bytes} B ({:.1}x reduction)",
        disk.compactions(),
        disk.appends(),
        full_rewrite_bytes as f64 / delta_written_bytes.max(1) as f64,
    );
    assert_eq!(disk.compactions(), 0);
    assert_eq!(disk.appends(), WINDOWS);
    assert!(
        delta_written_bytes * 10 < full_rewrite_bytes,
        "expected >10x reduction: delta={delta_written_bytes}, full={full_rewrite_bytes}"
    );
}

#[test]
fn compacts_once_appended_bytes_exceed_snapshot_size() {
    let store = FakeIpStore::default();
    let gen1 = store.begin();
    let p = pool_sized("198.18.0.1/16", 1 << 16);
    let disk = TestDisk::default();

    for i in 0..500 {
        p.lookup(&format!("seed-{i:04}.example.test"));
    }
    store.commit(gen1, CommitMode::Coalesced, [(V4, &p)], &disk);
    assert_eq!((disk.compactions(), disk.appends()), (1, 0));

    // Snapshot is ~20 KiB; append 10-entry deltas (~440 B each) until appended > snapshot triggers
    // compaction, keeping steady-state write amplification <= 2x without a separate floor knob.
    let mut seq = 0usize;
    while disk.compactions() == 1 && seq < 5000 {
        for _ in 0..10 {
            p.lookup(&format!("batch-{seq:05}.example.test"));
            seq += 1;
        }
        store.commit(gen1, CommitMode::Coalesced, [(V4, &p)], &disk);
    }
    assert_eq!(
        disk.compactions(),
        2,
        "compaction should trigger once appended bytes exceed snapshot size"
    );
    assert!(
        disk.appends() >= 40,
        "expected ~45 appends before 20 KiB snapshot threshold, got {}",
        disk.appends()
    );
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn range(&mut self, upper: usize) -> usize {
        (self.next() as usize) % upper
    }
}

/// Independent reference model of `FakeIpPool` persistence (without reusing `FakeIpPool` code).
struct Oracle {
    first: u128,
    last: u128,
    offset: u128,
    cycle: bool,
    cap: usize,
    /// Ordered oldest-first `(ip, host)` pairs matching LRU eviction order.
    order: VecDeque<(IpAddr, String)>,
}

impl Oracle {
    fn new(cidr: &str, cap: usize) -> Self {
        let net = IpCidr::parse(cidr).unwrap();
        let IpAddr::V4(v4) = net.addr else {
            panic!("v4 test cidr expected");
        };
        let host_bits = 32 - u32::from(net.prefix);
        let span = (1u128 << host_bits) - 1;
        let base = u128::from(u32::from(v4)) & !span;
        let first = base + 4;
        let last = base | span;
        Self {
            first,
            last,
            offset: first - 1,
            cycle: false,
            cap,
            order: VecDeque::new(),
        }
    }

    fn insert(&mut self, ip: IpAddr, host: String) {
        self.order.retain(|(k, v)| *k != ip && *v != host);
        while self.order.len() >= self.cap {
            self.order.pop_front();
        }
        self.order.push_back((ip, host));
    }

    fn record_miss(&mut self, ip: IpAddr, host: &str, new_offset: u128, new_cycle: bool) {
        self.offset = new_offset;
        self.cycle = new_cycle;
        self.insert(ip, host.to_ascii_lowercase());
    }

    fn flush(&mut self) {
        self.order.clear();
        self.offset = self.first - 1;
        self.cycle = false;
    }

    fn adopt_into(&self, next_cidr: &str) -> Self {
        let mut next = Self::new(next_cidr, self.cap);
        for (ip, host) in &self.order {
            let IpAddr::V4(v4) = *ip else { continue };
            let bits = u128::from(u32::from(v4));
            if (next.first..next.last).contains(&bits) {
                next.insert(*ip, host.clone());
            }
        }
        if self.first == next.first && self.last == next.last {
            next.offset = self.offset;
            next.cycle = self.cycle;
        }
        next
    }

    fn sync_from_snapshot(&mut self, offset: u128, cycle: bool, entries: Vec<(IpAddr, String)>) {
        self.offset = offset;
        self.cycle = cycle;
        self.order = entries.into();
    }

    fn map(&self) -> BTreeMap<IpAddr, String> {
        self.order.iter().cloned().collect()
    }
}

#[test]
fn model_check_random_ops_and_truncation() {
    const CAP: usize = 8;
    const RANGES: [&str; 2] = ["198.18.0.1/28", "198.19.0.1/28"];
    const HOSTS: [&str; 16] = [
        "h0.t", "h1.t", "h2.t", "h3.t", "h4.t", "h5.t", "h6.t", "h7.t", "h8.t", "h9.t", "h10.t",
        "h11.t", "h12.t", "h13.t", "h14.t", "h15.t",
    ];

    for seed in 1u64..=12 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let disk = TestDisk::default();
        let store = FakeIpStore::default();
        let mut generation = store.begin();
        let mut range_idx = 0usize;
        let mut disk_range_idx = 0usize;
        let mut live = pool_sized(RANGES[range_idx], CAP);
        let mut oracle = Oracle::new(RANGES[range_idx], CAP);

        // Checkpoints since the last compaction: `(file_end, expected_offset, expected_cycle, expected_map)`.
        let mut checkpoints: Vec<(usize, u128, bool, BTreeMap<IpAddr, String>)> = Vec::new();

        for step in 0..80 {
            let op = rng.range(100);
            if op < 55 {
                // Allocate or hit a host. Only misses are logged in delta frames, so mirror only
                // misses (not hit-only LRU promotions) in `oracle` between compactions.
                let host = HOSTS[rng.range(HOSTS.len())];
                let before_ver = live.version();
                let ip = live.lookup(host).unwrap();
                if live.version() != before_ver {
                    let (offset, cycle, _) = inspect_pool(&live);
                    oracle.record_miss(ip, host, offset, cycle);
                }
            } else if op < 63 {
                live.flush();
                oracle.flush();
            } else if op < 70 {
                // Range change via adopt (forces compaction on next commit).
                range_idx = 1 - range_idx;
                let next_live = pool_sized(RANGES[range_idx], CAP);
                next_live.adopt(&live);
                live = next_live;
                oracle = oracle.adopt_into(RANGES[range_idx]);
                generation = store.begin();
            } else {
                // Commit (coalesced or compact).
                let mode = if op < 92 {
                    CommitMode::Coalesced
                } else {
                    CommitMode::Compact
                };
                let prev_compactions = disk.compactions();
                store.commit(generation, mode, [(V4, &live)], &disk);
                let compacted = disk.compactions() > prev_compactions;
                if compacted {
                    // Compaction captures live's exact LRU order, so resync `oracle` from `live`.
                    let (off, cyc, entries) = inspect_pool(&live);
                    oracle.sync_from_snapshot(off, cyc, entries);
                    disk_range_idx = range_idx;
                    checkpoints.clear();
                }
                if let Some(raw) = disk.raw_bytes(V4)
                    && checkpoints
                        .last()
                        .is_none_or(|(end, _, _, _)| *end != raw.len())
                {
                    checkpoints.push((raw.len(), oracle.offset, oracle.cycle, oracle.map()));
                }
            }

            // Periodically test random byte truncations of the file on disk.
            if step % 8 == 7
                && let Some(raw) = disk.raw_bytes(V4)
                && !checkpoints.is_empty()
            {
                for _ in 0..8 {
                    let cut = rng.range(raw.len() + 1);
                    let sliced = &raw[..cut];
                    let decoded = decode_frames(sliced, CACHE_MAGIC);
                    let FramedRead::Frames {
                        frames, valid_len, ..
                    } = decoded
                    else {
                        assert!(cut < CACHE_MAGIC.len(), "seed={seed} step={step} cut={cut}");
                        continue;
                    };
                    let expected = checkpoints.iter().rev().find(|(end, _, _, _)| *end <= cut);
                    match expected {
                        None => {
                            assert!(
                                frames.is_empty(),
                                "seed={seed} step={step} cut={cut} had no complete snapshot"
                            );
                        }
                        Some((exp_end, exp_off, exp_cyc, exp_map)) => {
                            assert_eq!(
                                valid_len as usize, *exp_end,
                                "seed={seed} step={step} cut={cut}"
                            );
                            let restored = pool_sized(RANGES[disk_range_idx], CAP);
                            assert_eq!(restored.restore_frames(&frames), Some(frames.len()));
                            let (got_off, got_cyc, got_entries) = inspect_pool(&restored);
                            let got_map: BTreeMap<IpAddr, String> =
                                got_entries.into_iter().collect();
                            assert_eq!(
                                (got_off, got_cyc, &got_map),
                                (*exp_off, *exp_cyc, exp_map),
                                "seed={seed} step={step} cut={cut}"
                            );
                            // Verify bijective consistency between look_back and lookup.
                            for (&ip, host) in &got_map {
                                assert_eq!(restored.look_back(ip).as_deref(), Some(host.as_str()));
                                assert_eq!(restored.lookup(host), Some(ip));
                            }
                        }
                    }
                }
            }
        }
    }
}
