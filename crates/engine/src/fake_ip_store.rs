use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use concord_common::Tasks;
use concord_common::sync::lock;
use concord_dns::{CACHE_MAGIC, FakeIpPool, Resolver};
use concord_platform::HomeDir;
use concord_platform::framed::{
    CommitMode, CommitOutcome, FramedLog, HomeLogStorage, LogStorage, run_coalesced,
};
use tokio_util::sync::CancellationToken;

const FLUSH_INTERVAL: Duration = Duration::from_secs(30);

/// The `store-fake-ip` files of the engine, written by every config's saver in turn. A write
/// holds the store from its snapshot to the rename or append, so the write that lands last is
/// the newest. A change counts as saved only once its write succeeds; a failed one is written
/// again with the next change or the stop, and a failed append forces compaction next time.
#[derive(Default)]
pub(crate) struct FakeIpStore {
    generation: AtomicU64,
    files: Mutex<Files>,
}

struct FileState {
    written_by: u64,
    log: FramedLog,
}

impl FileState {
    fn new(name: &'static str) -> Self {
        Self {
            written_by: 0,
            log: FramedLog::new(name, *CACHE_MAGIC),
        }
    }
}

#[derive(Default)]
struct Files {
    entries: HashMap<&'static str, FileState>,
    saver: Option<(u64, Weak<Resolver>)>,
}

impl Files {
    fn commit<'a>(
        &mut self,
        generation: u64,
        mode: CommitMode,
        pools: impl IntoIterator<Item = (&'static str, &'a FakeIpPool)>,
        storage: &dyn LogStorage,
    ) {
        for (name, pool) in pools {
            let entry = self
                .entries
                .entry(name)
                .or_insert_with(|| FileState::new(name));
            if entry.written_by > generation {
                continue;
            }
            let outcome = entry.log.commit(
                mode,
                pool.has_pending(),
                storage,
                || pool.pending_delta(),
                || pool.pending_snapshot(),
            );
            match outcome {
                CommitOutcome::Unchanged => {}
                CommitOutcome::Saved(version) => {
                    pool.mark_saved(version);
                    entry.written_by = generation;
                }
                CommitOutcome::Failed(err) => {
                    tracing::warn!("[FakeIP] save {name} failed: {err}");
                }
            }
        }
    }

    fn restore<'a>(
        &mut self,
        pools: impl IntoIterator<Item = (&'static str, &'a FakeIpPool)>,
        storage: &dyn LogStorage,
    ) {
        for (name, pool) in pools {
            let entry = self
                .entries
                .entry(name)
                .or_insert_with(|| FileState::new(name));
            if let Ok(false) = entry.log.restore(
                storage,
                |frames| pool.restore_frames(frames),
                |bytes| pool.restore(bytes),
            ) {
                tracing::warn!(
                    "[FakeIP] {name} belongs to another range or is damaged, starting empty"
                );
            }
        }
    }
}

impl FakeIpStore {
    pub(crate) fn begin(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn commit<'a>(
        &self,
        generation: u64,
        mode: CommitMode,
        pools: impl IntoIterator<Item = (&'static str, &'a FakeIpPool)>,
        storage: &dyn LogStorage,
    ) {
        lock(&self.files).commit(generation, mode, pools, storage);
    }

    fn restore_after_saving<'a, 'b>(
        &self,
        saver: Option<(
            u64,
            impl IntoIterator<Item = (&'static str, &'a FakeIpPool)>,
        )>,
        pools: impl IntoIterator<Item = (&'static str, &'b FakeIpPool)>,
        storage: &dyn LogStorage,
    ) {
        let mut files = lock(&self.files);
        if let Some((generation, prev_pools)) = saver {
            files.commit(generation, CommitMode::Compact, prev_pools, storage);
        }
        files.restore(pools, storage);
    }

    pub(crate) fn restore(&self, home: &HomeDir, dns: &Resolver) {
        let saver = lock(&self.files)
            .saver
            .as_ref()
            .and_then(|(generation, saver)| Some((*generation, saver.upgrade()?)));
        let storage = HomeLogStorage::new(home);
        self.restore_after_saving(
            saver
                .as_ref()
                .map(|(generation, saver)| (*generation, saver.fake_ip_pools())),
            dns.fake_ip_pools(),
            &storage,
        );
    }

    fn save(&self, generation: u64, mode: CommitMode, home: &HomeDir, dns: &Resolver) {
        let storage = HomeLogStorage::new(home);
        self.commit(generation, mode, dns.fake_ip_pools(), &storage);
    }
}

pub(crate) fn start(
    store: Arc<FakeIpStore>,
    tasks: &Tasks,
    home: Arc<HomeDir>,
    dns: Arc<Resolver>,
    stop: CancellationToken,
) {
    let generation = store.begin();
    lock(&store.files).saver = Some((generation, Arc::downgrade(&dns)));
    let version = {
        let dns = dns.clone();
        move || dns.fake_ip_version()
    };
    let changed = {
        let dns = dns.clone();
        move || {
            let dns = dns.clone();
            async move { dns.fake_ip_changed().await }
        }
    };
    let save = move |mode: CommitMode| {
        let (store, home, dns) = (store.clone(), home.clone(), dns.clone());
        async move {
            if mode == CommitMode::Compact || dns.has_pending_fake_ip() {
                let _ = tokio::task::spawn_blocking(move || {
                    store.save(generation, mode, &home, &dns);
                })
                .await;
            }
        }
    };
    tasks.spawn_to_end(async move {
        run_coalesced(FLUSH_INTERVAL, stop.cancelled(), version, changed, save).await;
    });
}

#[cfg(test)]
mod tests;
