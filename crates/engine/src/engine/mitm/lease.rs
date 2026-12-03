//! Process-level exclusive lease on a canonical MITM `managed/` directory.
//!
//! Ensures at most one [`super::store::ResourceStore`] (plus its live [`SnapshotPin`] handles and
//! blocking I/O tasks) owns a given home directory's managed resource namespace at a time.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use concord_common::sync::lock;

use crate::error::Failure;

pub(super) const DIR_LEASE_WAIT: Duration = Duration::from_secs(25);

pub(crate) type PublishGateGuard = tokio::sync::OwnedMutexGuard<()>;

struct LeaseSlot {
    held: Mutex<bool>,
    freed: Condvar,
}

static DIR_LEASES: OnceLock<Mutex<HashMap<PathBuf, Arc<LeaseSlot>>>> = OnceLock::new();

fn table() -> &'static Mutex<HashMap<PathBuf, Arc<LeaseSlot>>> {
    DIR_LEASES.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Resolves the deepest existing ancestor of `path` and reattaches remaining components so two
/// paths pointing at the same home directory share one lease key even before `managed/` exists.
pub(super) fn canonical_dir_key(path: &Path) -> PathBuf {
    let mut existing = path;
    let mut tail = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            break;
        };
        existing = parent;
    }
    let mut base = std::fs::canonicalize(existing).unwrap_or_else(|_| existing.to_path_buf());
    for name in tail.into_iter().rev() {
        base.push(name);
    }
    base
}

struct DirLeaseInner {
    key: PathBuf,
    slot: Arc<LeaseSlot>,
}

impl Drop for DirLeaseInner {
    fn drop(&mut self) {
        {
            let mut held = lock(&self.slot.held);
            *held = false;
            self.slot.freed.notify_all();
        }
        let mut map = lock(table());
        if let Some(current) = map.get(&self.key)
            && Arc::ptr_eq(current, &self.slot)
            && Arc::strong_count(&self.slot) == 2
        {
            map.remove(&self.key);
        }
    }
}

/// Shared handle keeping the process-level directory lease held across the store, blocking I/O
/// tasks, and every active [`concord_mitm::SnapshotPin`].
#[derive(Clone)]
pub(super) struct DirLease(Arc<DirLeaseInner>);

impl DirLease {
    pub(super) fn acquire(managed_dir: &Path, timeout: Duration) -> Result<Self, Failure> {
        let key = canonical_dir_key(managed_dir);
        let slot = {
            let mut map = lock(table());
            map.entry(key.clone())
                .or_insert_with(|| {
                    Arc::new(LeaseSlot {
                        held: Mutex::new(false),
                        freed: Condvar::new(),
                    })
                })
                .clone()
        };
        let deadline = Instant::now() + timeout;
        let mut held = lock(&slot.held);
        while *held {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return Err(Failure::core(format!(
                    "timed out waiting for MITM resource directory lease after {timeout:?}"
                )));
            };
            let (guard, result) = slot
                .freed
                .wait_timeout(held, remaining)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            held = guard;
            if *held && result.timed_out() {
                return Err(Failure::core(format!(
                    "timed out waiting for MITM resource directory lease after {timeout:?}"
                )));
            }
        }
        *held = true;
        drop(held);
        Ok(DirLease(Arc::new(DirLeaseInner { key, slot })))
    }

    pub(super) fn into_any(self) -> Arc<dyn std::any::Any + Send + Sync> {
        self.0
    }
}
