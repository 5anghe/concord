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

#[derive(Default)]
pub(crate) struct PublishGate {
    locked: Mutex<bool>,
    freed_async: tokio::sync::Notify,
    #[cfg(test)]
    on_wait_enter: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
}

pub(crate) struct PublishGateGuard {
    gate: Arc<PublishGate>,
}

impl PublishGate {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    #[cfg(test)]
    pub(crate) fn set_on_wait_enter(&self, tx: tokio::sync::oneshot::Sender<()>) {
        *lock(&self.on_wait_enter) = Some(tx);
    }

    pub(crate) async fn lock_owned(self: &Arc<Self>) -> PublishGateGuard {
        loop {
            let notified = self.freed_async.notified();
            tokio::pin!(notified);
            {
                let mut locked = lock(&self.locked);
                if !*locked {
                    *locked = true;
                    return PublishGateGuard {
                        gate: Arc::clone(self),
                    };
                }
                notified.as_mut().enable();
            }
            #[cfg(test)]
            if let Some(tx) = lock(&self.on_wait_enter).take() {
                let _ = tx.send(());
            }
            notified.await;
        }
    }
}

impl Drop for PublishGateGuard {
    fn drop(&mut self) {
        {
            let mut locked = lock(&self.gate.locked);
            *locked = false;
        }
        self.gate.freed_async.notify_waiters();
    }
}

struct LeaseSlot {
    held: Mutex<bool>,
    freed: Condvar,
}

static DIR_LEASES: OnceLock<Mutex<HashMap<PathBuf, Arc<LeaseSlot>>>> = OnceLock::new();

#[cfg(test)]
static DIR_LEASE_WAIT_HOOKS: OnceLock<Mutex<HashMap<PathBuf, tokio::sync::oneshot::Sender<()>>>> =
    OnceLock::new();

#[cfg(test)]
pub(crate) fn set_dir_lease_wait_hook(managed_dir: &Path, tx: tokio::sync::oneshot::Sender<()>) {
    let key = canonical_dir_key(managed_dir);
    lock(DIR_LEASE_WAIT_HOOKS.get_or_init(|| Mutex::new(HashMap::new()))).insert(key, tx);
}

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
            #[cfg(test)]
            if let Some(hooks) = DIR_LEASE_WAIT_HOOKS.get()
                && let Some(tx) = lock(hooks).remove(&key)
            {
                let _ = tx.send(());
            }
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
