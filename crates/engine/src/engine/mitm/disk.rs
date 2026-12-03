//! Disk initialization, unified typed `managed/` claim, streaming copy-only v1 migration,
//! atomic index persistence, and two-point regular-file `managed/` sweep helpers.

use std::collections::HashSet;
use std::io::{self, Read as _, Write as _};
use std::sync::Arc;

use concord_config::mitm::modules::{
    MANAGED_DIR, RESOURCES_DIR, is_managed_file_name, stored_name_of,
};
use concord_platform::{HomeDir, HomeEntry};
use sha2::{Digest as _, Sha256};

use super::index::{
    Index, MANAGED_MARKER, STAGING_SUBDIR, index_path, managed_path, marker_path, plain_name,
    resource_path, staging_dir,
};
use super::store::{ResourceStore, StoreAccess};

const MANAGED_MARKER_BYTES: &[u8] = b"concord-mitm-managed-v1\n";

/// Owns a private temporary file in `mitm/resources/.staging/` and always attempts to unlink that
/// staging path on drop (a harmless `NotFound` after a successful rename into `managed/`).
pub(super) struct StagedFileGuard {
    home: Arc<HomeDir>,
    path: String,
}

impl StagedFileGuard {
    pub(super) fn new(home: Arc<HomeDir>, path: String) -> Self {
        StagedFileGuard { home, path }
    }

    pub(super) fn path(&self) -> &str {
        &self.path
    }
}

impl Drop for StagedFileGuard {
    fn drop(&mut self) {
        let _ = self.home.remove_file(self.home.join(&self.path));
    }
}

/// Creates a private (`0o600` on Unix) staging file and immediately binds its cleanup guard.
pub(super) fn create_staged_file(
    home: Arc<HomeDir>,
    staging_rel: String,
) -> io::Result<(std::fs::File, StagedFileGuard)> {
    let full = home.join(&staging_rel);
    let file = home.create_new_file(&full)?;
    let guard = StagedFileGuard::new(home, staging_rel);
    Ok((file, guard))
}

enum ManagedDirState {
    Missing,
    Empty,
    Claimed,
    Unclaimed(&'static str),
}

enum IndexLoad {
    LoadedV2(Index),
    MigrateV1(Index),
    Fresh,
    Unknown(&'static str),
}

pub(super) fn open_and_initialize(home: &Arc<HomeDir>) -> (StoreAccess, Index) {
    let dir_state = inspect_managed_dir(home);
    let loaded = load_index_state(home, &dir_state);

    let index = match loaded {
        IndexLoad::Unknown(reason) => return (StoreAccess::ReadOnly(reason), Index::default()),
        IndexLoad::Fresh | IndexLoad::LoadedV2(_) | IndexLoad::MigrateV1(_) => {
            if let Err(reason) = claim_managed_dir(home, dir_state) {
                return (StoreAccess::ReadOnly(reason), Index::default());
            }
            let _ = home.remove_dir_confined(home.join(staging_dir()));
            match loaded {
                IndexLoad::Fresh => {
                    let fresh = Index::default();
                    if let Err(reason) =
                        write_index_on_open(home, &fresh, "init_index_write_failed")
                    {
                        return (StoreAccess::ReadOnly(reason), Index::default());
                    }
                    fresh
                }
                IndexLoad::MigrateV1(v1) => {
                    let migrated = match migrate_v1_copy_only(home, v1) {
                        Ok(index) => index,
                        Err(reason) => return (StoreAccess::ReadOnly(reason), Index::default()),
                    };
                    if let Err(reason) =
                        write_index_on_open(home, &migrated, "migration_persist_failed")
                    {
                        return (StoreAccess::ReadOnly(reason), Index::default());
                    }
                    migrated
                }
                IndexLoad::LoadedV2(mut v2) => {
                    if v2.prune_invalid_managed() {
                        #[cfg(test)]
                        let write = if test_faults::take(home, test_faults::Fault::PrunePersist) {
                            Err(io::Error::other("simulated prune persist failure"))
                        } else {
                            replace_index_file(home, &v2)
                        };
                        #[cfg(not(test))]
                        let write = replace_index_file(home, &v2);
                        if let Err(reason) = map_open_index_write(write, "prune_persist_failed") {
                            return (StoreAccess::ReadOnly(reason), v2);
                        }
                    }
                    v2
                }
                IndexLoad::Unknown(_) => unreachable!("handled above"),
            }
        }
    };

    sweep_managed_dir(home, &index, &HashSet::new());
    (StoreAccess::ReadWrite, index)
}

fn load_index_state(home: &HomeDir, dir_state: &ManagedDirState) -> IndexLoad {
    match home.read(home.join(index_path())) {
        Ok(bytes) => match Index::read_v2_or_v1(&bytes) {
            Some((index, true)) => IndexLoad::MigrateV1(index),
            Some((index, false)) => IndexLoad::LoadedV2(index),
            None => {
                tracing::warn!(
                    "[MITM] module-resources.json could not be decoded; opening read-only"
                );
                IndexLoad::Unknown("index_corrupt")
            }
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if matches!(dir_state, ManagedDirState::Missing) && !has_existing_legacy_entries(home) {
                IndexLoad::Fresh
            } else {
                tracing::warn!(
                    "[MITM] module-resources.json missing with existing managed/ or legacy data; opening read-only"
                );
                IndexLoad::Unknown("index_missing_with_data")
            }
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                "[MITM] failed to read module-resources.json; opening read-only"
            );
            IndexLoad::Unknown("index_unreadable")
        }
    }
}

fn verify_regular_marker(home: &HomeDir) -> bool {
    let path = home.join(marker_path());
    home.is_regular_file(&path).unwrap_or(false)
        && home
            .read(&path)
            .is_ok_and(|bytes| bytes == MANAGED_MARKER_BYTES)
}

fn inspect_managed_dir(home: &HomeDir) -> ManagedDirState {
    match home.open_read_entry(home.join(MANAGED_DIR)) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => ManagedDirState::Missing,
        Ok(HomeEntry::Dir(dir)) => match dir.read_entries() {
            Ok(entries) if entries.is_empty() => ManagedDirState::Empty,
            Ok(_entries) => {
                if !verify_regular_marker(home) {
                    tracing::warn!(
                        "[MITM] managed/ directory is non-empty without a valid regular .concord-managed marker; opening read-only"
                    );
                    return ManagedDirState::Unclaimed("unclaimed_managed_dir");
                }
                ManagedDirState::Claimed
            }
            Err(err) => {
                tracing::warn!(error = %err, "[MITM] failed to list managed/ dir; opening read-only");
                ManagedDirState::Unclaimed("unclaimed_managed_dir")
            }
        },
        Ok(HomeEntry::File { .. }) | Err(_) => {
            tracing::warn!("[MITM] managed/ path is not a readable directory; opening read-only");
            ManagedDirState::Unclaimed("unclaimed_managed_dir")
        }
    }
}

fn has_existing_legacy_entries(home: &HomeDir) -> bool {
    match home.open_read_entry(home.join(RESOURCES_DIR)) {
        Ok(HomeEntry::Dir(dir)) => match dir.read_entries() {
            Ok(entries) => entries
                .into_iter()
                .any(|(name, is_dir)| !is_dir && name != MANAGED_MARKER && name != STAGING_SUBDIR),
            Err(_) => true,
        },
        Ok(HomeEntry::File { .. }) => true,
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

fn claim_managed_dir(home: &HomeDir, dir_state: ManagedDirState) -> Result<(), &'static str> {
    match dir_state {
        ManagedDirState::Unclaimed(reason) => Err(reason),
        ManagedDirState::Missing => {
            if let Err(err) = home.create_dir_all(home.join(MANAGED_DIR)) {
                tracing::warn!(error = %err, "[MITM] failed to create managed/ dir; opening read-only");
                return Err("managed_dir_create_failed");
            }
            ensure_managed_dir_durable(home)
        }
        ManagedDirState::Empty | ManagedDirState::Claimed => ensure_managed_dir_durable(home),
    }
}

/// Re-confirms all three durability prerequisites (parent dir sync, regular marker atomic write
/// + fsync, managed dir sync) on initial claim and every reopen.
fn ensure_managed_dir_durable(home: &HomeDir) -> Result<(), &'static str> {
    if let Err(err) = home.sync_dir(home.join(RESOURCES_DIR)) {
        tracing::warn!(error = %err, "[MITM] failed to sync managed/ parent dir; opening read-only");
        return Err("dir_sync_failed");
    }
    #[cfg(test)]
    if test_faults::take(home, test_faults::Fault::ParentDirSync) {
        return Err("dir_sync_failed");
    }
    if let Err(err) = home.write_atomic(home.join(marker_path()), MANAGED_MARKER_BYTES) {
        tracing::warn!(error = %err, "[MITM] failed to write .concord-managed marker; opening read-only");
        return Err("marker_write_failed");
    }
    if let Err(err) = home.sync_dir(home.join(MANAGED_DIR)) {
        tracing::warn!(error = %err, "[MITM] failed to sync managed/ dir; opening read-only");
        return Err("dir_sync_failed");
    }
    #[cfg(test)]
    if test_faults::take(home, test_faults::Fault::ManagedDirSync) {
        return Err("dir_sync_failed");
    }
    Ok(())
}

fn replace_index_file(home: &HomeDir, index: &Index) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(index).map_err(io::Error::other)?;
    home.replace_atomic(home.join(index_path()), &bytes)
        .map_err(io::Error::from)
}

fn map_open_index_write(res: io::Result<()>, err_tag: &'static str) -> Result<(), &'static str> {
    if let Err(err) = res {
        tracing::warn!(error = %err, "[MITM] failed to persist index during open; opening read-only");
        return Err(err_tag);
    }
    Ok(())
}

fn write_index_on_open(
    home: &HomeDir,
    index: &Index,
    err_tag: &'static str,
) -> Result<(), &'static str> {
    map_open_index_write(replace_index_file(home, index), err_tag)
}

/// Places a synced staging file into `managed/<managed_name>` and confirms `managed/` directory
/// durability. Even when a content-addressed file already exists, `managed/` is still synced so
/// an earlier uncertain rename cannot skip directory durability.
pub(super) fn place_staged_into_managed(
    home: &HomeDir,
    guard: &StagedFileGuard,
    managed_name: &str,
) -> io::Result<()> {
    let target = home.join(managed_path(managed_name));
    if !home.is_regular_file(&target)? {
        home.rename_file(home.join(guard.path()), &target)?;
    }
    home.sync_dir(home.join(MANAGED_DIR))?;
    #[cfg(test)]
    if test_faults::take(home, test_faults::Fault::ManagedDirSync) {
        return Err(io::Error::other("simulated managed/ dir sync failure"));
    }
    Ok(())
}

/// Streams a legacy file through a bounded 64 KiB buffer into a private staging file while
/// computing SHA-256, syncs content, and places it into `managed/<64-hex>[.<ext>]`.
pub(super) fn stream_copy_to_managed(
    home: &Arc<HomeDir>,
    staging_rel: String,
    legacy_file: &str,
    url: &str,
) -> io::Result<String> {
    let mut src = home.open_read(home.join(resource_path(legacy_file)))?;
    let (mut dst, guard) = create_staged_file(Arc::clone(home), staging_rel)?;
    #[cfg(test)]
    if test_faults::take(home, test_faults::Fault::Copy) {
        return Err(io::Error::other("simulated copy failure"));
    }
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        hasher.update(chunk);
        dst.write_all(chunk)?;
    }
    dst.sync_all()?;
    drop(dst);
    let managed = stored_name_of(url, &hasher.finalize());
    place_staged_into_managed(home, &guard, &managed)?;
    Ok(managed)
}

/// Copy-only v1 -> v2 migration: streams readable `plain_name` files into `managed/` with a
/// bounded buffer and never deletes legacy files. On any copy/sync error (including `NotFound`),
/// leaves the v1 index intact on disk for retry rather than persisting a degraded v2 index.
fn migrate_v1_copy_only(home: &Arc<HomeDir>, mut candidate: Index) -> Result<Index, &'static str> {
    let mut seq = 0u64;
    for (url, entry) in &mut candidate.urls {
        let Some(old_name) = entry.file.clone() else {
            continue;
        };
        if !plain_name(&old_name) {
            tracing::warn!(
                url = %url,
                file = %old_name,
                "[MITM] dropping non-plain legacy resource entry during v1 migration"
            );
            entry.file = None;
            continue;
        }
        seq += 1;
        let staging = format!("{}/m{}-{seq}.tmp", staging_dir(), std::process::id());
        match stream_copy_to_managed(home, staging, &old_name, url) {
            Ok(managed) => entry.file = Some(managed),
            Err(err) => {
                tracing::warn!(
                    url = %url,
                    file = %old_name,
                    error = %err,
                    "[MITM] legacy resource copy failed during v1 migration; preserving v1 index"
                );
                return Err("migration_copy_failed");
            }
        }
    }
    Ok(candidate)
}

pub(super) fn copy_into_managed(
    home: &Arc<HomeDir>,
    store: &ResourceStore,
    url: &str,
    legacy_file: &str,
) -> io::Result<String> {
    stream_copy_to_managed(home, store.next_staging_path(), legacy_file, url)
}

pub(super) fn persist_index_atomic(home: &HomeDir, index: &Index) -> io::Result<()> {
    replace_index_file(home, index)?;
    #[cfg(test)]
    if test_faults::take(home, test_faults::Fault::IndexDirSync) {
        return Err(io::Error::other("simulated parent dir sync failure"));
    }
    Ok(())
}

/// Unlinks only verified regular files inside `managed/` strictly matching
/// `<64-hex>[.<1..=8 alnum ext>]` that are neither referenced by `persisted_index` nor pinned.
pub(super) fn sweep_managed_dir(home: &HomeDir, persisted_index: &Index, pinned: &HashSet<String>) {
    let Ok(HomeEntry::Dir(dir)) = home.open_read_entry(home.join(MANAGED_DIR)) else {
        return;
    };
    let Ok(entries) = dir.read_entries() else {
        return;
    };
    let used = persisted_index.used_files();
    for (name, is_dir) in entries {
        if is_dir || !is_managed_file_name(&name) {
            continue;
        }
        if used.contains(&name) || pinned.contains(&name) {
            continue;
        }
        let path = home.join(managed_path(&name));
        if home.is_regular_file(&path).unwrap_or(false) {
            let _ = home.remove_file(&path);
        }
    }
}

#[cfg(test)]
pub(crate) mod test_faults {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, OnceLock};

    use concord_common::sync::lock;
    use concord_platform::HomeDir;

    use super::super::lease::canonical_dir_key;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Fault {
        ParentDirSync,
        ManagedDirSync,
        Copy,
        PrunePersist,
        IndexDirSync,
        StagingSync,
    }

    static TABLE: OnceLock<Mutex<HashMap<PathBuf, Vec<Fault>>>> = OnceLock::new();

    fn table() -> &'static Mutex<HashMap<PathBuf, Vec<Fault>>> {
        TABLE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub(crate) fn arm(root: &Path, fault: Fault) {
        let key = canonical_dir_key(root);
        lock(table()).entry(key).or_default().push(fault);
    }

    pub(crate) fn take(home: &HomeDir, fault: Fault) -> bool {
        let key = canonical_dir_key(home.root());
        let mut map = lock(table());
        let Some(faults) = map.get_mut(&key) else {
            return false;
        };
        let Some(pos) = faults.iter().position(|f| *f == fault) else {
            return false;
        };
        faults.remove(pos);
        if faults.is_empty() {
            map.remove(&key);
        }
        true
    }
}
