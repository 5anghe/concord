//! Single owner of MITM module resource files, content-addressed `managed/` namespace, v2 index,
//! file-lifetime pins, and per-module single active refreshes.
//!
//! Async lock order: `Engine.state -> apply_gate -> publish_gate -> Engine.intent`.
//! Sync lock order (never held across `.await`): `ResourceStore.state -> Mitm.state`.
//! The index changes only inside `apply_gate`, in the section that installs the engine composed
//! from it. Resource events are enqueued only under `store.state`, so none of a profile's events
//! follows the change that replaced or closed it.
//! All `SnapshotPin`, `PreparedMitm`, and `CommitOutcome` drops happen outside every state lock.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use concord_common::Tasks;
use concord_common::sync::lock;
use concord_config::MitmDef;
use concord_config::mitm::modules::{AppliedModule, compose};
use concord_group::Fetcher;
use concord_mitm::{
    CommitOutcome, FilePinOwner, Limits, Mitm, PrepareError, PrepareTarget, PreparedMitm,
    SnapshotPin,
};
use concord_platform::HomeDir;
use concord_tls::TrustStore;
use concord_tunnel::ConnTable;
use tokio_util::sync::CancellationToken;

#[path = "fetch.rs"]
mod fetch;
#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;

use super::disk::{
    copy_into_managed, open_and_initialize, persist_index_atomic, sweep_managed_dir,
};
pub use super::index::{FailureReason, FetchFailure, ResourceState};
use super::index::{Index, collect_index_urls, managed_rel, plain_name, staging_dir};
use crate::engine::SHUTDOWN_GRACE;

/// How many module refreshes download at once, whatever the number of modules.
const DOWNLOAD_CONCURRENCY: usize = 4;
use crate::engine::events::OrderedEvents;
use crate::error::Failure;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StoreAccess {
    ReadWrite,
    ReadOnly(&'static str),
}

pub(super) struct Applied {
    pub(super) section: MitmDef,
    pub(super) modules: Vec<AppliedModule>,
    pub(super) limits: Limits,
    pub(super) trust: Arc<TrustStore>,
    pub(super) tasks: Tasks,
}

pub(super) struct ActiveModuleRefresh {
    pub(super) refresh_id: u64,
    pub(super) cancel: CancellationToken,
    pub(super) fetching_urls: HashSet<String>,
}

pub(super) struct ActiveProfile {
    pub(super) applied: Arc<Applied>,
    pub(super) cancel: CancellationToken,
    pub(super) active_refreshes: HashMap<String, ActiveModuleRefresh>,
}

enum Lifecycle {
    Ready,
    Active(ActiveProfile),
    Closed,
}

pub(super) enum Refetch {
    Missing,
    All,
    Module(String),
}

/// What a publish puts in force, its index already on disk.
enum Publish {
    /// The engine in force already reads every file the index names.
    Index(Index),
    Engine(Index, PreparedMitm),
    /// A setup's engine, which may go over an unchanged index.
    Setup(Option<Index>, PreparedMitm),
}

/// A profile's MITM candidate, compiled with its files pinned; dropping it publishes nothing.
pub(crate) struct PreparedApply {
    store: Arc<ResourceStore>,
    mitm: Arc<Mitm>,
    applied: Arc<Applied>,
    prepared: PreparedMitm,
    adopted: Vec<(String, String)>,
}

/// The candidate with the index change it needed on disk, holding `publish_gate`.
pub(crate) struct PersistedApply {
    store: Arc<ResourceStore>,
    mitm: Arc<Mitm>,
    applied: Arc<Applied>,
    prepared: PreparedMitm,
    index: Option<Index>,
    publish: tokio::sync::OwnedMutexGuard<()>,
}

/// An installed profile's sweep, which `publish_gate` covers.
pub(crate) struct PostCommitWork {
    store: Arc<ResourceStore>,
    mitm: Arc<Mitm>,
    index: Option<Index>,
    publish: tokio::sync::OwnedMutexGuard<()>,
}

struct StoreState {
    lifecycle: Lifecycle,
    next_refresh_id: u64,
    index: Index,
    pins: HashMap<String, usize>,
}

pub(crate) struct ResourceStore {
    home: Arc<HomeDir>,
    access: StoreAccess,
    fetcher: Arc<dyn Fetcher>,
    events: OrderedEvents,
    table: Arc<ConnTable>,
    io_tasks: Tasks,
    apply_gate: Arc<tokio::sync::Mutex<()>>,
    pub(crate) publish_gate: Arc<tokio::sync::Mutex<()>>,
    state: Mutex<StoreState>,
    /// One permit per module refresh while it downloads.
    downloads: tokio::sync::Semaphore,
}

impl FilePinOwner for ResourceStore {
    /// Decrements pin counts only; pin drop never triggers filesystem sweeps.
    fn release_files(&self, files: &[String]) {
        let mut state = lock(&self.state);
        for file in files {
            if let Some(count) = state.pins.get_mut(file) {
                *count -= 1;
                if *count == 0 {
                    state.pins.remove(file);
                }
            }
        }
    }
}

pub(crate) struct StoreHandles {
    pub(crate) home: Arc<HomeDir>,
    pub(crate) fetcher: Arc<dyn Fetcher>,
    pub(crate) events: OrderedEvents,
    pub(crate) table: Arc<ConnTable>,
    pub(crate) io_tasks: Tasks,
    pub(crate) apply_gate: Arc<tokio::sync::Mutex<()>>,
}

impl ResourceStore {
    pub(crate) fn open(handles: StoreHandles) -> Arc<ResourceStore> {
        let (access, index) = open_and_initialize(&handles.home);
        Arc::new(ResourceStore {
            home: handles.home,
            access,
            fetcher: handles.fetcher,
            events: handles.events,
            table: handles.table,
            io_tasks: handles.io_tasks,
            apply_gate: handles.apply_gate,
            publish_gate: Arc::new(tokio::sync::Mutex::new(())),
            state: Mutex::new(StoreState {
                lifecycle: Lifecycle::Ready,
                next_refresh_id: 0,
                index,
                pins: HashMap::new(),
            }),
            downloads: tokio::sync::Semaphore::new(DOWNLOAD_CONCURRENCY),
        })
    }

    pub(super) fn home(&self) -> &Arc<HomeDir> {
        &self.home
    }

    pub(super) fn access(&self) -> StoreAccess {
        self.access
    }

    pub(crate) fn stored(&self, url: &str) -> Option<String> {
        lock(&self.state)
            .index
            .urls
            .get(url)
            .and_then(|entry| entry.file.as_deref().map(managed_rel))
    }

    pub(super) fn state_of_for_module(
        &self,
        module_name: &str,
        url: &str,
    ) -> (Option<String>, ResourceState, Option<FetchFailure>) {
        let state = lock(&self.state);
        let entry = state.index.urls.get(url).cloned().unwrap_or_default();
        let fetching = match &state.lifecycle {
            Lifecycle::Active(profile) => profile
                .active_refreshes
                .get(module_name)
                .is_some_and(|refresh| refresh.fetching_urls.contains(url)),
            Lifecycle::Ready | Lifecycle::Closed => false,
        };
        let status = if fetching {
            ResourceState::Fetching
        } else if entry.error.is_some() {
            ResourceState::Failed
        } else if entry.file.is_some() {
            ResourceState::Ok
        } else {
            ResourceState::Missing
        };
        (entry.file.as_deref().map(managed_rel), status, entry.error)
    }

    pub(super) fn applied(&self) -> Option<Arc<Applied>> {
        let state = lock(&self.state);
        match &state.lifecycle {
            Lifecycle::Active(profile) => Some(profile.applied.clone()),
            Lifecycle::Ready | Lifecycle::Closed => None,
        }
    }

    fn ensure_open_locked(state: &StoreState) -> Result<(), Failure> {
        if matches!(state.lifecycle, Lifecycle::Closed) {
            return Err(Failure::core("MITM resource store is closed"));
        }
        Ok(())
    }

    /// Unique in the process: a store closed on this directory may still be unlinking its own.
    pub(super) fn next_staging_path() -> String {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        format!("{}/r{}-{seq}.tmp", staging_dir(), std::process::id())
    }

    fn pin_files_locked(
        self: &Arc<Self>,
        pins: &mut HashMap<String, usize>,
        files: Vec<String>,
    ) -> Arc<SnapshotPin> {
        let mut unique = Vec::new();
        for file in files {
            if plain_name(&file) && !unique.contains(&file) {
                *pins.entry(file.clone()).or_insert(0) += 1;
                unique.push(file);
            }
        }
        let owner: Weak<dyn FilePinOwner> = Arc::downgrade(self) as Weak<dyn FilePinOwner>;
        SnapshotPin::new(owner, unique)
    }

    /// Composes the profile from `candidate`, or the index in force, and pins every file it
    /// reads, all under `state`. The target is built after the unlock: a profile with MITM off
    /// drops its pin there, which takes the lock again.
    fn pinned_target(
        self: &Arc<Self>,
        mut state: MutexGuard<'_, StoreState>,
        candidate: Option<&Index>,
        applied: &Applied,
        adopted: &[(String, String)],
    ) -> PrepareTarget {
        let StoreState { index, pins, .. } = &mut *state;
        let index = candidate.unwrap_or(index);
        let adopted_map: HashMap<&str, &str> = adopted
            .iter()
            .map(|(url, file)| (url.as_str(), file.as_str()))
            .collect();
        let resolve_file = |url: &str| -> Option<String> {
            index
                .urls
                .get(url)
                .and_then(|e| e.file.as_deref())
                .or_else(|| adopted_map.get(url).copied())
                .map(str::to_string)
        };
        let pinned_files = std::cell::RefCell::new(Vec::new());
        let composed = compose(&applied.section, &applied.modules, |url| {
            let file = resolve_file(url)?;
            pinned_files.borrow_mut().push(file.clone());
            Some(managed_rel(&file))
        });
        let mut pinned_files = pinned_files.into_inner();
        let mut inline_files = HashMap::new();
        for module in applied.modules.iter().filter(|m| m.in_force()) {
            for item in &module.def.inline_files {
                inline_files.insert(item.file.clone(), item.content.as_bytes().to_vec());
            }
            for attachment in module.spec.attachments.values() {
                if plain_name(attachment) {
                    pinned_files.push(attachment.clone());
                }
            }
        }
        let pin = self.pin_files_locked(pins, pinned_files);
        drop(state);
        PrepareTarget::from_def(
            composed,
            applied.limits,
            Arc::clone(&applied.trust),
            pin,
            inline_files,
        )
    }

    /// Copies adoptable legacy host files into `managed/` and compiles the profile with every
    /// file it reads pinned. Publishes nothing. Caller holds `apply_gate`.
    pub(super) async fn prepare_apply(
        self: &Arc<Self>,
        mitm: Arc<Mitm>,
        applied: Arc<Applied>,
    ) -> Result<PreparedApply, Failure> {
        let (target, adopted) = self.stage(&applied).await?;
        let prepared = mitm
            .prepare(target, &applied.tasks)
            .await
            .map_err(|err| match err {
                PrepareError::Aborted(detail) => Failure::core(detail),
            })?;
        Ok(PreparedApply {
            store: Arc::clone(self),
            mitm,
            applied,
            prepared,
            adopted,
        })
    }

    /// The copy runs in a blocking task that owns `publish_gate`, which a cancelled caller
    /// leaves held until the copy ends.
    async fn stage(
        self: &Arc<Self>,
        applied: &Arc<Applied>,
    ) -> Result<(PrepareTarget, Vec<(String, String)>), Failure> {
        let mut adopt_candidates: Vec<(String, String)> = Vec::new();
        {
            let state = lock(&self.state);
            Self::ensure_open_locked(&state)?;
            if self.access == StoreAccess::ReadWrite {
                for module in &applied.modules {
                    for (url, file) in &module.spec.adopt_resources {
                        if plain_name(file)
                            && !state.index.urls.get(url).is_some_and(|e| e.file.is_some())
                            && !adopt_candidates.iter().any(|(u, _)| u == url)
                        {
                            adopt_candidates.push((url.clone(), file.clone()));
                        }
                    }
                }
            }
            if adopt_candidates.is_empty() {
                let target = self.pinned_target(state, None, applied, &[]);
                return Ok((target, Vec::new()));
            }
        }

        let publish = self.publish_gate.clone().lock_owned().await;
        let store = Arc::clone(self);
        let staging = Arc::clone(applied);
        applied
            .tasks
            .spawn_blocking(move || {
                let _publish = publish;
                let mut adopted = Vec::new();
                for (url, legacy_file) in adopt_candidates {
                    let managed_name =
                        copy_into_managed(&store.home, &url, &legacy_file).map_err(|err| {
                            tracing::warn!(
                                url = %url,
                                file = %legacy_file,
                                error = %err,
                                "[MITM] failed to adopt legacy resource into managed/"
                            );
                            Failure::core(format!(
                                "MITM failed to adopt legacy resource {legacy_file}: {err}"
                            ))
                        })?;
                    adopted.push((url, managed_name));
                }
                let target = store.pinned_target(lock(&store.state), None, &staging, &adopted);
                Ok((target, adopted))
            })
            .await
            .map_err(|err| Failure::core(format!("MITM prepare staging aborted: {err}")))?
    }

    /// Puts `publish` in force in one `store.state` section. Caller holds `publish_gate`.
    fn install_locked(
        state: &mut StoreState,
        publish: Publish,
        mitm: &Mitm,
        tasks: &Tasks,
    ) -> Option<CommitOutcome> {
        let (index, prepared) = match publish {
            Publish::Index(index) => {
                state.index = index;
                return None;
            }
            Publish::Engine(index, prepared) => (Some(index), prepared),
            Publish::Setup(index, prepared) => (index, prepared),
        };
        if let Some(index) = index {
            state.index = index;
        }
        let outcome = mitm.commit(prepared, tasks.clone());
        for error in &outcome.errors {
            tracing::warn!("[MITM] {error}");
        }
        Some(outcome)
    }

    /// Removes the files in `managed/` that neither `index` nor a pin holds. Caller holds
    /// `publish_gate`.
    fn sweep_unpinned(&self, index: &Index) {
        let pinned: HashSet<String> = lock(&self.state).pins.keys().cloned().collect();
        sweep_managed_dir(&self.home, index, &pinned);
    }

    fn cancel_active_profile(&self) {
        let state = lock(&self.state);
        if let Lifecycle::Active(profile) = &state.lifecycle {
            profile.cancel.cancel();
        }
    }

    fn close_locked_and_retire(&self, mitm: &Arc<Mitm>) {
        let (prev_profile, retired) = {
            let mut state = lock(&self.state);
            let prev = take_active_and_cancel(&mut state.lifecycle, Lifecycle::Closed);
            let retired = mitm.close();
            (prev, retired)
        };
        drop((prev_profile, retired));
    }

    /// Cancels active work on this store, waits on `publish_gate` until any in-flight publisher
    /// exits, marks the store `Closed`, and closes `mitm` before returning.
    pub(crate) async fn close_async(&self, mitm: &Arc<Mitm>) {
        self.cancel_active_profile();
        let lock_fut = self.publish_gate.clone().lock_owned();
        tokio::pin!(lock_fut);
        let publish = loop {
            tokio::select! {
                guard = &mut lock_fut => break guard,
                () = tokio::time::sleep(SHUTDOWN_GRACE) => {
                    tracing::warn!(
                        "[MITM] close still waiting for active resource publish after {SHUTDOWN_GRACE:?}"
                    );
                }
            }
        };
        self.close_locked_and_retire(mitm);
        drop(publish);
    }
}

impl PreparedApply {
    /// Writes the index change the candidate needs, if any, before anything retires the profile
    /// in force.
    pub(super) async fn persist(self) -> Result<PersistedApply, Failure> {
        let PreparedApply {
            store,
            mitm,
            applied,
            prepared,
            adopted,
        } = self;
        let publish = store.publish_gate.clone().lock_owned().await;
        let writer = Arc::clone(&store);
        let writing = Arc::clone(&applied);
        let (index, publish) = store
            .io_tasks
            .spawn_blocking(move || {
                let candidate_index = {
                    let state = lock(&writer.state);
                    ResourceStore::ensure_open_locked(&state)?;
                    if writer.access == StoreAccess::ReadWrite {
                        let mut candidate = state.index.clone();
                        let mut changed = false;
                        for (url, file) in adopted {
                            let entry = candidate.urls.entry(url).or_default();
                            if entry.file.is_none() {
                                entry.file = Some(file);
                                entry.error = None;
                                changed = true;
                            }
                        }
                        if writing.section.enable
                            && writing.section.modules_listed
                            && collect_index_urls(&mut candidate, &writing.modules)
                        {
                            changed = true;
                        }
                        changed.then_some(candidate)
                    } else {
                        None
                    }
                };
                let index = candidate_index
                    .map(|candidate| {
                        persist_index_atomic(&writer.home, &candidate).map(|()| candidate)
                    })
                    .transpose()
                    .map_err(|err| {
                        tracing::warn!(error = %err, "[MITM] failed to persist profile index");
                        Failure::core(format!("MITM profile index persistence failed: {err}"))
                    })?;
                Ok::<_, Failure>((index, publish))
            })
            .await
            .map_err(|err| Failure::core(format!("MITM profile persist task aborted: {err}")))??;
        Ok(PersistedApply {
            store,
            mitm,
            applied,
            prepared,
            index,
            publish,
        })
    }
}

impl PersistedApply {
    /// Has the commit put the host's word on the CA it trusts in force with the section.
    pub(super) fn trusting(self, fingerprint: Option<String>) -> Self {
        PersistedApply {
            prepared: self.prepared.trusting(fingerprint),
            ..self
        }
    }

    pub(super) fn commit(self) -> PostCommitWork {
        let PersistedApply {
            store,
            mitm,
            applied,
            prepared,
            index,
            publish,
        } = self;
        let retired = {
            let mut state = lock(&store.state);
            let prev_profile = take_active_and_cancel(&mut state.lifecycle, Lifecycle::Ready);
            let setup = Publish::Setup(index.clone(), prepared);
            let outcome = ResourceStore::install_locked(&mut state, setup, &mitm, &applied.tasks);
            state.lifecycle = Lifecycle::Active(ActiveProfile {
                applied,
                cancel: CancellationToken::new(),
                active_refreshes: HashMap::new(),
            });
            (outcome, prev_profile)
        };
        store.table.set_closed_capacity(mitm.capture_entries());
        drop(retired);
        PostCommitWork {
            store,
            mitm,
            index,
            publish,
        }
    }
}

impl PostCommitWork {
    /// Sweeps what the new index and pins no longer hold, then fetches the files still missing.
    pub(super) async fn finish(self) {
        let PostCommitWork {
            store,
            mitm,
            index,
            publish,
        } = self;
        if let Some(index) = index {
            let sweeper = Arc::clone(&store);
            let _ = store
                .io_tasks
                .spawn_blocking(move || {
                    let _publish = publish;
                    sweeper.sweep_unpinned(&index);
                })
                .await;
        } else {
            drop(publish);
        }
        let _ = store.fill(mitm, Refetch::Missing);
    }
}

fn take_active_and_cancel(lifecycle: &mut Lifecycle, next: Lifecycle) -> Option<ActiveProfile> {
    match std::mem::replace(lifecycle, next) {
        Lifecycle::Active(profile) => {
            profile.cancel.cancel();
            Some(profile)
        }
        Lifecycle::Ready | Lifecycle::Closed => None,
    }
}
