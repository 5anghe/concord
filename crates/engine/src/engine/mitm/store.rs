//! Single owner of MITM module resource files, content-addressed `managed/` namespace, v2 index,
//! file-lifetime pins, and per-module single active refreshes.
//!
//! Async lock order: `Engine.state -> apply_gate -> publish_gate -> Engine.intent`.
//! Sync lock order (never held across `.await`): `ResourceStore.state -> Mitm.state`.
//! All `SnapshotPin`, `PreparedMitm`, and `CommitOutcome` drops happen outside every state lock.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use concord_common::Tasks;
use concord_common::sync::lock;
use concord_config::MitmDef;
use concord_config::mitm::modules::{AppliedModule, MANAGED_DIR, compose};
use concord_group::Fetcher;
use concord_mitm::{FilePinOwner, Limits, Mitm, SnapshotPin};
use concord_platform::HomeDir;
use concord_tls::TrustStore;
use concord_tunnel::ConnTable;
use tokio_util::sync::CancellationToken;

#[path = "fetch.rs"]
mod fetch;
#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;

#[cfg(test)]
pub(crate) use super::disk::OpenFaults;
#[cfg(test)]
use super::disk::{StoreTestHooks, SyncPauseHook, wait_async_hook};
use super::disk::{
    copy_into_managed, open_and_initialize, persist_index_atomic, sweep_managed_dir,
};
pub use super::index::{FailureReason, FetchFailure, ResourceState};
use super::index::{Index, collect_index_urls, managed_rel, plain_name, staging_dir};
use super::lease::{DirLease, PublishGate, PublishGateGuard};
use crate::engine::SHUTDOWN_GRACE;
use crate::engine::events::{GenerationGate, OrderedEvents};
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
    pub(super) generation: u64,
    pub(super) applied: Arc<Applied>,
    pub(super) installed_rev: u64,
    pub(super) gen_cancel: CancellationToken,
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

pub(super) struct CommitInput {
    pub(super) prepared: concord_mitm::PreparedMitm,
    pub(super) pin: Arc<SnapshotPin>,
    pub(super) candidate_rev: u64,
    pub(super) persisted: ProfilePersistOutcome,
    pub(super) applied: Arc<Applied>,
}

pub(super) enum ProfilePersistOutcome {
    IndexUnchanged { recompose: bool },
    Persisted { index: Index, recompose: bool },
}

impl ProfilePersistOutcome {
    fn needs_recompose(&self) -> bool {
        match self {
            ProfilePersistOutcome::IndexUnchanged { recompose }
            | ProfilePersistOutcome::Persisted { recompose, .. } => *recompose,
        }
    }
}

pub(super) struct StagedPrepare {
    pub(super) composed: MitmDef,
    pub(super) inline_files: HashMap<String, Vec<u8>>,
    pub(super) pin: Arc<SnapshotPin>,
    pub(super) candidate_rev: u64,
    pub(super) adopted: Vec<(String, String)>,
}

pub(super) struct RefreshSnapshot {
    pub(super) composed: MitmDef,
    pub(super) inline_files: HashMap<String, Vec<u8>>,
    pub(super) pin: Arc<SnapshotPin>,
    pub(super) rev: u64,
}

pub(super) enum RefreshCommitOutcome {
    Installed,
    Stale,
    RetryStaleBase,
}

pub(super) struct PostCommitWork {
    store: Arc<ResourceStore>,
    mitm: Arc<Mitm>,
    applied: Arc<Applied>,
    generation: u64,
    persisted: ProfilePersistOutcome,
    publish: PublishGateGuard,
}

pub(super) struct ExternalPermit {
    pub(super) fetch_seq: u64,
    pub(super) _lease: DirLease,
}

struct StoreState {
    lifecycle: Lifecycle,
    next_gen: u64,
    next_refresh_id: u64,
    next_fetch_seq: u64,
    index_rev: u64,
    index: Index,
    url_committed_seq: HashMap<String, u64>,
    pins: HashMap<String, usize>,
}

pub(crate) struct ResourceStore {
    home: Arc<HomeDir>,
    access: StoreAccess,
    lease: DirLease,
    fetcher: Arc<dyn Fetcher>,
    events: OrderedEvents,
    table: Arc<ConnTable>,
    io_tasks: Tasks,
    apply_gate: Arc<tokio::sync::Mutex<()>>,
    pub(crate) publish_gate: Arc<PublishGate>,
    state: Mutex<StoreState>,
    staging_seq: AtomicU64,
    #[cfg(test)]
    pub(crate) hooks: StoreTestHooks,
}

impl FilePinOwner for ResourceStore {
    /// Decrements pin counts only; pin drop never triggers filesystem sweeps.
    fn release_files(&self, files: &[String]) {
        {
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
        #[cfg(test)]
        if let Some(cb) = lock(&self.hooks.on_last_pin_drop).clone() {
            cb(files);
        }
    }
}

impl GenerationGate for ResourceStore {
    fn is_active_gen(&self, generation: u64) -> bool {
        let state = lock(&self.state);
        matches!(
            &state.lifecycle,
            Lifecycle::Active(profile)
                if profile.generation == generation && !profile.gen_cancel.is_cancelled()
        )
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
    pub(super) fn acquire_lease(
        home: &HomeDir,
        wait: std::time::Duration,
    ) -> Result<DirLease, Failure> {
        DirLease::acquire(&home.join(MANAGED_DIR), wait)
    }

    pub(super) fn open_with_lease(
        handles: StoreHandles,
        lease: DirLease,
        #[cfg(test)] faults: OpenFaults,
    ) -> Arc<ResourceStore> {
        let (access, index) = open_and_initialize(
            &handles.home,
            #[cfg(test)]
            faults,
        );
        Arc::new(ResourceStore {
            home: handles.home,
            access,
            lease,
            fetcher: handles.fetcher,
            events: handles.events,
            table: handles.table,
            io_tasks: handles.io_tasks,
            apply_gate: handles.apply_gate,
            publish_gate: PublishGate::new(),
            state: Mutex::new(StoreState {
                lifecycle: Lifecycle::Ready,
                next_gen: 0,
                next_refresh_id: 0,
                next_fetch_seq: 0,
                index_rev: 0,
                index,
                url_committed_seq: HashMap::new(),
                pins: HashMap::new(),
            }),
            staging_seq: AtomicU64::new(0),
            #[cfg(test)]
            hooks: StoreTestHooks::default(),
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

    pub(super) fn applied(&self) -> Option<(u64, Arc<Applied>)> {
        let state = lock(&self.state);
        match &state.lifecycle {
            Lifecycle::Active(profile) => Some((profile.generation, profile.applied.clone())),
            Lifecycle::Ready | Lifecycle::Closed => None,
        }
    }

    /// Allocates `fetch_seq` at actual download start for an already-admitted ReadWrite refresh.
    pub(super) fn try_admit_external_url(
        &self,
        generation: u64,
        attempt_cancel: &CancellationToken,
    ) -> Option<ExternalPermit> {
        let mut state = lock(&self.state);
        match &state.lifecycle {
            Lifecycle::Active(profile)
                if profile.generation == generation
                    && !profile.gen_cancel.is_cancelled()
                    && !attempt_cancel.is_cancelled() =>
            {
                state.next_fetch_seq += 1;
                Some(ExternalPermit {
                    fetch_seq: state.next_fetch_seq,
                    _lease: self.lease.clone(),
                })
            }
            _ => None,
        }
    }

    pub(super) fn next_staging_path(&self) -> String {
        let seq = self.staging_seq.fetch_add(1, Ordering::Relaxed);
        format!("{}/r{}-{seq}.tmp", staging_dir(), std::process::id())
    }

    fn pin_files_locked(
        self: &Arc<Self>,
        state: &mut StoreState,
        files: Vec<String>,
    ) -> Arc<SnapshotPin> {
        let mut unique = Vec::new();
        for file in files {
            if plain_name(&file) && !unique.contains(&file) {
                *state.pins.entry(file.clone()).or_insert(0) += 1;
                unique.push(file);
            }
        }
        let owner: Weak<dyn FilePinOwner> = Arc::downgrade(self) as Weak<dyn FilePinOwner>;
        SnapshotPin::new_with_lease(owner, unique, Some(self.lease.clone().into_any()))
    }

    /// Single source of truth assembling composed rules, inline scripts, and file pins under
    /// `store.state` so every file referenced by `compose` is guaranteed to be pinned.
    fn snapshot_and_pin_locked(
        self: &Arc<Self>,
        state: &mut StoreState,
        section: &MitmDef,
        modules: &[AppliedModule],
        adopted: &[(String, String)],
    ) -> (MitmDef, HashMap<String, Vec<u8>>, Arc<SnapshotPin>, u64) {
        let rev = state.index_rev;
        let adopted_map: HashMap<&str, &str> = adopted
            .iter()
            .map(|(url, file)| (url.as_str(), file.as_str()))
            .collect();
        let resolve_file = |url: &str| -> Option<String> {
            state
                .index
                .urls
                .get(url)
                .and_then(|e| e.file.as_deref())
                .or_else(|| adopted_map.get(url).copied())
                .map(str::to_string)
        };
        let pinned_files = std::cell::RefCell::new(Vec::new());
        let composed = compose(section, modules, |url| {
            let file = resolve_file(url)?;
            pinned_files.borrow_mut().push(file.clone());
            Some(managed_rel(&file))
        });
        let mut pinned_files = pinned_files.into_inner();
        let mut inline_files = HashMap::new();
        for module in modules.iter().filter(|m| m.in_force()) {
            for item in &module.def.inline_files {
                inline_files.insert(item.file.clone(), item.content.as_bytes().to_vec());
            }
            for attachment in module.spec.attachments.values() {
                if plain_name(attachment) {
                    pinned_files.push(attachment.clone());
                }
            }
        }
        let pin = self.pin_files_locked(state, pinned_files);
        (composed, inline_files, pin, rev)
    }

    /// Snapshots index + inline files + pins in one store lock for same-generation refresh.
    pub(super) fn snapshot_for_refresh(
        self: &Arc<Self>,
        generation: u64,
        applied: &Applied,
    ) -> Option<RefreshSnapshot> {
        let mut state = lock(&self.state);
        match &state.lifecycle {
            Lifecycle::Active(profile)
                if profile.generation == generation && state.index_rev > profile.installed_rev => {}
            _ => return None,
        }
        let (composed, inline_files, pin, rev) =
            self.snapshot_and_pin_locked(&mut state, &applied.section, &applied.modules, &[]);
        Some(RefreshSnapshot {
            composed,
            inline_files,
            pin,
            rev,
        })
    }

    /// Stages a new profile under `apply_gate`: copies adoptable legacy host files into `managed/`
    /// with an owned `publish_gate` moved into the blocking task, collects inline scripts in memory
    /// only, and pins all referenced files in a single `store.state` transaction.
    pub(super) async fn stage_profile_prepare(
        self: &Arc<Self>,
        section: MitmDef,
        modules: Vec<AppliedModule>,
        tasks: &Tasks,
    ) -> Result<StagedPrepare, Failure> {
        let mut adopt_candidates: Vec<(String, String)> = Vec::new();
        {
            let state = lock(&self.state);
            if matches!(state.lifecycle, Lifecycle::Closed) {
                return Err(Failure::core("MITM resource store is closed"));
            }
            if self.access == StoreAccess::ReadWrite {
                for module in &modules {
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
        }

        let staged = if adopt_candidates.is_empty() {
            self.finish_staged_prepare(&section, &modules, Vec::new())?
        } else {
            #[cfg(test)]
            wait_async_hook(&self.hooks.after_collect_adopt_before_gate).await;
            let publish = self.publish_gate.lock_owned().await;
            let store = Arc::clone(self);
            let lease = self.lease.clone();
            tasks
                .spawn_blocking(move || -> Result<StagedPrepare, Failure> {
                    let _publish = publish;
                    let _lease = lease;
                    if matches!(lock(&store.state).lifecycle, Lifecycle::Closed) {
                        return Err(Failure::core("MITM resource store is closed"));
                    }
                    #[cfg(test)]
                    fetch::wait_sync_hook(&store.hooks.pause_in_adopt);
                    let mut adopted = Vec::new();
                    for (url, legacy_file) in adopt_candidates {
                        let managed_name =
                            copy_into_managed(&store.home, &store, &url, &legacy_file).map_err(
                                |err| {
                                    tracing::warn!(
                                        url = %url,
                                        file = %legacy_file,
                                        error = %err,
                                        "[MITM] failed to adopt legacy resource into managed/"
                                    );
                                    Failure::core(format!(
                                        "MITM failed to adopt legacy resource {legacy_file}: {err}"
                                    ))
                                },
                            )?;
                        adopted.push((url, managed_name));
                    }
                    store.finish_staged_prepare(&section, &modules, adopted)
                })
                .await
                .map_err(|err| Failure::core(format!("MITM prepare staging aborted: {err}")))??
        };
        #[cfg(test)]
        wait_async_hook(&self.hooks.after_stage_prepare).await;
        Ok(staged)
    }

    fn finish_staged_prepare(
        self: &Arc<Self>,
        section: &MitmDef,
        modules: &[AppliedModule],
        adopted: Vec<(String, String)>,
    ) -> Result<StagedPrepare, Failure> {
        let mut state = lock(&self.state);
        if matches!(state.lifecycle, Lifecycle::Closed) {
            return Err(Failure::core("MITM resource store is closed"));
        }
        let (composed, inline_files, pin, candidate_rev) =
            self.snapshot_and_pin_locked(&mut state, section, modules, &adopted);
        Ok(StagedPrepare {
            composed,
            inline_files,
            pin,
            candidate_rev,
            adopted,
        })
    }

    /// Persists any candidate index change (adopt or URL prune) inside `publish_gate` BEFORE the
    /// engine retires the previous `Applied` profile, mutates options, or emits `Change::Applied`.
    pub(super) async fn persist_profile_candidate(
        self: &Arc<Self>,
        section: MitmDef,
        modules: Vec<AppliedModule>,
        candidate_rev: u64,
        adopted: Vec<(String, String)>,
        publish: PublishGateGuard,
    ) -> Result<(PublishGateGuard, ProfilePersistOutcome), Failure> {
        let store = Arc::clone(self);
        let lease = self.lease.clone();
        self.io_tasks
            .spawn_blocking(move || {
                let _lease = lease;
                let (recompose, candidate_index) = {
                    let state = lock(&store.state);
                    if matches!(state.lifecycle, Lifecycle::Closed) {
                        return Err(Failure::core("MITM resource store is closed"));
                    }
                    let recompose = state.index_rev > candidate_rev;
                    let candidate_index = if store.access == StoreAccess::ReadWrite {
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
                        if section.enable
                            && section.modules_listed
                            && collect_index_urls(&mut candidate, &modules)
                        {
                            changed = true;
                        }
                        changed.then_some(candidate)
                    } else {
                        None
                    };
                    (recompose, candidate_index)
                };
                if let Some(candidate) = candidate_index {
                    #[cfg(test)]
                    fetch::wait_sync_hook(&store.hooks.pause_in_profile_persist);
                    persist_index_atomic(&store.home, &candidate, &store).map_err(|err| {
                        tracing::warn!(error = %err, "[MITM] failed to persist profile index");
                        Failure::core(format!("MITM profile index persistence failed: {err}"))
                    })?;
                    Ok((
                        publish,
                        ProfilePersistOutcome::Persisted {
                            index: candidate,
                            recompose,
                        },
                    ))
                } else {
                    Ok((publish, ProfilePersistOutcome::IndexUnchanged { recompose }))
                }
            })
            .await
            .map_err(|err| Failure::core(format!("MITM profile persist task aborted: {err}")))?
    }

    pub(super) fn commit_profile_locked(
        self: &Arc<Self>,
        mitm: &Arc<Mitm>,
        input: CommitInput,
        publish: PublishGateGuard,
    ) -> PostCommitWork {
        let CommitInput {
            prepared,
            pin,
            candidate_rev,
            persisted,
            applied,
        } = input;
        let (generation, retired_commit, retired_profile) = {
            let mut state = lock(&self.state);
            assert!(
                !matches!(state.lifecycle, Lifecycle::Closed),
                "publish_gate held continuously since persist_profile_candidate prevents close"
            );
            if let ProfilePersistOutcome::Persisted { index, .. } = &persisted {
                state.index = index.clone();
                state.index_rev += 1;
            }
            let prev_profile = take_active_and_cancel(&mut state.lifecycle, Lifecycle::Ready);
            state.next_gen += 1;
            let generation = state.next_gen;

            let outcome = mitm
                .commit(prepared, applied.tasks.clone())
                .unwrap_or_else(|stale| {
                    unreachable!("apply_gate prevents refresh races during commit: {stale:?}")
                });
            for error in &outcome.errors {
                tracing::warn!("[MITM] {error}");
            }
            state.lifecycle = Lifecycle::Active(ActiveProfile {
                generation,
                applied: Arc::clone(&applied),
                installed_rev: if persisted.needs_recompose() {
                    candidate_rev
                } else {
                    state.index_rev
                },
                gen_cancel: CancellationToken::new(),
                active_refreshes: HashMap::new(),
            });
            (generation, outcome, prev_profile)
        };
        self.table.set_closed_capacity(mitm.capture_entries());
        drop((retired_commit, pin, retired_profile));

        PostCommitWork {
            store: Arc::clone(self),
            mitm: Arc::clone(mitm),
            applied,
            generation,
            persisted,
            publish,
        }
    }

    pub(super) async fn finish_post_commit(work: PostCommitWork) {
        let PostCommitWork {
            store,
            mitm,
            applied,
            generation,
            persisted,
            publish,
        } = work;
        let recompose = match persisted {
            ProfilePersistOutcome::Persisted { index, recompose } => {
                let sweep_store = Arc::clone(&store);
                let lease = store.lease.clone();
                let _ = store
                    .io_tasks
                    .spawn_blocking(move || {
                        let _publish = publish;
                        let _lease = lease;
                        let pinned: HashSet<String> =
                            lock(&sweep_store.state).pins.keys().cloned().collect();
                        sweep_managed_dir(&sweep_store.home, &index, &pinned);
                    })
                    .await;
                recompose
            }
            ProfilePersistOutcome::IndexUnchanged { recompose } => {
                drop(publish);
                recompose
            }
        };
        if recompose {
            let recompose_store = Arc::clone(&store);
            let recompose_mitm = Arc::clone(&mitm);
            let recompose_applied = Arc::clone(&applied);
            applied.tasks.spawn_to_end(async move {
                recompose_store
                    .recompose_and_install(&recompose_mitm, generation, &recompose_applied)
                    .await;
            });
        }
        store.fill(mitm, generation, applied, Refetch::Missing);
    }

    /// Commits a same-generation refresh candidate under `apply_gate` (`store.state -> Mitm.state`).
    pub(super) fn commit_refresh(
        self: &Arc<Self>,
        mitm: &Arc<Mitm>,
        generation: u64,
        candidate_rev: u64,
        prepared: concord_mitm::PreparedMitm,
        pin: Arc<SnapshotPin>,
        tasks: Tasks,
    ) -> RefreshCommitOutcome {
        let retired_pin_or_outcome = {
            let mut state = lock(&self.state);
            let Lifecycle::Active(profile) = &mut state.lifecycle else {
                drop(state);
                drop((prepared, pin));
                return RefreshCommitOutcome::Stale;
            };
            if profile.generation != generation || candidate_rev <= profile.installed_rev {
                drop(state);
                drop((prepared, pin));
                return RefreshCommitOutcome::Stale;
            }
            match mitm.commit(prepared, tasks) {
                Ok(outcome) => {
                    profile.installed_rev = candidate_rev;
                    outcome
                }
                Err(stale) => {
                    drop(state);
                    drop((stale, pin));
                    return RefreshCommitOutcome::RetryStaleBase;
                }
            }
        };
        for error in &retired_pin_or_outcome.errors {
            tracing::warn!("[MITM] {error}");
        }
        self.table.set_closed_capacity(mitm.capture_entries());
        drop((retired_pin_or_outcome, pin));
        RefreshCommitOutcome::Installed
    }

    fn cancel_active_generation(&self) {
        let state = lock(&self.state);
        if let Lifecycle::Active(profile) = &state.lifecycle {
            profile.gen_cancel.cancel();
        }
    }

    fn close_locked_and_retire(&self, mitm: &Arc<Mitm>) {
        let (prev_profile, retired) = {
            let mut state = lock(&self.state);
            let prev = take_active_and_cancel(&mut state.lifecycle, Lifecycle::Closed);
            let retired = mitm.close();
            (prev, retired)
        };
        #[cfg(test)]
        if let Some(cb) = lock(&self.hooks.on_timeline_event).clone() {
            cb("store_closed");
        }
        drop((prev_profile, retired));
    }

    /// Cancels active work on this store, yields on `publish_gate` until any in-flight publisher
    /// exits, marks the store `Closed`, and closes `mitm` before returning.
    pub(crate) async fn close_async(&self, mitm: &Arc<Mitm>) {
        self.cancel_active_generation();
        let publish = self.publish_gate.lock_owned().await;
        self.close_locked_and_retire(mitm);
        drop(publish);
    }

    pub(crate) async fn shutdown_async(&self, mitm: &Arc<Mitm>) {
        self.cancel_active_generation();
        let lock_fut = self.publish_gate.lock_owned();
        tokio::pin!(lock_fut);
        let publish = loop {
            tokio::select! {
                guard = &mut lock_fut => break guard,
                () = tokio::time::sleep(SHUTDOWN_GRACE) => {
                    tracing::warn!(
                        "[MITM] shutdown still waiting for active resource publish after {SHUTDOWN_GRACE:?}"
                    );
                }
            }
        };
        self.close_locked_and_retire(mitm);
        drop(publish);
    }
}

fn take_active_and_cancel(lifecycle: &mut Lifecycle, next: Lifecycle) -> Option<ActiveProfile> {
    match std::mem::replace(lifecycle, next) {
        Lifecycle::Active(profile) => {
            profile.gen_cancel.cancel();
            Some(profile)
        }
        Lifecycle::Ready | Lifecycle::Closed => None,
    }
}
