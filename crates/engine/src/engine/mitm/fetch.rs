//! Per-module single active refresh, private `.staging/` downloads, `publish_gate`-serialized
//! durability chain (`fsync -> rename -> fsync(managed/) -> write_atomic(index) -> sweep`), and
//! `apply_gate`-serialized same-generation recompose/install.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use concord_common::sync::lock;
use concord_common::{ResourceKind, ResourcePhase, ResourceUpdate};
use concord_config::mitm::modules::stored_name_of;
use concord_mitm::{Mitm, PrepareTarget};
use tokio_util::sync::CancellationToken;

use super::super::disk::{
    StagedFileGuard, create_staged_file, persist_index_atomic, place_staged_into_managed,
    sweep_managed_dir,
};
use super::super::index::{FailureReason, FetchFailure, Index};
use super::{
    ActiveModuleRefresh, Applied, Lifecycle, Refetch, ResourceStore, StoreAccess, StoreState,
};
use crate::resources::{StagedDownloadError, download_into_sink, rule_set_request};

enum StagedUrlOutcome {
    Ready {
        url: String,
        managed_name: String,
        guard: StagedFileGuard,
    },
    Failed {
        url: String,
        error: FetchFailure,
    },
}

enum DownloadOutcome {
    Staged(StagedUrlOutcome),
    PersistFailed(FetchFailure),
    Cancelled,
}

enum RefreshInput {
    Staged(Vec<StagedUrlOutcome>),
    PersistFailed(FetchFailure),
}

enum TerminalPhase {
    Silent,
    Emit(ResourcePhase),
}

#[derive(Default)]
struct StagedBatch {
    any_index_change: bool,
    any_content_change: bool,
    first_failure: Option<FetchFailure>,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn read_only_failure(reason: &'static str) -> FetchFailure {
    FetchFailure::new(
        FailureReason::Other,
        None,
        format!("MITM resource store is read-only ({reason})"),
    )
}

struct RefreshPlan {
    module_name: String,
    refresh_id: u64,
    cancel: CancellationToken,
    urls: Vec<String>,
}

impl ResourceStore {
    pub(in super::super) fn fill(
        self: &Arc<Self>,
        mitm: Arc<Mitm>,
        generation: u64,
        applied: Arc<Applied>,
        which: Refetch,
    ) {
        let plans = self.plan_module_refreshes_locked(generation, &applied, which);
        for RefreshPlan {
            module_name,
            refresh_id,
            cancel,
            urls,
        } in plans
        {
            let store = Arc::clone(self);
            let mitm = Arc::clone(&mitm);
            let applied = Arc::clone(&applied);
            let tasks = applied.tasks.clone();
            tasks.spawn_to_end(async move {
                store
                    .run_module_refresh(
                        mitm,
                        generation,
                        applied,
                        module_name,
                        refresh_id,
                        cancel,
                        urls,
                    )
                    .await;
            });
        }
    }

    fn plan_module_refreshes_locked(
        self: &Arc<Self>,
        generation: u64,
        applied: &Applied,
        which: Refetch,
    ) -> Vec<RefreshPlan> {
        let mut state = lock(&self.state);
        let Lifecycle::Active(profile) = &mut state.lifecycle else {
            return Vec::new();
        };
        if profile.generation != generation || profile.gen_cancel.is_cancelled() {
            return Vec::new();
        }
        let gen_cancel = profile.gen_cancel.clone();
        let read_only = match self.access() {
            StoreAccess::ReadOnly(reason) => Some(reason),
            StoreAccess::ReadWrite => None,
        };
        let mut candidates: Vec<(String, Vec<String>)> = Vec::new();
        for module in applied.modules.iter().filter(|m| m.in_force()) {
            let selected = match &which {
                Refetch::Missing | Refetch::All => true,
                Refetch::Module(name) => module.spec.name == *name,
            };
            if !selected {
                continue;
            }
            let mut urls = Vec::new();
            let mut seen = HashSet::new();
            for res in &module.def.resources {
                if !seen.insert(res.url.as_str()) {
                    continue;
                }
                let need = match &which {
                    Refetch::Missing => !state
                        .index
                        .urls
                        .get(&res.url)
                        .is_some_and(|entry| entry.file.is_some()),
                    Refetch::All | Refetch::Module(_) => true,
                };
                if need {
                    urls.push(res.url.clone());
                }
            }
            if !urls.is_empty() {
                candidates.push((module.spec.name.clone(), urls));
            }
        }
        // Reject ReadOnly at first external admission: zero `.staging/`, zero HTTP calls.
        if let Some(reason) = read_only {
            let detail = read_only_failure(reason).detail;
            for (module_name, _) in candidates {
                self.enqueue_event(&module_name, ResourcePhase::Failed(detail.clone()));
            }
            return Vec::new();
        }
        let mut plans = Vec::with_capacity(candidates.len());
        for (module_name, urls) in candidates {
            state.next_refresh_id += 1;
            let refresh_id = state.next_refresh_id;
            let cancel = gen_cancel.child_token();
            let fetching_urls: HashSet<String> = urls.iter().cloned().collect();
            if let Lifecycle::Active(profile) = &mut state.lifecycle
                && let Some(prev) = profile.active_refreshes.insert(
                    module_name.clone(),
                    ActiveModuleRefresh {
                        refresh_id,
                        cancel: cancel.clone(),
                        fetching_urls,
                    },
                )
            {
                prev.cancel.cancel();
            }
            self.enqueue_event(&module_name, ResourcePhase::Updating);
            plans.push(RefreshPlan {
                module_name,
                refresh_id,
                cancel,
                urls,
            });
        }
        plans
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "single module refresh task carrying explicit ownership tokens"
    )]
    async fn run_module_refresh(
        self: Arc<Self>,
        mitm: Arc<Mitm>,
        generation: u64,
        applied: Arc<Applied>,
        module_name: String,
        refresh_id: u64,
        cancel: CancellationToken,
        urls: Vec<String>,
    ) {
        let mut staged = Vec::with_capacity(urls.len());
        let mut persist_err = None;
        for url in urls {
            if !self.is_refresh_admitted(generation, &cancel) {
                drop(staged);
                self.cancel_owned_refresh(generation, &module_name, refresh_id);
                return;
            }
            match self.download_one(&url, &cancel).await {
                DownloadOutcome::Staged(item) => staged.push(item),
                DownloadOutcome::PersistFailed(err) => {
                    persist_err = Some(err);
                    break;
                }
                DownloadOutcome::Cancelled => {
                    drop(staged);
                    self.cancel_owned_refresh(generation, &module_name, refresh_id);
                    return;
                }
            }
        }
        let input = match persist_err {
            Some(err) => {
                drop(staged);
                RefreshInput::PersistFailed(err)
            }
            None => RefreshInput::Staged(staged),
        };

        if self
            .settle_refresh_in_gate(generation, &module_name, refresh_id, &cancel, input)
            .await
        {
            self.recompose_and_install(&mitm, generation, &applied)
                .await;
        }
    }

    fn cancel_owned_refresh(self: &Arc<Self>, generation: u64, module_name: &str, refresh_id: u64) {
        let mut state = lock(&self.state);
        self.finish_owned_refresh_locked(
            &mut state,
            generation,
            module_name,
            refresh_id,
            TerminalPhase::Silent,
        );
    }

    fn finish_owned_refresh_locked(
        self: &Arc<Self>,
        state: &mut StoreState,
        generation: u64,
        module_name: &str,
        refresh_id: u64,
        terminal: TerminalPhase,
    ) {
        if let Lifecycle::Active(profile) = &mut state.lifecycle
            && profile.generation == generation
            && profile
                .active_refreshes
                .get(module_name)
                .is_some_and(|active| active.refresh_id == refresh_id)
        {
            profile.active_refreshes.remove(module_name);
            if let TerminalPhase::Emit(phase) = terminal {
                self.enqueue_event(module_name, phase);
            }
        }
    }

    async fn download_one(
        self: &Arc<Self>,
        url: &str,
        cancel: &CancellationToken,
    ) -> DownloadOutcome {
        if cancel.is_cancelled() {
            return DownloadOutcome::Cancelled;
        }
        let staging_rel = self.next_staging_path();
        let home = Arc::clone(&self.home);
        let lease = self.lease.clone();
        let created = self
            .io_tasks
            .spawn_blocking(move || {
                let _lease = lease;
                create_staged_file(home, staging_rel)
            })
            .await;
        let (std_file, guard) = match created {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => return DownloadOutcome::PersistFailed(FetchFailure::local(err)),
            Err(err) => {
                return DownloadOutcome::PersistFailed(FetchFailure::other(err.to_string()));
            }
        };
        let req = rule_set_request(url);
        let download_fut =
            download_into_sink(&*self.fetcher, req, tokio::fs::File::from_std(std_file));
        let downloaded = tokio::select! {
            biased;
            () = cancel.cancelled() => return DownloadOutcome::Cancelled,
            res = download_fut => res,
        };
        match downloaded {
            Ok((digest, file)) => {
                if let Err(err) = file.sync_all().await {
                    return DownloadOutcome::PersistFailed(FetchFailure::local(err));
                }
                #[cfg(test)]
                if super::super::disk::test_faults::take(
                    &self.home,
                    super::super::disk::test_faults::Fault::StagingSync,
                ) {
                    return DownloadOutcome::PersistFailed(FetchFailure::local(
                        std::io::Error::other("simulated staging sync_all failure"),
                    ));
                }
                drop(file);
                let managed_name = stored_name_of(url, &digest);
                DownloadOutcome::Staged(StagedUrlOutcome::Ready {
                    url: url.to_string(),
                    managed_name,
                    guard,
                })
            }
            Err(StagedDownloadError::LocalWrite(err)) => {
                DownloadOutcome::PersistFailed(FetchFailure::local(err))
            }
            Err(StagedDownloadError::Remote(err)) => {
                DownloadOutcome::Staged(StagedUrlOutcome::Failed {
                    url: url.to_string(),
                    error: FetchFailure::of(err),
                })
            }
        }
    }

    async fn settle_refresh_in_gate(
        self: &Arc<Self>,
        generation: u64,
        module_name: &str,
        refresh_id: u64,
        cancel: &CancellationToken,
        input: RefreshInput,
    ) -> bool {
        let publish = tokio::select! {
            biased;
            () = cancel.cancelled() => {
                drop(input);
                self.cancel_owned_refresh(generation, module_name, refresh_id);
                return false;
            }
            guard = self.publish_gate.clone().lock_owned() => guard,
        };
        let store = Arc::clone(self);
        let module_name = module_name.to_string();
        let cancel = cancel.clone();
        self.io_tasks
            .spawn_blocking(move || {
                let _publish = publish;
                store.settle_refresh_blocking(generation, &module_name, refresh_id, &cancel, input)
            })
            .await
            .unwrap_or(false)
    }

    fn settle_refresh_blocking(
        self: &Arc<Self>,
        generation: u64,
        module_name: &str,
        refresh_id: u64,
        cancel: &CancellationToken,
        input: RefreshInput,
    ) -> bool {
        match input {
            RefreshInput::PersistFailed(err) => {
                self.settle_persist_failure_locked(
                    generation,
                    module_name,
                    refresh_id,
                    cancel,
                    err,
                );
                false
            }
            RefreshInput::Staged(staged) => {
                self.publish_staged_blocking(generation, module_name, refresh_id, cancel, staged)
            }
        }
    }

    fn settle_persist_failure_locked(
        self: &Arc<Self>,
        generation: u64,
        module_name: &str,
        refresh_id: u64,
        cancel: &CancellationToken,
        err: FetchFailure,
    ) {
        let mut state = lock(&self.state);
        let terminal = if Self::is_refresh_live_locked(&state, generation, cancel) {
            TerminalPhase::Emit(ResourcePhase::Failed(err.detail))
        } else {
            TerminalPhase::Silent
        };
        self.finish_owned_refresh_locked(&mut state, generation, module_name, refresh_id, terminal);
    }

    fn publish_staged_blocking(
        self: &Arc<Self>,
        generation: u64,
        module_name: &str,
        refresh_id: u64,
        cancel: &CancellationToken,
        staged: Vec<StagedUrlOutcome>,
    ) -> bool {
        let mut candidate_index = {
            let mut state = lock(&self.state);
            if !Self::is_refresh_live_locked(&state, generation, cancel) {
                self.finish_owned_refresh_locked(
                    &mut state,
                    generation,
                    module_name,
                    refresh_id,
                    TerminalPhase::Silent,
                );
                return false;
            }
            state.index.clone()
        };

        let batch = match self.apply_staged_items(&mut candidate_index, staged) {
            Ok(batch) => batch,
            Err(err) => {
                self.settle_persist_failure_locked(
                    generation,
                    module_name,
                    refresh_id,
                    cancel,
                    err,
                );
                return false;
            }
        };

        if batch.any_index_change
            && let Err(err) = persist_index_atomic(&self.home, &candidate_index)
        {
            self.settle_persist_failure_locked(
                generation,
                module_name,
                refresh_id,
                cancel,
                FetchFailure::local(err),
            );
            return false;
        }

        let (persisted_index, pinned): (Option<Index>, HashSet<String>) = {
            let mut state = lock(&self.state);
            if batch.any_index_change {
                state.index = candidate_index.clone();
                if batch.any_content_change {
                    state.index_rev += 1;
                }
            }
            let phase = match batch.first_failure {
                Some(err) => ResourcePhase::Failed(err.detail),
                None if batch.any_content_change => ResourcePhase::Updated,
                None => ResourcePhase::Unchanged,
            };
            self.finish_owned_refresh_locked(
                &mut state,
                generation,
                module_name,
                refresh_id,
                TerminalPhase::Emit(phase),
            );
            let pinned = state.pins.keys().cloned().collect();
            (batch.any_index_change.then_some(candidate_index), pinned)
        };

        if let Some(persisted) = persisted_index {
            sweep_managed_dir(&self.home, &persisted, &pinned);
        }

        batch.any_content_change
    }

    fn apply_staged_items(
        &self,
        candidate_index: &mut Index,
        staged: Vec<StagedUrlOutcome>,
    ) -> Result<StagedBatch, FetchFailure> {
        let mut batch = StagedBatch::default();
        let now = unix_now();
        for item in staged {
            match item {
                StagedUrlOutcome::Ready {
                    url,
                    managed_name,
                    guard,
                } => {
                    place_staged_into_managed(&self.home, &guard, &managed_name)
                        .map_err(FetchFailure::local)?;
                    let entry = candidate_index.urls.entry(url).or_default();
                    let changed = entry.file.as_deref() != Some(managed_name.as_str());
                    if changed || entry.error.is_some() || entry.fetched_at.is_none() {
                        entry.file = Some(managed_name);
                        entry.error = None;
                        entry.fetched_at = Some(now);
                        batch.any_index_change = true;
                    }
                    batch.any_content_change |= changed;
                }
                StagedUrlOutcome::Failed { url, error } => {
                    if batch.first_failure.is_none() {
                        batch.first_failure = Some(error.clone());
                    }
                    let entry = candidate_index.urls.entry(url).or_default();
                    entry.error = Some(error);
                    batch.any_index_change = true;
                }
            }
        }
        Ok(batch)
    }

    pub(super) async fn recompose_and_install(
        self: &Arc<Self>,
        mitm: &Arc<Mitm>,
        generation: u64,
        applied: &Arc<Applied>,
    ) {
        let _apply = self.apply_gate.lock().await;
        let Some(super::RefreshSnapshot {
            composed,
            inline_files,
            pin,
            rev: candidate_rev,
        }) = self.snapshot_for_refresh(generation, applied)
        else {
            return;
        };
        let target = PrepareTarget::from_def(
            composed,
            applied.limits,
            Arc::clone(&applied.trust),
            Arc::clone(&pin),
            inline_files,
        );
        let prepared = match mitm.prepare(target, &applied.tasks).await {
            Ok(prepared) => prepared,
            Err(err) => {
                tracing::warn!(error = %err, "[MITM] refresh prepare failed");
                return;
            }
        };
        self.commit_refresh(
            mitm,
            generation,
            candidate_rev,
            prepared,
            pin,
            applied.tasks.clone(),
        );
    }

    fn enqueue_event(&self, module_name: &str, phase: ResourcePhase) {
        self.events.enqueue_mitm_resource(ResourceUpdate {
            kind: ResourceKind::MitmModule,
            name: Arc::from(module_name),
            phase,
        });
    }
}
