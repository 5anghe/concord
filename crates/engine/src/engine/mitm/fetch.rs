//! Per-module single active refresh, private `.staging/` downloads, `publish_gate`-serialized
//! durability chain (`fsync -> rename -> fsync(managed/) -> write_atomic(index) -> sweep`), and
//! `apply_gate`-serialized same-generation recompose/install.

use std::collections::HashSet;
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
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
    ActiveModuleRefresh, Applied, Lifecycle, Refetch, RefreshCommitOutcome, ResourceStore,
    StoreAccess, StoreState,
};
use crate::engine::events::GenerationGate;
use crate::resources::{StagedDownloadError, download_into_sink, rule_set_request};

enum StagedUrlOutcome {
    Ready {
        url: String,
        fetch_seq: u64,
        managed_name: String,
        guard: StagedFileGuard,
    },
    Failed {
        url: String,
        fetch_seq: u64,
        error: FetchFailure,
    },
}

impl StagedUrlOutcome {
    fn url_and_seq(&self) -> (&str, u64) {
        match self {
            StagedUrlOutcome::Ready { url, fetch_seq, .. }
            | StagedUrlOutcome::Failed { url, fetch_seq, .. } => (url, *fetch_seq),
        }
    }
}

enum DownloadOutcome {
    Staged(StagedUrlOutcome),
    PersistFailed(FetchFailure),
    Cancelled,
}

enum RefreshInput {
    Staged(Vec<StagedUrlOutcome>),
    PersistFailed(FetchFailure),
    Cancelled,
}

enum TerminalPhase {
    Silent,
    Emit(ResourcePhase),
}

enum RefreshSettlement {
    Revoked,
    Settled { needs_recompose: bool },
}

#[derive(Default)]
struct StagedBatch {
    accepted_seqs: Vec<(String, u64)>,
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
        let store = Arc::clone(self);
        let tasks = applied.tasks.clone();
        tasks.spawn_to_end(async move {
            // Serialize module replacement with `publish_batch` on `publish_gate` so an old
            // refresh cannot emit a terminal event after a replacement's `Updating` event.
            let publish = store.publish_gate.lock_owned().await;
            let plans = store.plan_module_refreshes_locked(generation, &applied, which);
            drop(publish);
            for RefreshPlan {
                module_name,
                refresh_id,
                cancel,
                urls,
            } in plans
            {
                let store = Arc::clone(&store);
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
        });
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
                self.enqueue_event(
                    generation,
                    &module_name,
                    ResourcePhase::Failed(detail.clone()),
                );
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
            self.enqueue_event(generation, &module_name, ResourcePhase::Updating);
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
        let mut input = None;
        for url in urls {
            let Some(permit) = self.try_admit_external_url(generation, &cancel) else {
                input = Some(RefreshInput::Cancelled);
                break;
            };
            let fetch_seq = permit.fetch_seq;
            let outcome = self.download_one(&url, fetch_seq, &cancel).await;
            drop(permit);
            match outcome {
                DownloadOutcome::Staged(item) => staged.push(item),
                DownloadOutcome::PersistFailed(err) => {
                    input = Some(RefreshInput::PersistFailed(err));
                    break;
                }
                DownloadOutcome::Cancelled => {
                    input = Some(RefreshInput::Cancelled);
                    break;
                }
            }
        }
        let input = input.unwrap_or(RefreshInput::Staged(staged));

        #[cfg(test)]
        if matches!(input, RefreshInput::Staged(_)) {
            let hook = lock(&self.hooks.after_download_before_publish).take();
            if let Some((entered_tx, resume_rx)) = hook {
                let _ = entered_tx.send(());
                let _ = resume_rx.await;
            }
        }

        let settlement = self
            .settle_refresh_in_gate(generation, &module_name, refresh_id, &cancel, input)
            .await;
        if matches!(
            settlement,
            RefreshSettlement::Settled {
                needs_recompose: true
            }
        ) {
            self.recompose_and_install(&mitm, generation, &applied)
                .await;
        }
        #[cfg(test)]
        if let Some(tx) = lock(&self.hooks.on_refresh_exit).take() {
            let _ = tx.send(());
        }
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
                self.enqueue_event(generation, module_name, phase);
            }
        }
    }

    async fn download_one(
        self: &Arc<Self>,
        url: &str,
        fetch_seq: u64,
        cancel: &CancellationToken,
    ) -> DownloadOutcome {
        if cancel.is_cancelled() {
            return DownloadOutcome::Cancelled;
        }
        let staging_rel = self.next_staging_path();
        let home = Arc::clone(&self.home);
        let lease = self.lease.clone();
        #[cfg(test)]
        let on_create = lock(&self.hooks.on_staging_create).clone();
        let created = self
            .io_tasks
            .spawn_blocking(move || {
                let _lease = lease;
                #[cfg(test)]
                if let Some(cb) = on_create {
                    cb(std::thread::current().id());
                }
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
        #[cfg(test)]
        let mut req = rule_set_request(url);
        #[cfg(not(test))]
        let req = rule_set_request(url);
        #[cfg(test)]
        if let Some(limit) = *lock(&self.hooks.size_limit_override) {
            req.budget = concord_group::FetchBudget::uniform(limit);
        }
        #[cfg(test)]
        let sink_fault = lock(&self.hooks.staging_sink_fault_once).take();
        #[cfg(test)]
        let download_fut = async {
            let file = tokio::fs::File::from_std(std_file);
            if let Some(fault) = sink_fault {
                let (digest, faulty) = download_into_sink(
                    &*self.fetcher,
                    req,
                    super::super::disk::FaultyStagingFile {
                        file,
                        fault: Some(fault),
                    },
                )
                .await?;
                Ok((digest, faulty.file))
            } else {
                download_into_sink(&*self.fetcher, req, file).await
            }
        };
        #[cfg(not(test))]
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
                if self
                    .hooks
                    .fail_staging_sync_once
                    .swap(false, Ordering::SeqCst)
                {
                    return DownloadOutcome::PersistFailed(FetchFailure::local(
                        std::io::Error::other("simulated staging sync_all failure"),
                    ));
                }
                drop(file);
                let managed_name = stored_name_of(url, &digest);
                DownloadOutcome::Staged(StagedUrlOutcome::Ready {
                    url: url.to_string(),
                    fetch_seq,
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
                    fetch_seq,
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
    ) -> RefreshSettlement {
        let publish = self.publish_gate.lock_owned().await;
        let store = Arc::clone(self);
        let module_name = module_name.to_string();
        let cancel = cancel.clone();
        let lease = self.lease.clone();
        self.io_tasks
            .spawn_blocking(move || {
                let _publish = publish;
                let _lease = lease;
                store.settle_refresh_blocking(generation, &module_name, refresh_id, &cancel, input)
            })
            .await
            .unwrap_or(RefreshSettlement::Revoked)
    }

    fn is_refresh_live_locked(
        state: &StoreState,
        generation: u64,
        cancel: &CancellationToken,
    ) -> bool {
        matches!(
            &state.lifecycle,
            Lifecycle::Active(profile)
                if profile.generation == generation
                    && !profile.gen_cancel.is_cancelled()
                    && !cancel.is_cancelled()
        )
    }

    fn settle_refresh_blocking(
        self: &Arc<Self>,
        generation: u64,
        module_name: &str,
        refresh_id: u64,
        cancel: &CancellationToken,
        input: RefreshInput,
    ) -> RefreshSettlement {
        match input {
            RefreshInput::Cancelled => {
                let mut state = lock(&self.state);
                self.finish_owned_refresh_locked(
                    &mut state,
                    generation,
                    module_name,
                    refresh_id,
                    TerminalPhase::Silent,
                );
                RefreshSettlement::Revoked
            }
            RefreshInput::PersistFailed(err) => {
                self.settle_persist_failure_locked(generation, module_name, refresh_id, cancel, err)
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
    ) -> RefreshSettlement {
        let mut state = lock(&self.state);
        let active = Self::is_refresh_live_locked(&state, generation, cancel);
        let terminal = if active {
            TerminalPhase::Emit(ResourcePhase::Failed(err.detail))
        } else {
            TerminalPhase::Silent
        };
        self.finish_owned_refresh_locked(&mut state, generation, module_name, refresh_id, terminal);
        if active {
            RefreshSettlement::Settled {
                needs_recompose: false,
            }
        } else {
            RefreshSettlement::Revoked
        }
    }

    fn publish_staged_blocking(
        self: &Arc<Self>,
        generation: u64,
        module_name: &str,
        refresh_id: u64,
        cancel: &CancellationToken,
        staged: Vec<StagedUrlOutcome>,
    ) -> RefreshSettlement {
        #[cfg(test)]
        wait_sync_hook(&self.hooks.pause_in_publish_before_rename);

        let (mut candidate_index, owned_urls, committed_seqs) = {
            let mut state = lock(&self.state);
            if !Self::is_refresh_live_locked(&state, generation, cancel) {
                self.finish_owned_refresh_locked(
                    &mut state,
                    generation,
                    module_name,
                    refresh_id,
                    TerminalPhase::Silent,
                );
                return RefreshSettlement::Revoked;
            }
            let Lifecycle::Active(profile) = &state.lifecycle else {
                unreachable!("verified active above");
            };
            let owned: HashSet<String> = profile
                .applied
                .modules
                .iter()
                .filter(|m| m.spec.name == module_name)
                .flat_map(|m| m.def.resources.iter().map(|r| r.url.clone()))
                .collect();
            (state.index.clone(), owned, state.url_committed_seq.clone())
        };

        let batch = match self.apply_staged_items(
            &mut candidate_index,
            &owned_urls,
            &committed_seqs,
            staged,
        ) {
            Ok(batch) => batch,
            Err(err) => {
                return self.settle_persist_failure_locked(
                    generation,
                    module_name,
                    refresh_id,
                    cancel,
                    err,
                );
            }
        };

        #[cfg(test)]
        wait_sync_hook(&self.hooks.pause_in_publish_before_index);

        if !batch.accepted_seqs.is_empty() && batch.any_index_change {
            if let Err(err) = persist_index_atomic(&self.home, &candidate_index, self) {
                return self.settle_persist_failure_locked(
                    generation,
                    module_name,
                    refresh_id,
                    cancel,
                    FetchFailure::local(err),
                );
            }
            #[cfg(test)]
            if let Some(cb) = lock(&self.hooks.on_timeline_event).clone() {
                cb("publish_index_written");
            }
        }

        let (persisted_index, pinned): (Option<Index>, HashSet<String>) = {
            let mut state = lock(&self.state);
            for (url, seq) in batch.accepted_seqs {
                let slot = state.url_committed_seq.entry(url).or_insert(0);
                *slot = (*slot).max(seq);
            }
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
            #[cfg(test)]
            if let Some(cb) = lock(&self.hooks.on_timeline_event).clone() {
                cb("publish_sweep_done");
            }
        }

        RefreshSettlement::Settled {
            needs_recompose: batch.any_content_change,
        }
    }

    fn apply_staged_items(
        &self,
        candidate_index: &mut Index,
        owned_urls: &HashSet<String>,
        committed_seqs: &std::collections::HashMap<String, u64>,
        staged: Vec<StagedUrlOutcome>,
    ) -> Result<StagedBatch, FetchFailure> {
        let mut batch = StagedBatch::default();
        let now = unix_now();
        for item in staged {
            let (url_ref, seq) = item.url_and_seq();
            if !owned_urls.contains(url_ref) {
                continue;
            }
            if seq <= committed_seqs.get(url_ref).copied().unwrap_or(0) {
                continue;
            }
            match item {
                StagedUrlOutcome::Ready {
                    url,
                    fetch_seq,
                    managed_name,
                    mut guard,
                } => {
                    #[cfg(test)]
                    let fail_sync = self
                        .hooks
                        .fail_managed_dir_sync_once
                        .swap(false, Ordering::SeqCst);
                    place_staged_into_managed(
                        &self.home,
                        &mut guard,
                        &managed_name,
                        #[cfg(test)]
                        fail_sync,
                    )
                    .map_err(FetchFailure::local)?;
                    let entry = candidate_index.urls.entry(url.clone()).or_default();
                    let changed = entry.file.as_deref() != Some(managed_name.as_str());
                    if changed || entry.error.is_some() || entry.fetched_at.is_none() {
                        entry.file = Some(managed_name);
                        entry.error = None;
                        entry.fetched_at = Some(now);
                        batch.any_index_change = true;
                    }
                    batch.any_content_change |= changed;
                    batch.accepted_seqs.push((url, fetch_seq));
                }
                StagedUrlOutcome::Failed {
                    url,
                    fetch_seq,
                    error,
                } => {
                    if batch.first_failure.is_none() {
                        batch.first_failure = Some(error.clone());
                    }
                    let entry = candidate_index.urls.entry(url.clone()).or_default();
                    entry.error = Some(error);
                    batch.any_index_change = true;
                    batch.accepted_seqs.push((url, fetch_seq));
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
        loop {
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
            #[cfg(test)]
            {
                let hook = lock(&self.hooks.after_refresh_prepare).pop_front();
                if let Some((entered_tx, resume_rx)) = hook {
                    let _ = entered_tx.send(());
                    let _ = resume_rx.await;
                }
            }
            match self.commit_refresh(
                mitm,
                generation,
                candidate_rev,
                prepared,
                pin,
                applied.tasks.clone(),
            ) {
                RefreshCommitOutcome::Installed | RefreshCommitOutcome::Stale => return,
                RefreshCommitOutcome::RetryStaleBase => continue,
            }
        }
    }

    fn enqueue_event(self: &Arc<Self>, generation: u64, module_name: &str, phase: ResourcePhase) {
        let gate: Weak<dyn GenerationGate> = Arc::downgrade(self) as Weak<dyn GenerationGate>;
        self.events.enqueue_mitm_resource(
            gate,
            generation,
            ResourceUpdate {
                kind: ResourceKind::MitmModule,
                name: Arc::from(module_name),
                phase,
            },
        );
    }
}

#[cfg(test)]
pub(super) fn wait_sync_hook(hook: &std::sync::Mutex<Option<super::SyncPauseHook>>) {
    let pair = lock(hook).take();
    if let Some((entered_tx, resume_rx)) = pair {
        let _ = entered_tx.send(());
        let _ = resume_rx.recv();
    }
}
