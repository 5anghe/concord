//! Per-module single active refresh, private `.staging/` downloads, `publish_gate`-serialized
//! durability chain (`fsync -> rename -> fsync(managed/) -> write_atomic(index) -> sweep`), and the
//! install, all inside one `apply_gate` section.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use concord_common::sync::lock;
use concord_common::{ResourceKind, ResourcePhase, ResourceUpdate};
use concord_config::mitm::modules::stored_name_of;
use concord_mitm::{Mitm, PrepareTarget, PreparedMitm};
use tokio_util::sync::CancellationToken;

use super::super::disk::{
    StagedFileGuard, create_staged_file, persist_index_atomic, place_staged_into_managed,
};
use super::super::index::{FailureReason, FetchFailure, Index, managed_path};
use super::{
    ActiveModuleRefresh, Applied, Lifecycle, Publish, Refetch, ResourceStore, StoreAccess,
    StoreState,
};
use crate::error::Failure;
use crate::resources::{StagedDownloadError, download_into_sink, rule_set_request};

/// One URL's download: the staged file and the name its content gives it, or why the server gave
/// no file.
type Fetched = Result<(String, StagedFileGuard), FetchFailure>;

/// How much of what the index records a refresh's downloads changed.
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Changed {
    #[default]
    Nothing,
    /// Fetch times or errors only.
    Index,
    /// A file, which the engine in force reads.
    Content,
}

/// A refresh's candidate index, with the files to compile when a file changed and the files it
/// added to `managed/`.
enum RefreshChange {
    Nothing,
    Index(Index),
    Content(Index, PrepareTarget, Vec<String>),
}

/// What a refresh puts in force.
enum RefreshInstall {
    Nothing,
    /// The engine in force already reads every file the index names.
    Index(Index),
    Engine(Index, PreparedMitm),
    /// The candidate compiles with an error the profile in force lacks: that error, and the files
    /// the refresh added to `managed/`.
    Refused(String, Vec<String>),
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

#[derive(Clone)]
struct RefreshJob {
    mitm: Arc<Mitm>,
    applied: Arc<Applied>,
    module_name: String,
    refresh_id: u64,
    cancel: CancellationToken,
}

impl ResourceStore {
    /// Downloads the remote files `which` names for the profile in force; refuses a module name
    /// that profile does not have.
    pub(in super::super) fn fill(
        self: &Arc<Self>,
        mitm: Arc<Mitm>,
        which: Refetch,
    ) -> Result<(), Failure> {
        for (job, urls) in self.plan_module_refreshes_locked(mitm, which)? {
            let store = Arc::clone(self);
            let tasks = job.applied.tasks.clone();
            tasks.spawn_to_end(async move { store.run_module_refresh(job, urls).await });
        }
        Ok(())
    }

    fn plan_module_refreshes_locked(
        self: &Arc<Self>,
        mitm: Arc<Mitm>,
        which: Refetch,
    ) -> Result<Vec<(RefreshJob, Vec<String>)>, Failure> {
        let mut state = lock(&self.state);
        let Lifecycle::Active(profile) = &state.lifecycle else {
            return Ok(Vec::new());
        };
        let profile_cancel = profile.cancel.clone();
        let applied = Arc::clone(&profile.applied);
        let named: Vec<_> = applied
            .modules
            .iter()
            .filter(|module| match &which {
                Refetch::Module(name) => module.spec.name == *name,
                Refetch::Missing | Refetch::All => true,
            })
            .collect();
        if let Refetch::Module(name) = &which
            && named.is_empty()
        {
            return Err(Failure::InvalidArguments(format!("no module named {name}")));
        }
        // With MITM off nothing compiles a fetched file, so a refresh could not refuse one.
        if profile_cancel.is_cancelled() || !applied.section.enable {
            return Ok(Vec::new());
        }
        let read_only = match self.access() {
            StoreAccess::ReadOnly(reason) => Some(reason),
            StoreAccess::ReadWrite => None,
        };
        let mut candidates: Vec<(String, Vec<String>)> = Vec::new();
        for module in named.into_iter().filter(|m| m.in_force()) {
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
            return Ok(Vec::new());
        }
        let mut plans = Vec::with_capacity(candidates.len());
        for (module_name, urls) in candidates {
            state.next_refresh_id += 1;
            let refresh_id = state.next_refresh_id;
            let cancel = profile_cancel.child_token();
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
            let job = RefreshJob {
                mitm: Arc::clone(&mitm),
                applied: Arc::clone(&applied),
                module_name,
                refresh_id,
                cancel,
            };
            plans.push((job, urls));
        }
        Ok(plans)
    }

    async fn run_module_refresh(self: Arc<Self>, job: RefreshJob, urls: Vec<String>) {
        match self.download_all(urls, &job.cancel).await {
            Some(downloads) => self.settle_refresh_in_gate(&job, downloads).await,
            None => self.cancel_owned_refresh(&job),
        }
    }

    /// Downloads `urls` under one permit; `Err` when one could not be kept on disk, which fails
    /// the whole refresh, and `None` when cancelled while waiting for the permit or a server.
    async fn download_all(
        &self,
        urls: Vec<String>,
        cancel: &CancellationToken,
    ) -> Option<Result<Vec<(String, Fetched)>, FetchFailure>> {
        let _permit = tokio::select! {
            biased;
            () = cancel.cancelled() => return None,
            Ok(permit) = self.downloads.acquire() => permit,
        };
        let mut downloads = Vec::with_capacity(urls.len());
        for url in urls {
            match self.download_one(&url, cancel).await? {
                Ok(fetched) => downloads.push((url, fetched)),
                Err(err) => return Some(Err(err)),
            }
        }
        Some(Ok(downloads))
    }

    fn cancel_owned_refresh(self: &Arc<Self>, job: &RefreshJob) {
        self.finish_owned_refresh_locked(&mut lock(&self.state), job, None);
    }

    /// Ends `job`'s refresh of its module unless a newer one took the module over.
    fn finish_owned_refresh_locked(
        self: &Arc<Self>,
        state: &mut StoreState,
        job: &RefreshJob,
        terminal: Option<ResourcePhase>,
    ) {
        if let Lifecycle::Active(profile) = &mut state.lifecycle
            && profile
                .active_refreshes
                .get(&job.module_name)
                .is_some_and(|active| active.refresh_id == job.refresh_id)
        {
            profile.active_refreshes.remove(&job.module_name);
            if let Some(phase) = terminal {
                self.enqueue_event(&job.module_name, phase);
            }
        }
    }

    /// The outer `Err` fails the whole refresh; an `Err` inside `Fetched` goes on this URL's
    /// index entry when the refresh is placed, and the other URLs still install.
    async fn download_one(
        &self,
        url: &str,
        cancel: &CancellationToken,
    ) -> Option<Result<Fetched, FetchFailure>> {
        if cancel.is_cancelled() {
            return None;
        }
        let staging_rel = Self::next_staging_path();
        let home = Arc::clone(&self.home);
        let created = self
            .io_tasks
            .spawn_blocking(move || create_staged_file(home, staging_rel))
            .await;
        let (std_file, guard) = match created {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => return Some(Err(FetchFailure::local(err))),
            Err(err) => return Some(Err(FetchFailure::other(err.to_string()))),
        };
        let req = rule_set_request(url);
        let download_fut =
            download_into_sink(&*self.fetcher, req, tokio::fs::File::from_std(std_file));
        let downloaded = tokio::select! {
            biased;
            () = cancel.cancelled() => return None,
            res = download_fut => res,
        };
        Some(match downloaded {
            Ok((digest, file)) => match file.sync_all().await {
                Ok(()) => Ok(Ok((stored_name_of(url, &digest), guard))),
                Err(err) => Err(FetchFailure::local(err)),
            },
            Err(StagedDownloadError::LocalWrite(err)) => Err(FetchFailure::local(err)),
            Err(StagedDownloadError::Remote(err)) => Ok(Err(FetchFailure::of(err))),
        })
    }

    /// Places the downloaded files, compiles the profile from the candidate index, and only then
    /// writes the index and installs the engine, all inside one `apply_gate` and `publish_gate`
    /// section. The token check once both gates are held admits the refresh: a newer profile
    /// cancels it while its setup holds `apply_gate` and a close before it waits on
    /// `publish_gate`, so every cancel that precedes this section is seen there. While the gates
    /// are busy the cancel branch only lets a cancelled refresh leave early. Inside the section a
    /// close waits on `publish_gate` and a newer refresh of the module only takes its status over.
    async fn settle_refresh_in_gate(
        self: &Arc<Self>,
        job: &RefreshJob,
        downloads: Result<Vec<(String, Fetched)>, FetchFailure>,
    ) {
        let gates = async {
            let apply = self.apply_gate.clone().lock_owned().await;
            (apply, self.publish_gate.clone().lock_owned().await)
        };
        let gates = tokio::select! {
            biased;
            gates = gates => Some(gates),
            () = job.cancel.cancelled() => None,
        };
        let Some((_apply, publish)) = gates.filter(|_| !job.cancel.is_cancelled()) else {
            drop(downloads);
            self.cancel_owned_refresh(job);
            return;
        };
        let downloads = match downloads {
            Ok(downloads) => downloads,
            Err(err) => return self.fail_refresh(job, err.detail),
        };
        let store = Arc::clone(self);
        let placing = job.clone();
        let Ok((publish, placed)) = self
            .io_tasks
            .spawn_blocking(move || (publish, store.place_refresh_blocking(&placing, downloads)))
            .await
        else {
            return;
        };
        let (change, phase) = match placed {
            Ok(placed) => placed,
            Err(err) => return self.fail_refresh(job, err.detail),
        };
        let install = match change {
            RefreshChange::Nothing => RefreshInstall::Nothing,
            RefreshChange::Index(index) => RefreshInstall::Index(index),
            RefreshChange::Content(index, target, created) => {
                self.prepare_refreshed(job, index, target, created).await
            }
        };
        let store = Arc::clone(self);
        let publishing = job.clone();
        let _ = self
            .io_tasks
            .spawn_blocking(move || {
                let _publish = publish;
                store.publish_refresh_blocking(&publishing, phase, install);
            })
            .await;
    }

    /// Places finished downloads into `managed/` and returns what they change, with the phase the
    /// refresh settles in.
    fn place_refresh_blocking(
        self: &Arc<Self>,
        job: &RefreshJob,
        downloads: Vec<(String, Fetched)>,
    ) -> Result<(RefreshChange, ResourcePhase), FetchFailure> {
        let mut index = lock(&self.state).index.clone();
        let now = unix_now();
        let mut changed = Changed::Nothing;
        let mut created = Vec::new();
        let mut first_failure = None;
        for (url, fetched) in downloads {
            match fetched {
                Ok((managed_name, guard)) => {
                    if place_staged_into_managed(&self.home, &guard, &managed_name)
                        .map_err(FetchFailure::local)?
                    {
                        created.push(managed_name.clone());
                    }
                    let entry = index.urls.entry(url).or_default();
                    let new_file = entry.file.as_deref() != Some(managed_name.as_str());
                    if new_file || entry.error.is_some() || entry.fetched_at.is_none() {
                        entry.file = Some(managed_name);
                        entry.error = None;
                        entry.fetched_at = Some(now);
                        changed = changed.max(if new_file {
                            Changed::Content
                        } else {
                            Changed::Index
                        });
                    }
                }
                Err(error) => {
                    first_failure.get_or_insert_with(|| error.detail.clone());
                    index.urls.entry(url).or_default().error = Some(error);
                    changed = changed.max(Changed::Index);
                }
            }
        }
        let phase = match first_failure {
            Some(detail) => ResourcePhase::Failed(detail),
            None if changed == Changed::Content => ResourcePhase::Updated,
            None => ResourcePhase::Unchanged,
        };
        let change = match changed {
            Changed::Nothing => RefreshChange::Nothing,
            Changed::Index => RefreshChange::Index(index),
            Changed::Content => {
                let target = self.pinned_target(lock(&self.state), Some(&index), &job.applied, &[]);
                RefreshChange::Content(index, target, created)
            }
        };
        Ok((change, phase))
    }

    /// Compiles the profile from a refresh's files; refuses them when they bring an error the
    /// profile in force does not have.
    async fn prepare_refreshed(
        &self,
        job: &RefreshJob,
        index: Index,
        target: PrepareTarget,
        created: Vec<String>,
    ) -> RefreshInstall {
        let prepared = match job.mitm.prepare(target, &job.applied.tasks).await {
            Ok(prepared) => prepared,
            Err(err) => return RefreshInstall::Refused(err.to_string(), created),
        };
        match job.mitm.first_new_error(&prepared) {
            None => RefreshInstall::Engine(index, prepared),
            Some(error) => RefreshInstall::Refused(error, created),
        }
    }

    /// Writes the candidate index, installs the compiled engine, and sweeps `managed/`; a refused
    /// candidate leaves the index and engine in force and removes only the files it added, as the
    /// index on disk may name files the one in memory does not.
    fn publish_refresh_blocking(
        self: &Arc<Self>,
        job: &RefreshJob,
        phase: ResourcePhase,
        install: RefreshInstall,
    ) {
        let written = match install {
            RefreshInstall::Nothing => None,
            RefreshInstall::Index(index) => {
                Some(persist_index_atomic(&self.home, &index).map(|()| Publish::Index(index)))
            }
            RefreshInstall::Engine(index, prepared) => Some(
                persist_index_atomic(&self.home, &index).map(|()| Publish::Engine(index, prepared)),
            ),
            RefreshInstall::Refused(detail, created) => {
                tracing::warn!(module = %job.module_name, "[MITM] refresh refused: {detail}");
                for name in created {
                    let _ = self.home.remove_file(self.home.join(managed_path(&name)));
                }
                return self.fail_refresh(job, detail);
            }
        };
        let publish = match written.transpose() {
            Ok(publish) => publish,
            Err(err) => return self.fail_refresh(job, FetchFailure::local(err).detail),
        };
        let mut state = lock(&self.state);
        self.finish_owned_refresh_locked(&mut state, job, Some(phase));
        let Some(publish) = publish else {
            return;
        };
        let outcome = Self::install_locked(&mut state, publish, &job.mitm, &job.applied.tasks);
        let index = state.index.clone();
        drop(state);
        if outcome.is_some() {
            self.table.set_closed_capacity(job.mitm.capture_entries());
        }
        drop(outcome);
        self.sweep_unpinned(&index);
    }

    fn fail_refresh(self: &Arc<Self>, job: &RefreshJob, detail: String) {
        let failed = Some(ResourcePhase::Failed(detail));
        self.finish_owned_refresh_locked(&mut lock(&self.state), job, failed);
    }

    fn enqueue_event(&self, module_name: &str, phase: ResourcePhase) {
        self.events.enqueue_mitm_resource(ResourceUpdate {
            kind: ResourceKind::MitmModule,
            name: Arc::from(module_name),
            phase,
        });
    }
}
