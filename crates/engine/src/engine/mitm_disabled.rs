use std::sync::Arc;

use concord_platform::HomeDir;
use concord_tls::TrustStore;
use concord_tunnel::{ConnTable, Tunnel};

pub(crate) struct NoopGuard;
impl Drop for NoopGuard {
    fn drop(&mut self) {}
}
pub(crate) struct AppliedPostCommit;
pub(crate) struct ResolvedLimits;
pub(crate) struct ActiveTerm;
pub(crate) type PreparedApplyOpt = Option<bool>;
pub(crate) type PersistedApplyOpt = Option<bool>;
pub(crate) type PublishGuardOpt = NoopGuard;
pub(crate) type AppliedPostCommitOpt = AppliedPostCommit;

/// Stands in for the MITM engine in a build without the `mitm` feature: the engine's own
/// calls into it do nothing. `concord-api` needs the feature for the MITM methods.
pub struct MitmService;

impl MitmService {
    pub(crate) const ENABLED: bool = false;

    pub(crate) fn new(
        _table: Arc<ConnTable>,
        _fetcher: Arc<dyn concord_group::Fetcher>,
        _events: super::events::OrderedEvents,
        _android: bool,
    ) -> Self {
        MitmService
    }

    pub(crate) fn script_hooks(
        &self,
    ) -> Option<std::sync::Arc<dyn concord_common::scripts::ScriptHooks>> {
        None
    }

    pub(crate) async fn start(
        &self,
        _home: &Arc<HomeDir>,
        _tunnel: &Tunnel,
        _tasks: concord_common::Tasks,
        _pressure: &crate::oom::PressureArbiter,
    ) -> Result<(), crate::error::Failure> {
        Ok(())
    }

    pub(crate) fn resolve_limits(
        &self,
        _section: &concord_config::MitmDef,
    ) -> Result<ResolvedLimits, crate::error::Failure> {
        Ok(ResolvedLimits)
    }

    pub(crate) fn default_limits(&self) -> ResolvedLimits {
        ResolvedLimits
    }

    pub(crate) async fn lock_apply_owned(&self) -> NoopGuard {
        NoopGuard
    }

    pub(crate) async fn lock_publish_for(&self, _prepared: &PreparedApplyOpt) -> NoopGuard {
        NoopGuard
    }

    pub(crate) async fn prepare_apply(
        &self,
        _term: ActiveTerm,
        section: &concord_config::MitmDef,
        _modules: Vec<concord_config::mitm::modules::AppliedModule>,
        _limits: ResolvedLimits,
        _trust: Arc<TrustStore>,
        _tasks: concord_common::Tasks,
    ) -> Result<Option<bool>, crate::error::Failure> {
        Ok(Some(section.enable))
    }

    pub(crate) async fn persist_prepared(
        &self,
        prepared: PreparedApplyOpt,
        _publish: NoopGuard,
    ) -> Result<PersistedApplyOpt, crate::error::Failure> {
        Ok(prepared)
    }

    pub(crate) fn commit_apply_locked(&self, persisted: PersistedApplyOpt) -> AppliedPostCommit {
        if persisted == Some(true) {
            tracing::warn!("[MITM] this build has no MITM; the section is ignored");
        }
        AppliedPostCommit
    }

    pub(crate) async fn finish_post_commit(&self, _post: AppliedPostCommit) {}

    pub(crate) fn set_running(&self, _running: bool) {}

    pub(crate) fn apply_effective_pressure(&self, _level: u8) {}

    pub(crate) fn set_capture(&self, _on: bool) {}

    pub(crate) fn set_trusted_ca(&self, _fingerprint: Option<String>) {}

    pub(crate) fn network_changed(&self) {}

    pub(crate) async fn shutdown(&self) {}
}
