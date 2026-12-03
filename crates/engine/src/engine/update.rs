use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use concord_common::sync::lock;
use concord_common::{
    Change, CoreOptions, FindProcessMode, GeneralChange, LogLevel, Origin, TunnelMode,
};
use concord_config::general::General;

use super::views::users_of;
use super::{Engine, Outcome};
use crate::apply::Applied;
use crate::error::Failure;
use crate::lan::LanPatch;
use crate::oom::LifeTicket;
use crate::resources::GeoUrls;

pub struct TunPatch {
    pub enable: bool,
    pub device: Option<String>,
    pub auto_route: Option<bool>,
}

#[derive(Default)]
pub struct UpdateRequest {
    pub tun: Option<TunPatch>,
    pub allow_lan: Option<bool>,
    pub bind_address: Option<String>,
    pub lan_allowed_ips: Option<Vec<String>>,
    pub lan_disallowed_ips: Option<Vec<String>>,
    pub mixed_port: Option<u16>,
    pub find_process_mode: Option<FindProcessMode>,
    pub mode: Option<TunnelMode>,
    pub log_level: Option<LogLevel>,
    pub ipv6: Option<bool>,
    pub tcp_concurrent: Option<bool>,
    pub unified_delay: Option<bool>,
    pub authentication: Option<Vec<String>>,
    /// `user:pass`; empty clears it.
    pub host_credential: Option<String>,
    pub geo_auto_update: Option<bool>,
    pub geo_update_interval: Option<i64>,
    pub geox_url: BTreeMap<String, String>,
    pub options: Option<CoreOptions>,
}

impl Engine {
    fn commit_init_home(
        &self,
        guard: crate::oom::InitGuard,
        home: Arc<concord_platform::HomeDir>,
        sdk: i32,
    ) {
        self.sdk_version.store(sdk, Ordering::SeqCst);
        self.shared.geo.set_home(home.clone());
        self.shared.geo.reopen();
        self.shared.geo.store.set_dir(home.root());
        home.reclaim();
        #[cfg(not(feature = "mitm"))]
        self.home.store(Some(home));
        self.initialized.store(true, Ordering::SeqCst);
        self.tun_open.store(true, Ordering::SeqCst);
        guard.commit();
    }

    async fn start_mitm(
        &self,
        home: Arc<concord_platform::HomeDir>,
    ) -> Result<Arc<concord_platform::HomeDir>, Failure> {
        #[cfg(feature = "mitm")]
        if let Some(current) = self.mitm.current_home()
            && current.root() == home.root()
        {
            if !current.same_access(&home) {
                return Err(Failure::core(
                    "cannot re-initialize same home directory with a different access policy",
                ));
            }
            return Ok(current);
        }
        #[cfg(not(feature = "mitm"))]
        if let Some(current) = self.home()
            && current.root() == home.root()
        {
            if !current.same_access(&home) {
                return Err(Failure::core(
                    "cannot re-initialize same home directory with a different access policy",
                ));
            }
            return Ok(current);
        }
        self.mitm
            .start(
                &home,
                &self.shared.tunnel,
                self.shared.proxy_tasks.tasks(),
                &self.pressure,
            )
            .await?;
        if let Some(hooks) = self.mitm.script_hooks() {
            self.shared.scripts.set(hooks);
        }
        Ok(home)
    }

    /// Holds the config guard so no commit runs across the switch of home.
    pub(super) async fn run_init_switch(
        self: Arc<Self>,
        guard: crate::oom::InitGuard,
        state: tokio::sync::OwnedMutexGuard<Option<Applied>>,
        mut home: concord_platform::HomeDir,
        sdk: i32,
    ) -> Result<(), Failure> {
        let result = match home.validate_root() {
            Err(err) => {
                drop(guard);
                Err(err.into())
            }
            Ok(()) => match self.start_mitm(Arc::new(home)).await {
                Err(err) => {
                    drop(guard);
                    Err(err)
                }
                Ok(effective_home) => {
                    self.commit_init_home(guard, effective_home, sdk);
                    Ok(())
                }
            },
        };
        drop(state);
        #[cfg(test)]
        self.test_hooks.pause_before_resync();
        self.watchdog.resync();
        result
    }

    #[cfg(feature = "mitm")]
    pub(super) fn snapshot_setup_target(
        &self,
    ) -> Result<(Arc<concord_platform::HomeDir>, super::mitm::ActiveTerm), Failure> {
        let term = self.mitm.snapshot_active()?;
        let home = Arc::clone(term.home());
        Ok((home, term))
    }

    #[cfg(not(feature = "mitm"))]
    pub(super) fn snapshot_setup_target(
        &self,
    ) -> Result<(Arc<concord_platform::HomeDir>, super::mitm::ActiveTerm), Failure> {
        let home = self
            .home()
            .ok_or_else(|| Failure::core(super::NOT_INITIALIZED))?;
        Ok((home, super::mitm::ActiveTerm))
    }

    #[cfg(test)]
    pub(super) async fn pause_after_setup_read(&self) {
        let hook = lock(&self.pause_after_setup_read_before_prepare).take();
        if let Some((entered_tx, resume_rx)) = hook {
            let _ = entered_tx.send(());
            let _ = resume_rx.await;
        }
    }

    pub fn set_cli_watchdog_options(&self, options: &concord_common::CoreOptions) {
        self.cli_watchdog
            .store(Arc::new(concord_common::CoreOptions {
                memory_watchdog: options.memory_watchdog,
                memory_limit: options.memory_limit,
                memory_safety_margin: options.memory_safety_margin,
                memory_report_only: options.memory_report_only,
                ..Default::default()
            }));
    }

    pub(super) fn merge_options(
        &self,
        options: &concord_common::CoreOptions,
    ) -> concord_common::CoreOptions {
        let mut current = (**self.shared.options.current.load()).clone();
        if !options.test_url.is_empty() {
            current.test_url.clone_from(&options.test_url);
        }
        if options.delay_test_timeout != 0 {
            current.delay_test_timeout = options.delay_test_timeout;
        }
        current.skip_cert_verify = options.skip_cert_verify;
        current.mitm_capture = options.mitm_capture;
        current.mitm_trusted_ca.clone_from(&options.mitm_trusted_ca);
        if options.memory_watchdog.is_some() {
            current.memory_watchdog = options.memory_watchdog;
        }
        if options.memory_limit.is_some() {
            current.memory_limit = options.memory_limit;
        }
        if options.memory_safety_margin.is_some() {
            current.memory_safety_margin = options.memory_safety_margin;
        }
        if options.memory_report_only.is_some() {
            current.memory_report_only = options.memory_report_only;
        }
        current
    }

    pub(super) fn install_merged_options(&self, merged: concord_common::CoreOptions) {
        self.mitm.set_capture(merged.mitm_capture);
        self.mitm.set_trusted_ca(merged.mitm_trusted_ca.clone());
        self.shared.options.current.store(Arc::new(merged));
    }

    pub(super) fn apply_options(&self, options: &concord_common::CoreOptions) {
        self.install_merged_options(self.merge_options(options));
    }

    pub(super) fn watchdog_config_for_options(
        &self,
        options: &concord_common::CoreOptions,
        applied: &Applied,
    ) -> crate::oom::WatchdogConfig {
        crate::oom::WatchdogConfig::from_sources(
            options,
            &self.cli_watchdog.load(),
            &applied.general,
        )
    }

    pub(super) fn watchdog_config_for(&self, applied: &Applied) -> crate::oom::WatchdogConfig {
        self.watchdog_config_for_options(&self.shared.options.current.load(), applied)
    }

    pub(super) fn sync_watchdog(&self, applied: &Applied) {
        if !self.is_running() {
            self.watchdog.stop_for_listeners();
            return;
        }
        self.watchdog.configure(self.watchdog_config_for(applied));
    }

    pub(super) async fn reload_watchdog_and_install(
        &self,
        origin: Origin,
        plan: crate::oom::ReloadPlan,
        steps: crate::oom::CommitSteps<impl FnOnce(), impl FnOnce()>,
    ) {
        let mut seq = self.intent.lock().await;
        let notice = self.watchdog.reload_handover(plan, steps);
        self.publish_change(&mut seq, origin, Change::Applied);
        drop(seq);
        if let Some(notice) = notice {
            notice.emit();
        }
    }

    #[cfg(test)]
    pub(crate) fn intent_is_unlocked(&self) -> bool {
        self.intent.try_lock().is_ok()
    }

    pub async fn update(self: &Arc<Self>, request: UpdateRequest) -> Result<(), Failure> {
        self.update_as(Origin::Host, request).await.map(|_| ())
    }

    pub async fn update_as(
        self: &Arc<Self>,
        origin: Origin,
        request: UpdateRequest,
    ) -> Result<u64, Failure> {
        let ticket = self.life_ticket()?;
        self.update_with(ticket, origin, request, None).await
    }

    /// Returns the change it made, or the last change when it made none. Once the request is
    /// read, the update is the commit task's: a caller that goes away leaves it to finish.
    pub async fn update_with(
        self: &Arc<Self>,
        ticket: LifeTicket,
        origin: Origin,
        request: UpdateRequest,
        on_committed: Option<super::OnCommitted>,
    ) -> Result<u64, Failure> {
        let state = self.admitted(ticket).await?;
        if state.is_none() {
            return Err(Failure::core("config is not applied"));
        }
        let lan = LanPatch::of(&request)?;
        let engine = Arc::clone(self);
        self.hand_over(async move {
            Ok(engine
                .commit_update(state, origin, request, lan, on_committed)
                .await)
        })
        .await
    }

    async fn commit_update(
        &self,
        mut state: tokio::sync::OwnedMutexGuard<Option<Applied>>,
        origin: Origin,
        request: UpdateRequest,
        lan: LanPatch,
        on_committed: Option<super::OnCommitted>,
    ) -> u64 {
        let applied = state.as_mut().expect("checked before the hand-over");
        let before = Settled::of(applied, &self.shared.geo.urls.load());
        let general = &mut applied.general;
        if let Some(port) = request.mixed_port {
            general.mixed_port = port;
        }
        if let Some(allow) = request.allow_lan {
            general.allow_lan = allow;
        }
        lan.apply(general);
        let mut live = self.shared.tunnel.live();
        if let Some(mode) = request.find_process_mode {
            general.find_process_mode = mode;
            live.find_process_mode = mode;
        }
        if let Some(enabled) = request.tcp_concurrent {
            general.tcp_concurrent = enabled;
        }
        if let Some(enabled) = request.unified_delay {
            general.unified_delay = enabled;
            self.shared
                .options
                .unified_delay
                .store(enabled, Ordering::Relaxed);
        }
        let (mut moved, mut reset) = (false, false);
        if let Some(mode) = request.mode {
            moved = general.mode != mode;
            general.mode = mode;
            live.mode = mode;
        }
        if let Some(level) = request.log_level {
            general.log_level = level;
        }
        if let Some(enabled) = request.ipv6 {
            reset = general.ipv6 != enabled;
            general.ipv6 = enabled;
        }
        self.shared.tunnel.set_live(live);
        if let Some(runtime) = self.runtime() {
            runtime.dns.set_ipv6(general.ipv6);
            runtime
                .outbounds
                .set_dial_flags(general.tcp_concurrent, general.ipv6);
        }
        let tun_on = request.tun.as_ref().is_some_and(|tun| tun.enable);
        if let Some(patch) = request.tun {
            applied.tun.enable = patch.enable;
            if let Some(auto_route) = patch.auto_route {
                applied.tun.auto_route = auto_route;
            }
            if let Some(device) = patch.device {
                applied.tun.device = device;
            }
        }
        self.patch_credentials(
            &mut applied.general,
            request.authentication,
            request.host_credential,
        );
        if let Some(options) = &request.options {
            self.apply_options(options);
        }
        self.sync_watchdog(applied);
        #[cfg(test)]
        self.test_hooks.pause_after_sync_watchdog().await;
        self.reconcile_listeners(applied).await;
        if tun_on && self.tun_fault().is_some() {
            applied.tun.enable = false;
        }
        let general = &mut applied.general;
        let mut urls = (**self.shared.geo.urls.load()).clone();
        for (kind, link) in request.geox_url {
            if !urls.set(&kind, link) {
                tracing::warn!("geox-url: unknown geo resource {kind:?}");
            }
        }
        self.shared.geo.urls.store(Arc::new(urls));
        if let Some(enabled) = request.geo_auto_update {
            general.geo_auto_update = enabled;
        }
        if let Some(hours) = request
            .geo_update_interval
            .and_then(|hours| u32::try_from(hours).ok())
        {
            general.geo_update_interval = hours;
        }
        self.shared.geo.sync_auto(
            general.geo_auto_update,
            general.geo_update_interval,
            self.shared.fetcher.clone(),
            &self.tasks,
        );
        if reset {
            self.route.reset(self.is_running());
        } else if moved {
            self.route.moved();
        }
        let change = before.change_to(&Settled::of(applied, &self.shared.geo.urls.load()));
        let mut seq = self.intent.lock().await;
        if !change.is_empty() {
            self.publish_change(&mut seq, origin, Change::General(change));
        }
        if let Some(on_committed) = on_committed {
            on_committed(Outcome::Installed {
                log_level: applied.general.log_level,
            });
        }
        *seq
    }

    fn patch_credentials(
        &self,
        general: &mut General,
        authentication: Option<Vec<String>>,
        host_credential: Option<String>,
    ) {
        if let Some(lines) = authentication {
            general.authentication = lines
                .iter()
                .filter_map(|line| line.split_once(':'))
                .map(|(user, pass)| concord_config::general::Credential {
                    user: user.to_string(),
                    pass: pass.to_string(),
                })
                .collect();
        }
        if let Some(line) = host_credential {
            self.set_host_credential(&line);
        }
    }

    /// Takes effect on the listeners at the next reconcile, which every apply and patch runs.
    pub fn set_host_credential(&self, line: &str) {
        *lock(&self.host_credential) = concord_inbound::parse_credential(line);
    }
}

/// A patch's named values, read before anything changes: a value that names nothing refuses
/// the whole patch, as mihomo refuses a PATCH body it cannot decode.
/// What `update` can change that a host keeps, so a patch reports only what moved.
struct Settled {
    mode: TunnelMode,
    log_level: LogLevel,
    allow_lan: bool,
    ipv6: bool,
    mixed_port: u16,
    tcp_concurrent: bool,
    find_process_mode: FindProcessMode,
    unified_delay: bool,
    users: Vec<String>,
    geo_auto_update: bool,
    geo_update_interval: u32,
    geox_url: BTreeMap<String, String>,
    tun_enable: bool,
    tun_device: String,
    tun_auto_route: bool,
}

impl Settled {
    fn of(applied: &Applied, urls: &GeoUrls) -> Self {
        let general = &applied.general;
        Settled {
            mode: general.mode,
            log_level: general.log_level,
            allow_lan: general.allow_lan,
            ipv6: general.ipv6,
            mixed_port: general.mixed_port,
            tcp_concurrent: general.tcp_concurrent,
            find_process_mode: general.find_process_mode,
            unified_delay: general.unified_delay,
            users: users_of(general),
            geo_auto_update: general.geo_auto_update,
            geo_update_interval: general.geo_update_interval,
            geox_url: geox_url_of(urls),
            tun_enable: applied.tun.enable,
            tun_device: applied.tun.device.clone(),
            tun_auto_route: applied.tun.auto_route,
        }
    }

    fn change_to(&self, after: &Settled) -> GeneralChange {
        fn moved<T: PartialEq + Clone>(before: &T, after: &T) -> Option<T> {
            (before != after).then(|| after.clone())
        }
        GeneralChange {
            mode: moved(&self.mode, &after.mode),
            log_level: moved(&self.log_level, &after.log_level),
            allow_lan: moved(&self.allow_lan, &after.allow_lan),
            ipv6: moved(&self.ipv6, &after.ipv6),
            mixed_port: moved(&self.mixed_port, &after.mixed_port),
            tcp_concurrent: moved(&self.tcp_concurrent, &after.tcp_concurrent),
            find_process_mode: moved(&self.find_process_mode, &after.find_process_mode),
            unified_delay: moved(&self.unified_delay, &after.unified_delay),
            authentication: moved(&self.users, &after.users),
            geo_auto_update: moved(&self.geo_auto_update, &after.geo_auto_update),
            geo_update_interval: moved(&self.geo_update_interval, &after.geo_update_interval),
            geox_url: moved(&self.geox_url, &after.geox_url),
            tun_enable: moved(&self.tun_enable, &after.tun_enable),
            tun_device: moved(&self.tun_device, &after.tun_device),
            tun_auto_route: moved(&self.tun_auto_route, &after.tun_auto_route),
        }
    }
}

fn geox_url_of(urls: &GeoUrls) -> BTreeMap<String, String> {
    urls.entries()
        .into_iter()
        .map(|(key, url)| (key.to_string(), url.to_string()))
        .collect()
}
impl Engine {
    #[expect(
        clippy::too_many_arguments,
        reason = "non-cancellable setup handover owning prepared state, gates, and services"
    )]
    pub(super) async fn commit_prepared_setup(
        self: Arc<Self>,
        mut state: tokio::sync::OwnedMutexGuard<Option<Applied>>,
        home: Arc<concord_platform::HomeDir>,
        origin: Origin,
        options: CoreOptions,
        globals: crate::apply::Globals,
        warnings: Vec<crate::views::WarningView>,
        selected_file: Option<Arc<concord_platform::StringMapFile>>,
        outbounds: Arc<concord_group::Outbounds>,
        runtime: Arc<concord_tunnel::Runtime>,
        selections: Arc<concord_group::SelectionStore>,
        deferred_geo: Vec<concord_rules::geo::GeoFile>,
        rule_providers: Arc<crate::resources::RuleProviders>,
        apply_guard: impl Drop,
        prepared_mitm: super::mitm::PreparedApplyOpt,
        publish_guard: super::mitm::PublishGuardOpt,
        applied: Applied,
        save: Option<Vec<u8>>,
        host_credential: Option<String>,
        on_committed: Option<super::OnCommitted>,
    ) -> Result<(), Failure> {
        let fell_back = applied.fell_back;
        let committed = async {
            #[cfg(test)]
            self.test_hooks.pause_before_commit().await;
            let mesh = self
                .plan_mesh_for_setup(applied.mesh.clone())
                .await
                .map_err(|concord_mesh::Stale| Failure::core("mesh candidate is stale"))?;
            let merged_options = self.merge_options(&options);
            let next_watchdog = self
                .is_running()
                .then(|| self.watchdog_config_for_options(&merged_options, &applied));
            let reload = self.watchdog.prepare_reload(next_watchdog);
            #[cfg(test)]
            self.test_hooks.pause_after_reload_plan().await;
            if let Some(bytes) = save {
                crate::apply::save_profile(&home, bytes).await?;
            }
            let persisted = self
                .mitm
                .persist_prepared(prepared_mitm, publish_guard)
                .await?;
            let resolver = runtime.dns.clone();
            let mut post_commit: Option<super::mitm::AppliedPostCommitOpt> = None;
            let mesh = || Self::apply_mesh(mesh);
            let install = || {
                post_commit = Some(self.install_committed_state(
                    &mut state,
                    merged_options,
                    globals,
                    warnings,
                    selected_file,
                    &outbounds,
                    &runtime,
                    persisted,
                    applied,
                ));
            };
            self.reload_watchdog_and_install(
                origin,
                reload,
                crate::oom::CommitSteps { mesh, install },
            )
            .await;
            if let Some(line) = &host_credential {
                self.set_host_credential(line);
            }
            let post_commit = post_commit.expect("install ran");
            self.mitm.finish_post_commit(post_commit).await;
            drop(apply_guard);
            #[cfg(test)]
            self.test_hooks.pause_after_install().await;
            #[cfg(test)]
            {
                let hook = lock(&self.pause_after_apply_before_dns).take();
                if let Some((entered_tx, resume_rx)) = hook {
                    let _ = entered_tx.send(());
                    let _ = resume_rx.await;
                }
            }
            let applied_ref = state.as_ref().expect("applied installed in commit");
            self.start_applied_services(
                &home,
                applied_ref,
                resolver,
                outbounds,
                selections,
                deferred_geo,
                rule_providers,
            )
            .await;
            Ok(())
        }
        .await;
        if let Some(on_committed) = on_committed {
            on_committed(match &committed {
                Err(failure) => Outcome::Failed(failure),
                Ok(()) => {
                    let log_level = state.as_ref().expect("installed").general.log_level;
                    if fell_back {
                        Outcome::InstalledDefault { log_level }
                    } else {
                        Outcome::Installed { log_level }
                    }
                }
            });
        }
        drop(state);
        self.own
            .spawn_blocking(concord_platform::release_free_memory);
        committed
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "synchronous commit snapshot installing prepared engine state atomically"
    )]
    fn install_committed_state(
        &self,
        state: &mut Option<Applied>,
        merged_options: CoreOptions,
        globals: crate::apply::Globals,
        warnings: Vec<crate::views::WarningView>,
        selected_file: Option<Arc<concord_platform::StringMapFile>>,
        outbounds: &Arc<concord_group::Outbounds>,
        runtime: &Arc<concord_tunnel::Runtime>,
        persisted_mitm: super::mitm::PersistedApplyOpt,
        applied: Applied,
    ) -> super::mitm::AppliedPostCommitOpt {
        let post_commit = self.mitm.commit_apply_locked(persisted_mitm);
        self.install_merged_options(merged_options);
        if let Some(old) = state.take() {
            old.stop.cancel();
        }
        globals.put_in_force(&self.shared);
        self.warnings.store(Arc::new(warnings));
        self.selected_file.install(selected_file, outbounds);
        #[cfg(test)]
        if let Some(hook) = lock(&self.before_install).take() {
            hook();
        }
        {
            // `update_system_dns` holds this lock while it writes the servers and the runtime
            // in force, so the runtime installed here misses no update.
            let system_dns = lock(&self.system_dns);
            if let Some(servers) = system_dns.clone() {
                runtime.dns.set_system_servers(servers);
            }
            let stats_enabled = lock(&self.rule_stats_enabled);
            self.shared.tunnel.install(runtime.clone());
            runtime.program.set_stats_enabled(*stats_enabled);
        }
        *state = Some(applied);
        self.configured.store(true, Ordering::SeqCst);
        post_commit
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "activates post-commit profile services from destructured apply::Built"
    )]
    pub(super) async fn start_applied_services(
        &self,
        home: &Arc<concord_platform::HomeDir>,
        applied: &super::Applied,
        resolver: Arc<concord_dns::Resolver>,
        outbounds: Arc<concord_group::Outbounds>,
        selections: Arc<concord_group::SelectionStore>,
        deferred_geo: Vec<concord_rules::geo::GeoFile>,
        rule_providers: Arc<crate::resources::RuleProviders>,
    ) {
        self.shared
            .tunnel
            .set_status(concord_tunnel::TunnelStatus::Running);
        if applied.store_fake_ip {
            crate::fake_ip_store::start(
                self.shared.fake_ip_store.clone(),
                &self.own,
                home.clone(),
                resolver,
                applied.stop.clone(),
            );
        }
        self.sync_dns_server(applied).await;
        self.start_ntp(applied, &outbounds);
        let answered = concord_common::sync::lock(&self.answered).clone();
        outbounds.start_background(applied.stop.clone(), answered.clone());
        self.own
            .spawn_to_end(super::proxies::report_selection_changes(
                selections,
                self.intent.clone(),
                self.ordered_events.clone(),
                applied.stop.clone(),
            ));
        self.shared.geo.fetch_deferred(
            &deferred_geo,
            self.shared.fetcher.clone(),
            &applied.stop,
            &answered,
            &self.tasks,
        );
        rule_providers.start(applied.stop.clone(), answered, &self.tasks);
        self.shared.rule_providers.store(Some(rule_providers));
        self.reconcile_listeners(applied).await;
        self.route.reset(self.is_running());
        self.shared.geo.sync_auto(
            applied.general.geo_auto_update,
            applied.general.geo_update_interval,
            self.shared.fetcher.clone(),
            &self.tasks,
        );
    }
}
