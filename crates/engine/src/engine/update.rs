use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use concord_common::sync::lock;
use concord_common::{Change, FindProcessMode, GeneralChange, LogLevel, Origin, TunnelMode};
use concord_config::general::General;

use super::views::users_of;
use super::{Engine, UpdateRequest};
use crate::apply::Applied;
use crate::error::Failure;
use crate::lan::LanPatch;
use crate::resources::GeoUrls;

impl Engine {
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

    pub(super) fn apply_options(&self, options: &concord_common::CoreOptions) {
        let mut current = (**self.shared.options.current.load()).clone();
        if !options.test_url.is_empty() {
            current.test_url.clone_from(&options.test_url);
        }
        if options.delay_test_timeout != 0 {
            current.delay_test_timeout = options.delay_test_timeout;
        }
        current.skip_cert_verify = options.skip_cert_verify;
        current.mitm_capture = options.mitm_capture;
        self.mitm.set_capture(options.mitm_capture);
        current.mitm_trusted_ca.clone_from(&options.mitm_trusted_ca);
        self.mitm.set_trusted_ca(options.mitm_trusted_ca.clone());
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
        self.shared.options.current.store(Arc::new(current));
    }

    pub(super) fn watchdog_config_for(&self, applied: &Applied) -> crate::oom::WatchdogConfig {
        crate::oom::WatchdogConfig::from_sources(
            &self.shared.options.current.load(),
            &self.cli_watchdog.load(),
            &applied.general,
        )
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
        next: Option<crate::oom::WatchdogConfig>,
        install: impl FnOnce(),
    ) {
        let mut probe = None;
        let mut install = Some(install);
        loop {
            let mut seq = self.intent.lock().await;
            let f = install.take().expect("reload install");
            #[cfg(test)]
            if self.test_hooks.skip_reload_handover() {
                f();
                return self.publish_change(&mut seq, origin, Change::Applied);
            }
            match self.watchdog.try_reload_handover(next, probe.take(), f) {
                Ok(()) => return self.publish_change(&mut seq, origin, Change::Applied),
                Err((epoch, retry)) => {
                    drop(seq);
                    install = Some(retry);
                    probe = Some(self.watchdog.run_off_lock_probe(epoch));
                }
            }
        }
    }

    pub async fn update(&self, request: UpdateRequest) -> Result<(), Failure> {
        self.update_as(Origin::Host, request).await.map(|_| ())
    }

    /// Returns the change it made, or the last change when it made none.
    pub async fn update_as(&self, origin: Origin, request: UpdateRequest) -> Result<u64, Failure> {
        let mut state = self.state.lock().await;
        let Some(applied) = state.as_mut() else {
            return Err(Failure::core("config is not applied"));
        };
        let lan = LanPatch::of(&request)?;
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
        if let Some(mode) = request
            .find_process_mode
            .as_deref()
            .and_then(FindProcessMode::parse)
        {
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
        if let Some(mode) = request.mode.as_deref().and_then(TunnelMode::parse) {
            moved = general.mode != mode;
            general.mode = mode;
            live.mode = mode;
        }
        if let Some(level) = request
            .log_level
            .as_deref()
            .and_then(concord_common::LogLevel::parse)
        {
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
        self.reconcile_listeners(applied).await;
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
        Ok(*seq)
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

pub(super) fn host_owns_controller(
    general: &mut concord_config::general::General,
    warnings: &mut Vec<crate::views::WarningView>,
) {
    const MESSAGE: &str = "the host sets this; the profile's value is ignored";
    let written = [
        (
            "external-controller",
            !std::mem::take(&mut general.external_controller).is_empty(),
        ),
        ("secret", !std::mem::take(&mut general.secret).is_empty()),
        (
            "external-controller-cors",
            std::mem::take(&mut general.external_controller_cors)
                != concord_config::general::ControllerCors::default(),
        ),
    ];
    for (key, _) in written.into_iter().filter(|(_, written)| *written) {
        tracing::warn!("[Config] {key}: {MESSAGE}");
        warnings.push(crate::views::WarningView {
            level: "warning",
            code: "host_owned_key",
            path: key.to_string(),
            message: MESSAGE.to_string(),
        });
    }
}
