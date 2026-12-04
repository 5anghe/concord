use std::path::{Path, PathBuf};

use concord_common::sync::lock;
use concord_common::{CoreOptions, FindProcessMode, Origin, TunnelMode};
use concord_engine::{
    ControllerCors, Failure, IpCidr, LifeTicket, OnCommitted, Outcome, ProfileSource, SetupRequest,
    TunPatch as EngineTunPatch, UpdateRequest, ops,
};
use concord_proto::types::*;
use concord_proto::{ApiError, MAX_MESSAGE};
use serde_json::Value;

use super::{Control, core_error, data_error};
use crate::convert;

/// What `reload_profile_as` reads.
pub enum Reload {
    Text(String),
    Path(String),
    /// The file the core was started with, or the working profile.
    Started,
}

fn core_options(options: Options) -> CoreOptions {
    CoreOptions {
        test_url: concord_common::TestUrl::new(&options.test_url),
        skip_cert_verify: options.skip_cert_verify,
        delay_test_timeout: options.delay_test_timeout,
        mitm_capture: options.mitm_capture,
        mitm_trusted_ca: options.mitm_trusted_ca,
        memory_watchdog: options.memory_watchdog,
        memory_limit: options.memory_limit,
        memory_safety_margin: options.memory_safety_margin,
        memory_report_only: options.memory_report_only,
    }
}

impl Control {
    /// The file a core running on its own was started with, which a reload
    /// that names no profile reads again, as mihomo's does.
    pub fn set_profile_source(&self, path: PathBuf) {
        *lock(&self.profile_source) = Some(path);
    }

    /// Startup CLI watchdog defaults (`concord run`): lower precedence than explicit host patches,
    /// higher than profile YAML, and preserved across `SIGHUP` and controller reloads.
    pub fn set_cli_watchdog_options(&self, options: Options) {
        self.engine.set_cli_watchdog_options(&core_options(options));
    }

    /// mihomo's `PUT /configs` for a core running on its own: the profile
    /// replaces the working `config.yaml` whole, after it validates, and is
    /// applied as `concord run` applies it. A path must be absolute and inside
    /// the home directory, as mihomo's safe paths are by default.
    pub async fn reload_profile_as(
        &self,
        origin: Origin,
        reload: Reload,
    ) -> Result<ConfigApplyResult, ApiError> {
        let ticket = self.life_ticket()?;
        self.require_initialized()?;
        if self.host_owned() {
            return Err(ApiError::unsupported_capability(
                "profile_reload",
                "the host owns the profile",
            ));
        }
        let started = lock(&self.profile_source).clone();
        let source = match reload {
            Reload::Text(text) => ProfileSource::Text(text.into_bytes()),
            Reload::Path(path) => {
                if !Path::new(&path).is_absolute() {
                    return Err(ApiError::invalid_field(
                        "path",
                        "path is not a absolute path",
                    ));
                }
                let file = self
                    .engine
                    .read_profile_file(path, MAX_MESSAGE)
                    .await
                    .map_err(|failure| ApiError::invalid_field("path", failure.to_string()))?;
                ProfileSource::File(file)
            }
            Reload::Started => match started {
                Some(path) => {
                    let scope = self.read_scope();
                    let read = tokio::task::spawn_blocking(move || {
                        concord_engine::HomeDir::read_scoped(&scope, &path)
                    });
                    let bytes = read
                        .await
                        .map_err(|err| ApiError::internal(err.to_string()))?
                        .map_err(|err| ApiError::internal(err.to_string()))?;
                    ProfileSource::Text(bytes)
                }
                None => ProfileSource::Started,
            },
        };
        let profile_error = |failure: Failure| match failure {
            Failure::Open { .. } => ApiError::internal(failure.to_string()),
            Failure::Config(err) => ApiError::invalid_field("profile", err.to_string()),
            failure => core_error(failure),
        };
        let params = ConfigApplyParams::default();
        self.config_apply_with(ticket, origin, source, params, profile_error)
            .await
    }

    pub async fn config_apply_as(
        &self,
        origin: Origin,
        mut params: ConfigApplyParams,
    ) -> Result<ConfigApplyResult, ApiError> {
        let ticket = self.life_ticket()?;
        let source = match (params.profile.take(), params.overlay.take()) {
            (Some(profile), overlay) => ProfileSource::Merged {
                path: profile.path,
                overlay: overlay
                    .map(|overlay| overlay.to_string())
                    .unwrap_or_default(),
            },
            (None, Some(_)) => {
                return Err(ApiError::invalid_field(
                    "overlay",
                    "an overlay needs the profile it is applied to",
                ));
            }
            (None, None) => ProfileSource::Working,
        };
        self.config_apply_with(ticket, origin, source, params, core_error)
            .await
    }

    async fn config_apply_with(
        &self,
        ticket: LifeTicket,
        origin: Origin,
        source: ProfileSource,
        params: ConfigApplyParams,
        error: impl FnOnce(Failure) -> ApiError,
    ) -> Result<ConfigApplyResult, ApiError> {
        self.require_initialized()?;
        let _answering = self.engine.hold_first_loads();
        let mut host = params.host.unwrap_or_default();
        let host_credential = host.host_credential.take();
        let control = self.this.clone();
        let on_committed: OnCommitted = Box::new(move |outcome| {
            if let Some(control) = control.upgrade() {
                control.settle(ticket, outcome, host);
            }
        });
        let warnings = self
            .engine
            .setup_with(
                ticket,
                origin,
                SetupRequest {
                    source,
                    selected: params.selection,
                    options: core_options(params.options),
                },
                host_credential,
                Some(on_committed),
            )
            .await
            .map_err(error)?;
        Ok(ConfigApplyResult {
            warnings: warnings.into_iter().map(convert::warning).collect(),
        })
    }

    /// Publishes how a commit of `ticket` ended; the host's controller settings take effect
    /// only with the request's own profile or patch.
    fn settle(&self, ticket: LifeTicket, outcome: Outcome<'_>, host: HostSettings) {
        match outcome {
            Outcome::Installed { log_level } => {
                self.bus.gate().set_level(log_level);
                self.adopt_host_controller(host);
                self.publish(Some(ticket), None);
            }
            Outcome::InstalledDefault { log_level } => {
                self.bus.gate().set_level(log_level);
                self.publish(Some(ticket), None);
            }
            Outcome::Failed(failure) => {
                self.publish(Some(ticket), Some(&ApiError::internal(failure.to_string())));
            }
        }
        self.refresh();
    }

    pub async fn config_update_as(
        &self,
        origin: Origin,
        request: UpdateRequest,
    ) -> Result<ChangeSeq, ApiError> {
        let ticket = self.life_ticket()?;
        self.require_configured()?;
        self.commit_config_update(ticket, origin, request, HostSettings::default())
            .await
    }

    /// The commit task hands the host's controller settings over with the rest of the patch.
    async fn config_patch_with(
        &self,
        ticket: LifeTicket,
        origin: Origin,
        params: ConfigPatchParams,
        host: HostSettings,
    ) -> Result<ChangeSeq, ApiError> {
        self.require_configured()?;
        let find_process_mode = named(
            "find_process_mode",
            params.find_process_mode,
            FindProcessMode::parse,
        )?;
        let mode = named("mode", params.mode, TunnelMode::parse)?;
        let request = UpdateRequest {
            tun: params.tun.map(|tun| EngineTunPatch {
                enable: tun.enable,
                device: tun.device,
                auto_route: tun.auto_route,
            }),
            allow_lan: params.allow_lan,
            bind_address: params.bind_address,
            lan_allowed_ips: prefixes(params.lan_allowed_ips)?,
            lan_disallowed_ips: prefixes(params.lan_disallowed_ips)?,
            mixed_port: params.mixed_port,
            find_process_mode,
            mode,
            log_level: params.log_level.map(convert::engine_level),
            ipv6: params.ipv6,
            tcp_concurrent: params.tcp_concurrent,
            unified_delay: params.unified_delay,
            authentication: params.authentication,
            host_credential: params.host_credential,
            geo_auto_update: params.geo_auto_update,
            geo_update_interval: params.geo_update_interval,
            geox_url: params.geox_url,
            options: params.options.map(core_options),
        };
        self.commit_config_update(ticket, origin, request, host)
            .await
    }

    async fn commit_config_update(
        &self,
        ticket: LifeTicket,
        origin: Origin,
        request: UpdateRequest,
        host: HostSettings,
    ) -> Result<ChangeSeq, ApiError> {
        let control = self.this.clone();
        let on_committed: OnCommitted = Box::new(move |outcome| {
            if let Some(control) = control.upgrade() {
                control.settle(ticket, outcome, host);
            }
        });
        let seq = self
            .engine
            .update_with(ticket, origin, request, Some(on_committed))
            .await
            .map_err(core_error)?;
        Ok(ChangeSeq { seq })
    }

    pub(super) async fn config_apply(
        &self,
        params: ConfigApplyParams,
    ) -> Result<ConfigApplyResult, ApiError> {
        self.config_apply_as(Origin::Host, params).await
    }

    pub(super) async fn config_patch(
        &self,
        params: ConfigPatchParams,
    ) -> Result<ChangeSeq, ApiError> {
        let ticket = self.life_ticket()?;
        let host = HostSettings {
            external_controller: params.external_controller.clone(),
            secret: params.secret.clone(),
            external_controller_cors: params.external_controller_cors.clone(),
            ..HostSettings::default()
        };
        self.config_patch_with(ticket, Origin::Host, params, host)
            .await
    }

    fn adopt_host_controller(&self, host: HostSettings) {
        let HostSettings {
            external_controller,
            secret,
            external_controller_cors,
            ..
        } = host;
        if !self.host_owned()
            || !self.configured()
            || (external_controller.is_none()
                && secret.is_none()
                && external_controller_cors.is_none())
        {
            return;
        }
        let mut next = self.controller.borrow().clone();
        if let Some(address) = external_controller {
            next.address = address;
        }
        if let Some(secret) = secret {
            next.secret = secret;
        }
        if let Some(cors) = external_controller_cors {
            next.cors = ControllerCors::or_defaults(cors.allow_origins, cors.allow_private_network);
        }
        self.set_external_controller(next);
    }

    pub(super) async fn config_general(&self, _params: Empty) -> Result<GeneralState, ApiError> {
        self.require_configured()?;
        self.engine
            .general()
            .await
            .map(convert::general_state)
            .ok_or_else(|| ApiError::conflict("initialized", "config.apply has not run"))
    }

    pub(super) async fn config_validate(
        &self,
        params: ConfigValidateParams,
    ) -> Result<ConfigValidateResult, ApiError> {
        let context = self.engine.load_context();
        let message = ops::validate_config(self.read_scope(), params.profile.path, context)
            .await
            .map_err(data_error)?;
        Ok(ConfigValidateResult {
            issues: message.into_iter().map(Issue::message).collect(),
        })
    }

    pub(super) async fn config_decrypt(
        &self,
        params: ConfigDecryptParams,
    ) -> Result<TextResult, ApiError> {
        let text = ops::decrypt_config(self.read_scope(), params.profile.path, params.key)
            .await
            .map_err(data_error)?;
        self.text_result(params.output, text)
    }

    pub(super) async fn config_read(
        &self,
        params: ConfigReadParams,
    ) -> Result<ConfigReadResult, ApiError> {
        let mut config = ops::read_config(self.read_scope(), params.profile.path)
            .await
            .map_err(data_error)?;
        if let Value::Object(map) = &mut config
            && let Some(rules) = map.remove("rule")
        {
            map.insert("rules".to_string(), rules);
        }
        match params.output {
            Output::Inline { .. } => Ok(ConfigReadResult {
                config: Some(config),
                file: None,
                size: None,
            }),
            Output::File { file } => {
                let bytes = serde_json::to_vec(&config)
                    .map_err(|err| ApiError::internal(err.to_string()))?;
                let size = self.write_output(&file, &bytes)?;
                Ok(ConfigReadResult {
                    config: None,
                    file: Some(file),
                    size: Some(size),
                })
            }
        }
    }
}

fn named<T>(
    field: &str,
    text: Option<String>,
    parse: fn(&str) -> Option<T>,
) -> Result<Option<T>, ApiError> {
    text.map(|text| {
        parse(&text)
            .ok_or_else(|| ApiError::invalid_field(field, format!("unknown value {text:?}")))
    })
    .transpose()
}

fn prefixes(texts: Option<Vec<String>>) -> Result<Option<Vec<IpCidr>>, ApiError> {
    texts
        .map(|texts| {
            texts
                .iter()
                .map(|text| {
                    text.parse()
                        .map_err(|_| ApiError::invalid_params(format!("invalid prefix: {text}")))
                })
                .collect()
        })
        .transpose()
}
