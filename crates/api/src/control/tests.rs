use std::path::Path;
use std::sync::Arc;

use concord_common::Origin;
use concord_engine::{Engine, EngineConfig};
use concord_platform::NativePlatform;
use concord_proto::types::*;

use super::{Control, ControlOptions};
use crate::bus::EventBus;

fn embedded() -> Arc<Control> {
    let bus = EventBus::new();
    let engine = Engine::new(EngineConfig {
        sink: bus.clone(),
        android: false,
        platform: Arc::new(NativePlatform::new()),
    });
    Control::new(engine, bus, ControlOptions::default())
}

async fn init(control: &Control, home: &Path) {
    control
        .core_init(CoreInitParams {
            home: home.to_str().unwrap().to_string(),
            sdk_int: None,
        })
        .await
        .unwrap();
}

/// A config the engine takes and then fails on: the merged profile cannot be saved over a
/// directory.
fn unsavable(home: &Path) -> ConfigApplyParams {
    let profile = home.join("profile.yaml");
    std::fs::write(&profile, "rules:\n  - MATCH,DIRECT\n").unwrap();
    let _ = std::fs::remove_file(home.join("config.yaml"));
    std::fs::create_dir(home.join("config.yaml")).unwrap();
    ConfigApplyParams {
        profile: Some(ProfileRef {
            path: profile.to_str().unwrap().to_string(),
        }),
        ..ConfigApplyParams::default()
    }
}

fn shown(control: &Control) -> (EngineState, Option<String>) {
    let status = control.status.borrow().clone();
    (status.state, status.kind)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_config_the_engine_commits_clears_the_failure() {
    let home = tempfile::tempdir().unwrap();
    let control = embedded();
    init(&control, home.path()).await;
    control
        .config_apply_as(Origin::Host, unsavable(home.path()))
        .await
        .expect_err("the merged profile cannot be saved over a directory");
    assert_eq!(shown(&control).0, EngineState::Failed);

    std::fs::remove_dir(home.path().join("config.yaml")).unwrap();
    std::fs::write(
        home.path().join("config.yaml"),
        "rules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    control
        .config_apply_as(Origin::Host, ConfigApplyParams::default())
        .await
        .unwrap();
    assert_eq!(
        shown(&control),
        (EngineState::Configured, None),
        "a config the engine committed left the failure shown"
    );
    control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_the_engine_refuses_leaves_the_log_level() {
    let home = tempfile::tempdir().unwrap();
    let control = embedded();
    init(&control, home.path()).await;
    std::fs::write(
        home.path().join("config.yaml"),
        "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    control
        .config_apply_as(Origin::Host, ConfigApplyParams::default())
        .await
        .unwrap();
    let level = control.bus.gate().level();

    control
        .config_patch(ConfigPatchParams {
            log_level: Some(LogLevel::Debug),
            lan_allowed_ips: Some(vec!["not-a-prefix".into()]),
            ..ConfigPatchParams::default()
        })
        .await
        .expect_err("the LAN list does not parse");
    assert_eq!(control.bus.gate().level(), level);
    control
        .config_patch(ConfigPatchParams {
            log_level: Some(LogLevel::Debug),
            allow_lan: Some(true),
            mode: Some("sideways".into()),
            ..ConfigPatchParams::default()
        })
        .await
        .expect_err("no mode is called sideways");
    assert_eq!(control.bus.gate().level(), level);
    assert!(
        !control.engine.general().await.unwrap().allow_lan,
        "the valid half of a refused patch took effect"
    );

    control
        .config_patch(ConfigPatchParams {
            log_level: Some(LogLevel::Debug),
            ..ConfigPatchParams::default()
        })
        .await
        .unwrap();
    assert_eq!(control.bus.gate().level(), concord_common::LogLevel::Debug);
    control.shutdown().await;
}
