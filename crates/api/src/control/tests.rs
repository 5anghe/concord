use std::path::Path;
use std::sync::Arc;

use concord_common::Origin;
use concord_engine::{Engine, EngineConfig, SetupRequest};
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
async fn a_config_the_engine_commits_after_its_request_is_gone_clears_the_failure() {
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
    let engine = control.engine();
    engine
        .setup_with(
            engine.life_ticket().unwrap(),
            Origin::Host,
            SetupRequest {
                base: None,
                selected: Default::default(),
                options: Default::default(),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        shown(&control),
        (EngineState::Configured, None),
        "a config the engine committed with no request left to publish it left the failure shown"
    );
    control.shutdown().await;
}
