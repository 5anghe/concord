use std::sync::Arc;

use concord_config::mitm::modules::{ModuleTexts, Unreadable};
use concord_config::{LoadOptions, Profile, RawConfig};
use concord_platform::HomeDir;

use super::{ApplyError, Shared, capabilities};
use crate::ops::on_parse_stack;

struct StagedProfile {
    profile: Profile,
    save_yaml: Option<String>,
}

async fn load_profile_staged(
    shared: &Shared,
    home: &Arc<HomeDir>,
    base: Option<(String, String)>,
) -> Result<StagedProfile, ApplyError> {
    let android = shared.android;
    let home = home.clone();
    on_parse_stack(move || {
        let path = home.join("config.yaml");
        let (raw, save_yaml) = match base {
            Some((source, overlay)) => {
                let source = home.read_caller(&source).map_err(|err| ApplyError::Open {
                    path: source,
                    source: err,
                })?;
                let merged = concord_config::merge_document(&source, &overlay, None)?;
                drop(source);
                let raw = RawConfig::from_document(merged)?;
                let text = concord_config::raw_to_yaml(&raw);
                (raw, Some(text))
            }
            None => {
                let bytes = home.read(&path).map_err(|err| ApplyError::Open {
                    path: path.display().to_string(),
                    source: err,
                })?;
                (concord_config::parse_raw(&bytes)?, None)
            }
        };
        let options = LoadOptions {
            capabilities: capabilities(),
            android,
            age_secret_key: None,
            modules: module_texts(&home, &raw.mitm),
        };
        let profile = concord_config::load_raw(raw, &options)?;
        Ok(StagedProfile { profile, save_yaml })
    })
    .await
    .map_err(ApplyError::Parse)?
}

async fn save_profile(home: &Arc<HomeDir>, text: String) -> Result<(), ApplyError> {
    let home = home.clone();
    on_parse_stack(move || {
        let path = home.join("config.yaml");
        home.write_atomic(&path, text.as_bytes())
            .map_err(ApplyError::Save)
    })
    .await
    .map_err(ApplyError::Parse)?
}

pub(crate) async fn load_profile_checked<L>(
    shared: &Shared,
    home: &Arc<HomeDir>,
    base: Option<(String, String)>,
    validate_mitm: impl FnOnce(&concord_config::MitmDef) -> Result<L, crate::error::Failure>,
) -> Result<Result<(Profile, L), ApplyError>, crate::error::Failure> {
    match load_profile_staged(shared, home, base).await {
        Ok(staged) => {
            let resolved = validate_mitm(&staged.profile.mitm)?;
            if let Some(text) = staged.save_yaml {
                save_profile(home, text)
                    .await
                    .map_err(|err| crate::error::Failure::core(err.to_string()))?;
            }
            Ok(Ok((staged.profile, resolved)))
        }
        Err(err) => Ok(Err(err)),
    }
}

#[cfg(test)]
pub(crate) async fn load_profile(
    shared: &Shared,
    home: &Arc<HomeDir>,
    base: Option<(String, String)>,
) -> Result<Profile, ApplyError> {
    let staged = load_profile_staged(shared, home, base).await?;
    if let Some(text) = staged.save_yaml {
        save_profile(home, text).await?;
    }
    Ok(staged.profile)
}

/// The text of each module the `mitm` section names by a path in the MITM directory, or why
/// it cannot be read.
fn module_texts(home: &HomeDir, section: &concord_config::Map) -> ModuleTexts {
    let dir = home.join(concord_config::mitm::modules::MITM_DIR);
    concord_config::mitm::modules::module_paths(section)
        .into_iter()
        .map(|(name, path)| {
            let inside = std::path::Path::new(&path)
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_)));
            let text = if inside {
                home.read(dir.join(&path))
                    .map_err(|err| Unreadable(err.to_string()))
                    .and_then(|bytes| {
                        String::from_utf8(bytes).map_err(|err| Unreadable(err.to_string()))
                    })
            } else {
                Err(Unreadable(format!(
                    "{path} is not a path inside the MITM directory"
                )))
            };
            (name, text)
        })
        .collect()
}
