use std::sync::Arc;

use concord_config::mitm::modules::{ModuleTexts, Unreadable};
use concord_config::{ConfigError, LoadOptions, Profile, RawConfig};
use concord_platform::HomeDir;

use super::{ApplyError, Shared, capabilities};
use crate::engine::ProfileSource;
use crate::error::Failure;
use crate::ops::{LoadContext, on_parse_stack};

struct StagedProfile {
    profile: Profile,
    save: Option<Vec<u8>>,
}

type Staged = Result<(RawConfig, Option<Vec<u8>>), ApplyError>;

/// A profile that replaces the working one must read and parse, or the apply changes nothing.
fn replacement(bytes: &[u8]) -> Result<RawConfig, Failure> {
    if bytes.is_empty() {
        return Err(Failure::Config(concord_config::ConfigError::new(
            "the profile is empty",
        )));
    }
    concord_config::parse_raw(bytes).map_err(Failure::Config)
}

fn merged(home: &HomeDir, source: String, overlay: &str) -> Staged {
    let source_bytes = home.read_caller(&source).map_err(|err| ApplyError::Open {
        path: source,
        source: err,
    })?;
    let merged = concord_config::merge_document(&source_bytes, overlay, None)?;
    drop(source_bytes);
    let raw = RawConfig::from_document(merged)?;
    let text = concord_config::raw_to_yaml(&raw);
    Ok((raw, Some(text.into_bytes())))
}

fn working(home: &HomeDir, path: &std::path::Path) -> Staged {
    let bytes = home.read(path).map_err(|err| ApplyError::Open {
        path: path.display().to_string(),
        source: err,
    })?;
    Ok((concord_config::parse_raw(&bytes)?, None))
}

async fn load_profile_staged(
    shared: &Shared,
    home: &Arc<HomeDir>,
    source: ProfileSource,
) -> Result<Result<StagedProfile, ApplyError>, Failure> {
    let android = shared.android;
    let home = home.clone();
    on_parse_stack(move || {
        let path = home.join("config.yaml");
        let (staged, replaces) = match source {
            ProfileSource::Working => (working(&home, &path), false),
            ProfileSource::Merged { path, overlay } => (merged(&home, path, &overlay), false),
            ProfileSource::Text(bytes) => (Ok((replacement(&bytes)?, Some(bytes))), true),
            ProfileSource::File(file) => (Ok((replacement(&file.bytes)?, Some(file.bytes))), true),
            ProfileSource::Started => {
                let bytes = home.read(&path).map_err(|source| Failure::Open {
                    path: path.display().to_string(),
                    source,
                })?;
                (Ok((replacement(&bytes)?, None)), true)
            }
        };
        let (raw, save) = match staged {
            Ok(staged) => staged,
            Err(err) => return Ok(Err(err)),
        };
        let context = LoadContext {
            home: Some(home.clone()),
            android,
        };
        match load(raw, &context) {
            Ok(profile) => Ok(Ok(StagedProfile { profile, save })),
            Err(err) if replaces => Err(Failure::Config(err)),
            Err(err) => Ok(Err(ApplyError::from(err))),
        }
    })
    .await?
}

/// Loads `raw` as an apply does, with the modules the MITM section names read from the context's
/// home when it has one.
pub(crate) fn load(raw: RawConfig, context: &LoadContext) -> Result<Profile, ConfigError> {
    let modules = context
        .home
        .as_deref()
        .map(|home| module_texts(home, &raw.mitm))
        .unwrap_or_default();
    let options = LoadOptions {
        capabilities: capabilities(),
        android: context.android,
        age_secret_key: None,
        modules,
    };
    concord_config::load_raw(raw, &options)
}

pub(crate) async fn save_profile(home: &Arc<HomeDir>, bytes: Vec<u8>) -> Result<(), Failure> {
    let home = home.clone();
    on_parse_stack(move || {
        let path = home.join("config.yaml");
        home.write_private(&path, &bytes)
            .map_err(|err| Failure::core(ApplyError::Save(err).to_string()))
    })
    .await?
}

/// The profile, what `validate_mitm` made of its MITM section, and the text to save as the
/// working profile once the profile is installed.
pub(crate) async fn load_profile_checked<L>(
    shared: &Shared,
    home: &Arc<HomeDir>,
    source: ProfileSource,
    validate_mitm: impl FnOnce(&concord_config::MitmDef) -> Result<L, Failure>,
) -> Result<Result<(Profile, L, Option<Vec<u8>>), ApplyError>, Failure> {
    let staged = match load_profile_staged(shared, home, source).await? {
        Ok(staged) => staged,
        Err(err) => return Ok(Err(err)),
    };
    let resolved = validate_mitm(&staged.profile.mitm)?;
    Ok(Ok((staged.profile, resolved, staged.save)))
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
