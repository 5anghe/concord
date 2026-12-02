use std::io;
use std::path::{Path, PathBuf};

use super::{HomeDir, invalid};

impl HomeDir {
    pub fn confine_profile_file(&self, path: impl AsRef<Path>) -> io::Result<PathBuf> {
        let confined = self.confine(path)?;
        let (_, relative) = self.strip_home_prefix(&confined)?;
        if let Some(first) = relative.components().next() {
            let text = first.as_os_str().to_string_lossy();
            let lower = text.to_ascii_lowercase();
            if lower == "mitm"
                || lower.starts_with("database.sqlite")
                || lower == "shared_preferences.json"
            {
                return Err(invalid("profile cannot access protected host state"));
            }
        }
        Ok(confined)
    }

    /// Like [`Self::confine_profile_file`], additionally requiring a non-empty relative path
    /// below the home root so neither the lexical nor canonical home root itself is accepted.
    pub fn confine_profile_subdir(&self, path: impl AsRef<Path>) -> io::Result<PathBuf> {
        let confined = self.confine_profile_file(path)?;
        let (_, relative) = self.strip_home_prefix(&confined)?;
        if relative.as_os_str().is_empty() {
            return Err(invalid("must be a subdirectory of home directory"));
        }
        Ok(confined)
    }
}
