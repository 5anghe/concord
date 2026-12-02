use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

#[cfg(unix)]
use super::secure;
#[cfg(windows)]
use super::win_secure;
use super::{HomeDir, Resolved};

#[cfg(unix)]
pub(super) fn is_unsupported_dir_sync(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
    ) || err.raw_os_error() == Some(libc::EINVAL)
        || err.raw_os_error() == Some(libc::ENOTSUP)
        || err.raw_os_error() == Some(libc::EOPNOTSUPP)
}

#[cfg(unix)]
pub(super) fn sync_parent_dir(parent: &Path) -> io::Result<()> {
    match File::open(parent)?.sync_all() {
        Err(err) if is_unsupported_dir_sync(&err) => Ok(()),
        other => other,
    }
}

#[cfg(not(unix))]
pub(super) fn sync_parent_dir(_parent: &Path) -> io::Result<()> {
    Ok(())
}

impl HomeDir {
    /// Syncs a directory's metadata so recent creations and renames inside it become durable.
    ///
    /// On Unix backends this opens the directory and calls `fsync`/`sync_all`, treating
    /// filesystem-reported unsupported errors (`EINVAL`/`ENOTSUP`/`EOPNOTSUPP`) as a no-op.
    /// On non-Unix platforms (such as Windows) directory handles are not fsynced here; those
    /// platforms only guarantee file-level `sync_all` durability rather than cross-power-loss
    /// directory entry persistence.
    pub fn sync_dir(&self, path: impl AsRef<Path>) -> io::Result<()> {
        match self.resolve(path)? {
            Resolved::Plain(confined) => sync_parent_dir(&confined),
            #[cfg(unix)]
            Resolved::Unix { base, names, .. } => secure::sync_dir_path(&base, &names),
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::sync_dir_path(&base, &names, guard)
            }
        }
    }

    /// Creates a brand-new confined private regular file (`0o600` on Unix) without overwriting.
    pub fn create_new_file(&self, path: impl AsRef<Path>) -> io::Result<File> {
        match self.resolve(path)? {
            Resolved::Plain(confined) => {
                if let Some(parent) = confined.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let mut opts = OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                opts.open(confined)
            }
            #[cfg(unix)]
            Resolved::Unix { base, names, owner } => secure::create_new_file(&base, &names, *owner),
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::create_new_file(&base, &names, guard)
            }
        }
    }

    /// Returns `true` only when `path` is a regular file (never following symlinks, rejecting
    /// directories, FIFOs, sockets, and hard-linked files on elevated backends).
    pub fn is_regular_file(&self, path: impl AsRef<Path>) -> io::Result<bool> {
        match self.resolve(path)? {
            Resolved::Plain(confined) => match std::fs::symlink_metadata(&confined) {
                Ok(meta) => Ok(meta.file_type().is_file()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(err) => Err(err),
            },
            #[cfg(unix)]
            Resolved::Unix { base, names, .. } => match secure::open_read_entry(&base, &names) {
                Ok(super::HomeEntry::File { .. }) => Ok(true),
                Ok(super::HomeEntry::Dir(_)) => Ok(false),
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                    ) =>
                {
                    Ok(false)
                }
                Err(err) => Err(err),
            },
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                match win_secure::open_read_entry(&base, &names, guard) {
                    Ok(super::HomeEntry::File { .. }) => Ok(true),
                    Ok(super::HomeEntry::Dir(_)) => Ok(false),
                    Err(err)
                        if matches!(
                            err.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                        ) =>
                    {
                        Ok(false)
                    }
                    Err(err) => Err(err),
                }
            }
        }
    }

    /// Atomically renames a confined regular file to another confined path inside this home.
    pub fn rename_file(&self, from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
        let from_resolved = self.resolve(from)?;
        let to_resolved = self.resolve(to)?;
        match (from_resolved, to_resolved) {
            (Resolved::Plain(from), Resolved::Plain(to)) => {
                if let Some(parent) = to.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::rename(from, to)
            }
            #[cfg(unix)]
            (
                Resolved::Unix {
                    base: from_base,
                    names: from_names,
                    owner,
                },
                Resolved::Unix {
                    base: to_base,
                    names: to_names,
                    ..
                },
            ) => secure::rename_file(&from_base, &from_names, &to_base, &to_names, *owner),
            #[cfg(windows)]
            (
                Resolved::Windows {
                    base: from_base,
                    names: from_names,
                    guard,
                },
                Resolved::Windows {
                    base: to_base,
                    names: to_names,
                    ..
                },
            ) => win_secure::rename_file(&from_base, &from_names, &to_base, &to_names, guard),
            _ => Err(io::Error::other("mismatched home backend")),
        }
    }
}
