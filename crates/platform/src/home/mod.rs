mod bounded;
pub mod framed;
mod string_map;
pub use string_map::StringMapFile;
mod plain;
#[cfg(unix)]
mod reclaim;
#[cfg(unix)]
mod secure;
#[cfg(any(windows, test))]
mod win_policy;
#[cfg(windows)]
mod win_secure;

use std::ffi::OsString;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Identifies whether a caller-supplied file path crosses an embedded host boundary or comes
/// from a standalone CLI / direct library call.
#[derive(Clone, Debug)]
pub enum CallerScope {
    /// Standalone CLI (`concord -t`, `concord run`) or direct library/test call without an
    /// embedded host boundary: always uses ordinary filesystem reads.
    Standalone,
    /// Embedded host core (`Control::host_owned() == true`): if `Some(home)` and elevated,
    /// confines strictly inside `home` via handle-relative `HomeDir` I/O; if `None` while
    /// elevated (`elevated_uninit || HomeDir::process_is_elevated()`), fails closed with
    /// `PermissionDenied`; when unprivileged, preserves ordinary reads (external paths and
    /// shared-store symlinks).
    Embedded {
        home: Option<Arc<HomeDir>>,
        elevated_uninit: bool,
    },
}

enum ResolvedScope<'a> {
    Confined(&'a HomeDir),
    Plain,
}

impl CallerScope {
    pub fn embedded(home: Option<Arc<HomeDir>>, elevated_uninit: bool) -> Self {
        CallerScope::Embedded {
            home,
            elevated_uninit,
        }
    }

    fn resolve(&self) -> io::Result<ResolvedScope<'_>> {
        match self {
            CallerScope::Standalone => Ok(ResolvedScope::Plain),
            CallerScope::Embedded {
                home: Some(home), ..
            } if home.is_elevated() => Ok(ResolvedScope::Confined(home)),
            CallerScope::Embedded { home: Some(_), .. } => Ok(ResolvedScope::Plain),
            CallerScope::Embedded {
                home: None,
                elevated_uninit,
            } if *elevated_uninit || HomeDir::process_is_elevated() => Err(invalid(
                "elevated process requires an initialized home directory",
            )),
            CallerScope::Embedded { home: None, .. } => Ok(ResolvedScope::Plain),
        }
    }
}

/// A confined entry opened for reading via [`HomeDir::open_read_entry`].
pub enum HomeEntry {
    File { file: File, meta: Metadata },
    Dir(HomeReadDir),
}

/// A confined directory opened for reading via [`HomeDir::open_read_entry`].
///
/// Listing directory children is deferred until [`Self::read_entries`] is called so callers that
/// only need metadata (e.g. redirects, `index.html` checks, or `304 Not Modified`) avoid walking
/// the directory.
pub struct HomeReadDir {
    meta: Metadata,
    inner: HomeReadDirInner,
}

enum HomeReadDirInner {
    Path(PathBuf),
    #[cfg(unix)]
    Unix(secure::DirStream),
    #[cfg(windows)]
    Windows(File),
}

impl HomeReadDir {
    pub fn metadata(&self) -> &Metadata {
        &self.meta
    }

    pub fn read_entries(self) -> io::Result<Vec<(String, bool)>> {
        match self.inner {
            HomeReadDirInner::Path(path) => {
                let mut entries = Vec::new();
                for entry in std::fs::read_dir(path)? {
                    let entry = entry?;
                    let is_dir = match entry.file_type() {
                        Ok(ft) => ft.is_dir(),
                        Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                        Err(err) => return Err(err),
                    };
                    entries.push((entry.file_name().to_string_lossy().into_owned(), is_dir));
                }
                Ok(entries)
            }
            #[cfg(unix)]
            HomeReadDirInner::Unix(stream) => Ok(stream
                .list_entries()?
                .into_iter()
                .map(|(name, is_dir)| (name.to_string_lossy().into_owned(), is_dir))
                .collect()),
            #[cfg(windows)]
            HomeReadDirInner::Windows(file) => Ok(win_secure::list_children_with_type(&file)?
                .into_iter()
                .map(|(name, is_dir)| (name.to_string_lossy().into_owned(), is_dir))
                .collect()),
        }
    }
}

#[derive(Debug)]
enum Backend {
    Plain,
    #[cfg(unix)]
    Unix(secure::Owner),
    #[cfg(windows)]
    Windows(win_secure::Guard),
}

enum Resolved<'a> {
    Plain(PathBuf),
    #[cfg(unix)]
    Unix {
        base: PathBuf,
        names: Vec<OsString>,
        owner: &'a secure::Owner,
    },
    #[cfg(windows)]
    Windows {
        base: PathBuf,
        names: Vec<OsString>,
        guard: &'a win_secure::Guard,
    },
}

impl Backend {
    fn detect() -> Self {
        #[cfg(unix)]
        if let Some(owner) = secure::Owner::detect() {
            return Self::Unix(owner);
        }
        #[cfg(windows)]
        if let Some(guard) = win_secure::Guard::detect() {
            return Self::Windows(guard);
        }
        Self::Plain
    }

    fn is_elevated(&self) -> bool {
        match self {
            Self::Plain => false,
            #[cfg(unix)]
            Self::Unix(_) => true,
            #[cfg(windows)]
            Self::Windows(_) => true,
        }
    }
}

/// Every file the core writes goes through here, so a core running with elevated
/// privileges cannot be steered by a symlink or hard link planted in the home
/// directory, and what it creates belongs to the real user from the first byte.
#[derive(Debug)]
pub struct HomeDir {
    root: PathBuf,
    alias: Option<PathBuf>,
    backend: Backend,
    counter: AtomicU64,
}

/// Parent-directory sync errors indicating the filesystem does not support syncing a directory
/// descriptor. Treated as succeeded by [`sync_parent_dir`] and the secure Unix backend so
/// filesystems without directory `fsync` do not emit spurious persistence warnings on every
/// atomic update.
#[cfg(unix)]
pub(super) fn is_unsupported_dir_sync(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
    ) || err.raw_os_error() == Some(libc::EINVAL)
        || err.raw_os_error() == Some(libc::ENOTSUP)
        || err.raw_os_error() == Some(libc::EOPNOTSUPP)
}

/// Syncs the parent directory after an atomic rename on Unix. Filesystems that report
/// directory `fsync` as unsupported ([`is_unsupported_dir_sync`]) return `Ok(())`; only
/// genuine directory open/sync failures surface as [`ReplaceError::Unsynced`].
#[cfg(unix)]
fn sync_parent_dir(parent: &Path) -> io::Result<()> {
    match File::open(parent)?.sync_all() {
        Err(err) if is_unsupported_dir_sync(&err) => Ok(()),
        other => other,
    }
}

/// Non-Unix platforms (including Windows) have no separate parent-directory sync stage:
/// `Ok(())` guarantees the atomic replacement succeeded and [`ReplaceError::Unsynced`] is
/// not returned on these platforms.
#[cfg(not(unix))]
fn sync_parent_dir(_parent: &Path) -> io::Result<()> {
    Ok(())
}

/// Why an atomic write failed, by whether it replaced the file.
#[derive(Debug, thiserror::Error)]
pub enum ReplaceError {
    #[error("the file was not replaced")]
    Kept(#[source] io::Error),
    /// A power loss may undo the replacement.
    ///
    /// Returned only when a platform performs parent-directory sync and fails with a real I/O
    /// error; Unix filesystems that do not support directory `fsync` and platforms without a
    /// directory sync stage (such as Windows) treat unsupported sync as `Ok(())`.
    #[error("the file was replaced, but its directory was not synced")]
    Unsynced(#[source] io::Error),
}

impl From<ReplaceError> for io::Error {
    fn from(failed: ReplaceError) -> io::Error {
        match failed {
            ReplaceError::Kept(err) | ReplaceError::Unsynced(err) => err,
        }
    }
}

/// The last two steps of an atomic write, after the temporary file was `renamed` over the
/// target or failed to be.
fn settle(
    renamed: io::Result<()>,
    discard: impl FnOnce(),
    sync: impl FnOnce() -> io::Result<()>,
) -> Result<(), ReplaceError> {
    if let Err(err) = renamed {
        discard();
        return Err(ReplaceError::Kept(err));
    }
    sync().map_err(ReplaceError::Unsynced)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message.to_string())
}

#[cfg(unix)]
fn restrict_to_owner(file: &File) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn restrict_to_owner(_file: &File) -> io::Result<()> {
    Ok(())
}

fn normalize(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() || out.as_os_str().is_empty() {
                    return None;
                }
            }
            other => out.push(other),
        }
    }
    Some(out)
}

pub fn is_setuid_elevated_for(euid: u32, uid: u32) -> bool {
    euid == 0 && uid != 0
}

pub fn is_setuid_elevated() -> bool {
    #[cfg(unix)]
    {
        secure::Owner::detect().is_some()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

impl HomeDir {
    fn from_backend(root: impl Into<PathBuf>, backend: Backend) -> Self {
        HomeDir {
            root: root.into(),
            alias: None,
            backend,
            counter: AtomicU64::new(0),
        }
    }

    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self::from_backend(root, Backend::detect())
    }

    pub fn validate_root(&mut self) -> io::Result<()> {
        match &mut self.backend {
            Backend::Plain => Ok(()),
            #[cfg(unix)]
            Backend::Unix(owner) => {
                use std::os::unix::fs::MetadataExt;
                let not_owned = || invalid("home directory is not owned by the invoking user");
                let link = std::fs::symlink_metadata(&self.root).map_err(|_| not_owned())?;
                let resolved = std::fs::canonicalize(&self.root).map_err(|_| not_owned())?;
                let target = std::fs::metadata(&resolved).map_err(|_| not_owned())?;
                if link.uid() != owner.uid || !target.is_dir() || target.uid() != owner.uid {
                    return Err(not_owned());
                }
                if link.file_type().is_symlink() {
                    self.alias = normalize(&self.root);
                    self.root = resolved;
                }
                Ok(())
            }
            #[cfg(windows)]
            Backend::Windows(guard) => guard.validate_root(&self.root),
        }
    }

    #[cfg(unix)]
    pub fn with_owner(root: impl Into<PathBuf>, uid: u32, gid: u32) -> Self {
        Self::from_backend(root, Backend::Unix(secure::Owner { uid, gid }))
    }

    #[cfg(windows)]
    pub fn with_windows_guard(
        root: impl Into<PathBuf>,
        owner_sid: Option<&str>,
    ) -> io::Result<Self> {
        Ok(Self::from_backend(
            root,
            Backend::Windows(win_secure::Guard::for_testing(owner_sid)?),
        ))
    }

    #[cfg(windows)]
    pub fn unprivileged(root: impl Into<PathBuf>) -> Self {
        Self::from_backend(root, Backend::Plain)
    }

    #[cfg(windows)]
    pub fn current_windows_sid() -> io::Result<String> {
        win_secure::Guard::current_process_sid()
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns whether the current process itself is running with elevated desktop privileges
    /// (Unix setuid-root / Linux Helper `euid=0` with non-root real uid, or Windows elevated /
    /// `SYSTEM` / active Administrators token).
    pub fn process_is_elevated() -> bool {
        Backend::detect().is_elevated()
    }

    pub fn is_elevated(&self) -> bool {
        self.backend.is_elevated()
    }

    pub fn join(&self, relative: impl AsRef<Path>) -> PathBuf {
        self.root.join(relative)
    }

    fn strip_home_prefix<'a>(&self, normalized: &'a Path) -> io::Result<(PathBuf, &'a Path)> {
        let lexical_root =
            normalize(&self.root).ok_or_else(|| invalid("invalid home directory"))?;
        let real_root = std::fs::canonicalize(&self.root).ok();
        if let Some((base, rel)) = std::iter::once(&lexical_root)
            .chain(real_root.as_ref())
            .find_map(|base| {
                normalized
                    .strip_prefix(base)
                    .ok()
                    .map(|rel| (base.clone(), rel))
            })
        {
            return Ok((base, rel));
        }
        if let Some(alias) = self.alias.as_ref()
            && let Ok(rel) = normalized.strip_prefix(alias)
        {
            return Ok((real_root.unwrap_or(lexical_root), rel));
        }
        Err(invalid("path is outside the home directory"))
    }

    /// The path made absolute and normalized, if it stays inside the home directory
    /// and no existing component below the root is a symlink.
    pub fn confine(&self, path: impl AsRef<Path>) -> io::Result<PathBuf> {
        let candidate = if path.as_ref().is_absolute() {
            path.as_ref().to_path_buf()
        } else {
            self.root.join(path)
        };
        let normalized =
            normalize(&candidate).ok_or_else(|| invalid("path escapes the home directory"))?;
        let (base, relative) = self.strip_home_prefix(&normalized)?;

        let mut walked = base.clone();
        for component in relative.components() {
            walked.push(component);
            match std::fs::symlink_metadata(&walked) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(invalid("path crosses a symlink"));
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => break,
                Err(err) => return Err(err),
            }
        }
        Ok(base.join(relative))
    }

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

    /// Removes a directory tree without following symlinks or junctions, using handle-relative
    /// traversal when elevated so intermediate components cannot be swapped after `confine`.
    pub fn remove_dir_confined(&self, path: impl AsRef<Path>) -> io::Result<()> {
        match self.resolve(path)? {
            Resolved::Plain(confined) => match std::fs::remove_dir_all(confined) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                result => result,
            },
            #[cfg(unix)]
            Resolved::Unix { base, names, .. } => secure::remove_dir_all(&base, &names),
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::remove_dir_all(&base, &names, guard)
            }
        }
    }

    pub fn remove_dir(&self, path: impl AsRef<Path>) -> io::Result<()> {
        match self.resolve(path)? {
            Resolved::Plain(confined) => std::fs::remove_dir(confined),
            #[cfg(unix)]
            Resolved::Unix { base, names, .. } => secure::remove_dir(&base, &names),
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::remove_dir(&base, &names, guard)
            }
        }
    }

    #[cfg(any(unix, windows))]
    fn relative_components(&self, confined: &Path) -> io::Result<(PathBuf, Vec<OsString>)> {
        let (base, rel) = self.strip_home_prefix(confined)?;
        let names = rel
            .components()
            .map(|c| c.as_os_str().to_os_string())
            .collect();
        Ok((base, names))
    }

    fn resolve(&self, path: impl AsRef<Path>) -> io::Result<Resolved<'_>> {
        self.resolve_confined(self.confine(path)?)
    }

    fn resolve_confined(&self, confined: PathBuf) -> io::Result<Resolved<'_>> {
        match &self.backend {
            Backend::Plain => Ok(Resolved::Plain(confined)),
            #[cfg(unix)]
            Backend::Unix(owner) => {
                let (base, names) = self.relative_components(&confined)?;
                Ok(Resolved::Unix { base, names, owner })
            }
            #[cfg(windows)]
            Backend::Windows(guard) => {
                let (base, names) = self.relative_components(&confined)?;
                Ok(Resolved::Windows { base, names, guard })
            }
        }
    }

    pub fn create_dir_all(&self, path: impl AsRef<Path>) -> io::Result<()> {
        match self.resolve(path)? {
            Resolved::Plain(confined) => std::fs::create_dir_all(confined),
            #[cfg(unix)]
            Resolved::Unix { base, names, owner } => {
                secure::open_dir(&base, &names, Some(*owner))?;
                Ok(())
            }
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::create_dir_all(&base, &names, guard)
            }
        }
    }

    /// Reads a caller-supplied file according to `scope`.
    ///
    /// - [`CallerScope::Standalone`]: reads `path` directly via [`std::fs::read`].
    /// - [`CallerScope::Embedded`]: when `home` is `Some(home)` and elevated, confines strictly
    ///   inside `home` via [`Self::read`]; when `home` is `None` and elevated
    ///   (`elevated_uninit || Self::process_is_elevated()`), fails closed with `PermissionDenied`;
    ///   when unprivileged, preserves [`std::fs::read`] (supporting external paths and symlinks
    ///   to shared stores such as `/nix/store`).
    pub fn read_scoped(scope: &CallerScope, path: impl AsRef<Path>) -> io::Result<Vec<u8>> {
        match scope.resolve()? {
            ResolvedScope::Confined(home) => home.read(path),
            ResolvedScope::Plain => std::fs::read(path),
        }
    }

    /// Opens a caller-supplied file for reading using this initialized embedded `HomeDir`.
    pub fn open_caller(&self, path: impl AsRef<Path>) -> io::Result<File> {
        if self.is_elevated() {
            self.open_read(path)
        } else {
            File::open(path)
        }
    }

    /// Reads a caller-supplied file using this initialized embedded `HomeDir`.
    pub fn read_caller(&self, path: impl AsRef<Path>) -> io::Result<Vec<u8>> {
        if self.is_elevated() {
            self.read(path)
        } else {
            std::fs::read(path)
        }
    }

    pub fn open_read(&self, path: impl AsRef<Path>) -> io::Result<File> {
        match self.resolve(path)? {
            Resolved::Plain(confined) => plain::open_read(&confined),
            #[cfg(unix)]
            Resolved::Unix { base, names, .. } => secure::open_read(&base, &names),
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => win_secure::open_read(&base, &names, guard),
        }
    }

    pub fn open_read_entry(&self, path: impl AsRef<Path>) -> io::Result<HomeEntry> {
        match self.resolve(path)? {
            Resolved::Plain(confined) => {
                let meta = std::fs::metadata(&confined)?;
                if meta.is_dir() {
                    // Confirm readability up front without eagerly scanning entries.
                    let _ = std::fs::read_dir(&confined)?;
                    return Ok(HomeEntry::Dir(HomeReadDir {
                        meta,
                        inner: HomeReadDirInner::Path(confined),
                    }));
                }
                let file = File::open(&confined)?;
                let meta = file.metadata()?;
                Ok(HomeEntry::File { file, meta })
            }
            #[cfg(unix)]
            Resolved::Unix { base, names, .. } => secure::open_read_entry(&base, &names),
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::open_read_entry(&base, &names, guard)
            }
        }
    }

    pub fn read(&self, path: impl AsRef<Path>) -> io::Result<Vec<u8>> {
        match self.resolve(path)? {
            Resolved::Plain(confined) => std::fs::read(confined),
            #[cfg(unix)]
            Resolved::Unix { base, names, .. } => secure::read_file(&base, &names),
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => win_secure::read_file(&base, &names, guard),
        }
    }

    pub fn remove_file(&self, path: impl AsRef<Path>) -> io::Result<()> {
        match self.resolve(path)? {
            Resolved::Plain(confined) => std::fs::remove_file(confined),
            #[cfg(unix)]
            Resolved::Unix { base, names, .. } => secure::remove_file(&base, &names),
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::remove_file(&base, &names, guard)
            }
        }
    }

    /// [`write_atomic`](Self::write_atomic) for a file only its owner may read, where the
    /// platform has file modes.
    pub fn write_private(&self, path: impl AsRef<Path>, bytes: &[u8]) -> io::Result<()> {
        self.write_atomic_with(path, |file| {
            restrict_to_owner(file)?;
            file.write_all(bytes)
        })
    }

    /// [`write_private`](Self::write_private) that tells a failure which kept the old file
    /// from one that came after the new file was in place.
    pub fn replace_private(
        &self,
        path: impl AsRef<Path>,
        bytes: &[u8],
    ) -> Result<(), ReplaceError> {
        self.replace_with(path.as_ref(), |file| {
            restrict_to_owner(file)?;
            file.write_all(bytes)
        })
    }

    pub(super) fn replace_with(
        &self,
        path: &Path,
        fill: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> Result<(), ReplaceError> {
        let kept = ReplaceError::Kept;
        let confined = self.confine(path).map_err(kept)?;
        let name = confined
            .file_name()
            .ok_or_else(|| kept(invalid("path has no file name")))?
            .to_string_lossy()
            .into_owned();
        let temp = self.temp_name(&name);
        match self.resolve_confined(confined).map_err(kept)? {
            Resolved::Plain(confined) => plain::write_file(&confined, &temp, fill),
            #[cfg(unix)]
            Resolved::Unix { base, names, owner } => {
                secure::write_file(&base, &names, &temp, *owner, fill)
            }
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::write_file(&base, &names, &temp, guard, fill).map_err(kept)
            }
        }
    }

    pub fn append_data(&self, path: impl AsRef<Path>, bytes: &[u8]) -> io::Result<()> {
        match self.resolve(path)? {
            Resolved::Plain(confined) => {
                let mut file = OpenOptions::new().append(true).open(&confined)?;
                if !file.metadata()?.is_file() {
                    return Err(invalid("not a regular file"));
                }
                file.write_all(bytes)?;
                file.sync_data()
            }
            #[cfg(unix)]
            Resolved::Unix { base, names, owner } => {
                secure::append_file(&base, &names, *owner, bytes)
            }
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::append_file(&base, &names, guard, bytes)
            }
        }
    }

    pub fn truncate_file(&self, path: impl AsRef<Path>, len: u64) -> io::Result<()> {
        match self.resolve(path)? {
            Resolved::Plain(confined) => {
                let file = OpenOptions::new().write(true).open(&confined)?;
                if !file.metadata()?.is_file() {
                    return Err(invalid("not a regular file"));
                }
                file.set_len(len)?;
                file.sync_data()
            }
            #[cfg(unix)]
            Resolved::Unix { base, names, owner } => {
                secure::truncate_file(&base, &names, *owner, len)
            }
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::truncate_file(&base, &names, guard, len)
            }
        }
    }

    pub fn touch(&self, path: impl AsRef<Path>) -> io::Result<()> {
        match self.resolve(path)? {
            Resolved::Plain(confined) => {
                let file = OpenOptions::new().write(true).open(&confined)?;
                if !file.metadata()?.is_file() {
                    return Err(invalid("not a regular file"));
                }
                file.set_modified(std::time::SystemTime::now())
            }
            #[cfg(unix)]
            Resolved::Unix { base, names, owner } => secure::touch_file(&base, &names, *owner),
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::touch_file(&base, &names, guard)
            }
        }
    }

    /// Creates a readable/writable anonymous temporary file inside `dir` under the home
    /// directory. The entry is removed on creation (Unix) or on handle close (Windows).
    pub fn create_temp_file(&self, dir: impl AsRef<Path>) -> io::Result<File> {
        let target = self.resolve(dir)?;
        let temp = self.temp_name("spill");
        match target {
            Resolved::Plain(confined) => {
                #[cfg(windows)]
                {
                    win_secure::create_unprivileged_temp_file(&confined, &temp)
                }
                #[cfg(not(windows))]
                {
                    std::fs::create_dir_all(&confined)?;
                    let temp_path = confined.join(&temp);
                    let file = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create_new(true)
                        .open(&temp_path)?;
                    std::fs::remove_file(&temp_path)?;
                    Ok(file)
                }
            }
            #[cfg(unix)]
            Resolved::Unix { base, names, owner } => {
                secure::create_temp_file(&base, &names, &temp, *owner)
            }
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::create_temp_file(&base, &names, &temp, guard)
            }
        }
    }

    fn temp_name(&self, name: &str) -> OsString {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.subsec_nanos());
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        format!(".{name}.{}.{nanos:x}{n:x}.tmp", std::process::id()).into()
    }

    /// Hands foreign-owned entries under the home directory back to the real user,
    /// which only matters for files an earlier elevated core left behind; Unix alone has
    /// such owners.
    pub fn reclaim(&self) -> usize {
        match &self.backend {
            #[cfg(unix)]
            Backend::Unix(owner) => reclaim::reclaim_home(&self.root, owner.uid, owner.gid),
            #[cfg(windows)]
            Backend::Windows(_) => 0,
            Backend::Plain => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn home() -> (tempfile::TempDir, HomeDir) {
        let dir = tempfile::tempdir().unwrap();
        let home = HomeDir::new(dir.path());
        (dir, home)
    }

    #[test]
    fn a_failed_atomic_write_says_whether_the_file_was_replaced() {
        let failed = || io::Error::other("failed");
        let discarded = std::cell::Cell::new(false);
        let before = settle(Err(failed()), || discarded.set(true), || Ok(()));
        assert!(matches!(before, Err(ReplaceError::Kept(_))));
        assert!(discarded.get());

        let after = settle(Ok(()), || panic!("the file is in place"), || Err(failed()));
        assert!(matches!(after, Err(ReplaceError::Unsynced(_))));
        let cause = after.as_ref().err().and_then(std::error::Error::source);
        assert_eq!(cause.map(ToString::to_string), Some(failed().to_string()));
        assert!(settle(Ok(()), || panic!("the file is in place"), || Ok(())).is_ok());
    }

    #[test]
    fn paths_must_stay_inside_the_home_directory() {
        let (dir, home) = home();
        assert_eq!(
            home.confine("a/b.yaml").unwrap(),
            dir.path().join("a/b.yaml")
        );
        assert_eq!(
            home.confine("./a/../b.yaml").unwrap(),
            dir.path().join("b.yaml")
        );
        assert_eq!(
            home.confine(dir.path().join("x")).unwrap(),
            dir.path().join("x")
        );

        for bad in ["../outside", "a/../../outside", "/etc/passwd", ".."] {
            let err = home.confine(bad).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{bad}");
        }
    }

    #[test]
    fn elevation_only_applies_to_root_acting_for_another_user() {
        for (euid, uid, expected) in [
            (0, 501, true),
            (0, 0, false),
            (502, 501, false),
            (501, 501, false),
        ] {
            assert_eq!(
                is_setuid_elevated_for(euid, uid),
                expected,
                "euid={euid}, uid={uid}",
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_component_is_refused() {
        let (dir, home) = home();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("escape")).unwrap();
        std::fs::write(dir.path().join("real"), "x").unwrap();
        std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("link")).unwrap();

        assert!(home.confine("escape/secret").is_err());
        assert!(home.confine("link").is_err());
        assert!(home.write_atomic("escape/secret", b"x").is_err());
        assert!(!outside.path().join("secret").exists());
    }

    #[test]
    fn atomic_writes_replace_the_file_and_leave_no_temporary() {
        let (dir, home) = home();
        home.write_atomic("profiles/1/config.yaml", b"first")
            .unwrap();
        home.write_atomic("profiles/1/config.yaml", b"second")
            .unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("profiles/1/config.yaml")).unwrap(),
            b"second"
        );
        assert_eq!(home.read("profiles/1/config.yaml").unwrap(), b"second");

        let names: Vec<_> = std::fs::read_dir(dir.path().join("profiles/1"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["config.yaml"]);
    }

    #[test]
    fn a_failed_fill_keeps_the_old_content_and_removes_the_temporary() {
        let (dir, home) = home();
        home.write_atomic("keep.yaml", b"old").unwrap();
        let result = home.write_atomic_with("keep.yaml", |file| {
            file.write_all(b"partial")?;
            Err(io::Error::other("download dropped"))
        });
        assert!(result.is_err());
        assert_eq!(std::fs::read(dir.path().join("keep.yaml")).unwrap(), b"old");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn directories_and_removal_work_inside_the_home() {
        let (dir, home) = home();
        home.create_dir_all("a/b/c").unwrap();
        assert!(dir.path().join("a/b/c").is_dir());
        home.write_atomic("a/b/c/f", b"1").unwrap();
        home.remove_file("a/b/c/f").unwrap();
        assert!(!dir.path().join("a/b/c/f").exists());
        assert!(home.create_dir_all("../x").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn elevated_validate_root_accepts_owned_symlink_and_resolves_it() {
        use std::os::unix::fs::{MetadataExt, symlink};

        let real = tempfile::tempdir().unwrap();
        let holder = tempfile::tempdir().unwrap();
        let link = holder.path().join("home-link");
        symlink(real.path(), &link).unwrap();
        let meta = std::fs::metadata(real.path()).unwrap();
        let (uid, gid) = (meta.uid(), meta.gid());

        let mut home = HomeDir::with_owner(&link, uid, gid);
        home.validate_root().unwrap();
        let canonical = std::fs::canonicalize(real.path()).unwrap();
        assert_eq!(home.root(), canonical.as_path());

        home.write_atomic("profiles/1.yaml", b"proxies: []")
            .unwrap();
        assert_eq!(
            home.confine(link.join("profiles/1.yaml")).unwrap(),
            canonical.join("profiles/1.yaml")
        );
        assert_eq!(
            home.read(link.join("profiles/1.yaml")).unwrap(),
            b"proxies: []"
        );

        let mut wrong_owner = HomeDir::with_owner(&link, uid + 1, gid);
        assert!(wrong_owner.validate_root().is_err());
    }

    #[test]
    fn plain_write_file_keeps_foreign_temp_when_create_new_fails_and_cleans_owned_temp() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.yaml");
        std::fs::write(&target, b"old-target").unwrap();

        let foreign = dir.path().join("collision.tmp");
        std::fs::write(&foreign, b"foreign-temp").unwrap();
        let err = plain::write_file(&target, std::ffi::OsStr::new("collision.tmp"), |file| {
            file.write_all(b"new-target")
        })
        .unwrap_err();
        assert!(
            matches!(&err, ReplaceError::Kept(io_err) if io_err.kind() == io::ErrorKind::AlreadyExists),
            "expected Kept(AlreadyExists), got {err:?}"
        );
        assert_eq!(
            std::fs::read(&foreign).unwrap(),
            b"foreign-temp",
            "pre-existing temp entry not created by this call must not be removed"
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"old-target");

        let owned = dir.path().join("owned.tmp");
        let err = plain::write_file(&target, std::ffi::OsStr::new("owned.tmp"), |file| {
            file.write_all(b"partial")?;
            Err(io::Error::other("write failed"))
        })
        .unwrap_err();
        assert!(matches!(err, ReplaceError::Kept(_)));
        assert!(
            !owned.exists(),
            "exclusively created temp file must be removed when fill fails"
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"old-target");
    }

    #[cfg(unix)]
    #[test]
    fn open_read_rejects_fifo_without_blocking() {
        let (dir, home) = home();
        let fifo = dir.path().join("pipe.yaml");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed: {status}");
        let err = home.read_bounded("pipe.yaml", 1024).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err:?}");
    }
}
