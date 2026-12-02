use std::collections::HashMap;
use std::fs::File;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
#[cfg(test)]
use concord_common::budget::read_chunks_bounded;
use concord_common::budget::{BudgetExceeded, DEFAULT_RESOURCE_LIMIT, read_to_vec_bounded};
use concord_config::mitm::text::quote;
use concord_config::mitm::{BodyActionDef, LineError, MapLocalBody, MitmDef, Read};
use concord_platform::HomeDir;
use sha2::{Digest, Sha256};

use super::LOCAL_PIECE;

#[cfg(test)]
pub(crate) type ResourceReadHook = Arc<dyn Fn(&str, std::thread::ThreadId) + Send + Sync>;

/// The MITM resources directory paired with its owning [`HomeDir`], so all reads and opens stay
/// handle-relative and refuse symlinks, junctions, and hard links when elevated.
#[derive(Clone)]
pub struct ResourceDir {
    home: Arc<HomeDir>,
    dir: PathBuf,
    #[cfg(test)]
    read_hook: Option<ResourceReadHook>,
}

impl std::fmt::Debug for ResourceDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResourceDir")
            .field("dir", &self.dir)
            .finish()
    }
}

impl ResourceDir {
    pub fn new(home: Arc<HomeDir>, dir: PathBuf) -> Self {
        ResourceDir {
            home,
            dir,
            #[cfg(test)]
            read_hook: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_read_hook(mut self, hook: Option<ResourceReadHook>) -> Self {
        self.read_hook = hook;
        self
    }

    #[cfg(test)]
    pub(crate) fn from_dir(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        ResourceDir {
            home: Arc::new(HomeDir::new(dir.clone())),
            dir,
            read_hook: None,
        }
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    pub fn home(&self) -> &Arc<HomeDir> {
        &self.home
    }
}

type PreparedWholeEntry = Result<(Vec<u8>, ResourceSeen), LineError>;
type PreparedLocalEntry = Result<(LocalBody, ResourceSeen), LineError>;

/// Single-read snapshot of every resource file referenced by a [`MitmDef`] (scripts, jq files,
/// `map-local`, and `request-body-mock`) so unchanged checks and compilation share the exact same
/// read without touching disk a second time.
#[derive(Default)]
pub(crate) struct PreparedResources {
    whole: HashMap<(&'static str, String), PreparedWholeEntry>,
    local: HashMap<String, PreparedLocalEntry>,
}

impl PreparedResources {
    pub(crate) fn read(
        def: &MitmDef,
        dir: &ResourceDir,
        inline_files: &HashMap<String, Vec<u8>>,
    ) -> Self {
        let mut out = Self::default();
        for line in &def.body_rewrite {
            if let Read::Ok(rule) = &line.read
                && let BodyActionDef::JqFile(name) = &rule.action
            {
                out.whole
                    .entry(("jq file", name.clone()))
                    .or_insert_with(|| read_whole_or_inline(dir, inline_files, "jq file", name));
            }
        }
        for line in def.map_local.iter().chain(&def.request_body_mock) {
            let Read::Ok(rule) = &line.read else {
                continue;
            };
            match &rule.body {
                MapLocalBody::File { base64: false } => {
                    out.local
                        .entry(rule.data.clone())
                        .or_insert_with(|| read_local_or_inline(dir, inline_files, &rule.data));
                }
                MapLocalBody::File { base64: true } => {
                    out.whole
                        .entry(("data", rule.data.clone()))
                        .or_insert_with(|| {
                            read_whole_or_inline(dir, inline_files, "data", &rule.data)
                        });
                }
                _ => {}
            }
        }
        for line in &def.script {
            if let Read::Ok(script) = &line.read {
                out.whole
                    .entry(("script-path", script.path.clone()))
                    .or_insert_with(|| {
                        read_whole_or_inline(dir, inline_files, "script-path", &script.path)
                    });
            }
        }
        out
    }

    pub(crate) fn seen(&self, file: &FileRef) -> Option<Result<ResourceSeen, LineError>> {
        match file.kind {
            FileKind::Whole => self
                .whole
                .get(&(file.param, file.name.clone()))
                .map(|r| r.as_ref().map(|(_, s)| s.clone()).map_err(Clone::clone)),
            FileKind::LocalRaw => self
                .local
                .get(&file.name)
                .map(|r| r.as_ref().map(|(_, s)| s.clone()).map_err(Clone::clone)),
        }
    }

    pub(crate) fn whole_entry(
        &self,
        param: &'static str,
        name: &str,
    ) -> Option<Result<(&[u8], ResourceSeen), LineError>> {
        self.whole.get(&(param, name.to_string())).map(|r| {
            r.as_ref()
                .map(|(b, s)| (b.as_slice(), s.clone()))
                .map_err(Clone::clone)
        })
    }

    pub(crate) fn local_entry(
        &self,
        name: &str,
    ) -> Option<Result<(LocalBody, ResourceSeen), LineError>> {
        self.local.get(name).cloned()
    }

    #[cfg(test)]
    pub(crate) fn read_whole(dir: &ResourceDir, param: &'static str, name: &str) -> Self {
        let mut out = Self::default();
        out.whole.insert(
            (param, name.to_string()),
            read_resource_seen(dir, param, name),
        );
        out
    }

    #[cfg(test)]
    pub(crate) fn read_local(dir: &ResourceDir, name: &str) -> Self {
        let mut out = Self::default();
        out.local.insert(name.to_string(), local_file(dir, name));
        out
    }
}

/// A `map-local` or `request-body-mock` body.
#[derive(Debug, Clone)]
pub enum LocalBody {
    Bytes(Bytes),
    /// A file in the resources directory larger than [LOCAL_PIECE], read at each answer through
    /// its owning [`HomeDir`].
    File {
        home: Arc<HomeDir>,
        path: PathBuf,
    },
}

#[cfg(test)]
impl LocalBody {
    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            LocalBody::Bytes(bytes) => bytes,
            LocalBody::File { .. } => &[],
        }
    }
}

fn is_local(name: &str) -> bool {
    if name.is_empty() || name.contains('\\') {
        return false;
    }
    let mut depth: i32 = 0;
    for component in Path::new(name).components() {
        match component {
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            Component::CurDir => {}
            _ => return false,
        }
    }
    depth > 0
}

fn resource_read_error(param: &str, name: &str, err: std::io::Error) -> LineError {
    if let Some(exceeded) = BudgetExceeded::from_io(&err) {
        return LineError::resource(format!("{param} {}: {exceeded}", quote(name)));
    }
    LineError::resource(format!("{param} {} cannot be read", quote(name)))
}

fn open_resource_bounded(
    dir: &ResourceDir,
    param: &str,
    name: &str,
    limit: u64,
) -> Result<File, LineError> {
    let (_, file, len) = open_resource(dir, param, name)?;
    if len > limit {
        return Err(resource_read_error(
            param,
            name,
            BudgetExceeded {
                limit,
                attempted: len,
            }
            .into_io(),
        ));
    }
    Ok(file)
}

pub(crate) fn read_resource(
    dir: &ResourceDir,
    param: &str,
    name: &str,
) -> Result<Vec<u8>, LineError> {
    let file = open_resource_bounded(dir, param, name, DEFAULT_RESOURCE_LIMIT)?;
    read_open_file(file, DEFAULT_RESOURCE_LIMIT)
        .map_err(|err| resource_read_error(param, name, err))
}

fn read_open_file(file: File, limit: u64) -> std::io::Result<Vec<u8>> {
    read_to_vec_bounded(file, limit)
}

fn read_whole_or_inline(
    dir: &ResourceDir,
    inline_files: &HashMap<String, Vec<u8>>,
    param: &str,
    name: &str,
) -> PreparedWholeEntry {
    if let Some(bytes) = inline_files.get(name) {
        let digest = ResourceSeen::Content(Sha256::digest(bytes).into());
        return Ok((bytes.clone(), digest));
    }
    read_resource_seen(dir, param, name)
}

fn read_local_or_inline(
    dir: &ResourceDir,
    inline_files: &HashMap<String, Vec<u8>>,
    name: &str,
) -> PreparedLocalEntry {
    if let Some(bytes) = inline_files.get(name) {
        let digest = ResourceSeen::Content(Sha256::digest(bytes).into());
        return Ok((LocalBody::Bytes(Bytes::copy_from_slice(bytes)), digest));
    }
    local_file(dir, name)
}

pub(crate) fn read_resource_seen(
    dir: &ResourceDir,
    param: &str,
    name: &str,
) -> Result<(Vec<u8>, ResourceSeen), LineError> {
    let bytes = read_resource(dir, param, name)?;
    let digest = ResourceSeen::Content(Sha256::digest(&bytes).into());
    Ok((bytes, digest))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FileKind {
    Whole,
    LocalRaw,
}

/// A resource file that compiling a section consulted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FileRef {
    pub(crate) param: &'static str,
    pub(crate) name: String,
    pub(crate) kind: FileKind,
}

impl FileRef {
    pub(crate) fn new(param: &'static str, name: &str, kind: FileKind) -> Self {
        FileRef {
            param,
            name: name.to_string(),
            kind,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FileRecord {
    pub(crate) file: FileRef,
    pub(crate) seen: Result<ResourceSeen, LineError>,
}

/// What compiling a section took from one of its files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ResourceSeen {
    /// The SHA-256 of a file the compile reads whole.
    Content([u8; 32]),
    /// A `map-local` file larger than [LOCAL_PIECE]: each answer reads it from disk, so its
    /// content is not part of what the compile made.
    ReadAtAnswer,
}

#[cfg(test)]
pub(crate) fn resource_digest(
    dir: &ResourceDir,
    param: &str,
    name: &str,
) -> Result<ResourceSeen, LineError> {
    let file = open_resource_bounded(dir, param, name, DEFAULT_RESOURCE_LIMIT)?;
    digest_open_file(file, DEFAULT_RESOURCE_LIMIT)
        .map(ResourceSeen::Content)
        .map_err(|err| resource_read_error(param, name, err))
}

enum LocalEntry {
    Inline(File),
    StreamAtAnswer(PathBuf),
}

fn open_local_entry(dir: &ResourceDir, name: &str) -> Result<LocalEntry, LineError> {
    let (path, file, len) = open_resource(dir, "data", name)?;
    if len <= LOCAL_PIECE as u64 {
        Ok(LocalEntry::Inline(file))
    } else {
        Ok(LocalEntry::StreamAtAnswer(path))
    }
}

#[cfg(test)]
fn digest_open_file(file: File, limit: u64) -> std::io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    read_chunks_bounded(file, limit, LOCAL_PIECE, |chunk| hasher.update(chunk))?;
    Ok(hasher.finalize().into())
}
/// Opens a regular file inside the resources directory via [`HomeDir::open_read`].
fn open_resource(
    dir: &ResourceDir,
    param: &str,
    name: &str,
) -> Result<(PathBuf, File, u64), LineError> {
    if name.contains("://") {
        return Err(LineError::resource(format!(
            "{param} {} has not been downloaded",
            quote(name)
        )));
    }
    if !is_local(name) {
        return Err(LineError::resource(format!(
            "{param} {} is not a file in the resources directory",
            quote(name)
        )));
    }
    let map_io = |err: std::io::Error| {
        let reason = match err.kind() {
            std::io::ErrorKind::NotFound => "no such file or directory".to_string(),
            std::io::ErrorKind::PermissionDenied => "permission denied".to_string(),
            _ => "cannot be read".to_string(),
        };
        LineError::resource(format!("{param} {}: {reason}", quote(name)))
    };
    let path = dir.path().join(name);
    #[cfg(test)]
    if let Some(hook) = &dir.read_hook {
        hook(name, std::thread::current().id());
    }
    let file = dir.home().open_read(&path).map_err(map_io)?;
    let info = file.metadata().map_err(map_io)?;
    if !info.is_file() {
        return Err(LineError::resource(format!(
            "{param} {} is not a regular file",
            quote(name)
        )));
    }
    Ok((path, file, info.len()))
}

pub(super) fn local_file(
    dir: &ResourceDir,
    name: &str,
) -> Result<(LocalBody, ResourceSeen), LineError> {
    match open_local_entry(dir, name)? {
        LocalEntry::Inline(file) => {
            let bytes = read_open_file(file, LOCAL_PIECE as u64)
                .map_err(|err| resource_read_error("data", name, err))?;
            let digest = Sha256::digest(&bytes).into();
            Ok((
                LocalBody::Bytes(bytes.into()),
                ResourceSeen::Content(digest),
            ))
        }
        LocalEntry::StreamAtAnswer(path) => Ok((
            LocalBody::File {
                home: dir.home().clone(),
                path,
            },
            ResourceSeen::ReadAtAnswer,
        )),
    }
}

#[cfg(test)]
mod tests {
    use concord_common::budget::DEFAULT_RESOURCE_LIMIT;

    use super::*;

    #[test]
    fn read_resource_and_digest_reject_files_over_default_64_mib_limit() {
        let dir = tempfile::tempdir().unwrap();
        let home = std::sync::Arc::new(concord_platform::HomeDir::new(dir.path()));
        let res_dir = ResourceDir::new(home, std::path::PathBuf::from("resources"));
        std::fs::create_dir_all(dir.path().join("resources")).unwrap();
        let big = dir.path().join("resources").join("huge.js");
        let file = std::fs::File::create(&big).unwrap();
        file.set_len(DEFAULT_RESOURCE_LIMIT + 1).unwrap();
        drop(file);

        let err = read_resource(&res_dir, "script-path", "huge.js").unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains("length limit exceeded")
                && text.contains(&DEFAULT_RESOURCE_LIMIT.to_string()),
            "{text}"
        );

        let digest_err = resource_digest(&res_dir, "script-path", "huge.js").unwrap_err();
        let digest_text = digest_err.to_string();
        assert!(
            digest_text.contains("length limit exceeded")
                && digest_text.contains(&DEFAULT_RESOURCE_LIMIT.to_string()),
            "{digest_text}"
        );

        // Descriptor-level enforcement bypassing metadata pre-check (catches removing BoundedReader).
        let grown = dir.path().join("resources").join("grown.js");
        std::fs::write(&grown, vec![b'x'; 4096]).unwrap();
        let read_fd_err = read_open_file(File::open(&grown).unwrap(), 1024).unwrap_err();
        assert_eq!(BudgetExceeded::from_io(&read_fd_err).unwrap().limit, 1024);
        let digest_fd_err = digest_open_file(File::open(&grown).unwrap(), 1024).unwrap_err();
        assert_eq!(BudgetExceeded::from_io(&digest_fd_err).unwrap().limit, 1024);
    }
}
