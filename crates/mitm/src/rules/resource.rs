use std::fs::File;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use concord_common::budget::{
    BudgetExceeded, DEFAULT_RESOURCE_LIMIT, read_chunks_bounded, read_to_vec_bounded,
};
use concord_config::mitm::LineError;
use concord_config::mitm::text::quote;
use concord_platform::HomeDir;
use sha2::{Digest, Sha256};

use super::LOCAL_PIECE;

/// The MITM resources directory paired with its owning [`HomeDir`], so all reads and opens stay
/// handle-relative and refuse symlinks, junctions, and hard links when elevated.
#[derive(Clone, Debug)]
pub struct ResourceDir {
    home: Arc<HomeDir>,
    dir: PathBuf,
}

impl ResourceDir {
    pub fn new(home: Arc<HomeDir>, dir: PathBuf) -> Self {
        ResourceDir { home, dir }
    }

    #[cfg(test)]
    pub(crate) fn from_dir(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        ResourceDir {
            home: Arc::new(HomeDir::new(dir.clone())),
            dir,
        }
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }

    pub fn home(&self) -> &Arc<HomeDir> {
        &self.home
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

    pub(crate) fn live(&self, dir: &ResourceDir) -> Result<ResourceSeen, LineError> {
        match self.kind {
            FileKind::Whole => resource_digest(dir, self.param, &self.name),
            FileKind::LocalRaw => local_file_seen(dir, &self.name),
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

/// What [read_resource] finds of `name` now, hashed piece by piece, or why it cannot be read.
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

/// As [resource_digest] for a raw `map-local` file, whose content counts only while
/// [local_file] keeps it in memory.
pub(crate) fn local_file_seen(dir: &ResourceDir, name: &str) -> Result<ResourceSeen, LineError> {
    match open_local_entry(dir, name)? {
        LocalEntry::Inline(file) => digest_open_file(file, LOCAL_PIECE as u64)
            .map(ResourceSeen::Content)
            .map_err(|err| resource_read_error("data", name, err)),
        LocalEntry::StreamAtAnswer(_) => Ok(ResourceSeen::ReadAtAnswer),
    }
}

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
