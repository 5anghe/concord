use std::fs::File;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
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

pub(crate) fn read_resource(
    dir: &ResourceDir,
    param: &str,
    name: &str,
) -> Result<Vec<u8>, LineError> {
    let (_, mut file, len) = open_resource(dir, param, name)?;
    let mut bytes = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
    file.read_to_end(&mut bytes)
        .map_err(|_| LineError::resource(format!("{param} {} cannot be read", quote(name))))?;
    Ok(bytes)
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
    let (_, file, _) = open_resource(dir, param, name)?;
    digest_open_file(file)
        .map(ResourceSeen::Content)
        .map_err(|_| LineError::resource(format!("{param} {} cannot be read", quote(name))))
}

/// As [resource_digest] for a raw `map-local` file, whose content counts only while
/// [local_file] keeps it in memory.
pub(crate) fn local_file_seen(dir: &ResourceDir, name: &str) -> Result<ResourceSeen, LineError> {
    let (_, file, len) = open_resource(dir, "data", name)?;
    if len <= LOCAL_PIECE as u64 {
        digest_open_file(file)
            .map(ResourceSeen::Content)
            .map_err(|_| LineError::resource(format!("data {} cannot be read", quote(name))))
    } else {
        Ok(ResourceSeen::ReadAtAnswer)
    }
}

fn digest_open_file(mut file: File) -> std::io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut piece = vec![0; LOCAL_PIECE];
    loop {
        match file.read(&mut piece) {
            Ok(0) => return Ok(hasher.finalize().into()),
            Ok(read) => hasher.update(piece.get(..read).unwrap_or_default()),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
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
    let (path, mut file, len) = open_resource(dir, "data", name)?;
    if len <= LOCAL_PIECE as u64 {
        let mut bytes = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
        file.read_to_end(&mut bytes)
            .map_err(|_| LineError::resource(format!("data {} cannot be read", quote(name))))?;
        let digest = Sha256::digest(&bytes).into();
        Ok((
            LocalBody::Bytes(bytes.into()),
            ResourceSeen::Content(digest),
        ))
    } else {
        Ok((
            LocalBody::File {
                home: dir.home().clone(),
                path,
            },
            ResourceSeen::ReadAtAnswer,
        ))
    }
}
