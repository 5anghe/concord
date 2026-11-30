use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::SystemTime;

use concord_common::Tasks;
use concord_net::LoopbackGuard;
use concord_platform::HomeDir;
use concord_tls::{TlsError, TrustStore};

pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

#[derive(Clone)]
pub struct BuildCtx {
    pub trust: Arc<TrustStore>,
    /// `None` on Android, where DIRECT does not check for loops.
    pub loopback: Option<Arc<LoopbackGuard>>,
    pub clock: Clock,
    pub home: Option<Arc<HomeDir>>,
    /// Every task a built node or its sessions start; the engine stops them on shutdown.
    pub tasks: Tasks,
}

impl BuildCtx {
    pub fn new(trust: Arc<TrustStore>) -> Self {
        BuildCtx {
            trust,
            loopback: None,
            clock: Arc::new(SystemTime::now),
            home: None,
            tasks: Tasks::default(),
        }
    }

    pub fn with_loopback(mut self, guard: Option<Arc<LoopbackGuard>>) -> Self {
        self.loopback = guard;
        self
    }

    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_home(mut self, home: Arc<HomeDir>) -> Self {
        self.home = Some(home);
        self
    }

    /// mihomo's `C.Path.Resolve` and `IsSafePath`: a relative path joins the home
    /// directory, and the file must lie inside it, so a profile cannot point a node at a
    /// key or certificate of the user's elsewhere.
    pub(crate) fn resolve_file(&self, path: &str) -> Result<PathBuf, BuildError> {
        let Some(home) = &self.home else {
            return Ok(PathBuf::from(path));
        };
        home.confine_profile_file(path).map_err(|_| {
            BuildError::invalid(format!("path is not subpath of home directory: {path}"))
        })
    }

    pub(crate) fn read_file(&self, path: &str) -> Result<Vec<u8>, BuildError> {
        read_profile_file(self.home.as_deref(), path)
            .map_err(|err| BuildError::invalid(format!("{path}: {err}")))
    }
}

fn read_profile_file(home: Option<&HomeDir>, path: &str) -> io::Result<Vec<u8>> {
    match home {
        Some(home) => {
            let resolved = home.confine_profile_file(path).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("path is not subpath of home directory: {path}"),
                )
            })?;
            home.read(&resolved)
        }
        None => std::fs::read(path),
    }
}

/// Tries in-memory PEM parsing first; on failure, confines and reads the file through
/// `HomeDir` so elevated runs stay handle-relative and a path containing `"-----BEGIN"`
/// can never bypass confinement.
pub(crate) fn read_pem_or_file(
    home: Option<&HomeDir>,
    value: &str,
    is_valid_pem: fn(&[u8]) -> bool,
) -> io::Result<String> {
    if is_valid_pem(value.as_bytes()) {
        return Ok(value.to_owned());
    }
    let bytes = read_profile_file(home, value)?;
    String::from_utf8(bytes)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, format!("invalid UTF-8: {err}")))
}

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("{0}")]
    Unsupported(String),
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Tls(#[from] TlsError),
}

impl BuildError {
    pub fn unsupported(message: impl Into<String>) -> Self {
        BuildError::Unsupported(message.into())
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        BuildError::Invalid(message.into())
    }

    pub fn is_unsupported(&self) -> bool {
        matches!(self, BuildError::Unsupported(_))
    }
}
