use std::fmt;
use std::io;
use std::sync::Arc;

use concord_common::budget::BudgetExceeded;

#[derive(Debug, thiserror::Error)]
pub enum GroupError {
    #[error("{0}")]
    Config(#[from] concord_config::ConfigError),
    #[error("loop is detected in ProxyGroup, please check following ProxyGroups: {0:?}")]
    Cycle(Vec<String>),
    #[error("{group}: `use` or `proxies` missing")]
    MissingMembers { group: String },
    #[error("{group}: '{name}' not found")]
    NotFound { group: String, name: String },
    #[error("{0} cannot be dialed")]
    CannotDial(String),
    #[error("{group}: empty fallback proxy '{name}' not found")]
    EmptyFallback { group: String, name: String },
    #[error("proxy group {0}: the duplicate name")]
    Duplicate(String),
    #[error("{group}: duplicate provider name")]
    DuplicateProvider { group: String },
    #[error("parse proxy provider {provider} error: {message}")]
    Provider { provider: String, message: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchErrorKind {
    Tls,
    Dns,
    Timeout,
    Connection,
    Other,
}

#[derive(Clone, Debug)]
enum FetchErrorBody {
    Message(String),
    Source(Arc<dyn std::error::Error + Send + Sync>),
}

#[derive(Clone, Debug)]
pub struct FetchError {
    pub kind: FetchErrorKind,
    body: FetchErrorBody,
}

impl FetchError {
    pub fn new(kind: FetchErrorKind, message: impl Into<String>) -> Self {
        FetchError {
            kind,
            body: FetchErrorBody::Message(message.into()),
        }
    }

    pub fn with_source(
        kind: FetchErrorKind,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        FetchError {
            kind,
            body: FetchErrorBody::Source(Arc::new(source)),
        }
    }

    /// Converts an I/O failure into a `FetchError`, unwrapping a nested [`BudgetExceeded`] so
    /// callers inspecting `Error::source()` receive it directly.
    pub fn from_io(err: io::Error) -> Self {
        match BudgetExceeded::from_io(&err) {
            Some(exceeded) => FetchError::with_source(FetchErrorKind::Other, exceeded),
            None => FetchError::with_source(FetchErrorKind::Other, err),
        }
    }
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.body {
            FetchErrorBody::Message(message) => f.write_str(message),
            FetchErrorBody::Source(source) => fmt::Display::fmt(source, f),
        }
    }
}

impl std::error::Error for FetchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.body {
            FetchErrorBody::Message(_) => None,
            FetchErrorBody::Source(source) => Some(source.as_ref()),
        }
    }
}

/// `Status` carries the text mihomo builds with `errors.New(resp.Status)`,
/// whose leading three digits the host parses.
#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    #[error("{0}")]
    Status(String),
    #[error("{0}")]
    Fetch(#[source] FetchError),
    #[error("{0}")]
    Content(String),
    #[error("{0}")]
    Config(
        #[source]
        #[from]
        concord_config::ConfigError,
    ),
    #[error("{0}")]
    Budget(
        #[source]
        #[from]
        BudgetExceeded,
    ),
    #[error("{0}")]
    Read(#[source] io::Error),
    #[error("{0}")]
    Io(String),
    #[error("external provider does not exist")]
    NotFound,
    #[error("external provider is updating")]
    Updating,
}

impl ProviderError {
    pub fn from_io(err: io::Error) -> Self {
        match BudgetExceeded::from_io(&err) {
            Some(exceeded) => ProviderError::Budget(exceeded),
            None => ProviderError::Read(err),
        }
    }
    pub fn status(code: u16) -> Self {
        let reason = http::StatusCode::from_u16(code)
            .ok()
            .and_then(|status| status.canonical_reason())
            .unwrap_or("");
        ProviderError::Status(format!("{code} {reason}").trim_end().to_string())
    }
}
