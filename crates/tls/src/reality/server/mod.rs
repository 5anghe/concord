//! A REALITY server's handshake steps, after metacubex/utls `v1.9.0-alpha.1` `reality.go`.

mod answer;
mod auth;
mod cert;
pub(crate) mod dest;
mod fallback;
mod hello;
pub(crate) mod limit;
mod listen;
pub(crate) mod mirror;
pub(crate) mod serve;
mod server_hello;
#[cfg(test)]
pub(crate) mod testing;

pub(crate) use crate::tls13::flight::ServerFlight;
pub(crate) use crate::tls13::share::server_share;
pub(crate) use answer::answer;
pub(crate) use auth::RealityAuth;
pub use auth::RealityReplays;
pub(crate) use cert::RealityCert;
pub(crate) use dest::{DestRead, DestReader};
pub(crate) use hello::ClientHello;
pub use limit::FallbackLimit;
pub use listen::RealityServerOptions;
pub(crate) use mirror::mirror_client_hello;
pub use serve::RealityServer;
pub(crate) use serve::client_finished;
