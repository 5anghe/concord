//! A REALITY server's handshake steps, after metacubex/utls `v1.9.0-alpha.1` `reality.go`.

mod answer;
mod auth;
mod cert;
mod dest;
mod fallback;
mod finish;
mod flight;
mod hello;
pub(crate) mod limit;
mod listen;
mod mirror;
pub(crate) mod serve;
mod server_hello;
mod share;
#[cfg(test)]
pub(crate) mod testing;

pub(crate) use answer::answer;
pub(crate) use auth::RealityAuth;
pub use auth::RealityReplays;
pub(crate) use cert::RealityCert;
pub(crate) use dest::{DestRead, DestReader};
pub(crate) use finish::client_finished;
pub(crate) use flight::ServerFlight;
pub(crate) use hello::ClientHello;
pub use limit::FallbackLimit;
pub use listen::RealityServerOptions;
pub(crate) use mirror::mirror_client_hello;
pub use serve::RealityServer;
pub(crate) use share::server_share;
