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
mod mirror;
pub(crate) mod serve;
mod server_hello;
mod share;
#[cfg(test)]
pub(crate) mod testing;

pub(crate) use answer::answer;
pub(crate) use auth::RealityAuth;
pub(crate) use cert::RealityCert;
pub(crate) use dest::{DestRead, DestReader};
pub(crate) use finish::client_finished;
pub(crate) use flight::ServerFlight;
pub(crate) use hello::ClientHello;
pub(crate) use mirror::mirror_client_hello;
pub(crate) use share::server_share;
