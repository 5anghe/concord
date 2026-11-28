//! A REALITY server's handshake steps, after metacubex/utls `v1.9.0-alpha.1` `reality.go`.

mod auth;
mod cert;
mod dest;
mod flight;
mod hello;
mod mirror;
mod server_hello;
mod share;
#[cfg(test)]
mod testing;

pub(crate) use auth::RealityAuth;
pub(crate) use cert::RealityCert;
pub(crate) use flight::ServerFlight;
pub(crate) use hello::ClientHello;
pub(crate) use mirror::mirror_client_hello;
pub(crate) use share::server_share;
