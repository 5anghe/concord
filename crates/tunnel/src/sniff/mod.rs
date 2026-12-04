#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::IpAddr;

mod bitmap;
mod dispatcher;
mod error;
mod hpack;
mod hpack_tables;
mod http;
mod quic;
mod quic_crypto;
mod skip_list;
mod tls;

#[cfg(test)]
pub(crate) mod testdata;
#[cfg(test)]
mod testkit;

pub(crate) use dispatcher::QuicPlan;
pub use dispatcher::{Dispatcher, DispatcherConfig, SniffTarget, SnifferEntry, SnifferKind};
pub(crate) use quic::{QUIC_WAIT, QuicSniffer, SniffOutcome};

pub trait DomainMatch: Send + Sync {
    fn matches(&self, domain: &str) -> bool;
}

pub trait IpMatch: Send + Sync {
    fn matches(&self, ip: IpAddr) -> bool;
}
