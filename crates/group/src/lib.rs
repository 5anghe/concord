#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod bridge;
mod check;
mod deps;
mod error;
mod fetch;
mod first_write;
mod group;
pub mod health;
pub mod http;
mod members;
mod node;
mod outbounds;
mod priority;
mod provider;
mod public_suffix;
mod selection;
mod shared;
mod smart;
mod strategy;
mod urltest;
mod views;

#[cfg(test)]
mod tests;

pub use bridge::ProxyFactory;
pub use check::Check;
pub use concord_common::{DEFAULT_TEST_URL, TestUrl};
pub use deps::{
    BuildFailure, Built, Builtin, DEFAULT_TEST_TIMEOUT, EnvFactory, GroupDeps, NoDefaults,
    NodeFactory, RouteMoved, TestDefaults,
};
pub use error::{FetchError, FetchErrorKind, GroupError, ProviderError};
pub use fetch::{
    CacheGate, CacheGuard, CacheSync, FetchBudget, FetchHead, FetchRequest, Fetcher, LocalMiss,
    PayloadRef, PayloadSource, PreparedPayload, Spilled, SpilledReader, download_spilled, is_stale,
    with_cache_gate,
};
pub use group::{Emptiness, Group, Members, Pick, Policy, Touch};
pub use health::{DelayRecord, HealthSnapshot, NodeHealth, Outcome, StatusRanges, UrlHealth};
pub use node::{Ghost, Item, Leaf, Node};
pub use outbounds::{Outbounds, Resolved, SelectError, Staged, load_balancer_exit, node_exit};
pub use provider::{ProviderNodes, ProviderView, ProxyProvider, SubscriptionInfo, VehicleType};
pub use public_suffix::registrable_domain;
pub use selection::SelectionStore;
pub use smart::{FlowEnd, SmartFlow};
pub use strategy::Strategy;
pub use urltest::{DelayTarget, DelayTest};
pub use views::{GroupView, NodeStateView, NodeView, ProxyView, ProxyViews};
