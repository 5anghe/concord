use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The kind of network a `mesh.*` call is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum MeshNetwork {
    Tailscale,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum MeshState {
    Starting,
    /// The user has to open `loginUrl`.
    NeedsLogin,
    /// Logged in, and waiting for the network's admin to let the device in.
    NeedsApproval,
    Running,
    Stopped,
    /// The network could not be started; `error` says why.
    Failed,
}

/// How a ping reached its peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum MeshPath {
    Direct,
    Relay,
    Peer,
}

dto! {
    pub struct MeshParams {
        pub network: MeshNetwork,
    }

    pub struct MeshWatchParams {
        pub network: MeshNetwork,
        #[serde(flatten)]
        pub watch: super::WatchOptions,
    }

    pub struct MeshPeer {
        pub id: String,
        pub name: String,
        pub dns_name: String,
        pub addrs: Vec<String>,
        pub os: String,
        pub online: bool,
        /// The peer offers itself as an exit node.
        pub exit_option: bool,
        /// Unix milliseconds; zero when unknown.
        pub last_seen: i64,
        /// Unix milliseconds; zero when the key does not expire.
        pub key_expiry: i64,
        /// The subnets the peer routes for this device.
        pub routes: Vec<String>,
        /// Bytes since the network started, as of this reading: they change without a
        /// `mesh.watch` delivery.
        pub rx: u64,
        pub tx: u64,
    }

    pub struct MeshStatus {
        pub network: MeshNetwork,
        pub state: MeshState,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        pub login_url: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        pub error: String,
        /// The network's own name, a tailnet's for tailscale.
        pub name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub own: Option<MeshPeer>,
        /// The `id` of the exit node in use, empty for none.
        pub exit_node: String,
        pub peers: Vec<MeshPeer>,
    }

    pub struct MeshExitNodeParams {
        pub network: MeshNetwork,
        /// A peer's address or name, `auto:any`, or empty for none.
        pub exit_node: String,
    }

    pub struct MeshPingParams {
        pub network: MeshNetwork,
        /// A peer's address in the network.
        pub addr: String,
        /// Positive timeout in milliseconds; capped at the core's control timeout.
        pub timeout_ms: u32,
    }

    pub struct MeshPingResult {
        pub latency_us: u64,
        pub path: MeshPath,
        /// The peer's address for `direct`, the relay's region for `relay`, the relaying peer
        /// for `peer`.
        pub via: String,
    }
}
