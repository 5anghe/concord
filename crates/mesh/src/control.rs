//! What a host asks of a tailnet's node, in the node library's words (`crates/tsnet/go/control.go`),
//! and the tailnet's status as a host reads it.

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use concord_common::mesh::{MeshPath, MeshPeer, MeshPing, MeshState, MeshStatus, timeout_ms};
use serde::Deserialize;
use serde_json::json;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::digest::{Digest, Peer};
use crate::slot_view::{PublishedView, ViewStatus};

pub(crate) const LOGOUT: &str = r#"{"op":"logout"}"#;

pub(crate) fn traffic(timeout: Duration) -> String {
    json!({"op": "traffic", "timeout_ms": timeout_ms(timeout)}).to_string()
}

pub(crate) fn set_exit_node(exit_node: &str) -> String {
    json!({"op": "set_exit_node", "exit_node": exit_node}).to_string()
}

pub(crate) fn ping(peer: IpAddr, timeout: Duration) -> String {
    json!({"op": "ping", "addr": peer.to_string(), "timeout_ms": timeout_ms(timeout)}).to_string()
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct PingReply {
    latency_ms: f64,
    endpoint: String,
    derp: String,
    peer_relay: String,
}

pub(crate) fn ping_reply(reply: &str) -> io::Result<MeshPing> {
    let reply: PingReply = serde_json::from_str(reply)?;
    let path = if !reply.endpoint.is_empty() {
        MeshPath::Direct(reply.endpoint)
    } else if !reply.peer_relay.is_empty() {
        MeshPath::Peer(reply.peer_relay)
    } else {
        MeshPath::Relay(reply.derp)
    };
    let latency = Duration::try_from_secs_f64(reply.latency_ms / 1000.0)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    Ok(MeshPing { latency, path })
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub(crate) struct Traffic {
    id: String,
    rx: u64,
    tx: u64,
}

/// Decodes a `traffic` reply (`crates/tsnet/go/control.go` emits entries sorted by peer ID).
pub(crate) fn parse_traffic(reply: &str) -> io::Result<Vec<Traffic>> {
    serde_json::from_str(reply).map_err(Into::into)
}

/// Writes the sorted traffic counts onto the matching peers of `status`.
pub(crate) fn apply_traffic(status: &mut MeshStatus, counts: &[Traffic]) {
    for peer in &mut status.peers {
        if let Ok(at) = counts.binary_search_by(|count| count.id.as_str().cmp(&peer.id)) {
            peer.rx = counts[at].rx;
            peer.tx = counts[at].tx;
        }
    }
}

/// Converts a Go `time.RFC3339` timestamp from the ABI-6 netmap digest into Unix milliseconds,
/// returning `0` when empty or unparseable.
fn parse_stamp(raw: &str) -> i64 {
    OffsetDateTime::parse(raw, &Rfc3339)
        .ok()
        .and_then(|dt| i64::try_from(dt.unix_timestamp_nanos().div_euclid(1_000_000)).ok())
        .unwrap_or(0)
}

fn peer(peer: &Peer) -> MeshPeer {
    MeshPeer {
        id: peer.id.clone(),
        name: peer.name.clone(),
        dns_name: peer.dns_name.clone(),
        addrs: peer.addrs.clone(),
        os: peer.os.clone(),
        online: peer.online,
        exit_option: peer.exit_option,
        last_seen: parse_stamp(&peer.last_seen),
        key_expiry: parse_stamp(&peer.key_expiry),
        routes: peer.routes.clone(),
        rx: 0,
        tx: 0,
    }
}

impl Digest {
    /// `login` is the tunnel's login page, which outranks the netmap's state and page.
    pub(crate) fn status(&self, login: Option<&str>) -> MeshStatus {
        let state = match self.state.as_str() {
            _ if login.is_some() => MeshState::NeedsLogin,
            "Running" => MeshState::Running,
            "NeedsLogin" => MeshState::NeedsLogin,
            "NeedsMachineAuth" => MeshState::NeedsApproval,
            "Stopped" => MeshState::Stopped,
            _ => MeshState::Starting,
        };
        MeshStatus {
            state,
            login_url: login
                .filter(|url| !url.is_empty())
                .unwrap_or(&self.auth_url)
                .to_string(),
            error: String::new(),
            network: self.tailnet.clone(),
            own: self.own.as_ref().map(peer),
            exit_node: self.exit_node.clone(),
            peers: self.peers.iter().map(peer).collect(),
        }
    }
}

impl PublishedView {
    pub(crate) fn mesh_status(&self) -> MeshStatus {
        match &self.status {
            ViewStatus::Simple(state, error) => MeshStatus {
                state: *state,
                error: error.clone(),
                ..Default::default()
            },
            ViewStatus::Digest => self.snapshot.digest.status(None),
            ViewStatus::Login(url) => self.snapshot.digest.status(Some(url)),
        }
    }

    pub(crate) fn is_controllable(&self) -> bool {
        matches!(self.status, ViewStatus::Digest) && self.snapshot.digest.running()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn digest(value: serde_json::Value) -> Digest {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn a_digest_reads_as_the_status_a_host_shows() {
        let status = digest(json!({
            "state": "Running",
            "tailnet": "example.com",
            "self": {
                "id": "s",
                "name": "laptop",
                "addrs": ["100.64.0.1"],
                "key_expiry": "2026-12-02T12:00:00Z"
            },
            "peers": [
                {
                    "id": "a",
                    "name": "phone",
                    "addrs": ["100.64.0.2"],
                    "last_seen": "2026-12-02T12:34:56.789Z",
                    "key_expiry": "not-a-timestamp"
                },
                {
                    "id": "b",
                    "name": "router",
                    "online": true,
                    "exit_option": true,
                    "last_seen": "",
                    "routes": ["10.1.0.0/16"]
                },
            ],
            "exit_node": "b",
        }))
        .status(None);
        assert_eq!(status.state, MeshState::Running);
        assert_eq!(status.network, "example.com");
        let own = status.own.unwrap();
        assert_eq!(own.name, "laptop");
        assert_eq!(own.key_expiry, 1_796_212_800_000);
        assert_eq!(status.exit_node, "b");
        assert_eq!(status.peers[0].last_seen, 1_796_214_896_789);
        assert_eq!(status.peers[0].key_expiry, 0);
        assert_eq!(status.peers[1].last_seen, 0);
        assert!(status.peers[1].exit_option && status.peers[1].online);
        assert_eq!(status.peers[1].routes, ["10.1.0.0/16"]);
    }

    #[test]
    fn each_node_state_reads_as_what_the_user_has_to_do() {
        let state = |name: &str| digest(json!({"state": name})).status(None).state;
        assert_eq!(state("Running"), MeshState::Running);
        assert_eq!(state("NeedsLogin"), MeshState::NeedsLogin);
        assert_eq!(state("NeedsMachineAuth"), MeshState::NeedsApproval);
        assert_eq!(state("Stopped"), MeshState::Stopped);
        assert_eq!(state("Starting"), MeshState::Starting);
        assert_eq!(state("NoState"), MeshState::Starting);
        assert_eq!(state(""), MeshState::Starting);
    }

    #[test]
    fn ping_reply_distinguishes_direct_relay_and_peer_paths() {
        let direct =
            ping_reply(r#"{"latency_ms": 12.5, "endpoint": "198.51.100.1:41641"}"#).unwrap();
        assert_eq!(direct.latency, Duration::from_micros(12_500));
        assert_eq!(direct.path, MeshPath::Direct("198.51.100.1:41641".into()));
        let relayed = ping_reply(r#"{"latency_ms": 40, "derp": "fra"}"#).unwrap();
        assert_eq!(relayed.path, MeshPath::Relay("fra".into()));
        let through = ping_reply(r#"{"latency_ms": 9, "peer_relay": "router"}"#).unwrap();
        assert_eq!(through.path, MeshPath::Peer("router".into()));
        assert!(ping_reply(r#"{"latency_ms": -1}"#).is_err());
    }

    #[test]
    fn traffic_counts_land_on_the_peers_they_name() {
        let mut status = digest(json!({"peers": [{"id": "a"}, {"id": "c"}]})).status(None);
        let reply = r#"[{"id":"a","rx":10,"tx":20},{"id":"b","rx":1,"tx":2}]"#;
        let counts = parse_traffic(reply).unwrap();
        apply_traffic(&mut status, &counts);
        assert_eq!((status.peers[0].rx, status.peers[0].tx), (10, 20));
        assert_eq!((status.peers[1].rx, status.peers[1].tx), (0, 0));
    }

    #[test]
    fn requests_are_written_with_the_librarys_field_names() {
        let normal: serde_json::Value =
            serde_json::from_str(&ping("100.64.0.2".parse().unwrap(), Duration::from_secs(3)))
                .unwrap();
        assert_eq!(
            normal,
            json!({"op": "ping", "addr": "100.64.0.2", "timeout_ms": 3000})
        );
        let traffic_req: serde_json::Value =
            serde_json::from_str(&traffic(Duration::from_secs(30))).unwrap();
        assert_eq!(traffic_req, json!({"op": "traffic", "timeout_ms": 30_000}));
        let exit_req: serde_json::Value = serde_json::from_str(&set_exit_node("auto:any")).unwrap();
        assert_eq!(
            exit_req,
            json!({"op": "set_exit_node", "exit_node": "auto:any"})
        );
    }
}
