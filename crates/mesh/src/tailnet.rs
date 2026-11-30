//! The current view of a tailnet: the last digest its node sent and what follows from it.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use concord_common::mesh::NameClaim;
use concord_common::sync::lock;
use tokio::sync::watch;

use crate::claims::{Claims, LeftOut, under_any};
use crate::digest::Digest;
use crate::remembered::{Remembered, StateFile};

#[derive(Debug, Default)]
pub struct Snapshot {
    pub digest: Digest,
    pub claims: Claims,
    pub reported: bool,
}

pub struct Tailnet {
    snapshot: ArcSwap<Snapshot>,
    version: watch::Sender<u64>,
    remembered: Mutex<Remembered>,
    /// The routes last left out, each reported once for as long as it stays so.
    warned: Mutex<Vec<String>>,
    /// Read once at the start: what a name is held against until the node reports.
    recalled: Vec<String>,
}

impl Tailnet {
    pub fn new(kept: Option<Arc<dyn StateFile>>) -> Tailnet {
        let remembered = Remembered::load(kept);
        Tailnet {
            snapshot: ArcSwap::default(),
            version: watch::Sender::new(0),
            recalled: remembered.suffixes().to_vec(),
            remembered: Mutex::new(remembered),
            warned: Mutex::default(),
        }
    }

    pub fn update(&self, digest: &str, links: &[(IpAddr, u8)]) -> Result<(), serde_json::Error> {
        let digest: Digest = serde_json::from_str(digest)?;
        let claims = Claims::new(&digest, links);
        for LeftOut { route, link } in self.newly_left_out(&claims) {
            tracing::warn!(
                "[Tailscale] the route {route} is left out: it overlaps this device's own network {link}"
            );
        }
        if digest.running() {
            lock(&self.remembered).keep(claims.suffixes());
        } else if !digest.starting() {
            lock(&self.remembered).keep(&[]);
        }
        self.snapshot.store(Arc::new(Snapshot {
            digest,
            claims,
            reported: true,
        }));
        self.version.send_modify(|version| *version += 1);
        Ok(())
    }

    /// The routes `claims` leaves out that the last digest did not, which are the ones to
    /// report: a route stays reported for as long as it stays out.
    fn newly_left_out(&self, claims: &Claims) -> Vec<LeftOut> {
        let mut warned = lock(&self.warned);
        let known = |left: &&LeftOut| !warned.contains(&left.route);
        let new: Vec<LeftOut> = claims.left_out().iter().filter(known).cloned().collect();
        *warned = claims
            .left_out()
            .iter()
            .map(|left| left.route.clone())
            .collect();
        new
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot.load_full()
    }

    pub fn watch(&self) -> watch::Receiver<u64> {
        self.version.subscribe()
    }

    fn unsettled(snapshot: &Snapshot) -> bool {
        !snapshot.reported || snapshot.digest.starting()
    }

    pub fn name(&self, host: &str) -> NameClaim {
        let snapshot = self.snapshot.load();
        if snapshot.claims.name(host) {
            NameClaim::Yes
        } else if Self::unsettled(&snapshot) && under_any(host, &self.recalled) {
            NameClaim::Unsettled
        } else {
            NameClaim::No
        }
    }

    pub fn addr(&self, ip: IpAddr) -> Option<Arc<str>> {
        self.snapshot.load().claims.addr(ip)
    }

    pub fn has_subnets(&self) -> bool {
        self.snapshot.load().claims.has_subnets()
    }

    pub fn completions(&self, host: &str) -> Vec<String> {
        self.snapshot.load().claims.completions(host)
    }

    /// Returns once the node has said where it stands: running, or unable to without its user.
    pub async fn settled(&self) {
        let mut version = self.version.subscribe();
        while Self::unsettled(&self.snapshot.load()) {
            if version.changed().await.is_err() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;

    use super::*;
    use crate::remembered::testing::MemoryFile;

    fn running() -> String {
        json!({
            "state": "Running",
            "magic_dns_suffix": "tail.example",
            "self": {"id": "s", "name": "laptop", "dns_name": "laptop.tail.example", "addrs": ["100.64.0.1"]},
            "peers": [{"id": "a", "name": "phone", "dns_name": "phone.tail.example", "addrs": ["100.64.0.2"]}],
            "dns": {"search": ["tail.example"], "local": ["tail.example"], "forward": ["corp.example"]},
        })
        .to_string()
    }

    #[test]
    fn a_tailnet_never_joined_holds_and_waits_for_nothing() {
        let file = Arc::new(MemoryFile::default());
        let tailnet = Tailnet::new(Some(file.clone()));
        assert_eq!(tailnet.name("phone.tail.example"), NameClaim::No);
        assert_eq!(tailnet.addr("100.64.0.2".parse().unwrap()), None);
        assert!(!tailnet.has_subnets());
    }

    #[test]
    fn after_a_restart_the_last_suffixes_wait_for_the_node() {
        let file = Arc::new(MemoryFile::default());
        Tailnet::new(Some(file.clone()))
            .update(&running(), &[])
            .unwrap();

        let again = Tailnet::new(Some(file.clone()));
        assert_eq!(again.name("phone.tail.example"), NameClaim::Unsettled);
        assert_eq!(again.name("git.corp.example"), NameClaim::Unsettled);
        assert_eq!(again.name("example.com"), NameClaim::No);
        again
            .update(&json!({"state": "Starting"}).to_string(), &[])
            .unwrap();
        assert_eq!(again.name("phone.tail.example"), NameClaim::Unsettled);
        again.update(&running(), &[]).unwrap();
        assert_eq!(again.name("phone.tail.example"), NameClaim::Yes);
        assert_eq!(again.name("phone"), NameClaim::Yes);
        assert_eq!(
            again.addr("100.64.0.2".parse().unwrap()).as_deref(),
            Some("phone")
        );
    }

    #[test]
    fn a_node_that_needs_its_user_stops_the_wait_and_forgets_the_suffixes() {
        let file = Arc::new(MemoryFile::default());
        Tailnet::new(Some(file.clone()))
            .update(&running(), &[])
            .unwrap();

        let again = Tailnet::new(Some(file.clone()));
        let login = json!({"state": "NeedsLogin", "auth_url": "https://login.test/a"}).to_string();
        again.update(&login, &[]).unwrap();
        assert_eq!(again.name("phone.tail.example"), NameClaim::No);
        assert_eq!(again.snapshot().digest.auth_url, "https://login.test/a");
        assert_eq!(
            Tailnet::new(Some(file.clone())).name("phone.tail.example"),
            NameClaim::No
        );
    }

    #[test]
    fn a_digest_that_does_not_parse_changes_nothing() {
        let tailnet = Tailnet::new(None);
        tailnet.update(&running(), &[]).unwrap();
        assert!(tailnet.update("{", &[]).is_err());
        assert_eq!(tailnet.name("phone.tail.example"), NameClaim::Yes);
    }

    #[tokio::test(start_paused = true)]
    async fn settled_waits_for_the_node_to_say_where_it_stands() {
        let tailnet = Arc::new(Tailnet::new(None));
        let waiting = tokio::spawn({
            let tailnet = tailnet.clone();
            async move { tailnet.settled().await }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        tailnet
            .update(&json!({"state": "Starting"}).to_string(), &[])
            .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!waiting.is_finished());
        tailnet.update(&running(), &[]).unwrap();
        waiting.await.unwrap();
        tailnet.settled().await;
    }

    #[test]
    fn a_route_left_out_is_reported_once_while_it_stays_out_whatever_address_the_device_has() {
        let overlapping = json!({
            "state": "Running",
            "self": {"id": "s", "addrs": ["100.64.0.1"]},
            "peers": [{"id": "b", "name": "router", "addrs": ["100.64.0.3"], "routes": ["192.168.1.0/24"]}],
        })
        .to_string();
        let tailnet = Tailnet::new(None);
        let reported = |link: &str| {
            let digest: Digest = serde_json::from_str(&overlapping).unwrap();
            let claims = Claims::new(&digest, &[(link.parse().unwrap(), 24)]);
            tailnet.newly_left_out(&claims).len()
        };
        assert_eq!(reported("192.168.1.20"), 1);
        assert_eq!(reported("192.168.1.20"), 0);
        assert_eq!(reported("192.168.1.77"), 0);
        assert_eq!(reported("192.168.9.20"), 0);
        assert_eq!(reported("192.168.1.20"), 1);
    }
}
