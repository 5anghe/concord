//! What a network the device joined takes for itself. The tunnel, the resolver and the dialers
//! ask through `MeshClaims` before any mode or rule; the engine injects the network.

/// The built-in policy that sends traffic out through the tailnet.
pub const TAILSCALE: &str = "TAILSCALE";

#[cfg(feature = "io")]
pub use claims::{MeshClaims, NameClaim, NameClaimOutcome, policy_for, resolve_name_claim};

/// A file a network keeps what it remembers in. The engine gives one that reads and replaces
/// it inside the home directory, under that directory's checks. One network writes it, from
/// one task at a time.
pub trait StateFile: Send + Sync {
    fn read(&self) -> std::io::Result<Option<Vec<u8>>>;

    /// Puts `content` in place of the file whole: a reader sees the old content or the new,
    /// and a failure leaves the old.
    fn replace(&self, content: &[u8]) -> std::io::Result<()>;

    fn remove(&self) -> std::io::Result<()>;
}

#[cfg(feature = "io")]
mod claims {
    use std::io;
    use std::net::IpAddr;
    use std::sync::Arc;

    use async_trait::async_trait;

    use crate::Address;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum NameClaim {
        No,
        Yes,
        /// The name was the network's when it was last up, and the network has not said yet
        /// what it holds now.
        Unsettled,
        /// The name was held by the predecessor during a slot handover (`Guarded`); if withdrawn
        /// when the successor confirms, the in-flight request that waited on it must fail rather
        /// than leaking to profile DNS or fallback rules, while subsequent requests see `No`.
        Guarded,
    }

    #[async_trait]
    pub trait MeshClaims: Send + Sync {
        fn name(&self, host: &str) -> NameClaim;

        fn addr(&self, ip: IpAddr) -> Option<Arc<str>>;

        /// Whether the network routes subnets, which a name outside it may resolve into.
        fn has_subnets(&self) -> bool;

        /// The names a single label stands for in the network, in the order its resolver
        /// tries them; none for any other name. `answer` takes each as it is written.
        fn completions(&self, host: &str) -> Vec<String> {
            let _ = host;
            Vec::new()
        }

        async fn answer(&self, host: &str, query: &[u8]) -> io::Result<Vec<u8>>;

        /// Returns once the network has said what it holds, however long that takes.
        async fn settled(&self);
    }

    /// Settled outcome of waiting on a tailnet name claim up to a deadline.
    /// Both DNS and routing share this single decision so `Guarded -> No` withdrawal always
    /// returns `Withdrawn`, while each caller maps `TimedOut` per its own policy.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum NameClaimOutcome {
        Claimed,
        NotMine,
        Withdrawn,
        TimedOut,
    }

    pub async fn resolve_name_claim(
        mesh: &dyn MeshClaims,
        host: &str,
        timeout: std::time::Duration,
    ) -> NameClaimOutcome {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut waited_guarded = false;
        loop {
            match mesh.name(host) {
                NameClaim::Yes => return NameClaimOutcome::Claimed,
                NameClaim::No if waited_guarded => return NameClaimOutcome::Withdrawn,
                NameClaim::No => return NameClaimOutcome::NotMine,
                claim @ (NameClaim::Unsettled | NameClaim::Guarded) => {
                    waited_guarded |= claim == NameClaim::Guarded;
                    let timed_out = tokio::select! {
                        biased;
                        () = tokio::time::sleep_until(deadline) => true,
                        () = mesh.settled() => tokio::time::Instant::now() >= deadline,
                    };
                    if timed_out {
                        return NameClaimOutcome::TimedOut;
                    }
                }
            }
        }
    }

    /// The policy that carries `peer` when `mesh` holds it.
    pub fn policy_for(mesh: Option<&dyn MeshClaims>, peer: &Address) -> Option<&'static str> {
        let mesh = mesh?;
        let held = match peer {
            Address::Socket(addr) => mesh.addr(addr.ip()).is_some(),
            Address::Domain(host, _) => mesh.name(host) == NameClaim::Yes,
        };
        held.then_some(super::TAILSCALE)
    }
}
