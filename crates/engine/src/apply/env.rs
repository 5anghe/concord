use std::sync::Arc;

use concord_common::mesh::{MeshClaims, TAILSCALE};
use concord_common::{DialEnv, HostResolver, NodeDialer, SockOpts};
use concord_config::Profile;
use concord_dns::Resolver;
use concord_group::EnvFactory;

use super::{Globals, Shared};

/// The joined network as this profile uses it: the network's policy carries everything the
/// network takes, so a profile without that policy leaves the network out of its routing, its
/// DNS and its own connections alike. The answer goes into what is built for the config (the
/// runtime, the resolver, the dial environment) and nowhere that outlasts it, so a flow
/// of the config before never asks for a policy only the next one has.
pub(super) fn joined(shared: &Shared, profile: &Profile) -> Option<Arc<dyn MeshClaims>> {
    let named = |name: &String| name == TAILSCALE;
    let carried = profile.proxies.iter().map(|proxy| &proxy.name).any(named)
        || profile.groups.iter().map(|group| &group.name).any(named);
    shared.mesh.clone().filter(|_| carried)
}

pub(super) fn dial_env(
    shared: &Shared,
    globals: &Globals,
    profile: &Profile,
    dns: &Arc<Resolver>,
    opts: &SockOpts,
) -> EnvFactory {
    let sockets = shared.sockets.clone();
    let resolver: Arc<dyn HostResolver> = dns.clone();
    let events = shared.events.clone();
    let opts = opts.clone();
    let mesh = globals.mesh.clone();
    let (tcp_concurrent, ipv6) = (profile.general.tcp_concurrent, profile.general.ipv6);
    Arc::new(move |nodes: Arc<dyn NodeDialer>| DialEnv {
        sockets: sockets.clone(),
        resolver: resolver.clone(),
        nodes,
        events: events.clone(),
        sock_opts: opts.clone(),
        tcp_concurrent,
        ipv6,
        mesh: mesh.clone(),
    })
}
