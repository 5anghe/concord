use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use concord_common::mesh::TAILSCALE;
use concord_common::packet::PacketSession;
use concord_common::{
    Address, CoreError, DialCx, DialEnv, DnsMode, Found, Initiator, Network, Outbound, candidates,
};
use concord_group::Touch;
use tokio::time::Instant;

use crate::flow::FlowState;
use crate::route::{Decision, take_ip};
use crate::runtime::Runtime;

/// One attempt's target, where it came from, and the environment it is dialed in.
pub(crate) struct Prepared {
    aim: Aim,
    /// Whose socket a datagram session to the target is; a stream's leaf forwards itself.
    pub via: Via,
    env: Arc<DialEnv>,
}

enum Aim {
    /// The target as the attempt was given it, or the one address a datagram to a name was
    /// looked up to.
    Given(Address),
    /// A name, with the addresses its dial is handed.
    Found(Found),
}

impl Prepared {
    pub(crate) fn dst(&self) -> &Address {
        match &self.aim {
            Aim::Given(dst) => dst,
            Aim::Found(found) => found.target(),
        }
    }

    pub(crate) fn dial_cx<'a>(
        &'a self,
        flow: &'a FlowState,
        leaf: &dyn Outbound,
        deadline: Instant,
    ) -> io::Result<DialCx<'a>> {
        let found = match &self.aim {
            Aim::Found(found) => Some(found),
            _ => None,
        };
        Ok(flow
            .dial_cx(&self.env, leaf, deadline)?
            .with_trace(Some(&flow.timing))
            .with_found(found))
    }
}

/// Whose socket a datagram session of a leaf is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Via {
    /// A socket of the device, which the leaf opens ([Outbound::dials_here]).
    Device,
    /// A session of the leaf's own protocol.
    Leaf,
    /// The joined network's node carries it on the leaf's behalf.
    Tailscale,
}

impl Via {
    pub(crate) async fn associate(
        self,
        leaf: &dyn Outbound,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        if self != Via::Tailscale {
            return leaf.associate(cx, hint).await;
        }
        let inner = cx.enter(&leaf.info().name)?;
        cx.env.nodes.associate_via(TAILSCALE, &inner, hint).await
    }
}

/// The address a flow is dialed at: the one the joined network took it for, else a hosts
/// entry picked again as mihomo's `handleTCPConn` does, else its name.
pub(crate) fn stream_target(
    runtime: &Runtime,
    flow: &mut FlowState,
    decision: &Decision,
) -> Address {
    if let Some(claimed) = decision.claimed_target(flow.port) {
        return claimed;
    }
    if let Some(host) = &flow.host
        && let (Some(node), true) = runtime.dns.hosts().search(host, false)
        && let Some(ip) = node.rand_ip()
        && !runtime.dns.is_fake_ip(ip)
    {
        flow.dst_ip = Some(ip);
        flow.dns_mode = Some(DnsMode::Hosts);
        return flow.pure_address();
    }
    flow.remote_address()
}

/// Where a forwarded datagram flow's session is sent: always an address.
pub(crate) async fn datagram_target(
    runtime: &Runtime,
    state: &FlowState,
    decision: &mut Decision,
    deadline: Instant,
) -> io::Result<(SocketAddr, Via)> {
    let pure = decision.aim(state);
    let prepared = prepare(runtime, state, decision, pure).await?;
    let address = match prepared.dst() {
        Address::Socket(addr) => *addr,
        Address::Domain(host, port) => {
            let cx = state.dial_cx(&prepared.env, decision.leaf.as_ref(), deadline)?;
            let own = decision.leaf.resolve_udp(&cx, host).await;
            let ip = match (own, state.dst_ip) {
                (Some(ip), _) => ip?,
                (None, Some(ip)) => ip,
                (None, None) => {
                    let version = decision.leaf.info().ip_version;
                    let looking = runtime.dns_lookup(state, host, version, Initiator::Other);
                    let ips = looking.await?;
                    let first = ips.first(version);
                    first.ok_or_else(|| CoreError::IpNotFound(host.to_string()))?
                }
            };
            SocketAddr::new(ip, *port)
        }
    };
    Ok((address, prepared.via))
}

enum Target {
    Send(Aim, Via),
    /// The joined network holds this address of the attempt's target, for this owner.
    Mesh(IpAddr, Arc<str>),
}

/// What an attempt through `decision`'s leaf to `dst` is sent to. When the joined network
/// holds that target the attempt becomes the network's.
pub(crate) async fn prepare(
    runtime: &Runtime,
    flow: &FlowState,
    decision: &mut Decision,
    dst: Address,
) -> io::Result<Prepared> {
    let env = runtime.env_for(flow);
    match judge(runtime, flow, &env, decision.leaf.as_ref(), dst).await? {
        Target::Send(aim, via) => Ok(Prepared { aim, via, env }),
        Target::Mesh(ip, owner) => {
            let taken = take_ip(flow, runtime, flow.host.as_deref(), Touch::No, ip, owner)?;
            *decision = taken.pending(decision.http_pending);
            let aim = Aim::Given(Address::Socket(SocketAddr::new(ip, flow.port)));
            Ok(Prepared {
                aim,
                via: Via::Leaf,
                env,
            })
        }
    }
}

/// Only a leaf that dials from the device ([Outbound::dials_here]) is judged, on the addresses
/// it is then sent to: a literal one against every address the network holds, a name's answer
/// against its accepted subnet routes only. A datagram goes to one address: the rules' when
/// they asked the servers DIRECT asks, else DIRECT's own answer, as mihomo's `ResolveUDP`. A
/// stream's name is looked up here as its dial would and the dial is handed that answer; the
/// network takes the attempt when a subnet route holds any of those addresses, since the dial
/// falls back through all of them. A name is judged only when the network has subnet routes.
async fn judge(
    runtime: &Runtime,
    flow: &FlowState,
    env: &DialEnv,
    leaf: &dyn Outbound,
    dst: Address,
) -> io::Result<Target> {
    let version = leaf.info().ip_version;
    if !leaf.dials_here(flow.meta.network) {
        return Ok(Target::Send(Aim::Given(dst), Via::Leaf));
    }
    let mesh = runtime.mesh_for(flow);
    if let Address::Socket(addr) = dst {
        if let Some(owner) = mesh.and_then(|mesh| mesh.addr(addr.ip())) {
            return Ok(Target::Mesh(addr.ip(), owner));
        }
        // A datagram the network does not take on its own is still carried by it when the
        // proxy it was given is DIRECT and the network holds its address.
        let carried =
            mesh.is_none() && flow.meta.network == Network::Udp && env.mesh_policy(&dst).is_some();
        let via = if carried { Via::Tailscale } else { Via::Device };
        return Ok(Target::Send(Aim::Given(dst), via));
    }
    let subnets = mesh.filter(|mesh| mesh.has_subnets());
    let routed = |ip| Some((ip, subnets?.subnet(ip)?));
    let cx = DialCx::new(env, Initiator::Direct, None).with_trace(Some(&flow.timing));
    if flow.meta.network == Network::Udp {
        let ip = match flow
            .dst_ip
            .filter(|_| runtime.dns.asks_alike(Initiator::Rule, Initiator::Direct))
        {
            Some(ip) => ip,
            None => candidates(&cx, &dst, version).await?.first(),
        };
        if let Some((ip, owner)) = routed(ip) {
            return Ok(Target::Mesh(ip, owner));
        }
        let dst = Address::Socket(SocketAddr::new(ip, dst.port()));
        return Ok(Target::Send(Aim::Given(dst), Via::Device));
    }
    if subnets.is_none() {
        return Ok(Target::Send(Aim::Given(dst), Via::Device));
    }
    let found = candidates(&cx, &dst, version).await?;
    let mut every = found.ips().v4.iter().chain(&found.ips().v6).copied();
    if let Some((ip, owner)) = every.find_map(routed) {
        return Ok(Target::Mesh(ip, owner));
    }
    Ok(Target::Send(Aim::Found(found), Via::Device))
}
