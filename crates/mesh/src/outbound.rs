use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::addr::unmap;
use concord_common::mesh::TAILSCALE;
use concord_common::{
    Address, BoxStream, CoreError, DialCx, HostResolver, Initiator, IpVersion, LookupIps, Outbound,
    OutboundInfo, PacketSession,
};
use concord_net::dial_found;
use concord_platform::Platform;
use concord_proxy::stack::{Congestion, IpStream, SessionTunnel, StackSession, TcpConn};
use tokio::time::Instant;

use crate::attempt::GateReject;
use crate::service::START_TIMEOUT;
use crate::slot::{AddrVerdict, HeldName, PublishedView, TailnetSlot, TunnelGenErr, ViewPermit};
use crate::tunnel::{ExchangeErr, Tunnel};

pub(crate) struct TailscaleOutbound {
    pub(crate) slot: TailnetSlot,
    pub(crate) platform: Arc<dyn Platform>,
    pub(crate) info: OutboundInfo,
}

fn outside_tailnet(dst: &Address) -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        format!("tailscale: {dst} is outside the tailnet and no exit node is set"),
    )
}

fn refused_addr(dst: &Address) -> io::Error {
    io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        format!("tailscale: {dst} is refused during mesh handover"),
    )
}

fn remaining(deadline: Instant) -> io::Result<std::time::Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::Error::from(io::ErrorKind::TimedOut));
    }
    Ok(left)
}

enum PublishVerdict {
    Commit,
    Retry,
    Abort(io::Error),
}

async fn borrow_tunnel(
    slot: &TailnetSlot,
    permit: ViewPermit,
    deadline: Instant,
) -> Result<Option<Arc<Tunnel>>, io::Error> {
    let left = remaining(deadline)?;
    match slot.tunnel_for_gen(permit.generation, left).await {
        Ok(tunnel) => {
            if permit
                .ready_stack_id
                .is_some_and(|id| id != tunnel.stack_id())
            {
                slot.wait_view_after(permit.rev, deadline).await?;
                return Ok(None);
            }
            Ok(Some(tunnel))
        }
        Err(TunnelGenErr::GenChanged) => {
            slot.wait_view_after(permit.rev, deadline).await?;
            Ok(None)
        }
        Err(TunnelGenErr::Io(err)) => Err(err),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AddrAdmission {
    /// Admitted directly by tailnet peer/subnet claim (`AddrVerdict::Dial`).
    Mesh,
    /// Admitted only via configured exit node (`AddrVerdict::NotMine` with non-empty `exit_node`).
    ExitNode,
}

#[derive(Default)]
struct FilteredIps {
    ips: LookupIps,
    sources: Vec<(IpAddr, AddrAdmission)>,
}

impl FilteredIps {
    fn push(&mut self, ip: IpAddr, admission: AddrAdmission) {
        match ip {
            IpAddr::V4(_) => self.ips.v4.push(ip),
            IpAddr::V6(_) => self.ips.v6.push(ip),
        }
        self.sources.push((ip, admission));
    }

    fn admission_of(&self, ip: IpAddr) -> io::Result<AddrAdmission> {
        let ip = unmap(ip);
        self.sources
            .iter()
            .find_map(|&(addr, src)| (addr == ip).then_some(src))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "dialed address missing from admitted candidates",
                )
            })
    }
}

fn unmap_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
        SocketAddr::V4(_) => addr,
    }
}

#[derive(Clone, Copy)]
enum DialClaims {
    Unclaimed,
    MeshName,
    Waited,
}

impl DialClaims {
    fn can_query_profile(self) -> bool {
        matches!(self, Self::Unclaimed)
    }

    fn claim_name(&mut self) {
        if self.can_query_profile() {
            *self = Self::MeshName;
        }
    }

    fn allows_exit(self, view: &PublishedView) -> bool {
        !matches!(self, Self::Waited) && !view.snapshot.digest.exit_node.is_empty()
    }
}

struct PublishTarget<'a> {
    ip: IpAddr,
    admission: AddrAdmission,
    dst: &'a Address,
    claims: DialClaims,
    deadline: Instant,
}

async fn wait_for_ready_view(
    slot: &TailnetSlot,
    view: &PublishedView,
    deadline: Instant,
) -> io::Result<()> {
    let _ = borrow_tunnel(slot, view.permit(), deadline).await?;
    if slot.view().rev == view.rev {
        slot.wait_view_after(view.rev, deadline).await?;
    }
    Ok(())
}

async fn admit_addr(
    slot: &TailnetSlot,
    ip: IpAddr,
    allow_exit: bool,
    dst: &Address,
    deadline: Instant,
    claims: &mut DialClaims,
) -> io::Result<(ViewPermit, AddrAdmission)> {
    let ip = unmap(ip);
    loop {
        let view = slot.view();
        match view.judge_addr(ip) {
            AddrVerdict::Dial(permit) => return Ok((permit, AddrAdmission::Mesh)),
            AddrVerdict::Refuse => return Err(refused_addr(dst)),
            AddrVerdict::Wait(rev) => {
                *claims = DialClaims::Waited;
                slot.wait_view_after(rev, deadline).await?;
            }
            AddrVerdict::NotMine => {
                if view.ready_stack_id.is_none() {
                    wait_for_ready_view(slot, &view, deadline).await?;
                    continue;
                }
                if !allow_exit || !claims.allows_exit(&view) {
                    return Err(outside_tailnet(dst));
                }
                return Ok((view.permit(), AddrAdmission::ExitNode));
            }
        }
    }
}

async fn verify_publish_addr(
    slot: &TailnetSlot,
    tunnel: &Tunnel,
    permit: ViewPermit,
    target: &PublishTarget<'_>,
) -> PublishVerdict {
    #[cfg(test)]
    slot.run_before_outbound_publish();
    let stack_id = tunnel.stack_id();
    let cur_view = slot.view();
    let gate = tunnel.admit_publish_rev(permit.rev);
    if cur_view.ready_stack_id == Some(stack_id) && gate.is_ok() {
        return PublishVerdict::Commit;
    }
    if matches!(gate, Err(GateReject::Revoked)) {
        return PublishVerdict::Abort(io::Error::new(
            io::ErrorKind::NotConnected,
            "tailscale mesh generation was revoked",
        ));
    }
    if cur_view.rev == permit.rev
        && let Err(err) = slot.wait_view_after(permit.rev, target.deadline).await
    {
        return PublishVerdict::Abort(err);
    }
    let next = slot.view();
    if next.generation != permit.generation {
        return PublishVerdict::Retry;
    }
    match next.judge_addr(target.ip) {
        AddrVerdict::Dial(_) => {}
        AddrVerdict::Refuse => return PublishVerdict::Abort(refused_addr(target.dst)),
        AddrVerdict::Wait(_) => return PublishVerdict::Retry,
        AddrVerdict::NotMine
            if target.admission == AddrAdmission::ExitNode && target.claims.allows_exit(&next) => {}
        AddrVerdict::NotMine => return PublishVerdict::Abort(outside_tailnet(target.dst)),
    }
    if next.ready_stack_id == Some(stack_id) && tunnel.admit_publish_rev(next.rev).is_ok() {
        PublishVerdict::Commit
    } else {
        PublishVerdict::Retry
    }
}

async fn lookup_tailnet_admitted(
    tunnel: &Tunnel,
    view: &PublishedView,
    permit: ViewPermit,
    host: &str,
) -> Result<LookupIps, ExchangeErr> {
    if !host.contains('.') {
        for candidate in view.snapshot.claims.completions(host) {
            match tunnel.lookup_admitted(permit.rev, &candidate).await {
                Ok(found) => return Ok(found),
                Err(ExchangeErr::StaleRev) => return Err(ExchangeErr::StaleRev),
                Err(ExchangeErr::Io(_)) => {}
            }
        }
    }
    tunnel.lookup_admitted(permit.rev, host).await
}

async fn filter_ips_with_judge(
    slot: &TailnetSlot,
    raw: &LookupIps,
    dst: &Address,
    deadline: Instant,
    claims: &mut DialClaims,
) -> io::Result<(Arc<PublishedView>, FilteredIps)> {
    loop {
        let view = slot.view();
        let exit_ok = claims.allows_exit(&view);
        let mut wait_rev = None;
        let mut filtered = FilteredIps::default();
        let mut any_refused = false;
        for &raw_ip in raw.v4.iter().chain(raw.v6.iter()) {
            let ip = unmap(raw_ip);
            match view.judge_addr(ip) {
                AddrVerdict::Dial(_) => filtered.push(ip, AddrAdmission::Mesh),
                AddrVerdict::Wait(rev) => {
                    wait_rev = Some(rev);
                    break;
                }
                AddrVerdict::Refuse => any_refused = true,
                AddrVerdict::NotMine if exit_ok => filtered.push(ip, AddrAdmission::ExitNode),
                AddrVerdict::NotMine => {}
            }
        }
        if let Some(rev) = wait_rev {
            *claims = DialClaims::Waited;
            slot.wait_view_after(rev, deadline).await?;
            continue;
        }
        if filtered.ips.is_empty() {
            return Err(if any_refused {
                refused_addr(dst)
            } else {
                outside_tailnet(dst)
            });
        }
        return Ok((view, filtered));
    }
}

async fn lookup_held_name(
    slot: &TailnetSlot,
    (mut view, mut claim): (Arc<PublishedView>, HeldName),
    host: &str,
    deadline: Instant,
    claims: &mut DialClaims,
    refused: impl FnOnce() -> io::Error,
) -> io::Result<LookupIps> {
    loop {
        match claim {
            HeldName::Refuse => return Err(refused()),
            HeldName::Wait(rev) => {
                *claims = DialClaims::Waited;
                slot.wait_view_after(rev, deadline).await?;
            }
            HeldName::Answer(permit) => {
                if let Some(tunnel) = borrow_tunnel(slot, permit, deadline).await? {
                    match lookup_tailnet_admitted(&tunnel, &view, permit, host).await {
                        Ok(found) => return Ok(found),
                        Err(ExchangeErr::StaleRev) => {
                            slot.wait_view_after(permit.rev, deadline).await?;
                        }
                        Err(ExchangeErr::Io(err)) => return Err(err),
                    }
                }
            }
        }
        view = slot.view();
        claim = view.judge_name(host).held().ok_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "tailnet name withdrawn")
        })?;
    }
}

// The profile resolver is available only until mesh first claims the name, including across dials.
async fn resolve_domain_for_dial(
    slot: &TailnetSlot,
    (resolver, initiator): (&dyn HostResolver, Initiator),
    host: &str,
    dst: &Address,
    deadline: Instant,
    claims: &mut DialClaims,
) -> io::Result<(Arc<PublishedView>, FilteredIps)> {
    let raw = loop {
        let view = slot.view();
        if let Some(claim) = view.judge_name(host).held() {
            claims.claim_name();
            break lookup_held_name(slot, (view, claim), host, deadline, claims, || {
                refused_addr(dst)
            })
            .await?;
        }
        if !claims.can_query_profile() {
            return Err(refused_addr(dst));
        }
        if view.ready_stack_id.is_some() {
            break resolver.lookup(host, IpVersion::Dual, initiator).await?;
        }
        wait_for_ready_view(slot, &view, deadline).await?;
    };
    filter_ips_with_judge(slot, &raw, dst, deadline, claims).await
}

async fn open_tcp(tunnel: &Tunnel, deadline: Instant, target: SocketAddr) -> io::Result<TcpConn> {
    let mut conn = tunnel.stack.connect_tcp(target, Congestion::default())?;
    let left = remaining(deadline)?;
    tokio::time::timeout(left, poll_fn(|c| conn.poll_established(c)))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    Ok(conn)
}

#[async_trait]
impl Outbound for TailscaleOutbound {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        cx.admits(TAILSCALE)?;
        let wait = cx
            .remaining()
            .map_or(START_TIMEOUT, |left| left.min(START_TIMEOUT));
        let deadline = Instant::now() + wait;
        let mut claims = DialClaims::Unclaimed;
        loop {
            let (tunnel, permit, ip, admission, conn) = match dst {
                Address::Socket(addr) => {
                    let addr = unmap_socket_addr(*addr);
                    let ip = addr.ip();
                    let (permit, admission) =
                        admit_addr(&self.slot, ip, true, dst, deadline, &mut claims).await?;
                    let Some(tunnel) = borrow_tunnel(&self.slot, permit, deadline).await? else {
                        continue;
                    };
                    let conn = open_tcp(&tunnel, deadline, addr).await?;
                    (tunnel, permit, ip, admission, conn)
                }
                Address::Domain(host, _) => {
                    let (view, filtered) = resolve_domain_for_dial(
                        &self.slot,
                        (&*cx.env.resolver, cx.initiator),
                        host,
                        dst,
                        deadline,
                        &mut claims,
                    )
                    .await?;
                    let permit = view.permit();
                    let Some(tunnel) = borrow_tunnel(&self.slot, permit, deadline).await? else {
                        continue;
                    };
                    let open = |target: SocketAddr| {
                        let tunnel = &tunnel;
                        async move {
                            let conn = open_tcp(tunnel, deadline, target).await?;
                            Ok((target.ip(), conn))
                        }
                    };
                    let (chosen_ip, conn) =
                        dial_found(cx, filtered.ips.clone(), dst, IpVersion::Dual, open).await?;
                    (
                        tunnel,
                        permit,
                        unmap(chosen_ip),
                        filtered.admission_of(chosen_ip)?,
                        conn,
                    )
                }
            };
            let target = PublishTarget {
                ip,
                admission,
                dst,
                claims,
                deadline,
            };
            match verify_publish_addr(&self.slot, &tunnel, permit, &target).await {
                PublishVerdict::Commit => {
                    cx.reach(target.ip);
                    return Ok(Box::new(IpStream::new(conn, tunnel)));
                }
                PublishVerdict::Retry => drop(conn),
                PublishVerdict::Abort(err) => return Err(err),
            }
        }
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        cx.admits(TAILSCALE)?;
        let wait = cx
            .remaining()
            .map_or(START_TIMEOUT, |left| left.min(START_TIMEOUT));
        let deadline = Instant::now() + wait;
        let mut claims = DialClaims::Unclaimed;
        let (initial_permit, check_ip, initial_admission, seed_host) = match hint {
            Address::Socket(addr) => {
                let ip = unmap(addr.ip());
                let (permit, admission) =
                    admit_addr(&self.slot, ip, true, hint, deadline, &mut claims).await?;
                (permit, ip, admission, None)
            }
            Address::Domain(host, _) => {
                let (view, filtered) = resolve_domain_for_dial(
                    &self.slot,
                    (&*cx.env.resolver, cx.initiator),
                    host,
                    hint,
                    deadline,
                    &mut claims,
                )
                .await
                .map_err(|err| io::Error::new(err.kind(), format!("can't resolve ip: {err}")))?;
                let chosen_ip = filtered.ips.first(IpVersion::Dual).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        format!(
                            "can't resolve ip: {}",
                            CoreError::IpNotFound(host.to_string())
                        ),
                    )
                })?;
                let admission = filtered.admission_of(chosen_ip)?;
                (view.permit(), chosen_ip, admission, Some(host.as_str()))
            }
        };
        let mut pending = Some(initial_permit);
        loop {
            let permit = match pending.take() {
                Some(first) => first,
                None => {
                    let (permit, _) = admit_addr(
                        &self.slot,
                        check_ip,
                        initial_admission == AddrAdmission::ExitNode,
                        hint,
                        deadline,
                        &mut claims,
                    )
                    .await?;
                    permit
                }
            };
            let Some(tunnel) = borrow_tunnel(&self.slot, permit, deadline).await? else {
                continue;
            };
            let session = StackSession::new(
                tunnel.stack.bind_udp()?,
                TailscaleUdp {
                    tunnel: tunnel.clone(),
                    slot: self.slot.clone(),
                    resolver: cx.env.resolver.clone(),
                    initiator: cx.initiator,
                },
            );
            if let Some(host) = seed_host {
                session.seed_resolved(host, check_ip);
            }
            let target = PublishTarget {
                ip: check_ip,
                admission: initial_admission,
                dst: hint,
                claims,
                deadline,
            };
            match verify_publish_addr(&self.slot, &tunnel, permit, &target).await {
                PublishVerdict::Commit => return Ok(Arc::new(session)),
                PublishVerdict::Retry => {
                    drop(session);
                    continue;
                }
                PublishVerdict::Abort(err) => {
                    drop(session);
                    return Err(err);
                }
            }
        }
    }

    async fn resolve_udp(&self, cx: &DialCx<'_>, host: &str) -> Option<io::Result<IpAddr>> {
        let initial = self.slot.view();
        let claim = initial.judge_name(host).held()?;
        let wait = cx
            .remaining()
            .map_or(START_TIMEOUT, |left| left.min(START_TIMEOUT));
        let deadline = Instant::now() + wait;
        let dst = Address::Domain(host.into(), 0);
        let resolved = async {
            cx.admits(TAILSCALE)?;
            let mut claims = DialClaims::MeshName;
            let raw = lookup_held_name(
                &self.slot,
                (initial, claim),
                host,
                deadline,
                &mut claims,
                || self.slot.refuse_error("tailscale DNS claim refused"),
            )
            .await?;
            let (_, filtered) =
                filter_ips_with_judge(&self.slot, &raw, &dst, deadline, &mut claims).await?;
            filtered
                .ips
                .first(IpVersion::Dual)
                .ok_or_else(|| CoreError::IpNotFound(host.to_string()).into())
        };
        Some(resolved.await.map_err(|err: io::Error| {
            io::Error::new(err.kind(), format!("can't resolve ip: {err}"))
        }))
    }

    fn link_changed(&self) {
        self.slot.link_changed(&*self.platform);
    }
}

struct TailscaleUdp {
    tunnel: Arc<Tunnel>,
    slot: TailnetSlot,
    resolver: Arc<dyn HostResolver>,
    initiator: Initiator,
}

impl SessionTunnel for TailscaleUdp {
    fn resolve(&self, host: String) -> impl Future<Output = io::Result<IpAddr>> + Send + 'static {
        let slot = self.slot.clone();
        let resolver = self.resolver.clone();
        let initiator = self.initiator;
        async move {
            let dst = Address::Domain(host.as_str().into(), 0);
            let deadline = Instant::now() + START_TIMEOUT;
            let mut claims = DialClaims::Unclaimed;
            let (_, filtered) = resolve_domain_for_dial(
                &slot,
                (&*resolver, initiator),
                &host,
                &dst,
                deadline,
                &mut claims,
            )
            .await?;
            filtered
                .ips
                .first(IpVersion::Dual)
                .ok_or_else(|| CoreError::IpNotFound(host).into())
        }
    }

    fn usable(&self) -> bool {
        self.tunnel.usable()
    }

    fn admits_target(&self, target: SocketAddr) -> io::Result<()> {
        let view = self.slot.view();
        match view.judge_addr(target.ip()) {
            AddrVerdict::Dial(_) => Ok(()),
            AddrVerdict::Refuse => Err(refused_addr(&Address::Socket(target))),
            AddrVerdict::Wait(_) => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "tailscale claims are still settling",
            )),
            AddrVerdict::NotMine if !view.snapshot.digest.exit_node.is_empty() => Ok(()),
            AddrVerdict::NotMine => Err(outside_tailnet(&Address::Socket(target))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::Duration;

    use concord_common::sync::lock;
    use concord_common::{
        DialEnv, HostResolver, Initiator, LookupIps, OutboundInfo, OutboundKind, PacketBuf,
        SockOpts, Tasks,
    };
    use concord_proxy::stack::DirectRx;
    use tokio::sync::Notify;
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::launch::{Attempt, AttemptExit, ManagedNode};
    use crate::slot::{
        ApplyResult, DirReceipts, ExitReason, GenerationEnv, SlotEvent, StartLease, StartRequest,
        TunnelUpdate,
    };
    use crate::tailnet::Tailnet;
    use crate::testing::{test_env, test_platform};
    use crate::tunnel::{Bridge, Start};

    struct IdleRx(Arc<Notify>);

    impl DirectRx for IdleRx {
        fn open(&mut self) {}
        fn close(&mut self) {}
        fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {}
        fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            false
        }
        fn wake(&self) -> Arc<Notify> {
            self.0.clone()
        }
    }

    fn test_outbound_info() -> OutboundInfo {
        OutboundInfo {
            name: Arc::from(TAILSCALE),
            kind: OutboundKind::Tailscale,
            addr: Arc::from("tailscale"),
            udp: true,
            provider: None,
            ip_version: IpVersion::Dual,
        }
    }

    struct FixedResolver(LookupIps);

    #[async_trait]
    impl HostResolver for FixedResolver {
        async fn lookup(
            &self,
            _host: &str,
            _version: IpVersion,
            _initiator: Initiator,
        ) -> io::Result<LookupIps> {
            Ok(self.0.clone())
        }
    }

    fn wire_tunnel_for_attempt(
        slot: &TailnetSlot,
        attempt: &Attempt,
        node_tasks: &Tasks,
        stop: &CancellationToken,
    ) -> Arc<Tunnel> {
        let (_, _, tracker) = Attempt::new_for_unit(999, node_tasks);
        let exit =
            AttemptExit::for_start(slot.clone(), attempt.clone(), node_tasks.clone(), tracker);
        let start = Start {
            name: Arc::from(TAILSCALE),
            config: "{}".into(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            slot: slot.clone(),
            attempt: attempt.clone(),
            exit: Arc::new(Mutex::new(Some(exit))),
            platform: test_platform(),
            version: IpVersion::Dual,
        };
        let (bridge, _) = Bridge::new(start, node_tasks);
        let rx: Box<dyn DirectRx> = Box::new(IdleRx(Arc::new(Notify::new())));
        let (tunnel, _send, _send_done, _rx_return) = Tunnel::wire(
            bridge,
            attempt.node.clone(),
            rx,
            vec![IpAddr::from([100, 64, 0, 1])],
            node_tasks,
            stop,
        );
        tunnel
    }

    #[tokio::test]
    async fn tcp_and_udp_dials_keep_a_withdrawn_name_off_profile_dns() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::Poll;

        for udp in [false, true] {
            let tasks = Tasks::current(Default::default(), Default::default());
            let slot = TailnetSlot::new_for_unit(Tailnet::ephemeral());
            let (attempt, node_tasks, _) = Attempt::new_for_unit(1, &tasks);
            attempt
                .node
                .launch(|| {
                    Ok(ManagedNode::Stub {
                        _guard: Box::new(()),
                        sent_packets: None,
                        dns: None,
                    })
                })
                .unwrap();
            assert!(matches!(
                slot.apply(SlotEvent::Start(StartRequest {
                    attempt: attempt.clone(),
                    gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
                    lease: StartLease::Current,
                })),
                ApplyResult::Started { generation: 1 }
            ));
            let claimed = r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},"dns":{"forward":["mesh.test"]}}"#;
            let withdrawn = r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]}}"#;
            let netmap = |json| {
                slot.apply(SlotEvent::Netmap {
                    generation: 1,
                    json,
                    links: &[],
                })
            };
            assert!(matches!(netmap(claimed), ApplyResult::Applied));
            let resolver = Arc::new(SequenceResolver {
                calls: AtomicUsize::new(0),
                answers: vec![],
            });
            let mut env = test_env();
            env.resolver = resolver.clone();
            let cx = DialCx::new(&env, Initiator::Direct, None);
            let dst = Address::new("private.mesh.test", 80);
            let outbound = TailscaleOutbound {
                slot: slot.clone(),
                platform: test_platform(),
                info: test_outbound_info(),
            };
            let dial = || async {
                if udp {
                    outbound.associate(&cx, &dst).await.map(drop)
                } else {
                    outbound.connect(&cx, &dst).await.map(drop)
                }
            };
            let mut claimed_dial = std::pin::pin!(dial());
            assert!(poll_fn(|cx| Poll::Ready(claimed_dial.as_mut().poll(cx).is_pending())).await);

            assert!(matches!(netmap(withdrawn), ApplyResult::Applied));
            let stop = CancellationToken::new();
            let tunnel = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop);
            assert!(matches!(
                slot.apply(SlotEvent::Tunnel {
                    generation: 1,
                    target_ver: 0,
                    update: TunnelUpdate::Ready(tunnel),
                }),
                ApplyResult::Applied
            ));
            let err = tokio::time::timeout(Duration::from_secs(2), claimed_dial)
                .await
                .expect("claimed dial did not settle")
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
            assert_eq!(resolver.calls.load(Ordering::SeqCst), 0, "udp={udp}");

            assert!(
                dial().await.is_err(),
                "the profile fixture has no addresses"
            );
            assert_eq!(resolver.calls.load(Ordering::SeqCst), 1, "udp={udp}");
            stop.cancel();
        }
    }

    /// §13.7 ⑤.8 (f) (三审 4): Gate 3 checks `ready_stack_id` on same-generation stack swap
    /// `v -> v'`. Both direct TCP Gate 3 verification and real UDP `associate` drop the resource
    /// bound to `v` and deliver a resource actually bound to `v'`.
    #[tokio::test]
    async fn gate3_stack_swap_rejects_old_stack_and_rebinds_udp_session_to_new_stack_v5_8f() {
        let tasks = Tasks::current(Default::default(), Default::default());
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/v5-8f"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let (attempt, node_tasks, _tracker) = Attempt::new_for_unit(1, &tasks);
        assert!(
            attempt
                .node
                .launch(|| Ok(ManagedNode::Stub {
                    _guard: Box::new(()),
                    sent_packets: None,
                    dns: None,
                }))
                .is_ok()
        );
        assert!(matches!(
            slot.apply(SlotEvent::Start(StartRequest {
                attempt: attempt.clone(),
                gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
                lease: StartLease::Current,
            })),
            ApplyResult::Started { .. }
        ));
        let digest = r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"phone","addrs":["100.64.0.2"]}]}"#;
        assert!(matches!(
            slot.apply(SlotEvent::Netmap {
                generation: 1,
                json: digest,
                links: &[],
            }),
            ApplyResult::Applied
        ));
        let stop1 = CancellationToken::new();
        let stop2 = CancellationToken::new();
        let v1 = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop1);
        let v2 = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop2);
        assert_ne!(v1.stack_id(), v2.stack_id());
        assert!(matches!(
            slot.apply(SlotEvent::Tunnel {
                generation: 1,
                target_ver: 0,
                update: TunnelUpdate::Ready(v1.clone()),
            }),
            ApplyResult::Applied
        ));

        // 1. Direct Gate 3 check (TCP path): permit minted on `v1`, then stack swaps `v1 -> v2`
        //    on the same generation while `100.64.0.2` remains `Dial` under both stacks.
        let dst = Address::Socket("100.64.0.2:80".parse().unwrap());
        let permit_v1 = slot.view().permit();
        assert_eq!(permit_v1.ready_stack_id, Some(v1.stack_id()));
        assert!(matches!(
            slot.apply(SlotEvent::Tunnel {
                generation: 1,
                target_ver: 1,
                update: TunnelUpdate::Cleared,
            }),
            ApplyResult::Applied
        ));
        assert!(matches!(
            slot.apply(SlotEvent::Tunnel {
                generation: 1,
                target_ver: 1,
                update: TunnelUpdate::Ready(v2.clone()),
            }),
            ApplyResult::Applied
        ));
        let target = PublishTarget {
            ip: IpAddr::from([100, 64, 0, 2]),
            admission: AddrAdmission::Mesh,
            dst: &dst,
            claims: DialClaims::Unclaimed,
            deadline: Instant::now() + Duration::from_secs(2),
        };
        assert!(
            matches!(
                verify_publish_addr(&slot, &v1, permit_v1, &target).await,
                PublishVerdict::Retry
            ),
            "Gate 3 must reject a TCP/UDP resource bound to old stack v1 after swap to v2"
        );
        let permit_v2 = slot.view().permit();
        assert!(matches!(
            verify_publish_addr(&slot, &v2, permit_v2, &target).await,
            PublishVerdict::Commit
        ));

        // 2. End-to-end UDP `associate`: pause right before Gate 3 on stack `v2`, swap to `v3`,
        //    release, and prove the returned PacketSession is bound to `v3` (stopping `v2` leaves
        //    it usable; stopping `v3` renders it unusable).
        let stop3 = CancellationToken::new();
        let v3 = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop3);
        let slot_swap = slot.clone();
        let v3_swap = v3.clone();
        slot.set_before_outbound_publish(Some(Box::new(move || {
            assert!(matches!(
                slot_swap.apply(SlotEvent::Tunnel {
                    generation: 1,
                    target_ver: 2,
                    update: TunnelUpdate::Cleared,
                }),
                ApplyResult::Applied
            ));
            assert!(matches!(
                slot_swap.apply(SlotEvent::Tunnel {
                    generation: 1,
                    target_ver: 2,
                    update: TunnelUpdate::Ready(v3_swap),
                }),
                ApplyResult::Applied
            ));
        })));
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let udp_dst = Address::Socket("100.64.0.2:53".parse().unwrap());
        let session = outbound
            .associate(&cx, &udp_dst)
            .await
            .expect("associate should retry and succeed on v3");
        v2.request_stop();
        let mut pkt1 = PacketBuf::from_slice(b"ping");
        poll_fn(|c| session.poll_send(c, &mut pkt1, &udp_dst))
            .await
            .expect("delivered UDP session must NOT be bound to replaced stack v2");
        v3.request_stop();
        let mut pkt2 = PacketBuf::from_slice(b"ping");
        let err = poll_fn(|c| session.poll_send(c, &mut pkt2, &udp_dst))
            .await
            .expect_err("delivered UDP session must break when new stack v3 stops");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        stop1.cancel();
        stop2.cancel();
        stop3.cancel();
        attempt.revoke();
        slot.finish_close(1);
    }

    /// §13.7 ⑤.11 (复审 5): A non-tailnet domain that resolves to an IP inside a frozen subnet
    /// MUST be refused with `AddrNotAvailable` (never dialed via `exit_node`).
    #[tokio::test]
    async fn domain_resolving_into_frozen_subnet_is_refused_even_with_exit_node_v5_11() {
        let tasks = Tasks::current(Default::default(), Default::default());
        let slot_a = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/v5-11"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let (a_attempt, _, _) = Attempt::new_for_unit(1, &tasks);
        let _ = slot_a.apply(SlotEvent::Start(StartRequest {
            attempt: a_attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let digest_a = r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"gw","addrs":["100.64.0.2"],"routes":["10.99.0.0/24"]}]}"#;
        let _ = slot_a.apply(SlotEvent::Netmap {
            generation: 1,
            json: digest_a,
            links: &[],
        });
        let frozen_a = slot_a.retire();

        // Slot B adopts A's subnet, has an exit_node configured in its own digest, and is Ready
        // on a different tailnet (without 10.99.0.0/24) while B is still Guarded & NeedsLogin
        // (or Sealed), OR directly Guarded with NeedsLogin + exit_node.
        let slot_b = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/v5-11"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let _ = slot_b.apply(SlotEvent::Adopt(frozen_a));
        let (b_attempt, node_tasks, _) = Attempt::new_for_unit(2, &tasks);
        assert!(
            b_attempt
                .node
                .launch(|| Ok(ManagedNode::Stub {
                    _guard: Box::new(()),
                    sent_packets: None,
                    dns: None,
                }))
                .is_ok()
        );
        let _ = slot_b.apply(SlotEvent::Start(StartRequest {
            attempt: b_attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let stop_b = CancellationToken::new();
        let tunnel_b = wire_tunnel_for_attempt(&slot_b, &b_attempt, &node_tasks, &stop_b);
        let _ = slot_b.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(tunnel_b),
        });
        // NeedsLogin digest with exit_node set (simulating exit_node present on Guarded/Refuse):
        let _ = slot_b.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"NeedsLogin","auth_url":"https://login.test","exit_node":"p"}"#,
            links: &[],
        });

        let outbound = TailscaleOutbound {
            slot: slot_b.clone(),
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let mut env: DialEnv = test_env();
        env.resolver = Arc::new(FixedResolver(LookupIps {
            v4: vec![IpAddr::from([10, 99, 0, 42])],
            v6: Vec::new(),
        }));
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let err = outbound
            .connect(&cx, &Address::Domain("app.public.test".into(), 80))
            .await
            .err()
            .expect("frozen subnet IP must be refused even when exit_node is set");
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);

        // Also test Sealed slot with empty snapshot:
        slot_b.fail_active_for_test(ExitReason::GoFailed("sealed".into()));
        assert!(slot_b.is_sealed_terminal());
        assert!(slot_b.has_subnets());
        let err_sealed = outbound
            .connect(&cx, &Address::Socket("10.99.0.42:80".parse().unwrap()))
            .await
            .err()
            .expect("sealed frozen subnet IP must be refused with AddrNotAvailable");
        assert_eq!(err_sealed.kind(), io::ErrorKind::AddrNotAvailable);

        stop_b.cancel();
        a_attempt.revoke();
        slot_a.finish_close(1);
    }

    struct SequenceResolver {
        calls: std::sync::atomic::AtomicUsize,
        answers: Vec<LookupIps>,
    }

    #[async_trait]
    impl HostResolver for SequenceResolver {
        async fn lookup(
            &self,
            _host: &str,
            _version: IpVersion,
            _initiator: Initiator,
        ) -> io::Result<LookupIps> {
            let idx = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self
                .answers
                .get(idx)
                .or_else(|| self.answers.last())
                .cloned()
                .unwrap_or_default())
        }
    }

    struct QueueRx {
        wake: Arc<Notify>,
        frames: Arc<Mutex<std::collections::VecDeque<Vec<u8>>>>,
    }

    impl DirectRx for QueueRx {
        fn open(&mut self) {}
        fn close(&mut self) {}
        fn drain_batches(&mut self, visit: &mut dyn FnMut(&[&[u8]])) {
            let batch: Vec<Vec<u8>> = lock(&self.frames).drain(..).collect();
            if !batch.is_empty() {
                let refs: Vec<&[u8]> = batch.iter().map(Vec::as_slice).collect();
                visit(&refs);
            }
        }
        fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            false
        }
        fn wake(&self) -> Arc<Notify> {
            self.wake.clone()
        }
    }

    fn ones_complement_checksum(words: &[u8]) -> u16 {
        let mut sum = 0u32;
        let (pairs, rem) = words.as_chunks::<2>();
        for &pair in pairs {
            sum += u32::from(u16::from_be_bytes(pair));
        }
        if let Some(&last) = rem.first() {
            sum += u32::from(u16::from_be_bytes([last, 0]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn craft_ipv4_tcp_syn_ack(pkt: &[u8]) -> Option<Vec<u8>> {
        if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
            return None;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        if pkt.len() < ihl + 20 {
            return None;
        }
        let tcp = &pkt[ihl..];
        if (tcp[13] & 0x12) != 0x02 {
            return None;
        }
        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let ack = seq.wrapping_add(1).to_be_bytes();
        let mut out = vec![0u8; 40];
        out[0] = 0x45;
        out[3] = 40;
        out[5] = 1;
        out[6] = 0x40;
        out[8] = 64;
        out[9] = 6;
        out[12..16].copy_from_slice(&pkt[16..20]);
        out[16..20].copy_from_slice(&pkt[12..16]);
        let ip_sum = ones_complement_checksum(&out[..20]).to_be_bytes();
        out[10..12].copy_from_slice(&ip_sum);

        out[20..22].copy_from_slice(&tcp[2..4]);
        out[22..24].copy_from_slice(&tcp[0..2]);
        out[24..28].copy_from_slice(&100u32.to_be_bytes());
        out[28..32].copy_from_slice(&ack);
        out[32] = 0x50;
        out[33] = 0x12; // SYN | ACK
        out[34] = 0xff;
        out[35] = 0xff;
        let mut pseudo = Vec::with_capacity(32);
        pseudo.extend_from_slice(&out[12..20]);
        pseudo.extend_from_slice(&[0, 6, 0, 20]);
        pseudo.extend_from_slice(&out[20..40]);
        let tcp_sum = ones_complement_checksum(&pseudo).to_be_bytes();
        out[36..38].copy_from_slice(&tcp_sum);
        Some(out)
    }

    fn wire_tunnel_with_rx(
        slot: &TailnetSlot,
        attempt: &Attempt,
        node_tasks: &Tasks,
        stop: &CancellationToken,
        rx: Box<dyn DirectRx>,
    ) -> Arc<Tunnel> {
        let bridge = outbound_test_bridge(slot, attempt, node_tasks);
        let (tunnel, _send, _send_done, _rx_return) = Tunnel::wire(
            bridge,
            attempt.node.clone(),
            rx,
            vec![IpAddr::from([100, 64, 0, 1])],
            node_tasks,
            stop,
        );
        tunnel
    }

    fn outbound_test_bridge(
        slot: &TailnetSlot,
        attempt: &Attempt,
        node_tasks: &Tasks,
    ) -> Arc<Bridge> {
        let (_, _, tracker) = Attempt::new_for_unit(998, node_tasks);
        let exit =
            AttemptExit::for_start(slot.clone(), attempt.clone(), node_tasks.clone(), tracker);
        let start = Start {
            name: Arc::from(TAILSCALE),
            config: "{}".into(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            slot: slot.clone(),
            attempt: attempt.clone(),
            exit: Arc::new(Mutex::new(Some(exit))),
            platform: test_platform(),
            version: IpVersion::Dual,
        };
        Bridge::new(start, node_tasks).0
    }

    /// §13.7 ⑤.8 (r16 #3): domain UDP `associate` resolves & filters ONCE, seeds the exact resolved
    /// IP (never calling resolver a second time), and Gate 3 re-judges that actual IP on same-gen
    /// view changes (refusing when the actual IP becomes Refuse).
    #[tokio::test]
    async fn domain_udp_resolves_once_and_gate3_refuses_actual_ip_on_same_gen_change_r16_3() {
        let tasks = Tasks::current(Default::default(), Default::default());
        let slot_a = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/r16-3-udp"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let (a_attempt, _, _) = Attempt::new_for_unit(1, &tasks);
        let _ = slot_a.apply(SlotEvent::Start(StartRequest {
            attempt: a_attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let _ = slot_a.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"gw","addrs":["100.64.0.9"],"routes":["10.99.0.0/24"]}]}"#,
            links: &[],
        });
        let frozen_a = slot_a.retire();

        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/r16-3-udp"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let _ = slot.apply(SlotEvent::Adopt(frozen_a));
        let (attempt, node_tasks, _tracker) = Attempt::new_for_unit(2, &tasks);
        let mock_state = Arc::new(crate::launch::tests::MockState::default());
        let sent_dsts: Arc<Mutex<Vec<[u8; 4]>>> = Arc::new(Mutex::new(Vec::new()));
        *lock(&mock_state.on_send) = Some(Box::new({
            let sent_dsts = sent_dsts.clone();
            move |pkt| {
                if pkt.len() >= 20 && (pkt[0] >> 4) == 4 && pkt[9] == 17 {
                    lock(&sent_dsts).push([pkt[16], pkt[17], pkt[18], pkt[19]]);
                }
            }
        }));
        assert!(
            attempt
                .node
                .launch(|| Ok(ManagedNode::Mock(crate::launch::tests::MockNode {
                    state: mock_state.clone(),
                    rx_taken: false,
                })))
                .is_ok()
        );
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"b","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"gw","addrs":["100.64.0.9"],"routes":["10.99.0.0/24"]}]}"#,
            links: &[],
        });
        let stop = CancellationToken::new();
        let tunnel = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop);
        let _ = slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(tunnel),
        });
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            platform: test_platform(),
            info: test_outbound_info(),
        };

        // (a) Resolver returns IP #1 (`10.99.0.11`) on call 1 and IP #2 (`10.99.0.22`) on call 2.
        //     `associate` MUST resolve ONCE and seed IP #1 (never calling resolver a second time).
        let seq_res = Arc::new(SequenceResolver {
            calls: std::sync::atomic::AtomicUsize::new(0),
            answers: vec![
                LookupIps {
                    v4: vec![IpAddr::from([10, 99, 0, 11])],
                    v6: Vec::new(),
                },
                LookupIps {
                    v4: vec![IpAddr::from([10, 99, 0, 22])],
                    v6: Vec::new(),
                },
            ],
        });
        let mut env = test_env();
        env.resolver = seq_res.clone();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let hint = Address::Domain("svc.public.test".into(), 5353);
        let session = outbound
            .associate(&cx, &hint)
            .await
            .expect("domain UDP associate must succeed on first resolved IP");
        assert_eq!(
            seq_res.calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "associate must resolve and filter domain ONCE without re-resolving in seed"
        );
        let mut pkt = PacketBuf::from_slice(b"hello");
        poll_fn(|c| session.poll_send(c, &mut pkt, &hint))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&sent_dsts).is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(lock(&sent_dsts)[0], [10, 99, 0, 11]);
        drop(session);

        // (b) Same-gen netmap revision before Gate 3 drops subnet `10.99.0.0/24` (Dial -> NotMine
        //     with no exit node) -> Gate 3 MUST reject the resolved concrete IP `10.99.0.11`.
        let slot_g = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/r16-3-udp-g"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let _ = slot_g.apply(SlotEvent::Adopt(slot.retire()));
        let (attempt_g, node_tasks_g, _tracker_g) = Attempt::new_for_unit(3, &tasks);
        assert!(
            attempt_g
                .node
                .launch(|| Ok(ManagedNode::Stub {
                    _guard: Box::new(()),
                    sent_packets: None,
                    dns: None,
                }))
                .is_ok()
        );
        let _ = slot_g.apply(SlotEvent::Start(StartRequest {
            attempt: attempt_g.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        // Running digest claims `10.99.0.0/24`, Ready tunnel NOT yet confirmed until both arrive:
        let stop_g = CancellationToken::new();
        let tunnel_g = wire_tunnel_for_attempt(&slot_g, &attempt_g, &node_tasks_g, &stop_g);
        let _ = slot_g.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(tunnel_g),
        });
        let _ = slot_g.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"g","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"gw","addrs":["100.64.0.9"],"routes":["10.99.0.0/24"]}]}"#,
            links: &[],
        });
        let frozen_g = slot_g.retire();
        let slot_refuse = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/r16-3-udp-refuse"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let _ = slot_refuse.apply(SlotEvent::Adopt(frozen_g));
        let (attempt_r, node_tasks_r, _tracker_r) = Attempt::new_for_unit(4, &tasks);
        assert!(
            attempt_r
                .node
                .launch(|| Ok(ManagedNode::Stub {
                    _guard: Box::new(()),
                    sent_packets: None,
                    dns: None,
                }))
                .is_ok()
        );
        let _ = slot_refuse.apply(SlotEvent::Start(StartRequest {
            attempt: attempt_r.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let stop_r = CancellationToken::new();
        let tunnel_r = wire_tunnel_for_attempt(&slot_refuse, &attempt_r, &node_tasks_r, &stop_r);
        // Publish Running digest with subnet `10.99.0.0/24` and Ready tunnel, then drop the
        // subnet right before Gate 3 so `10.99.0.11` transitions from Dial to NotMine.
        let _ = slot_refuse.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(tunnel_r),
        });
        let _ = slot_refuse.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"r","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"gw","addrs":["100.64.0.9"],"routes":["10.99.0.0/24"]}]}"#,
            links: &[],
        });
        let slot_flip = slot_refuse.clone();
        slot_refuse.set_before_outbound_publish(Some(Box::new(move || {
            // Same-gen netmap drops the subnet -> `10.99.0.11` is now NotMine (no exit_node) -> Abort!
            let _ = slot_flip.apply(SlotEvent::Netmap {
                generation: 1,
                json: r#"{"state":"Running","self":{"id":"r","addrs":["100.64.0.1"]},"peers":[]}"#,
                links: &[],
            });
        })));
        let seq_res2 = Arc::new(SequenceResolver {
            calls: std::sync::atomic::AtomicUsize::new(0),
            answers: vec![LookupIps {
                v4: vec![IpAddr::from([10, 99, 0, 11])],
                v6: Vec::new(),
            }],
        });
        let mut env2 = test_env();
        env2.resolver = seq_res2.clone();
        let cx2 = DialCx::new(&env2, Initiator::Direct, None);
        let outbound_r = TailscaleOutbound {
            slot: slot_refuse.clone(),
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let err =
            outbound_r.associate(&cx2, &hint).await.err().expect(
                "Gate 3 must reject domain UDP session when actual resolved IP is withdrawn",
            );
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
        assert_eq!(seq_res2.calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        stop.cancel();
        stop_g.cancel();
        stop_r.cancel();
        attempt.revoke();
        attempt_g.revoke();
        attempt_r.revoke();
        slot_refuse.finish_close(4);
    }

    /// §13.7 ⑤.8 (r16 #3): TCP multi-IP uses the winning IP's own `AddrAdmission` (not batch
    /// `any_via_exit`), AND a real TCP 3-way handshake over userspace `NetStack` v1 followed by
    /// same-gen stack swap `v1 -> v2` before Gate 3 drops the v1 stream and re-handshakes on v2.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tcp_winning_ip_uses_own_admission_and_handshake_stack_swap_retries_on_new_stack_r16_3()
    {
        let tasks = Tasks::current(Default::default(), Default::default());
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/r16-3-tcp"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let (attempt, node_tasks, _tracker) = Attempt::new_for_unit(1, &tasks);

        let frames_v1 = Arc::new(Mutex::new(std::collections::VecDeque::new()));
        let wake_v1 = Arc::new(Notify::new());
        let frames_v2 = Arc::new(Mutex::new(std::collections::VecDeque::new()));
        let wake_v2 = Arc::new(Notify::new());
        let active_rx_target = Arc::new(std::sync::atomic::AtomicUsize::new(1));
        let syns_v1 = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let syns_v2 = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let mock_state = Arc::new(crate::launch::tests::MockState::default());
        *lock(&mock_state.on_send) = Some(Box::new({
            let frames_v1 = frames_v1.clone();
            let wake_v1 = wake_v1.clone();
            let frames_v2 = frames_v2.clone();
            let wake_v2 = wake_v2.clone();
            let active_rx_target = active_rx_target.clone();
            let syns_v1 = syns_v1.clone();
            let syns_v2 = syns_v2.clone();
            move |pkt| {
                if let Some(reply) = craft_ipv4_tcp_syn_ack(pkt) {
                    if active_rx_target.load(std::sync::atomic::Ordering::SeqCst) == 1 {
                        syns_v1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        lock(&frames_v1).push_back(reply);
                        wake_v1.notify_one();
                    } else {
                        syns_v2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        lock(&frames_v2).push_back(reply);
                        wake_v2.notify_one();
                    }
                }
            }
        }));
        assert!(
            attempt
                .node
                .launch(|| Ok(ManagedNode::Mock(crate::launch::tests::MockNode {
                    state: mock_state.clone(),
                    rx_taken: false,
                })))
                .is_ok()
        );
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        // Peer `100.64.0.9` + exit_node configured -> multi-IP batch has [Mesh, ExitNode].
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"p","name":"peer","addrs":["100.64.0.9"]},{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#,
            links: &[],
        });
        let stop1 = CancellationToken::new();
        let stop2 = CancellationToken::new();
        let v1 = wire_tunnel_with_rx(
            &slot,
            &attempt,
            &node_tasks,
            &stop1,
            Box::new(QueueRx {
                wake: wake_v1,
                frames: frames_v1,
            }),
        );
        let v2 = wire_tunnel_with_rx(
            &slot,
            &attempt,
            &node_tasks,
            &stop2,
            Box::new(QueueRx {
                wake: wake_v2,
                frames: frames_v2,
            }),
        );
        let _ = slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(v1.clone()),
        });

        // (a) Multi-IP domain `[100.64.0.9 (Mesh), 203.0.113.9 (ExitNode)]`: winning IP `100.64.0.9`
        //     was admitted as `AddrAdmission::Mesh`, NOT `ExitNode`. When same-gen view drops
        //     `100.64.0.9` while keeping `exit_node`, Gate 3 MUST reject `100.64.0.9`!
        let mut claims = DialClaims::Unclaimed;
        let (_view, filtered) = filter_ips_with_judge(
            &slot,
            &LookupIps {
                v4: vec![
                    IpAddr::from([100, 64, 0, 9]),
                    IpAddr::from([203, 0, 113, 9]),
                ],
                v6: Vec::new(),
            },
            &Address::Domain("multi.test".into(), 80),
            Instant::now() + Duration::from_secs(2),
            &mut claims,
        )
        .await
        .unwrap();
        assert_eq!(
            filtered
                .admission_of(IpAddr::from([100, 64, 0, 9]))
                .unwrap(),
            AddrAdmission::Mesh
        );
        assert_eq!(
            filtered
                .admission_of(IpAddr::from([203, 0, 113, 9]))
                .unwrap(),
            AddrAdmission::ExitNode
        );

        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let mut env_drop = test_env();
        env_drop.resolver = Arc::new(FixedResolver(LookupIps {
            v4: vec![
                IpAddr::from([100, 64, 0, 9]),
                IpAddr::from([203, 0, 113, 9]),
            ],
            v6: Vec::new(),
        }));
        let slot_drop = slot.clone();
        slot.set_before_outbound_publish(Some(Box::new(move || {
            let _ = slot_drop.apply(SlotEvent::Netmap {
                generation: 1,
                json: r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#,
                links: &[],
            });
        })));
        let dial_drop = DialCx::new(&env_drop, Initiator::Direct, None);
        let err = outbound
            .connect(&dial_drop, &Address::Domain("multi.test".into(), 80))
            .await
            .err()
            .expect("winning Mesh IP withdrawn before Gate 3 must NOT pass via batch exit_node");
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);

        // (b) Restore peer `100.64.0.9`, complete REAL TCP 3-way handshake on `v1`, swap Ready
        //     tunnel `v1 -> v2` right before Gate 3 -> Gate 3 drops v1 stream, retries real TCP
        //     handshake on `v2`, and delivers stream bound to `v2`!
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"peer","addrs":["100.64.0.9"]}]}"#,
            links: &[],
        });
        let slot_swap = slot.clone();
        let v2_swap = v2.clone();
        let rx_switch = active_rx_target.clone();
        slot.set_before_outbound_publish(Some(Box::new(move || {
            rx_switch.store(2, std::sync::atomic::Ordering::SeqCst);
            assert!(matches!(
                slot_swap.apply(SlotEvent::Tunnel {
                    generation: 1,
                    target_ver: 1,
                    update: TunnelUpdate::Cleared,
                }),
                ApplyResult::Applied
            ));
            assert!(matches!(
                slot_swap.apply(SlotEvent::Tunnel {
                    generation: 1,
                    target_ver: 1,
                    update: TunnelUpdate::Ready(v2_swap),
                }),
                ApplyResult::Applied
            ));
        })));
        let env_tcp = test_env();
        let dial_tcp = DialCx::new(&env_tcp, Initiator::Direct, None);
        let mut stream = outbound
            .connect(
                &dial_tcp,
                &Address::Socket("100.64.0.9:80".parse().unwrap()),
            )
            .await
            .expect("TCP connect must retry real handshake on v2 after Gate 3 rejects v1");
        assert!(
            syns_v1.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "first TCP handshake must have occurred on v1"
        );
        assert!(
            syns_v2.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "retried TCP handshake must have occurred on v2"
        );
        // Stopping replaced stack v1 does not break the delivered stream on v2.
        v1.request_stop();
        use tokio::io::AsyncWriteExt;
        stream
            .write_all(b"ok")
            .await
            .expect("delivered TCP stream must survive stopping replaced stack v1");
        v2.request_stop();
        drop(stream);

        stop1.cancel();
        stop2.cancel();
        attempt.revoke();
        slot.finish_close(1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tcp_stack_retry_keeps_a_withdrawn_name_off_profile_dns() {
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use concord_tsnet::Host;
        use hickory_proto::op::Message;
        use hickory_proto::rr::{RData, Record, RecordType, rdata::A};

        let tasks = Tasks::current(Default::default(), Default::default());
        let slot = TailnetSlot::new_for_unit(Tailnet::ephemeral());
        let (attempt, node_tasks, _) = Attempt::new_for_unit(1, &tasks);
        let bridge = outbound_test_bridge(&slot, &attempt, &node_tasks);
        let state = Arc::new(crate::launch::tests::MockState::default());
        let host = "private.mesh.test";
        let peer = Ipv4Addr::new(100, 64, 0, 9);

        let dns_queries = Arc::new(AtomicUsize::new(0));
        let queries = dns_queries.clone();
        let reply_bridge = Arc::downgrade(&bridge);
        *lock(&state.on_dns) = Some(Box::new(move |id, wire| {
            let query = Message::from_vec(wire).unwrap();
            let question = query.queries.first().unwrap();
            assert_eq!(question.name.to_utf8(), "private.mesh.test.");
            let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
            reply.add_query(question.clone());
            if question.query_type() == RecordType::A {
                reply.add_answer(Record::from_rdata(
                    question.name.clone(),
                    60,
                    RData::A(A(peer)),
                ));
            }
            queries.fetch_add(1, Ordering::SeqCst);
            reply_bridge
                .upgrade()
                .unwrap()
                .dns_answer(id, Ok(&reply.to_vec().unwrap()));
            true
        }));

        let syns = Arc::new(AtomicUsize::new(0));
        let tcp_syns = syns.clone();
        let rx = QueueRx {
            frames: Arc::default(),
            wake: Arc::default(),
        };
        let (frames, wake) = (rx.frames.clone(), rx.wake.clone());
        *lock(&state.on_send) = Some(Box::new(move |packet| {
            if let Some(reply) = craft_ipv4_tcp_syn_ack(packet) {
                tcp_syns.fetch_add(1, Ordering::SeqCst);
                lock(&frames).push_back(reply);
                wake.notify_one();
            }
        }));
        attempt
            .node
            .launch(|| {
                Ok(ManagedNode::Mock(crate::launch::tests::MockNode {
                    state,
                    rx_taken: false,
                }))
            })
            .unwrap();
        assert!(matches!(
            slot.apply(SlotEvent::Start(StartRequest {
                attempt: attempt.clone(),
                gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
                lease: StartLease::Current,
            })),
            ApplyResult::Started { generation: 1 }
        ));
        assert!(matches!(slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"peer","addrs":["100.64.0.9"]}],"dns":{"forward":["mesh.test"]}}"#,
            links: &[],
        }), ApplyResult::Applied));
        let stop1 = CancellationToken::new();
        let stop2 = CancellationToken::new();
        let (v1, _send, _sent, _returned) = Tunnel::wire(
            bridge,
            attempt.node.clone(),
            Box::new(rx),
            vec![Ipv4Addr::new(100, 64, 0, 1).into()],
            &node_tasks,
            &stop1,
        );
        assert!(matches!(
            slot.apply(SlotEvent::Tunnel {
                generation: 1,
                target_ver: 0,
                update: TunnelUpdate::Ready(v1),
            }),
            ApplyResult::Applied
        ));
        let v2 = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop2);
        let v2_id = v2.stack_id();
        let slot_swap = slot.clone();
        slot.set_before_outbound_publish(Some(Box::new(move || {
            assert!(matches!(slot_swap.apply(SlotEvent::Netmap {
                generation: 1,
                json: r#"{"state":"Running","self":{"id":"s","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"peer","addrs":["100.64.0.9"]}]}"#,
                links: &[],
            }), ApplyResult::Applied));
            for update in [TunnelUpdate::Cleared, TunnelUpdate::Ready(v2)] {
                assert!(matches!(slot_swap.apply(SlotEvent::Tunnel {
                    generation: 1, target_ver: 1, update,
                }), ApplyResult::Applied));
            }
            let view = slot_swap.view();
            assert!(view.judge_name(host).held().is_none());
            assert!(matches!(view.judge_addr(peer.into()), AddrVerdict::Dial(_)));
        })));

        let resolver = Arc::new(SequenceResolver {
            calls: AtomicUsize::new(0),
            answers: vec![],
        });
        let mut env = test_env();
        env.resolver = resolver.clone();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let dst = Address::Domain(host.into(), 80);
        let dial = outbound.connect(&cx, &dst);
        let result = tokio::time::timeout(Duration::from_secs(3), dial)
            .await
            .unwrap();

        assert_eq!(
            dns_queries.load(Ordering::SeqCst),
            2,
            "the A and AAAA queries reached mesh"
        );
        assert!(
            syns.load(Ordering::SeqCst) > 0,
            "the first stack accepted a real TCP handshake"
        );
        assert_eq!(
            slot.view().ready_stack_id,
            Some(v2_id),
            "Gate 3 swapped the stack"
        );
        assert_eq!(
            resolver.calls.load(Ordering::SeqCst),
            0,
            "profile resolver called for the mesh-owned TCP retry"
        );
        let err = result
            .err()
            .expect("the retry must fail after mesh withdraws the name");
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);

        stop1.cancel();
        stop2.cancel();
        attempt.revoke();
        slot.finish_close(1);
    }

    /// r17 Item 1 (§13.7 ⑤.8): UDP associate resolves domain ONCE before Gate 3; if Gate 3
    /// retries due to a same-gen stack swap (`v1 -> v2`), it re-judges the SAME concrete IP `X`
    /// without re-invoking the resolver (so answer `Y` is never observed and query count stays 1).
    #[tokio::test]
    async fn domain_udp_gate3_stack_swap_retries_same_resolved_ip_without_reresolving_r17_1() {
        let tracked = crate::testing::Tracked::new();
        let tasks = tracked.tasks.clone();
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/r17-1-udp-swap"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let sent_v1: Arc<std::sync::Mutex<Vec<[u8; 4]>>> = Arc::default();
        let sent_v2: Arc<std::sync::Mutex<Vec<[u8; 4]>>> = Arc::default();
        let (attempt, node_tasks, _tracker) = Attempt::new_for_unit(1, &tasks);
        let state_v1 = Arc::new(crate::launch::tests::MockState::default());
        {
            let sent = sent_v1.clone();
            *lock(&state_v1.on_send) = Some(Box::new(move |pkt| {
                if pkt.len() >= 20 && (pkt[0] >> 4) == 4 && pkt[9] == 17 {
                    lock(&sent).push([pkt[16], pkt[17], pkt[18], pkt[19]]);
                }
            }));
        }
        assert!(
            attempt
                .node
                .launch(|| Ok(ManagedNode::Mock(crate::launch::tests::MockNode {
                    state: state_v1.clone(),
                    rx_taken: false,
                })))
                .is_ok()
        );
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let stop1 = CancellationToken::new();
        let v1 = wire_tunnel_for_attempt(&slot, &attempt, &node_tasks, &stop1);
        let stop2 = CancellationToken::new();
        let state_v2 = Arc::new(crate::launch::tests::MockState::default());
        {
            let sent = sent_v2.clone();
            *lock(&state_v2.on_send) = Some(Box::new(move |pkt| {
                if pkt.len() >= 20 && (pkt[0] >> 4) == 4 && pkt[9] == 17 {
                    lock(&sent).push([pkt[16], pkt[17], pkt[18], pkt[19]]);
                }
            }));
        }
        let node_v2 = crate::attempt::NodeSlot::new_for_test(ManagedNode::Mock(
            crate::launch::tests::MockNode {
                state: state_v2,
                rx_taken: false,
            },
        ));
        let (bridge2, _desired2) = Bridge::new(
            Start {
                name: Arc::from("ts"),
                config: String::new(),
                gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
                slot: slot.clone(),
                attempt: attempt.clone(),
                exit: Arc::new(std::sync::Mutex::new(None)),
                platform: test_platform(),
                version: IpVersion::Dual,
            },
            &node_tasks,
        );
        let (v2, _send2, _send_done2, _rx_ret2) = Tunnel::wire(
            bridge2.clone(),
            node_v2.clone(),
            Box::new(IdleRx(bridge2.readable_wake())),
            vec![IpAddr::from([100, 64, 0, 1])],
            &node_tasks,
            &stop2,
        );
        let _ = slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(v1.clone()),
        });
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"peers":[{"id":"p","name":"gw","addrs":["100.64.0.9"],"routes":["10.99.0.0/24"]}]}"#,
            links: &[],
        });
        node_v2.set_rev(slot.view().rev + 2);

        let slot_swap = slot.clone();
        let v2_swap = v2.clone();
        let node_v2_swap = node_v2.clone();
        slot.set_before_outbound_publish(Some(Box::new(move || {
            let _ = slot_swap.apply(SlotEvent::Tunnel {
                generation: 1,
                target_ver: 1,
                update: TunnelUpdate::Cleared,
            });
            let _ = slot_swap.apply(SlotEvent::Tunnel {
                generation: 1,
                target_ver: 1,
                update: TunnelUpdate::Ready(v2_swap),
            });
            node_v2_swap.set_rev(slot_swap.view().rev);
        })));

        let seq_res = Arc::new(SequenceResolver {
            calls: std::sync::atomic::AtomicUsize::new(0),
            answers: vec![
                LookupIps {
                    v4: vec![IpAddr::from([10, 99, 0, 11])],
                    v6: Vec::new(),
                },
                LookupIps {
                    v4: vec![IpAddr::from([10, 99, 0, 22])],
                    v6: Vec::new(),
                },
            ],
        });
        let mut env = test_env();
        env.resolver = seq_res.clone();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let hint = Address::Domain("svc.example".into(), 5353);
        let session = outbound
            .associate(&cx, &hint)
            .await
            .expect("UDP associate must retry on v2 using the same resolved IP X");
        assert_eq!(
            seq_res.calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "Gate 3 stack-swap retry must NOT re-resolve the domain"
        );
        let mut pkt = concord_common::PacketBuf::from_slice(b"ping-x");
        poll_fn(|c| session.poll_send(c, &mut pkt, &hint))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&sent_v2).is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("UDP packet must be sent on swapped stack v2");
        assert!(
            lock(&sent_v1).is_empty(),
            "old stack v1 must not receive packet after swap"
        );
        assert_eq!(
            lock(&sent_v2)[0],
            [10, 99, 0, 11],
            "swapped stack v2 must send to original resolved IP X, not Y"
        );

        drop(session);
        v1.request_stop();
        v2.request_stop();
        stop1.cancel();
        stop2.cancel();
        attempt.revoke();
        slot.finish_close(1);
    }

    /// r17 Item 2 (§13.7 ⑤.8): IPv4-mapped IPv6 (`::ffff:203.0.113.9`) admitted via exit node is
    /// unmapped during filtering so dialer and admission table agree on canonical IPv4; same-gen
    /// netmap revision keeping the exit node before Gate 3 commits cleanly, and missing entries in
    /// `FilteredIps::admission_of` return an error rather than defaulting to `Mesh`.
    #[tokio::test]
    async fn tcp_mapped_aaaa_exit_node_preserves_admission_across_same_gen_rev_r17_2() {
        assert!(
            FilteredIps::default()
                .admission_of(IpAddr::from([203, 0, 113, 9]))
                .is_err(),
            "admission_of must return Err when dialed IP is missing from admitted candidates"
        );

        let tracked = crate::testing::Tracked::new();
        let tasks = tracked.tasks.clone();
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/r17-2-mapped-aaaa"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let (attempt, node_tasks, _tracker) = Attempt::new_for_unit(1, &tasks);
        let frames_v1: Arc<std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>> = Arc::default();
        let wake_v1 = Arc::new(Notify::new());
        let syns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mock_state = Arc::new(crate::launch::tests::MockState::default());
        *lock(&mock_state.on_send) = Some(Box::new({
            let frames_v1 = frames_v1.clone();
            let wake_v1 = wake_v1.clone();
            let syns = syns.clone();
            move |pkt| {
                if let Some(reply) = craft_ipv4_tcp_syn_ack(pkt) {
                    syns.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    lock(&frames_v1).push_back(reply);
                    wake_v1.notify_one();
                }
            }
        }));
        assert!(
            attempt
                .node
                .launch(|| Ok(ManagedNode::Mock(crate::launch::tests::MockNode {
                    state: mock_state.clone(),
                    rx_taken: false,
                })))
                .is_ok()
        );
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let stop = CancellationToken::new();
        let v1 = wire_tunnel_with_rx(
            &slot,
            &attempt,
            &node_tasks,
            &stop,
            Box::new(QueueRx {
                wake: wake_v1,
                frames: frames_v1,
            }),
        );
        let _ = slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(v1.clone()),
        });
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"p","name":"peer","addrs":["100.64.0.9"]},{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#,
            links: &[],
        });

        let slot_rev = slot.clone();
        slot.set_before_outbound_publish(Some(Box::new(move || {
            // Same-gen revision keeping `exit_node` advances `rev` so Gate 3 re-judges `target.ip`
            // with `target.admission`.
            let _ = slot_rev.apply(SlotEvent::Netmap {
                generation: 1,
                json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"p","name":"peer","addrs":["100.64.0.9"]},{"id":"q","name":"peer2","addrs":["100.64.0.10"]},{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#,
                links: &[],
            });
        })));

        let mapped_v6: IpAddr = "::ffff:203.0.113.9".parse().unwrap();
        let res = Arc::new(SequenceResolver {
            calls: std::sync::atomic::AtomicUsize::new(0),
            answers: vec![LookupIps {
                v4: Vec::new(),
                v6: vec![mapped_v6],
            }],
        });
        let mut env = test_env();
        env.resolver = res;
        let reached = std::sync::OnceLock::new();
        let mut cx = DialCx::new(&env, Initiator::Direct, None);
        cx.reached = Some(&reached);
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let stream = outbound
            .connect(&cx, &Address::Domain("mapped.example".into(), 80))
            .await
            .expect("mapped AAAA admitted via exit node must commit across same-gen rev");
        assert_eq!(reached.get(), Some(&IpAddr::from([203, 0, 113, 9])));
        assert!(
            syns.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "real TCP handshake must have occurred on stack v1"
        );

        drop(stream);
        v1.request_stop();
        stop.cancel();
        attempt.revoke();
        slot.finish_close(1);
    }

    /// r18 Item 1 (§13.7 ⑤.8): UDP initially admitted via exit node retains its original
    /// `ExitNode` permission through Gate 3 even if a swapped stack temporarily claims X as `Mesh`
    /// and a subsequent same-stack revision withdraws that claim while the exit node remains.
    #[tokio::test]
    async fn domain_udp_exit_node_survives_stack_swap_and_claim_withdrawal_r18_1() {
        use std::future::poll_fn;
        let tracked = crate::testing::Tracked::new();
        let tasks = tracked.tasks.clone();
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/r18-1-udp-exit-retry"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let (attempt, node_tasks, _tracker) = Attempt::new_for_unit(1, &tasks);
        let sent_v1: Arc<std::sync::Mutex<Vec<[u8; 4]>>> = Arc::default();
        let sent_v2: Arc<std::sync::Mutex<Vec<[u8; 4]>>> = Arc::default();
        let state_v1 = Arc::new(crate::launch::tests::MockState::default());
        {
            let sent = sent_v1.clone();
            *lock(&state_v1.on_send) = Some(Box::new(move |pkt| {
                if pkt.len() >= 20 && (pkt[0] >> 4) == 4 && pkt[9] == 17 {
                    lock(&sent).push([pkt[16], pkt[17], pkt[18], pkt[19]]);
                }
            }));
        }
        assert!(
            attempt
                .node
                .launch(|| Ok(ManagedNode::Mock(crate::launch::tests::MockNode {
                    state: state_v1,
                    rx_taken: false,
                })))
                .is_ok()
        );
        let state_v2 = Arc::new(crate::launch::tests::MockState::default());
        {
            let sent = sent_v2.clone();
            *lock(&state_v2.on_send) = Some(Box::new(move |pkt| {
                if pkt.len() >= 20 && (pkt[0] >> 4) == 4 && pkt[9] == 17 {
                    lock(&sent).push([pkt[16], pkt[17], pkt[18], pkt[19]]);
                }
            }));
        }
        let node_v2 = crate::attempt::NodeSlot::new_for_test(ManagedNode::Mock(
            crate::launch::tests::MockNode {
                state: state_v2,
                rx_taken: false,
            },
        ));
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let stop1 = CancellationToken::new();
        let stop2 = CancellationToken::new();
        let v1 = wire_tunnel_with_rx(
            &slot,
            &attempt,
            &node_tasks,
            &stop1,
            Box::new(IdleRx(Arc::new(Notify::new()))),
        );
        let (bridge2, _) = crate::tunnel::Bridge::new(
            crate::tunnel::Start {
                name: "ts-v2".into(),
                config: String::new(),
                gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
                slot: slot.clone(),
                attempt: attempt.clone(),
                exit: Arc::new(std::sync::Mutex::new(None)),
                platform: test_platform(),
                version: IpVersion::Dual,
            },
            &node_tasks,
        );
        let (v2, _send2, _send_done2, _rx_ret2) = Tunnel::wire(
            bridge2.clone(),
            node_v2.clone(),
            Box::new(IdleRx(bridge2.readable_wake())),
            vec![IpAddr::from([100, 64, 0, 1])],
            &node_tasks,
            &stop2,
        );
        let _ = slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(v1.clone()),
        });
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#,
            links: &[],
        });

        let slot_swap = slot.clone();
        let v2_swap = v2.clone();
        let node_v2_swap = node_v2.clone();
        slot.set_before_outbound_publish(Some(Box::new(move || {
            let _ = slot_swap.apply(SlotEvent::Tunnel {
                generation: 1,
                target_ver: 1,
                update: TunnelUpdate::Cleared,
            });
            let _ = slot_swap.apply(SlotEvent::Tunnel {
                generation: 1,
                target_ver: 1,
                update: TunnelUpdate::Ready(v2_swap),
            });
            // Stack 2 temporarily claims 10.99.0.0/24 while keeping exit1.
            let _ = slot_swap.apply(SlotEvent::Netmap {
                generation: 1,
                json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"p","name":"gw","addrs":["100.64.0.9"],"routes":["10.99.0.0/24"]},{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#,
                links: &[],
            });
            node_v2_swap.set_rev(slot_swap.view().rev);

            // Before Gate 3 on stack 2, withdraw 10.99.0.0/24 while keeping exit1.
            let slot_withdraw = slot_swap.clone();
            let node_v2_withdraw = node_v2_swap.clone();
            slot_swap.set_before_outbound_publish(Some(Box::new(move || {
                let _ = slot_withdraw.apply(SlotEvent::Netmap {
                    generation: 1,
                    json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#,
                    links: &[],
                });
                node_v2_withdraw.set_rev(slot_withdraw.view().rev);
            })));
        })));

        let seq_res = Arc::new(SequenceResolver {
            calls: std::sync::atomic::AtomicUsize::new(0),
            answers: vec![
                LookupIps {
                    v4: vec![IpAddr::from([10, 99, 0, 11])],
                    v6: Vec::new(),
                },
                LookupIps {
                    v4: vec![IpAddr::from([10, 99, 0, 22])],
                    v6: Vec::new(),
                },
            ],
        });
        let mut env = test_env();
        env.resolver = seq_res.clone();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let hint = Address::Domain("svc.example".into(), 5353);
        let session = outbound
            .associate(&cx, &hint)
            .await
            .expect("initial ExitNode admission must survive stack swap + claim withdrawal");
        assert_eq!(
            seq_res.calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "stack-swap retry must not re-resolve the domain"
        );
        let mut pkt = concord_common::PacketBuf::from_slice(b"ping-exit");
        poll_fn(|c| session.poll_send(c, &mut pkt, &hint))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while lock(&sent_v2).is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("UDP packet must be sent on swapped stack v2");
        assert!(lock(&sent_v1).is_empty());
        assert_eq!(lock(&sent_v2)[0], [10, 99, 0, 11]);

        drop(session);
        v1.request_stop();
        v2.request_stop();
        stop1.cancel();
        stop2.cancel();
        attempt.revoke();
        slot.finish_close(1);
    }

    /// r18 Item 2: Bare `Address::Socket([::ffff:a.b.c.d]:p)` is normalized once at TCP entry so
    /// admission, `open_tcp`, and Gate 3 all see the same IPv4 `SocketAddr`, while native IPv6
    /// preserves port, flowinfo, and scope_id.
    #[tokio::test]
    async fn tcp_bare_mapped_socket_normalizes_once_for_admit_dial_and_gate3_r18_2() {
        let mapped = SocketAddr::V6(std::net::SocketAddrV6::new(
            std::net::Ipv4Addr::new(203, 0, 113, 9).to_ipv6_mapped(),
            443,
            0,
            0,
        ));
        assert_eq!(
            unmap_socket_addr(mapped),
            SocketAddr::new(IpAddr::from([203, 0, 113, 9]), 443)
        );
        let native_v6 = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            8443,
            12,
            7,
        ));
        assert_eq!(unmap_socket_addr(native_v6), native_v6);

        let tracked = crate::testing::Tracked::new();
        let tasks = tracked.tasks.clone();
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::from("/tmp/r18-2-bare-mapped-socket"),
            DirReceipts::default(),
            tasks.clone(),
        );
        let (attempt, node_tasks, _tracker) = Attempt::new_for_unit(1, &tasks);
        let frames_v1: Arc<std::sync::Mutex<std::collections::VecDeque<Vec<u8>>>> = Arc::default();
        let wake_v1 = Arc::new(Notify::new());
        let syns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mock_state = Arc::new(crate::launch::tests::MockState::default());
        *lock(&mock_state.on_send) = Some(Box::new({
            let frames_v1 = frames_v1.clone();
            let wake_v1 = wake_v1.clone();
            let syns = syns.clone();
            move |pkt| {
                if let Some(reply) = craft_ipv4_tcp_syn_ack(pkt) {
                    syns.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    lock(&frames_v1).push_back(reply);
                    wake_v1.notify_one();
                }
            }
        }));
        assert!(
            attempt
                .node
                .launch(|| Ok(ManagedNode::Mock(crate::launch::tests::MockNode {
                    state: mock_state.clone(),
                    rx_taken: false,
                })))
                .is_ok()
        );
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: GenerationEnv::new(test_env(), SockOpts::default()),
            lease: StartLease::Current,
        }));
        let stop = CancellationToken::new();
        let v1 = wire_tunnel_with_rx(
            &slot,
            &attempt,
            &node_tasks,
            &stop,
            Box::new(QueueRx {
                wake: wake_v1,
                frames: frames_v1,
            }),
        );
        let _ = slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver: 0,
            update: TunnelUpdate::Ready(v1.clone()),
        });
        let _ = slot.apply(SlotEvent::Netmap {
            generation: 1,
            json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#,
            links: &[],
        });

        let slot_rev = slot.clone();
        slot.set_before_outbound_publish(Some(Box::new(move || {
            let _ = slot_rev.apply(SlotEvent::Netmap {
                generation: 1,
                json: r#"{"state":"Running","self":{"id":"a","addrs":["100.64.0.1"]},"exit_node":"exit1","peers":[{"id":"p","name":"peer","addrs":["100.64.0.9"]},{"id":"exit1","name":"exit","addrs":["100.64.0.50"]}]}"#,
                links: &[],
            });
        })));

        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let outbound = TailscaleOutbound {
            slot: slot.clone(),
            platform: test_platform(),
            info: test_outbound_info(),
        };
        let stream = outbound
            .connect(&cx, &Address::Socket(mapped))
            .await
            .expect("bare mapped SocketAddr must dial canonical IPv4 and commit");
        assert!(
            syns.load(std::sync::atomic::Ordering::SeqCst) >= 1,
            "normalized IPv4 SYN must have reached the IPv4-only stack"
        );

        drop(stream);
        v1.request_stop();
        stop.cancel();
        attempt.revoke();
        slot.finish_close(1);
    }
}
