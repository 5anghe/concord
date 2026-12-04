use std::future::Future;
use std::sync::Barrier;

use async_trait::async_trait;
use concord_common::mesh::{MeshClaims, NameClaim, TAILSCALE};
use concord_common::scripts::ScriptSlot;
use concord_common::{
    BoxStream, DialCx, DialEnv, FlowHandler, IpVersion, OutboundInfo, OutboundKind, SockOpts,
    Tasks, TunnelMode, UdpAssoc,
};
use concord_group::{
    BuildFailure, Built, Builtin, FetchError, FetchErrorKind, FetchHead, FetchRequest, Fetcher,
    GroupDeps, NoDefaults, NodeFactory, Outbounds, RouteMoved, SelectionStore,
};
use concord_platform::{HomeDir, NativePlatform, Platform};
use concord_rules::geo::GeoStore;
use concord_rules::{CompileEnv, RouteProgram, RuleSetStore};
use tokio::io::AsyncWrite;

use super::assoc::{AssocFlowSlot, TunnelAssoc};
use super::nat::{
    BoundFlow, FlowInit, FlowSlot, FlowTarget, PlainFlow, bind_flow_to_session, connect_and_flush,
    establish, finish_sniffing, flush_bound,
};
use super::recv::answered_flow;
use super::session::{AssociateError, Keyed, SessionSpec};
use super::*;
use crate::dns_upstream::DnsUpstreams;
use crate::runtime::{LiveOptions, Parts, TunnelStatus};
use crate::sniff::testdata::QUIC_NGINX;
use crate::sniff::{Dispatcher, DispatcherConfig, DomainMatch, SnifferEntry, SnifferKind};
use crate::target::Via;

fn quic_dispatcher() -> Dispatcher {
    Dispatcher::new(quic_config())
}

fn quic_config() -> DispatcherConfig {
    DispatcherConfig {
        enable: true,
        sniffers: vec![SnifferEntry {
            kind: SnifferKind::Quic,
            ports: vec![(443, 443)],
            override_dest: true,
        }],
        parse_pure_ip: true,
        ..DispatcherConfig::default()
    }
}

fn quic_state() -> FlowState {
    FlowState::new(FlowMeta {
        dscp: 0,
        network: Network::Udp,
        inbound: InboundInfo::new(InboundKind::Socks5),
        src: source(),
        dst: Address::Socket("192.0.2.1:443".parse().unwrap()),
    })
}

fn far_off() -> Instant {
    Instant::now() + Duration::from_secs(3600)
}

fn udp_state(dst: Address) -> FlowState {
    FlowState::new(FlowMeta {
        dscp: 0,
        network: Network::Udp,
        inbound: InboundInfo::new(InboundKind::Socks5),
        src: source(),
        dst,
    })
}

fn waiting_quic_flow(deadline: Instant) -> Arc<Flow> {
    let dispatcher = quic_dispatcher();
    let mut state = quic_state();
    let sniffer = dispatcher
        .plan_udp(&state.sniff_target())
        .expect("port 443 plans QUIC sniffer")
        .into_sniffer();
    Flow::new(0, SniffState::Waiting { sniffer, deadline })
}

pub(super) struct GateOutbound {
    info: OutboundInfo,
    dials: AtomicUsize,
    entered: Notify,
    release: Notify,
    paused: AtomicBool,
    wires: Mutex<VecDeque<Arc<dyn PacketSession>>>,
    local: bool,
    /// How long a name's lookup and a session each take, when not zero.
    delay: Duration,
}

impl GateOutbound {
    pub(super) fn arc(
        paused: bool,
        wires: impl IntoIterator<Item = Arc<dyn PacketSession>>,
    ) -> Arc<Self> {
        Arc::new(GateOutbound {
            info: OutboundInfo {
                name: Arc::from("DIRECT"),
                kind: OutboundKind::Socks5,
                addr: Arc::from(""),
                udp: true,
                provider: None,
                ip_version: IpVersion::Dual,
            },
            dials: AtomicUsize::new(0),
            entered: Notify::new(),
            release: Notify::new(),
            paused: AtomicBool::new(paused),
            wires: Mutex::new(wires.into_iter().collect()),
            local: false,
            delay: Duration::ZERO,
        })
    }

    /// A node under `name`, which dials from the device when `local`.
    fn node(name: &str, local: bool) -> Arc<Self> {
        let mut node = Arc::into_inner(Self::arc(false, [])).unwrap();
        node.info.name = Arc::from(name);
        node.local = local;
        Arc::new(node)
    }

    /// A DIRECT outbound, which dials from the device unless its datagrams leave by a mux.
    fn direct(local: bool) -> Arc<Self> {
        let mut node = Arc::into_inner(Self::node("DIRECT", local)).unwrap();
        node.info.kind = OutboundKind::Direct;
        Arc::new(node)
    }
}

#[async_trait]
impl Outbound for GateOutbound {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    fn multi_destination_udp(&self) -> bool {
        true
    }

    fn dials_here(&self, _network: Network) -> bool {
        self.local
    }

    /// The network's node takes no name here, so a target left as one shows.
    async fn resolve_udp(&self, _cx: &DialCx<'_>, _host: &str) -> Option<io::Result<IpAddr>> {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
            return Some(Ok("192.0.2.1".parse().unwrap()));
        }
        (&*self.info.name == TAILSCALE).then(|| Err(io::ErrorKind::Unsupported.into()))
    }

    async fn connect(&self, _cx: &DialCx<'_>, _dst: &Address) -> io::Result<BoxStream> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "udp-only gate"))
    }

    async fn associate(
        &self,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(self.delay).await;
        if self.paused.load(Ordering::Acquire) {
            let released = self.release.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            self.entered.notify_waiters();
            released.await;
        }
        Ok(lock(&self.wires)
            .pop_front()
            .unwrap_or_else(|| Arc::new(Wire::default())))
    }
}

struct NoFetcher;

#[async_trait]
impl Fetcher for NoFetcher {
    async fn get_into(
        &self,
        _request: FetchRequest,
        _sink: &mut (dyn AsyncWrite + Send + Unpin),
    ) -> Result<FetchHead, FetchError> {
        Err(FetchError::new(FetchErrorKind::Other, "unused in test"))
    }
}

struct NoMoved;

impl RouteMoved for NoMoved {
    fn moved(&self) {}
}

struct StaticFactory(Arc<dyn Outbound>);

impl NodeFactory for StaticFactory {
    fn builtin(&self, _which: Builtin) -> Arc<dyn Outbound> {
        self.0.clone()
    }

    fn build_def(
        &self,
        _def: &concord_config::proxy::ProxyDef,
    ) -> Result<Arc<dyn Outbound>, BuildFailure> {
        Ok(self.0.clone())
    }

    fn build_map(
        &self,
        _map: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<Built, String> {
        Ok(Built::Node(self.0.clone()))
    }
}

fn test_runtime(tunnel: &Tunnel, inner: &Arc<Inner>, outbound: Arc<dyn Outbound>) -> Arc<Runtime> {
    test_runtime_with_sniffer(
        tunnel,
        inner,
        outbound,
        Dispatcher::new(DispatcherConfig::default()),
    )
}

fn test_runtime_with_sniffer(
    tunnel: &Tunnel,
    inner: &Arc<Inner>,
    outbound: Arc<dyn Outbound>,
    sniffer: Dispatcher,
) -> Arc<Runtime> {
    test_runtime_with_profile(
        tunnel,
        inner,
        outbound,
        sniffer,
        concord_config::Profile::rejected_empty(),
    )
}

fn test_runtime_with_profile(
    tunnel: &Tunnel,
    inner: &Arc<Inner>,
    outbound: Arc<dyn Outbound>,
    sniffer: Dispatcher,
    profile: concord_config::Profile,
) -> Arc<Runtime> {
    test_runtime_joined(tunnel, inner, outbound, sniffer, profile, None)
}

fn test_runtime_joined(
    tunnel: &Tunnel,
    inner: &Arc<Inner>,
    outbound: Arc<dyn Outbound>,
    sniffer: Dispatcher,
    mut profile: concord_config::Profile,
    mesh: Option<Arc<dyn MeshClaims>>,
) -> Arc<Runtime> {
    let extra_builtins: Vec<Arc<dyn Outbound>> = mesh
        .iter()
        .map(|_| GateOutbound::node(TAILSCALE, false) as Arc<dyn Outbound>)
        .collect();
    let platform: Arc<dyn Platform> = Arc::new(NativePlatform::new());
    let sockets: Arc<dyn concord_common::SocketFactory> =
        Arc::new(concord_net::Sockets::new(platform.clone()));
    let trust = concord_tls::TrustStore::new(&[], Vec::new());
    let scripts: Arc<dyn concord_common::scripts::ScriptHooks> = Arc::new(ScriptSlot::default());
    let upstreams = DnsUpstreams::new(inner);
    let dns = concord_dns::Resolver::new(
        &profile.dns,
        &profile.hosts,
        concord_dns::ResolverDeps {
            sockets: sockets.clone(),
            trust: trust.clone(),
            events: Arc::new(NullSink),
            platform: platform.clone(),
            rules: Arc::new(concord_dns::NoRules),
            dialer: upstreams.general(),
            sock_opts: SockOpts::default(),
            ipv6: true,
            store_fake_ip: false,
            tasks: Tasks::current(Default::default(), Default::default()),
            scripts: scripts.clone(),
            mesh: None,
            own_dialer: upstreams.own(),
        },
    )
    .unwrap();
    let env_sockets = sockets.clone();
    let env_dns: Arc<dyn concord_common::HostResolver> = dns.clone();
    let outbounds = Outbounds::build(
        &mut profile,
        GroupDeps {
            selections: Arc::new(SelectionStore::new()),
            env: Arc::new(move |nodes| DialEnv {
                sockets: env_sockets.clone(),
                resolver: env_dns.clone(),
                nodes,
                events: Arc::new(NullSink),
                sock_opts: SockOpts::default(),
                tcp_concurrent: false,
                ipv6: true,
                mesh: mesh.clone(),
            }),
            fetcher: Arc::new(NoFetcher),
            events: Arc::new(NullSink),
            route: Arc::new(NoMoved),
            options: Arc::new(NoDefaults),
            default_url: Default::default(),
            home: Arc::new(HomeDir::new(std::env::temp_dir())),
            trust,
            factory: Arc::new(StaticFactory(outbound)),
            extra_builtins,
            tasks: Tasks::current(Default::default(), Default::default()),
        },
    )
    .unwrap();
    let geo = Arc::new(GeoStore::new(std::env::temp_dir()));
    let program = RouteProgram::compile_lines(
        &profile.rules,
        &profile.sub_rules,
        &CompileEnv::new(geo.clone(), Arc::new(RuleSetStore::default())),
    )
    .unwrap();
    let runtime = Runtime::new(Parts {
        program,
        outbounds,
        dns,
        sniffer: Arc::new(sniffer),
        geo,
        platform,
        scripts,
        upstreams,
        live: LiveOptions {
            mode: TunnelMode::Direct,
            ..Default::default()
        },
    });
    tunnel.install(runtime.clone());
    tunnel.set_status(TunnelStatus::Running);
    runtime
}

fn direct_decision(leaf: Arc<dyn Outbound>) -> Decision {
    Decision {
        target: "DIRECT".to_string(),
        leaf,
        chain: Box::new([Arc::from("DIRECT")]),
        provider_chain: Box::new([Arc::from("")]),
        exit_group: None,
        rule: None,
        http_pending: false,
        smart: false,
        claim: None,
    }
}

#[tokio::test(start_paused = true)]
async fn finish_sniffing_discards_late_quic_domain_when_both_notify_and_timeout_ready_before_poll()
{
    let (_tunnel, inner) = inner();
    let deadline = Instant::now() + QUIC_WAIT;
    let flow = PlainFlow::from_test(waiting_quic_flow(deadline));
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let first = hex::decode(QUIC_NGINX[0]).unwrap();
    deliver(&inner, &flow, UdpPayload::Borrowed(&first), &reply);

    // Manually pin and poll `finish_sniffing` to Pending without handing it to the scheduler so
    // `advance().await` cannot run it before the late fragment arrives.
    let mut state = quic_state();
    let mut fut = Box::pin(finish_sniffing(flow.raw(), &mut state));
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(
        fut.as_mut().poll(&mut cx).is_pending(),
        "finish_sniffing must park on timeout_at(deadline, notified)"
    );

    // Advance past `deadline` and deliver the final fragment so both timer and Notify are ready
    // before the very next poll of `fut`.
    tokio::time::advance(QUIC_WAIT + Duration::from_millis(10)).await;
    let second = hex::decode(QUIC_NGINX[1]).unwrap();
    deliver(&inner, &flow, UdpPayload::Borrowed(&second), &reply);

    assert!(
        fut.as_mut().poll(&mut cx).is_ready(),
        "finish_sniffing must complete once both timer and notify are ready"
    );
    drop(fut);
    assert!(
        state.host.is_none(),
        "late QUIC fragment after deadline must not override destination host, got {:?}",
        state.host
    );
    assert!(
        state.sniff_host.is_none(),
        "late QUIC fragment after deadline must not set sniff_host, got {:?}",
        state.sniff_host
    );
    assert!(matches!(lock(&flow.raw().pending).sniff, SniffState::Idle));
}

#[tokio::test(start_paused = true)]
async fn finish_sniffing_discards_at_exact_deadline_and_adopts_strictly_before_deadline() {
    let (_tunnel, inner) = inner();
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let first = hex::decode(QUIC_NGINX[0]).unwrap();
    let second = hex::decode(QUIC_NGINX[1]).unwrap();

    // Exact deadline (`now == deadline`) counts as late and must discard.
    let exact_deadline = Instant::now() + QUIC_WAIT;
    let exact_flow = PlainFlow::from_test(waiting_quic_flow(exact_deadline));
    deliver(&inner, &exact_flow, UdpPayload::Borrowed(&first), &reply);
    tokio::time::advance(QUIC_WAIT).await;
    deliver(&inner, &exact_flow, UdpPayload::Borrowed(&second), &reply);
    let mut exact_state = quic_state();
    finish_sniffing(exact_flow.raw(), &mut exact_state).await;
    assert!(exact_state.host.is_none());
    assert!(exact_state.sniff_host.is_none());

    // Strictly before deadline (`now < deadline`) adopts SNI.
    let early_deadline = Instant::now() + QUIC_WAIT;
    let early_flow = PlainFlow::from_test(waiting_quic_flow(early_deadline));
    deliver(&inner, &early_flow, UdpPayload::Borrowed(&first), &reply);
    let mut early_state = quic_state();
    let early_clone = early_flow.raw().clone();
    let early_task = tokio::spawn(async move {
        finish_sniffing(&early_clone, &mut early_state).await;
        early_state
    });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    deliver(&inner, &early_flow, UdpPayload::Borrowed(&second), &reply);
    let early_state = early_task.await.unwrap();
    assert_eq!(early_state.host.as_deref(), Some("quic.nginx.org"));
    assert_eq!(early_state.sniff_host.as_deref(), Some("quic.nginx.org"));

    // Silent peer times out cleanly and drops reassembly state.
    let silent_deadline = Instant::now() + QUIC_WAIT;
    let silent_flow = PlainFlow::from_test(waiting_quic_flow(silent_deadline));
    deliver(&inner, &silent_flow, UdpPayload::Borrowed(&first), &reply);
    let mut silent_state = quic_state();
    finish_sniffing(silent_flow.raw(), &mut silent_state).await;
    assert!(silent_state.host.is_none());
    assert!(matches!(
        lock(&silent_flow.raw().pending).sniff,
        SniffState::Idle
    ));
}

#[tokio::test(start_paused = true)]
async fn finish_sniffing_releases_pending_lock_before_domain_matcher_runs() {
    struct LockProbingMatcher {
        flow: Mutex<Option<Arc<Flow>>>,
        called: AtomicBool,
    }

    impl DomainMatch for LockProbingMatcher {
        fn matches(&self, _domain: &str) -> bool {
            let flow = lock(&self.flow).clone().expect("flow installed");
            let _guard = flow
                .pending
                .try_lock()
                .expect("flow.pending lock must be released before DomainMatch::matches runs");
            self.called.store(true, Ordering::SeqCst);
            false
        }
    }

    let (_tunnel, inner) = inner();
    let matcher = Arc::new(LockProbingMatcher {
        flow: Mutex::new(None),
        called: AtomicBool::new(false),
    });
    let dispatcher = Dispatcher::new(DispatcherConfig {
        enable: true,
        sniffers: vec![SnifferEntry {
            kind: SnifferKind::Quic,
            ports: vec![(443, 443)],
            override_dest: true,
        }],
        skip_domain: vec![matcher.clone()],
        parse_pure_ip: true,
        ..DispatcherConfig::default()
    });
    let mut state = quic_state();
    let sniffer = dispatcher
        .plan_udp(&state.sniff_target())
        .expect("port 443 plans QUIC sniffer")
        .into_sniffer();
    let flow = Flow::new(
        0,
        SniffState::Waiting {
            sniffer,
            deadline: Instant::now() + QUIC_WAIT,
        },
    );
    *lock(&matcher.flow) = Some(flow.clone());

    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let first = hex::decode(QUIC_NGINX[0]).unwrap();
    let second = hex::decode(QUIC_NGINX[1]).unwrap();
    let plain = PlainFlow::from_test(flow.clone());
    deliver(&inner, &plain, UdpPayload::Borrowed(&first), &reply);
    deliver(&inner, &plain, UdpPayload::Borrowed(&second), &reply);

    finish_sniffing(&flow, &mut state).await;
    assert!(matcher.called.load(Ordering::SeqCst));
    assert_eq!(state.host.as_deref(), Some("quic.nginx.org"));
}

fn bind_default(flow: &Arc<Flow>, id: &FlowId, session: &Arc<Session>) -> Option<BoundFlow> {
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    bind_flow_to_session(
        FlowTarget::Plain(PlainFlow::from_test(flow.clone())),
        id,
        session.clone(),
        socket_of(&id.dst),
        &reply,
    )
}

#[tokio::test]
async fn stale_flow_detach_leaves_replacement_flow_on_same_session() {
    let (_tunnel, inner) = inner();
    let shared = session(&inner, Arc::default(), Arc::default());
    let id = FlowId {
        src: source(),
        conn: 0,
        dst: Address::Socket("9.9.9.9:53".parse().unwrap()),
    };
    let old_flow = pending_flow();
    let new_flow = pending_flow();
    assert!(bind_default(&old_flow, &id, &shared).is_some());
    inner.nat.retire_flow_instance(&id, &old_flow);
    assert!(bind_default(&new_flow, &id, &shared).is_some());
    // Re-retiring old_flow must not disturb new_flow.
    inner.nat.retire_flow_instance(&id, &old_flow);

    let guard = lock(&shared.flows);
    let bound = guard
        .as_ref()
        .unwrap()
        .get(&id)
        .and_then(Weak::upgrade)
        .expect("replacement flow must remain bound to shared session");
    assert!(Arc::ptr_eq(&bound, &new_flow));
}

#[tokio::test]
async fn evicted_bound_flow_during_pending_flush_detaches_and_lets_replacement_bind() {
    struct SelectivePendingWire {
        entered: Notify,
        sent: Mutex<Vec<Vec<u8>>>,
    }

    impl PacketSession for SelectivePendingWire {
        fn poll_send(
            &self,
            _cx: &mut Context<'_>,
            pkt: &mut PacketBuf,
            _dst: &Address,
        ) -> Poll<io::Result<()>> {
            if pkt.as_slice() == b"from-a" {
                self.entered.notify_waiters();
                return Poll::Pending;
            }
            lock(&self.sent).push(pkt.as_slice().to_vec());
            Poll::Ready(Ok(()))
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _buf: &mut PacketBuf,
        ) -> Poll<io::Result<Address>> {
            Poll::Pending
        }

        fn close(&self) {}
    }

    let (tunnel, inner) = inner();
    let wire = Arc::new(SelectivePendingWire {
        entered: Notify::new(),
        sent: Mutex::new(Vec::new()),
    });
    let gate = GateOutbound::arc(false, [wire.clone() as Arc<dyn PacketSession>]);
    let runtime = test_runtime(&tunnel, &inner, gate.clone());
    let decision = direct_decision(gate.clone());
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let dst = Address::Socket("9.9.9.9:53".parse().unwrap());
    let id = FlowId {
        src: source(),
        conn: 0,
        dst: dst.clone(),
    };

    // Part 1: Real NAT eviction of Bound flow A while parked Pending in flush_pending.
    let flow_a = match inner
        .nat
        .get_or_create_flow(id.clone(), || Flow::new(0, SniffState::Idle))
    {
        FlowSlot::Created(flow) => flow,
        FlowSlot::Existing(_) => panic!("expected fresh flow A"),
    };
    deliver(&inner, &flow_a, UdpPayload::Borrowed(b"from-a"), &reply);
    let state_a = udp_state(dst.clone());
    let spec_a = SessionSpec {
        state: &state_a,
        conn: 0,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes: inner.table.closes(),
    };
    let session_a = session_for(&inner, &runtime, &spec_a)
        .await
        .expect("real session_for for A");
    let bound_a = bind_flow_to_session(
        FlowTarget::Plain(flow_a.clone()),
        &id,
        session_a.clone(),
        socket_of(&dst),
        &reply,
    )
    .expect("A binds to S");
    assert!(matches!(
        *read(&flow_a.raw().phase),
        FlowPhase::Active(_, ActiveState::Bound(_))
    ));

    let entered = wire.entered.notified();
    tokio::pin!(entered);
    let flush_task_a = tokio::spawn({
        let inner = inner.clone();
        async move { flush_bound(&inner, &bound_a).await }
    });
    timeout(Duration::from_secs(2), entered)
        .await
        .expect("flush_bound for A must reach poll_send");

    // Evict A through the real NAT eviction path while A's flush is parked Pending.
    inner.nat.evict_oldest();
    assert!(inner.nat.flows.get(&id).is_none());

    // B immediately claims the same FlowId and reuses S via real session_for.
    let flow_b = match inner
        .nat
        .get_or_create_flow(id.clone(), || Flow::new(0, SniffState::Idle))
    {
        FlowSlot::Created(flow) => flow,
        FlowSlot::Existing(_) => panic!("expected fresh flow B after eviction"),
    };
    let state_b = udp_state(dst.clone());
    let spec_b = SessionSpec {
        state: &state_b,
        conn: 0,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes: inner.table.closes(),
    };
    let session_b = session_for(&inner, &runtime, &spec_b)
        .await
        .expect("real session_for for B");
    assert!(Arc::ptr_eq(&session_a, &session_b));
    let bound_b = bind_flow_to_session(
        FlowTarget::Plain(flow_b.clone()),
        &id,
        session_b.clone(),
        socket_of(&dst),
        &reply,
    )
    .expect("B must bind to shared S");
    deliver(&inner, &flow_b, UdpPayload::Borrowed(b"from-b"), &reply);
    assert!(flush_bound(&inner, &bound_b).await);

    let flushed_a = timeout(Duration::from_secs(2), flush_task_a)
        .await
        .expect("evicting A must cancel its parked flush_pending")
        .unwrap();
    assert!(!flushed_a);
    assert!(matches!(*read(&flow_a.raw().phase), FlowPhase::Retired));
    assert!(matches!(
        *read(&flow_b.raw().phase),
        FlowPhase::Active(_, ActiveState::Ready(_))
    ));
    assert_eq!(*lock(&wire.sent), vec![b"from-b".to_vec()]);

    // Part 2: Deterministic mid-handoff window — A's phase was retired inside the NAT lock
    // but `finish_retire` has not detached Weak(A) from `session.flows` yet; B must still bind.
    let id2 = FlowId {
        src: source(),
        conn: 0,
        dst: Address::Socket("8.8.8.8:53".parse().unwrap()),
    };
    let flow_a2 = pending_flow();
    let flow_b2 = pending_flow();
    assert!(bind_default(&flow_a2, &id2, &session_b).is_some());
    let binding_a2 = flow_a2.take_for_retire();
    // Weak(flow_a2) is still present in session_b.flows and flow_a2 strong_count > 0.
    assert!(
        bind_default(&flow_b2, &id2, &session_b).is_some(),
        "B must take over once A's phase is Retired even before A's lock-free detach finishes"
    );
    flow_a2.finish_retire(binding_a2);
    let owner = lock(&session_b.flows)
        .as_ref()
        .unwrap()
        .get(&id2)
        .and_then(Weak::upgrade)
        .expect("A's late finish_retire must not detach B");
    assert!(Arc::ptr_eq(&owner, &flow_b2));
    session_b.close();
}

#[tokio::test]
async fn retired_bound_flow_cannot_send_or_clobber_reply_after_replacement_binds() {
    struct ReleasableWire {
        entered_a: Notify,
        release_a: AtomicBool,
        waker_a: Mutex<Option<Waker>>,
        sent: Mutex<Vec<Vec<u8>>>,
    }

    impl PacketSession for ReleasableWire {
        fn poll_send(
            &self,
            cx: &mut Context<'_>,
            pkt: &mut PacketBuf,
            _dst: &Address,
        ) -> Poll<io::Result<()>> {
            if pkt.as_slice() == b"from-a" && !self.release_a.load(Ordering::Acquire) {
                *lock(&self.waker_a) = Some(cx.waker().clone());
                self.entered_a.notify_waiters();
                return Poll::Pending;
            }
            lock(&self.sent).push(pkt.as_slice().to_vec());
            Poll::Ready(Ok(()))
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _buf: &mut PacketBuf,
        ) -> Poll<io::Result<Address>> {
            Poll::Pending
        }

        fn close(&self) {}
    }

    let (tunnel, inner) = inner();
    let wire = Arc::new(ReleasableWire {
        entered_a: Notify::new(),
        release_a: AtomicBool::new(false),
        waker_a: Mutex::new(None),
        sent: Mutex::new(Vec::new()),
    });
    let gate = GateOutbound::arc(false, [wire.clone() as Arc<dyn PacketSession>]);
    let runtime = test_runtime(&tunnel, &inner, gate.clone());
    let decision = direct_decision(gate.clone());
    let reply_a: Arc<dyn UdpReply> = Arc::new(Client::default());
    let reply_b: Arc<dyn UdpReply> = Arc::new(Client::default());
    let origin = Address::Socket("198.18.0.10:53".parse().unwrap());
    let target_a = Address::Socket("1.1.1.1:53".parse().unwrap());
    let target_b = Address::Socket("2.2.2.2:53".parse().unwrap());
    let id = FlowId {
        src: source(),
        conn: 0,
        dst: origin.clone(),
    };

    let flow_a = match inner
        .nat
        .get_or_create_flow(id.clone(), || Flow::new(0, SniffState::Idle))
    {
        FlowSlot::Created(flow) => flow,
        FlowSlot::Existing(_) => panic!("expected fresh flow A"),
    };
    deliver(&inner, &flow_a, UdpPayload::Borrowed(b"from-a"), &reply_a);
    let state_a = udp_state(origin.clone());
    let spec_a = SessionSpec {
        state: &state_a,
        conn: 0,
        decision: &decision,
        reply: &reply_a,
        target: socket_of(&target_a),
        via: Via::Leaf,
        deadline: far_off(),
        closes: inner.table.closes(),
    };
    let shared = session_for(&inner, &runtime, &spec_a)
        .await
        .expect("real session_for for A");
    let bound_a = bind_flow_to_session(
        FlowTarget::Plain(flow_a.clone()),
        &id,
        shared.clone(),
        socket_of(&target_a),
        &reply_a,
    )
    .expect("A binds");
    assert!(Arc::ptr_eq(&shared.reply.load(), &reply_a));

    let entered = wire.entered_a.notified();
    tokio::pin!(entered);
    let flush_task_a = tokio::spawn({
        let inner = inner.clone();
        async move { flush_bound(&inner, &bound_a).await }
    });
    timeout(Duration::from_secs(2), entered)
        .await
        .expect("A must reach Pending poll_send");

    // Remove A from the NAT table (`take_flow` calls `take_for_retire` under the shard lock),
    // pausing BEFORE `finish_retire` runs its lock-free detach.
    let (taken_a, binding_a) = inner
        .nat
        .take_flow_for_test(&id, Arc::as_ptr(flow_a.raw()))
        .expect("A is in NAT table");
    assert!(Arc::ptr_eq(&taken_a, flow_a.raw()));
    assert!(inner.nat.flows.get(&id).is_none());

    // B takes over the same FlowId and binds to S BEFORE A's `finish_retire` runs.
    let flow_b = match inner
        .nat
        .get_or_create_flow(id.clone(), || Flow::new(0, SniffState::Idle))
    {
        FlowSlot::Created(flow) => flow,
        FlowSlot::Existing(_) => panic!("expected fresh flow B"),
    };
    let bound_b = bind_flow_to_session(
        FlowTarget::Plain(flow_b.clone()),
        &id,
        shared.clone(),
        socket_of(&target_b),
        &reply_b,
    )
    .expect("B must bind immediately after A's take_for_retire");
    deliver(&inner, &flow_b, UdpPayload::Borrowed(b"from-b"), &reply_b);
    assert!(flush_bound(&inner, &bound_b).await);

    // Now switch A's outbound from Pending to Ready and wake A BEFORE `finish_retire` runs:
    // A's token was already cancelled inside `take_for_retire`, so A must not send `from-a`.
    wire.release_a.store(true, Ordering::Release);
    if let Some(waker) = lock(&wire.waker_a).take() {
        waker.wake();
    }
    let flushed_a = timeout(Duration::from_secs(2), flush_task_a)
        .await
        .expect("A's flush must terminate immediately")
        .unwrap();
    assert!(!flushed_a);
    assert_eq!(
        *lock(&wire.sent),
        vec![b"from-b".to_vec()],
        "releasing A's outbound after B took over must not send A's packet"
    );
    assert!(Arc::ptr_eq(&shared.reply.load(), &reply_b));
    assert_eq!(shared.restored(&target_b), origin);

    // A late bind attempt on retired A must fail without clobbering B's reply or restore map.
    assert!(
        bind_flow_to_session(
            FlowTarget::Plain(flow_a.clone()),
            &id,
            shared.clone(),
            socket_of(&target_a),
            &reply_a,
        )
        .is_none()
    );
    assert!(Arc::ptr_eq(&shared.reply.load(), &reply_b));

    flow_a.raw().finish_retire(binding_a);
    let bound = lock(&shared.flows)
        .as_ref()
        .unwrap()
        .get(&id)
        .and_then(Weak::upgrade)
        .expect("B remains bound after A's late finish_retire");
    assert!(Arc::ptr_eq(&bound, flow_b.raw()));
    shared.close();
}

#[tokio::test]
async fn deliver_via_stale_arc_after_retire_does_not_send() {
    let (_tunnel, inner) = inner();
    let wire = Arc::new(Wire::default());
    let shared = session(&inner, wire.clone(), Arc::default());
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let id = FlowId {
        src: source(),
        conn: 0,
        dst: Address::Socket("9.9.9.9:53".parse().unwrap()),
    };
    let flow = match inner
        .nat
        .get_or_create_flow(id.clone(), || Flow::new(0, SniffState::Idle))
    {
        FlowSlot::Created(flow) => flow,
        FlowSlot::Existing(_) => panic!("expected fresh flow"),
    };
    let bound = bind_default(flow.raw(), &id, &shared).expect("bind");
    assert!(flush_bound(&inner, &bound).await);
    deliver(&inner, &flow, UdpPayload::Borrowed(b"before"), &reply);
    assert_eq!(lock(&wire.sent).len(), 1);

    // Keep a stale handle (as a concurrent reader or batch cache might hold), then retire.
    let stale = flow.clone();
    inner.nat.retire_flow_instance(&id, flow.raw());
    assert!(matches!(*read(&stale.raw().phase), FlowPhase::Retired));

    deliver(&inner, &stale, UdpPayload::Borrowed(b"after"), &reply);
    assert_eq!(
        lock(&wire.sent).len(),
        1,
        "delivering through a stale Arc after retire must not send packets"
    );
}

#[tokio::test]
async fn dropping_old_session_leaves_replacement_flow_in_nat_table() {
    let (_tunnel, inner) = inner();
    let old = session(&inner, Arc::default(), Arc::default());
    let id = FlowId {
        src: source(),
        conn: 0,
        dst: target(),
    };
    // Hold a live strong Arc to `old_flow` so `end_session(&old)` upgrades it and actually
    // runs instance-scoped removal against the NAT table.
    let old_flow = inner.nat.flows.get(&id).unwrap().clone();

    let new = session(&inner, Arc::default(), Arc::default());
    let replacement = ready_flow(&new);
    inner.nat.flows.insert(id.clone(), replacement.clone());

    inner.nat.end_session(&old);

    assert!(matches!(*read(&old_flow.phase), FlowPhase::Retired));
    let current = inner
        .nat
        .flows
        .get(&id)
        .expect("dropping old session must not delete replacement flow owned by new session");
    assert!(Arc::ptr_eq(&current, &replacement));
}

#[tokio::test]
async fn concurrent_session_for_racers_share_one_session_and_removal_leaves_replacement() {
    let (tunnel, inner) = inner();
    let wire1 = Arc::new(Wire::default());
    let wire2 = Arc::new(Wire::default());
    let gate = GateOutbound::arc(
        true,
        [
            wire1.clone() as Arc<dyn PacketSession>,
            wire2.clone() as Arc<dyn PacketSession>,
        ],
    );
    let runtime = test_runtime(&tunnel, &inner, gate.clone());
    let decision = direct_decision(gate.clone());
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let dst = target();

    // Pin both production `session_for` futures and poll each to Pending so both are
    // deterministically contending on the exact same OnceCell slot before releasing the gate.
    let state1 = udp_state(dst.clone());
    let state2 = udp_state(dst.clone());
    let spec1 = SessionSpec {
        state: &state1,
        conn: 0,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes: inner.table.closes(),
    };
    let spec2 = SessionSpec {
        state: &state2,
        conn: 0,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes: inner.table.closes(),
    };
    let mut f1 = Box::pin(session_for(&inner, &runtime, &spec1));
    let mut f2 = Box::pin(session_for(&inner, &runtime, &spec2));
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);

    assert!(
        f1.as_mut().poll(&mut cx).is_pending(),
        "racer 1 must park Pending inside GateOutbound::associate"
    );
    assert_eq!(gate.dials.load(Ordering::SeqCst), 1);
    assert!(
        f2.as_mut().poll(&mut cx).is_pending(),
        "racer 2 must park Pending waiting on racer 1's OnceCell slot"
    );
    assert_eq!(gate.dials.load(Ordering::SeqCst), 1);
    assert_eq!(inner.nat.slots.len(), 1);

    gate.paused.store(false, Ordering::Release);
    gate.release.notify_waiters();

    let s1 = f1.await.expect("racer 1 succeeds");
    let s2 = f2.await.expect("racer 2 succeeds");
    assert!(Arc::ptr_eq(&s1, &s2));
    assert_eq!(gate.dials.load(Ordering::SeqCst), 1);

    let id = FlowId {
        src: source(),
        conn: 0,
        dst: dst.clone(),
    };
    let old_flow = match inner
        .nat
        .get_or_create_flow(id.clone(), || Flow::new(0, SniffState::Idle))
    {
        FlowSlot::Created(flow) => flow,
        FlowSlot::Existing(_) => panic!("expected old_flow"),
    };
    assert!(bind_default(old_flow.raw(), &id, &s1).is_some());

    // Retire s1 and establish replacement session s2 + replacement flow under the same key.
    retire(&inner, &s1);
    assert!(inner.nat.flows.get(&id).is_none());
    assert!(matches!(*read(&old_flow.raw().phase), FlowPhase::Retired));

    let state3 = udp_state(dst.clone());
    let spec3 = SessionSpec {
        state: &state3,
        conn: 0,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes: inner.table.closes(),
    };
    let replacement_session = session_for(&inner, &runtime, &spec3)
        .await
        .expect("replacement session");
    assert!(!Arc::ptr_eq(&s1, &replacement_session));
    assert_eq!(gate.dials.load(Ordering::SeqCst), 2);
    let new_flow = match inner
        .nat
        .get_or_create_flow(id.clone(), || Flow::new(0, SniffState::Idle))
    {
        FlowSlot::Created(flow) => flow,
        FlowSlot::Existing(_) => panic!("expected new_flow"),
    };
    assert!(bind_default(new_flow.raw(), &id, &replacement_session).is_some());

    // Holding a live strong Arc to `old_flow`, invoking retirement on it must not remove `new_flow`.
    inner.nat.retire_flow_instance(&id, old_flow.raw());
    inner.nat.end_session(&s1);
    let current = inner.nat.flows.get(&id).expect("new_flow must remain");
    assert!(Arc::ptr_eq(&current, new_flow.raw()));
    let slot = inner
        .nat
        .slots
        .get(&replacement_session.key)
        .expect("replacement slot must remain");
    assert!(Arc::ptr_eq(slot.ready().unwrap(), &replacement_session));
    replacement_session.close();
}

#[tokio::test]
async fn stale_establish_success_and_retired_session_cannot_bind_or_overwrite() {
    let (_tunnel, inner) = inner();
    let shared = session(&inner, Arc::default(), Arc::default());
    let id = FlowId {
        src: source(),
        conn: 0,
        dst: Address::Socket("9.9.9.9:53".parse().unwrap()),
    };
    let flow_a = pending_flow();
    let flow_b = pending_flow();
    inner.nat.retire_flow_instance(&id, &flow_a);
    assert!(bind_default(&flow_b, &id, &shared).is_some());
    assert!(bind_default(&flow_a, &id, &shared).is_none());
    let still_b = lock(&shared.flows)
        .as_ref()
        .unwrap()
        .get(&id)
        .and_then(Weak::upgrade)
        .unwrap();
    assert!(Arc::ptr_eq(&still_b, &flow_b));

    let flow_c = pending_flow();
    assert!(bind_default(&flow_c, &id, &shared).is_none());
    let still_b = lock(&shared.flows)
        .as_ref()
        .unwrap()
        .get(&id)
        .and_then(Weak::upgrade)
        .unwrap();
    assert!(Arc::ptr_eq(&still_b, &flow_b));

    inner.nat.end_session(&shared);
    let late_flow = pending_flow();
    assert!(bind_default(&late_flow, &id, &shared).is_none());
    assert!(matches!(*read(&late_flow.phase), FlowPhase::Setting));
}

#[tokio::test]
async fn answered_flow_exact_fallback_and_multi_flow_read_only_owning_session() {
    let (_tunnel, inner) = inner();
    let old = session(&inner, Arc::default(), Arc::default());
    let new = session(&inner, Arc::default(), Arc::default());
    let id = FlowId {
        src: source(),
        conn: 0,
        dst: target(),
    };
    let replacement = ready_flow(&new);
    inner.nat.flows.insert(id.clone(), replacement.clone());
    lock(&new.flows)
        .as_mut()
        .unwrap()
        .insert(id.clone(), Arc::downgrade(&replacement));

    // Old session's initial flow was overwritten in `nat.flows` so its Weak is dead.
    // Exact match on `old` must NOT reach `replacement` in `nat.flows`.
    assert!(answered_flow(&old, &target()).is_none());

    // Exact match and single-flow fallback on `new` both resolve to `replacement`.
    let other_from = Address::Socket("8.8.4.4:53".parse().unwrap());
    let exact = answered_flow(&new, &target()).expect("exact match on owning session");
    assert!(Arc::ptr_eq(&exact, &replacement));
    let fallback =
        answered_flow(&new, &other_from).expect("single-flow fallback on owning session");
    assert!(Arc::ptr_eq(&fallback, &replacement));

    // Once `new` owns two flows, an unmatched reply address must NOT fall back.
    let second_id = FlowId {
        src: source(),
        conn: 0,
        dst: Address::Socket("9.9.9.9:53".parse().unwrap()),
    };
    let second = ready_flow(&new);
    lock(&new.flows)
        .as_mut()
        .unwrap()
        .insert(second_id, Arc::downgrade(&second));
    assert!(answered_flow(&new, &other_from).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_get_or_create_flow_merges_complementary_quic_fragments_plain() {
    let (_tunnel, inner) = inner();
    let dispatcher = Arc::new(quic_dispatcher());
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let id = FlowId {
        src: source(),
        conn: 0,
        dst: Address::Socket("192.0.2.1:443".parse().unwrap()),
    };
    let pkts = [
        hex::decode(QUIC_NGINX[0]).unwrap(),
        hex::decode(QUIC_NGINX[1]).unwrap(),
    ];
    let barrier = Arc::new(Barrier::new(2));
    let created = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for pkt in pkts {
        let inner = inner.clone();
        let dispatcher = dispatcher.clone();
        let reply = reply.clone();
        let id = id.clone();
        let barrier = barrier.clone();
        let created = created.clone();
        handles.push(std::thread::spawn(move || {
            let mut state = quic_state();
            let plan = dispatcher.plan_udp(&state.sniff_target());
            barrier.wait();
            let slot = inner.nat.get_or_create_flow(id, move || {
                let sniff = match plan {
                    Some(plan) => SniffState::Waiting {
                        sniffer: plan.into_sniffer(),
                        deadline: Instant::now() + QUIC_WAIT,
                    },
                    None => SniffState::Idle,
                };
                Flow::new(0, sniff)
            });
            let flow = match slot {
                FlowSlot::Created(flow) => {
                    created.fetch_add(1, Ordering::SeqCst);
                    flow
                }
                FlowSlot::Existing(flow) => flow,
            };
            deliver(&inner, &flow, UdpPayload::Borrowed(&pkt), &reply);
            flow
        }));
    }
    let f1 = handles.pop().unwrap().join().unwrap();
    let f2 = handles.pop().unwrap().join().unwrap();
    assert!(Arc::ptr_eq(f1.raw(), f2.raw()));
    assert_eq!(created.load(Ordering::SeqCst), 1);

    let mut state = quic_state();
    finish_sniffing(f1.raw(), &mut state).await;
    assert_eq!(state.host.as_deref(), Some("quic.nginx.org"));
    assert_eq!(state.sniff_host.as_deref(), Some("quic.nginx.org"));
}

#[tokio::test]
async fn full_plain_table_existing_caller_does_not_evict() {
    let (_tunnel, inner) = inner();
    let existing_id = FlowId {
        src: SocketAddr::from(([10, 0, 1, 1], 1)),
        conn: 0,
        dst: target(),
    };
    let victim_id = FlowId {
        src: SocketAddr::from(([10, 0, 1, 2], 2)),
        conn: 0,
        dst: target(),
    };
    let _ = inner
        .nat
        .get_or_create_flow(victim_id.clone(), pending_flow);
    let _ = inner
        .nat
        .get_or_create_flow(existing_id.clone(), pending_flow);
    for i in 2..MAX_FLOWS {
        let id = FlowId {
            src: SocketAddr::from(([10, 1, (i >> 8) as u8, (i & 0xff) as u8], 1000)),
            conn: 0,
            dst: target(),
        };
        inner.nat.flows.insert(id, pending_flow());
    }
    assert_eq!(inner.nat.flows.len(), MAX_FLOWS);
    assert!(matches!(
        inner.nat.get_or_create_flow(existing_id, pending_flow),
        FlowSlot::Existing(_)
    ));
    assert!(inner.nat.flows.contains_key(&victim_id));
}

#[tokio::test]
async fn a_flow_routes_with_the_options_of_the_runtime_it_began_in() {
    let (tunnel, inner) = inner();
    let gate = GateOutbound::arc(false, []);
    let began_in = test_runtime(&tunnel, &inner, gate.clone());
    let _next = test_runtime(&tunnel, &inner, gate.clone());
    tunnel.set_live(LiveOptions {
        mode: TunnelMode::Global,
        ..tunnel.live()
    });
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let dst = target();
    let id = FlowId {
        src: source(),
        conn: 0,
        dst: dst.clone(),
    };
    let epoch = CloseEpoch::capture(&inner);
    let flow = match inner
        .nat
        .get_or_create_flow(id.clone(), || Flow::new(0, SniffState::Idle))
    {
        FlowSlot::Created(flow) => flow,
        FlowSlot::Existing(_) => panic!("expected fresh flow"),
    };
    establish(
        inner.clone(),
        FlowInit {
            runtime: began_in,
            target: FlowTarget::Plain(flow),
            id,
            state: udp_state(dst),
            reply,
            epoch,
        },
    )
    .await;
    let records = inner.table.snapshot();
    assert_eq!(
        records.len(),
        1,
        "the flow was not routed as its runtime says"
    );
    assert_eq!(&*records[0].chains, &[Arc::<str>::from("DIRECT")]);
    inner.table.close_all();
}

#[tokio::test]
async fn close_all_after_admission_before_first_poll_blocks_establish() {
    let (tunnel, inner) = inner();
    let gate = GateOutbound::arc(false, []);
    let runtime = test_runtime(&tunnel, &inner, gate.clone());
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let dst = target();
    let id = FlowId {
        src: source(),
        conn: 0,
        dst: dst.clone(),
    };

    // Admit flow and construct the real production `establish` future without polling it yet.
    let epoch = CloseEpoch::capture(&inner);
    let flow = match inner
        .nat
        .get_or_create_flow(id.clone(), || Flow::new(0, SniffState::Idle))
    {
        FlowSlot::Created(flow) => flow,
        FlowSlot::Existing(_) => panic!("expected fresh flow"),
    };
    let fut = establish(
        inner.clone(),
        FlowInit {
            runtime: runtime.clone(),
            target: FlowTarget::Plain(flow.clone()),
            id: id.clone(),
            state: udp_state(dst.clone()),
            reply: reply.clone(),
            epoch,
        },
    );

    // `close_all` completes AFTER admission and BEFORE `establish` receives its first poll.
    inner.table.close_all();

    // Poll the real production `establish` future to completion.
    fut.await;
    assert_eq!(
        gate.dials.load(Ordering::SeqCst),
        0,
        "close_all before first poll must prevent establish from dialing"
    );
    assert_eq!(inner.table.snapshot().len(), 0);
    assert!(
        inner.nat.flows.get(&id).is_none(),
        "cancelled establish must retire and remove the admitted NAT flow entry"
    );
    assert!(matches!(*read(&flow.raw().phase), FlowPhase::Retired));

    // Positive control: without `close_all`, the exact same production `establish` dials,
    // registers one connection, and publishes `FlowPhase::Ready`.
    let live_epoch = CloseEpoch::capture(&inner);
    let live_flow = match inner
        .nat
        .get_or_create_flow(id.clone(), || Flow::new(0, SniffState::Idle))
    {
        FlowSlot::Created(flow) => flow,
        FlowSlot::Existing(_) => panic!("expected fresh live flow"),
    };
    establish(
        inner.clone(),
        FlowInit {
            runtime,
            target: FlowTarget::Plain(live_flow.clone()),
            id,
            state: udp_state(dst),
            reply,
            epoch: live_epoch,
        },
    )
    .await;
    assert_eq!(gate.dials.load(Ordering::SeqCst), 1);
    assert_eq!(inner.table.snapshot().len(), 1);
    assert!(matches!(
        *read(&live_flow.raw().phase),
        FlowPhase::Active(_, ActiveState::Ready(_))
    ));
    inner.table.close_all();
}

async fn make_assoc_session(
    inner: &Arc<Inner>,
    assoc: &Arc<TunnelAssoc>,
    wire: Arc<dyn PacketSession>,
    conn: u64,
) -> Arc<Session> {
    make_assoc_session_with_reply(inner, assoc, wire, conn, Arc::new(Client::default())).await
}

async fn make_assoc_session_with_reply(
    inner: &Arc<Inner>,
    assoc: &Arc<TunnelAssoc>,
    wire: Arc<dyn PacketSession>,
    conn: u64,
    reply: Arc<dyn UdpReply>,
) -> Arc<Session> {
    let gate = GateOutbound::arc(false, []);
    let decision = direct_decision(gate);
    let dst = target();
    let state = udp_state(dst.clone());
    let spec = SessionSpec {
        state: &state,
        conn,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes: inner.table.closes(),
    };
    assoc
        .session_for_with(&spec, || async move { Ok::<_, AssociateError>(wire) })
        .await
        .expect("assoc session creation")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_get_or_create_flow_merges_complementary_quic_fragments_assoc() {
    struct PausePlan(Barrier);

    impl DomainMatch for PausePlan {
        fn matches(&self, _: &str) -> bool {
            self.0.wait();
            false
        }
    }

    let (tunnel, inner) = inner();
    let wire = Arc::new(Wire::default());
    let gate = GateOutbound::arc(false, [wire.clone() as Arc<dyn PacketSession>]);
    // Planning runs after the first miss. Both callers must get here before either can create.
    let sniffer = Dispatcher::new(DispatcherConfig {
        force_domain: vec![Arc::new(PausePlan(Barrier::new(2)))],
        ..quic_config()
    });
    let _runtime = test_runtime_with_sniffer(&tunnel, &inner, gate.clone(), sniffer);
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let handle = tunnel.open_udp_assoc().expect("open_udp_assoc");
    let dst: Address = Address::Socket("192.0.2.1:443".parse().unwrap());
    let pkts = [
        hex::decode(QUIC_NGINX[0]).unwrap(),
        hex::decode(QUIC_NGINX[1]).unwrap(),
    ];
    let rt = tokio::runtime::Handle::current();
    let mut threads = Vec::new();
    for pkt in pkts {
        let handle = handle.clone();
        let reply = reply.clone();
        let dst = dst.clone();
        let rt = rt.clone();
        threads.push(std::thread::spawn(move || {
            let _enter = rt.enter();
            let inbound = InboundInfo::new(InboundKind::Socks5);
            handle.handle(
                UdpFlow {
                    inbound: &inbound,
                    src: source(),
                    conn: 44,
                    dst,
                    dscp: 0,
                },
                UdpPayload::Borrowed(&pkt),
                &reply,
            );
        }));
    }
    for t in threads {
        t.join().unwrap();
    }

    timeout(Duration::from_secs(2), async {
        while inner.table.snapshot().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("merged QUIC fragments via real UdpAssoc handle must establish session");

    let snap = inner.table.snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].meta.sniff_host.as_str(), "quic.nginx.org");
    assert_eq!(snap[0].meta.host.as_str(), "quic.nginx.org");
    assert_eq!(gate.dials.load(Ordering::SeqCst), 1);
    assert_eq!(inner.nat.assoc_flows.load(Ordering::Acquire), 1);
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 1);

    handle.close();
    assert_eq!(inner.nat.assoc_flows.load(Ordering::Acquire), 0);
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 0);
    assert!(wire.closed.load(Ordering::Relaxed));
    timeout(Duration::from_secs(2), async {
        while !inner.table.snapshot().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("receive_loop must exit and remove table entry after handle.close()");
}

#[tokio::test]
async fn full_assoc_table_enforces_hard_cap_and_evicts_own_oldest() {
    let (_tunnel, inner) = inner();
    inner
        .nat
        .assoc_flows
        .store(MAX_FLOWS - 1, Ordering::Release);
    let assoc1 = TunnelAssoc::new(inner.clone());
    let assoc2 = TunnelAssoc::new(inner.clone());
    let id1 = FlowId {
        src: nat_src(source(), 1),
        conn: 1,
        dst: target(),
    };
    let id2 = FlowId {
        src: nat_src(source(), 1),
        conn: 1,
        dst: Address::Socket("8.8.8.8:53".parse().unwrap()),
    };
    let first_flow = match assoc1
        .admit()
        .unwrap()
        .get_or_create_flow(&id1, pending_flow)
        .unwrap()
    {
        AssocFlowSlot::Created(flow, None) => flow,
        _ => panic!("expected Created without eviction"),
    };
    assert_eq!(inner.nat.assoc_flows.load(Ordering::Acquire), MAX_FLOWS);
    assert!(
        assoc2
            .admit()
            .unwrap()
            .get_or_create_flow(&id2, pending_flow)
            .is_none()
    );
    assert_eq!(inner.nat.assoc_flows.load(Ordering::Acquire), MAX_FLOWS);
    let (evicted, binding) = match assoc1
        .admit()
        .unwrap()
        .get_or_create_flow(&id2, pending_flow)
        .unwrap()
    {
        AssocFlowSlot::Created(_, Some(ev)) => ev,
        _ => panic!("expected Created with eviction"),
    };
    assert!(Arc::ptr_eq(&evicted, first_flow.flow_ref()));
    assert!(matches!(*read(&evicted.phase), FlowPhase::Retired));
    evicted.finish_retire(binding);
    assert_eq!(inner.nat.assoc_flows.load(Ordering::Acquire), MAX_FLOWS);

    assoc1.close();
    assoc2.close();
    assert_eq!(inner.nat.assoc_flows.load(Ordering::Acquire), MAX_FLOWS - 1);
}

#[tokio::test]
async fn assoc_close_cancels_parked_drain_overflow_and_clears_zero_traffic_registry() {
    struct ParkedWire {
        polls: AtomicUsize,
        entered: Notify,
        sent_after_close: AtomicUsize,
        closed: AtomicBool,
        revoked: Arc<AtomicBool>,
    }

    impl PacketSession for ParkedWire {
        fn poll_send(
            &self,
            _cx: &mut Context<'_>,
            _pkt: &mut PacketBuf,
            _dst: &Address,
        ) -> Poll<io::Result<()>> {
            if self.revoked.load(Ordering::SeqCst) {
                self.sent_after_close.fetch_add(1, Ordering::SeqCst);
            }
            // Poll 1 is the inline fast-send (which hands off to overflow); poll 2 is inside
            // the spawned drain_overflow_mode task.
            if self.polls.fetch_add(1, Ordering::SeqCst) >= 1 {
                self.entered.notify_waiters();
            }
            Poll::Pending
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _buf: &mut PacketBuf,
        ) -> Poll<io::Result<Address>> {
            Poll::Pending
        }

        fn close(&self) {
            self.closed.store(true, Ordering::SeqCst);
        }
    }

    let (tunnel, inner) = inner();
    tunnel.set_status(TunnelStatus::Running);

    for _ in 0..32 {
        let idle = TunnelAssoc::new(inner.clone());
        idle.close();
    }
    assert!(lock(&inner.nat.assocs).is_empty());

    let revoked = Arc::new(AtomicBool::new(false));
    let wire = Arc::new(ParkedWire {
        polls: AtomicUsize::new(0),
        entered: Notify::new(),
        sent_after_close: AtomicUsize::new(0),
        closed: AtomicBool::new(false),
        revoked: revoked.clone(),
    });
    let assoc = TunnelAssoc::new(inner.clone());
    let session = make_assoc_session(&inner, &assoc, wire.clone(), 99).await;
    let id = FlowId {
        src: nat_src(source(), 99),
        conn: 99,
        dst: target(),
    };
    let flow = ready_flow(&session);
    assert!(matches!(
        assoc
            .admit()
            .unwrap()
            .get_or_create_flow(&id, || flow.clone()),
        Some(AssocFlowSlot::Created(_, None))
    ));

    let entered = wire.entered.notified();
    tokio::pin!(entered);
    entered.as_mut().enable();
    let inbound = InboundInfo::new(InboundKind::Socks5);
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let udp_flow = UdpFlow {
        inbound: &inbound,
        src: source(),
        conn: 99,
        dst: target(),
        dscp: 0,
    };
    // Drive overflow enqueue + drain task creation via production AssocFlow::deliver.
    assoc.handle_packet(udp_flow, UdpPayload::Borrowed(b"p1"), &reply);
    assoc.handle_packet(
        UdpFlow {
            inbound: &inbound,
            src: source(),
            conn: 99,
            dst: target(),
            dscp: 0,
        },
        UdpPayload::Borrowed(b"p2"),
        &reply,
    );
    timeout(Duration::from_secs(2), entered)
        .await
        .expect("drain_overflow_mode must enter poll_send");

    revoked.store(true, Ordering::SeqCst);
    assoc.close();

    assert!(assoc.gate.cancel.is_cancelled());
    assert!(lock(&inner.nat.assocs).is_empty());
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 0);
    timeout(Duration::from_secs(2), async {
        while !session.overflow.idle() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("drain_overflow_mode must exit on assoc.close()");
    assert!(session.overflow.idle());
    assert!(lock(&session.overflow.queue).is_empty());
    assert_eq!(wire.sent_after_close.load(Ordering::SeqCst), 0);
    assert!(wire.closed.load(Ordering::SeqCst));

    tunnel.set_status(TunnelStatus::Inner);
    let gated = TunnelAssoc::new(inner.clone());
    let inbound = InboundInfo::new(InboundKind::Socks5);
    gated.handle_packet(
        UdpFlow {
            inbound: &inbound,
            src: source(),
            conn: 55,
            dst: target(),
            dscp: 0,
        },
        UdpPayload::Borrowed(b"blocked"),
        &(Arc::new(Client::default()) as Arc<dyn UdpReply>),
    );
    assert_eq!(inner.nat.assoc_flows.load(Ordering::Acquire), 0);
    gated.close();
}

#[tokio::test]
async fn connecting_waiter_wakes_on_guard_drop_and_publish_consumes_guard_once() {
    let (_tunnel, inner) = inner();
    let assoc = TunnelAssoc::new(inner.clone());
    let gate = GateOutbound::arc(false, []);
    let decision = direct_decision(gate);
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let dst = target();
    let closes = inner.table.closes();

    let a_dialed = Arc::new(AtomicBool::new(false));
    let b_dialed = Arc::new(AtomicBool::new(false));
    let wire_b = Arc::new(Wire::default());

    let state_a = udp_state(dst.clone());
    let spec_a = SessionSpec {
        state: &state_a,
        conn: 77,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes,
    };
    let state_b = udp_state(dst.clone());
    let spec_b = SessionSpec {
        state: &state_b,
        conn: 77,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes,
    };

    // Pin both production `session_for_with` futures and poll each to Pending deterministically.
    let a_dialed_tx = a_dialed.clone();
    let mut racer_a = Box::pin(assoc.session_for_with(&spec_a, || async move {
        a_dialed_tx.store(true, Ordering::SeqCst);
        std::future::pending::<Result<Arc<dyn PacketSession>, AssociateError>>().await
    }));
    let b_dialed_tx = b_dialed.clone();
    let wire_b_tx = wire_b.clone();
    let mut racer_b = Box::pin(assoc.session_for_with(&spec_b, || async move {
        b_dialed_tx.store(true, Ordering::SeqCst);
        Ok::<_, AssociateError>(wire_b_tx as Arc<dyn PacketSession>)
    }));

    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(racer_a.as_mut().poll(&mut cx).is_pending());
    assert!(a_dialed.load(Ordering::SeqCst));
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 1);

    assert!(racer_b.as_mut().poll(&mut cx).is_pending());
    assert!(!b_dialed.load(Ordering::SeqCst));
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 1);

    // Drop racer A: ConnectingGuard::drop removes A's placeholder and cancels its sticky token,
    // waking racer B so B dials and publishes Ready.
    drop(racer_a);

    let session_b = timeout(Duration::from_secs(2), racer_b)
        .await
        .expect("racer B must wake and take over after racer A drops")
        .expect("racer B must publish Ready session");
    assert!(b_dialed.load(Ordering::SeqCst));
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 1);

    // A third caller hits B's Ready slot directly without dialing again.
    let state_c = udp_state(dst.clone());
    let spec_c = SessionSpec {
        state: &state_c,
        conn: 77,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes,
    };
    let session_c = assoc
        .session_for_with(&spec_c, || async {
            panic!("Ready slot published by B must be reused without dialing")
        })
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&session_b, &session_c));
    assoc.close();
    assert!(wire_b.closed.load(Ordering::Relaxed));
}

#[tokio::test]
async fn assoc_close_after_dial_before_publish_closes_socket_and_leaves_no_record() {
    struct CountingSink(AtomicUsize);
    impl concord_common::EventSink for CountingSink {
        fn enabled(&self) -> bool {
            true
        }
        fn publish(&self, _event: concord_common::CoreEvent) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    #[derive(Default)]
    struct RecvTrackingWire {
        closed: AtomicBool,
        recv_polls: AtomicUsize,
    }
    impl PacketSession for RecvTrackingWire {
        fn poll_send(
            &self,
            _cx: &mut Context<'_>,
            _pkt: &mut PacketBuf,
            _dst: &Address,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _buf: &mut PacketBuf,
        ) -> Poll<io::Result<Address>> {
            self.recv_polls.fetch_add(1, Ordering::SeqCst);
            Poll::Pending
        }
        fn close(&self) {
            self.closed.store(true, Ordering::SeqCst);
        }
    }

    let sink = Arc::new(CountingSink(AtomicUsize::new(0)));
    let table = ConnTable::new(sink.clone(), crate::test_tasks());
    let _tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let inner = _tunnel.inner().clone();
    let assoc = TunnelAssoc::new(inner.clone());
    let gate = GateOutbound::arc(false, []);
    let decision = direct_decision(gate);
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let dst = target();
    let closes = inner.table.closes();
    let wire = Arc::new(RecvTrackingWire::default());

    let state = udp_state(dst.clone());
    let spec = SessionSpec {
        state: &state,
        conn: 81,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes,
    };
    let assoc_in_dial = assoc.clone();
    let wire_tx = wire.clone();
    let result = assoc
        .session_for_with(&spec, || async move {
            assoc_in_dial.close();
            Ok::<_, AssociateError>(wire_tx as Arc<dyn PacketSession>)
        })
        .await;
    tokio::task::yield_now().await;
    assert!(result.is_err());
    assert!(
        wire.closed.load(Ordering::SeqCst),
        "dialed socket must be closed when assoc closed before publish"
    );
    assert_eq!(
        wire.recv_polls.load(Ordering::SeqCst),
        0,
        "no receive task may start after assoc close"
    );
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 0);
    assert_eq!(inner.table.snapshot().len(), 0);
    assert_eq!(
        sink.0.load(Ordering::SeqCst),
        0,
        "no connection record or event may be emitted after assoc close"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assoc_close_waits_for_in_gate_receive_start_and_tears_down_before_returning() {
    struct BatchWire {
        closed: AtomicBool,
    }
    impl PacketSession for BatchWire {
        fn poll_send(
            &self,
            _cx: &mut Context<'_>,
            _pkt: &mut PacketBuf,
            _dst: &Address,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _buf: &mut PacketBuf,
        ) -> Poll<io::Result<Address>> {
            Poll::Pending
        }
        fn recv_batches(&self) -> bool {
            true
        }
        fn close(&self) {
            self.closed.store(true, Ordering::SeqCst);
        }
    }
    struct SyncAdoptReply {
        entered: Barrier,
        release: Barrier,
    }
    impl UdpReply for SyncAdoptReply {
        fn poll_write_back(
            &self,
            _cx: &mut Context<'_>,
            _payload: &[u8],
            _from: &Address,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn adopt(
            &self,
            source: Arc<dyn concord_common::ReplySource>,
        ) -> Result<(), Arc<dyn concord_common::ReplySource>> {
            self.entered.wait();
            self.release.wait();
            Err(source)
        }
    }

    let (_tunnel, inner) = inner();
    let assoc = TunnelAssoc::new(inner.clone());
    let gate = GateOutbound::arc(false, []);
    let decision = direct_decision(gate);
    let reply = Arc::new(SyncAdoptReply {
        entered: Barrier::new(2),
        release: Barrier::new(2),
    });
    let reply_dyn: Arc<dyn UdpReply> = reply.clone();
    let dst = target();
    let wire = Arc::new(BatchWire {
        closed: AtomicBool::new(false),
    });

    let assoc_dial = assoc.clone();
    let wire_tx = wire.clone();
    let closes = inner.table.closes();
    let dial_task = tokio::spawn(async move {
        let state = udp_state(dst.clone());
        let spec = SessionSpec {
            state: &state,
            conn: 83,
            decision: &decision,
            reply: &reply_dyn,
            target: socket_of(&dst),
            via: Via::Leaf,
            deadline: far_off(),
            closes,
        };
        assoc_dial
            .session_for_with(&spec, || async move {
                Ok::<_, AssociateError>(wire_tx as Arc<dyn PacketSession>)
            })
            .await
    });

    // Wait until `start_session_receive` (`reply.adopt`) is running inside an `AssocAdmit`.
    reply.entered.wait();

    let close_done = Arc::new(AtomicBool::new(false));
    let close_done_tx = close_done.clone();
    let assoc_close = assoc.clone();
    let close_thread = std::thread::spawn(move || {
        assoc_close.close();
        close_done_tx.store(true, Ordering::SeqCst);
    });
    // Only unblocks once `close()` revoked admission and is waiting for in-flight admits.
    wait_for_closers(&assoc, 1);
    assert!(
        !close_done.load(Ordering::SeqCst) && !assoc.gate.cancel.is_cancelled(),
        "assoc.close() must wait while start_session_receive runs inside its AssocAdmit"
    );

    reply.release.wait();
    close_thread.join().unwrap();
    let session = dial_task.await.unwrap().expect("session committed in gate");
    drop(session);

    assert!(close_done.load(Ordering::SeqCst));
    assert!(wire.closed.load(Ordering::SeqCst));
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 0);
    assert!(inner.table.snapshot().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_close_from_event_sink_does_not_deadlock_and_orders_events() {
    struct SyncCloseSink {
        assoc: Mutex<Option<Arc<TunnelAssoc>>>,
        events: Mutex<Vec<&'static str>>,
    }
    impl concord_common::EventSink for SyncCloseSink {
        fn enabled(&self) -> bool {
            true
        }
        fn publish(&self, event: concord_common::CoreEvent) {
            if matches!(event, concord_common::CoreEvent::Request(_)) {
                lock(&self.events).push("request");
                if let Some(assoc) = lock(&self.assoc).take() {
                    assoc.close();
                }
            }
        }
        fn closed(&self, _record: &ConnRecord) {
            lock(&self.events).push("closed");
        }
    }

    let sink = Arc::new(SyncCloseSink {
        assoc: Mutex::new(None),
        events: Mutex::new(Vec::new()),
    });
    let table = ConnTable::new(sink.clone(), crate::test_tasks());
    let _tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let inner = _tunnel.inner().clone();
    let assoc = TunnelAssoc::new(inner.clone());
    *lock(&sink.assoc) = Some(assoc.clone());

    let gate = GateOutbound::arc(false, []);
    let decision = direct_decision(gate);
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let dst = target();
    let state = udp_state(dst.clone());
    let spec = SessionSpec {
        state: &state,
        conn: 82,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes: inner.table.closes(),
    };
    let wire = Arc::new(Wire::default());
    let wire_tx = wire.clone();
    let session = timeout(
        Duration::from_secs(2),
        assoc.session_for_with(&spec, || async move {
            Ok::<_, AssociateError>(wire_tx as Arc<dyn PacketSession>)
        }),
    )
    .await
    .expect("synchronous assoc.close() inside EventSink must not deadlock")
    .expect("session committed before sink closed assoc");
    drop(session);

    assert!(wire.closed.load(Ordering::Relaxed));
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 0);
    assert!(inner.table.snapshot().is_empty());
    assert_eq!(*lock(&sink.events), vec!["request", "closed"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_from_event_sink_stops_io_at_once_and_queues_closed_events_after_the_call() {
    struct DeferredCloseSink {
        assoc: Mutex<Option<Arc<TunnelAssoc>>>,
        deferred_tx: std::sync::mpsc::SyncSender<()>,
        release_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        events: Mutex<Vec<&'static str>>,
    }
    impl concord_common::EventSink for DeferredCloseSink {
        fn enabled(&self) -> bool {
            true
        }
        fn publish(&self, event: concord_common::CoreEvent) {
            if matches!(event, concord_common::CoreEvent::Request(_)) {
                lock(&self.events).push("request");
                if let Some(assoc) = lock(&self.assoc).take() {
                    assoc.close();
                    let _ = self.deferred_tx.send(());
                    if let Some(rx) = lock(&self.release_rx).take() {
                        rx.recv_timeout(Duration::from_secs(2))
                            .expect("release deferred close sink");
                    }
                }
            }
        }
        fn closed(&self, _record: &ConnRecord) {
            lock(&self.events).push("closed");
        }
    }

    let (deferred_tx, deferred_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let sink = Arc::new(DeferredCloseSink {
        assoc: Mutex::new(None),
        deferred_tx,
        release_rx: Mutex::new(Some(release_rx)),
        events: Mutex::new(Vec::new()),
    });
    let table = ConnTable::new(sink.clone(), crate::test_tasks());
    let _tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let inner = _tunnel.inner().clone();
    let assoc = TunnelAssoc::new(inner.clone());

    // Pre-existing already-listed session on the same association, kept alive until after
    // asserting `table.snapshot().is_empty()` so `retire_listed` is tested directly.
    let wire_existing = Arc::new(Wire::default());
    let existing_session = make_assoc_session(&inner, &assoc, wire_existing.clone(), 81).await;
    assert_eq!(*lock(&sink.events), vec!["request"]);

    *lock(&sink.assoc) = Some(assoc.clone());

    let wire = Arc::new(Wire::default());
    let dial_task = tokio::spawn({
        let inner = inner.clone();
        let assoc = assoc.clone();
        let wire = wire.clone();
        async move {
            let gate = GateOutbound::arc(false, []);
            let decision = direct_decision(gate);
            let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
            let dst = target();
            let state = udp_state(dst.clone());
            let spec = SessionSpec {
                state: &state,
                conn: 82,
                decision: &decision,
                reply: &reply,
                target: socket_of(&dst),
                via: Via::Leaf,
                deadline: far_off(),
                closes: inner.table.closes(),
            };
            assoc
                .session_for_with(&spec, || async move {
                    Ok::<_, AssociateError>(wire as Arc<dyn PacketSession>)
                })
                .await
                .expect("session committed before sink deferred close")
        }
    });

    deferred_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("sink must call assoc.close() synchronously without blocking");
    assert_eq!(
        *lock(&sink.events),
        vec!["request", "request"],
        "closed event must not fire nested inside EventSink::publish"
    );
    assert!(
        !assoc.gate.is_open(),
        "re-entrant close must revoke admission immediately"
    );
    assert!(
        assoc.gate.cancel.is_cancelled(),
        "re-entrant close must cancel setup immediately before returning"
    );
    assert!(
        wire_existing.closed.load(Ordering::SeqCst) && wire.closed.load(Ordering::SeqCst),
        "re-entrant close must stop existing sessions before returning"
    );
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 0);

    // A concurrent flow starting session setup after re-entrant close returns must abort
    // without launching an outbound dial.
    let late_dialed = Arc::new(AtomicBool::new(false));
    let late_gate = GateOutbound::arc(false, []);
    let late_decision = direct_decision(late_gate);
    let late_reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let late_dst = target();
    let late_state = udp_state(late_dst.clone());
    let late_spec = SessionSpec {
        state: &late_state,
        conn: 83,
        decision: &late_decision,
        reply: &late_reply,
        target: socket_of(&late_dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes: inner.table.closes(),
    };
    let late_flag = late_dialed.clone();
    let late_res = assoc
        .session_for_with(&late_spec, || async move {
            late_flag.store(true, Ordering::SeqCst);
            Ok::<_, AssociateError>(Arc::new(Wire::default()) as Arc<dyn PacketSession>)
        })
        .await;
    assert!(late_res.is_err());
    assert!(
        !late_dialed.load(Ordering::SeqCst),
        "re-entrant close must prevent new outbound dials after returning"
    );

    let (ev_tx, ev_rx) = std::sync::mpsc::channel();
    let assoc_close = assoc.clone();
    let t_close = std::thread::spawn(move || {
        assoc_close.close();
        let _ = ev_tx.send("done");
    });

    assert!(
        ev_rx.recv_timeout(Duration::from_millis(300)).is_err(),
        "concurrent close must wait until the closed events queued behind the sink call go out"
    );

    release_tx.send(()).unwrap();
    assert_eq!(
        ev_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("concurrent close must complete once the sink call returns"),
        "done"
    );
    t_close.join().unwrap();
    let session = dial_task.await.unwrap();

    // Keep both Arc<Session> handles alive until after asserting table retirement and closed events.
    assert!(inner.table.snapshot().is_empty());
    assert_eq!(
        *lock(&sink.events),
        vec!["request", "request", "closed", "closed"]
    );
    drop(session);
    drop(existing_session);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assoc_close_linearizes_with_concurrent_sync_fast_send_poll() {
    struct SyncGateWire {
        entered: Barrier,
        release: Barrier,
        polls: AtomicUsize,
    }

    impl PacketSession for SyncGateWire {
        fn poll_send(
            &self,
            _cx: &mut Context<'_>,
            _pkt: &mut PacketBuf,
            _dst: &Address,
        ) -> Poll<io::Result<()>> {
            let n = self.polls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                self.entered.wait();
                self.release.wait();
            }
            Poll::Ready(Ok(()))
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _buf: &mut PacketBuf,
        ) -> Poll<io::Result<Address>> {
            Poll::Pending
        }

        fn close(&self) {}
    }

    let (tunnel, inner) = inner();
    tunnel.set_status(TunnelStatus::Running);
    let wire = Arc::new(SyncGateWire {
        entered: Barrier::new(2),
        release: Barrier::new(2),
        polls: AtomicUsize::new(0),
    });
    let assoc = TunnelAssoc::new(inner.clone());
    let session = make_assoc_session(&inner, &assoc, wire.clone(), 99).await;
    let id = FlowId {
        src: nat_src(source(), 99),
        conn: 99,
        dst: target(),
    };
    let flow = ready_flow(&session);
    assert!(matches!(
        assoc
            .admit()
            .unwrap()
            .get_or_create_flow(&id, || flow.clone()),
        Some(AssocFlowSlot::Created(_, None))
    ));

    let inbound = InboundInfo::new(InboundKind::Socks5);
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let assoc_send = assoc.clone();
    let reply_send = reply.clone();
    let send_thread = std::thread::spawn(move || {
        assoc_send.handle_packet(
            UdpFlow {
                inbound: &inbound,
                src: source(),
                conn: 99,
                dst: target(),
                dscp: 0,
            },
            UdpPayload::Borrowed(b"in-flight"),
            &reply_send,
        );
    });

    // Wait until Thread 1 is inside `poll_send` holding `AssocAdmit` read lock.
    wire.entered.wait();

    // Start `assoc.close()` on Thread 2; wait until `close()` is waiting for in-flight admits.
    let close_done = Arc::new(AtomicBool::new(false));
    let close_done_tx = close_done.clone();
    let assoc_close = assoc.clone();
    let close_thread = std::thread::spawn(move || {
        assoc_close.close();
        close_done_tx.store(true, Ordering::SeqCst);
    });
    wait_for_closers(&assoc, 1);
    assert!(
        !assoc.gate.cancel.is_cancelled(),
        "cancellation must not be published before in-flight admits drain"
    );
    assert!(
        !close_done.load(Ordering::SeqCst),
        "assoc.close() must wait for the in-flight synchronous poll_send to finish"
    );

    // Release Thread 1's poll_send -> both send and close complete cleanly.
    wire.release.wait();
    send_thread.join().unwrap();
    close_thread.join().unwrap();
    assert!(close_done.load(Ordering::SeqCst));
    assert!(assoc.gate.cancel.is_cancelled());
    assert_eq!(wire.polls.load(Ordering::SeqCst), 1);

    // Once `close()` has returned, subsequent fast-send attempts must never start a new `poll_send`.
    let inbound2 = InboundInfo::new(InboundKind::Socks5);
    assoc.handle_packet(
        UdpFlow {
            inbound: &inbound2,
            src: source(),
            conn: 99,
            dst: target(),
            dscp: 0,
        },
        UdpPayload::Borrowed(b"after-close"),
        &reply,
    );
    assert_eq!(
        wire.polls.load(Ordering::SeqCst),
        1,
        "no new poll_send may start after assoc.close() returns"
    );
}

#[tokio::test(start_paused = true)]
async fn pure_assoc_scanner_sweeps_idle_entries_and_stops_cleanly_without_plain_flows() {
    let (_tunnel, inner) = inner();
    assert!(inner.nat.flows.is_empty());
    assert!(inner.nat.slots.is_empty());

    let assoc = TunnelAssoc::new(inner.clone());
    let id = FlowId {
        src: nat_src(source(), 88),
        conn: 88,
        dst: target(),
    };
    let wire = Arc::new(Wire::default());
    let session = make_assoc_session(&inner, &assoc, wire.clone(), 88).await;
    let flow = match assoc
        .admit()
        .unwrap()
        .get_or_create_flow(&id, || ready_flow(&session))
        .unwrap()
    {
        AssocFlowSlot::Created(flow, None) => flow,
        _ => panic!("expected Created"),
    };
    lock(&session.flows)
        .as_mut()
        .unwrap()
        .insert(id.clone(), Arc::downgrade(flow.flow_ref()));

    start_scanner(&inner);
    assert!(inner.nat.scanning.load(Ordering::Acquire));
    assert_eq!(inner.nat.assoc_flows.load(Ordering::Acquire), 1);
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 1);

    for _ in 0..62 {
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
    }

    for _ in 0..3 {
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
    }
    for _ in 0..50 {
        if !inner.nat.scanning.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        !inner.nat.scanning.load(Ordering::Acquire),
        "scanner must stop cleanly once pure-assoc entries are gone"
    );

    assert_eq!(inner.nat.assoc_flows.load(Ordering::Acquire), 0);
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 0);
    assert!(wire.closed.load(Ordering::Relaxed));
    assert!(matches!(*read(&flow.flow_ref().phase), FlowPhase::Retired));
    assert!(matches!(
        assoc.admit().unwrap().get_or_create_flow(&id, pending_flow),
        Some(AssocFlowSlot::Created(_, None))
    ));
    assert_eq!(inner.nat.assoc_flows.load(Ordering::Acquire), 1);
    assoc.close();
    assert_eq!(inner.nat.assoc_flows.load(Ordering::Acquire), 0);
    assert!(lock(&inner.nat.assocs).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn publish_after_receive_exit_removes_connecting_slot_and_allows_redial() {
    struct ImmediateRecvErrWire {
        closed: AtomicBool,
        closed_tx: Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
    }
    impl PacketSession for ImmediateRecvErrWire {
        fn poll_send(
            &self,
            _cx: &mut Context<'_>,
            _pkt: &mut PacketBuf,
            _dst: &Address,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _buf: &mut PacketBuf,
        ) -> Poll<io::Result<Address>> {
            Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
        }
        fn close(&self) {
            self.closed.store(true, Ordering::SeqCst);
            if let Some(tx) = lock(&self.closed_tx).take() {
                let _ = tx.send(());
            }
        }
    }

    let (_tunnel, inner) = inner();
    let assoc = TunnelAssoc::new(inner.clone());
    let gate = GateOutbound::arc(false, []);
    let decision = direct_decision(gate);
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let dst = target();
    let closes = inner.table.closes();

    let (closed_tx, closed_rx) = std::sync::mpsc::sync_channel(1);
    let failing = Arc::new(ImmediateRecvErrWire {
        closed: AtomicBool::new(false),
        closed_tx: Mutex::new(Some(closed_tx)),
    });

    // Pause right after `receive_loop` is spawned and before `publish_once` runs until the
    // spawned receive task exits on `BrokenPipe`, clears any slot, and confirms `wire.close()`.
    let closed_rx = Mutex::new(closed_rx);
    lock(&assoc.hooks).before_publish = Some(Arc::new(move || {
        lock(&closed_rx)
            .recv_timeout(Duration::from_secs(2))
            .expect("receive_loop must exit and close wire before publish");
    }));

    let state1 = udp_state(dst.clone());
    let spec1 = SessionSpec {
        state: &state1,
        conn: 85,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes,
    };
    let failing_tx = failing.clone();
    let first = assoc
        .session_for_with(&spec1, || async move {
            Ok::<_, AssociateError>(failing_tx as Arc<dyn PacketSession>)
        })
        .await;
    assert!(
        first.is_err(),
        "already-ended session must not be published as Ready"
    );
    assert!(failing.closed.load(Ordering::SeqCst));
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 0);

    // Same key must immediately redial a fresh healthy session instead of reusing the dead one.
    let state2 = udp_state(dst.clone());
    let spec2 = SessionSpec {
        state: &state2,
        conn: 85,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes,
    };
    let healthy = Arc::new(Wire::default());
    let healthy_tx = healthy.clone();
    let second = assoc
        .session_for_with(&spec2, || async move {
            Ok::<_, AssociateError>(healthy_tx as Arc<dyn PacketSession>)
        })
        .await
        .expect("same key must redial cleanly after dead session was discarded");
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 1);
    drop(second);
    assoc.close();
    assert!(healthy.closed.load(Ordering::Relaxed));
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_close_from_wants_connection_counters_during_fast_send_does_not_deadlock() {
    struct CounterInterestCloseSink {
        assoc: Mutex<Option<Arc<TunnelAssoc>>>,
        closed_called: AtomicBool,
    }
    impl concord_common::EventSink for CounterInterestCloseSink {
        fn enabled(&self) -> bool {
            true
        }
        fn publish(&self, _event: concord_common::CoreEvent) {}
        fn wants_connection_counters(&self) -> bool {
            if let Some(assoc) = lock(&self.assoc).take() {
                self.closed_called.store(true, Ordering::SeqCst);
                assoc.close();
            }
            false
        }
    }

    let sink = Arc::new(CounterInterestCloseSink {
        assoc: Mutex::new(None),
        closed_called: AtomicBool::new(false),
    });
    let table = ConnTable::new(sink.clone(), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    tunnel.set_status(TunnelStatus::Running);
    let inner = tunnel.inner().clone();
    let assoc = TunnelAssoc::new(inner.clone());
    let wire = Arc::new(Wire::default());
    let session = make_assoc_session(&inner, &assoc, wire.clone(), 86).await;
    let id = FlowId {
        src: nat_src(source(), 86),
        conn: 86,
        dst: target(),
    };
    let flow = ready_flow(&session);
    assert!(matches!(
        assoc
            .admit()
            .unwrap()
            .get_or_create_flow(&id, || flow.clone()),
        Some(AssocFlowSlot::Created(_, None))
    ));
    // Arm the sink AFTER session setup so the synchronous close triggers specifically inside
    // fast-send's `uploaded(bytes)` -> `mark_dirty()` -> `wants_connection_counters()`.
    *lock(&sink.assoc) = Some(assoc.clone());

    let inbound = InboundInfo::new(InboundKind::Socks5);
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    assoc.handle_packet(
        UdpFlow {
            inbound: &inbound,
            src: source(),
            conn: 86,
            dst: target(),
            dscp: 0,
        },
        UdpPayload::Borrowed(b"fast-send"),
        &reply,
    );

    assert!(sink.closed_called.load(Ordering::SeqCst));
    assert!(assoc.gate.cancel.is_cancelled());
    assert!(wire.closed.load(Ordering::Relaxed));
    assert_eq!(inner.nat.assoc_flows.load(Ordering::Acquire), 0);
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn plain_session_waiter_cancel_keeps_active_dial_slot() {
    let (tunnel, inner) = inner();
    let wire1: Arc<dyn PacketSession> = Arc::new(Wire::default());
    let wire2: Arc<dyn PacketSession> = Arc::new(Wire::default());
    let gate = GateOutbound::arc(true, [wire1, wire2]);
    let runtime = test_runtime(&tunnel, &inner, gate.clone());
    let decision = direct_decision(gate.clone());
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let dst = target();
    let closes = inner.table.closes();

    let state1 = udp_state(dst.clone());
    let state2 = udp_state(dst.clone());
    let state3 = udp_state(dst.clone());
    let make_spec = |state| SessionSpec {
        state,
        conn: 0,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes,
    };
    let spec1 = make_spec(&state1);
    let spec2 = make_spec(&state2);
    let spec3 = make_spec(&state3);

    let mut f1 = Box::pin(session_for(&inner, &runtime, &spec1));
    let mut f2 = Box::pin(session_for(&inner, &runtime, &spec2));
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);

    assert!(f1.as_mut().poll(&mut cx).is_pending());
    assert_eq!(gate.dials.load(Ordering::SeqCst), 1);
    assert!(f2.as_mut().poll(&mut cx).is_pending());
    assert_eq!(gate.dials.load(Ordering::SeqCst), 1);
    assert_eq!(inner.nat.slots.len(), 1);

    // Cancelling the waiter must not evict the active initializer's Connecting slot.
    drop(f2);
    assert_eq!(inner.nat.slots.len(), 1);

    let mut f3 = Box::pin(session_for(&inner, &runtime, &spec3));
    assert!(f3.as_mut().poll(&mut cx).is_pending());
    assert_eq!(
        gate.dials.load(Ordering::SeqCst),
        1,
        "a third caller after waiter cancellation must join the existing dial, not redial"
    );
    assert_eq!(inner.nat.slots.len(), 1);

    gate.paused.store(false, Ordering::Release);
    gate.release.notify_waiters();

    let s1 = f1.await.expect("initializer succeeds");
    let s3 = f3.await.expect("third caller shares initializer's session");
    assert!(Arc::ptr_eq(&s1, &s3));
    assert_eq!(gate.dials.load(Ordering::SeqCst), 1);
    retire(&inner, &s1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_session_early_receive_exit_does_not_publish_dead_slot() {
    struct EarlyErrWire {
        closed: AtomicBool,
        closed_tx: Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
    }
    impl PacketSession for EarlyErrWire {
        fn poll_send(
            &self,
            _cx: &mut Context<'_>,
            _pkt: &mut PacketBuf,
            _dst: &Address,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _buf: &mut PacketBuf,
        ) -> Poll<io::Result<Address>> {
            Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
        }
        fn close(&self) {
            self.closed.store(true, Ordering::SeqCst);
            if let Some(tx) = lock(&self.closed_tx).take() {
                let _ = tx.send(());
            }
        }
    }

    struct CountingSink {
        requests: AtomicUsize,
        closed: AtomicUsize,
    }
    impl concord_common::EventSink for CountingSink {
        fn enabled(&self) -> bool {
            true
        }
        fn publish(&self, event: concord_common::CoreEvent) {
            if matches!(event, concord_common::CoreEvent::Request(_)) {
                self.requests.fetch_add(1, Ordering::SeqCst);
            }
        }
        fn closed(&self, _record: &ConnRecord) {
            self.closed.fetch_add(1, Ordering::SeqCst);
        }
    }

    let sink = Arc::new(CountingSink {
        requests: AtomicUsize::new(0),
        closed: AtomicUsize::new(0),
    });
    let table = ConnTable::new(sink.clone(), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let inner = tunnel.inner().clone();
    let (closed_tx, closed_rx) = std::sync::mpsc::sync_channel(1);
    let failing = Arc::new(EarlyErrWire {
        closed: AtomicBool::new(false),
        closed_tx: Mutex::new(Some(closed_tx)),
    });
    let healthy = Arc::new(Wire::default());
    let gate = GateOutbound::arc(
        false,
        [
            failing.clone() as Arc<dyn PacketSession>,
            healthy.clone() as Arc<dyn PacketSession>,
        ],
    );
    let runtime = test_runtime(&tunnel, &inner, gate.clone());
    let decision = direct_decision(gate.clone());
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let dst = target();
    let closes = inner.table.closes();

    let closed_rx = Mutex::new(closed_rx);
    *lock(&inner.nat.before_plain_publish) = Some(Arc::new(move || {
        lock(&closed_rx)
            .recv_timeout(Duration::from_secs(2))
            .expect("receive_loop must exit and close wire before publish_once");
    }));

    let state1 = udp_state(dst.clone());
    let spec1 = SessionSpec {
        state: &state1,
        conn: 0,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes,
    };
    let first = session_for(&inner, &runtime, &spec1).await;
    assert!(
        first.is_err(),
        "session that ended before publish_once must fail instead of publishing a dead slot"
    );
    assert!(failing.closed.load(Ordering::SeqCst));
    assert!(inner.nat.slots.is_empty());
    assert_eq!(
        sink.requests.load(Ordering::SeqCst),
        1,
        "short-lived plain session that ended before publish still announces Request"
    );
    assert_eq!(sink.closed.load(Ordering::SeqCst), 1);

    let state2 = udp_state(dst.clone());
    let spec2 = SessionSpec {
        state: &state2,
        conn: 0,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes,
    };
    let second = session_for(&inner, &runtime, &spec2)
        .await
        .expect("redial must succeed after dead Connecting slot is cleared");
    assert_eq!(gate.dials.load(Ordering::SeqCst), 2);
    assert_eq!(sink.requests.load(Ordering::SeqCst), 2);
    assert!(!healthy.closed.load(Ordering::SeqCst));
    let id = FlowId {
        src: source(),
        conn: 0,
        dst: dst.clone(),
    };
    let flow = Flow::new(0, SniffState::Idle);
    assert!(bind_default(&flow, &id, &second).is_some());
    retire(&inner, &second);
}

#[test]
fn start_scanner_runs_on_bound_handle_outside_runtime() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let tasks =
        concord_common::Tasks::new(Default::default(), Default::default(), rt.handle().clone());
    let table = ConnTable::new(Arc::new(NullSink), tasks.clone());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), tasks);
    let inner = tunnel.inner().clone();

    let id = FlowId {
        src: source(),
        conn: 0,
        dst: target(),
    };
    inner.nat.flows.insert(id, Flow::new(0, SniffState::Idle));

    start_scanner(&inner);
    assert!(
        inner.nat.scanning.load(Ordering::Acquire),
        "start_scanner must spawn onto its bound runtime handle even outside a runtime"
    );

    rt.block_on(async {
        tokio::time::pause();
        tokio::task::yield_now().await;
        assert!(
            inner.nat.scanning.load(Ordering::Acquire),
            "scanner must remain active while flows are present"
        );
        inner.nat.flows.clear();
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(
            !inner.nat.scanning.load(Ordering::Acquire),
            "scanner must clear scanning once NAT tables are empty"
        );
    });
    rt.shutdown_background();
}

#[tokio::test]
async fn session_restore_entries_reclaim_on_flow_retire_and_promote_collisions() {
    let (_tunnel, inner) = inner();
    let shared = session(&inner, Arc::default(), Arc::default());
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());

    // Sequential historical destinations over one long-lived session must not accumulate.
    for i in 1u8..=64 {
        let origin = Address::Socket(SocketAddr::from(([198, 18, 0, i], 443)));
        let real = Address::Socket(SocketAddr::from(([93, 184, 216, i], 443)));
        let id = FlowId {
            src: source(),
            conn: 0,
            dst: origin.clone(),
        };
        let flow = match inner
            .nat
            .get_or_create_flow(id.clone(), || Flow::new(0, SniffState::Idle))
        {
            FlowSlot::Created(f) => f,
            FlowSlot::Existing(_) => panic!("expected fresh flow {i}"),
        };
        let bound = bind_flow_to_session(
            FlowTarget::Plain(flow.clone()),
            &id,
            shared.clone(),
            socket_of(&real),
            &reply,
        )
        .expect("bind");
        assert!(flush_bound(&inner, &bound).await);
        assert_eq!(shared.restored(&real), origin);
        inner.nat.retire_flow_instance(&id, flow.raw());
    }
    assert!(
        read(&shared.restore.map).is_empty(),
        "retired flows must reclaim all restore entries"
    );
    assert!(!shared.restore.any.load(Ordering::Acquire));

    // Multiple live flows sharing one real IP: same-origin refcount and cross-origin promotion.
    let real_ip = [203, 0, 113, 10];
    let fake_a = [198, 18, 1, 1];
    let fake_b = [198, 18, 1, 2];
    let bind_one = |origin_ip: [u8; 4], port: u16| {
        let id = FlowId {
            src: source(),
            conn: 0,
            dst: Address::Socket(SocketAddr::from((origin_ip, port))),
        };
        let flow = match inner
            .nat
            .get_or_create_flow(id.clone(), || Flow::new(0, SniffState::Idle))
        {
            FlowSlot::Created(f) => f,
            FlowSlot::Existing(_) => panic!("expected fresh flow"),
        };
        let bound = bind_flow_to_session(
            FlowTarget::Plain(flow.clone()),
            &id,
            shared.clone(),
            SocketAddr::from((real_ip, port)),
            &reply,
        )
        .expect("bind");
        (id, flow, bound)
    };
    let (id_a1, flow_a1, _b_a1) = bind_one(fake_a, 443);
    let (id_a2, flow_a2, _b_a2) = bind_one(fake_a, 8443);
    let (id_b, flow_b, _b_b) = bind_one(fake_b, 9443);
    let probe = Address::Socket(SocketAddr::from((real_ip, 443)));

    assert_eq!(
        shared.restored(&probe),
        Address::Socket(SocketAddr::from((fake_a, 443)))
    );
    inner.nat.retire_flow_instance(&id_a1, flow_a1.raw());
    assert_eq!(
        shared.restored(&probe),
        Address::Socket(SocketAddr::from((fake_a, 443))),
        "second live flow for fake_a must keep fake_a mapped"
    );
    inner.nat.retire_flow_instance(&id_a2, flow_a2.raw());
    assert_eq!(
        shared.restored(&probe),
        Address::Socket(SocketAddr::from((fake_b, 443))),
        "retiring last fake_a flow must promote still-live fake_b"
    );
    inner.nat.retire_flow_instance(&id_b, flow_b.raw());
    assert!(read(&shared.restore.map).is_empty());
    assert!(!shared.restore.any.load(Ordering::Acquire));
    assert_eq!(shared.restored(&probe), probe);
    retire(&inner, &shared);
}

#[tokio::test(start_paused = true)]
async fn retire_and_sniff_finish_drop_domain_matcher_outside_pending_lock() {
    struct DropProbingMatcher {
        flow: Mutex<Option<Weak<Flow>>>,
        dropped_unlocked: Arc<AtomicBool>,
    }
    impl DomainMatch for DropProbingMatcher {
        fn matches(&self, _domain: &str) -> bool {
            false
        }
    }
    impl Drop for DropProbingMatcher {
        fn drop(&mut self) {
            let flow = lock(&self.flow)
                .as_ref()
                .and_then(Weak::upgrade)
                .expect("flow still alive during matcher drop");
            let _guard = flow
                .pending
                .try_lock()
                .expect("flow.pending lock must be released before DomainMatch drops");
            self.dropped_unlocked.store(true, Ordering::SeqCst);
        }
    }

    let make_flow = || {
        let dropped_unlocked = Arc::new(AtomicBool::new(false));
        let matcher = Arc::new(DropProbingMatcher {
            flow: Mutex::new(None),
            dropped_unlocked: dropped_unlocked.clone(),
        });
        let dispatcher = Dispatcher::new(DispatcherConfig {
            enable: true,
            sniffers: vec![SnifferEntry {
                kind: SnifferKind::Quic,
                ports: vec![(443, 443)],
                override_dest: true,
            }],
            skip_domain: vec![matcher.clone()],
            parse_pure_ip: true,
            ..DispatcherConfig::default()
        });
        let mut state = quic_state();
        let sniffer = dispatcher
            .plan_udp(&state.sniff_target())
            .expect("port 443 plans QUIC sniffer")
            .into_sniffer();
        let flow = Flow::new(
            0,
            SniffState::Waiting {
                sniffer,
                deadline: Instant::now() + QUIC_WAIT,
            },
        );
        *lock(&matcher.flow) = Some(Arc::downgrade(&flow));
        // Drop dispatcher and local matcher Arc so the flow's SniffState owns the last reference.
        drop(dispatcher);
        drop(matcher);
        (flow, dropped_unlocked)
    };

    let (_tunnel, inner) = inner();
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let first = hex::decode(QUIC_NGINX[0]).unwrap();
    let second = hex::decode(QUIC_NGINX[1]).unwrap();

    // 1. finish_retire on Waiting drops matcher outside pending lock.
    let (flow_w, dropped_w) = make_flow();
    flow_w.finish_retire(flow_w.take_for_retire());
    assert!(dropped_w.load(Ordering::SeqCst));

    // 2. finish_retire on Done drops matcher outside pending lock.
    let (flow_d, dropped_d) = make_flow();
    let plain_d = PlainFlow::from_test(flow_d.clone());
    deliver(&inner, &plain_d, UdpPayload::Borrowed(&first), &reply);
    deliver(&inner, &plain_d, UdpPayload::Borrowed(&second), &reply);
    assert!(matches!(lock(&flow_d.pending).sniff, SniffState::Done(_)));
    flow_d.finish_retire(flow_d.take_for_retire());
    assert!(dropped_d.load(Ordering::SeqCst));

    // 3. ready_or_queue finishing with non-QUIC drops matcher outside pending lock.
    let (flow_bad, dropped_bad) = make_flow();
    let plain_bad = PlainFlow::from_test(flow_bad);
    deliver(
        &inner,
        &plain_bad,
        UdpPayload::Borrowed(b"not-quic"),
        &reply,
    );
    assert!(dropped_bad.load(Ordering::SeqCst));

    // 4. finish_sniffing on expired Waiting drops matcher outside pending lock.
    let (flow_exp, dropped_exp) = make_flow();
    tokio::time::advance(QUIC_WAIT + Duration::from_millis(1)).await;
    let mut state = quic_state();
    finish_sniffing(&flow_exp, &mut state).await;
    assert!(dropped_exp.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_second_assoc_close_waits_for_cleanup_and_cancel_runs_last() {
    struct BlockingCloseWire {
        assoc: Mutex<Option<Arc<TunnelAssoc>>>,
        entered: std::sync::mpsc::SyncSender<()>,
        release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        cancel_seen_during_close: AtomicBool,
        closed: AtomicBool,
    }
    impl PacketSession for BlockingCloseWire {
        fn poll_send(
            &self,
            _cx: &mut Context<'_>,
            _pkt: &mut PacketBuf,
            _dst: &Address,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _buf: &mut PacketBuf,
        ) -> Poll<io::Result<Address>> {
            Poll::Pending
        }
        fn close(&self) {
            let assoc = lock(&self.assoc).clone().expect("assoc set");
            // Cancel must not fire before cleanup runs.
            self.cancel_seen_during_close
                .store(assoc.gate.cancel.is_cancelled(), Ordering::SeqCst);
            // Same-thread re-entrant close inside cleanup callback must not deadlock.
            assoc.close();
            let _ = self.entered.send(());
            if let Some(rx) = lock(&self.release).take() {
                rx.recv_timeout(Duration::from_secs(2))
                    .expect("release close barrier");
            }
            self.closed.store(true, Ordering::SeqCst);
        }
    }

    let (_tunnel, inner) = inner();
    let assoc = TunnelAssoc::new(inner.clone());
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let wire = Arc::new(BlockingCloseWire {
        assoc: Mutex::new(Some(assoc.clone())),
        entered: entered_tx,
        release: Mutex::new(Some(release_rx)),
        cancel_seen_during_close: AtomicBool::new(true),
        closed: AtomicBool::new(false),
    });
    let _session = make_assoc_session(&inner, &assoc, wire.clone(), 91).await;

    let a1 = assoc.clone();
    let t1 = std::thread::spawn(move || a1.close());
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("first close must reach wire.close()");

    let (ev_tx, ev_rx) = std::sync::mpsc::channel();
    let a2 = assoc.clone();
    let wire2 = wire.clone();
    let t2 = std::thread::spawn(move || {
        a2.close();
        let _ = ev_tx.send((
            "done",
            wire2.closed.load(Ordering::SeqCst),
            a2.gate.cancel.is_cancelled(),
        ));
    });

    wait_for_closers(&assoc, 1);
    assert!(ev_rx.try_recv().is_err());

    release_tx.send(()).unwrap();
    assert_eq!(
        ev_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("second close must unblock once first close finishes"),
        ("done", true, true),
        "wire cleanup and cancel must both be complete when second close returns"
    );
    assert!(
        !wire.cancel_seen_during_close.load(Ordering::SeqCst),
        "gate.cancel must not be cancelled before session cleanup finishes"
    );
    t1.join().unwrap();
    t2.join().unwrap();
}

// Current-thread, so no receive task can end a session and take the first panic off the closer.
#[tokio::test]
async fn a_wire_close_that_unwinds_still_tells_the_reply_the_session_ended() {
    struct PanicCloseWire;
    impl PacketSession for PanicCloseWire {
        fn poll_send(
            &self,
            _cx: &mut Context<'_>,
            _packet: &mut PacketBuf,
            _target: &Address,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _packet: &mut PacketBuf,
        ) -> Poll<io::Result<Address>> {
            Poll::Pending
        }
        fn close(&self) {
            panic!("simulated panic in wire.close()");
        }
    }

    let (sink, _tunnel, inner) = ParkOnFailed::tunnel();
    let client = Arc::new(Client::default());
    let s = session_with(&inner, Arc::new(PanicCloseWire), client.clone());
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inner.nat.end_session(&s)));
    assert!(res.is_err(), "the wire.close panic propagates");
    assert_eq!(client.ends.load(Ordering::SeqCst), 1);
    inner.nat.end_session(&s);
    assert_eq!(client.ends.load(Ordering::SeqCst), 1);
    assert_eq!(sink.closed.load(Ordering::SeqCst), 0);
    drop(s);
    assert_eq!(sink.closed.load(Ordering::SeqCst), 1);
}

struct OnCloseWire(Box<dyn Fn() + Send + Sync>);

impl PacketSession for OnCloseWire {
    fn poll_send(
        &self,
        _cx: &mut Context<'_>,
        _packet: &mut PacketBuf,
        _target: &Address,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_recv(
        &self,
        _cx: &mut Context<'_>,
        _packet: &mut PacketBuf,
    ) -> Poll<io::Result<Address>> {
        Poll::Pending
    }
    fn close(&self) {
        (self.0)();
    }
}

#[tokio::test]
async fn a_close_the_ending_session_finishes_still_ends_it_when_that_close_unwinds() {
    let (_tunnel, inner) = inner();
    let assoc = TunnelAssoc::new(inner.clone());
    let owner = Mutex::new(Some(assoc.clone()));
    let closes_assoc = Arc::new(OnCloseWire(Box::new(move || {
        let assoc = lock(&owner).take();
        if let Some(assoc) = assoc {
            assoc.close();
        }
    })));
    let client = Arc::new(Client::default());
    let reply: Arc<dyn UdpReply> = client.clone();
    let decision = direct_decision(GateOutbound::arc(false, []));
    let dst = target();
    let state = udp_state(dst.clone());
    let spec = SessionSpec {
        state: &state,
        conn: 98,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes: inner.table.closes(),
    };
    let ending = assoc
        .session_for_with(&spec, || async move {
            Ok::<_, AssociateError>(closes_assoc as Arc<dyn PacketSession>)
        })
        .await
        .expect("published");
    let unwinds = Arc::new(OnCloseWire(Box::new(|| {
        panic!("another wire.close() unwinds")
    })));
    let other = make_assoc_session(&inner, &assoc, unwinds, 99).await;
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        inner.nat.end_session(&ending);
    }));
    assert!(res.is_err(), "the close finished on release unwinds");
    assert!(assoc.gate.cancel.is_cancelled());
    assert_eq!(client.ends.load(Ordering::SeqCst), 1);
    drop(other);
}

struct RefusingOutbound(OutboundInfo);
#[async_trait]
impl Outbound for RefusingOutbound {
    fn info(&self) -> &OutboundInfo {
        &self.0
    }
    async fn connect(&self, _cx: &DialCx<'_>, _dst: &Address) -> io::Result<BoxStream> {
        Err(io::Error::from(io::ErrorKind::ConnectionRefused))
    }
    async fn associate(
        &self,
        _cx: &DialCx<'_>,
        _dst: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(io::Error::from(io::ErrorKind::ConnectionRefused))
    }
}

fn refusing_outbound() -> Arc<RefusingOutbound> {
    Arc::new(RefusingOutbound(OutboundInfo {
        name: Arc::from("LEAF"),
        kind: OutboundKind::Socks5,
        addr: Arc::from("127.0.0.1:1080"),
        udp: true,
        provider: None,
        ip_version: IpVersion::Dual,
    }))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_dial_queued_behind_a_sink_call_that_closes_the_assoc_stays_unheard() {
    struct ParkingSink {
        park: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        failed: AtomicUsize,
    }
    impl concord_common::EventSink for ParkingSink {
        fn enabled(&self) -> bool {
            true
        }
        fn publish(&self, _event: concord_common::CoreEvent) {}
        fn failed(&self, _record: Arc<ConnRecord>) {
            self.failed.fetch_add(1, Ordering::SeqCst);
            let park = lock(&self.park).take();
            if let Some(park) = park {
                park();
            }
        }
    }

    let sink = Arc::new(ParkingSink {
        park: Mutex::new(None),
        failed: AtomicUsize::new(0),
    });
    let table = ConnTable::new(sink.clone(), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let inner = tunnel.inner().clone();
    let assoc = TunnelAssoc::new(inner.clone());
    let outbound = refusing_outbound();
    let runtime = test_runtime(&tunnel, &inner, outbound.clone());
    let (parked_tx, parked_rx) = std::sync::mpsc::channel();
    let (in_sink, table) = (assoc.clone(), inner.table.clone());
    *lock(&sink.park) = Some(Box::new(move || {
        let _ = parked_tx.send(());
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while table.queued() == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the failed dial was never queued"
            );
            std::thread::yield_now();
        }
        in_sink.close();
    }));
    let drainer = {
        let table = inner.table.clone();
        std::thread::spawn(move || {
            let decision = direct_decision(GateOutbound::arc(false, []));
            let err = io::Error::other("parks the sink");
            table.failed(|| failed_record(&udp_state(target()), &decision, &err));
        })
    };
    parked_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the drainer is inside the sink");
    let decision = direct_decision(outbound);
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let dst = target();
    let state = udp_state(dst.clone());
    let spec = SessionSpec {
        state: &state,
        conn: 93,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes: inner.table.closes(),
    };
    let id = FlowId {
        src: source(),
        conn: 93,
        dst: dst.clone(),
    };
    let flow = {
        let admit = assoc.admit().expect("assoc open");
        let Some(AssocFlowSlot::Created(flow, _)) =
            admit.get_or_create_flow(&id, || Flow::new(0, SniffState::Idle))
        else {
            panic!("expected fresh assoc flow");
        };
        flow
    };
    assert!(
        connect_and_flush(&inner, &runtime, &FlowTarget::Assoc(flow), &id, &spec)
            .await
            .is_err()
    );
    drainer.join().unwrap();
    assert!(assoc.gate.cancel.is_cancelled());
    assert_eq!(
        sink.failed.load(Ordering::SeqCst),
        1,
        "the dial failure queued before the close is dropped at its turn"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_dial_heard_after_a_close_inside_a_ticket_returned_stays_unheard() {
    struct ClosingSink {
        during_enabled: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        failed: AtomicUsize,
    }
    impl concord_common::EventSink for ClosingSink {
        fn enabled(&self) -> bool {
            let during = lock(&self.during_enabled).take();
            if let Some(during) = during {
                during();
            }
            true
        }
        fn publish(&self, _event: concord_common::CoreEvent) {}
        fn failed(&self, _record: Arc<ConnRecord>) {
            self.failed.fetch_add(1, Ordering::SeqCst);
        }
    }

    let sink = Arc::new(ClosingSink {
        during_enabled: Mutex::new(None),
        failed: AtomicUsize::new(0),
    });
    let table = ConnTable::new(sink.clone(), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let inner = tunnel.inner().clone();
    let assoc = TunnelAssoc::new(inner.clone());
    let outbound = refusing_outbound();
    let runtime = test_runtime(&tunnel, &inner, outbound.clone());
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let (closed_tx, closed_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let holder = {
        let assoc = assoc.clone();
        std::thread::spawn(move || {
            let admit = assoc.admit().expect("open");
            go_rx.recv_timeout(Duration::from_secs(5)).expect("go");
            assoc.close();
            let _ = closed_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
            drop(admit);
        })
    };
    // Between the dial's open check and its event: a call holding a ticket closes and returns.
    *lock(&sink.during_enabled) = Some(Box::new(move || {
        go_tx.send(()).unwrap();
        closed_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the close inside the ticket returned");
    }));
    let decision = direct_decision(outbound);
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let dst = target();
    let state = udp_state(dst.clone());
    let spec = SessionSpec {
        state: &state,
        conn: 102,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes: inner.table.closes(),
    };
    let id = FlowId {
        src: source(),
        conn: 102,
        dst: dst.clone(),
    };
    let flow = {
        let admit = assoc.admit().expect("assoc open");
        let Some(AssocFlowSlot::Created(flow, _)) =
            admit.get_or_create_flow(&id, || Flow::new(0, SniffState::Idle))
        else {
            panic!("expected fresh assoc flow");
        };
        flow
    };
    assert!(
        connect_and_flush(&inner, &runtime, &FlowTarget::Assoc(flow), &id, &spec)
            .await
            .is_err()
    );
    assert!(
        !assoc.gate.cancel.is_cancelled(),
        "the ticket still held keeps the close from finishing"
    );
    assert_eq!(
        sink.failed.load(Ordering::SeqCst),
        0,
        "a close that returned hears no failed dial"
    );
    release_tx.send(()).unwrap();
    holder.join().unwrap();
    assert!(assoc.gate.cancel.is_cancelled());
}

#[tokio::test]
async fn late_assoc_dial_error_after_close_emits_no_failed_event() {
    struct CountingFailedSink {
        failed: AtomicUsize,
    }
    impl concord_common::EventSink for CountingFailedSink {
        fn enabled(&self) -> bool {
            true
        }
        fn publish(&self, _event: concord_common::CoreEvent) {}
        fn failed(&self, _record: Arc<ConnRecord>) {
            self.failed.fetch_add(1, Ordering::SeqCst);
        }
    }
    struct CloseThenFailOutbound {
        info: OutboundInfo,
        assoc: Mutex<Option<Arc<TunnelAssoc>>>,
        connect_calls: AtomicUsize,
        connect_hit: tokio::sync::Notify,
    }
    #[async_trait]
    impl Outbound for CloseThenFailOutbound {
        fn info(&self) -> &OutboundInfo {
            &self.info
        }
        async fn connect(&self, _cx: &DialCx<'_>, _dst: &Address) -> io::Result<BoxStream> {
            self.connect_calls.fetch_add(1, Ordering::SeqCst);
            self.connect_hit.notify_waiters();
            Err(io::Error::from(io::ErrorKind::ConnectionRefused))
        }
        async fn associate(
            &self,
            _cx: &DialCx<'_>,
            _dst: &Address,
        ) -> io::Result<Arc<dyn PacketSession>> {
            if let Some(assoc) = lock(&self.assoc).take() {
                assoc.close();
            }
            Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "connection refused",
            ))
        }
    }

    let sink = Arc::new(CountingFailedSink {
        failed: AtomicUsize::new(0),
    });
    let table = ConnTable::new(sink.clone(), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let inner = tunnel.inner().clone();
    let assoc = TunnelAssoc::new(inner.clone());
    let outbound = Arc::new(CloseThenFailOutbound {
        info: OutboundInfo {
            name: Arc::from("LEAF"),
            kind: OutboundKind::Socks5,
            addr: Arc::from("127.0.0.1:1080"),
            udp: true,
            provider: None,
            ip_version: IpVersion::Dual,
        },
        assoc: Mutex::new(Some(assoc.clone())),
        connect_calls: AtomicUsize::new(0),
        connect_hit: tokio::sync::Notify::new(),
    });
    let profile = concord_config::load_str(
        "proxies:\n  - name: LEAF\n    type: socks5\n    server: 127.0.0.1\n    port: 1080\nproxy-groups:\n  - name: AUTO\n    type: url-test\n    proxies: [LEAF]\n    url: http://1.1.1.1/generate_204\n    interval: 300\n",
        &concord_config::LoadOptions::default(),
    )
    .expect("valid url-test profile");
    let runtime = test_runtime_with_profile(
        &tunnel,
        &inner,
        outbound.clone(),
        Dispatcher::new(DispatcherConfig::default()),
        profile,
    );
    let mut decision = direct_decision(outbound.clone());
    decision.chain = [Arc::from("LEAF"), Arc::from("AUTO")].into();
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let dst = target();
    let state = udp_state(dst.clone());
    let spec = SessionSpec {
        state: &state,
        conn: 92,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes: inner.table.closes(),
    };
    let id = FlowId {
        src: source(),
        conn: 92,
        dst: dst.clone(),
    };
    let flow = {
        let admit = assoc.admit().expect("assoc open");
        let Some(AssocFlowSlot::Created(flow, _)) =
            admit.get_or_create_flow(&id, || Flow::new(0, SniffState::Idle))
        else {
            panic!("expected fresh assoc flow");
        };
        flow
    };
    let err = connect_and_flush(&inner, &runtime, &FlowTarget::Assoc(flow), &id, &spec).await;
    assert!(err.is_err());
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        sink.failed.load(Ordering::SeqCst),
        0,
        "late dial Err after assoc.close() must not emit a failed event"
    );
    assert_eq!(
        outbound.connect_calls.load(Ordering::SeqCst),
        0,
        "late dial Err after assoc.close() must not call note_dial_failed"
    );

    let assoc_open = TunnelAssoc::new(inner.clone());
    let flow_open = {
        let admit = assoc_open.admit().expect("open assoc");
        let Some(AssocFlowSlot::Created(flow, _)) =
            admit.get_or_create_flow(&id, || Flow::new(0, SniffState::Idle))
        else {
            panic!("expected fresh open assoc flow");
        };
        flow
    };
    let notified = outbound.connect_hit.notified();
    tokio::pin!(notified);
    let err2 = connect_and_flush(&inner, &runtime, &FlowTarget::Assoc(flow_open), &id, &spec).await;
    assert!(err2.is_err());
    assert_eq!(sink.failed.load(Ordering::SeqCst), 1);
    if outbound.connect_calls.load(Ordering::SeqCst) == 0 {
        timeout(Duration::from_secs(2), notified)
            .await
            .expect("open assoc dial error must trigger note_dial_failed health check");
    }
    assert!(outbound.connect_calls.load(Ordering::SeqCst) >= 1);
    assoc_open.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assoc_close_waits_for_in_flight_dial_failed_before_returning() {
    struct BlockingFailedSink {
        entered: std::sync::mpsc::SyncSender<()>,
        release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        finished: AtomicBool,
    }
    impl concord_common::EventSink for BlockingFailedSink {
        fn enabled(&self) -> bool {
            true
        }
        fn publish(&self, _event: concord_common::CoreEvent) {}
        fn failed(&self, _record: Arc<ConnRecord>) {
            let _ = self.entered.send(());
            if let Some(rx) = lock(&self.release).take() {
                rx.recv_timeout(Duration::from_secs(2))
                    .expect("release failed sink");
            }
            self.finished.store(true, Ordering::SeqCst);
        }
    }
    struct FailOutbound(OutboundInfo);
    #[async_trait]
    impl Outbound for FailOutbound {
        fn info(&self) -> &OutboundInfo {
            &self.0
        }
        async fn connect(&self, _cx: &DialCx<'_>, _dst: &Address) -> io::Result<BoxStream> {
            Err(io::Error::from(io::ErrorKind::ConnectionRefused))
        }
        async fn associate(
            &self,
            _cx: &DialCx<'_>,
            _dst: &Address,
        ) -> io::Result<Arc<dyn PacketSession>> {
            Err(io::Error::from(io::ErrorKind::ConnectionRefused))
        }
    }

    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let sink = Arc::new(BlockingFailedSink {
        entered: entered_tx,
        release: Mutex::new(Some(release_rx)),
        finished: AtomicBool::new(false),
    });
    let table = ConnTable::new(sink.clone(), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let inner = tunnel.inner().clone();
    let assoc = TunnelAssoc::new(inner.clone());
    let outbound: Arc<dyn Outbound> = Arc::new(FailOutbound(OutboundInfo {
        name: Arc::from("DIRECT"),
        kind: OutboundKind::Socks5,
        addr: Arc::from(""),
        udp: true,
        provider: None,
        ip_version: IpVersion::Dual,
    }));
    let runtime = test_runtime(&tunnel, &inner, outbound.clone());
    let decision = direct_decision(outbound);
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let dst = target();
    let id = FlowId {
        src: source(),
        conn: 97,
        dst: dst.clone(),
    };
    let flow = {
        let admit = assoc.admit().expect("open");
        let Some(AssocFlowSlot::Created(flow, _)) =
            admit.get_or_create_flow(&id, || Flow::new(0, SniffState::Idle))
        else {
            panic!("expected flow");
        };
        flow
    };
    let dial_task = tokio::spawn({
        let inner = inner.clone();
        let runtime = runtime.clone();
        let id = id.clone();
        let dst = dst.clone();
        async move {
            let state = udp_state(dst.clone());
            let spec = SessionSpec {
                state: &state,
                conn: 97,
                decision: &decision,
                reply: &reply,
                target: socket_of(&dst),
                via: Via::Leaf,
                deadline: far_off(),
                closes: inner.table.closes(),
            };
            let _ = connect_and_flush(&inner, &runtime, &FlowTarget::Assoc(flow), &id, &spec).await;
        }
    });

    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("connect_and_flush must reach failed sink");

    let (ev_tx, ev_rx) = std::sync::mpsc::channel();
    let assoc_close = assoc.clone();
    let sink_check = sink.clone();
    let t_close = std::thread::spawn(move || {
        assoc_close.close();
        let _ = ev_tx.send(("done", sink_check.finished.load(Ordering::SeqCst)));
    });

    assert!(
        ev_rx.recv_timeout(Duration::from_millis(300)).is_err(),
        "close must wait for in-flight dial_failed"
    );
    release_tx.send(()).unwrap();
    assert_eq!(
        ev_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("close must finish once failed sink returns"),
        ("done", true)
    );
    t_close.join().unwrap();
    dial_task.await.unwrap();
}

#[tokio::test]
async fn cancelled_receive_loop_and_write_back_emit_zero_packets_when_both_ready() {
    let (_tunnel, inner) = inner();
    for _ in 0..32 {
        // Scalar receive_loop: cancel and incoming packet both immediately Ready.
        let wire = Arc::new(Wire::default());
        lock(&wire.incoming).push_back(target());
        let client = Arc::new(Client::default());
        let sess = session(&inner, wire, client.clone());
        sess.close();
        receive_loop(inner.clone(), sess.clone()).await;
        assert_eq!(
            client.written.load(Ordering::SeqCst),
            0,
            "cancelled scalar receive_loop must not write back a ready datagram"
        );

        // Batch receive_loop: cancel and arriving batch both immediately Ready.
        let batch_wire = Arc::new(Wire {
            recv_batches: true,
            ..Wire::default()
        });
        lock(&batch_wire.arriving)
            .push_back((b"hi".to_vec(), SocketAddr::from(([1, 1, 1, 1], 53))));
        let batch_client = Arc::new(Client::default());
        let batch_sess = session(&inner, batch_wire, batch_client.clone());
        batch_sess.close();
        receive_loop(inner.clone(), batch_sess.clone()).await;
        assert_eq!(
            batch_client.written.load(Ordering::SeqCst),
            0,
            "cancelled batch receive_loop must not write back a ready datagram"
        );

        // Direct write_back: cancel and poll_write_back both immediately Ready.
        let wb_client = Arc::new(Client::default());
        let wb_sess = session(&inner, Arc::default(), wb_client.clone());
        let cancel = wb_sess.registration.tracked().record.cancel.clone();
        cancel.cancel();
        let pkt = PacketBuf::from_slice(b"hi");
        assert!(!super::recv::write_back(&wb_sess, &cancel, &pkt, &target()).await);
        assert_eq!(
            wb_client.written.load(Ordering::SeqCst),
            0,
            "cancelled write_back must not write back a ready datagram"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assoc_close_before_announce_suppresses_post_close_request() {
    struct CountingEventSink {
        requests: AtomicUsize,
        closed: AtomicUsize,
    }
    impl concord_common::EventSink for CountingEventSink {
        fn enabled(&self) -> bool {
            true
        }
        fn publish(&self, event: concord_common::CoreEvent) {
            if matches!(event, concord_common::CoreEvent::Request(_)) {
                self.requests.fetch_add(1, Ordering::SeqCst);
            }
        }
        fn closed(&self, _record: &ConnRecord) {
            self.closed.fetch_add(1, Ordering::SeqCst);
        }
    }

    let sink = Arc::new(CountingEventSink {
        requests: AtomicUsize::new(0),
        closed: AtomicUsize::new(0),
    });
    let table = ConnTable::new(sink.clone(), crate::test_tasks());
    let _tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let inner = _tunnel.inner().clone();
    let assoc = TunnelAssoc::new(inner.clone());
    let assoc_hook = assoc.clone();
    lock(&assoc.hooks).before_announce = Some(Arc::new(move || {
        assoc_hook.close();
    }));

    let wire = Arc::new(Wire::default());
    let gate = GateOutbound::arc(false, []);
    let decision = direct_decision(gate);
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let dst = target();
    let state = udp_state(dst.clone());
    let spec = SessionSpec {
        state: &state,
        conn: 93,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes: inner.table.closes(),
    };
    let wire_tx = wire.clone();
    let sess = assoc
        .session_for_with(&spec, || async move {
            Ok::<_, AssociateError>(wire_tx as Arc<dyn PacketSession>)
        })
        .await
        .expect("published before close");
    drop(sess);

    assert!(wire.closed.load(Ordering::SeqCst));
    assert!(inner.table.snapshot().is_empty());
    assert_eq!(
        sink.requests.load(Ordering::SeqCst),
        0,
        "assoc.close() before announce_listed must suppress post-close Request"
    );
    assert_eq!(sink.closed.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn take_batch_close_mid_poll_stops_before_write_back() {
    struct CountingBatchWire {
        recv_calls: AtomicUsize,
        on_recv: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    }
    impl PacketSession for CountingBatchWire {
        fn poll_send(
            &self,
            _cx: &mut Context<'_>,
            _packet: &mut PacketBuf,
            _target: &Address,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _packet: &mut PacketBuf,
        ) -> Poll<io::Result<Address>> {
            Poll::Pending
        }
        fn recv_batches(&self) -> bool {
            true
        }
        fn poll_recv_batch(
            &self,
            _cx: &mut Context<'_>,
            batch: &mut RecvBatch,
        ) -> Poll<io::Result<()>> {
            self.recv_calls.fetch_add(1, Ordering::SeqCst);
            let slots = batch.prepare();
            slots[..2].copy_from_slice(b"p1");
            slots[RECV_SLOT..RECV_SLOT + 2].copy_from_slice(b"p2");
            let from = SocketAddr::from(([1, 1, 1, 1], 53));
            batch.received(2, |_| (2, Some(from)));
            if let Some(cb) = lock(&self.on_recv).take() {
                cb();
            }
            Poll::Ready(Ok(()))
        }
    }
    struct HookReply {
        writes: AtomicUsize,
        on_write: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
    }
    impl UdpReply for HookReply {
        fn poll_write_back(
            &self,
            _cx: &mut Context<'_>,
            _payload: &[u8],
            _from: &Address,
        ) -> Poll<io::Result<()>> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            if let Some(cb) = lock(&self.on_write).take() {
                cb();
            }
            Poll::Ready(Ok(()))
        }
    }

    let (_tunnel, inner) = inner();
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);

    // 1) Pre-closed session: take_batch exits before calling poll_recv_batch.
    let wire1 = Arc::new(CountingBatchWire {
        recv_calls: AtomicUsize::new(0),
        on_recv: Mutex::new(None),
    });
    let reply1 = Arc::new(HookReply {
        writes: AtomicUsize::new(0),
        on_write: Mutex::new(None),
    });
    let sess1 = session_with(&inner, wire1.clone(), reply1.clone());
    let tracked1 = sess1.registration.tracked().clone();
    sess1.close();
    let mut ans1 = None;
    let poll1 = super::recv::take_batch(&mut cx, &inner, &sess1, &tracked1, &mut ans1);
    assert!(matches!(poll1, Poll::Ready(None)));
    assert_eq!(wire1.recv_calls.load(Ordering::SeqCst), 0);
    assert_eq!(reply1.writes.load(Ordering::SeqCst), 0);

    // 2) Close right after poll_recv_batch returns 2 datagrams: zero write_back calls.
    let wire2 = Arc::new(CountingBatchWire {
        recv_calls: AtomicUsize::new(0),
        on_recv: Mutex::new(None),
    });
    let reply2 = Arc::new(HookReply {
        writes: AtomicUsize::new(0),
        on_write: Mutex::new(None),
    });
    let sess2 = session_with(&inner, wire2.clone(), reply2.clone());
    let tracked2 = sess2.registration.tracked().clone();
    let close2 = sess2.clone();
    *lock(&wire2.on_recv) = Some(Box::new(move || close2.close()));
    let mut ans2 = None;
    let poll2 = super::recv::take_batch(&mut cx, &inner, &sess2, &tracked2, &mut ans2);
    assert!(matches!(poll2, Poll::Ready(None)));
    assert_eq!(wire2.recv_calls.load(Ordering::SeqCst), 1);
    assert_eq!(reply2.writes.load(Ordering::SeqCst), 0);

    // 3) Close during first datagram's write_back: second datagram in batch is not written.
    let wire3 = Arc::new(CountingBatchWire {
        recv_calls: AtomicUsize::new(0),
        on_recv: Mutex::new(None),
    });
    let reply3 = Arc::new(HookReply {
        writes: AtomicUsize::new(0),
        on_write: Mutex::new(None),
    });
    let sess3 = session_with(&inner, wire3.clone(), reply3.clone());
    let tracked3 = sess3.registration.tracked().clone();
    let close3 = sess3.clone();
    *lock(&reply3.on_write) = Some(Box::new(move || close3.close()));
    let mut ans3 = None;
    let poll3 = super::recv::take_batch(&mut cx, &inner, &sess3, &tracked3, &mut ans3);
    assert!(matches!(poll3, Poll::Ready(None)));
    assert_eq!(wire3.recv_calls.load(Ordering::SeqCst), 1);
    assert_eq!(reply3.writes.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assoc_close_after_early_receive_removes_slot_still_suppresses_request() {
    struct CountingEventSink {
        requests: AtomicUsize,
        closed: AtomicUsize,
    }
    impl concord_common::EventSink for CountingEventSink {
        fn enabled(&self) -> bool {
            true
        }
        fn publish(&self, event: concord_common::CoreEvent) {
            if matches!(event, concord_common::CoreEvent::Request(_)) {
                self.requests.fetch_add(1, Ordering::SeqCst);
            }
        }
        fn closed(&self, _record: &ConnRecord) {
            self.closed.fetch_add(1, Ordering::SeqCst);
        }
    }
    struct TriggerErrWire {
        trigger: AtomicBool,
        waker: Mutex<Option<std::task::Waker>>,
        closed_tx: Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
    }
    impl PacketSession for TriggerErrWire {
        fn poll_send(
            &self,
            _cx: &mut Context<'_>,
            _packet: &mut PacketBuf,
            _target: &Address,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_recv(
            &self,
            cx: &mut Context<'_>,
            _packet: &mut PacketBuf,
        ) -> Poll<io::Result<Address>> {
            if self.trigger.load(Ordering::Acquire) {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
            }
            *lock(&self.waker) = Some(cx.waker().clone());
            if self.trigger.load(Ordering::Acquire) {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
            }
            Poll::Pending
        }
        fn close(&self) {
            if let Some(tx) = lock(&self.closed_tx).take() {
                let _ = tx.send(());
            }
        }
    }

    let sink = Arc::new(CountingEventSink {
        requests: AtomicUsize::new(0),
        closed: AtomicUsize::new(0),
    });
    let table = ConnTable::new(sink.clone(), crate::test_tasks());
    let _tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let inner = _tunnel.inner().clone();
    let assoc = TunnelAssoc::new(inner.clone());
    let (closed_tx, closed_rx) = std::sync::mpsc::sync_channel(1);
    let wire = Arc::new(TriggerErrWire {
        trigger: AtomicBool::new(false),
        waker: Mutex::new(None),
        closed_tx: Mutex::new(Some(closed_tx)),
    });

    let wire_hook = wire.clone();
    let assoc_hook = assoc.clone();
    let inner_hook = inner.clone();
    let closed_rx = Mutex::new(closed_rx);
    lock(&assoc.hooks).before_announce = Some(Arc::new(move || {
        // Trigger receive_loop exit AFTER publish_once so Ready is removed from open.slots
        // BEFORE assoc.close() runs.
        wire_hook.trigger.store(true, Ordering::Release);
        if let Some(w) = lock(&wire_hook.waker).take() {
            w.wake();
        }
        lock(&closed_rx)
            .recv_timeout(Duration::from_secs(2))
            .expect("receive_loop must exit and close wire");
        let deadline = Instant::now() + Duration::from_secs(2);
        while inner_hook.nat.assoc_slots.load(Ordering::Acquire) != 0 {
            assert!(Instant::now() < deadline, "receive_loop must remove slot");
            std::thread::yield_now();
        }
        assoc_hook.close();
    }));

    let gate = GateOutbound::arc(false, []);
    let decision = direct_decision(gate);
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let dst = target();
    let state = udp_state(dst.clone());
    let spec = SessionSpec {
        state: &state,
        conn: 98,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes: inner.table.closes(),
    };
    let wire_tx = wire.clone();
    let sess = assoc
        .session_for_with(&spec, || async move {
            Ok::<_, AssociateError>(wire_tx as Arc<dyn PacketSession>)
        })
        .await
        .expect("published before receive exit");
    drop(sess);

    assert!(inner.table.snapshot().is_empty());
    assert_eq!(
        sink.requests.load(Ordering::SeqCst),
        0,
        "assoc.close() after receive_loop removed Ready slot must still suppress Request"
    );
    assert_eq!(sink.closed.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assoc_close_waits_for_in_flight_announce_before_returning() {
    struct BlockingRequestSink {
        entered: std::sync::mpsc::SyncSender<()>,
        release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        closed: std::sync::mpsc::SyncSender<()>,
        finished: AtomicBool,
        events: Mutex<Vec<&'static str>>,
    }
    impl concord_common::EventSink for BlockingRequestSink {
        fn enabled(&self) -> bool {
            true
        }
        fn publish(&self, event: concord_common::CoreEvent) {
            if matches!(event, concord_common::CoreEvent::Request(_)) {
                lock(&self.events).push("request");
                let _ = self.entered.send(());
                if let Some(rx) = lock(&self.release).take() {
                    rx.recv_timeout(Duration::from_secs(2))
                        .expect("release request sink");
                }
                self.finished.store(true, Ordering::SeqCst);
            }
        }
        fn closed(&self, _record: &ConnRecord) {
            lock(&self.events).push("closed");
            let _ = self.closed.try_send(());
        }
    }

    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let (closed_tx, closed_rx) = std::sync::mpsc::sync_channel(1);
    let sink = Arc::new(BlockingRequestSink {
        entered: entered_tx,
        release: Mutex::new(Some(release_rx)),
        closed: closed_tx,
        finished: AtomicBool::new(false),
        events: Mutex::new(Vec::new()),
    });
    let table = ConnTable::new(sink.clone(), crate::test_tasks());
    let _tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let inner = _tunnel.inner().clone();
    let assoc = TunnelAssoc::new(inner.clone());

    let dial_task = tokio::spawn({
        let inner = inner.clone();
        let assoc = assoc.clone();
        async move {
            let wire = Arc::new(Wire::default());
            let gate = GateOutbound::arc(false, []);
            let decision = direct_decision(gate);
            let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
            let dst = target();
            let state = udp_state(dst.clone());
            let spec = SessionSpec {
                state: &state,
                conn: 99,
                decision: &decision,
                reply: &reply,
                target: socket_of(&dst),
                via: Via::Leaf,
                deadline: far_off(),
                closes: inner.table.closes(),
            };
            assoc
                .session_for_with(&spec, || async move {
                    Ok::<_, AssociateError>(wire as Arc<dyn PacketSession>)
                })
                .await
                .expect("published")
        }
    });

    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("announce_listed must reach Request sink");

    let (ev_tx, ev_rx) = std::sync::mpsc::channel();
    let assoc_close = assoc.clone();
    let sink_check = sink.clone();
    let t_close = std::thread::spawn(move || {
        assoc_close.close();
        let _ = ev_tx.send(("done", sink_check.finished.load(Ordering::SeqCst)));
    });

    assert!(
        ev_rx.recv_timeout(Duration::from_millis(300)).is_err(),
        "assoc.close() must wait for in-flight Request announce"
    );
    release_tx.send(()).unwrap();
    assert_eq!(
        ev_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("assoc.close() must finish once Request announce returns"),
        ("done", true)
    );
    t_close.join().unwrap();
    let sess = dial_task.await.unwrap();
    drop(sess);
    closed_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("receive loop must drop final session reference and emit closed");
    assert_eq!(*lock(&sink.events), vec!["request", "closed"]);
}

#[tokio::test]
async fn assoc_close_before_a_spawned_establish_runs_dials_nothing() {
    let (tunnel, inner) = inner();
    let wire = Arc::new(Wire::default());
    let gate = GateOutbound::arc(false, [wire.clone() as Arc<dyn PacketSession>]);
    let _runtime = test_runtime(&tunnel, &inner, gate.clone());
    let handle = tunnel.open_udp_assoc().expect("open_udp_assoc");
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let inbound = InboundInfo::new(InboundKind::Socks5);
    handle.handle(
        UdpFlow {
            inbound: &inbound,
            src: source(),
            conn: 94,
            dst: target(),
            dscp: 0,
        },
        UdpPayload::Borrowed(b"first"),
        &reply,
    );
    handle.close();
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert_eq!(gate.dials.load(Ordering::SeqCst), 0);
    assert_eq!(inner.nat.assoc_flows.load(Ordering::Acquire), 0);
}

#[test]
fn close_from_inside_its_own_ticket_revokes_and_the_last_ticket_finishes() {
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (_tunnel, inner) = inner();
        let assoc = TunnelAssoc::new(inner);
        let admit = assoc.admit().expect("open");
        assoc.close();
        let revoked = !assoc.gate.is_open() && !assoc.gate.cancel.is_cancelled();
        drop(admit);
        let _ = done_tx.send((revoked, assoc.gate.cancel.is_cancelled()));
    });
    assert_eq!(
        done_rx.recv_timeout(Duration::from_secs(5)),
        Ok((true, true)),
        "a close inside its own ticket must only revoke, and the ticket's drop must finish it"
    );
}

#[test]
fn out_of_order_admit_drop_clears_tracking_cleanly() {
    let (_tunnel, inner) = inner();
    let assoc_a = TunnelAssoc::new(inner.clone());
    let assoc_b = TunnelAssoc::new(inner);
    let admit_a = assoc_a.admit().expect("admit A");
    let admit_b = assoc_b.admit().expect("admit B");
    drop(admit_a);
    assoc_a.close();
    drop(admit_b);
    assoc_b.close();
    assert!(assoc_a.gate.cancel.is_cancelled());
    assert!(assoc_b.gate.cancel.is_cancelled());
}

#[tokio::test]
async fn open_session_isolates_overlapping_nat_sessions_for_same_pair() {
    struct FactoryReply {
        opened: Mutex<Vec<Arc<Client>>>,
    }

    impl UdpReply for FactoryReply {
        fn poll_write_back(
            &self,
            _cx: &mut Context<'_>,
            _payload: &[u8],
            _from: &Address,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn open_session(&self) -> Option<Arc<dyn UdpReply>> {
            let writer = Arc::new(Client::default());
            lock(&self.opened).push(writer.clone());
            Some(writer)
        }
    }

    let (tunnel, inner) = inner();
    let wire1 = Arc::new(Wire::default());
    let wire2 = Arc::new(Wire::default());
    let gate = GateOutbound::arc(
        false,
        [
            wire1.clone() as Arc<dyn PacketSession>,
            wire2.clone() as Arc<dyn PacketSession>,
        ],
    );
    let runtime = test_runtime(&tunnel, &inner, gate.clone());
    let decision = direct_decision(gate.clone());
    let factory = Arc::new(FactoryReply {
        opened: Mutex::new(Vec::new()),
    });
    let reply_handle: Arc<dyn UdpReply> = factory.clone();
    let origin = Address::Socket("198.18.0.10:53".parse().unwrap());
    let dst = Address::Socket("1.1.1.1:53".parse().unwrap());
    let state = udp_state(origin.clone());
    let spec = SessionSpec {
        state: &state,
        conn: 0,
        decision: &decision,
        reply: &reply_handle,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes: inner.table.closes(),
    };

    // Session 1 opens dedicated writer #0.
    let s1 = session_for(&inner, &runtime, &spec).await.unwrap();
    // Simulate end_session removing s1 from nat.slots BEFORE s1 invokes session_ended().
    inner.nat.slots.remove(&s1.key);
    // Session 2 for the exact same (src, dst) opens dedicated writer #1 BEFORE s1 closes.
    let s2 = session_for(&inner, &runtime, &spec).await.unwrap();
    assert!(!Arc::ptr_eq(&s1, &s2));

    let opened = lock(&factory.opened).clone();
    assert_eq!(opened.len(), 2);
    assert!(!Arc::ptr_eq(&opened[0], &opened[1]));

    // Subsequent update_reply on s2 must NOT clobber its dedicated writer #1.
    s2.update_reply(&reply_handle);
    let s2_reply = s2.reply.load();
    assert!(Arc::ptr_eq(
        &s2_reply,
        &(opened[1].clone() as Arc<dyn UdpReply>)
    ));

    // Delayed close from s1 ends ONLY writer #0, leaving s2's writer #1 open.
    inner.nat.end_session(&s1);
    assert!(opened[0].session_ended.load(Ordering::Relaxed));
    assert!(!opened[1].session_ended.load(Ordering::Relaxed));

    inner.nat.end_session(&s2);
    assert!(opened[1].session_ended.load(Ordering::Relaxed));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_end_session_removes_ready_slot_before_ended_is_visible() {
    let (tunnel, inner) = inner();
    let gate = GateOutbound::arc(false, [Arc::new(Wire::default()) as Arc<dyn PacketSession>]);
    let runtime = test_runtime(&tunnel, &inner, gate.clone());
    let decision = direct_decision(gate);
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let dst = target();
    let state = udp_state(dst.clone());
    let spec = SessionSpec {
        state: &state,
        conn: 0,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes: inner.table.closes(),
    };
    let s = session_for(&inner, &runtime, &spec).await.unwrap();
    assert!(inner.nat.slots.contains_key(&s.key));

    // Hold `session.flows` so `end_session` pauses right after marking `ended` and removing the slot,
    // before retiring flows. Reverting atomic slot removal leaves a dead `Ready` slot visible here.
    let flows_guard = lock(&s.flows);
    let inner_tx = inner.clone();
    let s_tx = s.clone();
    let closer = std::thread::spawn(move || inner_tx.nat.end_session(&s_tx));

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !s.ended.load(Ordering::Acquire) {
        assert!(
            std::time::Instant::now() < deadline,
            "end_session must mark session.ended while flows lock is held"
        );
        std::thread::yield_now();
    }
    assert!(
        !inner.nat.slots.contains_key(&s.key),
        "Ready slot must already be removed once session.ended is visible"
    );
    drop(flows_guard);
    closer.join().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assoc_end_session_removes_ready_slot_before_ended_is_visible() {
    let (_tunnel, inner) = inner();
    let assoc = TunnelAssoc::new(inner.clone());
    let (decision, reply, dst, state, closes) = plain_spec_parts(&inner);
    let spec = SessionSpec {
        state: &state,
        conn: 97,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes,
    };
    let s = assoc
        .session_for_with(&spec, || async {
            Ok::<_, AssociateError>(Arc::new(Wire::default()) as Arc<dyn PacketSession>)
        })
        .await
        .expect("assoc session creation");
    assert_eq!(
        Keyed::of(&spec).key().clone(),
        s.key,
        "the redial below must look up the same slot"
    );

    // Hold `session.flows` on a helper thread so `end_session` pauses right after marking `ended`
    // and removing the slot without holding a `MutexGuard` across `.await`.
    let (held_tx, held_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let s_hold = s.clone();
    let holder = std::thread::spawn(move || {
        let _flows_guard = lock(&s_hold.flows);
        held_tx.send(()).unwrap();
        let _ = release_rx.recv();
    });
    held_rx.recv_timeout(Duration::from_secs(2)).unwrap();

    let inner_tx = inner.clone();
    let s_tx = s.clone();
    let closer = std::thread::spawn(move || inner_tx.nat.end_session(&s_tx));

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !s.ended.load(Ordering::Acquire) {
        assert!(
            std::time::Instant::now() < deadline,
            "end_session must mark session.ended while flows lock is held"
        );
        std::thread::yield_now();
    }
    let redialed = AtomicBool::new(false);
    let replacement =
        assoc
            .session_for_with(&spec, || {
                redialed.store(true, Ordering::SeqCst);
                async move {
                    Ok::<_, AssociateError>(Arc::new(Wire::default()) as Arc<dyn PacketSession>)
                }
            })
            .await
            .expect("ended slot must trigger a fresh dial instead of reusing the ended session");
    assert!(redialed.load(Ordering::SeqCst));
    assert!(!Arc::ptr_eq(&replacement, &s));
    release_tx.send(()).unwrap();
    holder.join().unwrap();
    closer.join().unwrap();
    assoc.close();
}

fn plain_spec_parts(inner: &Arc<Inner>) -> (Decision, Arc<dyn UdpReply>, Address, FlowState, u64) {
    let decision = direct_decision(GateOutbound::arc(false, []));
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let dst = target();
    let state = udp_state(dst.clone());
    (decision, reply, dst, state, inner.table.closes())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assoc_close_waits_for_a_dial_poll_already_running() {
    let (_tunnel, inner) = inner();
    let assoc = TunnelAssoc::new(inner.clone());
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let polls = Arc::new(AtomicUsize::new(0));
    let dial_task = tokio::spawn({
        let (inner, assoc, polls) = (inner.clone(), assoc.clone(), polls.clone());
        async move {
            let (decision, reply, dst, state, closes) = plain_spec_parts(&inner);
            let spec = SessionSpec {
                state: &state,
                conn: 71,
                decision: &decision,
                reply: &reply,
                target: socket_of(&dst),
                via: Via::Leaf,
                deadline: far_off(),
                closes,
            };
            let mut release_rx = Some(release_rx);
            assoc
                .session_for_with(&spec, || {
                    poll_fn(move |_| {
                        polls.fetch_add(1, Ordering::SeqCst);
                        if let Some(rx) = release_rx.take() {
                            let _ = entered_tx.send(());
                            let _ = rx.recv_timeout(Duration::from_secs(5));
                        }
                        Poll::<Result<Arc<dyn PacketSession>, AssociateError>>::Pending
                    })
                })
                .await
                .is_err()
        }
    });
    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("dial poll entered");
    let (ev_tx, ev_rx) = std::sync::mpsc::channel();
    let closer = {
        let assoc = assoc.clone();
        std::thread::spawn(move || {
            assoc.close();
            let _ = ev_tx.send("done");
        })
    };
    wait_for_closers(&assoc, 1);
    assert!(ev_rx.try_recv().is_err());
    release_tx.send(()).unwrap();
    assert_eq!(ev_rx.recv_timeout(Duration::from_secs(5)), Ok("done"));
    closer.join().unwrap();
    assert!(dial_task.await.unwrap(), "the dial ends aborted");
    assert_eq!(polls.load(Ordering::SeqCst), 1, "no dial poll after close");
}

#[test]
fn a_second_close_waits_for_a_ticket_in_flight_like_the_first() {
    let (_tunnel, inner) = inner();
    let assoc = TunnelAssoc::new(inner);
    let (held_tx, held_rx) = std::sync::mpsc::sync_channel(0);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(0);
    let holder = {
        let assoc = assoc.clone();
        std::thread::spawn(move || {
            let _admit = assoc.admit().expect("open");
            held_tx.send(()).unwrap();
            let _ = release_rx.recv();
        })
    };
    held_rx.recv().unwrap();
    let (ev_tx, ev_rx) = std::sync::mpsc::channel();
    let closers: Vec<_> = (0..2)
        .map(|i| {
            let (assoc, ev_tx) = (assoc.clone(), ev_tx.clone());
            std::thread::spawn(move || {
                assoc.close();
                let _ = ev_tx.send(i);
            })
        })
        .collect();
    wait_for_closers(&assoc, 2);
    assert!(
        ev_rx.try_recv().is_err(),
        "no close may return while a ticket is in flight"
    );
    release_tx.send(()).unwrap();
    for _ in 0..2 {
        ev_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("every close returns once the ticket drains");
    }
    assert!(assoc.gate.cancel.is_cancelled());
    holder.join().unwrap();
    closers.into_iter().for_each(|c| c.join().unwrap());
}

struct BlockingCloseWire {
    id: u64,
    entered: std::sync::mpsc::SyncSender<u64>,
    release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    closed: AtomicBool,
    by: Mutex<Option<std::thread::ThreadId>>,
}

impl BlockingCloseWire {
    fn arc(
        id: u64,
        entered: &std::sync::mpsc::SyncSender<u64>,
    ) -> (Arc<Self>, std::sync::mpsc::SyncSender<()>) {
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let wire = Arc::new(Self {
            id,
            entered: entered.clone(),
            release: Mutex::new(Some(release_rx)),
            closed: AtomicBool::new(false),
            by: Mutex::new(None),
        });
        (wire, release_tx)
    }
}

impl PacketSession for BlockingCloseWire {
    fn poll_send(
        &self,
        _cx: &mut Context<'_>,
        _packet: &mut PacketBuf,
        _target: &Address,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_recv(
        &self,
        _cx: &mut Context<'_>,
        _packet: &mut PacketBuf,
    ) -> Poll<io::Result<Address>> {
        Poll::Pending
    }
    fn close(&self) {
        if let Some(rx) = lock(&self.release).take() {
            *lock(&self.by) = Some(std::thread::current().id());
            let _ = self.entered.send(self.id);
            rx.recv_timeout(Duration::from_secs(5))
                .expect("the test releases this wire");
        }
        self.closed.store(true, Ordering::SeqCst);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assoc_close_waits_for_a_teardown_the_receiver_claimed_first() {
    let (_tunnel, inner) = inner();
    let assoc = TunnelAssoc::new(inner.clone());
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(2);
    let (wire, release_tx) = BlockingCloseWire::arc(72, &entered_tx);
    let session = make_assoc_session(&inner, &assoc, wire.clone(), 72).await;
    let receiver = {
        let inner = inner.clone();
        std::thread::spawn(move || inner.nat.end_session(&session))
    };
    assert_eq!(entered_rx.recv_timeout(Duration::from_secs(5)), Ok(72));
    let (ev_tx, ev_rx) = std::sync::mpsc::channel();
    let closer = {
        let (assoc, wire) = (assoc.clone(), wire.clone());
        std::thread::spawn(move || {
            assoc.close();
            let _ = ev_tx.send(wire.closed.load(Ordering::SeqCst));
        })
    };
    assert!(
        ev_rx.recv_timeout(Duration::from_millis(300)).is_err(),
        "close must wait for the teardown another thread claimed"
    );
    release_tx.send(()).unwrap();
    assert_eq!(ev_rx.recv_timeout(Duration::from_secs(5)), Ok(true));
    receiver.join().unwrap();
    closer.join().unwrap();
}

// Current-thread and no await once the sessions exist, so no receive task runs and only the two
// threads below can claim an end.
#[tokio::test]
async fn assoc_close_waits_for_a_teardown_the_receiver_claimed_after_close_took_the_slots() {
    #[derive(Debug, PartialEq)]
    enum Close {
        TornDown,
        Returned(bool),
    }
    let (_tunnel, inner) = inner();
    let assoc = TunnelAssoc::new(inner.clone());
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(2);
    let (wire_a, release_a) = BlockingCloseWire::arc(73, &entered_tx);
    let (wire_b, release_b) = BlockingCloseWire::arc(74, &entered_tx);
    let session_a = make_assoc_session(&inner, &assoc, wire_a.clone(), 73).await;
    let session_b = make_assoc_session(&inner, &assoc, wire_b.clone(), 74).await;
    let (ev_tx, ev_rx) = std::sync::mpsc::channel();
    let (cancel, torn_down) = (assoc.gate.cancel.clone(), ev_tx.clone());
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(cancel.cancelled());
        let _ = torn_down.send(Close::TornDown);
    });
    let closer = {
        let (assoc, wire_a, wire_b) = (assoc.clone(), wire_a.clone(), wire_b.clone());
        std::thread::spawn(move || {
            assoc.close();
            let both = wire_a.closed.load(Ordering::SeqCst) && wire_b.closed.load(Ordering::SeqCst);
            let _ = ev_tx.send(Close::Returned(both));
        })
    };
    let first = entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("close took the slots and began a teardown");
    let (own, other, own_release, other_release, later) = if first == 73 {
        (&wire_a, &wire_b, release_a, release_b, session_b)
    } else {
        (&wire_b, &wire_a, release_b, release_a, session_a)
    };
    assert_eq!(*lock(&own.by), Some(closer.thread().id()));
    let receiver = {
        let inner = inner.clone();
        std::thread::spawn(move || inner.nat.end_session(&later))
    };
    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the receiver claimed the other end");
    assert_eq!(*lock(&other.by), Some(receiver.thread().id()));
    own_release.send(()).unwrap();
    assert_eq!(
        ev_rx.recv_timeout(Duration::from_secs(5)),
        Ok(Close::TornDown),
        "the closer tore its own sessions down"
    );
    assert!(
        ev_rx.recv_timeout(Duration::from_millis(300)).is_err(),
        "close must wait for the teardown the receiver claimed after close took the slots"
    );
    other_release.send(()).unwrap();
    assert_eq!(
        ev_rx.recv_timeout(Duration::from_secs(5)),
        Ok(Close::Returned(true))
    );
    receiver.join().unwrap();
    closer.join().unwrap();
}

#[tokio::test]
async fn closing_another_assoc_from_a_closed_event_does_not_deadlock() {
    struct ChainSink {
        next: Mutex<Option<Arc<TunnelAssoc>>>,
        closed: Mutex<Vec<(u64, Option<EndReason>)>>,
    }
    impl concord_common::EventSink for ChainSink {
        fn enabled(&self) -> bool {
            true
        }
        fn publish(&self, _event: concord_common::CoreEvent) {}
        fn closed(&self, record: &ConnRecord) {
            lock(&self.closed).push((record.seq, record.end().map(|end| end.reason)));
            let next = lock(&self.next).take();
            if let Some(next) = next {
                next.close();
            }
        }
    }

    let sink = Arc::new(ChainSink {
        next: Mutex::new(None),
        closed: Mutex::new(Vec::new()),
    });
    let table = ConnTable::new(sink.clone(), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let inner = tunnel.inner().clone();
    let (first, second) = (
        TunnelAssoc::new(inner.clone()),
        TunnelAssoc::new(inner.clone()),
    );
    let wire_first = Arc::new(Wire::default());
    let wire_second = Arc::new(Wire::default());
    let s1 = make_assoc_session(&inner, &first, wire_first, 73).await;
    let s2 = make_assoc_session(&inner, &first, Arc::new(Wire::default()), 74).await;
    let s3 = make_assoc_session(&inner, &second, wire_second.clone(), 75).await;
    let seq = |session: &Session| session.registration.tracked().record.seq;
    // Installing s2 pruned the announcement already completed for s1.
    let closed = [
        (seq(&s2), Some(EndReason::Finished)),
        (seq(&s1), Some(EndReason::Local)),
        (seq(&s3), Some(EndReason::Finished)),
    ];
    *lock(&sink.next) = Some(second.clone());
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        first.close();
        let _ = done_tx.send(());
    });
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("a close raised from a closed event must not deadlock");
    assert!(second.gate.cancel.is_cancelled());
    assert!(wire_second.closed.load(Ordering::SeqCst));
    assert_eq!(*lock(&sink.closed), closed);
    drop((s1, s2, s3));
}

#[tokio::test]
async fn a_close_from_the_interest_check_keeps_the_request_unsent() {
    struct CloseOnEnabled {
        assoc: Mutex<Option<Arc<TunnelAssoc>>>,
        requests: AtomicUsize,
    }
    impl concord_common::EventSink for CloseOnEnabled {
        fn enabled(&self) -> bool {
            let assoc = lock(&self.assoc).take();
            if let Some(assoc) = assoc {
                assoc.close();
            }
            true
        }
        fn publish(&self, event: concord_common::CoreEvent) {
            if matches!(event, concord_common::CoreEvent::Request(_)) {
                self.requests.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    let sink = Arc::new(CloseOnEnabled {
        assoc: Mutex::new(None),
        requests: AtomicUsize::new(0),
    });
    let table = ConnTable::new(sink.clone(), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let inner = tunnel.inner().clone();
    let assoc = TunnelAssoc::new(inner.clone());
    *lock(&sink.assoc) = Some(assoc.clone());
    let wire = Arc::new(Wire::default());
    let session = make_assoc_session(&inner, &assoc, wire.clone(), 75).await;
    assert_eq!(sink.requests.load(Ordering::SeqCst), 0);
    assert!(wire.closed.load(Ordering::SeqCst));
    assert!(inner.table.snapshot().is_empty());
    drop(session);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_from_a_sink_call_and_a_closer_handing_over_closed_do_not_wait_on_each_other() {
    struct ParkingSink {
        park: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        closed: Mutex<Vec<u64>>,
    }
    impl concord_common::EventSink for ParkingSink {
        fn enabled(&self) -> bool {
            true
        }
        fn publish(&self, _event: concord_common::CoreEvent) {}
        fn closed(&self, record: &ConnRecord) {
            lock(&self.closed).push(record.seq);
        }
        fn failed(&self, _record: Arc<ConnRecord>) {
            let park = lock(&self.park).take();
            if let Some(park) = park {
                park();
            }
        }
    }

    let sink = Arc::new(ParkingSink {
        park: Mutex::new(None),
        closed: Mutex::new(Vec::new()),
    });
    let table = ConnTable::new(sink.clone(), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let inner = tunnel.inner().clone();
    let assoc = TunnelAssoc::new(inner.clone());
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (wire, release) = BlockingCloseWire::arc(76, &entered_tx);
    release.send(()).unwrap();
    let session = make_assoc_session(&inner, &assoc, wire.clone(), 76).await;
    let seq = session.registration.tracked().record.seq;
    let (parked_tx, parked_rx) = std::sync::mpsc::channel();
    let in_sink = assoc.clone();
    *lock(&sink.park) = Some(Box::new(move || {
        let _ = parked_tx.send(());
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the closer is tearing the wire down");
        in_sink.close();
    }));
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let drainer = {
        let (table, done) = (inner.table.clone(), done_tx.clone());
        std::thread::spawn(move || {
            let decision = direct_decision(GateOutbound::arc(false, []));
            let err = io::Error::other("parks the sink");
            table.failed(|| failed_record(&udp_state(target()), &decision, &err));
            let _ = done.send(());
        })
    };
    parked_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the drainer is inside the sink");
    let closer = {
        let assoc = assoc.clone();
        std::thread::spawn(move || {
            assoc.close();
            let _ = done_tx.send(());
        })
    };
    for _ in 0..2 {
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("neither close waits on the other");
    }
    drainer.join().unwrap();
    closer.join().unwrap();
    assert!(wire.closed.load(Ordering::SeqCst));
    assert_eq!(*lock(&sink.closed), [seq]);
    drop(session);
}

struct ParkOnFailed {
    park: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    requests: AtomicUsize,
    closed: AtomicUsize,
}

impl ParkOnFailed {
    fn tunnel() -> (Arc<Self>, Tunnel, Arc<Inner>) {
        let sink = Arc::new(Self {
            park: Mutex::new(None),
            requests: AtomicUsize::new(0),
            closed: AtomicUsize::new(0),
        });
        let table = ConnTable::new(sink.clone(), crate::test_tasks());
        let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
        let inner = tunnel.inner().clone();
        (sink, tunnel, inner)
    }
}

impl concord_common::EventSink for ParkOnFailed {
    fn enabled(&self) -> bool {
        true
    }
    fn publish(&self, event: concord_common::CoreEvent) {
        if matches!(event, concord_common::CoreEvent::Request(_)) {
            self.requests.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn closed(&self, _record: &ConnRecord) {
        self.closed.fetch_add(1, Ordering::SeqCst);
    }
    fn failed(&self, _record: Arc<ConnRecord>) {
        let park = lock(&self.park).take();
        if let Some(park) = park {
            park();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_an_assoc_that_owes_nothing_does_not_wait_on_another_sink_call() {
    let (sink, _tunnel, inner) = ParkOnFailed::tunnel();
    let other = TunnelAssoc::new(inner.clone());
    *lock(&sink.park) = Some(Box::new(move || {
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            other.close();
            other.close();
            let _ = done_tx.send(());
        });
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("both closes return while this sink call runs");
    }));
    let table = inner.table.clone();
    let drainer = std::thread::spawn(move || {
        let decision = direct_decision(GateOutbound::arc(false, []));
        let err = io::Error::other("parks the sink");
        table.failed(|| failed_record(&udp_state(target()), &decision, &err));
    });
    drainer
        .join()
        .expect("the sink call saw both closes return");
}

#[tokio::test]
async fn a_first_request_whose_turn_comes_after_a_close_returned_stays_unsent() {
    let (sink, _tunnel, inner) = ParkOnFailed::tunnel();
    let assoc = TunnelAssoc::new(inner.clone());
    let decision = direct_decision(GateOutbound::arc(false, []));
    let err = io::Error::other("only a record");
    let record = failed_record(&udp_state(target()), &decision, &err);
    let reg = inner
        .table
        .register_since_deferred(record, inner.table.closes())
        .expect("registered");
    let owner = Some(assoc.gate.clone() as Arc<dyn crate::table::Owner>);
    let seq = inner.table.queue_announce(reg.tracked(), owner);
    let admit = assoc.admit().expect("open");
    assoc.close();
    inner.table.flush_to(seq);
    assert_eq!(
        sink.requests.load(Ordering::SeqCst),
        0,
        "a Request whose turn comes after close returned stays unsent"
    );
    assert!(reg.tracked().announcement_settled());
    drop(admit);
    drop(reg);
    assert_eq!(sink.closed.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_claim_whose_decision_fails_leaves_the_flow_address_alone() {
    let (tunnel, inner) = inner();
    let runtime = test_runtime(&tunnel, &inner, GateOutbound::arc(false, []));
    let flow = udp_state(target());
    let before = flow.dst_ip;
    let ip = "100.64.0.1".parse().unwrap();
    let taken = crate::route::take_ip(&flow, &runtime, None, Touch::No, ip, Arc::from("peer"));
    assert!(taken.is_err());
    assert_eq!(flow.dst_ip, before);
}

#[tokio::test]
async fn a_session_keeps_its_outbounds_address_from_being_reused() {
    let (_tunnel, inner) = inner();
    let assoc = TunnelAssoc::new(inner.clone());
    let (decision, reply, dst, state, closes) = plain_spec_parts(&inner);
    let spec = SessionSpec {
        state: &state,
        conn: 98,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes,
    };
    let _session = assoc
        .session_for_with(&spec, || async {
            Ok::<_, AssociateError>(Arc::new(Wire::default()) as Arc<dyn PacketSession>)
        })
        .await
        .unwrap();
    assert_eq!(Arc::weak_count(&decision.leaf), 1);
}

const HELD: &str = "100.64.0.9";

/// A joined network holding [HELD], as a peer's own address or through a subnet route.
struct Holding {
    subnet: bool,
}

#[async_trait]
impl MeshClaims for Holding {
    fn name(&self, _host: &str) -> NameClaim {
        NameClaim::No
    }

    fn addr(&self, ip: IpAddr) -> Option<Arc<str>> {
        (!self.subnet && ip.to_string() == HELD).then(|| Arc::from("peer"))
    }

    fn subnet(&self, ip: IpAddr) -> Option<Arc<str>> {
        (self.subnet && ip.to_string() == HELD).then(|| Arc::from("route"))
    }

    fn has_subnets(&self) -> bool {
        self.subnet
    }

    async fn answer(&self, _host: &str, _query: &[u8]) -> io::Result<Vec<u8>> {
        Err(io::ErrorKind::NotConnected.into())
    }

    async fn settled(&self) {}
}

fn profile_of(yaml: &str) -> concord_config::Profile {
    concord_config::load(yaml.as_bytes(), &Default::default()).unwrap()
}

/// A runtime joined to a [Holding] network, whose DIRECT dials from the device.
fn joined_runtime(tunnel: &Tunnel, inner: &Arc<Inner>, subnet: bool, yaml: &str) -> Arc<Runtime> {
    test_runtime_joined(
        tunnel,
        inner,
        GateOutbound::node("DIRECT", true),
        Dispatcher::new(DispatcherConfig::default()),
        profile_of(yaml),
        Some(Arc::new(Holding { subnet })),
    )
}

fn held_ip() -> IpAddr {
    HELD.parse().unwrap()
}

fn named_state() -> FlowState {
    udp_state(Address::new("sub.test", 53))
}

fn claimed(runtime: &Runtime, flow: &FlowState) -> Decision {
    let owner = Arc::from("peer");
    crate::route::take_ip(flow, runtime, None, Touch::No, held_ip(), owner).unwrap()
}

#[tokio::test]
async fn preparing_a_held_address_the_route_did_not_see_takes_the_attempt() {
    let (tunnel, inner) = inner();
    let runtime = joined_runtime(&tunnel, &inner, false, "{}");
    let flow = udp_state(target());
    let mut decision = direct_decision(GateOutbound::node("DIRECT", true));
    let held = Address::Socket(SocketAddr::new(held_ip(), 53));
    let prepared = crate::target::prepare(&runtime, &flow, &mut decision, held.clone())
        .await
        .unwrap();
    let rule = decision.rule.as_ref().expect("the network's rule");
    assert_eq!((&*rule.type_name, &*rule.payload), ("Tailscale", "peer"));
    assert_eq!(prepared.dst(), &held);
    assert_eq!(decision.claim, Some(held_ip()));
}

#[tokio::test]
async fn a_datagram_name_answered_in_a_subnet_is_prepared_as_that_address() {
    let (tunnel, inner) = inner();
    let yaml = "hosts: {sub.test: 100.64.0.9}";
    let runtime = joined_runtime(&tunnel, &inner, true, yaml);
    let state = named_state();
    let mut decision = direct_decision(GateOutbound::node("DIRECT", true));
    let (sent, via) = crate::target::datagram_target(&runtime, &state, &mut decision, far_off())
        .await
        .unwrap();
    assert_eq!(sent, SocketAddr::new(held_ip(), 53));
    assert_eq!(via, Via::Leaf);
    assert_eq!(decision.claim, Some(held_ip()));
}

#[tokio::test]
async fn a_hosts_entry_does_not_replace_the_claimed_address_of_a_stream() {
    let (tunnel, inner) = inner();
    let yaml = "hosts: {sub.test: 192.0.2.7}";
    let runtime = joined_runtime(&tunnel, &inner, false, yaml);
    let mut flow = named_state();
    let decision = claimed(&runtime, &flow);
    let dst = crate::target::stream_target(&runtime, &mut flow, &decision);
    assert_eq!(dst, Address::Socket(SocketAddr::new(held_ip(), 53)));
}

#[tokio::test]
async fn a_record_of_a_claimed_flow_reports_the_claim_over_the_rules_address() {
    let (tunnel, inner) = inner();
    let runtime = joined_runtime(&tunnel, &inner, false, "{}");
    let mut flow = named_state();
    let rules_ip = "192.0.2.7".parse().ok();
    flow.dst_ip = rules_ip;
    let decision = claimed(&runtime, &flow);
    let error = io::Error::from(io::ErrorKind::TimedOut);
    let record = crate::tcp::failed_record(&flow, &decision, &error);
    assert_eq!(record.meta.dst_ip, Some(held_ip()));
    assert_eq!(flow.dst_ip, rules_ip);
}

#[tokio::test]
async fn routing_counts_the_sub_rule_it_accepts_a_candidate_from() {
    let (tunnel, inner) = inner();
    let yaml =
        "rules: ['SUB-RULE,(NETWORK,udp),s1', 'MATCH,DIRECT']\nsub-rules: {s1: ['MATCH,DIRECT']}";
    let runtime = test_runtime_with_profile(
        &tunnel,
        &inner,
        GateOutbound::node("DIRECT", true),
        Dispatcher::new(DispatcherConfig::default()),
        profile_of(yaml),
    );
    runtime.program.set_stats_enabled(true);
    let live = LiveOptions {
        mode: TunnelMode::Rule,
        ..Default::default()
    };
    let mut flow = udp_state(target());
    crate::route::route(&mut flow, &runtime, &live, Touch::Yes)
        .await
        .unwrap();
    assert_eq!(runtime.program.rules_activity()[0].hit_count, 1);
}

#[tokio::test]
async fn sessions_through_two_live_outbounds_have_different_keys() {
    let (_tunnel, inner) = inner();
    let (first, reply, dst, state, closes) = plain_spec_parts(&inner);
    let second = direct_decision(GateOutbound::arc(false, []));
    let key = |decision| {
        Keyed::of(&SessionSpec {
            state: &state,
            conn: 0,
            decision,
            reply: &reply,
            target: socket_of(&dst),
            via: Via::Leaf,
            deadline: far_off(),
            closes,
        })
        .key()
        .clone()
    };
    assert!(key(&first) == key(&first));
    assert!(key(&first) != key(&second));
}

/// The keys of one client's sessions to an IPv4 and an IPv6 address through `leaf`, and whether
/// each could be made from a source the loopback guard knows as one of the device's own sockets.
#[expect(
    clippy::disallowed_methods,
    reason = "loopback test fixture for DIRECT UDP port tracking"
)]
async fn both_families(leaf: Arc<GateOutbound>) -> (bool, [bool; 2]) {
    let table = ConnTable::new(Arc::new(concord_common::NullSink), crate::test_tasks());
    let guard = concord_net::LoopbackGuard::new(true);
    let tunnel = Tunnel::new(table, guard, crate::test_tasks());
    let inner = tunnel.inner().clone();
    let runtime = test_runtime(&tunnel, &inner, leaf.clone());
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let _ticket = inner.loopback.track_udp(&socket);
    let mut state = udp_state(target());
    state.meta.src = socket.local_addr().unwrap();
    let mut decision = direct_decision(leaf);
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let (mut keys, mut made) = (Vec::new(), [false; 2]);
    for (index, to) in ["192.0.2.1:53", "[2001:db8::1]:53"].into_iter().enumerate() {
        let to: SocketAddr = to.parse().unwrap();
        let aim = Address::Socket(to);
        let prepared = crate::target::prepare(&runtime, &state, &mut decision, aim)
            .await
            .unwrap();
        let spec = SessionSpec {
            state: &state,
            conn: 0,
            decision: &decision,
            reply: &reply,
            target: to,
            via: prepared.via,
            closes: inner.table.closes(),
            deadline: far_off(),
        };
        keys.push(Keyed::of(&spec).key().clone());
        made[index] = super::session::associate(&inner, &runtime, &spec)
            .await
            .is_ok();
    }
    (keys[0] == keys[1], made)
}

#[tokio::test]
async fn a_direct_outbound_has_one_slot_and_no_loopback_check_when_a_mux_carries_it() {
    assert_eq!(
        both_families(GateOutbound::direct(false)).await,
        (true, [true; 2])
    );
    let (one_slot, made) = both_families(GateOutbound::direct(true)).await;
    assert!(!one_slot);
    assert!(!made[0]);
}

#[tokio::test(start_paused = true)]
async fn a_lookup_and_the_session_after_it_share_one_deadline() {
    let (tunnel, inner) = inner();
    let mut slow = Arc::into_inner(GateOutbound::arc(false, [])).unwrap();
    slow.delay = Duration::from_secs(3);
    let runtime = test_runtime(&tunnel, &inner, Arc::new(slow));
    let dst = Address::new("slow.test", 53);
    let id = FlowId {
        src: source(),
        conn: 0,
        dst: dst.clone(),
    };
    let flow = match inner
        .nat
        .get_or_create_flow(id.clone(), || Flow::new(0, SniffState::Idle))
    {
        FlowSlot::Created(flow) => flow,
        FlowSlot::Existing(_) => panic!("expected fresh flow"),
    };
    let mut init = FlowInit {
        runtime,
        target: FlowTarget::Plain(flow),
        id,
        state: udp_state(dst),
        reply: Arc::new(Client::default()),
        epoch: CloseEpoch::capture(&inner),
    };
    let began = tokio::time::Instant::now();
    let error = super::nat::connect(&inner, &mut init).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(began.elapsed(), Duration::from_secs(5));
    inner.table.close_all();
}

#[tokio::test]
async fn a_host_tls_destructor_can_drop_the_last_assoc_handle() {
    thread_local! {
        static HOST_HANDLE: RefCell<Option<Arc<dyn UdpAssoc>>> = const { RefCell::new(None) };
    }

    let (tunnel, inner) = inner();
    let handle = tunnel.open_udp_assoc().unwrap();
    let owner = lock(&inner.nat.assocs)[0].clone();
    let assoc = owner.upgrade().unwrap();
    let wire = Arc::new(Wire::default());
    let _session = make_assoc_session(&inner, &assoc, wire.clone(), 180).await;

    let host = std::thread::spawn(move || {
        // Initialize the host destructor before the first use of Concord's ticket storage.
        HOST_HANDLE.with_borrow_mut(|stored| *stored = Some(handle));
        let first = assoc.admit().unwrap();
        let nested = assoc.admit().unwrap();
        drop(first);
        assert!(assoc.gate.held_here());
        drop(nested);
        assert!(!assoc.gate.held_here());
    });
    let (exited, result) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = exited.send(host.join());
    });
    result
        .recv_timeout(Duration::from_secs(5))
        .expect("host thread must finish its association destructor")
        .unwrap();

    assert!(wire.closed.load(Ordering::SeqCst));
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 0);
    assert!(owner.upgrade().is_none());
}

#[tokio::test]
async fn the_drainer_can_close_its_own_assoc_from_session_ended_without_a_ticket() {
    struct CloseOnEnded(Weak<TunnelAssoc>, AtomicBool);
    impl UdpReply for CloseOnEnded {
        fn poll_write_back(
            &self,
            _: &mut Context<'_>,
            _: &[u8],
            _: &Address,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn session_ended(&self) {
            let assoc = self.0.upgrade().unwrap();
            assert!(!assoc.gate.held_here());
            assoc.close();
            self.1.store(true, Ordering::SeqCst);
        }
    }

    let (_tunnel, inner) = inner();
    let assoc = TunnelAssoc::new(inner.clone());
    let wire = Arc::new(Wire::default());
    let reply = Arc::new(CloseOnEnded(Arc::downgrade(&assoc), AtomicBool::new(false)));
    let _session =
        make_assoc_session_with_reply(&inner, &assoc, wire.clone(), 181, reply.clone()).await;

    let (returned, result) = std::sync::mpsc::channel();
    let closer = std::thread::spawn(move || {
        assoc.close();
        returned.send(()).unwrap();
    });
    result
        .recv_timeout(Duration::from_secs(5))
        .expect("close must return after its own ticketless session_ended callback");
    closer.join().unwrap();
    assert!(reply.1.load(Ordering::SeqCst));
    assert!(wire.closed.load(Ordering::SeqCst));
}

#[derive(Default)]
struct UnwindOnCounterInterest(AtomicBool);

impl concord_common::EventSink for UnwindOnCounterInterest {
    fn enabled(&self) -> bool {
        true
    }

    fn publish(&self, _: concord_common::CoreEvent) {}

    fn wants_connection_counters(&self) -> bool {
        assert!(
            !self.0.swap(false, Ordering::SeqCst),
            "counter interest unwound"
        );
        false
    }
}

#[tokio::test]
async fn a_writer_error_after_management_close_keeps_the_core_reason() {
    struct CloseOnWrite(Mutex<Option<(Arc<ConnTable>, String)>>);
    impl UdpReply for CloseOnWrite {
        fn poll_write_back(
            &self,
            _: &mut Context<'_>,
            _: &[u8],
            _: &Address,
        ) -> Poll<io::Result<()>> {
            let (table, id) = lock(&self.0).take().unwrap();
            table.close(&id);
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }
    }

    let table = ConnTable::new(
        Arc::new(UnwindOnCounterInterest::default()),
        crate::test_tasks(),
    );
    let tunnel = Tunnel::new(
        table.clone(),
        LoopbackGuard::new(false),
        crate::test_tasks(),
    );
    let inner = tunnel.inner().clone();
    let assoc = TunnelAssoc::new(inner.clone());
    let reply = Arc::new(CloseOnWrite(Mutex::new(None)));
    let session = make_assoc_session_with_reply(
        &inner,
        &assoc,
        Arc::new(Wire::default()),
        182,
        reply.clone(),
    )
    .await;
    let record = &session.registration.tracked().record;
    *lock(&reply.0) = Some((table, record.id.clone()));
    assert!(
        !super::recv::write_back(&session, &record.cancel, &PacketBuf::take(), &target()).await
    );
    assert!(record.cancel.is_cancelled());
    assert_eq!(record.settle_end().reason, EndReason::Core);
}

#[tokio::test]
async fn a_fatal_adopted_write_closes_before_counter_interest_can_unwind() {
    struct BrokenOut;
    impl ReplyOut for BrokenOut {
        fn room(&self) -> usize {
            1
        }

        fn put(&mut self, _: &[u8], _: &Address) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    let sink = Arc::new(UnwindOnCounterInterest::default());
    let table = ConnTable::new(sink.clone(), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let inner = tunnel.inner().clone();
    let assoc = TunnelAssoc::new(inner.clone());
    let wire = Arc::new(Wire {
        recv_batches: true,
        ..Wire::default()
    });
    lock(&wire.arriving).push_back((b"packet".to_vec(), socket_of(&target())));
    let reply = Arc::new(Adopting::default());
    let session = make_assoc_session_with_reply(&inner, &assoc, wire, 183, reply.clone()).await;
    let source = lock(&reply.source).take().unwrap();
    sink.0.store(true, Ordering::SeqCst);

    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        source.poll_replies(&mut Context::from_waker(Waker::noop()), &mut BrokenOut)
    }))
    .unwrap_err();
    assert_eq!(
        panic.downcast_ref::<&str>(),
        Some(&"counter interest unwound")
    );
    assert!(session.registration.tracked().record.cancel.is_cancelled());
}

fn wait_for_closers(assoc: &TunnelAssoc, count: usize) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while lock(&assoc.gate.close.0).closers < count {
        assert!(
            std::time::Instant::now() < deadline,
            "expected {count} waiting closers"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn observe_assoc_close(
    assoc: &Arc<TunnelAssoc>,
    complete: impl FnOnce() -> bool + Send + 'static,
) -> (std::thread::JoinHandle<()>, std::sync::mpsc::Receiver<bool>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let closing = assoc.clone();
    let thread = std::thread::spawn(move || {
        closing.close();
        let _ = tx.send(complete());
    });
    wait_for_closers(assoc, 1);
    assert!(rx.try_recv().is_err());
    (thread, rx)
}

#[tokio::test]
async fn a_successful_dial_that_revokes_itself_closes_wire_before_stopping() {
    let (_tunnel, inner) = inner();
    let assoc = TunnelAssoc::new(inner.clone());
    let (decision, reply, dst, state, closes) = plain_spec_parts(&inner);
    let spec = SessionSpec {
        state: &state,
        conn: 171,
        decision: &decision,
        reply: &reply,
        target: socket_of(&dst),
        via: Via::Leaf,
        deadline: far_off(),
        closes,
    };
    let calls = Arc::new(Mutex::new(Vec::new()));
    let wire = {
        let (calls, gate) = (calls.clone(), assoc.gate.clone());
        Arc::new(OnCloseWire(Box::new(move || {
            lock(&calls).push(gate.cancel.is_cancelled());
        })))
    };

    let result = assoc
        .session_for_with(&spec, || async {
            assoc.close();
            Ok(wire as Arc<dyn PacketSession>)
        })
        .await;
    assert!(result.is_err());
    assert_eq!(*lock(&calls), [false]);
    assert!(assoc.gate.cancel.is_cancelled());
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assoc_close_waits_for_wire_rejected_by_the_old_epoch() {
    let (_tunnel, inner) = inner();
    let assoc = TunnelAssoc::new(inner.clone());
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (wire, release) = BlockingCloseWire::arc(172, &entered_tx);
    let dial = tokio::spawn({
        let (inner, assoc, wire) = (inner.clone(), assoc.clone(), wire.clone());
        async move {
            let (decision, reply, dst, state, closes) = plain_spec_parts(&inner);
            let spec = SessionSpec {
                state: &state,
                conn: 172,
                decision: &decision,
                reply: &reply,
                target: socket_of(&dst),
                via: Via::Leaf,
                deadline: far_off(),
                closes,
            };
            inner.table.close_all();
            assoc
                .session_for_with(&spec, || async { Ok(wire as Arc<dyn PacketSession>) })
                .await
                .is_err()
        }
    });

    let deadline = Duration::from_secs(5);
    assert_eq!(entered_rx.recv_timeout(deadline), Ok(172));
    let (closer, events) = observe_assoc_close(&assoc, move || wire.closed.load(Ordering::SeqCst));
    release.send(()).unwrap();
    assert_eq!(events.recv_timeout(deadline), Ok(true));
    closer.join().unwrap();
    assert!(dial.await.unwrap());
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assoc_close_waits_for_an_admitted_failure_to_finish_queuing() {
    struct PauseInterest {
        entered: std::sync::mpsc::SyncSender<()>,
        release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        finished: AtomicBool,
        failed: AtomicUsize,
    }

    impl concord_common::EventSink for PauseInterest {
        fn enabled(&self) -> bool {
            if let Some(release) = lock(&self.release).take() {
                self.entered.send(()).unwrap();
                release.recv_timeout(Duration::from_secs(5)).unwrap();
                self.finished.store(true, Ordering::SeqCst);
            }
            true
        }

        fn publish(&self, _event: concord_common::CoreEvent) {}

        fn failed(&self, _record: Arc<ConnRecord>) {
            self.failed.fetch_add(1, Ordering::SeqCst);
        }
    }

    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release, release_rx) = std::sync::mpsc::sync_channel(1);
    let sink = Arc::new(PauseInterest {
        entered: entered_tx,
        release: Mutex::new(None),
        finished: AtomicBool::new(false),
        failed: AtomicUsize::new(0),
    });
    let table = ConnTable::new(sink.clone(), crate::test_tasks());
    let tunnel = Tunnel::new(table, LoopbackGuard::new(false), crate::test_tasks());
    let inner = tunnel.inner().clone();
    let assoc = TunnelAssoc::new(inner.clone());
    let outbound = refusing_outbound();
    let runtime = test_runtime(&tunnel, &inner, outbound.clone());
    let dial = tokio::spawn({
        let (inner, assoc, sink) = (inner.clone(), assoc.clone(), sink.clone());
        async move {
            let (_, reply, dst, state, closes) = plain_spec_parts(&inner);
            let decision = direct_decision(outbound);
            let spec = SessionSpec {
                state: &state,
                conn: 173,
                decision: &decision,
                reply: &reply,
                target: socket_of(&dst),
                via: Via::Leaf,
                deadline: far_off(),
                closes,
            };
            let id = FlowId {
                src: source(),
                conn: 173,
                dst,
            };
            let flow = match assoc.admit().unwrap().get_or_create_flow(&id, pending_flow) {
                Some(AssocFlowSlot::Created(flow, _)) => flow,
                _ => panic!("fresh association flow"),
            };
            *lock(&sink.release) = Some(release_rx);
            connect_and_flush(&inner, &runtime, &FlowTarget::Assoc(flow), &id, &spec)
                .await
                .is_err()
        }
    });
    let deadline = Duration::from_secs(5);
    entered_rx.recv_timeout(deadline).unwrap();
    let (closer, events) = observe_assoc_close(&assoc, {
        let sink = sink.clone();
        move || sink.finished.load(Ordering::SeqCst)
    });
    release.send(()).unwrap();
    assert_eq!(events.recv_timeout(deadline), Ok(true));
    closer.join().unwrap();
    assert!(dial.await.unwrap());
    assert_eq!(sink.failed.load(Ordering::SeqCst), 0);
}

struct OnSendWire {
    send: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    closes: AtomicUsize,
}

impl PacketSession for OnSendWire {
    fn poll_send(
        &self,
        _: &mut Context<'_>,
        _: &mut PacketBuf,
        _: &Address,
    ) -> Poll<io::Result<()>> {
        let action = lock(&self.send).take();
        if let Some(action) = action {
            action();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_recv(&self, _: &mut Context<'_>, _: &mut PacketBuf) -> Poll<io::Result<Address>> {
        Poll::Pending
    }

    fn close(&self) {
        self.closes.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn the_last_handle_can_drop_inside_an_overflow_send_without_losing_quotas() {
    let (tunnel, inner) = inner();
    let handle = tunnel.open_udp_assoc().unwrap();
    let owner = lock(&inner.nat.assocs)[0].clone();
    let assoc = owner.upgrade().unwrap();
    let wire = Arc::new(OnSendWire {
        send: Mutex::new(Some(Box::new(move || drop(handle)))),
        closes: AtomicUsize::new(0),
    });
    let session = make_assoc_session(&inner, &assoc, wire.clone(), 174).await;
    let id = FlowId {
        src: source(),
        conn: 174,
        dst: target(),
    };
    assert!(matches!(
        assoc.admit().unwrap().get_or_create_flow(&id, pending_flow),
        Some(AssocFlowSlot::Created(_, None)),
    ));
    assert_eq!(inner.nat.assoc_flows.load(Ordering::Acquire), 1);
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 1);
    let gate = assoc.gate.clone();
    drop(assoc);

    let result = gate
        .send_packet(&*session.inner, &mut PacketBuf::take(), &target())
        .await;
    assert!(matches!(result, Some(Ok(()))));
    assert!(owner.upgrade().is_none());
    assert_eq!(inner.nat.assoc_flows.load(Ordering::Acquire), 0);
    assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 0);
    assert_eq!(wire.closes.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_send_callback_closing_a_different_association_waits_for_its_ticket() {
    let (_tunnel, inner) = inner();
    let a = TunnelAssoc::new(inner.clone());
    let b = TunnelAssoc::new(inner);
    let (tx, events) = std::sync::mpsc::channel();
    let held = a.admit().unwrap();
    let gate = b.gate.clone();
    let closing = a.clone();
    let sender = tokio::spawn(async move {
        let wire = OnSendWire {
            send: Mutex::new(Some(Box::new(move || {
                closing.close();
                let _ = tx.send(closing.gate.cancel.is_cancelled());
            }))),
            closes: AtomicUsize::new(0),
        };
        gate.send_packet(&wire, &mut PacketBuf::take(), &target())
            .await
    });
    let deadline = Duration::from_secs(5);
    wait_for_closers(&a, 1);
    assert!(events.try_recv().is_err());
    drop(held);
    assert_eq!(events.recv_timeout(deadline), Ok(true));
    assert!(matches!(sender.await.unwrap(), Some(Ok(()))));
    b.close();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assoc_close_waits_for_ordinary_write_in_each_receive_path() {
    struct BlockWriter {
        backlog: bool,
        entered: std::sync::mpsc::SyncSender<()>,
        release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        finished: AtomicBool,
    }

    impl UdpReply for BlockWriter {
        fn poll_write_back(
            &self,
            cx: &mut Context<'_>,
            _: &[u8],
            _: &Address,
        ) -> Poll<io::Result<()>> {
            if self.backlog && cx.waker().will_wake(Waker::noop()) {
                return Poll::Pending;
            }
            let release = lock(&self.release).take().expect("one writer poll");
            self.entered.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(5)).unwrap();
            self.finished.store(true, Ordering::SeqCst);
            Poll::Ready(Ok(()))
        }
    }

    let deadline = Duration::from_secs(5);
    for (batch, backlog) in [(false, false), (true, false), (true, true)] {
        let (_tunnel, inner) = inner();
        let assoc = TunnelAssoc::new(inner.clone());
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (release, release_rx) = std::sync::mpsc::sync_channel(1);
        let reply = Arc::new(BlockWriter {
            backlog,
            entered: entered_tx,
            release: Mutex::new(Some(release_rx)),
            finished: AtomicBool::new(false),
        });
        let wire = Arc::new(Wire {
            recv_batches: batch,
            ..Wire::default()
        });
        if batch {
            lock(&wire.arriving).push_back((b"packet".to_vec(), socket_of(&target())));
        } else {
            lock(&wire.incoming).push_back(target());
        }
        let _session =
            make_assoc_session_with_reply(&inner, &assoc, wire, 175, reply.clone()).await;
        entered_rx.recv_timeout(deadline).expect("writer entered");
        let (closer, events) =
            observe_assoc_close(&assoc, move || reply.finished.load(Ordering::SeqCst));
        release.send(()).unwrap();
        assert_eq!(
            events.recv_timeout(deadline),
            Ok(true),
            "batch={batch}, backlog={backlog}"
        );
        closer.join().unwrap();
    }
}

#[tokio::test]
async fn a_parked_write_future_is_preserved_and_cannot_poll_again_after_revoke() {
    #[derive(Default)]
    struct ParkedWriter {
        futures: AtomicUsize,
        polls: AtomicUsize,
    }

    impl UdpReply for ParkedWriter {
        fn poll_write_back(
            &self,
            _: &mut Context<'_>,
            _: &[u8],
            _: &Address,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }

        fn write_back<'a>(&'a self, _: &'a [u8], _: &'a Address) -> concord_common::SendFuture<'a> {
            self.futures.fetch_add(1, Ordering::SeqCst);
            Box::pin(poll_fn(move |_| {
                if self.polls.fetch_add(1, Ordering::SeqCst) < 2 {
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(()))
                }
            }))
        }
    }

    let (_tunnel, inner) = inner();
    let assoc = TunnelAssoc::new(inner.clone());
    let reply = Arc::new(ParkedWriter::default());
    let session = make_assoc_session_with_reply(
        &inner,
        &assoc,
        Arc::new(Wire::default()),
        176,
        reply.clone(),
    )
    .await;
    let cancel = &session.registration.tracked().record.cancel;
    let packet = PacketBuf::take();
    let from = target();
    let mut write = std::pin::pin!(super::recv::write_back(&session, cancel, &packet, &from));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(write.as_mut().poll(&mut cx).is_pending());
    assert!(write.as_mut().poll(&mut cx).is_pending());
    assert_eq!(reply.futures.load(Ordering::SeqCst), 1);
    assert_eq!(reply.polls.load(Ordering::SeqCst), 2);

    let held = assoc.admit().unwrap();
    assoc.close();
    assert!(
        !cancel.is_cancelled(),
        "the gate must reject before cancellation can win"
    );
    assert_eq!(write.as_mut().poll(&mut cx), Poll::Ready(false));
    assert_eq!(reply.polls.load(Ordering::SeqCst), 2);
    drop(held);
}

#[tokio::test]
async fn an_adopted_put_that_revokes_the_association_cannot_admit_the_next_packet() {
    struct RevokingOut<'a> {
        assoc: &'a Arc<TunnelAssoc>,
        puts: usize,
    }

    impl ReplyOut for RevokingOut<'_> {
        fn room(&self) -> usize {
            2 - self.puts
        }
        fn put(&mut self, _: &[u8], _: &Address) -> io::Result<()> {
            self.puts += 1;
            if self.puts == 1 {
                self.assoc.close();
                assert!(!self.assoc.gate.cancel.is_cancelled());
            }
            Ok(())
        }
    }

    let (_tunnel, inner) = inner();
    let assoc = TunnelAssoc::new(inner.clone());
    let wire = Arc::new(Wire {
        recv_batches: true,
        ..Wire::default()
    });
    let from = socket_of(&target());
    lock(&wire.arriving).extend([(b"a".to_vec(), from), (b"b".to_vec(), from)]);
    let reply = Arc::new(Adopting::default());
    let session =
        make_assoc_session_with_reply(&inner, &assoc, wire.clone(), 177, reply.clone()).await;
    let source = lock(&reply.source).take().unwrap();
    let mut out = RevokingOut {
        assoc: &assoc,
        puts: 0,
    };

    let result = source.poll_replies(&mut Context::from_waker(Waker::noop()), &mut out);
    assert_eq!(result, Poll::Ready(Replies::Ended));
    assert_eq!(out.puts, 1);
    assert_eq!(
        session
            .registration
            .tracked()
            .record
            .download
            .load(Ordering::Relaxed),
        1
    );
    assert!(assoc.gate.cancel.is_cancelled());
    assert!(wire.closed.load(Ordering::SeqCst));
}

#[tokio::test]
async fn an_inline_batch_write_that_revokes_cannot_admit_the_next_packet() {
    struct CloseOnWrite {
        assoc: Weak<TunnelAssoc>,
        count: AtomicUsize,
    }

    impl UdpReply for CloseOnWrite {
        fn poll_write_back(
            &self,
            _: &mut Context<'_>,
            _: &[u8],
            _: &Address,
        ) -> Poll<io::Result<()>> {
            if self.count.fetch_add(1, Ordering::SeqCst) == 0 {
                self.assoc.upgrade().unwrap().close();
            }
            Poll::Ready(Ok(()))
        }
    }

    let (_tunnel, inner) = inner();
    let assoc = TunnelAssoc::new(inner.clone());
    let wire = Arc::new(Wire {
        recv_batches: true,
        ..Wire::default()
    });
    let from = socket_of(&target());
    lock(&wire.arriving).extend([(b"a".to_vec(), from), (b"b".to_vec(), from)]);
    let reply = Arc::new(CloseOnWrite {
        assoc: Arc::downgrade(&assoc),
        count: AtomicUsize::new(0),
    });
    let session =
        make_assoc_session_with_reply(&inner, &assoc, wire.clone(), 178, reply.clone()).await;
    let mut answered = None;
    let result = super::recv::take_batch(
        &mut Context::from_waker(Waker::noop()),
        &inner,
        &session,
        session.registration.tracked(),
        &mut answered,
    );

    assert!(matches!(result, Poll::Ready(None)));
    assert_eq!(reply.count.load(Ordering::SeqCst), 1);
    assert!(wire.closed.load(Ordering::SeqCst));
}

#[tokio::test]
async fn an_open_session_callback_that_revokes_or_panics_leaves_the_wire_with_its_ticket() {
    struct OpenReply(Mutex<Option<Box<dyn FnOnce() + Send>>>);

    impl UdpReply for OpenReply {
        fn poll_write_back(
            &self,
            _: &mut Context<'_>,
            _: &[u8],
            _: &Address,
        ) -> Poll<io::Result<()>> {
            panic!("a rejected writer must not receive")
        }

        fn open_session(&self) -> Option<Arc<dyn UdpReply>> {
            let action = lock(&self.0).take().unwrap();
            action();
            None
        }
    }

    for unwind in [false, true] {
        let (_tunnel, inner) = inner();
        let assoc = TunnelAssoc::new(inner.clone());
        let (decision, _, dst, state, closes) = plain_spec_parts(&inner);
        let reply: Arc<dyn UdpReply> = Arc::new(OpenReply(Mutex::new(Some(Box::new({
            let assoc = assoc.clone();
            move || {
                assoc.close();
                assert!(assoc.gate.held_here());
                assert!(!assoc.gate.cancel.is_cancelled());
                assert!(!unwind, "the writer's open callback panics after revoking");
            }
        })))));
        let spec = SessionSpec {
            state: &state,
            conn: 179,
            decision: &decision,
            reply: &reply,
            target: socket_of(&dst),
            via: Via::Leaf,
            deadline: far_off(),
            closes,
        };
        let closed = Arc::new(Mutex::new(Vec::new()));
        let wire = Arc::new(OnCloseWire(Box::new({
            let (closed, gate) = (closed.clone(), assoc.gate.clone());
            move || lock(&closed).push(gate.cancel.is_cancelled())
        })));

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut dial = std::pin::pin!(
                assoc.session_for_with(&spec, || async { Ok(wire as Arc<dyn PacketSession>) })
            );
            dial.as_mut().poll(&mut Context::from_waker(Waker::noop()))
        }));
        if unwind {
            let panic = result.err().expect("the initial writer panic propagates");
            assert_eq!(
                panic.downcast_ref::<&str>().copied(),
                Some("the writer's open callback panics after revoking")
            );
        } else {
            assert!(matches!(result.unwrap(), Poll::Ready(Err(_))));
        }
        assert_eq!(
            *lock(&closed),
            [false],
            "one close, before the last ticket leaves"
        );
        assert!(assoc.gate.cancel.is_cancelled());
        assert_eq!(inner.nat.assoc_slots.load(Ordering::Acquire), 0);
        assert!(inner.table.snapshot().is_empty());
    }
}

#[tokio::test]
async fn assoc_close_waits_for_an_adopted_read_even_without_an_in_flight_put() {
    struct PendingBatch {
        entered: std::sync::mpsc::SyncSender<()>,
        release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        finished: AtomicBool,
    }

    impl PacketSession for PendingBatch {
        fn poll_send(
            &self,
            _: &mut Context<'_>,
            _: &mut PacketBuf,
            _: &Address,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_recv(&self, _: &mut Context<'_>, _: &mut PacketBuf) -> Poll<io::Result<Address>> {
            Poll::Pending
        }

        fn recv_batches(&self) -> bool {
            true
        }

        fn poll_recv_batch(&self, _: &mut Context<'_>, _: &mut RecvBatch) -> Poll<io::Result<()>> {
            let release = lock(&self.release).take().expect("one read");
            self.entered.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(5)).unwrap();
            self.finished.store(true, Ordering::SeqCst);
            Poll::Pending
        }
    }

    let (_tunnel, inner) = inner();
    let assoc = TunnelAssoc::new(inner.clone());
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release, release_rx) = std::sync::mpsc::sync_channel(1);
    let wire = Arc::new(PendingBatch {
        entered: entered_tx,
        release: Mutex::new(Some(release_rx)),
        finished: AtomicBool::new(false),
    });
    let reply = Arc::new(Adopting::default());
    let _session =
        make_assoc_session_with_reply(&inner, &assoc, wire.clone(), 180, reply.clone()).await;
    let source = lock(&reply.source)
        .take()
        .expect("reply adopted this session");
    let reader = std::thread::spawn(move || {
        let mut out = Collect::new(1);
        assert!(
            source
                .poll_replies(&mut Context::from_waker(Waker::noop()), &mut out)
                .is_pending()
        );
        assert!(out.got.is_empty());
    });
    let deadline = Duration::from_secs(5);
    entered_rx
        .recv_timeout(deadline)
        .expect("adopted read entered");
    let (closer, events) =
        observe_assoc_close(&assoc, move || wire.finished.load(Ordering::SeqCst));
    release.send(()).unwrap();
    assert_eq!(events.recv_timeout(deadline), Ok(true));
    closer.join().unwrap();
    reader.join().unwrap();
}
