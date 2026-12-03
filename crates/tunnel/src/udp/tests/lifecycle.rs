use std::future::Future;
use std::sync::Barrier;

use async_trait::async_trait;
use concord_common::scripts::ScriptSlot;
use concord_common::{
    BoxStream, DialCx, DialEnv, FlowHandler, IpVersion, OutboundInfo, OutboundKind, SockOpts,
    Tasks, TunnelMode,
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
    BoundFlow, FlowInit, FlowSlot, FlowTarget, PlainFlow, bind_flow_to_session, establish,
    finish_sniffing, flush_bound,
};
use super::recv::answered_flow;
use super::session::SessionSpec;
use super::*;
use crate::dns_upstream::DnsUpstreams;
use crate::runtime::{LiveOptions, Parts, TunnelStatus};
use crate::sniff::testdata::QUIC_NGINX;
use crate::sniff::{Dispatcher, DispatcherConfig, DomainMatch, SnifferEntry, SnifferKind};

fn quic_dispatcher() -> Dispatcher {
    Dispatcher::new(DispatcherConfig {
        enable: true,
        sniffers: vec![SnifferEntry {
            kind: SnifferKind::Quic,
            ports: vec![(443, 443)],
            override_dest: true,
        }],
        parse_pure_ip: true,
        ..DispatcherConfig::default()
    })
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

struct GateOutbound {
    info: OutboundInfo,
    dials: AtomicUsize,
    entered: Notify,
    release: Notify,
    paused: AtomicBool,
    wires: Mutex<VecDeque<Arc<dyn PacketSession>>>,
}

impl GateOutbound {
    fn arc(paused: bool, wires: impl IntoIterator<Item = Arc<dyn PacketSession>>) -> Arc<Self> {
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
        })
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

    async fn connect(&self, _cx: &DialCx<'_>, _dst: &Address) -> io::Result<BoxStream> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "udp-only gate"))
    }

    async fn associate(
        &self,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        self.dials.fetch_add(1, Ordering::SeqCst);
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
    mut profile: concord_config::Profile,
) -> Arc<Runtime> {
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
                mesh: None,
            }),
            fetcher: Arc::new(NoFetcher),
            events: Arc::new(NullSink),
            route: Arc::new(NoMoved),
            options: Arc::new(NoDefaults),
            home: Arc::new(HomeDir::new(std::env::temp_dir())),
            trust,
            factory: Arc::new(StaticFactory(outbound)),
            extra_builtins: Vec::new(),
            tasks: Tasks::current(Default::default(), Default::default()),
        },
    )
    .unwrap();
    let geo = Arc::new(GeoStore::new(std::env::temp_dir()));
    let program = RouteProgram::compile(
        &[],
        &Default::default(),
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
        mesh: None,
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
        id.dst.clone(),
        &reply,
    )
}

#[tokio::test]
async fn stale_flow_detach_leaves_replacement_flow_on_same_session() {
    let (_tunnel, inner) = inner();
    let shared = session(&inner, Arc::default(), Arc::default(), 1);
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
        target: &dst,
        closes: inner.table.closes(),
    };
    let session_a = session_for(&inner, &runtime, &spec_a)
        .await
        .expect("real session_for for A");
    let bound_a = bind_flow_to_session(
        FlowTarget::Plain(flow_a.clone()),
        &id,
        session_a.clone(),
        dst.clone(),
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
        target: &dst,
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
        dst.clone(),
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
        target: &target_a,
        closes: inner.table.closes(),
    };
    let shared = session_for(&inner, &runtime, &spec_a)
        .await
        .expect("real session_for for A");
    let bound_a = bind_flow_to_session(
        FlowTarget::Plain(flow_a.clone()),
        &id,
        shared.clone(),
        target_a.clone(),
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
        target_b.clone(),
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
            target_a,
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
    let shared = session(&inner, wire.clone(), Arc::default(), 1);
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
    let old = session(&inner, Arc::default(), Arc::default(), 1);
    let id = FlowId {
        src: source(),
        conn: 0,
        dst: target(),
    };
    // Hold a live strong Arc to `old_flow` so `drop_session(&old)` upgrades it and actually
    // runs instance-scoped removal against the NAT table.
    let old_flow = inner.nat.flows.get(&id).unwrap().clone();

    let new = session(&inner, Arc::default(), Arc::default(), 2);
    let replacement = ready_flow(&new);
    inner.nat.flows.insert(id.clone(), replacement.clone());

    inner.nat.drop_session(&old);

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
        target: &dst,
        closes: inner.table.closes(),
    };
    let spec2 = SessionSpec {
        state: &state2,
        conn: 0,
        decision: &decision,
        reply: &reply,
        target: &dst,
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
        target: &dst,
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
    inner.nat.drop_session(&s1);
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
    let shared = session(&inner, Arc::default(), Arc::default(), 1);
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

    inner.nat.drop_session(&shared);
    let late_flow = pending_flow();
    assert!(bind_default(&late_flow, &id, &shared).is_none());
    assert!(matches!(*read(&late_flow.phase), FlowPhase::Setting));
}

#[tokio::test]
async fn answered_flow_exact_fallback_and_multi_flow_read_only_owning_session() {
    let (_tunnel, inner) = inner();
    let old = session(&inner, Arc::default(), Arc::default(), 1);
    let new = session(&inner, Arc::default(), Arc::default(), 2);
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
    let gate = GateOutbound::arc(false, []);
    let decision = direct_decision(gate);
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let dst = target();
    let state = udp_state(dst.clone());
    let spec = SessionSpec {
        state: &state,
        conn,
        decision: &decision,
        reply: &reply,
        target: &dst,
        closes: inner.table.closes(),
    };
    assoc
        .session_for_with_test(&spec, || async move { Ok(wire) })
        .await
        .expect("assoc session creation")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_get_or_create_flow_merges_complementary_quic_fragments_assoc() {
    let (tunnel, inner) = inner();
    let wire = Arc::new(Wire::default());
    let gate = GateOutbound::arc(false, [wire.clone() as Arc<dyn PacketSession>]);
    let _runtime = test_runtime_with_sniffer(&tunnel, &inner, gate.clone(), quic_dispatcher());
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let handle = tunnel.open_udp_assoc().expect("open_udp_assoc");
    let assoc = lock(&inner.nat.assocs)[0]
        .upgrade()
        .expect("opened TunnelAssoc registered");
    let miss_barrier = Arc::new(Barrier::new(2));
    let miss_hits = Arc::new(AtomicUsize::new(0));
    let miss_tx = miss_barrier.clone();
    let miss_hits_tx = miss_hits.clone();
    lock(&assoc.hooks).first_miss = Some(Arc::new(move || {
        miss_hits_tx.fetch_add(1, Ordering::SeqCst);
        miss_tx.wait();
    }));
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
    assert_eq!(
        miss_hits.load(Ordering::SeqCst),
        2,
        "both racing threads must hit the first_miss hook before entering create"
    );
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
    assert!(Arc::ptr_eq(&evicted, first_flow.raw()));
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
        while session.sender_running.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("drain_overflow_mode must exit on assoc.close()");
    assert!(!session.sender_running.load(Ordering::Acquire));
    assert!(lock(&session.overflow).is_empty());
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
        target: &dst,
        closes,
    };
    let state_b = udp_state(dst.clone());
    let spec_b = SessionSpec {
        state: &state_b,
        conn: 77,
        decision: &decision,
        reply: &reply,
        target: &dst,
        closes,
    };

    // Pin both production `session_for_with` futures and poll each to Pending deterministically.
    let a_dialed_tx = a_dialed.clone();
    let mut racer_a = Box::pin(assoc.session_for_with_test(&spec_a, || async move {
        a_dialed_tx.store(true, Ordering::SeqCst);
        std::future::pending::<io::Result<Arc<dyn PacketSession>>>().await
    }));
    let b_dialed_tx = b_dialed.clone();
    let wire_b_tx = wire_b.clone();
    let mut racer_b = Box::pin(assoc.session_for_with_test(&spec_b, || async move {
        b_dialed_tx.store(true, Ordering::SeqCst);
        Ok(wire_b_tx as Arc<dyn PacketSession>)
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
        target: &dst,
        closes,
    };
    let session_c = assoc
        .session_for_with_test(&spec_c, || async {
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
        target: &dst,
        closes,
    };
    let assoc_in_dial = assoc.clone();
    let wire_tx = wire.clone();
    let result = assoc
        .session_for_with_test(&spec, || async move {
            assoc_in_dial.close();
            Ok(wire_tx as Arc<dyn PacketSession>)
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
            target: &dst,
            closes,
        };
        assoc_dial
            .session_for_with_test(
                &spec,
                || async move { Ok(wire_tx as Arc<dyn PacketSession>) },
            )
            .await
    });

    // Wait until `start_session_receive` (`reply.adopt`) is running inside `read(&gate.admit)`.
    reply.entered.wait();

    let contended = Arc::new(Barrier::new(2));
    let contended_tx = contended.clone();
    lock(&assoc.hooks).close_contended = Some(Arc::new(move || {
        contended_tx.wait();
    }));
    let close_done = Arc::new(AtomicBool::new(false));
    let close_done_tx = close_done.clone();
    let assoc_close = assoc.clone();
    let close_thread = std::thread::spawn(move || {
        assoc_close.close();
        close_done_tx.store(true, Ordering::SeqCst);
    });
    // Only unblocks once `close()` called `try_write()` and observed `WouldBlock` on the write gate.
    contended.wait();
    assert!(
        !close_done.load(Ordering::SeqCst) && !assoc.gate.cancel.is_cancelled(),
        "assoc.close() must wait while start_session_receive runs inside read(&gate.admit)"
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
        target: &dst,
        closes: inner.table.closes(),
    };
    let wire = Arc::new(Wire::default());
    let wire_tx = wire.clone();
    let session = timeout(
        Duration::from_secs(2),
        assoc.session_for_with_test(
            &spec,
            || async move { Ok(wire_tx as Arc<dyn PacketSession>) },
        ),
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

    // Start `assoc.close()` on Thread 2; wait until `try_write()` observes `WouldBlock` inside `close()`.
    let contended = Arc::new(Barrier::new(2));
    let contended_tx = contended.clone();
    lock(&assoc.hooks).close_contended = Some(Arc::new(move || {
        contended_tx.wait();
    }));
    let close_done = Arc::new(AtomicBool::new(false));
    let close_done_tx = close_done.clone();
    let assoc_close = assoc.clone();
    let close_thread = std::thread::spawn(move || {
        assoc_close.close();
        close_done_tx.store(true, Ordering::SeqCst);
    });
    contended.wait();
    assert!(
        !assoc.gate.cancel.is_cancelled(),
        "cancellation must not be published before the write gate drains active readers"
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
        .insert(id.clone(), Arc::downgrade(flow.raw()));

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
    assert!(matches!(*read(&flow.raw().phase), FlowPhase::Retired));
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
        target: &dst,
        closes,
    };
    let failing_tx = failing.clone();
    let first = assoc
        .session_for_with_test(&spec1, || async move {
            Ok(failing_tx as Arc<dyn PacketSession>)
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
        target: &dst,
        closes,
    };
    let healthy = Arc::new(Wire::default());
    let healthy_tx = healthy.clone();
    let second = assoc
        .session_for_with_test(&spec2, || async move {
            Ok(healthy_tx as Arc<dyn PacketSession>)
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
        target: &dst,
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
        target: &dst,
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
        target: &dst,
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
    let shared = session(&inner, Arc::default(), Arc::default(), 1);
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
            real.clone(),
            &reply,
        )
        .expect("bind");
        assert!(flush_bound(&inner, &bound).await);
        assert_eq!(shared.restored(&real), origin);
        inner.nat.retire_flow_instance(&id, flow.raw());
    }
    assert!(
        read(&shared.restore).is_empty(),
        "retired flows must reclaim all restore entries"
    );
    assert!(!shared.has_restore.load(Ordering::Acquire));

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
            Address::Socket(SocketAddr::from((real_ip, port))),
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
    assert!(read(&shared.restore).is_empty());
    assert!(!shared.has_restore.load(Ordering::Acquire));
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
    let wait_tx = ev_tx.clone();
    lock(&assoc.hooks).close_wait_entered = Some(Arc::new(move || {
        let _ = wait_tx.send(("waiting", false, false));
    }));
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

    assert_eq!(
        ev_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("concurrent second close must reach close wait"),
        ("waiting", false, false),
        "concurrent second close must wait instead of returning early"
    );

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

#[tokio::test]
async fn assoc_close_unwind_still_cancels_gate_and_closes_remaining_sessions() {
    struct PanicFirstCloseWire {
        panicked_once: Arc<AtomicBool>,
        closed: AtomicBool,
    }
    impl PacketSession for PanicFirstCloseWire {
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
            self.closed.store(true, Ordering::SeqCst);
            if !self.panicked_once.swap(true, Ordering::SeqCst) {
                panic!("simulated panic in first wire.close()");
            }
        }
    }

    let (_tunnel, inner) = inner();
    let assoc = TunnelAssoc::new(inner.clone());
    let panicked_once = Arc::new(AtomicBool::new(false));
    let wire1 = Arc::new(PanicFirstCloseWire {
        panicked_once: panicked_once.clone(),
        closed: AtomicBool::new(false),
    });
    let wire2 = Arc::new(PanicFirstCloseWire {
        panicked_once,
        closed: AtomicBool::new(false),
    });
    let _s1 = make_assoc_session(&inner, &assoc, wire1.clone(), 95).await;
    let _s2 = make_assoc_session(&inner, &assoc, wire2.clone(), 96).await;

    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| assoc.close()));
    assert!(res.is_err(), "panic in first wire.close() must propagate");
    assert!(wire1.closed.load(Ordering::SeqCst));
    assert!(
        wire2.closed.load(Ordering::SeqCst),
        "FinishClose unwind must still close remaining sessions"
    );
    assert!(
        assoc.gate.cancel.is_cancelled(),
        "FinishClose unwind must still cancel assoc gate"
    );
    assoc.close();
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
        target: &dst,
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
    let err = flow.connect_and_flush(&runtime, &id, &spec).await;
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
    let err2 = flow_open.connect_and_flush(&runtime, &id, &spec).await;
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
                target: &dst,
                closes: inner.table.closes(),
            };
            let _ = flow.connect_and_flush(&runtime, &id, &spec).await;
        }
    });

    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("connect_and_flush must reach failed sink");

    let (ev_tx, ev_rx) = std::sync::mpsc::channel();
    let wait_tx = ev_tx.clone();
    lock(&assoc.hooks).emit_wait_entered = Some(Arc::new(move || {
        let _ = wait_tx.send(("waiting", false));
    }));
    let assoc_close = assoc.clone();
    let sink_check = sink.clone();
    let t_close = std::thread::spawn(move || {
        assoc_close.close();
        let _ = ev_tx.send(("done", sink_check.finished.load(Ordering::SeqCst)));
    });

    assert_eq!(
        ev_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("close must wait for in-flight dial_failed"),
        ("waiting", false)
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
        let sess = session(&inner, wire, client.clone(), 1);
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
        let batch_sess = session(&inner, batch_wire, batch_client.clone(), 2);
        batch_sess.close();
        receive_loop(inner.clone(), batch_sess.clone()).await;
        assert_eq!(
            batch_client.written.load(Ordering::SeqCst),
            0,
            "cancelled batch receive_loop must not write back a ready datagram"
        );

        // Direct write_back: cancel and poll_write_back both immediately Ready.
        let wb_client = Arc::new(Client::default());
        let wb_sess = session(&inner, Arc::default(), wb_client.clone(), 3);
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
        target: &dst,
        closes: inner.table.closes(),
    };
    let wire_tx = wire.clone();
    let sess = assoc
        .session_for_with_test(
            &spec,
            || async move { Ok(wire_tx as Arc<dyn PacketSession>) },
        )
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
    let sess1 = session_with(&inner, wire1.clone(), reply1.clone(), 101);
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
    let sess2 = session_with(&inner, wire2.clone(), reply2.clone(), 102);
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
    let sess3 = session_with(&inner, wire3.clone(), reply3.clone(), 103);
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
        target: &dst,
        closes: inner.table.closes(),
    };
    let wire_tx = wire.clone();
    let sess = assoc
        .session_for_with_test(
            &spec,
            || async move { Ok(wire_tx as Arc<dyn PacketSession>) },
        )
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
                target: &dst,
                closes: inner.table.closes(),
            };
            assoc
                .session_for_with_test(&spec, || async move { Ok(wire as Arc<dyn PacketSession>) })
                .await
                .expect("published")
        }
    });

    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("announce_listed must reach Request sink");

    let (ev_tx, ev_rx) = std::sync::mpsc::channel();
    let wait_tx = ev_tx.clone();
    lock(&assoc.hooks).emit_wait_entered = Some(Arc::new(move || {
        let _ = wait_tx.send(("waiting", false));
    }));
    let assoc_close = assoc.clone();
    let sink_check = sink.clone();
    let t_close = std::thread::spawn(move || {
        assoc_close.close();
        let _ = ev_tx.send(("done", sink_check.finished.load(Ordering::SeqCst)));
    });

    assert_eq!(
        ev_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("assoc.close() must wait for in-flight Request announce"),
        ("waiting", false)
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn assoc_close_waits_for_in_gate_spawn_established() {
    let (tunnel, inner) = inner();
    let wire = Arc::new(Wire::default());
    let gate = GateOutbound::arc(false, [wire.clone() as Arc<dyn PacketSession>]);
    let _runtime = test_runtime(&tunnel, &inner, gate);
    let handle = tunnel.open_udp_assoc().expect("open_udp_assoc");
    let assoc = lock(&inner.nat.assocs)[0]
        .upgrade()
        .expect("opened TunnelAssoc");

    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let release_rx = Mutex::new(release_rx);
    lock(&assoc.hooks).before_spawn = Some(Arc::new(move || {
        let _ = entered_tx.send(());
        lock(&release_rx)
            .recv_timeout(Duration::from_secs(2))
            .expect("before_spawn release");
    }));

    let (ev_tx, ev_rx) = std::sync::mpsc::channel();
    let contend_tx = ev_tx.clone();
    lock(&assoc.hooks).close_contended = Some(Arc::new(move || {
        let _ = contend_tx.send("contended");
    }));

    let rt = tokio::runtime::Handle::current();
    let handle_tx = handle.clone();
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let t_handle = std::thread::spawn(move || {
        let _enter = rt.enter();
        let inbound = InboundInfo::new(InboundKind::Socks5);
        handle_tx.handle(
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
    });

    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("spawn_established must fire before_spawn hook");

    let assoc_close = assoc.clone();
    let t_close = std::thread::spawn(move || {
        assoc_close.close();
        let _ = ev_tx.send("done");
    });
    assert_eq!(
        ev_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("assoc.close() must contend or finish"),
        "contended",
        "spawn_established must run while AssocAdmit blocks assoc.close()"
    );

    release_tx.send(()).unwrap();
    assert_eq!(
        ev_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("assoc.close() must finish once spawn_established releases gate"),
        "done"
    );
    t_handle.join().unwrap();
    t_close.join().unwrap();
    assert!(assoc.gate.cancel.is_cancelled());
    assert_eq!(inner.nat.assoc_flows.load(Ordering::Acquire), 0);
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "re-entrant TunnelAssoc::close()")]
fn nested_admit_debug_assert_catches_outer_assoc_reentry() {
    let (_tunnel, inner) = inner();
    let assoc_a = TunnelAssoc::new(inner.clone());
    let assoc_b = TunnelAssoc::new(inner);
    let _admit_a = assoc_a.admit().expect("admit A");
    let _admit_b = assoc_b.admit().expect("admit B");
    // Closing outer assoc_a while inner assoc_b also holds an AssocAdmit must still trip.
    assoc_a.close();
}

#[cfg(debug_assertions)]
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
        target: &dst,
        closes: inner.table.closes(),
    };

    // Session 1 opens dedicated writer #0.
    let s1 = session_for(&inner, &runtime, &spec).await.unwrap();
    // Simulate drop_session removing s1 from nat.slots BEFORE s1 invokes session_ended().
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
    inner.nat.drop_session(&s1);
    assert!(opened[0].session_ended.load(Ordering::Relaxed));
    assert!(!opened[1].session_ended.load(Ordering::Relaxed));

    inner.nat.drop_session(&s2);
    assert!(opened[1].session_ended.load(Ordering::Relaxed));
}
