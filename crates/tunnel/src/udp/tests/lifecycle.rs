use std::future::Future;
use std::sync::Barrier;

use async_trait::async_trait;
use concord_common::scripts::ScriptSlot;
use concord_common::{
    BoxStream, DialCx, DialEnv, IpVersion, OutboundInfo, OutboundKind, SockOpts, Tasks, TunnelMode,
};
use concord_group::{
    BuildFailure, Built, Builtin, FetchError, FetchErrorKind, FetchHead, FetchRequest, Fetcher,
    GroupDeps, NoDefaults, NodeFactory, Outbounds, RouteMoved, SelectionStore,
};
use concord_platform::{HomeDir, NativePlatform, Platform};
use concord_rules::geo::GeoStore;
use concord_rules::{CompileEnv, RouteProgram, RuleSetStore};
use tokio::io::AsyncWrite;

use super::nat::{FlowSlot, bind_flow_to_session, establish, finish_sniffing, flush_pending};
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
    let platform: Arc<dyn Platform> = Arc::new(NativePlatform::new());
    let sockets: Arc<dyn concord_common::SocketFactory> =
        Arc::new(concord_net::Sockets::new(platform.clone()));
    let trust = concord_tls::TrustStore::new(&[], Vec::new());
    let scripts: Arc<dyn concord_common::scripts::ScriptHooks> = Arc::new(ScriptSlot::default());
    let upstreams = DnsUpstreams::new(inner);
    let mut profile = concord_config::Profile::rejected_empty();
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
            tasks: Tasks::default(),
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
            tasks: Tasks::default(),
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
        sniffer: Arc::new(Dispatcher::new(DispatcherConfig::default())),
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
    let flow = waiting_quic_flow(deadline);
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let first = hex::decode(QUIC_NGINX[0]).unwrap();
    deliver(&inner, &flow, UdpPayload::Borrowed(&first), &reply);

    // Manually pin and poll `finish_sniffing` to Pending without handing it to the scheduler so
    // `advance().await` cannot run it before the late fragment arrives.
    let mut state = quic_state();
    let mut fut = Box::pin(finish_sniffing(&flow, &mut state));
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
    assert!(matches!(lock(&flow.pending).sniff, SniffState::Idle));
}

#[tokio::test(start_paused = true)]
async fn finish_sniffing_discards_at_exact_deadline_and_adopts_strictly_before_deadline() {
    let (_tunnel, inner) = inner();
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    let first = hex::decode(QUIC_NGINX[0]).unwrap();
    let second = hex::decode(QUIC_NGINX[1]).unwrap();

    // Exact deadline (`now == deadline`) counts as late and must discard.
    let exact_deadline = Instant::now() + QUIC_WAIT;
    let exact_flow = waiting_quic_flow(exact_deadline);
    deliver(&inner, &exact_flow, UdpPayload::Borrowed(&first), &reply);
    tokio::time::advance(QUIC_WAIT).await;
    deliver(&inner, &exact_flow, UdpPayload::Borrowed(&second), &reply);
    let mut exact_state = quic_state();
    finish_sniffing(&exact_flow, &mut exact_state).await;
    assert!(exact_state.host.is_none());
    assert!(exact_state.sniff_host.is_none());

    // Strictly before deadline (`now < deadline`) adopts SNI.
    let early_deadline = Instant::now() + QUIC_WAIT;
    let early_flow = waiting_quic_flow(early_deadline);
    deliver(&inner, &early_flow, UdpPayload::Borrowed(&first), &reply);
    let mut early_state = quic_state();
    let early_clone = early_flow.clone();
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
    let silent_flow = waiting_quic_flow(silent_deadline);
    deliver(&inner, &silent_flow, UdpPayload::Borrowed(&first), &reply);
    let mut silent_state = quic_state();
    finish_sniffing(&silent_flow, &mut silent_state).await;
    assert!(silent_state.host.is_none());
    assert!(matches!(lock(&silent_flow.pending).sniff, SniffState::Idle));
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
    deliver(&inner, &flow, UdpPayload::Borrowed(&first), &reply);
    deliver(&inner, &flow, UdpPayload::Borrowed(&second), &reply);

    finish_sniffing(&flow, &mut state).await;
    assert!(matcher.called.load(Ordering::SeqCst));
    assert_eq!(state.host.as_deref(), Some("quic.nginx.org"));
}

fn bind_default(
    flow: &Arc<Flow>,
    id: &FlowId,
    session: &Arc<Session>,
) -> Option<CancellationToken> {
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    bind_flow_to_session(flow, id, session, &id.dst, &reply)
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
    let flush_cancel_a =
        bind_flow_to_session(&flow_a, &id, &session_a, &dst, &reply).expect("A binds to S");
    assert!(matches!(*read(&flow_a.phase), FlowPhase::Bound(..)));

    let entered = wire.entered.notified();
    tokio::pin!(entered);
    let flush_task_a = tokio::spawn({
        let (inner, flow_a, session_a, dst) = (
            inner.clone(),
            flow_a.clone(),
            session_a.clone(),
            dst.clone(),
        );
        async move { flush_pending(&inner, &flow_a, session_a, dst, &flush_cancel_a).await }
    });
    timeout(Duration::from_secs(2), entered)
        .await
        .expect("flush_pending for A must reach poll_send");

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
    let flush_cancel_b = bind_flow_to_session(&flow_b, &id, &session_b, &dst, &reply)
        .expect("B must bind to shared S");
    deliver(&inner, &flow_b, UdpPayload::Borrowed(b"from-b"), &reply);
    assert!(
        flush_pending(
            &inner,
            &flow_b,
            session_b.clone(),
            dst.clone(),
            &flush_cancel_b
        )
        .await
    );

    let flushed_a = timeout(Duration::from_secs(2), flush_task_a)
        .await
        .expect("evicting A must cancel its parked flush_pending")
        .unwrap();
    assert!(!flushed_a);
    assert!(matches!(*read(&flow_a.phase), FlowPhase::Retired));
    assert!(matches!(*read(&flow_b.phase), FlowPhase::Ready(..)));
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
    let cancel_a =
        bind_flow_to_session(&flow_a, &id, &shared, &target_a, &reply_a).expect("A binds");
    assert!(Arc::ptr_eq(&**shared.reply.load(), &reply_a));

    let entered = wire.entered_a.notified();
    tokio::pin!(entered);
    let flush_task_a = tokio::spawn({
        let (inner, flow_a, shared, target_a) = (
            inner.clone(),
            flow_a.clone(),
            shared.clone(),
            target_a.clone(),
        );
        async move { flush_pending(&inner, &flow_a, shared, target_a, &cancel_a).await }
    });
    timeout(Duration::from_secs(2), entered)
        .await
        .expect("A must reach Pending poll_send");

    // Remove A from the NAT table (`take_flow` calls `take_for_retire` under the shard lock),
    // pausing BEFORE `finish_retire` runs its lock-free detach.
    let (taken_a, binding_a) = inner
        .nat
        .take_flow(&id, Arc::as_ptr(&flow_a))
        .expect("A is in NAT table");
    assert!(Arc::ptr_eq(&taken_a, &flow_a));
    assert!(inner.nat.flows.get(&id).is_none());

    // B takes over the same FlowId and binds to S BEFORE A's `finish_retire` runs.
    let flow_b = match inner
        .nat
        .get_or_create_flow(id.clone(), || Flow::new(0, SniffState::Idle))
    {
        FlowSlot::Created(flow) => flow,
        FlowSlot::Existing(_) => panic!("expected fresh flow B"),
    };
    let cancel_b = bind_flow_to_session(&flow_b, &id, &shared, &target_b, &reply_b)
        .expect("B must bind immediately after A's take_for_retire");
    deliver(&inner, &flow_b, UdpPayload::Borrowed(b"from-b"), &reply_b);
    assert!(flush_pending(&inner, &flow_b, shared.clone(), target_b.clone(), &cancel_b).await);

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
    assert!(Arc::ptr_eq(&**shared.reply.load(), &reply_b));
    assert_eq!(shared.restored(&target_b), origin);

    // A late bind attempt on retired A must fail without clobbering B's reply or restore map.
    assert!(bind_flow_to_session(&flow_a, &id, &shared, &target_a, &reply_a).is_none());
    assert!(Arc::ptr_eq(&**shared.reply.load(), &reply_b));

    flow_a.finish_retire(binding_a);
    let bound = lock(&shared.flows)
        .as_ref()
        .unwrap()
        .get(&id)
        .and_then(Weak::upgrade)
        .expect("B remains bound after A's late finish_retire");
    assert!(Arc::ptr_eq(&bound, &flow_b));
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
    let cancel = bind_default(&flow, &id, &shared).expect("bind");
    assert!(flush_pending(&inner, &flow, shared.clone(), target(), &cancel).await);
    deliver(&inner, &flow, UdpPayload::Borrowed(b"before"), &reply);
    assert_eq!(lock(&wire.sent).len(), 1);

    // Keep a stale Arc handle (as a concurrent reader or batch cache might hold), then retire.
    let stale = flow.clone();
    inner.nat.retire_flow_instance(&id, &flow);
    assert!(matches!(*read(&stale.phase), FlowPhase::Retired));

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
    assert!(bind_default(&old_flow, &id, &s1).is_some());

    // Retire s1 and establish replacement session s2 + replacement flow under the same key.
    retire(&inner, &s1);
    assert!(inner.nat.flows.get(&id).is_none());
    assert!(matches!(*read(&old_flow.phase), FlowPhase::Retired));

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
    assert!(bind_default(&new_flow, &id, &replacement_session).is_some());

    // Holding a live strong Arc to `old_flow`, invoking retirement on it must not remove `new_flow`.
    inner.nat.retire_flow_instance(&id, &old_flow);
    inner.nat.drop_session(&s1);
    let current = inner.nat.flows.get(&id).expect("new_flow must remain");
    assert!(Arc::ptr_eq(&current, &new_flow));
    let slot = inner
        .nat
        .slots
        .get(&replacement_session.key)
        .expect("replacement slot must remain");
    assert!(Arc::ptr_eq(slot.get().unwrap(), &replacement_session));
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
    assert!(Arc::ptr_eq(&f1, &f2));
    assert_eq!(created.load(Ordering::SeqCst), 1);

    let mut state = quic_state();
    finish_sniffing(&f1, &mut state).await;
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
        runtime.clone(),
        flow.clone(),
        id.clone(),
        udp_state(dst.clone()),
        reply.clone(),
        epoch,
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
    assert!(matches!(*read(&flow.phase), FlowPhase::Retired));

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
        runtime,
        live_flow.clone(),
        id,
        udp_state(dst),
        reply,
        live_epoch,
    )
    .await;
    assert_eq!(gate.dials.load(Ordering::SeqCst), 1);
    assert_eq!(inner.table.snapshot().len(), 1);
    assert!(matches!(*read(&live_flow.phase), FlowPhase::Ready(..)));
    inner.table.close_all();
}
