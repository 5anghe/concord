use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::sync::lock;
use concord_common::{
    CoreEvent, DialEnv, Initiator, IpVersion, LookupIps, RawSocket, SockOpts, Tasks,
};
use concord_tsnet::{BATCH, Conns, Event, Host, Node};
use hickory_proto::rr::RecordType;
use tokio::sync::{Notify, oneshot, watch};
use tokio_util::sync::CancellationToken;

use super::launch::{NodeOps, NodeSlot};
use super::via::Via;
use super::wait_on;
use crate::stack::dns;
use crate::stack::{
    DirectRx, Outbound, RxReturn, Stack, StackConfig, StackDriver, StackRecv, TAILSCALE_MTU,
};

/// mihomo's DNS request timeout, for a query to the node's resolver and for the node's own
/// lookup of a control or DERP host.
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const LOOKUP_TIMEOUT: Duration = DNS_TIMEOUT;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) enum Phase {
    #[default]
    Starting,
    NeedsLogin(String),
    Running(Vec<IpAddr>),
    Failed(String),
}

/// Where the node's answer to one DNS query goes.
type DnsAnswer = oneshot::Sender<io::Result<Vec<u8>>>;

/// What the Go side calls back into, on its own threads.
pub(super) struct Bridge {
    env: Arc<DialEnv>,
    opts: SockOpts,
    version: IpVersion,
    tasks: Tasks,
    phase: watch::Sender<Phase>,
    readable: Arc<Notify>,
    inline: Mutex<Option<Arc<Stack>>>,
    #[cfg(test)]
    before_inline: std::sync::OnceLock<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    on_detach_contended: std::sync::OnceLock<Arc<dyn Fn() + Send + Sync>>,
    writable: Notify,
    answers: Mutex<HashMap<u64, DnsAnswer>>,
    next_query: AtomicU64,
    via: Via,
    name: Arc<str>,
    /// The node's last complaint, which a dial that gives up waiting reports: a refused auth key
    /// comes only as one.
    complaint: Mutex<Option<String>>,
}

impl Bridge {
    pub(super) fn new(start: Start, tasks: &Tasks) -> (Arc<Bridge>, watch::Receiver<Phase>) {
        let (phase, watching) = watch::channel(Phase::Starting);
        let env = Arc::new(start.env);
        let inline = Mutex::new(None);
        drop(lock(&inline));
        let bridge = Bridge {
            via: Via::new(start.name.clone(), start.via, env.clone(), tasks.clone()),
            env,
            opts: start.opts,
            version: start.version,
            tasks: tasks.clone(),
            phase,
            readable: Arc::new(Notify::new()),
            inline,
            #[cfg(test)]
            before_inline: std::sync::OnceLock::new(),
            #[cfg(test)]
            on_detach_contended: std::sync::OnceLock::new(),
            writable: Notify::new(),
            answers: Mutex::new(HashMap::new()),
            next_query: AtomicU64::new(1),
            name: start.name,
            complaint: Mutex::new(None),
        };
        (Arc::new(bridge), watching)
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }

    pub(super) fn readable_wake(&self) -> Arc<Notify> {
        self.readable.clone()
    }

    fn attach_inline(&self, stack: Arc<Stack>) {
        *lock(&self.inline) = Some(stack);
    }

    fn detach_inline(&self, stack: &Arc<Stack>) {
        let mut slot = match self.inline.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(err)) => err.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                #[cfg(test)]
                if let Some(hook) = self.on_detach_contended.get() {
                    hook();
                }
                lock(&self.inline)
            }
        };
        let removed = if slot.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, stack)) {
            slot.take()
        } else {
            None
        };
        drop(slot);
        drop(removed);
    }

    pub(super) fn last_complaint(&self) -> Option<String> {
        lock(&self.complaint).clone()
    }

    #[cfg(test)]
    pub(super) fn set_before_inline(&self, hook: impl Fn() + Send + Sync + 'static) {
        let _ = self.before_inline.set(Arc::new(hook));
    }

    #[cfg(test)]
    pub(super) fn set_on_detach_contended(&self, hook: impl Fn() + Send + Sync + 'static) {
        let _ = self.on_detach_contended.set(Arc::new(hook));
    }
}

impl Host for Bridge {
    fn readable(&self) {
        if let Ok(guard) = self.inline.try_lock()
            && let Some(stack) = guard.as_deref()
        {
            #[cfg(test)]
            if let Some(hook) = self.before_inline.get() {
                hook();
            }
            stack.try_inline_rx();
        }
        self.readable.notify_one();
    }

    fn writable(&self) {
        self.writable.notify_one();
    }

    fn prepare_socket(
        &self,
        socket: RawSocket,
        ipv6: bool,
        _datagram: bool,
        dest: Option<&str>,
    ) -> bool {
        let dest = dest
            .and_then(|text| text.parse::<std::net::SocketAddr>().ok())
            .map(|addr| addr.ip())
            .filter(|ip| !ip.is_unspecified());
        match self
            .env
            .sockets
            .prepare_foreign(socket, ipv6, dest, &self.opts)
        {
            Ok(()) => true,
            Err(err) => {
                tracing::warn!(
                    "[Tailscale]({}) preparing a socket failed: {err}",
                    self.name
                );
                false
            }
        }
    }

    fn event(&self, event: Event<'_>) {
        match event {
            Event::LoginUrl(url) => {
                tracing::warn!("[Tailscale]({}) to authenticate, visit: {url}", self.name);
                if self.env.events.enabled() {
                    self.env.events.publish(CoreEvent::NodeLogin {
                        name: self.name.clone(),
                        url: url.to_string(),
                    });
                }
                self.phase.send_replace(Phase::NeedsLogin(url.to_string()));
            }
            Event::State(state) => {
                tracing::info!("[Tailscale]({}) state: {state}", self.name);
            }
            Event::Addrs(json) => {
                let addrs = parse_addrs(json);
                *lock(&self.complaint) = None;
                self.phase.send_replace(Phase::Running(addrs));
            }
            Event::Log(line) => tracing::info!("[Tailscale]({}) {line}", self.name),
            Event::Debug(line) => tracing::debug!("[Tailscale]({}) {line}", self.name),
            Event::Error(why) => {
                tracing::warn!("[Tailscale]({}) {why}", self.name);
                *lock(&self.complaint) = Some(why.to_string());
            }
            Event::Netmap(_) => {}
            Event::Failed(why) => {
                tracing::warn!("[Tailscale]({}) stopped: {why}", self.name);
                self.phase.send_replace(Phase::Failed(why.to_string()));
            }
        }
    }

    fn dns_answer(&self, id: u64, answer: Result<&[u8], &str>) {
        if let Some(waiter) = lock(&self.answers).remove(&id) {
            let _ = waiter.send(answer.map(<[u8]>::to_vec).map_err(io::Error::other));
        }
    }

    fn control_reply(&self, _id: u64, _reply: Result<&str, &str>) {}

    fn lookup(&self, host: &str) -> Option<Vec<IpAddr>> {
        let (env, version, name) = (self.env.clone(), self.version, host.to_string());
        let lookup = async move {
            let lookup = env.resolver.lookup(&name, version, Initiator::Proxy);
            tokio::time::timeout(LOOKUP_TIMEOUT, lookup).await
        };
        match wait_on(&self.tasks, lookup) {
            Some(Ok(Ok(found))) => Some(found.v4.into_iter().chain(found.v6).collect()),
            Some(Ok(Err(err))) => {
                tracing::warn!("[Tailscale]({}) resolving {host} failed: {err}", self.name);
                None
            }
            _ => None,
        }
    }

    fn verbose(&self) -> bool {
        tracing::enabled!(tracing::Level::DEBUG)
    }

    fn conns(&self) -> &dyn Conns {
        &self.via
    }
}

fn parse_addrs(json: &str) -> Vec<IpAddr> {
    let value: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
    ["ipv4", "ipv6"]
        .iter()
        .filter_map(|key| value.get(key)?.as_str()?.parse().ok())
        .collect()
}

/// A userspace IP stack bound to one set of Tailscale addresses; the node itself belongs to
/// `Launch` and `NodeSlot`.
pub(super) struct Tunnel<N: NodeOps = Node> {
    pub(super) stack: Arc<Stack>,
    node: Arc<NodeSlot<N>>,
    bridge: Arc<Bridge>,
    addrs: Vec<IpAddr>,
    stop: CancellationToken,
    driver: StackDriver,
}

pub(super) struct Start {
    pub(super) name: Arc<str>,
    pub(super) config: String,
    pub(super) env: DialEnv,
    pub(super) opts: SockOpts,
    pub(super) version: IpVersion,
    /// The node's `dialer-proxy`, which then carries all of its own traffic.
    pub(super) via: Option<Arc<str>>,
}

impl<N: NodeOps> Tunnel<N> {
    pub(super) fn wire(
        bridge: Arc<Bridge>,
        node: Arc<NodeSlot<N>>,
        rx: Box<dyn DirectRx>,
        addrs: Vec<IpAddr>,
        tasks: &Tasks,
        launch: &CancellationToken,
    ) -> (Arc<Self>, tokio::task::JoinHandle<()>, RxReturn) {
        let wired = Stack::start_with_rx(
            &StackConfig {
                addrs: addrs.clone(),
                mtu: TAILSCALE_MTU,
                gso: true,
            },
            tasks,
            Some(rx),
        );
        if concord_netstack::INLINE_RX_SUPPORTED {
            bridge.attach_inline(wired.stack.clone());
        }
        let tunnel = Arc::new(Tunnel {
            stack: wired.stack,
            node,
            bridge,
            addrs,
            stop: launch.child_token(),
            driver: wired.driver,
        });
        let send = tunnel.spawn(tasks, "send", send(wired.recv, tunnel.clone()));
        (tunnel, send, wired.rx_return)
    }

    fn spawn(
        &self,
        tasks: &Tasks,
        role: &'static str,
        work: impl Future<Output = io::Result<()>> + Send + 'static,
    ) -> tokio::task::JoinHandle<()> {
        let stop = self.stop.clone();
        let driver = self.driver.clone();
        let name = self.bridge.name.clone();
        tasks.spawn(async move {
            tokio::select! {
                () = stop.cancelled() => {}
                result = work => {
                    if let Err(err) = result {
                        tracing::warn!("[Tailscale]({name}) {role} ended: {err}");
                    }
                    stop.cancel();
                    driver.stop();
                }
            }
        })
    }

    pub(super) fn addrs(&self) -> &[IpAddr] {
        &self.addrs
    }

    pub(super) fn bridge(&self) -> &Bridge {
        &self.bridge
    }

    pub(super) fn usable(&self) -> bool {
        !self.stop.is_cancelled() && !self.driver.is_finished()
    }

    /// Requests stack teardown and detaches `Bridge`'s inline borrow without waiting on the
    /// driver task; safe to call synchronously from `Drop` even on the driver's runtime thread.
    pub(super) fn request_stop(&self) {
        self.stop.cancel();
        self.bridge.detach_inline(&self.stack);
        self.driver.stop();
    }

    /// Requests teardown, detaches `Bridge`'s inline borrow, and awaits `Stopped::drop`
    /// confirmation (DirectRx close/return and TCP shutdown) up to `deadline`.
    pub(super) async fn stop_stack_until(&self, deadline: tokio::time::Instant) -> bool {
        self.request_stop();
        self.driver.wait_finished_until(deadline).await
    }

    /// Convenience wrapper around `stop_stack_until` for relative timeouts.
    #[cfg(test)]
    pub(super) async fn stop_stack(&self, timeout: Duration) -> bool {
        self.stop_stack_until(tokio::time::Instant::now() + timeout)
            .await
    }

    pub(super) async fn exchange(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        let id = self.bridge.next_query.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        lock(&self.bridge.answers).insert(id, tx);
        if !self
            .node
            .with(|node| node.query_dns(id, query))
            .unwrap_or(false)
        {
            lock(&self.bridge.answers).remove(&id);
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        let answer = tokio::time::timeout(DNS_TIMEOUT, rx).await;
        lock(&self.bridge.answers).remove(&id);
        match answer {
            Ok(Ok(answer)) => answer,
            Ok(Err(_)) => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
            Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut)),
        }
    }

    /// A and AAAA through the node's resolver: MagicDNS names, then the tailnet's DNS settings.
    pub(super) async fn lookup(&self, host: &str) -> io::Result<LookupIps> {
        let ask = |rtype| async move {
            let (id, wire) = dns::query(host, rtype)?;
            let answer = self.exchange(&wire).await?;
            Ok::<_, io::Error>(dns::parse(&answer, id).map(|a| a.ips).unwrap_or_default())
        };
        let (v4, v6) = tokio::join!(ask(RecordType::A), ask(RecordType::AAAA));
        let found = LookupIps {
            v4: v4.unwrap_or_default(),
            v6: v6.unwrap_or_default(),
        };
        if found.is_empty() {
            return Err(concord_common::CoreError::IpNotFound(host.to_string()).into());
        }
        Ok(found)
    }
}

impl<N: NodeOps> Drop for Tunnel<N> {
    fn drop(&mut self) {
        self.request_stop();
    }
}

async fn send<N: NodeOps>(mut outgoing: StackRecv, tunnel: Arc<Tunnel<N>>) -> io::Result<()> {
    let mut packets: Vec<Outbound> = Vec::with_capacity(BATCH);
    loop {
        outgoing.recycle_gso(&mut packets);
        outgoing.recv_many_gso(&mut packets, BATCH).await?;
        let mut done = 0;
        while done < packets.len() {
            let rest = packets.get(done..).unwrap_or_default();
            let notified = tunnel.bridge.writable.notified();
            let sent = tunnel.node.with(|node| {
                node.send_gso(
                    rest.iter()
                        .map(|item| (item.packet.as_ref(), item.gso_size)),
                )
            })?;
            done += sent;
            if sent == 0 {
                notified.await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::test_env;
    use concord_common::EventSink;

    #[derive(Default)]
    struct Logins(Mutex<Vec<(String, String)>>);

    impl EventSink for Logins {
        fn enabled(&self) -> bool {
            true
        }

        fn publish(&self, event: CoreEvent) {
            if let CoreEvent::NodeLogin { name, url } = event {
                lock(&self.0).push((name.to_string(), url));
            }
        }
    }

    #[tokio::test]
    async fn a_login_url_is_published_and_held_for_the_next_dial() {
        let logins = Arc::new(Logins::default());
        let env = DialEnv {
            events: logins.clone(),
            ..test_env()
        };
        let start = Start {
            name: "ts".into(),
            config: String::new(),
            env,
            opts: SockOpts::default(),
            version: IpVersion::default(),
            via: None,
        };
        let (bridge, phase) = Bridge::new(start, &crate::testing::Tracked::new().tasks);
        bridge.event(Event::LoginUrl("https://login.test/a"));
        assert_eq!(
            *lock(&logins.0),
            [("ts".to_string(), "https://login.test/a".to_string())]
        );
        assert_eq!(
            *phase.borrow(),
            Phase::NeedsLogin("https://login.test/a".into())
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_stack_waits_for_bridge_readable_borrow_and_never_drops_stack_on_callback_thread()
    {
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        use std::sync::mpsc as std_mpsc;

        struct DummyNode;
        impl NodeOps for DummyNode {
            fn take_rx(&mut self, _wake: Arc<Notify>) -> Option<Box<dyn DirectRx>> {
                None
            }
            fn send_gso<'p>(&self, _packets: impl IntoIterator<Item = (&'p [u8], u16)>) -> usize {
                0
            }
            fn query_dns(&self, _id: u64, _query: &[u8]) -> bool {
                false
            }
            fn link_changed(&self) {}
        }

        struct TrackingRx {
            wake: Arc<Notify>,
            closed: Arc<AtomicBool>,
            inline_calls: Arc<AtomicUsize>,
        }

        impl DirectRx for TrackingRx {
            fn open(&mut self) {}
            fn close(&mut self) {
                self.closed.store(true, Ordering::SeqCst);
            }
            fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {}
            fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
                self.inline_calls.fetch_add(1, Ordering::SeqCst);
                false
            }
            fn wake(&self) -> Arc<Notify> {
                self.wake.clone()
            }
        }

        let tracked = crate::testing::Tracked::new();
        let (bridge, _phase) = Bridge::new(
            Start {
                name: "ts-borrow".into(),
                config: String::new(),
                env: test_env(),
                opts: SockOpts::default(),
                version: IpVersion::default(),
                via: None,
            },
            &tracked.tasks,
        );
        let (entered_tx, entered_rx) = std_mpsc::sync_channel(1);
        let (release_tx, release_rx) = std_mpsc::sync_channel(1);
        let release_rx = Arc::new(Mutex::new(release_rx));
        let paused_once = Arc::new(AtomicBool::new(false));
        bridge.set_before_inline(move || {
            if !paused_once.swap(true, Ordering::SeqCst) {
                let _ = entered_tx.try_send(());
                let _ = lock(&release_rx).recv_timeout(Duration::from_secs(5));
            }
        });

        let closed = Arc::new(AtomicBool::new(false));
        let inline_calls = Arc::new(AtomicUsize::new(0));
        let launch_stop = CancellationToken::new();
        let (tunnel, _send, mut rx_return) = Tunnel::wire(
            bridge.clone(),
            NodeSlot::new(DummyNode),
            Box::new(TrackingRx {
                wake: bridge.readable_wake(),
                closed: closed.clone(),
                inline_calls: inline_calls.clone(),
            }),
            vec![IpAddr::from([100, 64, 0, 2])],
            &tracked.tasks,
            &launch_stop,
        );
        // Attach explicitly so this Bridge borrow-lifetime test runs on every platform.
        bridge.attach_inline(tunnel.stack.clone());

        // Pause inside Bridge::readable AFTER borrowing &Stack and BEFORE entering Stack.inner.
        let b_cb = bridge.clone();
        let cb_thread = std::thread::spawn(move || b_cb.readable());
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Bridge::readable did not borrow stack within timeout");
        assert!(
            bridge.inline.try_lock().is_err(),
            "Bridge::readable must hold the inline borrow while paused"
        );
        assert!(
            tunnel.stack.inner_is_unlocked(),
            "barrier must fire before Bridge::readable enters Stack.inner"
        );
        assert_eq!(inline_calls.load(Ordering::SeqCst), 0);

        let (contended_tx, contended_rx) = std_mpsc::sync_channel(1);
        bridge.set_on_detach_contended(move || {
            let _ = contended_tx.try_send(());
        });

        let t_stop = tunnel.clone();
        let closed_at_stop = closed.clone();
        let stop_task = tokio::spawn(async move {
            let ok = t_stop.stop_stack(Duration::from_secs(2)).await;
            // Sample closed, finished, and rx_return immediately at stop_stack()'s return boundary.
            (
                ok,
                closed_at_stop.load(Ordering::SeqCst),
                t_stop.driver.is_finished(),
                rx_return.try_recv().ok().flatten().is_some(),
            )
        });
        contended_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("stop_stack did not hit Bridge.inline lock contention within timeout");
        assert!(
            !tunnel.usable(),
            "stop_stack must cancel tunnel before detach"
        );
        assert!(
            bridge.inline.try_lock().is_err(),
            "Bridge::readable borrow must still be active while stop_stack waits"
        );
        assert!(
            tunnel.stack.inner_is_unlocked(),
            "Stack.inner must remain unlocked while stop_stack blocks on Bridge borrow"
        );
        assert!(
            !stop_task.is_finished(),
            "stop_stack() returned while Bridge::readable still borrowed the old Stack"
        );
        assert!(!closed.load(Ordering::SeqCst));

        release_tx.send(()).unwrap();
        cb_thread.join().unwrap();
        let (stopped, closed_now, finished_now, returned_now) =
            tokio::time::timeout(Duration::from_secs(2), stop_task)
                .await
                .expect("stop_stack() did not return after Bridge::readable exited")
                .unwrap();
        assert!(stopped);
        assert!(closed_now);
        assert!(finished_now);
        assert!(returned_now);

        // Late callback after stop_stack() must never touch try_drain_single again.
        let after = inline_calls.load(Ordering::SeqCst);
        let b_late = bridge.clone();
        std::thread::spawn(move || b_late.readable())
            .join()
            .unwrap();
        assert_eq!(inline_calls.load(Ordering::SeqCst), after);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_stack_waits_for_driver_drain_with_idle_bridge_and_times_out_cleanly() {
        use std::future::Future;
        use std::sync::atomic::AtomicBool;
        use std::sync::mpsc as std_mpsc;
        use std::task::{Context, Poll, Waker};

        struct DummyNode;
        impl NodeOps for DummyNode {
            fn take_rx(&mut self, _wake: Arc<Notify>) -> Option<Box<dyn DirectRx>> {
                None
            }
            fn send_gso<'p>(&self, _packets: impl IntoIterator<Item = (&'p [u8], u16)>) -> usize {
                0
            }
            fn query_dns(&self, _id: u64, _query: &[u8]) -> bool {
                false
            }
            fn link_changed(&self) {}
        }

        struct PausingDrainRx {
            wake: Arc<Notify>,
            entered: std_mpsc::SyncSender<()>,
            release: Arc<Mutex<std_mpsc::Receiver<()>>>,
            closed: Arc<AtomicBool>,
        }

        impl DirectRx for PausingDrainRx {
            fn open(&mut self) {}
            fn close(&mut self) {
                self.closed.store(true, Ordering::SeqCst);
            }
            fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {
                let _ = self.entered.try_send(());
                let _ = lock(&self.release).recv_timeout(Duration::from_secs(5));
            }
            fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
                false
            }
            fn wake(&self) -> Arc<Notify> {
                self.wake.clone()
            }
        }

        // Subcase A: Bridge is completely idle while driver holds inner inside drain_batches.
        let tracked = crate::testing::Tracked::new();
        let (bridge, _phase) = Bridge::new(
            Start {
                name: "ts-drain".into(),
                config: String::new(),
                env: test_env(),
                opts: SockOpts::default(),
                version: IpVersion::default(),
                via: None,
            },
            &tracked.tasks,
        );
        let (entered_tx, entered_rx) = std_mpsc::sync_channel(1);
        let (release_tx, release_rx) = std_mpsc::sync_channel(1);
        let closed = Arc::new(AtomicBool::new(false));
        let launch_stop = CancellationToken::new();
        let (tunnel, _send, mut rx_return) = Tunnel::wire(
            bridge.clone(),
            NodeSlot::new(DummyNode),
            Box::new(PausingDrainRx {
                wake: bridge.readable_wake(),
                entered: entered_tx,
                release: Arc::new(Mutex::new(release_rx)),
                closed: closed.clone(),
            }),
            vec![IpAddr::from([100, 64, 0, 2])],
            &tracked.tasks,
            &launch_stop,
        );
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("driver did not enter drain_batches");

        // Poll stop_stack future directly once to prove request_stop() already executed and
        // wait_finished_until() is genuinely Pending while drain_batches is running.
        let mut stop_fut = std::pin::pin!(tunnel.stop_stack(Duration::from_secs(2)));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            matches!(stop_fut.as_mut().poll(&mut cx), Poll::Pending),
            "stop_stack() must remain pending while driver is draining"
        );
        assert!(!tunnel.usable());
        assert!(bridge.inline.try_lock().unwrap().is_none());
        assert!(!closed.load(Ordering::SeqCst));
        assert!(rx_return.try_recv().is_err());

        release_tx.send(()).unwrap();
        assert!(stop_fut.await);
        assert!(closed.load(Ordering::SeqCst));
        assert!(tunnel.driver.is_finished());
        assert!(rx_return.try_recv().unwrap().is_some());

        // Subcase B: stop_stack times out cleanly when driver drain does not exit within grace.
        let (entered_tx2, entered_rx2) = std_mpsc::sync_channel(1);
        let (release_tx2, release_rx2) = std_mpsc::sync_channel(1);
        let closed2 = Arc::new(AtomicBool::new(false));
        let launch_stop2 = CancellationToken::new();
        let (tunnel2, _send2, mut rx_return2) = Tunnel::wire(
            bridge.clone(),
            NodeSlot::new(DummyNode),
            Box::new(PausingDrainRx {
                wake: bridge.readable_wake(),
                entered: entered_tx2,
                release: Arc::new(Mutex::new(release_rx2)),
                closed: closed2.clone(),
            }),
            vec![IpAddr::from([100, 64, 0, 3])],
            &tracked.tasks,
            &launch_stop2,
        );
        entered_rx2
            .recv_timeout(Duration::from_secs(2))
            .expect("second driver did not enter drain_batches");
        assert!(
            !tunnel2.stop_stack(Duration::from_millis(40)).await,
            "stop_stack() must report false on timeout"
        );
        assert!(!closed2.load(Ordering::SeqCst));
        assert!(rx_return2.try_recv().is_err());

        release_tx2.send(()).unwrap();
        assert!(tunnel2.driver.wait_finished(Duration::from_secs(2)).await);
        assert!(closed2.load(Ordering::SeqCst));
        assert!(rx_return2.try_recv().unwrap().is_some());
    }
}
