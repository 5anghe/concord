use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::sync::lock;
use concord_common::{CoreEvent, Initiator, IpVersion, LookupIps, RawSocket, Tasks};
use concord_platform::Platform;
use concord_proxy::stack::dns;
use concord_proxy::stack::{
    DirectRx, GSO_MAX_SEGMENTS, INLINE_RX_SUPPORTED, Outbound, RxReturn, Stack, StackConfig,
    StackDriver, StackRecv, TAILSCALE_MTU,
};
use concord_tsnet::{BATCH, Conns, Event, Host};
use hickory_proto::rr::RecordType;
use tokio::sync::{Notify, oneshot, watch};
use tokio_util::sync::CancellationToken;

use super::attempt::GateReject;
use super::launch::{Attempt, AttemptExit, AttemptExitSlot, NodeOps, NodeSlot};
use super::service::wait_on;
use super::slot::{ApplyResult, ExitReason, GenerationEnv, SlotEvent, TailnetSlot, TunnelUpdate};
use super::via::Via;

const _: () = assert!(GSO_MAX_SEGMENTS <= BATCH);

/// mihomo's DNS request timeout, for a query to the node's resolver and for the node's own
/// lookup of a control or DERP host.
pub(super) const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const LOOKUP_TIMEOUT: Duration = DNS_TIMEOUT;
pub(super) const CONTROL_TIMEOUT: Duration = Duration::from_secs(30);

/// Input-only stack target forwarded from Go callbacks to `supervise` (no `Failed` variant:
/// all lifecycle exits settle exclusively through `AttemptExit` / `SlotEvent::Fail`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) enum DesiredStack {
    #[default]
    Idle,
    NeedsLogin(String),
    Run(Vec<IpAddr>),
}

pub(super) type VersionedTarget = (u64, DesiredStack);

type DnsAnswer = oneshot::Sender<io::Result<Vec<u8>>>;
type ControlAnswer = oneshot::Sender<io::Result<String>>;
#[cfg(test)]
type SendSpawnHook = Box<dyn FnOnce(tokio::task::AbortHandle) + Send>;

/// What the Go side calls back into, on its own threads.
pub(super) struct Bridge {
    gen_env: GenerationEnv,
    version: IpVersion,
    tasks: Tasks,
    slot: TailnetSlot,
    attempt: Attempt,
    exit: AttemptExitSlot,
    platform: Arc<dyn Platform>,
    desired_lock: Mutex<()>,
    desired: watch::Sender<VersionedTarget>,
    readable: Arc<Notify>,
    inline: Mutex<Option<Arc<Stack>>>,
    #[cfg(test)]
    before_inline: std::sync::OnceLock<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    on_detach_contended: std::sync::OnceLock<Arc<dyn Fn() + Send + Sync>>,
    writable: Notify,
    answers: Mutex<HashMap<u64, DnsAnswer>>,
    next_query: AtomicU64,
    controls: Mutex<HashMap<u64, ControlAnswer>>,
    next_control: AtomicU64,
    via: Arc<Via>,
    name: Arc<str>,
    /// The node's last complaint, which a dial that gives up waiting reports: a refused auth key
    /// comes only as one.
    complaint: Mutex<Option<String>>,
    #[cfg(test)]
    pub(super) on_writable_pending: Mutex<Option<Arc<Notify>>>,
    #[cfg(test)]
    pub(super) on_send_spawned: Mutex<Option<SendSpawnHook>>,
    #[cfg(test)]
    pub(super) supervise_pause: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    #[cfg(test)]
    pub(super) before_publish_ready: Mutex<Option<(Arc<Notify>, Arc<Notify>)>>,
    #[cfg(test)]
    pub(super) on_publish_ready_result:
        Mutex<Option<std::sync::mpsc::Sender<(u64, crate::slot::ApplyResult)>>>,
}

impl Bridge {
    pub(super) fn new(
        start: Start,
        tasks: &Tasks,
    ) -> (Arc<Bridge>, watch::Receiver<VersionedTarget>) {
        let (desired, watching) = watch::channel((0, DesiredStack::Idle));
        let inline = Mutex::new(None);
        drop(lock(&inline));
        let bridge = Bridge {
            via: start.attempt.conns.clone(),
            gen_env: start.gen_env,
            version: start.version,
            tasks: tasks.clone(),
            slot: start.slot,
            attempt: start.attempt,
            exit: start.exit,
            platform: start.platform,
            desired_lock: Mutex::new(()),
            desired,
            readable: Arc::new(Notify::new()),
            inline,
            #[cfg(test)]
            before_inline: std::sync::OnceLock::new(),
            #[cfg(test)]
            on_detach_contended: std::sync::OnceLock::new(),
            writable: Notify::new(),
            answers: Mutex::new(HashMap::new()),
            next_query: AtomicU64::new(1),
            controls: Mutex::new(HashMap::new()),
            next_control: AtomicU64::new(1),
            name: start.name,
            complaint: Mutex::new(None),
            #[cfg(test)]
            on_writable_pending: Mutex::new(None),
            #[cfg(test)]
            on_send_spawned: Mutex::new(None),
            #[cfg(test)]
            supervise_pause: Mutex::new(None),
            #[cfg(test)]
            before_publish_ready: Mutex::new(None),
            #[cfg(test)]
            on_publish_ready_result: Mutex::new(None),
        };
        (Arc::new(bridge), watching)
    }

    #[cfg(test)]
    pub(super) fn watch_ver(&self) -> u64 {
        self.desired.borrow().0
    }

    fn publish_target(&self, next: DesiredStack, update: TunnelUpdate) {
        let _guard = lock(&self.desired_lock);
        let (cur_ver, cur_target) = self.desired.borrow().clone();
        if cur_target == next {
            return;
        }
        let next_ver = cur_ver.wrapping_add(1);
        // Commit target version to `TailnetSlot` FIRST, then publish to `supervise` so
        // `supervise` can never submit `Ready(next_ver)` before `slot` advances to `next_ver`.
        let _ = self.slot.apply(SlotEvent::Tunnel {
            generation: self.attempt.generation,
            target_ver: next_ver,
            update,
        });
        self.desired.send_replace((next_ver, next));
    }

    pub(super) fn slot(&self) -> (&TailnetSlot, u64) {
        (&self.slot, self.attempt.generation)
    }

    pub(super) fn attempt(&self) -> &Attempt {
        &self.attempt
    }

    pub(super) fn take_exit(&self) -> Option<AttemptExit> {
        lock(&self.exit).take()
    }

    pub(super) fn name(&self) -> &str {
        &self.name
    }

    pub(super) fn readable_wake(&self) -> Arc<Notify> {
        self.readable.clone()
    }

    pub(super) fn attach_inline(&self, stack: Arc<Stack>) {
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

    pub(super) fn next_control(&self) -> (u64, oneshot::Receiver<io::Result<String>>) {
        let id = self.next_control.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        lock(&self.controls).insert(id, tx);
        (id, rx)
    }

    pub(super) fn cancel_control(&self, id: u64) {
        lock(&self.controls).remove(&id);
    }
}

impl Host for Bridge {
    fn readable(&self) {
        if (INLINE_RX_SUPPORTED || cfg!(test))
            && let Ok(guard) = self.inline.try_lock()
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
        let env = self.gen_env.env.load();
        let opts = self.gen_env.opts.load();
        match env.sockets.prepare_foreign(socket, ipv6, dest, &opts) {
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
                let env = self.gen_env.env.load();
                if env.events.enabled() {
                    env.events.publish(CoreEvent::NodeLogin {
                        name: self.name.clone(),
                        url: url.to_string(),
                    });
                }
                let url = url.to_string();
                self.publish_target(
                    DesiredStack::NeedsLogin(url.clone()),
                    TunnelUpdate::NeedsLogin(url),
                );
            }
            Event::State(state) => {
                tracing::info!("[Tailscale]({}) state: {state}", self.name);
            }
            Event::Addrs(json) => {
                let addrs = parse_addrs(json);
                *lock(&self.complaint) = None;
                self.publish_target(DesiredStack::Run(addrs), TunnelUpdate::Cleared);
            }
            Event::Log(line) => tracing::info!("[Tailscale]({}) {line}", self.name),
            Event::Debug(line) => tracing::debug!("[Tailscale]({}) {line}", self.name),
            Event::Error(why) => {
                tracing::warn!("[Tailscale]({}) {why}", self.name);
                *lock(&self.complaint) = Some(why.to_string());
            }
            Event::Netmap(json) => {
                let links = self.platform.local_prefixes();
                if let ApplyResult::BadDigest(err) = self.slot.apply(SlotEvent::Netmap {
                    generation: self.attempt.generation,
                    json,
                    links: &links,
                }) {
                    tracing::warn!("[Tailscale]({}) bad netmap digest: {err}", self.name);
                }
            }
            Event::Failed(why) => {
                tracing::warn!("[Tailscale]({}) stopped: {why}", self.name);
                let _ = self.slot.apply(SlotEvent::Fail {
                    attempt_id: self.attempt.id,
                    generation: self.attempt.generation,
                    reason: ExitReason::GoFailed(why.to_string()),
                });
            }
        }
    }

    fn dns_answer(&self, id: u64, answer: Result<&[u8], &str>) {
        if let Some(waiter) = lock(&self.answers).remove(&id) {
            let _ = waiter.send(answer.map(<[u8]>::to_vec).map_err(io::Error::other));
        }
    }

    fn control_reply(&self, id: u64, reply: Result<&str, &str>) {
        if let Some(waiter) = lock(&self.controls).remove(&id) {
            let _ = waiter.send(reply.map(str::to_string).map_err(io::Error::other));
        }
    }

    fn lookup(&self, host: &str) -> Option<Vec<IpAddr>> {
        let (env, version, name) = (self.gen_env.env.load_full(), self.version, host.to_string());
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
        &*self.via
    }
}

fn parse_addrs(json: &str) -> Vec<IpAddr> {
    let value: serde_json::Value = serde_json::from_str(json).unwrap_or_default();
    ["ipv4", "ipv6"]
        .iter()
        .filter_map(|key| value.get(key)?.as_str()?.parse().ok())
        .collect()
}

static NEXT_STACK_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) enum ExchangeErr {
    StaleRev,
    Io(io::Error),
}

/// A userspace IP stack bound to one set of Tailscale addresses; the node itself belongs to
/// `Launch` and `NodeSlot`.
pub(crate) struct Tunnel {
    pub(crate) stack: Arc<Stack>,
    node: Arc<NodeSlot>,
    bridge: Arc<Bridge>,
    stack_id: u64,
    addrs: Vec<IpAddr>,
    stop: CancellationToken,
    driver: StackDriver,
}

pub(super) struct Start {
    pub(super) name: Arc<str>,
    pub(super) config: String,
    pub(super) gen_env: GenerationEnv,
    pub(super) slot: TailnetSlot,
    pub(super) attempt: Attempt,
    pub(super) exit: AttemptExitSlot,
    pub(super) platform: Arc<dyn Platform>,
    pub(super) version: IpVersion,
}

impl Tunnel {
    pub(super) fn wire(
        bridge: Arc<Bridge>,
        node: Arc<NodeSlot>,
        rx: Box<dyn DirectRx>,
        addrs: Vec<IpAddr>,
        tasks: &Tasks,
        launch: &CancellationToken,
    ) -> (
        Arc<Self>,
        tokio::task::JoinHandle<()>,
        oneshot::Receiver<io::Result<()>>,
        RxReturn,
    ) {
        let stop = launch.child_token();
        let wired = Stack::start_with_rx(
            &StackConfig {
                addrs: addrs.clone(),
                mtu: TAILSCALE_MTU,
                gso: true,
            },
            tasks,
            Some(rx),
        );
        if INLINE_RX_SUPPORTED {
            bridge.attach_inline(wired.stack.clone());
        }
        let stack_id = NEXT_STACK_ID.fetch_add(1, Ordering::Relaxed);
        let tunnel = Arc::new(Tunnel {
            stack: wired.stack,
            node,
            bridge,
            stack_id,
            addrs,
            stop,
            driver: wired.driver,
        });
        let (send, send_done) = tunnel.spawn(tasks, "send", send(wired.recv, tunnel.clone()));
        (tunnel, send, send_done, wired.rx_return)
    }

    fn spawn(
        &self,
        tasks: &Tasks,
        role: &'static str,
        work: impl Future<Output = io::Result<()>> + Send + 'static,
    ) -> (
        tokio::task::JoinHandle<()>,
        oneshot::Receiver<io::Result<()>>,
    ) {
        let stop = self.stop.clone();
        let name = self.bridge.name.clone();
        let (done_tx, done_rx) = oneshot::channel();
        let handle = tasks.spawn(async move {
            let outcome = tokio::select! {
                () = stop.cancelled() => return,
                result = work => result,
            };
            if let Err(err) = &outcome {
                tracing::warn!("[Tailscale]({name}) {role} ended: {err}");
            }
            let _ = done_tx.send(outcome);
        });
        #[cfg(test)]
        if let Some(hook) = lock(&self.bridge.on_send_spawned).take() {
            hook(handle.abort_handle());
        }
        (handle, done_rx)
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

    pub(super) async fn wait_driver_exited(&self) {
        self.driver.wait_exited().await;
    }

    #[cfg(test)]
    pub(super) fn driver_finished(&self) -> bool {
        self.driver.is_finished()
    }

    /// Requests stack teardown and detaches `Bridge`'s inline borrow without waiting on the
    /// driver task; safe to call synchronously from `Drop` even on the driver's runtime thread.
    pub(super) fn request_stop(&self) {
        self.stop.cancel();
        self.bridge.detach_inline(&self.stack);
        self.driver.stop();
    }

    /// Awaits `Stopped::drop` confirmation (DirectRx close/return and TCP shutdown) up to
    /// `deadline` after `request_stop()` has already detached `Bridge`'s inline borrow.
    pub(super) async fn wait_driver_stopped_until(&self, deadline: tokio::time::Instant) -> bool {
        self.driver.wait_finished_until(deadline).await
    }

    /// Requests teardown, detaches `Bridge`'s inline borrow, and awaits `Stopped::drop`
    /// confirmation (DirectRx close/return and TCP shutdown) up to `deadline`.
    #[cfg(test)]
    pub(super) async fn stop_stack_until(&self, deadline: tokio::time::Instant) -> bool {
        self.request_stop();
        self.wait_driver_stopped_until(deadline).await
    }

    #[cfg(test)]
    pub(super) fn stop_driver(&self) {
        self.driver.stop();
    }

    pub(super) fn stack_id(&self) -> u64 {
        self.stack_id
    }

    pub(super) fn admit_publish_rev(&self, generation: u64, rev: u64) -> Result<(), GateReject> {
        self.node.admit_publish_rev(generation, rev)
    }

    pub(super) async fn exchange_admitted(
        &self,
        generation: u64,
        rev: u64,
        query: &[u8],
    ) -> Result<Vec<u8>, ExchangeErr> {
        let id = self.bridge.next_query.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        lock(&self.bridge.answers).insert(id, tx);
        match self
            .node
            .with_admitted_rev(generation, rev, |node| node.query_dns(id, query))
        {
            Ok(true) => {}
            Ok(false) | Err(GateReject::Revoked) => {
                lock(&self.bridge.answers).remove(&id);
                return Err(ExchangeErr::Io(io::Error::from(io::ErrorKind::BrokenPipe)));
            }
            Err(GateReject::StaleRev) => {
                lock(&self.bridge.answers).remove(&id);
                return Err(ExchangeErr::StaleRev);
            }
        }
        let answer = tokio::time::timeout(DNS_TIMEOUT, rx).await;
        lock(&self.bridge.answers).remove(&id);
        match answer {
            Ok(Ok(Ok(answer))) => Ok(answer),
            Ok(Ok(Err(err))) => Err(ExchangeErr::Io(err)),
            Ok(Err(_)) => Err(ExchangeErr::Io(io::Error::from(io::ErrorKind::BrokenPipe))),
            Err(_) => Err(ExchangeErr::Io(io::Error::from(io::ErrorKind::TimedOut))),
        }
    }

    /// A and AAAA through the node's resolver under a `(generation, rev)` view permit.
    pub(super) async fn lookup_admitted(
        &self,
        generation: u64,
        rev: u64,
        host: &str,
    ) -> Result<LookupIps, ExchangeErr> {
        let ask = |rtype| async move {
            let (id, wire) = dns::query(host, rtype).map_err(ExchangeErr::Io)?;
            let answer = self.exchange_admitted(generation, rev, &wire).await?;
            Ok::<_, ExchangeErr>(dns::parse(&answer, id).map(|a| a.ips).unwrap_or_default())
        };
        let (v4, v6) = tokio::join!(ask(RecordType::A), ask(RecordType::AAAA));
        if matches!(v4, Err(ExchangeErr::StaleRev)) || matches!(v6, Err(ExchangeErr::StaleRev)) {
            return Err(ExchangeErr::StaleRev);
        }
        let found = LookupIps {
            v4: v4.unwrap_or_default(),
            v6: v6.unwrap_or_default(),
        };
        if found.is_empty() {
            return Err(ExchangeErr::Io(
                concord_common::CoreError::IpNotFound(host.to_string()).into(),
            ));
        }
        Ok(found)
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.request_stop();
    }
}

async fn send(mut outgoing: StackRecv, tunnel: Arc<Tunnel>) -> io::Result<()> {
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
                #[cfg(test)]
                let wait_writable = async {
                    let mut notified = std::pin::pin!(notified);
                    std::future::poll_fn(|cx| {
                        if notified.as_mut().poll(cx).is_ready() {
                            return std::task::Poll::Ready(());
                        }
                        if let Some(hook) = lock(&tunnel.bridge.on_writable_pending).take() {
                            hook.notify_one();
                        }
                        std::task::Poll::Pending
                    })
                    .await
                };
                #[cfg(not(test))]
                let wait_writable = notified;
                tokio::select! {
                    biased;
                    () = tunnel.driver.wait_exited() => {
                        return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                    }
                    () = tunnel.stop.cancelled() => return Ok(()),
                    () = wait_writable => {}
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::slot::{ApplyResult, DirReceipts, StartRequest};
    use crate::tailnet::Tailnet;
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
        let mut env = test_env();
        env.events = logins.clone();
        let tracked = crate::testing::Tracked::new();
        let slot = TailnetSlot::for_mesh(
            Arc::new(Tailnet::ephemeral()),
            PathBuf::new(),
            DirReceipts::default(),
            tracked.tasks.clone(),
        );
        let gen_env = GenerationEnv::new(env, concord_common::SockOpts::default());
        let (mut attempt, node_tasks, node_tracker) = Attempt::new_for_unit(1, &tracked.tasks);
        let ApplyResult::Started { generation, .. } = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: gen_env.clone(),
            lease: crate::slot::StartLease::Current,
        })) else {
            panic!("expected Started");
        };
        attempt.generation = generation;
        let exit = AttemptExit::for_start(
            slot.clone(),
            attempt.clone(),
            node_tasks.clone(),
            node_tracker,
        );
        let start = Start {
            name: "ts".into(),
            config: String::new(),
            gen_env,
            slot: slot.clone(),
            attempt,
            exit: Arc::new(Mutex::new(Some(exit))),
            platform: crate::testing::test_platform(),
            version: IpVersion::default(),
        };
        let (bridge, desired) = Bridge::new(start, &node_tasks);
        bridge.event(Event::LoginUrl("https://login.test/a"));
        assert_eq!(
            *desired.borrow(),
            (1, DesiredStack::NeedsLogin("https://login.test/a".into()))
        );
        assert_eq!(
            *lock(&logins.0),
            [("ts".to_string(), "https://login.test/a".to_string())]
        );
        let err = match slot.tunnel_for_gen(1, Duration::from_millis(50)).await {
            Err(crate::slot::TunnelGenErr::Io(err)) => err,
            _ => panic!("NeedsLogin must fail tunnel wait with PermissionDenied"),
        };
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("https://login.test/a"));
    }

    pub(crate) fn test_start_fixture(
        name: &str,
        dir: PathBuf,
        tasks: &Tasks,
    ) -> (Start, TailnetSlot, Attempt, Tasks) {
        let slot = TailnetSlot::for_mesh(
            Arc::new(Tailnet::ephemeral()),
            dir,
            DirReceipts::default(),
            tasks.clone(),
        );
        let gen_env = GenerationEnv::new(test_env(), concord_common::SockOpts::default());
        let (mut attempt, node_tasks, node_tracker) = Attempt::new_for_unit(1, tasks);
        let ApplyResult::Started { generation, .. } = slot.apply(SlotEvent::Start(StartRequest {
            attempt: attempt.clone(),
            gen_env: gen_env.clone(),
            lease: crate::slot::StartLease::Current,
        })) else {
            panic!("expected Started");
        };
        attempt.generation = generation;
        let exit = AttemptExit::for_start(
            slot.clone(),
            attempt.clone(),
            node_tasks.clone(),
            node_tracker,
        );
        let start = Start {
            name: name.into(),
            config: String::new(),
            gen_env,
            slot: slot.clone(),
            attempt: attempt.clone(),
            exit: Arc::new(Mutex::new(Some(exit))),
            platform: crate::testing::test_platform(),
            version: IpVersion::Dual,
        };
        (start, slot, attempt, node_tasks)
    }

    fn test_bridge(name: &str, tasks: &Tasks) -> (Arc<Bridge>, Arc<NodeSlot>) {
        let (start, _slot, _attempt, node_tasks) = test_start_fixture(name, PathBuf::new(), tasks);
        let (bridge, _desired) = Bridge::new(start, &node_tasks);
        let node = NodeSlot::new_for_test(crate::launch::ManagedNode::Mock(
            crate::launch::tests::MockNode {
                state: Arc::new(crate::launch::tests::MockState::default()),
                rx_taken: false,
            },
        ));
        (bridge, node)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_stack_waits_for_bridge_readable_borrow_and_never_drops_stack_on_callback_thread()
    {
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        use std::sync::mpsc as std_mpsc;

        struct TrackingRx {
            wake: Arc<Notify>,
            parked: Arc<Notify>,
            parked_once: bool,
            first_drain_gate: Option<(std_mpsc::SyncSender<()>, std_mpsc::Receiver<()>)>,
            closed: Arc<AtomicBool>,
            inline_calls: Arc<AtomicUsize>,
        }

        impl DirectRx for TrackingRx {
            fn open(&mut self) {}
            fn close(&mut self) {
                self.closed.store(true, Ordering::SeqCst);
            }
            fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {
                if let Some((entered, release)) = self.first_drain_gate.take() {
                    let _ = entered.try_send(());
                    let _ = release.recv_timeout(Duration::from_secs(5));
                }
            }
            fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
                self.inline_calls.fetch_add(1, Ordering::SeqCst);
                false
            }
            fn wake(&self) -> Arc<Notify> {
                self.wake.clone()
            }
            fn prepare_park(&mut self) -> bool {
                if !self.parked_once {
                    self.parked_once = true;
                    self.parked.notify_one();
                }
                false
            }
        }

        let tracked = crate::testing::Tracked::new();
        let (bridge, node) = test_bridge("ts-borrow", &tracked.tasks);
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

        let parked = Arc::new(Notify::new());
        let parked_wait = parked.notified();
        tokio::pin!(parked_wait);
        let (drain_entered_tx, drain_entered_rx) = std_mpsc::sync_channel(1);
        let (drain_release_tx, drain_release_rx) = std_mpsc::sync_channel(1);
        let closed = Arc::new(AtomicBool::new(false));
        let inline_calls = Arc::new(AtomicUsize::new(0));
        let launch_stop = CancellationToken::new();
        let (tunnel, _send, _send_done, mut rx_return) = Tunnel::wire(
            bridge.clone(),
            node,
            Box::new(TrackingRx {
                wake: bridge.readable_wake(),
                parked: parked.clone(),
                parked_once: false,
                first_drain_gate: Some((drain_entered_tx, drain_release_rx)),
                closed: closed.clone(),
                inline_calls: inline_calls.clone(),
            }),
            vec![IpAddr::from([100, 64, 0, 2])],
            &tracked.tasks,
            &launch_stop,
        );
        // Control: delaying the driver's first drain proves the `prepare_park` handshake never
        // completes early (unlike `open()`, which fired synchronously before driver dispatch).
        drain_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("driver did not enter initial drain_batches");
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(
            matches!(parked_wait.as_mut().poll(&mut cx), std::task::Poll::Pending),
            "prepare_park barrier must stay Pending while driver's first pass is delayed"
        );
        drain_release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), parked_wait)
            .await
            .expect("driver did not complete initial prepare_park handshake");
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
        assert_eq!(inline_calls.load(Ordering::SeqCst), 0);

        let (contended_tx, contended_rx) = std_mpsc::sync_channel(1);
        bridge.set_on_detach_contended(move || {
            let _ = contended_tx.try_send(());
        });

        let t_stop = tunnel.clone();
        let closed_at_stop = closed.clone();
        let stop_task = tokio::spawn(async move {
            let ok = t_stop
                .stop_stack_until(tokio::time::Instant::now() + Duration::from_secs(2))
                .await;
            // Sample closed, finished, and rx_return immediately at stop_stack_until()'s return.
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
        let (bridge, node) = test_bridge("ts-drain", &tracked.tasks);
        let (entered_tx, entered_rx) = std_mpsc::sync_channel(1);
        let (release_tx, release_rx) = std_mpsc::sync_channel(1);
        let closed = Arc::new(AtomicBool::new(false));
        let launch_stop = CancellationToken::new();
        let (tunnel, _send, _send_done, mut rx_return) = Tunnel::wire(
            bridge.clone(),
            node.clone(),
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
        let mut stop_fut = std::pin::pin!(
            tunnel.stop_stack_until(tokio::time::Instant::now() + Duration::from_secs(2))
        );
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
        let (tunnel2, _send2, _send_done2, mut rx_return2) = Tunnel::wire(
            bridge.clone(),
            node,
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
            !tunnel2
                .stop_stack_until(tokio::time::Instant::now() + Duration::from_millis(40))
                .await,
            "stop_stack_until() must report false on timeout"
        );
        assert!(!closed2.load(Ordering::SeqCst));
        assert!(rx_return2.try_recv().is_err());

        release_tx2.send(()).unwrap();
        assert!(tunnel2.driver.wait_finished(Duration::from_secs(2)).await);
        assert!(closed2.load(Ordering::SeqCst));
        assert!(rx_return2.try_recv().unwrap().is_some());
    }
}
