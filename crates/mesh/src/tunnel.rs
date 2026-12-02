use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
use super::inline_gate::{DetachFinal, DetachStart, InlineGate, NonBlockingDetach, StopHandle};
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
    inline: InlineGate,
    #[cfg(test)]
    before_inline: std::sync::OnceLock<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    on_detach_timed_out: std::sync::OnceLock<Arc<dyn Fn() + Send + Sync>>,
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
    pub(super) on_send_done: Mutex<Option<Arc<Notify>>>,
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
            inline: InlineGate::new(),
            #[cfg(test)]
            before_inline: std::sync::OnceLock::new(),
            #[cfg(test)]
            on_detach_timed_out: std::sync::OnceLock::new(),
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
            on_send_done: Mutex::new(None),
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

    pub(super) fn attach_inline(&self, stack: Arc<Stack>) -> bool {
        self.inline.attach(stack)
    }

    pub(super) fn finish_or_spawn_detach(
        self: &Arc<Self>,
        target: &Arc<Stack>,
        stop: StopHandle,
        final_state: DetachFinal,
    ) {
        match self
            .inline
            .take_nonblocking_detach(target, stop, final_state)
        {
            NonBlockingDetach::ReadyToStop(stop) => stop.fire(),
            NonBlockingDetach::SpawnFinisher(stop) => {
                let bridge = self.clone();
                let _ = self.tasks.spawn_to_end(async move {
                    bridge.inline.wait_drained().await;
                    bridge.inline.finish_detach(final_state);
                    stop.fire();
                });
            }
        }
    }

    #[cfg(test)]
    pub(super) fn inline_in_flight(&self) -> usize {
        self.inline.in_flight()
    }

    #[cfg(test)]
    pub(super) fn is_inline_drained(&self) -> bool {
        self.inline.is_drained()
    }

    #[cfg(test)]
    pub(super) fn is_inline_lock_free(&self) -> bool {
        self.inline.is_lock_free()
    }

    #[cfg(test)]
    pub(super) fn lock_inline_state_for_test(
        &self,
    ) -> std::sync::MutexGuard<'_, super::inline_gate::GateState> {
        self.inline.lock_state_for_test()
    }

    #[cfg(test)]
    pub(super) fn is_inline_idle(&self) -> bool {
        self.inline.is_idle()
    }

    #[cfg(test)]
    pub(super) fn is_inline_closed(&self) -> bool {
        self.inline.is_closed()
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
        self.inline.set_on_detach_contended(hook);
    }

    #[cfg(test)]
    pub(super) fn set_on_idle_read(&self, hook: impl Fn() + Send + Sync + 'static) {
        self.inline.set_on_idle_read(hook);
    }

    #[cfg(test)]
    pub(super) fn set_on_detach_timed_out(&self, hook: impl Fn() + Send + Sync + 'static) {
        let _ = self.on_detach_timed_out.set(Arc::new(hook));
    }

    #[cfg(test)]
    pub(super) fn notify_detach_timed_out(&self) {
        if let Some(hook) = self.on_detach_timed_out.get() {
            hook();
        }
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
        struct NotifyOnDrop<'a>(&'a Notify);
        impl Drop for NotifyOnDrop<'_> {
            fn drop(&mut self) {
                self.0.notify_one();
            }
        }
        // Guarantees driver wakeup even if inline RX panics before FFI catches the unwind.
        let _wake = NotifyOnDrop(&self.readable);
        if (INLINE_RX_SUPPORTED || cfg!(test))
            && let Some(borrow) = self.inline.try_borrow()
        {
            #[cfg(test)]
            if let Some(hook) = self.before_inline.get() {
                hook();
            }
            borrow.stack().try_inline_rx();
        }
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
    launch_stop: CancellationToken,
    tearing_down: AtomicBool,
    driver: StackDriver,
    /// Sole consumable stop owner (`send_stop` + `driver`), taken at most once across normal
    /// teardown, timeout deferral, `StopOnDrop`, and `Tunnel::drop`.
    stop_owner: Mutex<Option<StopHandle>>,
    #[cfg(test)]
    send_stop_obs: CancellationToken,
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
        let send_stop = CancellationToken::new();
        let stop_handle = StopHandle::new(send_stop.clone(), wired.driver.clone());
        let tunnel = Arc::new(Tunnel {
            stack: wired.stack,
            node,
            bridge,
            stack_id,
            addrs,
            launch_stop: launch.clone(),
            tearing_down: AtomicBool::new(false),
            driver: wired.driver,
            stop_owner: Mutex::new(Some(stop_handle)),
            #[cfg(test)]
            send_stop_obs: send_stop.clone(),
        });
        let (send, send_done) = tunnel.spawn_send(tasks, send_stop, wired.recv);
        (tunnel, send, send_done, wired.rx_return)
    }

    fn spawn_send(
        &self,
        tasks: &Tasks,
        send_stop: CancellationToken,
        mut outgoing: StackRecv,
    ) -> (
        tokio::task::JoinHandle<()>,
        oneshot::Receiver<io::Result<()>>,
    ) {
        let node = self.node.clone();
        let bridge = self.bridge.clone();
        let driver = self.driver.clone();
        let (done_tx, done_rx) = oneshot::channel();
        let handle = tasks.with_stop(send_stop).spawn(async move {
            let outcome = send(&mut outgoing, &node, &bridge, &driver).await;
            if let Err(err) = &outcome {
                tracing::warn!("[Tailscale]({}) send ended: {err}", bridge.name);
            }
            let _ = done_tx.send(outcome);
            #[cfg(test)]
            if let Some(hook) = lock(&bridge.on_send_done).as_ref() {
                hook.notify_one();
            }
            driver.wait_exited().await;
            drop(outgoing);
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
        !self.launch_stop.is_cancelled()
            && !self.tearing_down.load(Ordering::Acquire)
            && !self.driver.is_finished()
    }

    pub(super) async fn wait_driver_exited(&self) {
        self.driver.wait_exited().await;
    }

    #[cfg(test)]
    pub(super) fn driver_finished(&self) -> bool {
        self.driver.is_finished()
    }

    #[cfg(test)]
    pub(super) fn send_stop_is_cancelled(&self) -> bool {
        self.send_stop_obs.is_cancelled()
    }

    fn take_stop(&self) -> Option<StopHandle> {
        lock(&self.stop_owner).take()
    }

    /// Forbids new `Bridge` inline borrows and waits up to `deadline` for in-flight borrows to
    /// exit before releasing `send_stop` or `driver`.
    pub(super) async fn detach_until(&self, deadline: tokio::time::Instant) -> bool {
        self.tearing_down.store(true, Ordering::Release);
        match self.bridge.inline.begin_detach(&self.stack) {
            DetachStart::Detached => true,
            DetachStart::Draining => {
                if tokio::time::timeout_at(deadline, self.bridge.inline.wait_drained())
                    .await
                    .is_ok()
                {
                    self.bridge.inline.finish_detach(DetachFinal::Idle);
                    true
                } else {
                    false
                }
            }
        }
    }

    pub(super) fn stop_now(&self) {
        if let Some(stop) = self.take_stop() {
            stop.fire();
        }
    }

    pub(super) fn defer_on_timeout(&self) {
        if let Some(stop) = self.take_stop() {
            self.bridge
                .finish_or_spawn_detach(&self.stack, stop, DetachFinal::Closed);
        }
    }

    /// Non-blocking stop entry used by `Tunnel::drop`, `StopOnDrop`, and tests: consumes the sole
    /// `StopHandle` (no-op if already taken), detaches immediately if idle, or spawns a cold
    /// finisher task to stop after borrows drain.
    pub(super) fn request_stop(&self) {
        self.tearing_down.store(true, Ordering::Release);
        if let Some(stop) = self.take_stop() {
            self.bridge
                .finish_or_spawn_detach(&self.stack, stop, DetachFinal::Idle);
        }
    }

    /// Awaits `Stopped::drop` confirmation (DirectRx close/return and TCP shutdown) up to
    /// `deadline` after inline detach and `stop_now()` have completed.
    pub(super) async fn wait_driver_stopped_until(&self, deadline: tokio::time::Instant) -> bool {
        self.driver.wait_finished_until(deadline).await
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

async fn send(
    outgoing: &mut StackRecv,
    node: &NodeSlot,
    bridge: &Bridge,
    driver: &StackDriver,
) -> io::Result<()> {
    let mut packets: Vec<Outbound> = Vec::with_capacity(BATCH);
    loop {
        outgoing.recycle_gso(&mut packets);
        outgoing.recv_many_gso(&mut packets, BATCH).await?;
        let mut done = 0;
        while done < packets.len() {
            let rest = packets.get(done..).unwrap_or_default();
            let notified = bridge.writable.notified();
            let sent = node.with(|node| {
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
                        if let Some(hook) = lock(&bridge.on_writable_pending).take() {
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
                    () = driver.wait_exited() => {
                        return Err(io::Error::from(io::ErrorKind::BrokenPipe));
                    }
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
        let active = crate::launch::ActiveStack::wire(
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
        let tunnel = active.tunnel().clone();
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
        assert_eq!(
            bridge.inline_in_flight(),
            1,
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
            let rx = active.teardown(Duration::from_secs(2)).await;
            // Sample closed, finished, and returned rx immediately at teardown()'s return.
            (
                rx.is_some(),
                closed_at_stop.load(Ordering::SeqCst),
                t_stop.driver.is_finished(),
                rx.is_some(),
            )
        });
        contended_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("stop_stack did not hit Bridge.inline lock contention within timeout");
        assert!(
            !tunnel.usable(),
            "stop_stack must cancel tunnel before detach"
        );
        assert_eq!(
            bridge.inline_in_flight(),
            1,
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
        let active = crate::launch::ActiveStack::wire(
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
        let tunnel = active.tunnel().clone();
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("driver did not enter drain_batches");

        // Poll production teardown future directly once to prove stop_now() already executed and
        // driver wait is genuinely Pending while drain_batches is running.
        let mut stop_fut = std::pin::pin!(active.teardown(Duration::from_secs(2)));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            matches!(stop_fut.as_mut().poll(&mut cx), Poll::Pending),
            "teardown() must remain pending while driver is draining"
        );
        assert!(!tunnel.usable());
        assert!(bridge.is_inline_idle());
        assert!(!closed.load(Ordering::SeqCst));

        release_tx.send(()).unwrap();
        assert!(stop_fut.await.is_some());
        assert!(closed.load(Ordering::SeqCst));
        assert!(tunnel.driver.is_finished());

        // Subcase B: teardown times out cleanly when driver drain does not exit within grace.
        let (entered_tx2, entered_rx2) = std_mpsc::sync_channel(1);
        let (release_tx2, release_rx2) = std_mpsc::sync_channel(1);
        let closed2 = Arc::new(AtomicBool::new(false));
        let launch_stop2 = CancellationToken::new();
        let active2 = crate::launch::ActiveStack::wire(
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
        let tunnel2 = active2.tunnel().clone();
        entered_rx2
            .recv_timeout(Duration::from_secs(2))
            .expect("second driver did not enter drain_batches");
        assert!(
            active2.teardown(Duration::from_millis(40)).await.is_none(),
            "teardown() must return None on driver timeout"
        );
        assert!(!closed2.load(Ordering::SeqCst));

        release_tx2.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), tunnel2.driver.wait_exited())
            .await
            .expect("second driver did not exit after release");
        assert!(closed2.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tunnel_drop_is_nonblocking_during_inline_borrow_and_defers_cleanup_f239() {
        use std::sync::atomic::AtomicBool;
        use std::sync::mpsc as std_mpsc;

        struct SimpleRx {
            wake: Arc<Notify>,
            closed: Arc<AtomicBool>,
        }
        impl DirectRx for SimpleRx {
            fn open(&mut self) {}
            fn close(&mut self) {
                self.closed.store(true, Ordering::SeqCst);
            }
            fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {}
            fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
                false
            }
            fn wake(&self) -> Arc<Notify> {
                self.wake.clone()
            }
        }

        let tracked = crate::testing::Tracked::new();
        let (bridge, node) = test_bridge("ts-drop", &tracked.tasks);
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
        let launch_stop = CancellationToken::new();
        let (tunnel, send, _send_done, rx_return) = Tunnel::wire(
            bridge.clone(),
            node,
            Box::new(SimpleRx {
                wake: bridge.readable_wake(),
                closed: closed.clone(),
            }),
            vec![IpAddr::from([100, 64, 0, 2])],
            &tracked.tasks,
            &launch_stop,
        );
        if !INLINE_RX_SUPPORTED {
            assert!(bridge.attach_inline(tunnel.stack.clone()));
        }
        assert!(!bridge.is_inline_idle());

        let b_cb = bridge.clone();
        let cb_thread = std::thread::spawn(move || b_cb.readable());
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("Bridge::readable did not borrow stack");
        assert_eq!(bridge.inline_in_flight(), 1);

        // Dropping the last Arc<Tunnel> MUST return immediately without blocking on the callback.
        let started = std::time::Instant::now();
        drop(tunnel);
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "Tunnel::drop blocked waiting for Bridge::readable borrow"
        );
        assert!(!closed.load(Ordering::SeqCst));
        assert_eq!(bridge.inline_in_flight(), 1);

        release_tx.send(()).unwrap();
        cb_thread.join().unwrap();
        let rx = tokio::time::timeout(Duration::from_secs(2), rx_return)
            .await
            .expect("deferred stop did not complete driver teardown after borrow exit")
            .unwrap();
        assert!(rx.is_some());
        assert!(closed.load(Ordering::SeqCst));
        tokio::time::timeout(Duration::from_secs(2), send)
            .await
            .expect("send task did not exit after deferred stop")
            .unwrap();
    }

    struct TestSimpleRx {
        wake: Arc<Notify>,
        closed: Arc<AtomicBool>,
    }

    impl DirectRx for TestSimpleRx {
        fn open(&mut self) {}
        fn close(&mut self) {
            self.closed.store(true, Ordering::SeqCst);
        }
        fn drain_batches(&mut self, _visit: &mut dyn FnMut(&[&[u8]])) {}
        fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            false
        }
        fn wake(&self) -> Arc<Notify> {
            self.wake.clone()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_inline_borrows_panic_unwind_and_idle_seal_f265() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::mpsc as std_mpsc;

        let tracked = crate::testing::Tracked::new();
        let (bridge, node) = test_bridge("ts-multi", &tracked.tasks);
        let (e1_tx, e1_rx) = std_mpsc::sync_channel(1);
        let (r1_tx, r1_rx) = std_mpsc::sync_channel(1);
        let (e2_tx, e2_rx) = std_mpsc::sync_channel(1);
        let (r2_tx, r2_rx) = std_mpsc::sync_channel(1);
        let r1_rx = Arc::new(Mutex::new(r1_rx));
        let r2_rx = Arc::new(Mutex::new(r2_rx));
        let count = Arc::new(AtomicUsize::new(0));
        bridge.set_before_inline(move || {
            let idx = count.fetch_add(1, Ordering::SeqCst);
            if idx == 0 {
                let _ = e1_tx.try_send(());
                let _ = lock(&r1_rx).recv_timeout(Duration::from_secs(5));
                panic!("simulated panic inside inline RX callback");
            } else if idx == 1 {
                let _ = e2_tx.try_send(());
                let _ = lock(&r2_rx).recv_timeout(Duration::from_secs(5));
            }
        });

        let closed = Arc::new(AtomicBool::new(false));
        let launch_stop = CancellationToken::new();
        let active = crate::launch::ActiveStack::wire(
            bridge.clone(),
            node.clone(),
            Box::new(TestSimpleRx {
                wake: Arc::new(Notify::new()),
                closed: closed.clone(),
            }),
            vec![IpAddr::from([100, 64, 0, 2])],
            &tracked.tasks,
            &launch_stop,
        );
        let tunnel = active.tunnel().clone();
        if !INLINE_RX_SUPPORTED {
            assert!(bridge.attach_inline(tunnel.stack.clone()));
        }
        assert!(!bridge.is_inline_idle());

        let b1 = bridge.clone();
        let t1 = std::thread::spawn(move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| b1.readable()))
        });
        e1_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let b2 = bridge.clone();
        let t2 = std::thread::spawn(move || b2.readable());
        e2_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(bridge.inline_in_flight(), 2);

        let (contended_tx, contended_rx) = std_mpsc::sync_channel(1);
        bridge.set_on_detach_contended(move || {
            let _ = contended_tx.try_send(());
        });
        let stop_task = tokio::spawn(async move { active.teardown(Duration::from_secs(2)).await });
        contended_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Thread 1 unwinds via panic: in_flight drops 2 -> 1, DirectRx stays open until Thread 2
        // exits, AND readable_wake() is still notified despite the unwind.
        let wake = bridge.readable_wake();
        let wake_wait = wake.notified();
        tokio::pin!(wake_wait);
        assert!(!wake_wait.as_mut().enable());
        r1_tx.send(()).unwrap();
        assert!(t1.join().unwrap().is_err());
        tokio::time::timeout(Duration::from_secs(1), wake_wait)
            .await
            .expect("panic unwind inside readable() must still notify driver wakeup");
        assert_eq!(bridge.inline_in_flight(), 1);
        assert!(!closed.load(Ordering::SeqCst));
        assert!(!stop_task.is_finished());

        r2_tx.send(()).unwrap();
        t2.join().unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), stop_task)
                .await
                .unwrap()
                .unwrap()
                .is_some()
        );
        assert!(closed.load(Ordering::SeqCst));
        assert!(bridge.is_inline_idle());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn production_teardown_timeout_racing_last_borrow_seals_idle_gate_and_closes_rx_f265() {
        use std::sync::mpsc as std_mpsc;

        let tracked = crate::testing::Tracked::new();
        let (bridge, node) = test_bridge("ts-idle-race", &tracked.tasks);
        let (entered_tx, entered_rx) = std_mpsc::sync_channel(1);
        let (release_tx, release_rx) = std_mpsc::sync_channel(1);
        let release_rx = Arc::new(Mutex::new(release_rx));
        bridge.set_before_inline(move || {
            let _ = entered_tx.try_send(());
            let _ = lock(&release_rx).recv_timeout(Duration::from_secs(5));
        });

        let closed = Arc::new(AtomicBool::new(false));
        let launch_stop = CancellationToken::new();
        let active = crate::launch::ActiveStack::wire(
            bridge.clone(),
            node,
            Box::new(TestSimpleRx {
                wake: Arc::new(Notify::new()),
                closed: closed.clone(),
            }),
            vec![IpAddr::from([100, 64, 0, 3])],
            &tracked.tasks,
            &launch_stop,
        );
        let stack = active.tunnel().stack.clone();
        if !INLINE_RX_SUPPORTED {
            assert!(bridge.attach_inline(stack.clone()));
        }

        let (cb_done_tx, cb_done_rx) = std_mpsc::sync_channel(1);
        let b_cb = bridge.clone();
        let cb_thread = std::thread::spawn(move || {
            b_cb.readable();
            let _ = cb_done_tx.try_send(());
        });
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // After production `detach_until(deadline)` selects timeout and before `defer_on_timeout()`
        // runs, release the last borrow so `in_flight` drains (`3 -> 1`) first.
        let b_hook = Arc::downgrade(&bridge);
        let cb_done_rx = Arc::new(Mutex::new(cb_done_rx));
        bridge.set_on_detach_timed_out(move || {
            release_tx.send(()).unwrap();
            lock(&cb_done_rx)
                .recv_timeout(Duration::from_secs(2))
                .expect("last borrow did not finish before defer_on_timeout");
            assert!(
                b_hook
                    .upgrade()
                    .expect("bridge alive during teardown")
                    .is_inline_drained(),
                "last borrow must have drained in_flight before defer_on_timeout"
            );
        });

        let res = active.teardown(Duration::from_millis(20)).await;
        cb_thread.join().unwrap();
        assert!(res.is_none(), "timed-out teardown must never return rx");
        assert!(
            bridge.is_inline_closed(),
            "defer_on_timeout on drained Detaching gate must still seal Bridge Closed"
        );
        assert!(
            !bridge.attach_inline(stack),
            "Closed gate must reject subsequent attach_inline"
        );
        tracked.tracker.close();
        tokio::time::timeout(Duration::from_secs(2), tracked.tracker.wait())
            .await
            .expect("tracker did not drain after drained-raced defer_on_timeout");
        assert!(
            closed.load(Ordering::SeqCst),
            "drained-raced defer_on_timeout must still fire StopHandle and close DirectRx"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inline_leaf_lock_never_held_across_inline_rx_or_blocking_attach_f265() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::mpsc as std_mpsc;

        struct ReleaseOnDrop(Option<std_mpsc::SyncSender<()>>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.try_send(());
                }
            }
        }

        let tracked = crate::testing::Tracked::new();
        let (bridge, node) = test_bridge("ts-leaf-lock", &tracked.tasks);
        let (e1_tx, e1_rx) = std_mpsc::sync_channel(1);
        let (r1_tx, r1_rx) = std_mpsc::sync_channel(1);
        let (e2_tx, e2_rx) = std_mpsc::sync_channel(1);
        let (r2_tx, r2_rx) = std_mpsc::sync_channel(1);
        let r1_rx = Arc::new(Mutex::new(r1_rx));
        let r2_rx = Arc::new(Mutex::new(r2_rx));
        let idx = Arc::new(AtomicUsize::new(0));
        bridge.set_before_inline(move || match idx.fetch_add(1, Ordering::SeqCst) {
            0 => {
                let _ = e1_tx.try_send(());
                let _ = lock(&r1_rx).recv_timeout(Duration::from_secs(5));
            }
            1 => {
                let _ = e2_tx.try_send(());
                let _ = lock(&r2_rx).recv_timeout(Duration::from_secs(5));
            }
            _ => {}
        });

        let closed1 = Arc::new(AtomicBool::new(false));
        let launch_stop = CancellationToken::new();
        let active1 = crate::launch::ActiveStack::wire(
            bridge.clone(),
            node.clone(),
            Box::new(TestSimpleRx {
                wake: Arc::new(Notify::new()),
                closed: closed1.clone(),
            }),
            vec![IpAddr::from([100, 64, 0, 2])],
            &tracked.tasks,
            &launch_stop,
        );
        if !INLINE_RX_SUPPORTED {
            assert!(bridge.attach_inline(active1.tunnel().stack.clone()));
        }

        let b1 = bridge.clone();
        let t1 = std::thread::spawn(move || b1.readable());
        e1_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Part 1: while Thread 1 holds an inline borrow before `try_inline_rx()`, the leaf lock
        // MUST already be released so neither concurrent callbacks nor detach block on it.
        assert!(
            bridge.is_inline_lock_free(),
            "InlineGate leaf lock must not be held across try_inline_rx() / Stack.inner"
        );
        let b2 = bridge.clone();
        let t2 = std::thread::spawn(move || b2.readable());
        e2_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("second concurrent callback must not block on first callback's leaf lock");
        assert_eq!(bridge.inline_in_flight(), 2);

        let (contended_tx, contended_rx) = std_mpsc::sync_channel(1);
        bridge.set_on_detach_contended(move || {
            let _ = contended_tx.try_send(());
        });
        let td1 = tokio::spawn(async move { active1.teardown(Duration::from_secs(2)).await });
        contended_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("begin_detach must not block while callbacks are in flight");

        r1_tx.send(()).unwrap();
        r2_tx.send(()).unwrap();
        t1.join().unwrap();
        t2.join().unwrap();
        let rx_back = tokio::time::timeout(Duration::from_secs(2), td1)
            .await
            .unwrap()
            .unwrap();
        assert!(rx_back.is_some());
        assert!(closed1.load(Ordering::SeqCst));
        assert!(bridge.is_inline_idle());

        // Part 2: park a late reader at the empty-slot admission boundary after detach and before
        // re-attach; re-attaching stack 2 on a dedicated thread must succeed within a hard timeout
        // WHILE the late reader is still parked at the empty-slot barrier.
        let (idle_entered_tx, idle_entered_rx) = std_mpsc::sync_channel(1);
        let (idle_rel_tx, idle_rel_rx) = std_mpsc::sync_channel(1);
        let idle_rel_rx = Arc::new(Mutex::new(idle_rel_rx));
        let idle_hits = Arc::new(AtomicUsize::new(0));
        let hits_hook = idle_hits.clone();
        bridge.set_on_idle_read(move || {
            if hits_hook.fetch_add(1, Ordering::SeqCst) == 0 {
                let _ = idle_entered_tx.try_send(());
                let _ = lock(&idle_rel_rx).recv_timeout(Duration::from_secs(5));
            }
        });
        let _release_guard = ReleaseOnDrop(Some(idle_rel_tx.clone()));

        let b_late = bridge.clone();
        let late_reader = std::thread::spawn(move || b_late.readable());
        idle_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("late reader never reached empty-slot admission boundary");
        assert!(
            idle_hits.load(Ordering::SeqCst) > 0,
            "empty-slot late-reader barrier must have executed at least once"
        );

        let closed2 = Arc::new(AtomicBool::new(false));
        let (attach_tx, attach_rx) = std_mpsc::sync_channel(1);
        let b_att = bridge.clone();
        let tasks_att = tracked.tasks.clone();
        let stop_att = launch_stop.clone();
        let closed2_att = closed2.clone();
        let rt_handle = tokio::runtime::Handle::current();
        let attach_thread = std::thread::spawn(move || {
            let _enter = rt_handle.enter();
            let active2 = crate::launch::ActiveStack::wire(
                b_att.clone(),
                node,
                Box::new(TestSimpleRx {
                    wake: Arc::new(Notify::new()),
                    closed: closed2_att,
                }),
                vec![IpAddr::from([100, 64, 0, 3])],
                &tasks_att,
                &stop_att,
            );
            if !INLINE_RX_SUPPORTED {
                assert!(b_att.attach_inline(active2.tunnel().stack.clone()));
            }
            let _ = attach_tx.send(active2);
        });

        let active2 = attach_rx
            .recv_timeout(Duration::from_millis(500))
            .expect("re-attaching stack 2 stalled on empty-slot late reader");
        let _ = idle_rel_tx.try_send(());
        late_reader.join().unwrap();
        attach_thread.join().unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_secs(2),
                active2.teardown(Duration::from_secs(2))
            )
            .await
            .unwrap()
            .is_some()
        );
        assert!(closed2.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn last_borrow_exit_never_blocks_on_state_mutex_f265() {
        use std::sync::mpsc as std_mpsc;

        let tracked = crate::testing::Tracked::new();
        let (bridge, node) = test_bridge("ts-exit-lockfree", &tracked.tasks);
        let (entered_tx, entered_rx) = std_mpsc::sync_channel(1);
        let (release_tx, release_rx) = std_mpsc::sync_channel(1);
        let release_rx = Arc::new(Mutex::new(release_rx));
        bridge.set_before_inline(move || {
            let _ = entered_tx.try_send(());
            let _ = lock(&release_rx).recv_timeout(Duration::from_secs(5));
        });

        let closed = Arc::new(AtomicBool::new(false));
        let launch_stop = CancellationToken::new();
        let active = crate::launch::ActiveStack::wire(
            bridge.clone(),
            node,
            Box::new(TestSimpleRx {
                wake: Arc::new(Notify::new()),
                closed: closed.clone(),
            }),
            vec![IpAddr::from([100, 64, 0, 4])],
            &tracked.tasks,
            &launch_stop,
        );
        if !INLINE_RX_SUPPORTED {
            assert!(bridge.attach_inline(active.tunnel().stack.clone()));
        }

        let (cb_done_tx, cb_done_rx) = std_mpsc::sync_channel(1);
        let b_cb = bridge.clone();
        let cb_thread = std::thread::spawn(move || {
            b_cb.readable();
            let _ = cb_done_tx.try_send(());
        });
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let (contended_tx, contended_rx) = std_mpsc::sync_channel(1);
        bridge.set_on_detach_contended(move || {
            let _ = contended_tx.try_send(());
        });
        let td = tokio::spawn(async move { active.teardown(Duration::from_secs(2)).await });
        contended_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Hold `InlineGate::state` mutex across the last borrow's entire exit path: the callback
        // thread must still decrement `in_flight`, signal `drained`, and return without blocking.
        let state_guard = bridge.lock_inline_state_for_test();
        release_tx.send(()).unwrap();
        let exit_res = cb_done_rx.recv_timeout(Duration::from_millis(500));
        let drained_while_locked = bridge.is_inline_drained();
        drop(state_guard);
        exit_res.expect("last exiting borrow blocked waiting on InlineGate::state mutex");
        assert!(drained_while_locked);
        cb_thread.join().unwrap();

        assert!(
            tokio::time::timeout(Duration::from_secs(2), td)
                .await
                .unwrap()
                .unwrap()
                .is_some()
        );
        assert!(closed.load(Ordering::SeqCst));
        assert!(bridge.is_inline_idle());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn active_stack_teardown_drop_mid_wait_triggers_stop_on_drop_even_with_held_tunnel() {
        use std::sync::mpsc as std_mpsc;

        let tracked = crate::testing::Tracked::new();
        let (bridge, node) = test_bridge("ts-stop-on-drop", &tracked.tasks);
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
        let launch_stop = CancellationToken::new();
        let active = crate::launch::ActiveStack::wire(
            bridge.clone(),
            node,
            Box::new(TestSimpleRx {
                wake: bridge.readable_wake(),
                closed: closed.clone(),
            }),
            vec![IpAddr::from([100, 64, 0, 2])],
            &tracked.tasks,
            &launch_stop,
        );
        // Keep an external Arc<Tunnel> alive so Tunnel::drop cannot fire; only StopOnDrop can.
        let held_tunnel = active.tunnel().clone();
        if !INLINE_RX_SUPPORTED {
            assert!(bridge.attach_inline(held_tunnel.stack.clone()));
        }

        let b_cb = bridge.clone();
        let cb_thread = std::thread::spawn(move || b_cb.readable());
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let (contended_tx, contended_rx) = std_mpsc::sync_channel(1);
        bridge.set_on_detach_contended(move || {
            let _ = contended_tx.try_send(());
        });
        let teardown_task =
            tokio::spawn(async move { active.teardown(Duration::from_secs(5)).await });
        contended_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Cancel teardown mid-Phase-1 while external `held_tunnel` is still alive: StopOnDrop must
        // convert Detaching::Await -> StopToIdle non-blockingly without closing DirectRx early.
        teardown_task.abort();
        let _ = teardown_task.await;
        assert!(!closed.load(Ordering::SeqCst));
        assert_eq!(bridge.inline_in_flight(), 1);

        release_tx.send(()).unwrap();
        cb_thread.join().unwrap();
        tokio::time::timeout(Duration::from_secs(2), held_tunnel.driver.wait_exited())
            .await
            .expect("StopOnDrop deferred cleanup did not stop driver after borrow exit");
        assert!(closed.load(Ordering::SeqCst));
        assert!(bridge.is_inline_idle());
        drop(held_tunnel);
    }
}
