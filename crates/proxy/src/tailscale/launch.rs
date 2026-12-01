use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::Tasks;
use concord_common::sync::lock;
#[cfg(test)]
use concord_common::{IpVersion, SockOpts};
use concord_tsnet::{Library, Node};
use tokio::sync::{Notify, watch};
use tokio_util::sync::CancellationToken;

use super::inbox::RingRx;
use super::tunnel::{Bridge, Phase, Start, Tunnel};
use crate::stack::{DirectRx, RxReturn};

const SWAP_GRACE: Duration = Duration::from_secs(5);

pub(super) trait NodeOps: Send + 'static {
    fn send_gso<'p>(&self, packets: impl IntoIterator<Item = (&'p [u8], u16)>) -> usize;
    fn take_rx(&mut self, wake: Arc<Notify>) -> Option<Box<dyn DirectRx>>;
    fn query_dns(&self, id: u64, query: &[u8]) -> bool;
    fn link_changed(&self);
}

impl NodeOps for Node {
    fn send_gso<'p>(&self, packets: impl IntoIterator<Item = (&'p [u8], u16)>) -> usize {
        Node::send_gso(self, packets)
    }

    fn take_rx(&mut self, wake: Arc<Notify>) -> Option<Box<dyn DirectRx>> {
        Node::take_rx_ring(self).map(|ring| Box::new(RingRx::new(ring, wake)) as Box<dyn DirectRx>)
    }

    fn query_dns(&self, id: u64, query: &[u8]) -> bool {
        Node::query_dns(self, id, query)
    }

    fn link_changed(&self) {
        Node::link_changed(self);
    }
}

pub(super) struct NodeSlot<N: NodeOps> {
    inner: Mutex<Option<N>>,
}

impl<N: NodeOps> NodeSlot<N> {
    pub(super) fn new(node: N) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Some(node)),
        })
    }

    #[cfg(test)]
    fn empty() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(None),
        })
    }

    pub(super) fn with<R>(&self, f: impl FnOnce(&N) -> R) -> io::Result<R> {
        lock(&self.inner)
            .as_ref()
            .map(f)
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    pub(super) fn with_mut<R>(&self, f: impl FnOnce(&mut N) -> R) -> io::Result<R> {
        lock(&self.inner)
            .as_mut()
            .map(f)
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    /// Stops the node on a thread of its own: `cts_stop` blocks on Go goroutines that may call
    /// back into the tokio runtime through `wait_on`, and `Drop` may run outside it.
    fn close(&self) {
        if let Some(node) = lock(&self.inner).take() {
            std::thread::spawn(move || drop(node));
        }
    }
}

impl<N: NodeOps> Drop for NodeSlot<N> {
    fn drop(&mut self) {
        self.close();
    }
}

/// A node starting in the background. It outlives the dial that started it, as mihomo's
/// `startOnce` does: a dial gives up after its own deadline (5 s for TCP), while a login that
/// takes longer, or a login URL the user has yet to visit, keeps the same node going.
pub(super) struct Launch<N: NodeOps = Node> {
    phase: watch::Receiver<Phase>,
    ready: watch::Receiver<Option<Arc<Tunnel<N>>>>,
    stop: CancellationToken,
    bridge: Arc<Bridge>,
    node: Arc<NodeSlot<N>>,
}

impl Launch {
    pub(super) fn spawn(
        mut start: Start,
        lib: &'static Library,
        tasks: &Tasks,
    ) -> io::Result<Arc<Launch>> {
        let config = std::mem::take(&mut start.config);
        let (bridge, watching) = Bridge::new(start, tasks);
        let node = Node::start(lib, &config, bridge.clone())
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
        Ok(Launch::with_node(bridge, watching, node, tasks))
    }
}

impl<N: NodeOps> Launch<N> {
    fn with_node(
        bridge: Arc<Bridge>,
        watching: watch::Receiver<Phase>,
        node: N,
        tasks: &Tasks,
    ) -> Arc<Self> {
        Self::with_node_grace(bridge, watching, node, tasks, SWAP_GRACE)
    }

    pub(super) fn with_node_grace(
        bridge: Arc<Bridge>,
        watching: watch::Receiver<Phase>,
        node: N,
        tasks: &Tasks,
        swap_grace: Duration,
    ) -> Arc<Self> {
        let node = NodeSlot::new(node);
        let (ready_tx, ready) = watch::channel(None);
        let stop = tasks.child_token();
        let launch = Arc::new(Launch {
            phase: watching.clone(),
            ready,
            stop: stop.clone(),
            bridge: bridge.clone(),
            node: node.clone(),
        });
        let owner = tasks.clone();
        tasks.spawn(supervise(
            bridge, node, watching, ready_tx, owner, stop, swap_grace,
        ));
        launch
    }

    pub(super) fn alive(&self) -> bool {
        !self.stop.is_cancelled()
            && !matches!(*self.phase.borrow(), Phase::Failed(_))
            && self
                .ready
                .borrow()
                .as_ref()
                .is_none_or(|tunnel| tunnel.usable())
    }

    pub(super) fn link_changed(&self) {
        let _ = self.node.with(NodeOps::link_changed);
    }

    /// Why the node will not come up, once the task that waited for it is gone.
    fn ended(&self) -> io::Error {
        match &*self.phase.borrow() {
            Phase::Failed(why) => io::Error::other(why.clone()),
            _ => io::Error::from(io::ErrorKind::BrokenPipe),
        }
    }

    /// Synchronous teardown for `Drop` and immediate cancellation; `supervise` awaits its tasks
    /// separately.
    pub(super) fn close(&self) {
        self.stop.cancel();
        if let Some(tunnel) = self.ready.borrow().as_ref() {
            tunnel.request_stop();
        }
        self.node.close();
    }

    /// The running tunnel, waiting at most `wait` for the node to come up.
    pub(super) async fn tunnel(&self, wait: Duration) -> io::Result<Arc<Tunnel<N>>> {
        let mut ready = self.ready.clone();
        let mut phase = self.phase.clone();
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let current_phase = phase.borrow_and_update().clone();
            let current_ready = ready.borrow_and_update().clone();
            match current_phase {
                Phase::NeedsLogin(url) => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("tailscale node needs login: visit {url}"),
                    ));
                }
                Phase::Failed(why) => return Err(io::Error::other(why)),
                Phase::Starting => {}
                Phase::Running(ref addrs) => {
                    if let Some(tunnel) = current_ready
                        && tunnel.usable()
                        && tunnel.addrs() == addrs.as_slice()
                    {
                        return Ok(tunnel);
                    }
                }
            }
            tokio::select! {
                changed = ready.changed() => {
                    if changed.is_err() {
                        return Err(self.ended());
                    }
                }
                changed = phase.changed() => {
                    if changed.is_err() {
                        return Err(self.ended());
                    }
                }
                () = tokio::time::sleep_until(deadline) => {
                    let why = match self.bridge.last_complaint() {
                        Some(complaint) => format!("tailscale node is not running yet: {complaint}"),
                        None => "tailscale node is not running yet".to_string(),
                    };
                    return Err(io::Error::new(io::ErrorKind::TimedOut, why));
                }
            }
        }
    }
}

#[cfg(test)]
impl Launch {
    /// A launch whose node is still starting, without the library, and what makes its tunnel
    /// ready.
    pub(super) fn waiting(tasks: &Tasks) -> (Arc<Launch>, watch::Sender<Option<Arc<Tunnel>>>) {
        let start = Start {
            name: "ts".into(),
            config: String::new(),
            env: crate::testing::test_env(),
            opts: SockOpts::default(),
            version: IpVersion::default(),
            via: None,
        };
        let (bridge, phase) = Bridge::new(start, tasks);
        let (ready_tx, ready) = watch::channel(None);
        let launch = Arc::new(Launch {
            phase,
            ready,
            stop: tasks.child_token(),
            bridge,
            node: NodeSlot::empty(),
        });
        (launch, ready_tx)
    }

    pub(super) fn closed(&self) -> bool {
        self.stop.is_cancelled()
    }
}

impl<N: NodeOps> Drop for Launch<N> {
    fn drop(&mut self) {
        self.close();
    }
}

struct ActiveStack<N: NodeOps> {
    tunnel: Arc<Tunnel<N>>,
    send: tokio::task::JoinHandle<()>,
    rx_return: RxReturn,
}

impl<N: NodeOps> ActiveStack<N> {
    fn wire(
        bridge: Arc<Bridge>,
        node: Arc<NodeSlot<N>>,
        rx: Box<dyn DirectRx>,
        addrs: Vec<IpAddr>,
        tasks: &Tasks,
        launch: &CancellationToken,
    ) -> Self {
        let (tunnel, send, rx_return) = Tunnel::wire(bridge, node, rx, addrs, tasks, launch);
        ActiveStack {
            tunnel,
            send,
            rx_return,
        }
    }

    async fn teardown(self, swap_grace: Duration) -> Option<Box<dyn DirectRx>> {
        let deadline = tokio::time::Instant::now() + swap_grace;
        let stop_done = self.tunnel.stop_stack_until(deadline);
        await_teardown(
            self.tunnel.bridge().name(),
            self.send,
            stop_done,
            self.rx_return,
            deadline,
            swap_grace,
        )
        .await
    }
}

async fn await_teardown(
    name: &str,
    mut send: tokio::task::JoinHandle<()>,
    stop_done: impl std::future::Future<Output = bool>,
    rx_return: RxReturn,
    deadline: tokio::time::Instant,
    swap_grace: Duration,
) -> Option<Box<dyn DirectRx>> {
    let send_done = tokio::time::timeout_at(deadline, &mut send);
    let rx_done = tokio::time::timeout_at(deadline, rx_return);
    let (send_res, stopped, rx_res) = tokio::join!(send_done, stop_done, rx_done);
    if send_res.is_err() {
        tracing::warn!(
            "[Tailscale]({name}) stack send task did not stop within {}s; aborting",
            swap_grace.as_secs()
        );
        send.abort();
    }
    if !stopped {
        tracing::warn!(
            "[Tailscale]({name}) stack RX driver did not finish stop within {}s",
            swap_grace.as_secs()
        );
        return None;
    }
    match rx_res {
        Ok(Ok(rx)) => rx,
        Ok(Err(_)) => None,
        Err(_) => {
            tracing::warn!(
                "[Tailscale]({name}) stack RX driver did not return ring within {}s",
                swap_grace.as_secs()
            );
            None
        }
    }
}

enum Handover {
    Idle,
    Returned,
    Lost,
}

async fn drop_active<N: NodeOps>(
    active: &mut Option<ActiveStack<N>>,
    ready_tx: &watch::Sender<Option<Arc<Tunnel<N>>>>,
    rx_slot: &mut Option<Box<dyn DirectRx>>,
    swap_grace: Duration,
) -> Handover {
    let Some(old) = active.take() else {
        return Handover::Idle;
    };
    ready_tx.send_replace(None);
    match old.teardown(swap_grace).await {
        Some(rx) => {
            *rx_slot = Some(rx);
            Handover::Returned
        }
        None => {
            *rx_slot = None;
            Handover::Lost
        }
    }
}

async fn supervise<N: NodeOps>(
    bridge: Arc<Bridge>,
    node: Arc<NodeSlot<N>>,
    mut watching: watch::Receiver<Phase>,
    ready_tx: watch::Sender<Option<Arc<Tunnel<N>>>>,
    tasks: Tasks,
    stop: CancellationToken,
    swap_grace: Duration,
) {
    let mut rx_slot = node
        .with_mut(|n| n.take_rx(bridge.readable_wake()))
        .ok()
        .flatten();
    let mut active: Option<ActiveStack<N>> = None;
    loop {
        let phase = watching.borrow_and_update().clone();
        match phase {
            Phase::Starting => {}
            Phase::NeedsLogin(_) => {
                match drop_active(&mut active, &ready_tx, &mut rx_slot, swap_grace).await {
                    Handover::Idle => {}
                    Handover::Returned => {
                        if stop.is_cancelled() {
                            break;
                        }
                        continue;
                    }
                    Handover::Lost => {
                        tracing::warn!(
                            "[Tailscale]({}) RX ring handover failed during login teardown; terminating node for retry",
                            bridge.name()
                        );
                        stop.cancel();
                        break;
                    }
                }
            }
            Phase::Failed(_) => break,
            Phase::Running(addrs) => {
                let matches = active.as_ref().is_some_and(|current| {
                    current.tunnel.addrs() == addrs.as_slice() && current.tunnel.usable()
                });
                if !matches {
                    match drop_active(&mut active, &ready_tx, &mut rx_slot, swap_grace).await {
                        Handover::Idle => {}
                        Handover::Returned => {
                            if stop.is_cancelled() {
                                break;
                            }
                            continue;
                        }
                        Handover::Lost => {
                            tracing::warn!(
                                "[Tailscale]({}) RX ring handover failed during stack swap; terminating node for retry",
                                bridge.name()
                            );
                            stop.cancel();
                            break;
                        }
                    }
                    if stop.is_cancelled() {
                        break;
                    }
                    let Some(rx) = rx_slot.take() else {
                        tracing::warn!(
                            "[Tailscale]({}) RX ring unavailable; terminating node for retry",
                            bridge.name()
                        );
                        stop.cancel();
                        break;
                    };
                    let next =
                        ActiveStack::wire(bridge.clone(), node.clone(), rx, addrs, &tasks, &stop);
                    ready_tx.send_replace(Some(next.tunnel.clone()));
                    active = Some(next);
                }
            }
        }
        let changed = tokio::select! {
            () = stop.cancelled() => break,
            changed = watching.changed() => changed,
        };
        if changed.is_err() {
            break;
        }
    }
    stop.cancel();
    ready_tx.send_replace(None);
    if let Some(old) = active.take() {
        let _ = old.teardown(swap_grace).await;
    }
    drop(rx_slot);
    node.close();
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use concord_tsnet::{Event, Host};
    use tokio::sync::oneshot;

    use super::*;
    use crate::testing::test_env;

    #[derive(Default)]
    pub(in super::super) struct HandoverLog {
        pub(in super::super) events: Mutex<Vec<&'static str>>,
        pub(in super::super) opens: AtomicUsize,
        pub(in super::super) closes: AtomicUsize,
        pub(in super::super) in_visit: AtomicBool,
        pub(in super::super) inline_calls: AtomicUsize,
        pause_once: AtomicBool,
        pause_inline_once: AtomicBool,
        release_visit: (Mutex<bool>, std::sync::Condvar),
    }

    impl HandoverLog {
        pub(in super::super) fn arm_pause(&self) {
            *lock(&self.release_visit.0) = false;
            self.pause_once.store(true, Ordering::SeqCst);
        }

        #[cfg(any(target_os = "linux", target_os = "android"))]
        pub(in super::super) fn arm_inline_pause(&self) {
            *lock(&self.release_visit.0) = false;
            self.pause_inline_once.store(true, Ordering::SeqCst);
        }

        pub(in super::super) fn release(&self) {
            *lock(&self.release_visit.0) = true;
            self.release_visit.1.notify_all();
        }
    }

    /// Always releases a paused visit on drop so an early test assertion failure never strands a
    /// Tokio worker thread waiting on the Condvar.
    pub(in super::super) struct ReleaseOnDrop(pub(in super::super) Arc<HandoverLog>);

    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.release();
        }
    }

    struct ControlledRx {
        wake: Arc<Notify>,
        log: Arc<HandoverLog>,
    }

    impl DirectRx for ControlledRx {
        fn open(&mut self) {
            self.log.opens.fetch_add(1, Ordering::SeqCst);
            lock(&self.log.events).push("open");
        }

        fn close(&mut self) {
            assert!(
                !self.log.in_visit.load(Ordering::SeqCst),
                "ring closed while an earlier visit was still active"
            );
            self.log.closes.fetch_add(1, Ordering::SeqCst);
            lock(&self.log.events).push("close");
        }

        fn drain_batches(&mut self, visit: &mut dyn FnMut(&[&[u8]])) {
            if self.log.pause_once.swap(false, Ordering::SeqCst) {
                self.log.in_visit.store(true, Ordering::SeqCst);
                lock(&self.log.events).push("visit_enter");
                visit(&[]);
                tokio::task::block_in_place(|| {
                    let mut released = lock(&self.log.release_visit.0);
                    while !*released {
                        released = self
                            .log
                            .release_visit
                            .1
                            .wait(released)
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                    }
                });
                lock(&self.log.events).push("visit_exit");
                self.log.in_visit.store(false, Ordering::SeqCst);
            }
        }

        fn try_drain_single(&mut self, _visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            self.log.inline_calls.fetch_add(1, Ordering::SeqCst);
            if self.log.pause_inline_once.swap(false, Ordering::SeqCst) {
                self.log.in_visit.store(true, Ordering::SeqCst);
                lock(&self.log.events).push("inline_enter");
                let mut released = lock(&self.log.release_visit.0);
                while !*released {
                    released = self
                        .log
                        .release_visit
                        .1
                        .wait(released)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                lock(&self.log.events).push("inline_exit");
                self.log.in_visit.store(false, Ordering::SeqCst);
            }
            false
        }

        fn wake(&self) -> Arc<Notify> {
            self.wake.clone()
        }
    }

    #[derive(Default)]
    pub(in super::super) struct MockState {
        pub(in super::super) link_changes: AtomicUsize,
        pub(in super::super) dropped: AtomicBool,
        pub(in super::super) handover: Arc<HandoverLog>,
    }

    pub(in super::super) struct MockNode {
        state: Arc<MockState>,
        rx_taken: bool,
    }

    impl NodeOps for MockNode {
        fn send_gso<'p>(&self, packets: impl IntoIterator<Item = (&'p [u8], u16)>) -> usize {
            packets.into_iter().count()
        }

        fn take_rx(&mut self, wake: Arc<Notify>) -> Option<Box<dyn DirectRx>> {
            if self.rx_taken {
                return None;
            }
            self.rx_taken = true;
            Some(Box::new(ControlledRx {
                wake,
                log: self.state.handover.clone(),
            }))
        }

        fn query_dns(&self, _id: u64, _query: &[u8]) -> bool {
            false
        }

        fn link_changed(&self) {
            self.state.link_changes.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Drop for MockNode {
        fn drop(&mut self) {
            self.state.dropped.store(true, Ordering::SeqCst);
        }
    }

    pub(in super::super) fn mock_launch_with_grace(
        tasks: &Tasks,
        swap_grace: Duration,
    ) -> (Arc<Launch<MockNode>>, Arc<MockState>, Arc<Bridge>) {
        let start = Start {
            name: "ts".into(),
            config: String::new(),
            env: test_env(),
            opts: SockOpts::default(),
            version: IpVersion::default(),
            via: None,
        };
        let (bridge, watching) = Bridge::new(start, tasks);
        let state = Arc::new(MockState::default());
        let launch = Launch::with_node_grace(
            bridge.clone(),
            watching,
            MockNode {
                state: state.clone(),
                rx_taken: false,
            },
            tasks,
            swap_grace,
        );
        (launch, state, bridge)
    }

    fn mock_launch(tasks: &Tasks) -> (Arc<Launch<MockNode>>, Arc<MockState>) {
        let (launch, state, _bridge) = mock_launch_with_grace(tasks, SWAP_GRACE);
        (launch, state)
    }

    async fn wait_until(mut check: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !check() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "condition did not become true"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    const WAIT: Duration = Duration::from_millis(20);
    const SWAP_WAIT: Duration = Duration::from_secs(2);

    fn failed<N: NodeOps>(tunnel: io::Result<Arc<Tunnel<N>>>) -> io::Error {
        match tunnel {
            Ok(_) => panic!("the node came up"),
            Err(err) => err,
        }
    }

    #[tokio::test]
    async fn a_dial_that_gives_up_reports_the_nodes_last_complaint_until_it_runs() {
        let tracked = crate::testing::Tracked::new();
        let (launch, _ready) = Launch::waiting(&tracked.tasks);
        launch.bridge.event(Event::Error("invalid key"));
        let err = failed(launch.tunnel(WAIT).await);
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            err.to_string(),
            "tailscale node is not running yet: invalid key"
        );
        launch
            .bridge
            .event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let err = failed(launch.tunnel(WAIT).await);
        assert_eq!(err.to_string(), "tailscale node is not running yet");
    }

    #[tokio::test]
    async fn a_dial_reports_why_the_node_failed() {
        let tracked = crate::testing::Tracked::new();
        let (launch, ready) = Launch::waiting(&tracked.tasks);
        drop(ready);
        let err = failed(launch.tunnel(WAIT).await);
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        launch.bridge.event(Event::Failed("state dir is a file"));
        assert_eq!(launch.ended().to_string(), "state dir is a file");
        let err = failed(launch.tunnel(WAIT).await);
        assert_eq!(err.to_string(), "state dir is a file");
        assert!(!launch.alive());
    }

    #[tokio::test]
    async fn a_link_change_before_running_reaches_the_node() {
        let tracked = crate::testing::Tracked::new();
        let (launch, state) = mock_launch(&tracked.tasks);
        launch.link_changed();
        assert_eq!(state.link_changes.load(Ordering::SeqCst), 1);

        launch.bridge.event(Event::LoginUrl("https://login.test/a"));
        launch.link_changed();
        assert_eq!(state.link_changes.load(Ordering::SeqCst), 2);

        launch
            .bridge
            .event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let _tunnel = launch.tunnel(SWAP_WAIT).await.unwrap();
        launch.link_changed();
        assert_eq!(state.link_changes.load(Ordering::SeqCst), 3);

        launch.close();
        wait_until(|| state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test]
    async fn other_addresses_replace_the_stack_and_keep_the_node() {
        let tracked = crate::testing::Tracked::new();
        let (launch, state) = mock_launch(&tracked.tasks);
        launch
            .bridge
            .event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let first = launch.tunnel(SWAP_WAIT).await.unwrap();
        assert_eq!(first.addrs(), &[IpAddr::from([100, 64, 0, 2])]);
        assert!(launch.alive());
        assert!(!state.dropped.load(Ordering::SeqCst));

        launch
            .bridge
            .event(Event::Addrs(r#"{"ipv4":"100.64.0.3"}"#));
        let second = launch.tunnel(SWAP_WAIT).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(!first.usable());
        assert!(second.usable());
        assert_eq!(second.addrs(), &[IpAddr::from([100, 64, 0, 3])]);
        assert!(launch.alive());
        assert!(!state.dropped.load(Ordering::SeqCst));

        launch
            .bridge
            .event(Event::Addrs(r#"{"ipv4":"100.64.0.3"}"#));
        let same = launch.tunnel(SWAP_WAIT).await.unwrap();
        assert!(Arc::ptr_eq(&second, &same));

        launch.link_changed();
        assert_eq!(state.link_changes.load(Ordering::SeqCst), 1);
        launch.close();
        wait_until(|| state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test]
    async fn needs_login_tears_down_the_stack_keeps_the_node_and_recovers() {
        let tracked = crate::testing::Tracked::new();
        let (launch, state) = mock_launch(&tracked.tasks);
        launch
            .bridge
            .event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let first = launch.tunnel(SWAP_WAIT).await.unwrap();

        launch
            .bridge
            .event(Event::LoginUrl("https://login.test/reauth"));
        assert!(launch.alive());
        let err = failed(launch.tunnel(WAIT).await);
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("https://login.test/reauth"));
        wait_until(|| !first.usable()).await;
        assert!(!state.dropped.load(Ordering::SeqCst));
        launch.link_changed();
        assert_eq!(state.link_changes.load(Ordering::SeqCst), 1);

        launch
            .bridge
            .event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let same_ip = launch.tunnel(SWAP_WAIT).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &same_ip));
        assert!(same_ip.usable());
        assert_eq!(same_ip.addrs(), &[IpAddr::from([100, 64, 0, 2])]);
        assert!(!state.dropped.load(Ordering::SeqCst));

        launch
            .bridge
            .event(Event::LoginUrl("https://login.test/reauth2"));
        wait_until(|| !same_ip.usable()).await;
        launch
            .bridge
            .event(Event::Addrs(r#"{"ipv4":"100.64.0.4"}"#));
        let recovered = launch.tunnel(SWAP_WAIT).await.unwrap();
        assert!(!Arc::ptr_eq(&same_ip, &recovered));
        assert!(recovered.usable());
        assert_eq!(recovered.addrs(), &[IpAddr::from([100, 64, 0, 4])]);
        assert!(!state.dropped.load(Ordering::SeqCst));

        launch.close();
        wait_until(|| state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test]
    async fn a_dropped_supervisor_with_a_stale_tunnel_ends_without_spinning() {
        let tracked = crate::testing::Tracked::new();
        let (launch, ready) = Launch::waiting(&tracked.tasks);
        launch
            .bridge
            .event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let active = ActiveStack::wire(
            launch.bridge.clone(),
            launch.node.clone(),
            Box::new(ControlledRx {
                wake: launch.bridge.readable_wake(),
                log: Arc::new(HandoverLog::default()),
            }),
            vec![IpAddr::from([100, 64, 0, 2])],
            &tracked.tasks,
            &launch.stop,
        );
        ready.send_replace(Some(active.tunnel.clone()));
        let _ = active.teardown(SWAP_GRACE).await;
        drop(ready);

        let err = failed(launch.tunnel(Duration::from_secs(30)).await);
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn failed_phase_tears_down_the_stack_and_closes_the_node() {
        let tracked = crate::testing::Tracked::new();
        let (launch, state) = mock_launch(&tracked.tasks);
        launch
            .bridge
            .event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let first = launch.tunnel(SWAP_WAIT).await.unwrap();

        launch.bridge.event(Event::Failed("control rejected node"));
        assert!(!launch.alive());
        let err = failed(launch.tunnel(WAIT).await);
        assert_eq!(err.to_string(), "control rejected node");
        wait_until(|| !first.usable()).await;
        wait_until(|| state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test(start_paused = true)]
    async fn stack_teardown_aborts_stuck_tasks_after_swap_grace() {
        struct DropSignal(Option<oneshot::Sender<()>>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }

        let (aborted_tx, aborted_rx) = oneshot::channel();
        let guard = DropSignal(Some(aborted_tx));
        let stuck = tokio::spawn(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });

        let (_rx_tx, rx_rx) = oneshot::channel();
        let started = tokio::time::Instant::now();
        let returned = await_teardown(
            "ts",
            stuck,
            std::future::ready(false),
            rx_rx,
            started + SWAP_GRACE,
            SWAP_GRACE,
        )
        .await;
        assert!(returned.is_none());
        assert!(started.elapsed() >= SWAP_GRACE);
        assert!(
            aborted_rx.await.is_ok(),
            "stuck task was aborted and dropped"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stack_swap_waits_for_in_flight_visit_before_opening_new_stack() {
        let tracked = crate::testing::Tracked::new();
        let (launch, state) = mock_launch(&tracked.tasks);
        launch
            .bridge
            .event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let first = launch.tunnel(SWAP_WAIT).await.unwrap();
        assert_eq!(state.handover.opens.load(Ordering::SeqCst), 1);

        // Pause the first stack's driver synchronously inside `drain_batches` (`visit`).
        state.handover.arm_pause();
        let _release = ReleaseOnDrop(state.handover.clone());
        launch.bridge.readable();
        wait_until(|| state.handover.in_visit.load(Ordering::SeqCst)).await;

        // Trigger a same-node address swap while the old visit is still active.
        launch
            .bridge
            .event(Event::Addrs(r#"{"ipv4":"100.64.0.3"}"#));
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            state.handover.opens.load(Ordering::SeqCst),
            1,
            "new stack must not open the ring while old visit is paused"
        );
        assert_eq!(
            state.handover.closes.load(Ordering::SeqCst),
            0,
            "old ring must not close before in-flight visit returns"
        );
        assert!(
            launch.tunnel(WAIT).await.is_err(),
            "replacement tunnel must not become ready before old driver exits"
        );

        // Release the paused visit: old driver exits, closes the ring, returns ownership, and
        // only then does the new stack open the ring and become ready.
        state.handover.release();
        let second = launch.tunnel(SWAP_WAIT).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!(second.addrs(), &[IpAddr::from([100, 64, 0, 3])]);
        assert_eq!(state.handover.closes.load(Ordering::SeqCst), 1);
        assert_eq!(state.handover.opens.load(Ordering::SeqCst), 2);
        assert_eq!(
            *lock(&state.handover.events),
            ["open", "visit_enter", "visit_exit", "close", "open"]
        );

        launch.close();
        wait_until(|| state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn needs_login_teardown_waits_for_in_flight_visit_before_recovery() {
        let tracked = crate::testing::Tracked::new();
        let (launch, state) = mock_launch(&tracked.tasks);
        launch
            .bridge
            .event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let first = launch.tunnel(SWAP_WAIT).await.unwrap();

        state.handover.arm_pause();
        let _release = ReleaseOnDrop(state.handover.clone());
        launch.bridge.readable();
        wait_until(|| state.handover.in_visit.load(Ordering::SeqCst)).await;

        launch
            .bridge
            .event(Event::LoginUrl("https://login.test/reauth"));
        // Wait until `supervise` actually observes `Phase::NeedsLogin` and begins tearing down
        // `first`, ensuring the watch update is not coalesced into an ordinary address swap.
        wait_until(|| !first.usable()).await;
        let login_err = failed(launch.tunnel(WAIT).await);
        assert_eq!(login_err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            state.handover.closes.load(Ordering::SeqCst),
            0,
            "ring must not close while in-flight visit is paused during NeedsLogin teardown"
        );

        launch
            .bridge
            .event(Event::Addrs(r#"{"ipv4":"100.64.0.4"}"#));
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            state.handover.opens.load(Ordering::SeqCst),
            1,
            "recovered stack must wait for paused visit to finish"
        );

        state.handover.release();
        let recovered = launch.tunnel(SWAP_WAIT).await.unwrap();
        assert_eq!(recovered.addrs(), &[IpAddr::from([100, 64, 0, 4])]);
        assert_eq!(
            *lock(&state.handover.events),
            ["open", "visit_enter", "visit_exit", "close", "open"]
        );

        launch.close();
        wait_until(|| state.dropped.load(Ordering::SeqCst)).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn needs_login_handover_loss_terminates_launch_immediately() {
        let tracked = crate::testing::Tracked::new();
        let (launch, state, bridge) =
            mock_launch_with_grace(&tracked.tasks, Duration::from_millis(25));
        bridge.event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let first = launch.tunnel(SWAP_WAIT).await.unwrap();

        state.handover.arm_pause();
        let _release = ReleaseOnDrop(state.handover.clone());
        bridge.readable();
        wait_until(|| state.handover.in_visit.load(Ordering::SeqCst)).await;

        bridge.event(Event::LoginUrl("https://login.test/reauth"));
        wait_until(|| !first.usable()).await;
        // Once `swap_grace` elapses without RX return, `supervise` must terminate `launch`
        // immediately rather than remaining alive until a future phase event.
        wait_until(|| !launch.alive()).await;
        wait_until(|| state.dropped.load(Ordering::SeqCst)).await;
        state.handover.release();
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn address_swap_waits_for_in_flight_inline_readable_and_reattaches_new_stack() {
        let tracked = crate::testing::Tracked::new();
        let (launch, state) = mock_launch(&tracked.tasks);
        launch
            .bridge
            .event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let first = launch.tunnel(SWAP_WAIT).await.unwrap();
        assert_eq!(first.addrs(), &[IpAddr::from([100, 64, 0, 2])]);

        state.handover.arm_inline_pause();
        let _release = ReleaseOnDrop(state.handover.clone());
        let bridge_for_thread = launch.bridge.clone();
        let handover_for_thread = state.handover.clone();
        let caller = std::thread::spawn(move || {
            loop {
                let before = handover_for_thread.inline_calls.load(Ordering::SeqCst);
                bridge_for_thread.readable();
                if handover_for_thread.inline_calls.load(Ordering::SeqCst) > before {
                    break;
                }
                std::thread::yield_now();
            }
        });
        wait_until(|| state.handover.in_visit.load(Ordering::SeqCst)).await;

        launch
            .bridge
            .event(Event::Addrs(r#"{"ipv4":"100.64.0.3"}"#));
        wait_until(|| !first.usable()).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            state.handover.closes.load(Ordering::SeqCst),
            0,
            "DirectRx::close() must wait until in-flight inline RX exits"
        );
        assert_eq!(
            state.handover.opens.load(Ordering::SeqCst),
            1,
            "replacement stack must not open DirectRx while inline RX is active"
        );

        state.handover.release();
        caller.join().unwrap();

        let second = launch.tunnel(SWAP_WAIT).await.unwrap();
        assert_eq!(second.addrs(), &[IpAddr::from([100, 64, 0, 3])]);
        assert_eq!(
            *lock(&state.handover.events),
            ["open", "inline_enter", "inline_exit", "close", "open"]
        );

        let before = state.handover.inline_calls.load(Ordering::SeqCst);
        let bridge_for_thread = launch.bridge.clone();
        wait_until(|| {
            let bridge = bridge_for_thread.clone();
            std::thread::spawn(move || bridge.readable())
                .join()
                .unwrap();
            state.handover.inline_calls.load(Ordering::SeqCst) > before
        })
        .await;

        assert!(second.stop_stack(SWAP_WAIT).await);
        let after_stop = state.handover.inline_calls.load(Ordering::SeqCst);
        let bridge_for_thread = launch.bridge.clone();
        std::thread::spawn(move || bridge_for_thread.readable())
            .join()
            .unwrap();
        assert_eq!(
            state.handover.inline_calls.load(Ordering::SeqCst),
            after_stop,
            "late readable() after stop_stack() must perform zero inline RX calls"
        );

        launch.close();
        wait_until(|| state.dropped.load(Ordering::SeqCst)).await;
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn non_linux_wire_leaves_inline_rx_disabled() {
        let tracked = crate::testing::Tracked::new();
        let (launch, state) = mock_launch(&tracked.tasks);
        launch
            .bridge
            .event(Event::Addrs(r#"{"ipv4":"100.64.0.2"}"#));
        let _tunnel = launch.tunnel(SWAP_WAIT).await.unwrap();
        let b = launch.bridge.clone();
        std::thread::spawn(move || b.readable()).join().unwrap();
        assert_eq!(state.handover.inline_calls.load(Ordering::SeqCst), 0);
        launch.close();
        wait_until(|| state.dropped.load(Ordering::SeqCst)).await;
    }
}
