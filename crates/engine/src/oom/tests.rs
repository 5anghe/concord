use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use concord_common::Tasks;
use concord_common::sync::lock;
use tokio_util::sync::CancellationToken;

use super::host::{ActionGuard, EngineWatchdogHost, WatchdogHost};
use super::phase::{ArbiterState, InitRollback, PhaseKind, ShutdownEnd};
use super::sampler::{SampleOutcome, apply_outcome};
use std::net::Ipv4Addr;
use std::sync::atomic::AtomicUsize;
use std::thread::ThreadId;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, CoreOptions, DialCx, EventSink, HostResolver, IpVersion, Outbound,
    OutboundInfo, OutboundKind, PacketSession,
};
use concord_group::{BuildFailure, Built, Builtin, GroupDeps, NodeFactory, Outbounds, RouteMoved};
use concord_platform::Platform;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::host::ActionAdmission;
use super::phase::ShutdownStatus;
use super::*;
use crate::engine::{Engine, EngineConfig, SetupRequest, UpdateRequest};

async fn poll_once<F: std::future::Future + Unpin>(fut: &mut F) -> std::task::Poll<F::Output> {
    std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::future::Future::poll(std::pin::Pin::new(&mut *fut), cx))
    })
    .await
}

/// Polls `pressure.phase_kind()` on a blocking thread so synchronous mutex waits in a
/// concurrent `shutdown`/`drop` task cannot stall Tokio's timer driver.
async fn wait_for_phase(pressure: &Arc<PressureArbiter>, target: PhaseKind, msg: &'static str) {
    let p = Arc::clone(pressure);
    tokio::task::spawn_blocking(move || {
        let deadline = std::time::Instant::now() + GATE_TIMEOUT;
        while p.phase_kind() != target {
            assert!(
                std::time::Instant::now() < deadline,
                "{msg}; observed phase={:?}",
                p.phase_kind()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    })
    .await
    .unwrap();
}

const MIB: u64 = 1024 * 1024;
static PROCESS_PRESSURE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn sample(usage: u64, available: Option<u64>) -> MemorySample {
    MemorySample {
        usage: Some(usage),
        available,
    }
}

struct SpyHost {
    connections: AtomicUsize,
    pressure: Mutex<Vec<MemoryPressure>>,
    closed: AtomicUsize,
    reset_outbounds: AtomicUsize,
    cleared_dns: AtomicUsize,
    released_pools: AtomicUsize,
    purged_alloc: AtomicUsize,
}

impl SpyHost {
    fn new(connections: usize) -> Arc<Self> {
        Arc::new(Self {
            connections: AtomicUsize::new(connections),
            pressure: Mutex::new(Vec::new()),
            closed: AtomicUsize::new(0),
            reset_outbounds: AtomicUsize::new(0),
            cleared_dns: AtomicUsize::new(0),
            released_pools: AtomicUsize::new(0),
            purged_alloc: AtomicUsize::new(0),
        })
    }

    fn last_pressure(&self) -> Option<MemoryPressure> {
        lock(&self.pressure).last().copied()
    }
}

impl WatchdogHost for SpyHost {
    fn enter_action(&self) -> ActionAdmission {
        ActionAdmission::Admitted(ActionGuard::unchecked())
    }
    fn connection_count(&self) -> usize {
        self.connections.load(Ordering::Relaxed)
    }
    fn set_watchdog_pressure(&self, level: MemoryPressure) {
        lock(&self.pressure).push(level);
    }
    fn clear_watchdog_pressure(&self, _permit: &ActionGuard) {
        lock(&self.pressure).push(MemoryPressure::None);
    }
    fn close_all_connections(&self) {
        self.closed.fetch_add(1, Ordering::Relaxed);
    }
    fn reset_outbound_sessions(&self) {
        self.reset_outbounds.fetch_add(1, Ordering::Relaxed);
    }
    fn reset_resolver_and_clear_dns(&self) {
        self.cleared_dns.fetch_add(1, Ordering::Relaxed);
    }
    fn release_shared_pools(&self) {
        self.released_pools.fetch_add(1, Ordering::Relaxed);
    }
    fn spawn_allocator_release(&self) {
        self.purged_alloc.fetch_add(1, Ordering::Relaxed);
    }
}

struct CountingSource {
    support: Mutex<AvailableSupport>,
    probes: AtomicUsize,
    samples: AtomicUsize,
    current: Mutex<MemorySample>,
}

impl CountingSource {
    fn new(supported: bool, initial: MemorySample) -> Arc<Self> {
        let support = if supported {
            AvailableSupport::Supported
        } else {
            AvailableSupport::Unsupported
        };
        Arc::new(Self {
            support: Mutex::new(support),
            probes: AtomicUsize::new(0),
            samples: AtomicUsize::new(0),
            current: Mutex::new(initial),
        })
    }
}

impl MemorySource for CountingSource {
    fn available_support(&self) -> AvailableSupport {
        self.probes.fetch_add(1, Ordering::Relaxed);
        *lock(&self.support)
    }

    fn sample(&self) -> MemorySample {
        self.samples.fetch_add(1, Ordering::Relaxed);
        *lock(&self.current)
    }
}

const GATE_TIMEOUT: Duration = Duration::from_secs(2);

struct OneShotGate {
    flag: Mutex<bool>,
    cv: std::sync::Condvar,
}

impl OneShotGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            flag: Mutex::new(false),
            cv: std::sync::Condvar::new(),
        })
    }

    fn signal(&self) {
        *lock(&self.flag) = true;
        self.cv.notify_all();
    }

    fn wait_timeout(&self) -> bool {
        let guard = lock(&self.flag);
        let (guard, _) = self
            .cv
            .wait_timeout_while(guard, GATE_TIMEOUT, |done| !*done)
            .unwrap_or_else(|e| e.into_inner());
        *guard
    }
}

struct BlockHandle {
    entered: Arc<OneShotGate>,
    released: Arc<OneShotGate>,
    timed_out: Arc<AtomicBool>,
}

impl BlockHandle {
    async fn wait_entered(&self) {
        let entered = Arc::clone(&self.entered);
        let hit = tokio::task::spawn_blocking(move || entered.wait_timeout())
            .await
            .unwrap();
        assert!(hit, "blocking source sample did not enter within timeout");
    }

    fn release(&self) {
        self.released.signal();
    }

    fn assert_explicitly_released(&self) {
        assert!(
            !self.timed_out.load(Ordering::SeqCst),
            "BlockingSource auto-timed out instead of waiting for explicit release()"
        );
    }
}

impl Drop for BlockHandle {
    fn drop(&mut self) {
        self.release();
    }
}

struct BlockingSource {
    skip: AtomicUsize,
    armed: AtomicBool,
    entered: Arc<OneShotGate>,
    released: Arc<OneShotGate>,
    timed_out: Arc<AtomicBool>,
    sample: MemorySample,
}

impl BlockingSource {
    fn new(sample: MemorySample) -> (Arc<Self>, BlockHandle) {
        Self::with_skip(sample, 0)
    }

    fn block_on_second(sample: MemorySample) -> (Arc<Self>, BlockHandle) {
        Self::with_skip(sample, 1)
    }

    fn with_skip(sample: MemorySample, skip: usize) -> (Arc<Self>, BlockHandle) {
        let entered = OneShotGate::new();
        let released = OneShotGate::new();
        let timed_out = Arc::new(AtomicBool::new(false));
        let source = Arc::new(Self {
            skip: AtomicUsize::new(skip),
            armed: AtomicBool::new(true),
            entered: Arc::clone(&entered),
            released: Arc::clone(&released),
            timed_out: Arc::clone(&timed_out),
            sample,
        });
        (
            source,
            BlockHandle {
                entered,
                released,
                timed_out,
            },
        )
    }
}

impl MemorySource for BlockingSource {
    fn available_support(&self) -> AvailableSupport {
        AvailableSupport::Supported
    }

    fn sample(&self) -> MemorySample {
        let skipped = self
            .skip
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1))
            .is_ok();
        if skipped {
            return self.sample;
        }
        if self.armed.swap(false, Ordering::AcqRel) {
            self.entered.signal();
            if !self.released.wait_timeout() {
                self.timed_out.store(true, Ordering::SeqCst);
                return MemorySample {
                    usage: Some(0),
                    available: None,
                };
            }
        }
        self.sample
    }
}

struct QuietSink;

impl EventSink for QuietSink {
    fn enabled(&self) -> bool {
        false
    }
    fn publish(&self, _: concord_common::CoreEvent) {}
}

struct SpyOutbound {
    info: OutboundInfo,
    resets: Arc<AtomicUsize>,
}

#[async_trait]
impl Outbound for SpyOutbound {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }
    async fn connect(&self, _: &DialCx<'_>, _: &Address) -> std::io::Result<BoxStream> {
        Err(std::io::Error::other("unused"))
    }
    async fn associate(
        &self,
        _: &DialCx<'_>,
        _: &Address,
    ) -> std::io::Result<Arc<dyn PacketSession>> {
        Err(std::io::Error::other("unused"))
    }
    fn reset_sessions(&self) {
        self.resets.fetch_add(1, Ordering::SeqCst);
    }
}

struct SpyFactory(Arc<AtomicUsize>);

impl NodeFactory for SpyFactory {
    fn builtin(&self, which: Builtin) -> Arc<dyn Outbound> {
        let name = match which {
            Builtin::Direct => "DIRECT",
            Builtin::Reject => "REJECT",
            Builtin::RejectReply(name) => name,
            Builtin::RejectDrop => "REJECT-DROP",
            Builtin::Compatible => "COMPATIBLE",
            Builtin::Pass => "PASS",
            Builtin::PassRule => "PASS-RULE",
        };
        Arc::new(SpyOutbound {
            info: OutboundInfo {
                name: Arc::from(name),
                kind: OutboundKind::Direct,
                addr: Arc::from(""),
                udp: false,
                provider: None,
                ip_version: IpVersion::Dual,
            },
            resets: self.0.clone(),
        })
    }
    fn build_def(
        &self,
        _: &concord_config::proxy::ProxyDef,
    ) -> Result<Arc<dyn Outbound>, BuildFailure> {
        Err(BuildFailure {
            message: "unused".into(),
        })
    }
    fn build_map(&self, _: &serde_json::Map<String, serde_json::Value>) -> Result<Built, String> {
        Err("unused".into())
    }
}

struct NoopRoute;
impl RouteMoved for NoopRoute {
    fn moved(&self) {}
}

struct EngineFixture {
    dir: tempfile::TempDir,
    engine: Arc<Engine>,
}

impl EngineFixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::new(EngineConfig {
            android: false,
            platform: Arc::new(concord_platform::NativePlatform::default()) as Arc<dyn Platform>,
            sink: Arc::new(QuietSink) as Arc<dyn EventSink>,
        });
        engine.init(dir.path().to_str().unwrap(), 0).unwrap();
        Self { dir, engine }
    }

    async fn new_async() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::new(EngineConfig {
            android: false,
            platform: Arc::new(concord_platform::NativePlatform::default()) as Arc<dyn Platform>,
            sink: Arc::new(QuietSink) as Arc<dyn EventSink>,
        });
        engine
            .init_async(dir.path().to_str().unwrap(), 0)
            .await
            .unwrap();
        Self { dir, engine }
    }

    fn write_yaml(&self, yaml: &str) {
        std::fs::write(self.dir.path().join("config.yaml"), yaml).unwrap();
    }

    async fn setup_yaml(&self, yaml: &str, options: CoreOptions) {
        self.write_yaml(yaml);
        self.engine
            .setup(SetupRequest {
                source: crate::ProfileSource::Working,
                selected: Default::default(),
                options,
            })
            .await
            .unwrap();
    }

    fn register_conn(
        &self,
    ) -> (
        Arc<concord_common::ConnRecord>,
        concord_tunnel::Registration,
    ) {
        Self::register_conn_on(&self.engine.table)
    }

    fn register_conn_on(
        table: &Arc<concord_tunnel::ConnTable>,
    ) -> (
        Arc<concord_common::ConnRecord>,
        concord_tunnel::Registration,
    ) {
        let record = Arc::new(concord_common::ConnRecord::new(
            concord_common::ConnMeta {
                network: concord_common::Network::Tcp,
                inbound: concord_common::InboundInfo::new(concord_common::InboundKind::Http),
                src: "127.0.0.1:12345".parse().unwrap(),
                dst_ip: Some("1.1.1.1".parse().unwrap()),
                dst_port: 443,
                host: concord_common::Host::default(),
                sniff_host: concord_common::Host::default(),
                dns_mode: None,
                uid: None,
                process: String::new(),
                process_path: String::new(),
                remote_destination: String::new(),
                src_geoip: None,
                dst_geoip: None,
                src_asn: String::new(),
                dst_asn: String::new(),
                rematch_name: String::new(),
                special_rules: String::new(),
                special_proxy: String::new(),
            },
            Box::new([Arc::from("DIRECT")]),
            Box::new([]),
            Arc::from("MATCH"),
            Arc::from(""),
            true,
            0,
        ));
        let reg = table.register(record.clone(), 0);
        (record, reg)
    }

    fn install_spy_outbounds(&self) -> Arc<AtomicUsize> {
        let runtime = self.engine.shared.tunnel.runtime().unwrap();
        let resets = Arc::new(AtomicUsize::new(0));
        let mut profile = concord_config::Profile::rejected_empty();
        let base_env = runtime.outbounds.env();
        let deps = GroupDeps {
            selections: Arc::default(),
            env: Arc::new(move |_| (*base_env).clone()),
            fetcher: self.engine.shared.fetcher.clone(),
            events: self.engine.shared.events.clone(),
            route: Arc::new(NoopRoute),
            options: self.engine.shared.options.clone(),
            home: self.engine.home().unwrap(),
            trust: concord_tls::TrustStore::new(&[], Vec::new()),
            tasks: self.engine.own.clone(),
            factory: Arc::new(SpyFactory(resets.clone())),
            extra_builtins: Vec::new(),
        };
        let spy_outbounds = Outbounds::build(&mut profile, deps).unwrap();
        let compile_env = concord_rules::CompileEnv::new(runtime.geo.clone(), Arc::default());
        let program =
            concord_rules::RouteProgram::compile(&[], &Default::default(), &compile_env).unwrap();
        let spy_runtime = concord_tunnel::Runtime::new(concord_tunnel::RuntimeParts {
            program,
            outbounds: spy_outbounds,
            dns: runtime.dns.clone(),
            sniffer: runtime.sniffer.clone(),
            geo: runtime.geo.clone(),
            platform: runtime.platform.clone(),
            scripts: runtime.scripts.clone(),
            mesh: None,
            upstreams: self.engine.shared.tunnel.dns_upstreams(),
            live: concord_tunnel::LiveOptions::default(),
        });
        self.engine.shared.tunnel.install(spy_runtime);
        resets
    }
}

fn seed_all_pools(tun_pool: &concord_tun::testing::ChunkPool) {
    std::thread::spawn(|| {
        let packets: Vec<_> = (0..96).map(|_| concord_common::PacketBuf::take()).collect();
        drop(packets);
        let layout = concord_common::stream_buffer::ReadBufferOptions::for_copy(
            Default::default(),
            Default::default(),
        )
        .unwrap();
        let streams: Vec<_> = (0..40).map(|_| layout.take()).collect();
        drop(streams);
    })
    .join()
    .unwrap();
    tun_pool.seed_cached_chunk();
    assert!(concord_common::PacketBuf::shared_cached() > 0);
    assert!(concord_common::stream_buffer::StreamBuffer::shared_cached() > 0);
    assert!(tun_pool.cached() > 0);
}

fn assert_all_pools_drained(tun_pool: &concord_tun::testing::ChunkPool) {
    assert_eq!(concord_common::PacketBuf::shared_cached(), 0);
    assert_eq!(
        concord_common::stream_buffer::StreamBuffer::shared_cached(),
        0
    );
    assert_eq!(tun_pool.cached(), 0);
}

fn empty_setup() -> SetupRequest {
    SetupRequest {
        source: crate::ProfileSource::Working,
        selected: Default::default(),
        options: Default::default(),
    }
}

struct ControllableSource {
    support: Mutex<AvailableSupport>,
    probes: AtomicUsize,
    current: Mutex<MemorySample>,
    pause: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
}

impl ControllableSource {
    fn new(support: AvailableSupport, initial: MemorySample) -> Arc<Self> {
        Arc::new(Self {
            support: Mutex::new(support),
            probes: AtomicUsize::new(0),
            current: Mutex::new(initial),
            pause: Mutex::new(None),
        })
    }

    fn set_support(&self, support: AvailableSupport) {
        *lock(&self.support) = support;
    }

    fn set_sample(&self, next: MemorySample) {
        *lock(&self.current) = next;
    }

    fn arm_pause(&self) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        *lock(&self.pause) = Some((entered_tx, resume_rx));
        (entered_rx, resume_tx)
    }
}

impl MemorySource for ControllableSource {
    fn available_support(&self) -> AvailableSupport {
        self.probes.fetch_add(1, Ordering::Relaxed);
        *lock(&self.support)
    }

    fn sample(&self) -> MemorySample {
        let hook = lock(&self.pause).take();
        if let Some((entered, resume)) = hook {
            let _ = entered.send(());
            let _ = resume.recv();
        }
        *lock(&self.current)
    }
}

mod arbiter;
mod core;
mod draining_and_probe;
mod handover;
mod integration;
mod matrix;
mod reinit;
mod shutdown;
mod unknown_and_t2;
