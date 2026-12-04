use std::io;
use std::net::IpAddr;
use std::pin::{Pin, pin};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use concord_common::packet::{PacketBuf, PacketSession};
use concord_common::query_trail::traced;
use concord_common::stream::PeekedStream;
use concord_common::stream_buffer::{ReadBufferOptions, StreamBuffer};
use concord_common::{
    Address, BoxRead, BoxStream, BoxWrite, ConnEnd, ConnFailure, ConnMeta, ConnRecord, ConnStep,
    EndReason, FlowMeta, InboundInfo, InboundKind, Network, Stream,
};
use concord_group::Touch;
use concord_net::{Direction, Meter, RelayEnd, RelayOutcome, relay};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::WaitForCancellationFutureOwned;

use crate::flow::{FlowState, MeshUse, pre_handle};
use crate::intercept::Offer;
use crate::route::{Decision, route};
use crate::runtime::{Inner, LiveOptions, Runtime};
use crate::smart::{self, SmartMeter, flow_end};
use crate::table::{Registration, Tracked};
use crate::target::{prepare, stream_target};

pub(crate) const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
/// mihomo peeks the client this long after accepting, while it routes and dials.
const FIRST_BYTES_WINDOW: Duration = Duration::from_millis(200);
const FIRST_BYTES_MAX: usize = 4 * 1024;

struct TrackedMeter<'a>(&'a Arc<Tracked>);

impl Meter for TrackedMeter<'_> {
    fn on_upload(&self, bytes: u64) {
        self.0.uploaded(bytes);
    }

    fn on_download(&self, bytes: u64) {
        self.0.downloaded(bytes);
    }
}

pub(crate) async fn handle(inner: Arc<Inner>, meta: FlowMeta, stream: BoxStream) {
    let accepted = Instant::now();
    let closing = inner.table.closing();
    let closes = inner.table.closes();
    let Some(runtime) = inner.runtime_for(meta.inbound.kind) else {
        return;
    };
    let Some(Some(SetUp {
        flow,
        stream,
        head,
        remote,
        decision,
    })) = closing
        .run_until_cancelled(set_up(&inner, &runtime, meta, stream, accepted))
        .await
    else {
        return;
    };
    let live = runtime.live();
    tracing::info!("{}", decision.match_text(&flow, &live));

    let Some(registration) = inner
        .table
        .register_since(record_of(&flow, &decision, &remote), closes)
    else {
        return;
    };
    let tracked = registration.tracked();
    let tap = smart::tap(&runtime, &flow, &decision, &head);
    let local: BoxStream = if head.is_empty() {
        stream
    } else {
        Box::new(PeekedStream::new(head, stream))
    };
    let cancel = tracked.record.cancel.clone();
    let outcome = match tap {
        Some(tap) => {
            let meter = SmartMeter {
                tracked,
                flow: &tap,
            };
            let outcome = relay(local, remote, &meter, &cancel).await;
            tap.finish(flow_end(&outcome));
            outcome
        }
        None => relay(local, remote, &TrackedMeter(tracked), &cancel).await,
    };
    tracked.record.set_end(end_of(&outcome));
}

fn end_of(outcome: &RelayOutcome) -> ConnEnd {
    match &outcome.end {
        RelayEnd::Eof => ConnEnd::new(match outcome.first_finished {
            Some(Direction::Upload) => EndReason::Local,
            Some(Direction::Download) => EndReason::Remote,
            None => EndReason::Finished,
        }),
        RelayEnd::Cancelled => ConnEnd::new(EndReason::Core),
        RelayEnd::Error(err) => ConnEnd::of_error(err),
    }
}

struct SetUp {
    flow: FlowState,
    stream: BoxStream,
    head: Bytes,
    remote: BoxStream,
    decision: Decision,
}

async fn set_up(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    meta: FlowMeta,
    mut stream: BoxStream,
    accepted: Instant,
) -> Option<SetUp> {
    let mut flow = FlowState::new(meta);
    if !flow.valid() {
        tracing::warn!(
            "[Metadata] not valid: {} --> {}",
            flow.meta.src,
            flow.meta.dst
        );
        return None;
    }

    let mut pre_handle_failed = false;
    if let Err(err) = pre_handle(&mut flow, &runtime.dns) {
        tracing::debug!("[Metadata PreHandle] error: {err}");
        pre_handle_failed = true;
    }

    let mut head = Vec::new();
    if runtime.sniffer.enabled() {
        let mut target = flow.sniff_target();
        if runtime
            .sniffer
            .sniff_tcp(&mut stream, &mut head, &mut target)
            .await
        {
            pre_handle_failed = false;
        }
    }
    if pre_handle_failed {
        tracing::debug!(
            "[Metadata PreHandle] failed to sniff a domain for connection {} --> {}, give up",
            flow.source_detail(),
            flow.remote_text()
        );
        return None;
    }

    let mut head = match inner.interceptor.load_full() {
        Some(slot) => match slot.0.offer(&flow.intercept(), stream, head).await {
            Offer::Taken => return None,
            Offer::Declined {
                stream: declined,
                head,
            } => {
                stream = declined;
                head
            }
        },
        None => Bytes::from(head),
    };

    let dialed = dial_reading_first_bytes(
        inner,
        runtime,
        &mut flow,
        &mut stream,
        &mut head,
        accepted + FIRST_BYTES_WINDOW,
    )
    .await;
    let (remote, decision) = match dialed {
        Ok(dialed) => dialed,
        Err(FailedDial {
            error,
            decision: Some(decision),
        }) => {
            inner
                .table
                .failed(|| failed_record(&flow, &decision, &error));
            return None;
        }
        Err(_) => return None,
    };
    Some(SetUp {
        flow,
        stream,
        head,
        remote,
        decision,
    })
}

/// A read the remote has no header to pair with is dropped unfinished, which loses nothing.
async fn dial_reading_first_bytes(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    flow: &mut FlowState,
    stream: &mut BoxStream,
    head: &mut Bytes,
    until: Instant,
) -> Result<(BoxStream, Decision), FailedDial> {
    let live = runtime.live();
    let dialing = dial_traced(inner, runtime, flow, &live);
    if !head.is_empty() {
        return dialing.await;
    }
    let mut dialing = pin!(dialing);
    let mut first = Vec::new();
    let dialed = {
        let mut reading = pin!(read_first_bytes(stream, &mut first, until));
        let mut read = false;
        let dialed = loop {
            tokio::select! {
                biased;
                dialed = &mut dialing => break dialed?,
                () = &mut reading, if !read => read = true,
            }
        };
        if !read && dialed.0.needs_handshake() {
            reading.await;
        }
        dialed
    };
    *head = first.into();
    Ok(dialed)
}

async fn read_first_bytes(stream: &mut BoxStream, head: &mut Vec<u8>, until: Instant) {
    head.reserve_exact(FIRST_BYTES_MAX);
    if timeout_at(until, stream.read_buf(head)).await.is_err() {
        head.shrink_to_fit();
    }
}

pub(crate) struct FailedDial {
    pub error: io::Error,
    /// Absent when no route was found.
    pub decision: Option<Box<Decision>>,
}

impl FailedDial {
    pub(crate) fn logged(flow: &FlowState, decision: Decision, error: io::Error) -> Self {
        tracing::warn!(
            "[{}] dial {} {} --> {} error: {error}",
            flow.network_name(),
            decision.dial_label(),
            flow.source_detail(),
            flow.remote_text()
        );
        FailedDial {
            error,
            decision: Some(Box::new(decision)),
        }
    }
}

impl From<io::Error> for FailedDial {
    fn from(error: io::Error) -> Self {
        FailedDial {
            error,
            decision: None,
        }
    }
}

pub(crate) async fn dial_traced(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    flow: &mut FlowState,
    live: &LiveOptions,
) -> Result<(BoxStream, Decision), FailedDial> {
    let decision = route_traced(runtime, flow, live).await?;
    dial_decided(inner, runtime, flow, decision).await
}

pub(crate) async fn route_traced(
    runtime: &Arc<Runtime>,
    flow: &mut FlowState,
    live: &LiveOptions,
) -> io::Result<Decision> {
    route(flow, runtime, live, Touch::Yes)
        .await
        .inspect_err(|err| {
            tracing::warn!("[Metadata] parse failed: {err}");
        })
}

/// Dials what [route_traced] decided for `flow`.
pub(crate) async fn dial_decided(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    flow: &mut FlowState,
    decision: Decision,
) -> Result<(BoxStream, Decision), FailedDial> {
    let dst = stream_target(runtime, flow, &decision);
    flow.timing.mark(ConnStep::DialStart);
    let (dialed, queries) = traced(async {
        if decision.smart {
            smart::dial(inner, runtime, flow, decision, &dst).await
        } else {
            dial_plain(runtime, flow, decision, &dst).await
        }
    })
    .await;
    flow.note_queries(queries);
    if dialed.is_ok() {
        flow.timing.mark(ConnStep::DialEnd);
    }
    dialed
}

async fn dial_plain(
    runtime: &Arc<Runtime>,
    flow: &mut FlowState,
    mut decision: Decision,
    dst: &Address,
) -> Result<(BoxStream, Decision), FailedDial> {
    let deadline = Instant::now() + DIAL_TIMEOUT;
    let outcome = dial_once(runtime, flow, &mut decision, dst, deadline).await;
    let kind = decision.leaf.info().kind;
    match outcome {
        Ok(remote) => {
            let remote = runtime
                .outbounds
                .watch_first_write(&decision.chain, kind, remote);
            Ok((remote, decision))
        }
        Err(err) => {
            runtime
                .outbounds
                .note_dial_failed(&decision.chain, kind, Network::Tcp, &err);
            Err(FailedDial::logged(flow, decision, err))
        }
    }
}

/// One attempt through `decision`'s leaf, which becomes the network's when it takes the
/// attempt's target.
pub(crate) async fn dial_once(
    runtime: &Runtime,
    flow: &mut FlowState,
    decision: &mut Decision,
    dst: &Address,
    deadline: Instant,
) -> io::Result<BoxStream> {
    let attempt = async {
        let prepared = prepare(runtime, flow, decision, dst.clone()).await?;
        let reached = OnceLock::new();
        let mut cx = prepared.dial_cx(flow, decision.leaf.as_ref(), deadline)?;
        cx.reached = Some(&reached);
        let stream = decision.leaf.connect(&cx, prepared.dst()).await?;
        if decision.leaf.info().kind.is_direct() {
            flow.dst_ip = reached.get().copied().or(prepared.dst().ip());
        }
        Ok(stream)
    };
    match timeout_at(deadline, attempt).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut)),
    }
}

pub(crate) fn record_of(
    flow: &FlowState,
    decision: &Decision,
    remote: &BoxStream,
) -> Arc<ConnRecord> {
    let info = decision.leaf.info();
    let destination = match remote.peer_addr() {
        Some(addr) => addr.ip().to_string(),
        None => server_host(&info.addr),
    };
    new_record(flow, decision, destination, None)
}

/// A connection that never carried traffic, listed to say why its dial failed.
pub(crate) fn failed_record(
    flow: &FlowState,
    decision: &Decision,
    error: &io::Error,
) -> Arc<ConnRecord> {
    let destination = server_host(&decision.leaf.info().addr);
    let record = new_record(flow, decision, destination, None);
    let _ = record.failure.set(ConnFailure::of(error));
    record
}

pub(crate) fn new_record(
    flow: &FlowState,
    decision: &Decision,
    remote_destination: String,
    dst_ip: Option<IpAddr>,
) -> Arc<ConnRecord> {
    let (rule, payload) = match &decision.rule {
        Some(rule) => (rule.type_name.clone(), rule.payload.clone()),
        None => (Arc::from(""), Arc::from("")),
    };
    let meta = ConnMeta {
        dst_ip: dst_ip.or(decision.claim).or(flow.dst_ip),
        ..flow.conn_meta(remote_destination)
    };
    let mut record = ConnRecord::new(
        meta,
        decision.chain.clone(),
        decision.provider_chain.clone(),
        rule,
        payload,
        decision.leaf.info().kind.is_direct(),
        0,
    );
    record.rule_index = decision.rule.as_ref().and_then(|rule| rule.index);
    record.timing = flow.timing.clone();
    record.dns_queries = flow.dns_queries.clone().into();
    Arc::new(record)
}

pub(crate) fn server_host(addr: &str) -> String {
    concord_common::addr::split_host_port(addr)
        .map(|(host, _)| host.to_string())
        .unwrap_or_default()
}

pub(crate) fn inner_flow(dst: &Address, network: Network, proxy: Option<&str>) -> FlowState {
    let meta = FlowMeta {
        dscp: 0,
        network,
        inbound: InboundInfo::new(InboundKind::Inner),
        src: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
        dst: dst.clone(),
    };
    let mut flow = FlowState::new(meta);
    flow.special_proxy = proxy.map(Arc::from);
    flow
}

/// A connection the core makes for itself, and what it is routed with.
pub(crate) struct Own<'a> {
    pub target: &'a Address,
    pub proxy: Option<&'a str>,
    pub mesh_use: MeshUse,
    pub live: LiveOptions,
}

impl Own<'_> {
    fn flow(&self, network: Network, runtime: &Runtime) -> io::Result<FlowState> {
        let mut flow = inner_flow(self.target, network, self.proxy);
        flow.mesh_use = self.mesh_use;
        pre_handle(&mut flow, &runtime.dns).map_err(concord_common::io_error)?;
        Ok(flow)
    }
}

/// The core's own connection through a proxy (provider fetches, delay probes,
/// DNS over a proxy). It shows in the connection table for as long as it lives.
pub(crate) async fn dial_inner(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    own: Own<'_>,
) -> io::Result<(BoxStream, Box<[Arc<str>]>)> {
    let mut flow = own.flow(Network::Tcp, runtime)?;
    let (remote, decision) = dial_traced(inner, runtime, &mut flow, &own.live)
        .await
        .map_err(|failed| failed.error)?;
    tracing::info!("{}", decision.match_text(&flow, &own.live));
    let registration = inner
        .table
        .register(record_of(&flow, &decision, &remote), 0);
    Ok((
        Box::new(MeteredStream::new(remote, registration)),
        decision.chain,
    ))
}

/// A UDP session the core uses itself, with the same bookkeeping as `dial_inner`.
pub(crate) async fn associate_inner(
    inner: &Arc<Inner>,
    runtime: &Arc<Runtime>,
    own: Own<'_>,
) -> io::Result<Arc<dyn PacketSession>> {
    let mut flow = own.flow(Network::Udp, runtime)?;
    let mut decision = route(&mut flow, runtime, &own.live, Touch::Yes).await?;
    let deadline = Instant::now() + DIAL_TIMEOUT;
    flow.timing.mark(ConnStep::DialStart);
    let routed = decision.aim(&flow);
    let attempt = async {
        let prepared = prepare(runtime, &flow, &mut decision, routed).await?;
        let cx = prepared.dial_cx(&flow, decision.leaf.as_ref(), deadline)?;
        let leaf = decision.leaf.as_ref();
        let session = prepared.via.associate(leaf, &cx, prepared.dst()).await?;
        Ok::<_, io::Error>((session, prepared.dst().clone()))
    };
    let (session, sent) = match timeout_at(deadline, attempt).await {
        Ok(result) => result?,
        Err(_) => return Err(io::Error::from(io::ErrorKind::TimedOut)),
    };
    flow.timing.mark(ConnStep::DialEnd);
    let destination = server_host(&decision.leaf.info().addr);
    let record = new_record(&flow, &decision, destination, sent.ip());
    let registration = inner.table.register(record, 0);
    Ok(Arc::new(MeteredSession {
        inner: session,
        registration,
        aimed: (own.target.clone(), sent),
    }))
}

struct MeteredSession {
    inner: Arc<dyn PacketSession>,
    registration: Registration,
    /// The target the caller made the session for and the address prepared for it: datagrams to
    /// the first go to the second, as no other lookup may pick another address for it.
    aimed: (Address, Address),
}

impl PacketSession for MeteredSession {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        let bytes = pkt.len() as u64;
        let dst = if *dst == self.aimed.0 {
            &self.aimed.1
        } else {
            dst
        };
        let sent = ready!(self.inner.poll_send(cx, pkt, dst));
        if sent.is_ok() {
            self.registration.tracked().uploaded(bytes);
        }
        Poll::Ready(sent)
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        let received = ready!(self.inner.poll_recv(cx, buf));
        if received.is_ok() {
            self.registration.tracked().downloaded(buf.len() as u64);
        }
        Poll::Ready(received)
    }

    fn headroom(&self) -> usize {
        self.inner.headroom()
    }

    fn close(&self) {
        self.inner.close();
    }
}

pub(crate) struct MeteredStream {
    inner: BoxStream,
    registration: Registration,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl MeteredStream {
    pub(crate) fn new(inner: BoxStream, registration: Registration) -> Self {
        let cancelled = Box::pin(
            registration
                .tracked()
                .record
                .cancel
                .clone()
                .cancelled_owned(),
        );
        MeteredStream {
            inner,
            registration,
            cancelled,
        }
    }

    fn check_closed(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        match self.cancelled.as_mut().poll(cx) {
            Poll::Ready(()) => Err(io::Error::from(io::ErrorKind::ConnectionAborted)),
            Poll::Pending => Ok(()),
        }
    }
}

impl AsyncRead for MeteredStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.check_closed(cx)?;
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        let bytes = buf.filled().len().saturating_sub(before) as u64;
        if bytes > 0 {
            this.registration.tracked().downloaded(bytes);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MeteredStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check_closed(cx)?;
        let written = ready!(Pin::new(&mut this.inner).poll_write(cx, buf))?;
        this.registration.tracked().uploaded(written as u64);
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl Stream for MeteredStream {
    concord_common::stream_policy!(inner;
        forward: read_requirements, write_requirements, peer_addr;
        own: into_split, poll_read_buffer, poll_write_buffer;
        default: tcp, needs_handshake, direct, into_tcp);

    fn poll_read_buffer(
        &mut self,
        cx: &mut Context<'_>,
        options: ReadBufferOptions,
    ) -> Poll<io::Result<StreamBuffer>> {
        self.check_closed(cx)?;
        let buffer = ready!(self.inner.poll_read_buffer(cx, options))?;
        if !buffer.is_empty() {
            self.registration.tracked().downloaded(buffer.len() as u64);
        }
        Poll::Ready(Ok(buffer))
    }

    fn poll_write_buffer(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut StreamBuffer,
    ) -> Poll<io::Result<usize>> {
        self.check_closed(cx)?;
        let written = ready!(self.inner.poll_write_buffer(cx, buffer))?;
        self.registration.tracked().uploaded(written as u64);
        Poll::Ready(Ok(written))
    }

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        let MeteredStream {
            inner,
            registration,
            cancelled,
        } = *self;
        let (read, write) = inner.into_split();
        let registration = Arc::new(registration);
        let write_cancelled = Box::pin(
            registration
                .tracked()
                .record
                .cancel
                .clone()
                .cancelled_owned(),
        );
        (
            Box::new(MeteredRead {
                inner: read,
                registration: registration.clone(),
                cancelled,
            }),
            Box::new(MeteredWrite {
                inner: write,
                registration,
                cancelled: write_cancelled,
            }),
        )
    }
}

struct MeteredRead {
    inner: BoxRead,
    registration: Arc<Registration>,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl AsyncRead for MeteredRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionAborted)));
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        let bytes = buf.filled().len().saturating_sub(before) as u64;
        if bytes > 0 {
            this.registration.tracked().downloaded(bytes);
        }
        Poll::Ready(Ok(()))
    }
}

struct MeteredWrite {
    inner: BoxWrite,
    registration: Arc<Registration>,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl AsyncWrite for MeteredWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.cancelled.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionAborted)));
        }
        let written = ready!(Pin::new(&mut this.inner).poll_write(cx, buf))?;
        this.registration.tracked().uploaded(written as u64);
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

use std::future::Future;
