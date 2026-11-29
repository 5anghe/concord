use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant as StdInstant};

use bytes::Bytes;
use concord_common::serve::{InboundCx, Peer, ServeFuture, StreamService};
use concord_common::{BoxRead, BoxWrite};
use rand::RngExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;

use super::auth::{new_session_id, valid_server_direction};
use super::session_io::{ServerOut, ServerSink, ServerStream};
use super::{Shared, accept_session};
use crate::mieru::cipher::{Opener, Sealer};
use crate::mieru::frame::{self, DataFrame};
use crate::mieru::meta::{self, META_LEN, Meta, NONCE_LEN, TAG_LEN, invalid, is_low_entropy};
use crate::mieru::packet::NON_HEADER;
use crate::mieru::padding;
use crate::mieru::pattern::Pattern;
use crate::mieru::underlay::{
    BATCH, EVENT_QUEUE, Event, OUT_QUEUE, STREAM_OVERHEAD, WINDOW, write_fragmented,
};
use crate::server::bounded;
use crate::util::lock;

/// `enfein/mieru/v3` `pkg/protocol/underlay_stream.go:846-870` (`drainAfterError`).
const DRAIN_TIMEOUT_MIN: Duration = Duration::from_secs(1);
const DRAIN_TIMEOUT_BASE_MAX: Duration = Duration::from_secs(10);
const DRAIN_TIMEOUT_HOST_SPAN: Duration = Duration::from_secs(50);
const DRAIN_MIN_BUF: usize = 4096;
const DRAIN_BUF_SHIFT_MOD: usize = 4;
const DRAIN_HOST_READ_SPAN: usize = 256;
const DRAIN_RAND_MARGIN: usize = 254;
const DRAIN_SINK_BUF: usize = 4096;

static DRAIN_HOST_SEED: LazyLock<u32> = LazyLock::new(|| rand::rng().random::<u32>() & 0x7fff_ffff);

/// `enfein/mieru/v3` `pkg/rng/rng.go:34-36, 44-46, 136-139`:
/// `Intn(n) = int(float64(mrand.Intn(n+1)) * sqrt(u^3))` with `u in [0.0, 1.0)`.
fn scale_down_range_with(
    min: usize,
    max: usize,
    draw_int: &mut impl FnMut(usize) -> usize,
    draw_unit: &mut impl FnMut() -> f64,
) -> usize {
    if max <= min {
        return min;
    }
    let span = max - min;
    let uniform = draw_int(span + 1);
    let u = draw_unit();
    let scaled = (u * u * u).sqrt();
    min + (uniform as f64 * scaled) as usize
}

pub(super) fn drain_params_with(
    host_seed: u32,
    draw_int: &mut impl FnMut(usize) -> usize,
    draw_unit: &mut impl FnMut() -> f64,
) -> (Duration, usize, usize) {
    let host_fixed = |n: usize| (host_seed as usize) % n;
    let min_ms = usize::try_from(DRAIN_TIMEOUT_MIN.as_millis()).unwrap_or(1_000);
    let max_ms = usize::try_from(DRAIN_TIMEOUT_BASE_MAX.as_millis()).unwrap_or(10_000);
    let host_ms = usize::try_from(DRAIN_TIMEOUT_HOST_SPAN.as_millis()).unwrap_or(50_000);
    let timeout_ms =
        scale_down_range_with(min_ms, max_ms, draw_int, draw_unit) + host_fixed(host_ms);
    let buf_size = DRAIN_MIN_BUF << host_fixed(DRAIN_BUF_SHIFT_MOD); // 4, 8, 16, 32 KiB
    let min_read = scale_down_range_with(0, buf_size - DRAIN_RAND_MARGIN, draw_int, draw_unit)
        + host_fixed(DRAIN_HOST_READ_SPAN);
    (
        Duration::from_millis(timeout_ms as u64),
        buf_size,
        min_read.min(buf_size),
    )
}

fn drain_params() -> (Duration, usize, usize) {
    let mut draw_int = |bound: usize| rand::rng().random_range(0..bound);
    let mut draw_unit = || rand::rng().random::<f64>();
    drain_params_with(*DRAIN_HOST_SEED, &mut draw_int, &mut draw_unit)
}

/// Drains a randomized amount of data with a 1–60 s deadline before closing, matching
/// mieru's `drainAfterError` (`pkg/protocol/underlay_stream.go:844-870`).
pub(super) async fn drain_after_error_with(
    io: &mut BoxRead,
    timeout: Duration,
    buf_size: usize,
    min_read: usize,
    stop: &CancellationToken,
) {
    if min_read == 0 {
        return;
    }
    let _ = tokio::select! {
        () = stop.cancelled() => Ok(()),
        res = tokio::time::timeout(timeout, async {
            let mut sink = [0u8; DRAIN_SINK_BUF];
            let mut total = 0usize;
            while total < min_read {
                let want = (buf_size.saturating_sub(total)).min(sink.len());
                if want == 0 {
                    break;
                }
                let Some(slice) = sink.get_mut(..want) else {
                    break;
                };
                match io.read(slice).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => total += n,
                }
            }
        }) => res,
    };
}

async fn drain_after_error(io: &mut BoxRead, stop: &CancellationToken) {
    let (timeout, buf_size, min_read) = drain_params();
    drain_after_error_with(io, timeout, buf_size, min_read, stop).await;
}

pub(super) struct MieruTcp {
    shared: Arc<Shared>,
}

impl MieruTcp {
    pub(super) fn new(shared: Arc<Shared>) -> Self {
        MieruTcp { shared }
    }
}

impl StreamService for MieruTcp {
    fn serve(self: Arc<Self>, stream: TcpStream, peer: Peer, cx: Arc<InboundCx>) -> ServeFuture {
        Box::pin(async move {
            let (read, write) = stream.into_split();
            let source: BoxRead = Box::new(read);
            let sink: BoxWrite = Box::new(write);
            let stop = cx.tasks.child_token();
            match bounded(authenticate(&self.shared, source, peer.src.ip())).await {
                Some(AuthOutcome::Ok(authed)) => {
                    start_underlay(authed, sink, self.shared.clone(), peer, cx).await;
                }
                Some(AuthOutcome::Drain(mut source)) => {
                    // Hold `sink` open while draining so dropping OwnedWriteHalf does not
                    // send an early FIN before `drain_after_error` finishes.
                    drain_after_error(&mut source, &stop).await;
                    drop(sink);
                }
                None => {}
            }
        })
    }
}

struct Authenticated {
    reader: ServerReader,
    user: Arc<str>,
    key: [u8; 32],
    first_id: u32,
    first_payload: Vec<u8>,
}

enum AuthOutcome {
    Ok(Authenticated),
    Drain(BoxRead),
}

async fn authenticate(
    shared: &Shared,
    mut source: BoxRead,
    peer_ip: IpAddr,
) -> Option<AuthOutcome> {
    let mut header = [0u8; NON_HEADER];
    if read_exact_idle(&mut source, &mut header, None)
        .await
        .is_err()
    {
        return None;
    }
    let Some(hit) = shared.users.discover(
        &header,
        Some(peer_ip),
        shared.user_hint_is_mandatory,
        shared.unix_secs(),
    ) else {
        return Some(AuthOutcome::Drain(source));
    };
    if shared
        .replays
        .stream
        .is_duplicate(&header, None, StdInstant::now())
    {
        return Some(AuthOutcome::Drain(source));
    }
    let Ok(meta) = Meta::decode(&hit.meta_bytes) else {
        return None;
    };
    let first_id = new_session_id(&meta)?;
    let nonce = header.get(..NONCE_LEN)?;
    let Ok(opener) = Opener::started_after_first(&hit.key, nonce) else {
        return Some(AuthOutcome::Drain(source));
    };
    let mut reader = ServerReader { io: source, opener };
    let first_payload = match reader.read_body(meta, None).await {
        Ok(payload) => payload,
        Err(ReadError::Crypto) => return Some(AuthOutcome::Drain(reader.io)),
        Err(ReadError::Io(_) | ReadError::IdleTimeout) => return None,
    };
    shared.users.record_authenticated(peer_ip, hit.user_id);
    Some(AuthOutcome::Ok(Authenticated {
        reader,
        user: hit.user,
        key: hit.key,
        first_id,
        first_payload,
    }))
}

async fn start_underlay(
    authed: Authenticated,
    sink: BoxWrite,
    shared: Arc<Shared>,
    peer: Peer,
    cx: Arc<InboundCx>,
) {
    let (out, queue) = mpsc::channel(OUT_QUEUE);
    let underlay = Arc::new(TcpUnderlay {
        out,
        sessions: Mutex::new(HashMap::new()),
        die: cx.tasks.child_token(),
        born: Instant::now(),
        last_activity_ms: AtomicU64::new(0),
        idle_timeout: shared.tcp_idle_timeout,
    });
    if !open_server_session(
        &underlay,
        authed.first_id,
        authed.first_payload,
        &authed.user,
        peer,
        &cx,
    )
    .await
    {
        return;
    }
    let writer = Writer {
        sealer: Sealer::new(&authed.key, &authed.user, shared.pattern.nonce.clone()),
        user: authed.user.clone(),
        pattern: shared.pattern.clone(),
        seqs: HashMap::new(),
    };
    cx.tasks
        .spawn(write_loop(underlay.clone(), sink, queue, writer));
    cx.tasks.spawn(read_loop(
        underlay,
        authed.reader,
        authed.user,
        peer,
        cx.clone(),
    ));
}

struct TcpSession {
    events: mpsc::Sender<Event>,
    low_entropy: AtomicBool,
}

struct TcpUnderlay {
    out: mpsc::Sender<ServerOut>,
    sessions: Mutex<HashMap<u32, Arc<TcpSession>>>,
    die: CancellationToken,
    born: Instant,
    last_activity_ms: AtomicU64,
    idle_timeout: Option<Duration>,
}

impl TcpUnderlay {
    fn touch(&self) {
        let elapsed = u64::try_from(self.born.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_activity_ms.store(elapsed, Ordering::Relaxed);
    }

    fn idle_deadline(&self) -> Option<Instant> {
        let limit = self.idle_timeout?;
        let last = self.last_activity_ms.load(Ordering::Relaxed);
        Some(self.born + Duration::from_millis(last) + limit)
    }

    fn idle_expired(&self) -> bool {
        self.idle_deadline().is_some_and(|at| Instant::now() >= at)
    }

    fn close(&self) {
        self.die.cancel();
        lock(&self.sessions).clear();
    }

    fn session(&self, id: u32) -> Option<Arc<TcpSession>> {
        lock(&self.sessions).get(&id).cloned()
    }

    fn is_low_entropy(&self, id: u32) -> bool {
        lock(&self.sessions)
            .get(&id)
            .is_some_and(|session| session.low_entropy.load(Ordering::Acquire))
    }
}

impl ServerSink for TcpUnderlay {
    fn sender(&self) -> mpsc::Sender<ServerOut> {
        self.out.clone()
    }

    fn queue_close(&self, id: u32) {
        let _ = self.out.try_send(ServerOut::Close { id });
    }

    fn forget(&self, id: u32) {
        lock(&self.sessions).remove(&id);
    }
}

async fn open_server_session(
    underlay: &Arc<TcpUnderlay>,
    id: u32,
    initial_payload: Vec<u8>,
    user: &Arc<str>,
    peer: Peer,
    cx: &Arc<InboundCx>,
) -> bool {
    let (tx, rx) = mpsc::channel(EVENT_QUEUE);
    {
        let mut sessions = lock(&underlay.sessions);
        if sessions.contains_key(&id) {
            return true;
        }
        sessions.insert(
            id,
            Arc::new(TcpSession {
                events: tx.clone(),
                low_entropy: AtomicBool::new(false),
            }),
        );
    }
    if !initial_payload.is_empty() {
        let _ = tx.try_send(Event::Data(Bytes::from(initial_payload)));
    }
    if underlay.out.send(ServerOut::OpenResp { id }).await.is_err() {
        underlay.forget(id);
        return false;
    }
    let stream = ServerStream::new(id, underlay.clone(), rx, meta::MAX_PDU);
    cx.tasks
        .spawn(accept_session(stream, user.clone(), peer, cx.clone(), true));
    true
}

struct Writer {
    sealer: Sealer,
    user: Arc<str>,
    pattern: Arc<Pattern>,
    seqs: HashMap<u32, u32>,
}

impl Writer {
    fn seq(&mut self, id: u32) -> u32 {
        let slot = self.seqs.entry(id).or_insert(0);
        let seq = *slot;
        *slot = slot.wrapping_add(1);
        seq
    }

    fn session(&mut self, kind: u8, id: u32, out: &mut Vec<u8>) -> io::Result<()> {
        let seq = self.seq(id);
        let padding =
            padding::session_padding(self.pattern.max_end.min(255), STREAM_OVERHEAD, &self.user);
        frame::write_session(&mut self.sealer, kind, id, seq, &[], &padding, out)
    }

    fn send_data(
        &mut self,
        id: u32,
        data: &[u8],
        client_low: bool,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        let low = self.pattern.low_entropy.filter(|_| client_low);
        let size = match low {
            Some(low) => padding::max_fragment(low.mode),
            None => meta::MAX_PDU,
        };
        for part in data.chunks(size.max(1)) {
            let seq = self.seq(id);
            let prefix = padding::middle_padding(self.pattern.max_middle.min(255));
            let suffix = padding::middle_padding(self.pattern.max_end.min(255));
            let frame = DataFrame {
                kind: meta::DATA_S2C,
                id,
                seq,
                unack: 0,
                window: WINDOW,
                fragment: 0,
                prefix: &prefix,
                suffix: &suffix,
                payload: part,
                low,
            };
            frame::write_data(&mut self.sealer, &frame, out)?;
        }
        Ok(())
    }
}

fn is_session_out(out: &ServerOut) -> bool {
    matches!(
        out,
        ServerOut::OpenResp { .. } | ServerOut::Close { .. } | ServerOut::CloseAck { .. }
    )
}

async fn run_writer(
    underlay: &TcpUnderlay,
    sink: &mut BoxWrite,
    queue: &mut mpsc::Receiver<ServerOut>,
    writer: &mut Writer,
) -> io::Result<()> {
    let mut batch = Vec::new();
    loop {
        let first = loop {
            match underlay.idle_deadline() {
                Some(deadline) => tokio::select! {
                    frame = queue.recv() => match frame {
                        Some(frame) => break frame,
                        None => return Ok(()),
                    },
                    () = sleep_until(deadline) => {
                        if underlay.idle_expired() {
                            return Ok(());
                        }
                    }
                },
                None => match queue.recv().await {
                    Some(frame) => break frame,
                    None => return Ok(()),
                },
            }
        };
        let mut frames = vec![first];
        while frames.len() < BATCH {
            match queue.try_recv() {
                Ok(frame) => frames.push(frame),
                Err(_) => break,
            }
        }
        batch.clear();
        for frame in frames {
            let fragmented = is_session_out(&frame) && writer.pattern.fragment.enable;
            let mut alone = Vec::new();
            let target = if fragmented { &mut alone } else { &mut batch };
            match frame {
                ServerOut::OpenResp { id } => writer.session(meta::OPEN_RESPONSE, id, target)?,
                ServerOut::Data { id, data } => {
                    let client_low = underlay.is_low_entropy(id);
                    writer.send_data(id, &data, client_low, target)?;
                }
                ServerOut::Close { id } => {
                    writer.session(meta::CLOSE_REQUEST, id, target)?;
                    writer.seqs.remove(&id);
                }
                ServerOut::CloseAck { id } => {
                    writer.session(meta::CLOSE_RESPONSE, id, target)?;
                    writer.seqs.remove(&id);
                }
            }
            if fragmented {
                if !batch.is_empty() {
                    sink.write_all(&batch).await?;
                    underlay.touch();
                    batch.clear();
                }
                write_fragmented(sink, &alone, writer.pattern.fragment.max_sleep_ms).await?;
                underlay.touch();
            }
        }
        if !batch.is_empty() {
            sink.write_all(&batch).await?;
            underlay.touch();
        }
        sink.flush().await?;
    }
}

async fn write_loop(
    underlay: Arc<TcpUnderlay>,
    mut sink: BoxWrite,
    mut queue: mpsc::Receiver<ServerOut>,
    mut writer: Writer,
) {
    let result = tokio::select! {
        () = underlay.die.cancelled() => Ok(()),
        result = run_writer(&underlay, &mut sink, &mut queue, &mut writer) => result,
    };
    if let Err(err) = result {
        tracing::debug!(%err, "mieru server: tcp write failed");
    }
    underlay.close();
}

struct ServerReader {
    io: BoxRead,
    opener: Opener,
}

struct Segment {
    meta: Meta,
    payload: Vec<u8>,
}

enum ReadError {
    Crypto,
    IdleTimeout,
    Io(io::Error),
}

impl From<io::Error> for ReadError {
    fn from(err: io::Error) -> Self {
        ReadError::Io(err)
    }
}

async fn read_exact_idle(
    io: &mut BoxRead,
    mut dst: &mut [u8],
    underlay: Option<&TcpUnderlay>,
) -> Result<(), ReadError> {
    while !dst.is_empty() {
        let read = match underlay.and_then(TcpUnderlay::idle_deadline) {
            Some(deadline) => tokio::select! {
                res = io.read(dst) => res?,
                () = sleep_until(deadline) => {
                    if underlay.is_some_and(TcpUnderlay::idle_expired) {
                        return Err(ReadError::IdleTimeout);
                    }
                    continue;
                }
            },
            None => io.read(dst).await?,
        };
        if read == 0 {
            return Err(ReadError::Io(io::ErrorKind::UnexpectedEof.into()));
        }
        if let Some(underlay) = underlay {
            underlay.touch();
        }
        let Some(rest) = dst.get_mut(read..) else {
            return Err(ReadError::Io(invalid("short read slice")));
        };
        dst = rest;
    }
    Ok(())
}

impl ServerReader {
    async fn segment(&mut self, underlay: &TcpUnderlay) -> Result<Segment, ReadError> {
        let mut sealed = [0u8; META_LEN + TAG_LEN];
        read_exact_idle(&mut self.io, &mut sealed, Some(underlay)).await?;
        let plain = self.opener.open(&sealed).map_err(|_| ReadError::Crypto)?;
        let meta = Meta::decode(&plain)?;
        let payload = self.read_body(meta, Some(underlay)).await?;
        Ok(Segment { meta, payload })
    }

    async fn read_body(
        &mut self,
        meta: Meta,
        underlay: Option<&TcpUnderlay>,
    ) -> Result<Vec<u8>, ReadError> {
        match meta {
            Meta::Session {
                payload_len,
                suffix_len,
                ..
            } => {
                let payload = self
                    .read_payload(usize::from(payload_len), None, underlay)
                    .await?;
                self.skip(usize::from(suffix_len), underlay).await?;
                Ok(payload)
            }
            Meta::Data {
                kind,
                prefix_len,
                payload_len,
                suffix_len,
                low,
                ..
            } => {
                self.skip(usize::from(prefix_len), underlay).await?;
                let low = is_low_entropy(kind).then_some(low);
                let payload = self
                    .read_payload(usize::from(payload_len), low, underlay)
                    .await?;
                self.skip(usize::from(suffix_len), underlay).await?;
                Ok(payload)
            }
        }
    }

    async fn skip(&mut self, len: usize, underlay: Option<&TcpUnderlay>) -> Result<(), ReadError> {
        if len > 0 {
            let mut pad = vec![0u8; len];
            read_exact_idle(&mut self.io, &mut pad, underlay).await?;
        }
        Ok(())
    }

    async fn read_payload(
        &mut self,
        len: usize,
        low: Option<meta::LowEntropyMeta>,
        underlay: Option<&TcpUnderlay>,
    ) -> Result<Vec<u8>, ReadError> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut wire = vec![0u8; len + TAG_LEN];
        read_exact_idle(&mut self.io, &mut wire, underlay).await?;
        let Some(low) = low else {
            return self.opener.open(&wire).map_err(|_| ReadError::Crypto);
        };
        if padding::encoded_len(usize::from(low.extracted_len), low.mode)? != len {
            return Err(ReadError::Io(invalid("low entropy payload length")));
        }
        let (body, tag) = wire.split_at(len);
        let mut sealed = padding::decode_low(
            body,
            usize::from(low.extracted_len),
            low.mode,
            low.mask,
            low.rotation,
        )?;
        sealed.extend_from_slice(tag);
        self.opener.open(&sealed).map_err(|_| ReadError::Crypto)
    }
}

async fn dispatch(
    underlay: &Arc<TcpUnderlay>,
    segment: Segment,
    user: &Arc<str>,
    peer: Peer,
    cx: &Arc<InboundCx>,
) -> io::Result<()> {
    if !valid_server_direction(&segment.meta) {
        return Err(invalid("unexpected segment direction"));
    }
    match segment.meta {
        Meta::Session { kind, id, .. } => match kind {
            meta::OPEN_REQUEST => {
                if id == 0 {
                    return Err(invalid("reserved session id 0"));
                }
                if !open_server_session(underlay, id, segment.payload, user, peer, cx).await {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
            }
            meta::CLOSE_REQUEST => {
                if let Some(session) = underlay.session(id) {
                    let _ = underlay.out.send(ServerOut::CloseAck { id }).await;
                    let _ = session.events.send(Event::Closed).await;
                    underlay.forget(id);
                }
            }
            meta::CLOSE_RESPONSE => {
                if let Some(session) = underlay.session(id) {
                    let _ = session.events.send(Event::Closed).await;
                    underlay.forget(id);
                }
            }
            _ => return Err(invalid("unexpected session segment")),
        },
        Meta::Data { kind, id, .. } => match kind {
            meta::DATA_C2S | meta::DATA_C2S_LOW => {
                if let Some(session) = underlay.session(id) {
                    if kind == meta::DATA_C2S_LOW {
                        session.low_entropy.store(true, Ordering::Release);
                    }
                    if !segment.payload.is_empty()
                        && session
                            .events
                            .send(Event::Data(Bytes::from(segment.payload)))
                            .await
                            .is_err()
                    {
                        underlay.forget(id);
                    }
                } else if underlay.out.send(ServerOut::Close { id }).await.is_err() {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
            }
            meta::ACK_C2S => {}
            _ => return Err(invalid("unexpected data segment")),
        },
    }
    Ok(())
}

async fn read_loop(
    underlay: Arc<TcpUnderlay>,
    mut reader: ServerReader,
    user: Arc<str>,
    peer: Peer,
    cx: Arc<InboundCx>,
) {
    let result: Result<(), ReadError> = async {
        loop {
            let segment = tokio::select! {
                () = underlay.die.cancelled() => return Ok(()),
                segment = reader.segment(&underlay) => match segment {
                    Ok(segment) => segment,
                    Err(ReadError::IdleTimeout) => return Ok(()),
                    Err(err) => return Err(err),
                },
            };
            tokio::select! {
                () = underlay.die.cancelled() => return Ok(()),
                done = dispatch(&underlay, segment, &user, peer, &cx) => done?,
            }
        }
    }
    .await;
    match result {
        Ok(()) => {}
        Err(ReadError::Crypto) => {
            tracing::debug!("mieru server: tcp AEAD decryption failed; draining");
            if !underlay.die.is_cancelled() {
                drain_after_error(&mut reader.io, &underlay.die).await;
            }
        }
        Err(ReadError::Io(err)) => {
            tracing::debug!(%err, "mieru server: tcp read failed");
        }
        Err(ReadError::IdleTimeout) => {}
    }
    underlay.close();
}
