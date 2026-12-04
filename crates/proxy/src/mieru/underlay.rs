use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use concord_common::{BoxRead, BoxStream, BoxWrite, Tasks};
use rand::RngExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_util::sync::{CancellationToken, PollSender};

use super::cipher::{Opener, Sealer};
use super::frame::{self, DataFrame};
use super::meta::{self, META_LEN, Meta, NONCE_LEN, TAG_LEN, invalid};
use super::padding;
use super::pattern::{LowEntropy, Pattern};
use super::sessions::{CloseBy, CloseFrame, Farewell, Outbox, SendGate, Sessions};
use crate::util::lock;

pub(crate) const OUT_QUEUE: usize = 32;
pub(crate) const EVENT_QUEUE: usize = 256;
const BATCH: usize = 16;
const STREAM_OVERHEAD: usize = META_LEN + TAG_LEN * 2;
const WINDOW: u16 = 4096;
const TICK: Duration = Duration::from_secs(5);
const IDLE_BASE: Duration = Duration::from_secs(120);

pub(super) trait Wire: Send + Sync + SendGate<Out> {
    fn open_session(&self, id: u32) -> io::Result<mpsc::Receiver<Event>>;
    fn sender(&self, id: u32) -> mpsc::Sender<Out>;
    fn close_session(&self, _id: u32, farewell: Farewell) -> CloseBy {
        CloseBy::for_packet(farewell)
    }
    /// The stream is gone.
    fn release(&self, id: u32, farewell: Farewell);
    fn is_closed(&self) -> bool;
    fn close(&self);
    fn usable(&self) -> bool;
}

impl SendGate<Out> for Underlay {
    fn submit(&self, id: u32, sink: &mut PollSender<Out>, frame: Option<Out>) -> io::Result<()> {
        self.sessions.submit(id, sink, frame)
    }
}

impl Wire for Underlay {
    fn open_session(&self, id: u32) -> io::Result<mpsc::Receiver<Event>> {
        Underlay::open_session(self, id)
    }

    fn sender(&self, _id: u32) -> mpsc::Sender<Out> {
        Underlay::sender(self)
    }

    fn close_session(&self, id: u32, farewell: Farewell) -> CloseBy {
        CloseBy::Handled(self.sessions.close(id, farewell))
    }

    fn release(&self, id: u32, farewell: Farewell) {
        self.sessions.release(id, farewell);
        *lock(&self.last_used) = Instant::now();
    }

    fn is_closed(&self) -> bool {
        Underlay::is_closed(self)
    }

    fn close(&self) {
        Underlay::close(self);
    }

    fn usable(&self) -> bool {
        Underlay::usable(self)
    }
}

pub(super) enum Out {
    First { id: u32, data: Vec<u8> },
    Data { id: u32, data: Vec<u8> },
    Close { id: u32 },
    CloseAck { id: u32 },
}

pub(crate) enum Event {
    Data(Bytes),
    Closed,
}

pub(super) struct Underlay {
    out: mpsc::Sender<Out>,
    sessions: Arc<Sessions<mpsc::Sender<Event>>>,
    die: CancellationToken,
    last_used: Mutex<Instant>,
    idle_limit: Duration,
    volume_limit: u64,
    bytes: AtomicU64,
}

/// The sending half of a TCP underlay, which both ends batch and fragment alike.
pub(crate) struct FrameWriter {
    sealer: Sealer,
    user: String,
    pattern: Arc<Pattern>,
    seqs: HashMap<u32, u32>,
    batch: Vec<u8>,
}

impl FrameWriter {
    pub(crate) fn new(key: &[u8; 32], user: &str, pattern: Arc<Pattern>) -> Self {
        FrameWriter {
            sealer: Sealer::new(key, user, pattern.nonce.clone()),
            user: user.to_string(),
            pattern,
            seqs: HashMap::new(),
            batch: Vec::new(),
        }
    }

    pub(crate) fn low_entropy(&self) -> Option<LowEntropy> {
        self.pattern.low_entropy
    }

    fn seq(&mut self, id: u32) -> u32 {
        let slot = self.seqs.entry(id).or_insert(0);
        let seq = *slot;
        *slot = slot.wrapping_add(1);
        seq
    }

    /// Returns where the segment starts in the batch when the pattern splits it.
    pub(crate) fn session(
        &mut self,
        kind: u8,
        id: u32,
        payload: &[u8],
    ) -> io::Result<Option<usize>> {
        let seq = self.seq(id);
        let padding = padding::session_padding(
            self.pattern.max_end.min(255),
            STREAM_OVERHEAD + payload.len(),
            &self.user,
        );
        let start = self.batch.len();
        frame::write_session(
            &mut self.sealer,
            kind,
            id,
            seq,
            payload,
            &padding,
            &mut self.batch,
        )?;
        Ok(self.pattern.fragment.enable.then_some(start))
    }

    /// The session's closing frame, after which its sequence numbers are forgotten.
    pub(crate) fn close(&mut self, kind: u8, id: u32) -> io::Result<Option<usize>> {
        let alone = self.session(kind, id, &[])?;
        self.seqs.remove(&id);
        Ok(alone)
    }

    pub(crate) fn send_data(
        &mut self,
        kind: u8,
        id: u32,
        data: &[u8],
        low: Option<LowEntropy>,
    ) -> io::Result<()> {
        let size = padding::fragment_size(low);
        for part in data.chunks(size.max(1)) {
            let seq = self.seq(id);
            let prefix = padding::middle_padding(self.pattern.max_middle.min(255));
            let suffix = padding::middle_padding(self.pattern.max_end.min(255));
            let frame = DataFrame {
                kind,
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
            frame::write_data(&mut self.sealer, &frame, &mut self.batch)?;
        }
        Ok(())
    }

    /// The data the opening segment does not carry follows it.
    fn open(&mut self, id: u32, data: Vec<u8>) -> io::Result<Encoded<Out>> {
        if !meta::separate_open(self.pattern.low_entropy.is_some(), data.len()) {
            let alone = self.session(meta::OPEN_REQUEST, id, &data)?;
            return Ok(Encoded { alone, then: None });
        }
        Ok(Encoded {
            alone: self.session(meta::OPEN_REQUEST, id, &[])?,
            then: (!data.is_empty()).then_some(Out::Data { id, data }),
        })
    }

    /// Writes `first` and what else is queued, up to [`BATCH`] frames, then flushes. Under a
    /// fragmenting pattern each session segment goes out on its own, split, before the next
    /// frame is stamped and sealed (`pkg/protocol/underlay_stream.go` `writeOneSegment`).
    /// `wrote` hears the length of each run of bytes written.
    pub(crate) async fn write_batch<F, V>(
        &mut self,
        sink: &mut BoxWrite,
        queue: &mut Outbox<F, V>,
        first: F,
        mut encode: impl FnMut(&mut Self, F) -> io::Result<Encoded<F>>,
        wrote: impl Fn(usize),
    ) -> io::Result<()> {
        self.batch.clear();
        let mut next = Some(first);
        let mut taken = 1;
        while let Some(frame) = next {
            let Encoded { alone, then } = encode(self, frame)?;
            if let Some(start) = alone {
                let (before, alone) = self.batch.split_at(start);
                if !before.is_empty() {
                    sink.write_all(before).await?;
                    wrote(before.len());
                }
                write_fragmented(sink, alone, self.pattern.fragment.max_sleep_ms).await?;
                wrote(alone.len());
                self.batch.clear();
            }
            next = then.or_else(|| {
                let queued = (taken < BATCH).then(|| queue.try_next()).flatten();
                taken += 1;
                queued
            });
        }
        if !self.batch.is_empty() {
            sink.write_all(&self.batch).await?;
            wrote(self.batch.len());
        }
        sink.flush().await?;
        queue.flushed();
        Ok(())
    }
}

/// What encoding one frame leaves for the writer.
pub(crate) struct Encoded<F> {
    /// Where the batch's last segment starts, when it is to be written on its own, split.
    alone: Option<usize>,
    /// A frame that must follow this one.
    then: Option<F>,
}

impl<F> Encoded<F> {
    pub(crate) fn alone(alone: Option<usize>) -> Self {
        Encoded { alone, then: None }
    }
}

pub(crate) fn broken<T>(_: T) -> io::Error {
    io::ErrorKind::BrokenPipe.into()
}

async fn write_fragmented(sink: &mut BoxWrite, data: &[u8], max_sleep_ms: u32) -> io::Result<()> {
    let total = data.len();
    let min = total.isqrt() + 1;
    let max = min.max(total / 2);
    let mut rest = data;
    while !rest.is_empty() {
        let size = rand::rng().random_range(min..=max).min(rest.len());
        let (head, tail) = rest.split_at(size);
        sink.write_all(head).await?;
        if max_sleep_ms > 0 {
            let pause = rand::rng().random_range(0..=max_sleep_ms);
            tokio::time::sleep(Duration::from_millis(u64::from(pause))).await;
        }
        rest = tail;
    }
    Ok(())
}

impl Underlay {
    pub(super) fn start(
        conn: BoxStream,
        key: &[u8; 32],
        user: &str,
        pattern: Arc<Pattern>,
        factor: usize,
        tasks: &Tasks,
    ) -> Arc<Underlay> {
        let (out, queue) = mpsc::channel(OUT_QUEUE);
        let sessions = Sessions::new();
        let queue = Outbox::new(queue, Arc::clone(&sessions), |id, frame| match frame {
            CloseFrame::Request => Out::Close { id },
            CloseFrame::Response => Out::CloseAck { id },
        });
        let underlay = Arc::new(Underlay {
            out,
            sessions,
            die: tasks.child_token(),
            last_used: Mutex::new(Instant::now()),
            idle_limit: IDLE_BASE + Duration::from_secs(rand::rng().random_range(0..61)),
            volume_limit: (512u64 << 20) << factor.min(8),
            bytes: AtomicU64::new(0),
        });
        let (source, sink) = conn.into_split();
        let writer = FrameWriter::new(key, user, pattern);
        tasks.spawn(write_loop(underlay.clone(), sink, queue, writer));
        tasks.spawn(read_loop(underlay.clone(), source, *key));
        underlay
    }

    pub(super) fn sender(&self) -> mpsc::Sender<Out> {
        self.out.clone()
    }

    pub(super) fn is_closed(&self) -> bool {
        self.die.is_cancelled()
    }

    pub(super) fn close(&self) {
        self.die.cancel();
        self.sessions.end();
    }

    pub(super) fn usable(&self) -> bool {
        if self.is_closed() || self.bytes.load(Ordering::Relaxed) > self.volume_limit {
            return false;
        }
        let idle = lock(&self.last_used).elapsed();
        idle <= self.idle_limit || !self.sessions.none_live()
    }

    pub(super) fn open_session(&self, id: u32) -> io::Result<mpsc::Receiver<Event>> {
        let (tx, rx) = mpsc::channel(EVENT_QUEUE);
        self.sessions.insert(id, tx)?;
        *lock(&self.last_used) = Instant::now();
        Ok(rx)
    }

    pub(super) fn sender_of(&self, id: u32) -> Option<mpsc::Sender<Event>> {
        self.sessions.get(id)
    }

    fn idle_expired(&self) -> bool {
        let idle = lock(&self.last_used).elapsed();
        idle > self.idle_limit * 2 && self.sessions.none_live()
    }
}

async fn run_writer(
    underlay: &Underlay,
    sink: &mut BoxWrite,
    queue: &mut Outbox<Out, mpsc::Sender<Event>>,
    writer: &mut FrameWriter,
) -> io::Result<()> {
    while let Some(first) = queue.next().await {
        writer
            .write_batch(sink, queue, first, encode_out, |len| {
                underlay.bytes.fetch_add(len as u64, Ordering::Relaxed);
            })
            .await?;
    }
    Ok(())
}

fn encode_out(writer: &mut FrameWriter, frame: Out) -> io::Result<Encoded<Out>> {
    let alone = match frame {
        Out::First { id, data } => return writer.open(id, data),
        Out::Data { id, data } => {
            let low = writer.low_entropy();
            writer.send_data(meta::DATA_C2S, id, &data, low)?;
            None
        }
        Out::Close { id } => writer.close(meta::CLOSE_REQUEST, id)?,
        Out::CloseAck { id } => writer.close(meta::CLOSE_RESPONSE, id)?,
    };
    Ok(Encoded::alone(alone))
}

async fn write_loop(
    underlay: Arc<Underlay>,
    mut sink: BoxWrite,
    mut queue: Outbox<Out, mpsc::Sender<Event>>,
    mut writer: FrameWriter,
) {
    let result = tokio::select! {
        _ = underlay.die.cancelled() => Ok(()),
        result = run_writer(&underlay, &mut sink, &mut queue, &mut writer) => result,
    };
    if let Err(err) = result {
        tracing::debug!(%err, "mieru: write failed");
    }
    underlay.close();
}

pub(super) struct Reader {
    io: BoxRead,
    buf: BytesMut,
    opener: Opener,
}

pub(super) struct Segment {
    pub(super) meta: Meta,
    pub(super) payload: Vec<u8>,
}

impl Reader {
    pub(super) fn new(io: BoxRead, key: &[u8; 32]) -> Reader {
        Reader {
            io,
            buf: BytesMut::with_capacity(8 * 1024),
            opener: Opener::new(key),
        }
    }

    async fn fill(&mut self, len: usize) -> io::Result<()> {
        while self.buf.len() < len {
            self.buf.reserve(len - self.buf.len());
            if self.io.read_buf(&mut self.buf).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        Ok(())
    }

    fn take(&mut self, len: usize) -> BytesMut {
        self.buf.split_to(len)
    }

    pub(super) async fn segment(&mut self) -> io::Result<Segment> {
        if !self.opener.started() {
            self.fill(NONCE_LEN + META_LEN + TAG_LEN).await?;
            let nonce = self.take(NONCE_LEN);
            self.opener.start(&nonce)?;
        }
        self.fill(META_LEN + TAG_LEN).await?;
        let sealed = self.take(META_LEN + TAG_LEN);
        let meta = Meta::decode(&self.opener.open(&sealed)?)?;
        let payload = match meta {
            Meta::Session {
                payload_len,
                suffix_len,
                ..
            } => {
                let payload = self.payload(usize::from(payload_len), None).await?;
                self.skip(usize::from(suffix_len)).await?;
                payload
            }
            Meta::Data {
                kind,
                prefix_len,
                payload_len,
                suffix_len,
                low,
                ..
            } => {
                self.skip(usize::from(prefix_len)).await?;
                let payload = if meta::is_low_entropy(kind) {
                    self.payload(usize::from(payload_len), Some(low)).await?
                } else {
                    self.payload(usize::from(payload_len), None).await?
                };
                self.skip(usize::from(suffix_len)).await?;
                payload
            }
        };
        Ok(Segment { meta, payload })
    }

    async fn skip(&mut self, len: usize) -> io::Result<()> {
        if len > 0 {
            self.fill(len).await?;
            self.take(len);
        }
        Ok(())
    }

    async fn payload(
        &mut self,
        len: usize,
        low: Option<meta::LowEntropyMeta>,
    ) -> io::Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        self.fill(len + TAG_LEN).await?;
        let wire = self.take(len + TAG_LEN);
        let Some(low) = low else {
            return self.opener.open(&wire);
        };
        let sealed = padding::restore_sealed(&wire, low)?;
        self.opener.open(&sealed)
    }
}

async fn dispatch(underlay: &Arc<Underlay>, segment: Segment) -> io::Result<()> {
    let deliver = |target: Option<mpsc::Sender<Event>>, event: Event| async move {
        if let Some(tx) = target {
            let _ = tx.send(event).await;
        }
    };
    match segment.meta {
        Meta::Session { kind, id, .. } => match CloseFrame::decode(kind) {
            None if kind == meta::OPEN_RESPONSE => {
                if !segment.payload.is_empty() {
                    deliver(
                        underlay.sender_of(id),
                        Event::Data(Bytes::from(segment.payload)),
                    )
                    .await;
                }
            }
            Some(frame) => {
                deliver(underlay.sessions.peer_close(id, frame), Event::Closed).await;
            }
            None => return Err(invalid("unexpected session segment")),
        },
        Meta::Data { kind, id, .. } => match kind {
            meta::DATA_S2C | meta::DATA_S2C_LOW => {
                if segment.payload.is_empty() {
                    return Ok(());
                }
                if let Some(tx) = underlay.sender_of(id) {
                    let _ = tx.send(Event::Data(Bytes::from(segment.payload))).await;
                } else {
                    let _ = underlay.out.send(Out::Close { id }).await;
                }
            }
            meta::ACK_S2C => {}
            _ => return Err(invalid("unexpected data segment")),
        },
    }
    Ok(())
}

async fn read_loop(underlay: Arc<Underlay>, source: BoxRead, key: [u8; 32]) {
    let mut reader = Reader::new(source, &key);
    let result: io::Result<()> = async {
        let mut tick = tokio::time::interval(TICK);
        loop {
            if reader.buf.is_empty() {
                tokio::select! {
                    _ = underlay.die.cancelled() => return Ok(()),
                    _ = tick.tick() => {
                        if underlay.idle_expired() {
                            return Ok(());
                        }
                        continue;
                    }
                    read = reader.io.read_buf(&mut reader.buf) => {
                        if read? == 0 {
                            return Err(io::ErrorKind::UnexpectedEof.into());
                        }
                    }
                }
            }
            let segment = tokio::select! {
                _ = underlay.die.cancelled() => return Ok(()),
                segment = reader.segment() => segment?,
            };
            underlay
                .bytes
                .fetch_add((segment.payload.len() + META_LEN) as u64, Ordering::Relaxed);
            tokio::select! {
                _ = underlay.die.cancelled() => return Ok(()),
                done = dispatch(&underlay, segment) => done?,
            }
        }
    }
    .await;
    if let Err(err) = result {
        tracing::debug!(%err, "mieru: read failed");
    }
    underlay.close();
}

#[cfg(test)]
mod writer_tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

    use std::sync::atomic::AtomicUsize;

    use tokio_util::task::TaskTracker;

    use super::*;

    /// One entry per write, and `None` where a frame was encoded.
    type Log = Arc<Mutex<Vec<Option<Vec<u8>>>>>;

    struct Writes(Log);

    impl AsyncWrite for Writes {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            lock(&self.0).push(Some(data.to_vec()));
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    async fn written(pattern: Pattern, frames: Vec<Out>) -> Vec<Option<Vec<u8>>> {
        let mut writer = FrameWriter::new(&[7; 32], "alice", Arc::new(pattern));
        let log = Log::default();
        let mut sink: BoxWrite = Box::new(Writes(log.clone()));
        let (tx, rx) = mpsc::channel(8);
        let mut frames = frames.into_iter();
        let first = frames.next().unwrap();
        for frame in frames {
            tx.try_send(frame).ok().unwrap();
        }
        let sessions = Sessions::<()>::new();
        let mut queue = Outbox::new(rx, sessions, |id, _| Out::Close { id });
        let encode = |writer: &mut FrameWriter, frame| {
            lock(&log).push(None);
            encode_out(writer, frame)
        };
        writer
            .write_batch(&mut sink, &mut queue, first, encode, |_| {})
            .await
            .unwrap();
        std::mem::take(&mut *lock(&log))
    }

    /// Hands a reader one byte at a time, so what it has taken is what it has parsed.
    struct ByteByByte(std::io::Cursor<Vec<u8>>, Arc<AtomicUsize>);

    impl AsyncRead for ByteByByte {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let at = self.0.position() as usize;
            if let Some(byte) = self.0.get_ref().get(at).copied() {
                buf.put_slice(&[byte]);
                self.0.set_position(at as u64 + 1);
                self.1.fetch_add(1, Ordering::Relaxed);
            }
            Poll::Ready(Ok(()))
        }
    }

    /// The segments a peer reads from `bytes`, each with where it ends.
    async fn segments(bytes: Vec<u8>) -> Vec<(u8, Vec<u8>, usize)> {
        let total = bytes.len();
        let taken = Arc::new(AtomicUsize::new(0));
        let source = ByteByByte(std::io::Cursor::new(bytes), taken.clone());
        let mut reader = Reader::new(Box::new(source), &[7; 32]);
        let mut read = Vec::new();
        while let Ok(segment) = reader.segment().await {
            let (Meta::Session { kind, .. } | Meta::Data { kind, .. }) = segment.meta;
            read.push((kind, segment.payload, taken.load(Ordering::Relaxed)));
        }
        assert_eq!(
            read.last().map(|(.., end)| *end),
            Some(total),
            "a segment was cut short"
        );
        read
    }

    fn pattern(fragment: bool, low_entropy: bool) -> Pattern {
        let mut pattern = Pattern::parse("").unwrap();
        pattern.fragment.enable = fragment;
        pattern.fragment.max_sleep_ms = 0;
        pattern.low_entropy = low_entropy.then_some(LowEntropy {
            mode: 1,
            rotation: 0,
        });
        pattern
    }

    #[tokio::test]
    async fn a_first_writes_open_segment_alone_is_fragmented() {
        let large = 4 * meta::MAX_OPEN_PAYLOAD;
        let cases = [
            (false, 5, None),
            (false, large, Some(meta::DATA_C2S)),
            (true, 5, Some(meta::DATA_C2S_LOW)),
        ];
        for fragment in [false, true] {
            for (low_entropy, len, follows) in cases {
                let data = vec![1; len];
                let first = Out::First {
                    id: 1,
                    data: data.clone(),
                };
                let log = written(pattern(fragment, low_entropy), vec![first]).await;
                let writes: Vec<Vec<u8>> = log.into_iter().flatten().collect();
                let all = segments(writes.concat()).await;
                let case = format!("fragment {fragment}, low entropy {low_entropy}, {len} bytes");
                let got: Vec<_> = all.iter().map(|(kind, part, _)| (*kind, part)).collect();
                let Some(follows) = follows else {
                    assert_eq!(got, [(meta::OPEN_REQUEST, &data)], "{case}");
                    assert_eq!(writes.len() > 1, fragment, "{case}");
                    continue;
                };
                assert_eq!(
                    got,
                    [(meta::OPEN_REQUEST, &Vec::new()), (follows, &data)],
                    "{case}"
                );
                if !fragment {
                    assert_eq!(writes.len(), 1, "{case}");
                    continue;
                }
                let (_, split) = writes.split_last().unwrap();
                assert!(split.len() > 1, "{case}");
                assert_eq!(split.concat().len(), all[0].2, "{case}");
            }
        }
    }

    #[tokio::test]
    async fn a_split_segment_is_written_before_the_next_frame_is_encoded() {
        let frames = vec![Out::Close { id: 1 }, Out::Close { id: 2 }];
        let log = written(pattern(true, false), frames).await;
        let second = log.iter().rposition(Option::is_none).unwrap();
        assert!(
            second > 1 && log[1..second].iter().all(Option::is_some),
            "{second}"
        );
        assert!(log.len() > second + 1);
    }

    /// What an underlay wrote, behind a flush that completes only once let through.
    #[derive(Default)]
    struct Held {
        wire: Vec<u8>,
        flushes: bool,
        flush: Option<std::task::Waker>,
    }

    struct HeldFlush(Arc<Mutex<Held>>);

    impl AsyncRead for HeldFlush {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for HeldFlush {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            lock(&self.0).wire.extend_from_slice(data);
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut held = lock(&self.0);
            if held.flushes {
                return Poll::Ready(Ok(()));
            }
            held.flush = Some(cx.waker().clone());
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl concord_common::Stream for HeldFlush {}

    async fn close_written(held: &Mutex<Held>) {
        loop {
            let wire = lock(held).wire.clone();
            let mut peer = Reader::new(Box::new(std::io::Cursor::new(wire)), &[7; 32]);
            while let Ok(segment) = peer.segment().await {
                if matches!(segment.meta, Meta::Session { kind, .. } if kind == meta::CLOSE_REQUEST)
                {
                    return;
                }
            }
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn an_id_stays_taken_until_its_close_is_flushed() {
        for shutdown in [true, false] {
            let tasks = crate::testing::test_tasks();
            let held = Arc::new(Mutex::new(Held::default()));
            let conn = Box::new(HeldFlush(held.clone()));
            let pattern = Arc::new(pattern(false, false));
            let underlay = Underlay::start(conn, &[7; 32], "alice", pattern, 1, &tasks);
            let events = underlay.open_session(1).unwrap();
            let wire: Arc<dyn Wire> = underlay.clone();
            let mut stream =
                crate::mieru::stream::MieruStream::new(1, wire, false, events, 1024, vec![0; 8]);
            stream.write_all(&[0; 64]).await.unwrap();
            if shutdown {
                stream.shutdown().await.unwrap();
            }
            drop(stream);
            tokio::time::timeout(Duration::from_secs(5), close_written(&held))
                .await
                .expect("the close is written");
            let taken = underlay.open_session(1).unwrap_err();
            assert_eq!(taken.kind(), io::ErrorKind::AlreadyExists, "{shutdown}");
            underlay.open_session(2).unwrap();

            let flush = {
                let mut held = lock(&held);
                held.flushes = true;
                held.flush.take()
            };
            flush.expect("the writer is flushing").wake();
            tokio::time::timeout(Duration::from_secs(5), async {
                while underlay.open_session(1).is_err() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the flushed close frees the id");
        }
    }

    #[tokio::test]
    async fn a_session_that_sent_nothing_frees_its_id_at_once() {
        let tasks = crate::testing::test_tasks();
        let (conn, _peer) = tokio::io::duplex(64);
        let pattern = Arc::new(pattern(false, false));
        let underlay = Underlay::start(Box::new(conn), &[7; 32], "alice", pattern, 1, &tasks);
        let events = underlay.open_session(1).unwrap();
        let wire: Arc<dyn Wire> = underlay.clone();
        drop(crate::mieru::stream::MieruStream::new(
            1,
            wire,
            false,
            events,
            1024,
            Vec::new(),
        ));
        underlay.open_session(1).unwrap();
    }

    #[tokio::test]
    async fn a_writer_cancelled_before_its_first_poll_ends_the_sessions() {
        let stop = CancellationToken::new();
        let tasks = Tasks::current(TaskTracker::new(), stop.clone());
        let (conn, _peer) = tokio::io::duplex(64);
        let pattern = Arc::new(pattern(false, false));
        let underlay = Underlay::start(Box::new(conn), &[7; 32], "alice", pattern, 1, &tasks);
        let _events = underlay.open_session(1).unwrap();
        stop.cancel();
        underlay.sender().closed().await;
        assert_eq!(
            underlay.open_session(2).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[tokio::test]
    async fn dropping_the_read_half_does_not_seal_writes() {
        let tasks = crate::testing::test_tasks();
        let (conn, _peer) = tokio::io::duplex(64);
        let pattern = Arc::new(pattern(false, false));
        let underlay = Underlay::start(Box::new(conn), &[7; 32], "alice", pattern, 1, &tasks);
        let events = underlay.open_session(1).unwrap();
        let wire: Arc<dyn Wire> = underlay.clone();
        let stream = crate::mieru::stream::MieruStream::new(1, wire, false, events, 1024, vec![]);
        let (read, mut write) = concord_common::Stream::into_split(Box::new(stream));
        write.write_all(b"before").await.unwrap();
        drop(read);
        dispatch(
            &underlay,
            Segment {
                meta: Meta::Data {
                    kind: meta::DATA_S2C,
                    id: 1,
                    seq: 0,
                    unack: 0,
                    window: WINDOW,
                    fragment: 0,
                    prefix_len: 0,
                    payload_len: 1,
                    suffix_len: 0,
                    low: Default::default(),
                },
                payload: vec![0],
            },
        )
        .await
        .unwrap();
        write.write_all(b"after").await.unwrap();
    }

    #[tokio::test]
    async fn peer_close_ack_seals_writes_and_retires_the_sequence() {
        let sessions = Sessions::new();
        sessions.insert(1, ()).unwrap();
        let (tx, rx) = mpsc::channel(1);
        let mut queue = Outbox::new(rx, sessions.clone(), |id, frame| match frame {
            CloseFrame::Request => Out::Close { id },
            CloseFrame::Response => Out::CloseAck { id },
        });
        let mut writer = FrameWriter::new(&[7; 32], "alice", Arc::new(pattern(false, false)));
        let mut sink: BoxWrite = Box::new(tokio::io::sink());
        encode_out(
            &mut writer,
            Out::First {
                id: 1,
                data: vec![],
            },
        )
        .unwrap();
        assert!(writer.seqs.contains_key(&1));

        assert_eq!(sessions.peer_close(1, CloseFrame::Request), Some(()));
        let ack = queue.try_next().unwrap();
        assert!(matches!(ack, Out::CloseAck { id: 1 }));
        writer
            .write_batch(&mut sink, &mut queue, ack, encode_out, |_| {})
            .await
            .unwrap();
        assert_eq!(
            sessions.insert(1, ()).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );

        let mut sender = PollSender::new(tx);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let write = super::super::sessions::poll_send(
            &*sessions,
            1,
            &mut sender,
            &mut cx,
            Some(|| Out::Data {
                id: 1,
                data: vec![1],
            }),
        );
        while let Some(frame) = queue.try_next() {
            encode_out(&mut writer, frame).unwrap();
        }
        assert!(!writer.seqs.contains_key(&1));
        assert!(matches!(write, Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::BrokenPipe));
        sessions.release(1, Farewell::Silent);
        sessions.insert(1, ()).unwrap();
    }

    #[tokio::test]
    async fn a_dropped_session_holds_its_id_through_both_close_frames() {
        let sessions = Sessions::new();
        sessions.insert(1, ()).unwrap();
        let (_tx, rx) = mpsc::channel(1);
        let mut queue = Outbox::new(rx, sessions.clone(), |id, frame| (id, frame));
        sessions.release(1, Farewell::Close);
        assert_eq!(sessions.peer_close(1, CloseFrame::Request), Some(()));
        assert!(matches!(queue.try_next(), Some((1, CloseFrame::Request))));
        queue.flushed();
        assert_eq!(
            sessions.insert(1, ()).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert!(matches!(queue.try_next(), Some((1, CloseFrame::Response))));
        queue.flushed();
        sessions.insert(1, ()).unwrap();
    }

    #[tokio::test]
    async fn a_marked_close_follows_what_was_queued_before_it() {
        let (tx, rx) = mpsc::channel(2);
        let sessions = Sessions::new();
        let mut outbox = Outbox::new(rx, sessions.clone(), |id, _| id);
        let close = |id| {
            sessions.insert(id, ()).unwrap();
            sessions.close(id, Farewell::Close).unwrap();
        };
        tx.try_send(1).unwrap();
        tx.try_send(2).unwrap();
        close(10);
        assert_eq!(outbox.try_next(), Some(1));
        tx.try_send(3).unwrap();
        for expected in [2, 10, 3] {
            assert_eq!(outbox.try_next(), Some(expected));
        }
        close(11);
        drop(tx);
        assert_eq!(outbox.next().await, Some(11));
        assert_eq!(outbox.next().await, None);
    }
}
