use std::io::{self, BufRead, Read};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use concord_platform::HomeDir;
use http::HeaderMap;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};

use crate::body_pool::{BodyLease, reserve_charged};
use crate::rewrite::Framing;
pub(crate) use crate::rewrite::{BoundedText, Charge};
use crate::rules::LOCAL_PIECE;

pub(crate) type Body = UnsyncBoxBody<Bytes, io::Error>;

/// The file at `path` opened through `home` (handle-relative when elevated) and streamed in
/// [LOCAL_PIECE] pieces, together with its length.
pub(crate) async fn file_body(
    home: Arc<HomeDir>,
    path: PathBuf,
    tasks: &concord_common::Tasks,
) -> io::Result<(Body, u64)> {
    use futures_util::TryStreamExt;

    let std_file = tasks
        .spawn_blocking(move || home.open_read(&path))
        .await
        .map_err(io::Error::other)??;
    let file = tokio::fs::File::from_std(std_file);
    let meta = file.metadata().await?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "not a regular file",
        ));
    }
    let len = meta.len();
    let pieces = tokio_util::io::ReaderStream::with_capacity(file, LOCAL_PIECE).map_ok(Frame::data);
    Ok((http_body_util::StreamBody::new(pieces).boxed_unsync(), len))
}

pub(crate) fn empty() -> Body {
    full(Bytes::new())
}

pub(crate) fn full(data: impl Into<Bytes>) -> Body {
    Full::new(data.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

/// Streams the already-collected wire bytes followed by any trailers
/// (chunked when `trailers.is_some()` or `length.is_none()`, fixed-length otherwise).
fn raw_frames(data: Bytes, trailers: Option<HeaderMap>, length: Option<u64>) -> Body {
    RawFrames {
        data,
        trailers,
        length,
    }
    .boxed_unsync()
}

struct RawFrames {
    data: Bytes,
    trailers: Option<HeaderMap>,
    length: Option<u64>,
}

impl HttpBody for RawFrames {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let data = std::mem::take(&mut self.data);
        if !data.is_empty() {
            if let Some(left) = &mut self.length {
                *left = left.saturating_sub(data.len() as u64);
            }
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        Poll::Ready(
            self.trailers
                .take()
                .map(|trailers| Ok(Frame::trailers(trailers))),
        )
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_empty() && self.trailers.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        match self.length {
            Some(len) if self.trailers.is_none() => SizeHint::with_exact(len),
            _ => SizeHint::default(),
        }
    }
}

pub(crate) fn from_incoming(body: Incoming) -> Body {
    body.map_err(io::Error::other).boxed_unsync()
}

#[derive(Default)]
struct FedInput {
    /// The input being decoded, held for the length of one [`Decoder::decode`].
    chunk: Bytes,
    eof: bool,
}

impl FedInput {
    fn push(&mut self, chunk: Bytes) {
        self.chunk = chunk;
    }
}

impl Read for FedInput {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let src = self.fill_buf()?;
        if src.is_empty() {
            return Ok(0);
        }
        let n = src.len().min(out.len());
        if let (Some(dst), Some(slice)) = (out.get_mut(..n), src.get(..n)) {
            dst.copy_from_slice(slice);
        }
        self.consume(n);
        Ok(n)
    }
}

impl BufRead for FedInput {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if !self.chunk.is_empty() || self.eof {
            Ok(&self.chunk)
        } else {
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        }
    }

    fn consume(&mut self, amt: usize) {
        self.chunk.advance(amt.min(self.chunk.len()));
    }
}

/// How a body that is to be read whole is encoded.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Coding {
    Identity,
    Gzip,
    Deflate,
}

impl Coding {
    /// `None` when a body of `length` under `header` is not to be buffered within `cap`.
    pub(crate) fn for_body(header: &HeaderMap, length: Option<u64>, cap: u64) -> Option<Self> {
        if length.is_some_and(|length| length > cap) {
            return None;
        }
        Self::of(header)
    }

    pub(crate) fn of(header: &HeaderMap) -> Option<Self> {
        // Removing the header removes every field of it, so only a single one is undone.
        let mut fields = header.get_all(http::header::CONTENT_ENCODING).iter();
        let encoding = match (fields.next(), fields.next()) {
            (None, _) => String::new(),
            (Some(value), None) => value.to_str().ok()?.trim().to_ascii_lowercase(),
            _ => return None,
        };
        match encoding.as_str() {
            "" | "identity" => Some(Self::Identity),
            "gzip" | "x-gzip" => Some(Self::Gzip),
            "deflate" => Some(Self::Deflate),
            _ => None,
        }
    }

    fn decoder(self) -> Option<Decoder> {
        match self {
            Coding::Identity => None,
            Coding::Gzip => Some(Decoder::Gzip(flate2::bufread::MultiGzDecoder::new(
                FedInput::default(),
            ))),
            Coding::Deflate => Some(Decoder::Zlib(flate2::bufread::ZlibDecoder::new(
                FedInput::default(),
            ))),
        }
    }
}

enum Decoder {
    Gzip(flate2::bufread::MultiGzDecoder<FedInput>),
    Zlib(flate2::bufread::ZlibDecoder<FedInput>),
}

impl Decoder {
    fn feed(&mut self, chunk: Bytes) {
        match self {
            Decoder::Gzip(decoder) => decoder.get_mut().push(chunk),
            Decoder::Zlib(decoder) => decoder.get_mut().push(chunk),
        }
    }

    fn mark_eof(&mut self) {
        match self {
            Decoder::Gzip(decoder) => decoder.get_mut().eof = true,
            Decoder::Zlib(decoder) => decoder.get_mut().eof = true,
        }
    }

    /// Decodes what `added` adds, keeping none of it: the bytes kept for replay are the
    /// collector's own.
    fn decode(
        &mut self,
        added: &[u8],
        out: &mut Vec<u8>,
        cap: usize,
        held: usize,
        lease: &mut BodyLease,
    ) -> io::Result<bool> {
        let mut overflowed = Ok(false);
        // A decoder owns its input, so it is lent short copies in turn, each charged.
        for piece in added.chunks(8192) {
            self.feed(Bytes::new());
            let held = held.saturating_add(piece.len());
            if !lease.ensure(held.saturating_add(out.capacity())) {
                overflowed = Ok(true);
                break;
            }
            self.feed(Bytes::copy_from_slice(piece));
            overflowed = self.pull_bounded(out, cap, held, lease);
            if !matches!(overflowed, Ok(false)) {
                break;
            }
        }
        self.feed(Bytes::new());
        overflowed
    }

    /// Pulls decoded bytes into `out`, charging `lease` for `out` beside the `held` other bytes before growing `out`'s capacity and
    /// stopping immediately if decoded length exceeds `cap` or `lease` cannot cover the growth.
    /// Returns `Ok(true)` if decoding overflowed `cap` or permit budget.
    fn pull_bounded(
        &mut self,
        out: &mut Vec<u8>,
        cap: usize,
        held: usize,
        lease: &mut BodyLease,
    ) -> io::Result<bool> {
        let mut scratch = [0u8; 8192];
        loop {
            let room = cap.saturating_sub(out.len());
            // Read up to `room + 1` so we detect decoded overflow past `cap` without copying more.
            let want = room.saturating_add(1).min(scratch.len());
            let res = match self {
                Decoder::Gzip(decoder) => decoder.read(&mut scratch[..want]),
                Decoder::Zlib(decoder) => decoder.read(&mut scratch[..want]),
            };
            match res {
                Ok(0) => return Ok(false),
                Ok(n) => {
                    if !append(out, &scratch[..n], cap, held, lease) {
                        return Ok(true);
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(err) => return Err(err),
            }
        }
    }
}

/// Appends `data` to `buf`, whose capacity doubles up to `cap` once `lease` covers it beside
/// `beside` other bytes; `false` when either has no room for it, with nothing changed.
fn append(
    buf: &mut Vec<u8>,
    data: &[u8],
    cap: usize,
    beside: usize,
    lease: &mut BodyLease,
) -> bool {
    let need = buf.len().saturating_add(data.len());
    if need > cap {
        return false;
    }
    if !reserve_charged(buf, need, cap, |target| {
        lease.ensure(beside.saturating_add(target))
    }) {
        return false;
    }
    buf.extend_from_slice(data);
    true
}

/// A body whose first wire bytes were already read, followed by an optional triggering frame
/// that exceeded the limit, then an optional untouched upstream tail stream and any trailers.
pub(crate) struct ResumedBody {
    head: Bytes,
    /// Covers `head`, and is what collecting the body goes on to charge.
    pub(crate) lease: BodyLease,
    overflow: Option<Bytes>,
    tail: Option<Body>,
    trailers: Option<HeaderMap>,
    pub(crate) length: Option<u64>,
}

impl ResumedBody {
    pub(crate) fn stream(body: Body, length: Option<u64>, lease: BodyLease) -> Self {
        Self {
            head: Bytes::new(),
            lease,
            overflow: None,
            tail: Some(body),
            trailers: None,
            length,
        }
    }

    pub(crate) fn from_buffered(
        head: Bytes,
        lease: BodyLease,
        trailers: Option<HeaderMap>,
        length: Option<u64>,
    ) -> Self {
        Self {
            head,
            lease,
            overflow: None,
            tail: None,
            trailers,
            length,
        }
    }

    pub(crate) fn into_body(self) -> Body {
        if self.head.is_empty()
            && self.lease.accounted() == 0
            && self.overflow.is_none()
            && self.trailers.is_none()
        {
            self.tail.unwrap_or_else(empty)
        } else {
            self.boxed_unsync()
        }
    }

    /// The next data in replay order, gathering any trailers into `self.trailers`.
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> {
        if !self.head.is_empty() {
            return Poll::Ready(Ok(Some(std::mem::take(&mut self.head))));
        }
        if let Some(overflow) = self.overflow.take()
            && !overflow.is_empty()
        {
            return Poll::Ready(Ok(Some(overflow)));
        }
        while let Some(tail) = self.tail.as_mut() {
            match ready!(Pin::new(tail).poll_frame(cx)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => return Poll::Ready(Ok(Some(data))),
                    Err(frame) => {
                        if let Ok(more) = frame.into_trailers() {
                            self.trailers.get_or_insert_default().extend(more);
                        }
                    }
                },
                Some(Err(err)) => {
                    self.tail = None;
                    return Poll::Ready(Err(err));
                }
                None => self.tail = None,
            }
        }
        Poll::Ready(Ok(None))
    }
}

impl HttpBody for ResumedBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        // The buffered prefix has been handed out; release its permit before yielding any
        // triggering overflow frame or streaming the unbuffered tail.
        if self.head.is_empty() {
            self.lease.release();
        }
        Poll::Ready(match ready!(self.poll_data(cx)) {
            Ok(Some(data)) => Some(Ok(Frame::data(data))),
            Ok(None) => self
                .trailers
                .take()
                .map(|trailers| Ok(Frame::trailers(trailers))),
            Err(err) => Some(Err(err)),
        })
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

/// A collected body: what the wire carried and, if that was encoded, what it decodes to.
pub(crate) enum Content {
    /// One copy, shared by the wire frame, the rewrite and the script.
    Plain(Bytes),
    Encoded {
        wire: Bytes,
        decoded: Vec<u8>,
    },
}

impl Content {
    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            Content::Plain(data) => data,
            Content::Encoded { decoded, .. } => decoded,
        }
    }

    pub(crate) fn wire(&self) -> &Bytes {
        match self {
            Content::Plain(data) => data,
            Content::Encoded { wire, .. } => wire,
        }
    }

    /// The decoded bytes, taking the coding that no longer describes them off `header`.
    pub(crate) fn into_plain(self, header: &mut HeaderMap) -> Bytes {
        match self {
            Content::Plain(data) => data,
            Content::Encoded { decoded, .. } => {
                header.remove(http::header::CONTENT_ENCODING);
                Bytes::from(decoded)
            }
        }
    }
}

pub(crate) enum BodyState {
    /// Not read, or reading it stopped: what was taken replays ahead of the rest, and
    /// collecting may go on from there.
    Open(ResumedBody),
    Whole {
        content: Content,
        trailers: Option<HeaderMap>,
        length: Option<u64>,
        lease: BodyLease,
    },
    /// A rewrite of it failed: it is sent as it came and is not buffered again.
    Sealed {
        wire: Bytes,
        trailers: Option<HeaderMap>,
        length: Option<u64>,
        lease: BodyLease,
    },
}

/// The body of one direction of an exchange, holding the quota for its buffers; only a
/// rewrite at work shares it.
pub(crate) struct ExchangeBody {
    pub(crate) state: BodyState,
    pub(crate) framing: Framing,
}

impl ExchangeBody {
    pub(crate) fn open(stream: Body, length: Option<u64>, lease: BodyLease) -> Self {
        Self {
            state: BodyState::Open(ResumedBody::stream(stream, length, lease)),
            framing: Framing::default(),
        }
    }

    /// The length it arrived with, or that of what has since taken its place.
    pub(crate) fn length(&self) -> Option<u64> {
        match &self.state {
            BodyState::Open(rest) => rest.length,
            BodyState::Whole { length, .. } | BodyState::Sealed { length, .. } => *length,
        }
    }

    pub(crate) fn lease_mut(&mut self) -> &mut BodyLease {
        match &mut self.state {
            BodyState::Open(rest) => &mut rest.lease,
            BodyState::Whole { lease, .. } | BodyState::Sealed { lease, .. } => lease,
        }
    }

    /// Moves the state out, leaving an empty body that holds no quota.
    pub(crate) fn take_state(&mut self) -> BodyState {
        let length = self.length();
        let lease = self.lease_mut().sibling();
        let rest = ResumedBody::stream(empty(), length, lease);
        std::mem::replace(&mut self.state, BodyState::Open(rest))
    }

    /// Takes `stream` as the body, dropping what was held of the one before.
    pub(crate) fn set_stream(&mut self, stream: Body, length: Option<u64>) {
        let lease = self.lease_mut().sibling();
        self.state = BodyState::Open(ResumedBody::stream(stream, length, lease));
    }

    /// Puts `around` the body as it would be sent now, its quota going with it.
    pub(crate) fn wrap(&mut self, around: impl FnOnce(Body) -> Body) {
        let length = self.length();
        let sent = self.take_state().into_body();
        self.set_stream(around(sent), length);
    }

    /// Puts `data` in place of the body, under the quota already held.
    pub(crate) fn replace(&mut self, data: impl Into<Bytes>, trailers: Option<HeaderMap>) {
        let data = data.into();
        self.framing
            .set_known_body(data.len() as u64, trailers.as_ref());
        let held = self.lease_mut();
        let sibling = held.sibling();
        let lease = std::mem::replace(held, sibling);
        self.state = BodyState::Whole {
            content: Content::Plain(data),
            trailers,
            length: self.framing.exact_length(),
            lease,
        };
    }

    /// Reads an [`BodyState::Open`] body whole within `limit`; one that does not fit stays
    /// open. An error leaves an empty body, for the caller to say what takes its place.
    pub(crate) async fn read_whole(&mut self, coding: Coding, limit: i64) -> io::Result<()> {
        self.state = match self.take_state() {
            BodyState::Open(source) => collect_body(source, limit, coding).await?,
            state => state,
        };
        Ok(())
    }

    /// Makes a body whose encoding was undone once readable from its wire bytes again.
    pub(crate) fn reopen_encoded(&mut self) {
        self.state = match self.take_state() {
            BodyState::Whole {
                content: Content::Encoded { wire, .. },
                trailers,
                length,
                lease,
            } => BodyState::Open(ResumedBody::from_buffered(wire, lease, trailers, length)),
            state => state,
        };
    }

    pub(crate) fn into_body(self) -> Body {
        self.state.into_body()
    }
}

impl BodyState {
    /// The body as it is sent: what is held for it is given back once it has been.
    fn into_body(self) -> Body {
        let (data, trailers, length, lease) = match self {
            BodyState::Open(rest) => return rest.into_body(),
            BodyState::Whole {
                content,
                trailers,
                length,
                lease,
            } => (content.wire().clone(), trailers, length, lease),
            BodyState::Sealed {
                wire,
                trailers,
                length,
                lease,
            } => (wire, trailers, length, lease),
        };
        let frames = raw_frames(data, trailers, length);
        if lease.accounted() == 0 {
            return frames;
        }
        Tap::new(frames, None, Some(Box::new(move || drop(lease)))).boxed_unsync()
    }
}

/// Passes a body through once collecting stops: `wire` replays first, then `untaken`,
/// which was not collected, then whatever `source` still holds.
fn fall_back(mut source: ResumedBody, wire: Wire, untaken: Option<Bytes>) -> BodyState {
    source.head = wire.finish();
    if source.head.is_empty() {
        source.lease.release();
    }
    source.overflow = untaken.or(source.overflow);
    BodyState::Open(source)
}

/// The wire bytes collected so far, always one buffer so that no list of frames grows
/// with them.
enum Wire {
    /// The only frame so far, not copied.
    Lone(Bytes),
    Joined(Vec<u8>),
}

impl Wire {
    fn held(&self) -> usize {
        match self {
            Wire::Lone(data) => data.len(),
            Wire::Joined(buf) => buf.capacity(),
        }
    }

    /// Takes `data` once `lease` covers what holds it beside `beside` other bytes, and lends
    /// what it added with the size of what now holds it. `data` comes back when that or `cap`
    /// leaves no room, with nothing changed.
    fn push(
        &mut self,
        data: Bytes,
        beside: usize,
        cap: usize,
        lease: &mut BodyLease,
    ) -> Result<(&[u8], usize), Bytes> {
        let start = self.bytes().len();
        match self {
            Wire::Joined(buf) => {
                if !append(buf, &data, cap, beside, lease) {
                    return Err(data);
                }
            }
            Wire::Lone(lone) => {
                let need = start.saturating_add(data.len());
                let alive = start.saturating_add(need);
                if need > cap || !lease.ensure(beside.saturating_add(alive)) {
                    return Err(data);
                }
                if lone.is_empty() {
                    *lone = data;
                } else {
                    let mut buf = Vec::with_capacity(need);
                    buf.extend_from_slice(lone);
                    buf.extend_from_slice(&data);
                    *self = Wire::Joined(buf);
                }
            }
        }
        let held = self.held();
        Ok((self.bytes().get(start..).unwrap_or_default(), held))
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Wire::Lone(data) => data,
            Wire::Joined(buf) => buf,
        }
    }

    fn finish(self) -> Bytes {
        match self {
            Wire::Lone(data) => data,
            Wire::Joined(mut buf) => {
                buf.shrink_to_fit();
                buf.into()
            }
        }
    }
}

/// Reads `source` whole, which its caller found to be encoded as `coding` and, by its
/// declared length, within `limit`. One that turns out not to fit comes back open.
pub(crate) async fn collect_body(
    mut source: ResumedBody,
    limit: i64,
    coding: Coding,
) -> io::Result<BodyState> {
    let cap = usize::try_from(limit).unwrap_or(0);
    if source.head.len() > cap {
        return Ok(BodyState::Open(source));
    }
    let mut wire = Wire::Lone(std::mem::take(&mut source.head));
    let mut decoder = coding.decoder();
    let mut decoded: Vec<u8> = Vec::new();
    if let Some(active) = decoder.as_mut() {
        let (prefix, kept) = (wire.bytes(), wire.held());
        if active.decode(prefix, &mut decoded, cap, kept, &mut source.lease)? {
            return Ok(fall_back(source, wire, None));
        }
    }
    while let Some(data) = std::future::poll_fn(|cx| source.poll_data(cx)).await? {
        if data.is_empty() {
            continue;
        }
        let beside = decoded.capacity();
        let (added, kept) = match wire.push(data, beside, cap, &mut source.lease) {
            Ok(taken) => taken,
            Err(data) => return Ok(fall_back(source, wire, Some(data))),
        };
        if let Some(active) = decoder.as_mut()
            && active.decode(added, &mut decoded, cap, kept, &mut source.lease)?
        {
            return Ok(fall_back(source, wire, None));
        }
    }
    let content = if let Some(mut active) = decoder {
        active.mark_eof();
        let overflowed = active.pull_bounded(&mut decoded, cap, wire.held(), &mut source.lease)?;
        if overflowed {
            return Ok(fall_back(source, wire, None));
        }
        Content::Encoded {
            wire: wire.finish(),
            decoded,
        }
    } else {
        Content::Plain(wire.finish())
    };
    Ok(BodyState::Whole {
        content,
        trailers: source.trailers,
        length: source.length,
        lease: source.lease,
    })
}

pub(crate) type DataHook = Box<dyn FnMut(&Bytes) + Send>;
pub(crate) type EndHook = Box<dyn FnOnce() + Send>;

/// Watches the data of a body as it passes, and tells once when it ends, however it ends.
pub(crate) struct Tap {
    inner: Body,
    on_data: Option<DataHook>,
    on_end: Option<EndHook>,
}

impl Tap {
    pub fn new(inner: Body, on_data: Option<DataHook>, on_end: Option<EndHook>) -> Tap {
        Tap {
            inner,
            on_data,
            on_end,
        }
    }

    fn end(&mut self) {
        if let Some(on_end) = self.on_end.take() {
            on_end();
        }
    }
}

impl HttpBody for Tap {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let polled = ready!(Pin::new(&mut self.inner).poll_frame(cx));
        match &polled {
            Some(Ok(frame)) => {
                if let (Some(data), Some(hook)) = (frame.data_ref(), self.on_data.as_mut()) {
                    hook(data);
                }
            }
            _ => self.end(),
        }
        Poll::Ready(polled)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Tap {
    fn drop(&mut self) {
        self.end();
    }
}

/// A body that fails with `error` when first read.
pub(crate) fn failing(error: io::Error) -> Body {
    let stream = futures_util::stream::once(async move { Err::<Frame<Bytes>, io::Error>(error) });
    http_body_util::StreamBody::new(stream).boxed_unsync()
}

#[cfg(test)]
#[path = "body_tests.rs"]
mod tests;
