use std::collections::VecDeque;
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

use crate::body_pool::BodyPermit;
use crate::gzip::GzipDecoder;
pub(crate) use crate::rewrite::{BodyLease, BoundedText, BufferedWork, RewriteWork, WorkLease};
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

/// `data` read whole, then the trailers that followed it.
pub(crate) fn full_with(data: impl Into<Bytes>, trailers: Option<HeaderMap>) -> Body {
    match trailers {
        None => full(data),
        Some(trailers) => raw_frames(VecDeque::from([data.into()]), Some(trailers), None),
    }
}

/// Streams already-collected raw wire frames followed by any trailers, preserving exact framing
/// (chunked when `trailers.is_some()` or `length.is_none()`, fixed-length otherwise).
pub(crate) fn raw_frames(
    frames: VecDeque<Bytes>,
    trailers: Option<HeaderMap>,
    length: Option<u64>,
) -> Body {
    RawFrames {
        frames,
        trailers,
        length,
    }
    .boxed_unsync()
}

struct RawFrames {
    frames: VecDeque<Bytes>,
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
        while let Some(chunk) = self.frames.pop_front() {
            if !chunk.is_empty() {
                return Poll::Ready(Some(Ok(Frame::data(chunk))));
            }
        }
        Poll::Ready(
            self.trailers
                .take()
                .map(|trailers| Ok(Frame::trailers(trailers))),
        )
    }

    fn is_end_stream(&self) -> bool {
        self.frames.iter().all(Bytes::is_empty) && self.trailers.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        if self.trailers.is_some() {
            SizeHint::default()
        } else if let Some(len) = self.length {
            SizeHint::with_exact(len)
        } else {
            SizeHint::default()
        }
    }
}

pub(crate) fn from_incoming(body: Incoming) -> Body {
    body.map_err(io::Error::other).boxed_unsync()
}

pub(crate) struct ChunkQueue {
    chunks: VecDeque<Bytes>,
    pub(crate) eof: bool,
    #[cfg(test)]
    pub(crate) fed_bytes: usize,
}

impl ChunkQueue {
    fn new() -> Self {
        ChunkQueue {
            chunks: VecDeque::new(),
            eof: false,
            #[cfg(test)]
            fed_bytes: 0,
        }
    }

    fn push(&mut self, chunk: Bytes) {
        if !chunk.is_empty() {
            #[cfg(test)]
            {
                self.fed_bytes += chunk.len();
            }
            self.chunks.push_back(chunk);
        }
    }
}

impl Read for ChunkQueue {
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

impl BufRead for ChunkQueue {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        while self.chunks.front().is_some_and(Bytes::is_empty) {
            self.chunks.pop_front();
        }
        if let Some(front) = self.chunks.front() {
            return Ok(front.as_ref());
        }
        if self.eof {
            Ok(&[])
        } else {
            Err(io::Error::from(io::ErrorKind::WouldBlock))
        }
    }

    fn consume(&mut self, amt: usize) {
        if let Some(front) = self.chunks.front_mut() {
            front.advance(amt);
            if front.is_empty() {
                self.chunks.pop_front();
            }
        }
    }
}

enum Decoder {
    Gzip(GzipDecoder),
    Zlib(flate2::bufread::ZlibDecoder<ChunkQueue>),
}

impl Decoder {
    fn for_coding(coding: &str) -> Option<Decoder> {
        match coding {
            "gzip" | "x-gzip" => Some(Decoder::Gzip(GzipDecoder::new(ChunkQueue::new()))),
            "deflate" => Some(Decoder::Zlib(flate2::bufread::ZlibDecoder::new(
                ChunkQueue::new(),
            ))),
            _ => None,
        }
    }

    fn feed(&mut self, chunk: Bytes) {
        match self {
            Decoder::Gzip(decoder) => decoder.queue_mut().push(chunk),
            Decoder::Zlib(decoder) => decoder.get_mut().push(chunk),
        }
    }

    #[cfg(test)]
    fn fed_bytes(&self) -> usize {
        match self {
            Decoder::Gzip(decoder) => decoder.queue_ref().fed_bytes,
            Decoder::Zlib(decoder) => decoder.get_ref().fed_bytes,
        }
    }

    fn mark_eof(&mut self) {
        match self {
            Decoder::Gzip(decoder) => decoder.queue_mut().eof = true,
            Decoder::Zlib(decoder) => decoder.get_mut().eof = true,
        }
    }

    /// Pulls decoded bytes into `out`, charging `lease` before growing `out`'s capacity and
    /// stopping immediately if decoded length exceeds `cap` or `lease` cannot cover the growth.
    /// Returns `Ok(true)` if decoding overflowed `cap` or permit budget.
    fn pull_bounded(
        &mut self,
        out: &mut Vec<u8>,
        cap: usize,
        lease: &mut BodyLease,
    ) -> io::Result<bool> {
        let mut scratch = [0u8; 8192];
        loop {
            let room = cap.saturating_sub(out.len());
            // Read up to `room + 1` so we detect decoded overflow past `cap` without copying more.
            let want = room.saturating_add(1).min(scratch.len());
            let res = match self {
                Decoder::Gzip(decoder) => decoder.read_chunk(&mut scratch[..want]),
                Decoder::Zlib(decoder) => decoder.read(&mut scratch[..want]),
            };
            match res {
                Ok(0) => return Ok(false),
                Ok(n) => {
                    let next = out.len().saturating_add(n);
                    if next > cap {
                        return Ok(true);
                    }
                    if next > out.capacity() {
                        let target = out.capacity().saturating_mul(2).max(next).min(cap);
                        if !lease.ensure(target) {
                            return Ok(true);
                        }
                        out.reserve_exact(target - out.len());
                    }
                    out.extend_from_slice(&scratch[..n]);
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(err) => return Err(err),
            }
        }
    }
}

/// A body whose first raw wire frames were already read, followed by an optional triggering frame
/// that exceeded the limit, then an optional untouched upstream tail stream and any trailers.
#[derive(Default)]
pub(crate) struct ResumedBody {
    head: VecDeque<Bytes>,
    pub(crate) permit: Option<BodyPermit>,
    overflow: Option<Bytes>,
    tail: Option<Body>,
    trailers: Option<HeaderMap>,
    pub(crate) length: Option<u64>,
}

impl ResumedBody {
    pub(crate) fn stream(body: Body, length: Option<u64>) -> Self {
        Self {
            tail: Some(body),
            length,
            ..Default::default()
        }
    }

    pub(crate) fn from_buffered(
        head: VecDeque<Bytes>,
        permit: Option<BodyPermit>,
        trailers: Option<HeaderMap>,
        length: Option<u64>,
    ) -> Self {
        Self {
            head,
            permit,
            trailers,
            length,
            ..Default::default()
        }
    }

    pub(crate) fn buffered_len(&self) -> u64 {
        self.head.iter().map(|b| b.len() as u64).sum()
    }

    pub(crate) fn into_body(self) -> Body {
        if self.head.is_empty()
            && self.permit.is_none()
            && self.overflow.is_none()
            && self.trailers.is_none()
        {
            self.tail.unwrap_or_else(empty)
        } else {
            self.boxed_unsync()
        }
    }
}

impl HttpBody for ResumedBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        while let Some(head) = self.head.pop_front() {
            if !head.is_empty() {
                return Poll::Ready(Some(Ok(Frame::data(head))));
            }
        }
        // All approved buffered-prefix frames have been handed out; release prefix permits before
        // yielding any triggering overflow frame or streaming the unbuffered tail.
        self.permit = None;
        if let Some(overflow) = self.overflow.take()
            && !overflow.is_empty()
        {
            return Poll::Ready(Some(Ok(Frame::data(overflow))));
        }
        loop {
            let Some(tail) = self.tail.as_mut() else {
                return Poll::Ready(
                    self.trailers
                        .take()
                        .map(|trailers| Ok(Frame::trailers(trailers))),
                );
            };
            match ready!(Pin::new(tail).poll_frame(cx)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => return Poll::Ready(Some(Ok(Frame::data(data)))),
                    Err(frame) => {
                        if let Ok(more) = frame.into_trailers() {
                            self.trailers.get_or_insert_default().extend(more);
                        }
                    }
                },
                Some(Err(err)) => {
                    self.tail = None;
                    return Poll::Ready(Some(Err(err)));
                }
                None => {
                    self.tail = None;
                }
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

pub(crate) enum Buffered {
    /// The data, the trailers that followed it, and the body-pool lease covering the buffered
    /// payload.
    Whole(Bytes, Option<HeaderMap>, BodyLease),
    /// Larger than the limit or in an encoding with no decoder: passed through untouched with its
    /// original `Content-Encoding`, `Content-Length`, and raw wire bytes intact.
    Rest { body: Body, length: Option<u64> },
}

enum Collected {
    Whole {
        raw: VecDeque<Bytes>,
        decoded: Option<Vec<u8>>,
        trailers: Option<HeaderMap>,
        was_encoded: bool,
        lease: BodyLease,
    },
    Rest(ResumedBody),
}

fn concat_exact(raw: &VecDeque<Bytes>, total_len: usize) -> Option<Vec<u8>> {
    if raw.len() <= 1 {
        return None;
    }
    let mut buf = Vec::with_capacity(total_len);
    for chunk in raw {
        buf.extend_from_slice(chunk);
    }
    Some(buf)
}

fn repack_rest(
    mut raw: VecDeque<Bytes>,
    source: ResumedBody,
    lease: BodyLease,
    trigger: Option<Bytes>,
    mut trailers: Option<HeaderMap>,
) -> Collected {
    raw.extend(source.head);
    if let Some(more) = source.trailers {
        trailers.get_or_insert_default().extend(more);
    }
    let permit = (!raw.is_empty()).then(|| lease.into_permit()).flatten();
    Collected::Rest(ResumedBody {
        head: raw,
        permit,
        overflow: trigger.or(source.overflow),
        tail: source.tail,
        trailers,
        length: source.length,
    })
}

async fn collect_body(
    header: &HeaderMap,
    mut source: ResumedBody,
    limit: i64,
    mut lease: BodyLease,
    #[cfg(test)] observed_fed: Option<&mut usize>,
) -> io::Result<Collected> {
    let cap = usize::try_from(limit).unwrap_or(0);
    let encoding = header
        .get(http::header::CONTENT_ENCODING)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let mut decoder = match encoding.as_str() {
        "" | "identity" => None,
        coding => match Decoder::for_coding(coding) {
            Some(found) => Some(found),
            None => return Ok(repack_rest(VecDeque::new(), source, lease, None, None)),
        },
    };
    if source.length.is_some_and(|length| length > cap as u64) {
        return Ok(repack_rest(VecDeque::new(), source, lease, None, None));
    }
    let mut decoded: Vec<u8> = Vec::new();
    let mut raw: VecDeque<Bytes> = VecDeque::new();
    let mut raw_len: usize = 0;
    let mut trailers: Option<HeaderMap> = None;
    #[cfg(test)]
    let record_fed = |slot: Option<&mut usize>, dec: Option<&Decoder>| {
        if let (Some(slot), Some(active)) = (slot, dec) {
            *slot = active.fed_bytes();
        }
    };
    loop {
        let (data, from_head) = if let Some(data) = source.head.pop_front() {
            (data, true)
        } else if let Some(data) = source.overflow.take() {
            (data, false)
        } else if let Some(tail) = source.tail.as_mut() {
            match tail.frame().await {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => (data, false),
                    Err(frame) => {
                        if let Ok(more) = frame.into_trailers() {
                            trailers.get_or_insert_default().extend(more);
                        }
                        continue;
                    }
                },
                Some(Err(err)) => return Err(err),
                None => {
                    source.tail = None;
                    break;
                }
            }
        } else {
            break;
        };
        if data.is_empty() {
            continue;
        }
        let next_raw = raw_len.saturating_add(data.len());
        if next_raw > cap || !lease.ensure(next_raw) {
            #[cfg(test)]
            record_fed(observed_fed, decoder.as_ref());
            let trigger = if from_head {
                raw.push_back(data);
                None
            } else {
                Some(data)
            };
            return Ok(repack_rest(raw, source, lease, trigger, trailers));
        }
        raw_len = next_raw;
        raw.push_back(data.clone());
        if let Some(active) = decoder.as_mut() {
            active.feed(data);
            if active.pull_bounded(&mut decoded, cap, &mut lease)? {
                #[cfg(test)]
                record_fed(observed_fed, Some(active));
                return Ok(repack_rest(raw, source, lease, None, trailers));
            }
        }
    }
    if let Some(more) = source.trailers.take() {
        trailers.get_or_insert_default().extend(more);
    }
    let (decoded, was_encoded) = if let Some(mut active) = decoder {
        active.mark_eof();
        let overflowed = active.pull_bounded(&mut decoded, cap, &mut lease)?;
        #[cfg(test)]
        record_fed(observed_fed, Some(&active));
        if overflowed {
            return Ok(repack_rest(raw, source, lease, None, trailers));
        }
        (Some(decoded), true)
    } else {
        (concat_exact(&raw, raw_len), false)
    };
    Ok(Collected::Whole {
        raw,
        decoded,
        trailers,
        was_encoded,
        lease,
    })
}

async fn collect_plain(
    header: &HeaderMap,
    source: ResumedBody,
    limit: i64,
    lease: BodyLease,
) -> io::Result<Collected> {
    #[cfg(test)]
    {
        collect_body(header, source, limit, lease, None).await
    }
    #[cfg(not(test))]
    {
        collect_body(header, source, limit, lease).await
    }
}

/// Buffers and decodes a body into a single-owner [`RewriteWork`] while leaving `header`
/// untouched so `Unchanged`, `Overflow`, and timeout can forward the exact original wire bytes,
/// `Content-Encoding`, and trailers.
pub(crate) async fn buffer_for_rewrite(
    header: &HeaderMap,
    body: Body,
    length: Option<u64>,
    limit: i64,
    lease: BodyLease,
) -> io::Result<BufferedWork> {
    let cap = usize::try_from(limit).unwrap_or(0);
    match collect_plain(header, ResumedBody::stream(body, length), limit, lease).await? {
        Collected::Rest(resumed) => Ok(BufferedWork::Rest(resumed)),
        Collected::Whole {
            raw,
            decoded,
            trailers,
            was_encoded,
            lease,
        } => {
            let (work_lease, fallback_permit) = lease.into_work();
            Ok(BufferedWork::Ready(
                RewriteWork {
                    lease: work_lease,
                    raw,
                    decoded,
                    trailers,
                    was_encoded,
                    orig_length: length,
                    max_bytes: cap,
                },
                fallback_permit,
            ))
        }
    }
}

/// Reads an owned [`ResumedBody`] (fresh stream or previously approved prefix) whole and decoded
/// when both wire and decoded sizes fit within `limit`. Only when the full body fits is a gzip or
/// deflate `Content-Encoding` removed from `header`; otherwise all approved prefix frames stay
/// covered by their permit until yielded or dropped.
pub(crate) async fn buffer_body(
    header: &mut HeaderMap,
    source: ResumedBody,
    limit: i64,
    lease: BodyLease,
) -> io::Result<Buffered> {
    match collect_plain(header, source, limit, lease).await? {
        Collected::Rest(resumed) => {
            let length = resumed.length;
            Ok(Buffered::Rest {
                body: resumed.into_body(),
                length,
            })
        }
        Collected::Whole {
            mut raw,
            decoded,
            trailers,
            was_encoded,
            lease,
        } => {
            if was_encoded {
                header.remove(http::header::CONTENT_ENCODING);
            }
            let data = decoded.map_or_else(|| raw.pop_front().unwrap_or_default(), Bytes::from);
            Ok(Buffered::Whole(data, trailers, lease))
        }
    }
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
mod tests {
    use std::io::Write;

    use futures_util::StreamExt;

    use super::*;
    use crate::body_pool::BodyPool;

    fn gzip(text: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(text).unwrap();
        encoder.finish().unwrap()
    }

    fn deflate(text: &[u8]) -> Vec<u8> {
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(text).unwrap();
        encoder.finish().unwrap()
    }

    fn header(encoding: &str) -> HeaderMap {
        let mut map = HeaderMap::new();
        if !encoding.is_empty() {
            map.insert(http::header::CONTENT_ENCODING, encoding.parse().unwrap());
        }
        map
    }

    async fn drain(body: Body) -> Vec<u8> {
        body.collect().await.unwrap().to_bytes().to_vec()
    }

    fn test_lease(cap: usize) -> BodyLease {
        BodyLease::empty(BodyPool::new(cap.max(1)))
    }

    #[tokio::test]
    async fn a_plain_body_is_read_whole() {
        let mut map = header("");
        let got = buffer_body(
            &mut map,
            ResumedBody::stream(full("hello"), Some(5)),
            100,
            test_lease(1024),
        )
        .await
        .unwrap();
        assert!(matches!(got, Buffered::Whole(data, None, _) if data.as_ref() == b"hello"));
    }

    #[tokio::test]
    async fn the_trailers_after_a_body_read_whole_are_kept_and_sent_on() {
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
        let mut map = header("");
        let got = buffer_body(
            &mut map,
            ResumedBody::stream(full_with("hello", Some(trailers.clone())), None),
            100,
            test_lease(1024),
        )
        .await
        .unwrap();
        let Buffered::Whole(data, Some(kept), _) = got else {
            panic!("no trailers");
        };
        assert_eq!((data.as_ref(), &kept), (&b"hello"[..], &trailers));
        let sent = full_with(data, Some(kept)).collect().await.unwrap();
        assert_eq!(sent.trailers(), Some(&trailers));
        assert_eq!(sent.to_bytes(), "hello");
    }

    #[tokio::test]
    async fn a_gzip_body_is_decoded_and_loses_its_coding() {
        let mut map = header("gzip");
        let got = buffer_body(
            &mut map,
            ResumedBody::stream(full(gzip(b"hello ad")), None),
            100,
            test_lease(1024),
        )
        .await
        .unwrap();
        assert!(matches!(got, Buffered::Whole(data, None, _) if data.as_ref() == b"hello ad"));
        assert!(map.get(http::header::CONTENT_ENCODING).is_none());
    }

    #[tokio::test]
    async fn a_body_over_its_declared_length_passes_on_as_it_came() {
        let mut map = header("gzip");
        let got = buffer_body(
            &mut map,
            ResumedBody::stream(full("0123456789"), Some(10)),
            5,
            test_lease(1024),
        )
        .await
        .unwrap();
        match got {
            Buffered::Rest { body, length } => {
                assert_eq!(length, Some(10));
                assert_eq!(drain(body).await, b"0123456789");
            }
            Buffered::Whole(..) => panic!("buffered"),
        }
        assert!(map.get(http::header::CONTENT_ENCODING).is_some());
    }

    #[tokio::test]
    async fn an_unknown_coding_passes_on_untouched() {
        let mut map = header("br");
        let got = buffer_body(
            &mut map,
            ResumedBody::stream(full("raw"), None),
            100,
            test_lease(1024),
        )
        .await
        .unwrap();
        assert!(matches!(got, Buffered::Rest { length: None, .. }));
        assert!(map.get(http::header::CONTENT_ENCODING).is_some());
    }

    #[tokio::test]
    async fn compressed_bodies_over_the_limit_pass_through_raw_with_encoding_intact() {
        let text = b"0123456789".repeat(1000);
        for (coding, encoded) in [("gzip", gzip(&text)), ("deflate", deflate(&text))] {
            for known_length in [Some(encoded.len() as u64), None] {
                let mut map = header(coding);
                // Split into multiple chunks so both prefix retention and remaining stream pass-through
                // are exercised.
                let mid = encoded.len() / 2;
                let frames = vec![
                    Ok::<_, io::Error>(Frame::data(Bytes::copy_from_slice(&encoded[..mid]))),
                    Ok::<_, io::Error>(Frame::data(Bytes::copy_from_slice(&encoded[mid..]))),
                ];
                let body = http_body_util::StreamBody::new(futures_util::stream::iter(frames))
                    .boxed_unsync();
                let got = buffer_body(
                    &mut map,
                    ResumedBody::stream(body, known_length),
                    100,
                    test_lease(1024),
                )
                .await
                .unwrap();
                match got {
                    Buffered::Rest { body, length } => {
                        assert_eq!(length, known_length);
                        assert_eq!(
                            map.get(http::header::CONTENT_ENCODING)
                                .and_then(|v| v.to_str().ok()),
                            Some(coding)
                        );
                        assert_eq!(drain(body).await, encoded);
                    }
                    Buffered::Whole(..) => panic!("expected raw passthrough for {coding}"),
                }
            }
        }
    }

    #[tokio::test]
    async fn a_corrupt_gzip_body_is_an_error() {
        let mut map = header("gzip");
        assert!(
            buffer_body(
                &mut map,
                ResumedBody::stream(full("not gzip at all, really"), None),
                100,
                test_lease(1024),
            )
            .await
            .is_err()
        );
    }

    /// Buffers a deflate body that ends in trailers past `cap`; returns whether the
    /// trailers were read before `buffer_body` returned, the raw wire bytes it then yields,
    /// its headers, and its trailers, which must come last.
    async fn fallback_with_trailers(
        text: &[u8],
        cap: i64,
    ) -> (bool, Vec<u8>, HeaderMap, HeaderMap) {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let mut trailers = HeaderMap::new();
        trailers.insert("x-trailer", http::HeaderValue::from_static("kept"));
        let frames = [
            Frame::data(Bytes::from(deflate(text))),
            Frame::trailers(trailers),
        ];
        let read = Arc::new(AtomicBool::new(false));
        let flag = read.clone();
        let stream = futures_util::stream::iter(frames).map(move |frame| {
            flag.fetch_or(frame.is_trailers(), Ordering::SeqCst);
            Ok::<_, io::Error>(frame)
        });
        let body = http_body_util::StreamBody::new(stream).boxed_unsync();
        let mut headers = header("deflate");
        let Buffered::Rest { mut body, .. } = buffer_body(
            &mut headers,
            ResumedBody::stream(body, None),
            cap,
            test_lease(64 * 1024),
        )
        .await
        .unwrap() else {
            panic!("expected a fallback");
        };
        let read_early = read.load(Ordering::SeqCst);
        let mut raw = Vec::new();
        let mut trailers = None;
        while let Some(frame) = body.frame().await {
            match frame.unwrap().into_data() {
                Ok(data) => {
                    assert!(trailers.is_none(), "data after the trailers");
                    raw.extend_from_slice(&data);
                }
                Err(frame) => trailers = frame.into_trailers().ok(),
            }
        }
        (read_early, raw, headers, trailers.expect("no trailers"))
    }

    #[tokio::test]
    async fn streaming_fallback_sends_trailers_after_the_raw_data() {
        let text = b"0123456789".repeat(6000);
        let (read_early, raw, headers, trailers) = fallback_with_trailers(&text, 100).await;
        assert!(!read_early);
        assert_eq!(headers[http::header::CONTENT_ENCODING], "deflate");
        assert_eq!(raw, deflate(&text));
        assert_eq!(trailers["x-trailer"], "kept");
    }

    #[tokio::test]
    async fn eof_fallback_keeps_the_collected_trailers() {
        let text = b"abcdefghij".repeat(2000);
        let (read_early, raw, headers, trailers) = fallback_with_trailers(&text, 8192).await;
        assert!(read_early);
        assert_eq!(headers[http::header::CONTENT_ENCODING], "deflate");
        assert_eq!(raw, deflate(&text));
        assert_eq!(trailers["x-trailer"], "kept");
    }

    #[tokio::test]
    async fn unknown_length_compressed_body_over_wire_limit_passes_through_without_feeding_overflow_frame()
     {
        use flate2::{Compression, GzBuilder};
        use std::io::Write;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut enc = GzBuilder::new()
            .comment(vec![b'x'; 300])
            .write(Vec::new(), Compression::default());
        enc.write_all(b"ok").unwrap();
        let wire = enc.finish().unwrap();
        assert!(wire.len() > 300);

        let mut headers = HeaderMap::new();
        headers.insert(http::header::CONTENT_ENCODING, "gzip".parse().unwrap());
        let mut trailer_map = HeaderMap::new();
        trailer_map.insert("x-trailer", "wire-limit".parse().unwrap());

        // Frame 1 (60 B) fits within limit=100; Frame 2 (80 B) crosses limit; Frame 3 + trailers
        // must remain unread until passthrough consumes Buffered::Rest.
        let f1 = Bytes::copy_from_slice(&wire[..60]);
        let f2 = Bytes::copy_from_slice(&wire[60..140]);
        let f3 = Bytes::copy_from_slice(&wire[140..]);
        let pulled = Arc::new(AtomicUsize::new(0));
        let pulled_stream = pulled.clone();
        let frames = vec![
            Ok(Frame::data(f1.clone())),
            Ok(Frame::data(f2)),
            Ok(Frame::data(f3)),
            Ok(Frame::trailers(trailer_map)),
        ];
        let stream = futures_util::stream::iter(frames).inspect(move |_| {
            pulled_stream.fetch_add(1, Ordering::SeqCst);
        });
        let body: Body = http_body_util::StreamBody::new(stream).boxed_unsync();

        let mut decoder_fed = 0usize;
        let collected = collect_body(
            &headers,
            ResumedBody::stream(body, None),
            100,
            test_lease(1024),
            Some(&mut decoder_fed),
        )
        .await
        .unwrap();
        let Collected::Rest(resumed) = collected else {
            panic!("wire bytes exceeding limit must pass through as Rest");
        };
        let length = resumed.length;
        let mut rest = resumed.into_body();
        assert_eq!(length, None);
        assert_eq!(headers[http::header::CONTENT_ENCODING], "gzip");
        assert_eq!(
            decoder_fed,
            f1.len(),
            "overflowing frame 2 must not be fed into the decoder queue"
        );
        assert_eq!(
            pulled.load(Ordering::SeqCst),
            2,
            "frame 3 must not be polled from upstream until passthrough"
        );

        let mut got_raw = Vec::new();
        let mut got_trailers = HeaderMap::new();
        while let Some(frame) = rest.frame().await {
            let frame = frame.unwrap();
            match frame.into_data() {
                Ok(data) => got_raw.extend_from_slice(&data),
                Err(frame) => {
                    if let Ok(tr) = frame.into_trailers() {
                        got_trailers.extend(tr);
                    }
                }
            }
        }
        assert_eq!(pulled.load(Ordering::SeqCst), 4);
        assert_eq!(got_raw, wire);
        assert_eq!(got_trailers["x-trailer"], "wire-limit");
    }

    #[tokio::test]
    async fn the_tap_reports_data_and_its_end_once() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let seen = Arc::new(AtomicUsize::new(0));
        let ended = Arc::new(AtomicUsize::new(0));
        let (s, e) = (seen.clone(), ended.clone());
        let tap = Tap::new(
            full("abcd"),
            Some(Box::new(move |data| {
                s.fetch_add(data.len(), Ordering::SeqCst);
            })),
            Some(Box::new(move || {
                e.fetch_add(1, Ordering::SeqCst);
            })),
        );
        assert_eq!(drain(tap.boxed_unsync()).await, b"abcd");
        assert_eq!(
            (seen.load(Ordering::SeqCst), ended.load(Ordering::SeqCst)),
            (4, 1)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn elevated_file_body_refuses_post_compile_symlink_parent_swap_and_hard_link() {
        use std::os::unix::fs::{MetadataExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let sub = dir.path().join("mitm/resources/sub");
        std::fs::create_dir_all(&sub).unwrap();
        let file_path = sub.join("big.bin");
        let payload = vec![b'a'; LOCAL_PIECE + 16];
        std::fs::write(&file_path, &payload).unwrap();

        let meta = std::fs::metadata(dir.path()).unwrap();
        let home = Arc::new(HomeDir::with_owner(dir.path(), meta.uid(), meta.gid()));
        let tasks = concord_common::Tasks::current(
            tokio_util::task::TaskTracker::new(),
            tokio_util::sync::CancellationToken::new(),
        );

        let (body, len) = file_body(home.clone(), file_path.clone(), &tasks)
            .await
            .unwrap();
        assert_eq!(len as usize, payload.len());
        assert_eq!(drain(body).await, payload);

        // Replace target with a hard link after compile.
        std::fs::remove_file(&file_path).unwrap();
        let secret = dir.path().join("secret.bin");
        std::fs::write(&secret, b"secret-bytes").unwrap();
        std::fs::hard_link(&secret, &file_path).unwrap();
        let Err(err) = file_body(home.clone(), file_path.clone(), &tasks).await else {
            panic!("hard-linked file_body must be rejected when elevated");
        };
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Replace parent directory with a symlink to outside after compile.
        std::fs::remove_dir_all(&sub).unwrap();
        std::fs::write(outside.path().join("big.bin"), b"outside-secret").unwrap();
        symlink(outside.path(), &sub).unwrap();
        let Err(err) = file_body(home, file_path, &tasks).await else {
            panic!("symlink-parent file_body must be rejected");
        };
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn zero_copy_gzip_skips_header_fields_and_multi_member_and_irregular_chunks_cap_exact() {
        use flate2::Compression;
        use flate2::GzBuilder;
        use std::io::Write;

        let mut gz = Vec::new();
        {
            let mut enc = GzBuilder::new()
                .extra(vec![0xAA; 1024])
                .filename("ignored-long-filename.bin")
                .comment("ignored-long-comment-field")
                .write(&mut gz, Compression::default());
            enc.write_all(b"member-one-").unwrap();
            enc.finish().unwrap();
        }
        {
            let mut enc = GzBuilder::new()
                .extra(b"xy".to_vec())
                .write(&mut gz, Compression::default());
            enc.write_all(b"member-two").unwrap();
            enc.finish().unwrap();
        }
        let chunks: Vec<Bytes> = gz.chunks(7).map(Bytes::copy_from_slice).collect();
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_ENCODING,
            http::HeaderValue::from_static("gzip"),
        );
        let pool = crate::body_pool::BodyPool::new(4096);
        let lease = BodyLease::empty(pool.clone());
        let (work, fallback) =
            match buffer_for_rewrite(&headers, stream_chunks(chunks), None, 4096, lease)
                .await
                .unwrap()
            {
                BufferedWork::Ready(work, fallback) => (work, fallback),
                BufferedWork::Rest(..) => panic!("expected Ready"),
            };
        assert_eq!(work.input_bytes(), b"member-one-member-two");
        assert!(work.was_encoded);
        assert!(headers.contains_key(http::header::CONTENT_ENCODING));
        drop((work, fallback));
        assert_eq!(pool.available_permits(), 4096);

        // Irregular uncompressed chunks concatenate with exact capacity (no 2x Vec growth past len).
        let odd_chunks = vec![
            Bytes::from(vec![b'a'; 17]),
            Bytes::from(vec![b'b'; 31]),
            Bytes::from(vec![b'c'; 19]),
            Bytes::from(vec![b'd'; 23]),
        ];
        let plain_headers = HeaderMap::new();
        let lease = BodyLease::empty(pool.clone());
        let (work, fallback) =
            match buffer_for_rewrite(&plain_headers, stream_chunks(odd_chunks), None, 256, lease)
                .await
                .unwrap()
            {
                BufferedWork::Ready(work, fallback) => (work, fallback),
                BufferedWork::Rest(..) => panic!("expected Ready"),
            };
        let decoded = work.decoded.as_ref().expect("multi-chunk exact concat");
        assert_eq!(decoded.len(), 90);
        assert_eq!(decoded.capacity(), 90);
        assert_eq!(work.lease.accounted(), 90);
        drop((work, fallback));
        assert_eq!(pool.available_permits(), 4096);

        // Single-frame uncompressed body avoids allocating `decoded`.
        let lease = BodyLease::empty(pool.clone());
        let (work, _fallback) = match buffer_for_rewrite(
            &plain_headers,
            full(Bytes::from_static(b"single-frame")),
            Some(12),
            256,
            lease,
        )
        .await
        .unwrap()
        {
            BufferedWork::Ready(work, fallback) => (work, fallback),
            BufferedWork::Rest(..) => panic!("expected Ready"),
        };
        assert!(work.decoded.is_none());
        assert_eq!(work.input_bytes(), b"single-frame");
    }

    fn stream_chunks(chunks: Vec<Bytes>) -> Body {
        use futures_util::stream;
        let frames = chunks
            .into_iter()
            .map(|c| Ok::<Frame<Bytes>, io::Error>(Frame::data(c)));
        http_body_util::StreamBody::new(stream::iter(frames)).boxed_unsync()
    }

    #[tokio::test]
    async fn rest_fallback_retains_prefix_permit_until_drained_or_cancelled() {
        let headers = HeaderMap::new();

        // 1. Multi-frame wire-cap overflow: buffered prefix [f1, f2] (55 B) stays accounted in
        //    BodyPool while ResumedBody is paused, and releases before yielding overflow frame f3.
        let pool = crate::body_pool::BodyPool::new(128);
        let initial = pool.try_acquire(30).unwrap();
        let f1 = Bytes::from(vec![b'a'; 30]);
        let f2 = Bytes::from(vec![b'b'; 25]);
        let f3 = Bytes::from(vec![b'c'; 20]);
        let f4 = Bytes::from(vec![b'd'; 10]);
        let BufferedWork::Rest(resumed) = buffer_for_rewrite(
            &headers,
            stream_chunks(vec![f1.clone(), f2.clone(), f3.clone(), f4.clone()]),
            None,
            60,
            BodyLease::from_permit(initial),
        )
        .await
        .unwrap() else {
            panic!("expected Rest on wire-cap overflow");
        };
        assert_eq!(resumed.length, None);
        let mut body = resumed.into_body();
        assert_eq!(
            pool.used(),
            55,
            "Rest fallback must transfer buffered-prefix permit into ResumedBody"
        );
        let got1 = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(got1, f1);
        assert_eq!(pool.used(), 55, "permit stays held while prefix remains");
        let got2 = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(got2, f2);
        assert_eq!(
            pool.used(),
            55,
            "permit stays held until consumer advances past last prefix frame"
        );
        let got3 = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(got3, f3);
        assert_eq!(
            pool.used(),
            0,
            "prefix permit releases once ResumedBody moves to triggering overflow frame"
        );
        let got4 = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(got4, f4);
        assert!(body.frame().await.is_none());
        assert_eq!(pool.used(), 0);

        // 2. Cancelling/dropping ResumedBody mid-prefix releases the permit immediately.
        let p2 = pool.try_acquire(30).unwrap();
        let BufferedWork::Rest(resumed) = buffer_for_rewrite(
            &headers,
            stream_chunks(vec![f1.clone(), f2.clone(), f3.clone()]),
            None,
            60,
            BodyLease::from_permit(p2),
        )
        .await
        .unwrap() else {
            panic!("expected Rest");
        };
        let mut body = resumed.into_body();
        assert_eq!(pool.used(), 55);
        let _ = body.frame().await.unwrap().unwrap();
        assert_eq!(pool.used(), 55);
        drop(body);
        assert_eq!(pool.used(), 0);

        // 3. First frame alone exceeds cap (even after empty data frames): no approved prefix was
        //    buffered, so unused initial permit releases immediately while triggering frame streams.
        let p3 = pool.try_acquire(60).unwrap();
        let big = Bytes::from(vec![b'x'; 80]);
        let BufferedWork::Rest(resumed) = buffer_for_rewrite(
            &headers,
            stream_chunks(vec![Bytes::new(), big.clone()]),
            None,
            60,
            BodyLease::from_permit(p3),
        )
        .await
        .unwrap() else {
            panic!("expected Rest");
        };
        assert_eq!(pool.used(), 0);
        assert_eq!(drain(resumed.into_body()).await, big);

        // 4. Multi-frame gzip decode overflow retains prefix permit until drained or dropped.
        let gz = gzip(&b"0123456789".repeat(100));
        let mid = gz.len() / 2;
        let gz_headers = header("gzip");
        let p4 = pool.try_acquire(64).unwrap();
        let BufferedWork::Rest(resumed) = buffer_for_rewrite(
            &gz_headers,
            stream_chunks(vec![
                Bytes::copy_from_slice(&gz[..mid]),
                Bytes::copy_from_slice(&gz[mid..]),
            ]),
            None,
            64,
            BodyLease::from_permit(p4),
        )
        .await
        .unwrap() else {
            panic!("expected Rest on gzip decode overflow");
        };
        let mut body = resumed.into_body();
        assert!(pool.used() >= 64);
        let first_gz = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(&first_gz[..], &gz[..mid]);
        assert!(pool.used() >= 64);
        let rest_gz = drain(body).await;
        assert_eq!(pool.used(), 0);
        assert_eq!([&first_gz[..], &rest_gz[..]].concat(), gz);
    }

    #[test]
    fn file_body_tracks_blocking_open_in_tasks_tracker() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let file_path = dir.path().join("tracked.txt");
            std::fs::write(&file_path, b"hello-file-body").unwrap();
            let home = Arc::new(HomeDir::new(dir.path()));

            // Occupy the sole blocking worker so the queued Tasks::spawn_blocking call stays
            // deterministically parked in the tracker with zero timing race.
            let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || {
                let _ = entered_tx.send(());
                let _ = release_rx.recv();
            });
            entered_rx.await.unwrap();

            let tracker = tokio_util::task::TaskTracker::new();
            let tasks = concord_common::Tasks::current(
                tracker.clone(),
                tokio_util::sync::CancellationToken::new(),
            );
            let fut = tokio::spawn(async move { file_body(home, file_path, &tasks).await });
            tokio::task::yield_now().await;
            assert_eq!(
                tracker.len(),
                1,
                "file_body must register its blocking open in Tasks::tracker"
            );

            drop(release_tx);
            blocker.await.unwrap();
            let (body, len) = fut.await.unwrap().unwrap();
            assert_eq!(len, 15);
            assert_eq!(drain(body).await, b"hello-file-body");
            tracker.close();
            tracker.wait().await;
            assert_eq!(tracker.len(), 0);
        });
    }

    #[tokio::test]
    async fn gzip_second_pass_decode_overflow_retains_permit_for_remaining_cached_frames() {
        // Compress highly compressible text (400 B -> ~35 B gzip), split into 2 cached frames
        // where frame 1 alone decodes past script cap (128 B) while frame 2 holds the gzip trailer.
        let encoded = gzip(&b"A".repeat(400));
        assert!(encoded.len() < 128, "raw gzip must fit under script cap");
        let split = encoded.len() - 8;
        let f1 = Bytes::copy_from_slice(&encoded[..split]);
        let f2 = Bytes::copy_from_slice(&encoded[split..]);

        let pool = BodyPool::new(512);
        let permit = pool.try_acquire(256).unwrap();
        let mut head = VecDeque::new();
        head.push_back(f1.clone());
        head.push_back(f2.clone());
        let resumed = ResumedBody::from_buffered(head, None, None, Some(encoded.len() as u64));

        let mut headers = header("gzip");
        let Buffered::Rest { mut body, .. } =
            buffer_body(&mut headers, resumed, 128, BodyLease::from_permit(permit))
                .await
                .unwrap()
        else {
            panic!("second-pass gzip decode exceeding 128 B cap must fall back to Rest");
        };
        assert_eq!(headers[http::header::CONTENT_ENCODING], "gzip");

        // After yielding frame 1, frame 2 is STILL buffered inside `body`, so the permit MUST stay
        // charged until frame 2 is also yielded and the next poll/drop completes.
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(first, f1);
        assert!(
            pool.used() >= 256,
            "permit must NOT release while remaining cached frame 2 is still unyielded (used={})",
            pool.used()
        );

        let second = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(second, f2);
        assert!(body.frame().await.is_none());
        assert_eq!(pool.used(), 0);
    }
}
