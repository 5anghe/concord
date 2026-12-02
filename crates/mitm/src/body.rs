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

use crate::gzip::GzipDecoder;
pub(crate) use crate::rewrite::{BodyLease, BoundedText, BufferedWork, RewriteWork};
use crate::rules::LOCAL_PIECE;

pub(crate) type Body = UnsyncBoxBody<Bytes, io::Error>;

/// The file at `path` opened through `home` (handle-relative when elevated) and streamed in
/// [LOCAL_PIECE] pieces, together with its length.
pub(crate) async fn file_body(home: Arc<HomeDir>, path: PathBuf) -> io::Result<(Body, u64)> {
    use futures_util::TryStreamExt;

    let std_file = tokio::task::spawn_blocking(move || home.open_read(&path))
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
        Some(trailers) => WithTrailers {
            data: Some(data.into()),
            trailers: Some(trailers),
        }
        .boxed_unsync(),
    }
}

struct WithTrailers {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl HttpBody for WithTrailers {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if let Some(data) = self.data.take()
            && !data.is_empty()
        {
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        Poll::Ready(
            self.trailers
                .take()
                .map(|trailers| Ok(Frame::trailers(trailers))),
        )
    }

    fn is_end_stream(&self) -> bool {
        self.data.as_ref().is_none_or(Bytes::is_empty) && self.trailers.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        if self.trailers.is_some() {
            SizeHint::default()
        } else {
            SizeHint::with_exact(self.data.as_ref().map_or(0, |data| data.len() as u64))
        }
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
        mut lease: Option<&mut BodyLease>,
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
                        if let Some(l) = lease.as_deref_mut()
                            && !l.ensure(target)
                        {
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

/// A body whose first raw wire frames were already read, followed by the rest of the untouched
/// upstream stream and any trailers.
struct Resumed {
    head: VecDeque<Bytes>,
    body: Body,
    trailers: Option<HeaderMap>,
    done: bool,
}

impl HttpBody for Resumed {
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
        loop {
            if self.done {
                return Poll::Ready(
                    self.trailers
                        .take()
                        .map(|trailers| Ok(Frame::trailers(trailers))),
                );
            }
            match ready!(Pin::new(&mut self.body).poll_frame(cx)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => return Poll::Ready(Some(Ok(Frame::data(data)))),
                    Err(frame) => {
                        if let Ok(more) = frame.into_trailers() {
                            self.trailers.get_or_insert_default().extend(more);
                        }
                    }
                },
                Some(Err(err)) => {
                    self.done = true;
                    return Poll::Ready(Some(Err(err)));
                }
                None => {
                    self.done = true;
                }
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

pub(crate) enum Buffered {
    /// The data, and the trailers that followed it.
    Whole(Bytes, Option<HeaderMap>),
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
    },
    Rest {
        body: Body,
        length: Option<u64>,
    },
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

async fn collect_body(
    header: &HeaderMap,
    mut body: Body,
    length: Option<u64>,
    limit: i64,
    mut lease: Option<&mut BodyLease>,
    #[cfg(test)] observed_fed: Option<&mut usize>,
) -> io::Result<Collected> {
    let cap = usize::try_from(limit).unwrap_or(0);
    if length.is_some_and(|length| length > cap as u64) {
        return Ok(Collected::Rest { body, length });
    }
    let encoding = header
        .get(http::header::CONTENT_ENCODING)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let mut decoder = None;
    match encoding.as_str() {
        "" | "identity" => {}
        coding => match Decoder::for_coding(coding) {
            Some(found) => decoder = Some(found),
            None => return Ok(Collected::Rest { body, length }),
        },
    }
    let mut decoded: Vec<u8> = Vec::new();
    let mut raw: VecDeque<Bytes> = VecDeque::new();
    let mut raw_len: usize = 0;
    let mut trailers: Option<HeaderMap> = None;
    while let Some(frame) = body.frame().await {
        let data = match frame?.into_data() {
            Ok(data) => data,
            Err(frame) => {
                if let Ok(more) = frame.into_trailers() {
                    trailers.get_or_insert_default().extend(more);
                }
                continue;
            }
        };
        let next_raw = raw_len.saturating_add(data.len());
        let fits_lease = lease.as_deref_mut().is_none_or(|l| l.ensure(next_raw));
        if next_raw > cap || !fits_lease {
            #[cfg(test)]
            if let (Some(slot), Some(active)) = (observed_fed, decoder.as_ref()) {
                *slot = active.fed_bytes();
            }
            raw.push_back(data);
            return Ok(Collected::Rest {
                body: Resumed {
                    head: raw,
                    body,
                    trailers,
                    done: false,
                }
                .boxed_unsync(),
                length,
            });
        }
        raw_len = next_raw;
        raw.push_back(data.clone());
        if let Some(active) = decoder.as_mut() {
            active.feed(data);
            if active.pull_bounded(&mut decoded, cap, lease.as_deref_mut())? {
                #[cfg(test)]
                if let Some(slot) = observed_fed {
                    *slot = active.fed_bytes();
                }
                return Ok(Collected::Rest {
                    body: Resumed {
                        head: raw,
                        body,
                        trailers,
                        done: false,
                    }
                    .boxed_unsync(),
                    length,
                });
            }
        }
    }
    if let Some(mut active) = decoder {
        active.mark_eof();
        let overflowed = active.pull_bounded(&mut decoded, cap, lease)?;
        #[cfg(test)]
        if let Some(slot) = observed_fed {
            *slot = active.fed_bytes();
        }
        if overflowed {
            return Ok(Collected::Rest {
                body: Resumed {
                    head: raw,
                    body: empty(),
                    trailers,
                    done: true,
                }
                .boxed_unsync(),
                length,
            });
        }
        return Ok(Collected::Whole {
            raw,
            decoded: Some(decoded),
            trailers,
            was_encoded: true,
        });
    }
    let decoded = concat_exact(&raw, raw_len);
    Ok(Collected::Whole {
        raw,
        decoded,
        trailers,
        was_encoded: false,
    })
}

/// Buffers and decodes a body into a single-owner [`RewriteWork`] while leaving `header`
/// untouched so `Unchanged`, `Overflow`, and timeout can forward the exact original wire bytes,
/// `Content-Encoding`, and trailers.
pub(crate) async fn buffer_for_rewrite(
    header: &HeaderMap,
    body: Body,
    length: Option<u64>,
    limit: i64,
    mut lease: BodyLease,
) -> io::Result<BufferedWork> {
    let cap = usize::try_from(limit).unwrap_or(0);
    #[cfg(test)]
    let collected = collect_body(header, body, length, limit, Some(&mut lease), None).await?;
    #[cfg(not(test))]
    let collected = collect_body(header, body, length, limit, Some(&mut lease)).await?;
    match collected {
        Collected::Rest { body, length } => Ok(BufferedWork::Rest { body, length }),
        Collected::Whole {
            raw,
            decoded,
            trailers,
            was_encoded,
        } => Ok(BufferedWork::Ready(RewriteWork {
            lease,
            raw,
            decoded,
            trailers,
            was_encoded,
            orig_length: length,
            max_bytes: cap,
        })),
    }
}

/// Reads a body whole and decoded when both wire and decoded sizes fit within `limit`. Only when
/// the full body fits is a gzip or deflate `Content-Encoding` removed from `header`; otherwise the
/// original encoding, length, and raw wire bytes pass through unchanged.
pub(crate) async fn buffer_body(
    header: &mut HeaderMap,
    body: Body,
    length: Option<u64>,
    limit: i64,
) -> io::Result<Buffered> {
    #[cfg(test)]
    {
        buffer_body_inner(header, body, length, limit, None).await
    }
    #[cfg(not(test))]
    {
        buffer_body_inner(header, body, length, limit).await
    }
}

async fn buffer_body_inner(
    header: &mut HeaderMap,
    body: Body,
    length: Option<u64>,
    limit: i64,
    #[cfg(test)] observed_fed: Option<&mut usize>,
) -> io::Result<Buffered> {
    #[cfg(test)]
    let collected = collect_body(header, body, length, limit, None, observed_fed).await?;
    #[cfg(not(test))]
    let collected = collect_body(header, body, length, limit, None).await?;
    match collected {
        Collected::Rest { body, length } => Ok(Buffered::Rest { body, length }),
        Collected::Whole {
            mut raw,
            decoded,
            trailers,
            was_encoded,
        } => {
            if was_encoded {
                header.remove(http::header::CONTENT_ENCODING);
            }
            let data = match decoded {
                Some(buf) => Bytes::from(buf),
                None => raw.pop_front().unwrap_or_default(),
            };
            Ok(Buffered::Whole(data, trailers))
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

    #[tokio::test]
    async fn a_plain_body_is_read_whole() {
        let mut map = header("");
        let got = buffer_body(&mut map, full("hello"), Some(5), 100)
            .await
            .unwrap();
        assert!(matches!(got, Buffered::Whole(data, None) if data.as_ref() == b"hello"));
    }

    #[tokio::test]
    async fn the_trailers_after_a_body_read_whole_are_kept_and_sent_on() {
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
        let mut map = header("");
        let got = buffer_body(
            &mut map,
            full_with("hello", Some(trailers.clone())),
            None,
            100,
        )
        .await
        .unwrap();
        let Buffered::Whole(data, Some(kept)) = got else {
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
        let got = buffer_body(&mut map, full(gzip(b"hello ad")), None, 100)
            .await
            .unwrap();
        assert!(matches!(got, Buffered::Whole(data, None) if data.as_ref() == b"hello ad"));
        assert!(map.get(http::header::CONTENT_ENCODING).is_none());
    }

    #[tokio::test]
    async fn a_body_over_its_declared_length_passes_on_as_it_came() {
        let mut map = header("gzip");
        let got = buffer_body(&mut map, full("0123456789"), Some(10), 5)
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
        let got = buffer_body(&mut map, full("raw"), None, 100).await.unwrap();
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
                let got = buffer_body(&mut map, body, known_length, 100)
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
            buffer_body(&mut map, full("not gzip at all, really"), None, 100)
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
        let Buffered::Rest { mut body, .. } =
            buffer_body(&mut headers, body, None, cap).await.unwrap()
        else {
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
        let buffered = buffer_body_inner(&mut headers, body, None, 100, Some(&mut decoder_fed))
            .await
            .unwrap();
        let Buffered::Rest {
            body: mut rest,
            length,
        } = buffered
        else {
            panic!("wire bytes exceeding limit must pass through as Rest");
        };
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

        let (body, len) = file_body(home.clone(), file_path.clone()).await.unwrap();
        assert_eq!(len as usize, payload.len());
        assert_eq!(drain(body).await, payload);

        // Replace target with a hard link after compile.
        std::fs::remove_file(&file_path).unwrap();
        let secret = dir.path().join("secret.bin");
        std::fs::write(&secret, b"secret-bytes").unwrap();
        std::fs::hard_link(&secret, &file_path).unwrap();
        let Err(err) = file_body(home.clone(), file_path.clone()).await else {
            panic!("hard-linked file_body must be rejected when elevated");
        };
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // Replace parent directory with a symlink to outside after compile.
        std::fs::remove_dir_all(&sub).unwrap();
        std::fs::write(outside.path().join("big.bin"), b"outside-secret").unwrap();
        symlink(outside.path(), &sub).unwrap();
        let Err(err) = file_body(home, file_path).await else {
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
        let pool = Arc::new(tokio::sync::Semaphore::new(4096));
        let lease = BodyLease::new(pool.clone(), None, 0);
        let work = match buffer_for_rewrite(&headers, stream_chunks(chunks), None, 4096, lease)
            .await
            .unwrap()
        {
            BufferedWork::Ready(work) => work,
            BufferedWork::Rest { .. } => panic!("expected Ready"),
        };
        assert_eq!(work.input_bytes(), b"member-one-member-two");
        assert!(work.was_encoded);
        assert!(headers.contains_key(http::header::CONTENT_ENCODING));
        drop(work);
        assert_eq!(pool.available_permits(), 4096);

        // Irregular uncompressed chunks concatenate with exact capacity (no 2x Vec growth past len).
        let odd_chunks = vec![
            Bytes::from(vec![b'a'; 17]),
            Bytes::from(vec![b'b'; 31]),
            Bytes::from(vec![b'c'; 19]),
            Bytes::from(vec![b'd'; 23]),
        ];
        let plain_headers = HeaderMap::new();
        let lease = BodyLease::new(pool.clone(), None, 0);
        let work =
            match buffer_for_rewrite(&plain_headers, stream_chunks(odd_chunks), None, 256, lease)
                .await
                .unwrap()
            {
                BufferedWork::Ready(work) => work,
                BufferedWork::Rest { .. } => panic!("expected Ready"),
            };
        let decoded = work.decoded.as_ref().expect("multi-chunk exact concat");
        assert_eq!(decoded.len(), 90);
        assert_eq!(decoded.capacity(), 90);
        assert_eq!(work.lease.accounted(), 90);
        drop(work);
        assert_eq!(pool.available_permits(), 4096);

        // Single-frame uncompressed body avoids allocating `decoded`.
        let lease = BodyLease::new(pool.clone(), None, 0);
        let work = match buffer_for_rewrite(
            &plain_headers,
            full(Bytes::from_static(b"single-frame")),
            Some(12),
            256,
            lease,
        )
        .await
        .unwrap()
        {
            BufferedWork::Ready(work) => work,
            BufferedWork::Rest { .. } => panic!("expected Ready"),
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
}
