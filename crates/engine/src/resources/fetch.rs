use std::io::{self, BufRead, Read};
use std::path::Path;
#[cfg(feature = "mitm")]
use std::pin::Pin;
use std::sync::Arc;
#[cfg(feature = "mitm")]
use std::task::{Context, Poll};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use concord_common::budget::{BudgetExceeded, ByteBudget, read_chunks_bounded};
use concord_common::redirect::{HeaderScope, is_redirect_status};
use concord_common::stream_buffer::COPY_BUFFER_SIZE;
use concord_common::{CoreError, CoreOptions};
use concord_group::http::{HttpError, Streaming, Target, TlsSettings, connect};
use concord_group::{
    FetchError, FetchErrorKind, FetchHead, FetchRequest, Fetcher, Spilled, download_spilled,
};
use concord_platform::HomeDir;
use concord_tls::TrustStore;
use concord_tunnel::Tunnel;
use flate2::bufread::MultiGzDecoder;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

use crate::error::ResourceError;

const MAX_REDIRECTS: usize = 10;
const FAILED_BODY_NOTE: usize = 4 << 10;

/// Everything the core downloads goes through the tunnel as an inner flow, so a
/// provider can name the proxy it is fetched through.
pub(crate) struct TunnelFetcher {
    pub tunnel: Tunnel,
    pub options: Arc<ArcSwap<CoreOptions>>,
    /// The config in force's.
    pub identity: ArcSwap<Identity>,
}

/// What a download presents: a config's `global-ua` and the trust its custom certificates make.
pub(crate) struct Identity {
    pub user_agent: String,
    pub trust: Arc<TrustStore>,
}

/// Downloads as one identity rather than the config in force's: those a config makes while it
/// builds, before it is in force.
pub(crate) struct FetchAs<'a> {
    fetcher: &'a TunnelFetcher,
    identity: &'a Identity,
    skip_cert_verify: Option<bool>,
}

fn fetch_error(kind: FetchErrorKind, message: impl Into<String>) -> FetchError {
    FetchError::new(kind, message)
}

fn dial_error(err: io::Error) -> FetchError {
    let kind = match (CoreError::of(&err), err.kind()) {
        (Some(CoreError::IpNotFound(_)), _) => FetchErrorKind::Dns,
        (_, io::ErrorKind::TimedOut) => FetchErrorKind::Timeout,
        _ => FetchErrorKind::Connection,
    };
    FetchError::with_source(kind, err)
}

fn http_error(err: HttpError) -> FetchError {
    match err {
        HttpError::Budget(exceeded) => FetchError::with_source(FetchErrorKind::Other, exceeded),
        HttpError::Tls(msg) => FetchError::new(FetchErrorKind::Tls, msg),
        HttpError::Protocol(msg) => FetchError::new(FetchErrorKind::Connection, msg),
        HttpError::Url(msg) => FetchError::new(FetchErrorKind::Other, msg),
    }
}

impl TunnelFetcher {
    pub(crate) fn fetch_as<'a>(&'a self, identity: &'a Identity) -> FetchAs<'a> {
        FetchAs {
            fetcher: self,
            identity,
            skip_cert_verify: None,
        }
    }

    pub(crate) fn fetch_as_with_skip<'a>(
        &'a self,
        identity: &'a Identity,
        skip_cert_verify: bool,
    ) -> FetchAs<'a> {
        FetchAs {
            fetcher: self,
            identity,
            skip_cert_verify: Some(skip_cert_verify),
        }
    }
}

struct FetchHop {
    url: url::Url,
    target: Target,
}

impl FetchHop {
    fn from_url(url: url::Url) -> Result<Self, FetchError> {
        let target = Target::from_url(&url).map_err(http_error)?;
        Ok(FetchHop { url, target })
    }

    fn parse(raw: &str) -> Result<Self, FetchError> {
        let url = url::Url::parse(raw)
            .map_err(|err| FetchError::with_source(FetchErrorKind::Other, err))?;
        Self::from_url(url)
    }

    fn follow(&self, location: &str) -> Result<Self, FetchError> {
        let url = self
            .url
            .join(location)
            .map_err(|err| FetchError::with_source(FetchErrorKind::Other, err))?;
        Self::from_url(url)
    }
}

impl FetchAs<'_> {
    /// Follows redirects to the response that is not one, under the request's deadline,
    /// stripping sensitive and non-allowlisted custom headers once a hop crosses origin.
    async fn fetch_into(
        &self,
        request: &FetchRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
    ) -> Result<FetchHead, FetchError> {
        let deadline = Instant::now() + request.timeout;
        let mut hop = FetchHop::parse(&request.url)?;
        let (headers, encoding) = request_headers(&request.headers, &self.identity.user_agent);
        let mut scope = HeaderScope::new(hop.target.origin(), headers);
        let tls = TlsSettings {
            trust: self.identity.trust.clone(),
            skip_cert_verify: self
                .skip_cert_verify
                .unwrap_or_else(|| self.fetcher.options.load().skip_cert_verify),
        };
        let mut hops = Vec::new();
        let exchange = async {
            for _ in 0..MAX_REDIRECTS {
                let stream = self
                    .fetcher
                    .tunnel
                    .dial_inner(&hop.target.address(), request.via_proxy.as_deref())
                    .await
                    .map_err(dial_error)?;
                let mut connection =
                    connect(stream, &hop.target, &tls, self.fetcher.tunnel.tasks())
                        .await
                        .map_err(http_error)?;
                let mut response = connection
                    .open(
                        http::Method::GET,
                        scope.headers(),
                        Bytes::new(),
                        request.budget.wire_bytes,
                    )
                    .await
                    .map_err(http_error)?;
                hops.push(format!("{} {}", response.status, hop.target.host));
                if is_redirect_status(response.status)
                    && let Some(location) = response
                        .headers
                        .get(http::header::LOCATION)
                        .and_then(|value| value.to_str().ok())
                {
                    hop = hop.follow(location)?;
                    scope.advance(&hop.target.origin());
                    continue;
                }
                let mut codec = BodyCodec::for_response(
                    encoding,
                    &response.headers,
                    request.budget.decoded_bytes,
                );
                let gunzip = codec.is_gunzip();
                let head = FetchHead {
                    status: response.status,
                    headers: response
                        .headers
                        .iter()
                        .filter(|(name, _)| {
                            !gunzip
                                || (*name != http::header::CONTENT_ENCODING
                                    && *name != http::header::CONTENT_LENGTH)
                        })
                        .filter_map(|(name, value)| {
                            Some((name.to_string(), value.to_str().ok()?.to_string()))
                        })
                        .collect(),
                };
                let mut note = if head.is_success() {
                    FailureNote::Silent
                } else {
                    FailureNote::Keep(Vec::new())
                };
                codec.pump_into(&mut response, sink, &mut note).await?;
                if let FailureNote::Keep(start) = &note {
                    tracing::warn!("{}", failure_note(&hops, start));
                }
                drop(connection);
                return Ok(head);
            }
            tracing::warn!("fetch redirected {}", hops.join(" -> "));
            Err(fetch_error(
                FetchErrorKind::Other,
                format!("stopped after {MAX_REDIRECTS} redirects"),
            ))
        };
        tokio::time::timeout_at(deadline, exchange)
            .await
            .map_err(|_| fetch_error(FetchErrorKind::Timeout, "context deadline exceeded"))?
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResponseEncoding {
    AutoGunzip,
    Passthrough,
}

/// The request's own headers, with what Go's `Transport` and curl send when it names none:
/// the config's User-Agent, `Accept: */*`, and `Accept-Encoding: gzip`, which also says whether
/// the body is the fetch's to decompress. As in Go, a request that asks for an encoding itself
/// reads the body as sent.
fn request_headers(
    own: &[(String, String)],
    user_agent: &str,
) -> (Vec<(String, String)>, ResponseEncoding) {
    let named = |name: &str| own.iter().any(|(key, _)| key.eq_ignore_ascii_case(name));
    let mut headers = own.to_vec();
    if !named("user-agent") {
        headers.push(("User-Agent".to_string(), user_agent.to_string()));
    }
    if !named("accept") {
        headers.push(("Accept".to_string(), "*/*".to_string()));
    }
    let encoding = if !named("accept-encoding") && !named("range") {
        headers.push(("Accept-Encoding".to_string(), "gzip".to_string()));
        ResponseEncoding::AutoGunzip
    } else {
        ResponseEncoding::Passthrough
    };
    (headers, encoding)
}

#[derive(Default)]
enum FeedState {
    #[default]
    Waiting,
    Buffered {
        chunk: Bytes,
        pos: usize,
    },
    Eof,
}

/// Incremental `BufRead` adapter fed one HTTP wire frame at a time so `MultiGzDecoder` yields
/// fixed-size output chunks without buffering an entire inflated frame in memory.
#[derive(Default)]
struct ChunkFeed {
    state: FeedState,
}

impl ChunkFeed {
    fn push(&mut self, chunk: Bytes) {
        if !chunk.is_empty() {
            self.state = FeedState::Buffered { chunk, pos: 0 };
        }
    }

    fn finish(&mut self) {
        self.state = FeedState::Eof;
    }
}

impl BufRead for ChunkFeed {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        match &self.state {
            FeedState::Buffered { chunk, pos } => Ok(chunk.get(*pos..).unwrap_or_default()),
            FeedState::Eof => Ok(&[]),
            FeedState::Waiting => Err(io::Error::from(io::ErrorKind::WouldBlock)),
        }
    }

    fn consume(&mut self, amt: usize) {
        if let FeedState::Buffered { chunk, pos } = &mut self.state {
            *pos = pos.saturating_add(amt).min(chunk.len());
            if *pos >= chunk.len() {
                self.state = FeedState::Waiting;
            }
        }
    }
}

impl Read for ChunkFeed {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let src = self.fill_buf()?;
        let n = src.len().min(out.len());
        out[..n].copy_from_slice(&src[..n]);
        self.consume(n);
        Ok(n)
    }
}

trait FrameSource {
    fn next_frame(&mut self) -> impl Future<Output = Result<Option<Bytes>, FetchError>> + Send;
}

impl FrameSource for Streaming {
    async fn next_frame(&mut self) -> Result<Option<Bytes>, FetchError> {
        self.chunk().await.map_err(http_error)
    }
}

enum BodyCodec {
    Plain(ByteBudget),
    Gzip {
        decoder: Box<MultiGzDecoder<ChunkFeed>>,
        budget: ByteBudget,
        buf: Box<[u8; COPY_BUFFER_SIZE]>,
    },
}

impl BodyCodec {
    fn for_response(encoding: ResponseEncoding, headers: &http::HeaderMap, limit: u64) -> Self {
        let is_gzip = encoding == ResponseEncoding::AutoGunzip
            && headers
                .get(http::header::CONTENT_ENCODING)
                .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"gzip"));
        if is_gzip {
            BodyCodec::Gzip {
                decoder: Box::new(MultiGzDecoder::new(ChunkFeed::default())),
                budget: ByteBudget::new(limit),
                buf: Box::new([0u8; COPY_BUFFER_SIZE]),
            }
        } else {
            BodyCodec::Plain(ByteBudget::new(limit))
        }
    }

    fn is_gunzip(&self) -> bool {
        matches!(self, BodyCodec::Gzip { .. })
    }

    async fn next_chunk(
        &mut self,
        source: &mut impl FrameSource,
    ) -> Result<Option<Bytes>, FetchError> {
        loop {
            match self {
                BodyCodec::Plain(budget) => match source.next_frame().await? {
                    Some(piece) => {
                        budget
                            .charge_usize(piece.len())
                            .map_err(|err| FetchError::with_source(FetchErrorKind::Other, err))?;
                        return Ok(Some(piece));
                    }
                    None => return Ok(None),
                },
                BodyCodec::Gzip {
                    decoder,
                    budget,
                    buf,
                } => match decoder.read(&mut buf[..]) {
                    Ok(0) => return Ok(None),
                    Ok(n) => {
                        budget
                            .charge_usize(n)
                            .map_err(|err| FetchError::with_source(FetchErrorKind::Other, err))?;
                        return Ok(Some(Bytes::copy_from_slice(&buf[..n])));
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        match source.next_frame().await? {
                            Some(piece) => decoder.get_mut().push(piece),
                            None => decoder.get_mut().finish(),
                        }
                    }
                    Err(err) => return Err(FetchError::from_io(err)),
                },
            }
        }
    }

    async fn pump_into(
        &mut self,
        source: &mut impl FrameSource,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
        note: &mut FailureNote,
    ) -> Result<(), FetchError> {
        while let Some(chunk) = self.next_chunk(source).await? {
            if let FailureNote::Keep(start) = note {
                let room = FAILED_BODY_NOTE.saturating_sub(start.len());
                start.extend_from_slice(&chunk[..chunk.len().min(room)]);
            }
            sink.write_all(&chunk).await.map_err(FetchError::from_io)?;
        }
        sink.flush().await.map_err(FetchError::from_io)
    }
}

enum FailureNote {
    Silent,
    Keep(Vec<u8>),
}

/// One log line naming every hop a non-2xx fetch crossed and the start of what the final server
/// answered, collapsed so control bytes and line breaks cannot split the log.
fn failure_note(hops: &[String], body: &[u8]) -> String {
    let body = String::from_utf8_lossy(body)
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    format!("fetch answered {}; body: {body}", hops.join(" -> "))
}

#[async_trait]
impl Fetcher for TunnelFetcher {
    async fn get_into(
        &self,
        request: FetchRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
    ) -> Result<FetchHead, FetchError> {
        let identity = self.identity.load_full();
        self.fetch_as(&identity).get_into(request, sink).await
    }
}

#[async_trait]
impl Fetcher for FetchAs<'_> {
    async fn get_into(
        &self,
        request: FetchRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
    ) -> Result<FetchHead, FetchError> {
        self.fetch_into(&request, sink).await
    }
}

/// The SHA-256 of the file at `path` read up to `limit` bytes; `Ok(None)` when absent, `Err`
/// when unreadable or larger than `limit`.
pub(crate) fn file_digest(home: &HomeDir, path: &Path, limit: u64) -> io::Result<Option<[u8; 32]>> {
    let file = match home.open_caller(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let meta = file.metadata()?;
    if meta.is_file() && meta.len() > limit {
        return Err(BudgetExceeded {
            limit,
            attempted: meta.len(),
        }
        .into_io());
    }
    digest_open_stream(file, limit).map(Some)
}

pub(crate) fn digest_open_stream(reader: impl Read, limit: u64) -> io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    read_chunks_bounded(reader, limit, COPY_BUFFER_SIZE, |chunk| {
        hasher.update(chunk);
    })?;
    Ok(hasher.finalize().into())
}

/// Error from [`download_into_sink`], keeping local staging write/flush failures distinct from
/// remote transport, HTTP status, or response-budget failures.
#[cfg(feature = "mitm")]
#[derive(Debug)]
pub(crate) enum StagedDownloadError {
    Remote(ResourceError),
    LocalWrite(io::Error),
}

#[cfg(feature = "mitm")]
struct Hashing<W> {
    file: W,
    budget: ByteBudget,
    hasher: Sha256,
    local_error: Option<io::Error>,
}

#[cfg(feature = "mitm")]
impl<W> Hashing<W> {
    fn record_local_error(&mut self, err: io::Error) -> io::Error {
        let kind = err.kind();
        let detail = err.to_string();
        self.local_error = Some(err);
        io::Error::new(kind, detail)
    }
}

#[cfg(feature = "mitm")]
impl<W: AsyncWrite + Unpin> AsyncWrite for Hashing<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Err(err) = this.budget.check_write(buf.len()) {
            return Poll::Ready(Err(err.into_io()));
        }
        match Pin::new(&mut this.file).poll_write(cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(0)) => Poll::Ready(Err(this.record_local_error(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write whole buffer",
            )))),
            Poll::Ready(Ok(written)) => {
                let slice = buf.get(..written).unwrap_or_default();
                this.budget
                    .charge_usize(written)
                    .map_err(BudgetExceeded::into_io)?;
                this.hasher.update(slice);
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(this.record_local_error(err))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.file).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(this.record_local_error(err))),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().file).poll_shutdown(cx)
    }
}

/// Streams a remote response into a local `AsyncWrite` sink under `request.budget.decoded_bytes`,
/// flushes, and returns its SHA-256 digest together with the sink.
#[cfg(feature = "mitm")]
pub(crate) async fn download_into_sink<W: AsyncWrite + Send + Unpin>(
    fetcher: &dyn Fetcher,
    request: FetchRequest,
    file: W,
) -> Result<([u8; 32], W), StagedDownloadError> {
    let mut sink = Hashing {
        file,
        budget: ByteBudget::new(request.budget.decoded_bytes),
        hasher: Sha256::new(),
        local_error: None,
    };
    let head = match fetcher.get_into(request, &mut sink).await {
        Ok(head) => head,
        Err(err) => {
            if let Some(local) = sink.local_error.take() {
                return Err(StagedDownloadError::LocalWrite(local));
            }
            return Err(StagedDownloadError::Remote(ResourceError::Fetch(err)));
        }
    };
    if !head.is_success() {
        return Err(StagedDownloadError::Remote(ResourceError::Status(
            head.status,
        )));
    }
    if let Err(err) = sink.flush().await {
        let local = sink.local_error.take().unwrap_or(err);
        return Err(StagedDownloadError::LocalWrite(local));
    }
    Ok((sink.hasher.finalize().into(), sink.file))
}

/// Streams a remote resource into an unnamed temporary file under `dir` and treats any status
/// outside 2xx as [`ResourceError::Status`].
pub(crate) async fn download_spilled_ok(
    fetcher: &dyn Fetcher,
    request: FetchRequest,
    home: &HomeDir,
    dir: &Path,
) -> Result<Spilled, ResourceError> {
    let (head, spilled) = download_spilled(fetcher, request, home, dir)
        .await
        .map_err(ResourceError::Fetch)?;
    if !head.is_success() {
        return Err(ResourceError::Status(head.status));
    }
    Ok(spilled)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::Write as _;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;

    struct RecordingSink {
        writes: Vec<usize>,
        total: usize,
    }

    impl AsyncWrite for RecordingSink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.push(buf.len());
            self.total += buf.len();
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn a_failure_note_names_each_hop_and_the_start_of_the_body_on_one_line() {
        let hops = ["302 a.test".to_string(), "403 b.test".to_string()];
        let note = failure_note(&hops, b"<html>\r\n\t<b>no\x07</b>  \x00x</html>");
        assert_eq!(
            note,
            "fetch answered 302 a.test -> 403 b.test; body: <html> <b>no </b> x</html>"
        );
    }

    #[tokio::test]
    async fn gzip_pump_enforces_decoded_budget_within_a_single_wire_frame() {
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&vec![0u8; 2 * 1024 * 1024]).unwrap();
        let packed = Bytes::from(enc.finish().unwrap());
        assert!(
            packed.len() < COPY_BUFFER_SIZE,
            "bomb fits in one wire frame"
        );

        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::CONTENT_ENCODING,
            http::HeaderValue::from_static("gzip"),
        );
        let limit = (COPY_BUFFER_SIZE * 2 + 1024) as u64;
        let mut codec = BodyCodec::for_response(ResponseEncoding::AutoGunzip, &headers, limit);
        struct VecFrames {
            frames: VecDeque<Bytes>,
            pulled: usize,
        }
        impl FrameSource for VecFrames {
            async fn next_frame(&mut self) -> Result<Option<Bytes>, FetchError> {
                self.pulled += 1;
                Ok(self.frames.pop_front())
            }
        }

        let mut source = VecFrames {
            frames: VecDeque::from([packed]),
            pulled: 0,
        };
        let mut sink = RecordingSink {
            writes: Vec::new(),
            total: 0,
        };
        let mut note = FailureNote::Silent;

        let err = codec
            .pump_into(&mut source, &mut sink, &mut note)
            .await
            .unwrap_err();
        assert_eq!(
            source.pulled, 1,
            "must abort before requesting a second frame"
        );
        assert_eq!(err.kind, FetchErrorKind::Other);
        let exceeded = std::error::Error::source(&err)
            .and_then(|src| src.downcast_ref::<BudgetExceeded>())
            .expect("BudgetExceeded source");
        assert_eq!(exceeded.limit, limit);
        assert_eq!(sink.writes, vec![COPY_BUFFER_SIZE, COPY_BUFFER_SIZE]);
        assert_eq!(sink.total, COPY_BUFFER_SIZE * 2);
    }

    #[cfg(feature = "mitm")]
    #[tokio::test]
    async fn download_into_sink_classifies_write_and_flush_errors_as_local_write() {
        struct StubFetcher;
        #[async_trait]
        impl Fetcher for StubFetcher {
            async fn get_into(
                &self,
                _request: FetchRequest,
                sink: &mut (dyn AsyncWrite + Send + Unpin),
            ) -> Result<FetchHead, FetchError> {
                sink.write_all(b"payload")
                    .await
                    .map_err(FetchError::from_io)?;
                sink.flush().await.map_err(FetchError::from_io)?;
                Ok(FetchHead {
                    status: 200,
                    headers: Vec::new(),
                })
            }
        }

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum SinkFault {
            Write,
            Flush,
        }
        struct FaultSink(SinkFault);
        impl AsyncWrite for FaultSink {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.0 == SinkFault::Write {
                    Poll::Ready(Err(io::Error::other("sink write failed")))
                } else {
                    Poll::Ready(Ok(buf.len()))
                }
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                if self.0 == SinkFault::Flush {
                    Poll::Ready(Err(io::Error::other("sink flush failed")))
                } else {
                    Poll::Ready(Ok(()))
                }
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let req = || crate::resources::rule_set_request("https://example.test/mod.js");
        let err = download_into_sink(&StubFetcher, req(), FaultSink(SinkFault::Write))
            .await
            .err()
            .expect("write failure must return Err");
        assert!(
            matches!(err, StagedDownloadError::LocalWrite(e) if e.to_string().contains("write"))
        );

        let err = download_into_sink(&StubFetcher, req(), FaultSink(SinkFault::Flush))
            .await
            .err()
            .expect("flush failure must return Err");
        assert!(
            matches!(err, StagedDownloadError::LocalWrite(e) if e.to_string().contains("flush"))
        );
    }
}
