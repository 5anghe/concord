use std::io::Write;

use futures_util::StreamExt;

use super::*;
use crate::body_pool::{BodyLease, BodyPool};
use crate::rewrite::apply_rules;

fn decoded_capacity(content: &Content) -> usize {
    match content {
        Content::Encoded { decoded, .. } => decoded.capacity(),
        Content::Plain(_) => panic!("a plain body"),
    }
}
fn gzip(text: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(text).unwrap();
    encoder.finish().unwrap()
}

fn deflate(text: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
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

/// What a read left, as a caller after the decoded bytes sees it.
enum Buffered {
    Whole(Bytes, Option<HeaderMap>, BodyLease),
    Rest { body: Body, length: Option<u64> },
}

/// Judges the encoding as the callers of [`collect_body`] do.
async fn read_whole(
    header: &mut HeaderMap,
    source: ResumedBody,
    limit: i64,
) -> io::Result<Buffered> {
    let state = match Coding::for_body(header, source.length, u64::try_from(limit).unwrap_or(0)) {
        Some(coding) => collect_body(source, limit, coding).await?,
        None => BodyState::Open(source),
    };
    Ok(match state {
        BodyState::Whole {
            content,
            trailers,
            lease,
            ..
        } => Buffered::Whole(content.into_plain(header), trailers, lease),
        BodyState::Open(rest) => Buffered::Rest {
            length: rest.length,
            body: rest.into_body(),
        },
        BodyState::Sealed { .. } => panic!("reading seals nothing"),
    })
}

#[tokio::test]
async fn a_prefix_past_the_limit_of_this_read_is_replayed_not_taken_whole() {
    let mut source = ResumedBody::stream(full(b"".as_slice()), None, test_lease(64));
    source.head = Bytes::from_static(b"12345678");
    let read = read_whole(&mut HeaderMap::new(), source, 4).await.unwrap();
    let Buffered::Rest { body, .. } = read else {
        panic!("a prefix past the limit is not the whole body");
    };
    assert_eq!(drain(body).await, b"12345678");
}

async fn rewrite_whole(
    header: &HeaderMap,
    body: Body,
    length: Option<u64>,
    limit: i64,
    lease: BodyLease,
) -> io::Result<BodyState> {
    match Coding::for_body(header, length, u64::try_from(limit).unwrap_or(0)) {
        Some(coding) => collect_body(ResumedBody::stream(body, length, lease), limit, coding).await,
        None => Ok(BodyState::Open(ResumedBody::stream(body, length, lease))),
    }
}

#[test]
fn only_a_single_readable_encoding_is_undone() {
    let of = |fields: &[&[u8]]| {
        let mut headers = HeaderMap::new();
        for field in fields {
            let value = http::HeaderValue::from_bytes(field).unwrap();
            headers.append(http::header::CONTENT_ENCODING, value);
        }
        Coding::for_body(&headers, None, 1024).is_some()
    };
    assert!(of(&[]) && of(&[b"gzip"]) && of(&[b"deflate"]));
    for fields in [
        &[b"br".as_slice()] as &[&[u8]],
        &[b"gzip, gzip"],
        &[b"gzip", b"gzip"],
        &[b"identity", b"gzip"],
        &[b"\xff"],
    ] {
        assert!(!of(fields), "{fields:?}");
    }
}

#[tokio::test]
async fn a_plain_body_is_read_whole() {
    let mut map = header("");
    let got = read_whole(
        &mut map,
        ResumedBody::stream(full("hello"), Some(5), test_lease(1024)),
        100,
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
    let got = read_whole(
        &mut map,
        ResumedBody::stream(
            raw_frames(Bytes::from_static(b"hello"), Some(trailers.clone()), None),
            None,
            test_lease(1024),
        ),
        100,
    )
    .await
    .unwrap();
    let Buffered::Whole(data, Some(kept), _) = got else {
        panic!("no trailers");
    };
    assert_eq!((data.as_ref(), &kept), (&b"hello"[..], &trailers));
    let sent = raw_frames(data, Some(kept), None).collect().await.unwrap();
    assert_eq!(sent.trailers(), Some(&trailers));
    assert_eq!(sent.to_bytes(), "hello");
}

#[tokio::test]
async fn a_gzip_body_is_decoded_and_loses_its_coding() {
    let mut map = header("gzip");
    let got = read_whole(
        &mut map,
        ResumedBody::stream(full(gzip(b"hello ad")), None, test_lease(1024)),
        100,
    )
    .await
    .unwrap();
    assert!(matches!(got, Buffered::Whole(data, None, _) if data.as_ref() == b"hello ad"));
    assert!(map.get(http::header::CONTENT_ENCODING).is_none());
}

#[tokio::test]
async fn a_body_over_its_declared_length_passes_on_as_it_came() {
    let mut map = header("gzip");
    let got = read_whole(
        &mut map,
        ResumedBody::stream(full("0123456789"), Some(10), test_lease(1024)),
        5,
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
    let got = read_whole(
        &mut map,
        ResumedBody::stream(full("raw"), None, test_lease(1024)),
        100,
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
            let body =
                http_body_util::StreamBody::new(futures_util::stream::iter(frames)).boxed_unsync();
            let got = read_whole(
                &mut map,
                ResumedBody::stream(body, known_length, test_lease(1024)),
                100,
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
        read_whole(
            &mut map,
            ResumedBody::stream(full("not gzip at all, really"), None, test_lease(1024)),
            100
        )
        .await
        .is_err()
    );
}

/// Buffers a deflate body that ends in trailers past `cap`; returns whether the
/// trailers were read before `collect_body` returned, the raw wire bytes it then yields,
/// its headers, and its trailers, which must come last.
async fn fallback_with_trailers(text: &[u8], cap: i64) -> (bool, Vec<u8>, HeaderMap, HeaderMap) {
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
    let Buffered::Rest { mut body, .. } = read_whole(
        &mut headers,
        ResumedBody::stream(body, None, test_lease(64 * 1024)),
        cap,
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

    let collected = collect_body(
        ResumedBody::stream(body, None, test_lease(1024)),
        100,
        Coding::for_body(&headers, None, 100).unwrap(),
    )
    .await
    .unwrap();
    let BodyState::Open(resumed) = collected else {
        panic!("wire bytes exceeding limit must pass through as Rest");
    };
    let length = resumed.length;
    let mut rest = resumed.into_body();
    assert_eq!(length, None);
    assert_eq!(headers[http::header::CONTENT_ENCODING], "gzip");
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
async fn gzip_header_fields_multi_member_and_irregular_chunks_cap_exact() {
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
    let pool = crate::body_pool::BodyPool::new(1 << 16);
    let lease = BodyLease::empty(pool.clone());
    let BodyState::Whole { content, lease, .. } =
        rewrite_whole(&headers, stream_chunks(chunks), None, 4096, lease)
            .await
            .unwrap()
    else {
        panic!("expected Whole");
    };
    assert_eq!(content.bytes(), b"member-one-member-two");
    assert!(headers.contains_key(http::header::CONTENT_ENCODING));
    drop((content, lease));
    assert_eq!(pool.available_permits(), 1 << 16);

    // Irregular uncompressed chunks are joined into the one frame every reader shares.
    let odd_chunks = vec![
        Bytes::from(vec![b'a'; 17]),
        Bytes::from(vec![b'b'; 31]),
        Bytes::from(vec![b'c'; 19]),
        Bytes::from(vec![b'd'; 23]),
    ];
    let plain_headers = HeaderMap::new();
    let lease = BodyLease::empty(pool.clone());
    let BodyState::Whole { content, lease, .. } =
        rewrite_whole(&plain_headers, stream_chunks(odd_chunks), None, 256, lease)
            .await
            .unwrap()
    else {
        panic!("expected Whole");
    };
    assert!(matches!(content, Content::Plain(_)));
    assert_eq!(content.bytes().len(), 90);
    assert_eq!(lease.accounted(), 96, "the capacity of the joined buffer");
    drop((content, lease));
    assert_eq!(pool.available_permits(), 1 << 16);

    // Single-frame uncompressed body avoids allocating `decoded`.
    let lease = BodyLease::empty(pool.clone());
    let BodyState::Whole { content, .. } = rewrite_whole(
        &plain_headers,
        full(Bytes::from_static(b"single-frame")),
        Some(12),
        256,
        lease,
    )
    .await
    .unwrap() else {
        panic!("expected Whole");
    };
    assert!(matches!(content, Content::Plain(_)));
    assert_eq!(content.bytes(), b"single-frame");
}

fn stream_chunks(chunks: Vec<Bytes>) -> Body {
    use futures_util::stream;
    let frames = chunks
        .into_iter()
        .map(|c| Ok::<Frame<Bytes>, io::Error>(Frame::data(c)));
    http_body_util::StreamBody::new(stream::iter(frames)).boxed_unsync()
}

#[test]
fn the_wire_buffer_borrows_a_lone_frame_and_charges_what_growth_holds() {
    let pool = BodyPool::new(64);
    let mut lease = BodyLease::empty(pool.clone());
    let first = Bytes::from(vec![1u8; 8]);
    let mut wire = Wire::Lone(Bytes::new());
    assert!(wire.push(first.clone(), 0, 1024, &mut lease).is_ok());
    assert!(matches!(&wire, Wire::Lone(kept) if kept.as_ptr() == first.as_ptr()));
    assert_eq!(pool.used(), 8);
    // The frame kept so far lives until it has been copied.
    assert!(wire.push(first.clone(), 0, 1024, &mut lease).is_ok());
    assert_eq!((wire.held(), pool.used()), (16, 24));
    assert!(wire.push(first.clone(), 0, 1024, &mut lease).is_ok());
    assert_eq!(wire.held(), 32);
    assert!(
        wire.push(vec![2u8; 48].into(), 0, 1024, &mut lease)
            .is_err()
    );
    assert_eq!(wire.finish().len(), 24);
}

#[tokio::test]
async fn a_prefix_handed_out_leaves_nothing_charged_while_the_tail_is_slow() {
    let pool = BodyPool::new(64);
    let lease = BodyLease::from_permit(pool.try_acquire(8).unwrap());
    let tail = http_body_util::StreamBody::new(futures_util::stream::pending::<
        io::Result<Frame<Bytes>>,
    >());
    let mut resumed =
        ResumedBody::from_buffered(Bytes::from_static(b"12345678"), lease, None, None);
    resumed.tail = Some(tail.boxed_unsync());
    assert!(resumed.frame().await.unwrap().is_ok());
    assert!(futures_util::FutureExt::now_or_never(resumed.frame()).is_none());
    assert_eq!(pool.used(), 0);
}

#[tokio::test]
async fn a_first_frame_past_the_limit_leaves_nothing_charged() {
    let pool = BodyPool::new(64);
    let lease = BodyLease::from_permit(pool.try_acquire(8).unwrap());
    let source = ResumedBody::stream(full(b"0123456789".as_slice()), None, lease);
    let read = collect_body(source, 4, Coding::Identity).await.unwrap();
    assert!(matches!(read, BodyState::Open(_)));
    assert_eq!(pool.used(), 0);
}

#[tokio::test]
async fn a_decoder_holds_no_frame_while_the_next_one_is_awaited() {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Watched(Vec<u8>, Arc<AtomicBool>);
    impl AsRef<[u8]> for Watched {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }
    impl Drop for Watched {
        fn drop(&mut self) {
            self.1.store(true, Ordering::SeqCst);
        }
    }
    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    zlib.write_all(b"member").unwrap();
    let ended = zlib.finish().unwrap();
    let gz = gzip(b"member");
    // A stream still open, and input after a zlib member that has ended.
    for (coding, first, second) in [
        ("gzip", gz[..12].to_vec(), gz[12..16].to_vec()),
        ("deflate", ended, b"after".to_vec()),
    ] {
        let dropped = Arc::new(AtomicBool::new(false));
        let frames = [
            Bytes::from(first),
            Bytes::from_owner(Watched(second, dropped.clone())),
        ];
        let tail = futures_util::StreamExt::chain(
            futures_util::stream::iter(frames.map(|data| Ok::<_, io::Error>(Frame::data(data)))),
            futures_util::stream::pending(),
        );
        let body = http_body_util::StreamBody::new(tail).boxed_unsync();
        let lease = BodyLease::empty(BodyPool::new(1 << 16));
        let mut headers = header(coding);
        let mut collecting = std::pin::pin!(read_whole(
            &mut headers,
            ResumedBody::stream(body, None, lease),
            1024
        ));
        assert!(futures_util::FutureExt::now_or_never(&mut collecting).is_none());
        assert!(dropped.load(Ordering::SeqCst), "{coding}");
    }
}

#[test]
fn an_append_past_the_cap_changes_nothing() {
    let pool = BodyPool::new(64);
    let mut lease = BodyLease::empty(pool.clone());
    let mut buf = Vec::new();
    assert!(!append(&mut buf, b"12345", 4, 0, &mut lease));
    assert_eq!((buf.capacity(), pool.used()), (0, 0));
}

#[tokio::test]
async fn the_copy_lent_to_a_decoder_is_charged_beside_the_wire_and_the_output() {
    let wire = gzip(&[b'A'; 400]);
    // The wire and the output alone, then one byte short of the lent copy beside them.
    for (limit, whole) in [
        (wire.len() + 400, false),
        (2 * wire.len() + 399, false),
        (2 * wire.len() + 400, true),
    ] {
        let lease = BodyLease::empty(BodyPool::new(limit));
        let source = ResumedBody::stream(stream_chunks(vec![wire.clone().into()]), None, lease);
        let read = read_whole(&mut header("gzip"), source, 1024).await.unwrap();
        assert_eq!(matches!(read, Buffered::Whole(..)), whole, "{limit}");
        if let Buffered::Rest { body, .. } = read {
            assert_eq!(body.collect().await.unwrap().to_bytes(), wire, "{limit}");
        }
    }
}

#[tokio::test]
async fn the_copy_lent_to_a_decoder_is_charged_beside_a_prefix_already_read() {
    let wire = gzip(&[b'A'; 400]);
    for (limit, whole) in [(2 * wire.len() + 399, false), (2 * wire.len() + 400, true)] {
        let lease = BodyLease::empty(BodyPool::new(limit));
        let source = ResumedBody::from_buffered(wire.clone().into(), lease, None, None);
        let read = collect_body(source, 1024, Coding::Gzip).await.unwrap();
        assert_eq!(matches!(read, BodyState::Whole { .. }), whole, "{limit}");
    }
}

#[tokio::test]
async fn output_a_decoder_holds_back_to_the_end_is_charged_beside_the_wire() {
    const LIMIT: usize = 16 * 1024;
    let wire = deflate(&[b'A'; LIMIT]);
    for (pooled, whole) in [(LIMIT, false), (LIMIT + wire.len(), true)] {
        let lease = BodyLease::empty(BodyPool::new(pooled));
        let source = ResumedBody::stream(stream_chunks(vec![wire.clone().into()]), None, lease);
        match collect_body(source, LIMIT as i64, Coding::Deflate)
            .await
            .unwrap()
        {
            BodyState::Whole { .. } => assert!(whole, "{pooled}"),
            BodyState::Open(rest) => {
                assert!(!whole, "{pooled}");
                assert_eq!(drain(rest.into_body()).await, wire);
            }
            BodyState::Sealed { .. } => panic!("reading seals nothing"),
        }
    }
}

#[test]
fn a_copy_that_decodes_to_nothing_yet_is_charged_before_it_is_made() {
    let header_only = &gzip(b"text")[..5];
    let mut decoder = Coding::Gzip.decoder().unwrap();
    let mut lease = test_lease(header_only.len());
    assert!(lease.ensure(header_only.len()));
    let overflowed = decoder.decode(header_only, &mut Vec::new(), 1024, 5, &mut lease);
    assert!(overflowed.unwrap(), "no room for the wire and its copy");
}

#[test]
fn a_decoder_keeps_no_copy_once_its_call_returns() {
    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), Default::default());
    zlib.write_all(b"member").unwrap();
    let mut input = zlib.finish().unwrap();
    input.extend_from_slice(b"after");
    let mut decoder = Coding::Deflate.decoder().unwrap();
    let mut out = Vec::new();
    decoder
        .decode(&input, &mut out, 1024, 0, &mut test_lease(1024))
        .unwrap();
    let Decoder::Zlib(inner) = &decoder else {
        panic!("expected zlib");
    };
    assert!(inner.get_ref().chunk.is_empty());
}

#[test]
fn a_joined_frame_is_released_by_the_push_that_copies_it() {
    struct Watched {
        _alive: std::sync::Arc<()>,
    }
    impl AsRef<[u8]> for Watched {
        fn as_ref(&self) -> &[u8] {
            b"cd"
        }
    }
    let alive = std::sync::Arc::new(());
    let mut lease = test_lease(64);
    let mut wire = Wire::Lone(Bytes::from_static(b"ab"));
    let frame = Bytes::from_owner(Watched {
        _alive: alive.clone(),
    });
    assert!(wire.push(frame, 0, 64, &mut lease).is_ok());
    assert_eq!(std::sync::Arc::strong_count(&alive), 1);
    assert_eq!(wire.bytes(), b"abcd");
}

#[tokio::test]
async fn a_later_frame_is_charged_beside_what_the_earlier_ones_decoded_to() {
    let wire = gzip(&[b'A'; 400]);
    let (first, last) = wire.split_at(wire.len() - 8);
    // Room for both frames, and for the first beside what it decodes to, not for all.
    let pool = BodyPool::new(first.len() + wire.len() + 399);
    let chunks = vec![Bytes::copy_from_slice(first), Bytes::copy_from_slice(last)];
    let lease = BodyLease::empty(pool.clone());
    let source = ResumedBody::stream(stream_chunks(chunks), None, lease);
    let Buffered::Rest { mut body, .. } =
        read_whole(&mut header("gzip"), source, 1024).await.unwrap()
    else {
        panic!("expected Rest");
    };
    let prefix = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(
        prefix, first,
        "the later frame found no room beside the output"
    );
    assert_eq!(drain(body).await, last);
}

#[tokio::test]
async fn many_small_frames_are_kept_in_one_charged_buffer() {
    let chunks = vec![Bytes::from_static(b"x"); 100];
    let pool = BodyPool::new(1024);
    let lease = BodyLease::empty(pool.clone());
    let source = ResumedBody::stream(stream_chunks(chunks), None, lease);
    let Buffered::Whole(data, _, lease) = read_whole(&mut HeaderMap::new(), source, 128)
        .await
        .unwrap()
    else {
        panic!("expected Whole");
    };
    assert_eq!(data.len(), 100);
    assert!(pool.used() >= data.len(), "{}", pool.used());
    drop(lease);
    assert_eq!(pool.used(), 0);
}

#[test]
fn each_replacement_of_a_rule_is_charged_beside_the_one_it_reads() {
    let pool = BodyPool::new(8192);
    let mut lease = BodyLease::empty(pool.clone());
    assert!(lease.ensure(400));
    let fallback = lease.clone();
    let input = Bytes::from(vec![b'a'; 400]);
    let rule = crate::rules::parse_body_rewrite("http-response ^http:// a bb bb cc").unwrap();
    let (_, lease) = apply_rules(Content::Plain(input), &[Arc::new(rule)], 4096, lease);
    // The input, the first output of 800 and the second of 800 were alive together.
    assert!(pool.used() >= 400 + 800 + 800, "{}", pool.used());
    drop((lease, fallback));
    assert_eq!(pool.used(), 0);
}

#[tokio::test]
async fn the_buffers_of_one_body_are_charged_together() {
    let text = vec![b'a'; 400];
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), Default::default());
    std::io::Write::write_all(&mut encoder, &text).unwrap();
    let wire = encoder.finish().unwrap();
    let wire_len = wire.len();
    let pool = BodyPool::new(8192);
    let BodyState::Whole { content, lease, .. } = rewrite_whole(
        &header("gzip"),
        full(wire),
        None,
        1024,
        BodyLease::empty(pool.clone()),
    )
    .await
    .unwrap() else {
        panic!("expected Whole");
    };
    let fallback = lease.clone();
    let alive = wire_len + decoded_capacity(&content);
    assert!(pool.used() >= alive, "{} < {alive}", pool.used());

    let rule = crate::rules::parse_body_rewrite("http-response ^http:// a bb c d").unwrap();
    let (outcome, lease) = apply_rules(content, &[Arc::new(rule)], 1024, lease);
    let crate::rewrite::RewriteOutcome::Rewritten(out) = outcome else {
        panic!("expected Rewritten");
    };
    // The decoded input was alive while the output grew.
    let alive = wire_len + text.len() + out.len();
    assert!(pool.used() >= alive, "{} < {alive}", pool.used());
    drop((lease, fallback));
    assert_eq!(pool.used(), 0);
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
    let BodyState::Open(resumed) = rewrite_whole(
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
        85,
        "a fallback must keep the buffered prefix's permit"
    );
    let got1 = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(got1, [&f1[..], &f2[..]].concat());
    assert_eq!(pool.used(), 85, "permit stays held while prefix remains");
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
    let BodyState::Open(resumed) = rewrite_whole(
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
    assert_eq!(pool.used(), 85);
    let _ = body.frame().await.unwrap().unwrap();
    assert_eq!(pool.used(), 85);
    drop(body);
    assert_eq!(pool.used(), 0);

    // 3. First frame alone exceeds cap (even after empty data frames): no approved prefix was
    //    buffered, so unused initial permit releases immediately while triggering frame streams.
    let p3 = pool.try_acquire(60).unwrap();
    let big = Bytes::from(vec![b'x'; 80]);
    let BodyState::Open(resumed) = rewrite_whole(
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
    let BodyState::Open(resumed) = rewrite_whole(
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
    let body = resumed.into_body();
    assert!(pool.used() >= 64);
    assert_eq!(drain(body).await, gz);
    assert_eq!(pool.used(), 0);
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
async fn gzip_second_pass_decode_overflow_releases_the_prefix_before_the_overflow_frame() {
    // The cached prefix alone decodes past the 128 B cap; the gzip trailer is still to come.
    let encoded = gzip(&b"A".repeat(400));
    assert!(encoded.len() < 128, "raw gzip must fit under script cap");
    let split = encoded.len() - 8;
    let f1 = Bytes::copy_from_slice(&encoded[..split]);
    let f2 = Bytes::copy_from_slice(&encoded[split..]);

    let pool = BodyPool::new(512);
    let mut lease = BodyLease::empty(pool.clone());
    assert!(lease.ensure(256));
    let mut resumed = ResumedBody::from_buffered(f1.clone(), lease, None, None);
    resumed.length = Some(encoded.len() as u64);
    resumed.overflow = Some(f2.clone());

    let mut headers = header("gzip");
    let Buffered::Rest { mut body, .. } = read_whole(&mut headers, resumed, 128).await.unwrap()
    else {
        panic!("second-pass gzip decode exceeding 128 B cap must fall back to Rest");
    };
    assert_eq!(headers[http::header::CONTENT_ENCODING], "gzip");

    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(first, f1);
    assert!(
        pool.used() >= 256,
        "the permit is held until the poll after the prefix (used={})",
        pool.used()
    );

    let second = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(second, f2);
    assert_eq!(pool.used(), 0, "released before the overflow frame");
    assert!(body.frame().await.is_none());
    assert_eq!(pool.used(), 0);
}
