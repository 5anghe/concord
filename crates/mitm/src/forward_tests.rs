use super::*;
use crate::body::{BodyState, Content, empty};
use crate::body_pool::BodyLease;
use crate::rules::parse_body_rewrite;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

async fn apply_off_runtime(
    data: Bytes,
    rules: Vec<Arc<BodyRewrite>>,
    max_bytes: usize,
    budget: Duration,
) -> Bytes {
    let pool = crate::body_pool::BodyPool::new(max_bytes.max(1));
    let initial = data.len().min(max_bytes);
    let lease = match pool.try_acquire(initial) {
        Some(permit) if initial > 0 => BodyLease::from_permit(permit),
        _ => BodyLease::empty(pool),
    };
    let tasks = concord_common::Tasks::current(
        tokio_util::task::TaskTracker::new(),
        tokio_util::sync::CancellationToken::new(),
    );
    let length = Some(data.len() as u64);
    let mut body = ExchangeBody::open(full(data), length, lease);
    rewrite_body(
        &mut HeaderMap::new(),
        &mut body,
        RewriteInput {
            limit: i64::try_from(max_bytes).unwrap(),
            rules,
            coding: crate::body::Coding::Identity,
            jq_slots: crate::limits::ScriptPool::slots(2),
        },
        &tasks,
        budget,
    )
    .await
    .unwrap();
    body.into_body().collect().await.unwrap().to_bytes()
}

fn rules(lines: &[&str]) -> Vec<Arc<BodyRewrite>> {
    lines
        .iter()
        .map(|line| Arc::new(parse_body_rewrite(line).unwrap()))
        .collect()
}

const SLOW: &str = r"http-response-jq ^http:// '.n = (reduce range(3000000) as $i (0; . + $i))'";

#[tokio::test]
async fn a_long_rewrite_leaves_the_runtime_free() {
    let ticks = Arc::new(AtomicUsize::new(0));
    let ticker = tokio::spawn({
        let ticks = ticks.clone();
        async move {
            loop {
                tokio::time::sleep(Duration::from_millis(1)).await;
                ticks.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    let started = Instant::now();
    let out = apply_off_runtime(
        Bytes::from_static(b"{}"),
        rules(&[SLOW]),
        1 << 20,
        Duration::from_secs(600),
    )
    .await;
    ticker.abort();
    assert_eq!(&out[..], br#"{"n":4499998500000}"#);
    assert!(
        ticks.load(Ordering::Relaxed) > 0,
        "the ticker on the same thread never ran in {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_rewrite_past_its_budget_keeps_the_body() {
    let out = apply_off_runtime(
        Bytes::from_static(b"{}"),
        rules(&[SLOW]),
        1 << 20,
        Duration::from_millis(1),
    )
    .await;
    assert_eq!(&out[..], b"{}");
    let out = apply_off_runtime(
        Bytes::from_static(b"{\"ad\":1}"),
        rules(&[
            r"http-response ^http:// ad noad",
            "http-response-jq ^http:// '.x = 1'",
        ]),
        1 << 20,
        Duration::from_secs(600),
    )
    .await;
    assert_eq!(&out[..], br#"{"noad":1,"x":1}"#);
    let raw = Bytes::from_static(&[0xff, 0xfe]);
    assert_eq!(
        apply_off_runtime(
            raw.clone(),
            rules(&[SLOW]),
            1 << 20,
            Duration::from_secs(600)
        )
        .await,
        raw
    );

    // Replacement and jq outputs exceeding max_bytes are rejected without growing past the cap.
    let regex_over = apply_off_runtime(
        Bytes::from_static(b"aaaa"),
        rules(&[r"http-response ^http:// a bbbbbbbb"]),
        16,
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(&regex_over[..], b"aaaa");
    let jq_over = apply_off_runtime(
        Bytes::from_static(br#"{"a":"1234"}"#),
        rules(&[r#"http-response-jq ^http:// '.a = "01234567890123456789"'"#]),
        16,
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(&jq_over[..], br#"{"a":"1234"}"#);
}

#[test]
fn a_request_adapts_to_http1_and_http2() {
    let mut out = http::Request::new(empty());
    *out.method_mut() = http::Method::GET;
    adapt(&mut out, true, true, "example.test:8443", "/p?q=1", false).unwrap();
    assert_eq!(out.uri().to_string(), "https://example.test:8443/p?q=1");
    assert!(out.headers().get(HOST).is_none());
    adapt(&mut out, false, true, "example.test:8443", "/p?q=1", false).unwrap();
    assert_eq!(out.uri().to_string(), "/p?q=1");
    assert_eq!(out.headers().get(HOST).unwrap(), "example.test:8443");
    assert_eq!(out.version(), Version::HTTP_11);
}

#[tokio::test]
async fn zero_hit_body_rewrite_reuses_input_bytes() {
    let input = Bytes::from("plain text without any token".repeat(64));
    let ptr = input.as_ptr();
    let out = apply_off_runtime(
        input.clone(),
        rules(&[
            r"http-response ^http:// never_matches replaced",
            "http-response-jq ^http:// '.x = 1'",
        ]),
        1 << 20,
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(out, input);
    assert_eq!(out.as_ptr(), ptr);

    let chained = apply_off_runtime(
        Bytes::from_static(b"alpha beta"),
        rules(&[
            r"http-response ^http:// missing hit",
            r"http-response ^http:// beta gamma",
            r"http-response ^http:// also_missing hit",
        ]),
        1 << 20,
        Duration::from_secs(10),
    )
    .await;
    assert_eq!(&chained[..], b"alpha gamma");
}

#[tokio::test]
async fn small_known_length_concurrent_growth_and_chained_overflow_and_timeout_lease() {
    // 1. Small known-length bodies growing concurrently charge the shared body pool.
    let pool = crate::body_pool::BodyPool::new(64);
    let make_work = |pool: &Arc<crate::body_pool::BodyPool>, text: &'static [u8]| {
        let p = pool.try_acquire(text.len()).unwrap();
        (
            Content::Plain(Bytes::from_static(text)),
            BodyLease::from_permit(p),
        )
    };
    let expand_rule = rules(&[r"http-response ^http:// a bbbbbbbbbbbb"]);
    let (content, lease) = make_work(&pool, b"aaaa");
    let (first_outcome, first_lease) = apply_rules(content, &expand_rule, 64, lease);
    match first_outcome {
        RewriteOutcome::Rewritten(out) => assert_eq!(out.len(), 48),
        _ => panic!("first small body must acquire extra permits and expand"),
    }
    assert!(first_lease.accounted() >= 48);
    assert!(pool.available_permits() <= 16);

    let (content, lease) = make_work(&pool, b"aaaa");
    let (second_outcome, second_lease) = apply_rules(content, &expand_rule, 64, lease);
    assert!(
        matches!(second_outcome, RewriteOutcome::Overflow),
        "second concurrent growth must overflow once shared pool cannot cover capacity"
    );
    drop((first_lease, second_lease));
    assert_eq!(pool.available_permits(), 64);

    // 2. Chained rules: rule 1 rewrites, rule 2 overflows -> entire exchange overflows and
    // discards rule 1's partial rewrite.
    let (content, lease) = make_work(&pool, b"alpha beta");
    let chained = rules(&[
        r"http-response ^http:// alpha ALPHA",
        r"http-response ^http:// beta 01234567890123456789",
    ]);
    let (chained_over, _) = apply_rules(content, &chained, 16, lease);
    assert!(matches!(chained_over, RewriteOutcome::Overflow));

    // 3. Timeout abandons waiting only; the work keeps BOTH its BodyLease permits AND its
    //    jq_slots concurrency permit until the dedicated "mitm-jq" thread actually exits.
    let timeout_pool = crate::body_pool::BodyPool::new(1024);
    let jq_slots = crate::limits::ScriptPool::slots(1);
    let p = timeout_pool.try_acquire(512).unwrap();
    let held_content = Content::Plain(Bytes::from_static(b"{}"));
    let test_tasks = concord_common::Tasks::current(
        tokio_util::task::TaskTracker::new(),
        tokio_util::sync::CancellationToken::new(),
    );
    let timed = run_work_off_runtime(
        held_content,
        rules(&[SLOW]),
        1024,
        BodyLease::from_permit(p),
        Duration::from_millis(1),
        jq_slots.clone(),
        &test_tasks,
    )
    .await;
    assert!(timed.is_none());
    assert!(
        timeout_pool.available_permits() <= 512,
        "body permits must remain held while timed-out jq thread is still running"
    );
    assert_eq!(
        jq_slots.active_count(),
        1,
        "timed-out jq job must keep occupying its jq_slots permit until thread exit"
    );

    // While the timed-out job still holds the sole jq slot, a second jq rewrite bypasses
    // without spawning another thread.
    let (content, lease) = make_work(&timeout_pool, b"{}");
    let busy = run_work_off_runtime(
        content,
        rules(&[r"http-response-jq ^http:// '.'"]),
        64,
        lease,
        Duration::from_millis(20),
        jq_slots.clone(),
        &test_tasks,
    )
    .await;
    assert!(
        busy.is_none(),
        "second jq rewrite must bypass when jq_slots are saturated"
    );

    tokio::time::timeout(Duration::from_secs(10), async {
        while timeout_pool.available_permits() < 1024 || jq_slots.active_count() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both body and jq_slots permits released once jq thread actually finished");

    // 4. The production jq dispatcher evaluates the full accepted depth (127).
    let ok_arr = format!(
        "{}1{}",
        "[".repeat(crate::jq::MAX_PARSE_DEPTH - 1),
        "]".repeat(crate::jq::MAX_PARSE_DEPTH - 1)
    );
    let ok_obj = format!(
        "{}1{}",
        r#"{"a":"#.repeat(crate::jq::MAX_PARSE_DEPTH - 1),
        "}".repeat(crate::jq::MAX_PARSE_DEPTH - 1)
    );
    let deep_pool = crate::body_pool::BodyPool::new(64 * 1024);
    for deep in [ok_arr, ok_obj] {
        let expected = Bytes::from(deep);
        let permit = deep_pool.try_acquire(expected.len()).unwrap();
        let done = run_work_off_runtime(
            Content::Plain(expected.clone()),
            rules(&[r"http-response-jq ^http:// '.'"]),
            16 * 1024,
            BodyLease::from_permit(permit),
            Duration::from_secs(5),
            jq_slots.clone(),
            &test_tasks,
        )
        .await
        .expect("full accepted depth must succeed through production jq dispatcher");
        assert!(matches!(done.0, RewriteOutcome::Rewritten(ref bytes) if bytes == &expected));
    }
    assert_eq!(jq_slots.active_count(), 0);
}

#[tokio::test]
async fn rewrite_body_retains_raw_permit_on_overflow_and_timeout_until_permits_drop() {
    use http_body_util::BodyExt;
    use hyper::body::Body as _;

    let tasks = concord_common::Tasks::current(
        tokio_util::task::TaskTracker::new(),
        tokio_util::sync::CancellationToken::new(),
    );
    let jq_slots = crate::limits::ScriptPool::slots(1);

    // 1. Overflow: the raw permit stays with the body until it has been sent (while
    //    discarded expansion headroom is released immediately).
    let pool = crate::body_pool::BodyPool::new(64);
    let raw_bytes = Bytes::from_static(b"aaaaaaaaaaaaaaaa");
    let permit = pool.try_acquire(raw_bytes.len()).unwrap();
    let mut body = ExchangeBody::open(
        full(raw_bytes.clone()),
        Some(raw_bytes.len() as u64),
        BodyLease::from_permit(permit),
    );
    let rewritten = rewrite_body(
        &mut HeaderMap::new(),
        &mut body,
        RewriteInput {
            limit: 64,
            rules: rules(&[r"http-response ^http:// a bbbbbbbbbbbb"]),
            coding: crate::body::Coding::Identity,
            jq_slots: jq_slots.clone(),
        },
        &tasks,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert!(!rewritten);
    assert!(matches!(body.state, BodyState::Sealed { .. }));
    assert_eq!(
        pool.used(),
        raw_bytes.len(),
        "overflow must retain raw-frame permit until exchange finishes sending"
    );
    let mut sent = body.into_body();
    assert_eq!(sent.size_hint().exact(), Some(raw_bytes.len() as u64));
    let frame = sent.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(frame, raw_bytes);
    assert_eq!(sent.size_hint().exact(), Some(0));
    assert!(sent.is_end_stream());
    assert_eq!(pool.used(), raw_bytes.len(), "held with the last frame out");
    assert!(sent.frame().await.is_none());
    assert_eq!(pool.used(), 0, "given back at the end of the body");
    drop(sent);

    // 2. Timeout: even AFTER the timed-out background worker exits, the raw permit stays held
    //    until the body is dropped.
    let tpool = crate::body_pool::BodyPool::new(1024);
    let tpermit = tpool.try_acquire(128).unwrap();
    let mut tbody = ExchangeBody::open(
        full(Bytes::from_static(b"{}")),
        Some(2),
        BodyLease::from_permit(tpermit),
    );
    let rewritten = rewrite_body(
        &mut HeaderMap::new(),
        &mut tbody,
        RewriteInput {
            limit: 1024,
            rules: rules(&[SLOW]),
            coding: crate::body::Coding::Identity,
            jq_slots: jq_slots.clone(),
        },
        &tasks,
        Duration::from_millis(5),
    )
    .await
    .unwrap();
    assert!(!rewritten);
    assert!(matches!(tbody.state, BodyState::Sealed { .. }));
    tokio::time::timeout(Duration::from_secs(10), async {
        while jq_slots.active_count() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("timed-out jq thread exited");
    assert_eq!(
        tpool.used(),
        128,
        "raw-frame permit must stay accounted after worker exit while the body is held"
    );
    let mut sent = tbody.into_body();
    let frame = sent.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(&frame[..], b"{}");
    assert_eq!(tpool.used(), 128, "held with the last frame out");
    drop(sent);
    assert_eq!(
        tpool.used(),
        0,
        "given back by dropping the body unfinished"
    );

    // 3. Unchanged hands the collected bytes on without pre-copying before rewrite, and
    //    retains permits until dropped.
    let upool = crate::body_pool::BodyPool::new(256);
    let ubytes = Bytes::from_static(b"unchanged-body");
    let upermit = upool.try_acquire(ubytes.len()).unwrap();
    let mut ubody = ExchangeBody::open(
        full(ubytes.clone()),
        Some(ubytes.len() as u64),
        BodyLease::from_permit(upermit),
    );
    let rewritten = rewrite_body(
        &mut HeaderMap::new(),
        &mut ubody,
        RewriteInput {
            limit: 256,
            rules: rules(&[r"http-response ^http:// no-match replacement"]),
            coding: crate::body::Coding::Identity,
            jq_slots,
        },
        &tasks,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert!(!rewritten);
    match &ubody.state {
        BodyState::Whole {
            content: Content::Plain(data),
            ..
        } => assert_eq!(data, &ubytes),
        _ => panic!("expected a whole plain body on Unchanged"),
    }
    assert_eq!(upool.used(), ubytes.len());
    drop(ubody);
    assert_eq!(upool.used(), 0);
}

#[test]
fn run_work_off_runtime_non_jq_registers_blocking_work_in_tasks_tracker() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        // Occupy the sole blocking worker so the non-jq Tasks::spawn_blocking rewrite stays
        // deterministically queued in the tracker across timeout with zero timing race.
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
        let pool = crate::body_pool::BodyPool::new(1024);
        let payload = Bytes::from_static(b"hello world");
        let permit = pool.try_acquire(payload.len()).unwrap();
        let timed = run_work_off_runtime(
            Content::Plain(payload.clone()),
            rules(&[r"http-response ^http:// hello hi"]),
            1024,
            BodyLease::from_permit(permit),
            Duration::from_millis(5),
            crate::limits::ScriptPool::slots(1),
            &tasks,
        )
        .await;
        assert!(timed.is_none());
        assert_eq!(
            tracker.len(),
            1,
            "non-jq spawn_blocking work must stay tracked by Tasks::tracker"
        );

        drop(release_tx);
        blocker.await.unwrap();
        tracker.close();
        tokio::time::timeout(Duration::from_secs(5), tracker.wait())
            .await
            .expect("tracked blocking rewrite drained cleanly");
        assert_eq!(tracker.len(), 0);
    });
}

#[tokio::test]
async fn body_lease_accounting_and_multiframe_rewritten_without_precopy() {
    use futures_util::stream;
    use http_body_util::BodyExt;
    use hyper::body::Frame;

    // 1. BodyLease -> BodyLease accounted() always equals live BodyPool::used().
    let pool = crate::body_pool::BodyPool::new(256);
    let mut lease = BodyLease::empty(pool.clone());
    assert_eq!(lease.accounted(), 0);
    assert_eq!(pool.used(), 0);
    assert!(lease.ensure(24));
    assert_eq!(lease.accounted(), 24);
    assert_eq!(pool.used(), 24);
    let shared_raw = lease.clone();
    let mut work_lease = lease;
    assert_eq!(shared_raw.accounted(), 24);
    assert!(work_lease.ensure(60));
    assert_eq!(work_lease.accounted(), 60);
    assert_eq!(pool.used(), 60);
    // Dropping BodyLease releases rewrite-phase extra (36 B) while shared_raw retains 24 B.
    drop(work_lease);
    assert_eq!(pool.used(), 24);
    drop(shared_raw);
    assert_eq!(pool.used(), 0);

    // 2. Real multi-frame Rewritten through the single production rewrite_body entry point.
    let frames = vec![
        Ok::<Frame<Bytes>, io::Error>(Frame::data(Bytes::from_static(b"alpha "))),
        Ok(Frame::data(Bytes::from_static(b"beta "))),
        Ok(Frame::data(Bytes::from_static(b"gamma"))),
    ];
    let body: Body = http_body_util::StreamBody::new(stream::iter(frames)).boxed_unsync();
    let initial = pool.try_acquire(16).unwrap();
    let tasks = concord_common::Tasks::current(
        tokio_util::task::TaskTracker::new(),
        tokio_util::sync::CancellationToken::new(),
    );
    let mut exchange = ExchangeBody::open(body, Some(16), BodyLease::from_permit(initial));
    let rewritten = rewrite_body(
        &mut HeaderMap::new(),
        &mut exchange,
        RewriteInput {
            limit: 128,
            rules: rules(&[r"http-response ^http:// beta BETA"]),
            coding: crate::body::Coding::Identity,
            jq_slots: crate::limits::ScriptPool::slots(1),
        },
        &tasks,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert!(rewritten);
    let BodyState::Whole {
        content: Content::Plain(data),
        ..
    } = &exchange.state
    else {
        panic!("expected a whole plain body");
    };
    let data = data.clone();
    assert_eq!(&data[..], b"alpha BETA gamma");
    assert_eq!(pool.used(), 32, "the joined input and the output");
    let collected = exchange.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&collected[..], b"alpha BETA gamma");
    assert_eq!(
        collected.as_ptr(),
        data.as_ptr(),
        "Rewritten output and what a script borrows must share the same Bytes allocation"
    );
    assert_eq!(pool.used(), 0);
}

#[tokio::test]
async fn an_unmatched_multiframe_body_gives_the_script_the_bytes_the_wire_carries() {
    use futures_util::stream;
    use hyper::body::Frame;

    let frames = [&b"alpha "[..], b"gamma"]
        .map(|part| Ok::<Frame<Bytes>, io::Error>(Frame::data(Bytes::from_static(part))));
    let mut trailers = HeaderMap::new();
    trailers.insert("x-end", HeaderValue::from_static("1"));
    let frames = frames
        .into_iter()
        .chain([Ok(Frame::trailers(trailers.clone()))]);
    let body: Body = http_body_util::StreamBody::new(stream::iter(frames)).boxed_unsync();
    let tasks = concord_common::Tasks::current(
        tokio_util::task::TaskTracker::new(),
        tokio_util::sync::CancellationToken::new(),
    );
    let pool = crate::body_pool::BodyPool::new(1024);
    let mut exchange = ExchangeBody::open(body, None, BodyLease::empty(pool.clone()));
    rewrite_body(
        &mut HeaderMap::new(),
        &mut exchange,
        RewriteInput {
            limit: 128,
            rules: rules(&[r"http-response ^http:// beta BETA"]),
            coding: crate::body::Coding::Identity,
            jq_slots: crate::limits::ScriptPool::slots(1),
        },
        &tasks,
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let BodyState::Whole {
        content: Content::Plain(data),
        trailers: ended,
        ..
    } = &exchange.state
    else {
        panic!("expected a whole plain body");
    };
    let (data, ended) = (data.clone(), ended.clone());
    let sent = exchange.into_body().collect().await.unwrap();
    assert_eq!(sent.trailers(), Some(&trailers));
    assert_eq!(ended.as_ref(), Some(&trailers));
    let sent = sent.to_bytes();
    assert_eq!(&data[..], &sent[..]);
    assert_eq!(&sent[..], b"alpha gamma");
    assert_eq!(sent.as_ptr(), data.as_ptr());
    assert_eq!(pool.used(), 0);
}

#[test]
#[should_panic(expected = "BodyPermit belongs to a different BodyPool")]
fn body_lease_rejects_cross_pool_permit() {
    let pool_a = crate::body_pool::BodyPool::new(64);
    let pool_b = crate::body_pool::BodyPool::new(64);
    let mut lease = BodyLease::from_permit(pool_a.try_acquire(16).unwrap());
    lease.add_permit(pool_b.try_acquire(16).unwrap());
}
