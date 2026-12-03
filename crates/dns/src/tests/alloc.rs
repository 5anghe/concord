#![allow(
    unsafe_code,
    reason = "a counting global allocator wraps the system one"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use concord_common::{EventSink, Initiator};
use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RecordType};

use crate::client::Client;
use crate::dialer::Cx;
use crate::msg;
use crate::resolver::{Group, GroupParts};
use crate::trie::{DomainSet, DomainTrie};

struct Counting;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
    static BYTES: Cell<usize> = const { Cell::new(0) };
}

fn note(size: usize) {
    if ARMED.try_with(Cell::get).unwrap_or(false) {
        let _ = ALLOCS.try_with(|count| count.set(count.get() + 1));
        let _ = BYTES.try_with(|bytes| bytes.set(bytes.get() + size));
    }
}

// SAFETY: forwards every call to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        // SAFETY: the caller's contract passes straight through to the system allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        // SAFETY: the caller's contract passes straight through to the system allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size);
        // SAFETY: the caller's contract passes straight through to the system allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract passes straight through to the system allocator.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn start() {
    ALLOCS.with(|count| count.set(0));
    BYTES.with(|bytes| bytes.set(0));
    ARMED.with(|armed| armed.set(true));
}

fn stop() -> (usize, usize) {
    ARMED.with(|armed| armed.set(false));
    (ALLOCS.with(Cell::get), BYTES.with(Cell::get))
}

struct Quiet;

impl EventSink for Quiet {
    fn enabled(&self) -> bool {
        false
    }

    fn publish(&self, _event: concord_common::CoreEvent) {}
}

fn answer(name: &Name) -> Message {
    let mut resp = Message::query();
    resp.add_query(Query::query(name.clone(), RecordType::A));
    for last in 1..=3 {
        resp.answers
            .push(msg::a_record(name, 300, Ipv4Addr::new(10, 0, 0, last)));
    }
    resp
}

struct FixedAnswer(Message);

#[async_trait::async_trait]
impl Client for FixedAnswer {
    async fn exchange(&self, _: &Message, _: Cx) -> std::io::Result<Message> {
        Ok(self.0.clone())
    }

    fn address(&self) -> String {
        "upstream".to_owned()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_cache_hit_reads_the_shared_message() {
    let name = Name::from_ascii("Cache.Example.com.").unwrap();
    let events: Arc<dyn EventSink> = Arc::new(Quiet);
    let group = Group::new(
        GroupParts {
            main: vec![Arc::new(FixedAnswer(answer(&name)))],
            fallback: Vec::new(),
            fallback_domain: Vec::new(),
            fallback_ip: Vec::new(),
            fallback_lazy: false,
            policy: Arc::new(Vec::new()),
            cache_algorithm: Default::default(),
            cache_size: 16,
            ipv6_timeout: Duration::ZERO,
            tasks: concord_common::Tasks::current(Default::default(), Default::default()),
        },
        events,
    );
    let mut req = Message::query();
    req.add_query(Query::query(name, RecordType::A));
    group.exchange(&req, Initiator::Other).await.unwrap();

    let hit = group.exchange_with(&req, Initiator::Other, msg::answer_ips);
    start();
    let ips = hit.await.unwrap();
    let (allocs, bytes) = stop();
    assert_eq!(ips.len(), 3);
    assert_eq!(
        allocs, 1,
        "a hit allocates only the address list ({bytes} bytes counted)"
    );
}

#[test]
fn a_trie_lookup_does_not_allocate() {
    let mut trie = DomainTrie::new();
    for (index, pattern) in ["www.example.com", "*.google.com", "+.baidu.com"]
        .into_iter()
        .enumerate()
    {
        trie.insert(pattern, index).unwrap();
    }
    start();
    let found = [
        trie.search("www.example.com").copied(),
        trie.search("WWW.Example.COM").copied(),
        trie.search("a.google.com").copied(),
        trie.search("x.y.baidu.com").copied(),
        trie.search("example.org").copied(),
    ];
    let (allocs, bytes) = stop();
    assert_eq!(found, [Some(0), Some(0), Some(1), Some(2), None]);
    assert_eq!(allocs, 0, "{bytes} bytes counted");
}

#[test]
fn an_empty_trie_answers_without_allocating() {
    let trie: DomainTrie<u32> = DomainTrie::new();
    let set = DomainSet::new();
    start();
    let found = (trie.search("www.example.com"), set.has("Bad..Name"));
    let (allocs, bytes) = stop();
    assert_eq!(found, (None, false));
    assert_eq!(allocs, 0, "{bytes} bytes counted");
}

#[tokio::test(flavor = "current_thread")]
async fn inflated_qdcount_does_not_preallocate_question_vec() {
    // 12-byte header claiming 65,535 questions: Hickory's Message::from_vec preallocates >2 MiB.
    let short_packet = [0x12, 0x34, 0x01, 0x00, 0xff, 0xff, 0, 0, 0, 0, 0, 0];
    start();
    let err = msg::decode(&short_packet);
    let (_, bytes) = stop();
    assert!(err.is_err());
    assert!(
        bytes < 4096,
        "msg::decode with QDCOUNT=65535 allocated {bytes} bytes"
    );

    // Client upstream decode entry.
    start();
    let client_err = crate::client::decode(&short_packet);
    let (_, client_bytes) = stop();
    assert!(client_err.is_err());
    assert!(
        client_bytes < 4096,
        "client::decode with QDCOUNT=65535 allocated {client_bytes} bytes"
    );

    // NOTIMP branch in admit also decodes via msg::decode.
    let notimp_packet = [0x12, 0x34, 0x20, 0x00, 0xff, 0xff, 0, 0, 0, 0, 0, 0];
    start();
    let admitted = msg::admit(&notimp_packet);
    let (_, notimp_bytes) = stop();
    assert!(matches!(admitted, msg::Admission::Reply(_)));
    assert!(
        notimp_bytes < 4096,
        "NOTIMP with QDCOUNT=65535 allocated {notimp_bytes} bytes"
    );

    // TCP/TUN-TCP (`handle_query`) and UDP/TUN-UDP (`handle_query_udp`) entries.
    let (resolver, _) = crate::tests::support::build(&crate::tests::support::config(&[]));
    start();
    let tcp_out = resolver.handle_query(&short_packet, Initiator::App).await;
    let (_, tcp_bytes) = stop();
    assert!(tcp_out.is_none());
    assert!(
        tcp_bytes < 4096,
        "handle_query with QDCOUNT=65535 allocated {tcp_bytes} bytes"
    );

    start();
    let udp_out = resolver
        .handle_query_udp(&short_packet, Initiator::App)
        .await;
    let (_, udp_bytes) = stop();
    assert!(udp_out.is_none());
    assert!(
        udp_bytes < 4096,
        "handle_query_udp with QDCOUNT=65535 allocated {udp_bytes} bytes"
    );

    // Large malformed packet whose body could hold 12,000 root questions: read_queries caps prealloc at 8.
    let mut wide = vec![0xffu8; 12 + 12_000 * 5];
    wide[..12].copy_from_slice(&[0x12, 0x34, 0x01, 0x00, 0x2e, 0xe0, 0, 0, 0, 0, 0, 0]);
    start();
    let wide_err = msg::decode(&wide);
    let (_, wide_bytes) = stop();
    assert!(wide_err.is_err());
    assert!(
        wide_bytes < 16 * 1024,
        "malformed body with QDCOUNT=12000 allocated {wide_bytes} bytes"
    );
}

#[test]
fn fit_udp_truncates_large_answer_in_one_pass() {
    let name = Name::from_ascii("many.test.").unwrap();
    let mut resp = Message::response(9, hickory_proto::op::OpCode::Query);
    resp.add_query(Query::query(name.clone(), RecordType::A));
    for i in 0..3000u32 {
        let ip = Ipv4Addr::from(0x0a00_0000u32 + i);
        resp.add_answer(msg::a_record(&name, 60, ip));
    }
    start();
    let wire = msg::fit_udp(resp, 512).unwrap();
    let (allocs, bytes) = stop();
    assert!(wire.len() <= 512);
    let parsed = msg::decode(&wire).unwrap();
    assert!(parsed.metadata.truncation);
    assert!(!parsed.answers.is_empty());
    // Quadratic pop-and-reencode allocated ~3000 Vecs (>100 MiB). Single-pass stays under 64 KiB.
    assert!(
        bytes < 64 * 1024,
        "fit_udp allocated {bytes} bytes across {allocs} allocations"
    );
}
