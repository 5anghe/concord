use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use concord_common::Address;
use concord_common::quota::{OwnedQuotaGuard, Quota};
use concord_common::sync::lock;
use tokio::sync::mpsc;
use tokio::time::Instant;

const QUEUE: usize = 64;
const DEFRAG_TTL: Duration = Duration::from_secs(10);
const MAX_SESSIONS: u64 = 512;
const MAX_DEFRAG_ENTRIES: u64 = 128;
const MAX_DEFRAG_BYTES: u64 = 512 * 1024;

type DefragKey = (u32, u16);

/// Connection-level budgets enforced by [`Sessions`].
struct SessionLimits {
    max_sessions: u64,
    max_defrag_entries: u64,
    max_defrag_bytes: u64,
    max_packet_bytes: usize,
}

impl Default for SessionLimits {
    fn default() -> Self {
        SessionLimits {
            max_sessions: MAX_SESSIONS,
            max_defrag_entries: MAX_DEFRAG_ENTRIES,
            max_defrag_bytes: MAX_DEFRAG_BYTES,
            max_packet_bytes: usize::from(u16::MAX),
        }
    }
}

/// Heap bytes owned by a stored fragment destination address.
pub trait AddrCost {
    fn heap_bytes(&self) -> usize;
}

impl AddrCost for Address {
    fn heap_bytes(&self) -> usize {
        match self {
            Address::Domain(host, _) if host.is_heap_allocated() => host.capacity(),
            Address::Domain(..) | Address::Socket(_) => 0,
        }
    }
}

impl AddrCost for String {
    fn heap_bytes(&self) -> usize {
        self.capacity()
    }
}

/// `addr` counts only on the first piece of a datagram.
pub struct Fragment<A> {
    pub packet: u16,
    pub index: u8,
    pub total: u8,
    pub addr: Option<A>,
    pub data: Bytes,
}

struct Pending<A> {
    total: u8,
    pieces: Vec<(u8, Bytes)>,
    payload_bytes: usize,
    addr: Option<A>,
    seq: u64,
    bytes: OwnedQuotaGuard,
}

fn addr_cost<A: AddrCost>(part: &Fragment<A>) -> usize {
    if part.index == 0 {
        part.addr.as_ref().map_or(0, AddrCost::heap_bytes)
    } else {
        0
    }
}

fn slot_bytes(slots: usize) -> usize {
    slots.saturating_mul(size_of::<(u8, Bytes)>())
}

fn piece_bytes<A: AddrCost>(part: &Fragment<A>, slots: usize) -> usize {
    slot_bytes(slots)
        .saturating_add(part.data.len())
        .saturating_add(addr_cost(part))
}

impl<A> Pending<A> {
    fn push_owned(&mut self, part: Fragment<A>) {
        if part.index == 0 {
            self.addr = part.addr;
        }
        self.payload_bytes = self.payload_bytes.saturating_add(part.data.len());
        self.pieces
            .push((part.index, Bytes::copy_from_slice(&part.data)));
    }
}

struct DefragTable<A> {
    pending: HashMap<DefragKey, Pending<A>>,
    order: VecDeque<(Instant, DefragKey, u64)>,
    next_seq: u64,
    max_entries: usize,
    bytes_quota: Arc<Quota>,
}

fn entry_matches<A>(pending: &HashMap<DefragKey, Pending<A>>, key: DefragKey, seq: u64) -> bool {
    pending.get(&key).is_some_and(|p| p.seq == seq)
}

fn record_expiry(
    order: &mut VecDeque<(Instant, DefragKey, u64)>,
    next_seq: &mut u64,
    key: DefragKey,
    now: Instant,
) -> u64 {
    let seq = *next_seq;
    *next_seq = next_seq.wrapping_add(1);
    order.push_back((now, key, seq));
    seq
}

impl<A: AddrCost> DefragTable<A> {
    fn new(max_entries: usize, bytes_quota: Arc<Quota>) -> Self {
        DefragTable {
            pending: HashMap::new(),
            order: VecDeque::new(),
            next_seq: 1,
            max_entries,
            bytes_quota,
        }
    }

    fn sweep_expired(&mut self, now: Instant) {
        while let Some(&(touched, key, seq)) = self.order.front() {
            if now.duration_since(touched) < DEFRAG_TTL {
                break;
            }
            self.order.pop_front();
            if entry_matches(&self.pending, key, seq) {
                self.pending.remove(&key);
            }
        }
        // Amortize stale-timestamp compaction to O(1) while keeping tombstones bounded at 2x cap.
        let compact_at = self.max_entries.saturating_mul(2).max(16);
        if self.order.len() > compact_at {
            let pending = &self.pending;
            self.order
                .retain(|&(_, key, seq)| entry_matches(pending, key, seq));
        }
    }

    fn feed(
        &mut self,
        key: DefragKey,
        part: Fragment<A>,
        max_packet_bytes: usize,
    ) -> Option<(A, Bytes)> {
        if part.index >= part.total {
            return None;
        }
        let now = Instant::now();
        self.sweep_expired(now);

        if self
            .pending
            .get(&key)
            .is_some_and(|p| p.total != part.total)
        {
            self.pending.remove(&key);
        }

        if let Some(entry) = self.pending.get_mut(&key) {
            let complete = if entry.pieces.iter().any(|(idx, _)| *idx == part.index) {
                false
            } else {
                if entry.payload_bytes.saturating_add(part.data.len()) > max_packet_bytes {
                    self.pending.remove(&key);
                    return None;
                }
                let extra_slots = if entry.pieces.len() == entry.pieces.capacity() {
                    entry
                        .pieces
                        .capacity()
                        .max(1)
                        .min(usize::from(entry.total).saturating_sub(entry.pieces.len()))
                } else {
                    0
                };
                let extra_bytes = piece_bytes(&part, extra_slots);
                if entry
                    .bytes
                    .try_grow(u64::try_from(extra_bytes).unwrap_or(u64::MAX))
                {
                    if extra_slots > 0 {
                        entry.pieces.reserve_exact(extra_slots);
                    }
                    entry.push_owned(part);
                    entry.pieces.len() >= usize::from(entry.total)
                } else {
                    false
                }
            };
            if !complete {
                entry.seq = record_expiry(&mut self.order, &mut self.next_seq, key, now);
                return None;
            }
            let mut done = self.pending.remove(&key)?;
            if done.payload_bytes == 0 {
                return None;
            }
            done.pieces.sort_unstable_by_key(|(idx, _)| *idx);
            let mut whole = Vec::with_capacity(done.payload_bytes);
            for (_, piece) in &done.pieces {
                whole.extend_from_slice(piece);
            }
            return done.addr.map(|addr| (addr, Bytes::from(whole)));
        }

        // Start small so a spoofed total=255 first piece does not preallocate 255 slots.
        let init_cap = usize::from(part.total).min(4);
        let init_bytes = size_of::<Pending<A>>().saturating_add(piece_bytes(&part, init_cap));
        if self.pending.len() >= self.max_entries {
            return None;
        }
        let bytes_guard = self
            .bytes_quota
            .try_acquire_owned(u64::try_from(init_bytes).unwrap_or(u64::MAX))?;
        let seq = record_expiry(&mut self.order, &mut self.next_seq, key, now);
        let mut pending = Pending {
            total: part.total,
            pieces: Vec::with_capacity(init_cap),
            payload_bytes: 0,
            addr: None,
            seq,
            bytes: bytes_guard,
        };
        pending.push_owned(part);
        self.pending.insert(key, pending);
        None
    }

    fn purge_session(&mut self, id: u32) {
        self.pending.retain(|&(sid, _), _| sid != id);
    }

    fn clear(&mut self) {
        self.pending.clear();
        self.order.clear();
    }
}

trait SessionOwner: Send + Sync {
    fn remove_instance(&self, id: u32, generation: u64);
}

struct SessionRelease {
    owner: Weak<dyn SessionOwner>,
    id: u32,
    generation: u64,
}

/// Receives assembled datagrams for one registered session and releases its slot on drop.
pub struct Inbox {
    rx: mpsc::Receiver<(Address, Bytes)>,
    release: SessionRelease,
}

impl Inbox {
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<(Address, Bytes)>> {
        self.rx.poll_recv(cx)
    }
}

impl Drop for Inbox {
    fn drop(&mut self) {
        if let Some(owner) = self.release.owner.upgrade() {
            owner.remove_instance(self.release.id, self.release.generation);
        }
    }
}

struct Entry {
    generation: u64,
    queue: mpsc::Sender<(Address, Bytes)>,
}

struct Entries {
    map: HashMap<u32, Entry>,
    closed: bool,
}

struct SessionsInner<A> {
    entries: Mutex<Entries>,
    defrag: Mutex<DefragTable<A>>,
    next_gen: AtomicU64,
    max_sessions: usize,
    max_packet_bytes: usize,
}

impl<A: AddrCost + Send + 'static> SessionsInner<A> {
    fn evict_locked(&self, entries: &mut Entries, id: u32) {
        if let Some(entry) = entries.map.remove(&id) {
            lock(&self.defrag).purge_session(id);
            drop(entry);
        }
    }
}

impl<A: AddrCost + Send + 'static> SessionOwner for SessionsInner<A> {
    fn remove_instance(&self, id: u32, generation: u64) {
        let mut entries = lock(&self.entries);
        if entries
            .map
            .get(&id)
            .is_some_and(|e| e.generation == generation)
        {
            self.evict_locked(&mut entries, id);
        }
    }
}

pub struct Sessions<A> {
    inner: Arc<SessionsInner<A>>,
}

impl<A: AddrCost + Send + 'static> Default for Sessions<A> {
    fn default() -> Self {
        Self::with_limits(SessionLimits::default())
    }
}

impl<A: AddrCost + Send + 'static> Sessions<A> {
    /// Uses the default connection budgets with a protocol-specific packet limit.
    pub fn new(max_packet_bytes: usize) -> Self {
        Self::with_limits(SessionLimits {
            max_packet_bytes,
            ..SessionLimits::default()
        })
    }

    fn with_limits(limits: SessionLimits) -> Self {
        let bytes_quota = Arc::new(Quota::new(limits.max_defrag_bytes));
        Sessions {
            inner: Arc::new(SessionsInner {
                entries: Mutex::new(Entries {
                    map: HashMap::new(),
                    closed: false,
                }),
                defrag: Mutex::new(DefragTable::new(
                    usize::try_from(limits.max_defrag_entries).unwrap_or(usize::MAX),
                    bytes_quota,
                )),
                next_gen: AtomicU64::new(1),
                max_sessions: usize::try_from(limits.max_sessions).unwrap_or(usize::MAX),
                max_packet_bytes: limits.max_packet_bytes,
            }),
        }
    }

    /// Opens a session under the id `pick` returns; `pick` is told which ids are taken.
    pub fn register(
        &self,
        pick: impl FnOnce(&dyn Fn(u32) -> bool) -> Option<u32>,
    ) -> Option<(u32, Inbox)> {
        let mut entries = lock(&self.inner.entries);
        if entries.closed {
            return None;
        }
        let id = pick(&|id| entries.map.contains_key(&id))?;
        if entries.map.contains_key(&id) || entries.map.len() >= self.inner.max_sessions {
            return None;
        }
        let generation = self.inner.next_gen.fetch_add(1, Ordering::Relaxed);
        let (queue, rx) = mpsc::channel(QUEUE);
        entries.map.insert(id, Entry { generation, queue });
        let owner: Weak<dyn SessionOwner> =
            Arc::downgrade(&(Arc::clone(&self.inner) as Arc<dyn SessionOwner>));
        Some((
            id,
            Inbox {
                rx,
                release: SessionRelease {
                    owner,
                    id,
                    generation,
                },
            },
        ))
    }

    /// Removes the current session registered under `id` (protocol-level Dissociate).
    pub fn remove(&self, id: u32) {
        let mut entries = lock(&self.inner.entries);
        self.inner.evict_locked(&mut entries, id);
    }

    /// Closes admission and clears all active sessions and pending fragments atomically.
    pub fn close(&self) {
        let mut entries = lock(&self.inner.entries);
        entries.closed = true;
        entries.map.clear();
        lock(&self.inner.defrag).clear();
    }

    pub fn deliver(&self, id: u32, part: Fragment<A>, resolve: impl FnOnce(A) -> Option<Address>) {
        if part.data.len() > self.inner.max_packet_bytes {
            return;
        }
        let ready = {
            let entries = lock(&self.inner.entries);
            entries.map.get(&id).and_then(|entry| {
                let queue = entry.queue.clone();
                if part.total <= 1 {
                    part.addr.map(|addr| (queue, addr, part.data))
                } else {
                    // Keep the session live until feed finishes. Eviction purges its
                    // fragments under this same lock before the id can be reused.
                    let key = (id, part.packet);
                    lock(&self.inner.defrag)
                        .feed(key, part, self.inner.max_packet_bytes)
                        .map(|(addr, data)| (queue, addr, data))
                }
            })
        };
        if let Some((queue, addr, data)) = ready
            && let Some(addr) = resolve(addr)
        {
            let _ = queue.try_send((addr, data));
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "unit tests"
)]
mod tests {
    use std::future::poll_fn;
    use std::sync::Barrier;

    use super::*;

    impl AddrCost for &'static str {
        fn heap_bytes(&self) -> usize {
            0
        }
    }

    async fn recv(inbox: &mut Inbox) -> Option<(Address, Bytes)> {
        poll_fn(|cx| inbox.poll_recv(cx)).await
    }

    fn quota_used(quota: &Arc<Quota>) -> u64 {
        let mut lo = 0u64;
        let mut hi = quota.limit();
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            if quota.try_acquire_owned(mid).is_some() {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        quota.limit() - lo
    }

    fn piece_id(
        packet: u16,
        index: u8,
        total: u8,
        addr: Option<&'static str>,
        data: &'static [u8],
    ) -> Fragment<&'static str> {
        Fragment {
            packet,
            index,
            total,
            addr,
            data: Bytes::from_static(data),
        }
    }

    fn piece(
        index: u8,
        total: u8,
        addr: Option<&'static str>,
        data: &'static [u8],
    ) -> Fragment<&'static str> {
        piece_id(9, index, total, addr, data)
    }

    fn resolve(host: &'static str) -> Option<Address> {
        Some(Address::new(host, 53))
    }

    #[tokio::test]
    async fn fragments_join_in_any_order_and_the_first_names_the_address() {
        let sessions = Sessions::<&'static str>::default();
        let (id, mut inbox) = sessions.register(|_| Some(1)).unwrap();
        sessions.deliver(id, piece(2, 3, Some("c"), b"cc"), resolve);
        sessions.deliver(id, piece(1, 3, None, b"bb"), resolve);
        sessions.deliver(id, piece(2, 3, Some("z"), b"zz"), resolve);
        sessions.deliver(id, piece(0, 3, Some("a"), b"aa"), resolve);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let (addr, whole) = match inbox.poll_recv(&mut cx) {
            Poll::Ready(Some(pkt)) => pkt,
            other => panic!("expected reassembled datagram immediately, got {other:?}"),
        };
        assert_eq!(addr, Address::new("a", 53));
        assert_eq!(&whole[..], b"aabbcc");
        assert_eq!(lock(&sessions.inner.defrag).pending.len(), 0);
        assert_eq!(quota_used(&lock(&sessions.inner.defrag).bytes_quota), 0);
    }

    #[tokio::test]
    async fn single_packet_respects_max_packet_bytes_and_stray_index_is_dropped() {
        let sessions = Sessions::<&'static str>::new(4);
        let (id, mut inbox) = sessions.register(|_| Some(1)).unwrap();

        // Single packet within limit passes through zero-copy without touching defrag.
        let backing = Bytes::from(vec![b'x'; 4]);
        let ptr = backing.as_ptr();
        sessions.deliver(
            id,
            Fragment {
                packet: 1,
                index: 0,
                total: 1,
                addr: Some("a"),
                data: backing,
            },
            resolve,
        );
        let (addr, got) = recv(&mut inbox).await.unwrap();
        assert_eq!(addr, Address::new("a", 53));
        assert_eq!(got.as_ptr(), ptr);

        // Single packet exceeding max_packet_bytes is rejected on the common path.
        sessions.deliver(id, piece(0, 1, Some("a"), b"12345"), resolve);
        // Stray fragment index >= total is dropped.
        sessions.deliver(id, piece(2, 2, Some("a"), b"x"), resolve);
        // All-empty fragmented datagram is dropped.
        sessions.deliver(id, piece_id(2, 0, 2, Some("a"), b""), resolve);
        sessions.deliver(id, piece_id(2, 1, 2, None, b""), resolve);

        sessions.close();
        assert!(recv(&mut inbox).await.is_none());
        assert_eq!(lock(&sessions.inner.defrag).pending.len(), 0);
        assert_eq!(quota_used(&lock(&sessions.inner.defrag).bytes_quota), 0);
    }

    #[tokio::test]
    async fn a_session_gets_its_datagrams_and_a_taken_id_is_skipped() {
        let sessions = Sessions::<&'static str>::default();
        let (first, mut a) = sessions.register(|taken| (!taken(1)).then_some(1)).unwrap();
        let (second, mut b) = sessions
            .register(|taken| (1..).find(|id| !taken(*id)))
            .unwrap();
        assert_eq!((first, second), (1, 2));
        sessions.deliver(second, piece(0, 1, Some("b"), b"hi"), resolve);
        let (addr, data) = recv(&mut b).await.unwrap();
        assert_eq!((addr, &data[..]), (Address::new("b", 53), &b"hi"[..]));
        sessions.close();
        assert!(recv(&mut a).await.is_none());
    }

    #[tokio::test]
    async fn session_quota_enforces_cap_releases_and_readmits() {
        let sessions = Sessions::<&'static str>::with_limits(SessionLimits {
            max_sessions: 2,
            ..SessionLimits::default()
        });
        assert_eq!(sessions.inner.max_sessions, 2);
        let (_, inbox1) = sessions.register(|_| Some(1)).unwrap();
        let (_, inbox2) = sessions.register(|_| Some(2)).unwrap();
        assert!(sessions.register(|_| Some(3)).is_none());
        assert_eq!(lock(&sessions.inner.entries).map.len(), 2);

        // Dropping an Inbox releases its exact slot and returns quota.
        drop(inbox1);
        assert_eq!(lock(&sessions.inner.entries).map.len(), 1);
        let (_, _inbox3) = sessions.register(|_| Some(3)).unwrap();
        assert_eq!(lock(&sessions.inner.entries).map.len(), 2);

        drop(inbox2);
        assert_eq!(lock(&sessions.inner.entries).map.len(), 1);
        sessions.close();
        assert_eq!(lock(&sessions.inner.entries).map.len(), 0);
    }

    #[tokio::test]
    async fn close_atomically_blocks_concurrent_register_and_zeros_all_quotas() {
        let sessions = Arc::new(Sessions::<&'static str>::default());
        let (id, _inbox) = sessions.register(|_| Some(1)).unwrap();
        sessions.deliver(id, piece_id(10, 0, 3, Some("a"), b"hello"), resolve);

        let ready = Arc::new(Barrier::new(2));
        let after_close = Arc::new(Barrier::new(2));
        let s_worker = Arc::clone(&sessions);
        let r_worker = Arc::clone(&ready);
        let a_worker = Arc::clone(&after_close);

        let handle = std::thread::spawn(move || {
            r_worker.wait();
            a_worker.wait();
            // Simulate a late handle_uni task arriving at register/deliver right after close().
            let reg = s_worker.register(|_| Some(2));
            s_worker.deliver(1, piece_id(10, 1, 3, None, b"world"), resolve);
            reg.is_none()
        });

        ready.wait();
        sessions.close();
        after_close.wait();
        assert!(handle.join().unwrap(), "register after close must fail");
        assert!(sessions.register(|_| Some(3)).is_none());
        assert_eq!(lock(&sessions.inner.entries).map.len(), 0);
        assert_eq!(lock(&sessions.inner.defrag).pending.len(), 0);
        assert_eq!(quota_used(&lock(&sessions.inner.defrag).bytes_quota), 0);
    }

    #[tokio::test]
    async fn recreated_session_inherits_neither_fragments_nor_inbox_release() {
        let sessions = Sessions::<&'static str>::default();
        let (_, old_inbox) = sessions.register(|_| Some(7)).unwrap();
        sessions.deliver(7, piece(0, 2, Some("old"), b"old"), resolve);
        sessions.remove(7);
        let (_, mut new_inbox) = sessions.register(|_| Some(7)).unwrap();

        drop(old_inbox);
        sessions.deliver(7, piece(1, 2, None, b"live"), resolve);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(new_inbox.poll_recv(&mut cx).is_pending());

        sessions.deliver(7, piece(0, 2, Some("ok"), b"still "), resolve);
        let Poll::Ready(Some((addr, data))) = new_inbox.poll_recv(&mut cx) else {
            panic!("recreated session did not receive its datagram");
        };
        assert_eq!(
            (addr, &data[..]),
            (Address::new("ok", 53), &b"still live"[..])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn defrag_enforces_entry_and_byte_quotas_and_expires_across_sessions() {
        let sessions = Sessions::<&'static str>::with_limits(SessionLimits {
            max_sessions: 4,
            max_defrag_entries: 2,
            max_defrag_bytes: 16 * 1024,
            max_packet_bytes: 4096,
        });
        let (s1, mut i1) = sessions.register(|_| Some(1)).unwrap();
        let (s2, _i2) = sessions.register(|_| Some(2)).unwrap();

        // Fill connection-level defrag entry cap (2) across two sessions.
        sessions.deliver(s1, piece_id(1, 0, 2, Some("a"), b"aa"), resolve);
        sessions.deliver(s2, piece_id(1, 0, 2, Some("b"), b"bb"), resolve);
        assert_eq!(lock(&sessions.inner.defrag).pending.len(), 2);

        // Third concurrent fragmented packet is rejected by entry cap.
        sessions.deliver(s1, piece_id(2, 0, 2, Some("c"), b"cc"), resolve);
        sessions.deliver(s1, piece_id(2, 1, 2, None, b"dd"), resolve);
        assert_eq!(lock(&sessions.inner.defrag).pending.len(), 2);

        // Duplicate fragment at 8s refreshes s1's idle deadline (matching upstream WithUpdateAgeOnGet),
        // while s2 remains untouched since t=0.
        tokio::time::advance(Duration::from_secs(8)).await;
        sessions.deliver(s1, piece_id(1, 0, 2, Some("a"), b"aa"), resolve);

        // At 11s (> DEFRAG_TTL = 10s), untouched s2 expires while s1 stays alive until t=18s,
        // freeing one entry slot for a fresh packet.
        tokio::time::advance(Duration::from_secs(3)).await;
        sessions.deliver(s1, piece_id(3, 0, 2, Some("d"), b"hi"), resolve);
        assert_eq!(lock(&sessions.inner.defrag).pending.len(), 2);
        sessions.deliver(s1, piece_id(3, 1, 2, None, b"!"), resolve);
        let (addr, data) = recv(&mut i1).await.unwrap();
        assert_eq!((addr, &data[..]), (Address::new("d", 53), &b"hi!"[..]));
        assert_eq!(lock(&sessions.inner.defrag).pending.len(), 1);

        // At 18s (10s after s1's t=8s refresh), s1's incomplete entry also expires.
        tokio::time::advance(Duration::from_secs(7)).await;
        sessions.deliver(s1, piece_id(4, 0, 2, Some("e"), b"part"), resolve);
        assert_eq!(lock(&sessions.inner.defrag).pending.len(), 1);
        assert!(quota_used(&lock(&sessions.inner.defrag).bytes_quota) > 0);
        // Removing a session purges its pending fragments and returns all quotas.
        sessions.remove(s1);
        assert!(recv(&mut i1).await.is_none());
        assert_eq!(lock(&sessions.inner.defrag).pending.len(), 0);
        assert_eq!(quota_used(&lock(&sessions.inner.defrag).bytes_quota), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn fragments_with_per_piece_gap_under_ttl_reassemble_past_total_ttl() {
        let sessions = Sessions::<&'static str>::default();
        let (sid, mut inbox) = sessions.register(|_| Some(1)).unwrap();

        // Each inter-fragment gap (6s) is under DEFRAG_TTL (10s), while total duration (12s) exceeds it.
        sessions.deliver(sid, piece_id(7, 0, 3, Some("slow"), b"aa"), resolve);
        tokio::time::advance(Duration::from_secs(6)).await;
        sessions.deliver(sid, piece_id(7, 1, 3, None, b"bb"), resolve);
        tokio::time::advance(Duration::from_secs(6)).await;
        sessions.deliver(sid, piece_id(7, 2, 3, None, b"cc"), resolve);

        let mut cx = Context::from_waker(std::task::Waker::noop());
        let (addr, whole) = match inbox.poll_recv(&mut cx) {
            Poll::Ready(Some(pkt)) => pkt,
            other => panic!("expected reassembled datagram immediately, got {other:?}"),
        };
        assert_eq!(addr, Address::new("slow", 53));
        assert_eq!(&whole[..], b"aabbcc");
        assert_eq!(lock(&sessions.inner.defrag).pending.len(), 0);
        assert_eq!(quota_used(&lock(&sessions.inner.defrag).bytes_quota), 0);

        // A gap reaching DEFRAG_TTL still expires the incomplete packet and releases its quotas.
        sessions.deliver(sid, piece_id(8, 0, 3, Some("late"), b"xx"), resolve);
        tokio::time::advance(Duration::from_secs(6)).await;
        sessions.deliver(sid, piece_id(8, 1, 3, None, b"yy"), resolve);
        tokio::time::advance(DEFRAG_TTL).await;
        sessions.deliver(sid, piece_id(8, 2, 3, None, b"zz"), resolve);
        assert_eq!(lock(&sessions.inner.defrag).pending.len(), 1);

        sessions.close();
        assert!(recv(&mut inbox).await.is_none());
        assert_eq!(lock(&sessions.inner.defrag).pending.len(), 0);
        assert_eq!(quota_used(&lock(&sessions.inner.defrag).bytes_quota), 0);
    }

    #[test]
    fn default_session_limits_match_derived_budgets() {
        let limits = SessionLimits::default();
        assert_eq!(limits.max_sessions, 512);
        assert_eq!(limits.max_defrag_entries, 128);
        assert_eq!(limits.max_defrag_bytes, 524_288);
        assert_eq!(limits.max_packet_bytes, usize::from(u16::MAX));
    }

    #[tokio::test]
    async fn defrag_detaches_sliced_buffers_and_accounts_real_vec_capacity() {
        let base_overhead = size_of::<Pending<&'static str>>() + slot_bytes(4);
        // Room for initial 4-slot Pending + 4 pieces of 1 byte, NOT enough for growth to 8 slots.
        let limit = u64::try_from(base_overhead + 10).unwrap();
        let sessions = Sessions::<&'static str>::with_limits(SessionLimits {
            max_sessions: 2,
            max_defrag_entries: 4,
            max_defrag_bytes: limit,
            max_packet_bytes: 64,
        });
        let (sid, _inbox) = sessions.register(|_| Some(1)).unwrap();

        // Feed a 1-byte slice backed by a 64 KiB buffer (simulating quinn's receive slab).
        let slab = Bytes::from(vec![0xAB; 64 * 1024]);
        let slab_start = slab.as_ptr() as usize;
        let slab_end = slab_start + slab.len();

        for idx in 0..4u8 {
            let slice = slab.slice(usize::from(idx)..usize::from(idx) + 1);
            sessions.deliver(
                sid,
                Fragment {
                    packet: 1,
                    index: idx,
                    total: 255,
                    addr: (idx == 0).then_some("a"),
                    data: slice,
                },
                resolve,
            );
        }

        {
            let defrag = lock(&sessions.inner.defrag);
            let entry = defrag.pending.get(&(sid, 1)).unwrap();
            assert_eq!(entry.pieces.len(), 4);
            assert_eq!(entry.pieces.capacity(), 4);
            for (_, stored) in &entry.pieces {
                let p = stored.as_ptr() as usize;
                assert!(
                    !(slab_start..slab_end).contains(&p),
                    "stored fragment retained the 64 KiB backing slab"
                );
            }
            let actual_resident = size_of::<Pending<&'static str>>()
                + slot_bytes(entry.pieces.capacity())
                + entry.payload_bytes;
            let charged = quota_used(&defrag.bytes_quota);
            assert!(
                charged >= u64::try_from(actual_resident).unwrap(),
                "charged {charged} < actual resident {actual_resident}"
            );
        }

        // The 5th piece triggers Vec growth from 4 to 8 slots (+4 * size_of::<(u8, Bytes)>()),
        // which exceeds `limit` and MUST be rejected without growing or mutating pending.
        let used_before = quota_used(&lock(&sessions.inner.defrag).bytes_quota);
        sessions.deliver(
            sid,
            Fragment {
                packet: 1,
                index: 4,
                total: 255,
                addr: None,
                data: slab.slice(4..5),
            },
            resolve,
        );
        {
            let defrag = lock(&sessions.inner.defrag);
            let entry = defrag.pending.get(&(sid, 1)).unwrap();
            assert_eq!(quota_used(&defrag.bytes_quota), used_before);
            assert_eq!(entry.pieces.len(), 4);
            assert_eq!(entry.pieces.capacity(), 4);
            assert_eq!(entry.payload_bytes, 4);
        }

        sessions.close();
        assert_eq!(lock(&sessions.inner.defrag).pending.len(), 0);
        assert_eq!(quota_used(&lock(&sessions.inner.defrag).bytes_quota), 0);

        // String addresses with spare capacity (e.g. from lossy UTF-8 decode) charge full capacity.
        let mut spare = String::with_capacity(200);
        spare.push_str("a:53");
        let cap = spare.capacity();
        assert!(cap >= 200);
        let str_sessions = Sessions::<String>::default();
        let (s, _inb) = str_sessions.register(|_| Some(1)).unwrap();
        str_sessions.deliver(
            s,
            Fragment {
                packet: 1,
                index: 0,
                total: 2,
                addr: Some(spare),
                data: Bytes::from_static(b"x"),
            },
            |a| Address::parse(&a),
        );
        let charged = quota_used(&lock(&str_sessions.inner.defrag).bytes_quota);
        let expected_min = size_of::<Pending<String>>() + slot_bytes(2) + 1 + cap;
        assert!(
            charged >= u64::try_from(expected_min).unwrap(),
            "charged {charged} < expected {expected_min}"
        );
        str_sessions.close();
        assert_eq!(quota_used(&lock(&str_sessions.inner.defrag).bytes_quota), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn quota_rejected_fragment_still_refreshes_existing_entry_for_retransmit() {
        let one_entry = size_of::<Pending<&'static str>>() + slot_bytes(2) + 4;
        // Budget holds two 4-byte pending packets (A and B), but not A's 64-byte second piece while B lives.
        let limit = u64::try_from(one_entry * 2 + 16).unwrap();
        let sessions = Sessions::<&'static str>::with_limits(SessionLimits {
            max_sessions: 4,
            max_defrag_entries: 4,
            max_defrag_bytes: limit,
            max_packet_bytes: 256,
        });
        let (sa, mut inbox_a) = sessions.register(|_| Some(1)).unwrap();
        let (sb, _inbox_b) = sessions.register(|_| Some(2)).unwrap();

        sessions.deliver(
            sa,
            Fragment {
                packet: 1,
                index: 0,
                total: 2,
                addr: Some("a"),
                data: Bytes::from_static(b"head"),
            },
            resolve,
        );
        sessions.deliver(
            sb,
            Fragment {
                packet: 1,
                index: 0,
                total: 2,
                addr: Some("b"),
                data: Bytes::from_static(b"hold"),
            },
            resolve,
        );
        let used_before = quota_used(&lock(&sessions.inner.defrag).bytes_quota);

        tokio::time::advance(Duration::from_secs(8)).await;
        // Valid new piece for A exceeds remaining byte quota: dropped without growing A, yet refreshes A's TTL.
        sessions.deliver(
            sa,
            Fragment {
                packet: 1,
                index: 1,
                total: 2,
                addr: None,
                data: Bytes::from(vec![b'x'; 64]),
            },
            resolve,
        );
        assert_eq!(
            quota_used(&lock(&sessions.inner.defrag).bytes_quota),
            used_before
        );
        assert_eq!(lock(&sessions.inner.defrag).pending.len(), 2);

        // Release B at t=9s so byte quota becomes available.
        tokio::time::advance(Duration::from_secs(1)).await;
        sessions.remove(sb);

        // At t=11s (> 10s since t=0, only 3s since t=8s rejected arrival), retransmitted piece completes A.
        tokio::time::advance(Duration::from_secs(2)).await;
        sessions.deliver(
            sa,
            Fragment {
                packet: 1,
                index: 1,
                total: 2,
                addr: None,
                data: Bytes::from(vec![b'x'; 64]),
            },
            resolve,
        );
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let (addr, payload) = match inbox_a.poll_recv(&mut cx) {
            Poll::Ready(Some(item)) => item,
            other => {
                panic!("expected reassembled packet after quota-rejected refresh, got {other:?}")
            }
        };
        assert_eq!(addr, Address::new("a", 53));
        assert_eq!(payload.len(), 68);
        assert_eq!(&payload[..4], b"head");
    }

    #[tokio::test(start_paused = true)]
    async fn same_tick_replacement_compacts_to_one_expiry_record_per_live_key() {
        let sessions = Sessions::<&'static str>::with_limits(SessionLimits {
            max_sessions: 2,
            max_defrag_entries: 4,
            max_defrag_bytes: 64 * 1024,
            max_packet_bytes: 1024,
        });
        let (sid, mut inbox) = sessions.register(|_| Some(1)).unwrap();

        // Replace the same key 40 times within the exact same paused Instant by alternating `total`.
        for i in 0..40u8 {
            let total = if i % 2 == 0 { 2 } else { 3 };
            sessions.deliver(
                sid,
                Fragment {
                    packet: 7,
                    index: 0,
                    total,
                    addr: Some("a"),
                    data: Bytes::from_static(b"p0"),
                },
                resolve,
            );
        }
        {
            let defrag = lock(&sessions.inner.defrag);
            assert_eq!(defrag.pending.len(), 1);
            assert!(
                defrag.order.len() <= 16,
                "same-tick replacements were not compacted: order.len()={}",
                defrag.order.len()
            );
        }

        // Cross the compaction threshold again via later-tick refreshes and verify exact 10s expiry.
        for _ in 0..20 {
            tokio::time::advance(Duration::from_secs(1)).await;
            sessions.deliver(
                sid,
                Fragment {
                    packet: 7,
                    index: 0,
                    total: 3,
                    addr: Some("a"),
                    data: Bytes::from_static(b"p0"),
                },
                resolve,
            );
        }
        {
            let defrag = lock(&sessions.inner.defrag);
            assert_eq!(defrag.pending.len(), 1);
            assert!(
                defrag.order.len() <= 16,
                "refresh tombstones were not compacted: order.len()={}",
                defrag.order.len()
            );
        }

        tokio::time::advance(DEFRAG_TTL - Duration::from_secs(1)).await;
        sessions.deliver(
            sid,
            Fragment {
                packet: 7,
                index: 1,
                total: 3,
                addr: None,
                data: Bytes::from_static(b"p1"),
            },
            resolve,
        );
        sessions.deliver(
            sid,
            Fragment {
                packet: 7,
                index: 2,
                total: 3,
                addr: None,
                data: Bytes::from_static(b"p2"),
            },
            resolve,
        );
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let (_, payload) = match inbox.poll_recv(&mut cx) {
            Poll::Ready(Some(item)) => item,
            other => panic!("expected reassembled packet after compacted refreshes, got {other:?}"),
        };
        assert_eq!(&payload[..], b"p0p1p2");
    }

    #[test]
    fn address_addr_cost_distinguishes_inline_and_heap_domains() {
        let inline = Address::new("a.test", 53);
        let Address::Domain(ref inline_host, _) = inline else {
            panic!("expected domain");
        };
        assert!(!inline_host.is_heap_allocated());
        assert_eq!(inline.heap_bytes(), 0);

        let long = Address::new("a-very-long-domain-name-exceeding-24-bytes.example.com", 53);
        let Address::Domain(ref long_host, _) = long else {
            panic!("expected domain");
        };
        assert!(long_host.is_heap_allocated());
        assert_eq!(long.heap_bytes(), long_host.capacity());
        assert!(long.heap_bytes() >= long_host.len());

        let sock = Address::new("1.1.1.1", 53);
        assert_eq!(sock.heap_bytes(), 0);
    }
}
