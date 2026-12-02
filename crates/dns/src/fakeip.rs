use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use concord_common::sync::lock;
use tokio::sync::Notify;

use concord_config::net::IpCidr;

use crate::DnsError;
use crate::lru::LruCache;

pub(crate) const STORE_SIZE: usize = 1000;
/// mihomo's cache file keeps every address of the range; a v6 range is too wide to
/// hold in memory, so a stored pool keeps at most this many.
pub(crate) const STORED_SIZE: usize = 1 << 16;
const SNAPSHOT_MAGIC: &[u8; 4] = b"CFI1";
pub const CACHE_MAGIC: &[u8; 4] = b"CFI2";
const FRAME_SNAPSHOT: u8 = 1;
const FRAME_DELTA: u8 = 2;

fn to_bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

fn from_bits(bits: u128, v6: bool) -> IpAddr {
    if v6 {
        IpAddr::V6(Ipv6Addr::from(bits))
    } else {
        IpAddr::V4(Ipv4Addr::from(u32::try_from(bits).unwrap_or(u32::MAX)))
    }
}

struct PoolState {
    offset: u128,
    cycle: bool,
    by_host: LruCache<String, IpAddr>,
    by_ip: LruCache<IpAddr, String>,
    version: u64,
    saved: u64,
    snapshot_required_at: u64,
    pending_deltas: VecDeque<(u64, IpAddr, String)>,
    capacity: usize,
}

fn insert_mapping(state: &mut PoolState, ip: IpAddr, host: String) {
    if let Some(old_host) = state.by_ip.remove(&ip) {
        state.by_host.remove(&old_host);
    }
    if let Some(old_ip) = state.by_host.remove(&host) {
        state.by_ip.remove(&old_ip);
    }
    state.by_ip.insert(ip, host.clone());
    state.by_host.insert(host, ip);
}

/// Fake addresses handed out in order from `network + 4`, recycling the oldest
/// when the range wraps.
pub struct FakeIpPool {
    v6: bool,
    network: IpCidr,
    gateway: u128,
    first: u128,
    last: u128,
    state: Mutex<PoolState>,
    changed: Notify,
}

impl FakeIpPool {
    pub fn new(network: IpCidr) -> Result<Self, DnsError> {
        Self::with_size(network, STORE_SIZE)
    }

    pub fn with_size(network: IpCidr, size: usize) -> Result<Self, DnsError> {
        let v6 = !network.is_ipv4();
        let width: u32 = if v6 { 128 } else { 32 };
        let prefix = u32::from(network.prefix).min(width);
        let host_bits = width - prefix;
        let span = if host_bits >= 128 {
            u128::MAX
        } else {
            (1u128 << host_bits) - 1
        };
        let base = to_bits(network.addr) & !span;
        let gateway = base.saturating_add(1);
        let first = gateway.saturating_add(3);
        let last = base | span;
        if first >= last {
            return Err(DnsError::config("ipnet don't have valid ip"));
        }
        Ok(FakeIpPool {
            v6,
            network,
            gateway,
            first,
            last,
            state: Mutex::new(PoolState {
                offset: first - 1,
                cycle: false,
                by_host: LruCache::new(size),
                by_ip: LruCache::new(size),
                version: 0,
                saved: 0,
                snapshot_required_at: 0,
                pending_deltas: VecDeque::new(),
                capacity: size,
            }),
            changed: Notify::new(),
        })
    }

    pub fn gateway(&self) -> IpAddr {
        from_bits(self.gateway, self.v6)
    }

    pub fn broadcast(&self) -> IpAddr {
        from_bits(self.last, self.v6)
    }

    pub fn network(&self) -> IpCidr {
        self.network
    }

    pub fn lookup(&self, host: &str) -> Option<IpAddr> {
        let host = host.to_ascii_lowercase();
        let mut state = lock(&self.state);
        if let Some(ip) = state.by_host.get(&host).copied() {
            state.by_ip.get(&ip);
            return Some(ip);
        }
        match state.offset.checked_add(1) {
            Some(next) if next < self.last => state.offset = next,
            _ => {
                state.cycle = true;
                state.offset = self.first;
            }
        }
        let ip = from_bits(state.offset, self.v6);
        insert_mapping(&mut state, ip, host.clone());
        self.mark_changed(&mut state);
        let version = state.version;
        if state.pending_deltas.len() >= state.capacity {
            state.pending_deltas.clear();
            state.snapshot_required_at = version;
        } else {
            state.pending_deltas.push_back((version, ip, host));
        }
        Some(ip)
    }

    pub fn look_back(&self, ip: IpAddr) -> Option<String> {
        let mut state = lock(&self.state);
        let host = state.by_ip.get(&ip).cloned()?;
        state.by_host.get(&host);
        Some(host)
    }

    pub fn exists(&self, ip: IpAddr) -> bool {
        lock(&self.state).by_ip.contains(&ip)
    }

    fn hands_out(&self, ip: IpAddr) -> bool {
        ip.is_ipv6() == self.v6 && (self.first..self.last).contains(&to_bits(ip))
    }

    /// In the range and neither the gateway nor the broadcast address.
    pub fn is_fake(&self, ip: IpAddr) -> bool {
        self.network.contains(ip) && to_bits(ip) != self.gateway && to_bits(ip) != self.last
    }

    pub fn is_broadcast(&self, ip: IpAddr) -> bool {
        to_bits(ip) == self.last && self.network.contains(ip)
    }

    pub fn flush(&self) {
        {
            let mut state = lock(&self.state);
            state.by_host.clear();
            state.by_ip.clear();
            state.pending_deltas.clear();
            state.cycle = false;
            state.offset = self.first - 1;
            self.mark_changed(&mut state);
            state.snapshot_required_at = state.version;
        }
    }

    pub fn is_empty(&self) -> bool {
        lock(&self.state).by_ip.is_empty()
    }

    pub fn has_pending(&self) -> bool {
        let state = lock(&self.state);
        state.version > state.saved
    }

    pub fn version(&self) -> u64 {
        lock(&self.state).version
    }

    /// Pending delta frame since the last save, or `None` when no changes are pending or a full
    /// snapshot is required (after `flush`, `adopt`, or delta-queue overflow).
    pub fn pending_delta(&self) -> Option<(u64, Vec<u8>)> {
        let state = lock(&self.state);
        if state.version <= state.saved
            || state.snapshot_required_at > state.saved
            || state.pending_deltas.is_empty()
        {
            return None;
        }
        Some((state.version, self.encode_delta_frame(&state)))
    }

    pub fn pending_snapshot(&self) -> (u64, Vec<u8>) {
        let state = lock(&self.state);
        (state.version, self.encode_snapshot_frame(&state))
    }

    /// The change a snapshot or delta included is on disk.
    pub fn mark_saved(&self, version: u64) {
        {
            let mut state = lock(&self.state);
            state.saved = state.saved.max(version);
            while state
                .pending_deltas
                .front()
                .is_some_and(|(v, _, _)| *v <= state.saved)
            {
                state.pending_deltas.pop_front();
            }
            if state.pending_deltas.is_empty() {
                state.pending_deltas.shrink_to_fit();
            }
        }
    }

    /// Completes once after any number of changes made since the last time it completed.
    pub async fn changed(&self) {
        self.changed.notified().await;
    }

    fn mark_changed(&self, state: &mut PoolState) {
        state.version += 1;
        self.changed.notify_one();
    }

    #[cfg(test)]
    fn legacy_snapshot(&self) -> Vec<u8> {
        let state = lock(&self.state);
        let mut out = Vec::new();
        out.extend_from_slice(SNAPSHOT_MAGIC);
        self.encode_snapshot_body(&state, &mut out);
        out
    }

    fn encode_snapshot_frame(&self, state: &PoolState) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(FRAME_SNAPSHOT);
        self.encode_snapshot_body(state, &mut out);
        out
    }

    fn encode_snapshot_body(&self, state: &PoolState, out: &mut Vec<u8>) {
        for bits in [self.first, self.last, state.offset] {
            out.extend_from_slice(&bits.to_le_bytes());
        }
        out.push(u8::from(state.cycle));
        for (ip, host) in state.by_ip.entries_oldest_first() {
            encode_entry(ip, host, out);
        }
    }

    fn encode_delta_frame(&self, state: &PoolState) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(FRAME_DELTA);
        out.extend_from_slice(&state.offset.to_le_bytes());
        out.push(u8::from(state.cycle));
        for (_, ip, host) in &state.pending_deltas {
            encode_entry(*ip, host, &mut out);
        }
        out
    }

    /// Takes a legacy `CFI1` snapshot of this same range only: mihomo flushes a store whose
    /// cursor lies outside the range, and a malformed one is no better.
    pub fn restore(&self, bytes: &[u8]) -> bool {
        let Some(rest) = bytes.strip_prefix(SNAPSHOT_MAGIC) else {
            return false;
        };
        let Some(entries) = self.parse_snapshot_body(rest) else {
            return false;
        };
        let mut state = lock(&self.state);
        apply_snapshot(&mut state, entries);
        true
    }

    /// Replays a `CFI2` snapshot frame followed by zero or more delta frames. Returns `None` if
    /// the snapshot frame is missing or invalid, or `Some(consumed)` with the number of frames
    /// applied (`consumed < frames.len()` signals replay stopped at an unparseable delta frame).
    pub fn restore_frames(&self, frames: &[impl AsRef<[u8]>]) -> Option<usize> {
        let (first, deltas) = frames.split_first()?;
        let (&FRAME_SNAPSHOT, body) = first.as_ref().split_first()? else {
            return None;
        };
        let snapshot = self.parse_snapshot_body(body)?;
        let mut state = lock(&self.state);
        apply_snapshot(&mut state, snapshot);
        let mut consumed = 1;
        for frame in deltas {
            let Some(delta) = self.parse_delta_frame(frame.as_ref()) else {
                break;
            };
            for (ip, host) in delta.mappings {
                insert_mapping(&mut state, ip, host);
            }
            state.offset = delta.offset;
            state.cycle = delta.cycle;
            consumed += 1;
        }
        Some(consumed)
    }

    fn valid_cursor(&self, offset: u128) -> bool {
        offset >= self.first - 1 && offset < self.last
    }

    fn parse_snapshot_body(&self, mut rest: &[u8]) -> Option<Snapshot> {
        let mut bits = || -> Option<u128> {
            let (head, tail) = rest.split_first_chunk::<16>()?;
            rest = tail;
            Some(u128::from_le_bytes(*head))
        };
        let (first, last, offset) = (bits()?, bits()?, bits()?);
        if first != self.first || last != self.last || !self.valid_cursor(offset) {
            return None;
        }
        let (&cycle, rest) = rest.split_first()?;
        let mappings = self.parse_entries(rest, false)?;
        Some(Snapshot {
            offset,
            cycle: cycle != 0,
            mappings,
        })
    }

    fn parse_delta_frame(&self, bytes: &[u8]) -> Option<Snapshot> {
        let (&FRAME_DELTA, rest) = bytes.split_first()? else {
            return None;
        };
        let (offset, rest) = rest.split_first_chunk::<16>()?;
        let offset = u128::from_le_bytes(*offset);
        if !self.valid_cursor(offset) {
            return None;
        }
        let (&cycle, rest) = rest.split_first()?;
        let mappings = self.parse_entries(rest, true)?;
        Some(Snapshot {
            offset,
            cycle: cycle != 0,
            mappings,
        })
    }

    fn parse_entries(&self, mut rest: &[u8], strict_range: bool) -> Option<Vec<(IpAddr, String)>> {
        let mut mappings = Vec::new();
        while !rest.is_empty() {
            let (ip, tail) = rest.split_first_chunk::<16>()?;
            let (len, tail) = tail.split_first_chunk::<2>()?;
            let (host, tail) = tail.split_at_checked(usize::from(u16::from_le_bytes(*len)))?;
            rest = tail;
            let ip = u128::from_le_bytes(*ip);
            if (self.first..self.last).contains(&ip) {
                mappings.push((
                    from_bits(ip, self.v6),
                    std::str::from_utf8(host).ok()?.to_owned(),
                ));
            } else if strict_range {
                return None;
            }
        }
        Some(mappings)
    }

    /// Carries over the mappings of the previous configuration's pool whose addresses this
    /// one hands out; the allocation cursor follows only for the same range.
    pub fn adopt(&self, old: &FakeIpPool) {
        if std::ptr::eq(self, old) {
            return;
        }
        let mut mine = lock(&self.state);
        let theirs = lock(&old.state);
        mine.by_host.clear();
        mine.by_ip.clear();
        mine.pending_deltas.clear();
        for (host, ip) in theirs.by_host.entries_oldest_first() {
            if self.hands_out(*ip) {
                mine.by_host.insert(host, *ip);
            }
        }
        for (ip, host) in theirs.by_ip.entries_oldest_first() {
            if self.hands_out(ip) {
                mine.by_ip.insert(ip, host.clone());
            }
        }
        if old.first == self.first && old.last == self.last {
            mine.offset = theirs.offset;
            mine.cycle = theirs.cycle;
        }
        self.mark_changed(&mut mine);
        mine.snapshot_required_at = mine.version;
    }
}

fn encode_entry(ip: IpAddr, host: &str, out: &mut Vec<u8>) {
    let Ok(len) = u16::try_from(host.len()) else {
        return;
    };
    out.extend_from_slice(&to_bits(ip).to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(host.as_bytes());
}

fn apply_snapshot(state: &mut PoolState, entries: Snapshot) {
    state.by_host.clear();
    state.by_ip.clear();
    state.pending_deltas.clear();
    (state.offset, state.cycle) = (entries.offset, entries.cycle);
    for (ip, host) in entries.mappings {
        state.by_host.insert(host.clone(), ip);
        state.by_ip.insert(ip, host);
    }
}

struct Snapshot {
    offset: u128,
    cycle: bool,
    mappings: Vec<(IpAddr, String)>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(cidr: &str) -> FakeIpPool {
        FakeIpPool::new(IpCidr::parse(cidr).unwrap()).unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn allocation_starts_at_network_plus_four_and_is_stable() {
        let pool = pool("192.168.0.1/29");
        assert_eq!(pool.gateway(), ip("192.168.0.1"));
        assert_eq!(pool.broadcast(), ip("192.168.0.7"));
        let first = pool.lookup("foo.com").unwrap();
        assert_eq!(first, ip("192.168.0.4"));
        assert_eq!(pool.lookup("foo.com"), Some(first));
        assert_eq!(pool.lookup("FOO.com"), Some(first));
        assert_eq!(pool.look_back(first).as_deref(), Some("foo.com"));
        assert!(pool.exists(first));
        assert_eq!(pool.lookup("bar.com").unwrap(), ip("192.168.0.5"));
    }

    #[test]
    fn the_range_wraps_and_recycles_the_oldest_address() {
        let pool = pool("192.168.0.1/29");
        let a = pool.lookup("a.com").unwrap();
        let b = pool.lookup("b.com").unwrap();
        let c = pool.lookup("c.com").unwrap();
        assert_eq!(
            (a, b, c),
            (ip("192.168.0.4"), ip("192.168.0.5"), ip("192.168.0.6"))
        );
        let d = pool.lookup("d.com").unwrap();
        assert_eq!(d, ip("192.168.0.4"));
        assert_eq!(pool.look_back(d).as_deref(), Some("d.com"));
        assert_ne!(pool.lookup("a.com"), Some(a));
    }

    #[test]
    fn cycling_reuses_the_first_address_for_the_next_host() {
        let pool = pool("192.168.0.16/28");
        let foo = pool.lookup("foo.com").unwrap();
        let bar = pool.lookup("bar.com").unwrap();
        for i in 0..9 {
            pool.lookup(&format!("{i}.com"));
        }
        let baz = pool.lookup("baz.com").unwrap();
        assert_eq!(baz, foo);
        assert_eq!(pool.lookup("foo.com"), Some(bar));
    }

    #[test]
    fn a_small_store_forgets_the_least_recent_host() {
        let pool = FakeIpPool::with_size(IpCidr::parse("192.168.0.1/24").unwrap(), 2).unwrap();
        let first = pool.lookup("foo.com").unwrap();
        pool.lookup("bar.com");
        pool.lookup("baz.com");
        assert_ne!(pool.lookup("foo.com"), Some(first));
    }

    #[test]
    fn a_hot_host_survives_a_small_store() {
        let pool = FakeIpPool::with_size(IpCidr::parse("192.168.0.1/24").unwrap(), 2).unwrap();
        let foo = pool.lookup("foo.com").unwrap();
        let baz = pool.lookup("baz.com").unwrap();
        pool.lookup("foo.com");
        let bar = pool.lookup("bar.com").unwrap();
        assert!(pool.look_back(foo).is_some());
        assert!(pool.look_back(baz).is_none());
        assert!(pool.look_back(bar).is_some());
        assert_ne!(pool.lookup("baz.com"), Some(baz));
    }

    #[test]
    fn a_fresh_allocation_does_not_overwrite_adopted_mappings() {
        let ipnet = IpCidr::parse("192.168.0.1/24").unwrap();
        let old = FakeIpPool::with_size(ipnet, 10).unwrap();
        let foo = old.lookup("foo.com").unwrap();
        let bar = old.lookup("bar.com").unwrap();
        let new = FakeIpPool::with_size(ipnet, 10).unwrap();
        new.adopt(&old);
        let baz = new.lookup("baz.com").unwrap();
        assert!(baz != foo && baz != bar);
        assert_eq!(new.lookup("foo.com"), Some(foo));
        assert_eq!(new.look_back(foo).as_deref(), Some("foo.com"));
    }

    #[test]
    fn too_small_a_range_is_refused() {
        assert!(FakeIpPool::new(IpCidr::parse("192.168.0.1/30").unwrap()).is_err());
        assert!(FakeIpPool::new(IpCidr::parse("192.168.0.1/29").unwrap()).is_ok());
    }

    #[test]
    fn fake_means_inside_the_range_but_not_gateway_or_broadcast() {
        let pool = pool("198.18.0.1/16");
        assert!(pool.is_fake(ip("198.18.0.4")));
        assert!(pool.is_fake(ip("198.18.5.5")));
        assert!(!pool.is_fake(ip("198.18.0.1")));
        assert!(!pool.is_fake(ip("198.18.255.255")));
        assert!(pool.is_broadcast(ip("198.18.255.255")));
        assert!(!pool.is_fake(ip("8.8.8.8")));
    }

    #[test]
    fn ipv6_pools_allocate_too() {
        let pool = pool("fdfe:dcba:9876::1/64");
        assert_eq!(pool.lookup("v6.com").unwrap(), ip("fdfe:dcba:9876::4"));
    }

    #[test]
    fn flush_restarts_the_allocation() {
        let pool = pool("198.18.0.1/16");
        let first = pool.lookup("a.com").unwrap();
        pool.lookup("b.com");
        pool.flush();
        assert!(pool.look_back(first).is_none());
        assert_eq!(pool.lookup("c.com"), Some(first));
    }

    #[test]
    fn a_snapshot_brings_back_the_mappings_and_the_cursor() {
        let old = pool("198.18.0.1/16");
        let a = old.lookup("a.com").unwrap();
        let b = old.lookup("b.com").unwrap();
        let (_, frame) = old.pending_snapshot();

        let new = pool("198.18.0.1/16");
        assert_eq!(new.restore_frames(&[frame]), Some(1));
        assert!(!new.has_pending());
        assert_eq!(new.look_back(a).as_deref(), Some("a.com"));
        assert_eq!(new.lookup("b.com"), Some(b));
        assert_eq!(new.lookup("c.com"), Some(ip("198.18.0.6")));
    }

    #[test]
    fn a_change_stays_pending_until_a_snapshot_that_includes_it_is_saved() {
        let pool = pool("198.18.0.1/16");
        assert!(!pool.has_pending());
        assert!(pool.pending_delta().is_none());
        pool.lookup("a.com");
        let (first, _) = pool.pending_delta().unwrap();
        assert!(pool.has_pending());
        pool.lookup("b.com");
        pool.mark_saved(first);
        let (second, _) = pool.pending_delta().unwrap();
        pool.mark_saved(second);
        pool.mark_saved(first);
        assert!(!pool.has_pending());
        assert!(pool.pending_delta().is_none());
        pool.flush();
        assert!(pool.has_pending());
        assert!(pool.pending_delta().is_none());
    }

    #[test]
    fn a_snapshot_of_another_range_or_a_damaged_one_is_refused() {
        let old = pool("198.18.0.1/16");
        old.lookup("a.com");
        let bytes = old.legacy_snapshot();

        let other = pool("198.19.0.1/16");
        assert!(!other.restore(&bytes));
        assert_eq!(other.lookup("a.com"), Some(ip("198.19.0.4")));

        let same = pool("198.18.0.1/16");
        assert!(!same.restore(&bytes[..bytes.len() - 1]));
        assert!(!same.restore(b"CFI0"));
        assert!(same.restore(&pool("198.18.0.1/16").legacy_snapshot()));
    }

    #[test]
    fn adopting_from_another_range_keeps_only_the_addresses_this_one_hands_out() {
        let old = pool("198.18.1.0/24");
        let inside = old.lookup("inside.test").unwrap();
        let wider = pool("198.18.0.1/16");
        wider.adopt(&old);
        assert_eq!(wider.lookup("inside.test"), Some(inside));
        let moved = pool("198.19.0.1/16");
        moved.adopt(&old);
        assert!(moved.look_back(inside).is_none());
        let fresh = moved.lookup("inside.test").unwrap();
        assert!(moved.is_fake(fresh), "{fresh} is outside the new range");
    }

    #[test]
    fn adopt_keeps_the_mappings_and_the_cursor() {
        let old = pool("198.18.0.1/16");
        let a = old.lookup("a.com").unwrap();
        let new = pool("198.18.0.1/16");
        new.adopt(&old);
        assert_eq!(new.lookup("a.com"), Some(a));
        assert_eq!(new.lookup("b.com"), Some(ip("198.18.0.5")));
    }

    #[test]
    fn ipv6_pool_at_u128_max_wraps_without_overflow_and_rejects_last_cursor() {
        // ffff:ffff:ffff:ffff:ffff:ffff:ffff:fff8/125 has last == u128::MAX
        let pool = pool("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fff8/125");
        assert_eq!(
            pool.broadcast(),
            ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
        );
        let first = pool.lookup("a.test").unwrap();
        let second = pool.lookup("b.test").unwrap();
        let third = pool.lookup("c.test").unwrap();
        let fourth = pool.lookup("d.test").unwrap();
        assert_eq!(first, ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffc"));
        assert_eq!(second, ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffd"));
        assert_eq!(third, ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe"));
        assert_eq!(fourth, first);

        // Even if internal offset were equal to u128::MAX, lookup must wrap to first without panic.
        lock(&pool.state).offset = u128::MAX;
        assert_eq!(pool.lookup("e.test"), Some(first));

        // Corrupted snapshot/delta frames claiming offset == last (u128::MAX) must be rejected.
        let mut bad_snapshot = vec![FRAME_SNAPSHOT];
        for bits in [pool.first, pool.last, pool.last] {
            bad_snapshot.extend_from_slice(&bits.to_le_bytes());
        }
        bad_snapshot.push(0);
        assert!(pool.restore_frames(&[bad_snapshot]).is_none());

        let (_, good_snapshot) = pool.pending_snapshot();
        let mut bad_delta = vec![FRAME_DELTA];
        bad_delta.extend_from_slice(&pool.last.to_le_bytes());
        bad_delta.push(0);
        assert_eq!(pool.restore_frames(&[good_snapshot, bad_delta]), Some(1));
    }
}
