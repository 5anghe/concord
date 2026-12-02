use std::net::IpAddr;

use crate::wire::{FragmentView, IPV4_HEADER, IPV6_HEADER, finish, put16, sum_bytes};

const MAX_ENTRIES: usize = 8;
const MAX_RANGES: usize = 8;
const MAX_PAYLOAD: usize = 65_535 - IPV4_HEADER;
const TIMEOUT: u64 = 3_000_000;

type Key = (IpAddr, IpAddr, u32, u8);

struct Entry {
    key: Key,
    header: Vec<u8>,
    data: Vec<u8>,
    ranges: Vec<(usize, usize)>,
    total: Option<usize>,
    started: u64,
}

impl Entry {
    /// Whole only when the ranges have merged into exactly `[0, total)`; a range past the end a
    /// last fragment set leaves the entry to expire (sing-tun `stack_go_engine.go:994-996`).
    fn complete(&self) -> bool {
        self.total.is_some_and(|total| self.ranges == [(0, total)])
    }
}

/// Collects IP fragments into whole packets. Bounded in entries, size, age and the number of
/// separate ranges; a repeated or overlapping fragment merges into the ranges it touches and its
/// bytes replace the earlier ones, as in sing-tun (`stack_go_engine.go:969-1026`).
#[derive(Default)]
pub struct Reassembler {
    entries: Vec<Entry>,
}

impl Reassembler {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Adds a fragment. When it completes a packet, writes the packet to `out` and returns
    /// true.
    pub fn push(&mut self, frag: &FragmentView<'_>, now: u64, out: &mut Vec<u8>) -> bool {
        self.expire(now);
        let key = (frag.src, frag.dst, frag.id, frag.proto);
        let end = frag.offset + frag.payload.len();
        if end > MAX_PAYLOAD || (frag.more && !frag.payload.len().is_multiple_of(8)) {
            return false;
        }
        let index = match self.entries.iter().position(|e| e.key == key) {
            Some(index) => index,
            None => {
                if self.entries.len() >= MAX_ENTRIES {
                    self.entries.remove(0);
                }
                self.entries.push(Entry {
                    key,
                    header: Vec::new(),
                    data: Vec::new(),
                    ranges: Vec::new(),
                    total: None,
                    started: now,
                });
                self.entries.len() - 1
            }
        };
        let Some(entry) = self.entries.get_mut(index) else {
            return false;
        };
        let conflicting_end = !frag.more && entry.total.is_some_and(|t| t != end);
        if conflicting_end
            || entry.total.is_some_and(|t| end > t)
            || !merge(&mut entry.ranges, frag.offset, end)
        {
            self.entries.remove(index);
            return false;
        }
        if frag.offset == 0 {
            entry.header = frag.header.to_vec();
        }
        if !frag.more {
            entry.total = Some(end);
        }
        if entry.data.len() < end {
            entry.data.resize(end, 0);
        }
        if let Some(dst) = entry.data.get_mut(frag.offset..end) {
            dst.copy_from_slice(frag.payload);
        }
        if !entry.complete() || entry.header.is_empty() {
            return false;
        }
        let entry = self.entries.remove(index);
        build(&entry, out)
    }

    fn expire(&mut self, now: u64) {
        self.entries
            .retain(|entry| now.saturating_sub(entry.started) < TIMEOUT);
    }
}

/// Adds `[start, end)` to sorted, disjoint `ranges`, joining every range it touches. False when
/// it would be one range more than `MAX_RANGES`.
fn merge(ranges: &mut Vec<(usize, usize)>, start: usize, end: usize) -> bool {
    let first = ranges.partition_point(|&(_, e)| e < start);
    let last = first
        + ranges
            .get(first..)
            .unwrap_or_default()
            .partition_point(|&(s, _)| s <= end);
    match (
        ranges.get(first),
        last.checked_sub(1).and_then(|i| ranges.get(i)),
    ) {
        (Some(&(s, _)), Some(&(_, e))) if first < last => {
            ranges.splice(first..last, [(start.min(s), end.max(e))]);
            true
        }
        _ if ranges.len() >= MAX_RANGES => false,
        _ => {
            ranges.insert(first, (start, end));
            true
        }
    }
}

fn build(entry: &Entry, out: &mut Vec<u8>) -> bool {
    out.clear();
    let (_, _, _, proto) = entry.key;
    let Some(total) = entry.total else {
        return false;
    };
    let Some(payload) = entry.data.get(..total) else {
        return false;
    };
    match entry.key.0 {
        IpAddr::V4(_) => {
            let Some(header) = entry.header.get(..IPV4_HEADER) else {
                return false;
            };
            out.extend_from_slice(header);
            out.extend_from_slice(payload);
            let Ok(len) = u16::try_from(out.len()) else {
                return false;
            };
            if let Some(first) = out.first_mut() {
                *first = 0x45;
            }
            let ok = put16(out, 2, len).is_some()
                && put16(out, 6, 0).is_some()
                && put16(out, 10, 0).is_some();
            if !ok {
                return false;
            }
            let sum = finish(sum_bytes(0, out.get(..IPV4_HEADER).unwrap_or_default()));
            put16(out, 10, sum).is_some()
        }
        IpAddr::V6(_) => {
            let Some(header) = entry.header.get(..IPV6_HEADER) else {
                return false;
            };
            out.extend_from_slice(header);
            out.extend_from_slice(payload);
            let Ok(len) = u16::try_from(payload.len()) else {
                return false;
            };
            if let Some(next) = out.get_mut(6) {
                *next = proto;
            }
            put16(out, 4, len).is_some()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{L4Kind, Parsed, build_udp, emit_ip, parse_packet, parse_udp};

    fn fragments(packet: &[u8], size: usize) -> Vec<Vec<u8>> {
        let header = &packet[..IPV4_HEADER];
        let payload = &packet[IPV4_HEADER..];
        let mut out = Vec::new();
        let mut offset = 0;
        while offset < payload.len() {
            let end = (offset + size).min(payload.len());
            let mut frag = header.to_vec();
            frag.extend_from_slice(&payload[offset..end]);
            let more = end < payload.len();
            let field = (offset / 8) as u16 | if more { 0x2000 } else { 0 };
            let len = frag.len() as u16;
            frag[2..4].copy_from_slice(&len.to_be_bytes());
            frag[4..6].copy_from_slice(&7u16.to_be_bytes());
            frag[6..8].copy_from_slice(&field.to_be_bytes());
            frag[10..12].copy_from_slice(&[0, 0]);
            let sum = finish(sum_bytes(0, &frag[..IPV4_HEADER]));
            frag[10..12].copy_from_slice(&sum.to_be_bytes());
            out.push(frag);
            offset = end;
        }
        out
    }

    #[test]
    fn out_of_order_fragments_rebuild_the_datagram() {
        let mut packet = vec![0u8; 4000];
        let payload: Vec<u8> = (0..3000).map(|i| i as u8).collect();
        let n = build_udp(
            &mut packet,
            "10.0.0.2:5000".parse().unwrap(),
            "8.8.8.8:53".parse().unwrap(),
            &payload,
            crate::wire::L4Checksum::Full,
        )
        .unwrap();
        packet.truncate(n);
        let mut frags = fragments(&packet, 1200);
        frags.reverse();
        let mut reassembler = Reassembler::default();
        let mut out = Vec::new();
        let mut done = 0;
        for frag in &frags {
            let Ok(Parsed::Fragment(view)) = parse_packet(frag) else {
                panic!("expected a fragment");
            };
            if reassembler.push(&view, 0, &mut out) {
                done += 1;
            }
        }
        assert_eq!(done, 1);
        let Ok(Parsed::Packet(view)) = parse_packet(&out) else {
            panic!("expected a whole packet");
        };
        assert_eq!(view.kind, L4Kind::Udp);
        assert_eq!(parse_udp(&view).unwrap().payload, &payload[..]);
        assert!(reassembler.is_empty());
    }

    fn first_of_three(packet: &mut [u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
        emit_ip(
            packet,
            "10.0.0.2".parse().unwrap(),
            "8.8.8.8".parse().unwrap(),
            17,
            40,
        )
        .unwrap();
        for (i, byte) in packet[IPV4_HEADER..60].iter_mut().enumerate() {
            *byte = i as u8;
        }
        (
            fragments(&packet[..60], 16),
            packet[IPV4_HEADER..60].to_vec(),
        )
    }

    #[test]
    fn repeats_and_overlaps_merge_and_the_later_bytes_win() {
        let mut packet = vec![0u8; 64];
        let (frags, original) = first_of_three(&mut packet);
        let mut reassembler = Reassembler::default();
        let mut out = Vec::new();
        let Ok(Parsed::Fragment(first)) = parse_packet(&frags[0]) else {
            panic!()
        };
        assert!(!reassembler.push(&first, 0, &mut out));
        let repeat = [0xee; 16];
        for _ in 0..3 {
            let view = FragmentView {
                payload: &repeat,
                ..first
            };
            assert!(!reassembler.push(&view, 0, &mut out));
        }
        assert_eq!(reassembler.entries[0].ranges, [(0, 16)]);
        let overlap = [0xdd; 16];
        let shifted = FragmentView {
            offset: 8,
            payload: &overlap,
            ..first
        };
        assert!(!reassembler.push(&shifted, 0, &mut out));
        assert_eq!(reassembler.entries[0].ranges, [(0, 24)]);

        let mut done = false;
        for frag in &frags[1..] {
            let Ok(Parsed::Fragment(view)) = parse_packet(frag) else {
                panic!()
            };
            done = reassembler.push(&view, 0, &mut out);
        }
        assert!(done);
        let payload = &out[IPV4_HEADER..];
        assert_eq!(payload[..8], [0xee; 8]);
        assert_eq!(payload[8..16], [0xdd; 8]);
        assert_eq!(payload[16..], original[16..]);
    }

    #[test]
    fn a_range_past_the_last_fragment_keeps_the_datagram_from_completing() {
        let mut packet = vec![0u8; 64];
        let (frags, _) = first_of_three(&mut packet);
        let Ok(Parsed::Fragment(first)) = parse_packet(&frags[0]) else {
            panic!()
        };
        let piece = [1u8; 8];
        let mut reassembler = Reassembler::default();
        let mut out = Vec::new();
        let later = [2u8; 16];
        let beyond = FragmentView {
            offset: 16,
            payload: &later,
            ..first
        };
        let last = FragmentView {
            offset: 8,
            more: false,
            payload: &piece,
            ..first
        };
        let head = FragmentView {
            payload: &piece,
            ..first
        };
        for view in [&beyond, &last, &head] {
            assert!(!reassembler.push(view, 0, &mut out));
        }
        assert_eq!(reassembler.entries[0].ranges, [(0, 32)]);
    }

    #[test]
    fn one_range_past_the_bound_drops_the_entry() {
        let mut packet = vec![0u8; 64];
        let (frags, _) = first_of_three(&mut packet);
        let Ok(Parsed::Fragment(first)) = parse_packet(&frags[0]) else {
            panic!()
        };
        let piece = [1u8; 8];
        let mut reassembler = Reassembler::default();
        let mut out = Vec::new();
        for i in 0..MAX_RANGES {
            let view = FragmentView {
                offset: 1000 + 16 * i,
                payload: &piece,
                ..first
            };
            assert!(!reassembler.push(&view, 0, &mut out));
        }
        assert_eq!(reassembler.entries[0].ranges.len(), MAX_RANGES);
        let gap = FragmentView {
            offset: 8,
            payload: &piece,
            ..first
        };
        assert!(!reassembler.push(&gap, 0, &mut out));
        assert!(reassembler.is_empty());
    }

    #[test]
    fn an_entry_expires_after_its_timeout() {
        let mut packet = vec![0u8; 64];
        let (frags, _) = first_of_three(&mut packet);
        let mut reassembler = Reassembler::default();
        let mut out = Vec::new();
        let Ok(Parsed::Fragment(first)) = parse_packet(&frags[0]) else {
            panic!()
        };
        assert!(!reassembler.push(&first, 0, &mut out));
        let Ok(Parsed::Fragment(second)) = parse_packet(&frags[1]) else {
            panic!()
        };
        assert!(!reassembler.push(&second, TIMEOUT + 1, &mut out));
        assert_eq!(reassembler.len(), 1);
        assert_eq!(reassembler.entries[0].ranges, [(16, 32)]);
    }
}
