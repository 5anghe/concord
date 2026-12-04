//! QUIC header/CID parsing and ShadowQUIC ingress datagram classification (`jls_forwarder.go`).

use std::net::{SocketAddr, SocketAddrV6};

use aws_lc_rs::{constant_time, hmac};
use quinn_proto::ConnectionId;
use tokio::{sync::mpsc, time::Instant};
use tokio_util::sync::CancellationToken;

use super::forwarder::{self as fwd, CID_NONCE_LEN, CID_TAG_LEN, LOCAL_CID_LEN, MAX_DCID_LEN};
use super::state::{
    ForwardPhase, ForwardState, IncomingAction, PacketTag, QueuedPacket, SpawnJob, TentativeEntry,
    TentativeKey, TentativeKind, TentativeStage, take_tokens,
};

/// Canonicalizes a peer UDP address: unmaps IPv4-mapped IPv6 with zero `scope_id` to IPv4
/// and zeroes IPv6 `flowinfo` while preserving non-zero `scope_id` (`net/udpsock.go:48-52`).
pub(super) fn canonical_peer(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) if v6.scope_id() == 0 => SocketAddr::from((v4, v6.port())),
            _ => SocketAddr::V6(SocketAddrV6::new(*v6.ip(), v6.port(), 0, v6.scope_id())),
        },
        SocketAddr::V4(_) => addr,
    }
}

/// Signs an 8-byte random nonce into a 16-byte server CID (`nonce || HMAC-SHA256(key, nonce)[..8]`).
pub(super) fn sign_cid(key: &hmac::Key, nonce: &[u8; CID_NONCE_LEN]) -> [u8; LOCAL_CID_LEN] {
    let tag = hmac::sign(key, nonce);
    let mut out = [0u8; LOCAL_CID_LEN];
    let (head, tail) = out.split_at_mut(CID_NONCE_LEN);
    head.copy_from_slice(nonce);
    if let Some(mac) = tag.as_ref().get(..CID_TAG_LEN) {
        tail.copy_from_slice(mac);
    }
    out
}

pub(super) fn verify_cid_mac(key: &hmac::Key, cid: &[u8; LOCAL_CID_LEN]) -> bool {
    let (Some(nonce), Some(mac)) = (cid.get(..CID_NONCE_LEN), cid.get(CID_NONCE_LEN..)) else {
        return false;
    };
    let tag = hmac::sign(key, nonce);
    tag.as_ref()
        .get(..CID_TAG_LEN)
        .is_some_and(|expected| constant_time::verify_slices_are_equal(expected, mac).is_ok())
}

fn enqueue_tentative(entry: &TentativeEntry, data: &[u8]) {
    let tag = match entry.stage {
        TentativeStage::PathResponseRelayed | TentativeStage::PathRoundTripSeen => {
            PacketTag::PathAfterResponse
        }
        TentativeStage::VersionProbe | TentativeStage::PathInitial => PacketTag::Plain,
    };
    let _ = entry.tx.try_send(QueuedPacket(data.to_vec(), tag));
}

#[derive(Clone, Copy)]
enum PacketShape<'a> {
    Short,
    MalformedLong,
    Long(RawLongHeader<'a>, bool, bool),
}

fn classify_authenticated(
    guard: &ForwardState,
    shape: PacketShape<'_>,
    data: &[u8],
    now: Instant,
) -> Option<IncomingAction> {
    match shape {
        PacketShape::Short => parse_short_header_dcid(data)
            .is_some_and(|cid| guard.is_known_server_cid(&cid, now))
            .then_some(IncomingAction::Direct),
        PacketShape::Long(hdr, is_v1, is_initial) => {
            let known_server = <[u8; LOCAL_CID_LEN]>::try_from(hdr.dcid)
                .is_ok_and(|cid| guard.is_known_server_cid(&cid, now));
            let known_orig = !known_server
                && is_v1
                && is_initial
                && hdr.dcid.len() <= MAX_DCID_LEN
                && guard
                    .authenticated_orig_dcids
                    .contains_key(&ConnectionId::new(hdr.dcid));
            (known_server || known_orig).then_some(if is_v1 && hdr.scid.len() <= MAX_DCID_LEN {
                IncomingAction::Direct
            } else {
                IncomingAction::Drop
            })
        }
        PacketShape::MalformedLong => None,
    }
}

pub(super) fn classify_datagram(
    guard: &mut ForwardState,
    peer: SocketAddr,
    data: &[u8],
    now: Instant,
) -> (IncomingAction, Option<SpawnJob>, Option<CancellationToken>) {
    let peer = canonical_peer(peer);
    let Some(&first) = data.first() else {
        return (IncomingAction::Drop, None, None);
    };
    let shape = if first & 0x80 == 0 {
        PacketShape::Short
    } else if let Some(hdr) = parse_raw_long_header(data) {
        let is_v1 = hdr.version == u32::from_be_bytes(fwd::QUIC_V1_BYTES);
        PacketShape::Long(hdr, is_v1, first & 0xf0 == 0xc0)
    } else {
        PacketShape::MalformedLong
    };

    // 1. Authenticated / draining connections take priority over both formal fallback (`1 > 2`)
    // and unpromoted `VersionProbe` (`1 > 5`) (F865, DD 784).
    if let Some(action) = classify_authenticated(guard, shape, data, now) {
        return (action, None, None);
    }

    // 2. Existing promoted formal fallback for unauthenticated traffic (`transport.go:590-594`,
    // including truncated long headers `PacketShape::MalformedLong`).
    if let Some(tx) = guard.fallbacks.get(&peer) {
        let _ = tx.try_send(QueuedPacket(data.to_vec(), PacketTag::Plain));
        return (IncomingAction::Drop, None, None);
    }

    // 3 / 3b. Plain short-header -> Path tentative; malformed long header -> silent Drop (DD 784).
    let (hdr, is_v1, is_initial) = match shape {
        PacketShape::Short => {
            let key = (peer, TentativeKind::Path);
            if let Some(entry) = guard.tentatives.get(&key) {
                enqueue_tentative(entry, data);
                return (IncomingAction::Drop, None, None);
            }
            return create_tentative(guard, key, data, now);
        }
        PacketShape::MalformedLong => return (IncomingAction::Drop, None, None),
        PacketShape::Long(hdr, is_v1, is_initial) => (hdr, is_v1, is_initial),
    };

    // 4. Existing authenticating capture (`4 > 5` and before `< 1200 B` new-Initial threshold).
    if is_v1
        && first & 0x40 != 0
        && hdr.dcid.len() <= MAX_DCID_LEN
        && let Some(action) =
            guard.match_authenticating(peer, ConnectionId::new(hdr.dcid), hdr.scid, data)
    {
        return (action, None, None);
    }

    // 5. Existing `VersionProbe` tentative lookup (single lookup & single lazy key builder).
    let mut probe_key = None;
    let take_probe_key = |slot: &mut Option<TentativeKey>| {
        slot.take().unwrap_or_else(|| {
            let scid = hdr.scid.into();
            (
                peer,
                TentativeKind::VersionProbe {
                    version: hdr.version,
                    scid,
                },
            )
        })
    };
    if guard
        .client(peer)
        .is_some_and(|c| c.tentatives > c.tentative_paths)
    {
        let key = take_probe_key(&mut probe_key);
        if let Some(entry) = guard.tentatives.get(&key) {
            enqueue_tentative(entry, data);
            return (IncomingAction::Drop, None, None);
        }
        probe_key = Some(key);
    }

    // 6-7. Unmatched long headers require bounded DCID (`transport.go:608`) and non-VN (`server.go:426-435`).
    if hdr.dcid.len() > MAX_DCID_LEN || hdr.version == 0 {
        return (IncomingAction::Drop, None, None);
    }

    // 8. Unsupported QUIC version (`server.go:455-460`) or v1 greased Fixed Bit (`server.go:487-490`).
    if !is_v1 || first & 0x40 == 0 {
        return create_tentative(guard, take_probe_key(&mut probe_key), data, now);
    }

    // 9a. Unmatched v1 (`Fixed Bit = 1`) with `scid > 20 B` -> silent Drop (`server.go:512-522`).
    if hdr.scid.len() > MAX_DCID_LEN {
        return (IncomingAction::Drop, None, None);
    }

    if is_initial {
        // 9b. Unmatched v1 Initial `< 1200 B` -> silent Drop (`server.go:523-537`).
        if data.len() < fwd::MIN_QUIC_INITIAL_LEN {
            return (IncomingAction::Drop, None, None);
        }
        // 9c. Unmatched short-DCID (`< 8 B`) v1 Initial -> `VersionProbe` (`server.go:704-709`, DD 784).
        if hdr.dcid.len() < fwd::MIN_DCID_LEN {
            return create_tentative(guard, take_probe_key(&mut probe_key), data, now);
        }
        // 9d. New valid-shape v1 Initial: admit or route to `VersionProbe` on reservation failure
        // (`server.go:791-799`, DD 784).
        let (dcid, scid) = (ConnectionId::new(hdr.dcid), ConnectionId::new(hdr.scid));
        return if guard.admit_v1_initial(peer, dcid, scid, data, now) {
            (IncomingAction::Direct, None, None)
        } else {
            create_tentative(guard, take_probe_key(&mut probe_key), data, now)
        };
    }

    // 9e. Unmatched v1 Handshake / Retry (`server.go:539-567`) or 0-RTT (DD 782 / DD 784) -> Drop.
    (IncomingAction::Drop, None, None)
}

fn create_tentative(
    guard: &mut ForwardState,
    key: TentativeKey,
    data: &[u8],
    now: Instant,
) -> (IncomingAction, Option<SpawnJob>, Option<CancellationToken>) {
    let is_path = matches!(key.1, TentativeKind::Path);
    // Enforce global (+ per-client for Path only) creation rate BEFORE evicting an existing
    // tentative (`jls_forwarder.go:715-729,951-979`).
    let Some(client) = take_tokens(
        &mut guard.tentative_rate,
        &mut guard.clients,
        key.0,
        now,
        is_path.then_some(|c| &mut c.tentative_rate),
    ) else {
        return (IncomingAction::Drop, None, None);
    };

    let path_full = is_path && client.tentative_paths >= fwd::MAX_TENTATIVE_PATHS_PER_CLIENT;
    let global_full = guard.tentatives.len() >= fwd::MAX_TENTATIVE_FORWARDS;

    let mut evicted = None;
    if path_full || global_full {
        let victim = guard
            .tentatives
            .iter()
            .filter(|((addr, kind), _)| {
                !path_full
                    || (*kind == TentativeKind::Path
                        && ForwardState::client_key(*addr) == ForwardState::client_key(key.0))
            })
            .min_by_key(|(_, e)| e.seq)
            .map(|(k, _)| k.clone());
        if let Some(old) = victim.and_then(|k| guard.remove_tentative(&k)) {
            evicted = Some(old.cancel);
        }
    }

    if let Some(client) = guard.client_get_mut(key.0) {
        client.tentatives += 1;
        if is_path {
            client.tentative_paths += 1;
        }
    }
    guard.tentative_seq = guard.tentative_seq.wrapping_add(1);
    let seq = guard.tentative_seq;
    let (tx, rx) = mpsc::channel(fwd::FALLBACK_QUEUE);
    let cancel = CancellationToken::new();
    let stage = if is_path {
        TentativeStage::PathInitial
    } else {
        TentativeStage::VersionProbe
    };
    let entry = TentativeEntry {
        seq,
        tx,
        cancel: cancel.clone(),
        stage,
    };
    guard.tentatives.insert(key.clone(), entry);
    let job = SpawnJob {
        peer: key.0,
        initial: vec![data.to_vec()],
        initial_budget: None,
        rx,
        upstream: guard.upstream.clone(),
        phase: ForwardPhase::Tentative { key, seq, cancel },
    };
    (IncomingAction::Drop, Some(job), evicted)
}

#[derive(Clone, Copy)]
pub(super) struct RawLongHeader<'a> {
    pub(super) version: u32,
    pub(super) dcid: &'a [u8],
    pub(super) scid: &'a [u8],
}

/// Parses RFC 8999 long-header `version`, `dcid` (0..=255 B), and `scid` (0..=255 B)
/// (`internal/wire/header.go:41-62`).
pub(super) fn parse_raw_long_header(data: &[u8]) -> Option<RawLongHeader<'_>> {
    let version = u32::from_be_bytes(data.get(1..5)?.try_into().ok()?);
    let dcid_len = usize::from(*data.get(5)?);
    let dcid = data.get(6..6 + dcid_len)?;
    let pos = 6 + dcid_len;
    let scid_len = usize::from(*data.get(pos)?);
    let scid = data.get(pos + 1..pos + 1 + scid_len)?;
    Some(RawLongHeader {
        version,
        dcid,
        scid,
    })
}

fn parse_short_header_dcid(data: &[u8]) -> Option<[u8; LOCAL_CID_LEN]> {
    data.get(1..1 + LOCAL_CID_LEN)?.try_into().ok()
}
