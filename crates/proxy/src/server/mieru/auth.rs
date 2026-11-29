use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use concord_common::addr::unmap;
use indexmap::IndexMap;

use crate::mieru::cipher::{
    check_user_hint, derive_keys_for_epoch, hash_password, open_stateless, rounded_epoch,
};
use crate::mieru::meta::{
    ACK_C2S, CLOSE_REQUEST, CLOSE_RESPONSE, DATA_C2S, DATA_C2S_LOW, META_LEN, Meta, NONCE_LEN,
    OPEN_REQUEST, TAG_LEN,
};
use crate::util::lock;

const REPLAY_CAPACITY: usize = 131_072;
const REPLAY_EXPIRE: Duration = Duration::from_secs(360);

/// `enfein/mieru/v3` `pkg/protocol/serveruser/registry.go:180-182` (4096 buckets × 4 ways)
/// and `source_user_cache.go:26` (10 minute TTL, up to 16 users per source IP).
const SOURCE_CACHE_CAPACITY: usize = 16_384;
const SOURCE_CACHE_USERS: usize = 16;
const SOURCE_CACHE_TTL: Duration = Duration::from_secs(600);

/// Replay signatures kept across reloads (`pkg/protocol/underlay_{stream,packet}.go:43-45`).
pub(crate) struct Replays {
    pub(super) stream: ReplayCache,
    pub(super) packet: ReplayCache,
}

impl Default for Replays {
    fn default() -> Self {
        Replays {
            stream: ReplayCache::new(REPLAY_CAPACITY, REPLAY_EXPIRE),
            packet: ReplayCache::new(REPLAY_CAPACITY, REPLAY_EXPIRE),
        }
    }
}

#[cfg(test)]
impl Replays {
    pub(super) fn with_capacity(capacity: usize) -> Self {
        Replays {
            stream: ReplayCache::new(capacity, REPLAY_EXPIRE),
            packet: ReplayCache::new(capacity, REPLAY_EXPIRE),
        }
    }
}

struct Generations {
    current: HashMap<[u8; TAG_LEN], Option<SocketAddr>>,
    previous: HashMap<[u8; TAG_LEN], Option<SocketAddr>>,
    expire_at: Instant,
}

/// Two-generation replay filter (`enfein/mieru/v3` `pkg/replay/replay.go:43-124`).
/// Callers invoke this only after AEAD decryption succeeds so unauthenticated probes
/// cannot pollute or evict authenticated nonces. When `peer` is `Some`, exact repeats
/// from the same peer are allowed (UDP retransmits).
pub(super) struct ReplayCache {
    capacity: usize,
    expire_interval: Duration,
    inner: Mutex<Generations>,
}

impl ReplayCache {
    pub(super) fn new(capacity: usize, expire_interval: Duration) -> Self {
        ReplayCache {
            capacity,
            expire_interval,
            inner: Mutex::new(Generations {
                current: HashMap::new(),
                previous: HashMap::new(),
                expire_at: Instant::now() + expire_interval,
            }),
        }
    }

    pub(super) fn is_duplicate(
        &self,
        prefix: &[u8],
        peer: Option<SocketAddr>,
        now: Instant,
    ) -> bool {
        if self.capacity == 0 {
            return false;
        }
        let Ok(sig): Result<[u8; TAG_LEN], _> =
            prefix.get(..TAG_LEN).unwrap_or_default().try_into()
        else {
            return false;
        };
        let mut gens = lock(&self.inner);
        if now.saturating_duration_since(gens.expire_at) > self.expire_interval {
            gens.current.clear();
            gens.previous.clear();
            gens.expire_at = now + self.expire_interval;
        }
        if gens.current.len() >= self.capacity || now > gens.expire_at {
            gens.previous = std::mem::take(&mut gens.current);
            gens.expire_at = now + self.expire_interval;
        }
        if let Some(existing) = gens.current.get(&sig) {
            return is_conflict(*existing, peer);
        }
        if let Some(existing) = gens.previous.get(&sig) {
            let conflict = is_conflict(*existing, peer);
            if !conflict {
                gens.current.insert(sig, peer);
            }
            return conflict;
        }
        gens.current.insert(sig, peer);
        false
    }
}

fn is_conflict(existing: Option<SocketAddr>, incoming: Option<SocketAddr>) -> bool {
    match (existing, incoming) {
        (Some(a), Some(b)) => a != b,
        _ => true,
    }
}

struct SourceEntry {
    last_active: Instant,
    users: Vec<(usize, Instant)>,
}

/// Per-source-IP authenticated user cache (`serveruser/source_user_cache.go`).
/// Stores canonical IP addresses (ports and IPv6 zones omitted, IPv4-mapped IPv6 unmapped).
pub(super) struct SourceUserCache {
    entries: Mutex<HashMap<IpAddr, SourceEntry>>,
}

impl SourceUserCache {
    pub(super) fn new() -> Self {
        SourceUserCache {
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub(super) fn lookup(&self, ip: IpAddr, now: Instant) -> Vec<usize> {
        let key = unmap(ip);
        let guard = lock(&self.entries);
        let Some(entry) = guard.get(&key) else {
            return Vec::new();
        };
        if now.saturating_duration_since(entry.last_active) >= SOURCE_CACHE_TTL {
            return Vec::new();
        }
        let mut live: Vec<(usize, Instant)> = entry
            .users
            .iter()
            .copied()
            .filter(|(_, seen)| now.saturating_duration_since(*seen) < SOURCE_CACHE_TTL)
            .collect();
        live.sort_by_key(|a| std::cmp::Reverse(a.1));
        live.into_iter().map(|(id, _)| id).collect()
    }

    pub(super) fn record(&self, ip: IpAddr, user_id: usize, now: Instant) {
        let key = unmap(ip);
        let mut guard = lock(&self.entries);
        if let Some(entry) = guard.get_mut(&key) {
            update_source_entry(entry, user_id, now);
            return;
        }
        if guard.len() >= SOURCE_CACHE_CAPACITY {
            guard.retain(|_, entry| {
                now.saturating_duration_since(entry.last_active) < SOURCE_CACHE_TTL
            });
            if guard.len() >= SOURCE_CACHE_CAPACITY
                && let Some(oldest) = guard
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_active)
                    .map(|(k, _)| *k)
            {
                guard.remove(&oldest);
            }
        }
        guard.insert(
            key,
            SourceEntry {
                last_active: now,
                users: vec![(user_id, now)],
            },
        );
    }
}

fn update_source_entry(entry: &mut SourceEntry, user_id: usize, now: Instant) {
    entry.last_active = now;
    if let Some((_, seen)) = entry.users.iter_mut().find(|(id, _)| *id == user_id) {
        *seen = now;
        return;
    }
    entry
        .users
        .retain(|(_, seen)| now.saturating_duration_since(*seen) < SOURCE_CACHE_TTL);
    if entry.users.len() >= SOURCE_CACHE_USERS
        && let Some((idx, _)) = entry
            .users
            .iter()
            .enumerate()
            .min_by_key(|(_, (_, seen))| *seen)
    {
        entry.users.swap_remove(idx);
    }
    entry.users.push((user_id, now));
}

struct UserEntry {
    id: usize,
    name: Arc<str>,
    hashed: [u8; 32],
    cached: Mutex<Option<(i64, [[u8; 32]; 3])>>,
}

impl UserEntry {
    fn keys_for(&self, epoch: i64) -> [[u8; 32]; 3] {
        let mut cached = lock(&self.cached);
        if let Some((at, keys)) = *cached
            && at == epoch
        {
            return keys;
        }
        let keys = derive_keys_for_epoch(&self.hashed, epoch);
        *cached = Some((epoch, keys));
        keys
    }
}

pub(super) struct AuthHit {
    pub(super) user_id: usize,
    pub(super) user: Arc<str>,
    pub(super) key: [u8; 32],
    pub(super) meta_bytes: Vec<u8>,
}

/// Registered server users, sorted deterministically by name (`serveruser/registry.go:273`).
pub(super) struct Users {
    entries: Vec<UserEntry>,
    source_cache: SourceUserCache,
}

impl Users {
    pub(super) fn new(users: &IndexMap<String, String>) -> Self {
        let mut pairs: Vec<(&String, &String)> = users.iter().collect();
        pairs.sort_by(|a, b| a.0.cmp(b.0));
        let entries = pairs
            .into_iter()
            .enumerate()
            .map(|(id, (name, password))| UserEntry {
                id,
                name: Arc::from(name.as_str()),
                hashed: hash_password(password, name),
                cached: Mutex::new(None),
            })
            .collect();
        Users {
            entries,
            source_cache: SourceUserCache::new(),
        }
    }

    pub(super) fn record_authenticated(&self, source_ip: IpAddr, user_id: usize) {
        self.source_cache.record(source_ip, user_id, Instant::now());
    }

    /// Applies mieru's four-phase candidate order (`pkg/protocol/serveruser/registry.go:426-514`):
    /// cached hint matches, remaining registry hint matches, then (unless `hint_mandatory`)
    /// cached fallback users and remaining registry fallback users.
    pub(super) fn discover(
        &self,
        encrypted_meta: &[u8],
        source_ip: Option<IpAddr>,
        hint_mandatory: bool,
        unix_secs: i64,
    ) -> Option<AuthHit> {
        if encrypted_meta.len() != NONCE_LEN + META_LEN + TAG_LEN {
            return None;
        }
        let (nonce, sealed) = encrypted_meta.split_at(NONCE_LEN);
        let epoch = rounded_epoch(unix_secs);
        let cached_ids = source_ip
            .map(|ip| self.source_cache.lookup(ip, Instant::now()))
            .unwrap_or_default();
        let mut attempted_cached = Vec::with_capacity(cached_ids.len());

        // Phase 1: cached users matching the user hint.
        for &id in &cached_ids {
            let Some(entry) = self.entries.get(id) else {
                continue;
            };
            if attempted_cached.contains(&id) || !check_user_hint(&entry.name, nonce) {
                continue;
            }
            attempted_cached.push(id);
            if let Some(hit) = try_entry(entry, epoch, nonce, sealed) {
                return Some(hit);
            }
        }
        // Phase 2: remaining registry users matching the user hint.
        for entry in &self.entries {
            if attempted_cached.contains(&entry.id) || !check_user_hint(&entry.name, nonce) {
                continue;
            }
            if let Some(hit) = try_entry(entry, epoch, nonce, sealed) {
                return Some(hit);
            }
        }
        if hint_mandatory {
            return None;
        }
        // Phase 3: cached users that did not match the hint.
        for &id in &cached_ids {
            let Some(entry) = self.entries.get(id) else {
                continue;
            };
            if attempted_cached.contains(&id) || check_user_hint(&entry.name, nonce) {
                continue;
            }
            attempted_cached.push(id);
            if let Some(hit) = try_entry(entry, epoch, nonce, sealed) {
                return Some(hit);
            }
        }
        // Phase 4: remaining registry users that did not match the hint.
        for entry in &self.entries {
            if attempted_cached.contains(&entry.id) || check_user_hint(&entry.name, nonce) {
                continue;
            }
            if let Some(hit) = try_entry(entry, epoch, nonce, sealed) {
                return Some(hit);
            }
        }
        None
    }
}

fn try_entry(entry: &UserEntry, epoch: i64, nonce: &[u8], sealed: &[u8]) -> Option<AuthHit> {
    for key in entry.keys_for(epoch) {
        if let Ok(meta_bytes) = open_stateless(&key, nonce, sealed)
            && meta_bytes.len() == META_LEN
        {
            return Some(AuthHit {
                user_id: entry.id,
                user: entry.name.clone(),
                key,
                meta_bytes,
            });
        }
    }
    None
}

/// `pkg/protocol/server_session_validation.go:41-56`.
pub(super) fn valid_server_direction(meta: &Meta) -> bool {
    match *meta {
        Meta::Session { kind, .. } => {
            matches!(kind, OPEN_REQUEST | CLOSE_REQUEST | CLOSE_RESPONSE)
        }
        Meta::Data { kind, .. } => matches!(kind, DATA_C2S | DATA_C2S_LOW | ACK_C2S),
    }
}

/// `pkg/protocol/server_session_validation.go:23-35`.
pub(super) fn new_session_id(meta: &Meta) -> Option<u32> {
    match *meta {
        Meta::Session {
            kind: OPEN_REQUEST,
            id,
            ..
        } if id != 0 => Some(id),
        _ => None,
    }
}
