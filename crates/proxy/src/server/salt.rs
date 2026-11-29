use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;

use crate::util::lock;

const MAX_SALTS: usize = 16_384;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Entry {
    len: u8,
    bytes: [u8; 32],
}

impl Entry {
    fn from_slice(salt: &[u8]) -> Option<Self> {
        let len = u8::try_from(salt.len()).ok()?;
        if salt.is_empty() || salt.len() > 32 {
            return None;
        }
        let mut bytes = [0u8; 32];
        if let Some(dst) = bytes.get_mut(..salt.len()) {
            dst.copy_from_slice(salt);
        }
        Some(Entry { len, bytes })
    }
}

#[derive(Default)]
struct Seen {
    set: HashSet<Entry>,
    order: VecDeque<Entry>,
}

/// Bounded FIFO filter of authenticated AEAD salts, held across reloads so a captured
/// connection cannot be replayed against a listener.
#[derive(Default)]
pub(super) struct SaltFilter(Mutex<Seen>);

impl SaltFilter {
    pub(super) fn seen(&self, salt: &[u8]) -> bool {
        let Some(entry) = Entry::from_slice(salt) else {
            return false;
        };
        lock(&self.0).set.contains(&entry)
    }

    /// Records an authenticated salt. Returns `false` if the salt was already seen.
    pub(super) fn record(&self, salt: &[u8]) -> bool {
        self.record_with_cap(salt, MAX_SALTS)
    }

    fn record_with_cap(&self, salt: &[u8], cap: usize) -> bool {
        let Some(entry) = Entry::from_slice(salt) else {
            return true;
        };
        if cap == 0 {
            return true;
        }
        let mut guard = lock(&self.0);
        if guard.set.contains(&entry) {
            return false;
        }
        while guard.order.len() >= cap {
            if let Some(oldest) = guard.order.pop_front() {
                guard.set.remove(&oldest);
            }
        }
        guard.set.insert(entry);
        guard.order.push_back(entry);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salt_filter_rejects_duplicates_and_evicts_oldest_at_cap() {
        let filter = SaltFilter::default();
        assert!(!filter.seen(&[1; 16]));
        assert!(filter.record_with_cap(&[1; 16], 2));
        assert!(filter.seen(&[1; 16]));
        assert!(!filter.record_with_cap(&[1; 16], 2));

        assert!(filter.record_with_cap(&[2; 16], 2));
        assert!(filter.record_with_cap(&[3; 16], 2));
        assert!(!filter.seen(&[1; 16]));
        assert!(filter.seen(&[2; 16]));
        assert!(filter.seen(&[3; 16]));
    }
}
