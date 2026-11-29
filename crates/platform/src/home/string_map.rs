use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;

use super::HomeDir;
use super::framed::{CommitMode, CommitOutcome, FramedLog, HomeLogStorage};

type Values = HashMap<String, String>;

struct State {
    values: Values,
    size: usize,
    changed_key_bytes: usize,
    // None requires a snapshot, including after an uncertain write.
    changed: Option<HashSet<String>>,
}

/// A private snapshot of string pairs followed by patches (a JSON null removes the key).
pub struct StringMapFile {
    home: Arc<HomeDir>,
    log: Mutex<FramedLog>,
    state: Mutex<State>,
    limit: usize,
}

impl StringMapFile {
    pub fn open(home: Arc<HomeDir>, name: &str, magic: [u8; 4], limit: usize) -> io::Result<Self> {
        let mut log = FramedLog::new(name, magic);
        let mut values = Values::new();
        let mut legacy = None;
        let loaded = log.restore(
            &HomeLogStorage::private(&home),
            |frames| {
                let (first, patches) = frames.split_first()?;
                values = serde_json::from_slice(first).ok()?;
                let mut consumed = 1;
                for frame in patches {
                    let Ok(patch) =
                        serde_json::from_slice::<HashMap<String, Option<String>>>(frame)
                    else {
                        break;
                    };
                    for (key, value) in patch {
                        match value {
                            Some(value) => {
                                values.insert(key, value);
                            }
                            None => {
                                values.remove(&key);
                            }
                        }
                    }
                    consumed += 1;
                }
                Some(consumed)
            },
            |bytes| {
                legacy = serde_json::from_slice(bytes).ok();
                legacy.is_some()
            },
        );
        match loaded {
            Ok(true) => {}
            Ok(false) => tracing::warn!("invalid string map in {name}, starting empty"),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let values = legacy.unwrap_or(values);
        let size = values
            .iter()
            .map(|(key, value)| key.len() + value.len())
            .sum();
        Ok(Self {
            home,
            log: Mutex::new(log),
            state: Mutex::new(State {
                values,
                size,
                changed_key_bytes: 0,
                changed: Some(HashSet::new()),
            }),
            limit,
        })
    }

    pub fn get(&self, key: &str) -> Option<String> {
        lock(&self.state).values.get(key).cloned()
    }

    pub fn entries(&self) -> HashMap<String, String> {
        lock(&self.state).values.clone()
    }

    /// Returns false when the live keys and values would exceed the configured limit.
    pub fn update(&self, key: &str, value: Option<&str>) -> bool {
        let mut state = lock(&self.state);
        let old = state.values.get(key);
        if old.map(String::as_str) == value {
            return true;
        }
        let size = state.size - old.map_or(0, |v| key.len() + v.len())
            + value.map_or(0, |v| key.len() + v.len());
        if value.is_some() && size > self.limit {
            return false;
        }
        match value {
            Some(value) => {
                state.values.insert(key.to_owned(), value.to_owned());
            }
            None => {
                state.values.remove(key);
            }
        }
        state.size = size;
        if let Some(changed) = &mut state.changed
            && changed.insert(key.to_owned())
        {
            let count = changed.len();
            state.changed_key_bytes += key.len();
            if count > state.values.len() || state.changed_key_bytes > size {
                state.changed = None;
            }
        }
        true
    }

    pub fn dirty(&self) -> bool {
        !lock(&self.state)
            .changed
            .as_ref()
            .is_some_and(HashSet::is_empty)
    }

    pub fn flush(&self) -> io::Result<()> {
        let mut log = lock(&self.log);
        let outcome = log.commit(
            CommitMode::Coalesced,
            self.dirty(),
            &HomeLogStorage::private(&self.home),
            || {
                let mut state = lock(&self.state);
                let keys = std::mem::take(state.changed.as_mut()?);
                state.changed_key_bytes = 0;
                let patch: HashMap<_, _> = keys
                    .iter()
                    .map(|key| (key, state.values.get(key)))
                    .collect();
                Some(((), serde_json::to_vec(&patch).expect("strings serialize")))
            },
            || {
                let mut state = lock(&self.state);
                state.changed = Some(HashSet::new());
                state.changed_key_bytes = 0;
                (
                    (),
                    serde_json::to_vec(&state.values).expect("strings serialize"),
                )
            },
        );
        if let CommitOutcome::Failed(err) = outcome {
            lock(&self.state).changed = None;
            return Err(err);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_value_keeps_the_previous_dirty_state() {
        let dir = tempfile::tempdir().unwrap();
        let file =
            StringMapFile::open(Arc::new(HomeDir::new(dir.path())), "map", *b"MAP1", 64).unwrap();
        assert!(file.update("k", Some("v")));
        assert!(file.update("k", Some("v")));
        assert!(file.dirty());
        file.flush().unwrap();
        assert!(file.update("k", Some("v")));
        assert!(!file.dirty());
    }

    #[test]
    fn an_unsuccessful_append_retries_the_latest_values_as_a_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        let open = || StringMapFile::open(home.clone(), "map", *b"MAP1", 1024).unwrap();
        let file = open();
        assert!(file.update("seed", Some(&"x".repeat(128))));
        file.flush().unwrap();
        assert!(file.update("a", Some("one")));
        std::fs::remove_file(dir.path().join("map")).unwrap();
        assert!(file.flush().is_err());
        assert!(file.update("a", Some("two")));
        file.flush().unwrap();
        assert_eq!(open().entries(), file.entries());
    }
}
