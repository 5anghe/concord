//! The DNS suffixes a tailnet held when it was last up, kept beside its login state. Until the
//! node reports again after a start, a name under one of them waits for it and does not go to
//! the profile's resolvers in the meantime.

use std::io;
use std::sync::Arc;

pub const SUFFIXES_FILE: &str = "concord-suffixes.json";

/// The longest name the DNS has, as text without the root's dot (RFC 1035 §2.3.4: 255 octets
/// on the wire). What the file lists beyond it was not written by this core.
const NAME_LIMIT: usize = 253;

pub use concord_common::mesh::StateFile;

#[derive(Default)]
pub struct Remembered {
    file: Option<Arc<dyn StateFile>>,
    suffixes: Vec<String>,
}

fn decode(content: &[u8]) -> io::Result<Vec<String>> {
    let suffixes: Vec<String> = serde_json::from_slice(content)?;
    match suffixes.iter().find(|name| name.len() > NAME_LIMIT) {
        Some(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a suffix is longer than a DNS name",
        )),
        None => Ok(suffixes),
    }
}

impl Remembered {
    pub fn load(file: Option<Arc<dyn StateFile>>) -> Remembered {
        let read = file.as_ref().map(|file| file.read()).transpose();
        let suffixes = match read.map(Option::flatten) {
            Ok(Some(content)) => decode(&content),
            Ok(None) => Ok(Vec::new()),
            Err(err) => Err(err),
        };
        let suffixes = suffixes.unwrap_or_else(|err| {
            tracing::warn!(
                "[Tailscale] the tailnet's remembered DNS suffixes cannot be read: {err}"
            );
            Vec::new()
        });
        Remembered { file, suffixes }
    }

    pub fn suffixes(&self) -> &[String] {
        &self.suffixes
    }

    /// What is in memory changes only once the file has: after a failure the next digest that
    /// says the same tries again.
    pub fn keep(&mut self, suffixes: &[String]) {
        if self.suffixes == suffixes {
            return;
        }
        let written = match (&self.file, suffixes.is_empty()) {
            (None, _) => Ok(()),
            (Some(file), true) => file.remove(),
            (Some(file), false) => serde_json::to_vec(suffixes)
                .map_err(io::Error::other)
                .and_then(|content| file.replace(&content)),
        };
        match written {
            Ok(()) => self.suffixes = suffixes.to_vec(),
            Err(err) => {
                tracing::warn!("[Tailscale] remembering the tailnet's DNS suffixes failed: {err}");
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use concord_common::sync::lock;

    use super::*;

    #[derive(Default)]
    pub(crate) struct MemoryFile {
        pub(crate) content: Mutex<Option<Vec<u8>>>,
        pub(crate) broken: AtomicBool,
    }

    impl MemoryFile {
        fn working(&self) -> io::Result<()> {
            match self.broken.load(Ordering::Relaxed) {
                true => Err(io::Error::other("the disk is full")),
                false => Ok(()),
            }
        }
    }

    impl StateFile for MemoryFile {
        fn read(&self) -> io::Result<Option<Vec<u8>>> {
            self.working()?;
            Ok(lock(&self.content).clone())
        }

        fn replace(&self, content: &[u8]) -> io::Result<()> {
            self.working()?;
            *lock(&self.content) = Some(content.to_vec());
            Ok(())
        }

        fn remove(&self) -> io::Result<()> {
            self.working()?;
            *lock(&self.content) = None;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use concord_common::sync::lock;

    use super::testing::MemoryFile;
    use super::*;

    fn load(file: &Arc<MemoryFile>) -> Remembered {
        Remembered::load(Some(file.clone()))
    }

    #[test]
    fn suffixes_survive_a_restart_and_go_when_the_tailnet_has_none() {
        let file = Arc::new(MemoryFile::default());
        let mut first = load(&file);
        assert!(first.suffixes().is_empty());
        first.keep(&["corp.example".into(), "tail.example".into()]);
        let mut second = load(&file);
        assert_eq!(second.suffixes(), ["corp.example", "tail.example"]);
        second.keep(&[]);
        assert!(lock(&file.content).is_none());
        assert!(load(&file).suffixes().is_empty());
    }

    #[test]
    fn a_node_with_its_state_in_memory_remembers_only_while_it_runs() {
        let mut memory = Remembered::load(None);
        memory.keep(&["tail.example".into()]);
        assert_eq!(memory.suffixes(), ["tail.example"]);
        assert!(Remembered::load(None).suffixes().is_empty());
    }

    #[test]
    fn a_write_that_fails_keeps_the_old_file_and_is_tried_again() {
        let file = Arc::new(MemoryFile::default());
        let mut kept = load(&file);
        kept.keep(&["tail.example".into()]);
        file.broken.store(true, Ordering::Relaxed);
        kept.keep(&["corp.example".into()]);
        kept.keep(&[]);
        assert_eq!(kept.suffixes(), ["tail.example"]);
        file.broken.store(false, Ordering::Relaxed);
        assert_eq!(load(&file).suffixes(), ["tail.example"]);
        kept.keep(&["corp.example".into()]);
        assert_eq!(load(&file).suffixes(), ["corp.example"]);
    }

    #[test]
    fn a_file_this_core_did_not_write_reads_as_nothing_remembered() {
        let file = Arc::new(MemoryFile::default());
        for damaged in [
            b"{not json".to_vec(),
            format!("[\"{}\"]", "a".repeat(254)).into_bytes(),
        ] {
            *lock(&file.content) = Some(damaged);
            assert!(load(&file).suffixes().is_empty());
        }
        *lock(&file.content) = Some(format!("[\"{}\"]", "a".repeat(253)).into_bytes());
        assert_eq!(load(&file).suffixes().len(), 1);
        file.broken.store(true, Ordering::Relaxed);
        assert!(load(&file).suffixes().is_empty());
    }
}
