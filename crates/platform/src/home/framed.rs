use std::future::Future;
use std::io;
use std::path::Path;
use std::time::Duration;

use bytes::Bytes;

use super::HomeDir;

pub const FRAME_HEADER_LEN: usize = 8;

pub fn frame_bytes(payload_len: usize) -> u64 {
    (FRAME_HEADER_LEN + payload_len) as u64
}

pub fn encode_frame(payload: &[u8]) -> io::Result<Vec<u8>> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame payload exceeds u32"))?;
    let crc = crc32fast::hash(payload);
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn encode_compacted(magic: &[u8; 4], snapshot: &[u8]) -> io::Result<Vec<u8>> {
    let len = u32::try_from(snapshot.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame payload exceeds u32"))?;
    let crc = crc32fast::hash(snapshot);
    let mut out = Vec::with_capacity(magic.len() + FRAME_HEADER_LEN + snapshot.len());
    out.extend_from_slice(magic);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(snapshot);
    Ok(out)
}

/// Result of reading a file that may hold a `magic`-prefixed sequence of `[len][crc32][payload]`
/// frames or raw bytes from an older format.
#[derive(Debug, PartialEq, Eq)]
pub enum FramedRead {
    Frames {
        frames: Vec<Bytes>,
        valid_len: u64,
        snapshot_bytes: u64,
        appended_bytes: u64,
        truncated: bool,
    },
    Raw(Bytes),
}

pub fn decode_frames(bytes: &[u8], magic: &[u8; 4]) -> FramedRead {
    decode_owned(Bytes::copy_from_slice(bytes), magic)
}

fn decode_owned(bytes: Bytes, magic: &[u8; 4]) -> FramedRead {
    if !bytes.starts_with(magic) {
        return FramedRead::Raw(bytes);
    }
    let mut pos = magic.len();
    let mut frames = Vec::new();
    let mut snapshot_bytes = 0u64;
    while pos < bytes.len() {
        let Some(head) = bytes.get(pos..pos + FRAME_HEADER_LEN) else {
            break;
        };
        let Some((len_bytes, rest)) = head.split_first_chunk::<4>() else {
            break;
        };
        let Some((crc_bytes, _)) = rest.split_first_chunk::<4>() else {
            break;
        };
        let len = u32::from_le_bytes(*len_bytes) as usize;
        // CRC-32/IEEE of an empty slice is 0, so a zero-filled tail after power loss would look
        // like a valid frame if zero-length payloads were accepted.
        if len == 0 {
            break;
        }
        let expected_crc = u32::from_le_bytes(*crc_bytes);
        let payload_start = pos + FRAME_HEADER_LEN;
        let Some(end) = payload_start.checked_add(len) else {
            break;
        };
        let Some(payload) = bytes.get(payload_start..end) else {
            break;
        };
        if crc32fast::hash(payload) != expected_crc {
            break;
        }
        frames.push(bytes.slice(payload_start..end));
        if frames.len() == 1 {
            snapshot_bytes = end as u64;
        }
        pos = end;
    }
    let valid_len = pos as u64;
    let truncated = pos < bytes.len();
    let appended_bytes = if frames.is_empty() {
        0
    } else {
        valid_len - snapshot_bytes
    };
    FramedRead::Frames {
        frames,
        valid_len,
        snapshot_bytes,
        appended_bytes,
        truncated,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitMode {
    /// Periodic coalesced write: append a delta frame while within the compaction threshold.
    Coalesced,
    /// Graceful stop, reload, or pre-restore flush: compact whenever dirty or deltas exist.
    Compact,
}

pub enum CommitOutcome<T> {
    Unchanged,
    Saved(T),
    Failed(io::Error),
}

pub trait LogStorage {
    fn read(&self, name: &str, magic: &[u8; 4]) -> io::Result<FramedRead>;
    fn compact(&self, name: &str, magic: &[u8; 4], snapshot: &[u8]) -> io::Result<u64>;
    fn append(&self, name: &str, payload: &[u8]) -> io::Result<u64>;
    fn truncate(&self, name: &str, len: u64) -> io::Result<()>;
}

/// [`HomeDir`]-backed framed log storage; `private` restricts created files to owner-only (`0600`).
pub struct HomeLogStorage<'a> {
    home: &'a HomeDir,
    private: bool,
}

impl<'a> HomeLogStorage<'a> {
    pub fn new(home: &'a HomeDir) -> Self {
        Self {
            home,
            private: false,
        }
    }

    pub fn private(home: &'a HomeDir) -> Self {
        Self {
            home,
            private: true,
        }
    }
}

impl LogStorage for HomeLogStorage<'_> {
    fn read(&self, name: &str, magic: &[u8; 4]) -> io::Result<FramedRead> {
        self.home.read_framed(self.home.join(name), magic)
    }

    fn compact(&self, name: &str, magic: &[u8; 4], snapshot: &[u8]) -> io::Result<u64> {
        let target = self.home.join(name);
        if self.private {
            self.home.compact_framed_private(target, magic, snapshot)
        } else {
            self.home.compact_framed(target, magic, snapshot)
        }
    }

    fn append(&self, name: &str, payload: &[u8]) -> io::Result<u64> {
        self.home.append_framed(self.home.join(name), payload)
    }

    fn truncate(&self, name: &str, len: u64) -> io::Result<()> {
        self.home.truncate_file(self.home.join(name), len)
    }
}

/// Compaction and append policy for a single framed log file. Appends deltas until the appended
/// bytes would exceed the current snapshot size, keeping steady-state write amplification at <=2x.
#[derive(Debug)]
pub struct FramedLog {
    name: String,
    magic: [u8; 4],
    snapshot_bytes: Option<u64>,
    appended_bytes: u64,
}

impl FramedLog {
    pub fn new(name: impl Into<String>, magic: [u8; 4]) -> Self {
        Self {
            name: name.into(),
            magic,
            snapshot_bytes: None,
            appended_bytes: 0,
        }
    }

    pub fn reset(&mut self) {
        self.snapshot_bytes = None;
        self.appended_bytes = 0;
    }

    pub fn can_append(&self, delta_payload_len: usize) -> bool {
        let Some(snapshot) = self.snapshot_bytes else {
            return false;
        };
        self.appended_bytes
            .saturating_add(frame_bytes(delta_payload_len))
            <= snapshot
    }

    /// Reads and replays this file from `storage`, truncating a damaged tail when every decoded
    /// frame was consumed. Returns `Ok(true)` if the file was accepted, `Ok(false)` if damaged or
    /// mismatched, or `Err` on a read I/O failure. Any partial replay or failed truncation resets
    /// the log so the next write compacts instead of appending behind an unreadable tail.
    pub fn restore(
        &mut self,
        storage: &dyn LogStorage,
        apply_frames: impl FnOnce(&[Bytes]) -> Option<usize>,
        apply_raw: impl FnOnce(&[u8]) -> bool,
    ) -> io::Result<bool> {
        let read = match storage.read(&self.name, &self.magic) {
            Ok(read) => read,
            Err(err) => {
                self.reset();
                return Err(err);
            }
        };
        match read {
            FramedRead::Raw(bytes) => {
                let accepted = apply_raw(&bytes);
                self.reset();
                Ok(accepted)
            }
            FramedRead::Frames {
                frames,
                valid_len,
                snapshot_bytes,
                appended_bytes,
                truncated,
            } => {
                let Some(consumed) = apply_frames(&frames) else {
                    self.reset();
                    return Ok(false);
                };
                if consumed < frames.len() {
                    self.reset();
                    return Ok(true);
                }
                if truncated && let Err(err) = storage.truncate(&self.name, valid_len) {
                    tracing::warn!(
                        "truncate framed file {} to {valid_len} failed: {err}",
                        self.name
                    );
                    self.reset();
                    return Ok(true);
                }
                self.snapshot_bytes = Some(snapshot_bytes);
                self.appended_bytes = appended_bytes;
                Ok(true)
            }
        }
    }

    /// Commits pending changes to `storage`. `delta` returns `None` when the caller requires a
    /// full snapshot (for example after a flush, adopt, or delta-queue overflow).
    pub fn commit<T>(
        &mut self,
        mode: CommitMode,
        dirty: bool,
        storage: &dyn LogStorage,
        delta: impl FnOnce() -> Option<(T, Vec<u8>)>,
        snapshot: impl FnOnce() -> (T, Vec<u8>),
    ) -> CommitOutcome<T> {
        let compact_now = match mode {
            CommitMode::Compact => {
                if !dirty && self.appended_bytes == 0 {
                    return CommitOutcome::Unchanged;
                }
                true
            }
            CommitMode::Coalesced => {
                if !dirty {
                    return CommitOutcome::Unchanged;
                }
                self.snapshot_bytes.is_none()
            }
        };
        if !compact_now
            && let Some((token, payload)) = delta()
            && self.can_append(payload.len())
        {
            return match storage.append(&self.name, &payload) {
                Ok(written) => {
                    self.appended_bytes = self.appended_bytes.saturating_add(written);
                    CommitOutcome::Saved(token)
                }
                Err(err) => {
                    self.reset();
                    CommitOutcome::Failed(err)
                }
            };
        }
        let (token, payload) = snapshot();
        match storage.compact(&self.name, &self.magic, &payload) {
            Ok(written) => {
                self.snapshot_bytes = Some(written);
                self.appended_bytes = 0;
                CommitOutcome::Saved(token)
            }
            Err(err) => CommitOutcome::Failed(err),
        }
    }
}

/// Coalesces dirty changes over a fixed `window` from the first dirty notification and triggers
/// a final [`CommitMode::Compact`] flush as soon as `stop` resolves.
pub async fn run_coalesced<Stop, V, C, CFut, S, SFut>(
    window: Duration,
    stop: Stop,
    version: V,
    mut changed: C,
    mut flush: S,
) where
    Stop: Future<Output = ()>,
    V: Fn() -> u64,
    C: FnMut() -> CFut,
    CFut: Future<Output = ()>,
    S: FnMut(CommitMode) -> SFut,
    SFut: Future<Output = ()>,
{
    let mut stop = std::pin::pin!(stop);
    let mut seen = 0u64;
    loop {
        while version() == seen {
            tokio::select! {
                biased;
                () = &mut stop => {
                    flush(CommitMode::Compact).await;
                    return;
                }
                () = changed() => {}
            }
        }
        let stopped = tokio::select! {
            biased;
            () = &mut stop => true,
            () = tokio::time::sleep(window) => false,
        };
        seen = version();
        let mode = if stopped {
            CommitMode::Compact
        } else {
            CommitMode::Coalesced
        };
        flush(mode).await;
        if stopped {
            return;
        }
    }
}

impl HomeDir {
    /// Reads and decodes a framed file without modifying it on disk.
    pub fn read_framed(&self, path: impl AsRef<Path>, magic: &[u8; 4]) -> io::Result<FramedRead> {
        let bytes = self.read(path)?;
        Ok(decode_owned(bytes.into(), magic))
    }

    pub fn compact_framed(
        &self,
        path: impl AsRef<Path>,
        magic: &[u8; 4],
        snapshot: &[u8],
    ) -> io::Result<u64> {
        let bytes = encode_compacted(magic, snapshot)?;
        self.write_atomic(path, &bytes)?;
        Ok(bytes.len() as u64)
    }

    pub fn compact_framed_private(
        &self,
        path: impl AsRef<Path>,
        magic: &[u8; 4],
        snapshot: &[u8],
    ) -> io::Result<u64> {
        let bytes = encode_compacted(magic, snapshot)?;
        self.write_private(path, &bytes)?;
        Ok(bytes.len() as u64)
    }

    pub fn append_framed(&self, path: impl AsRef<Path>, payload: &[u8]) -> io::Result<u64> {
        let bytes = encode_frame(payload)?;
        self.append_data(path, &bytes)?;
        Ok(bytes.len() as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAGIC: &[u8; 4] = b"TST2";

    #[test]
    fn decoded_frames_share_the_read_buffer() {
        let mut data = encode_compacted(MAGIC, b"first").unwrap();
        let delta = data.len();
        data.extend_from_slice(&encode_frame(b"second").unwrap());
        let bytes = Bytes::from(data);
        let FramedRead::Frames { frames, .. } = decode_owned(bytes.clone(), MAGIC) else {
            panic!("expected frames");
        };
        assert_eq!(
            frames[0].as_ptr(),
            bytes[MAGIC.len() + FRAME_HEADER_LEN..].as_ptr()
        );
        assert_eq!(
            frames[1].as_ptr(),
            bytes[delta + FRAME_HEADER_LEN..].as_ptr()
        );
    }

    #[test]
    fn compact_append_and_read_back_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let home = HomeDir::new(dir.path());
        let snap = home.compact_framed("log.bin", MAGIC, b"snap").unwrap();
        let d1 = home.append_framed("log.bin", b"delta1").unwrap();
        let d2 = home.append_framed("log.bin", b"delta2").unwrap();
        assert_eq!(
            home.read_framed("log.bin", MAGIC).unwrap(),
            FramedRead::Frames {
                frames: vec![
                    Bytes::from_static(b"snap"),
                    Bytes::from_static(b"delta1"),
                    Bytes::from_static(b"delta2")
                ],
                valid_len: snap + d1 + d2,
                snapshot_bytes: snap,
                appended_bytes: d1 + d2,
                truncated: false,
            }
        );
    }

    #[test]
    fn read_framed_is_read_only_and_restore_truncates_damaged_or_zero_tails() {
        let dir = tempfile::tempdir().unwrap();
        let home = HomeDir::new(dir.path());
        let storage = HomeLogStorage::new(&home);
        let snap = home.compact_framed("log.bin", MAGIC, b"snap").unwrap();
        let d1 = home.append_framed("log.bin", b"good").unwrap();
        home.append_framed("log.bin", b"broken").unwrap();

        let full = std::fs::read(dir.path().join("log.bin")).unwrap();
        let mut corrupt = full.clone();
        *corrupt.last_mut().unwrap() ^= 0x01;
        std::fs::write(dir.path().join("log.bin"), &corrupt).unwrap();

        // Plain `read_framed` must not modify the file on disk.
        let read = home.read_framed("log.bin", MAGIC).unwrap();
        assert_eq!(
            read,
            FramedRead::Frames {
                frames: vec![Bytes::from_static(b"snap"), Bytes::from_static(b"good")],
                valid_len: snap + d1,
                snapshot_bytes: snap,
                appended_bytes: d1,
                truncated: true,
            }
        );
        assert_eq!(
            std::fs::metadata(dir.path().join("log.bin")).unwrap().len(),
            corrupt.len() as u64
        );

        // `FramedLog::restore` truncates the damaged tail once all valid frames are consumed.
        let mut log = FramedLog::new("log.bin", *MAGIC);
        let mut seen = Vec::new();
        assert!(
            log.restore(
                &storage,
                |frames| {
                    seen = frames.to_vec();
                    Some(frames.len())
                },
                |_| false,
            )
            .unwrap()
        );
        assert_eq!(seen, vec![b"snap".to_vec(), b"good".to_vec()]);
        assert_eq!(
            std::fs::metadata(dir.path().join("log.bin")).unwrap().len(),
            snap + d1
        );

        // Zero-filled tail (len=0, crc=0) after power loss must also be rejected and truncated.
        let mut zero_tail = std::fs::read(dir.path().join("log.bin")).unwrap();
        zero_tail.extend_from_slice(&[0u8; 16]);
        std::fs::write(dir.path().join("log.bin"), &zero_tail).unwrap();
        assert!(
            log.restore(&storage, |frames| Some(frames.len()), |_| false)
                .unwrap()
        );
        assert_eq!(
            std::fs::metadata(dir.path().join("log.bin")).unwrap().len(),
            snap + d1
        );
    }

    #[test]
    fn non_matching_magic_returns_raw_bytes_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let home = HomeDir::new(dir.path());
        home.write_atomic("legacy.bin", b"CFI1payload").unwrap();
        assert_eq!(
            home.read_framed("legacy.bin", MAGIC).unwrap(),
            FramedRead::Raw(Bytes::from_static(b"CFI1payload"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn private_storage_creates_owner_only_files_and_keeps_mode_across_appends() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let home = HomeDir::new(dir.path());
        let storage = HomeLogStorage::private(&home);
        let mut log = FramedLog::new("secret.bin", *MAGIC);
        assert!(matches!(
            log.commit(
                CommitMode::Coalesced,
                true,
                &storage,
                || None,
                || (1u64, b"snap-payload-long-enough".to_vec()),
            ),
            CommitOutcome::Saved(1)
        ));
        assert!(matches!(
            log.commit(
                CommitMode::Coalesced,
                true,
                &storage,
                || Some((2u64, b"delta".to_vec())),
                || (2u64, b"snap2".to_vec()),
            ),
            CommitOutcome::Saved(2)
        ));
        let mode = std::fs::metadata(dir.path().join("secret.bin"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn elevated_home_compacts_appends_and_truncates() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let meta = std::fs::metadata(dir.path()).unwrap();
        let home = HomeDir::with_owner(dir.path(), meta.uid(), meta.gid());
        let storage = HomeLogStorage::new(&home);
        let snap = home.compact_framed("f.bin", MAGIC, b"snapshot").unwrap();
        let d1 = home.append_framed("f.bin", b"d").unwrap();
        home.append_data("f.bin", b"junk").unwrap();
        let mut log = FramedLog::new("f.bin", *MAGIC);
        let mut seen = Vec::new();
        assert!(
            log.restore(
                &storage,
                |frames| {
                    seen = frames.to_vec();
                    Some(frames.len())
                },
                |_| false,
            )
            .unwrap()
        );
        assert_eq!(seen, vec![b"snapshot".to_vec(), b"d".to_vec()]);
        assert_eq!(
            std::fs::metadata(dir.path().join("f.bin")).unwrap().len(),
            snap + d1
        );
    }

    #[cfg(unix)]
    #[test]
    fn elevated_home_rejects_hard_linked_append_and_self_heals_via_compaction() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let meta = std::fs::metadata(dir.path()).unwrap();
        let home = HomeDir::with_owner(dir.path(), meta.uid(), meta.gid());
        let storage = HomeLogStorage::new(&home);
        let mut log = FramedLog::new("log.bin", *MAGIC);

        assert!(matches!(
            log.commit(
                CommitMode::Coalesced,
                true,
                &storage,
                || None,
                || (1u64, b"snapshot-payload".to_vec()),
            ),
            CommitOutcome::Saved(1)
        ));

        // Attacker swaps `log.bin` for a hard link to another file before the next delta append.
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "untouched").unwrap();
        std::fs::remove_file(dir.path().join("log.bin")).unwrap();
        std::fs::hard_link(&victim, dir.path().join("log.bin")).unwrap();

        match log.commit(
            CommitMode::Coalesced,
            true,
            &storage,
            || Some((2u64, b"d".to_vec())),
            || (2u64, b"snapshot-2".to_vec()),
        ) {
            CommitOutcome::Failed(err) => assert_eq!(err.kind(), io::ErrorKind::PermissionDenied),
            _ => panic!("append through hard link must fail"),
        }
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");

        // Failed append reset the log, so the next commit compacts via atomic rename and self-heals.
        assert!(matches!(
            log.commit(
                CommitMode::Coalesced,
                true,
                &storage,
                || Some((3u64, b"d".to_vec())),
                || (3u64, b"snapshot-healed".to_vec()),
            ),
            CommitOutcome::Saved(3)
        ));
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert_eq!(
            std::fs::metadata(dir.path().join("log.bin"))
                .unwrap()
                .nlink(),
            1
        );
    }

    #[test]
    fn truncation_failure_during_restore_forces_compaction_on_next_write() {
        struct FailTruncate<'a>(HomeLogStorage<'a>);
        impl LogStorage for FailTruncate<'_> {
            fn read(&self, name: &str, magic: &[u8; 4]) -> io::Result<FramedRead> {
                self.0.read(name, magic)
            }
            fn compact(&self, name: &str, magic: &[u8; 4], snapshot: &[u8]) -> io::Result<u64> {
                self.0.compact(name, magic, snapshot)
            }
            fn append(&self, name: &str, payload: &[u8]) -> io::Result<u64> {
                self.0.append(name, payload)
            }
            fn truncate(&self, _name: &str, _len: u64) -> io::Result<()> {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let home = HomeDir::new(dir.path());
        let storage = FailTruncate(HomeLogStorage::new(&home));
        home.compact_framed("log.bin", MAGIC, b"snapshot-payload")
            .unwrap();
        home.append_data("log.bin", b"corrupt").unwrap();

        let mut log = FramedLog::new("log.bin", *MAGIC);
        assert!(
            log.restore(&storage, |frames| Some(frames.len()), |_| false)
                .unwrap()
        );
        // Log must have reset so the next coalesced commit compacts instead of appending past junk.
        assert!(!log.can_append(1));
        assert!(matches!(
            log.commit(
                CommitMode::Coalesced,
                true,
                &storage,
                || Some((1u64, b"d".to_vec())),
                || (1u64, b"fresh-snapshot".to_vec()),
            ),
            CommitOutcome::Saved(1)
        ));
        assert!(matches!(
            home.read_framed("log.bin", MAGIC).unwrap(),
            FramedRead::Frames {
                ref frames,
                truncated: false,
                ..
            } if frames == &[b"fresh-snapshot".to_vec()]
        ));
    }
}
