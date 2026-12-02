use std::collections::HashMap;
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::digest::{Context, SHA256};
use concord_common::sync::lock;
use concord_config::mesh::TailscaleMesh;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

#[cfg(feature = "test-support")]
use crate::test_support::DrainTestHooks;

/// Upper bound for a replaced or halted tsnet node to finish `cts_stop` and drain its per-attempt
/// task scope (matches sing-box `FatalStopTimeout = 10 s`, `824dbcf` `constant/timeout.go:18`).
pub(crate) const STOP_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(any(test, feature = "test-support"))]
pub type WaitDrainingHook = Arc<dyn Fn(&watch::Receiver<bool>) + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdmitResult {
    Ready,
    StopTimedOut,
    Cancelled,
}

#[derive(Clone, Debug)]
struct ReceiptEntry {
    receipt: LifecycleReceipt,
    deadline: Instant,
}

/// Completion boundary for an attempt's full lifecycle (Go stop + `supervise`, `tunnel::send`,
/// `stack::driver`/`DirectRx`, and blocking stop task exit). Both `done` (owned by `CloseTicket`)
/// and `node_tracker` (the attempt's `child_scope`) are mandatory.
#[derive(Clone, Debug)]
pub(crate) struct LifecycleReceipt {
    pub(crate) done: watch::Receiver<bool>,
    pub(crate) node_tracker: TaskTracker,
}

impl LifecycleReceipt {
    pub(crate) fn new(done: watch::Receiver<bool>, node_tracker: TaskTracker) -> Self {
        Self { done, node_tracker }
    }

    pub(crate) fn is_pending(&self) -> bool {
        receipt_is_pending(&self.done) || !self.node_tracker.is_empty()
    }
}

async fn wait_one_stopped(
    mut receipt: LifecycleReceipt,
    #[cfg(any(test, feature = "test-support"))] receipts: Option<&DirReceipts>,
) {
    while receipt_is_pending(&receipt.done) {
        #[cfg(any(test, feature = "test-support"))]
        let res = {
            let rx_id = receipt.done.clone();
            let mut changed = std::pin::pin!(receipt.done.changed());
            let mut reported = false;
            std::future::poll_fn(|cx| match changed.as_mut().poll(cx) {
                std::task::Poll::Ready(res) => std::task::Poll::Ready(res),
                std::task::Poll::Pending => {
                    if !reported {
                        reported = true;
                        if let Some(book) = receipts {
                            book.fire_on_wait_draining(&rx_id);
                        }
                    }
                    std::task::Poll::Pending
                }
            })
            .await
        };
        #[cfg(not(any(test, feature = "test-support")))]
        let res = receipt.done.changed().await;
        if res.is_err() {
            break;
        }
    }
    receipt.node_tracker.wait().await;
}

#[cfg(test)]
pub(crate) async fn wait_stopped(
    draining: Vec<LifecycleReceipt>,
    #[cfg(any(test, feature = "test-support"))] receipts: Option<&DirReceipts>,
) {
    for receipt in draining {
        wait_one_stopped(
            receipt,
            #[cfg(any(test, feature = "test-support"))]
            receipts,
        )
        .await;
    }
}

/// Returns `true` only while the receipt is still `false` AND its sender is still alive.
/// A closed/dropped `false` sender is treated as finished so admission / `drained()` never spin on
/// a dead receipt.
pub(crate) fn receipt_is_pending(rx: &watch::Receiver<bool>) -> bool {
    !*rx.borrow() && rx.has_changed().is_ok()
}

/// Shared per-`state-dir` shutdown receipt ledger keyed by canonical directory identity.
///
/// Global lock order (never reversed): `Mesh::Inner.current` -> `SlotInner.state` -> `DirReceipts.map`.
/// Writes occur exclusively inside `SlotState` teardown/publish (Step 3), fixing each entry's
/// `now + STOP_TIMEOUT` deadline at recording time.
#[derive(Clone, Default)]
pub(crate) struct DirReceipts {
    map: Arc<Mutex<HashMap<PathBuf, Vec<ReceiptEntry>>>>,
    #[cfg(any(test, feature = "test-support"))]
    on_wait_draining: Arc<Mutex<Option<WaitDrainingHook>>>,
    #[cfg(feature = "test-support")]
    pub(crate) hooks: Arc<DrainTestHooks>,
}

impl DirReceipts {
    pub(crate) fn record(&self, canonical_dir: &Path, receipt: LifecycleReceipt) {
        self.record_with_deadline(canonical_dir, receipt, Instant::now() + STOP_TIMEOUT);
    }

    fn record_with_deadline(
        &self,
        canonical_dir: &Path,
        receipt: LifecycleReceipt,
        deadline: Instant,
    ) {
        let mut map = lock(&self.map);
        let list = map.entry(canonical_dir.to_path_buf()).or_default();
        list.retain(|entry| entry.receipt.is_pending());
        if receipt.is_pending() {
            list.push(ReceiptEntry { receipt, deadline });
        }
        if list.is_empty() {
            map.remove(canonical_dir);
        }
    }

    #[cfg(test)]
    pub(crate) fn snapshot(&self, canonical_dir: &Path) -> Vec<LifecycleReceipt> {
        self.snapshot_entries(canonical_dir)
            .into_iter()
            .map(|entry| entry.receipt)
            .collect()
    }

    fn snapshot_entries(&self, canonical_dir: &Path) -> Vec<ReceiptEntry> {
        let mut map = lock(&self.map);
        let Some(list) = map.get_mut(canonical_dir) else {
            return Vec::new();
        };
        list.retain(|entry| entry.receipt.is_pending());
        let out = list.clone();
        if list.is_empty() {
            map.remove(canonical_dir);
        }
        out
    }

    #[cfg(test)]
    pub(crate) fn all_pending(&self) -> Vec<LifecycleReceipt> {
        self.all_pending_entries()
            .into_iter()
            .map(|(_, entry)| entry.receipt)
            .collect()
    }

    fn all_pending_entries(&self) -> Vec<(PathBuf, ReceiptEntry)> {
        let mut map = lock(&self.map);
        let mut out = Vec::new();
        map.retain(|dir, list| {
            list.retain(|entry| entry.receipt.is_pending());
            out.extend(list.iter().cloned().map(|entry| (dir.clone(), entry)));
            !list.is_empty()
        });
        out
    }

    /// Sole directory admission gate for starting a new Go node on `canonical_dir`:
    /// - all entries completed -> `Ready`;
    /// - any pending entry already past its recorded deadline -> `StopTimedOut`;
    /// - otherwise waits for the earliest-deadline entry or cancellation.
    pub(crate) async fn admit(
        &self,
        canonical_dir: &Path,
        cancel: &CancellationToken,
    ) -> AdmitResult {
        loop {
            if cancel.is_cancelled() {
                return AdmitResult::Cancelled;
            }
            let mut entries = self.snapshot_entries(canonical_dir);
            if entries.is_empty() {
                return AdmitResult::Ready;
            }
            entries.sort_by_key(|entry| entry.deadline);
            let earliest = entries[0].deadline;
            if Instant::now() >= earliest {
                return AdmitResult::StopTimedOut;
            }
            let next_receipt = entries.remove(0).receipt;
            tokio::select! {
                biased;
                () = cancel.cancelled() => return AdmitResult::Cancelled,
                () = tokio::time::sleep_until(earliest) => {}
                () = wait_one_stopped(
                    next_receipt,
                    #[cfg(any(test, feature = "test-support"))]
                    Some(self),
                ) => {}
            }
        }
    }

    /// Bounded drain across all directories used by `Mesh::drained()`. Waits until every recorded
    /// entry either finishes or passes its recorded deadline, logging an error for any overdue
    /// entries instead of hanging indefinitely.
    pub(crate) async fn wait_all_bounded(&self) {
        loop {
            let entries = self.all_pending_entries();
            if entries.is_empty() {
                return;
            }
            let now = Instant::now();
            let mut active: Vec<ReceiptEntry> = Vec::new();
            let mut overdue_dirs: Vec<PathBuf> = Vec::new();
            for (dir, entry) in entries {
                if entry.deadline <= now {
                    overdue_dirs.push(dir);
                } else {
                    active.push(entry);
                }
            }
            if active.is_empty() {
                for dir in overdue_dirs {
                    tracing::error!(
                        "[Tailscale] stop timed out after {STOP_TIMEOUT:?} for state dir {}",
                        dir.display()
                    );
                }
                return;
            }
            active.sort_by_key(|entry| entry.deadline);
            let earliest = active[0].deadline;
            let next_receipt = active.remove(0).receipt;
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(earliest) => {}
                () = wait_one_stopped(
                    next_receipt,
                    #[cfg(any(test, feature = "test-support"))]
                    Some(self),
                ) => {}
            }
        }
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn set_on_slot_lock_contended(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        self.hooks.set_on_slot_lock_contended(hook);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn set_on_wait_draining(&self, hook: Option<WaitDrainingHook>) {
        *lock(&self.on_wait_draining) = hook;
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn fire_on_slot_lock_contended(&self) {
        self.hooks.fire_on_slot_lock_contended();
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn fire_on_wait_draining(&self, pending: &watch::Receiver<bool>) {
        let hook = lock(&self.on_wait_draining).clone();
        if let Some(hook) = hook {
            hook(pending);
        }
    }
}

/// Resolves a `state-dir` path to a canonical physical directory key so relative, symlinked,
/// and canonical spellings of the same directory share one `DirReceipts` queue even before the
/// leaf directory exists on disk.
pub(crate) fn canonical_dir_key(path: &Path) -> PathBuf {
    if path.as_os_str().is_empty() {
        return PathBuf::new();
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let mut norm = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                norm.pop();
            }
            other => norm.push(other.as_os_str()),
        }
    }
    if let Ok(canon) = std::fs::canonicalize(&norm) {
        return canon;
    }
    let mut tail = Vec::new();
    let mut cur = norm.as_path();
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        cur = parent;
        if let Ok(mut canon) = std::fs::canonicalize(cur) {
            for part in tail.into_iter().rev() {
                canon.push(part);
            }
            return canon;
        }
    }
    norm
}

/// Canonical 32-byte SHA-256 identity key for one Tailscale node configuration.
///
/// Used purely in memory for same-node reuse; never persisted or logged, and holds no copy of
/// `auth_key` or root CA DER bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct NodeIdentity([u8; 32]);

impl fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NodeIdentity(..)")
    }
}

impl NodeIdentity {
    /// Computes the node identity from a pre-canonicalized `canonical_dir` (zero FS syscalls).
    pub(crate) fn new(
        config: &TailscaleMesh,
        canonical_dir: &Path,
        custom_root_cas: &[Vec<u8>],
    ) -> Self {
        fn feed_bytes(ctx: &mut Context, bytes: &[u8]) {
            ctx.update(&(bytes.len() as u64).to_le_bytes());
            ctx.update(bytes);
        }

        // Exhaustive destructuring guarantees any future field added to `TailscaleMesh`
        // must be explicitly accounted for here at compile time.
        let TailscaleMesh {
            hostname,
            auth_key,
            control_url,
            state_dir: _raw_state_dir,
            ephemeral,
            accept_routes,
            exit_node,
            exit_node_allow_lan_access,
            dialer_proxy,
            interface_name,
            routing_mark,
        } = config;

        let mut ctx = Context::new(&SHA256);
        feed_bytes(&mut ctx, hostname.as_bytes());
        feed_bytes(&mut ctx, auth_key.as_bytes());
        feed_bytes(&mut ctx, control_url.as_bytes());
        feed_bytes(&mut ctx, canonical_dir.as_os_str().as_encoded_bytes());
        ctx.update(&[
            u8::from(*ephemeral),
            u8::from(*accept_routes),
            u8::from(*exit_node_allow_lan_access),
        ]);
        feed_bytes(&mut ctx, exit_node.as_bytes());
        feed_bytes(&mut ctx, dialer_proxy.as_bytes());
        feed_bytes(&mut ctx, interface_name.as_bytes());
        ctx.update(&routing_mark.to_le_bytes());
        ctx.update(&(custom_root_cas.len() as u64).to_le_bytes());
        for der in custom_root_cas {
            feed_bytes(&mut ctx, der);
        }
        let digest = ctx.finish();
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_ref());
        Self(out)
    }
}
