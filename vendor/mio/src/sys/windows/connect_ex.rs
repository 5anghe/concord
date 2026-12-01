//! Concord: overlapped `ConnectEx` over `mio`'s IOCP, matching Go 1.27.3's `net/fd_windows.go`
//! (`:122-139`, `:167-180`). Avoids calling non-blocking `ws2_32!connect()`, which routes through
//! `mswsock!WSPConnect` and spawns the process-global `mswsock!SockAsyncThread` helper thread that
//! stalls across CPUs when combined with `IOCTL_AFD_POLL`.
//!
//! Design contract (`DECISIONS 甲` P1–P4, Ruling A):
//! - Single active IOCP consumer (`mio::Poll::poll`); terminal zero-timeout drain belongs solely
//!   to `SelectorInner::drop` after `Poll` has exited (no background reaper thread, no public
//!   `Registry` shutdown hook).
//! - Closing `ConnectExTable` belongs exclusively to `Poll::drop`: if any operations are still
//!   registered in the table at that instant, the non-empty map is immediately sealed with
//!   `ManuallyDrop` (intentionally leaking those few hundred-byte `ConnectOp` allocations so
//!   late kernel writes to `OVERLAPPED` can never UAF), already-taken sockets are cancelled and
//!   closed outside locks, and waiters are woken outside locks (panicking wakers unwind normally,
//!   matching upstream tokio/mio).

use std::cell::UnsafeCell;
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::mem::{self, ManuallyDrop};
use std::net::SocketAddr;
use std::os::windows::io::{AsRawHandle, AsRawSocket, OwnedSocket};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, HANDLE, NTSTATUS, STATUS_SUCCESS};
use windows_sys::Win32::Networking::WinSock::{
    bind, getsockname, getsockopt, setsockopt, WSAGetLastError, WSAGetOverlappedResult, WSAIoctl,
    LPFN_CONNECTEX, SIO_GET_EXTENSION_FUNCTION_POINTER, SIO_TCP_INITIAL_RTO, SOCKADDR_STORAGE,
    SOCKET, SOCKET_ERROR, SOL_SOCKET, SO_PROTOCOL_INFOA, SO_UPDATE_CONNECT_CONTEXT,
    TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS, TCP_INITIAL_RTO_PARAMETERS, WSAEINVAL, WSAID_CONNECTEX,
    WSAPROTOCOL_INFOA, WSA_IO_PENDING, XP1_IFS_HANDLES,
};
use windows_sys::Win32::Storage::FileSystem::SetFileCompletionNotificationModes;
use windows_sys::Win32::System::WindowsProgramming::FILE_SKIP_COMPLETION_PORT_ON_SUCCESS;
use windows_sys::Win32::System::IO::{CancelIoEx, CreateIoCompletionPort, OVERLAPPED};

use super::iocp::CompletionPort;
use super::net::socket_addr;
use super::CONNECT_EX_KEY;

/// Concord: result of attempting to initiate an overlapped `ConnectEx` on a `Registry`.
#[derive(Debug)]
pub enum ConnectExStart {
    /// Overlapped `ConnectEx` was initiated (or completed synchronously when
    /// `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` is confirmed active); poll `ConnectExOp` to
    /// completion and receive back the connected `OwnedSocket`.
    Started(ConnectExOp),
    /// Compatibility fallback: `ConnectEx` is unavailable on the socket's Winsock provider,
    /// `SO_PROTOCOL_INFOA` failed, or `socket` is already associated with another completion port
    /// or lacks `WSA_FLAG_OVERLAPPED`. Returned before any irreversible IOCP association, implicit
    /// `bind`, or `SIO_TCP_INITIAL_RTO`, after passing the same `Open`/`Closed` admission check as
    /// native `ConnectEx`.
    Fallback(OwnedSocket),
}

/// Concord: confirmed IOCP notification contract for synchronous `ConnectEx` (`TRUE`) returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompletionMode {
    /// Confirmed `XP1_IFS_HANDLES` provider with `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` set:
    /// synchronous `ConnectEx` `TRUE` does NOT queue an IOCP packet.
    SkipOnSuccess,
    /// Non-IFS provider (`XP1_IFS_HANDLES == 0`), or IFS provider where
    /// `SetFileCompletionNotificationModes` failed after `CreateIoCompletionPort` already
    /// succeeded: synchronous `ConnectEx` `TRUE` is handled as queuing an IOCP packet.
    AlwaysQueuesPacket,
}

/// Concord: stack-local outcome of a single `ConnectEx` submission call, consumed immediately by
/// `submit_with`.
enum SubmitResult {
    /// `ConnectEx` returned `TRUE` under `CompletionMode::SkipOnSuccess` (kernel will NOT queue an
    /// IOCP packet).
    SyncComplete,
    /// `ConnectEx` returned `WSA_IO_PENDING`, or `TRUE` under `CompletionMode::AlwaysQueuesPacket`
    /// (kernel WILL post exactly one IOCP packet).
    Pending,
    /// `ConnectEx` failed synchronously with a non-`WSA_IO_PENDING` Winsock error (kernel will NOT
    /// queue an IOCP packet).
    ImmediateErr(io::Error),
}

/// Concord: result of looking up a `CONNECT_EX_KEY` IOCP packet in `ConnectExTable`.
pub(super) enum ConnectExCompletion {
    /// Packet matched a tracked `ConnectOp` (removed from `Open`); caller must wake/drop the
    /// optional `Waker` outside selector and `ConnectEx` locks.
    Matched(Option<Waker>),
    /// Foreign (untracked) packet or packet observed after `TableState::Closed`: never dereference
    /// its `lpOverlapped` pointer and never carry a waker.
    Foreign,
}

/// Concord: authoritative keep-alive and admission state for `ConnectEx` operations.
///
/// Membership in `Open(map)` represents keep-alive ownership (either a pre-syscall reservation or
/// an in-flight kernel IRP whose `OVERLAPPED` must stay pinned in memory). `Closed` is entered
/// exclusively from `Poll::drop` after sealing any non-empty map with `ManuallyDrop`.
#[derive(Debug)]
enum TableState {
    Open(HashMap<usize, Arc<ConnectOp>>),
    Closed,
}

/// Concord: selector-owned registry of active `ConnectEx` reservations/in-flight operations and
/// unified admission gate for both native `ConnectEx` and compatibility `Fallback`.
///
/// Lock order: `SelectorInner::update_queue` -> `ConnectExTable::inner` -> `ConnectOp::state`,
/// and `ConnectExTable::inner` is NEVER nested with `ConnectOp::state` or held across any syscall
/// or user `Waker` callback.
#[derive(Debug)]
pub(super) struct ConnectExTable {
    inner: Mutex<TableState>,
}

impl ConnectExTable {
    pub(super) fn new() -> Self {
        Self {
            inner: Mutex::new(TableState::Open(HashMap::new())),
        }
    }

    #[cfg(any(debug_assertions, test))]
    pub(super) fn is_closed(&self) -> bool {
        matches!(
            *self.inner.lock().unwrap_or_else(|e| e.into_inner()),
            TableState::Closed
        )
    }

    /// Unified admission check for compatibility fallback before Tokio calls `socket.connect`.
    fn admit_fallback(&self) -> io::Result<()> {
        match *self.inner.lock().unwrap_or_else(|e| e.into_inner()) {
            TableState::Open(_) => Ok(()),
            TableState::Closed => Err(shutdown_error()),
        }
    }

    /// Unified admission + keep-alive reservation before calling `ConnectEx` outside the lock.
    fn reserve(&self, op: &Arc<ConnectOp>) -> io::Result<()> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match &mut *guard {
            TableState::Open(map) => {
                map.insert(op.overlapped.get() as usize, Arc::clone(op));
                Ok(())
            }
            TableState::Closed => Err(shutdown_error()),
        }
    }

    /// Sole arbiter between cancelling a no-packet reservation (`SyncComplete` / `ImmediateErr`)
    /// and `Poll::drop` closing the table.
    ///
    /// Returns `true` if `Open` still held the reservation (removed cleanly, caller wins), or
    /// `false` if `Poll::drop` already closed and sealed the table (shutdown wins).
    fn cancel_reservation(&self, key: usize) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match &mut *guard {
            TableState::Open(map) => {
                let removed = map.remove(&key);
                debug_assert!(removed.is_some());
                true
            }
            TableState::Closed => false,
        }
    }

    /// Look up and remove a completion packet's `lpOverlapped` pointer from `Open`.
    ///
    /// Caller MUST wake or drop any returned `Waker` strictly outside `update_queue`,
    /// `ConnectExTable::inner`, and `ConnectOp::state`.
    pub(super) fn complete_packet(&self, overlapped: *mut OVERLAPPED) -> ConnectExCompletion {
        let key = overlapped as usize;
        let op = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            match &mut *guard {
                TableState::Open(map) => map.remove(&key),
                TableState::Closed => None,
            }
        };
        let Some(op) = op else {
            // Foreign OVERLAPPED on CONNECT_EX_KEY or post-close packet: never dereference.
            return ConnectExCompletion::Foreign;
        };

        let waker = {
            let mut state = op.state.lock().unwrap_or_else(|e| e.into_inner());
            match mem::replace(&mut *state, ConnectState::Finished) {
                ConnectState::Submitting => {
                    // Fast IOCP packet arrived before `ConnectEx` returned to `start()`.
                    *state = ConnectState::CompletedBeforeSubmitReturned;
                    None
                }
                ConnectState::InFlight { socket, waker } => {
                    *state = ConnectState::ReadyAsync(socket);
                    waker
                }
                other => {
                    // Waiter already finished (`ConnectExOp::drop`) or entered `Shutdown`.
                    *state = other;
                    None
                }
            }
        };
        // `op` drops here outside locks, reclaiming the kernel's strong `Arc` reference.
        ConnectExCompletion::Matched(waker)
    }

    /// Concord: invoked exclusively from `Poll::drop` (the sole active IOCP consumer).
    ///
    /// Transitions `TableState::Open` -> `Closed`. If the taken map is non-empty, immediately
    /// seals it with `ManuallyDrop` (intentionally leaking those few in-flight `ConnectOp`
    /// allocations so late kernel writes to `OVERLAPPED` can never UAF even if a user `Waker`
    /// panics), transitions every entry's waiter state to `Shutdown`, cancels and closes every
    /// already-taken socket outside all locks, and finally wakes waiting futures outside locks
    /// (allowing any waker panic to unwind normally, matching upstream tokio/mio).
    pub(super) fn close_and_forget(&self) {
        let leaked = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            match mem::replace(&mut *guard, TableState::Closed) {
                TableState::Open(map) => map,
                TableState::Closed => return,
            }
        };
        if leaked.is_empty() {
            return;
        }
        // P2: seal the non-empty map FIRST so every kernel-referenced `Arc<ConnectOp>` (and its
        // `OVERLAPPED`) remains alive for the rest of the process regardless of any subsequent
        // unwind or waker panic.
        let leaked = ManuallyDrop::new(leaked);
        let mut to_cancel: Vec<(OwnedSocket, *const OVERLAPPED)> = Vec::new();
        let mut to_wake: Vec<Waker> = Vec::new();
        for op in leaked.values() {
            let mut state = op.state.lock().unwrap_or_else(|e| e.into_inner());
            match mem::replace(&mut *state, ConnectState::Shutdown) {
                ConnectState::Submitting => {
                    // `start()` still exclusively owns `socket` on its stack; leaving `Shutdown`
                    // tells `start()` to cancel and close `socket` when `ConnectEx` returns
                    // `Pending`.
                }
                ConnectState::InFlight { socket, waker } => {
                    to_cancel.push((socket, op.overlapped.get()));
                    if let Some(w) = waker {
                        to_wake.push(w);
                    }
                }
                other => {
                    *state = other;
                }
            }
        }
        // Cancel/close all taken sockets strictly outside `table.inner` and `op.state`.
        for (socket, overlapped) in to_cancel {
            cancel_and_close(socket, overlapped);
        }
        // Wake all waiting futures outside all locks; panics unwind normally (upstream semantics).
        for waker in to_wake {
            waker.wake();
        }
    }
}

fn shutdown_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "mio selector is shutting down during ConnectEx",
    )
}

/// Concord: issue best-effort `CancelIoEx` on `socket` for `overlapped`, then close `socket`.
fn cancel_and_close(socket: OwnedSocket, overlapped: *const OVERLAPPED) {
    // SAFETY: `socket` owns an open Winsock handle, and `overlapped` points to a live
    // `ConnectOp.overlapped` kept alive by `ConnectExTable::Open`, `Poll::drop`'s `ManuallyDrop`
    // seal, OR the caller's own `Arc<ConnectOp>` (in `ConnectExOp::drop` / `submit_with`, which
    // keeps the allocation live even if `complete_packet` already removed the entry from `Open`).
    let _ = unsafe { CancelIoEx(socket.as_raw_socket() as HANDLE, overlapped) };
    drop(socket);
}

/// Concord: refresh socket context after `ConnectEx` (shared by both synchronous and asynchronous
/// completions) so `getpeername`, `getsockname`, and `shutdown` match `connect()`.
fn finish_connected_socket(socket: OwnedSocket) -> io::Result<OwnedSocket> {
    let sock = socket.as_raw_socket() as SOCKET;
    // SAFETY: `sock` is open and owned by `socket`; MSDN specifies `optval = NULL, optlen = 0`
    // for `SO_UPDATE_CONNECT_CONTEXT`.
    if unsafe { setsockopt(sock, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, null(), 0) } == SOCKET_ERROR
    {
        // SAFETY: reads thread-local Winsock error immediately following a failed `setsockopt`.
        let err = unsafe { WSAGetLastError() };
        return Err(io::Error::from_raw_os_error(err));
    }
    Ok(socket)
}

/// Concord: query the `ConnectEx` extension function pointer directly on `sock` via `WSAIoctl`,
/// keeping `LPFN_CONNECTEX` typed without integer-to-function-pointer casts or cross-provider
/// caching.
fn load_connect_ex(sock: SOCKET) -> LPFN_CONNECTEX {
    let mut guid = WSAID_CONNECTEX;
    let mut fn_ptr: LPFN_CONNECTEX = None;
    let mut bytes_returned = 0u32;
    // SAFETY: `sock` is an open Winsock socket owned by the caller; `guid`, `fn_ptr`, and
    // `bytes_returned` are valid stack objects whose exact byte sizes are passed to `WSAIoctl`.
    let rc = unsafe {
        WSAIoctl(
            sock,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&mut guid as *mut windows_sys::core::GUID).cast(),
            mem::size_of_val(&guid) as u32,
            (&mut fn_ptr as *mut LPFN_CONNECTEX).cast(),
            mem::size_of::<LPFN_CONNECTEX>() as u32,
            &mut bytes_returned,
            null_mut(),
            None,
        )
    };
    if rc == SOCKET_ERROR {
        return None;
    }
    fn_ptr
}

/// Concord: query whether `sock` is backed by an IFS Winsock provider (`XP1_IFS_HANDLES`).
/// Returns `None` if `getsockopt(SO_PROTOCOL_INFOA)` fails before any irreversible handle mutation.
fn query_is_ifs_handle(sock: SOCKET) -> Option<bool> {
    // SAFETY: `WSAPROTOCOL_INFOA` is a plain C struct where all-zero is a valid initial state.
    let mut info: WSAPROTOCOL_INFOA = unsafe { mem::zeroed() };
    let mut len = mem::size_of::<WSAPROTOCOL_INFOA>() as i32;
    // SAFETY: `sock` is an open Winsock socket owned by the caller; `info` and `len` match
    // `SO_PROTOCOL_INFOA`.
    let rc = unsafe {
        getsockopt(
            sock,
            SOL_SOCKET,
            SO_PROTOCOL_INFOA,
            (&mut info as *mut WSAPROTOCOL_INFOA).cast(),
            &mut len,
        )
    };
    if rc == SOCKET_ERROR {
        return None;
    }
    Some((info.dwServiceFlags1 & XP1_IFS_HANDLES) != 0)
}

/// Concord: `ConnectEx` requires a previously bound socket. Preserve any explicit local binding
/// (and already-set socket options such as `IP_UNICAST_IF`, `IPV6_UNICAST_IF`, `TCP_NODELAY`) by
/// checking `getsockname()` first; bind the unspecified address only when `getsockname` reports
/// `WSAEINVAL` (unbound).
fn ensure_bound(sock: SOCKET, addr: SocketAddr) -> io::Result<()> {
    // SAFETY: `SOCKADDR_STORAGE` is a plain C struct where all-zero is a valid initial state.
    let mut storage: SOCKADDR_STORAGE = unsafe { mem::zeroed() };
    let mut len = mem::size_of::<SOCKADDR_STORAGE>() as i32;
    // SAFETY: `sock` is an open Winsock socket owned by the caller; `storage` is large enough for
    // any Winsock address and `len` carries its byte size.
    if unsafe {
        getsockname(
            sock,
            (&mut storage as *mut SOCKADDR_STORAGE).cast(),
            &mut len,
        )
    } == 0
    {
        return Ok(());
    }
    // SAFETY: reads thread-local Winsock error immediately following a failed `getsockname`.
    let err = unsafe { WSAGetLastError() };
    if err != WSAEINVAL {
        return Err(io::Error::from_raw_os_error(err));
    }

    let unspecified = match addr {
        SocketAddr::V4(_) => SocketAddr::from(([0u8, 0, 0, 0], 0)),
        SocketAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    };
    let (raw_addr, raw_len) = socket_addr(&unspecified);
    // SAFETY: `sock` is a live, unbound Winsock socket owned by the caller, and `raw_addr` points
    // to a valid `SOCKADDR` of `raw_len` bytes produced by `socket_addr`.
    syscall!(
        bind(sock, raw_addr.as_ptr(), raw_len),
        PartialEq::eq,
        SOCKET_ERROR
    )?;
    Ok(())
}

#[repr(C)]
struct OsVersionInfoW {
    dw_os_version_info_size: u32,
    dw_major_version: u32,
    dw_minor_version: u32,
    dw_build_number: u32,
    dw_platform_id: u32,
    sz_csd_version: [u16; 128],
}

windows_link::link!("ntdll.dll" "system" fn RtlGetVersion(info: *mut OsVersionInfoW) -> NTSTATUS);

fn supports_no_syn_retransmissions_for_version(major: u32, build: u32) -> bool {
    major > 10 || (major == 10 && build >= 16299)
}

/// Concord: returns true on Windows 10 1709 (build 16299) and later, which support
/// `TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS`, matching Go 1.27.3
/// `internal/syscall/windows/version_windows.go:30-46,109-115`.
fn supports_no_syn_retransmissions() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        let mut info = OsVersionInfoW {
            dw_os_version_info_size: mem::size_of::<OsVersionInfoW>() as u32,
            dw_major_version: 0,
            dw_minor_version: 0,
            dw_build_number: 0,
            dw_platform_id: 0,
            sz_csd_version: [0; 128],
        };
        // SAFETY: `info` matches `RTL_OSVERSIONINFOW` with `dwOSVersionInfoSize` set to its exact
        // byte size; `ntdll!RtlGetVersion` is always present on Windows.
        let status = unsafe { RtlGetVersion(&mut info) };
        status == STATUS_SUCCESS
            && supports_no_syn_retransmissions_for_version(
                info.dw_major_version,
                info.dw_build_number,
            )
    })
}

/// Concord: on loopback targets (`127.0.0.0/8` or native `::1`), select the `SIO_TCP_INITIAL_RTO`
/// retry count once by Windows 10 build 16299 capability and issue a single `WSAIoctl` (ignoring
/// failure), matching Go 1.27.3 `net/fd_windows.go:141-165`. When supported and accepted by the
/// provider, this shortens `ConnectEx`'s default SYN retransmission wait on closed loopback ports.
fn configure_loopback_rto(sock: SOCKET, addr: SocketAddr) {
    if !addr.ip().is_loopback() {
        return;
    }
    // `TCP_INITIAL_RTO_UNSPECIFIED_RTT` = `u16::MAX` (keep default/admin RTT).
    // `TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS` = `(UCHAR)-2` = `0xFE` (`65534 as u8`).
    let max_syn_retransmissions = if supports_no_syn_retransmissions() {
        TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS as u8
    } else {
        1
    };
    let mut params = TCP_INITIAL_RTO_PARAMETERS {
        Rtt: u16::MAX,
        MaxSynRetransmissions: max_syn_retransmissions,
    };
    let mut bytes_returned = 0u32;
    // SAFETY: `sock` is an open Winsock socket; `params` and `bytes_returned` are valid stack
    // buffers matching `SIO_TCP_INITIAL_RTO`.
    let _ = unsafe {
        WSAIoctl(
            sock,
            SIO_TCP_INITIAL_RTO,
            (&mut params as *mut TCP_INITIAL_RTO_PARAMETERS).cast(),
            mem::size_of::<TCP_INITIAL_RTO_PARAMETERS>() as u32,
            null_mut(),
            0,
            &mut bytes_returned,
            null_mut(),
            None,
        )
    };
}

/// Concord: waiter-facing state for an asynchronous `ConnectOp`.
///
/// Kernel keep-alive / packet-owed ownership lives solely in `ConnectExTable` (`Open` vs
/// `Closed` + `ManuallyDrop` seal); `ConnectState` exclusively tracks `socket`/`waker` ownership
/// and what terminal outcome `ConnectExOp` can observe.
enum ConnectState {
    /// Reserved in `ConnectExTable::Open` while `start()` calls `ConnectEx` outside locks;
    /// `start()` still exclusively owns `OwnedSocket` on its stack.
    Submitting,
    /// `complete_packet` arrived and removed the entry from `Open` before `ConnectEx` returned to
    /// `start()`; `start()` still holds `OwnedSocket` on its stack and will promote to
    /// `ReadyAsync(socket)` on `SubmitResult::Pending`.
    CompletedBeforeSubmitReturned,
    /// `ConnectEx` returned `Pending`; `ConnectOp` owns `socket` and the optional waiter `waker`.
    InFlight {
        socket: OwnedSocket,
        waker: Option<Waker>,
    },
    /// Kernel posted the IOCP packet and `complete_packet` removed the entry from `Open`;
    /// `poll_complete` reads `WSAGetOverlappedResult` and calls `SO_UPDATE_CONNECT_CONTEXT`.
    ReadyAsync(OwnedSocket),
    /// `Poll::drop` closed the table (and sealed any non-empty map); waiter observes
    /// `shutdown_error()` on its next poll.
    Shutdown,
    /// Terminal waiter state (result consumed by `poll_complete` or cancelled/dropped by
    /// `ConnectExOp::drop`). May coexist with an in-flight kernel packet whose `Arc<ConnectOp>`
    /// keep-alive is owned by `ConnectExTable::Open` or sealed by `Poll::drop`.
    Finished,
}

/// Concord: pure decision mapping IFS capability and `SetFileCompletionNotificationModes` result
/// to `CompletionMode` (P4: after irreversible `CreateIoCompletionPort`, IFS mode-set failure
/// continues under `AlwaysQueuesPacket` rather than falling back).
fn resolve_completion_mode(is_ifs: bool, set_mode_ok: bool) -> CompletionMode {
    if is_ifs && set_mode_ok {
        CompletionMode::SkipOnSuccess
    } else {
        CompletionMode::AlwaysQueuesPacket
    }
}

/// Concord: pure decision mapping `(CompletionMode, ConnectEx return, WSAGetLastError)` to
/// `SubmitResult`, shared by production `start()` and exhaustive unit tests.
fn classify_connect_ex_submit(mode: CompletionMode, ok: i32, last_err: i32) -> SubmitResult {
    if ok != 0 {
        match mode {
            CompletionMode::SkipOnSuccess => SubmitResult::SyncComplete,
            CompletionMode::AlwaysQueuesPacket => SubmitResult::Pending,
        }
    } else if last_err == WSA_IO_PENDING {
        SubmitResult::Pending
    } else {
        SubmitResult::ImmediateErr(io::Error::from_raw_os_error(last_err))
    }
}

/// Concord: shared overlapped state kept alive by `ConnectExOp` and, while reserved or awaiting a
/// kernel IOCP packet, by a strong `Arc<ConnectOp>` stored in `ConnectExTable::Open` (or sealed in
/// `ManuallyDrop` by `Poll::drop`).
struct ConnectOp {
    overlapped: UnsafeCell<OVERLAPPED>,
    state: Mutex<ConnectState>,
}

// SAFETY: `state` is protected by a `Mutex`. Whenever the Windows kernel may write `overlapped`
// (any time the op is in `ConnectExTable::Open` or after `Poll::drop` has sealed the non-empty map
// in `ManuallyDrop`), the `Arc<ConnectOp>` stays alive at its heap address regardless of whether
// `state` is `Submitting`, `InFlight`, `Shutdown`, or `Finished`, and Rust code only passes
// `overlapped.get()` to `ConnectEx` or `CancelIoEx` without reading or writing the struct fields.
// Rust code reads `overlapped` (via `WSAGetOverlappedResult`) ONLY in `ConnectState::ReadyAsync`,
// which is exclusively reachable after `complete_packet` has removed the entry from
// `ConnectExTable::Open` (proving the kernel has finished writing `overlapped`).
unsafe impl Send for ConnectOp {}
unsafe impl Sync for ConnectOp {}

// Concord: opaque `Debug` implementation for `ConnectOp` so `ConnectExTable` derives `Debug`.
impl fmt::Debug for ConnectOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectOp").finish_non_exhaustive()
    }
}

impl ConnectOp {
    fn new_submitting() -> Self {
        Self {
            // SAFETY: `OVERLAPPED` is a plain C struct where all-zero is a valid initial state.
            overlapped: UnsafeCell::new(unsafe { mem::zeroed() }),
            state: Mutex::new(ConnectState::Submitting),
        }
    }
}

/// Concord: internal representation of `ConnectExOp`, separating lock-free synchronous completions
/// from asynchronous overlapped operations without any mirror boolean.
enum ConnectExOpInner {
    /// `ConnectEx` returned `TRUE` under `SkipOnSuccess` and `cancel_reservation` won (`true`);
    /// `None` once consumed by `poll_complete` or dropped.
    Sync(Option<OwnedSocket>),
    /// Asynchronous overlapped operation shared with `ConnectExTable` until `complete_packet`.
    Async(Arc<ConnectOp>),
}

/// Concord: an in-flight (or synchronously ready) Windows `ConnectEx` operation driven by `mio`'s
/// completion port.
///
/// Owns the connecting `OwnedSocket` until `poll_complete` finishes and yields it back on success.
/// Dropping `ConnectExOp` before completion cancels the overlapped I/O via `CancelIoEx`, closes
/// the socket, drops any registered `Waker` outside locks, and leaves the kernel's `Arc<ConnectOp>`
/// owned by `ConnectExTable` until the completion packet arrives (or `Poll::drop` seals it).
pub struct ConnectExOp {
    inner: ConnectExOpInner,
}

impl fmt::Debug for ConnectExOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectExOp").finish_non_exhaustive()
    }
}

impl ConnectExOp {
    fn from_sync(socket: OwnedSocket) -> Self {
        Self {
            inner: ConnectExOpInner::Sync(Some(socket)),
        }
    }

    fn from_async(op: Arc<ConnectOp>) -> Self {
        Self {
            inner: ConnectExOpInner::Async(op),
        }
    }

    /// Poll the `ConnectEx` operation to completion.
    ///
    /// Clones new wakers and drops displaced or unused wakers strictly outside `op.state` so a
    /// reentrant `Wake` implementation cannot deadlock against `ConnectExTable` or `ConnectOp`.
    /// The `InFlight.waker` slot is the sole source of truth for waker registration.
    pub fn poll_complete(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<OwnedSocket>> {
        let op = match &mut self.inner {
            ConnectExOpInner::Sync(slot) => {
                return match slot.take() {
                    Some(socket) => Poll::Ready(finish_connected_socket(socket)),
                    None => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "ConnectExOp polled after completion",
                    ))),
                };
            }
            ConnectExOpInner::Async(op) => op,
        };

        // Phase 1: check terminal state or already-matching waker slot under a single lock.
        let terminal = {
            let mut state = op.state.lock().unwrap_or_else(|e| e.into_inner());
            match &mut *state {
                ConnectState::InFlight { waker, .. } => {
                    if waker
                        .as_ref()
                        .is_some_and(|existing| existing.will_wake(cx.waker()))
                    {
                        return Poll::Pending;
                    }
                    None
                }
                _ => Some(mem::replace(&mut *state, ConnectState::Finished)),
            }
        };

        let ready = match terminal {
            Some(ready) => ready,
            None => {
                // Phase 2: clone caller's waker strictly outside `op.state`, then re-check state.
                let new_waker = cx.waker().clone();
                let (terminal, dropped_waker) = {
                    let mut state = op.state.lock().unwrap_or_else(|e| e.into_inner());
                    match &mut *state {
                        ConnectState::InFlight { waker, .. } => (None, waker.replace(new_waker)),
                        _ => (
                            Some(mem::replace(&mut *state, ConnectState::Finished)),
                            Some(new_waker),
                        ),
                    }
                };
                // Drop any displaced or unused waker strictly outside `op.state`.
                drop(dropped_waker);
                match terminal {
                    Some(ready) => ready,
                    None => return Poll::Pending,
                }
            }
        };

        match ready {
            ConnectState::ReadyAsync(socket) => {
                let sock = socket.as_raw_socket() as SOCKET;
                let mut transferred = 0u32;
                let mut flags = 0u32;
                // SAFETY: `ConnectState::ReadyAsync` guarantees `complete_packet` already removed
                // this op from `ConnectExTable::Open` and the kernel has finished writing
                // `op.overlapped`, while `socket` is owned locally and still open.
                let ok = unsafe {
                    WSAGetOverlappedResult(
                        sock,
                        op.overlapped.get(),
                        &mut transferred,
                        0,
                        &mut flags,
                    )
                };
                if ok == 0 {
                    // SAFETY: reads thread-local Winsock error immediately following a failed
                    // `WSAGetOverlappedResult`.
                    let err = unsafe { WSAGetLastError() };
                    return Poll::Ready(Err(io::Error::from_raw_os_error(err)));
                }
                Poll::Ready(finish_connected_socket(socket))
            }
            ConnectState::Shutdown => Poll::Ready(Err(shutdown_error())),
            ConnectState::Finished
            | ConnectState::Submitting
            | ConnectState::CompletedBeforeSubmitReturned
            | ConnectState::InFlight { .. } => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ConnectExOp polled after completion",
            ))),
        }
    }
}

impl Drop for ConnectExOp {
    fn drop(&mut self) {
        // Concord: single moved disposal outcome so `Drop` never carries three independent slots.
        enum Disposal {
            Cancel {
                socket: OwnedSocket,
                waker: Option<Waker>,
            },
            DropSocket(OwnedSocket),
            None,
        }

        let op = match &mut self.inner {
            ConnectExOpInner::Sync(slot) => {
                drop(slot.take());
                return;
            }
            ConnectExOpInner::Async(op) => op,
        };

        let disposal = {
            let mut state = op.state.lock().unwrap_or_else(|e| e.into_inner());
            match mem::replace(&mut *state, ConnectState::Finished) {
                ConnectState::InFlight { socket, waker } => Disposal::Cancel { socket, waker },
                ConnectState::ReadyAsync(socket) => Disposal::DropSocket(socket),
                ConnectState::Shutdown
                | ConnectState::Finished
                | ConnectState::Submitting
                | ConnectState::CompletedBeforeSubmitReturned => Disposal::None,
            }
        };
        // Cancel/close socket and drop any stored waker strictly outside `op.state`.
        // `op` (`&mut Arc<ConnectOp>`) stays alive across `cancel_and_close` even if
        // `complete_packet` concurrently removed the entry from `ConnectExTable::Open`.
        match disposal {
            Disposal::Cancel { socket, waker } => {
                cancel_and_close(socket, op.overlapped.get());
                drop(waker);
            }
            Disposal::DropSocket(socket) => drop(socket),
            Disposal::None => {}
        }
    }
}

/// Concord: associate `socket` with `cp` and issue an overlapped `ConnectEx` to `addr`.
///
/// Compatibility probes run before any irreversible handle mutation (`CreateIoCompletionPort`,
/// `SetFileCompletionNotificationModes`, `ensure_bound`, `SIO_TCP_INITIAL_RTO`), and both fallback
/// and native paths pass through `ConnectExTable`'s single `Open`/`Closed` admission gate.
pub(super) fn start(
    cp: &CompletionPort,
    table: &ConnectExTable,
    socket: OwnedSocket,
    addr: SocketAddr,
) -> io::Result<ConnectExStart> {
    // Concord: single fallback exit enforcing unified `Open`/`Closed` admission before returning
    // the untouched socket to compatibility `connect()`.
    let fallback = |socket: OwnedSocket| -> io::Result<ConnectExStart> {
        table.admit_fallback()?;
        Ok(ConnectExStart::Fallback(socket))
    };

    let sock = socket.as_raw_socket() as SOCKET;
    let Some(connect_ex) = load_connect_ex(sock) else {
        return fallback(socket);
    };

    let Some(is_ifs) = query_is_ifs_handle(sock) else {
        return fallback(socket);
    };

    // Associate the socket with mio's IOCP under reserved `CONNECT_EX_KEY` BEFORE
    // `SetFileCompletionNotificationModes`, `ensure_bound`, or `configure_loopback_rto` so
    // already-associated or non-overlapped imported sockets fall back untouched.
    // SAFETY: `sock` is an open handle owned by `socket`, and `cp` is this selector's live IOCP.
    let iocp = unsafe {
        CreateIoCompletionPort(
            sock as HANDLE,
            cp.as_raw_handle() as HANDLE,
            CONNECT_EX_KEY,
            0,
        )
    };
    if iocp.is_null() {
        let err = io::Error::last_os_error();
        // `load_connect_ex` already proved `sock` is a live Winsock handle and `cp` is our live
        // IOCP, so `ERROR_INVALID_PARAMETER` means `sock` is already associated with an IOCP or
        // was opened without `WSA_FLAG_OVERLAPPED` — both require compatibility fallback.
        if err.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
            return fallback(socket);
        }
        return Err(err);
    }

    // P4: `CreateIoCompletionPort` has already succeeded (irreversible handle mutation). On IFS
    // handles try `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`; if setting the mode fails, do NOT return
    // `Fallback` with a mutated handle — `resolve_completion_mode` selects `AlwaysQueuesPacket`.
    let set_mode_ok = if is_ifs {
        // SAFETY: `sock` is an open IFS socket handle now associated with our IOCP.
        // `SetFileCompletionNotificationModes` is idempotent for
        // `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` and permanent for the handle's lifetime.
        unsafe {
            SetFileCompletionNotificationModes(
                sock as HANDLE,
                FILE_SKIP_COMPLETION_PORT_ON_SUCCESS as u8,
            ) != 0
        }
    } else {
        false
    };
    let mode = resolve_completion_mode(is_ifs, set_mode_ok);

    ensure_bound(sock, addr)?;
    configure_loopback_rto(sock, addr);

    let (raw_addr, raw_len) = socket_addr(&addr);
    submit_with(table, socket, |submit_sock, overlapped_ptr| {
        let mut bytes_sent = 0u32;
        // SAFETY: `submit_sock` is owned on the caller's stack for the entire duration of this
        // call, `raw_addr` is valid for `raw_len` bytes, and `overlapped_ptr` points to
        // `ConnectOp.overlapped` kept alive by the pre-inserted `ConnectExTable::Open` reservation
        // (or sealed by `Poll::drop` if shutdown races with this call).
        let ok = unsafe {
            connect_ex(
                submit_sock,
                raw_addr.as_ptr(),
                raw_len,
                null(),
                0,
                &mut bytes_sent,
                overlapped_ptr,
            )
        };
        let last_err = if ok == 0 {
            // SAFETY: reads thread-local Winsock error immediately following a FALSE `ConnectEx`.
            unsafe { WSAGetLastError() }
        } else {
            0
        };
        classify_connect_ex_submit(mode, ok, last_err)
    })
    .map(ConnectExStart::Started)
}

/// Concord: lock-free-across-syscall submission protocol.
///
/// 1. Under a short `table.inner` lock, reserve `(overlapped_ptr, Arc<ConnectOp>)` in
///    `TableState::Open` (or reject immediately on `Closed`).
/// 2. Release `table.inner` and invoke `submit` while exclusively owning `socket` on the stack.
/// 3. For no-packet outcomes (`SyncComplete` / `ImmediateErr`), `table.cancel_reservation` is the
///    sole arbiter against a racing `Poll::drop`. For `Pending`, transition `op.state` from
///    `Submitting` -> `InFlight`, `CompletedBeforeSubmitReturned` -> `ReadyAsync`, or on
///    `Shutdown` cancel and close `socket` outside locks.
fn submit_with<F>(table: &ConnectExTable, socket: OwnedSocket, submit: F) -> io::Result<ConnectExOp>
where
    F: FnOnce(SOCKET, *mut OVERLAPPED) -> SubmitResult,
{
    let op = Arc::new(ConnectOp::new_submitting());
    let overlapped_ptr = op.overlapped.get();
    let key = overlapped_ptr as usize;
    table.reserve(&op)?;

    let submit_sock = socket.as_raw_socket() as SOCKET;
    match submit(submit_sock, overlapped_ptr) {
        SubmitResult::SyncComplete => {
            if table.cancel_reservation(key) {
                Ok(ConnectExOp::from_sync(socket))
            } else {
                // `Poll::drop` won `table.inner` and sealed `op`; never return `Sync(socket)`.
                drop(socket);
                Err(shutdown_error())
            }
        }
        SubmitResult::ImmediateErr(err) => {
            let _ = table.cancel_reservation(key);
            drop(socket);
            Err(err)
        }
        SubmitResult::Pending => {
            let mut cancel_now = None;
            {
                let mut state = op.state.lock().unwrap_or_else(|e| e.into_inner());
                match mem::replace(&mut *state, ConnectState::Finished) {
                    ConnectState::Submitting => {
                        *state = ConnectState::InFlight {
                            socket,
                            waker: None,
                        };
                    }
                    ConnectState::CompletedBeforeSubmitReturned => {
                        // Fast completion packet already arrived and removed `op` from `Open`
                        // before `ConnectEx` returned; caller owns the ready result even if
                        // `Poll` has since exited.
                        *state = ConnectState::ReadyAsync(socket);
                    }
                    ConnectState::Shutdown => {
                        *state = ConnectState::Shutdown;
                        cancel_now = Some(socket);
                    }
                    other => {
                        *state = other;
                        unreachable!("unexpected ConnectState during Pending commit");
                    }
                }
            }
            if let Some(socket) = cancel_now {
                cancel_and_close(socket, overlapped_ptr);
                return Err(shutdown_error());
            }
            Ok(ConnectExOp::from_async(op))
        }
    }
}

#[cfg(test)]
mod concord_tests {
    use super::*;
    use std::net::TcpListener;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{RawWaker, RawWakerVTable, Wake};
    use std::time::Duration;

    struct CountWaker(AtomicUsize);
    impl Wake for CountWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct PanicOnWake {
        woken: AtomicUsize,
    }
    impl Wake for PanicOnWake {
        fn wake(self: Arc<Self>) {
            self.woken.fetch_add(1, Ordering::SeqCst);
            panic!("intentional waker panic during Poll::drop");
        }
    }

    fn dummy_socket() -> OwnedSocket {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        OwnedSocket::from(listener)
    }

    #[test]
    fn poll_drop_seals_in_flight_table_even_when_waker_panics() {
        let table = ConnectExTable::new();
        let mut op = submit_with(&table, dummy_socket(), |_, _| SubmitResult::Pending).unwrap();

        let weak_op = match &op.inner {
            ConnectExOpInner::Async(arc) => Arc::downgrade(arc),
            ConnectExOpInner::Sync(_) => panic!("expected Async op"),
        };

        let panic_waker = Arc::new(PanicOnWake {
            woken: AtomicUsize::new(0),
        });
        let waker = Waker::from(Arc::clone(&panic_waker));
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(op.poll_complete(&mut cx), Poll::Pending));
        // Strong count: 1 in `ConnectExOp` + 1 in `ConnectExTable::Open`.
        assert_eq!(weak_op.strong_count(), 2);

        let panicked = catch_unwind(AssertUnwindSafe(|| {
            table.close_and_forget();
        }));
        assert!(panicked.is_err(), "waker panic must unwind normally");
        assert_eq!(panic_waker.woken.load(Ordering::SeqCst), 1);
        assert!(table.is_closed());

        // Drop the caller's handle; the `ManuallyDrop`-sealed map MUST still keep `ConnectOp`
        // (and its `OVERLAPPED`) alive so any late kernel write cannot UAF.
        drop(op);
        assert_eq!(
            weak_op.strong_count(),
            1,
            "sealed table must preserve kernel's Arc<ConnectOp> across waker panic unwind"
        );
    }

    #[test]
    fn empty_table_close_does_not_leak_and_rejects_both_native_and_fallback() {
        let table = ConnectExTable::new();
        table.close_and_forget();
        assert!(table.is_closed());

        // Unified admission: both `admit_fallback` and `reserve` reject after `Closed`.
        let err = table.admit_fallback().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

        let err = submit_with(&table, dummy_socket(), |_, _| {
            unreachable!("submit closure must not run after table is Closed")
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn fast_packet_before_submit_returns_survives_poll_drop_and_delivers_result() {
        let table = ConnectExTable::new();
        let op = submit_with(&table, dummy_socket(), |_, ov| {
            // 1. Fast completion packet arrives while `ConnectEx` is still executing.
            assert!(matches!(
                table.complete_packet(ov),
                ConnectExCompletion::Matched(None)
            ));
            // 2. `Poll::drop` closes the table before `ConnectEx` returns.
            table.close_and_forget();
            // 3. `ConnectEx` finally returns `Pending`.
            SubmitResult::Pending
        })
        .unwrap();

        // Caller owns `ReadyAsync(socket)` (NOT `Shutdown`!), and `op` was already removed from
        // `Open` so `Poll::drop` did not leak it.
        let weak_op = match &op.inner {
            ConnectExOpInner::Async(arc) => Arc::downgrade(arc),
            ConnectExOpInner::Sync(_) => panic!("expected Async op"),
        };
        assert_eq!(weak_op.strong_count(), 1);
        let state_is_ready_async = match &op.inner {
            ConnectExOpInner::Async(arc) => {
                matches!(*arc.state.lock().unwrap(), ConnectState::ReadyAsync(_))
            }
            ConnectExOpInner::Sync(_) => false,
        };
        assert!(state_is_ready_async);

        // Drop cleans up without leaking.
        drop(op);
        assert_eq!(weak_op.strong_count(), 0);
    }

    #[test]
    fn close_racing_sync_complete_and_immediate_err_decided_by_cancel_reservation() {
        // 1. `Poll::drop` closes the table before `SyncComplete` calls `cancel_reservation`:
        //    `cancel_reservation` returns `false`, so `SyncComplete` must NOT hand back `Sync`.
        let table = ConnectExTable::new();
        let err = submit_with(&table, dummy_socket(), |_, _| {
            table.close_and_forget();
            SubmitResult::SyncComplete
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

        // 2. `SyncComplete` wins `cancel_reservation` while table is `Open`: returns lock-free
        //    `Sync(Some(socket))` and leaves table empty.
        let table_open = ConnectExTable::new();
        let op = submit_with(&table_open, dummy_socket(), |_, _| {
            SubmitResult::SyncComplete
        })
        .unwrap();
        assert!(matches!(op.inner, ConnectExOpInner::Sync(Some(_))));
        drop(op);

        // 3. `ImmediateErr` racing `Poll::drop`: returns original OS error cleanly.
        let table_err = ConnectExTable::new();
        let err = submit_with(&table_err, dummy_socket(), |_, _| {
            table_err.close_and_forget();
            SubmitResult::ImmediateErr(io::Error::from_raw_os_error(10061))
        })
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(10061));
    }

    #[test]
    fn close_racing_pending_both_orderings_converge() {
        // Ordering A: `close_and_forget` finishes setting `Shutdown` before `submit` returns
        // `Pending` -> `submit_with` cancels/closes `socket` and returns `shutdown_error`.
        let table = ConnectExTable::new();
        let err = submit_with(&table, dummy_socket(), |_, _| {
            table.close_and_forget();
            SubmitResult::Pending
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

        // Ordering B: `Pending` publishes `InFlight` before `close_and_forget` visits `op.state`
        // -> `close_and_forget` takes `(socket, waker)`, sets `Shutdown`, and wakes caller.
        let table2 = ConnectExTable::new();
        let mut op = submit_with(&table2, dummy_socket(), |_, _| SubmitResult::Pending).unwrap();
        let counter = Arc::new(CountWaker(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&counter));
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(op.poll_complete(&mut cx), Poll::Pending));
        table2.close_and_forget();
        assert_eq!(counter.0.load(Ordering::SeqCst), 1);
        let err = match op.poll_complete(&mut cx) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected shutdown error, got {other:?}"),
        };
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        // Second poll after `Shutdown` returns `InvalidInput` (state moved to `Finished`).
        let err2 = match op.poll_complete(&mut cx) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected InvalidInput on repoll, got {other:?}"),
        };
        assert_eq!(err2.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn poll_complete_clones_waker_outside_op_state_lock() {
        // Witness whose `RawWakerVTable::clone` re-acquires `op.state.try_lock()` to prove
        // `poll_complete` never holds `op.state` during `Waker::clone`.
        struct CloneWitness {
            op: Arc<ConnectOp>,
            clone_observed_unlocked: AtomicBool,
        }

        // SAFETY: `CloneWitness` is `Send + Sync` (`Arc<ConnectOp>` + `AtomicBool`). Every
        // `RawWaker` created with `VTABLE` owns exactly one strong `Arc<CloneWitness>` reference
        // produced by `Arc::into_raw`:
        // - `clone_fn` borrows the caller's reference (`Arc::from_raw` + `mem::forget`) and hands
        //   out one newly cloned strong reference via `Arc::into_raw`;
        // - `wake_fn` and `drop_fn` each consume their single owned reference via `Arc::from_raw`;
        // - `wake_by_ref_fn` does not consume or dereference `data`.
        unsafe fn clone_fn(data: *const ()) -> RawWaker {
            let arc = Arc::from_raw(data.cast::<CloneWitness>());
            // If `poll_complete` held `op.state` across `clone()`, `try_lock()` would fail.
            if arc.op.state.try_lock().is_ok() {
                arc.clone_observed_unlocked.store(true, Ordering::SeqCst);
            }
            let cloned = Arc::clone(&arc);
            mem::forget(arc);
            RawWaker::new(Arc::into_raw(cloned).cast(), &VTABLE)
        }
        unsafe fn wake_fn(data: *const ()) {
            drop(Arc::from_raw(data.cast::<CloneWitness>()));
        }
        unsafe fn wake_by_ref_fn(_data: *const ()) {}
        unsafe fn drop_fn(data: *const ()) {
            drop(Arc::from_raw(data.cast::<CloneWitness>()));
        }
        static VTABLE: RawWakerVTable =
            RawWakerVTable::new(clone_fn, wake_fn, wake_by_ref_fn, drop_fn);

        let table = ConnectExTable::new();
        let mut op = submit_with(&table, dummy_socket(), |_, _| SubmitResult::Pending).unwrap();
        let arc_op = match &op.inner {
            ConnectExOpInner::Async(arc) => Arc::clone(arc),
            ConnectExOpInner::Sync(_) => panic!("expected Async op"),
        };
        let witness = Arc::new(CloneWitness {
            op: arc_op,
            clone_observed_unlocked: AtomicBool::new(false),
        });
        let raw = RawWaker::new(Arc::into_raw(Arc::clone(&witness)).cast(), &VTABLE);
        // SAFETY: `raw` carries one owned `Arc<CloneWitness>` matching `VTABLE`'s contract above
        // (and `CloneWitness: Send + Sync`).
        let waker = unsafe { Waker::from_raw(raw) };
        let mut cx = Context::from_waker(&waker);

        assert!(matches!(op.poll_complete(&mut cx), Poll::Pending));
        assert!(
            witness.clone_observed_unlocked.load(Ordering::SeqCst),
            "Waker::clone must execute outside op.state lock"
        );
        drop(op);
        table.close_and_forget();
    }

    #[test]
    fn completion_mode_and_submit_classification_cover_all_mappings() {
        // Exhaustive P4 notification-mode matrix:
        assert_eq!(
            resolve_completion_mode(true, true),
            CompletionMode::SkipOnSuccess
        );
        assert_eq!(
            resolve_completion_mode(true, false),
            CompletionMode::AlwaysQueuesPacket
        );
        assert_eq!(
            resolve_completion_mode(false, true),
            CompletionMode::AlwaysQueuesPacket
        );
        assert_eq!(
            resolve_completion_mode(false, false),
            CompletionMode::AlwaysQueuesPacket
        );

        // Exhaustive `(CompletionMode, ConnectEx return, WSAGetLastError) -> SubmitResult` matrix:
        assert!(matches!(
            classify_connect_ex_submit(CompletionMode::SkipOnSuccess, 1, 0),
            SubmitResult::SyncComplete
        ));
        assert!(matches!(
            classify_connect_ex_submit(CompletionMode::AlwaysQueuesPacket, 1, 0),
            SubmitResult::Pending
        ));
        assert!(matches!(
            classify_connect_ex_submit(CompletionMode::SkipOnSuccess, 0, WSA_IO_PENDING),
            SubmitResult::Pending
        ));
        assert!(matches!(
            classify_connect_ex_submit(CompletionMode::AlwaysQueuesPacket, 0, WSA_IO_PENDING),
            SubmitResult::Pending
        ));
        assert!(matches!(
            classify_connect_ex_submit(CompletionMode::SkipOnSuccess, 0, 10061),
            SubmitResult::ImmediateErr(e) if e.raw_os_error() == Some(10061)
        ));
        assert!(matches!(
            classify_connect_ex_submit(CompletionMode::AlwaysQueuesPacket, 0, 10060),
            SubmitResult::ImmediateErr(e) if e.raw_os_error() == Some(10060)
        ));
    }

    #[test]
    fn foreign_overlapped_on_connect_ex_key_is_ignored_without_deref() {
        let table = ConnectExTable::new();
        let mut poll = crate::Poll::new().unwrap();
        let mut events = crate::Events::with_capacity(8);
        let bogus_overlapped = 0x1000usize as *mut OVERLAPPED;
        assert!(matches!(
            table.complete_packet(bogus_overlapped),
            ConnectExCompletion::Foreign
        ));

        // Post a foreign packet directly onto `poll`'s IOCP under `CONNECT_EX_KEY` and verify
        // `poll.poll()` ignores it cleanly without dereferencing `0x1000` or waking spuriously.
        poll.registry()
            .selector()
            .clone_port()
            .post(super::super::iocp::CompletionStatus::new(
                0,
                CONNECT_EX_KEY,
                bogus_overlapped.cast::<super::super::Overlapped>(),
            ))
            .unwrap();
        poll.poll(&mut events, Some(Duration::from_millis(20)))
            .unwrap();
        assert!(events.is_empty());
    }

    #[test]
    fn loopback_rto_version_threshold_matches_win10_16299() {
        assert!(!supports_no_syn_retransmissions_for_version(6, 9600));
        assert!(!supports_no_syn_retransmissions_for_version(10, 15063));
        assert!(!supports_no_syn_retransmissions_for_version(10, 16298));
        assert!(supports_no_syn_retransmissions_for_version(10, 16299));
        assert!(supports_no_syn_retransmissions_for_version(10, 22621));
    }

    #[cfg(feature = "os-ext")]
    #[test]
    fn named_pipe_tokens_skip_all_reserved_keys_across_wrap_around() {
        use std::sync::atomic::AtomicUsize;

        // Start near `usize::MAX - 2` (odd) so the next ticks step across `usize::MAX`, wrap to
        // `1` (`TIMER_KEY`), `3` (`NAMED_PIPE_EVENT_KEY`), `5` (`CONNECT_EX_KEY`), and land on `7`.
        let near_max = AtomicUsize::new(usize::MAX - 2);
        let t1 = super::super::named_pipe::next_named_pipe_token_from(&near_max);
        let t2 = super::super::named_pipe::next_named_pipe_token_from(&near_max);
        assert_eq!(t1, usize::MAX);
        assert_eq!(t2, 7);

        // Starting from 1 skips 3 and 5 as well.
        let from_one = AtomicUsize::new(1);
        assert_eq!(
            super::super::named_pipe::next_named_pipe_token_from(&from_one),
            7
        );
    }

    #[cfg(all(feature = "os-poll", feature = "os-ext"))]
    #[test]
    fn named_pipe_full_width_tokens_and_reregister_do_not_collide_with_connect_ex_key() {
        use crate::event::Source;
        use crate::windows::NamedPipe;
        use crate::{Events, Interest, Poll, Token};
        use std::fs::OpenOptions;
        use std::io::{Read, Write};

        let pipe_name = format!(
            r"\\.\pipe\concord-mio-connectex-collision-{}",
            std::process::id()
        );
        let mut server = NamedPipe::new(&pipe_name).unwrap();
        let mut poll = Poll::new().unwrap();
        let mut events = Events::with_capacity(16);

        // `Token(usize::MAX >> 1)` previously collided with `CONNECT_EX_KEY` via `(t << 1) + 1`,
        // and `Token(usize::MAX)` previously lost its MSB. Verify both deliver verbatim!
        let colliding_token = Token(usize::MAX >> 1);
        let max_token = Token(usize::MAX);

        server
            .register(
                poll.registry(),
                colliding_token,
                Interest::READABLE | Interest::WRITABLE,
            )
            .unwrap();

        let mut client = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&pipe_name)
            .unwrap();

        // Trigger self-posted writable event via `reregister` with `colliding_token`, then
        // immediately `reregister` to `max_token` BEFORE polling to prove queued `PostedEvent`
        // preserves the token captured at post time (baseline semantics).
        server
            .reregister(
                poll.registry(),
                colliding_token,
                Interest::READABLE | Interest::WRITABLE,
            )
            .unwrap();
        server
            .reregister(
                poll.registry(),
                max_token,
                Interest::READABLE | Interest::WRITABLE,
            )
            .unwrap();

        let mut seen_colliding = false;
        let mut seen_max = false;
        for _ in 0..8 {
            poll.poll(&mut events, Some(Duration::from_millis(50)))
                .unwrap();
            for ev in events.iter() {
                if ev.token() == colliding_token {
                    seen_colliding = true;
                }
                if ev.token() == max_token {
                    seen_max = true;
                }
            }
            if seen_colliding && seen_max {
                break;
            }
        }
        assert!(
            seen_colliding,
            "NamedPipe self-posted Token(usize::MAX >> 1) must be delivered without colliding with CONNECT_EX_KEY"
        );
        assert!(
            seen_max,
            "NamedPipe self-posted Token(usize::MAX) must preserve MSB verbatim"
        );

        // Verify live data transfer and post-drop Weak<SelectorInner> guard (read on broken pipe
        // after Poll + SelectorInner are dropped must not post or panic).
        client.write_all(b"ok").unwrap();
        let mut buf = [0u8; 4];
        let mut got = 0;
        for _ in 0..8 {
            match server.read(&mut buf[got..]) {
                Ok(n) => {
                    got += n;
                    if got == 2 {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    poll.poll(&mut events, Some(Duration::from_millis(50)))
                        .unwrap();
                }
                Err(e) => panic!("unexpected pipe read error: {e:?}"),
            }
        }
        assert_eq!(&buf[..got], b"ok");
        drop(client);
        drop(poll);
        // SelectorInner has dropped; reading the broken pipe must safely skip `schedule_event`.
        let _ = server.read(&mut buf);
    }
}
