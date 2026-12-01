#![cfg(windows)]
#![allow(
    clippy::disallowed_methods,
    reason = "Tests tokio::net::TcpStream::connect's Windows ConnectEx path directly"
)]

//! Windows overlapped `ConnectEx` regression contracts for vendored `mio` + `tokio`.
//!
//! Each test documents its observable negative control (never relying on compile errors):
//! - `connect_success_updates_context_and_transfers_data`: proves via `CreateIoCompletionPort`
//!   (`ERROR_INVALID_PARAMETER`) that production `TcpStream::connect` / `TcpSocket::connect`
//!   associated the socket with mio's IOCP (`ConnectEx` path), contrasted inline with a raw
//!   `std::net::TcpStream::connect` (old `connect()` path, where IOCP association succeeds), and
//!   checks `peer_addr`/`shutdown` (which fail if `SO_UPDATE_CONNECT_CONTEXT` is removed).
//! - `connect_current_thread_untimed_poll_with_no_other_sources_does_not_hang`: proves `ConnectEx`
//!   completes on an untimed `current_thread` reactor with zero other sources and wakes untimed
//!   `mio::Poll::poll(None)` (which hangs if `feed_events` omits the `ConnectEx` wakeup count).
//! - `connect_refused_returns_wsa_connrefused_quickly`: proves `ConnectExStart::Started` / IOCP
//!   association on the refused socket and asserts `WSAECONNREFUSED (10061)` in `< 500 ms`
//!   (without `SIO_TCP_INITIAL_RTO`, `ConnectEx` retries SYN on closed loopback ports).
//! - `connect_system_timeout_returns_wsa_timedout`: forces `TCP_MAXRT = 1` on a verified pending
//!   target (probed via raw `socket2` non-blocking `connect()` + Winsock `select`, independent of
//!   `ConnectEx`), proves the in-flight socket is `Poll::Pending` and IOCP-associated via
//!   `ConnectEx`, and asserts `WSAETIMEDOUT (10060)` via `WSAGetOverlappedResult`.
//! - `connect_cancel_io_ex_returns_wsa_operation_aborted`: asserts `ConnectExStart::Started`,
//!   native `Poll::Pending`, `CancelIoEx`, wakeup, waker release, and `WSA_OPERATION_ABORTED (995)`.
//! - `connect_drop_and_runtime_shutdown_reclaim_in_flight_op_and_reject_new`: asserts mid-flight
//!   `Drop` waker release (`2 -> 3 -> 2 -> 1`), active wakeup + `RUNTIME_SHUTTING_DOWN_ERROR` when
//!   `Driver::shutdown` drops `mio::Poll` while externally held, rejection of BOTH native and
//!   external-IOCP `Fallback` connects on a shut-down `Handle` (unified admission), and reentrant
//!   polling of a linked `ScheduledIo` readiness waiter inside a shutdown ConnectEx waker (proving
//!   `ScheduledIo::prepare_shutdown` unlinks and marks `is_ready = true` before any wake).
//! - `imported_socket_skip_on_success_and_foreign_iocp_fallback`: checks imported IFS sockets with
//!   `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` pre-set on both Tokio and single-threaded `mio::Poll`
//!   (where no other thread polls IOCP, directly distinguishing native synchronous `TRUE` from
//!   async completion), plus foreign-IOCP `Fallback` leaving the socket unbound (`WSAEINVAL`,
//!   which fails if `ensure_bound` runs before IOCP check).
//! - `reentrant_waker_wake_and_drop_do_not_deadlock`: verifies `Wake::wake` re-entering the same
//!   `Registry` AND `Wake::drop` dropping the owning `mio::Poll` (`Poll::drop -> close_and_forget`)
//!   on both waker replacement and `ConnectExOp::drop` (both deadlock if drop/wake occur under
//!   `op.state`/`update_queue`; lock-free `Waker::clone` is directly witnessed in
//!   `mio::sys::windows::connect_ex::concord_tests::poll_complete_clones_waker_outside_op_state_lock`).
//! - `connect_ipv6_loopback_and_dual_stack_mapped_ipv4`: strict `[::1]` + dual-stack mapped IPv4
//!   with normalized IP comparison and `ConnectEx` IOCP-association check.
//! - `connect_prebound_local_address_and_socket_options_preserved`: asserts pre-bound addr,
//!   `TCP_NODELAY`, exact pre/post `SO_SNDBUF`, and non-zero `IP_UNICAST_IF` / `IPV6_UNICAST_IF`
//!   via `concord_platform::bind_to_interface` plus `ConnectEx` IOCP-association check.

use std::future::Future;
use std::io;
use std::mem;
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener as StdTcpListener,
    TcpStream as StdTcpStream,
};
use std::os::windows::io::{AsRawSocket, OwnedSocket};
use std::pin::pin;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INVALID_PARAMETER, HANDLE, INVALID_HANDLE_VALUE, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestInterface, GetBestInterfaceEx};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET6, FD_SET, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPPROTO_TCP, IPV6_UNICAST_IF,
    SO_SNDBUF, SOCKADDR_IN6, SOCKADDR_STORAGE, SOCKET, SOCKET_ERROR, SOL_SOCKET, TCP_MAXRT,
    TIMEVAL, WSA_OPERATION_ABORTED, WSAECONNREFUSED, WSAEINVAL, WSAETIMEDOUT, WSAGetLastError,
    getsockname, getsockopt, select, setsockopt,
};
use windows_sys::Win32::Storage::FileSystem::SetFileCompletionNotificationModes;
use windows_sys::Win32::System::IO::{CancelIoEx, CreateIoCompletionPort};

/// `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` from WinBase.h (not enabled in `concord-platform`'s
/// `windows-sys` feature set).
const FILE_SKIP_COMPLETION_PORT_ON_SUCCESS: u8 = 0x1;

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Observable OS-level discriminator between our `ConnectEx` path and old `connect()` + AFD:
/// `ConnectEx` permanently associates the socket handle with mio's IOCP, so attempting to
/// associate `raw` with a fresh probe IOCP fails with `ERROR_INVALID_PARAMETER`. Old `connect()`
/// + AFD never associates the socket handle itself with an IOCP, so probe association succeeds.
fn assert_socket_iocp_associated(raw: SOCKET, expected_associated: bool) {
    #[allow(
        unsafe_code,
        reason = "Creates a probe IOCP to observe whether a socket handle is already IOCP-bound"
    )]
    // SAFETY: standard Win32 `CreateIoCompletionPort` creation with `INVALID_HANDLE_VALUE`.
    let probe_iocp = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 0) };
    assert!(!probe_iocp.is_null(), "probe CreateIoCompletionPort failed");

    #[allow(
        unsafe_code,
        reason = "Probes whether `raw` is already associated with an IOCP (ConnectEx vs connect)"
    )]
    // SAFETY: `raw` is a live socket handle owned by the caller and `probe_iocp` is live.
    let assoc = unsafe { CreateIoCompletionPort(raw as HANDLE, probe_iocp, 0x5555, 0) };
    let err = io::Error::last_os_error();

    #[allow(unsafe_code, reason = "Closes the temporary probe IOCP handle")]
    // SAFETY: `probe_iocp` is owned by this helper and no longer needed.
    unsafe {
        CloseHandle(probe_iocp);
    }

    if expected_associated {
        assert!(
            assoc.is_null() && err.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32),
            "expected socket to be IOCP-associated via ConnectEx (ERROR_INVALID_PARAMETER), \
             got assoc={assoc:?} err={err:?}"
        );
    } else {
        assert!(
            !assoc.is_null(),
            "negative-control non-ConnectEx socket should not be pre-associated with an IOCP, \
             got err={err:?}"
        );
    }
}

/// Non-loopback target verified to keep a TCP handshake pending for at least 100 ms.
///
/// Environment precondition check uses raw `socket2` non-blocking `connect()` + Winsock `select`
/// (`writefds` + `exceptfds`, avoiding `WSAPoll`'s Windows connect-failure blind spot) and
/// `SO_ERROR` — completely independent of `mio::Registry::concord_connect_ex` and
/// `WSA_OPERATION_ABORTED` mapping so a broken `ConnectEx` implementation can never cause tests to
/// silently skip. Uses non-loopback candidates so `configure_loopback_rto`
/// (`TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS`) does not short-circuit the probe target.
struct PendingTarget {
    addr: SocketAddr,
}

impl PendingTarget {
    fn probe_stays_pending(addr: SocketAddr) -> bool {
        let Ok(sock) = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) else {
            return false;
        };
        if sock.set_nonblocking(true).is_err() {
            return false;
        }
        match sock.connect(&addr.into()) {
            Ok(()) => return false,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => return false,
        }
        let raw = sock.as_raw_socket() as SOCKET;
        let mut write_set = FD_SET {
            fd_count: 1,
            fd_array: [0; 64],
        };
        write_set.fd_array[0] = raw;
        let mut except_set = write_set;
        let timeout = TIMEVAL {
            tv_sec: 0,
            tv_usec: 100_000,
        };
        #[allow(
            unsafe_code,
            reason = "Polls raw socket2 probe handle with Winsock select independently of ConnectEx"
        )]
        // SAFETY: `write_set` and `except_set` reference `raw` which stays open across `select`.
        let rc = unsafe { select(0, null_mut(), &mut write_set, &mut except_set, &timeout) };
        // `rc == 0` with `SO_ERROR == None` proves the TCP handshake stayed pending for 100 ms
        // without connecting or failing.
        rc == 0 && matches!(sock.take_error(), Ok(None))
    }

    fn acquire() -> Option<Self> {
        let mut candidates: Vec<SocketAddr> = Vec::new();
        if let Ok(udp) = std::net::UdpSocket::bind("0.0.0.0:0")
            && udp.connect("1.1.1.1:80").is_ok()
            && let Ok(SocketAddr::V4(v4)) = udp.local_addr()
        {
            let [a, b, c, d] = v4.ip().octets();
            let unused = if d == 254 { 253 } else { 254 };
            candidates.push(SocketAddr::from(([a, b, c, unused], 81)));
        }
        candidates.push("192.0.2.1:81".parse().unwrap());
        candidates.push("198.51.100.1:81".parse().unwrap());
        candidates.push("203.0.113.1:81".parse().unwrap());

        for addr in candidates {
            if Self::probe_stays_pending(addr) {
                return Some(Self { addr });
            }
        }
        None
    }
}

struct TrackWaker {
    wakes: AtomicUsize,
}

impl TrackWaker {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            wakes: AtomicUsize::new(0),
        })
    }

    fn count(&self) -> usize {
        self.wakes.load(Ordering::SeqCst)
    }
}

impl Wake for TrackWaker {
    fn wake(self: Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
    }
}

async fn roundtrip_and_half_close(listener: &TcpListener, mut client: TcpStream) {
    let target = listener.local_addr().unwrap();
    let local = client.local_addr().unwrap();
    let peer = client.peer_addr().unwrap();
    assert_eq!(normalize_ip(peer.ip()), normalize_ip(target.ip()));
    assert_eq!(peer.port(), target.port());

    let (mut server, accepted_peer) = listener.accept().await.unwrap();
    assert_eq!(normalize_ip(accepted_peer.ip()), normalize_ip(local.ip()));
    assert_eq!(accepted_peer.port(), local.port());

    client.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    server.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");

    // Half-close from client; requires SO_UPDATE_CONNECT_CONTEXT after ConnectEx.
    client.shutdown().await.unwrap();
    let mut eof = [0u8; 1];
    assert_eq!(server.read(&mut eof).await.unwrap(), 0);

    server.write_all(b"pong").await.unwrap();
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_success_updates_context_and_transfers_data() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Inline negative control: a socket connected via `std::net::TcpStream::connect` (old
    // `connect()` path) is NOT associated with an IOCP.
    let std_stream = StdTcpStream::connect(addr).unwrap();
    assert_socket_iocp_associated(std_stream.as_raw_socket() as SOCKET, false);
    let _accepted_std = listener.accept().await.unwrap();
    drop(std_stream);

    // Production `TcpStream::connect` MUST run through `ConnectEx` (socket is IOCP-associated).
    let stream = TcpStream::connect(addr).await.unwrap();
    assert_socket_iocp_associated(stream.as_raw_socket() as SOCKET, true);
    assert_eq!(stream.peer_addr().unwrap(), addr);
    roundtrip_and_half_close(&listener, stream).await;

    // Production `TcpSocket::connect` MUST also run through `ConnectEx`.
    let socket = TcpSocket::new_v4().unwrap();
    let stream = socket.connect(addr).await.unwrap();
    assert_socket_iocp_associated(stream.as_raw_socket() as SOCKET, true);
    assert_eq!(stream.peer_addr().unwrap(), addr);
    roundtrip_and_half_close(&listener, stream).await;
}

#[test]
fn connect_current_thread_untimed_poll_with_no_other_sources_does_not_hang() {
    // Keep the listener completely off the Tokio reactor (on a separate OS thread) and enable I/O
    // ONLY (no timer driver) so `ConnectEx`'s IOCP packet is the sole wakeup source for untimed
    // `mio::Poll::poll(..., None)`.
    let std_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let addr = std_listener.local_addr().unwrap();
    let accept_thread = thread::spawn(move || {
        use std::io::{Read, Write};

        let (mut srv, _peer) = std_listener.accept().unwrap();
        let mut buf = [0u8; 4];
        srv.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        let mut eof = [0u8; 1];
        assert_eq!(srv.read(&mut eof).unwrap(), 0);
        srv.write_all(b"pong").unwrap();
    });

    let (done_tx, done_rx) = mpsc::channel();
    let client_thread = thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            assert_socket_iocp_associated(stream.as_raw_socket() as SOCKET, true);
            assert_eq!(stream.peer_addr().unwrap(), addr);
            stream.write_all(b"ping").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");
        });
        let _ = done_tx.send(());
    });

    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("untimed current_thread ConnectEx with no other sources hung");
    client_thread.join().unwrap();
    accept_thread.join().unwrap();

    // Also prove untimed `mio::Poll::poll(..., None)` wakes from an asynchronous `ConnectEx`
    // completion packet when blocked with zero other sources.
    let Some(pending) = PendingTarget::acquire() else {
        eprintln!("skipping untimed lone-packet mio::Poll subtest: no pending target available");
        return;
    };
    let pending_addr = pending.addr;

    let (done_tx2, done_rx2) = mpsc::channel();
    let poll_thread = thread::spawn(move || {
        let mut poll = mio::Poll::new().unwrap();
        let mut events = mio::Events::with_capacity(8);
        let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        sock.set_nonblocking(true).unwrap();
        let raw_usize = sock.as_raw_socket() as usize;

        let mut op = match poll
            .registry()
            .concord_connect_ex(OwnedSocket::from(sock), pending_addr)
            .unwrap()
        {
            mio::ConnectExStart::Started(op) => op,
            mio::ConnectExStart::Fallback(_) => panic!("fresh IPv4 TCP socket must use ConnectEx"),
        };

        let tracker = TrackWaker::new();
        let waker = Waker::from(Arc::clone(&tracker));
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(op.poll_complete(&mut cx), Poll::Pending));

        let canceler = thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            #[allow(
                unsafe_code,
                reason = "Cancels the pending ConnectEx to deliver a lone IOCP completion packet"
            )]
            // SAFETY: `op` remains alive on `poll_thread` until `canceler.join()`.
            let _ = unsafe { CancelIoEx(raw_usize as HANDLE, null()) };
        });

        // Untimed poll (`None`): must return immediately once the ConnectEx packet arrives even
        // though no readiness `mio::Event` is pushed and no other source is registered.
        poll.poll(&mut events, None).unwrap();
        assert_eq!(tracker.count(), 1);
        canceler.join().unwrap();
        let err = match op.poll_complete(&mut cx) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected Ready(Err(WSA_OPERATION_ABORTED)), got {other:?}"),
        };
        assert_eq!(err.raw_os_error(), Some(WSA_OPERATION_ABORTED));
        let _ = done_tx2.send(());
    });

    done_rx2
        .recv_timeout(Duration::from_secs(5))
        .expect("untimed mio::Poll::poll(None) hung waiting on lone ConnectEx packet");
    poll_thread.join().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_refused_returns_wsa_connrefused_quickly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = listener.local_addr().unwrap();
    drop(listener);

    // Direct mio `ConnectEx` proof on the closed loopback port: proves `ConnectExStart::Started`
    // (actual ConnectEx submission + IOCP association) returns `WSAECONNREFUSED (10061)` quickly
    // via loopback `SIO_TCP_INITIAL_RTO`.
    {
        let mut poll = mio::Poll::new().unwrap();
        let mut events = mio::Events::with_capacity(8);
        let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        sock.set_nonblocking(true).unwrap();
        let raw = sock.as_raw_socket() as SOCKET;
        let start = Instant::now();
        let mut op = match poll
            .registry()
            .concord_connect_ex(OwnedSocket::from(sock), closed_addr)
            .unwrap()
        {
            mio::ConnectExStart::Started(op) => op,
            mio::ConnectExStart::Fallback(_) => panic!("fresh IPv4 TCP socket must use ConnectEx"),
        };
        assert_socket_iocp_associated(raw, true);
        let noop = Waker::noop();
        let mut cx = Context::from_waker(noop);
        let deadline = Instant::now() + Duration::from_secs(5);
        let err = loop {
            match op.poll_complete(&mut cx) {
                Poll::Ready(Err(err)) => break err,
                Poll::Ready(Ok(_)) => panic!("closed loopback port unexpectedly connected"),
                Poll::Pending => {
                    let remaining = deadline
                        .checked_duration_since(Instant::now())
                        .expect("direct mio loopback refused ConnectEx exceeded 5s deadline");
                    poll.poll(&mut events, Some(remaining)).unwrap();
                }
            }
        };
        let elapsed = start.elapsed();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(err.raw_os_error(), Some(WSAECONNREFUSED));
        assert!(
            elapsed < Duration::from_millis(500),
            "direct mio loopback ConnectEx refusal took {elapsed:?}"
        );
    }

    let start = Instant::now();
    let err = TcpStream::connect(closed_addr)
        .await
        .expect_err("closed loopback port must fail");
    let elapsed = start.elapsed();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    assert_eq!(err.raw_os_error(), Some(WSAECONNREFUSED));
    assert!(
        elapsed < Duration::from_millis(500),
        "loopback SIO_TCP_INITIAL_RTO should shorten ConnectEx refusal, took {elapsed:?}"
    );

    let start = Instant::now();
    let sock = TcpSocket::new_v4().unwrap();
    let raw_tokio = sock.as_raw_socket() as SOCKET;
    let mut fut = Box::pin(sock.connect(closed_addr));
    let noop = Waker::noop();
    let mut cx = Context::from_waker(noop);
    let err = match fut.as_mut().poll(&mut cx) {
        Poll::Pending => {
            // While `fut` is in flight, `raw_tokio` is open and owned by `ConnectOp`; prove it
            // went through `ConnectEx` IOCP association.
            assert_socket_iocp_associated(raw_tokio, true);
            fut.await
                .expect_err("closed loopback port via TcpSocket must fail")
        }
        Poll::Ready(Err(err)) => err,
        Poll::Ready(Ok(_)) => panic!("closed loopback port unexpectedly connected"),
    };
    let elapsed = start.elapsed();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    assert_eq!(err.raw_os_error(), Some(WSAECONNREFUSED));
    assert!(
        elapsed < Duration::from_millis(500),
        "TcpSocket loopback SIO_TCP_INITIAL_RTO should shorten ConnectEx refusal, took {elapsed:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_system_timeout_returns_wsa_timedout() {
    let Some(pending) = PendingTarget::acquire() else {
        eprintln!("skipping WSAETIMEDOUT test: no verified pending target available");
        return;
    };

    // Configure `TCP_MAXRT = 1` (1 second) against a verified pending target so Winsock itself
    // aborts `ConnectEx` with `WSAETIMEDOUT` (10060), verifying `WSAGetOverlappedResult` error
    // mapping without a Tokio timer wrapper.
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    sock.set_nonblocking(true).unwrap();
    let raw_for_probe = sock.as_raw_socket() as SOCKET;
    let max_rt_secs: u32 = 1;
    #[allow(
        unsafe_code,
        reason = "Sets TCP_MAXRT on a live socket to force a bounded Winsock connect timeout"
    )]
    // SAFETY: `sock` owns a live IPv4 TCP socket and `max_rt_secs` matches `TCP_MAXRT` (DWORD).
    let rc = unsafe {
        setsockopt(
            raw_for_probe,
            IPPROTO_TCP,
            TCP_MAXRT,
            (&max_rt_secs as *const u32).cast(),
            mem::size_of::<u32>() as i32,
        )
    };
    assert_ne!(rc, SOCKET_ERROR, "setsockopt(TCP_MAXRT) failed");

    let tokio_sock = TcpSocket::from_std_stream(sock.into());
    let mut fut = Box::pin(tokio_sock.connect(pending.addr));
    let noop = Waker::noop();
    let mut cx = Context::from_waker(noop);
    assert!(
        matches!(fut.as_mut().poll(&mut cx), Poll::Pending),
        "TCP_MAXRT=1 connect to verified pending target must enter Pending"
    );
    // While `fut` owns the open in-flight socket, prove this exact socket entered `ConnectEx`
    // (permanently associated with mio's IOCP).
    assert_socket_iocp_associated(raw_for_probe, true);

    let err = tokio::time::timeout(Duration::from_secs(8), fut)
        .await
        .expect("TCP_MAXRT=1 connect must finish within 8s")
        .expect_err("pending target connect must time out");
    assert_eq!(
        err.raw_os_error(),
        Some(WSAETIMEDOUT),
        "expected WSAETIMEDOUT (10060), got {err:?}"
    );
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn connect_cancel_io_ex_returns_wsa_operation_aborted() {
    let Some(pending) = PendingTarget::acquire() else {
        eprintln!("skipping CancelIoEx 995 test: no verified pending target available");
        return;
    };

    let mut poll = mio::Poll::new().unwrap();
    let mut events = mio::Events::with_capacity(8);
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    sock.set_nonblocking(true).unwrap();
    let raw_handle = sock.as_raw_socket() as HANDLE;

    let mut op = match poll
        .registry()
        .concord_connect_ex(OwnedSocket::from(sock), pending.addr)
        .unwrap()
    {
        mio::ConnectExStart::Started(op) => op,
        mio::ConnectExStart::Fallback(_) => panic!("fresh IPv4 TCP socket must use ConnectEx"),
    };

    let tracker = TrackWaker::new();
    let waker = Waker::from(Arc::clone(&tracker));
    assert_eq!(Arc::strong_count(&tracker), 2);
    let mut cx = Context::from_waker(&waker);
    assert!(
        matches!(op.poll_complete(&mut cx), Poll::Pending),
        "verified pending target must remain Pending"
    );
    assert_eq!(
        Arc::strong_count(&tracker),
        3,
        "ConnectExOp must hold a cloned waker while Pending"
    );

    #[allow(
        unsafe_code,
        reason = "Cancels the in-flight ConnectEx owned by `op` to verify WSA_OPERATION_ABORTED"
    )]
    // SAFETY: `op` still owns the open socket (`ConnectState::InFlight`) until after `CancelIoEx`.
    let cancelled = unsafe { CancelIoEx(raw_handle, null()) };
    assert_ne!(
        cancelled, 0,
        "CancelIoEx must cancel the in-flight ConnectEx"
    );

    poll.poll(&mut events, Some(Duration::from_secs(2)))
        .unwrap();
    assert_eq!(tracker.count(), 1, "cancelled completion must wake waker");
    drop(waker);
    assert_eq!(
        Arc::strong_count(&tracker),
        1,
        "waker must be released after completion"
    );

    let noop = Waker::noop();
    let mut done_cx = Context::from_waker(noop);
    let err = match op.poll_complete(&mut done_cx) {
        Poll::Ready(Err(err)) => err,
        other => panic!("expected Ready(Err(WSA_OPERATION_ABORTED)), got {other:?}"),
    };
    assert_eq!(
        err.raw_os_error(),
        Some(WSA_OPERATION_ABORTED),
        "expected WSA_OPERATION_ABORTED (995), got {err:?}"
    );
}

#[test]
fn connect_drop_and_runtime_shutdown_reclaim_in_flight_op_and_reject_new() {
    let Some(pending) = PendingTarget::acquire() else {
        eprintln!("skipping drop/shutdown test: no verified pending target available");
        return;
    };

    // 1. Mid-flight drop through Tokio's production `TcpSocket::connect`: prove submission reached
    //    `Poll::Pending` with a held waker, then drop releases the waker immediately and runtime
    //    shutdown completes cleanly.
    {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_io()
            .build()
            .unwrap();
        let guard = rt.enter();
        let mut fut = Box::pin(TcpSocket::new_v4().unwrap().connect(pending.addr));
        let tracker = TrackWaker::new();
        let waker = Waker::from(Arc::clone(&tracker));
        assert_eq!(Arc::strong_count(&tracker), 2);
        let mut cx = Context::from_waker(&waker);
        assert!(
            matches!(fut.as_mut().poll(&mut cx), Poll::Pending),
            "in-flight ConnectEx must return Pending on first poll"
        );
        assert_eq!(
            Arc::strong_count(&tracker),
            3,
            "in-flight ConnectEx future must hold a cloned waker before drop"
        );
        drop(fut);
        assert_eq!(
            Arc::strong_count(&tracker),
            2,
            "dropping in-flight ConnectEx future must release its stored waker"
        );
        drop(waker);
        assert_eq!(
            Arc::strong_count(&tracker),
            1,
            "no residual waker references may remain after drop"
        );
        drop(guard);
        rt.shutdown_timeout(Duration::from_secs(2));
    }

    // 2. Runtime shutdown while an externally held `ConnectEx` future is still in flight AND a
    //    cloned `Handle` stays alive past shutdown, plus submitting a new connect on that
    //    shut-down `Handle`.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_io()
        .build()
        .unwrap();
    let handle = rt.handle().clone();

    let sock = TcpSocket::new_v4().unwrap();
    let raw_in_flight = sock.as_raw_socket() as SOCKET;
    let mut in_flight = Box::pin(sock.connect(pending.addr));
    let tracker = TrackWaker::new();
    let waker = Waker::from(Arc::clone(&tracker));
    assert_eq!(Arc::strong_count(&tracker), 2);
    let mut cx = Context::from_waker(&waker);
    {
        let _guard = handle.enter();
        assert!(
            matches!(in_flight.as_mut().poll(&mut cx), Poll::Pending),
            "externally held ConnectEx must enter Pending before shutdown"
        );
    }
    // Confirm the in-flight socket actually went through `ConnectEx` (IOCP-associated).
    assert_socket_iocp_associated(raw_in_flight, true);
    assert_eq!(Arc::strong_count(&tracker), 3);

    rt.shutdown_timeout(Duration::from_secs(2));

    assert!(
        tracker.count() >= 1,
        "runtime shutdown must wake externally held in-flight ConnectEx future"
    );
    assert_eq!(
        Arc::strong_count(&tracker),
        2,
        "runtime shutdown must release ConnectExOp's stored waker"
    );
    drop(waker);
    assert_eq!(
        Arc::strong_count(&tracker),
        1,
        "runtime shutdown must drop the registered waker without leaking"
    );

    let noop = Waker::noop();
    let mut done_cx = Context::from_waker(noop);
    let err = match in_flight.as_mut().poll(&mut done_cx) {
        Poll::Ready(Err(err)) => err,
        other => panic!("expected shutdown error from in-flight future, got {other:?}"),
    };
    assert!(
        err.to_string().contains("shutdown"),
        "expected runtime shutdown error, got {err:?}"
    );

    // Submitting on the shut-down handle must fail immediately rather than hanging — for BOTH
    // native `ConnectEx` AND an external-IOCP imported socket (`Fallback` path, unified admission).
    let _guard = handle.enter();
    let mut after_shutdown = pin!(TcpSocket::new_v4().unwrap().connect(pending.addr));
    let err = match after_shutdown.as_mut().poll(&mut done_cx) {
        Poll::Ready(Err(err)) => err,
        other => panic!("expected immediate shutdown error on new submit, got {other:?}"),
    };
    assert!(
        err.to_string().contains("shutdown"),
        "expected runtime shutdown error on new submit, got {err:?}"
    );

    // Unified admission for `Fallback`: an imported socket already bound to a foreign IOCP must
    // be rejected by `admit_fallback` BEFORE `socket.connect` ever sends a SYN.
    let probe_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    probe_listener.set_nonblocking(true).unwrap();
    let probe_addr = probe_listener.local_addr().unwrap();
    #[allow(
        unsafe_code,
        reason = "Creates a foreign IOCP to force the Fallback branch on a shut-down Handle"
    )]
    // SAFETY: standard Win32 `CreateIoCompletionPort` creation.
    let foreign_iocp = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 0) };
    assert!(!foreign_iocp.is_null());
    let fallback_sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    fallback_sock.set_nonblocking(true).unwrap();
    #[allow(
        unsafe_code,
        reason = "Associates fallback test socket with foreign IOCP before connect on shut-down Handle"
    )]
    // SAFETY: `fallback_sock` and `foreign_iocp` are live owned handles.
    let assoc = unsafe {
        CreateIoCompletionPort(fallback_sock.as_raw_socket() as HANDLE, foreign_iocp, 1, 0)
    };
    assert!(!assoc.is_null());
    let mut fallback_after_shutdown =
        pin!(TcpSocket::from_std_stream(fallback_sock.into()).connect(probe_addr));
    let err = match fallback_after_shutdown.as_mut().poll(&mut done_cx) {
        Poll::Ready(Err(err)) => err,
        other => panic!("expected immediate shutdown error on Fallback submit, got {other:?}"),
    };
    assert!(
        err.to_string().contains("shutdown"),
        "expected runtime shutdown error on Fallback submit, got {err:?}"
    );
    // Confirm no SYN reached `probe_listener`.
    thread::sleep(Duration::from_millis(30));
    assert_eq!(
        probe_listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock,
        "Fallback on Closed handle must not call socket.connect"
    );
    #[allow(unsafe_code, reason = "Closes temporary foreign IOCP handle")]
    // SAFETY: `foreign_iocp` is owned by this test and no longer needed.
    unsafe {
        CloseHandle(foreign_iocp);
    }
    drop(_guard);

    // 3. `Driver::shutdown` phase-1 ordering (`ScheduledIo::prepare_shutdown` before `Poll::drop`):
    //    a linked `ScheduledIo` readiness future (`waiters.list` in `State::Waiting`) polled
    //    reentrantly from inside a shutdown `ConnectEx` waker MUST immediately observe readiness /
    //    shutdown (`Poll::Ready`), never returning `Poll::Pending`.
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let handle = rt.handle().clone();
        let std_l = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let l_addr = std_l.local_addr().unwrap();
        let std_client = StdTcpStream::connect(l_addr).unwrap();
        let (_std_server, _) = std_l.accept().unwrap();
        std_client.set_nonblocking(true).unwrap();
        let tokio_stream = {
            let _g = handle.enter();
            TcpStream::from_std(std_client).unwrap()
        };
        type BoxedReadyFut = std::pin::Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;
        let linked_ready: Mutex<Option<BoxedReadyFut>> =
            Mutex::new(Some(Box::pin(async move { tokio_stream.readable().await })));
        // First poll links the `Waiter` node into `ScheduledIo::waiters.list` (`State::Waiting`).
        {
            let noop = Waker::noop();
            let mut lcx = Context::from_waker(noop);
            let mut guard = linked_ready.lock().unwrap();
            let fut = guard.as_mut().unwrap();
            assert!(
                matches!(fut.as_mut().poll(&mut lcx), Poll::Pending),
                "idle TcpStream::readable() must link waiter and return Pending"
            );
        }

        struct PollLinkedOnWake {
            linked: Arc<Mutex<Option<BoxedReadyFut>>>,
            observed_ready: AtomicBool,
        }
        impl Wake for PollLinkedOnWake {
            fn wake(self: Arc<Self>) {
                let noop = Waker::noop();
                let mut lcx = Context::from_waker(noop);
                let mut guard = self.linked.lock().unwrap();
                if let Some(fut) = guard.as_mut()
                    && matches!(fut.as_mut().poll(&mut lcx), Poll::Ready(_))
                {
                    self.observed_ready.store(true, Ordering::SeqCst);
                }
            }
        }

        let linked_arc = Arc::new(linked_ready);
        let poll_linked_waker = Arc::new(PollLinkedOnWake {
            linked: Arc::clone(&linked_arc),
            observed_ready: AtomicBool::new(false),
        });
        let waker = Waker::from(Arc::clone(&poll_linked_waker));
        let mut cx = Context::from_waker(&waker);
        let mut connect_fut = Box::pin(TcpSocket::new_v4().unwrap().connect(pending.addr));
        {
            let _g = handle.enter();
            assert!(matches!(connect_fut.as_mut().poll(&mut cx), Poll::Pending));
        }

        rt.shutdown_timeout(Duration::from_secs(2));
        assert!(
            poll_linked_waker.observed_ready.load(Ordering::SeqCst),
            "linked ScheduledIo waiter must already observe terminal ready state when ConnectEx shutdown waker runs"
        );
        drop(connect_fut);
        drop(linked_arc);
        drop(_std_server);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn imported_socket_skip_on_success_and_foreign_iocp_fallback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();

    // Case A: imported IFS socket with `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` already set must
    // complete cleanly through `ConnectEx` (never hanging even if ConnectEx completes synchronously).
    // Track whether any loopback iteration completed synchronously on the first poll.
    let mut sync_completions = 0usize;
    for _ in 0..32 {
        let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        sock.set_nonblocking(true).unwrap();
        #[allow(
            unsafe_code,
            reason = "Sets sticky FILE_SKIP_COMPLETION_PORT_ON_SUCCESS on an imported socket"
        )]
        // SAFETY: `sock` owns a valid IFS TCP socket handle.
        let ok = unsafe {
            SetFileCompletionNotificationModes(
                sock.as_raw_socket() as HANDLE,
                FILE_SKIP_COMPLETION_PORT_ON_SUCCESS,
            )
        };
        assert_ne!(ok, 0, "SetFileCompletionNotificationModes failed");

        let mut fut = Box::pin(TcpSocket::from_std_stream(sock.into()).connect(target));
        let noop = Waker::noop();
        let mut cx = Context::from_waker(noop);
        let stream = match fut.as_mut().poll(&mut cx) {
            Poll::Ready(res) => {
                sync_completions += 1;
                res.unwrap()
            }
            Poll::Pending => tokio::time::timeout(Duration::from_secs(2), fut)
                .await
                .expect("imported FILE_SKIP_COMPLETION_PORT_ON_SUCCESS socket hung")
                .unwrap(),
        };
        assert_socket_iocp_associated(stream.as_raw_socket() as SOCKET, true);
        roundtrip_and_half_close(&listener, stream).await;
    }
    eprintln!(
        "imported FILE_SKIP_COMPLETION_PORT_ON_SUCCESS (Tokio multi_thread): first_poll_ready={sync_completions}/32"
    );

    // Case A2: single-threaded direct `mio::Poll` observation where NO background thread ever polls
    // IOCP during `concord_connect_ex` + first `poll_complete`. Any `Poll::Ready(Ok(_))` before
    // `poll.poll()` is called is strictly proven to be native synchronous `ConnectEx == TRUE`
    // under `SkipOnSuccess` (not a worker thread racing the first poll).
    {
        let std_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let std_target = std_listener.local_addr().unwrap();
        let mut direct_poll = mio::Poll::new().unwrap();
        let mut direct_events = mio::Events::with_capacity(8);
        let mut native_sync_true = 0usize;
        let mut native_async_pending = 0usize;
        let noop = Waker::noop();
        let mut cx = Context::from_waker(noop);
        for _ in 0..32 {
            let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
            sock.set_nonblocking(true).unwrap();
            #[allow(
                unsafe_code,
                reason = "Pre-sets sticky FILE_SKIP_COMPLETION_PORT_ON_SUCCESS before direct mio ConnectEx"
            )]
            // SAFETY: `sock` owns a valid IFS TCP socket handle.
            let ok = unsafe {
                SetFileCompletionNotificationModes(
                    sock.as_raw_socket() as HANDLE,
                    FILE_SKIP_COMPLETION_PORT_ON_SUCCESS,
                )
            };
            assert_ne!(ok, 0);
            let mut op = match direct_poll
                .registry()
                .concord_connect_ex(OwnedSocket::from(sock), std_target)
                .unwrap()
            {
                mio::ConnectExStart::Started(op) => op,
                mio::ConnectExStart::Fallback(_) => panic!("fresh IFS socket must use ConnectEx"),
            };
            let connected = match op.poll_complete(&mut cx) {
                Poll::Ready(res) => {
                    native_sync_true += 1;
                    res.unwrap()
                }
                Poll::Pending => {
                    native_async_pending += 1;
                    let deadline = Instant::now() + Duration::from_secs(5);
                    loop {
                        let remaining = deadline
                            .checked_duration_since(Instant::now())
                            .expect("direct single-thread mio ConnectEx exceeded 5s deadline");
                        direct_poll
                            .poll(&mut direct_events, Some(remaining))
                            .unwrap();
                        if let Poll::Ready(res) = op.poll_complete(&mut cx) {
                            break res.unwrap();
                        }
                    }
                }
            };
            let (_server, _) = std_listener.accept().unwrap();
            assert_socket_iocp_associated(connected.as_raw_socket() as SOCKET, true);
        }
        eprintln!(
            "direct single-thread mio ConnectEx (SkipOnSuccess): native_sync_true={native_sync_true}/32, native_async_pending={native_async_pending}/32"
        );
    }

    // Case B: imported socket already associated with a foreign IOCP must return `Fallback`
    // untouched (still unbound: `getsockname` returns `WSAEINVAL`) and succeed through the
    // compatibility `connect()` fallback.
    #[allow(
        unsafe_code,
        reason = "Creates a standalone IOCP to simulate an externally associated socket"
    )]
    // SAFETY: standard Win32 `CreateIoCompletionPort` creation with `INVALID_HANDLE_VALUE`.
    let foreign_iocp = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 0) };
    assert!(!foreign_iocp.is_null(), "CreateIoCompletionPort failed");

    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    sock.set_nonblocking(true).unwrap();
    #[allow(
        unsafe_code,
        reason = "Associates test socket with foreign IOCP before handing it to mio/Tokio"
    )]
    // SAFETY: `sock` and `foreign_iocp` are live owned Win32 handles.
    let assoc =
        unsafe { CreateIoCompletionPort(sock.as_raw_socket() as HANDLE, foreign_iocp, 0x1234, 0) };
    assert!(!assoc.is_null(), "foreign IOCP association failed");

    let mio_poll = mio::Poll::new().unwrap();
    let returned = match mio_poll
        .registry()
        .concord_connect_ex(OwnedSocket::from(sock), target)
        .unwrap()
    {
        mio::ConnectExStart::Fallback(owned) => owned,
        mio::ConnectExStart::Started(_) => {
            panic!("socket associated with foreign IOCP must fall back")
        }
    };

    // Confirm `Fallback` did not implicitly bind the socket.
    #[allow(unsafe_code, reason = "Zero-initializes plain C SOCKADDR_STORAGE")]
    // SAFETY: `SOCKADDR_STORAGE` is a plain C struct.
    let mut storage: SOCKADDR_STORAGE = unsafe { mem::zeroed() };
    let mut storage_len = mem::size_of::<SOCKADDR_STORAGE>() as i32;
    #[allow(
        unsafe_code,
        reason = "Verifies Fallback left the imported socket unbound via getsockname"
    )]
    // SAFETY: `returned` owns a live socket; `storage` and `storage_len` match `getsockname`.
    let gsn_rc = unsafe {
        getsockname(
            returned.as_raw_socket() as SOCKET,
            (&mut storage as *mut SOCKADDR_STORAGE).cast(),
            &mut storage_len,
        )
    };
    assert_eq!(gsn_rc, SOCKET_ERROR, "Fallback socket must remain unbound");
    #[allow(
        unsafe_code,
        reason = "Reads WSAGetLastError immediately after failed getsockname"
    )]
    // SAFETY: thread-local Winsock error after failed `getsockname`.
    let gsn_err = unsafe { WSAGetLastError() };
    assert_eq!(gsn_err, WSAEINVAL, "expected WSAEINVAL on unbound socket");

    // Verify Tokio's production `TcpSocket::connect` completes via the fallback path.
    let stream = TcpSocket::from_std_stream(std::net::TcpStream::from(returned))
        .connect(target)
        .await
        .unwrap();
    roundtrip_and_half_close(&listener, stream).await;

    #[allow(unsafe_code, reason = "Closes the test's standalone IOCP handle")]
    // SAFETY: `foreign_iocp` is a valid handle owned by this test and no longer needed.
    unsafe {
        CloseHandle(foreign_iocp);
    }
}

#[test]
fn reentrant_waker_wake_and_drop_do_not_deadlock() {
    let Some(pending) = PendingTarget::acquire() else {
        eprintln!("skipping reentrant waker test: no verified pending target available");
        return;
    };
    let pending_addr = pending.addr;

    // Part 1: `Wake::wake` re-enters the same `Registry` (`SelectorInner::update_queue`).
    struct ReentrantWake {
        registry: mio::Registry,
        ran: AtomicBool,
    }

    impl Wake for ReentrantWake {
        fn wake(self: Arc<Self>) {
            let mut probe = mio::net::TcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            self.registry
                .register(&mut probe, mio::Token(42), mio::Interest::READABLE)
                .unwrap();
            self.registry.deregister(&mut probe).unwrap();
            self.ran.store(true, Ordering::SeqCst);
        }
    }

    let (done_tx, done_rx) = mpsc::channel();
    let t1 = thread::spawn(move || {
        let mut poll = mio::Poll::new().unwrap();
        let mut events = mio::Events::with_capacity(8);
        let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        sock.set_nonblocking(true).unwrap();
        let raw_handle = sock.as_raw_socket() as HANDLE;

        let mut op = match poll
            .registry()
            .concord_connect_ex(OwnedSocket::from(sock), pending_addr)
            .unwrap()
        {
            mio::ConnectExStart::Started(op) => op,
            mio::ConnectExStart::Fallback(_) => panic!("fresh IPv4 TCP socket must use ConnectEx"),
        };

        let reentrant = Arc::new(ReentrantWake {
            registry: poll.registry().try_clone().unwrap(),
            ran: AtomicBool::new(false),
        });
        let waker = Waker::from(Arc::clone(&reentrant));
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(op.poll_complete(&mut cx), Poll::Pending));

        #[allow(
            unsafe_code,
            reason = "Cancels pending ConnectEx so IOCP invokes the reentrant waker"
        )]
        // SAFETY: `op` still owns the open socket while `InFlight`.
        let cancelled = unsafe { CancelIoEx(raw_handle, null()) };
        assert_ne!(cancelled, 0);

        poll.poll(&mut events, Some(Duration::from_secs(2)))
            .unwrap();
        assert!(
            reentrant.ran.load(Ordering::SeqCst),
            "reentrant Wake::wake must have executed during feed_events"
        );
        let err = match op.poll_complete(&mut cx) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected Ready(Err(WSA_OPERATION_ABORTED)), got {other:?}"),
        };
        assert_eq!(err.raw_os_error(), Some(WSA_OPERATION_ABORTED));
        let _ = done_tx.send(());
    });
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("reentrant Wake::wake deadlocked on SelectorInner::update_queue");
    t1.join().unwrap();

    // Part 2 & 3: `Arc<impl Wake>` whose `Drop` drops the owning `mio::Poll` (`Poll::drop ->
    // close_and_forget`, which locks `table.inner` and then `op.state`). Must not deadlock when
    // displaced by a new waker in `poll_complete` OR when `ConnectExOp` itself is dropped while
    // owning the last reference to that waker.
    struct ClosePollOnDropWaker {
        poll: Mutex<Option<mio::Poll>>,
        dropped: Arc<AtomicBool>,
    }

    #[allow(
        clippy::manual_noop_waker,
        reason = "Custom Wake witness is needed to trigger mio::Poll::drop in Drop"
    )]
    impl Wake for ClosePollOnDropWaker {
        fn wake(self: Arc<Self>) {}
    }

    impl Drop for ClosePollOnDropWaker {
        fn drop(&mut self) {
            drop(self.poll.lock().unwrap().take());
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    // Part 2: Waker replacement in `poll_complete`.
    let (done_tx2, done_rx2) = mpsc::channel();
    let t2 = thread::spawn(move || {
        let poll = mio::Poll::new().unwrap();
        let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        sock.set_nonblocking(true).unwrap();

        let mut op = match poll
            .registry()
            .concord_connect_ex(OwnedSocket::from(sock), pending_addr)
            .unwrap()
        {
            mio::ConnectExStart::Started(op) => op,
            mio::ConnectExStart::Fallback(_) => panic!("fresh IPv4 TCP socket must use ConnectEx"),
        };

        let dropped = Arc::new(AtomicBool::new(false));
        {
            let witness = Arc::new(ClosePollOnDropWaker {
                poll: Mutex::new(Some(poll)),
                dropped: Arc::clone(&dropped),
            });
            let waker = Waker::from(witness);
            let mut cx = Context::from_waker(&waker);
            assert!(matches!(op.poll_complete(&mut cx), Poll::Pending));
            // `waker` drops here, leaving `op` as the SOLE remaining owner of `ClosePollOnDropWaker`.
        }
        assert!(
            !dropped.load(Ordering::SeqCst),
            "op must still own the sole reference to ClosePollOnDropWaker"
        );

        // Replacing the stored waker with `Waker::noop()` drops `ClosePollOnDropWaker`, which
        // drops `mio::Poll` (`close_and_forget` -> `table.inner`, then `op.state`).
        let noop = Waker::noop();
        let mut cx2 = Context::from_waker(noop);
        let _ = op.poll_complete(&mut cx2);
        assert!(
            dropped.load(Ordering::SeqCst),
            "displaced ClosePollOnDropWaker must have run Drop outside op.state lock"
        );
        // Subsequent poll must observe the shutdown triggered by `ClosePollOnDropWaker::drop`.
        let err = match op.poll_complete(&mut cx2) {
            Poll::Ready(Err(err)) => err,
            other => panic!("expected shutdown error after waker-drop reentrancy, got {other:?}"),
        };
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        let _ = done_tx2.send(());
    });
    done_rx2
        .recv_timeout(Duration::from_secs(5))
        .expect("reentrant Wake::drop during poll_complete waker replacement deadlocked");
    t2.join().unwrap();

    // Part 3: `ConnectExOp::drop` while owning the sole reference to `ClosePollOnDropWaker`.
    let (done_tx3, done_rx3) = mpsc::channel();
    let t3 = thread::spawn(move || {
        let poll = mio::Poll::new().unwrap();
        let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        sock.set_nonblocking(true).unwrap();

        let mut op = match poll
            .registry()
            .concord_connect_ex(OwnedSocket::from(sock), pending_addr)
            .unwrap()
        {
            mio::ConnectExStart::Started(op) => op,
            mio::ConnectExStart::Fallback(_) => panic!("fresh IPv4 TCP socket must use ConnectEx"),
        };

        let dropped = Arc::new(AtomicBool::new(false));
        {
            let witness = Arc::new(ClosePollOnDropWaker {
                poll: Mutex::new(Some(poll)),
                dropped: Arc::clone(&dropped),
            });
            let waker = Waker::from(witness);
            let mut cx = Context::from_waker(&waker);
            assert!(matches!(op.poll_complete(&mut cx), Poll::Pending));
        }
        assert!(!dropped.load(Ordering::SeqCst));

        // Dropping `op` releases `ClosePollOnDropWaker` outside `op.state` lock.
        drop(op);
        assert!(
            dropped.load(Ordering::SeqCst),
            "ConnectExOp::drop must drop stored waker outside op.state lock"
        );
        let _ = done_tx3.send(());
    });
    done_rx3
        .recv_timeout(Duration::from_secs(5))
        .expect("reentrant Wake::drop during ConnectExOp::drop deadlocked");
    t3.join().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_ipv6_loopback_and_dual_stack_mapped_ipv4() {
    // Strict native IPv6 loopback (no silent skip on bind failure).
    let v6_listener = TcpListener::bind("[::1]:0").await.unwrap();
    let v6_addr = v6_listener.local_addr().unwrap();

    let stream = TcpStream::connect(v6_addr).await.unwrap();
    assert_socket_iocp_associated(stream.as_raw_socket() as SOCKET, true);
    assert_eq!(stream.local_addr().unwrap().ip(), Ipv6Addr::LOCALHOST);
    roundtrip_and_half_close(&v6_listener, stream).await;

    let socket = TcpSocket::new_v6().unwrap();
    let stream = socket.connect(v6_addr).await.unwrap();
    assert_socket_iocp_associated(stream.as_raw_socket() as SOCKET, true);
    assert_eq!(stream.local_addr().unwrap().ip(), Ipv6Addr::LOCALHOST);
    roundtrip_and_half_close(&v6_listener, stream).await;

    drop(v6_listener);
    let start = Instant::now();
    let err = TcpStream::connect(v6_addr)
        .await
        .expect_err("closed IPv6 loopback port must fail");
    let elapsed = start.elapsed();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
    assert_eq!(err.raw_os_error(), Some(WSAECONNREFUSED));
    assert!(
        elapsed < Duration::from_millis(500),
        "IPv6 loopback SIO_TCP_INITIAL_RTO should shorten ConnectEx refusal, took {elapsed:?}"
    );

    // Dual-stack IPv6 socket (`IPV6_V6ONLY = false`) connecting to IPv4-mapped `[::ffff:127.0.0.1]`.
    let v4_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v4_port = v4_listener.local_addr().unwrap().port();
    let dual_sock = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)).unwrap();
    dual_sock.set_only_v6(false).unwrap();
    dual_sock.set_nonblocking(true).unwrap();
    let mapped_target = SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), v4_port));

    let stream = TcpSocket::from_std_stream(dual_sock.into())
        .connect(mapped_target)
        .await
        .unwrap();
    assert_socket_iocp_associated(stream.as_raw_socket() as SOCKET, true);
    roundtrip_and_half_close(&v4_listener, stream).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_prebound_local_address_and_socket_options_preserved() {
    let v4_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v4_target = v4_listener.local_addr().unwrap();

    // Case A: explicitly bound local address + TCP_NODELAY + exact SO_SNDBUF preservation.
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_nodelay(true).unwrap();
    socket.set_send_buffer_size(131_072).unwrap();
    let mut before_sndbuf: i32 = 0;
    let mut before_sndbuf_len = mem::size_of::<i32>() as i32;
    #[allow(
        unsafe_code,
        reason = "Reads pre-connect SO_SNDBUF via WinSock getsockopt for exact preservation check"
    )]
    // SAFETY: `socket` owns a live IPv4 socket; `before_sndbuf` matches `SO_SNDBUF`.
    let rc = unsafe {
        getsockopt(
            socket.as_raw_socket() as SOCKET,
            SOL_SOCKET,
            SO_SNDBUF,
            (&mut before_sndbuf as *mut i32).cast(),
            &mut before_sndbuf_len,
        )
    };
    assert_eq!(rc, 0, "pre-connect getsockopt(SO_SNDBUF) failed");
    assert!(before_sndbuf >= 131_072);

    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let prebound = socket.local_addr().unwrap();
    assert_ne!(prebound.port(), 0);

    let stream = socket.connect(v4_target).await.unwrap();
    assert_socket_iocp_associated(stream.as_raw_socket() as SOCKET, true);
    assert_eq!(stream.local_addr().unwrap(), prebound);
    assert!(stream.nodelay().unwrap());
    let mut after_sndbuf: i32 = 0;
    let mut after_sndbuf_len = mem::size_of::<i32>() as i32;
    #[allow(
        unsafe_code,
        reason = "Queries SO_SNDBUF via WinSock getsockopt on the connected socket"
    )]
    // SAFETY: `stream` owns a live connected socket; `after_sndbuf` matches `SO_SNDBUF`.
    let rc = unsafe {
        getsockopt(
            stream.as_raw_socket() as SOCKET,
            SOL_SOCKET,
            SO_SNDBUF,
            (&mut after_sndbuf as *mut i32).cast(),
            &mut after_sndbuf_len,
        )
    };
    assert_eq!(rc, 0, "post-connect getsockopt(SO_SNDBUF) failed");
    assert_eq!(
        after_sndbuf, before_sndbuf,
        "SO_SNDBUF must preserve exact pre-connect kernel value"
    );
    roundtrip_and_half_close(&v4_listener, stream).await;

    // Case B: unbound IPv4 socket with a real non-zero `IP_UNICAST_IF` via Concord's
    // `bind_to_interface` before ConnectEx auto-bind.
    let mut v4_if_idx = 0u32;
    let dest_v4 = u32::from_ne_bytes([127, 0, 0, 1]);
    #[allow(
        unsafe_code,
        reason = "Queries loopback IPv4 interface index via GetBestInterface"
    )]
    // SAFETY: `v4_if_idx` is a valid writable `u32` out-parameter.
    let rc = unsafe { GetBestInterface(dest_v4, &mut v4_if_idx) };
    assert_eq!(rc, NO_ERROR, "GetBestInterface(127.0.0.1) failed");
    assert_ne!(
        v4_if_idx, 0,
        "loopback IPv4 interface index must be non-zero"
    );

    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    sock.set_nonblocking(true).unwrap();
    sock.set_tcp_nodelay(true).unwrap();
    concord_platform::bind_to_interface(&sock, "", v4_if_idx, false).unwrap();

    let stream = TcpSocket::from_std_stream(sock.into())
        .connect(v4_target)
        .await
        .unwrap();
    assert_socket_iocp_associated(stream.as_raw_socket() as SOCKET, true);
    assert!(stream.nodelay().unwrap());
    let mut after_v4_if = 0u32;
    let mut after_v4_len = mem::size_of::<u32>() as i32;
    #[allow(
        unsafe_code,
        reason = "Queries IP_UNICAST_IF via WinSock getsockopt on the connected socket"
    )]
    // SAFETY: `stream` owns a live IPv4 socket; `after_v4_if` matches `IP_UNICAST_IF`.
    let rc = unsafe {
        getsockopt(
            stream.as_raw_socket() as SOCKET,
            IPPROTO_IP,
            IP_UNICAST_IF,
            (&mut after_v4_if as *mut u32).cast(),
            &mut after_v4_len,
        )
    };
    assert_eq!(rc, 0, "getsockopt(IP_UNICAST_IF) failed");
    // MSDN: `setsockopt(IP_UNICAST_IF)` takes network byte order (`v4_if_idx.to_be()`), while
    // `getsockopt(IP_UNICAST_IF)` returns the interface index in host byte order (`v4_if_idx`).
    assert_eq!(after_v4_if, v4_if_idx);
    assert_ne!(after_v4_if, 0);
    roundtrip_and_half_close(&v4_listener, stream).await;

    // Case C: unbound IPv6 socket with a real non-zero `IPV6_UNICAST_IF` via Concord's
    // `bind_to_interface` before ConnectEx auto-bind.
    let v6_listener = TcpListener::bind("[::1]:0").await.unwrap();
    let v6_target = v6_listener.local_addr().unwrap();

    #[allow(unsafe_code, reason = "Zero-initializes plain C SOCKADDR_IN6")]
    // SAFETY: `SOCKADDR_IN6` is a plain C struct.
    let mut dest_v6: SOCKADDR_IN6 = unsafe { mem::zeroed() };
    dest_v6.sin6_family = AF_INET6;
    dest_v6.sin6_addr.u.Byte = Ipv6Addr::LOCALHOST.octets();
    let mut v6_if_idx = 0u32;
    #[allow(
        unsafe_code,
        reason = "Queries loopback IPv6 interface index via GetBestInterfaceEx"
    )]
    // SAFETY: `dest_v6` is a valid `SOCKADDR_IN6` and `v6_if_idx` is a valid writable `u32`.
    let rc =
        unsafe { GetBestInterfaceEx((&mut dest_v6 as *mut SOCKADDR_IN6).cast(), &mut v6_if_idx) };
    assert_eq!(rc, NO_ERROR, "GetBestInterfaceEx(::1) failed");
    assert_ne!(
        v6_if_idx, 0,
        "loopback IPv6 interface index must be non-zero"
    );

    let sock6 = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP)).unwrap();
    sock6.set_nonblocking(true).unwrap();
    sock6.set_tcp_nodelay(true).unwrap();
    concord_platform::bind_to_interface(&sock6, "", v6_if_idx, true).unwrap();

    let stream6 = TcpSocket::from_std_stream(sock6.into())
        .connect(v6_target)
        .await
        .unwrap();
    assert_socket_iocp_associated(stream6.as_raw_socket() as SOCKET, true);
    assert!(stream6.nodelay().unwrap());
    let mut after_v6_if = 0u32;
    let mut after_v6_len = mem::size_of::<u32>() as i32;
    #[allow(
        unsafe_code,
        reason = "Queries IPV6_UNICAST_IF via WinSock getsockopt on the connected socket"
    )]
    // SAFETY: `stream6` owns a live IPv6 socket; `after_v6_if` matches `IPV6_UNICAST_IF`.
    let rc = unsafe {
        getsockopt(
            stream6.as_raw_socket() as SOCKET,
            IPPROTO_IPV6,
            IPV6_UNICAST_IF,
            (&mut after_v6_if as *mut u32).cast(),
            &mut after_v6_len,
        )
    };
    assert_eq!(rc, 0, "getsockopt(IPV6_UNICAST_IF) failed");
    assert_eq!(after_v6_if, v6_if_idx);
    assert_ne!(after_v6_if, 0);
    roundtrip_and_half_close(&v6_listener, stream6).await;
}
