use std::io;
use std::time::Duration;

use concord_common::RawSocket;

use crate::{ABI_VERSION, IO_CLOSED, IO_FAILED, IO_TIMEOUT};

/// What the node reports about itself.
#[derive(Debug)]
pub enum Event<'a> {
    State(&'a str),
    LoginUrl(&'a str),
    /// `{"ipv4": "...", "ipv6": "..."}` once the node is running, and again if they change.
    Addrs(&'a str),
    Log(&'a str),
    /// tsnet's `Logf`, sent only while `Host::verbose` says so.
    Debug(&'a str),
    /// The node stopped for good; `Error` is a problem it reports and goes on after.
    Failed(&'a str),
    Error(&'a str),
    /// The tailnet as the node sees it, as JSON with `go/netmap.go`'s `digest` fields: sent
    /// once the node has one and again whenever it changed.
    Netmap(&'a str),
}

/// The Concord side of one node. Every method runs on a Go thread and must not block on the
/// tokio runtime. `readable` and `writable` carry the traffic wakes and must not allocate: glibc
/// gives each thread that allocates an arena of its own, and Go runs many threads.
pub trait Host: Send + Sync + 'static {
    /// The RX ring has packets ready while the Rust consumer was parked.
    fn readable(&self);
    /// The library has room again after `Node::send_gso` took less than it was given.
    fn writable(&self);
    /// A socket the library opened for control, DERP or WireGuard traffic, before it is used.
    /// `dest` is the address it connects or binds to; `None` for one tailscale opened through
    /// netns (port mapping, netcheck), which is routed as one to any global address.
    fn prepare_socket(
        &self,
        socket: RawSocket,
        ipv6: bool,
        datagram: bool,
        dest: Option<&str>,
    ) -> bool;
    fn event(&self, event: Event<'_>);
    fn dns_answer(&self, id: u64, answer: Result<&[u8], &str>);
    fn control_reply(&self, id: u64, reply: io::Result<&str>);
    /// The addresses of a control or DERP host; may block.
    fn lookup(&self, host: &str) -> Option<Vec<std::net::IpAddr>>;
    /// Whether tsnet's own log is wanted now.
    fn verbose(&self) -> bool;
    fn conns(&self) -> &dyn Conns;
}

/// The node's own connections when it has a dialer-proxy (`go/via.go`): control, DERP and
/// WireGuard's UDP, which Concord carries. `open` blocks and may allocate; the others carry
/// traffic and, like `Host::readable`, must not allocate.
pub trait Conns: Send + Sync {
    /// A stream to `addr`, or a UDP session when `datagram`; `None` when it failed.
    fn open(&self, datagram: bool, addr: &str, timeout: Option<Duration>) -> Option<i64>;
    /// Waits for data and copies it into `buf`; `Done(0)` is the end of a stream. A session
    /// writes the sender as text into `from` and returns its length with the count.
    fn read(&self, conn: i64, buf: &mut [u8], from: &mut [u8]) -> (Io, usize);
    /// Waits for room and takes some of a stream's bytes, or a whole packet for `to`.
    fn write(&self, conn: i64, data: &[u8], to: &str) -> Io;
    /// Waiting reads, writes or both give up `after` from now, or never.
    fn deadline(&self, conn: i64, read: bool, write: bool, after: Option<Duration>);
    fn close(&self, conn: i64);
    /// Ends every connection, so no call the library waits in outlasts the node.
    fn close_all(&self);
}

pub enum Io {
    Done(usize),
    TimedOut,
    Failed,
    Closed,
}

impl Io {
    pub(crate) fn code(self) -> i64 {
        match self {
            Io::Done(len) => i64::try_from(len).unwrap_or(IO_FAILED),
            Io::TimedOut => IO_TIMEOUT,
            Io::Failed => IO_FAILED,
            Io::Closed => IO_CLOSED,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error(
        "the Tailscale library {name} was not found ({cause}); a tailscale node needs it next to Concord"
    )]
    NotFound { name: String, cause: String },
    #[error("the Tailscale library {name} lacks {symbol}: {cause}")]
    Symbol {
        name: String,
        symbol: &'static str,
        cause: String,
    },
    #[error("the Tailscale library speaks ABI {found}, this Concord needs {ABI_VERSION}")]
    Version { found: i32 },
    #[error("the Tailscale library RX ring layout does not match this Concord ({detail})")]
    Layout { detail: String },
    #[error(
        "the Tailscale library {path} failed verification: {}this Concord was built for {pinned}",
        found.as_ref().map(|found| format!("its SHA-256 is {found}, ")).unwrap_or_default()
    )]
    Mismatch {
        path: String,
        found: Option<String>,
        pinned: &'static str,
    },
    #[error("the checked Tailscale library could not be loaded: {0}")]
    Stage(String),
}
