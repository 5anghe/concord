//! Per-socket `AsyncUdpSocket` wrapper (GRO splitting, GSO forwarding, zero pre-auth
//! output gate) and drop-on-exceed UDP token bucket (`jlsRateLimiter`).

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use quinn::udp::{EcnCodepoint, RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::time::Instant;

use super::forwarder::JlsForwarder;
use super::state::IncomingAction;
use crate::util::lock;

/// `metacubex/jls-quic-go 732f2fc9a34d` `jls_forwarder.go:22` (`jlsRateLimitBurstPeriod`).
const RATE_LIMIT_BURST_PERIOD: Duration = Duration::from_millis(10);
/// `metacubex/jls-quic-go 732f2fc9a34d` `internal/protocol/protocol.go:111`.
const MAX_PACKET_BUFFER_SIZE: f64 = 1452.0;

pub(super) async fn send_raw(
    raw: &Weak<dyn AsyncUdpSocket>,
    local_v6: bool,
    to: SocketAddr,
    contents: &[u8],
) -> io::Result<()> {
    let Some(raw) = raw.upgrade() else {
        return Err(io::ErrorKind::BrokenPipe.into());
    };
    let destination = match (local_v6, to) {
        (true, SocketAddr::V4(v4)) => {
            SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
        }
        _ => to,
    };
    let transmit = Transmit {
        destination,
        ecn: None,
        contents,
        segment_size: None,
        src_ip: None,
    };
    for _ in 0..4 {
        match raw.try_send(&transmit) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                let mut poller = raw.clone().create_io_poller();
                std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)).await?;
            }
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::WouldBlock,
        "JLS UDP socket remained unwritable",
    ))
}

struct PendingDatagram {
    addr: SocketAddr,
    dst_ip: Option<IpAddr>,
    ecn: Option<EcnCodepoint>,
    bytes: Vec<u8>,
}

/// Per-socket `AsyncUdpSocket` wrapper enforcing per-connection zero pre-auth output,
/// Linux GRO segment splitting without disabling GSO, and two-tier UDP camouflage forwarding.
pub(super) struct JlsUdpSocket {
    raw: Arc<dyn AsyncUdpSocket>,
    fwd: Arc<JlsForwarder>,
    pending: Mutex<VecDeque<PendingDatagram>>,
}

impl JlsUdpSocket {
    pub(super) fn new(raw: Arc<dyn AsyncUdpSocket>, fwd: Arc<JlsForwarder>) -> Self {
        Self {
            raw,
            fwd,
            pending: Mutex::default(),
        }
    }

    fn drain_pending(&self, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> usize {
        let cap = bufs.len().min(meta.len());
        let mut count = 0;
        let mut pending = lock(&self.pending);
        while count < cap {
            let Some(pkt) = pending.pop_front() else {
                break;
            };
            if let (Some(dst_buf), Some(dst_meta)) = (bufs.get_mut(count), meta.get_mut(count))
                && let Some(out) = dst_buf.get_mut(..pkt.bytes.len())
            {
                out.copy_from_slice(&pkt.bytes);
                *dst_meta = RecvMeta {
                    addr: pkt.addr,
                    len: pkt.bytes.len(),
                    stride: pkt.bytes.len(),
                    ecn: pkt.ecn,
                    dst_ip: pkt.dst_ip,
                };
                count += 1;
            }
        }
        count
    }
}

impl fmt::Debug for JlsUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JlsUdpSocket").finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for JlsUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.raw.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        if self
            .fwd
            .allow_outgoing(transmit.destination, transmit.contents)
        {
            self.raw.try_send(transmit)
        } else {
            Ok(())
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let drained = self.drain_pending(bufs, meta);
        if drained > 0 {
            return Poll::Ready(Ok(drained));
        }
        loop {
            let count = ready!(self.raw.poll_recv(cx, bufs, meta))?;
            let mut keep = 0usize;
            let mut held = VecDeque::new();
            for idx in 0..count {
                let Some(m) = meta.get(idx).copied() else {
                    continue;
                };
                let Some(slice) = bufs.get(idx).and_then(|s| s.get(..m.len.min(s.len()))) else {
                    continue;
                };
                let len = slice.len();
                let stride = m.stride.max(1);
                let hold = |seg: &[u8]| PendingDatagram {
                    addr: m.addr,
                    dst_ip: m.dst_ip,
                    ecn: m.ecn,
                    bytes: seg.to_vec(),
                };
                // A slot is returned in place only if it drops nothing and no earlier data is
                // held, so quinn sees datagrams in receive order.
                let mut in_place = held.is_empty();
                let mut offset = 0usize;
                // `chunks` yields nothing for an empty datagram, which must still be classified.
                for seg in slice
                    .is_empty()
                    .then_some(slice)
                    .into_iter()
                    .chain(slice.chunks(stride))
                {
                    let direct = self.fwd.on_incoming(m.addr, seg) == IncomingAction::Direct;
                    if in_place && !direct {
                        in_place = false;
                        if let Some(prefix) = slice.get(..offset) {
                            held.extend(prefix.chunks(stride).map(hold));
                        }
                    } else if !in_place && direct {
                        held.push_back(hold(seg));
                    }
                    offset += seg.len();
                }
                if in_place {
                    compact_slot(bufs, meta, idx, keep, m, len);
                    keep += 1;
                }
            }
            lock(&self.pending).append(&mut held);
            if keep > 0 {
                return Poll::Ready(Ok(keep));
            }
            let drained = self.drain_pending(bufs, meta);
            if drained > 0 {
                return Poll::Ready(Ok(drained));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.raw.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.raw.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.raw.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.raw.may_fragment()
    }
}

fn compact_slot(
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [RecvMeta],
    src: usize,
    dst: usize,
    m: RecvMeta,
    len: usize,
) {
    if src == dst || dst > src || src >= bufs.len() {
        return;
    }
    let (left, right) = bufs.split_at_mut(src);
    if let (Some(dst_buf), Some(src_buf)) = (left.get_mut(dst), right.first())
        && let (Some(out), Some(src_bytes)) = (dst_buf.get_mut(..len), src_buf.get(..len))
    {
        out.copy_from_slice(src_bytes);
    }
    if let Some(dst_meta) = meta.get_mut(dst) {
        *dst_meta = m;
    }
}

/// Drop-on-exceed UDP token bucket matching `metacubex/jls-quic-go 732f2fc9a34d`
/// `jls_forwarder.go:1414-1464` (`jlsRateLimiter`).
pub(super) struct UdpRateLimiter {
    unlimited: bool,
    rate_bytes_per_sec: f64,
    burst: f64,
    available: f64,
    last: Instant,
}

impl UdpRateLimiter {
    pub(super) fn new(rate_bps: u64) -> Self {
        Self::at(rate_bps, Instant::now())
    }

    pub(super) fn at(rate_bps: u64, now: Instant) -> Self {
        if rate_bps == 0 {
            return Self {
                unlimited: true,
                rate_bytes_per_sec: 0.0,
                burst: 0.0,
                available: 0.0,
                last: now,
            };
        }
        #[allow(
            clippy::cast_precision_loss,
            reason = "matches Go float64(rateBps) / 8"
        )]
        let rate_bytes_per_sec = rate_bps as f64 / 8.0;
        let burst = (rate_bytes_per_sec * RATE_LIMIT_BURST_PERIOD.as_secs_f64())
            .max(MAX_PACKET_BUFFER_SIZE);
        Self {
            unlimited: false,
            rate_bytes_per_sec,
            burst,
            available: burst,
            last: now,
        }
    }

    pub(super) fn allow(&mut self, bytes: usize) -> bool {
        self.allow_at(bytes, Instant::now())
    }

    pub(super) fn allow_at(&mut self, bytes: usize, now: Instant) -> bool {
        if self.unlimited {
            return true;
        }
        if let Some(elapsed) = now.checked_duration_since(self.last) {
            self.available =
                (self.available + elapsed.as_secs_f64() * self.rate_bytes_per_sec).min(self.burst);
            self.last = now;
        }
        #[allow(
            clippy::cast_precision_loss,
            reason = "matches Go float64(n) > l.available"
        )]
        let need = bytes as f64;
        if need > self.available {
            return false;
        }
        self.available -= need;
        true
    }
}
