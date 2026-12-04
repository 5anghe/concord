use std::io;
use std::time::Duration;

use concord_common::BoxStream;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf, split};
use tokio::time::{Instant, sleep_until};

/// `mihomo/transport/jls/jls.go:22-25`.
const BITS_PER_BYTE: u64 = 8;
const RATE_LIMIT_CYCLE: Duration = Duration::from_millis(10);
const MAX_RATE_LIMIT_BURST: usize = 64 * 1024;
const UNLIMITED_CHUNK: usize = 32 * 1024;

/// Bit-rate pacer matching `mihomo/transport/jls/jls.go:304-336` (`bitRateLimiter`).
pub(crate) struct BitRateLimiter {
    rate_bps: u64,
    next: Option<Instant>,
}

impl BitRateLimiter {
    pub(crate) fn new(rate_bps: u64) -> Self {
        BitRateLimiter {
            rate_bps,
            next: None,
        }
    }

    fn reserve(&mut self, now: Instant, bytes: usize) -> Duration {
        if self.rate_bps == 0 || bytes == 0 {
            return Duration::ZERO;
        }
        let nanos =
            u128::try_from(bytes).unwrap_or(0) * u128::from(BITS_PER_BYTE) * 1_000_000_000u128
                / u128::from(self.rate_bps);
        let interval = Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX));
        let ready = match self.next {
            Some(prev) if prev > now => prev,
            _ => now,
        };
        self.next = Some(ready + interval);
        ready.saturating_duration_since(now)
    }

    pub(crate) async fn wait_n(&mut self, bytes: usize) {
        let now = Instant::now();
        let delay = self.reserve(now, bytes);
        if !delay.is_zero() {
            sleep_until(now + delay).await;
        }
    }
}

/// Burst size matching `newRateLimitedConn` (`transport/jls/jls.go:235-244`).
pub(crate) fn burst_bytes(rate_bps: u64) -> usize {
    if rate_bps == 0 {
        return UNLIMITED_CHUNK;
    }
    let cycles_per_sec =
        u64::try_from(1_000u128 / RATE_LIMIT_CYCLE.as_millis().max(1)).unwrap_or(100);
    let per_cycle = rate_bps / BITS_PER_BYTE / cycles_per_sec;
    let clamped = per_cycle.clamp(1, MAX_RATE_LIMIT_BURST as u64);
    usize::try_from(clamped).unwrap_or(MAX_RATE_LIMIT_BURST)
}

/// Replays `prefix` to `dest` and relays both directions with independent read/write
/// rate limiters matching `relayFallback` (`transport/jls/jls.go:213-224`).
pub(crate) async fn relay_fallback(
    client: BoxStream,
    dest: BoxStream,
    prefix: Vec<u8>,
    rate_limit_bps: u64,
) -> io::Result<()> {
    let (mut client_r, mut client_w) = split(client);
    let (mut dest_r, mut dest_w) = split(dest);
    let chunk = burst_bytes(rate_limit_bps);

    let upload = copy_paced(&mut client_r, &mut dest_w, &prefix, chunk, rate_limit_bps);
    let download = copy_paced(&mut dest_r, &mut client_w, &[], chunk, rate_limit_bps);
    if let Err(err) = tokio::try_join!(upload, download) {
        // Give both writers a chance to send EOF. A blocked shutdown must not delay dropping
        // the streams or returning the original error.
        tokio::select! {
            biased;
            _ = async { tokio::join!(dest_w.shutdown(), client_w.shutdown()) } => {}
            () = std::future::ready(()) => {}
        }
        return Err(err);
    }
    Ok(())
}

async fn copy_paced(
    reader: &mut ReadHalf<BoxStream>,
    writer: &mut WriteHalf<BoxStream>,
    prefix: &[u8],
    chunk: usize,
    rate: u64,
) -> io::Result<()> {
    let mut limiter = BitRateLimiter::new(rate);
    if !prefix.is_empty() {
        write_paced(writer, prefix, chunk, &mut limiter).await?;
    }
    let mut buf = vec![0u8; chunk];
    while let n @ 1.. = reader.read(&mut buf).await? {
        let bytes = buf.get(..n).unwrap_or_default();
        write_paced(writer, bytes, chunk, &mut limiter).await?;
    }
    let _ = writer.shutdown().await;
    Ok(())
}

async fn write_paced<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut data: &[u8],
    burst: usize,
    limiter: &mut BitRateLimiter,
) -> io::Result<()> {
    let step = burst.max(1);
    while !data.is_empty() {
        let take = data.len().min(step);
        let (head, tail) = data.split_at(take);
        limiter.wait_n(take).await;
        writer.write_all(head).await?;
        data = tail;
    }
    writer.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_and_pacer_match_mihomo_constants() {
        assert_eq!(burst_bytes(0), UNLIMITED_CHUNK);
        assert_eq!(burst_bytes(80), 1);
        assert_eq!(burst_bytes(800_000), 1000);
        assert_eq!(burst_bytes(1_000_000_000), MAX_RATE_LIMIT_BURST);

        let mut limiter = BitRateLimiter::new(8_000_000); // 1 MB/s
        let t0 = Instant::now();
        assert_eq!(limiter.reserve(t0, 1000), Duration::ZERO);
        assert_eq!(limiter.reserve(t0, 1000), Duration::from_millis(1));
        assert_eq!(limiter.reserve(t0, 1000), Duration::from_millis(2));
    }
}
