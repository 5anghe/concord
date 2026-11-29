use std::time::Duration;

use tokio::time::Instant;

/// Go's `rateMargin` (`internal/ratelimit/ratelimit.go:92`).
const RATE_MARGIN: f64 = 0.01;
/// The largest quantum Go's search tries (`ratelimit.go:109`).
const QUANTUM_BOUND: i64 = 1 << 50;
const NANOS_PER_SEC: f64 = 1e9;

/// Go's `RealityLimitFallback` (`reality.go:91-95`), one for each direction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FallbackLimit {
    pub(crate) after_bytes: u64,
    pub(crate) bytes_per_sec: u64,
    pub(crate) burst_bytes_per_sec: u64,
}

/// Go's `rateLimitedConn` (`reality.go:137-170`): a read is charged once `after_bytes` are
/// past, and the read that crosses it is not.
pub(crate) struct Limiter {
    after: i64,
    bucket: Bucket,
}

impl Limiter {
    pub(crate) fn new(limit: &FallbackLimit) -> Option<Self> {
        if limit.bytes_per_sec == 0 {
            return None;
        }
        let burst = limit.burst_bytes_per_sec.max(limit.bytes_per_sec);
        Some(Self {
            after: i64::try_from(limit.after_bytes).unwrap_or(i64::MAX),
            bucket: Bucket::with_rate(
                limit.bytes_per_sec as f64,
                i64::try_from(burst).unwrap_or(i64::MAX),
                Instant::now(),
            ),
        })
    }

    pub(crate) async fn charge(&mut self, read: usize) {
        if read == 0 {
            return;
        }
        let read = i64::try_from(read).unwrap_or(i64::MAX);
        if self.after > 0 {
            self.after -= read;
        } else if let Some(until) = self.bucket.take(Instant::now(), read) {
            tokio::time::sleep_until(until).await;
        }
    }
}

/// juju/ratelimit v1.0.2's `Bucket` as utls carries it (`internal/ratelimit/ratelimit.go`):
/// full at the start, refilled by `quantum` each `fill_interval`, and allowed to owe.
struct Bucket {
    start: Instant,
    capacity: i64,
    quantum: i64,
    fill_interval: Duration,
    available: i64,
    latest_tick: i64,
}

impl Bucket {
    /// `NewBucketWithRate` (`ratelimit.go:105-121`, `:126-132`).
    fn with_rate(rate: f64, capacity: i64, start: Instant) -> Self {
        let mut quantum = 1;
        let mut fill_interval = Duration::from_nanos(1);
        while quantum < QUANTUM_BOUND {
            let nanos = NANOS_PER_SEC * quantum as f64 / rate;
            if nanos >= 1.0 {
                fill_interval = Duration::from_nanos(nanos as u64);
                let actual = NANOS_PER_SEC * quantum as f64 / fill_interval.as_nanos() as f64;
                if (actual - rate).abs() / rate <= RATE_MARGIN {
                    break;
                }
            }
            quantum = next_quantum(quantum);
        }
        Self {
            start,
            capacity,
            quantum,
            fill_interval,
            available: capacity,
            latest_tick: 0,
        }
    }

    /// `take` (`ratelimit.go:276-302`): when the bucket would owe, the instant it is even.
    fn take(&mut self, now: Instant, count: i64) -> Option<Instant> {
        let tick = self.tick(now);
        self.refill(tick);
        let left = self.available - count;
        self.available = left;
        if left >= 0 {
            return None;
        }
        let end_tick = tick + (-left + self.quantum - 1) / self.quantum;
        Some(self.start + self.ticks(end_tick))
    }

    fn tick(&self, now: Instant) -> i64 {
        let elapsed = now.saturating_duration_since(self.start).as_nanos();
        i64::try_from(elapsed / self.fill_interval.as_nanos()).unwrap_or(i64::MAX)
    }

    fn ticks(&self, ticks: i64) -> Duration {
        let nanos = u128::try_from(ticks).unwrap_or(0) * self.fill_interval.as_nanos();
        Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
    }

    /// `adjustavailableTokens` (`ratelimit.go:313-324`).
    fn refill(&mut self, tick: i64) {
        let last = self.latest_tick;
        self.latest_tick = tick;
        if self.available >= self.capacity {
            return;
        }
        let added = (tick - last).saturating_mul(self.quantum);
        self.available = self.available.saturating_add(added).min(self.capacity);
    }
}

fn next_quantum(quantum: i64) -> i64 {
    let next = quantum * 11 / 10;
    if next == quantum { next + 1 } else { next }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rate(bucket: &Bucket) -> f64 {
        NANOS_PER_SEC * bucket.quantum as f64 / bucket.fill_interval.as_nanos() as f64
    }

    /// What Go's `NewBucketWithRate` picks for these rates, read off by running it.
    #[test]
    fn the_bucket_takes_the_first_quantum_within_one_percent_of_the_rate() {
        let start = Instant::now();
        let cases = [
            (1.0, 1, 1_000_000_000),
            (3.0, 1, 333_333_333),
            (7.0, 1, 142_857_142),
            (12345.0, 1, 81_004),
            (1e9, 1, 1),
            (3e9, 3, 1),
            ((1u64 << 40) as f64, 29_913, 27),
        ];
        for (asked, quantum, nanos) in cases {
            let bucket = Bucket::with_rate(asked, 1, start);
            assert_eq!(
                (bucket.quantum, bucket.fill_interval.as_nanos()),
                (quantum, nanos),
                "{asked}"
            );
            assert!((rate(&bucket) - asked).abs() / asked <= RATE_MARGIN);
        }
    }

    #[test]
    fn a_full_bucket_lends_and_is_paid_back_tick_by_tick() {
        let start = Instant::now();
        let mut bucket = Bucket::with_rate(1000.0, 1000, start);
        assert_eq!(bucket.take(start, 1000), None);
        let owed = bucket.take(start, 2500);
        assert_eq!(owed, Some(start + Duration::from_millis(2500)));
        let later = start + Duration::from_millis(2500);
        assert_eq!(
            bucket.take(later, 1),
            Some(later + Duration::from_millis(1))
        );
    }

    #[test]
    fn what_is_owed_is_waited_for_in_whole_ticks() {
        let start = Instant::now();
        let mut bucket = Bucket::with_rate(12345.0, 20000, start);
        assert_eq!(bucket.take(start, 20000), None);
        let owed = bucket.take(start, 777);
        assert_eq!(owed, Some(start + Duration::from_nanos(62_940_108)));
    }

    #[test]
    fn the_bucket_never_holds_more_than_its_capacity() {
        let start = Instant::now();
        let mut bucket = Bucket::with_rate(1000.0, 1000, start);
        assert_eq!(bucket.take(start, 600), None);
        let much_later = start + Duration::from_secs(60);
        assert_eq!(bucket.take(much_later, 1000), None);
        assert_eq!(
            bucket.take(much_later, 1),
            Some(much_later + Duration::from_millis(1))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn reads_are_free_until_after_bytes_are_past_and_the_crossing_one_too() {
        let limit = FallbackLimit {
            after_bytes: 100,
            bytes_per_sec: 1000,
            burst_bytes_per_sec: 0,
        };
        let mut limiter = Limiter::new(&limit).unwrap();
        let start = Instant::now();
        limiter.charge(60).await;
        limiter.charge(5000).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        limiter.charge(1000).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        limiter.charge(1500).await;
        assert_eq!(start.elapsed(), Duration::from_millis(1500));
    }

    #[tokio::test(start_paused = true)]
    async fn the_burst_sets_the_bucket_when_it_is_over_the_rate() {
        let limit = FallbackLimit {
            after_bytes: 0,
            bytes_per_sec: 1000,
            burst_bytes_per_sec: 4000,
        };
        let mut limiter = Limiter::new(&limit).unwrap();
        let start = Instant::now();
        limiter.charge(4000).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        limiter.charge(500).await;
        assert_eq!(start.elapsed(), Duration::from_millis(500));
    }

    #[test]
    fn no_rate_is_no_limit() {
        let limit = FallbackLimit {
            after_bytes: 10,
            bytes_per_sec: 0,
            burst_bytes_per_sec: 99,
        };
        assert!(Limiter::new(&limit).is_none());
    }
}
