use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use concord_common::{BoxRead, Tasks};
use tokio::time::Instant;

const PING_TIMEOUT: Duration = Duration::from_secs(15);
const AT_RISK: Duration = Duration::from_secs(10);
const HUNG: Duration = Duration::from_secs(10);

/// Last time anything arrived on a connection, so a ping goes out only when it
/// has been quiet.
pub struct Activity {
    base: Instant,
    last_ms: AtomicU64,
    ended: AtomicBool,
    closing: AtomicBool,
    signal: tokio::sync::Notify,
}

impl Activity {
    pub fn new() -> Arc<Activity> {
        Arc::new(Activity {
            base: Instant::now(),
            last_ms: AtomicU64::new(0),
            ended: AtomicBool::new(false),
            closing: AtomicBool::new(false),
            signal: tokio::sync::Notify::new(),
        })
    }

    pub fn ended(&self) -> bool {
        self.ended.load(Ordering::Acquire)
    }

    /// Neither closed nor ended: the connection still takes streams.
    pub fn running(&self) -> bool {
        !self.closing.load(Ordering::Relaxed) && !self.ended()
    }

    /// For a connection from [`checked_handshake`](super::checked_handshake): a stream about to
    /// open on a connection quiet past Chromium's at-risk threshold sends a PING ahead of it.
    pub fn before_stream(&self) {
        if self.idle() >= AT_RISK {
            self.signal.notify_one();
        }
    }

    /// Drops the connection and every stream on it.
    pub fn close(&self) {
        self.closing.store(true, Ordering::Relaxed);
        self.signal.notify_one();
    }

    async fn closed(&self) {
        while !self.closing.load(Ordering::Relaxed) {
            self.signal.notified().await;
        }
    }

    pub fn touch(&self) {
        let ms = u64::try_from(self.base.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_ms.store(ms, Ordering::Relaxed);
    }

    fn idle(&self) -> Duration {
        self.base.elapsed().saturating_sub(self.since_base())
    }

    fn last_read(&self) -> Instant {
        self.base + self.since_base()
    }

    fn since_base(&self) -> Duration {
        Duration::from_millis(self.last_ms.load(Ordering::Relaxed))
    }
}

struct EndOnDrop(Arc<Activity>);

impl Drop for EndOnDrop {
    fn drop(&mut self) {
        self.0.ended.store(true, Ordering::Release);
    }
}

pub fn spawn_connection(
    tasks: &Tasks,
    conn: h2::client::SplitConnection<BoxRead, Bytes>,
    ping_interval: Option<Duration>,
    activity: Arc<Activity>,
) {
    tasks.spawn(async move {
        let _end = EndOnDrop(activity.clone());
        tokio::select! {
            () = drive(conn, ping_interval, &activity) => {}
            () = activity.closed() => {}
        }
    });
}

/// Chromium's liveness check in place of periodic PINGs: a PING goes out only ahead of a
/// stream (see [`Activity::before_stream`]), and the connection is dropped when nothing has
/// been read for the hung interval after it.
pub(crate) fn spawn_checked_connection(
    tasks: &Tasks,
    conn: h2::client::SplitConnection<BoxRead, Bytes>,
    activity: Arc<Activity>,
) {
    activity.touch();
    tasks.spawn(async move {
        drive_checked(conn, &activity).await;
        activity.ended.store(true, Ordering::Relaxed);
    });
}

async fn drive_checked(conn: h2::client::SplitConnection<BoxRead, Bytes>, activity: &Activity) {
    let mut conn = Box::pin(conn);
    let mut pings = conn.ping_pong();
    loop {
        tokio::select! {
            _ = conn.as_mut() => return,
            () = activity.signal.notified() => {}
        }
        if activity.closing.load(Ordering::Relaxed) {
            return;
        }
        let Some(pings) = pings.as_mut() else {
            continue;
        };
        let ping = pings.ping(h2::Ping::opaque());
        tokio::pin!(ping);
        // Chromium's CheckPingStatus: the session is dead once nothing has been read for the hung
        // interval, or since the previous check; streams opening meanwhile do not move the deadline.
        let mut last_check = Instant::now();
        let check = tokio::time::sleep_until(last_check + HUNG);
        tokio::pin!(check);
        loop {
            tokio::select! {
                _ = conn.as_mut() => return,
                answered = &mut ping => {
                    if answered.is_err() {
                        return;
                    }
                    activity.touch();
                    break;
                }
                () = &mut check => {
                    let (now, last_read) = (Instant::now(), activity.last_read());
                    if now >= last_read + HUNG || last_read < last_check {
                        return;
                    }
                    last_check = now;
                    check.as_mut().reset(last_read + HUNG);
                }
                () = activity.signal.notified() => if activity.closing.load(Ordering::Relaxed) {
                    return;
                },
            }
        }
    }
}

async fn drive(
    conn: h2::client::SplitConnection<BoxRead, Bytes>,
    ping_interval: Option<Duration>,
    activity: &Activity,
) {
    let mut conn = Box::pin(conn);
    let Some(interval) = ping_interval.filter(|d| !d.is_zero()) else {
        let _ = conn.await;
        return;
    };
    let Some(mut pings) = conn.ping_pong() else {
        let _ = conn.await;
        return;
    };
    loop {
        tokio::select! {
            _ = conn.as_mut() => return,
            () = tokio::time::sleep(interval) => {}
        }
        if activity.idle() < interval {
            continue;
        }
        let ping = tokio::time::timeout(PING_TIMEOUT, pings.ping(h2::Ping::opaque()));
        tokio::select! {
            _ = conn.as_mut() => return,
            answered = ping => match answered {
                Ok(Ok(_)) => activity.touch(),
                _ => return,
            },
        }
    }
}
