use std::collections::VecDeque;
use std::sync::{Arc, Mutex, Weak};

use concord_common::sync::lock;
use tokio::sync::Notify;
use tokio::time::Instant;

use super::{Core, Entry, STREAM_TIMEOUT};

struct Opened {
    at: Instant,
    entry: Weak<Entry>,
}

/// Streams this end opened, each due for its acknowledgement [`STREAM_TIMEOUT`] after it was
/// queued. Only the first one queued in an empty queue wakes [`next`](Self::next): one queued
/// behind a front is due later and leaves its sleep alone.
#[derive(Default)]
pub(super) struct AckDeadlines {
    queue: Mutex<VecDeque<Opened>>,
    changed: Notify,
}

impl Core {
    pub(super) fn track_open_deadline(&self, entry: &Arc<Entry>) {
        let mut queue = lock(&self.acks.queue);
        // Close seals admission before clearing the queue under this lock.
        if self.is_closed() {
            return;
        }
        let first = queue.is_empty();
        queue.push_back(Opened {
            at: Instant::now() + STREAM_TIMEOUT,
            entry: Arc::downgrade(entry),
        });
        drop(queue);
        if first {
            self.acks.changed.notify_one();
        }
    }
}

impl AckDeadlines {
    pub fn clear(&self) {
        lock(&self.queue).clear();
    }

    /// The next stream whose deadline has passed. The session task owns cancellation.
    pub async fn next(&self) -> Weak<Entry> {
        loop {
            let front = lock(&self.queue).front().map(|opened| opened.at);
            if let Some(at) = front {
                tokio::time::sleep_until(at).await;
                if let Some(opened) = lock(&self.queue).pop_front() {
                    return opened.entry;
                }
            } else {
                self.changed.notified().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Wake, Waker};

    use concord_common::Tasks;
    use tokio::io::duplex;

    use super::*;
    use crate::singmux::yamux::YamuxSession;

    struct Count(AtomicUsize);

    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_stream_queued_into_an_empty_queue_wakes_the_wait() {
        let (near, _far) = duplex(128);
        let session = YamuxSession::new(
            Box::new(near),
            &Tasks::current(Default::default(), Default::default()),
        );
        let held = Arc::new(Entry::new(1, None));
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        let mut next = std::pin::pin!(session.core.acks.next());
        assert!(next.as_mut().poll(&mut cx).is_pending());
        session.core.track_open_deadline(&held);
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        assert!(next.as_mut().poll(&mut cx).is_pending());
        session.core.track_open_deadline(&held);
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
    }
}
