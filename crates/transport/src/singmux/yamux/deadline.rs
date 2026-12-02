use std::collections::VecDeque;
use std::sync::{Arc, Mutex, Weak};

use concord_common::sync::lock;
use tokio::sync::Notify;
use tokio::time::Instant;

use super::{Entry, STREAM_TIMEOUT};

struct Opened {
    at: Instant,
    sid: u32,
    entry: Weak<Entry>,
}

#[derive(Default)]
struct Queue {
    opened: VecDeque<Opened>,
    closed: bool,
}

/// Streams this end opened, each due for its acknowledgement [`STREAM_TIMEOUT`] after it was
/// queued. Only the first one queued in an empty queue wakes [`next`](Self::next): one queued
/// behind a front is due later and leaves its sleep alone.
#[derive(Default)]
pub(super) struct AckDeadlines {
    queue: Mutex<Queue>,
    changed: Notify,
}

impl AckDeadlines {
    pub fn set(&self, sid: u32, entry: &Arc<Entry>) {
        let at = Instant::now() + STREAM_TIMEOUT;
        let entry = Arc::downgrade(entry);
        let mut queue = lock(&self.queue);
        if queue.closed {
            return;
        }
        let first = queue.opened.is_empty();
        queue.opened.push_back(Opened { at, sid, entry });
        drop(queue);
        if first {
            self.changed.notify_one();
        }
    }

    /// Ends [`next`](Self::next) for good.
    pub fn close(&self) {
        let mut queue = lock(&self.queue);
        queue.closed = true;
        queue.opened.clear();
        drop(queue);
        self.changed.notify_waiters();
    }

    /// The next stream whose deadline has passed; none once closed.
    pub async fn next(&self) -> Option<(u32, Weak<Entry>)> {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let front = {
                let queue = lock(&self.queue);
                if queue.closed {
                    return None;
                }
                queue.opened.front().map(|opened| opened.at)
            };
            match front {
                None => changed.await,
                Some(at) => {
                    tokio::select! {
                        () = tokio::time::sleep_until(at) => {}
                        () = changed => continue,
                    }
                    let mut queue = lock(&self.queue);
                    if let Some(Opened { sid, entry, .. }) = queue.opened.pop_front() {
                        return Some((sid, entry));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    use std::task::{Context, Wake, Waker};

    use futures_util::task::AtomicWaker;

    use super::super::{Flow, Inbox};
    use super::*;

    fn entry() -> Arc<Entry> {
        Arc::new(Entry {
            inbox: Inbox::default(),
            send_window: AtomicU32::new(0),
            send_waker: AtomicWaker::new(),
            flow: Mutex::new(Flow::default()),
        })
    }

    struct Count(AtomicUsize);

    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_closed_queue_takes_no_more_streams() {
        let acks = AckDeadlines::default();
        let held = entry();
        acks.set(1, &held);
        acks.close();
        acks.set(3, &held);
        assert!(lock(&acks.queue).opened.is_empty());
        assert!(acks.next().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_stream_queued_into_an_empty_queue_wakes_the_wait() {
        let acks = AckDeadlines::default();
        let held = entry();
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        let mut next = std::pin::pin!(acks.next());
        assert!(next.as_mut().poll(&mut cx).is_pending());
        acks.set(1, &held);
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        assert!(next.as_mut().poll(&mut cx).is_pending());
        acks.set(3, &held);
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
    }
}
