use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use concord_common::sync::lock;
use h2::client::ResponseFuture;
use h2::{RecvStream, ResetHandle, SendStream};
use tokio::sync::oneshot::{self, error::TryRecvError};
use tokio::time::Instant;

use super::{H2Body, Incoming, Open, Opening, ResponseCheck};
use super::{by_deadline, h2_io_error, open_timed_out, stopped};

/// Decides the open once and resets the stream on every way out but success, also when the task
/// that owns it is dropped before its first poll.
struct Owner {
    open: Arc<Mutex<Open>>,
    reset: Option<ResetHandle<Bytes>>,
    opened: Option<oneshot::Sender<io::Result<RecvStream>>>,
    abandoned: oneshot::Receiver<()>,
    deadline: Instant,
}

impl Owner {
    /// Judged under the lock that publishes it: success only before the deadline and while the
    /// stream is held. The reset and the wakes follow.
    fn settle(&mut self, outcome: io::Result<RecvStream>) {
        let mut open = lock(&self.open);
        let Open::Waiting(writer) = &mut *open else {
            return;
        };
        let outcome = match outcome {
            Ok(_) if self.abandoned.try_recv() != Err(TryRecvError::Empty) => Err(stopped()),
            Ok(_) if Instant::now() >= self.deadline => Err(open_timed_out("response")),
            outcome => outcome,
        };
        let writer = writer.take();
        *open = match &outcome {
            Ok(_) => Open::Opened,
            Err(err) => Open::Failed(err.kind(), err.to_string()),
        };
        drop(open);
        if let Some(mut reset) = self.reset.take().filter(|_| outcome.is_err()) {
            reset.send_reset(h2::Reason::CANCEL);
        }
        if let Some(writer) = writer {
            writer.wake();
        }
        if let Some(opened) = self.opened.take() {
            let _ = opened.send(outcome);
        }
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.settle(Err(stopped()));
    }
}

impl H2Body {
    /// A CONNECT stream and the task that owns its open, to spawn, as sing-mux's h2mux runs its
    /// request (`h2mux.go:203-235`): the response must pass `check` before `deadline` whether or
    /// not anything reads or writes, or the stream is reset and both halves get the failure.
    pub(crate) fn opening(
        send: SendStream<Bytes>,
        response: ResponseFuture,
        deadline: Instant,
        check: ResponseCheck,
    ) -> (Self, impl Future<Output = ()> + Send + 'static) {
        let open = Arc::new(Mutex::new(Open::Waiting(None)));
        let (opened, body) = oneshot::channel();
        let (abandon, abandoned) = oneshot::channel();
        let mut owner = Owner {
            open: open.clone(),
            reset: Some(send.reset_handle()),
            opened: Some(opened),
            abandoned,
            deadline,
        };
        let mut stream = H2Body::new(send, Incoming::Opening(Opening(body)));
        stream.writer.opening = Some(open);
        let own = async move {
            let outcome = tokio::select! {
                biased;
                _ = &mut owner.abandoned => Err(stopped()),
                taken = by_deadline(deadline, response) => match taken {
                    Some(Ok(response)) => {
                        let (head, body) = response.into_parts();
                        check(&head).map(|()| body)
                    }
                    Some(Err(err)) => Err(h2_io_error(err)),
                    None => Err(open_timed_out("response")),
                },
            };
            owner.settle(outcome);
        };
        (stream.on_drop(move || drop(abandon)), own)
    }
}
