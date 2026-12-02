use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use tokio::sync::watch;

use crate::resets::overtaken;

#[derive(Clone)]
enum Outcome {
    Pending,
    Done(Result<(), Arc<io::Error>>),
    /// A reset ran while the dial was under way: what it makes went out on
    /// the network the reset left, so the waiters join a dial on the new one.
    Overtaken,
}

type Flight = watch::Sender<Outcome>;

/// One upstream session shared by concurrent queries: a live cached session is
/// handed out, and a caller that misses it joins the dial already in progress
/// instead of starting another.
pub(crate) struct SharedDial<T> {
    state: Mutex<State<T>>,
}

enum Slot<T> {
    Empty,
    Connecting(Arc<Flight>),
    Ready { id: u64, value: T },
}

struct State<T> {
    next_id: u64,
    slot: Slot<T>,
}

pub(crate) struct Got<T> {
    pub(crate) id: u64,
    pub(crate) value: T,
    /// The session was cached before this caller asked, so a failure on it may
    /// only mean the server dropped an idle connection.
    pub(crate) reused: bool,
}

enum Join<'a, T> {
    Ready(Got<T>),
    Dial(Turn<'a, T>),
}

/// The caller's turn to dial. Waiters are released by `publish` or
/// `fail`; dropping the turn unfinished fails them as cancelled.
struct Turn<'a, T> {
    slot: &'a SharedDial<T>,
    flight: Arc<Flight>,
}

impl<T> SharedDial<T> {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(State {
                next_id: 0,
                slot: Slot::Empty,
            }),
        }
    }

    pub(crate) fn take_if_id(&self, id: u64) -> Option<T> {
        let mut state = lock(&self.state);
        if matches!(&state.slot, Slot::Ready { id: current, .. } if *current == id)
            && let Slot::Ready { value, .. } = std::mem::replace(&mut state.slot, Slot::Empty)
        {
            return Some(value);
        }
        None
    }

    /// Evicts the cached session after a network change and overtakes any dial
    /// in progress, as sing-box's DNS `ConnPool.Reset` cancels it.
    pub(crate) fn reset(&self) -> Option<T> {
        let mut state = lock(&self.state);
        match std::mem::replace(&mut state.slot, Slot::Empty) {
            Slot::Empty => None,
            Slot::Connecting(flight) => {
                flight.send_replace(Outcome::Overtaken);
                None
            }
            Slot::Ready { value, .. } => Some(value),
        }
    }
}

impl<T: Clone> SharedDial<T> {
    pub(crate) async fn get(
        &self,
        live: impl Fn(&T) -> bool,
        dial: impl Future<Output = io::Result<T>>,
    ) -> io::Result<Got<T>> {
        let turn = match self.join(live).await? {
            Join::Ready(got) => return Ok(got),
            Join::Dial(turn) => turn,
        };
        let mut reset = turn.flight.subscribe();
        tokio::select! {
            biased;
            _ = reset.wait_for(|outcome| matches!(outcome, Outcome::Overtaken)) => Err(overtaken()),
            dialled = dial => match dialled {
                Ok(value) => {
                    if let Some(id) = turn.publish(value.clone()) {
                        Ok(Got {
                            id,
                            value,
                            reused: false,
                        })
                    } else {
                        Err(overtaken())
                    }
                }
                Err(err) => Err(turn.fail(err)),
            },
        }
    }

    async fn join(&self, live: impl Fn(&T) -> bool) -> io::Result<Join<'_, T>> {
        let mut reused = true;
        loop {
            let mut outcome = {
                let mut state = lock(&self.state);
                if matches!(&state.slot, Slot::Ready { value, .. } if !live(value)) {
                    state.slot = Slot::Empty;
                }
                match &state.slot {
                    Slot::Ready { id, value } => {
                        return Ok(Join::Ready(Got {
                            id: *id,
                            value: value.clone(),
                            reused,
                        }));
                    }
                    Slot::Connecting(flight) => {
                        reused = false;
                        flight.subscribe()
                    }
                    Slot::Empty => {
                        let flight = Arc::new(watch::Sender::new(Outcome::Pending));
                        state.slot = Slot::Connecting(Arc::clone(&flight));
                        return Ok(Join::Dial(Turn { slot: self, flight }));
                    }
                }
            };
            let result = outcome
                .wait_for(|outcome| !matches!(outcome, Outcome::Pending))
                .await
                .map_err(io::Error::other)?
                .clone();
            if let Outcome::Done(Err(err)) = result {
                return Err(shared(err));
            }
        }
    }
}

impl<T> Turn<'_, T> {
    /// Caches `session` and returns its identity, or `None` when a reset overtook this dial.
    fn publish(self, session: T) -> Option<u64> {
        let mut state = lock(&self.slot.state);
        if !self.current(&state) {
            return None;
        }
        state.next_id = state.next_id.wrapping_add(1);
        let id = state.next_id;
        state.slot = Slot::Ready { id, value: session };
        self.flight.send_replace(Outcome::Done(Ok(())));
        Some(id)
    }

    fn fail(self, err: io::Error) -> io::Error {
        let err = Arc::new(err);
        self.finish_err(Arc::clone(&err));
        shared(err)
    }

    fn finish_err(&self, err: Arc<io::Error>) {
        let mut state = lock(&self.slot.state);
        if self.current(&state) {
            state.slot = Slot::Empty;
            self.flight.send_replace(Outcome::Done(Err(err)));
        }
    }

    fn current(&self, state: &State<T>) -> bool {
        matches!(&state.slot, Slot::Connecting(flight) if Arc::ptr_eq(flight, &self.flight))
    }
}

impl<T> Drop for Turn<'_, T> {
    fn drop(&mut self) {
        self.finish_err(Arc::new(io::Error::new(
            io::ErrorKind::Interrupted,
            "DNS session dial cancelled",
        )));
    }
}

fn shared(err: Arc<io::Error>) -> io::Error {
    io::Error::new(err.kind(), err)
}
