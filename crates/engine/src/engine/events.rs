//! Single ordered event outlet owned by [`super::Engine`].
//!
//! All sequenced `StateChange` events (`Applied`, `Selected`, `General`, and background selection
//! changes) and generation-gated MITM `ResourceUpdate` events flow through this single FIFO queue
//! and are delivered by one consumer task outside all engine, intent, and store locks.

use std::collections::VecDeque;
#[cfg(feature = "mitm")]
use std::sync::Weak;
use std::sync::{Arc, Mutex};

#[cfg(feature = "mitm")]
use concord_common::ResourceUpdate;
use concord_common::sync::lock;
use concord_common::{Change, CoreEvent, EventSink, Origin, StateChange, Tasks};

#[cfg(feature = "mitm")]
pub(crate) trait GenerationGate: Send + Sync {
    fn is_active_gen(&self, generation: u64) -> bool;
}

enum OrderedEvent {
    State(StateChange),
    #[cfg(feature = "mitm")]
    MitmResource {
        gate: Weak<dyn GenerationGate>,
        generation: u64,
        update: ResourceUpdate,
    },
}

#[derive(Default)]
struct QueueState {
    queue: VecDeque<OrderedEvent>,
    running: bool,
}

#[cfg(all(test, feature = "mitm"))]
type AsyncPauseHook = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

#[derive(Clone)]
pub(crate) struct OrderedEvents {
    sink: Arc<dyn EventSink>,
    own: Tasks,
    inner: Arc<Mutex<QueueState>>,
    #[cfg(all(test, feature = "mitm"))]
    pub(crate) pause_before_gen_check: Arc<Mutex<Option<AsyncPauseHook>>>,
    #[cfg(all(test, feature = "mitm"))]
    pub(crate) pause_after_gen_check: Arc<Mutex<Option<AsyncPauseHook>>>,
}

impl OrderedEvents {
    pub(crate) fn new(sink: Arc<dyn EventSink>, own: Tasks) -> Self {
        OrderedEvents {
            sink,
            own,
            inner: Arc::new(Mutex::new(QueueState::default())),
            #[cfg(all(test, feature = "mitm"))]
            pause_before_gen_check: Arc::new(Mutex::new(None)),
            #[cfg(all(test, feature = "mitm"))]
            pause_after_gen_check: Arc::new(Mutex::new(None)),
        }
    }

    #[cfg(feature = "mitm")]
    pub(crate) fn sink(&self) -> &Arc<dyn EventSink> {
        &self.sink
    }

    /// Allocates the next `seq` (caller must hold `Engine.intent`) and enqueues the state change
    /// for FIFO delivery by the single consumer without waiting for drain.
    pub(crate) fn enqueue_state(&self, seq: &mut u64, origin: Origin, change: Change) {
        *seq += 1;
        let event = OrderedEvent::State(StateChange {
            seq: *seq,
            origin,
            change,
        });
        self.enqueue(event);
    }

    #[cfg(feature = "mitm")]
    pub(crate) fn enqueue_mitm_resource(
        &self,
        gate: Weak<dyn GenerationGate>,
        generation: u64,
        update: ResourceUpdate,
    ) {
        self.enqueue(OrderedEvent::MitmResource {
            gate,
            generation,
            update,
        });
    }

    fn enqueue(&self, event: OrderedEvent) {
        let should_spawn = {
            let mut state = lock(&self.inner);
            state.queue.push_back(event);
            if state.running {
                false
            } else {
                state.running = true;
                true
            }
        };
        if !should_spawn {
            return;
        }
        let this = self.clone();
        if !self.own.spawn_to_end(async move {
            this.drain_async().await;
        }) {
            lock(&self.inner).running = false;
        }
    }

    async fn drain_async(&self) {
        loop {
            let next = {
                let mut state = lock(&self.inner);
                match state.queue.pop_front() {
                    Some(event) => event,
                    None => {
                        state.running = false;
                        return;
                    }
                }
            };
            self.deliver_async(next).await;
        }
    }

    async fn deliver_async(&self, event: OrderedEvent) {
        match event {
            OrderedEvent::State(change) => {
                if self.sink.enabled() {
                    self.sink.publish(CoreEvent::State(change));
                }
            }
            #[cfg(feature = "mitm")]
            OrderedEvent::MitmResource {
                gate,
                generation,
                update,
            } => {
                #[cfg(test)]
                {
                    let hook = lock(&self.pause_before_gen_check).take();
                    if let Some((entered_tx, resume_rx)) = hook {
                        let _ = entered_tx.send(());
                        let _ = resume_rx.await;
                    }
                }
                let Some(gate) = gate.upgrade() else {
                    return;
                };
                if !gate.is_active_gen(generation) {
                    return;
                }
                #[cfg(test)]
                {
                    let hook = lock(&self.pause_after_gen_check).take();
                    if let Some((entered_tx, resume_rx)) = hook {
                        let _ = entered_tx.send(());
                        let _ = resume_rx.await;
                    }
                }
                if self.sink.enabled() {
                    self.sink.publish(CoreEvent::Resource(update));
                }
            }
        }
    }
}
