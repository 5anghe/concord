use std::collections::VecDeque;
use std::sync::{Condvar, Mutex};
use std::thread::ThreadId;

use concord_common::sync::lock;

use super::Note;

/// The one place that decides when the sink hears an event: events wait here in order and one
/// thread at a time hands them over with no lock held; a note raised from inside the sink is
/// handed over after the call that raised it.
#[derive(Default)]
pub(super) struct Delivery {
    pub(super) queue: Mutex<Queue>,
    progress: Condvar,
}

#[derive(Default)]
pub(super) struct Queue {
    pub(super) notes: VecDeque<Note>,
    pub(super) enqueued: u64,
    handled: u64,
    pub(super) drainer: Option<ThreadId>,
}

impl Delivery {
    pub(super) fn push(&self, note: Note) -> u64 {
        let mut queue = lock(&self.queue);
        queue.enqueued += 1;
        if let Note::Request(_, Some(owner)) | Note::Failed(_, Some(owner)) = &note {
            owner.queued(queue.enqueued);
        }
        queue.notes.push_back(note);
        queue.enqueued
    }

    /// Returns once everything queued up to `seq` was handled, or at once on the thread handing
    /// it over, which handles the rest after its current call returns. A call that unwinds counts
    /// as handled and releases the queue for another drainer.
    pub(super) fn flush_to(&self, seq: u64, mut dispatch: impl FnMut(Note)) {
        let me = std::thread::current().id();
        let mut queue = lock(&self.queue);
        loop {
            if queue.handled >= seq || queue.drainer == Some(me) {
                return;
            }
            if queue.drainer.is_none() {
                break;
            }
            queue = self.progress.wait(queue).unwrap_or_else(|e| e.into_inner());
        }
        queue.drainer = Some(me);
        while let Some(note) = queue.notes.pop_front() {
            drop(queue);
            let dispatching = Dispatching(self);
            dispatch(note);
            // On success the existing queue lock acquisition accounts for this note.
            std::mem::forget(dispatching);
            queue = lock(&self.queue);
            queue.handled += 1;
            self.progress.notify_all();
        }
        queue.drainer = None;
        self.progress.notify_all();
    }
}

struct Dispatching<'a>(&'a Delivery);

impl Drop for Dispatching<'_> {
    fn drop(&mut self) {
        let mut queue = lock(&self.0.queue);
        queue.handled += 1;
        queue.drainer = None;
        self.0.progress.notify_all();
    }
}
