#![allow(unsafe_code, reason = "the test allocator delegates to System")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct Counting;

thread_local! {
    static COUNT: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
}

// SAFETY: allocation and deallocation use the system allocator with the caller's layout.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = COUNT.try_with(|count| {
            if let Some((minimum, seen)) = count.get()
                && layout.size() >= minimum
            {
                count.set(Some((minimum, seen + 1)));
            }
        });
        // SAFETY: the caller provides a valid layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: ptr and layout came from this allocator's delegation to System.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

pub(super) fn count_at_least<R>(minimum: usize, measure: impl FnOnce() -> R) -> (R, usize) {
    struct Disarm;

    impl Drop for Disarm {
        fn drop(&mut self) {
            COUNT.with(|count| count.set(None));
        }
    }

    let disarm = Disarm;
    COUNT.with(|count| count.set(Some((minimum, 0))));
    let result = measure();
    let (_, seen) = COUNT.with(|count| count.get().unwrap());
    drop(disarm);
    (result, seen)
}
