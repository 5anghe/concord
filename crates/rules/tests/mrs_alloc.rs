#![allow(
    unsafe_code,
    reason = "measure allocations in the rule-set recognition entry point"
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use concord_rules::mrs::{self, MrsBehavior};
use concord_rules::{Behavior, Format, SetInfo, compile_rule_set};

struct Counting;

thread_local! {
    static ALLOCATED: Cell<usize> = const { Cell::new(0) };
}

// SAFETY: allocation and deallocation are delegated to System with unchanged arguments.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = ALLOCATED.try_with(|total| total.set(total.get() + layout.size()));
        // SAFETY: the caller satisfies GlobalAlloc's contract for this layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the block was allocated through System with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[test]
fn recognizing_mrs_allocates_only_what_decoding_needs() {
    let source: String = (0..128)
        .map(|i| format!("host{i}.example.test\n"))
        .collect();
    let bytes = compile_rule_set(source.as_bytes(), false)
        .unwrap()
        .mrs
        .unwrap();
    ALLOCATED.set(0);
    let decoded = mrs::decode(&bytes, MrsBehavior::Domain).unwrap();
    let decode_bytes = ALLOCATED.get();
    assert_eq!(decoded.count, 128);
    ALLOCATED.set(0);
    let compiled = compile_rule_set(&bytes, false).unwrap();
    let compile_bytes = ALLOCATED.get();
    assert_eq!(
        compiled.info,
        SetInfo {
            behavior: Behavior::Domain,
            format: Format::Mrs
        }
    );
    assert!(compiled.mrs.is_none());
    assert_eq!(compile_bytes, decode_bytes);
}
