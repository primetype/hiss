//! The global allocator behind the heap tests (`mldsa_heap`, `mlkem_heap`,
//! `shared_kem_heap`, `symmetric_state_heap`).
//!
//! It counts the allocations and frees made on the current thread, counts
//! those of one *target* block size apart, and, while a watch is set, looks
//! inside every freed block of the target size for given byte patterns: a
//! secret still found there was released without being wiped.
//!
//! Each heap test includes it by path, so that its binary compiles nothing
//! else from `tests/common`, and installs it:
//!
//! ```ignore
//! #[path = "common/heap_probe.rs"]
//! mod heap_probe;
//!
//! #[global_allocator]
//! static GLOBAL: heap_probe::Probe = heap_probe::Probe;
//! ```
//!
//! Only blocks of the target size are read. A freed block may hold bytes
//! that were never written (a `Vec`'s spare capacity, the tail of a buffer
//! the default `realloc` copied out of), and reading those as `u8` is
//! undefined behaviour. A test therefore sets the target to the size of the
//! blocks it means to inspect, ones its code writes in full (a key's secret
//! block, a hash-length buffer), and checks with [`Window::target_frees`]
//! that those blocks, and no others of that size, were freed while it
//! watched.
//!
//! The allocator records only into thread-local `Cell`s with `const`
//! initialisers, so it never allocates itself; `try_with` makes each record a
//! no-op while the thread's locals are being torn down.

#![allow(dead_code)] // each heap test uses a different subset

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::thread::LocalKey;

/// The longest pattern [`watch`] accepts.
pub const MAX_PATTERN: usize = 64;
/// The most patterns [`watch`] accepts.
pub const MAX_PATTERNS: usize = 2;

/// What a watch looks for, held by value so the allocator can read it
/// without allocating.
#[derive(Clone, Copy)]
struct Watch {
    patterns: [[u8; MAX_PATTERN]; MAX_PATTERNS],
    lens: [usize; MAX_PATTERNS],
    count: usize,
}

impl Watch {
    fn found_in(&self, block: &[u8]) -> bool {
        (0..self.count).any(|i| {
            let p = &self.patterns[i][..self.lens[i]];
            block.windows(p.len()).any(|w| w == p)
        })
    }
}

thread_local! {
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
    static FREES: Cell<usize> = const { Cell::new(0) };
    /// The largest allocation seen since it was last reset.
    static LARGEST: Cell<usize> = const { Cell::new(0) };
    /// The block size counted by `TARGET_ALLOCS` and `TARGET_FREES`, and the
    /// only size a watch reads; `usize::MAX` for none.
    static TARGET: Cell<usize> = const { Cell::new(usize::MAX) };
    static TARGET_ALLOCS: Cell<usize> = const { Cell::new(0) };
    static TARGET_FREES: Cell<usize> = const { Cell::new(0) };
    /// While set, a freed block of the target size holding a pattern is
    /// counted.
    static WATCH: Cell<Option<Watch>> = const { Cell::new(None) };
    static FREED_WITH_PATTERN: Cell<usize> = const { Cell::new(0) };
}

fn bump(c: &'static LocalKey<Cell<usize>>) {
    let _ = c.try_with(|c| c.set(c.get() + 1));
}

fn get(c: &'static LocalKey<Cell<usize>>) -> usize {
    c.with(Cell::get)
}

/// The counting, inspecting allocator; every request goes to [`System`].
pub struct Probe;

// SAFETY: every allocation and free is passed to `System` unchanged, with
// the caller's pointer and layout, so `Probe` upholds `GlobalAlloc`'s
// contract exactly as `System` does. Beside that it only updates
// thread-local `Cell`s, which allocates nothing and cannot unwind, and
// reads a block that is still allocated before freeing it.
unsafe impl GlobalAlloc for Probe {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        bump(&ALLOCS);
        let _ = LARGEST.try_with(|c| c.set(c.get().max(layout.size())));
        if TARGET.try_with(Cell::get) == Ok(layout.size()) {
            bump(&TARGET_ALLOCS);
        }
        // SAFETY: our caller upholds `alloc`'s contract for `layout`, which
        // is passed on unchanged.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        bump(&FREES);
        let target = TARGET.try_with(Cell::get) == Ok(layout.size());
        if target {
            bump(&TARGET_FREES);
            if let Ok(Some(watch)) = WATCH.try_with(Cell::get) {
                // SAFETY: by `dealloc`'s contract `ptr` is a block this
                // allocator returned for `layout` and has not yet freed, so
                // its `layout.size()` bytes are allocated and nothing else
                // uses them now. Only target-size blocks are read, and a
                // test sets as target the size of blocks its code writes in
                // full (see the module docs), so every byte read here is
                // initialised.
                let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
                if watch.found_in(block) {
                    bump(&FREED_WITH_PATTERN);
                }
            }
        }
        // SAFETY: our caller upholds `dealloc`'s contract for `ptr` and
        // `layout`, which are passed on unchanged; `System` made the block.
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// Count blocks of `size` bytes apart, and let a watch read them.
pub fn set_target(size: usize) {
    TARGET.with(|t| t.set(size));
}

/// Stop counting a target size; a watch then reads nothing.
pub fn clear_target() {
    TARGET.with(|t| t.set(usize::MAX));
}

/// From now on, count every freed block of the target size that holds one
/// of `patterns`, and reset that count.
///
/// # Panics
///
/// If no target is set, or `patterns` exceeds [`MAX_PATTERNS`] or one of
/// them [`MAX_PATTERN`] bytes, or is empty.
pub fn watch(patterns: &[&[u8]]) {
    assert_ne!(get(&TARGET), usize::MAX, "a watch reads only target blocks");
    assert!(patterns.len() <= MAX_PATTERNS, "too many patterns");
    let mut w = Watch {
        patterns: [[0; MAX_PATTERN]; MAX_PATTERNS],
        lens: [0; MAX_PATTERNS],
        count: patterns.len(),
    };
    for (i, p) in patterns.iter().enumerate() {
        assert!(
            !p.is_empty() && p.len() <= MAX_PATTERN,
            "pattern length {}",
            p.len()
        );
        w.patterns[i][..p.len()].copy_from_slice(p);
        w.lens[i] = p.len();
    }
    FREED_WITH_PATTERN.with(|c| c.set(0));
    WATCH.with(|c| c.set(Some(w)));
}

/// Stop looking inside freed blocks; the count stays readable.
pub fn unwatch() {
    WATCH.with(|c| c.set(None));
}

/// Freed target-size blocks seen holding a pattern since [`watch`] or the
/// last [`reset_freed_with_pattern`].
pub fn freed_with_pattern() -> usize {
    get(&FREED_WITH_PATTERN)
}

/// Set the count [`freed_with_pattern`] returns back to zero.
pub fn reset_freed_with_pattern() {
    FREED_WITH_PATTERN.with(|c| c.set(0));
}

/// The positive control: allocate a target-size block, fully written, that
/// holds `pattern` unwiped at its start, and free it. Under a watch for
/// `pattern`, [`freed_with_pattern`] goes up by exactly one.
///
/// # Panics
///
/// If no target is set, or `pattern` does not fit in a target block.
pub fn free_unwiped_copy(pattern: &[u8]) {
    let size = get(&TARGET);
    assert_ne!(size, usize::MAX, "the control is a target-size block");
    let mut block = vec![0u8; size];
    block[..pattern.len()].copy_from_slice(pattern);
    drop(std::hint::black_box(block));
}

/// What happened on this thread while a closure ran.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Window {
    pub allocs: usize,
    pub frees: usize,
    pub largest: usize,
    pub target_allocs: usize,
    pub target_frees: usize,
}

/// Run `f` and report what it allocated and freed on this thread.
pub fn during<T>(f: impl FnOnce() -> T) -> (Window, T) {
    let before = (
        get(&ALLOCS),
        get(&FREES),
        get(&TARGET_ALLOCS),
        get(&TARGET_FREES),
    );
    LARGEST.with(|c| c.set(0));
    let out = f();
    let w = Window {
        allocs: get(&ALLOCS) - before.0,
        frees: get(&FREES) - before.1,
        largest: get(&LARGEST),
        target_allocs: get(&TARGET_ALLOCS) - before.2,
        target_frees: get(&TARGET_FREES) - before.3,
    };
    (w, out)
}
