//! Heap behaviour of `SymmetricState`, observed through a global allocator
//! that inspects every block before it is freed (as `tests/mlkem_heap.rs`
//! does): when the state drops, its chaining key and handshake hash, which
//! live in heap buffers, are wiped before those buffers are released.
//!
//! A protocol name no longer than the hash makes both start as that name,
//! zero-padded, so the test knows the bytes to look for; removing either
//! wipe from `SymmetricState`'s `Drop` leaves them in a freed block.
//!
//! Its own test binary, with a single `#[test]`, so nothing else allocates
//! on the measured thread while the window is open.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use hiss::noise::{Blake2b, ChaChaPoly, SymmetricState};

/// 33 bytes: within `Blake2b`'s 64-byte hash, so it is used as-is.
const NAME: &[u8] = b"Noise_XX_25519_ChaChaPoly_BLAKE2b";

thread_local! {
    /// While set, a freed block containing `NAME` is counted.
    static WATCH: Cell<bool> = const { Cell::new(false) };
    static FREED_WITH_NAME: Cell<usize> = const { Cell::new(0) };
}

struct Probe;

unsafe impl GlobalAlloc for Probe {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if let Ok(true) = WATCH.try_with(Cell::get) {
            // SAFETY: the block is still allocated and `layout.size()` bytes long.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if block.windows(NAME.len()).any(|w| w == NAME) {
                let _ = FREED_WITH_NAME.try_with(|c| c.set(c.get() + 1));
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Probe = Probe;

#[test]
fn chaining_key_and_handshake_hash_wiped_before_free() {
    let name = core::str::from_utf8(NAME).unwrap();
    let state = SymmetricState::<ChaChaPoly, Blake2b>::initialize(name);
    assert_eq!(&state.handshake_hash()[..NAME.len()], NAME);
    WATCH.with(|w| w.set(true));

    // Positive control: an unwiped copy is seen when it is freed.
    drop(std::hint::black_box(NAME.to_vec()));
    assert_eq!(
        FREED_WITH_NAME.with(Cell::get),
        1,
        "the probe sees a freed copy"
    );
    FREED_WITH_NAME.with(|c| c.set(0));

    drop(state);
    WATCH.with(|w| w.set(false));
    assert_eq!(
        FREED_WITH_NAME.with(Cell::get),
        0,
        "a freed block still held the chaining key or the handshake hash"
    );
}
