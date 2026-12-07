//! Heap behaviour of `SymmetricState`, observed through the global allocator
//! of `tests/common/heap_probe.rs` (as `tests/mlkem_heap.rs` is), which
//! inspects freed blocks of the hash's length: when the state drops, its
//! chaining key and handshake hash, which live in heap buffers of that
//! length, are wiped before those buffers are released.
//!
//! A protocol name no longer than the hash makes both start as that name,
//! zero-padded, so the test knows the bytes to look for; removing either
//! wipe from `SymmetricState`'s `Drop` leaves them in a freed block.
//!
//! Its own test binary, with a single `#[test]`, so nothing else allocates
//! on the measured thread while the window is open.

#[path = "common/heap_probe.rs"]
mod heap_probe;

use hiss::noise::{Blake2b, ChaChaPoly, Hash, SymmetricState};

/// 33 bytes: within `Blake2b`'s 64-byte hash, so it is used as-is.
const NAME: &[u8] = b"Noise_XX_25519_ChaChaPoly_BLAKE2b";

#[global_allocator]
static GLOBAL: heap_probe::Probe = heap_probe::Probe;

#[test]
fn chaining_key_and_handshake_hash_wiped_before_free() {
    let name = core::str::from_utf8(NAME).unwrap();
    let state = SymmetricState::<ChaChaPoly, Blake2b>::initialize(name);
    assert_eq!(&state.handshake_hash()[..NAME.len()], NAME);
    heap_probe::set_target(Blake2b::HASH_LEN);
    heap_probe::watch(&[NAME]);

    // Positive control: an unwiped copy is seen when it is freed.
    heap_probe::free_unwiped_copy(NAME);
    assert_eq!(
        heap_probe::freed_with_pattern(),
        1,
        "the probe sees a freed copy"
    );
    heap_probe::reset_freed_with_pattern();

    let (w, ()) = heap_probe::during(|| drop(state));
    heap_probe::unwatch();
    heap_probe::clear_target();
    assert_eq!(
        w.target_frees, 2,
        "the two buffers were read, and no other: {w:?}"
    );
    assert_eq!(
        heap_probe::freed_with_pattern(),
        0,
        "a freed block still held the chaining key or the handshake hash"
    );
}
