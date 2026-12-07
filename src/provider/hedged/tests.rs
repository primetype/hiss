//! Unit tests for the hedged generator and its wrapper.
//!
//! `generator` holds the generator's own tests. `repeat` holds the tests
//! that repeat a generator's whole state, which only a unit test can set up,
//! because the block counter is process-wide and only the test-only
//! `counting_from` gives a generator a counter of its own.

mod generator;
mod repeat;

use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;

use super::{Hedged, HedgedKem, HedgedSeed};
use crate::provider::EphemeralOnly;

/// Not `Clone`, pinned at compile time without rustdoc: the call below is
/// ambiguous, and fails to compile, for a type that is `Clone`. The
/// `compile_fail` cases in `not_clone.rs` pin the same facts through
/// rustdoc, whose error code a stable toolchain does not check.
mod not_clone {
    use super::*;

    trait AmbiguousIfClone<A> {
        fn some_item() {}
    }
    impl<T: ?Sized> AmbiguousIfClone<()> for T {}
    #[allow(dead_code)]
    struct IsClone;
    impl<T: Clone> AmbiguousIfClone<IsClone> for T {}

    const _: fn() = || {
        let _ = <HedgedSeed as AmbiguousIfClone<_>>::some_item;
        // Over a source that is `Clone` and `Copy`.
        let _ = <Hedged<UnwrapErr<SysRng>> as AmbiguousIfClone<_>>::some_item;
        let _ = <EphemeralOnly<Hedged<UnwrapErr<SysRng>>> as AmbiguousIfClone<_>>::some_item;
        // Over an inner provider that is `Clone`.
        let _ = <HedgedKem<EphemeralOnly<UnwrapErr<SysRng>>> as AmbiguousIfClone<_>>::some_item;
    };
}

/// `HedgedSeed` is `Send` and `Sync`, as its rustdoc says.
const _: () = {
    const fn assert<T: Send + Sync>() {}
    assert::<HedgedSeed>();
};
