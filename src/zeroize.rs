//! Volatile zeroing of secret material.
//!
//! Each byte is written with `ptr::write_volatile` followed by a
//! `core::sync::atomic::compiler_fence(SeqCst)` to prevent the compiler
//! from eliding the zero-fill as a dead store. This is the same
//! technique used by the `zeroize` crate.

use core::mem::ManuallyDrop;
use core::sync::atomic::{Ordering, compiler_fence};

/// Zero the contents of a byte slice using volatile writes.
///
/// The compiler cannot elide this — each byte is written via
/// `ptr::write_volatile`, and a compiler fence ensures the writes
/// are treated as observable side effects.
pub fn zeroize_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, dereferenceable pointer
        // to a single `u8` within the slice.
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Zero a fixed-size array using volatile writes.
///
/// A convenience wrapper that forwards to [`zeroize_bytes`] over the
/// array as a slice; the same volatile-write plus compiler-fence
/// guarantee therefore applies, so the zero-fill cannot be elided as
/// a dead store.
pub fn zeroize_array<const N: usize>(arr: &mut [u8; N]) {
    zeroize_bytes(arr.as_mut_slice());
}

/// Drop the value held in `slot`, then volatile-zero the storage it
/// occupied.
///
/// This is the escape hatch for a secret whose type belongs to another
/// crate: `hiss` cannot reach inside such a value to wipe its fields, and a
/// `Drop` impl that assigns zeros with ordinary stores is precisely the
/// pattern LLVM is entitled to delete once the storage is about to be
/// released — which, under LTO, it does. Hold the value in a
/// [`ManuallyDrop`] field, call this from the owning type's `Drop`, and the
/// foreign destructor still runs (step 1) but every byte the value occupied
/// is afterwards wiped with the same volatile write plus compiler fence
/// [`zeroize_bytes`] uses (step 2), whatever that destructor did or did not
/// do.
///
/// This is how [`AesGcmKey`](crate::noise::AesGcmKey) meets the
/// [`Cipher::Key`](crate::noise::Cipher::Key) scrub-on-drop contract over
/// `cryptoxide`'s `AesGcm256`.
///
/// # Caller obligations
///
/// This function is **safe to call only under a contract it cannot check**,
/// which is why it is crate-private rather than part of `hiss`'s public API:
///
/// * Call it **exactly once** per value, from the owning type's `Drop`. A
///   second call re-runs `T`'s destructor over all-zero bytes — freeing a
///   null pointer, for anything that owns an allocation.
/// * **Never touch `slot` again** afterwards. The value has been dropped and
///   its bytes overwritten; `ManuallyDrop`'s safe `Deref` would hand out a
///   dangling `T`. Calling this from the owner's `Drop` on a
///   `ManuallyDrop` field satisfies this by construction, because the
///   owner's drop glue skips that field and nothing else can reach it.
///
/// `T`'s layout, padding included, is irrelevant: step 2 only ever *writes*
/// bytes — through a raw pointer, forming no reference — to storage the slot
/// owns and whose value has already been dropped, so no byte is ever read
/// and nothing here depends on `T` having initialised all of them.
pub(crate) fn zeroize_storage<T>(slot: &mut ManuallyDrop<T>) {
    // SAFETY: per this function's caller obligations, it is called exactly
    // once, from the owning type's `Drop`, on a field that the owner's drop
    // glue will not touch again — so nothing else drops the value, and
    // nothing reads it after this point.
    unsafe { ManuallyDrop::drop(slot) };

    // `&raw mut` rather than `&mut *slot as *mut _`: no `&mut T` to the
    // just-dropped value is ever materialised.
    let start = (&raw mut *slot).cast::<u8>();
    for i in 0..size_of::<T>() {
        // SAFETY: `start` is derived from a unique borrow of the field, and
        // `ManuallyDrop<T>` is `repr(transparent)`, so `start .. start +
        // size_of::<T>()` is exactly the field's extent: one allocation this
        // call exclusively owns, non-null and trivially aligned for `u8`.
        // The byte is written, never read, so its initialisation state does
        // not matter; and by the obligations above no typed access to the
        // field follows.
        unsafe { start.add(i).write_volatile(0) };
    }
    // Same fence as `zeroize_bytes`: the volatile stores are observable side
    // effects, so the zero-fill cannot be elided as a dead store.
    compiler_fence(Ordering::SeqCst);
}

/// A value whose storage is wiped when it is dropped — the owning half of
/// [`zeroize_storage`]'s contract, packaged so a local can carry it.
///
/// Used for the ML-KEM private key's heap block (seed and expanded
/// decapsulation key), for the coin buffers `hiss` draws, for the
/// pairwise-consistency-test coins and for the buffer a shared secret is
/// copied through. Because the wipe is a `Drop`, it also runs when the scope
/// is left by unwinding.
///
/// Only the storage the `Wiped` itself occupies is wiped: a value moved
/// *into* it by `Wiped::new` leaves its source bytes behind. Build a secret
/// in place (start from a constant and fill it through `DerefMut`), and use
/// [`WipeInPlace`] for a value another crate returns.
///
/// `repr(transparent)`, so a `*mut Wiped<T>` is a `*mut T` (`ManuallyDrop`
/// is itself transparent): the ML-KEM key block is initialised field by
/// field through that cast.
#[repr(transparent)]
pub(crate) struct Wiped<T>(ManuallyDrop<T>);

impl<T> Wiped<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(ManuallyDrop::new(value))
    }
}

impl<T> core::ops::Deref for Wiped<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T> core::ops::DerefMut for Wiped<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T> Drop for Wiped<T> {
    fn drop(&mut self) {
        #[cfg(test)]
        wipe_log::record(size_of::<T>());
        // The one call `zeroize_storage` allows, from the owner's `Drop`, on
        // a field nothing touches afterwards.
        zeroize_storage(&mut self.0);
    }
}

/// Wipes a value **in the place it already occupies** when the guard is
/// dropped, unwinding included.
///
/// For a value another crate's function returns: bind the call's result
/// with `let`, then guard the binding. The bytes wiped are the binding's own,
/// so the wipe does not depend on the value having been moved anywhere —
/// unlike `Wiped::new(f())`, which wipes wherever the moved value ended up.
///
/// The guard writes zeros over the value without dropping it, and the
/// binding is then dropped as usual. That is sound only for a type for which
/// all-zero bytes are a valid value that needs no dropping, so the guard
/// accepts only [`PlainBytes`] types; [`WipeInPlace::new`] also checks the
/// two parts of that contract that can be checked at compile time.
pub(crate) struct WipeInPlace<'a, T: PlainBytes>(&'a mut T);

impl<'a, T: PlainBytes> WipeInPlace<'a, T> {
    pub(crate) fn new(slot: &'a mut T) -> Self {
        const {
            assert!(
                !core::mem::needs_drop::<T>(),
                "WipeInPlace only guards plain byte containers"
            );
            assert!(
                align_of::<T>() == 1,
                "WipeInPlace only guards plain byte containers"
            );
        };
        Self(slot)
    }
}

/// A type that is nothing but bytes.
///
/// # Safety
///
/// Implement only for a type of alignment 1 made of initialised `u8`s and
/// nothing else: no drop glue, no reference or pointer, no niche. Every byte
/// pattern, all zeros included, is then a valid value, and a bitwise copy is
/// an independent value equal to its `Clone`. [`WipeInPlace`] relies on the
/// first property, and the ML-KEM private key's in-place construction on the
/// second. Neither reads a padding byte, should a layout have one: the wipe
/// only writes, and the copy is made field by field.
pub(crate) unsafe trait PlainBytes {}

// SAFETY: a byte array is initialised `u8`s and nothing else.
unsafe impl<const N: usize> PlainBytes for [u8; N] {}

// SAFETY: both fields are plain bytes of alignment 1, so the pair has
// alignment 1 and holds nothing but its fields' bytes.
unsafe impl<A: PlainBytes, B: PlainBytes> PlainBytes for (A, B) {}

impl<T: PlainBytes> core::ops::Deref for WipeInPlace<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.0
    }
}

impl<T: PlainBytes> Drop for WipeInPlace<'_, T> {
    fn drop(&mut self) {
        #[cfg(test)]
        wipe_log::record(size_of::<T>());
        let start = core::ptr::from_mut(&mut *self.0).cast::<u8>();
        for i in 0..size_of::<T>() {
            // SAFETY: `start .. start + size_of::<T>()` is exactly the
            // guarded value, which the guard borrows uniquely. `T` is
            // `PlainBytes`, so the all-zero bytes left behind are a valid value
            // with no drop glue, which the binding may still be dropped as;
            // nothing reads it after the guard.
            unsafe { start.add(i).write_volatile(0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

/// Test-only record of every wipe `Wiped` and `WipeInPlace` perform on the
/// current thread, by size in bytes — so a test can pin *which* buffers an
/// operation wipes, on its return and on its unwind path.
#[cfg(test)]
pub(crate) mod wipe_log {
    use std::cell::RefCell;

    thread_local! {
        static LOG: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn record(size: usize) {
        LOG.with(|l| l.borrow_mut().push(size));
    }

    /// The sizes wiped on this thread since the last call, in order.
    pub(crate) fn take() -> Vec<usize> {
        LOG.with(|l| core::mem::take(&mut *l.borrow_mut()))
    }
}

/// Test-only probe for the wipe-on-drop contract of an inline secret type.
#[cfg(test)]
pub(crate) mod test_probe {
    /// Drop `value` in place and assert that every byte of its storage is
    /// zero afterwards.
    ///
    /// Pins the wipe-on-drop **contract** of a secret type (reading the
    /// storage back keeps even an elidable store alive; what makes the wipe
    /// survive optimisation is `zeroize_array`'s volatile loop). It sees only
    /// the value's own bytes, so it fits a type that holds its secret inline,
    /// not one that holds it behind a pointer.
    ///
    /// # Safety
    ///
    /// `T` must have no padding and no pointer to elsewhere: its bytes are
    /// read before and after the drop. The types it is used on are byte
    /// arrays with nothing else but zero-sized markers: the NIST curves'
    /// `PrivateScalar`, the X25519, X448 and Ed25519 private keys,
    /// `SharedSecret` and `Psk`.
    pub(crate) unsafe fn expect_wiped_on_drop<T>(value: T) {
        use core::mem::MaybeUninit;

        /// # Safety
        ///
        /// `p` must be valid for reads of `n` initialised bytes.
        unsafe fn count_nonzero(p: *mut u8, n: usize) -> usize {
            // SAFETY: the caller guarantees `n` readable initialised bytes
            // from `p`. Volatile so the reads are not folded against the
            // destructor's stores.
            (0..n)
                .filter(|&i| unsafe { p.add(i).read_volatile() } != 0)
                .count()
        }

        let n = size_of::<T>();
        let mut slot = MaybeUninit::new(value);
        // SAFETY: `slot` holds an initialised `T` with no padding (caller).
        let before = unsafe { count_nonzero(slot.as_mut_ptr().cast::<u8>(), n) };
        assert!(before > 0, "the probe must see the live key first");
        // SAFETY: initialised above and dropped exactly once, here.
        unsafe { slot.assume_init_drop() };
        // SAFETY: still our storage; `MaybeUninit` permits any contents.
        let after = unsafe { count_nonzero(slot.as_mut_ptr().cast::<u8>(), n) };
        assert_eq!(after, 0, "the key bytes must be wiped on drop");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroize_clears_bytes() {
        let mut buf = [0xFFu8; 64];
        zeroize_bytes(&mut buf);
        assert!(buf.iter().all(|&b| b == 0));
    }

    #[test]
    fn zeroize_clears_array() {
        let mut arr = [0xABu8; 32];
        zeroize_array(&mut arr);
        assert!(arr.iter().all(|&b| b == 0));
    }

    #[test]
    fn zeroize_empty_slice() {
        let mut buf = [];
        zeroize_bytes(&mut buf); // must not panic
    }

    /// `zeroize_storage` does **both** halves: it runs the inner
    /// destructor and it wipes the storage. Either one alone would look
    /// like success from the other's point of view, so both are asserted.
    #[test]
    fn zeroize_storage_drops_then_wipes() {
        use core::sync::atomic::AtomicUsize;

        static DROPS: AtomicUsize = AtomicUsize::new(0);

        struct Noisy([u8; 16]);
        impl Noisy {
            /// Reading the payload back keeps the field live for the lint
            /// and, more to the point, proves the probe is looking at it.
            fn first(&self) -> u8 {
                self.0[0]
            }
        }
        impl Drop for Noisy {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Ordering::SeqCst);
            }
        }

        let mut slot = ManuallyDrop::new(Noisy([0xCD; 16]));
        assert_eq!(slot.first(), 0xCD, "the payload starts non-zero");
        zeroize_storage(&mut slot);

        assert_eq!(
            DROPS.load(Ordering::SeqCst),
            1,
            "the inner destructor must still run"
        );
        // SAFETY: our own storage, still allocated; `Noisy` is a `[u8; 16]`
        // newtype with no padding, and these are the bytes `zeroize_storage`
        // just wrote.
        let bytes = unsafe {
            core::slice::from_raw_parts((&raw const slot).cast::<u8>(), size_of::<Noisy>())
        };
        assert!(bytes.iter().all(|&b| b == 0), "the storage must be wiped");
    }

    /// `Wiped` wipes its storage when dropped normally...
    #[test]
    fn wiped_wipes_on_drop() {
        use core::mem::MaybeUninit;
        let mut slot = MaybeUninit::new(Wiped::new([0xA5u8; 32]));
        let bytes = |s: &mut MaybeUninit<Wiped<[u8; 32]>>| -> [u8; 32] {
            let p = s.as_mut_ptr().cast::<u8>();
            core::array::from_fn(|i| {
                // SAFETY: `i < 32` and the slot's storage stays ours; a
                // `Wiped<[u8; 32]>` is 32 plain bytes, written by `new` and,
                // after the drop, by its wipe, so each byte is initialised.
                unsafe { p.add(i).read_volatile() }
            })
        };
        assert_eq!(bytes(&mut slot), [0xA5; 32]);
        // SAFETY: initialised above, dropped exactly once.
        unsafe { slot.assume_init_drop() };
        assert_eq!(bytes(&mut slot), [0; 32]);
    }

    /// `WipeInPlace` wipes the guarded binding itself, not a copy of it.
    #[test]
    fn wipe_in_place_wipes_the_binding() {
        wipe_log::take();
        let mut value = [0x5Au8; 48];
        {
            let guard = WipeInPlace::new(&mut value);
            assert_eq!(*guard, [0x5A; 48]);
        }
        assert_eq!(value, [0; 48]);
        assert_eq!(wipe_log::take(), [48]);
    }

    /// ...and does so when the scope holding it unwinds.
    #[test]
    fn wipe_in_place_runs_during_unwinding() {
        let mut value = [0x5Au8; 16];
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = WipeInPlace::new(&mut value);
            panic!("unwind through the guard");
        }));
        assert!(r.is_err());
        assert_eq!(value, [0; 16]);
    }

    /// ...and when the scope holding it unwinds.
    #[test]
    fn wiped_runs_during_unwinding() {
        use core::sync::atomic::AtomicUsize;
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        struct Counted;
        impl Drop for Counted {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Ordering::SeqCst);
            }
        }
        let r = std::panic::catch_unwind(|| {
            let _w = Wiped::new(Counted);
            panic!("unwind through the guard");
        });
        assert!(r.is_err());
        assert_eq!(DROPS.load(Ordering::SeqCst), 1);
    }
}
