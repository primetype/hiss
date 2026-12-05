//! Heap behaviour of the ML-KEM primitive layer, observed through a global
//! allocator that counts allocations and inspects every block before it is
//! freed.
//!
//! * Encapsulation and decapsulation allocate nothing. (With `cryptoxide`
//!   older than 0.6.7, which `Cargo.toml` still admits, SHA-3 allocates
//!   its constant padding block and this does not hold; a fresh resolve
//!   picks a release where it does.)
//! * Building a private key allocates exactly its two boxes (the expanded
//!   decapsulation key and the public key); copying out a public key
//!   allocates one.
//! * When a private key is dropped, no freed block still holds either half
//!   of its seed: not `d`, which only the stored seed holds, and not `z`,
//!   which the expanded decapsulation key also embeds verbatim (FIPS 203
//!   Algorithm 16) — so seed and expanded key were wiped before their memory
//!   was released. The same holds for a duplicate, which allocates its own
//!   two boxes, outlives its source, and is dropped after it.
//!
//! Its own test binary, with a single `#[test]`, so nothing else allocates
//! on the measured thread while a window is open.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use hiss::curve::mlkem::{MlKem768, MlKem768PrivateKey, MlKem1024, MlKem1024PrivateKey};
use hiss::provider::{CryptoKeyProvider, EphemeralOnly, KemProvider};
use rand::SeedableRng;
use rand::rngs::StdRng;

thread_local! {
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
    /// While set, a freed block containing either pattern is counted.
    static WATCH: Cell<Option<[[u8; 32]; 2]>> = const { Cell::new(None) };
    static FREED_WITH_PATTERN: Cell<usize> = const { Cell::new(0) };
    /// Holds the positive control's unwiped copy, so that the allocation
    /// it lives in is a real one.
    static CONTROL: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

struct Probe;

unsafe impl GlobalAlloc for Probe {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = ALLOCS.try_with(|c| c.set(c.get() + 1));
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if let Ok(Some(patterns)) = WATCH.try_with(Cell::get) {
            // SAFETY: the block is still allocated and `layout.size()` bytes long.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if block.windows(32).any(|w| patterns.iter().any(|p| w == p)) {
                let _ = FREED_WITH_PATTERN.try_with(|c| c.set(c.get() + 1));
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Probe = Probe;

fn allocations_during<T>(f: impl FnOnce() -> T) -> (usize, T) {
    let before = ALLOCS.with(Cell::get);
    let out = f();
    (ALLOCS.with(Cell::get) - before, out)
}

macro_rules! check_set {
    ($marker:ident, $private:ident) => {{
        let mut p = EphemeralOnly::new(StdRng::seed_from_u64(7));
        let (n, key) = allocations_during(|| {
            CryptoKeyProvider::<$marker>::generate_static_key(&mut p).unwrap()
        });
        assert_eq!(n, 2, "a static key holds two boxes");
        let (n, eph) = allocations_during(|| {
            CryptoKeyProvider::<$marker>::generate_ephemeral_key(&mut p).unwrap()
        });
        assert_eq!(n, 2, "an ephemeral holds two boxes");
        let (n, pk) =
            allocations_during(|| CryptoKeyProvider::<$marker>::public_key(&p, &key).unwrap());
        assert_eq!(n, 1, "a public key is one box");

        let (n, (ct, k)) =
            allocations_during(|| KemProvider::<$marker>::encapsulate(&mut p, &pk).unwrap());
        assert_eq!(n, 0, "encapsulate allocates nothing");
        let (n, back) =
            allocations_during(|| KemProvider::<$marker>::decapsulate(&p, &key, &ct).unwrap());
        assert_eq!(n, 0, "decapsulate allocates nothing");
        assert_eq!(back.as_bytes(), k.as_bytes());
        drop(eph);

        // d is in the seed; z is in the seed and, verbatim, in the expanded
        // key. With the wipe in place no freed block may still hold either.
        let seed = *key.to_seed();
        let d: [u8; 32] = seed[..32].try_into().unwrap();
        let z: [u8; 32] = seed[32..].try_into().unwrap();
        let imported = $private::from_seed(&seed).unwrap();
        let (n, dup) = allocations_during(|| imported.duplicate());
        assert_eq!(n, 2, "a duplicate holds two boxes of its own");
        drop(key);
        WATCH.with(|w| w.set(Some([d, z])));
        // Positive control: an unwiped copy of z is seen when it is freed.
        FREED_WITH_PATTERN.with(|c| c.set(0));
        CONTROL.with(|c| c.replace(Some(z.to_vec())));
        drop(CONTROL.with(|c| c.take()));
        assert_eq!(
            FREED_WITH_PATTERN.with(Cell::get),
            1,
            "the probe sees a freed z"
        );
        FREED_WITH_PATTERN.with(|c| c.set(0));
        drop(imported);
        // The duplicate outlives its source and still decapsulates.
        let again = KemProvider::<$marker>::decapsulate(&p, &dup, &ct).unwrap();
        assert_eq!(again.as_bytes(), k.as_bytes());
        drop(dup);
        WATCH.with(|w| w.set(None));
        assert_eq!(
            FREED_WITH_PATTERN.with(Cell::get),
            0,
            "a freed block still held d or z"
        );
    }};
}

#[test]
fn heap_behaviour() {
    check_set!(MlKem768, MlKem768PrivateKey);
    check_set!(MlKem1024, MlKem1024PrivateKey);
}
