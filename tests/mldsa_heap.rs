//! Heap behaviour of the ML-DSA primitive layer and of `MlDsaSigner`,
//! observed through a global allocator that counts allocations and inspects
//! every block before it is freed.
//!
//! * Building a private key allocates exactly its two boxes (the seed with
//!   the expanded signing key, and the public key); its pairwise consistency
//!   test allocates one more, the signature it makes and discards. Copying
//!   out a public key allocates one; a duplicate allocates its own two.
//! * Signing allocates exactly the signature's box; verifying allocates
//!   nothing. (A signer's first draw is not counted: the lock it takes may
//!   allocate on first use, depending on the platform's `Mutex`.)
//! * When a private key is dropped, no freed block still holds its seed ξ
//!   or the secret `K` that the expanded signing key carries (FIPS 204
//!   Algorithm 24) — so the seed and the expanded key were wiped before
//!   their memory was released. The same holds for a duplicate, which
//!   outlives its source and is dropped after it.
//!
//! Its own test binary, with a single `#[test]`, so nothing else allocates
//! on the measured thread while a window is open.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use hiss::curve::mldsa::{MlDsa65, MlDsa65PrivateKey, MlDsa87, MlDsa87PrivateKey};
use hiss::provider::{CryptoKeyProvider, MlDsaSigner, SigningProvider};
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

// SAFETY: every allocation and free is passed to `System` unchanged; the
// probe only counts, and reads a block before it is freed.
unsafe impl GlobalAlloc for Probe {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = ALLOCS.try_with(|c| c.set(c.get() + 1));
        // SAFETY: our caller upholds `alloc`'s contract for `layout`, which
        // is passed on unchanged.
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
        // SAFETY: our caller upholds `dealloc`'s contract for `ptr` and
        // `layout`, which are passed on unchanged.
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

hiss::mldsa_context! {
    /// The test's signing domain.
    struct Release = b"example.org/release/v1";
}

macro_rules! check_set {
    ($marker:ident, $private:ident, $keypair:ident) => {{
        let mut signer = MlDsaSigner::new(StdRng::seed_from_u64(7));
        // Not counted: the signer's first draw, since the lock it takes may
        // allocate on first use, depending on the platform's `Mutex`.
        drop(CryptoKeyProvider::<$marker<Release>>::generate_static_key(&mut signer).unwrap());
        let (n, key) = allocations_during(|| {
            CryptoKeyProvider::<$marker<Release>>::generate_static_key(&mut signer).unwrap()
        });
        assert_eq!(
            n, 3,
            "a key holds two boxes; its pairwise test's signature is one more"
        );
        let (n, imported) = allocations_during(|| $private::from_seed(key.to_seed()).unwrap());
        assert_eq!(n, 3, "from_seed: the same three");
        let (n, pk) = allocations_during(|| {
            CryptoKeyProvider::<$marker<Release>>::public_key(&signer, &key).unwrap()
        });
        assert_eq!(n, 1, "a public key is one box");

        let (n, signature) = allocations_during(|| {
            SigningProvider::<$marker<Release>>::sign(&signer, &key, b"manifest").unwrap()
        });
        assert_eq!(n, 1, "signing allocates the signature's box only");
        let (n, ok) = allocations_during(|| pk.verify(&signature, b"manifest"));
        assert!(ok);
        assert_eq!(n, 0, "verifying allocates nothing");

        // ξ is the seed; K is bytes 32..64 of the expanded signing key
        // (FIPS 204 `skEncode`, Algorithm 24), and secret: read here from
        // `cryptoxide`'s own expansion of ξ, held on this stack. With the
        // wipe in place no freed block may still hold either.
        let xi = *key.to_seed();
        let k: [u8; 32] = cryptoxide::mldsa::$keypair(&xi).1.bytes()[32..64]
            .try_into()
            .unwrap();
        let (n, dup) = allocations_during(|| imported.duplicate());
        assert_eq!(n, 2, "a duplicate holds two boxes of its own");
        drop(key);
        WATCH.with(|w| w.set(Some([xi, k])));
        // Positive controls: an unwiped copy of either is seen when freed.
        for pattern in [xi, k] {
            FREED_WITH_PATTERN.with(|c| c.set(0));
            CONTROL.with(|c| c.replace(Some(pattern.to_vec())));
            drop(CONTROL.with(|c| c.take()));
            assert_eq!(
                FREED_WITH_PATTERN.with(Cell::get),
                1,
                "the probe sees a freed pattern"
            );
        }
        FREED_WITH_PATTERN.with(|c| c.set(0));
        drop(imported);
        // The duplicate outlives its source and still signs.
        let again = SigningProvider::<$marker<Release>>::sign(&signer, &dup, b"manifest").unwrap();
        assert!(dup.public_key().verify(&again, b"manifest"));
        drop(dup);
        WATCH.with(|w| w.set(None));
        assert_eq!(
            FREED_WITH_PATTERN.with(Cell::get),
            0,
            "a freed block still held ξ or K"
        );
    }};
}

#[test]
fn heap_behaviour() {
    check_set!(MlDsa87, MlDsa87PrivateKey, keypair87);
    check_set!(MlDsa65, MlDsa65PrivateKey, keypair65);
}
