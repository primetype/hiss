//! Heap behaviour of the ML-DSA primitive layer and of `MlDsaSigner`,
//! observed through the global allocator of `tests/common/heap_probe.rs`
//! (as `tests/mlkem_heap.rs` is), which counts allocations and inspects
//! freed blocks of the size of a private key's secret block.
//!
//! * Building a private key allocates exactly its two boxes (the seed with
//!   the expanded signing key, and the public key); its pairwise consistency
//!   test allocates one more, the signature it makes and discards. Copying
//!   out a public key allocates one; a duplicate allocates its own two.
//! * Signing allocates exactly the signature's box; verifying allocates
//!   nothing. (A signer's first draw is not counted: the lock it takes may
//!   allocate on first use, depending on the platform's `Mutex`.)
//! * When a private key is dropped, its secret block (the seed and the
//!   expanded signing key, the one block of the two that holds key material)
//!   is freed no longer holding its seed ξ or the secret `K` that the
//!   expanded signing key carries (FIPS 204 Algorithm 24) — so the seed and
//!   the expanded key were wiped before their memory was released. The same
//!   holds for a duplicate, which outlives its source and is dropped after
//!   it.
//!
//! Its own test binary, with a single `#[test]`, so nothing else allocates
//! on the measured thread while a window is open.

#[path = "common/heap_probe.rs"]
mod heap_probe;

use hiss::curve::mldsa::{MlDsa65, MlDsa65PrivateKey, MlDsa87, MlDsa87PrivateKey};
use hiss::provider::{CryptoKeyProvider, MlDsaSigner, SigningProvider};
use rand::SeedableRng;
use rand::rngs::StdRng;

#[global_allocator]
static GLOBAL: heap_probe::Probe = heap_probe::Probe;

fn allocations_during<T>(f: impl FnOnce() -> T) -> (usize, T) {
    let (w, out) = heap_probe::during(f);
    (w.allocs, out)
}

hiss::mldsa_context! {
    /// The test's signing domain.
    struct Release = b"example.org/release/v1";
}

macro_rules! check_set {
    ($marker:ident, $private:ident, $keypair:ident, $sk_len:literal) => {{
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
        // The private key's secret block: the 32-byte seed ξ and the expanded
        // signing key (FIPS 204 `skEncode`), written in full.
        heap_probe::set_target($private::SEED_SIZE + $sk_len);
        heap_probe::watch(&[&xi, &k]);
        // Positive controls: an unwiped copy of either, in a block of the
        // secret block's size, is seen when it is freed.
        for pattern in [xi, k] {
            heap_probe::reset_freed_with_pattern();
            heap_probe::free_unwiped_copy(&pattern);
            assert_eq!(
                heap_probe::freed_with_pattern(),
                1,
                "the probe sees a freed pattern"
            );
        }
        heap_probe::reset_freed_with_pattern();
        let (w, ()) = heap_probe::during(|| {
            drop(imported);
            // The duplicate outlives its source and still signs.
            let again =
                SigningProvider::<$marker<Release>>::sign(&signer, &dup, b"manifest").unwrap();
            assert!(dup.public_key().verify(&again, b"manifest"));
            drop(dup);
        });
        heap_probe::unwatch();
        heap_probe::clear_target();
        assert_eq!(
            w.target_frees, 2,
            "the two secret blocks were read, and no other: {w:?}"
        );
        assert_eq!(
            heap_probe::freed_with_pattern(),
            0,
            "a freed block still held ξ or K"
        );
    }};
}

#[test]
fn heap_behaviour() {
    // FIPS 204 Table 2: sk is 4896 bytes for ML-DSA-87, 4032 for ML-DSA-65.
    check_set!(MlDsa87, MlDsa87PrivateKey, keypair87, 4896);
    check_set!(MlDsa65, MlDsa65PrivateKey, keypair65, 4032);
}
