//! Heap behaviour of the ML-KEM primitive layer, observed through the
//! global allocator of `tests/common/heap_probe.rs`, which counts
//! allocations and inspects freed blocks of the size of a private key's
//! secret block.
//!
//! * Encapsulation and decapsulation allocate nothing. (`cryptoxide` older
//!   than 0.6.7 allocated SHA-3's constant padding block, so this did not
//!   hold there; `Cargo.toml` no longer admits those releases.)
//! * Building a private key allocates exactly its two boxes (the expanded
//!   decapsulation key and the public key); copying out a public key
//!   allocates one.
//! * When a private key is dropped, its secret block (the stored seed and the
//!   expanded decapsulation key, the one block of the two that holds key
//!   material) is freed no longer holding either half of the seed: not `d`,
//!   which only the stored seed holds, and not `z`, which the expanded
//!   decapsulation key also embeds verbatim (FIPS 203 Algorithm 16) — so
//!   seed and expanded key were wiped before their memory was released. The
//!   same holds for a duplicate, which allocates its own two boxes, outlives
//!   its source, and is dropped after it.
//!
//! Its own test binary, with a single `#[test]`, so nothing else allocates
//! on the measured thread while a window is open.

#[path = "common/heap_probe.rs"]
mod heap_probe;

use hiss::curve::mlkem::{MlKem768, MlKem768PrivateKey, MlKem1024, MlKem1024PrivateKey};
use hiss::provider::{CryptoKeyProvider, EphemeralOnly, KemProvider};
use rand::SeedableRng;
use rand::rngs::StdRng;

#[global_allocator]
static GLOBAL: heap_probe::Probe = heap_probe::Probe;

fn allocations_during<T>(f: impl FnOnce() -> T) -> (usize, T) {
    let (w, out) = heap_probe::during(f);
    (w.allocs, out)
}

macro_rules! check_set {
    ($marker:ident, $private:ident, $dk_len:literal) => {{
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
        // The private key's secret block: the 64-byte seed and the expanded
        // decapsulation key (FIPS 203: 768k + 96 bytes), written in full.
        heap_probe::set_target(64 + $dk_len);
        heap_probe::watch(&[&d, &z]);
        // Positive control: an unwiped copy of z is seen when it is freed.
        heap_probe::free_unwiped_copy(&z);
        assert_eq!(
            heap_probe::freed_with_pattern(),
            1,
            "the probe sees a freed z"
        );
        heap_probe::reset_freed_with_pattern();
        let (w, ()) = heap_probe::during(|| {
            drop(imported);
            // The duplicate outlives its source and still decapsulates.
            let again = KemProvider::<$marker>::decapsulate(&p, &dup, &ct).unwrap();
            assert_eq!(again.as_bytes(), k.as_bytes());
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
            "a freed block still held d or z"
        );
    }};
}

#[test]
fn heap_behaviour() {
    check_set!(MlKem768, MlKem768PrivateKey, 2400);
    check_set!(MlKem1024, MlKem1024PrivateKey, 3168);
}
