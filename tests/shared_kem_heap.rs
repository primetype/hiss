//! Heap behaviour of `SharedKem` over the real ML-KEM keys, observed through
//! the global allocator of `tests/common/heap_probe.rs` (as
//! `tests/mlkem_heap.rs` is), which counts allocations and frees and
//! inspects freed blocks of the size of a private key's secret block.
//!
//! * `SharedKemStatic::new` makes one allocation, too small to hold key
//!   material (the key's secret stays in its own block; the move copies
//!   pointers), and `handle()` makes none.
//! * A pqIK responder over a handle allocates no secret-key block: the
//!   handshake holds the one shared copy, not a copy of its own. With a
//!   `duplicate` instead, it allocates exactly one (the positive control).
//! * The two lifetime statements on the real key, inside a real handshake:
//!   dropping the owner while a staged responder is parked frees no
//!   secret-key block; completing that handshake frees it exactly once; and
//!   no freed block holds either half of the seed, so the one copy was wiped
//!   before its memory was released.
//!
//! Its own test binary, with a single `#[test]`, so nothing else allocates
//! on the measured thread while a window is open.

#[path = "common/heap_probe.rs"]
mod heap_probe;

use heap_probe::{Window, during};
use hiss::provider::{EphemeralOnly, SharedKem, SharedKemStatic};
use rand::SeedableRng;
use rand::rngs::StdRng;

#[global_allocator]
static GLOBAL: heap_probe::Probe = heap_probe::Probe;

fn prov(seed: u64) -> EphemeralOnly<StdRng> {
    EphemeralOnly::new(StdRng::seed_from_u64(seed))
}

const PRO: &[u8] = b"hiss shared kem heap";

macro_rules! check_set {
    ($m:ident, $curve:ident, $private:ident, $dk_len:literal) => {
        mod $m {
            use super::*;
            use hiss::curve::mlkem::$private;
            use hiss::noise::{Blake2b, ChaChaPoly, $curve};
            use hiss::provider::ProviderExt;

            hiss::noise! {
                pub PqIK as "pqIK"<$curve, ChaChaPoly, Blake2b> {
                    <- s
                    ...
                    -> skem, e, s
                    <- ekem, skem
                }
            }

            /// The size of a private key's secret block: the 64-byte seed and
            /// the expanded decapsulation key (FIPS 203: 768k + 96 bytes).
            const BLOCK: usize = 64 + $dk_len;

            pub(super) fn check() {
                heap_probe::set_target(BLOCK);
                let server_key = prov(1).generate::<$curve>().unwrap();
                let r_pub = server_key.public_key().clone();
                let seed = *server_key.to_seed();
                let d: [u8; 32] = seed[..32].try_into().unwrap();
                let z: [u8; 32] = seed[32..].try_into().unwrap();
                let control = $private::from_seed(&seed).unwrap();

                // The owner: one allocation, of counters and two pointers.
                let (w, server) = during(|| SharedKemStatic::new(server_key));
                assert_eq!(w.allocs, 1, "the owner is one allocation");
                assert!(w.largest < 64, "too small to hold key material: {w:?}");
                assert_eq!(w.target_allocs, 0);
                let (w, h) = during(|| server.handle());
                assert_eq!(w, Window::default(), "a handle allocates nothing");
                let (w, ()) = during(|| drop(h));
                assert_eq!(w, Window::default(), "nor does dropping one");

                // A pqIK responder over a handle holds no copy of the static.
                let message_1 = |seed: u64| {
                    let i_key = prov(seed).generate::<$curve>().unwrap();
                    PqIK::initiator(prov(seed + 1), PRO, r_pub.clone())
                        .write_message_1(i_key)
                        .unwrap()
                };
                let (m1, ini) = message_1(10);
                let (w, (m2, _pending)) = during(|| {
                    PqIK::responder(SharedKem::new(prov(12)), PRO, server.handle())
                        .unwrap()
                        .read_message_1(&m1)
                        .unwrap()
                        .write_message_2()
                        .unwrap()
                });
                assert_eq!(w.target_allocs, 0, "no secret-key block allocated: {w:?}");
                assert_eq!(w.target_frees, 0, "and none freed: the owner holds it");
                ini.read_message_2(&m2).unwrap();
                // Positive control: a duplicate per handshake is one block.
                let (m1, _) = message_1(13);
                let (w, _) = during(|| {
                    PqIK::responder(prov(15), PRO, control.duplicate())
                        .unwrap()
                        .read_message_1(&m1)
                        .unwrap()
                        .write_message_2()
                        .unwrap()
                });
                assert_eq!(w.target_allocs, 1, "the duplicate's block: {w:?}");
                assert_eq!(w.target_frees, 1, "freed when its handshake completes");
                drop(control);

                // Retirement, on the real key: a parked staged responder keeps
                // it, and completing that handshake wipes and frees it once.
                let (m1, ini) = message_1(16);
                let (_, mid) = PqIK::responder(SharedKem::new(prov(18)), PRO, server.handle())
                    .unwrap()
                    .read_message_1_intro(&m1)
                    .unwrap();
                heap_probe::watch(&[&d, &z]);
                // Positive control: an unwiped copy of z is seen when it is freed.
                heap_probe::free_unwiped_copy(&z);
                assert_eq!(
                    heap_probe::freed_with_pattern(),
                    1,
                    "the probe sees a freed z"
                );
                heap_probe::reset_freed_with_pattern();
                let (w, ()) = during(|| drop(server));
                assert_eq!(w.frees, 0, "retired, still held: nothing freed: {w:?}");
                let (w, rs2) = during(|| mid.complete().unwrap());
                assert_eq!(w.target_frees, 0, "complete does not finish it: {w:?}");
                let (w, (m2, _pending)) = during(|| rs2.write_message_2().unwrap());
                assert_eq!(w.target_frees, 1, "message 2 completes it: {w:?}");
                heap_probe::unwatch();
                assert_eq!(
                    heap_probe::freed_with_pattern(),
                    0,
                    "a freed block still held d or z"
                );
                ini.read_message_2(&m2).unwrap();
                heap_probe::clear_target();
            }
        }
    };
}

check_set!(mlkem768, MlKem768, MlKem768PrivateKey, 2400);
check_set!(mlkem1024, MlKem1024, MlKem1024PrivateKey, 3168);

#[test]
fn heap_behaviour() {
    mlkem768::check();
    mlkem1024::check();
}
