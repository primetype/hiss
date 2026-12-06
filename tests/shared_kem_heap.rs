//! Heap behaviour of `SharedKem` over the real ML-KEM keys, observed through
//! a global allocator that counts allocations and frees and inspects every
//! block before it is freed (as `tests/mlkem_heap.rs` does).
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
//! on the measured thread while a window is open. The allocator records only
//! into fixed `Cell`s, so it never allocates itself.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use hiss::provider::{EphemeralOnly, SharedKem, SharedKemStatic};
use rand::SeedableRng;
use rand::rngs::StdRng;

thread_local! {
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
    static FREES: Cell<usize> = const { Cell::new(0) };
    /// The largest allocation seen since it was last reset.
    static LARGEST: Cell<usize> = const { Cell::new(0) };
    /// The block size counted by `TARGET_ALLOCS` and `TARGET_FREES`.
    static TARGET: Cell<usize> = const { Cell::new(usize::MAX) };
    static TARGET_ALLOCS: Cell<usize> = const { Cell::new(0) };
    static TARGET_FREES: Cell<usize> = const { Cell::new(0) };
    /// While set, a freed block containing either pattern is counted.
    static WATCH: Cell<Option<[[u8; 32]; 2]>> = const { Cell::new(None) };
    static FREED_WITH_PATTERN: Cell<usize> = const { Cell::new(0) };
    /// Holds the positive control's unwiped copy, so that the allocation
    /// it lives in is a real one.
    static CONTROL: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

fn bump(c: &'static std::thread::LocalKey<Cell<usize>>) {
    let _ = c.try_with(|c| c.set(c.get() + 1));
}

struct Probe;

unsafe impl GlobalAlloc for Probe {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        bump(&ALLOCS);
        let _ = LARGEST.try_with(|c| c.set(c.get().max(layout.size())));
        if TARGET.try_with(Cell::get) == Ok(layout.size()) {
            bump(&TARGET_ALLOCS);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        bump(&FREES);
        if TARGET.try_with(Cell::get) == Ok(layout.size()) {
            bump(&TARGET_FREES);
        }
        if let Ok(Some(patterns)) = WATCH.try_with(Cell::get) {
            // SAFETY: the block is still allocated and `layout.size()` bytes long.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if block.windows(32).any(|w| patterns.iter().any(|p| w == p)) {
                bump(&FREED_WITH_PATTERN);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Probe = Probe;

fn get(c: &'static std::thread::LocalKey<Cell<usize>>) -> usize {
    c.with(Cell::get)
}

/// What happened on this thread while `f` ran.
#[derive(Debug, Default, PartialEq, Eq)]
struct Window {
    allocs: usize,
    frees: usize,
    largest: usize,
    target_allocs: usize,
    target_frees: usize,
}

fn during<T>(f: impl FnOnce() -> T) -> (Window, T) {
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
                TARGET.with(|t| t.set(BLOCK));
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
                let (w, ()) = during(|| drop(server));
                assert_eq!(w.frees, 0, "retired, still held: nothing freed: {w:?}");
                let (w, rs2) = during(|| mid.complete().unwrap());
                assert_eq!(w.target_frees, 0, "complete does not finish it: {w:?}");
                let (w, (m2, _pending)) = during(|| rs2.write_message_2().unwrap());
                assert_eq!(w.target_frees, 1, "message 2 completes it: {w:?}");
                WATCH.with(|w| w.set(None));
                assert_eq!(
                    FREED_WITH_PATTERN.with(Cell::get),
                    0,
                    "a freed block still held d or z"
                );
                ini.read_message_2(&m2).unwrap();
                TARGET.with(|t| t.set(usize::MAX));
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
