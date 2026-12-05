//! PQNoise handshake benchmarks comparing hiss against `clatter`.
//!
//! The post-quantum companion of `benches/comparison.rs`: the same three
//! pattern shapes — one-way, mutual with the responder's static known up
//! front, mutual with both statics exchanged in-band — as PQNoise patterns
//! over ML-KEM. It lives in `hiss-interop` because it links `clatter` (over
//! RustCrypto's `ml-kem`), which hiss's own dependency graph does not; both
//! arms run in one Criterion process, so each group is a real comparison.
//!
//! # What is measured
//!
//! Each benchmark drives one *complete* handshake — both parties, every
//! message, empty payloads — **through to two confirmed transports**, and
//! that last part takes one step the classical bench does not have.
//!
//! In pqIK and pqXX the responder writes the last handshake message before
//! the initiator has proven its static key. hiss therefore completes the
//! responder into a `PendingTransport`, which can send but not receive, and
//! only the initiator's first transport record turns it into a `Transport`
//! (`PendingTransport::confirm`; `docs/pqnoise.md`, § Deferred
//! authentication). The classical bench stops once both parties hold a
//! transport that can send and receive; to stop at the same point, each hiss
//! arm sends one empty transport record from the initiator and the responder
//! `confirm`s on it. The clatter arms do the same work: clatter hands both
//! parties a `TransportState` right after the last message, and its
//! initiator then sends the same empty record, which its responder
//! receives. In both arms the routine is therefore the handshake messages
//! plus one 16-byte record sealed and opened — small beside the ML-KEM
//! operations, and identical on both sides.
//!
//! pqN is one-way: its recipient gets a receive-only transport and nothing
//! is pending, so the pqN group stops after its single message.
//!
//! # Long-lived static keys
//!
//! Each arm reuses one long-lived static key pair per party, as a server
//! would. The pairs, their seeds and clatter's pattern value are created
//! **before** `bench_function`, once per benchmark id, in unmeasured code;
//! every warm-up run, sample and iteration of that id shares them.
//!
//! Neither API can hand the same static to a second handshake for free, and
//! the timed routine pays what each one asks, on every handshake:
//!
//! * clatter's `KeyPair` is `Clone`, and its handshake constructor takes the
//!   pair by value, so the routine clones it.
//! * hiss's ML-KEM private key is not `Clone`, and the generated handshake
//!   consumes its static by value, so the only way back to a usable key is
//!   `from_seed`, which expands the seed and reruns the pairwise consistency
//!   test. **A hiss caller that reuses a static with `EphemeralOnly` pays one
//!   `from_seed` per handshake per party holding a static**, and the routine
//!   includes it: one in pqN (the recipient), two in pqIK and pqXX. Each
//!   import is a key expansion plus an encapsulation and a decapsulation, so
//!   it is a large share of a hiss figure.
//!
//! The unmeasured `iter_batched` setup holds the rest, on both arms alike:
//! hiss's two providers (each seeded from OS entropy, a syscall kept out of
//! the timed routine as in the classical bench), a copy of the responder's
//! public key where the initiator knows it up front (pqIK, and the hiss-only
//! pqN), and clatter's two copies of the pattern value, which its
//! constructor takes by value per party.
//!
//! The measured routine is then, on both arms: the static-key import above,
//! building the two handshake states (protocol name, prologue, pre-message
//! keys), ephemeral key generation, every encapsulation and decapsulation,
//! the symmetric ratchet, `Split`, and the confirming record.
//!
//! hiss's own release-gate bench (`benches/noise.rs` at the repository
//! root) times the same three patterns without the import and without the
//! confirming record, so its hiss figures are not comparable with these.
//!
//! # Randomness
//!
//! Both arms draw from `rand`'s `StdRng` seeded from OS entropy, and neither
//! makes an OS-entropy call inside the timed routine. hiss's `EphemeralOnly`
//! owns one per party, seeded in setup exactly as in the classical bench.
//! clatter builds its RNG with `Default` inside the handshake constructor,
//! so its arms use [`ThreadStdRng`]: a unit handle onto one thread-local
//! `StdRng`, seeded once before the first benchmark. So the snow caveat of
//! the classical bench (an `OsRng` read per ephemeral, on one arm only) has
//! no counterpart here.
//!
//! # Matrix
//!
//! Three groups — `pq_handshake_N` (`<- s ... -> skem`), `pq_handshake_IK`
//! (`<- s ... -> skem, e, s / <- ekem, skem`), `pq_handshake_XX`
//! (`-> e / <- ekem, s / -> skem, s / <- skem`) — each over **ML-KEM-768**
//! and **ML-KEM-1024**, with ChaChaPoly and BLAKE2b, the cipher and hash of
//! the classical bench's handshake groups. Ids read `<impl>-<kem>`, e.g.
//! `pq_handshake_IK/hiss-mlkem768` beside `pq_handshake_IK/clatter-mlkem768`.
//!
//! The clatter arms use clatter's built-in `noise_pqik()` and `noise_pqxx()`
//! (correctly named; the misnamed built-in is `noise_pqkn()`, which this
//! bench does not use). `tests/clatter_interop.rs` checks, byte for byte,
//! that hiss and clatter agree on pqIK and pqXX over both suites, so the two
//! arms of a group run the same protocol on the same wire.

use std::cell::RefCell;
use std::hint::black_box;

use clatter::crypto::cipher::ChaChaPoly as CChaChaPoly;
use clatter::crypto::hash::Blake2b as CBlake2b;
use clatter::handshakepattern::{HandshakePattern, noise_pqik, noise_pqxx};
use clatter::traits::{Handshaker, Kem as CKem};
use clatter::{KeyPair, PqHandshakeCore};
use criterion::{BatchSize, Criterion, criterion_group, criterion_main};

use hiss::curve::mlkem::{MlKem768PrivateKey, MlKem1024PrivateKey};
use hiss::noise::*;
use hiss::provider::EphemeralOnly;
use hiss::provider::ProviderExt;
use rand::Rng as _;
use rand::rngs::StdRng;

/// A fresh software provider seeded from OS entropy. Built in unmeasured
/// setup so the `make_rng()` syscall never lands in a timed routine.
fn provider() -> EphemeralOnly<StdRng> {
    EphemeralOnly::new(rand::make_rng::<StdRng>())
}

/// The seed `d ‖ z` of a freshly generated static key: generated once per
/// benchmark id, before `bench_function`, and re-imported with `from_seed`
/// inside every timed iteration (see the module doc).
macro_rules! static_seed {
    ($curve:ident) => {{
        let key = provider().generate::<$curve>().unwrap();
        *key.to_seed()
    }};
}

/// Largest handshake message either clatter arm writes, with headroom:
/// pqIK message 1 over ML-KEM-1024 is 4736 bytes with an empty payload.
const CLATTER_BUF: usize = 8192;

// ── clatter's RNG ───────────────────────────────────────────────────

thread_local! {
    /// The one generator every clatter handshake on this thread draws from.
    static STD_RNG: RefCell<StdRng> = RefCell::new(rand::make_rng::<StdRng>());
}

/// clatter's RNG for these benches: `Default + Clone`, as clatter requires
/// (its handshake constructor calls `Default`), and a handle onto the
/// thread-local [`StdRng`] above, so building one is free and drawing from
/// it is the same generator hiss's provider uses.
#[derive(Default, Clone)]
struct ThreadStdRng;

impl ThreadStdRng {
    /// Seed the thread-local generator now, in unmeasured code, rather than
    /// on the first draw of the first timed iteration.
    fn seed() {
        STD_RNG.with(|_| ());
    }
}

impl rand_core06::RngCore for ThreadStdRng {
    fn next_u32(&mut self) -> u32 {
        STD_RNG.with(|r| r.borrow_mut().next_u32())
    }
    fn next_u64(&mut self) -> u64 {
        STD_RNG.with(|r| r.borrow_mut().next_u64())
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        STD_RNG.with(|r| r.borrow_mut().fill_bytes(dest))
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core06::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

// `StdRng` is a CSPRNG; the handle only forwards to it.
impl rand_core06::CryptoRng for ThreadStdRng {}

// ── hiss handshake drivers (one macro per pattern, generic over KEM) ──
//
// Each expands to one benchmark for one (pattern, KEM). As in the classical
// bench, the KEM is an `ident` because `noise!` parses the suite as a
// `syn::Path`, and each `noise!` sits inside its own `bench_function`
// closure, so the two KEM instantiations of a pattern do not collide. The
// wire name (`as "pqIK"`) is what enters the protocol name; the Rust name is
// only a type.

/// pqN — `<- s ... -> skem`. One message, which is also the last: the
/// sender gets a send-only transport, the recipient a receive-only one.
macro_rules! bench_n_hiss {
    ($group:expr, $curve:ident, $priv:ident, $label:expr) => {{
        let r_seed = static_seed!($curve);
        let r_pub = $priv::from_seed(&r_seed).unwrap().public_key().clone();
        $group.bench_function(concat!("hiss-", $label), |b| {
            hiss::noise! { pub PqN as "pqN"<$curve, ChaChaPoly, Blake2b> { <- s ... -> skem } }
            b.iter_batched(
                || (r_pub.clone(), provider(), provider()),
                |(r_pub, i_provider, r_provider)| {
                    let r_static = $priv::from_seed(&r_seed).unwrap();
                    let (msg1, i_t) = PqN::initiator(i_provider, &[], r_pub)
                        .write_message_1()
                        .unwrap();
                    let r_t = PqN::responder(r_provider, &[], r_static)
                        .unwrap()
                        .read_message_1(&msg1)
                        .unwrap();
                    black_box((i_t, r_t))
                },
                BatchSize::SmallInput,
            );
        });
    }};
}

/// pqIK — msg1 `-> skem, e, s`, msg2 `<- ekem, skem`, then the initiator's
/// first record, on which the pending responder confirms.
macro_rules! bench_ik_hiss {
    ($group:expr, $curve:ident, $priv:ident, $label:expr) => {{
        let i_seed = static_seed!($curve);
        let r_seed = static_seed!($curve);
        let r_pub = $priv::from_seed(&r_seed).unwrap().public_key().clone();
        $group.bench_function(concat!("hiss-", $label), |b| {
            hiss::noise! {
                pub PqIK as "pqIK"<$curve, ChaChaPoly, Blake2b> {
                    <- s ... -> skem, e, s <- ekem, skem
                }
            }
            b.iter_batched(
                || (r_pub.clone(), provider(), provider()),
                |(r_pub, i_provider, r_provider)| {
                    // Each party's long-lived static, imported for this handshake.
                    let i_static = $priv::from_seed(&i_seed).unwrap();
                    let r_static = $priv::from_seed(&r_seed).unwrap();

                    // msg1: -> skem, e, s
                    let (msg1, i_hs) = PqIK::initiator(i_provider, &[], r_pub)
                        .write_message_1(i_static)
                        .unwrap();
                    let r_hs = PqIK::responder(r_provider, &[], r_static)
                        .unwrap()
                        .read_message_1(&msg1)
                        .unwrap();

                    // msg2: <- ekem, skem
                    let (msg2, r_pending) = r_hs.write_message_2().unwrap();
                    let mut i_t = i_hs.read_message_2(&msg2).unwrap();

                    // T_I: the initiator's first record confirms the responder.
                    let mut record = [0u8; 16];
                    let n = i_t.send(&[], &mut record).unwrap();
                    let (_, r_t) = r_pending.confirm(&record[..n], &mut []).unwrap();
                    black_box((i_t, r_t))
                },
                BatchSize::SmallInput,
            );
        });
    }};
}

/// pqXX — msg1 `-> e`, msg2 `<- ekem, s`, msg3 `-> skem, s`, msg4
/// `<- skem`, then the initiator's first record, on which the pending
/// responder confirms. Neither static is pre-known.
macro_rules! bench_xx_hiss {
    ($group:expr, $curve:ident, $priv:ident, $label:expr) => {{
        let i_seed = static_seed!($curve);
        let r_seed = static_seed!($curve);
        $group.bench_function(concat!("hiss-", $label), |b| {
            hiss::noise! {
                pub PqXX as "pqXX"<$curve, ChaChaPoly, Blake2b> {
                    -> e <- ekem, s -> skem, s <- skem
                }
            }
            b.iter_batched(
                || (provider(), provider()),
                |(i_provider, r_provider)| {
                    // Each party's long-lived static, imported for this handshake.
                    let i_static = $priv::from_seed(&i_seed).unwrap();
                    let r_static = $priv::from_seed(&r_seed).unwrap();

                    // msg1: -> e
                    let (msg1, i_hs) = PqXX::initiator(i_provider, &[]).write_message_1().unwrap();
                    let r_hs = PqXX::responder(r_provider, &[])
                        .read_message_1(&msg1)
                        .unwrap();

                    // msg2: <- ekem, s
                    let (msg2, r_hs) = r_hs.write_message_2(r_static).unwrap();
                    let i_hs = i_hs.read_message_2(&msg2).unwrap();

                    // msg3: -> skem, s
                    let (msg3, i_hs) = i_hs.write_message_3(i_static).unwrap();
                    let r_hs = r_hs.read_message_3(&msg3).unwrap();

                    // msg4: <- skem
                    let (msg4, r_pending) = r_hs.write_message_4().unwrap();
                    let mut i_t = i_hs.read_message_4(&msg4).unwrap();

                    // T_I: the initiator's first record confirms the responder.
                    let mut record = [0u8; 16];
                    let n = i_t.send(&[], &mut record).unwrap();
                    let (_, r_t) = r_pending.confirm(&record[..n], &mut []).unwrap();
                    black_box((i_t, r_t))
                },
                BatchSize::SmallInput,
            );
        });
    }};
}

// ── clatter handshake driver (parameterised by pattern and KEM) ─────────
//
// clatter's static key pairs and pattern value are created once per benchmark
// id, before `bench_function`. Setup hands the routine two copies of the
// pattern and, for pqIK, the responder's public key; the routine clones each
// party's long-lived key pair (clatter's per-handshake cost of reusing a
// static, as `from_seed` is hiss's), builds both handshake states and drives
// the messages, then sends and receives the same confirming record as the hiss
// arms. clatter writes into caller buffers, which live outside the routine
// and are reused across iterations, as a caller would; hiss returns each
// message as a fixed-size array, and producing it is part of its figure.

type CHandshake<K> = PqHandshakeCore<K, K, CChaChaPoly, CBlake2b, ThreadStdRng>;

/// One clatter benchmark. `pre_r` says whether the initiator knows the
/// responder's static up front (pqIK) or learns it in-band (pqXX); `msgs` is
/// the handshake message count.
fn bench_clatter<K: CKem>(
    group: &mut criterion::BenchmarkGroup<'_, criterion::measurement::WallTime>,
    id: &str,
    pattern: fn() -> HandshakePattern,
    pre_r: bool,
    msgs: usize,
) {
    ThreadStdRng::seed();
    let pattern = pattern();
    let i_kp: KeyPair<K::PubKey, K::SecretKey> = K::genkey_rng(&mut ThreadStdRng).unwrap();
    let r_kp: KeyPair<K::PubKey, K::SecretKey> = K::genkey_rng(&mut ThreadStdRng).unwrap();
    group.bench_function(id, |b| {
        let mut a = vec![0u8; CLATTER_BUF];
        let mut buf = vec![0u8; CLATTER_BUF];
        b.iter_batched(
            || {
                let r_pub = pre_r.then(|| r_kp.public.clone());
                (pattern.clone(), pattern.clone(), r_pub)
            },
            |(i_pattern, r_pattern, r_pub)| {
                // Each party's long-lived static, cloned for this handshake.
                let (i_kp, r_kp) = (i_kp.clone(), r_kp.clone());
                let mut initiator =
                    CHandshake::<K>::new(i_pattern, &[], true, Some(i_kp), None, r_pub, None)
                        .unwrap();
                let mut responder =
                    CHandshake::<K>::new(r_pattern, &[], false, Some(r_kp), None, None, None)
                        .unwrap();

                // Alternate initiator → responder → initiator …
                let (mut sender, mut receiver) = (&mut initiator, &mut responder);
                for _ in 0..msgs {
                    let n = sender.write_message(&[], &mut a).unwrap();
                    receiver.read_message(&a[..n], &mut buf).unwrap();
                    std::mem::swap(&mut sender, &mut receiver);
                }
                let mut i_t = initiator.finalize().unwrap();
                let mut r_t = responder.finalize().unwrap();

                // The same first record the hiss arms confirm on.
                let mut record = [0u8; 16];
                let n = i_t.send(&[], &mut record).unwrap();
                r_t.receive(&record[..n], &mut []).unwrap();
                black_box((i_t, r_t))
            },
            BatchSize::SmallInput,
        );
    });
}

// ── Benchmark groups: one per pattern, KEM × impl matrix ───────────────

fn pq_handshakes_n(c: &mut Criterion) {
    let mut g = c.benchmark_group("pq_handshake_N");
    // hiss only: clatter has no pqN to compare against.
    bench_n_hiss!(g, MlKem768, MlKem768PrivateKey, "mlkem768");
    bench_n_hiss!(g, MlKem1024, MlKem1024PrivateKey, "mlkem1024");
    g.finish();
}

fn pq_handshakes_ik(c: &mut Criterion) {
    use clatter::crypto::kem::rust_crypto_ml_kem::{MlKem768 as C768, MlKem1024 as C1024};
    let mut g = c.benchmark_group("pq_handshake_IK");
    bench_ik_hiss!(g, MlKem768, MlKem768PrivateKey, "mlkem768");
    bench_ik_hiss!(g, MlKem1024, MlKem1024PrivateKey, "mlkem1024");
    bench_clatter::<C768>(&mut g, "clatter-mlkem768", noise_pqik, true, 2);
    bench_clatter::<C1024>(&mut g, "clatter-mlkem1024", noise_pqik, true, 2);
    g.finish();
}

fn pq_handshakes_xx(c: &mut Criterion) {
    use clatter::crypto::kem::rust_crypto_ml_kem::{MlKem768 as C768, MlKem1024 as C1024};
    let mut g = c.benchmark_group("pq_handshake_XX");
    bench_xx_hiss!(g, MlKem768, MlKem768PrivateKey, "mlkem768");
    bench_xx_hiss!(g, MlKem1024, MlKem1024PrivateKey, "mlkem1024");
    bench_clatter::<C768>(&mut g, "clatter-mlkem768", noise_pqxx, false, 4);
    bench_clatter::<C1024>(&mut g, "clatter-mlkem1024", noise_pqxx, false, 4);
    g.finish();
}

criterion_group!(benches, pq_handshakes_n, pq_handshakes_ik, pq_handshakes_xx);
criterion_main!(benches);
