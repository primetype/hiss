//! Handshake and transport benchmarks for the hiss Noise implementation.
//!
//! hiss-only, by construction: the `snow` comparison lives in
//! `hiss-interop/benches/comparison.rs`, which is where `snow` is a
//! dependency. This bench is the one the release gate runs, so what it has to
//! catch is a perf-shaped compile break or a regression in hiss itself —
//! neither of which needs a second implementation present.
//!
//! # What is measured
//!
//! Each handshake benchmark drives a *complete* handshake (all messages, both
//! parties) to transport-ready state. Everything that is not per-handshake
//! crypto is built in the **unmeasured** `iter_batched` setup: the static
//! keys (for PQNoise, a `duplicate` of a long-lived one) and the two
//! providers, so RNG seeding — `rand::make_rng::<StdRng>()`, a kernel-entropy
//! syscall — is *not* timed. The measured routine is therefore the handshake
//! itself: ephemeral key generation, the Diffie–Hellman operations (for
//! PQNoise, the encapsulations and decapsulations), and the symmetric
//! ratchet. The bulk-transport benchmark is separate.
//!
//! The PQNoise figures are hiss-only regression numbers, and not comparable
//! with `hiss-interop/benches/pq_comparison.rs`: here each handshake gets a
//! `duplicate` of a long-lived ML-KEM static in the unmeasured setup, and a
//! pqIK/pqXX handshake stops at its last message, so a pending responder is
//! never confirmed; there, the routine also duplicates each static and sends
//! the confirming transport record.
//!
//! # Matrix
//!
//! Three patterns spanning the cost range — **N** (one-way, one DH), **IK**
//! (mutual, known static), **XX** (mutual, statics exchanged in-band) — each
//! over five DH curves: **P256**, **P384**, **P521**, **X25519**, **X448**;
//! and their PQNoise counterparts **pqN**, **pqIK**, **pqXX** over
//! **ML-KEM-768** and **ML-KEM-1024**.
//!
//! Numbers are not comparable across the point where the streaming I/O driver
//! was removed: the `noise!` handshakes below return each message as a
//! fixed-size array and perform no I/O, where the old driver wrote through a
//! `Read`/`Write` pair.

use criterion::{BatchSize, BenchmarkId, Criterion, criterion_group, criterion_main};
use std::hint::black_box;

use hiss::noise::*;
use hiss::provider::EphemeralOnly;
use hiss::provider::ProviderExt;
use rand::rngs::StdRng;

/// A fresh software provider seeded from OS entropy. Built in unmeasured
/// setup so the `make_rng()` syscall never lands in a timed routine.
fn provider() -> EphemeralOnly<StdRng> {
    EphemeralOnly::new(rand::make_rng::<StdRng>())
}

// ── hiss handshake drivers (one macro per pattern, generic over curve) ──
//
// Each expands to a grouped benchmark for one (pattern, curve). Static keys
// and providers are minted in `iter_batched` setup (unmeasured); the routine
// drives the full handshake to transport-ready and black-boxes the two
// transports.
//
// The curve is an `ident` rather than a `ty` because `noise!` parses the
// suite as a `syn::Path`: a `$curve:ty` metavariable arrives as one opaque
// token and will not parse there.
//
// Each `noise!` sits inside its own `bench_function` closure, so the five
// curve instantiations of a pattern do not collide despite sharing a name —
// and the name has to be the canonical pattern name regardless, since it
// becomes the Noise protocol name.

/// N — `-> e, es`. One message, which is also the last, so writing it yields
/// the sender's `TransportSend` directly (and reading it, the recipient's
/// `TransportRecv`). Only the responder has a (pre-known) static.
macro_rules! bench_n_hiss {
    ($group:expr, $curve:ident, $label:expr) => {
        $group.bench_function(BenchmarkId::new("hiss", $label), |b| {
            hiss::noise! { pub N<$curve, ChaChaPoly, Blake2b> { <- s ... -> e, es } }
            b.iter_batched(
                || {
                    let mut p = provider();
                    let r_static = p.generate::<$curve>().unwrap();
                    let r_pub = p.public(&r_static).unwrap();
                    (r_static, r_pub, provider(), provider())
                },
                |(r_static, r_pub, i_provider, r_provider)| {
                    let (msg1, i_t) = N::initiator(i_provider, &[], r_pub)
                        .write_message_1()
                        .unwrap();
                    let r_t = N::responder(r_provider, &[], r_static)
                        .unwrap()
                        .read_message_1(&msg1)
                        .unwrap();
                    black_box((i_t, r_t))
                },
                BatchSize::SmallInput,
            );
        });
    };
}

/// IK — msg1 `-> e, es, s, ss`, msg2 `<- e, ee, se`. Both parties hold a
/// static; the initiator knows the responder's up front.
macro_rules! bench_ik_hiss {
    ($group:expr, $curve:ident, $label:expr) => {
        $group.bench_function(BenchmarkId::new("hiss", $label), |b| {
            hiss::noise! {
                pub IK<$curve, ChaChaPoly, Blake2b> { <- s ... -> e, es, s, ss <- e, ee, se }
            }
            b.iter_batched(
                || {
                    let mut p = provider();
                    let i_static = p.generate::<$curve>().unwrap();
                    let r_static = p.generate::<$curve>().unwrap();
                    let r_pub = p.public(&r_static).unwrap();
                    (i_static, r_static, r_pub, provider(), provider())
                },
                |(i_static, r_static, r_pub, i_provider, r_provider)| {
                    // msg1: -> e, es, s, ss
                    let (msg1, i_hs) = IK::initiator(i_provider, &[], r_pub)
                        .write_message_1(i_static)
                        .unwrap();
                    let r_hs = IK::responder(r_provider, &[], r_static)
                        .unwrap()
                        .read_message_1(&msg1)
                        .unwrap();

                    // msg2: <- e, ee, se
                    let (msg2, r_t) = r_hs.write_message_2().unwrap();
                    let i_t = i_hs.read_message_2(&msg2).unwrap();
                    black_box((i_t, r_t))
                },
                BatchSize::SmallInput,
            );
        });
    };
}

/// XX — msg1 `-> e`, msg2 `<- e, ee, s, es`, msg3 `-> s, se`. Neither static
/// is pre-known; both are sent encrypted in-band.
macro_rules! bench_xx_hiss {
    ($group:expr, $curve:ident, $label:expr) => {
        $group.bench_function(BenchmarkId::new("hiss", $label), |b| {
            hiss::noise! { pub XX<$curve, ChaChaPoly, Blake2b> { -> e <- e, ee, s, es -> s, se } }
            b.iter_batched(
                || {
                    let mut p = provider();
                    let i_static = p.generate::<$curve>().unwrap();
                    let r_static = p.generate::<$curve>().unwrap();
                    (i_static, r_static, provider(), provider())
                },
                |(i_static, r_static, i_provider, r_provider)| {
                    // msg1: -> e
                    let (msg1, i_hs) = XX::initiator(i_provider, &[]).write_message_1().unwrap();
                    let r_hs = XX::responder(r_provider, &[])
                        .read_message_1(&msg1)
                        .unwrap();

                    // msg2: <- e, ee, s, es
                    let (msg2, r_hs) = r_hs.write_message_2(r_static).unwrap();
                    let i_hs = i_hs.read_message_2(&msg2).unwrap();

                    // msg3: -> s, se
                    let (msg3, i_t) = i_hs.write_message_3(i_static).unwrap();
                    let r_t = r_hs.read_message_3(&msg3).unwrap();
                    black_box((i_t, r_t))
                },
                BatchSize::SmallInput,
            );
        });
    };
}

// ── PQNoise (KEM) handshake drivers ─────────────────────────────────────
//
// The PQNoise counterparts of N, IK and XX, over ML-KEM-768 and ML-KEM-1024
// (ChaChaPoly / BLAKE2b, as above). Same shape, with one difference: each
// long-lived static is generated before `bench_function`, once per benchmark
// id, so every warm-up run, sample and iteration of that id shares it, and
// the unmeasured setup hands each handshake a `duplicate` of it, as a server
// reusing its key would; providers are built in setup as above. The routine
// is the full handshake. Where a role completes into a `PendingTransport`
// (pqIK's and pqXX's responder), the routine stops there — confirmation is
// the first transport record, not handshake work. The routine returns both
// ends, which `iter_batched` drops outside the timed region.

/// pqN — `-> skem`. One message; the sender gets a `TransportSend`, the
/// recipient a `TransportRecv`.
macro_rules! bench_pqn_hiss {
    ($group:expr, $kem:ident, $label:expr) => {{
        let mut p = provider();
        let r_static = p.generate::<$kem>().unwrap();
        let r_pub = p.public(&r_static).unwrap();
        $group.bench_function(BenchmarkId::new("hiss", $label), |b| {
            hiss::noise! { pub PqN as "pqN"<$kem, ChaChaPoly, Blake2b> { <- s ... -> skem } }
            b.iter_batched(
                || (r_static.duplicate(), r_pub.clone(), provider(), provider()),
                |(r_static, r_pub, i_provider, r_provider)| {
                    let (msg1, i_t) = PqN::initiator(i_provider, &[], r_pub)
                        .write_message_1()
                        .unwrap();
                    let r_t = PqN::responder(r_provider, &[], r_static)
                        .unwrap()
                        .read_message_1(&msg1)
                        .unwrap();
                    (i_t, r_t)
                },
                BatchSize::SmallInput,
            );
        });
    }};
}

/// pqIK — msg1 `-> skem, e, s`, msg2 `<- ekem, skem`.
macro_rules! bench_pqik_hiss {
    ($group:expr, $kem:ident, $label:expr) => {{
        let mut p = provider();
        let i_static = p.generate::<$kem>().unwrap();
        let r_static = p.generate::<$kem>().unwrap();
        let r_pub = p.public(&r_static).unwrap();
        $group.bench_function(BenchmarkId::new("hiss", $label), |b| {
            hiss::noise! {
                pub PqIK as "pqIK"<$kem, ChaChaPoly, Blake2b> {
                    <- s ... -> skem, e, s <- ekem, skem
                }
            }
            b.iter_batched(
                || {
                    (
                        i_static.duplicate(),
                        r_static.duplicate(),
                        r_pub.clone(),
                        provider(),
                        provider(),
                    )
                },
                |(i_static, r_static, r_pub, i_provider, r_provider)| {
                    let (msg1, i_hs) = PqIK::initiator(i_provider, &[], r_pub)
                        .write_message_1(i_static)
                        .unwrap();
                    let r_hs = PqIK::responder(r_provider, &[], r_static)
                        .unwrap()
                        .read_message_1(&msg1)
                        .unwrap();
                    let (msg2, r_pending) = r_hs.write_message_2().unwrap();
                    let i_t = i_hs.read_message_2(&msg2).unwrap();
                    (i_t, r_pending)
                },
                BatchSize::SmallInput,
            );
        });
    }};
}

/// pqXX — msg1 `-> e`, msg2 `<- ekem, s`, msg3 `-> skem, s`, msg4 `<- skem`.
macro_rules! bench_pqxx_hiss {
    ($group:expr, $kem:ident, $label:expr) => {{
        let mut p = provider();
        let i_static = p.generate::<$kem>().unwrap();
        let r_static = p.generate::<$kem>().unwrap();
        $group.bench_function(BenchmarkId::new("hiss", $label), |b| {
            hiss::noise! {
                pub PqXX as "pqXX"<$kem, ChaChaPoly, Blake2b> {
                    -> e <- ekem, s -> skem, s <- skem
                }
            }
            b.iter_batched(
                || {
                    (
                        i_static.duplicate(),
                        r_static.duplicate(),
                        provider(),
                        provider(),
                    )
                },
                |(i_static, r_static, i_provider, r_provider)| {
                    let (msg1, i_hs) = PqXX::initiator(i_provider, &[]).write_message_1().unwrap();
                    let r_hs = PqXX::responder(r_provider, &[])
                        .read_message_1(&msg1)
                        .unwrap();
                    let (msg2, r_hs) = r_hs.write_message_2(r_static).unwrap();
                    let i_hs = i_hs.read_message_2(&msg2).unwrap();
                    let (msg3, i_hs) = i_hs.write_message_3(i_static).unwrap();
                    let r_hs = r_hs.read_message_3(&msg3).unwrap();
                    let (msg4, r_pending) = r_hs.write_message_4().unwrap();
                    let i_t = i_hs.read_message_4(&msg4).unwrap();
                    (i_t, r_pending)
                },
                BatchSize::SmallInput,
            );
        });
    }};
}

// ── Benchmark groups: one per pattern, curve × impl matrix ─────────────

fn handshakes_n(c: &mut Criterion) {
    let mut g = c.benchmark_group("handshake_N");
    bench_n_hiss!(g, P256, "P256");
    bench_n_hiss!(g, P384, "P384");
    bench_n_hiss!(g, P521, "P521");
    bench_n_hiss!(g, X25519, "X25519");
    bench_n_hiss!(g, X448, "X448");
    g.finish();
}

fn handshakes_ik(c: &mut Criterion) {
    let mut g = c.benchmark_group("handshake_IK");
    bench_ik_hiss!(g, P256, "P256");
    bench_ik_hiss!(g, P384, "P384");
    bench_ik_hiss!(g, P521, "P521");
    bench_ik_hiss!(g, X25519, "X25519");
    bench_ik_hiss!(g, X448, "X448");
    g.finish();
}

fn handshakes_xx(c: &mut Criterion) {
    let mut g = c.benchmark_group("handshake_XX");
    bench_xx_hiss!(g, P256, "P256");
    bench_xx_hiss!(g, P384, "P384");
    bench_xx_hiss!(g, P521, "P521");
    bench_xx_hiss!(g, X25519, "X25519");
    bench_xx_hiss!(g, X448, "X448");
    g.finish();
}

// ── Bulk transport throughput (curve-independent; one arm per cipher) ──
//
// Both sides encrypt and decrypt into flat slices, with no I/O abstraction in
// the measured region. The handshake (N over P256) runs once, unmeasured;
// only the AEAD differs between the two arms.
//
// Which AES-GCM you are measuring depends on the host: cryptoxide compiles
// its ARMv8 AES + `pmull` GHASH path only for `aarch64` with the `aes` target
// feature (on by default for `aarch64-apple-darwin`, not for Linux aarch64),
// and a portable fixsliced AES + portable GHASH everywhere else. State the
// host next to any AESGCM number.

/// Drive a complete `N` handshake over `$cipher` and hand back the two
/// transports. A macro rather than a function because each expansion needs
/// its own `noise!` invocation: the generated `N` types are distinct per
/// cipher, and the identifier must stay `N` since it *is* the protocol name
/// mixed into the handshake hash.
macro_rules! transport_pair {
    ($cipher:ident) => {{
        let mut p = provider();
        let r_static = p.generate::<P256>().unwrap();
        let r_pub = p.public(&r_static).unwrap();
        hiss::noise! { pub N<P256, $cipher, Blake2b> { <- s ... -> e, es } }
        let (msg1, i_t) = N::initiator(provider(), &[], r_pub)
            .write_message_1()
            .unwrap();
        let r_t = N::responder(provider(), &[], r_static)
            .unwrap()
            .read_message_1(&msg1)
            .unwrap();
        (i_t, r_t)
    }};
}

fn transport(c: &mut Criterion) {
    let (mut c_send, mut c_recv) = transport_pair!(ChaChaPoly);
    let (mut a_send, mut a_recv) = transport_pair!(AesGcm);

    let plaintext = [0x42u8; 1024];
    let mut ct = [0u8; 1056]; // 1024 + 16 tag + headroom
    let mut pt = [0u8; 1024];

    let mut g = c.benchmark_group("transport_1KiB");
    g.bench_function(BenchmarkId::new("hiss", "ChaChaPoly"), |b| {
        b.iter(|| {
            let n = c_send.encrypt(&plaintext, &mut ct).unwrap();
            let m = c_recv.decrypt(&ct[..n], &mut pt).unwrap();
            black_box(m)
        });
    });
    g.bench_function(BenchmarkId::new("hiss", "AESGCM"), |b| {
        b.iter(|| {
            let n = a_send.encrypt(&plaintext, &mut ct).unwrap();
            let m = a_recv.decrypt(&ct[..n], &mut pt).unwrap();
            black_box(m)
        });
    });
    g.finish();
}

fn handshakes_pq(c: &mut Criterion) {
    let mut g = c.benchmark_group("handshake_pqN");
    bench_pqn_hiss!(g, MlKem768, "MLKEM768");
    bench_pqn_hiss!(g, MlKem1024, "MLKEM1024");
    g.finish();
    let mut g = c.benchmark_group("handshake_pqIK");
    bench_pqik_hiss!(g, MlKem768, "MLKEM768");
    bench_pqik_hiss!(g, MlKem1024, "MLKEM1024");
    g.finish();
    let mut g = c.benchmark_group("handshake_pqXX");
    bench_pqxx_hiss!(g, MlKem768, "MLKEM768");
    bench_pqxx_hiss!(g, MlKem1024, "MLKEM1024");
    g.finish();
}

criterion_group!(
    benches,
    handshakes_n,
    handshakes_ik,
    handshakes_xx,
    handshakes_pq,
    transport
);
criterion_main!(benches);
