//! Handshake and transport benchmarks comparing hiss against `snow`.
//!
//! This is the *comparison* bench, and it lives in `hiss-interop` because it
//! links `snow`. hiss keeps a hiss-only bench (`benches/noise.rs`) so its
//! `cargo bench` release gate still builds and runs real handshakes; this one
//! carries both arms.
//!
//! **The `*_hiss` macros below are duplicated from that bench, deliberately.**
//! Criterion can only put two implementations in one comparison group if it
//! measures them in one process against one target directory — two runs of two
//! crates is not a comparison. The `push: main` trigger on the Interop
//! workflow is what bounds the drift that duplication invites.
//!
//! # What is measured
//!
//! Each handshake benchmark drives a *complete* handshake (all messages,
//! both parties) to transport-ready state. Everything that is not
//! per-handshake crypto is built in the **unmeasured** `iter_batched` setup:
//! the long-lived static keys and the two providers, so RNG seeding —
//! `rand::make_rng::<StdRng>()`, a kernel-entropy syscall — is *not* timed. The
//! measured routine is therefore the handshake itself: ephemeral key
//! generation, the Diffie–Hellman operations, and the symmetric ratchet. The
//! bulk-transport benchmark is separate.
//!
//! # Matrix
//!
//! Three patterns spanning the cost range — **N** (one-way, one DH), **IK**
//! (mutual, known static), **XX** (mutual, statics exchanged in-band) — each
//! over five DH curves: **P256**, **P384**, **P521**, **X25519**, **X448**.
//!
//! `snow` is benchmarked alongside hiss for **P256** and **X25519**. It
//! recognises `448` in the spec but ships **no Curve448 implementation** —
//! its resolver returns `None`, so building a `448` handshake fails with
//! `Init(GetDhImpl)`. X448 is therefore hiss-only: there is no snow row to
//! compare against. **P384** and **P521** are hiss-only for a simpler
//! reason: snow's `DHChoice` has no such variant, so the protocol name does
//! not parse.
//!
//! Transport throughput is measured separately, over **both ciphers** —
//! `ChaChaPoly` and `AESGCM`, hiss against snow — as a round trip and split
//! into encrypt-only and decrypt-only groups. See the transport section for
//! which AES backend each host actually measures.
//!
//! # One caveat on the hiss-vs-snow comparison
//!
//! * **RNG strategy.** hiss draws ephemeral randomness from a `StdRng`
//!   (a ChaCha PRNG) seeded *once* in setup, so its measured region performs
//!   no OS-entropy syscalls. snow uses its internal `OsRng` per ephemeral,
//!   which *is* in its measured region — a small, inherent difference in the
//!   two libraries' default RNG handling, slightly in hiss's favour.
//!
//! There used to be a second caveat here, about hiss being driven through a
//! streaming I/O driver while snow wrote into flat buffers. It no longer
//! applies: the `noise!` handshakes below return each message as a
//! fixed-size array and perform no I/O, so both implementations are now
//! measured writing into plain memory. Numbers from before that change are
//! not comparable with numbers after it.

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
/// the transport directly. Only the responder has a (pre-known) static.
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

// ── snow handshake drivers (parameterised by protocol string) ──────────
//
// snow's static keypairs are minted in setup; the routine builds the handshake
// states and drives the messages. snow's ephemeral RNG (`OsRng`) is internal,
// so unlike hiss it stays in the measured region (see the module-level caveat).

/// snow N: one responder static keypair, single message.
macro_rules! bench_n_snow {
    ($group:expr, $proto:expr, $label:expr) => {{
        let protocol: snow::params::NoiseParams = $proto.parse().unwrap();
        $group.bench_function(BenchmarkId::new("snow", $label), |b| {
            b.iter_batched(
                || {
                    snow::Builder::new(protocol.clone())
                        .generate_keypair()
                        .unwrap()
                },
                |kp| {
                    let mut initiator = snow::Builder::new(protocol.clone())
                        .remote_public_key(&kp.public)
                        .unwrap()
                        .build_initiator()
                        .unwrap();
                    let mut msg = [0u8; 256];
                    let n = initiator.write_message(&[], &mut msg).unwrap();

                    let mut responder = snow::Builder::new(protocol.clone())
                        .local_private_key(&kp.private)
                        .unwrap()
                        .build_responder()
                        .unwrap();
                    let mut buf = [0u8; 256];
                    responder.read_message(&msg[..n], &mut buf).unwrap();

                    black_box((
                        initiator.into_transport_mode().unwrap(),
                        responder.into_transport_mode().unwrap(),
                    ))
                },
                BatchSize::SmallInput,
            );
        });
    }};
}

/// snow IK / XX: initiator + responder static keypairs, two or three messages.
/// `$ik` selects whether the initiator pre-knows the responder's static (IK)
/// or not (XX), and `$msgs` is the message count.
macro_rules! bench_multi_snow {
    ($group:expr, $proto:expr, $label:expr, ik = $ik:expr, msgs = $msgs:expr) => {{
        let protocol: snow::params::NoiseParams = $proto.parse().unwrap();
        $group.bench_function(BenchmarkId::new("snow", $label), |b| {
            b.iter_batched(
                || {
                    let i_kp = snow::Builder::new(protocol.clone())
                        .generate_keypair()
                        .unwrap();
                    let r_kp = snow::Builder::new(protocol.clone())
                        .generate_keypair()
                        .unwrap();
                    (i_kp, r_kp)
                },
                |(i_kp, r_kp)| {
                    let mut ib = snow::Builder::new(protocol.clone())
                        .local_private_key(&i_kp.private)
                        .unwrap();
                    if $ik {
                        ib = ib.remote_public_key(&r_kp.public).unwrap();
                    }
                    let mut initiator = ib.build_initiator().unwrap();
                    let mut responder = snow::Builder::new(protocol.clone())
                        .local_private_key(&r_kp.private)
                        .unwrap()
                        .build_responder()
                        .unwrap();

                    let mut a = [0u8; 512];
                    let mut buf = [0u8; 512];
                    // Alternate initiator → responder → initiator …
                    let (mut sender, mut receiver): (
                        &mut snow::HandshakeState,
                        &mut snow::HandshakeState,
                    ) = (&mut initiator, &mut responder);
                    for _ in 0..$msgs {
                        let n = sender.write_message(&[], &mut a).unwrap();
                        receiver.read_message(&a[..n], &mut buf).unwrap();
                        std::mem::swap(&mut sender, &mut receiver);
                    }

                    black_box((
                        initiator.into_transport_mode().unwrap(),
                        responder.into_transport_mode().unwrap(),
                    ))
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
    bench_n_hiss!(g, P384, "P384"); // no snow P-384 or P-521 either
    bench_n_hiss!(g, P521, "P521");
    bench_n_hiss!(g, X25519, "X25519");
    bench_n_hiss!(g, X448, "X448"); // no snow `448` to compare against
    bench_n_snow!(g, "Noise_N_P256_ChaChaPoly_BLAKE2b", "P256");
    bench_n_snow!(g, "Noise_N_25519_ChaChaPoly_BLAKE2b", "X25519");
    g.finish();
}

fn handshakes_ik(c: &mut Criterion) {
    let mut g = c.benchmark_group("handshake_IK");
    bench_ik_hiss!(g, P256, "P256");
    bench_ik_hiss!(g, P384, "P384");
    bench_ik_hiss!(g, P521, "P521");
    bench_ik_hiss!(g, X25519, "X25519");
    bench_ik_hiss!(g, X448, "X448");
    bench_multi_snow!(
        g,
        "Noise_IK_P256_ChaChaPoly_BLAKE2b",
        "P256",
        ik = true,
        msgs = 2
    );
    bench_multi_snow!(
        g,
        "Noise_IK_25519_ChaChaPoly_BLAKE2b",
        "X25519",
        ik = true,
        msgs = 2
    );
    g.finish();
}

fn handshakes_xx(c: &mut Criterion) {
    let mut g = c.benchmark_group("handshake_XX");
    bench_xx_hiss!(g, P256, "P256");
    bench_xx_hiss!(g, P384, "P384");
    bench_xx_hiss!(g, P521, "P521");
    bench_xx_hiss!(g, X25519, "X25519");
    bench_xx_hiss!(g, X448, "X448");
    bench_multi_snow!(
        g,
        "Noise_XX_P256_ChaChaPoly_BLAKE2b",
        "P256",
        ik = false,
        msgs = 3
    );
    bench_multi_snow!(
        g,
        "Noise_XX_25519_ChaChaPoly_BLAKE2b",
        "X25519",
        ik = false,
        msgs = 3
    );
    g.finish();
}

// ── Bulk transport throughput (curve-independent; one arm per cipher) ──
//
// Both sides encrypt/decrypt into flat slices — no I/O abstraction on either —
// so this is an apples-to-apples symmetric-crypto comparison, and the only
// variable across the four arms is the AEAD: hiss and snow, each over
// ChaChaPoly and AESGCM. The handshake (N over P256) runs once per arm,
// outside every measured region.
//
// `transport_1KiB` is the round trip — send and receive per iteration — and
// the group with the longest history; keep its shape. The `_encrypt` and
// `_decrypt` groups split it, because a fused round trip cannot tell you
// which side an AEAD is fast on. It was these groups that made AES-GCM's
// per-message key schedule visible before hiss 0.4.0 hoisted it into
// `Cipher::Key` — `AesGcm256::new` re-expanded the round keys and the GHASH
// subkey for every message, ~117 ns against ~160 ns for the rest of a 1 KiB
// seal on Apple Silicon — which is exactly the kind of fixed cost that hides
// in a sum. The schedule now runs once per key, at `MixKey`/`Split`/`Rekey`.
//
// Which AES-GCM you are measuring depends on the host, on BOTH arms:
//
//   * hiss (cryptoxide): ARMv8 AES + `pmull` GHASH only on `aarch64` with the
//     `aes` target feature — on by default for `aarch64-apple-darwin`, not
//     for Linux aarch64 — and a portable fixsliced AES + portable GHASH
//     everywhere else, x86-64 included (cryptoxide has no AES-NI/CLMUL path).
//   * snow (RustCrypto `aes-gcm`): hardware AES and carry-less multiply are
//     runtime-detected on both architectures — AES-NI + CLMUL on x86-64,
//     ARMv8 AES + PMULL on aarch64 (`aes` 0.9, `polyval` 0.7). No build flag
//     is involved; the `aes_armv8` / `polyval_armv8` cfgs that `aes` 0.8 and
//     `polyval` 0.6 needed on aarch64 are no longer read.
//
// So on a Mac both stacks are hardware AES + hardware carry-less multiply; on
// CI's x86 runner, and on Linux aarch64, hiss is fully portable while snow is
// hardware. Never compare a figure from one host against a figure from the
// other, and state the host next to any number. CI only compiles this
// (`--no-run`).

/// Drive a complete `N` handshake over `$cipher` and hand back hiss's two
/// transports. A macro because each expansion needs its own `noise!`
/// invocation: the generated `N` types are distinct per cipher, and the
/// identifier must stay `N` since it *is* the protocol name mixed into the
/// handshake hash.
macro_rules! hiss_pair {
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

/// The `snow` equivalent of [`hiss_pair`], same pattern and suite.
fn snow_pair(suite: &str) -> (snow::TransportState, snow::TransportState) {
    let protocol: snow::params::NoiseParams = suite.parse().unwrap();
    let r_kp = snow::Builder::new(protocol.clone())
        .generate_keypair()
        .unwrap();
    let mut initiator = snow::Builder::new(protocol.clone())
        .remote_public_key(&r_kp.public)
        .unwrap()
        .build_initiator()
        .unwrap();
    let mut msg = [0u8; 256];
    let n = initiator.write_message(&[], &mut msg).unwrap();
    let mut responder = snow::Builder::new(protocol)
        .local_private_key(&r_kp.private)
        .unwrap()
        .build_responder()
        .unwrap();
    let mut buf = [0u8; 256];
    responder.read_message(&msg[..n], &mut buf).unwrap();
    (
        initiator.into_transport_mode().unwrap(),
        responder.into_transport_mode().unwrap(),
    )
}

const SNOW_CHACHAPOLY: &str = "Noise_N_P256_ChaChaPoly_BLAKE2b";
const SNOW_AESGCM: &str = "Noise_N_P256_AESGCM_BLAKE2b";

/// One kibibyte of plaintext; the ciphertext buffer adds the tag and headroom.
const PLAINTEXT: [u8; 1024] = [0x42u8; 1024];
const CT_LEN: usize = 1056; // 1024 + 16 tag + headroom

fn transport_round_trip(c: &mut Criterion) {
    let (mut hc_send, mut hc_recv) = hiss_pair!(ChaChaPoly);
    let (mut ha_send, mut ha_recv) = hiss_pair!(AesGcm);
    let (mut sc_send, mut sc_recv) = snow_pair(SNOW_CHACHAPOLY);
    let (mut sa_send, mut sa_recv) = snow_pair(SNOW_AESGCM);

    let mut ct = [0u8; CT_LEN];
    let mut pt = [0u8; 1024];

    let mut g = c.benchmark_group("transport_1KiB");
    g.bench_function(BenchmarkId::new("hiss", "ChaChaPoly"), |b| {
        b.iter(|| {
            let n = hc_send.encrypt(&PLAINTEXT, &mut ct).unwrap();
            let m = hc_recv.decrypt(&ct[..n], &mut pt).unwrap();
            black_box(m)
        });
    });
    g.bench_function(BenchmarkId::new("snow", "ChaChaPoly"), |b| {
        b.iter(|| {
            let n = sc_send.write_message(&PLAINTEXT, &mut ct).unwrap();
            let m = sc_recv.read_message(&ct[..n], &mut pt).unwrap();
            black_box(m)
        });
    });
    g.bench_function(BenchmarkId::new("hiss", "AESGCM"), |b| {
        b.iter(|| {
            let n = ha_send.encrypt(&PLAINTEXT, &mut ct).unwrap();
            let m = ha_recv.decrypt(&ct[..n], &mut pt).unwrap();
            black_box(m)
        });
    });
    g.bench_function(BenchmarkId::new("snow", "AESGCM"), |b| {
        b.iter(|| {
            let n = sa_send.write_message(&PLAINTEXT, &mut ct).unwrap();
            let m = sa_recv.read_message(&ct[..n], &mut pt).unwrap();
            black_box(m)
        });
    });
    g.finish();
}

fn transport_encrypt(c: &mut Criterion) {
    // Fresh pairs: the groups must not share transports, or one group's
    // unmatched sends would desynchronise another group's nonce counters.
    let (mut hc_send, _) = hiss_pair!(ChaChaPoly);
    let (mut ha_send, _) = hiss_pair!(AesGcm);
    let (mut sc_send, _) = snow_pair(SNOW_CHACHAPOLY);
    let (mut sa_send, _) = snow_pair(SNOW_AESGCM);

    let mut ct = [0u8; CT_LEN];

    let mut g = c.benchmark_group("transport_1KiB_encrypt");
    g.bench_function(BenchmarkId::new("hiss", "ChaChaPoly"), |b| {
        b.iter(|| black_box(hc_send.encrypt(&PLAINTEXT, &mut ct).unwrap()));
    });
    g.bench_function(BenchmarkId::new("snow", "ChaChaPoly"), |b| {
        b.iter(|| black_box(sc_send.write_message(&PLAINTEXT, &mut ct).unwrap()));
    });
    g.bench_function(BenchmarkId::new("hiss", "AESGCM"), |b| {
        b.iter(|| black_box(ha_send.encrypt(&PLAINTEXT, &mut ct).unwrap()));
    });
    g.bench_function(BenchmarkId::new("snow", "AESGCM"), |b| {
        b.iter(|| black_box(sa_send.write_message(&PLAINTEXT, &mut ct).unwrap()));
    });
    g.finish();
}

fn transport_decrypt(c: &mut Criterion) {
    let (mut hc_send, mut hc_recv) = hiss_pair!(ChaChaPoly);
    let (mut ha_send, mut ha_recv) = hiss_pair!(AesGcm);
    let (mut sc_send, mut sc_recv) = snow_pair(SNOW_CHACHAPOLY);
    let (mut sa_send, mut sa_recv) = snow_pair(SNOW_AESGCM);

    let mut g = c.benchmark_group("transport_1KiB_decrypt");

    // `iter_batched`: the setup encrypts (unmeasured) and the routine
    // decrypts. Doing it per-iteration rather than once is not optional — a
    // Noise transport advances its nonce on every message, so the same
    // ciphertext cannot be decrypted twice, and the sender's counter and the
    // receiver's stay in lockstep precisely because setup and routine run
    // one-for-one. The setup returns an owned `Vec` rather than writing into
    // a shared buffer because the two closures would otherwise both need
    // `&mut` to it; the allocation is in the unmeasured half.
    g.bench_function(BenchmarkId::new("hiss", "ChaChaPoly"), |b| {
        b.iter_batched(
            || {
                let mut ct = vec![0u8; CT_LEN];
                let n = hc_send.encrypt(&PLAINTEXT, &mut ct).unwrap();
                ct.truncate(n);
                ct
            },
            |ct| {
                let mut pt = [0u8; 1024];
                black_box(hc_recv.decrypt(&ct, &mut pt).unwrap())
            },
            BatchSize::SmallInput,
        );
    });
    g.bench_function(BenchmarkId::new("snow", "ChaChaPoly"), |b| {
        b.iter_batched(
            || {
                let mut ct = vec![0u8; CT_LEN];
                let n = sc_send.write_message(&PLAINTEXT, &mut ct).unwrap();
                ct.truncate(n);
                ct
            },
            |ct| {
                let mut pt = [0u8; 1024];
                black_box(sc_recv.read_message(&ct, &mut pt).unwrap())
            },
            BatchSize::SmallInput,
        );
    });
    g.bench_function(BenchmarkId::new("hiss", "AESGCM"), |b| {
        b.iter_batched(
            || {
                let mut ct = vec![0u8; CT_LEN];
                let n = ha_send.encrypt(&PLAINTEXT, &mut ct).unwrap();
                ct.truncate(n);
                ct
            },
            |ct| {
                let mut pt = [0u8; 1024];
                black_box(ha_recv.decrypt(&ct, &mut pt).unwrap())
            },
            BatchSize::SmallInput,
        );
    });
    g.bench_function(BenchmarkId::new("snow", "AESGCM"), |b| {
        b.iter_batched(
            || {
                let mut ct = vec![0u8; CT_LEN];
                let n = sa_send.write_message(&PLAINTEXT, &mut ct).unwrap();
                ct.truncate(n);
                ct
            },
            |ct| {
                let mut pt = [0u8; 1024];
                black_box(sa_recv.read_message(&ct, &mut pt).unwrap())
            },
            BatchSize::SmallInput,
        );
    });
    g.finish();
}

criterion_group!(
    benches,
    handshakes_n,
    handshakes_ik,
    handshakes_xx,
    transport_round_trip,
    transport_encrypt,
    transport_decrypt
);
criterion_main!(benches);
