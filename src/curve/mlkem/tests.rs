//! Unit tests for the ML-KEM primitive layer. The third-party vectors are in
//! the sibling `wycheproof` and `acvp` modules.

use super::*;
use crate::provider::{CryptoKeyProvider, EphemeralOnly, KemProvider, ProviderExt, SecretKey};
use crate::zeroize::wipe_log;
use core::cell::Cell;
use proptest::prelude::*;

/// Replays a fixed byte stream and records the length of every
/// `fill_bytes` call, so a test can pin both the bytes drawn and how they
/// were requested.
pub(super) struct Recorder {
    bytes: Vec<u8>,
    pos: usize,
    pub(super) calls: Vec<usize>,
}

impl Recorder {
    pub(super) fn new(blocks: &[&[u8]]) -> Self {
        Self {
            bytes: blocks.concat(),
            pos: 0,
            calls: Vec::new(),
        }
    }

    pub(super) fn drawn(&self) -> usize {
        self.pos
    }
}

impl rand_core::TryRng for Recorder {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("ML-KEM draws whole byte blocks")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("ML-KEM draws whole byte blocks")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let end = self.pos + dst.len();
        assert!(end <= self.bytes.len(), "script exhausted");
        dst.copy_from_slice(&self.bytes[self.pos..end]);
        self.pos = end;
        self.calls.push(dst.len());
        Ok(())
    }
}
impl rand_core::TryCryptoRng for Recorder {}

/// An RNG that fills `n` requests and panics on the next one.
struct PanicsAfter(usize);

impl rand_core::TryRng for PanicsAfter {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("ML-KEM draws whole byte blocks")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("ML-KEM draws whole byte blocks")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        assert!(self.0 > 0, "RNG failure (test)");
        self.0 -= 1;
        dst.fill(0xEE);
        Ok(())
    }
}
impl rand_core::TryCryptoRng for PanicsAfter {}

thread_local! {
    /// How many pairwise consistency tests this thread has run.
    static PCT_RUNS: Cell<usize> = const { Cell::new(0) };
    /// The ciphertext the last pairwise consistency test on this thread
    /// encapsulated.
    static PCT_LAST: core::cell::RefCell<Vec<u8>> = const { core::cell::RefCell::new(Vec::new()) };
}

/// Called by `pairwise_consistency` under `cfg(test)`, with the ciphertext
/// the test encapsulated.
pub(super) fn note_pct_run(ciphertext: &[u8]) {
    PCT_RUNS.with(|c| c.set(c.get() + 1));
    PCT_LAST.with(|c| *c.borrow_mut() = ciphertext.to_vec());
}

fn pct_last() -> Vec<u8> {
    PCT_LAST.with(|c| c.borrow().clone())
}

fn pct_runs() -> usize {
    PCT_RUNS.with(Cell::get)
}

fn seed(byte: u8) -> [u8; 64] {
    let mut s = [0u8; 64];
    for (i, b) in s.iter_mut().enumerate() {
        *b = byte.wrapping_add(i as u8);
    }
    s
}

/// Set the first 12-bit coefficient of an encoded key to `value`.
fn set_first_coefficient(bytes: &mut [u8], value: u16) {
    bytes[0] = (value & 0xff) as u8;
    bytes[1] = (bytes[1] & 0xf0) | ((value >> 8) as u8 & 0x0f);
}

/// Set the second 12-bit coefficient of the last 3-byte group of the
/// encoded vector `t` (the byte just before `rho`) to `value`.
fn set_last_coefficient(bytes: &mut [u8], value: u16) {
    let end = bytes.len() - 32;
    bytes[end - 2] = (bytes[end - 2] & 0x0f) | (((value & 0x0f) as u8) << 4);
    bytes[end - 1] = (value >> 4) as u8;
}

macro_rules! per_set {
    ($m:ident, $marker:ident, $public:ident, $private:ident, $ciphertext:ident,
     $cx_dk:ident, $ek_len:literal, $ct_len:literal, $other_ek_len:literal, $other_ct_len:literal) => {
        mod $m {
            use super::*;

            fn provider(rng: Recorder) -> EphemeralOnly<Recorder> {
                EphemeralOnly::new(rng)
            }

            #[test]
            fn sizes_names_and_layout_pinned() {
                assert_eq!(<$marker as Curve>::NAME, stringify!($marker).to_uppercase());
                assert_eq!(<$marker as Curve>::PUBLIC_KEY_SIZE, $ek_len);
                assert_eq!(<$marker as Curve>::PRIVATE_KEY_SIZE, 64);
                assert_eq!(<$marker as KemCurve>::CIPHERTEXT_SIZE, $ct_len);
                assert_eq!(<$marker as KemCurve>::SHARED_SECRET_SIZE, 32);
                assert_eq!($public::SIZE, $ek_len);
                assert_eq!($ciphertext::SIZE, $ct_len);
                assert_eq!($private::SEED_SIZE, 64);
                // FIPS 203 Table 3: dk = 768k + 96 bytes, ek = 384k + 32.
                assert_eq!(mlkem::$cx_dk::LENGTH, 768 * (($ek_len - 32) / 384) + 96);
                // Keys move as pointers — no key material is held inline —
                // and a ciphertext is inline.
                assert_eq!(size_of::<$public>(), size_of::<usize>());
                assert_eq!(size_of::<$private>(), 2 * size_of::<usize>());
                assert_eq!(size_of::<$ciphertext>(), $ct_len);
                // Seed and expanded key live behind one `Wiped`: dropping the
                // box wipes both.
                let key = $private::from_seed(&seed(1)).unwrap();
                let _: &Box<Wiped<Secret<mlkem::$cx_dk>>> = &key.secret;
            }

            /// Static generation draws `d` then `z` as two 32-byte requests,
            /// writes them into the seed in that order, and draws nothing for
            /// the pairwise consistency test.
            #[test]
            fn generate_draws_d_then_z() {
                let s = seed(7);
                let (d, z) = s.split_at(32);
                let mut p = provider(Recorder::new(&[d, z]));
                let before = pct_runs();
                let key = p.generate::<$marker>().unwrap();
                assert_eq!(pct_runs(), before + 1, "a static key is checked");
                assert_eq!(key.to_seed(), &s);
                assert_eq!(key.public_key(), $private::from_seed(&s).unwrap().public_key());
                let rng = rng_of(&p);
                assert_eq!(rng.calls, [32, 32]);
                assert_eq!(rng.drawn(), 64);
                // Swapping the halves gives another key: the order is load-bearing.
                let mut swapped = [0u8; 64];
                swapped[..32].copy_from_slice(z);
                swapped[32..].copy_from_slice(d);
                assert_ne!(key.public_key(), $private::from_seed(&swapped).unwrap().public_key());
            }

            /// An ephemeral draws the same 64 bytes, in the same order, and is
            /// not checked.
            #[test]
            fn ephemeral_draws_d_then_z_without_pct() {
                let s = seed(9);
                let mut p = provider(Recorder::new(&[&s]));
                let before = pct_runs();
                let key = p.generate_ephemeral::<$marker>().unwrap();
                assert_eq!(pct_runs(), before, "an ephemeral is not checked");
                assert_eq!(key.to_seed(), &s);
                assert_eq!(rng_of(&p).calls, [32, 32]);
            }

            /// `from_seed` runs the test; the inherent `generate` does too.
            #[test]
            fn from_seed_and_generate_run_the_pct() {
                let before = pct_runs();
                let _ = $private::from_seed(&seed(3)).unwrap();
                assert_eq!(pct_runs(), before + 1);
                let mut rng = Recorder::new(&[&seed(4)]);
                let _ = $private::generate(&mut rng).unwrap();
                assert_eq!(pct_runs(), before + 2);
                assert_eq!(rng.calls, [32, 32]);
            }

            /// The test fails a key whose expanded half does not belong to its
            /// public half.
            #[test]
            fn pct_rejects_a_mismatched_pair() {
                let mut key = $private::from_seed(&seed(5)).unwrap();
                let other = $private::from_seed(&seed(6)).unwrap();
                let ek = key.public_key().to_cryptoxide().unwrap();
                assert!(key.pairwise_consistency(&ek).is_ok());
                key.secret.expanded = other.secret.expanded.clone();
                assert_eq!(key.pairwise_consistency(&ek), Err(Error::PairwiseConsistency));
            }

            /// The async mirror draws the same way, and runs the pairwise
            /// consistency test for static keys only.
            #[test]
            fn async_generation_mirrors_sync() {
                use crate::provider::CryptoKeyProviderAsync;
                use core::task::{Context, Poll, Waker};
                fn ready<F: core::future::Future>(f: F) -> F::Output {
                    let mut f = core::pin::pin!(f);
                    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
                        Poll::Ready(v) => v,
                        Poll::Pending => panic!("EphemeralOnly resolves immediately"),
                    }
                }
                let s = seed(21);
                let before = pct_runs();
                let mut p = EphemeralOnly::new(Recorder::new(&[&s, &s]));
                let k1 = ready(CryptoKeyProviderAsync::<$marker>::generate_static_key_async(&mut p)).unwrap();
                assert_eq!(pct_runs(), before + 1);
                let k2 = ready(CryptoKeyProviderAsync::<$marker>::generate_ephemeral_key_async(&mut p)).unwrap();
                assert_eq!(pct_runs(), before + 1);
                assert_eq!(k1.to_seed(), &s);
                assert_eq!(k2.to_seed(), &s);
                assert_eq!(p.rng_for_test().calls, [32, 32, 32, 32]);
            }

            /// The test's coins are `SHA3-256(label ‖ ek)`.
            #[test]
            fn pct_coins_pinned() {
                let key = $private::from_seed(&seed(8)).unwrap();
                let want = Sha3_256::new()
                    .update(b"hiss/mlkem/pct/v1")
                    .update(key.public_key().as_ref())
                    .finalize();
                assert_eq!(*pct_coins(key.public_key().as_ref()), want);
                // ...and they are the coins the test actually used: its
                // ciphertext is the encapsulation under them.
                let (ct, _) = key.public_key().encapsulate_with(&want).unwrap();
                assert_eq!(pct_last(), ct.as_ref());
            }

            /// Encapsulation draws `m` as one 32-byte request and uses it as
            /// the FIPS 203 coins.
            #[test]
            fn encapsulate_draws_m_once() {
                let key = $private::from_seed(&seed(10)).unwrap();
                let m = [0x5a; 32];
                let mut p = provider(Recorder::new(&[&m]));
                let (ct, k) = KemProvider::<$marker>::encapsulate(&mut p, key.public_key()).unwrap();
                assert_eq!(rng_of(&p).calls, [32]);
                let (ct2, k2) = key.public_key().encapsulate_with(&m).unwrap();
                assert_eq!((ct.to_bytes(), k.as_bytes()), (ct2.to_bytes(), k2.as_bytes()));
                assert_eq!(KemProvider::<$marker>::decapsulate(&p, &key, &ct).unwrap().as_bytes(), k.as_bytes());
            }

            #[test]
            fn round_trip_through_the_provider() {
                let mut p = EphemeralOnly::new(rand::rng());
                let key = p.generate::<$marker>().unwrap();
                let pk = p.public(&key).unwrap();
                assert_eq!(&pk, key.public_key());
                let (ct, k) = KemProvider::<$marker>::encapsulate(&mut p, &pk).unwrap();
                assert_eq!(KemProvider::<$marker>::decapsulate(&p, &key, &ct).unwrap().as_bytes(), k.as_bytes());
                let (ct2, k2) = KemProvider::<$marker>::encapsulate(&mut p, &pk).unwrap();
                assert_ne!(ct, ct2);
                assert_ne!(k.as_bytes(), k2.as_bytes());
            }

            /// `SecretKey` and `ProviderExt` resolve the curve from the key.
            #[test]
            fn key_names_its_curve() {
                fn curve_of<K: SecretKey>(_: &K) -> &'static str {
                    <K::Curve as Curve>::NAME
                }
                let key = $private::from_seed(&seed(11)).unwrap();
                assert_eq!(curve_of(&key), <$marker as Curve>::NAME);
            }

            /// Implicit rejection: a tampered ciphertext decapsulates, without
            /// error, to a secret that is deterministic per key and ciphertext
            /// and bound to the key pair (the `KemCurve` requirement).
            #[test]
            fn implicit_rejection_is_silent_and_key_bound() {
                let p = EphemeralOnly::new(rand::rng());
                let a = $private::from_seed(&seed(12)).unwrap();
                let b = $private::from_seed(&seed(13)).unwrap();
                let (ct, k) = a.public_key().encapsulate_with(&[1; 32]).unwrap();
                let mut bad = *ct.to_bytes();
                bad[0] ^= 1;
                let bad = $ciphertext::from(bad);
                let ka = KemProvider::<$marker>::decapsulate(&p, &a, &bad).unwrap();
                assert_ne!(ka.as_bytes(), k.as_bytes());
                assert_eq!(ka.as_bytes(), KemProvider::<$marker>::decapsulate(&p, &a, &bad).unwrap().as_bytes());
                let kb = KemProvider::<$marker>::decapsulate(&p, &b, &bad).unwrap();
                assert_ne!(ka.as_bytes(), kb.as_bytes());
            }

            /// The limit of the `KemCurve` binding requirement, as documented
            /// there and on `from_seed`: seeds that share `z` give the same
            /// secret for a ciphertext both keys reject, and seeds that share
            /// `d` give the same public key and so the same secret for every
            /// valid ciphertext. A seed differing in both halves gives neither.
            #[test]
            fn seeds_sharing_a_half_are_not_independent() {
                let p = EphemeralOnly::new(rand::rng());
                let base = seed(15);
                let (mut other_d, mut other_z, mut other_both) = (base, base, base);
                other_d[..32].copy_from_slice(&seed(16)[..32]);
                other_z[32..].copy_from_slice(&seed(17)[32..]);
                other_both.copy_from_slice(&seed(18));
                let decaps = |s: &[u8; 64], ct: &$ciphertext| {
                    let key = $private::from_seed(s).unwrap();
                    *KemProvider::<$marker>::decapsulate(&p, &key, ct).unwrap().as_bytes()
                };
                let key = $private::from_seed(&base).unwrap();
                let (valid, k) = key.public_key().encapsulate_with(&[2; 32]).unwrap();
                let rejected = $ciphertext::from([7; $ct_len]);

                // Same `z`, different `d`: different public keys, same
                // rejection secret.
                let same_z = $private::from_seed(&other_d).unwrap();
                assert_ne!(same_z.public_key(), key.public_key());
                assert_eq!(decaps(&base, &rejected), decaps(&other_d, &rejected));
                assert_ne!(decaps(&other_d, &valid), *k.as_bytes());

                // Same `d`, different `z`: different seeds, same public key,
                // same secret for a valid ciphertext, different rejection.
                let same_d = $private::from_seed(&other_z).unwrap();
                assert_eq!(same_d.public_key(), key.public_key());
                assert_eq!(decaps(&other_z, &valid), *k.as_bytes());
                assert_ne!(decaps(&base, &rejected), decaps(&other_z, &rejected));

                // Both halves different: both secrets differ.
                assert_ne!(decaps(&base, &rejected), decaps(&other_both, &rejected));
                assert_ne!(decaps(&other_both, &valid), *k.as_bytes());
            }

            /// Every rejection `from_bytes` documents, with its variant.
            #[test]
            fn public_key_rejections_pinned() {
                let good = *$private::from_seed(&seed(14)).unwrap().public_key().to_bytes();
                let err = |b: &[u8]| $public::from_bytes(b).unwrap_err();
                for len in [0, 1, $ek_len - 1, $ek_len + 1, $other_ek_len] {
                    let mut b = good.to_vec();
                    b.resize(len, 0);
                    assert_eq!(err(&b), Error::InvalidPublicKeyLength, "len {len}");
                    assert_eq!(
                        <$marker as Curve>::public_key_from_bytes(&b).unwrap_err(),
                        Error::InvalidPublicKeyLength
                    );
                }
                for value in [3329u16, 3330, 4095] {
                    let mut b = good;
                    set_first_coefficient(&mut b, value);
                    assert_eq!(err(&b), Error::PublicKeyNotReduced, "first = {value}");
                    let mut b = good;
                    set_last_coefficient(&mut b, value);
                    assert_eq!(err(&b), Error::PublicKeyNotReduced, "last = {value}");
                }
                // q - 1 is reduced, and rho (the last 32 bytes) is unconstrained.
                let mut b = good;
                set_first_coefficient(&mut b, 3328);
                set_last_coefficient(&mut b, 3328);
                b[$ek_len - 32..].fill(0xff);
                assert_eq!($public::from_bytes(&b).unwrap().to_bytes(), &b);
            }

            #[test]
            fn ciphertext_is_checked_by_length_only() {
                for len in [0, $ct_len - 1, $ct_len + 1, $other_ct_len] {
                    if len == $ct_len {
                        continue;
                    }
                    let b = vec![0u8; len];
                    assert_eq!($ciphertext::from_bytes(&b).unwrap_err(), Error::InvalidCiphertextLength);
                    assert_eq!(
                        <$marker as KemCurve>::ciphertext_from_bytes(&b).unwrap_err(),
                        Error::InvalidCiphertextLength
                    );
                }
                for fill in [0x00u8, 0xff] {
                    let b = [fill; $ct_len];
                    assert_eq!($ciphertext::from_bytes(&b).unwrap().to_bytes(), &b);
                    assert_eq!($ciphertext::from(b).as_ref(), &b[..]);
                }
            }

            /// The secret half is wiped in place when it drops: the seed and
            /// the expanded key both (the integration test `mlkem_heap` checks
            /// the same through the allocator, on the real drop path).
            #[test]
            fn secret_wiped_on_drop() {
                use core::mem::MaybeUninit;
                let key = $private::from_seed(&seed(15)).unwrap();
                let mut slot = MaybeUninit::new(Wiped::new(Secret {
                    seed: *key.to_seed(),
                    expanded: key.secret.expanded.clone(),
                }));
                let len = size_of::<Wiped<Secret<mlkem::$cx_dk>>>();
                assert_eq!(len, 64 + mlkem::$cx_dk::LENGTH, "no padding to miss");
                let read = |slot: &mut MaybeUninit<Wiped<Secret<mlkem::$cx_dk>>>| -> Vec<u8> {
                    let p = slot.as_mut_ptr().cast::<u8>();
                    (0..len)
                        .map(|i| {
                            // SAFETY: `i < len`, the size of the slot's
                            // storage, which stays ours; `Secret` is plain
                            // bytes with no padding (asserted above), written
                            // by `new` and, after the drop, by its wipe, so
                            // each byte is initialised.
                            unsafe { p.add(i).read_volatile() }
                        })
                        .collect()
                };
                assert!(read(&mut slot).windows(64).any(|w| w == seed(15)));
                // SAFETY: initialised above, dropped exactly once.
                unsafe { slot.assume_init_drop() };
                assert!(read(&mut slot).iter().all(|&b| b == 0));
            }

            /// Which buffers each operation wipes, in order, by size: removing
            /// any one `Wiped` or `WipeInPlace` turns this red.
            #[test]
            fn wipes_pinned() {
                // What `cryptoxide` returns: `(ek, dk)` from key generation,
                // `(ct, K)` from encapsulation, `K` from decapsulation.
                let pair = $ek_len + mlkem::$cx_dk::LENGTH;
                let enc = $ct_len + 32;
                let block = SEED + mlkem::$cx_dk::LENGTH;
                let s = seed(18);
                let (d, z) = s.split_at(32);
                let mut p = provider(Recorder::new(&[d, z, d, z, &[9; 32]]));
                wipe_log::take();

                let eph = CryptoKeyProvider::<$marker>::generate_ephemeral_key(&mut p).unwrap();
                assert_eq!(wipe_log::take(), [pair, SEED], "ephemeral: key pair, then the d ‖ z draw");
                let key = p.generate::<$marker>().unwrap();
                assert_eq!(
                    wipe_log::take(),
                    [32, enc, 32, 32, 32, pair, SEED],
                    "static: the test's encapsulation (K buffer, (ct, K)), its decapsulation \
                     (K buffer, K) and its coins; key pair; d ‖ z"
                );
                let (ct, k) = KemProvider::<$marker>::encapsulate(&mut p, key.public_key()).unwrap();
                assert_eq!(wipe_log::take(), [32, enc, 32], "encapsulate: K buffer, (ct, K), then m");
                let k2 = KemProvider::<$marker>::decapsulate(&p, &key, &ct).unwrap();
                assert_eq!(k.as_bytes(), k2.as_bytes());
                assert_eq!(wipe_log::take(), [32, 32], "decapsulate: K buffer, then K");
                drop(eph);
                assert_eq!(wipe_log::take(), [block], "key drop: seed and expanded key");
                drop($private::from_seed(&s).unwrap());
                assert_eq!(
                    wipe_log::take(),
                    [32, enc, 32, 32, 32, pair, block],
                    "import: the test, key pair, key drop"
                );
            }

            /// A duplicate is the same key: same seed, same public key, and the
            /// same secret from every ciphertext, valid or tampered — in a
            /// heap allocation of its own.
            #[test]
            fn duplicate_is_the_same_key() {
                let key = $private::from_seed(&seed(22)).unwrap();
                let dup = key.duplicate();
                assert_eq!(dup.to_seed(), key.to_seed());
                assert_eq!(dup.public_key(), key.public_key());
                assert_eq!(dup.secret.expanded.as_ref(), key.secret.expanded.as_ref());
                assert!(!core::ptr::eq(&*dup.secret, &*key.secret), "a separate allocation");
                let (ct, k) = key.public_key().encapsulate_with(&[4; 32]).unwrap();
                assert_eq!(dup.decapsulate(&ct).as_bytes(), k.as_bytes());
                for at in [0, $ct_len / 2, $ct_len - 1] {
                    let mut bad = *ct.to_bytes();
                    bad[at] ^= 0x80;
                    let bad = $ciphertext::from(bad);
                    let rejected = key.decapsulate(&bad);
                    assert_ne!(rejected.as_bytes(), k.as_bytes());
                    assert_eq!(dup.decapsulate(&bad).as_bytes(), rejected.as_bytes());
                }
                // A duplicate of a duplicate is still the same key.
                assert_eq!(dup.duplicate().decapsulate(&ct).as_bytes(), k.as_bytes());
            }

            /// Duplicating recomputes nothing: no pairwise consistency test,
            /// no RNG (the signature takes none), and no buffer wiped on the
            /// way.
            #[test]
            fn duplicate_runs_no_pct_and_draws_nothing() {
                let _: fn(&$private) -> $private = $private::duplicate;
                let key = $private::from_seed(&seed(23)).unwrap();
                let before = pct_runs();
                wipe_log::take();
                let dup = key.duplicate();
                assert_eq!(pct_runs(), before, "a duplicate is not re-checked");
                assert_eq!(wipe_log::take(), [] as [usize; 0], "no intermediate buffer");
                drop(dup);
            }

            /// The two keys are independent: either can be dropped first, the
            /// other still decapsulates, and each drop wipes its own block.
            #[test]
            fn duplicate_is_independent_of_its_source() {
                let block = SEED + mlkem::$cx_dk::LENGTH;
                for drop_source_first in [true, false] {
                    let key = $private::from_seed(&seed(24)).unwrap();
                    let (ct, k) = key.public_key().encapsulate_with(&[5; 32]).unwrap();
                    let rejected = *key.decapsulate(&$ciphertext::from([6; $ct_len])).as_bytes();
                    let dup = key.duplicate();
                    let (first, second) = if drop_source_first { (key, dup) } else { (dup, key) };
                    wipe_log::take();
                    drop(first);
                    assert_eq!(wipe_log::take(), [block], "the first drop wipes one block");
                    assert_eq!(second.to_seed(), &seed(24));
                    assert_eq!(second.decapsulate(&ct).as_bytes(), k.as_bytes());
                    assert_eq!(
                        second.decapsulate(&$ciphertext::from([6; $ct_len])).as_bytes(),
                        &rejected
                    );
                    wipe_log::take();
                    drop(second);
                    assert_eq!(wipe_log::take(), [block], "the second drop wipes the other");
                }
            }

            /// The coin buffers are wiped when an RNG panic unwinds through
            /// the draw, on every path that draws.
            #[test]
            fn coin_buffers_wiped_on_unwind() {
                use std::panic::{AssertUnwindSafe, catch_unwind};
                let key = $private::from_seed(&seed(19)).unwrap();
                for filled in [0, 1] {
                    for static_key in [false, true] {
                        wipe_log::take();
                        let r = catch_unwind(AssertUnwindSafe(|| {
                            let mut p = EphemeralOnly::new(PanicsAfter(filled));
                            if static_key {
                                CryptoKeyProvider::<$marker>::generate_static_key(&mut p)
                            } else {
                                CryptoKeyProvider::<$marker>::generate_ephemeral_key(&mut p)
                            }
                        }));
                        assert!(r.is_err());
                        assert_eq!(wipe_log::take(), [SEED], "d ‖ z after {filled} draws");
                    }
                }
                wipe_log::take();
                let r = catch_unwind(AssertUnwindSafe(|| {
                    let mut p = EphemeralOnly::new(PanicsAfter(0));
                    KemProvider::<$marker>::encapsulate(&mut p, key.public_key())
                }));
                assert!(r.is_err());
                assert_eq!(wipe_log::take(), [32], "m");
            }

            #[test]
            fn debug_and_display() {
                let key = $private::from_seed(&seed(16)).unwrap();
                let pk = key.public_key();
                assert_eq!(pk.to_string(), hex::encode(pk.to_bytes()));
                assert!(format!("{pk:?}").starts_with(concat!(stringify!($public), "(\"")));
                let ct = $ciphertext::from([7; $ct_len]);
                assert!(format!("{ct:?}").starts_with(concat!(stringify!($ciphertext), "(\"0707")));
            }

            proptest! {
                #![proptest_config(ProptestConfig::with_cases(16))]

                /// `from_bytes` never panics; whatever it accepts round-trips.
                #[test]
                fn public_key_from_bytes_never_panics(
                    bytes in proptest::collection::vec(any::<u8>(), 0..$ek_len + 8),
                ) {
                    if let Ok(pk) = $public::from_bytes(&bytes) {
                        prop_assert_eq!(&pk.to_bytes()[..], &bytes[..]);
                    }
                }

                /// Every seed gives a key that passes its own test, round-trips
                /// through its seed, and agrees with itself on a secret.
                #[test]
                fn any_seed_round_trips(s in any::<[u8; 32]>(), t in any::<[u8; 32]>(), m in any::<[u8; 32]>()) {
                    let mut full = [0u8; 64];
                    full[..32].copy_from_slice(&s);
                    full[32..].copy_from_slice(&t);
                    let key = $private::from_seed(&full).unwrap();
                    prop_assert_eq!(key.to_seed(), &full);
                    let again = $private::from_seed(key.to_seed()).unwrap();
                    prop_assert_eq!(again.public_key(), key.public_key());
                    // A generated public key always passes the §7.2 checks.
                    prop_assert!($public::from_bytes(key.public_key().as_ref()).is_ok());
                    let (ct, k) = key.public_key().encapsulate_with(&m).unwrap();
                    let back = key.decapsulate(&ct);
                    prop_assert_eq!(back.as_bytes(), k.as_bytes());
                }

                /// Changing any one byte of a valid ciphertext changes the secret.
                #[test]
                fn any_tamper_changes_the_secret(at in 0usize..$ct_len, flip in 1u8..=255) {
                    let key = $private::from_seed(&seed(17)).unwrap();
                    let (ct, k) = key.public_key().encapsulate_with(&[3; 32]).unwrap();
                    let mut bad = *ct.to_bytes();
                    bad[at] ^= flip;
                    let other = key.decapsulate(&$ciphertext::from(bad));
                    prop_assert_ne!(other.as_bytes(), k.as_bytes());
                }
            }
        }
    };
}

/// Borrow the RNG a provider owns (test-only access to its private field).
fn rng_of(p: &EphemeralOnly<Recorder>) -> &Recorder {
    p.rng_for_test()
}

per_set!(
    set768,
    MlKem768,
    MlKem768PublicKey,
    MlKem768PrivateKey,
    MlKem768Ciphertext,
    DecapsulationKey768,
    1184,
    1088,
    1568,
    1568
);
per_set!(
    set1024,
    MlKem1024,
    MlKem1024PublicKey,
    MlKem1024PrivateKey,
    MlKem1024Ciphertext,
    DecapsulationKey1024,
    1568,
    1568,
    1184,
    1088
);

/// The two parameter sets expand one seed to unrelated keys (FIPS 203
/// Appendix C.2): the set is part of the key's identity.
#[test]
fn one_seed_two_unrelated_keys() {
    let s = seed(20);
    let a = MlKem768PrivateKey::from_seed(&s).unwrap();
    let b = MlKem1024PrivateKey::from_seed(&s).unwrap();
    assert_ne!(
        a.public_key().as_ref()[..1184],
        b.public_key().as_ref()[..1184]
    );
}

/// Both markers are `KemCurve`s. That neither is a `DhCurve` is pinned at
/// compile time by the `compile_fail` doctests in `not_a_dh_curve`.
#[test]
fn markers_are_kem_curves() {
    fn is_kem<C: KemCurve>() {}
    is_kem::<MlKem768>();
    is_kem::<MlKem1024>();
}

/// The in-crate half of the seal (the other half is the `compile_fail`
/// doctest in `not_a_dh_curve`, which shows outside code cannot name
/// `kem_sealed::Sealed`): this only compiles while every `KemCurve` is
/// `Sealed`.
#[test]
fn kem_curve_is_sealed() {
    fn sealed<C: crate::curve::kem_sealed::Sealed>() {}
    fn every_kem_curve_is_sealed<C: KemCurve>() {
        sealed::<C>();
    }
    every_kem_curve_is_sealed::<MlKem768>();
    every_kem_curve_is_sealed::<MlKem1024>();
}

/// The error mapping from `cryptoxide`'s encapsulation-key errors.
#[test]
fn error_mapping_pinned() {
    assert_eq!(
        Error::from_ek(mlkem::Error::InvalidModulus),
        Error::PublicKeyNotReduced
    );
    assert_eq!(
        Error::from_ek(mlkem::Error::InvalidLength),
        Error::InvalidPublicKeyLength
    );
    assert_eq!(
        Error::from_ek(mlkem::Error::InvalidHash),
        Error::InvalidPublicKeyLength
    );
}
