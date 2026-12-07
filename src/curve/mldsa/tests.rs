//! Unit tests for the ML-DSA primitive layer. The third-party vectors are in
//! the sibling `wycheproof` and `acvp` modules.

use super::*;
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
}

impl rand_core::TryRng for Recorder {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("ML-DSA draws whole byte blocks")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("ML-DSA draws whole byte blocks")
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

/// A generator that panics on its first request.
struct Panics;

impl rand_core::TryRng for Panics {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("ML-DSA draws whole byte blocks")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("ML-DSA draws whole byte blocks")
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
        panic!("generator failure (test)")
    }
}
impl rand_core::TryCryptoRng for Panics {}

thread_local! {
    /// How many pairwise consistency tests this thread has run.
    static PCT_RUNS: Cell<usize> = const { Cell::new(0) };
}

/// Called by `pairwise_consistency` under `cfg(test)`.
pub(super) fn note_pct_run() {
    PCT_RUNS.with(|c| c.set(c.get() + 1));
}

fn pct_runs() -> usize {
    PCT_RUNS.with(Cell::get)
}

fn seed(byte: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = byte.wrapping_add(i as u8);
    }
    s
}

crate::mldsa_context! {
    /// A domain of the tests.
    struct Release = b"example.org/release/v1";
}

crate::mldsa_context! {
    /// Another domain of the tests, with other bytes.
    struct Audit = b"example.org/audit/v1";
}

crate::mldsa_context! {
    /// A second type with `Release`'s bytes: the same domain.
    struct ReleaseAgain = b"example.org/release/v1";
}

crate::mldsa_context! {
    /// The longest context the declaring macro accepts.
    struct Longest = &[0x41; 255];
}

/// A domain type that derives nothing.
struct Bare;
impl MlDsaContext for Bare {
    const CONTEXT: &'static [u8] = b"example.org/bare/v1";
}

macro_rules! per_set {
    ($m:ident, $marker:ident, $public:ident, $private:ident, $signature:ident, $cx_sk:ident, $keypair:ident,
     $pk_len:literal, $sig_len:literal, $sk_len:literal,
     $other_public:ident, $other_signature:ident, $other_pk_len:literal, $other_sig_len:literal) => {
        mod $m {
            use super::*;

            /// One signature per set, made once, for the tests that only
            /// read it.
            fn signed() -> &'static ($private, $signature<Release>) {
                static ONCE: std::sync::OnceLock<($private, $signature<Release>)> =
                    std::sync::OnceLock::new();
                ONCE.get_or_init(|| {
                    let key = $private::from_seed(&seed(40)).unwrap();
                    let sig = key.sign_under::<Release>(b"message", &[7; 32]).unwrap();
                    (key, sig)
                })
            }

            /// The constants, against literals written here (FIPS 204 Table
            /// 2), not against the macro's own arguments; and the layout.
            #[test]
            fn sizes_names_and_layout_pinned() {
                assert_eq!(
                    <$marker<Release> as Curve>::NAME,
                    stringify!($marker).to_uppercase()
                );
                assert_eq!(<$marker<NoContext> as Curve>::PUBLIC_KEY_SIZE, $pk_len);
                assert_eq!(<$marker<NoContext> as Curve>::PRIVATE_KEY_SIZE, 32);
                assert_eq!($public::SIZE, $pk_len);
                assert_eq!($signature::<Release>::SIZE, $sig_len);
                assert_eq!($private::SEED_SIZE, 32);
                assert_eq!(mldsa::$cx_sk::LENGTH, $sk_len);
                // Keys and signatures move as pointers: no key material and no
                // signature is held inline.
                assert_eq!(size_of::<$public>(), size_of::<usize>());
                assert_eq!(size_of::<$signature<Release>>(), size_of::<usize>());
                assert_eq!(size_of::<$private>(), 2 * size_of::<usize>());
                assert_eq!(size_of::<$marker<Release>>(), 0);
                // The secret block is the seed and the expanded key and
                // nothing else, behind one `Wiped`.
                assert_eq!(size_of::<Wiped<Secret<mldsa::$cx_sk>>>(), 32 + $sk_len);
                assert_eq!(align_of::<Wiped<Secret<mldsa::$cx_sk>>>(), 1);
                let key = $private::from_seed(&seed(1)).unwrap();
                let _: &Box<Wiped<Secret<mldsa::$cx_sk>>> = &key.secret;
            }

            /// `generate` draws the 32-byte seed in one request, uses it as
            /// ξ unchanged, and runs the pairwise consistency test, which
            /// draws nothing.
            #[test]
            fn generate_draws_the_seed_once() {
                let s = seed(7);
                let mut rng = Recorder::new(&[&s]);
                let before = pct_runs();
                let key = $private::generate(&mut rng).unwrap();
                assert_eq!(pct_runs(), before + 1, "a generated key is checked");
                assert_eq!(rng.calls, [32], "one 32-byte request");
                assert_eq!(key.seed(), &s, "the drawn bytes are ξ");
                assert_eq!(
                    key.public_key(),
                    $private::from_seed(&s).unwrap().public_key()
                );
            }

            /// `from_seed` runs the pairwise consistency test once and draws
            /// nothing (it has no generator to draw from).
            #[test]
            fn from_seed_runs_the_pct() {
                let before = pct_runs();
                let _key = $private::from_seed(&seed(4)).unwrap();
                assert_eq!(pct_runs(), before + 1);
            }

            /// A key whose public half belongs to another seed fails the
            /// pairwise consistency test.
            #[test]
            fn pct_rejects_a_mismatched_pair() {
                let mut key = $private::expand(&seed(5));
                assert_eq!(key.pairwise_consistency(), Ok(()));
                key.public = $private::expand(&seed(6)).public;
                assert_eq!(key.pairwise_consistency(), Err(Error::PairwiseConsistency));
            }

            /// The pairwise consistency test's signature is FIPS 204's
            /// deterministic one, under this crate's own context.
            #[test]
            fn pct_signs_deterministically_under_its_own_context() {
                let key = $private::from_seed(&seed(8)).unwrap();
                let a = key
                    .sign_with_context(PCT_CONTEXT, PCT_MESSAGE, &PCT_RND)
                    .unwrap();
                let b = key
                    .secret
                    .expanded
                    .sign_deterministic(PCT_MESSAGE, PCT_CONTEXT)
                    .unwrap();
                assert_eq!(&a[..], &b.bytes()[..]);
                assert!(
                    key.public_key()
                        .verify_with_context(PCT_CONTEXT, &a[..], PCT_MESSAGE)
                );
                assert!(
                    !key.public_key()
                        .verify_with_context(b"", &a[..], PCT_MESSAGE)
                );
                assert!(PCT_CONTEXT.starts_with(b"hiss/"));
            }

            /// A seed round-trips, and the expanded key is the one
            /// `cryptoxide` derives from it.
            #[test]
            fn from_seed_and_seed() {
                let s = seed(9);
                let key = $private::from_seed(&s).unwrap();
                assert_eq!(key.seed(), &s);
                let (vk, sk) = mldsa::$keypair(&s);
                assert_eq!(key.public_key().as_bytes(), vk.bytes());
                assert_eq!(key.secret.expanded.bytes(), sk.bytes());
                let again = $private::from_seed(key.seed()).unwrap();
                assert_eq!(again.public_key(), key.public_key());
            }

            /// A signature verifies under its own domain and its own message
            /// only.
            #[test]
            fn round_trip() {
                let (key, sig) = signed();
                assert!(key.public_key().verify(sig, b"message"));
                assert!(key.public_key().verify(sig, b"message".to_vec()));
                assert!(!key.public_key().verify(sig, b"massage"));
                assert!(!key.public_key().verify(sig, b""));
                let other = $private::from_seed(&seed(41)).unwrap();
                assert!(!other.public_key().verify(sig, b"message"));
                // Through bytes, as a verifier receives them.
                let pk = $public::from_bytes(key.public_key().as_ref()).unwrap();
                let back = $signature::<Release>::from_bytes(sig.as_ref()).unwrap();
                assert_eq!(&back, sig);
                assert!(pk.verify(&back, b"message"));
                // The empty message is a message.
                let empty = key.sign_under::<Release>(b"", &[1; 32]).unwrap();
                assert!(key.public_key().verify(&empty, b""));
                assert!(!key.public_key().verify(&empty, b"\0"));
            }

            /// Context separation lies in the bytes: relabelled to a domain
            /// with other bytes a signature does not verify, relabelled to a
            /// domain with the same bytes it does.
            #[test]
            fn context_separation_is_in_the_bytes() {
                let (key, sig) = signed();
                let as_audit = $signature::<Audit>::from_bytes(sig.as_ref()).unwrap();
                assert!(!key.public_key().verify(&as_audit, b"message"));
                let as_none = $signature::<NoContext>::from_bytes(sig.as_ref()).unwrap();
                assert!(!key.public_key().verify(&as_none, b"message"));
                let as_longest = $signature::<Longest>::from_bytes(sig.as_ref()).unwrap();
                assert!(!key.public_key().verify(&as_longest, b"message"));
                let as_again = $signature::<ReleaseAgain>::from_bytes(sig.as_ref()).unwrap();
                assert!(key.public_key().verify(&as_again, b"message"));
            }

            /// One key signs under several domains, `NoContext` included
            /// when it is named, and the domains do not cross. The typed
            /// route and the run-time-context route agree.
            #[test]
            fn one_key_many_domains() {
                let key = $private::from_seed(&seed(10)).unwrap();
                let pk = key.public_key();
                let r = key.sign_under::<Release>(b"m", &[2; 32]).unwrap();
                let a = key.sign_under::<Audit>(b"m", &[2; 32]).unwrap();
                let n = key.sign_under::<NoContext>(b"m", &[2; 32]).unwrap();
                let l = key.sign_under::<Longest>(b"m", &[2; 32]).unwrap();
                let b = key.sign_under::<Bare>(b"m", &[2; 32]).unwrap();
                assert!(pk.verify(&r, b"m") && pk.verify(&a, b"m") && pk.verify(&n, b"m"));
                assert!(pk.verify(&l, b"m") && pk.verify(&b, b"m"));
                assert_ne!(r.as_ref(), a.as_ref());
                assert_ne!(r.as_ref(), n.as_ref());
                for (sig, ctx) in [
                    (r.as_ref(), Release::CONTEXT),
                    (a.as_ref(), Audit::CONTEXT),
                    (n.as_ref(), NoContext::CONTEXT),
                    (l.as_ref(), Longest::CONTEXT),
                    (b.as_ref(), Bare::CONTEXT),
                ] {
                    assert!(pk.verify_with_context(ctx, sig, b"m"));
                    let raw = key.sign_with_context(ctx, b"m", &[2; 32]).unwrap();
                    assert_eq!(&raw[..], sig);
                }
                assert!(!pk.verify_with_context(Audit::CONTEXT, r.as_ref(), b"m"));
            }

            /// `rnd` enters the signature: two values give two signatures,
            /// both valid; the same value gives the same signature.
            #[test]
            fn rnd_enters_the_signature() {
                let key = $private::from_seed(&seed(11)).unwrap();
                let a = key.sign_under::<Release>(b"m", &[3; 32]).unwrap();
                let b = key.sign_under::<Release>(b"m", &[4; 32]).unwrap();
                let c = key.sign_under::<Release>(b"m", &[3; 32]).unwrap();
                assert_ne!(a, b);
                assert_eq!(a, c);
                assert!(key.public_key().verify(&a, b"m") && key.public_key().verify(&b, b"m"));
                // `rnd` of zeros is FIPS 204's deterministic variant.
                let d = key.sign_under::<Release>(b"m", &[0; 32]).unwrap();
                let e = key
                    .secret
                    .expanded
                    .sign_deterministic(b"m", Release::CONTEXT)
                    .unwrap();
                assert_eq!(d.as_ref(), &e.bytes()[..]);
            }

            /// The crate-private entries refuse what FIPS 204 refuses: a
            /// context over 255 bytes, and a signature of another length.
            #[test]
            fn crate_private_entries_refuse_bad_inputs() {
                let (key, sig) = signed();
                assert_eq!(
                    key.sign_with_context(&[0x41; 256], b"m", &[0; 32])
                        .unwrap_err(),
                    Error::Signing
                );
                assert!(key.sign_with_context(&[0x41; 255], b"m", &[0; 32]).is_ok());
                let pk = key.public_key();
                assert!(pk.verify_with_context(Release::CONTEXT, sig.as_ref(), b"message"));
                let mut long = sig.as_ref().to_vec();
                long.push(0);
                assert!(!pk.verify_with_context(Release::CONTEXT, &long, b"message"));
                assert!(!pk.verify_with_context(Release::CONTEXT, &sig.as_ref()[1..], b"message"));
                assert!(!pk.verify_with_context(&[0x41; 256], sig.as_ref(), b"message"));
            }

            /// Length rejections, pinned to their variants and the length
            /// each carries; any other byte string of the right length is
            /// accepted by `from_bytes`.
            #[test]
            fn length_rejections_pinned() {
                for len in [0, 1, $pk_len - 1, $pk_len + 1, $other_pk_len] {
                    assert_eq!(
                        $public::from_bytes(&vec![0; len]).unwrap_err(),
                        Error::InvalidPublicKeyLength(len),
                        "{len}"
                    );
                    assert_eq!(
                        <$marker<Release> as Curve>::public_key_from_bytes(&vec![0; len])
                            .unwrap_err(),
                        Error::InvalidPublicKeyLength(len)
                    );
                }
                for len in [0, 1, $sig_len - 1, $sig_len + 1, $other_sig_len] {
                    assert_eq!(
                        $signature::<Release>::from_bytes(&vec![0; len]).unwrap_err(),
                        Error::InvalidSignatureLength(len),
                        "{len}"
                    );
                }
                // The all-zero public key is well formed; it verifies nothing
                // made here.
                let zero = $public::from_bytes(&[0; $pk_len]).unwrap();
                assert!(!zero.verify(&signed().1, b"message"));
                let zero_sig = $signature::<Release>::from_bytes(&[0; $sig_len]).unwrap();
                assert!(!signed().0.public_key().verify(&zero_sig, b"message"));
            }

            /// The other set's bytes, of every kind, are refused by length.
            #[test]
            fn the_other_sets_bytes_are_refused() {
                let other = $other_public::from_bytes(&[0; $other_pk_len]).unwrap();
                assert_eq!(
                    $public::from_bytes(other.as_ref()).unwrap_err(),
                    Error::InvalidPublicKeyLength($other_pk_len)
                );
                let other_sig =
                    $other_signature::<Release>::from_bytes(&[0; $other_sig_len]).unwrap();
                assert_eq!(
                    $signature::<Release>::from_bytes(other_sig.as_ref()).unwrap_err(),
                    Error::InvalidSignatureLength($other_sig_len)
                );
            }

            /// The secret half is wiped in place when it drops: the seed and
            /// the expanded key both.
            #[test]
            fn secret_wiped_on_drop() {
                use core::mem::MaybeUninit;
                let key = $private::from_seed(&seed(15)).unwrap();
                let mut slot = MaybeUninit::new(Wiped::new(Secret {
                    seed: *key.seed(),
                    expanded: key.secret.expanded.clone(),
                }));
                let len = size_of::<Wiped<Secret<mldsa::$cx_sk>>>();
                assert_eq!(len, 32 + $sk_len, "no padding to miss");
                let read = |slot: &mut MaybeUninit<Wiped<Secret<mldsa::$cx_sk>>>| -> Vec<u8> {
                    let p = slot.as_mut_ptr().cast::<u8>();
                    (0..len)
                        // SAFETY: `slot` is initialised (or, after the drop,
                        // still allocated), and `i < len`, its size;
                        // `Secret` is plain bytes with no padding.
                        .map(|i| unsafe { p.add(i).read_volatile() })
                        .collect()
                };
                assert!(read(&mut slot).windows(32).any(|w| w == seed(15)));
                // SAFETY: initialised above, dropped exactly once.
                unsafe { slot.assume_init_drop() };
                assert!(read(&mut slot).iter().all(|&b| b == 0));
            }

            /// Which buffers each operation wipes, in order, by size: removing
            /// any one `Wiped` or `WipeInPlace` turns this red.
            #[test]
            fn wipes_pinned() {
                let block = 32 + $sk_len;
                let s = seed(18);
                wipe_log::take();
                let key = $private::generate(Recorder::new(&[&s])).unwrap();
                assert_eq!(
                    wipe_log::take(),
                    [$sk_len, 32],
                    "generate: the signing key cryptoxide returned, then the seed buffer"
                );
                let imported = $private::from_seed(&s).unwrap();
                assert_eq!(
                    wipe_log::take(),
                    [$sk_len],
                    "from_seed: the returned signing key"
                );
                let dup = key.duplicate();
                assert_eq!(
                    wipe_log::take(),
                    [] as [usize; 0],
                    "duplicate: no intermediate buffer"
                );
                let sig = key.sign_under::<Release>(b"m", &[5; 32]).unwrap();
                assert!(imported.public_key().verify(&sig, b"m"));
                assert_eq!(
                    wipe_log::take(),
                    [] as [usize; 0],
                    "signing and verifying wipe nothing here"
                );
                drop(key);
                assert_eq!(wipe_log::take(), [block], "key drop: seed and expanded key");
                drop(dup);
                assert_eq!(wipe_log::take(), [block], "duplicate drop: its own block");
                drop(imported);
                assert_eq!(wipe_log::take(), [block]);
            }

            /// The seed buffer is wiped when a panic in the generator unwinds
            /// through the draw.
            #[test]
            fn seed_buffer_wiped_on_unwind() {
                use std::panic::{AssertUnwindSafe, catch_unwind};
                wipe_log::take();
                let r = catch_unwind(AssertUnwindSafe(|| $private::generate(Panics)));
                assert!(r.is_err());
                assert_eq!(wipe_log::take(), [32], "the seed buffer");
            }

            /// A duplicate is the same key pair in an allocation of its own;
            /// it runs no pairwise consistency test and draws nothing (its
            /// signature takes no generator).
            #[test]
            fn duplicate_is_the_same_key() {
                let _: fn(&$private) -> $private = $private::duplicate;
                let key = $private::from_seed(&seed(22)).unwrap();
                let before = pct_runs();
                let dup = key.duplicate();
                assert_eq!(pct_runs(), before, "a duplicate is not re-checked");
                assert_eq!(dup.seed(), key.seed());
                assert_eq!(dup.public_key(), key.public_key());
                assert_eq!(dup.secret.expanded.bytes(), key.secret.expanded.bytes());
                assert!(
                    !core::ptr::eq(&*dup.secret, &*key.secret),
                    "a separate allocation"
                );
                let a = key.sign_under::<Release>(b"m", &[6; 32]).unwrap();
                let b = dup.sign_under::<Release>(b"m", &[6; 32]).unwrap();
                assert_eq!(a, b);
                assert_eq!(dup.duplicate().seed(), key.seed());
            }

            /// The two keys are independent: either can be dropped first, and
            /// the other still signs.
            #[test]
            fn duplicate_is_independent_of_its_source() {
                let block = 32 + $sk_len;
                for drop_source_first in [true, false] {
                    let key = $private::from_seed(&seed(24)).unwrap();
                    let dup = key.duplicate();
                    let (first, second) = if drop_source_first {
                        (key, dup)
                    } else {
                        (dup, key)
                    };
                    wipe_log::take();
                    drop(first);
                    assert_eq!(wipe_log::take(), [block], "the first drop wipes one block");
                    assert_eq!(second.seed(), &seed(24));
                    let sig = second.sign_under::<Release>(b"m", &[7; 32]).unwrap();
                    assert!(second.public_key().verify(&sig, b"m"));
                    wipe_log::take();
                    drop(second);
                    assert_eq!(wipe_log::take(), [block], "the second drop wipes the other");
                }
            }

            /// `Display` of the public key is hex; `Debug` of public values is
            /// the type name around the hex. (The private key's redacted
            /// `Debug` is checked by `tests/private_key_debug.rs`, which sees
            /// the library built without `cfg(test)`.)
            #[test]
            fn debug_and_display() {
                let (key, sig) = signed();
                let pk = key.public_key();
                assert_eq!(pk.to_string(), hex::encode(pk.as_bytes()));
                assert_eq!(
                    format!("{pk:?}"),
                    format!("{}(\"{}\")", stringify!($public), hex::encode(pk.as_ref()))
                );
                assert_eq!(
                    format!("{sig:?}"),
                    format!(
                        "{}(\"{}\")",
                        stringify!($signature),
                        hex::encode(sig.as_ref())
                    )
                );
                assert_eq!(
                    format!("{:?}", $marker::<Bare>::default()),
                    stringify!($marker)
                );
            }

            /// The markers and the signature type need nothing of the domain:
            /// a domain type that derives nothing still gives `Debug + Clone +
            /// Copy + Default` markers and `Clone + Eq + Hash + Debug`
            /// signatures. Keys and signatures are `Send + Sync`.
            #[test]
            fn impls_need_nothing_of_the_domain() {
                fn marker<T: fmt::Debug + Clone + Copy + Default>() {}
                fn signature<T: fmt::Debug + Clone + Eq + Hash + AsRef<[u8]> + Send + Sync>() {}
                fn public<
                    T: fmt::Debug + fmt::Display + Clone + Ord + Hash + AsRef<[u8]> + Send + Sync,
                >() {
                }
                fn private<T: fmt::Debug + Send + Sync>() {}
                fn signing<C: SigningCurve>() {}
                marker::<$marker<Bare>>();
                signature::<$signature<Bare>>();
                public::<$public>();
                private::<$private>();
                signing::<$marker<Bare>>();
                signing::<$marker<NoContext>>();
                let s = $signature::<Bare>::from_bytes(&[1; $sig_len]).unwrap();
                let mut set = std::collections::HashSet::new();
                set.insert(s.clone());
                assert!(set.contains(&s));
            }

            proptest! {
                #![proptest_config(ProptestConfig::with_cases(16))]

                /// `from_bytes` never panics; whatever it accepts round-trips.
                #[test]
                fn from_bytes_never_panics(
                    bytes in proptest::collection::vec(any::<u8>(), 0..$sig_len + 8),
                ) {
                    if let Ok(pk) = $public::from_bytes(&bytes) {
                        prop_assert_eq!(&pk.as_bytes()[..], &bytes[..]);
                    }
                    if let Ok(sig) = $signature::<Release>::from_bytes(&bytes) {
                        prop_assert_eq!(&sig.as_bytes()[..], &bytes[..]);
                    }
                }

                /// Every seed gives a key that passes its own test and
                /// round-trips through its seed.
                #[test]
                fn any_seed_round_trips(s in any::<[u8; 32]>()) {
                    let key = $private::from_seed(&s).unwrap();
                    prop_assert_eq!(key.seed(), &s);
                    let again = $private::from_seed(key.seed()).unwrap();
                    prop_assert_eq!(again.public_key(), key.public_key());
                }

                /// A signature with any one bit changed does not verify. A
                /// smoke test that the encoding is canonical, nothing more.
                #[test]
                fn any_one_bit_flip_fails(bit in 0usize..$sig_len * 8) {
                    let (key, sig) = signed();
                    let mut bad = *sig.as_bytes();
                    bad[bit / 8] ^= 1 << (bit % 8);
                    let bad = $signature::<Release>::from_bytes(&bad).unwrap();
                    prop_assert!(!key.public_key().verify(&bad, b"message"));
                }
            }
        }
    };
}

per_set!(
    set87,
    MlDsa87,
    MlDsa87PublicKey,
    MlDsa87PrivateKey,
    MlDsa87Signature,
    SigningKey87,
    keypair87,
    2592,
    4627,
    4896,
    MlDsa65PublicKey,
    MlDsa65Signature,
    1952,
    3309
);
per_set!(
    set65,
    MlDsa65,
    MlDsa65PublicKey,
    MlDsa65PrivateKey,
    MlDsa65Signature,
    SigningKey65,
    keypair65,
    1952,
    3309,
    4032,
    MlDsa87PublicKey,
    MlDsa87Signature,
    2592,
    4627
);

/// One seed gives two unrelated key pairs (FIPS 204 Algorithm 6 mixes `k`
/// and `ℓ` into the seed hash): the set is part of the key's identity.
#[test]
fn one_seed_two_unrelated_keys() {
    let s = seed(20);
    let a = MlDsa87PrivateKey::from_seed(&s).unwrap();
    let b = MlDsa65PrivateKey::from_seed(&s).unwrap();
    assert_ne!(a.public_key().as_ref()[..1952], b.public_key().as_ref()[..]);
    assert_ne!(
        a.secret.expanded.bytes()[..4032],
        b.secret.expanded.bytes()[..]
    );
}

/// The names and sizes of the two sets, side by side, against literals.
#[test]
fn the_two_sets_differ_everywhere() {
    assert_eq!(<MlDsa87<NoContext> as Curve>::NAME, "MLDSA87");
    assert_eq!(<MlDsa65<NoContext> as Curve>::NAME, "MLDSA65");
    assert_eq!(
        (MlDsa87PublicKey::SIZE, MlDsa65PublicKey::SIZE),
        (2592, 1952)
    );
    assert_eq!(
        (
            MlDsa87Signature::<NoContext>::SIZE,
            MlDsa65Signature::<NoContext>::SIZE
        ),
        (4627, 3309)
    );
    assert_eq!(
        (MlDsa87PrivateKey::SEED_SIZE, MlDsa65PrivateKey::SEED_SIZE),
        (32, 32)
    );
}

/// The context declarations: the declaring macro, `NoContext`, and the
/// compile-time check `context::<D>()` performs.
#[test]
fn contexts_pinned() {
    assert_eq!(MAX_CONTEXT_SIZE, 255);
    assert_eq!(NoContext::CONTEXT, b"");
    assert_eq!(context::<NoContext>(), b"");
    assert_eq!(context::<Release>(), b"example.org/release/v1");
    assert_eq!(context::<Longest>().len(), 255);
    assert_eq!(context::<Bare>(), b"example.org/bare/v1");
    assert_eq!(format!("{:?}", Release), "Release");
    assert_eq!(Release, Release);
}

/// The error mapping from `cryptoxide`'s signing errors, and the messages.
#[test]
fn error_mapping_pinned() {
    assert_eq!(
        Error::from_signing(mldsa::SigningError::InvalidContextLength),
        Error::Signing
    );
    assert_eq!(
        Error::from_signing(mldsa::SigningError::SigningKeyInvalidRange),
        Error::Signing
    );
    assert_eq!(
        Error::InvalidPublicKeyLength(2591).to_string(),
        "invalid ML-DSA public key length: expected 2592 bytes (ML-DSA-87) or 1952 (ML-DSA-65), got 2591"
    );
    assert_eq!(
        Error::InvalidSignatureLength(3310).to_string(),
        "invalid ML-DSA signature length: expected 4627 bytes (ML-DSA-87) or 3309 (ML-DSA-65), got 3310"
    );
    assert_eq!(
        Error::PairwiseConsistency.to_string(),
        "ML-DSA key pair failed its pairwise consistency test"
    );
    assert_eq!(
        Error::GeneratorPoisoned.to_string(),
        "the signer's random generator panicked during an earlier draw"
    );
    assert_eq!(Error::Signing.to_string(), "ML-DSA signing failed");
}
