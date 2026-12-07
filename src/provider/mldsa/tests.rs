//! Unit tests for [`MlDsaSigner`]: what it draws and when, what a generator
//! that panics or fails leaves behind, which buffers it wipes (observed
//! through `crate::zeroize::wipe_log`), and its auto traits. The vector
//! replays that go through it are in `crate::curve::mldsa`'s `acvp`,
//! `wycheproof` and `accumulated` modules.

use super::*;
use crate::curve::mldsa::NoContext;
use crate::provider::ProviderExt;
use crate::zeroize::wipe_log;
use core::task::{Context, Poll, Waker};
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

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

fn seed(byte: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() {
        *b = byte.wrapping_add(i as u8);
    }
    s
}

/// The length of every request a generator received, shared with the test so
/// that it can still be read once the signer that owns the generator is
/// gone, or poisoned.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<usize>>>);

impl Log {
    fn calls(&self) -> Vec<usize> {
        self.0.lock().unwrap().clone()
    }
}

/// Serves a fixed byte stream and logs every request; panics on the request
/// whose index (from 0) is `panic_on`, after logging it.
struct Scripted {
    bytes: Vec<u8>,
    pos: usize,
    log: Log,
    panic_on: Option<usize>,
}

impl Scripted {
    fn new(blocks: &[&[u8]], log: &Log) -> Self {
        Self {
            bytes: blocks.concat(),
            pos: 0,
            log: log.clone(),
            panic_on: None,
        }
    }

    fn panicking_on(mut self, request: usize) -> Self {
        self.panic_on = Some(request);
        self
    }
}

impl rand_core::TryRng for Scripted {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("ML-DSA draws whole byte blocks")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("ML-DSA draws whole byte blocks")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let request = {
            let mut log = self.log.0.lock().unwrap();
            log.push(dst.len());
            log.len() - 1
        };
        if self.panic_on == Some(request) {
            panic!("generator failure (test)");
        }
        let end = self.pos + dst.len();
        assert!(end <= self.bytes.len(), "script exhausted");
        dst.copy_from_slice(&self.bytes[self.pos..end]);
        self.pos = end;
        Ok(())
    }
}
impl rand_core::TryCryptoRng for Scripted {}

/// Returns the same 32 bytes for every request: a generator whose state was
/// cloned or restored.
struct Repeat([u8; 32]);

impl rand_core::TryRng for Repeat {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("ML-DSA draws whole byte blocks")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("ML-DSA draws whole byte blocks")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        dst.copy_from_slice(&self.0[..dst.len()]);
        Ok(())
    }
}
impl rand_core::TryCryptoRng for Repeat {}

/// A fallible generator whose every request fails, as an operating-system
/// source can. `rand_core::UnwrapErr` turns it into a `CryptoRng` that
/// panics on the failure, which is the only way a `CryptoRng` can fail.
struct Fails(Log);

#[derive(Debug)]
struct SourceDown;

impl core::fmt::Display for SourceDown {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("entropy source unavailable (test)")
    }
}

impl core::error::Error for SourceDown {}

impl rand_core::TryRng for Fails {
    type Error = SourceDown;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("ML-DSA draws whole byte blocks")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("ML-DSA draws whole byte blocks")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.0.lock().unwrap().push(dst.len());
        Err(SourceDown)
    }
}
impl rand_core::TryCryptoRng for Fails {}

/// Poll a future once: the signer's futures do their work and resolve on the
/// first poll.
fn ready<F: core::future::Future>(f: F) -> F::Output {
    let mut f = core::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("MlDsaSigner resolves immediately"),
    }
}

/// Every operation of a poisoned signer, both sets, sync and async: each
/// must return `GeneratorPoisoned` without calling the generator.
fn assert_poisoned<R: CryptoRng + Send>(signer: &mut MlDsaSigner<R>, log: &Log) {
    let calls = log.calls();
    let k87 = MlDsa87PrivateKey::from_seed(&seed(1)).unwrap();
    let k65 = MlDsa65PrivateKey::from_seed(&seed(1)).unwrap();
    let poisoned = Err(Error::GeneratorPoisoned);
    assert_eq!(
        SigningProvider::<MlDsa87<Release>>::sign(&*signer, &k87, b"m").map(drop),
        poisoned
    );
    assert_eq!(
        SigningProvider::<MlDsa65<Release>>::sign(&*signer, &k65, b"m").map(drop),
        poisoned
    );
    assert_eq!(
        ready(SigningProviderAsync::<MlDsa87<Release>>::sign_async(
            &*signer, &k87, b"m"
        ))
        .map(drop),
        poisoned
    );
    assert_eq!(signer.generate::<MlDsa87<Release>>().map(drop), poisoned);
    assert_eq!(signer.generate::<MlDsa65<Release>>().map(drop), poisoned);
    assert_eq!(
        signer.generate_ephemeral::<MlDsa87<NoContext>>().map(drop),
        poisoned
    );
    assert_eq!(
        ready(CryptoKeyProviderAsync::<MlDsa65<Release>>::generate_static_key_async(signer))
            .map(drop),
        poisoned
    );
    assert_eq!(
        ready(CryptoKeyProviderAsync::<MlDsa87<Release>>::generate_ephemeral_key_async(signer))
            .map(drop),
        poisoned
    );
    // Reading a public key draws nothing and still works.
    assert_eq!(
        CryptoKeyProvider::<MlDsa87<Release>>::public_key(&*signer, &k87).as_ref(),
        Ok(k87.public_key())
    );
    assert_eq!(log.calls(), calls, "the generator is not called again");
}

macro_rules! per_set {
    ($m:ident, $marker:ident, $public:ident, $private:ident, $signature:ident, $sig_len:literal,
     $sk_len:literal) => {
        mod $m {
            use super::*;

            /// Key generation is one 32-byte request, used as ξ unchanged,
            /// through every entry: `generate`, `generate_ephemeral`, and the
            /// two async mirrors. Each signature is one 32-byte request.
            /// Reading a public key draws nothing.
            #[test]
            fn draw_counts() {
                let log = Log::default();
                let (a, b, c, d) = (seed(1), seed(2), seed(3), seed(4));
                let mut signer =
                    MlDsaSigner::new(Scripted::new(&[&a, &b, &c, &d, &[5; 32], &[6; 32]], &log));
                let k1 = signer.generate::<$marker<Release>>().unwrap();
                assert_eq!(log.calls(), [32]);
                let k2 = signer.generate_ephemeral::<$marker<NoContext>>().unwrap();
                let k3 = ready(
                    CryptoKeyProviderAsync::<$marker<Audit>>::generate_static_key_async(
                        &mut signer,
                    ),
                )
                .unwrap();
                let k4 = ready(
                    CryptoKeyProviderAsync::<$marker<Audit>>::generate_ephemeral_key_async(
                        &mut signer,
                    ),
                )
                .unwrap();
                assert_eq!(log.calls(), [32; 4], "one 32-byte request per key");
                for (k, s) in [(&k1, a), (&k2, b), (&k3, c), (&k4, d)] {
                    assert_eq!(k.to_seed(), &s, "the drawn bytes are ξ");
                    assert_eq!(
                        k.public_key(),
                        $private::from_seed(&s).unwrap().public_key()
                    );
                }
                let pk = CryptoKeyProvider::<$marker<Release>>::public_key(&signer, &k1).unwrap();
                assert_eq!(&pk, k1.public_key());
                assert_eq!(log.calls(), [32; 4], "a public key draws nothing");
                let s1 = SigningProvider::<$marker<Release>>::sign(&signer, &k1, b"m").unwrap();
                assert_eq!(log.calls(), [32; 5], "one 32-byte request per signature");
                let s2 = ready(SigningProviderAsync::<$marker<Release>>::sign_async(
                    &signer, &k1, b"m",
                ))
                .unwrap();
                assert_eq!(log.calls(), [32; 6]);
                // The drawn bytes are the signature's `rnd`, sync and async.
                assert_eq!(s1, k1.sign_under::<Release>(b"m", &[5; 32]).unwrap());
                assert_eq!(s2, k1.sign_under::<Release>(b"m", &[6; 32]).unwrap());
                let rng = signer.into_inner().unwrap();
                assert_eq!(rng.pos, 6 * 32, "the generator comes back where it stopped");
            }

            /// With a working generator, two signatures of one message differ,
            /// and both verify.
            #[test]
            fn two_signatures_of_one_message_differ_and_both_verify() {
                let mut signer = MlDsaSigner::new(StdRng::seed_from_u64(1));
                let key = signer.generate::<$marker<Release>>().unwrap();
                let a = SigningProvider::<$marker<Release>>::sign(&signer, &key, b"m").unwrap();
                let b = SigningProvider::<$marker<Release>>::sign(&signer, &key, b"m").unwrap();
                assert_ne!(a, b);
                assert!(key.public_key().verify(&a, b"m"));
                assert!(key.public_key().verify(&b, b"m"));
                // Through bytes, as a verifier receives them.
                let pk = $public::from_bytes(key.public_key().as_ref()).unwrap();
                let back = $signature::<Release>::from_bytes(a.as_ref()).unwrap();
                assert!(pk.verify(&back, b"m"));
                assert!(!pk.verify(&back, b"n"));
            }

            /// A generator that returns the same bytes twice yields the same
            /// signature for the same message, and a different one for another
            /// message; all of them verify. Over zeros the signature is FIPS
            /// 204's deterministic one.
            #[test]
            fn a_repeating_generator_repeats_the_signature() {
                let key = $private::from_seed(&seed(7)).unwrap();
                let signer = MlDsaSigner::new(Repeat([9; 32]));
                let a = SigningProvider::<$marker<Release>>::sign(&signer, &key, b"m").unwrap();
                let b = SigningProvider::<$marker<Release>>::sign(&signer, &key, b"m").unwrap();
                let c = SigningProvider::<$marker<Release>>::sign(&signer, &key, b"n").unwrap();
                assert_eq!(a, b);
                assert_ne!(a.as_ref(), c.as_ref());
                assert!(key.public_key().verify(&a, b"m") && key.public_key().verify(&c, b"n"));
                let zeros = MlDsaSigner::new(Repeat([0; 32]));
                let d = SigningProvider::<$marker<Release>>::sign(&zeros, &key, b"m").unwrap();
                let deterministic = key
                    .sign_with_context(Release::CONTEXT, b"m", &[0; 32])
                    .unwrap();
                assert_eq!(d.to_bytes(), &*deterministic);
            }

            /// The domain is the scheme's: one key signs under several, and
            /// under `NoContext` when it is named. A signature relabelled to a
            /// domain with other bytes does not verify; relabelled to a domain
            /// with the same bytes, it does.
            #[test]
            fn one_key_signs_under_every_domain_it_names() {
                let mut signer = MlDsaSigner::new(StdRng::seed_from_u64(2));
                let key = signer.generate::<$marker<Release>>().unwrap();
                let pk = key.public_key();
                let r = SigningProvider::<$marker<Release>>::sign(&signer, &key, b"m").unwrap();
                let a = SigningProvider::<$marker<Audit>>::sign(&signer, &key, b"m").unwrap();
                let n = SigningProvider::<$marker<NoContext>>::sign(&signer, &key, b"m").unwrap();
                assert!(pk.verify(&r, b"m") && pk.verify(&a, b"m") && pk.verify(&n, b"m"));
                let r_as_audit = $signature::<Audit>::from_bytes(r.as_ref()).unwrap();
                assert!(!pk.verify(&r_as_audit, b"m"));
                let n_as_release = $signature::<Release>::from_bytes(n.as_ref()).unwrap();
                assert!(!pk.verify(&n_as_release, b"m"));
                let r_as_again = $signature::<ReleaseAgain>::from_bytes(r.as_ref()).unwrap();
                assert!(pk.verify(&r_as_again, b"m"));
            }

            /// What each operation wipes, in order, by size: generation the
            /// signing key `cryptoxide` returned and then the seed buffer, a
            /// signature its `rnd` buffer.
            #[test]
            fn wipes_pinned() {
                let log = Log::default();
                let mut signer = MlDsaSigner::new(Scripted::new(&[&seed(8), &[1; 32]], &log));
                wipe_log::take();
                let key = signer.generate::<$marker<Release>>().unwrap();
                assert_eq!(
                    wipe_log::take(),
                    [$sk_len, 32],
                    "generate: the returned signing key, then the seed buffer"
                );
                let _ = SigningProvider::<$marker<Release>>::sign(&signer, &key, b"m").unwrap();
                assert_eq!(wipe_log::take(), [32], "sign: the rnd buffer");
                drop(key);
                assert_eq!(wipe_log::take(), [32 + $sk_len], "key drop: its block");
            }

            /// The `rnd` buffer is wiped when a panic in the generator unwinds
            /// through a signature's draw, and the seed buffer when it unwinds
            /// through key generation.
            #[test]
            fn buffers_wiped_on_unwind() {
                let key = $private::from_seed(&seed(9)).unwrap();
                let log = Log::default();
                let signer = MlDsaSigner::new(Scripted::new(&[], &log).panicking_on(0));
                wipe_log::take();
                let r = catch_unwind(AssertUnwindSafe(|| {
                    SigningProvider::<$marker<Release>>::sign(&signer, &key, b"m")
                }));
                assert!(r.is_err());
                assert_eq!(wipe_log::take(), [32], "the rnd buffer");
                let mut signer = MlDsaSigner::new(Scripted::new(&[], &log).panicking_on(1));
                let r = catch_unwind(AssertUnwindSafe(|| signer.generate::<$marker<Release>>()));
                assert!(r.is_err());
                assert_eq!(wipe_log::take(), [32], "the seed buffer");
            }

            /// The signature is the one `sign_under` makes with the drawn
            /// `rnd`, and its length is the set's.
            #[test]
            fn signature_is_the_sets() {
                let key = $private::from_seed(&seed(10)).unwrap();
                let signer = MlDsaSigner::new(Repeat([3; 32]));
                let s = SigningProvider::<$marker<Release>>::sign(&signer, &key, b"").unwrap();
                assert_eq!(s.to_bytes().len(), $sig_len);
                assert!(key.public_key().verify(&s, b""));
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
    4627,
    4896
);
per_set!(
    set65,
    MlDsa65,
    MlDsa65PublicKey,
    MlDsa65PrivateKey,
    MlDsa65Signature,
    3309,
    4032
);

/// A panic in the generator during key generation unwinds that call; then
/// every later call that draws, both sets, sync and async, key generation
/// included, returns `GeneratorPoisoned` and the generator is not called
/// again; and `into_inner` returns `GeneratorPoisoned`.
#[test]
fn a_panic_during_key_generation_poisons_every_later_call() {
    let log = Log::default();
    let mut signer = MlDsaSigner::new(Scripted::new(&[], &log).panicking_on(0));
    let r = catch_unwind(AssertUnwindSafe(|| signer.generate::<MlDsa87<Release>>()));
    assert!(r.is_err(), "the panicking call unwinds");
    assert_eq!(log.calls(), [32]);
    assert_poisoned(&mut signer, &log);
    assert_eq!(signer.into_inner().map(drop), Err(Error::GeneratorPoisoned));
    assert_eq!(log.calls(), [32], "one request in all");
}

/// The same for a panic during a signature's draw: the signer does not sign
/// without drawing, and does not fall back to deterministic signing.
#[test]
fn a_panic_during_signing_poisons_every_later_call() {
    let log = Log::default();
    let key = MlDsa65PrivateKey::from_seed(&seed(2)).unwrap();
    let mut signer = MlDsaSigner::new(Scripted::new(&[], &log).panicking_on(0));
    let r = catch_unwind(AssertUnwindSafe(|| {
        SigningProvider::<MlDsa65<Release>>::sign(&signer, &key, b"m")
    }));
    assert!(r.is_err(), "the panicking call unwinds");
    assert_poisoned(&mut signer, &log);
    assert_eq!(signer.into_inner().map(drop), Err(Error::GeneratorPoisoned));
    assert_eq!(log.calls(), [32], "one request in all");
}

/// Two good draws, then a panicking third: the first two calls succeed, and
/// the signer is poisoned from the third on.
#[test]
fn a_panic_after_good_draws_poisons_every_later_call() {
    let log = Log::default();
    let mut signer = MlDsaSigner::new(Scripted::new(&[&seed(3), &[4; 32]], &log).panicking_on(2));
    let key = signer.generate::<MlDsa87<Release>>().unwrap();
    let s = SigningProvider::<MlDsa87<Release>>::sign(&signer, &key, b"m").unwrap();
    assert!(key.public_key().verify(&s, b"m"));
    let r = catch_unwind(AssertUnwindSafe(|| {
        SigningProvider::<MlDsa87<Release>>::sign(&signer, &key, b"m")
    }));
    assert!(r.is_err());
    assert_eq!(log.calls(), [32; 3]);
    assert_poisoned(&mut signer, &log);
    assert_eq!(signer.into_inner().map(drop), Err(Error::GeneratorPoisoned));
    assert_eq!(log.calls(), [32; 3]);
}

/// A generator whose source fails, behind `rand_core::UnwrapErr`: the failure
/// is a panic in the draw, so it unwinds that call and poisons the signer
/// exactly as a panicking generator does.
#[test]
fn a_failing_generator_poisons_every_later_call() {
    let log = Log::default();
    let mut signer = MlDsaSigner::new(rand_core::UnwrapErr(Fails(log.clone())));
    let r = catch_unwind(AssertUnwindSafe(|| signer.generate::<MlDsa65<NoContext>>()));
    let message = r.err().and_then(|p| p.downcast::<String>().ok()).unwrap();
    assert!(message.contains("entropy source unavailable"), "{message}");
    assert_poisoned(&mut signer, &log);
    assert_eq!(signer.into_inner().map(drop), Err(Error::GeneratorPoisoned));
    assert_eq!(log.calls(), [32]);
}

/// A signer that never panicked gives its generator back.
#[test]
fn into_inner_returns_the_generator() {
    let signer = MlDsaSigner::new(Repeat([7; 32]));
    assert_eq!(signer.into_inner().unwrap().0, [7; 32]);
}

/// Two threads sign through one shared signer.
#[test]
fn two_threads_sign_through_one_signer() {
    let mut signer = MlDsaSigner::new(StdRng::seed_from_u64(3));
    let key = signer.generate::<MlDsa87<Release>>().unwrap();
    let signatures: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..2)
            .map(|_| {
                s.spawn(|| SigningProvider::<MlDsa87<Release>>::sign(&signer, &key, b"m").unwrap())
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_ne!(signatures[0], signatures[1]);
    assert!(signatures.iter().all(|s| key.public_key().verify(s, b"m")));
}

/// `Debug` names the type and prints nothing of the generator.
#[test]
fn debug_prints_no_generator() {
    let signer = MlDsaSigner::new(Repeat([0xab; 32]));
    assert_eq!(format!("{signer:?}"), "MlDsaSigner { .. }");
}

/// The auto traits: `Send` and `Sync` when the generator is `Send`, and the
/// futures of the async mirrors `Send` with them. The negative half is in
/// `auto_traits_pinned` below.
#[test]
fn send_sync_and_send_futures() {
    fn send_sync<T: Send + Sync>() {}
    fn send<T: Send>(_: &T) {}
    send_sync::<MlDsaSigner<StdRng>>();
    let mut signer = MlDsaSigner::new(StdRng::seed_from_u64(4));
    let key = MlDsa87PrivateKey::from_seed(&seed(5)).unwrap();
    let f = SigningProviderAsync::<MlDsa87<Release>>::sign_async(&signer, &key, b"m");
    send(&f);
    assert!(ready(f).is_ok());
    let g = CryptoKeyProviderAsync::<MlDsa65<Release>>::generate_static_key_async(&mut signer);
    send(&g);
    assert!(ready(g).is_ok());
}

/// Compile-time: the signer is never `Clone`, not even over a generator that
/// is (`StdRng`); and over a generator that is not `Send` (`ThreadRng`) it is
/// neither `Send` nor `Sync`. For a type with the trait, both impls apply
/// and `some_item` is ambiguous (E0283), so this module does not compile.
mod auto_traits_pinned {
    use super::*;

    trait AmbiguousIfClone<A> {
        fn some_item() {}
    }
    impl<T: ?Sized> AmbiguousIfClone<()> for T {}
    #[allow(dead_code)]
    struct IsClone;
    impl<T: Clone> AmbiguousIfClone<IsClone> for T {}

    trait AmbiguousIfSend<A> {
        fn some_item() {}
    }
    impl<T: ?Sized> AmbiguousIfSend<()> for T {}
    #[allow(dead_code)]
    struct IsSend;
    impl<T: Send> AmbiguousIfSend<IsSend> for T {}

    trait AmbiguousIfSync<A> {
        fn some_item() {}
    }
    impl<T: ?Sized> AmbiguousIfSync<()> for T {}
    #[allow(dead_code)]
    struct IsSync;
    impl<T: Sync> AmbiguousIfSync<IsSync> for T {}

    const _: fn() = || {
        let _ = <MlDsaSigner<StdRng> as AmbiguousIfClone<_>>::some_item;
        let _ = <MlDsaSigner<rand::rngs::ThreadRng> as AmbiguousIfSend<_>>::some_item;
        let _ = <MlDsaSigner<rand::rngs::ThreadRng> as AmbiguousIfSync<_>>::some_item;
    };
}
