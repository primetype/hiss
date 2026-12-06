//! Unit tests for [`SharedKem`]: where the shared static key is wiped, observed
//! through `crate::zeroize::wipe_log` (which records every `Wiped` drop on the
//! current thread, by size), and that the wrapper only delegates.

use super::*;
use crate::curve::mlkem::{MlKem768, MlKem768PrivateKey, MlKem1024, MlKem1024PrivateKey};
use crate::provider::{EphemeralOnly, ProviderExt};
use crate::zeroize::wipe_log;
use rand::SeedableRng;
use rand::rngs::StdRng;

fn seed(byte: u8) -> [u8; 64] {
    let mut s = [0u8; 64];
    for (i, b) in s.iter_mut().enumerate() {
        *b = byte.wrapping_add(i as u8);
    }
    s
}

fn rng(seed: u64) -> StdRng {
    StdRng::seed_from_u64(seed)
}

fn send_sync<T: Send + Sync>() {}

/// Compile-time: neither the handle nor the owner is `Clone`, whatever the
/// key type. For a type that is `Clone`, both impls below apply and
/// `some_item` is ambiguous (E0283), so this module does not compile.
/// The ML-KEM keys are not `Clone` themselves, so their four lines catch only
/// an impl that makes the handle or owner `Clone` unconditionally; the last
/// four lines, over `()` and `String`, which are `Clone`, are the ones a
/// `#[derive(Clone)]` (`Clone` when the key is) would break. Independent of
/// rustdoc's `compile_fail`, whose error code a stable toolchain does not
/// check.
mod not_clone {
    use super::*;

    trait AmbiguousIfClone<A> {
        fn some_item() {}
    }
    impl<T: ?Sized> AmbiguousIfClone<()> for T {}
    #[allow(dead_code)]
    struct IsClone;
    impl<T: Clone> AmbiguousIfClone<IsClone> for T {}

    const _: fn() = || {
        let _ = <SharedKemKey<MlKem768PrivateKey> as AmbiguousIfClone<_>>::some_item;
        let _ = <SharedKemKey<MlKem1024PrivateKey> as AmbiguousIfClone<_>>::some_item;
        let _ = <SharedKemStatic<MlKem768PrivateKey> as AmbiguousIfClone<_>>::some_item;
        let _ = <SharedKemStatic<MlKem1024PrivateKey> as AmbiguousIfClone<_>>::some_item;
        // A key type that is `Clone`: what a derive would key on.
        let _ = <SharedKemKey<()> as AmbiguousIfClone<_>>::some_item;
        let _ = <SharedKemStatic<()> as AmbiguousIfClone<_>>::some_item;
        let _ = <SharedKemKey<String> as AmbiguousIfClone<_>>::some_item;
        let _ = <SharedKemStatic<String> as AmbiguousIfClone<_>>::some_item;
    };
}

macro_rules! per_set {
    ($m:ident, $marker:ident, $private:ident, $cx_dk:ident) => {
        mod $m {
            use super::*;

            /// The size `Wiped` records for a key's secret block: the seed
            /// and the expanded decapsulation key.
            const BLOCK: usize = 64 + cryptoxide::mlkem::$cx_dk::LENGTH;

            fn key(byte: u8) -> $private {
                let k = $private::from_seed(&seed(byte)).unwrap();
                wipe_log::take();
                k
            }

            /// Statement 1: the key's secret block is wiped exactly once, at
            /// the drop of its last holder, whichever that is, and at no
            /// other drop.
            #[test]
            fn last_holder_wipes_once() {
                // The owner dropped first, then the handles in order.
                let server = SharedKemStatic::new(key(1));
                assert!(wipe_log::take().is_empty(), "new wipes nothing");
                let hs: Vec<_> = (0..3).map(|_| server.handle()).collect();
                assert!(wipe_log::take().is_empty(), "handle wipes nothing");
                drop(server);
                assert!(wipe_log::take().is_empty(), "retired, still held");
                let mut hs = hs.into_iter();
                drop(hs.next());
                drop(hs.next());
                assert!(wipe_log::take().is_empty(), "one holder left");
                drop(hs.next());
                assert_eq!(wipe_log::take(), [BLOCK], "the last holder wipes");

                // The owner dropped last.
                let server = SharedKemStatic::new(key(2));
                let hs: Vec<_> = (0..3).map(|_| server.handle()).collect();
                drop(hs);
                assert!(wipe_log::take().is_empty(), "the owner still holds it");
                drop(server);
                assert_eq!(wipe_log::take(), [BLOCK]);

                // Handles dropped in reverse order, the owner in the middle.
                let server = SharedKemStatic::new(key(3));
                let mut hs: Vec<_> = (0..3).map(|_| server.handle()).collect();
                drop(hs.pop());
                drop(server);
                drop(hs.pop());
                assert!(wipe_log::take().is_empty());
                drop(hs.pop());
                assert_eq!(wipe_log::take(), [BLOCK]);

                // No handle ever made: the owner is the last holder.
                drop(SharedKemStatic::new(key(4)));
                assert_eq!(wipe_log::take(), [BLOCK]);
            }

            /// An owner made from a handle shares the same key and is one more
            /// holder: handles can still be made after the first owner is
            /// gone, and the key is wiped only when both owners and every
            /// handle are gone.
            #[test]
            fn an_owner_from_a_handle_is_one_more_holder() {
                let first = SharedKemStatic::new(key(5));
                let second = first.handle().into_shared();
                assert!(Arc::ptr_eq(&first.key, &second.key), "the same key");
                let h1 = first.handle();
                drop(first);
                assert!(wipe_log::take().is_empty(), "the second owner holds it");
                let h2 = second.handle();
                assert!(core::ptr::eq(h1.key(), h2.key()));
                drop(second);
                drop(h1);
                assert!(wipe_log::take().is_empty(), "a handle holds it");
                drop(h2);
                assert_eq!(wipe_log::take(), [BLOCK]);
            }

            /// Statement 1, threads: the wipe runs once, on whichever thread
            /// drops the last holder (`wipe_log` is per thread).
            #[test]
            fn last_holder_wipes_on_its_own_thread() {
                let server = SharedKemStatic::new(key(6));
                let (a, b, c) = (server.handle(), server.handle(), server.handle());
                drop(server);
                std::thread::scope(|s| {
                    let ta = s.spawn(move || {
                        drop(a);
                        wipe_log::take()
                    });
                    let tb = s.spawn(move || {
                        drop(b);
                        wipe_log::take()
                    });
                    assert!(ta.join().unwrap().is_empty());
                    assert!(tb.join().unwrap().is_empty());
                });
                drop(c);
                assert_eq!(
                    wipe_log::take(),
                    [BLOCK],
                    "the main thread dropped the last"
                );

                let server = SharedKemStatic::new(key(7));
                let last = server.handle();
                drop(server);
                assert!(wipe_log::take().is_empty());
                let seen = std::thread::scope(|s| {
                    s.spawn(move || {
                        drop(last);
                        wipe_log::take()
                    })
                    .join()
                    .unwrap()
                });
                assert_eq!(seen, [BLOCK], "the worker dropped the last");
                assert!(wipe_log::take().is_empty(), "and nothing here");
            }

            /// Sharing copies nothing: every holder reaches one key, and
            /// making an owner or a handle passes no buffer through a wipe.
            #[test]
            fn sharing_copies_nothing() {
                let server = SharedKemStatic::new(key(8));
                let (h1, h2) = (server.handle(), server.handle());
                assert!(core::ptr::eq(h1.key(), &*server.key));
                assert!(core::ptr::eq(h2.key(), &*server.key));
                let again = h1.into_shared();
                assert!(Arc::ptr_eq(&again.key, &server.key));
                assert!(wipe_log::take().is_empty());

                // A static generated through the wrapper is already shared:
                // `into_shared` keeps its allocation.
                let mut p = SharedKem::new(EphemeralOnly::new(rng(9)));
                let generated = p.generate::<$marker>().unwrap();
                let Repr::Shared(arc) = &generated.repr else {
                    panic!("a static is a handle");
                };
                let arc = Arc::clone(arc);
                let owner = generated.into_shared();
                assert!(Arc::ptr_eq(&owner.key, &arc));
                drop((h2, server, again, owner, arc));
            }

            /// The static is shared and the ephemeral owned; the ephemeral is
            /// wiped when its holder drops it, as with the inner provider.
            #[test]
            fn static_is_shared_and_ephemeral_owned() {
                let mut p = SharedKem::new(EphemeralOnly::new(rng(10)));
                let s = p.generate::<$marker>().unwrap();
                assert!(matches!(s.repr, Repr::Shared(_)));
                let e = p.generate_ephemeral::<$marker>().unwrap();
                assert!(matches!(e.repr, Repr::Owned(_)));
                wipe_log::take();
                drop(e);
                assert_eq!(wipe_log::take(), [BLOCK]);
                drop(s);
                assert_eq!(wipe_log::take(), [BLOCK]);

                // An ephemeral turned into an owner is moved, not copied.
                let e = p.generate_ephemeral::<$marker>().unwrap();
                wipe_log::take();
                let owner = e.into_shared();
                assert!(wipe_log::take().is_empty());
                drop(owner);
                assert_eq!(wipe_log::take(), [BLOCK]);
            }

            /// Every operation is the inner provider's: the same keys from the
            /// same randomness, the same encapsulation, the same secret from a
            /// valid and from a tampered ciphertext, and the same wipes — the
            /// wrapper passes no buffer of its own through one.
            #[test]
            fn delegates_exactly() {
                let mut bare = EphemeralOnly::new(rng(11));
                let mut wrapped = SharedKem::new(EphemeralOnly::new(rng(11)));

                let k_bare = bare.generate::<$marker>().unwrap();
                let w_bare = wipe_log::take();
                let k_wrap = wrapped.generate::<$marker>().unwrap();
                assert_eq!(wipe_log::take(), w_bare, "static generation");
                assert_eq!(k_wrap.key().to_seed(), k_bare.to_seed());
                assert_eq!(wrapped.public(&k_wrap).unwrap(), *k_bare.public_key());

                let e_bare = bare.generate_ephemeral::<$marker>().unwrap();
                let w_bare = wipe_log::take();
                let e_wrap = wrapped.generate_ephemeral::<$marker>().unwrap();
                assert_eq!(wipe_log::take(), w_bare, "ephemeral generation");
                assert_eq!(
                    CryptoKeyProvider::<$marker>::public_key(&wrapped, &e_wrap).unwrap(),
                    *e_bare.public_key()
                );

                let pk = k_bare.public_key().clone();
                let (ct_bare, ss_bare) =
                    KemProvider::<$marker>::encapsulate(&mut bare, &pk).unwrap();
                let w_bare = wipe_log::take();
                let (ct_wrap, ss_wrap) =
                    KemProvider::<$marker>::encapsulate(&mut wrapped, &pk).unwrap();
                assert_eq!(wipe_log::take(), w_bare, "encapsulation");
                assert_eq!(ct_wrap, ct_bare);
                assert_eq!(ss_wrap.as_bytes(), ss_bare.as_bytes());

                let server = k_wrap.into_shared();
                let h = server.handle();
                let mut tampered = ct_bare.to_bytes().to_owned();
                tampered[0] ^= 1;
                let tampered = <$marker as KemCurve>::ciphertext_from_bytes(&tampered).unwrap();
                for ct in [&ct_bare, &tampered] {
                    let d_bare = KemProvider::<$marker>::decapsulate(&bare, &k_bare, ct).unwrap();
                    let w_bare = wipe_log::take();
                    let d_wrap = KemProvider::<$marker>::decapsulate(&wrapped, &h, ct).unwrap();
                    assert_eq!(wipe_log::take(), w_bare, "decapsulation");
                    assert_eq!(d_wrap.as_bytes(), d_bare.as_bytes());
                }
                drop((e_wrap, e_bare, h, server, k_bare));
            }

            #[test]
            fn send_sync_bounds() {
                send_sync::<SharedKemKey<$private>>();
                send_sync::<SharedKemStatic<$private>>();
                send_sync::<SharedKem<EphemeralOnly<StdRng>>>();
                // The wrapper's private key satisfies the trait's `Send`.
                fn private_key_is_send<P: CryptoKeyProvider<$marker>>()
                where
                    P::PrivateKey: Send,
                {
                }
                private_key_is_send::<SharedKem<EphemeralOnly<StdRng>>>();
            }

            /// Under `cfg(test)` an ML-KEM key's own `Debug` prints its seed;
            /// the wrapper's does not delegate to it.
            #[test]
            fn debug_prints_no_key_material() {
                let mut p = SharedKem::new(EphemeralOnly::new(rng(12)));
                let server = SharedKemStatic::new(key(13));
                assert_eq!(format!("{server:?}"), "SharedKemStatic(..)");
                assert_eq!(format!("{:?}", server.handle()), "SharedKemKey(..)");
                let e = p.generate_ephemeral::<$marker>().unwrap();
                assert_eq!(format!("{e:?}"), "SharedKemKey(..)");
            }
        }
    };
}

per_set!(mlkem768, MlKem768, MlKem768PrivateKey, DecapsulationKey768);
per_set!(
    mlkem1024,
    MlKem1024,
    MlKem1024PrivateKey,
    DecapsulationKey1024
);
