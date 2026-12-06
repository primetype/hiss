//! Compile-time pins: a [`SharedKemKey`](super::SharedKemKey) handle and its
//! [`SharedKemStatic`](super::SharedKemStatic) owner are not `Clone`, so a new
//! holder of a shared static key is always a visible call to `handle()`;
//! they are `Send` and `Sync` only when the key is `Send + Sync`; and
//! [`SharedKem`](super::SharedKem) is KEM-only.
//!
//! Private, so it renders nowhere; rustdoc still runs these examples under
//! `cargo test`. On a stable toolchain rustdoc checks only that a
//! `compile_fail` case fails, not the error code it names, so each case has
//! a twin that compiles with the same types in the same position: a failure
//! for an unrelated reason (a typo, a moved path) shows up as the twin
//! failing, not as a silent pass. The unit tests pin the same two `Clone`
//! facts with a compile-time assertion that does not depend on rustdoc.
//!
//! The handle is not `Clone`, over either parameter set:
//!
//! ```compile_fail,E0277
//! use hiss::curve::mlkem::MlKem768PrivateKey;
//! use hiss::provider::SharedKemKey;
//! fn c<T: Clone>() {}
//! c::<SharedKemKey<MlKem768PrivateKey>>();
//! ```
//!
//! ```
//! use hiss::curve::mlkem::MlKem768PrivateKey;
//! use hiss::provider::SharedKemKey;
//! fn s<T: Send + Sync>() {}
//! s::<SharedKemKey<MlKem768PrivateKey>>();
//! ```
//!
//! ```compile_fail,E0277
//! use hiss::curve::mlkem::MlKem1024PrivateKey;
//! use hiss::provider::SharedKemKey;
//! fn c<T: Clone>() {}
//! c::<SharedKemKey<MlKem1024PrivateKey>>();
//! ```
//!
//! ```
//! use hiss::curve::mlkem::MlKem1024PrivateKey;
//! use hiss::provider::SharedKemKey;
//! fn s<T: Send + Sync>() {}
//! s::<SharedKemKey<MlKem1024PrivateKey>>();
//! ```
//!
//! Neither is the owner:
//!
//! ```compile_fail,E0277
//! use hiss::curve::mlkem::MlKem1024PrivateKey;
//! use hiss::provider::SharedKemStatic;
//! fn c<T: Clone>() {}
//! c::<SharedKemStatic<MlKem1024PrivateKey>>();
//! ```
//!
//! ```
//! use hiss::curve::mlkem::MlKem1024PrivateKey;
//! use hiss::provider::SharedKemStatic;
//! fn s<T: Send + Sync>() {}
//! s::<SharedKemStatic<MlKem1024PrivateKey>>();
//! ```
//!
//! Nor is either one `Clone` over a key type that is `Clone` itself, which
//! is what a `#[derive(Clone)]` on them would make it (the ML-KEM keys above
//! are not `Clone`, so they cannot tell the two apart):
//!
//! ```compile_fail,E0277
//! use hiss::provider::SharedKemKey;
//! fn c<T: Clone>() {}
//! c::<SharedKemKey<()>>();
//! ```
//!
//! ```compile_fail,E0277
//! use hiss::provider::SharedKemStatic;
//! fn c<T: Clone>() {}
//! c::<SharedKemStatic<()>>();
//! ```
//!
//! ```
//! use hiss::provider::{SharedKemKey, SharedKemStatic};
//! fn c<T: Clone>() {}
//! fn s<T: Send + Sync>() {}
//! c::<()>();
//! s::<SharedKemKey<()>>();
//! s::<SharedKemStatic<()>>();
//! ```
//!
//! The habitual `.clone()` on a handle does not compile either:
//!
//! ```compile_fail,E0599
//! use hiss::curve::mlkem::MlKem768PrivateKey;
//! use hiss::provider::SharedKemStatic;
//! let server = SharedKemStatic::new(MlKem768PrivateKey::from_seed(&[7; 64]).unwrap());
//! let h = server.handle();
//! let _ = h.clone();
//! ```
//!
//! ```
//! use hiss::curve::mlkem::MlKem768PrivateKey;
//! use hiss::provider::SharedKemStatic;
//! let server = SharedKemStatic::new(MlKem768PrivateKey::from_seed(&[7; 64]).unwrap());
//! let h = server.handle();
//! let _ = server.handle();
//! drop(h);
//! ```
//!
//! A handle or owner over a key that is not `Sync` (here `Cell`) or not
//! `Send` (here `Rc`) is neither `Send` nor `Sync`: no `unsafe impl` lifts
//! the key's own bounds.
//!
//! ```compile_fail,E0277
//! use hiss::provider::SharedKemKey;
//! fn s<T: Send>() {}
//! s::<SharedKemKey<std::cell::Cell<u8>>>();
//! ```
//!
//! ```compile_fail,E0277
//! use hiss::provider::SharedKemStatic;
//! fn s<T: Sync>() {}
//! s::<SharedKemStatic<std::rc::Rc<u8>>>();
//! ```
//!
//! ```
//! use hiss::provider::{SharedKemKey, SharedKemStatic};
//! fn s<T: Send + Sync>() {}
//! s::<SharedKemKey<u8>>();
//! s::<SharedKemStatic<u8>>();
//! ```
//!
//! KEM-only: the wrapper is not a Diffie–Hellman provider, even over an
//! inner provider that is one.
//!
//! ```compile_fail,E0277
//! use hiss::noise::X25519;
//! use hiss::provider::{DhProvider, EphemeralOnly, SharedKem};
//! fn d<P: DhProvider<X25519>>() {}
//! d::<SharedKem<EphemeralOnly<rand::rngs::StdRng>>>();
//! ```
//!
//! ```
//! use hiss::noise::X25519;
//! use hiss::provider::{DhProvider, EphemeralOnly};
//! fn d<P: DhProvider<X25519>>() {}
//! d::<EphemeralOnly<rand::rngs::StdRng>>();
//! ```
//!
//! It is a KEM provider for both parameter sets:
//!
//! ```
//! use hiss::noise::{MlKem768, MlKem1024};
//! use hiss::provider::{EphemeralOnly, KemProvider, SharedKem};
//! fn k<P: KemProvider<MlKem768> + KemProvider<MlKem1024>>() {}
//! k::<SharedKem<EphemeralOnly<rand::rngs::StdRng>>>();
//! ```
