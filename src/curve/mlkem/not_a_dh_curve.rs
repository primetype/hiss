//! Compile-time pins: the ML-KEM markers cannot reach the Noise engine.
//!
//! Private, so it renders nowhere; rustdoc still runs these examples under
//! `cargo test`. On a stable toolchain rustdoc checks only that a
//! `compile_fail` case fails, not the error code it names, so each case but
//! the sealing one has a twin that compiles with a DH curve (or the matching
//! parameter set) in the same position: a failure for an unrelated reason (a
//! typo, a moved path) shows up as the twin failing, not as a silent pass.
//!
//! A `noise!` suite over an ML-KEM marker does not compile: the generated
//! state machines require a [`DhProvider`](crate::provider::DhProvider) for
//! the suite's curve, and [`Protocol`](crate::noise::Protocol) requires a
//! [`DhCurve`](crate::curve::DhCurve).
//!
//! ```compile_fail,E0277
//! use hiss::curve::mlkem::MlKem768;
//! use hiss::noise::{ChaChaPoly, Sha256};
//! hiss::noise! {
//!     pub NN<MlKem768, ChaChaPoly, Sha256> {
//!         -> e
//!         <- e, ee
//!     }
//! }
//! fn main() {}
//! ```
//!
//! ```
//! use hiss::noise::{ChaChaPoly, Sha256, X25519};
//! hiss::noise! {
//!     pub NN<X25519, ChaChaPoly, Sha256> {
//!         -> e
//!         <- e, ee
//!     }
//! }
//! fn main() {}
//! ```
//!
//! ```compile_fail,E0277
//! use hiss::curve::mlkem::MlKem1024;
//! use hiss::noise::{ChaChaPoly, Noise, Protocol, Sha512, pattern::XX};
//! fn protocol<P: Protocol>() {}
//! protocol::<Noise<XX, MlKem1024, ChaChaPoly, Sha512>>();
//! ```
//!
//! ```
//! use hiss::noise::{ChaChaPoly, Noise, Protocol, Sha512, X448, pattern::XX};
//! fn protocol<P: Protocol>() {}
//! protocol::<Noise<XX, X448, ChaChaPoly, Sha512>>();
//! ```
//!
//! An ML-KEM private key is not a DH provider's key, for any provider.
//!
//! ```compile_fail,E0277
//! use hiss::curve::mlkem::MlKem768;
//! use hiss::provider::DhProvider;
//! fn dh<P: DhProvider<MlKem768>>() {}
//! ```
//!
//! ```
//! use hiss::noise::P256;
//! use hiss::provider::DhProvider;
//! fn dh<P: DhProvider<P256>>() {}
//! ```
//!
//! `KemCurve` is sealed: a type outside `hiss` cannot become a KEM curve,
//! because every `KemCurve` must implement `kem_sealed::Sealed`, which code
//! outside `hiss` cannot name. The first half is pinned inside the crate (the
//! `kem_curve_is_sealed` unit test only compiles while `Sealed` is a
//! supertrait); this pin is the second half, and stays meaningful whatever
//! items `KemCurve` gains.
//!
//! ```compile_fail,E0603
//! struct Toy;
//! impl hiss::curve::kem_sealed::Sealed for Toy {}
//! ```
//!
//! The two parameter sets do not mix: a 1024 ciphertext is not a 768
//! ciphertext, and a 768 key does not decapsulate one.
//!
//! ```compile_fail,E0308
//! use hiss::curve::mlkem::{MlKem768, MlKem768PrivateKey, MlKem1024Ciphertext};
//! use hiss::provider::{EphemeralOnly, KemProvider};
//! fn f(p: &EphemeralOnly<rand::rngs::ThreadRng>, k: &MlKem768PrivateKey, c: &MlKem1024Ciphertext) {
//!     let _ = KemProvider::<MlKem768>::decapsulate(p, k, c);
//! }
//! ```
//!
//! ```
//! use hiss::curve::mlkem::{MlKem768, MlKem768PrivateKey, MlKem768Ciphertext};
//! use hiss::provider::{EphemeralOnly, KemProvider};
//! fn f(p: &EphemeralOnly<rand::rngs::ThreadRng>, k: &MlKem768PrivateKey, c: &MlKem768Ciphertext) {
//!     let _ = KemProvider::<MlKem768>::decapsulate(p, k, c);
//! }
//! ```
