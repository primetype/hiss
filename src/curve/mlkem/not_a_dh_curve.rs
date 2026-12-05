//! Compile-time pins: the ML-KEM markers reach the Noise engine only through
//! KEM patterns, and DH curves only through DH patterns.
//!
//! Private, so it renders nowhere; rustdoc still runs these examples under
//! `cargo test`. On a stable toolchain rustdoc checks only that a
//! `compile_fail` case fails, not the error code it names, so each case but
//! the sealing one has a twin that compiles with the right family (or the
//! matching parameter set) in the same position: a failure for an unrelated
//! reason (a typo, a moved path) shows up as the twin failing, not as a
//! silent pass.
//!
//! A DH pattern over an ML-KEM marker does not compile. Spelled with the
//! marker's own name, `noise!` rejects the suite itself (a macro error, so
//! no error code):
//!
//! ```compile_fail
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
//! Spelled through an alias the macro cannot see through, the
//! [`Protocol`](crate::noise::Protocol) impl's family tie rejects it — a
//! DH pattern needs a [`DhCurve`](crate::curve::DhCurve):
//!
//! ```compile_fail,E0277
//! use hiss::curve::mlkem::MlKem768 as Kem;
//! use hiss::noise::{ChaChaPoly, Sha256};
//! hiss::noise! {
//!     pub NN<Kem, ChaChaPoly, Sha256> {
//!         -> e
//!         <- e, ee
//!     }
//! }
//! fn main() {}
//! ```
//!
//! ```
//! use hiss::noise::X25519 as Dh;
//! use hiss::noise::{ChaChaPoly, Sha256};
//! hiss::noise! {
//!     pub NN<Dh, ChaChaPoly, Sha256> {
//!         -> e
//!         <- e, ee
//!     }
//! }
//! fn main() {}
//! ```
//!
//! The same tie on a [`Noise`](crate::noise::Noise) descriptor, both ways:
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
//! ```compile_fail,E0277
//! use hiss::noise::{ChaChaPoly, Noise, Protocol, Sha512, X448, pattern::pq::PqXX};
//! fn protocol<P: Protocol>() {}
//! protocol::<Noise<PqXX, X448, ChaChaPoly, Sha512>>();
//! ```
//!
//! ```
//! use hiss::noise::{ChaChaPoly, MlKem1024, Noise, Protocol, Sha512, pattern::pq::PqXX};
//! fn protocol<P: Protocol>() {}
//! protocol::<Noise<PqXX, MlKem1024, ChaChaPoly, Sha512>>();
//! ```
//!
//! `noise_message_size!` sizes a DH token only over a DH curve. (The other
//! direction, a KEM token over a DH curve, is the compile-fail snapshot
//! `tests/ui_pq/message_size_family.rs`. This direction cannot be one:
//! rustc's diagnostic lists the types that implement `DhCurve`, and spells
//! one of them differently from one platform to the next.)
//!
//! ```compile_fail,E0277
//! use hiss::noise::{ChaChaPoly, MlKem768};
//! const DH_OVER_KEM: usize = hiss::noise_message_size!(
//!     curve: MlKem768,
//!     cipher: ChaChaPoly,
//!     has_psk: false,
//!     keyed: false,
//!     tokens: [E, Ee],
//! );
//! fn main() {
//!     let _ = DH_OVER_KEM;
//! }
//! ```
//!
//! ```
//! use hiss::noise::{ChaChaPoly, X25519};
//! const DH_OVER_DH: usize = hiss::noise_message_size!(
//!     curve: X25519,
//!     cipher: ChaChaPoly,
//!     has_psk: false,
//!     keyed: false,
//!     tokens: [E, Ee],
//! );
//! fn main() {
//!     let _ = DH_OVER_DH;
//! }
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
