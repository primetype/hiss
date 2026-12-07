//! Compile-time examples for ML-DSA whose rustc diagnostic cannot be a
//! trybuild snapshot, because its text differs between machines.
//!
//! Private, so it renders nowhere; rustdoc still runs these examples under
//! `cargo test`. On a stable toolchain rustdoc checks only that a
//! `compile_fail` case fails, not the error code it names nor its text.
//! Each case has a compiling twin beside it.
//!
//! The first two show what a caller meets who infers a signing scheme from
//! an ML-DSA private key's type, as the classical keys allow. They do not
//! pin the rule that no ML-DSA private key implements `SecretKey`: their
//! twins use another key, provider and constructor, so a case broken for an
//! unrelated reason would still pass. The rule is pinned by the `const _`
//! item at the end of `src/curve/mldsa/mod.rs`, which stops the crate from
//! building if either key gains the impl. Not snapshots: rustc lists every type that
//! implements `SecretKey`, and one of them exists only on macOS and iOS.
//!
//! The third, a hand-written domain over 255 bytes, differs from its twin
//! only in the length. Not a snapshot: rustc quotes `core`'s source only
//! where the standard library's source is installed. The cases whose text
//! reads the same everywhere are trybuild snapshots in `tests/ui_mldsa/`.
//!
//! `ProviderExt::public` infers the curve from the key's type:
//!
//! ```compile_fail,E0277
//! use hiss::curve::mldsa::MlDsa87PrivateKey;
//! use hiss::provider::{MlDsaSigner, ProviderExt};
//! let key = MlDsa87PrivateKey::from_seed(&[1; 32]).unwrap();
//! let signer = MlDsaSigner::new(rand::rng());
//! let _ = signer.public(&key);
//! ```
//!
//! ```
//! use hiss::curve::ed25519::Ed25519;
//! use hiss::provider::{EphemeralOnly, ProviderExt};
//! let mut classical = EphemeralOnly::new(rand::rng());
//! let key = classical.generate::<Ed25519>().unwrap();
//! let _ = classical.public(&key).unwrap();
//! ```
//!
//! A helper a caller writes against the public traits only, inferring the
//! signing scheme from the key's type, as `ProviderExt::public` does:
//!
//! ```compile_fail,E0277
//! use hiss::curve::SigningCurve;
//! use hiss::curve::mldsa::MlDsa87PrivateKey;
//! use hiss::provider::{MlDsaSigner, SecretKey, SigningProvider};
//! fn sign_by_key<P, K>(p: &P, key: &K, m: &[u8])
//!     -> Result<<K::Curve as SigningCurve>::Signature, P::Error>
//! where
//!     K: SecretKey,
//!     K::Curve: SigningCurve,
//!     P: SigningProvider<K::Curve, PrivateKey = K>,
//! {
//!     p.sign(key, m)
//! }
//! let key = MlDsa87PrivateKey::from_seed(&[1; 32]).unwrap();
//! let signer = MlDsaSigner::new(rand::rng());
//! let _ = sign_by_key(&signer, &key, b"m");
//! ```
//!
//! ```
//! use hiss::curve::SigningCurve;
//! use hiss::curve::ed25519::Ed25519;
//! use hiss::provider::{EphemeralOnly, ProviderExt, SecretKey, SigningProvider};
//! fn sign_by_key<P, K>(p: &P, key: &K, m: &[u8])
//!     -> Result<<K::Curve as SigningCurve>::Signature, P::Error>
//! where
//!     K: SecretKey,
//!     K::Curve: SigningCurve,
//!     P: SigningProvider<K::Curve, PrivateKey = K>,
//! {
//!     p.sign(key, m)
//! }
//! let mut classical = EphemeralOnly::new(rand::rng());
//! let key = classical.generate::<Ed25519>().unwrap();
//! let _ = sign_by_key(&classical, &key, b"m").unwrap();
//! ```
//!
//! A hand-written domain over 255 bytes does not build once code signs
//! under it: a post-monomorphisation error, which `cargo check` does not
//! report and `cargo build` and rustdoc do.
//!
//! ```compile_fail,E0080
//! use hiss::curve::mldsa::{MlDsa87, MlDsa87PrivateKey, MlDsaContext};
//! use hiss::provider::{MlDsaSigner, SigningProvider};
//! struct Domain;
//! impl MlDsaContext for Domain {
//!     const CONTEXT: &'static [u8] = &[0x41; 256];
//! }
//! let key = MlDsa87PrivateKey::from_seed(&[1; 32]).unwrap();
//! let signer = MlDsaSigner::new(rand::rng());
//! let _ = SigningProvider::<MlDsa87<Domain>>::sign(&signer, &key, b"m");
//! ```
//!
//! ```
//! use hiss::curve::mldsa::{MlDsa87, MlDsa87PrivateKey, MlDsaContext};
//! use hiss::provider::{MlDsaSigner, SigningProvider};
//! struct Domain;
//! impl MlDsaContext for Domain {
//!     const CONTEXT: &'static [u8] = &[0x41; 255];
//! }
//! let key = MlDsa87PrivateKey::from_seed(&[1; 32]).unwrap();
//! let signer = MlDsaSigner::new(rand::rng());
//! let _ = SigningProvider::<MlDsa87<Domain>>::sign(&signer, &key, b"m");
//! ```
