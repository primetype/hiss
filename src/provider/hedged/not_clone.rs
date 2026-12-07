//! Compile-time pins: [`HedgedSeed`](super::HedgedSeed),
//! [`Hedged`](super::Hedged) and [`HedgedKem`](super::HedgedKem) are not
//! `Clone`, and that propagates to a provider that derives `Clone` from its
//! generator; [`Hedged`](super::Hedged) over a fallible source is not a
//! generator a [`KemProvider`](crate::provider::KemProvider) accepts.
//!
//! Private, so it renders nowhere; rustdoc still runs these examples under
//! `cargo test`. On a stable toolchain rustdoc checks only that a
//! `compile_fail` case fails, not the error code it names, so each case has
//! a twin that compiles with the same types in the same position: a failure
//! for an unrelated reason (a typo, a moved path) shows up as the twin
//! failing, not as a silent pass. The unit tests pin the same `Clone` facts
//! with a compile-time assertion that does not depend on rustdoc.
//!
//! The seed is not `Clone`:
//!
//! ```compile_fail,E0277
//! use hiss::provider::HedgedSeed;
//! fn c<T: Clone>() {}
//! c::<HedgedSeed>();
//! ```
//!
//! ```
//! use hiss::provider::HedgedSeed;
//! fn s<T: Send + Sync>() {}
//! s::<HedgedSeed>();
//! ```
//!
//! The generator is not `Clone`, over a source that is (`UnwrapErr(SysRng)`
//! is `Clone` and `Copy`):
//!
//! ```compile_fail,E0277
//! use hiss::provider::Hedged;
//! use hiss::rand_core::UnwrapErr;
//! use rand::rngs::SysRng;
//! fn c<T: Clone>() {}
//! c::<Hedged<UnwrapErr<SysRng>>>();
//! ```
//!
//! ```
//! use hiss::provider::Hedged;
//! use hiss::rand_core::UnwrapErr;
//! use rand::rngs::SysRng;
//! fn c<T: Clone>() {}
//! fn s<T: Send + Sync>() {}
//! c::<UnwrapErr<SysRng>>();
//! s::<Hedged<UnwrapErr<SysRng>>>();
//! ```
//!
//! Nor is a provider that derives `Clone` from its generator:
//!
//! ```compile_fail,E0277
//! use hiss::provider::{EphemeralOnly, Hedged};
//! use hiss::rand_core::UnwrapErr;
//! use rand::rngs::SysRng;
//! fn c<T: Clone>() {}
//! c::<EphemeralOnly<Hedged<UnwrapErr<SysRng>>>>();
//! ```
//!
//! ```
//! use hiss::provider::EphemeralOnly;
//! use hiss::rand_core::UnwrapErr;
//! use rand::rngs::SysRng;
//! fn c<T: Clone>() {}
//! c::<EphemeralOnly<UnwrapErr<SysRng>>>();
//! ```
//!
//! Nor is the wrapper, over an inner provider that is `Clone`:
//!
//! ```compile_fail,E0277
//! use hiss::provider::{EphemeralOnly, HedgedKem};
//! use hiss::rand_core::UnwrapErr;
//! use rand::rngs::SysRng;
//! fn c<T: Clone>() {}
//! c::<HedgedKem<EphemeralOnly<UnwrapErr<SysRng>>>>();
//! ```
//!
//! ```
//! use hiss::noise::MlKem1024;
//! use hiss::provider::{EphemeralOnly, Hedged, HedgedKem, KemProvider};
//! use hiss::rand_core::UnwrapErr;
//! use rand::rngs::SysRng;
//! fn c<T: Clone>() {}
//! fn k<P: KemProvider<MlKem1024>>() {}
//! c::<EphemeralOnly<UnwrapErr<SysRng>>>();
//! k::<HedgedKem<EphemeralOnly<Hedged<UnwrapErr<SysRng>>>>>();
//! ```
//!
//! Over a source that can fail (`SysRng` itself), the generator returns the
//! source's error instead of being infallible, so the software provider
//! over it is not a KEM provider; `UnwrapErr` is the caller's explicit
//! choice of a panic:
//!
//! ```compile_fail,E0271
//! use hiss::noise::MlKem1024;
//! use hiss::provider::{EphemeralOnly, Hedged, KemProvider};
//! use rand::rngs::SysRng;
//! fn k<P: KemProvider<MlKem1024>>() {}
//! k::<EphemeralOnly<Hedged<SysRng>>>();
//! ```
//!
//! ```
//! use hiss::noise::MlKem1024;
//! use hiss::provider::{EphemeralOnly, Hedged, KemProvider};
//! use hiss::rand_core::UnwrapErr;
//! use rand::rngs::SysRng;
//! fn k<P: KemProvider<MlKem1024>>() {}
//! k::<EphemeralOnly<Hedged<UnwrapErr<SysRng>>>>();
//! ```
