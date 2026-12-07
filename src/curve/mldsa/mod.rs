//! ML-DSA (FIPS 204) signatures: **ML-DSA-87**, and ML-DSA-65.
//!
//! Post-quantum signatures for a caller that wants them beside a channel: an
//! identity statement, a signed release, a signed directory of keys. **The
//! Noise handshake never signs.** PQNoise authenticates with ML-KEM, and no
//! hiss handshake message carries a signature; this module is not used by
//! [`noise`](mod@crate::noise).
//!
//! # Which set
//!
//! [`MlDsa87`] is the recommended set, the one to pair with
//! [`MlKem1024`](crate::curve::mlkem::MlKem1024). [`MlDsa65`] is offered for a
//! caller that has chosen [`MlKem768`](crate::curve::mlkem::MlKem768) and wants
//! the matching category; it is not the recommended one. ML-DSA-44 is not
//! offered.
//!
//! | | Claimed security strength | Public key | Signature | Seed |
//! |---|---|---|---|---|
//! | **ML-DSA-87** | category 5 | 2592 | 4627 | 32 |
//! | ML-DSA-65 | category 3 | 1952 | 3309 | 32 |
//!
//! # What is fixed
//!
//! * **Pure ML-DSA** (`ML-DSA.Sign`, Algorithm 2). No pre-hash variant and no
//!   external-μ entry. To sign something large, sign a digest of it under a
//!   domain of its own, so that a digest is never read as a message. FIPS 204
//!   section 5.4 asks for an approved hash function or XOF with at least 256
//!   bits of collision strength for ML-DSA-87 (SHA-512, SHA3-512, or SHAKE256
//!   with a 512-bit output) and 192 bits for ML-DSA-65 (SHA-384, SHA3-384 or
//!   the former); a digest shorter than 512 or 384 bits, or SHAKE128 at any
//!   output length, lowers the strength below the parameter set's.
//! * **Hedged signing, in software.**
//!   [`MlDsaSigner`](crate::provider::MlDsaSigner) draws 32 bytes from its
//!   generator for every signature, as FIPS 204 specifies by default. There is
//!   no deterministic signing in this API. This is a statement about that
//!   signer.
//! * **The context string is part of the type, and there is no default.** A
//!   signing domain implements [`MlDsaContext`] and is named in the marker,
//!   `MlDsa87<Release>`. Signatures of two domains are two types, and a
//!   signature does not verify under a domain whose context bytes differ. The
//!   separation is in the bytes, not the type name: two domains with the same
//!   bytes are one domain. A key is not bound to a domain; any code holding it
//!   can sign under any domain, and a key's type names no scheme: the private
//!   keys implement no [`SecretKey`](crate::provider::SecretKey). Declare a
//!   domain with [`mldsa_context!`](crate::mldsa_context), which checks the
//!   255-byte limit where it is declared; an `impl` written by hand is checked
//!   when code that signs or verifies under it is built, which `cargo check`
//!   alone does not do.
//! * [`NoContext`] is the empty context of FIPS 204 under an explicit name. It
//!   is for exchanging signatures with systems that use the empty context; a
//!   key that signs under it shares that domain with every such system. It is
//!   never implied: nothing in this crate selects it unless it is written.
//!
//! # Encodings
//!
//! The byte strings of FIPS 204 and nothing around them: `pkEncode` for a
//! public key, `sigEncode` for a signature, the 32-byte seed ξ for a private
//! key. No ASN.1, no key container, no algorithm identifier.
//!
//! # Private keys
//!
//! A private key is built from its seed and exports only its seed
//! ([`from_seed`](MlDsa87PrivateKey::from_seed),
//! [`seed`](MlDsa87PrivateKey::seed)). The seed is the private key:
//! FIPS 204 §3.6.1 asks that it be a fresh output of an approved random bit
//! generator, never a value used before. The expanded private key of FIPS 204
//! is never imported and never exported. A key is not `Clone`;
//! [`duplicate`](MlDsa87PrivateKey::duplicate) makes a second object for the
//! same key pair, explicitly. `Debug` prints no key material.
//!
//! Signing goes through a provider:
//! [`MlDsaSigner`](crate::provider::MlDsaSigner) in software.
//!
//! # Validation
//!
//! A public key and a signature are checked for length when built from bytes
//! (FIPS 204 §3.6.2); every byte string of the right length is a well-formed
//! public key, so a well-formed public key says nothing about who holds its
//! private key. Everything else about a signature — the hint encoding, the
//! bound on `z`, the challenge — is decided by
//! [`verify`](MlDsa87PublicKey::verify), which returns `false`. A new key
//! pair is checked by signing a fixed message once, with the deterministic
//! variant and under a context of this crate's own, and verifying it; the
//! signature is discarded. A failure is [`Error::PairwiseConsistency`] and
//! indicates a defect or a corrupted computation.
//!
//! # Randomness
//!
//! Key generation draws the 32-byte seed; each signature draws 32 bytes.
//! FIPS 204 §3.6.1 asks, for the seed, a random bit generator with a security
//! strength of at least 256 bits for ML-DSA-87 and 192 bits for ML-DSA-65.
//! The generator is the caller's; this crate has no entropy source of its own.
//! The bytes drawn for a signature are not part of the signature's encoding;
//! they enter it only through a hash together with a secret value of the
//! private key (FIPS 204 Algorithm 7, line 7).
//!
//! # Zeroization
//!
//! The seed and the expanded key share one heap allocation, built in place and
//! wiped before it is freed; moving a key moves pointers. The buffers this
//! module draws into are wiped when the operation returns or unwinds. What
//! `cryptoxide` creates while it computes — the key it decodes for each
//! signature, masks, hash states, its own copies of what it returns — is not
//! wiped, because this crate cannot reach it. That is short of FIPS 204
//! §3.6.3.
//!
//! # What is verified
//!
//! The NIST ACVP vectors for key generation, signing from a seed (hedged and
//! deterministic) and verification, the Wycheproof verification and
//! sign-from-seed vectors, and the C2SP/CCTV accumulated test (100 iterations
//! under `cargo test`), for both sets. The vector files are in the
//! repository only: the published crate leaves them out, and a vector test
//! run from it prints a note and checks nothing. Run them from a clone.
//!
//! The Wycheproof verification vectors are replayed through the public
//! [`from_bytes`](MlDsa87PublicKey::from_bytes) and
//! [`verify`](MlDsa87PublicKey::verify), and the Wycheproof sign-from-seed
//! vectors through [`MlDsaSigner`](crate::provider::MlDsaSigner) over a
//! generator that returns the vector's randomness — except, per set, the five
//! verification cases and the one signing case whose 256-byte context no
//! domain type can carry. The ACVP signing and verification vectors, whose
//! contexts differ per vector, are replayed through two crate-private entry
//! points that take the context and the signing randomness as arguments;
//! three ACVP hedged signing vectors per set are replayed through the public
//! path as well, and the ACVP key-generation vectors also through
//! [`MlDsaSigner`](crate::provider::MlDsaSigner) and `generate`, over a
//! generator that returns the vector's seed. So the routes a caller takes —
//! generating, signing and verifying — are themselves pinned by known
//! answers, invalid ones included.
//! `tests/vectors/mldsa/PROVENANCE.md`, in the repository, says exactly
//! which vectors, which are left out and why, and which cannot reach the
//! public API at all because its types rule them out. **Not** verified:
//! nothing here has been independently audited.
//!
//! # Backend
//!
//! `cryptoxide`'s `mldsa` module.

#[cfg(test)]
mod accumulated;
#[cfg(test)]
mod acvp;
mod compile_pins;
#[cfg(test)]
mod wycheproof;

use core::fmt;
use core::hash::{Hash, Hasher};
use core::marker::PhantomData;

use cryptoxide::mldsa;
use rand_core::CryptoRng;

use super::{Curve, SigningCurve};
use crate::zeroize::{PlainBytes, WipeInPlace, Wiped};

/// Length in bytes of an ML-DSA private-key seed ξ (FIPS 204 Algorithm 1).
const SEED: usize = 32;
const _: () = assert!(SEED == mldsa::SEED_LENGTH);

/// Length in bytes of the per-signature randomness `rnd` (FIPS 204
/// Algorithm 2).
const RND: usize = 32;
const _: () = assert!(RND == mldsa::RANDOMIZER_LENGTH);

/// The context of the pairwise consistency test. Its `hiss/` prefix is
/// reserved by [`MlDsaContext`]'s documentation.
const PCT_CONTEXT: &[u8] = b"hiss/mldsa/pairwise-consistency/v1";

/// The fixed message the pairwise consistency test signs.
const PCT_MESSAGE: &[u8] = b"hiss/mldsa/pct/v1";

/// The `rnd` of the pairwise consistency test: FIPS 204's deterministic
/// variant. Nothing is drawn for the test.
const PCT_RND: [u8; RND] = [0; RND];

// ── Context ─────────────────────────────────────────────────────

/// Longest context FIPS 204 allows: 255 bytes.
pub const MAX_CONTEXT_SIZE: usize = 255;
const _: () = assert!(MAX_CONTEXT_SIZE == mldsa::MAX_CONTEXT_LENGTH);

/// A signing domain: the FIPS 204 context string, fixed in a type so that
/// every signer and every verifier of a domain uses the same bytes. Choose it
/// once, make it specific to one purpose, and never change it: a signature
/// verifies only under the exact bytes it was made with. At most 255 bytes.
///
/// The bytes are the domain. Two types with the same `CONTEXT` are one domain,
/// and their signatures verify under each other. A domain does not restrict a
/// key: one key can sign under any number of domains, and anything that holds
/// the key can sign under any of them.
///
/// Contexts that begin `hiss/` or `hiss-apple/` are reserved for these crates'
/// own checks, over fixed messages. Do not declare one.
///
/// Declare a domain with [`mldsa_context!`](crate::mldsa_context), which
/// checks the length where the domain is declared. An `impl` written by hand
/// is checked when code that signs or verifies under it is built.
pub trait MlDsaContext: 'static {
    /// At most 255 bytes. Checked when code that signs or verifies under
    /// this domain is built.
    const CONTEXT: &'static [u8];
}

/// The empty context of FIPS 204, under an explicit name.
///
/// For exchanging signatures with systems that use FIPS 204's default empty
/// context. A key that signs under it shares that domain with every such
/// system: a signature made here verifies there, and the reverse. For a
/// purpose of your own, declare a domain with
/// [`mldsa_context!`](crate::mldsa_context) instead. It is never implied;
/// write `MlDsa87<NoContext>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NoContext;

impl MlDsaContext for NoContext {
    const CONTEXT: &'static [u8] = b"";
}

/// `D::CONTEXT`, with its length checked when code that uses it is built:
/// a context over [`MAX_CONTEXT_SIZE`] is a compile-time error there (a
/// post-monomorphisation error, which `cargo check` does not report).
struct Checked<D>(PhantomData<fn() -> D>);

impl<D: MlDsaContext> Checked<D> {
    const CONTEXT: &'static [u8] = {
        assert!(
            D::CONTEXT.len() <= MAX_CONTEXT_SIZE,
            "an ML-DSA context string is at most 255 bytes (FIPS 204)"
        );
        D::CONTEXT
    };
}

/// `D::CONTEXT`, length-checked at compile time. For providers outside this
/// crate, which pass the context to their own signer at run time.
///
/// A domain whose context is longer than [`MAX_CONTEXT_SIZE`] does not build
/// where this is called for it.
#[must_use]
pub const fn context<D: MlDsaContext>() -> &'static [u8] {
    Checked::<D>::CONTEXT
}

/// Declare a signing domain: a unit struct implementing
/// [`MlDsaContext`](crate::curve::mldsa::MlDsaContext) with the given
/// context bytes.
///
/// The length check is at the definition, so even `cargo check` reports a
/// context over 255 bytes, and an empty byte string is refused there: the
/// empty context is spelled [`NoContext`](crate::curve::mldsa::NoContext).
/// The struct derives `Debug`, `Clone`, `Copy`, `PartialEq`, `Eq` and `Hash`;
/// attributes and doc comments written before `struct` are kept.
///
/// ```
/// use hiss::curve::mldsa::{MlDsa87Signature, MlDsaContext};
///
/// hiss::mldsa_context! {
///     /// Signatures over release manifests.
///     pub struct Release = b"example.org/release/v1";
/// }
///
/// assert_eq!(Release::CONTEXT, b"example.org/release/v1");
/// // The domain is part of the signature's type.
/// let _: Option<MlDsa87Signature<Release>> = None;
/// ```
///
/// The expansion names `core`'s items by absolute path and hiss's through
/// `$crate`, so a name the invoking module shadows does not change it.
#[macro_export]
macro_rules! mldsa_context {
    ($(#[$meta:meta])* $vis:vis struct $name:ident = $context:expr;) => {
        $(#[$meta])*
        #[::core::prelude::v1::derive(
            ::core::fmt::Debug,
            ::core::clone::Clone,
            ::core::marker::Copy,
            ::core::cmp::PartialEq,
            ::core::cmp::Eq,
            ::core::hash::Hash,
        )]
        $vis struct $name;

        impl $crate::curve::mldsa::MlDsaContext for $name {
            const CONTEXT: &'static [::core::primitive::u8] = $context;
        }

        const _: () = {
            ::core::assert!(
                <$name as $crate::curve::mldsa::MlDsaContext>::CONTEXT.len()
                    <= $crate::curve::mldsa::MAX_CONTEXT_SIZE,
                "an ML-DSA context string is at most 255 bytes (FIPS 204)"
            );
            ::core::assert!(
                !<$name as $crate::curve::mldsa::MlDsaContext>::CONTEXT.is_empty(),
                "an empty ML-DSA context is spelled `NoContext`"
            );
        };
    };
}

// ── Errors ──────────────────────────────────────────────────────

/// Errors raised by ML-DSA key and signature parsing, key generation and
/// signing.
///
/// Shared by both parameter sets. Verification does not fail with an error:
/// [`verify`](MlDsa87PublicKey::verify) returns `false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A public key was not exactly the parameter set's length (2592 bytes
    /// for ML-DSA-87, 1952 for ML-DSA-65). Carries the length it got.
    #[error(
        "invalid ML-DSA public key length: expected 2592 bytes (ML-DSA-87) or 1952 (ML-DSA-65), got {0}"
    )]
    InvalidPublicKeyLength(usize),
    /// A signature was not exactly the parameter set's length (4627 bytes
    /// for ML-DSA-87, 3309 for ML-DSA-65). Carries the length it got.
    #[error(
        "invalid ML-DSA signature length: expected 4627 bytes (ML-DSA-87) or 3309 (ML-DSA-65), got {0}"
    )]
    InvalidSignatureLength(usize),
    /// A freshly built key pair failed its pairwise consistency test: a
    /// signature over a fixed message did not verify under the key pair's
    /// own public key. This indicates a defect or a corrupted computation.
    #[error("ML-DSA key pair failed its pairwise consistency test")]
    PairwiseConsistency,
    /// The signer's random generator panicked during an earlier draw. The
    /// call that drew unwound; every later call on that signer that draws —
    /// signing or key generation — returns this, as does `into_inner`, and
    /// the generator is not called again.
    #[error("the signer's random generator panicked during an earlier draw")]
    GeneratorPoisoned,
    /// The backend refused to sign. Unreachable by construction for a key
    /// built from a seed under a domain of at most 255 bytes; mapped rather
    /// than turned into a panic.
    #[error("ML-DSA signing failed")]
    Signing,
}

impl Error {
    /// The `hiss` variant for a `cryptoxide` signing error: every one of
    /// them is [`Error::Signing`]. The value is taken, not matched, so that a
    /// variant added in a `cryptoxide` patch release does not break the
    /// build.
    fn from_signing(_: mldsa::SigningError) -> Self {
        Self::Signing
    }
}

// ── Secret storage ──────────────────────────────────────────────

/// The secret half of a private key — the seed and the signing key expanded
/// from it — kept together in one heap allocation, so that moving a private
/// key moves a pointer and never copies key material.
struct Secret<Sk> {
    seed: [u8; SEED],
    expanded: Sk,
}

impl<Sk: PlainBytes> Secret<Sk> {
    /// Build the secret **directly in its heap allocation**, copying the seed
    /// and the expanded key into place, so that no image of either is built
    /// on the stack on the way (`Box::new(value)` builds `value` first).
    ///
    /// Key expansion passes the seed and the signing key `cryptoxide`
    /// returned; a private key's `duplicate` passes its own allocation's
    /// fields, so that copy goes from one heap allocation straight to the
    /// other.
    fn boxed(seed: &[u8; SEED], expanded: &Sk) -> Box<Wiped<Self>> {
        const {
            assert!(
                !core::mem::needs_drop::<Sk>(),
                "the expanded key must be a plain byte container"
            );
            assert!(
                align_of::<Sk>() == 1,
                "the expanded key must be a plain byte container"
            );
            assert!(
                size_of::<Self>() == SEED + size_of::<Sk>(),
                "the secret block is the seed and the expanded key, nothing else"
            );
        };
        let mut slot = Box::<Wiped<Self>>::new_uninit();
        // `Wiped` and `ManuallyDrop` are `repr(transparent)`, so this is a
        // pointer to the `Secret` inside the allocation.
        let secret = slot.as_mut_ptr().cast::<Self>();
        // SAFETY: `secret` points to an allocation sized and aligned for a
        // `Secret<Sk>` (the `Box` was allocated for `Wiped<Secret<Sk>>`,
        // which is `repr(transparent)` over `ManuallyDrop<Secret<Sk>>`,
        // itself transparent over `Secret<Sk>`), and this function owns that
        // allocation uniquely. `&raw mut` forms no reference to the
        // uninitialised fields. The allocation is fresh, so it overlaps
        // neither source, each a live shared borrow (the caller's seed and
        // `cryptoxide`'s returned key, or another key's allocation when
        // `duplicate` is the caller). Both fields are written in full, and
        // `Secret<Sk>` has no other bytes that need initialising (its size is
        // the sum of its fields' sizes, asserted above, so it has no padding),
        // so the value is initialised before `assume_init`. The expanded key
        // is copied bitwise: `Sk` is `PlainBytes` (`cryptoxide`'s signing
        // key, a byte-array newtype; no drop glue and alignment 1, asserted
        // above), for which a bitwise copy is an independent value equal to
        // its `Clone`.
        unsafe {
            (&raw mut (*secret).seed).copy_from_nonoverlapping(seed, 1);
            (&raw mut (*secret).expanded).copy_from_nonoverlapping(expanded, 1);
            slot.assume_init()
        }
    }
}

macro_rules! mldsa_set {
    (
        set: $set:literal,
        name: $name:literal,
        strength_bits: $strength_bits:literal,
        marker: $(#[$marker_doc:meta])* $marker:ident,
        public: $public:ident,
        private: $private:ident,
        signature: $signature:ident,
        cx_vk: $cx_vk:ident,
        cx_sk: $cx_sk:ident,
        cx_sig: $cx_sig:ident,
        keypair: $keypair:ident,
        pk_len: $pk_len:literal,
        sig_len: $sig_len:literal,
        sk_len: $sk_len:literal $(,)?
    ) => {
        // SAFETY: `cryptoxide`'s signing key and verifying key are each
        // `struct([u8; LENGTH])` (`cryptoxide` 0.6.9, `mldsa/mod.rs`): bytes
        // only, as the size assertions below and the checks in
        // `WipeInPlace::new` and `Secret::boxed` confirm at compile time.
        unsafe impl PlainBytes for mldsa::$cx_sk {}
        // SAFETY: as for the signing key, above.
        unsafe impl PlainBytes for mldsa::$cx_vk {}
        const _: () = {
            assert!(size_of::<mldsa::$cx_sk>() == $sk_len);
            assert!(mldsa::$cx_sk::LENGTH == $sk_len);
            assert!(size_of::<mldsa::$cx_vk>() == $pk_len);
            assert!(mldsa::$cx_vk::LENGTH == $pk_len);
            assert!(mldsa::$cx_sig::LENGTH == $sig_len);
        };

        // ── Marker ──────────────────────────────────────────────

        $(#[$marker_doc])*
        ///
        /// Zero-sized; implements [`Curve`] and [`SigningCurve`] for every
        /// `D: MlDsaContext`, and is `Debug`, `Clone`, `Copy` and `Default`
        /// whatever `D` is.
        pub struct $marker<D>(PhantomData<fn() -> D>);

        // Written by hand: a derive would put its bounds on `D`.
        impl<D> fmt::Debug for $marker<D> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(stringify!($marker))
            }
        }

        impl<D> Clone for $marker<D> {
            fn clone(&self) -> Self {
                *self
            }
        }

        impl<D> Copy for $marker<D> {}

        impl<D> Default for $marker<D> {
            fn default() -> Self {
                Self(PhantomData)
            }
        }

        impl<D: MlDsaContext> Curve for $marker<D> {
            const NAME: &'static str = $name;
            const PUBLIC_KEY_SIZE: usize = $pk_len;
            /// The private key is stored and exported as its 32-byte seed.
            const PRIVATE_KEY_SIZE: usize = SEED;

            type Error = Error;
            type PublicKey = $public;

            fn public_key_from_bytes(bytes: &[u8]) -> Result<Self::PublicKey, Self::Error> {
                $public::from_bytes(bytes)
            }
        }

        impl<D: MlDsaContext> SigningCurve for $marker<D> {
            type Signature = $signature<D>;
        }

        // ── Public key ──────────────────────────────────────────

        #[doc = concat!("An ", $set, " public key.")]
        ///
        #[doc = concat!(
            "The ", stringify!($pk_len), "-byte FIPS 204 encoding (`pkEncode`), kept on the ",
            "heap so that the value moves as a pointer. Every byte string of that length is ",
            "a well-formed public key, so [`from_bytes`](Self::from_bytes) checks the length ",
            "only, and a well-formed public key says nothing about who holds its private key."
        )]
        ///
        /// Verification is a method of the public key and needs no provider:
        /// [`verify`](Self::verify). `Clone` allocates; the type is not
        /// `Copy`.
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $public(Box<[u8; $pk_len]>);

        impl $public {
            /// Length in bytes of the encoded key.
            pub const SIZE: usize = $pk_len;

            /// Parse an encoded public key, checking its length.
            ///
            /// # Errors
            ///
            /// [`Error::InvalidPublicKeyLength`] if `bytes` is not exactly
            #[doc = concat!(stringify!($pk_len), " bytes long.")]
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                let array: &[u8; $pk_len] = bytes
                    .try_into()
                    .map_err(|_| Error::InvalidPublicKeyLength(bytes.len()))?;
                Ok(Self(Box::new(*array)))
            }

            /// The FIPS 204 encoding of the key.
            pub fn as_bytes(&self) -> &[u8; $pk_len] {
                &self.0
            }

            /// Verify `signature` over `message` under the domain `D`, which
            /// the signature's type names.
            ///
            /// Returns `false` for a signature that is malformed (a hint
            /// encoding that is not the canonical one, a `z` out of bound) and
            /// for one that is well formed but wrong: FIPS 204 does not
            /// distinguish them. A signature made under a domain whose context
            /// bytes differ does not verify.
            #[must_use]
            pub fn verify<D: MlDsaContext>(
                &self,
                signature: &$signature<D>,
                message: impl AsRef<[u8]>,
            ) -> bool {
                self.verify_array(context::<D>(), &signature.bytes, message.as_ref())
            }

            /// `ML-DSA.Verify` (FIPS 204 Algorithm 3) under a context given
            /// at run time. Crate-private: for the vector replays, whose
            /// contexts differ per vector, and the pairwise consistency test.
            /// A signature of the wrong length, or a context over 255 bytes,
            /// is `false`.
            pub(crate) fn verify_with_context(
                &self,
                context: &[u8],
                signature: &[u8],
                message: &[u8],
            ) -> bool {
                match <&[u8; $sig_len]>::try_from(signature) {
                    Ok(signature) => self.verify_array(context, signature, message),
                    Err(_) => false,
                }
            }

            /// Verify through `cryptoxide`. Its argument order is
            /// `(message, context, signature)`.
            fn verify_array(&self, context: &[u8], signature: &[u8; $sig_len], message: &[u8]) -> bool {
                let vk = mldsa::$cx_vk::from_bytes(*self.0);
                let signature = mldsa::$cx_sig::from_bytes(*signature);
                vk.verify(message, context, &signature)
            }

            /// Wrap the verifying key that key generation returned.
            fn from_generated(vk: &mldsa::$cx_vk) -> Self {
                let mut bytes = Box::new([0u8; $pk_len]);
                bytes.copy_from_slice(vk.bytes());
                Self(bytes)
            }
        }

        impl AsRef<[u8]> for $public {
            fn as_ref(&self) -> &[u8] {
                &self.0[..]
            }
        }

        impl fmt::Display for $public {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&hex::encode(&self.0[..]))
            }
        }

        impl fmt::Debug for $public {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($public))
                    .field(&hex::encode(&self.0[..]))
                    .finish()
            }
        }

        // ── Signature ───────────────────────────────────────────

        #[doc = concat!("An ", $set, " signature made under the domain `D`, ", stringify!($sig_len), " bytes.")]
        ///
        /// The FIPS 204 encoding (`sigEncode`), kept on the heap. Checked by
        /// length only when built from bytes; everything else is decided by
        #[doc = concat!("[`", stringify!($public), "::verify`].")]
        ///
        /// `D` has no default: name the domain, as in
        #[doc = concat!("`", stringify!($signature), "<Release>`.")]
        /// The type can be named for any `D`, but only a signature whose `D`
        /// is a [`MlDsaContext`] can be verified. Bytes received from a peer
        /// are given their domain by the receiver, when it parses them.
        pub struct $signature<D> {
            bytes: Box<[u8; $sig_len]>,
            domain: PhantomData<fn() -> D>,
        }

        impl<D> $signature<D> {
            /// Length in bytes of the signature.
            pub const SIZE: usize = $sig_len;

            /// Parse a signature, checking its length only.
            ///
            /// # Errors
            ///
            /// [`Error::InvalidSignatureLength`] if `bytes` is not exactly
            #[doc = concat!(stringify!($sig_len), " bytes long.")]
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                let array: &[u8; $sig_len] = bytes
                    .try_into()
                    .map_err(|_| Error::InvalidSignatureLength(bytes.len()))?;
                Ok(Self::from_box(Box::new(*array)))
            }

            /// The FIPS 204 encoding of the signature.
            pub fn as_bytes(&self) -> &[u8; $sig_len] {
                &self.bytes
            }

            fn from_box(bytes: Box<[u8; $sig_len]>) -> Self {
                Self {
                    bytes,
                    domain: PhantomData,
                }
            }
        }

        // Written by hand: a derive would put its bounds on `D`.
        impl<D> Clone for $signature<D> {
            fn clone(&self) -> Self {
                Self::from_box(self.bytes.clone())
            }
        }

        impl<D> PartialEq for $signature<D> {
            fn eq(&self, other: &Self) -> bool {
                self.bytes == other.bytes
            }
        }

        impl<D> Eq for $signature<D> {}

        impl<D> Hash for $signature<D> {
            fn hash<H: Hasher>(&self, state: &mut H) {
                self.bytes.hash(state);
            }
        }

        impl<D> AsRef<[u8]> for $signature<D> {
            fn as_ref(&self) -> &[u8] {
                &self.bytes[..]
            }
        }

        impl<D> fmt::Debug for $signature<D> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($signature))
                    .field(&hex::encode(&self.bytes[..]))
                    .finish()
            }
        }

        // ── Private key ─────────────────────────────────────────

        #[doc = concat!("An ", $set, " private key: its 32-byte seed ξ, expanded.")]
        ///
        /// Holds the seed and the signing key expanded from it, together in
        /// one heap allocation this key owns, and the public key. Moving the
        /// key moves pointers only. On drop the seed and the expanded key are
        /// wiped before their allocation is freed. Its `Debug` prints no key
        /// material.
        ///
        /// Not `Clone`, so that generic code never copies secret key material
        /// unseen; [`duplicate`](Self::duplicate) makes a second object for
        /// the same key pair, explicitly.
        ///
        /// Not bound to any domain: one key signs under every domain its
        /// holder names. There is no `sign` method on the key: signing goes
        /// through a provider, [`MlDsaSigner`](crate::provider::MlDsaSigner)
        /// in software. The key implements
        /// no [`SecretKey`](crate::provider::SecretKey): a signing scheme
        /// includes a context and a key carries none. Its public key is
        /// [`public_key`](Self::public_key).
        pub struct $private {
            secret: Box<Wiped<Secret<mldsa::$cx_sk>>>,
            public: $public,
        }

        impl $private {
            /// Length in bytes of the seed ξ
            #[doc = concat!("([`", stringify!($marker), "`]'s [`Curve::PRIVATE_KEY_SIZE`]).")]
            pub const SEED_SIZE: usize = SEED;

            /// Generate a key from `rng` and check it once, as
            /// [`from_seed`](Self::from_seed) does.
            ///
            /// Draws the 32-byte seed in one request, into a buffer that is
            /// wiped once the key is built, or when a panic in `rng` unwinds
            /// through the draw. FIPS 204 §3.6.1 asks for a random bit
            /// generator with a security strength of at least
            #[doc = concat!($strength_bits, " bits for ", $set, ".")]
            ///
            /// # Errors
            ///
            /// [`Error::PairwiseConsistency`], as for
            /// [`from_seed`](Self::from_seed).
            pub fn generate<R: CryptoRng>(mut rng: R) -> Result<Self, Error> {
                let mut seed = Wiped::new([0u8; SEED]);
                rng.fill_bytes(&mut *seed);
                Self::from_seed(&seed)
            }

            /// Builds the key pair of this seed (FIPS 204 Algorithm 6) and
            /// checks it once. The seed is the private key; FIPS 204 §3.6.1
            /// asks for a fresh output of an approved random bit generator.
            ///
            /// The check signs a fixed message once, with the deterministic
            /// variant and under a context of this crate's own, verifies it,
            /// and discards the signature. The seed is copied into the key,
            /// which wipes its copy on drop; the caller's buffer remains the
            /// caller's to wipe.
            ///
            /// # Errors
            ///
            /// [`Error::PairwiseConsistency`] if the key pair fails the check,
            /// which indicates a defect or a corrupted computation.
            pub fn from_seed(seed: &[u8; SEED]) -> Result<Self, Error> {
                let key = Self::expand(seed);
                key.pairwise_consistency()?;
                Ok(key)
            }

            /// The seed, by reference. This is the only way key material
            /// leaves the key; a copy you make is yours to wipe.
            pub fn seed(&self) -> &[u8; SEED] {
                &self.secret.seed
            }

            /// The public key of this key pair.
            pub fn public_key(&self) -> &$public {
                &self.public
            }

            /// A second key object for the same key pair.
            ///
            /// The duplicate's secret gets a heap allocation of its own,
            /// filled from this key's, and wipes it on its own drop; dropping
            /// either key leaves the other usable. Nothing is recomputed: the
            /// seed is not expanded again, the pairwise consistency test is
            /// not run again, and nothing is drawn from any generator. Each
            /// duplicate is one more copy of the secret in memory for as long
            /// as it lives.
            #[must_use = "an unused duplicate is a needless copy of the secret key"]
            pub fn duplicate(&self) -> Self {
                Self {
                    secret: Secret::boxed(&self.secret.seed, &self.secret.expanded),
                    public: self.public.clone(),
                }
            }

            /// Expand a seed into a key. The seed and the expanded key are
            /// copied straight into the key's allocation
            /// ([`Secret::boxed`]), and the signing key `cryptoxide` returns
            /// is wiped in place.
            fn expand(seed: &[u8; SEED]) -> Self {
                let mut returned = mldsa::$keypair(seed);
                let (vk, sk) = &mut returned;
                let sk = WipeInPlace::new(sk);
                Self {
                    secret: Secret::boxed(seed, &sk),
                    public: $public::from_generated(vk),
                }
            }

            /// The pairwise consistency test: one deterministic signature over
            /// a fixed message under this crate's own context, verified under
            /// the key pair's public key, then discarded. Draws nothing.
            fn pairwise_consistency(&self) -> Result<(), Error> {
                #[cfg(test)]
                tests::note_pct_run();
                let signature = self
                    .sign_with_context(PCT_CONTEXT, PCT_MESSAGE, &PCT_RND)
                    .map_err(|_| Error::PairwiseConsistency)?;
                if self
                    .public
                    .verify_with_context(PCT_CONTEXT, &signature[..], PCT_MESSAGE)
                {
                    Ok(())
                } else {
                    Err(Error::PairwiseConsistency)
                }
            }

            /// `ML-DSA.Sign` (FIPS 204 Algorithm 2) under the domain `D`, with
            /// the caller's `rnd`: the typed route a signing provider takes.
            pub(crate) fn sign_under<D: MlDsaContext>(
                &self,
                message: &[u8],
                rnd: &[u8; RND],
            ) -> Result<$signature<D>, Error> {
                let bytes = self.sign_with_context(context::<D>(), message, rnd)?;
                Ok($signature::from_box(bytes))
            }

            /// `ML-DSA.Sign` (FIPS 204 Algorithm 2) under a context given at
            /// run time, with the caller's `rnd`. Crate-private: for the
            /// vector replays, whose contexts differ per vector, and the
            /// pairwise consistency test. A context over 255 bytes is
            /// [`Error::Signing`].
            ///
            /// The argument order is `(context, message, rnd)`;
            /// `cryptoxide`'s is `(message, context, rnd)`.
            pub(crate) fn sign_with_context(
                &self,
                context: &[u8],
                message: &[u8],
                rnd: &[u8; RND],
            ) -> Result<Box<[u8; $sig_len]>, Error> {
                let signature = self
                    .secret
                    .expanded
                    .sign(message, context, rnd)
                    .map_err(Error::from_signing)?;
                let mut bytes = Box::new([0u8; $sig_len]);
                bytes.copy_from_slice(signature.bytes());
                Ok(bytes)
            }
        }

        #[cfg(not(test))]
        impl fmt::Debug for $private {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($private)).finish_non_exhaustive()
            }
        }

        #[cfg(test)]
        impl fmt::Debug for $private {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($private))
                    .field(&hex::encode(self.secret.seed))
                    .finish()
            }
        }
    };
}

mldsa_set! {
    set: "ML-DSA-87",
    name: "MLDSA87",
    strength_bits: "256",
    marker:
        /// ML-DSA-87 (FIPS 204, claimed security strength category 5): the recommended
        /// signature set, beside ML-KEM-1024. `D` is the signing domain. It has no
        /// default: name one, as in `MlDsa87<Release>`.
        ///
        /// [`Curve::NAME`] is `MLDSA87`. No Noise protocol
        /// name contains it: this marker is not a suite type.
        MlDsa87,
    public: MlDsa87PublicKey,
    private: MlDsa87PrivateKey,
    signature: MlDsa87Signature,
    cx_vk: VerifyingKey87,
    cx_sk: SigningKey87,
    cx_sig: Signature87,
    keypair: keypair87,
    pk_len: 2592,
    sig_len: 4627,
    sk_len: 4896,
}

mldsa_set! {
    set: "ML-DSA-65",
    name: "MLDSA65",
    strength_bits: "192",
    marker:
        /// ML-DSA-65 (FIPS 204, claimed security strength category 3): the alternative
        /// to [`MlDsa87`], for a caller that pairs it with ML-KEM-768. Prefer
        /// [`MlDsa87`] unless you have chosen that pairing. `D` is the signing domain
        /// and has no default. [`Curve::NAME`] is
        /// `MLDSA65`; no Noise protocol name contains it.
        MlDsa65,
    public: MlDsa65PublicKey,
    private: MlDsa65PrivateKey,
    signature: MlDsa65Signature,
    cx_vk: VerifyingKey65,
    cx_sk: SigningKey65,
    cx_sig: Signature65,
    keypair: keypair65,
    pk_len: 1952,
    sig_len: 3309,
    sk_len: 4032,
}

#[cfg(test)]
mod tests;

// No ML-DSA private key implements `SecretKey`: a signing scheme includes a
// context and a key carries none, so a key's type can name no scheme. This
// item checks that rule when the crate builds. With such an impl, both
// blanket impls below apply to that key, the `_` cannot be inferred, and the
// crate stops building with E0283 at that key's line. It compares no
// diagnostic text, so it reads the same on every platform and toolchain.
const _: fn() = || {
    trait NoSecretKey<A> {
        fn pin() {}
    }
    impl<T: ?Sized> NoSecretKey<()> for T {}
    struct Implemented;
    impl<T: ?Sized + crate::provider::SecretKey> NoSecretKey<Implemented> for T {}
    let _ = <MlDsa87PrivateKey as NoSecretKey<_>>::pin;
    let _ = <MlDsa65PrivateKey as NoSecretKey<_>>::pin;
};
