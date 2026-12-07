//! ML-KEM (FIPS 203) — ML-KEM-768 and ML-KEM-1024 as key-encapsulation
//! mechanisms.
//!
//! [`MlKem768`] and [`MlKem1024`] implement [`Curve`] and [`KemCurve`], and
//! not [`DhCurve`](super::DhCurve): they are the curves of **PQNoise**
//! suites, whose patterns are written with the KEM tokens `ekem` and `skem`
//! (see [`noise::pattern::pq`](crate::noise::pattern::pq) and
//! [`docs/pqnoise.md`][pqnoise]). A [`Protocol`] ties its pattern's family to its
//! curve's, so a DH pattern over an ML-KEM marker does not compile. This
//! module provides the primitive layer: the parameter sets, their key and
//! ciphertext types, and the [`KemProvider`] operations through
//! [`EphemeralOnly`]. One parameter set serves both the ephemeral and the
//! static keys of a suite.
//!
//! | | ML-KEM-768 | ML-KEM-1024 |
//! |---|---|---|
//! | Marker ([`Curve::NAME`]) | [`MlKem768`] (`MLKEM768`) | [`MlKem1024`] (`MLKEM1024`) |
//! | Public (encapsulation) key | [`MlKem768PublicKey`], 1184 bytes | [`MlKem1024PublicKey`], 1568 bytes |
//! | Private key | [`MlKem768PrivateKey`], the 64-byte seed | [`MlKem1024PrivateKey`], the 64-byte seed |
//! | Ciphertext | [`MlKem768Ciphertext`], 1088 bytes | [`MlKem1024Ciphertext`], 1568 bytes |
//! | Shared secret | [`SharedSecret<32>`] | [`SharedSecret<32>`] |
//!
//! The name tokens `MLKEM768` and `MLKEM1024` are not part of the Noise
//! specification.
//!
//! # Private keys
//!
//! A private key is the 64-byte seed `d ‖ z` of FIPS 203 §3.3, which is
//! also its only import and export format
//! ([`from_seed`](MlKem768PrivateKey::from_seed) /
//! [`to_seed`](MlKem768PrivateKey::to_seed)); an expanded decapsulation key
//! cannot be imported. The seed is expanded once, when the key is built,
//! into a decapsulation key that the private key keeps in its own heap
//! allocation. The parameter set is part of the type: the same seed under
//! the other parameter set expands to an unrelated key pair (FIPS 203,
//! Appendix C.2).
//!
//! A key built by [`generate`](MlKem768PrivateKey::generate) or
//! [`from_seed`](MlKem768PrivateKey::from_seed) passes a pairwise
//! consistency test first: an encapsulation to its own public key must
//! decapsulate to the same secret. The test's encapsulation randomness is
//! derived from the public key, never drawn from an RNG. A handshake
//! ephemeral, minted by
//! [`generate_ephemeral_key`](crate::provider::CryptoKeyProvider::generate_ephemeral_key),
//! skips the test.
//!
//! A private key is not `Clone`, and a handshake consumes its static key. A
//! caller that reuses one long-lived static key, as a server does, keeps it
//! and passes each handshake a
//! [`duplicate`](MlKem768PrivateKey::duplicate): the same key pair in a
//! heap allocation of its own, copied from the original's, with no seed
//! expansion, no second pairwise consistency test and no RNG draw. That is
//! one way to reuse it; to keep a single copy of the secret for every
//! handshake, wrap the provider in [`SharedKem`](crate::provider::SharedKem),
//! hold the key in a [`SharedKemStatic`](crate::provider::SharedKemStatic),
//! and give each handshake a
//! [`handle`](crate::provider::SharedKemStatic::handle) instead.
//!
//! To persist a static key, generate it once and store its
//! [`to_seed`](MlKem768PrivateKey::to_seed) (64 secret bytes) as a secret:
//! in an OS keystore, or in a file with mode 0600 excluded from backups. At
//! every start-up, rebuild it with
//! [`from_seed`](MlKem768PrivateKey::from_seed) and check it against what
//! you pinned at enrolment, somewhere the seed's store cannot rewrite: the
//! public key, and a digest of the whole seed, since the seed's second half
//! `z` does not show in the public key. `to_seed` shows how. On macOS and
//! iOS, the companion crate `hiss-apple` can keep a static ML-KEM key in the
//! Secure Enclave instead.
//!
//! # Validation
//!
//! * **Public keys.** Every [`MlKem768PublicKey`] / [`MlKem1024PublicKey`]
//!   parsed from bytes has passed the FIPS 203 §7.2 checks: the exact length
//!   and the modulus check (every encoded coefficient below `q = 3329`). The
//!   public key of a key pair this module generated is the output of key
//!   generation itself.
//! * **Ciphertexts** are checked by length only. ML-KEM rejects implicitly: a
//!   correctly sized ciphertext that was not produced by encapsulation to the
//!   key decapsulates to a pseudorandom secret, not to an error, so nothing
//!   at this layer reports it.
//!
//! # Randomness
//!
//! Through [`EphemeralOnly`], key generation draws `d` then `z` (two 32-byte
//! draws) and encapsulation draws `m` (one 32-byte draw) from the provider's
//! RNG. FIPS 203 §3.3 asks for a random bit generator with a security
//! strength of at least 192 bits for ML-KEM-768 and 256 bits for
//! ML-KEM-1024. The peer that decapsulates recovers `m`, so each
//! encapsulation discloses raw RNG output: the RNG must be one whose outputs
//! reveal nothing about its state or its other outputs.
//!
//! # Zeroization
//!
//! `hiss` wipes, with the volatile writes of [`crate::zeroize`]: the seed,
//! and the expanded decapsulation key from `cryptoxide`'s result, which are
//! copied straight into one heap allocation and wiped before that allocation
//! is freed when the private key is dropped (a duplicate's allocation is
//! filled straight from its source's, and wiped when the duplicate is
//! dropped); every shared secret, when its [`SharedSecret`] is dropped; the
//! coins it draws (`d ‖ z` once the key is built, `m` once encapsulation
//! returns, and both when an RNG panic unwinds through the draw); the key
//! pair, ciphertext and shared secret `cryptoxide` returns, in place, once
//! copied; and the values of the pairwise consistency test.
//!
//! Two kinds of copies are not wiped. Values that `cryptoxide` creates
//! internally while computing — intermediate polynomials, hash states, the
//! decrypted message and the rejection secret during decapsulation, and the
//! copies its functions make before returning — are not wiped, because
//! `hiss` cannot reach them. And a move copies bytes and does not erase the
//! source: a [`SharedSecret`] returned by decapsulation, or with the
//! ciphertext by encapsulation, is moved on its way to the caller, and each
//! move can leave an image of it that nothing wipes. Moving a private key
//! moves pointers only.
//!
//! # Backend
//!
//! Software only, on every platform, through `cryptoxide`'s `mlkem` module.
//!
//! [`Protocol`]: crate::noise::Protocol
//! [`KemProvider`]: crate::provider::KemProvider
//! [`EphemeralOnly`]: crate::provider::EphemeralOnly
//! [pqnoise]: https://github.com/primetype/hiss/blob/main/docs/pqnoise.md

#[cfg(test)]
mod acvp;
mod not_a_dh_curve;
#[cfg(test)]
mod wycheproof;

use std::fmt;

use cryptoxide::constant_time::CtEqual;
use cryptoxide::hashing::sha3::Sha3_256;
use cryptoxide::mlkem;
use rand_core::CryptoRng;

use super::{Curve, KemCurve, SharedSecret};
use crate::zeroize::{PlainBytes, WipeInPlace, Wiped};

/// Domain separator for the pairwise-consistency-test coins:
/// `m = SHA3-256(PCT_LABEL ‖ ek)`.
const PCT_LABEL: &[u8] = b"hiss/mlkem/pct/v1";

/// Length in bytes of an ML-KEM private-key seed `d ‖ z`.
const SEED: usize = 64;

// ── Errors ──────────────────────────────────────────────────────

/// Errors raised by ML-KEM key parsing, key generation and import.
///
/// Shared by both parameter sets. Encapsulation and decapsulation through
/// [`EphemeralOnly`](crate::provider::EphemeralOnly) never fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A public (encapsulation) key was not exactly the parameter set's
    /// length (1184 bytes for ML-KEM-768, 1568 for ML-KEM-1024) — the type
    /// check of FIPS 203 §7.2.
    #[error("invalid ML-KEM public key length")]
    InvalidPublicKeyLength,
    /// A public (encapsulation) key encodes a coefficient that is not
    /// reduced modulo `q = 3329` — the modulus check of FIPS 203 §7.2.
    #[error("ML-KEM public key fails the FIPS 203 modulus check")]
    PublicKeyNotReduced,
    /// A ciphertext was not exactly the parameter set's length (1088 bytes
    /// for ML-KEM-768, 1568 for ML-KEM-1024) — the type check of FIPS 203
    /// §7.3.
    #[error("invalid ML-KEM ciphertext length")]
    InvalidCiphertextLength,
    /// A freshly built key pair failed its pairwise consistency test: an
    /// encapsulation to its own public key did not decapsulate to the same
    /// secret. This indicates a fault; a correct implementation produces it
    /// only with FIPS 203's negligible decapsulation failure probability.
    #[error("ML-KEM key pair failed its pairwise consistency test")]
    PairwiseConsistency,
}

impl Error {
    /// The `hiss` variant for a `cryptoxide` encapsulation-key error.
    fn from_ek(e: mlkem::Error) -> Self {
        match e {
            mlkem::Error::InvalidModulus => Self::PublicKeyNotReduced,
            // `InvalidLength` is ruled out before `cryptoxide` is called
            // (`from_bytes` converts to a fixed-size array first), and
            // `InvalidHash` is a decapsulation-key error, which nothing here
            // can raise. Neither is reachable; map them to the length error.
            // A wildcard rather than the two names, so that a variant added
            // in a `cryptoxide` patch release does not break the build.
            _ => Self::InvalidPublicKeyLength,
        }
    }
}

// SAFETY: `cryptoxide`'s shared secret is `struct SharedSecret([u8; 32])`
// (`cryptoxide` 0.6.3 to 0.6.8, `mlkem/mod.rs`): bytes only, as the size
// assertion below and `WipeInPlace::new`'s checks confirm at compile time.
unsafe impl PlainBytes for mlkem::SharedSecret {}
const _: () = assert!(size_of::<mlkem::SharedSecret>() == mlkem::SHARED_SECRET_LENGTH);

/// Copy a `cryptoxide` shared secret into a `hiss` [`SharedSecret`], through
/// a buffer that wipes itself.
fn shared_secret(k: &mlkem::SharedSecret) -> SharedSecret<32> {
    let mut bytes = Wiped::new([0u8; 32]);
    bytes.copy_from_slice(k.as_ref());
    SharedSecret::new(*bytes)
}

/// The pairwise-consistency-test coins for an encapsulation key: public,
/// derived from the key, so the test draws nothing from any RNG.
fn pct_coins(ek: &[u8]) -> Wiped<[u8; 32]> {
    Wiped::new(Sha3_256::new().update(PCT_LABEL).update(ek).finalize())
}

/// The secret half of a private key — the seed and the decapsulation key
/// expanded from it — kept together in one heap allocation, so that moving
/// a private key moves a pointer and never copies key material.
struct Secret<Dk> {
    seed: [u8; SEED],
    expanded: Dk,
}

impl<Dk: PlainBytes> Secret<Dk> {
    /// Build the secret **directly in its heap allocation**, copying the seed
    /// and the expanded key into place, so that no image of either is built
    /// on the stack on the way (`Box::new(value)` builds `value` first).
    ///
    /// Key expansion passes the seed and the key pair `cryptoxide` returned;
    /// a private key's `duplicate` passes its own allocation's fields, so
    /// that copy goes from one heap allocation straight to the other.
    fn boxed(seed: &[u8; SEED], expanded: &Dk) -> Box<Wiped<Self>> {
        const {
            assert!(
                !core::mem::needs_drop::<Dk>(),
                "the expanded key must be a plain byte container"
            );
            assert!(
                align_of::<Dk>() == 1,
                "the expanded key must be a plain byte container"
            );
        };
        let mut slot = Box::<Wiped<Self>>::new_uninit();
        // `Wiped` and `ManuallyDrop` are `repr(transparent)`, so this is a
        // pointer to the `Secret` inside the allocation.
        let secret = slot.as_mut_ptr().cast::<Self>();
        // SAFETY: `secret` points to an allocation sized and aligned for a
        // `Secret<Dk>`, which this function owns uniquely; `&raw mut` forms
        // no reference to the uninitialised fields. The allocation is fresh,
        // so it overlaps neither source, each a live shared borrow (another
        // key's allocation, when `duplicate` is the caller). Both fields are
        // written in full, and `Secret` has no other bytes that need
        // initialising, so the value is initialised before `assume_init`.
        // The expanded key is copied bitwise: `Dk` is `PlainBytes`
        // (`cryptoxide`'s decapsulation key, a byte array newtype; no drop
        // glue and alignment 1, asserted above), for which a bitwise copy is
        // an independent value equal to its `Clone`.
        unsafe {
            (&raw mut (*secret).seed).copy_from_nonoverlapping(seed, 1);
            (&raw mut (*secret).expanded).copy_from_nonoverlapping(expanded, 1);
            slot.assume_init()
        }
    }
}

/// Split a seed into its `d` and `z` halves.
fn halves(seed: &[u8; SEED]) -> (&[u8; 32], &[u8; 32]) {
    match (seed.first_chunk::<32>(), seed.last_chunk::<32>()) {
        (Some(d), Some(z)) => (d, z),
        // A 64-byte array always has a first and a last 32-byte chunk.
        _ => unreachable!("a 64-byte seed has two 32-byte halves"),
    }
}

macro_rules! mlkem_set {
    (
        set: $set:literal,
        name: $name:literal,
        marker: $marker:ident,
        public: $public:ident,
        private: $private:ident,
        ciphertext: $ciphertext:ident,
        cx_ek: $cx_ek:ident,
        cx_dk: $cx_dk:ident,
        cx_ct: $cx_ct:ident,
        keypair: $keypair:ident,
        encapsulate: $encapsulate:ident,
        decapsulate: $decapsulate:ident,
        ek_len: $ek_len:literal,
        ct_len: $ct_len:literal $(,)?
    ) => {
        // ── Marker ──────────────────────────────────────────────

        #[doc = concat!($set, " (FIPS 203) marker — Noise name token `", $name, "`.")]
        ///
        /// Zero-sized type implementing [`Curve`] and [`KemCurve`], and
        /// **not** [`DhCurve`](super::DhCurve): it is the curve of PQNoise
        /// suites, whose patterns use `ekem`/`skem` (see the
        /// [module documentation](self)).
        #[doc = concat!(
                    "Its keys are [`", stringify!($public), "`] and [`",
                    stringify!($private), "`]; its ciphertext is [`",
                    stringify!($ciphertext), "`]."
                )]
        #[derive(Debug, Clone, Copy, Default)]
        pub struct $marker;

        impl Curve for $marker {
            const NAME: &'static str = $name;
            const PUBLIC_KEY_SIZE: usize = $ek_len;
            /// The private key is stored and exported as its 64-byte seed.
            const PRIVATE_KEY_SIZE: usize = SEED;

            type Error = Error;
            type PublicKey = $public;

            fn public_key_from_bytes(bytes: &[u8]) -> Result<Self::PublicKey, Self::Error> {
                $public::from_bytes(bytes)
            }
        }

        impl super::kem_sealed::Sealed for $marker {}

        // SAFETY: `cryptoxide`'s encapsulation key, decapsulation key and
        // ciphertext are each `struct([u8; LENGTH])` (`cryptoxide` 0.6.3 to
        // 0.6.8, `mlkem/mod.rs`): bytes only, as the size assertions below
        // and the checks in `WipeInPlace::new` and `Secret::boxed` confirm at
        // compile time.
        unsafe impl PlainBytes for mlkem::$cx_ek {}
        // SAFETY: as for the encapsulation key, above.
        unsafe impl PlainBytes for mlkem::$cx_dk {}
        // SAFETY: as for the encapsulation key, above.
        unsafe impl PlainBytes for mlkem::$cx_ct {}
        const _: () = {
            assert!(size_of::<mlkem::$cx_ek>() == mlkem::$cx_ek::LENGTH);
            assert!(size_of::<mlkem::$cx_dk>() == mlkem::$cx_dk::LENGTH);
            assert!(size_of::<mlkem::$cx_ct>() == mlkem::$cx_ct::LENGTH);
        };

        impl KemCurve for $marker {
            const CIPHERTEXT_SIZE: usize = $ct_len;
            const SHARED_SECRET_SIZE: usize = 32;

            type Ciphertext = $ciphertext;
            type SharedSecret = SharedSecret<32>;

            fn ciphertext_from_bytes(bytes: &[u8]) -> Result<Self::Ciphertext, Self::Error> {
                $ciphertext::from_bytes(bytes)
            }
        }

        // ── Public key ──────────────────────────────────────────

        #[doc = concat!("An ", $set, " public (encapsulation) key.")]
        ///
        #[doc = concat!(
                    "The ", stringify!($ek_len), "-byte FIPS 203 encoding, kept on the heap ",
                    "so that the value moves as a pointer. Every value of this type was ",
                    "either parsed by [`from_bytes`](Self::from_bytes), which applies the ",
                    "FIPS 203 §7.2 length and modulus checks, or produced by key generation."
                )]
        ///
        /// `Clone` allocates; the type is not `Copy`.
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $public(Box<[u8; $ek_len]>);

        impl $public {
            /// Length in bytes of the encoded key.
            pub const SIZE: usize = $ek_len;

            /// Parse an encoded public key, applying the FIPS 203 §7.2 checks.
            ///
            /// # Errors
            ///
            /// [`Error::InvalidPublicKeyLength`] if `bytes` is not exactly
            #[doc = concat!(stringify!($ek_len), " bytes long;")]
            /// [`Error::PublicKeyNotReduced`] if any encoded coefficient is not
            /// below `q = 3329`.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                let array: &[u8; $ek_len] = bytes
                    .try_into()
                    .map_err(|_| Error::InvalidPublicKeyLength)?;
                mlkem::$cx_ek::from_bytes(*array).map_err(Error::from_ek)?;
                Ok(Self(Box::new(*array)))
            }

            /// The FIPS 203 encoding of the key.
            pub fn to_bytes(&self) -> &[u8; $ek_len] {
                &self.0
            }

            /// Wrap the encapsulation key that key generation returned. Its
            /// coefficients are reduced by construction.
            fn from_generated(ek: &mlkem::$cx_ek) -> Self {
                let mut bytes = Box::new([0u8; $ek_len]);
                bytes.copy_from_slice(ek.as_ref());
                Self(bytes)
            }

            /// The key as `cryptoxide`'s type. Cannot fail on a value of this
            /// type, whose bytes were checked on construction.
            fn to_cryptoxide(&self) -> Result<mlkem::$cx_ek, Error> {
                mlkem::$cx_ek::from_bytes(*self.0).map_err(Error::from_ek)
            }

            /// Encapsulate to this key with the coins `m`.
            pub(crate) fn encapsulate_with(
                &self,
                m: &[u8; 32],
            ) -> Result<($ciphertext, SharedSecret<32>), Error> {
                Ok($ciphertext::encapsulate_to(&self.to_cryptoxide()?, m))
            }

            /// Encapsulate to this key, drawing `m` from `rng` (one 32-byte
            /// draw) into a buffer that is wiped before returning, unwinding
            /// included.
            pub(crate) fn encapsulate<R: CryptoRng>(
                &self,
                rng: &mut R,
            ) -> Result<($ciphertext, SharedSecret<32>), Error> {
                let mut m = Wiped::new([0u8; 32]);
                rng.fill_bytes(&mut *m);
                self.encapsulate_with(&m)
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

        // ── Ciphertext ──────────────────────────────────────────

        #[doc = concat!("An ", $set, " ciphertext, ", stringify!($ct_len), " bytes.")]
        ///
        /// Held inline, so building one never allocates. Checked by length
        /// only (see the [module documentation](self#validation)). Not
        /// `Copy`, to keep implicit copies of a kilobyte-sized value out of
        /// sight; `Clone` is explicit.
        #[derive(Clone, PartialEq, Eq, Hash)]
        pub struct $ciphertext([u8; $ct_len]);

        impl $ciphertext {
            /// Length in bytes of the ciphertext.
            pub const SIZE: usize = $ct_len;

            /// Parse a ciphertext, checking its length only.
            ///
            /// # Errors
            ///
            /// [`Error::InvalidCiphertextLength`] if `bytes` is not exactly
            #[doc = concat!(stringify!($ct_len), " bytes long.")]
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                let array: &[u8; $ct_len] = bytes
                    .try_into()
                    .map_err(|_| Error::InvalidCiphertextLength)?;
                Ok(Self(*array))
            }

            /// The ciphertext bytes.
            pub fn to_bytes(&self) -> &[u8; $ct_len] {
                &self.0
            }
        }

        impl $ciphertext {
            /// Encapsulate to a `cryptoxide` encapsulation key with the coins
            /// `m`. The ciphertext and shared secret `cryptoxide` returns are
            /// wiped in place once copied.
            fn encapsulate_to(ek: &mlkem::$cx_ek, m: &[u8; 32]) -> (Self, SharedSecret<32>) {
                let mut returned = mlkem::$encapsulate(ek, m);
                let returned = WipeInPlace::new(&mut returned);
                let (ct, k) = &*returned;
                let mut out = Self([0u8; $ct_len]);
                out.0.copy_from_slice(ct.as_ref());
                (out, shared_secret(k))
            }
        }

        impl From<[u8; $ct_len]> for $ciphertext {
            /// Any correctly sized byte string is a ciphertext.
            fn from(bytes: [u8; $ct_len]) -> Self {
                Self(bytes)
            }
        }

        impl AsRef<[u8]> for $ciphertext {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl fmt::Debug for $ciphertext {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($ciphertext))
                    .field(&hex::encode(self.0))
                    .finish()
            }
        }

        // ── Private key ─────────────────────────────────────────

        #[doc = concat!("An ", $set, " private key: its 64-byte seed `d ‖ z`, expanded.")]
        ///
        /// Holds the seed and the decapsulation key expanded from it, together
        /// in one heap allocation this key owns, and the public key. Moving
        /// the key moves pointers only. On drop the seed and the expanded key
        /// are wiped before their allocation is freed. Its `Debug` prints no
        /// key material.
        ///
        /// Not `Clone`, so that generic code never copies secret key
        /// material unseen. A handshake consumes its static key, so to reuse
        /// one long-lived key across handshakes, pass each handshake a
        /// [`duplicate`](Self::duplicate): a copy of the seed and the
        /// expanded key, where [`from_seed`](Self::from_seed) would expand
        /// the seed and run the pairwise consistency test again.
        ///
        /// To keep one copy for every handshake instead, give the handshakes
        /// a provider of your own whose
        /// [`PrivateKey`](crate::provider::CryptoKeyProvider::PrivateKey) is a
        /// shared handle: for example an enum of `Arc<Self>`, for the static,
        /// and `Self`, for an ephemeral, whose operations delegate to
        /// [`EphemeralOnly`](crate::provider::EphemeralOnly) on the key behind
        /// the handle. A handshake then drops only its handle, and the key is
        /// wiped when the last handle is dropped, which an unfinished
        /// handshake postpones.
        /// `hiss` ships one: [`SharedKem`](crate::provider::SharedKem).
        ///
        /// Decapsulation goes through
        /// [`KemProvider::decapsulate`](crate::provider::KemProvider::decapsulate).
        pub struct $private {
            secret: Box<Wiped<Secret<mlkem::$cx_dk>>>,
            public: $public,
        }

        impl $private {
            /// Length in bytes of the seed `d ‖ z`
            #[doc = concat!("([`", stringify!($marker), "`]'s [`Curve::PRIVATE_KEY_SIZE`]).")]
            pub const SEED_SIZE: usize = SEED;

            /// Build a private key from its seed `d ‖ z` (FIPS 203 §3.3) and
            /// check it with a pairwise consistency test.
            ///
            /// The seed is copied into the key, which wipes its copy on drop;
            /// the caller's buffer remains the caller's to wipe.
            ///
            /// Both halves must be drawn independently for each key pair:
            /// keys imported from seeds that share `d` or `z` are not
            /// independent key pairs, and do not meet
            /// [`KemCurve`]'s binding requirement between each other.
            ///
            /// # Errors
            ///
            /// [`Error::PairwiseConsistency`] if the key pair fails the test,
            /// which indicates a fault (see the variant).
            pub fn from_seed(seed: &[u8; SEED]) -> Result<Self, Error> {
                Self::expand_then(seed, Self::checked)
            }

            /// The seed `d ‖ z`: the key's storage format.
            ///
            /// Secret material, returned by reference so no copy leaves the
            /// key unless the caller makes one.
            ///
            /// To persist a static key, store this as a secret (an OS
            /// keystore, or a file with mode 0600 excluded from backups) and
            /// rebuild the key with [`from_seed`](Self::from_seed). Pin the
            /// public key and a digest of the whole seed at enrolment,
            /// somewhere the seed's store cannot rewrite, and compare both
            /// after loading: the seed's second half `z` does not show in the
            /// public key.
            ///
            /// ```
            #[doc = concat!("use hiss::curve::mlkem::", stringify!($private), ";")]
            /// use hiss::noise::{Blake2b, Hash};
            ///
            /// // Once, at enrolment.
            #[doc = concat!("let key = ", stringify!($private), "::generate(rand::rng())?;")]
            /// let stored = key.to_seed().to_vec(); // stands in for a keystore entry
            /// let pinned_public = key.public_key().clone();
            /// let pinned_digest = Blake2b::hash(key.to_seed());
            ///
            /// // At every start-up.
            #[doc = concat!("let seed: &[u8; ", stringify!($private), "::SEED_SIZE] = stored.as_slice().try_into()?;")]
            #[doc = concat!("let key = ", stringify!($private), "::from_seed(seed)?;")]
            /// assert_eq!(key.public_key(), &pinned_public);
            /// assert_eq!(Blake2b::hash(key.to_seed()), pinned_digest);
            /// # Ok::<(), Box<dyn std::error::Error>>(())
            /// ```
            pub fn to_seed(&self) -> &[u8; SEED] {
                &self.secret.seed
            }

            /// The public (encapsulation) key of this key pair.
            pub fn public_key(&self) -> &$public {
                &self.public
            }

            /// A second key object for the same key pair, for a caller that
            /// reuses one long-lived static key across handshakes: each
            /// handshake consumes its static by value, so hand it a duplicate
            /// and keep the original.
            ///
            /// The duplicate's secret gets a heap allocation of its own,
            /// filled from this key's, and wipes it on its own drop; dropping
            /// either key leaves the other usable. Nothing is recomputed:
            /// the seed is not expanded again, the pairwise consistency test
            /// is not run again, and nothing is drawn from any RNG. The
            /// duplicate is exactly as checked as this key.
            ///
            /// It is the same key pair, not an independent one: it has the
            /// same seed and decapsulates every ciphertext, rejected ones
            /// included, to the same secret. Each duplicate is one more copy
            /// of the secret in memory for as long as it lives. To keep a
            /// single copy of the secret for every handshake, wrap the
            /// provider in [`SharedKem`](crate::provider::SharedKem) and give
            /// each handshake a
            /// [`handle`](crate::provider::SharedKemStatic::handle) instead.
            ///
            /// ```
            #[doc = concat!("use hiss::curve::mlkem::", stringify!($private), ";")]
            ///
            #[doc = concat!("let server = ", stringify!($private), "::generate(rand::rng())?;")]
            /// // Once per handshake: the handshake consumes the duplicate.
            /// let for_this_handshake = server.duplicate();
            /// assert_eq!(for_this_handshake.public_key(), server.public_key());
            /// # Ok::<(), hiss::curve::mlkem::Error>(())
            /// ```
            #[must_use = "an unused duplicate is a needless copy of the secret key"]
            pub fn duplicate(&self) -> Self {
                Self {
                    secret: Secret::boxed(&self.secret.seed, &self.secret.expanded),
                    public: self.public.clone(),
                }
            }

            /// Generate a static key from `rng` and check it with a pairwise
            /// consistency test.
            ///
            /// Draws `d` then `z`, 32 bytes each, into a buffer that is wiped
            /// once the key is built.
            ///
            /// # Errors
            ///
            /// [`Error::PairwiseConsistency`], as for
            /// [`from_seed`](Self::from_seed).
            pub fn generate<R: CryptoRng>(mut rng: R) -> Result<Self, Error> {
                let mut seed = Wiped::new([0u8; SEED]);
                Self::draw_seed(&mut rng, &mut seed);
                Self::expand_then(&seed, Self::checked)
            }

            /// Generate a key without the pairwise consistency test — for
            /// handshake ephemerals, used once and discarded.
            pub(crate) fn generate_unchecked<R: CryptoRng>(rng: &mut R) -> Self {
                let mut seed = Wiped::new([0u8; SEED]);
                Self::draw_seed(rng, &mut seed);
                Self::expand_then(&seed, |key, _| key)
            }

            /// Draw `d` then `z` into the caller's seed buffer, which wipes
            /// itself; the buffer is filled where it lies, never moved.
            fn draw_seed<R: CryptoRng>(rng: &mut R, seed: &mut [u8; SEED]) {
                let (d, z) = seed.split_at_mut(32);
                rng.fill_bytes(d);
                rng.fill_bytes(z);
            }

            /// `then` for a key that must pass the pairwise consistency test.
            fn checked(key: Self, ek: &mlkem::$cx_ek) -> Result<Self, Error> {
                key.pairwise_consistency(ek)?;
                Ok(key)
            }

            /// Expand a seed into a key. The seed and the expanded key are
            /// copied straight into the key's allocation
            /// ([`Secret::boxed`]), and the key pair `cryptoxide` returns is
            /// wiped in place.
            ///
            /// `then` receives the key and the encapsulation key exactly as
            /// key generation returned it, so the pairwise consistency test
            /// runs on it without re-parsing. The key pair is wiped after
            /// `then` returns or unwinds.
            fn expand_then<T>(seed: &[u8; SEED], then: impl FnOnce(Self, &mlkem::$cx_ek) -> T) -> T {
                let (d, z) = halves(seed);
                let mut returned = mlkem::$keypair(d, z);
                let returned = WipeInPlace::new(&mut returned);
                let (ek, dk) = &*returned;
                let key = Self {
                    secret: Secret::boxed(seed, dk),
                    public: $public::from_generated(ek),
                };
                then(key, ek)
            }

            /// FIPS 203 §7.1's pair-wise consistency check, with coins
            /// derived from the public key rather than drawn from an RNG.
            /// Both secrets are wiped when the test returns.
            /// `ek` is this key's encapsulation key as key generation
            /// returned it.
            fn pairwise_consistency(&self, ek: &mlkem::$cx_ek) -> Result<(), Error> {
                let m = pct_coins(ek.as_ref());
                let (ct, k_enc) = $ciphertext::encapsulate_to(ek, &m);
                #[cfg(test)]
                tests::note_pct_run(ct.as_ref());
                let k_dec = self.decapsulate(&ct);
                if k_enc.as_bytes().ct_eq(k_dec.as_bytes()).is_true() {
                    Ok(())
                } else {
                    Err(Error::PairwiseConsistency)
                }
            }

            /// Decapsulate `ct`. Never fails: a ciphertext that was not
            /// produced by encapsulation to this key yields an unrelated,
            /// pseudorandom secret (implicit rejection).
            pub(crate) fn decapsulate(&self, ct: &$ciphertext) -> SharedSecret<32> {
                let ct = mlkem::$cx_ct::from(ct.0);
                let mut returned = mlkem::$decapsulate(&self.secret.expanded, &ct);
                let returned = WipeInPlace::new(&mut returned);
                shared_secret(&returned)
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

mlkem_set! {
    set: "ML-KEM-768",
    name: "MLKEM768",
    marker: MlKem768,
    public: MlKem768PublicKey,
    private: MlKem768PrivateKey,
    ciphertext: MlKem768Ciphertext,
    cx_ek: EncapsulationKey768,
    cx_dk: DecapsulationKey768,
    cx_ct: Ciphertext768,
    keypair: keypair768,
    encapsulate: encapsulate768,
    decapsulate: decapsulate768,
    ek_len: 1184,
    ct_len: 1088,
}

mlkem_set! {
    set: "ML-KEM-1024",
    name: "MLKEM1024",
    marker: MlKem1024,
    public: MlKem1024PublicKey,
    private: MlKem1024PrivateKey,
    ciphertext: MlKem1024Ciphertext,
    cx_ek: EncapsulationKey1024,
    cx_dk: DecapsulationKey1024,
    cx_ct: Ciphertext1024,
    keypair: keypair1024,
    encapsulate: encapsulate1024,
    decapsulate: decapsulate1024,
    ek_len: 1568,
    ct_len: 1568,
}

#[cfg(test)]
mod tests;
