//! Cryptographic providers — the backends that *perform* a curve's
//! operations, and the trait family that defines them.
//!
//! Where [`crate::curve`] holds the curve math and key/handle types, a
//! **provider** describes *where and how* keys live — an environment, not
//! a curve. A provider is parameterised by a
//! [`Curve`], and one provider may back several
//! curves (it implements the trait family once per curve it supports).
//!
//! The family mirrors the curve capability split
//! ([`DhCurve`] /
//! [`SigningCurve`]):
//!
//! * [`CryptoKeyProvider`] — the shared base: the `PrivateKey`/`Error` types,
//!   the (cheap, synchronous) public-key extraction, and synchronous key
//!   generation (so a sign-only curve can still mint keys).
//! * [`CryptoKeyProviderAsync`] — the asynchronous mirror of key generation.
//! * [`DhProvider`] / [`DhProviderAsync`] — synchronous / asynchronous
//!   Diffie–Hellman over a [`DhCurve`].
//! * [`SigningProvider`] / [`SigningProviderAsync`] — digital signatures over
//!   a [`SigningCurve`]. The Noise handshake never
//!   signs, so these are independent of the DH surface.
//! * [`KemProvider`] — key encapsulation over a [`KemCurve`] (ML-KEM): what
//!   a PQNoise handshake's `ekem`/`skem` tokens call.
//!
//! All operation traits are **independent**: a backend implements exactly the
//! ones its curve and environment support — a DH-only curve has no signing
//! impl at all.
//!
//! A [`noise!`](crate::noise!) handshake takes only synchronous traits:
//! [`DhProvider`] for a classical pattern, [`KemProvider`] for a PQNoise one.
//! No handshake takes an `*Async` trait; those are for code of your own that
//! awaits a backend directly. A backend whose calls suspend can back a
//! handshake only by blocking inside the synchronous traits.
//!
//! [`SharedKem`] wraps any [`KemProvider`] so that PQNoise handshakes share
//! one static key through a handle, instead of each holding a copy of it.
//!
//! [`MlDsaSigner`] is software ML-DSA (FIPS 204): key generation and hedged
//! signing for [`MlDsa87`](crate::curve::mldsa::MlDsa87), the recommended
//! set, and [`MlDsa65`](crate::curve::mldsa::MlDsa65). It is a provider of
//! its own rather than part of [`EphemeralOnly`] because hedged signing
//! draws 32 bytes from the generator for every signature, behind
//! [`SigningProvider::sign`]'s `&self`: it keeps its generator behind a lock,
//! which `EphemeralOnly`, whose `Clone`, `Send` and `Sync` follow its
//! generator's, does not. It is not a handshake provider: the handshake never
//! signs.
//!
//! # Security posture
//!
//! A cryptographic property belongs to whatever actually computes it, so a
//! guarantee about one backend says nothing about another. The crate-wide
//! properties — the message-length limit, peer-key validation, zeroise-on-drop,
//! the absence of a low-order check on `25519`/`448` — are listed at
//! [crate level](crate#security-posture). What follows is what each backend
//! adds, or does not.
//!
//! **[`EphemeralOnly`] — software, every platform.**
//!
//! * P-256 scalar multiplication is `eccoxide`'s, and on this release `hiss`
//!   makes **no constant-time claim** for it. `hiss` requires `eccoxide`
//!   0.5.1, whose modular inversion, as compiled at cargo's default release
//!   optimisation level, branches on secret-derived values; key generation,
//!   ECDH and ECDSA signing reach it. A fix is expected upstream, and `hiss`
//!   will require it when it is released; `SECURITY.md` has the detail. (The
//!   fixed-base comb relies on `eccoxide`'s `table` feature, enabled by
//!   default.)
//! * ECDSA signing is deterministic (RFC 6979), low-S, and non-malleable, with
//!   no signing RNG.
//! * A degenerate (identity) P-256 ECDH result is rejected rather than
//!   returned. This is defence in depth, not a fix: a parsed public key cannot
//!   hold the identity under *either* backend, so the state is unreachable
//!   through the public API.
//! * Elliptic-curve private keys are zeroised on drop — they are raw scalars
//!   held in process memory, which is exactly why it matters here and not on
//!   the enclave.
//! * ML-KEM decapsulation rejects implicitly, as FIPS 203 specifies: a wrong
//!   ciphertext yields an unrelated secret, so the handshake fails at the next
//!   tag rather than with an error of its own. An ML-KEM private key's 64-byte
//!   seed and expanded decapsulation key sit in a heap allocation of their
//!   own, wiped before it is freed (what is not wiped is in `SECURITY.md`).
//!
//! P-384 and P-521 (software only, over `eccoxide`'s `secp384r1` and
//! `secp521r1`) share P-256's point validation (plus an exact-length check on
//! public keys), identity rejection and private-key handling. The first bullet
//! above applies to their key agreement too: `hiss` makes no constant-time
//! claim for either.
//!
//! **`AppleSecureEnclave` — macOS, iOS.** Its P-256 arithmetic is the
//! platform's, so none of the four elliptic-curve bullets above are `hiss`'s
//! to promise, and `hiss` does not verify them.
//!
//! * ECDSA is **randomized, not RFC 6979, and not low-S**: the Security
//!   framework derives its own per-signature nonce, and `hiss` decodes the DER
//!   it returns without normalising. Signing one message twice gives two
//!   different signatures.
//! * The DH result is taken as given beyond a length check; `hiss` adds no
//!   degeneracy check on that path.
//! * A P-256 private key is never in the process to zeroise — the handle is a
//!   `SecKey`. Its Ed25519 keys *are* software, over a hardware-sealed seed,
//!   and do zeroise.
//!
//! **[`MlDsaSigner`] — software, every platform.** Keys in your process
//! memory, zeroized on drop (the limits are in `SECURITY.md`); hedged signing
//! from the generator you supply, 32 bytes per signature, behind a lock;
//! generates keys and signs; verification is a method of the public key and
//! needs no provider; it takes no part in a handshake.
//!
//! The Noise handshake never signs ([`SigningProvider`] is independent of
//! [`DhProvider`]), so the ECDSA and ML-DSA points concern an identity layer
//! built around a channel rather than the channel itself.

use std::future::Future;

use rand_core::CryptoRng;

use crate::curve::SharedSecret;
use crate::curve::ed25519::{
    Ed25519, Ed25519PublicKey, Ed25519Signature, SoftwareEd25519PrivateKey,
};
use crate::curve::mlkem::{
    MlKem768, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey, MlKem1024,
    MlKem1024Ciphertext, MlKem1024PrivateKey, MlKem1024PublicKey,
};
use crate::curve::p256::{P256, P256Signature, P256r1PrivateKey, P256r1PublicKey};
use crate::curve::p384::{P384, P384r1PrivateKey, P384r1PublicKey};
use crate::curve::p521::{P521, P521r1PrivateKey, P521r1PublicKey};
use crate::curve::x448::{SoftwareX448PrivateKey, X448, X448PublicKey};
use crate::curve::x25519::{SoftwareX25519PrivateKey, X25519, X25519PublicKey};
use crate::curve::{Curve, DhCurve, KemCurve, SigningCurve};

#[cfg(any(target_os = "macos", target_os = "ios"))]
#[cfg_attr(docsrs, doc(cfg(any(target_os = "macos", target_os = "ios"))))]
pub mod apple;
#[cfg(any(target_os = "macos", target_os = "ios"))]
#[cfg_attr(docsrs, doc(cfg(any(target_os = "macos", target_os = "ios"))))]
pub use apple::{AppleSecureEnclave, SeedError};

mod mldsa;
pub use mldsa::MlDsaSigner;

mod shared;
pub use shared::{SharedKem, SharedKemKey, SharedKemStatic};

mod hedged;
pub use hedged::{Hedged, HedgedKem, HedgedKemError, HedgedSeed, HedgedSeedError};

#[cfg(any(target_os = "macos", target_os = "ios"))]
impl SecretKey for crate::provider::apple::P256r1PrivateKey {
    type Curve = P256;
}

// ── Provider trait family ────────────────────────────────────────

/// The shared identity and key lifecycle of a crypto backend: its
/// key/handle types, the (cheap, synchronous) public-key extraction, and
/// synchronous key generation.
///
/// Every operation surface — [`DhProvider`] (DH), [`SigningProvider`]
/// (signing), and their async mirrors — builds on this, so a backend
/// declares its `PrivateKey`/`Error` once and may implement any subset of
/// operations independently. Key generation lives here, **not** on the DH
/// surface, so a sign-only curve can still mint keys. Generic code that only
/// needs the key types or generation (e.g. the handshake state holder) is
/// bounded on this base trait alone.
pub trait CryptoKeyProvider<C: Curve> {
    /// Error type for this backend's operations.
    ///
    /// `'static` so it can be preserved as a boxed `dyn Error` source
    /// (e.g. [`HandshakeError::Crypto`](crate::noise::HandshakeError::Crypto)).
    type Error: std::error::Error + Send + Sync + 'static;

    /// Opaque private key handle.
    ///
    /// On macOS this wraps a `SecKey`; in software it holds the secret
    /// itself (scalar bytes, or an ML-KEM seed and expanded key). Callers
    /// never inspect the key material
    /// directly — all operations go through these traits.
    ///
    /// Intentionally **not** `Clone`: secret keys should not be silently
    /// duplicated. A backend whose handle is cheap to copy (e.g. an Apple
    /// `SecKey` — a refcounted retain, not a copy of key material) may
    /// still derive `Clone` on its own concrete type; the software
    /// backends, which hold raw secret bytes, do not.
    ///
    /// `Send` is the only bound, so a backend may also make this a handle
    /// that shares one key between handshakes, such as an `Arc`. Every
    /// private key a handshake holds has this type, its ephemeral included,
    /// so such a handle must also be able to own a key. A handshake drops
    /// its handles when it completes or is itself dropped, and wipes
    /// nothing: wiping belongs to the key behind the handle. A key that
    /// wipes itself on drop, as the software keys do, is therefore wiped
    /// when its last handle is dropped, which a handshake that has not
    /// finished, on either side, postpones.
    type PrivateKey: Send;

    /// Extract the public key from a private key.
    ///
    /// # Errors
    ///
    /// The backend's [`Error`](Self::Error) when it cannot give the public
    /// key of `key`, such as a hardware key that is no longer available.
    /// [`EphemeralOnly`] never fails here. A handshake reports it as
    /// [`HandshakeError::Crypto`](crate::noise::HandshakeError::Crypto),
    /// with this error as its source.
    fn public_key(&self, key: &Self::PrivateKey) -> Result<C::PublicKey, Self::Error>;

    /// Generate a long-term static key pair, synchronously.
    ///
    /// Takes `&mut self`: a backend that owns its CSPRNG advances it
    /// here; hardware/deterministic backends ignore the receiver.
    ///
    /// # Errors
    ///
    /// The backend's [`Error`](Self::Error) when it cannot make the key. For
    /// [`EphemeralOnly`]: a P-256, P-384 or P-521 scalar its generator did
    /// not produce within the retry budget, or an ML-KEM key that failed its
    /// pairwise consistency test; X25519, X448 and Ed25519 generation does
    /// not fail.
    fn generate_static_key(&mut self) -> Result<Self::PrivateKey, Self::Error>;

    /// Generate an ephemeral key pair for a single handshake, synchronously.
    ///
    /// Mints a fresh per-handshake keypair that is used once and then
    /// discarded with the handshake — it is never persisted. This is
    /// distinct from a long-term static identity key
    /// ([`generate_static_key`](Self::generate_static_key)): a backend may
    /// keep static keys in hardware or on disk, but the ephemeral key is
    /// expected to be cheap and transient. Takes `&mut self` for the same
    /// reason: a backend that owns its CSPRNG advances it here.
    ///
    /// # Errors
    ///
    /// The backend's [`Error`](Self::Error) when it cannot make the key. For
    /// [`EphemeralOnly`], only a P-256, P-384 or P-521 scalar its generator
    /// did not produce within the retry budget. A handshake reports it as
    /// [`HandshakeError::Crypto`](crate::noise::HandshakeError::Crypto),
    /// with this error as its source.
    fn generate_ephemeral_key(&mut self) -> Result<Self::PrivateKey, Self::Error>;
}

/// Asynchronous key generation — the async mirror of
/// [`CryptoKeyProvider`]'s generation methods.
///
/// For backends whose key generation genuinely suspends — remote/WASM
/// backends awaiting I/O. `AppleSecureEnclave` implements it too, but its
/// Security-framework calls are blocking C functions, so those futures do
/// the work and resolve on the first poll rather than suspending.
/// Independent of the DH and signing surfaces, so a
/// sign-only curve can still be generated asynchronously. Both methods
/// return `Send` futures and are suffixed `_async` to avoid clashing with
/// the synchronous methods when a backend implements both.
pub trait CryptoKeyProviderAsync<C: Curve>: CryptoKeyProvider<C> {
    /// Generate a long-term static key pair.
    ///
    /// # Errors
    ///
    /// As for [`CryptoKeyProvider::generate_static_key`].
    fn generate_static_key_async(
        &mut self,
    ) -> impl Future<Output = Result<Self::PrivateKey, Self::Error>> + Send;

    /// Generate an ephemeral key pair for a single Noise handshake.
    ///
    /// # Errors
    ///
    /// As for [`CryptoKeyProvider::generate_ephemeral_key`].
    fn generate_ephemeral_key_async(
        &mut self,
    ) -> impl Future<Output = Result<Self::PrivateKey, Self::Error>> + Send;
}

/// Synchronous Diffie–Hellman over a [`DhCurve`].
///
/// The canonical DH surface, for backends whose operations run to
/// completion on the calling thread — pure software (`eccoxide` /
/// `cryptoxide`) and the Apple Secure Enclave (whose Security-framework
/// calls are synchronous, blocking C functions). It is what the state
/// machines [`noise!`](crate::noise!) generates are generic over.
///
/// Key generation lives on the [`CryptoKeyProvider`] base, not here, so DH
/// and generation are independent capabilities. Signing is a separate
/// capability ([`SigningProvider`]).
///
/// **Independent of [`DhProviderAsync`]** — a backend may implement this,
/// that, or both. As the canonical surface this takes the plain method
/// name (`dh`); the async trait suffixes its method `_async`, so a backend
/// that implements both has no name clash.
pub trait DhProvider<C: DhCurve>: CryptoKeyProvider<C> {
    /// ECDH key exchange, synchronously, returning the shared secret.
    ///
    /// # Errors
    ///
    /// The backend's [`Error`](CryptoKeyProvider::Error) when the exchange cannot be
    /// completed, such as a hardware key that is no longer available. For
    /// [`EphemeralOnly`], only a P-256, P-384 or P-521 result at the point at
    /// infinity, which a public key hiss has parsed cannot produce; X25519
    /// and X448 do not fail. A handshake reports it as
    /// [`HandshakeError::Crypto`](crate::noise::HandshakeError::Crypto),
    /// with this error as its source.
    fn dh(
        &self,
        key: &Self::PrivateKey,
        peer: &C::PublicKey,
    ) -> Result<C::SharedSecret, Self::Error>;
}

/// Asynchronous Diffie–Hellman over a [`DhCurve`].
///
/// For backends that genuinely suspend — remote/WASM backends (KMS,
/// WebCrypto) that await real I/O.
///
/// **Implementing this trait is not a promise to yield.** Pure software
/// resolves immediately, and `AppleSecureEnclave`'s calls are blocking C
/// FFI, so its futures do the work on the polling thread. `hiss` pulls in
/// no async runtime and will not move that work off your executor for
/// you; a caller who must not block should wrap it in whatever their
/// runtime offers.
///
/// **Not a handshake provider.** No [`noise!`](crate::noise!) handshake
/// takes this trait; a handshake takes [`DhProvider`]. A backend may
/// implement this without [`DhProvider`], but its supertraits still require
/// [`CryptoKeyProvider`]'s synchronous key generation. The future is
/// `Send` so callers can use it in multi-threaded runtimes (`tokio::spawn`).
/// Suffixed `_async` to avoid clashing with [`DhProvider`] when a backend
/// implements both.
pub trait DhProviderAsync<C: DhCurve>: CryptoKeyProviderAsync<C> {
    /// ECDH key exchange, returning the derived shared secret.
    ///
    /// # Errors
    ///
    /// As for [`DhProvider::dh`].
    fn dh_async(
        &self,
        key: &Self::PrivateKey,
        peer: &C::PublicKey,
    ) -> impl Future<Output = Result<C::SharedSecret, Self::Error>> + Send;
}

/// Synchronous digital signatures over a [`SigningCurve`].
///
/// A capability independent of the DH surface — the Noise handshake never
/// signs, so a DH-only curve omits this entirely. Implemented by backends
/// that can sign with the curves they support (software P-256 / Ed25519,
/// the Apple Secure Enclave, and software ML-DSA through [`MlDsaSigner`]).
/// Key generation lives on
/// [`CryptoKeyProvider`]; this trait only signs with an existing key.
pub trait SigningProvider<C: SigningCurve>: CryptoKeyProvider<C> {
    /// Sign a message, synchronously (hash applied internally).
    ///
    /// # Errors
    ///
    /// The backend's [`Error`](CryptoKeyProvider::Error) when it cannot sign with `key`,
    /// such as a hardware key that is no longer available or refuses the
    /// operation.
    fn sign(&self, key: &Self::PrivateKey, message: &[u8]) -> Result<C::Signature, Self::Error>;
}

/// Asynchronous digital signatures over a [`SigningCurve`].
///
/// The async mirror of [`SigningProvider`], for backends that genuinely
/// suspend. The same caveat as [`DhProviderAsync`] applies: implementing
/// it is not a promise to yield.
/// `_async`-suffixed so a backend implementing both surfaces has no clash.
pub trait SigningProviderAsync<C: SigningCurve>: CryptoKeyProvider<C> {
    /// Sign a message (hash applied internally).
    ///
    /// # Errors
    ///
    /// As for [`SigningProvider::sign`].
    fn sign_async(
        &self,
        key: &Self::PrivateKey,
        message: &[u8],
    ) -> impl Future<Output = Result<C::Signature, Self::Error>> + Send;
}

/// Synchronous key encapsulation over a [`KemCurve`].
///
/// The KEM counterpart of [`DhProvider`]. Encapsulation is a public-key
/// operation that consumes randomness — hence `&mut self`, as for key
/// generation; decapsulation is the only private-key operation, and the one
/// a hardware backend would perform.
///
/// Key generation stays on the [`CryptoKeyProvider`] base:
/// `provider.generate::<MlKem768>()` works through [`ProviderExt`].
///
/// A PQNoise handshake calls it for its `ekem` and `skem` tokens. An error from
/// either call is reported as
/// [`HandshakeError::Crypto`](crate::noise::HandshakeError::Crypto), with the
/// provider's error as its source: a fault of the provider, not of the peer's
/// message. A ciphertext the key rejects is not an error (see the contract).
///
/// # Contract for implementations
///
/// * `encapsulate` draws all of its randomness from the provider (for
///   [`EphemeralOnly`], one 32-byte draw from its RNG).
/// * `decapsulate` **must** reject implicitly, as ML-KEM specifies: a
///   correctly sized ciphertext that the key rejects yields a pseudorandom
///   secret, never an error. It may return an error only for conditions
///   unrelated to the ciphertext's content, such as an unavailable key or
///   device. A provider that returned an error for some ciphertexts would let
///   the application tell them apart, which hiss does not hide.
pub trait KemProvider<C: KemCurve>: CryptoKeyProvider<C> {
    /// Encapsulate a fresh shared secret to `peer`, returning the ciphertext
    /// to send and the secret.
    ///
    /// # Errors
    ///
    /// The backend's [`Error`](CryptoKeyProvider::Error) when it cannot encapsulate;
    /// [`EphemeralOnly`] never fails here. A handshake reports it as
    /// [`HandshakeError::Crypto`](crate::noise::HandshakeError::Crypto),
    /// with this error as its source.
    fn encapsulate(
        &mut self,
        peer: &C::PublicKey,
    ) -> Result<(C::Ciphertext, C::SharedSecret), Self::Error>;

    /// Recover the shared secret that `ciphertext` encapsulates to `key`.
    ///
    /// # Errors
    ///
    /// The backend's [`Error`](CryptoKeyProvider::Error), only for a condition unrelated
    /// to the ciphertext's content, such as an unavailable key or device:
    /// a ciphertext the key rejects yields a pseudorandom secret, never an
    /// error (see the trait's contract). [`EphemeralOnly`] never fails here.
    /// A handshake reports it as [`HandshakeError::Crypto`](crate::noise::HandshakeError::Crypto), with this error as its source.
    fn decapsulate(
        &self,
        key: &Self::PrivateKey,
        ciphertext: &C::Ciphertext,
    ) -> Result<C::SharedSecret, Self::Error>;
}

// ── EphemeralOnly ────────────────────────────────────────────────

/// Pure-software provider — keys live in memory only and persist
/// **nothing** (zeroized on drop).
///
/// Implemented per capability, not per curve: key generation and DH for
/// P-256, P-384 and P-521 (`eccoxide`), X25519 and X448; signing for P-256
/// and Ed25519 (`cryptoxide`) — Ed25519 is signing-only, and P-256 is the
/// one curve with the whole family; key generation and [`KemProvider`] for
/// ML-KEM-768 and ML-KEM-1024 (`cryptoxide`). Works on every platform
/// (including WASM); all operations resolve immediately — no hardware, no
/// prompts. ML-DSA signing is [`MlDsaSigner`]'s, not this type's.
///
/// "Ephemeral-only" means *no built-in persistence*, not "no static
/// keys": it still **generates long-term (static) keys in software** for a
/// handshake — persisting their bytes, if wanted, is the caller's job. For
/// Secure Enclave custody on Apple platforms, use the companion crate
/// `hiss-apple` for static ML-KEM keys, or `AppleSecureEnclave` for P-256.
///
/// Owns a caller-supplied CSPRNG `R: CryptoRng` — the trait from
/// [`rand_core`], re-exported at the crate root so you can name the exact
/// version `hiss` compiled against. You must supply your own
/// cryptographically secure RNG; the crate pulls in no entropy source of its
/// own — `R` is the only one. Note that `rand` is **not** a dependency of
/// `hiss`: to use `rand::rng()` (as the examples do) a consumer must add the
/// `rand` crate to their own `Cargo.toml`.
/// For deterministic tests, pass a seeded RNG instead.
/// `Clone`/`Send`/`Sync` are inherited from `R`.
#[derive(Clone)]
pub struct EphemeralOnly<R> {
    rng: R,
}

// Each curve's impls come from the macros below, which write the async
// mirror from the same body as the synchronous method: a curve cannot gain
// one without the other.

/// Key generation for one curve, sync and async. `generate` is evaluated
/// with `$rng` bound to `&mut R`; `public` with `$key` bound to the key.
macro_rules! ephemeral_only_keys {
    (
        $marker:ident, $error:path, $private:ident, $public:ident,
        generate: |$rng:ident| $generate:expr,
        public: |$key:ident| $public_of:expr $(,)?
    ) => {
        impl<R: CryptoRng> CryptoKeyProvider<$marker> for EphemeralOnly<R> {
            type Error = $error;
            type PrivateKey = $private;

            fn public_key(&self, $key: &Self::PrivateKey) -> Result<$public, Self::Error> {
                $public_of
            }

            fn generate_static_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
                let $rng = &mut self.rng;
                $generate
            }

            fn generate_ephemeral_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
                let $rng = &mut self.rng;
                $generate
            }
        }

        impl<R: CryptoRng + Send + Sync> CryptoKeyProviderAsync<$marker> for EphemeralOnly<R> {
            async fn generate_static_key_async(&mut self) -> Result<Self::PrivateKey, Self::Error> {
                let $rng = &mut self.rng;
                $generate
            }

            async fn generate_ephemeral_key_async(
                &mut self,
            ) -> Result<Self::PrivateKey, Self::Error> {
                let $rng = &mut self.rng;
                $generate
            }
        }
    };
}

/// Diffie–Hellman for one curve, sync and async: `$dh` is evaluated with
/// `$key` bound to our private key and `$peer` to the peer's public key.
macro_rules! ephemeral_only_dh {
    ($marker:ident, $public:ident, $size:literal, |$key:ident, $peer:ident| $dh:expr) => {
        impl<R: CryptoRng> DhProvider<$marker> for EphemeralOnly<R> {
            fn dh(
                &self,
                $key: &Self::PrivateKey,
                $peer: &$public,
            ) -> Result<SharedSecret<$size>, Self::Error> {
                $dh
            }
        }

        impl<R: CryptoRng + Send + Sync> DhProviderAsync<$marker> for EphemeralOnly<R> {
            async fn dh_async(
                &self,
                $key: &Self::PrivateKey,
                $peer: &$public,
            ) -> Result<SharedSecret<$size>, Self::Error> {
                $dh
            }
        }
    };
}

/// Signing for one curve, sync and async: `$sign` is evaluated with `$key`
/// bound to the private key and `$message` to the message.
macro_rules! ephemeral_only_sign {
    ($marker:ident, $signature:ident, |$key:ident, $message:ident| $sign:expr) => {
        impl<R: CryptoRng> SigningProvider<$marker> for EphemeralOnly<R> {
            fn sign(
                &self,
                $key: &Self::PrivateKey,
                $message: &[u8],
            ) -> Result<$signature, Self::Error> {
                $sign
            }
        }

        impl<R: CryptoRng + Send + Sync> SigningProviderAsync<$marker> for EphemeralOnly<R> {
            async fn sign_async(
                &self,
                $key: &Self::PrivateKey,
                $message: &[u8],
            ) -> Result<$signature, Self::Error> {
                $sign
            }
        }
    };
}

// P-256 (eccoxide, software) — the whole family: keys, DH and signing ---

ephemeral_only_keys!(
    P256,
    crate::curve::p256::Error,
    P256r1PrivateKey,
    P256r1PublicKey,
    generate: |rng| P256r1PrivateKey::generate(rng),
    public: |key| Ok(key.public()),
);
ephemeral_only_dh!(P256, P256r1PublicKey, 32, |key, peer| key.dh(peer));
ephemeral_only_sign!(P256, P256Signature, |key, message| key.sign(message));

// P-384 (eccoxide, software) — DH-only, no signing -----------------

ephemeral_only_keys!(
    P384,
    crate::curve::p384::Error,
    P384r1PrivateKey,
    P384r1PublicKey,
    generate: |rng| P384r1PrivateKey::generate(rng),
    public: |key| Ok(key.public()),
);
ephemeral_only_dh!(P384, P384r1PublicKey, 48, |key, peer| key.dh(peer));

// P-521 (eccoxide, software) — DH-only, no signing -----------------

ephemeral_only_keys!(
    P521,
    crate::curve::p521::Error,
    P521r1PrivateKey,
    P521r1PublicKey,
    generate: |rng| P521r1PrivateKey::generate(rng),
    public: |key| Ok(key.public()),
);
ephemeral_only_dh!(P521, P521r1PublicKey, 66, |key, peer| key.dh(peer));

// Ed25519 (cryptoxide, software) — signing-only ---------------------

ephemeral_only_keys!(
    Ed25519,
    crate::curve::ed25519::Error,
    SoftwareEd25519PrivateKey,
    Ed25519PublicKey,
    generate: |rng| Ok(SoftwareEd25519PrivateKey::generate(rng)),
    public: |key| Ok(key.public_key()),
);
ephemeral_only_sign!(Ed25519, Ed25519Signature, |key, message| Ok(
    key.sign(message)
));

// X25519 (software, feature-selected backend) — DH-only, no signing -

ephemeral_only_keys!(
    X25519,
    crate::curve::x25519::Error,
    SoftwareX25519PrivateKey,
    X25519PublicKey,
    generate: |rng| Ok(SoftwareX25519PrivateKey::generate(rng)),
    public: |key| Ok(key.public_key()),
);
ephemeral_only_dh!(X25519, X25519PublicKey, 32, |key, peer| Ok(key.dh(peer)));

// X448 (eccoxide, software) — DH-only, no signing -------------------

ephemeral_only_keys!(
    X448,
    crate::curve::x448::Error,
    SoftwareX448PrivateKey,
    X448PublicKey,
    generate: |rng| Ok(SoftwareX448PrivateKey::generate(rng)),
    public: |key| Ok(key.public_key()),
);
ephemeral_only_dh!(X448, X448PublicKey, 56, |key, peer| Ok(key.dh(peer)));

// ML-KEM-768 and ML-KEM-1024 (cryptoxide, software) — KEM-only ----

macro_rules! ephemeral_only_mlkem {
    ($marker:ident, $public:ident, $private:ident, $ciphertext:ident) => {
        impl<R: CryptoRng> CryptoKeyProvider<$marker> for EphemeralOnly<R> {
            type Error = crate::curve::mlkem::Error;
            type PrivateKey = $private;

            fn public_key(&self, key: &Self::PrivateKey) -> Result<$public, Self::Error> {
                Ok(key.public_key().clone())
            }

            /// Draws `d` then `z` and runs the pairwise consistency test.
            fn generate_static_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
                $private::generate(&mut self.rng)
            }

            /// Draws `d` then `z`; no pairwise consistency test.
            fn generate_ephemeral_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
                Ok($private::generate_unchecked(&mut self.rng))
            }
        }

        impl<R: CryptoRng + Send + Sync> CryptoKeyProviderAsync<$marker> for EphemeralOnly<R> {
            async fn generate_static_key_async(&mut self) -> Result<Self::PrivateKey, Self::Error> {
                $private::generate(&mut self.rng)
            }

            async fn generate_ephemeral_key_async(
                &mut self,
            ) -> Result<Self::PrivateKey, Self::Error> {
                Ok($private::generate_unchecked(&mut self.rng))
            }
        }

        impl<R: CryptoRng> KemProvider<$marker> for EphemeralOnly<R> {
            /// Draws `m` (32 bytes) from the RNG; never fails.
            fn encapsulate(
                &mut self,
                peer: &$public,
            ) -> Result<($ciphertext, SharedSecret<32>), Self::Error> {
                peer.encapsulate(&mut self.rng)
            }

            /// Never fails.
            fn decapsulate(
                &self,
                key: &Self::PrivateKey,
                ciphertext: &$ciphertext,
            ) -> Result<SharedSecret<32>, Self::Error> {
                Ok(key.decapsulate(ciphertext))
            }
        }
    };
}

ephemeral_only_mlkem!(
    MlKem768,
    MlKem768PublicKey,
    MlKem768PrivateKey,
    MlKem768Ciphertext
);
ephemeral_only_mlkem!(
    MlKem1024,
    MlKem1024PublicKey,
    MlKem1024PrivateKey,
    MlKem1024Ciphertext
);

impl<R> EphemeralOnly<R> {
    /// Construct the software provider around a caller-supplied CSPRNG.
    pub fn new(rng: R) -> Self {
        Self { rng }
    }

    /// The RNG, for tests that pin what the provider draws.
    #[cfg(test)]
    pub(crate) fn rng_for_test(&self) -> &R {
        &self.rng
    }
}

impl<R> std::fmt::Debug for EphemeralOnly<R> {
    /// Prints the type name only: nothing of the generator.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralOnly").finish_non_exhaustive()
    }
}

// ── Key → curve association ──────────────────────────────────────

/// A private-key handle that knows which [`Curve`] it belongs to.
///
/// This lets provider methods that take a key (e.g. [`ProviderExt::public`])
/// infer the curve **forward** from the key's type, so a single multi-curve
/// provider can be used without naming the curve at the call site.
///
/// Implemented for the key types whose type determines one curve. The ML-DSA
/// private keys do **not** implement it: an ML-DSA signing scheme includes a
/// context string, a key carries none, and inferring a scheme from the key's
/// type would choose a context nobody wrote. Name the scheme instead, as in
/// `SigningProvider::<MlDsa87<Release>>::sign(&signer, &key, message)`, and
/// read the public key with
/// [`public_key`](crate::curve::mldsa::MlDsa87PrivateKey::public_key).
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a key whose type names one curve",
    label = "this key type implements no `SecretKey`",
    note = "the ML-DSA private keys implement no `SecretKey`: a signing scheme includes a context and a key carries none; name the scheme, as in `SigningProvider::<MlDsa87<Domain>>::sign(&signer, &key, message)`, and read the public key with `key.public_key()`"
)]
pub trait SecretKey {
    /// The curve this key operates on.
    type Curve: Curve;
}

impl SecretKey for P256r1PrivateKey {
    type Curve = P256;
}

impl SecretKey for P384r1PrivateKey {
    type Curve = P384;
}

impl SecretKey for P521r1PrivateKey {
    type Curve = P521;
}

impl SecretKey for SoftwareEd25519PrivateKey {
    type Curve = Ed25519;
}

impl SecretKey for SoftwareX25519PrivateKey {
    type Curve = X25519;
}

impl SecretKey for SoftwareX448PrivateKey {
    type Curve = X448;
}

impl SecretKey for MlKem768PrivateKey {
    type Curve = MlKem768;
}

impl SecretKey for MlKem1024PrivateKey {
    type Curve = MlKem1024;
}

// ── Ergonomic, curve-selecting entry points ──────────────────────

/// Convenience methods over the [`CryptoKeyProvider`] family
/// so a single multi-curve provider value resolves without fully-qualified
/// trait syntax:
///
/// * [`generate`](ProviderExt::generate) /
///   [`generate_ephemeral`](ProviderExt::generate_ephemeral) name the
///   curve with a turbofish — `provider.generate::<P256>()`.
/// * [`public`](ProviderExt::public) infers the curve from the key argument,
///   which carries it via [`SecretKey`] — `provider.public(&sk)`.
///
/// Provided for every provider by a blanket impl; each method is callable
/// exactly when the provider implements the relevant trait for that curve.
pub trait ProviderExt {
    /// Generate a long-term static key for curve `C`.
    ///
    /// # Errors
    ///
    /// As for [`CryptoKeyProvider::generate_static_key`].
    fn generate<C: Curve>(
        &mut self,
    ) -> Result<<Self as CryptoKeyProvider<C>>::PrivateKey, <Self as CryptoKeyProvider<C>>::Error>
    where
        Self: CryptoKeyProvider<C>;

    /// Generate an ephemeral key for curve `C`.
    ///
    /// # Errors
    ///
    /// As for [`CryptoKeyProvider::generate_ephemeral_key`].
    fn generate_ephemeral<C: Curve>(
        &mut self,
    ) -> Result<<Self as CryptoKeyProvider<C>>::PrivateKey, <Self as CryptoKeyProvider<C>>::Error>
    where
        Self: CryptoKeyProvider<C>;

    /// Extract the public key, inferring the curve from `key`.
    ///
    /// # Errors
    ///
    /// As for [`CryptoKeyProvider::public_key`].
    fn public<K: SecretKey>(
        &self,
        key: &K,
    ) -> Result<<K::Curve as Curve>::PublicKey, <Self as CryptoKeyProvider<K::Curve>>::Error>
    where
        Self: CryptoKeyProvider<K::Curve, PrivateKey = K>;
}

impl<P> ProviderExt for P {
    fn generate<C: Curve>(
        &mut self,
    ) -> Result<<Self as CryptoKeyProvider<C>>::PrivateKey, <Self as CryptoKeyProvider<C>>::Error>
    where
        Self: CryptoKeyProvider<C>,
    {
        <Self as CryptoKeyProvider<C>>::generate_static_key(self)
    }

    fn generate_ephemeral<C: Curve>(
        &mut self,
    ) -> Result<<Self as CryptoKeyProvider<C>>::PrivateKey, <Self as CryptoKeyProvider<C>>::Error>
    where
        Self: CryptoKeyProvider<C>,
    {
        <Self as CryptoKeyProvider<C>>::generate_ephemeral_key(self)
    }

    fn public<K: SecretKey>(
        &self,
        key: &K,
    ) -> Result<<K::Curve as Curve>::PublicKey, <Self as CryptoKeyProvider<K::Curve>>::Error>
    where
        Self: CryptoKeyProvider<K::Curve, PrivateKey = K>,
    {
        <Self as CryptoKeyProvider<K::Curve>>::public_key(self, key)
    }
}
