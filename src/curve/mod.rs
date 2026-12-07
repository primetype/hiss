//! Key-agreement and signing primitives: ML-KEM (KEM), ML-DSA (signatures)
//! and elliptic curves (DH, signing).
//!
//! # Curve trait
//!
//! The [`Curve`] trait defines a key-agreement primitive at the type level
//! — its name, key sizes, and the concrete types for public keys,
//! signatures, and shared secrets. Marker types (e.g. [`mlkem::MlKem768`],
//! [`p256::P256`]) implement it so that generic code can be parameterised
//! over curves without runtime dispatch.
//!
//! # Providers
//!
//! *How* a curve's operations are performed lives in [`crate::provider`]:
//! the [`KemProvider`](crate::provider::KemProvider) trait for ML-KEM, the
//! [`DhProvider`](crate::provider::DhProvider) /
//! [`DhProviderAsync`](crate::provider::DhProviderAsync) trait
//! family for the elliptic curves, and the backends that implement them —
//! pure software, or hardware such as the Apple Secure Enclave.
//!
//! # ML-KEM
//!
//! [`mlkem`] holds ML-KEM-768 and ML-KEM-1024 (FIPS 203) as key-encapsulation
//! mechanisms ([`KemCurve`]), software-only. They are the curves of PQNoise
//! suites: a `noise!` pattern written with the KEM tokens `ekem` and `skem`
//! runs over them (see [`docs/pqnoise.md`][pqnoise]).
//!
//! # ML-DSA
//!
//! [`mldsa`] holds ML-DSA-87, the recommended set, and ML-DSA-65 (FIPS 204)
//! as signature schemes ([`SigningCurve`]), software-only, signed through
//! [`MlDsaSigner`](crate::provider::MlDsaSigner). They are not suite types:
//! the Noise handshake never signs, and a `noise!` pattern cannot run over
//! them.
//!
//! # P-256 backends
//!
//! Two implementations of the P-256 private key exist:
//!
//! * **Software** ([`p256::P256r1PrivateKey`], always available) —
//!   pure-Rust implementation using `eccoxide`. Suitable for tests,
//!   WASM, and any platform without hardware key storage.
//!
//! * **Apple Secure Enclave**
//!   (`AppleSecureEnclave`,
//!   `cfg(any(target_os = "macos", target_os = "ios"))`) — delegates to
//!   Apple's Security framework. A static key generated in the Secure
//!   Enclave never leaves it, and signing and ECDH with it run there.
//!   Handshake ephemerals are software-backed `SecKey`s, not enclave
//!   keys.
//!
//! Both backends share the same [`p256::P256r1PublicKey`] and
//! [`p256::P256Signature`] types, and their DH results are compatible —
//! the raw 32-byte x-coordinate of the shared point, as the Noise spec
//! requires (no KDF).
//!
//! # P-384 and P-521
//!
//! [`p384`] and [`p521`] are DH-only NIST curves (Noise names `P384` and
//! `P521`, unofficial like `P256`) with a software backend only. They share
//! P-256's SEC1 encodings, its point validation and its DH output (the
//! big-endian x-coordinate), at 48 and 66 bytes; unlike P-256, their public
//! keys' `from_bytes` also rejects trailing bytes.
//!
//! # Curve families
//!
//! A [`Protocol`](crate::noise::Protocol) ties its pattern to its curve
//! through [`CurveFamily`]: a pattern built from DH tokens needs a
//! [`DhCurve`], one built from KEM tokens a [`KemCurve`]. Every `DhCurve` and
//! every `KemCurve` belongs to its family automatically; a curve
//! implementation has nothing to add.
//!
//! [pqnoise]: https://github.com/primetype/hiss/blob/main/docs/pqnoise.md

pub mod ed25519;
pub mod mldsa;
pub mod mlkem;
pub mod p256;
pub mod p384;
pub mod p521;
mod sec2;
pub mod x25519;
pub mod x448;

// ── Curve trait ─────────────────────────────────────────────────

/// An elliptic curve identity: its name, key sizes, and public-key type.
///
/// Implemented by zero-sized marker types (e.g. [`p256::P256`]). This is
/// the common denominator every curve provides regardless of which
/// operations it supports; the *capabilities* a curve has — Diffie–Hellman
/// ([`DhCurve`]) and/or digital signatures ([`SigningCurve`]) — are layered
/// on top as separate traits, so a DH-only curve need not pretend to sign.
/// The ML-KEM markers in [`mlkem`] implement it too, with the
/// key-encapsulation capability [`KemCurve`] in place of `DhCurve`, and the
/// ML-DSA markers in [`mldsa`] with [`SigningCurve`]. The family keeps the
/// word "curve" from its first members; the ML-KEM and ML-DSA markers
/// implement it without being curves.
pub trait Curve {
    /// Noise name component (e.g. `"P256"`).
    const NAME: &'static str;

    /// Serialised public key size in bytes.
    const PUBLIC_KEY_SIZE: usize;

    /// Private key / scalar size in bytes.
    const PRIVATE_KEY_SIZE: usize;

    /// Error type for curve operations (e.g. invalid key encoding).
    ///
    /// `'static` so it can be preserved as a boxed `dyn Error` source
    /// (e.g. [`HandshakeError::Crypto`](crate::noise::HandshakeError::Crypto)).
    type Error: std::error::Error + Send + Sync + 'static;

    /// The public key type for this curve.
    ///
    /// A handshake [`noise!`](crate::noise!) generates also needs it to be
    /// `AsRef<[u8]>` (its canonical encoding, as written on the wire); every
    /// curve in this crate is.
    type PublicKey: Clone;

    /// Deserialise a public key from its canonical byte representation.
    fn public_key_from_bytes(bytes: &[u8]) -> Result<Self::PublicKey, Self::Error>;
}

/// A [`Curve`] that supports Diffie–Hellman key agreement.
///
/// Separated from [`Curve`] so a DH-only curve (e.g. X25519) is a full
/// participant in the Noise handshake — which is built entirely on this
/// capability — without having to name a signature type it cannot produce.
pub trait DhCurve: Curve {
    /// DH output length in bytes (`DHLEN` in the Noise spec).
    const DHLEN: usize;

    /// The shared secret type produced by ECDH on this curve.
    ///
    /// A handshake [`noise!`](crate::noise!) generates also needs it to be
    /// `AsRef<[u8]>` (the `DHLEN` bytes it mixes); every curve in this crate
    /// is.
    type SharedSecret;
}

/// Seals [`KemCurve`]: only this crate's markers implement it.
pub(crate) mod kem_sealed {
    pub trait Sealed {}
}

/// A [`Curve`] that is a key-encapsulation mechanism (KEM) rather than a
/// Diffie–Hellman function.
///
/// A KEM is asymmetric where DH is symmetric: the *encapsulating* party
/// takes the peer's public (encapsulation) key and fresh randomness and
/// produces a [ciphertext](Self::Ciphertext) and a
/// [shared secret](Self::SharedSecret); the *decapsulating* party recovers
/// the same secret from the ciphertext with its private key. The operations
/// live on [`KemProvider`](crate::provider::KemProvider); this trait carries
/// the types and sizes, as [`DhCurve`] does for DH.
///
/// Implemented by [`mlkem::MlKem768`] and [`mlkem::MlKem1024`], and sealed:
/// it cannot be implemented outside this crate, because a handshake built
/// on it relies on the requirement below, which no type signature can check.
/// A KEM backend plugs in as a [`KemProvider`](crate::provider::KemProvider)
/// over these markers instead.
///
/// # Requirement on implementations
///
/// **Decapsulation must bind the shared secret to the decapsulator's key
/// pair, on every path.** Two decapsulations of the same, adversarially
/// chosen ciphertext under two independently generated key pairs must not
/// be made to yield the same secret — including when the ciphertext is
/// rejected. ML-KEM meets this for key pairs whose seeds `d` and `z` were
/// both drawn independently: a valid ciphertext yields the first 32 bytes
/// of `G(m′ ‖ H(ek))`, which depends on the encapsulation key through
/// `H(ek)`, and an invalid one yields `J(z ‖ c)`, where `z` is the key
/// pair's secret rejection seed (FIPS 203, Algorithms 16 to 18), so equal
/// secrets would take a collision in `G`, `H` or `J`, or an output of `G`
/// equal to an output of `J`. A KEM whose rejection path returned a fixed
/// or key-independent value would not qualify.
///
/// Key pairs whose seeds share a half are **not** independent: two seeds
/// with the same `z` decapsulate a ciphertext that both reject to the same
/// secret, and two with the same `d` have the same encapsulation key, so
/// every valid ciphertext decapsulates to the same secret under both. Draw
/// both halves afresh for every key pair (see
/// [`MlKem768PrivateKey::from_seed`](mlkem::MlKem768PrivateKey::from_seed)).
pub trait KemCurve: Curve + kem_sealed::Sealed {
    /// Ciphertext size in bytes.
    const CIPHERTEXT_SIZE: usize;

    /// Shared-secret size in bytes.
    const SHARED_SECRET_SIZE: usize;

    /// The ciphertext the encapsulating party sends.
    type Ciphertext: AsRef<[u8]>;

    /// The shared secret both parties obtain.
    type SharedSecret: AsRef<[u8]>;

    /// Parse a ciphertext from its byte representation.
    ///
    /// A ciphertext is checked by length only: any correctly sized input is
    /// accepted, because a KEM with implicit rejection must decapsulate it.
    fn ciphertext_from_bytes(bytes: &[u8]) -> Result<Self::Ciphertext, Self::Error>;
}

// ── Curve families ──────────────────────────────────────────────

/// The Diffie–Hellman family: patterns built from `ee`/`es`/`se`/`ss`, over
/// a [`DhCurve`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Dh;

/// The key-encapsulation family: PQNoise patterns built from `ekem`/`skem`,
/// over a [`KemCurve`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Kem;

/// Seals [`CurveFamily`]: membership follows from [`DhCurve`] or
/// [`KemCurve`] and cannot be claimed separately.
mod family_sealed {
    pub trait Sealed<F> {}
    impl<C: super::DhCurve> Sealed<super::Dh> for C {}
    impl<C: super::KemCurve> Sealed<super::Kem> for C {}
}

/// Membership of a curve in a key-agreement family — [`Dh`] or [`Kem`].
///
/// Implemented for every [`DhCurve`] (family [`Dh`]) and every
/// [`KemCurve`] (family [`Kem`]) by blanket impls, and sealed: a curve
/// implementation never writes it. A [`Protocol`](crate::noise::Protocol)
/// requires its curve to belong to its pattern's family, so a DH pattern
/// over an ML-KEM marker, or a KEM pattern over a DH curve, does not
/// compile.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a curve of this pattern's family",
    label = "a DH pattern needs a `DhCurve`, a PQNoise (KEM) pattern a `KemCurve`",
    note = "patterns built from `ee`/`es`/`se`/`ss` run over a DH curve (X25519, X448, P256, P384, P521); patterns built from `ekem`/`skem` over ML-KEM (MlKem768, MlKem1024)"
)]
pub trait CurveFamily<F>: family_sealed::Sealed<F> {}
impl<C: DhCurve> CurveFamily<Dh> for C {}
impl<C: KemCurve> CurveFamily<Kem> for C {}

/// A [`Curve`] that supports digital signatures.
///
/// Independent of [`DhCurve`]: a curve may agree, sign, or both. The Noise
/// handshake never signs — this capability exists for callers who want
/// signatures alongside the channel.
///
/// Implemented by the classical signing curves and by the ML-DSA markers in
/// [`mldsa`].
pub trait SigningCurve: Curve {
    /// The signature type produced by signing with this curve.
    type Signature;
}

/// Shared secret derived from an ECDH key exchange, or established by a KEM.
///
/// For a [`DhCurve`], holds the raw `DHLEN`-byte output of the curve's DH
/// function, as required by the Noise protocol specification: `N = 32` for
/// the 32-byte curves (P-256's shared-point x-coordinate, X25519), `N = 48`
/// for P-384, `N = 56` for X448 and `N = 66` for P-521. For the ML-KEM
/// markers ([`KemCurve`]), holds the 32-byte shared secret `K`. The bytes
/// are zeroed on drop.
pub struct SharedSecret<const N: usize>([u8; N]);

impl<const N: usize> SharedSecret<N> {
    /// Wrap the raw `N`-byte shared secret.
    ///
    /// Takes ownership of the bytes so the wrapper governs their lifetime;
    /// the backing array is zeroed on drop (see the [`Drop`] impl).
    pub fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw shared-secret bytes.
    ///
    /// The borrow does not copy the secret out; callers must not retain the
    /// bytes beyond the wrapper, which zeroes them on drop.
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> AsRef<[u8]> for SharedSecret<N> {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes().as_slice()
    }
}

impl<const N: usize> Drop for SharedSecret<N> {
    fn drop(&mut self) {
        crate::zeroize::zeroize_array(&mut self.0);
    }
}

#[cfg(not(test))]
impl<const N: usize> std::fmt::Debug for SharedSecret<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SharedSecret").finish_non_exhaustive()
    }
}

#[cfg(test)]
impl<const N: usize> std::fmt::Debug for SharedSecret<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SharedSecret")
            .field(&hex::encode(self.0))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::SharedSecret;

    /// The bytes are wiped in place when the secret drops, at every size a
    /// curve uses.
    #[test]
    fn shared_secret_wiped_on_drop() {
        // SAFETY: a `SharedSecret<N>` is a `[u8; N]` and nothing else.
        unsafe {
            use crate::zeroize::test_probe::expect_wiped_on_drop;
            expect_wiped_on_drop(SharedSecret::new([0x11; 32]));
            expect_wiped_on_drop(SharedSecret::new([0x11; 48]));
            expect_wiped_on_drop(SharedSecret::new([0x11; 56]));
            expect_wiped_on_drop(SharedSecret::new([0x11; 66]));
        }
    }
}
