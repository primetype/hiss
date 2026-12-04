//! Shared machinery for the SEC 2 prime-order short-Weierstrass curves
//! (`eccoxide::curve::sec2`): private-scalar decoding and generation,
//! public-key derivation, SEC1 point encoding/decoding and ECDH.
//!
//! Crate-private by construction: the module is private to `crate::curve`
//! and no item is more visible than `pub(super)`, so nothing here can reach
//! the public API or its documentation. Each public curve module (today only
//! `p256`) keeps its own concrete types, error enum and docs; its private
//! key holds a [`PrivateScalar`], which owns the secret-handling hygiene
//! (wipe on drop, wiped decode, in-place generation, shared secret built in
//! the return value), and its public key delegates to the SEC1 functions.
//!
//! eccoxide's own traits do not cover byte encoding, affine conversion or
//! point construction, and its `CtOption` cannot be named downstream, so the
//! per-curve surface is the [`Sec2Curve`] trait: one-line forwards to the
//! exact inherent eccoxide items hiss calls, stamped by `sec2_curve!`.
//! Byte arrays are handled with const generics on the functions
//! (`[u8; Self::N]` is not expressible in a trait on stable).

use super::SharedSecret;
use core::marker::PhantomData;
use core::mem::ManuallyDrop;
use eccoxide::curve::Sign;
use rand_core::CryptoRng;

/// Upper bound on rejection-sampling iterations in [`generate_into`].
///
/// With the top byte masked to the order's bit length, a uniform candidate
/// lands outside `[1, n-1]` with probability `< 2^-32` on every supported
/// curve, so a sound CSPRNG never reaches this; exceeding it indicates a
/// broken RNG.
pub(super) const MAX_SCALAR_RETRIES: usize = 128;

/// One SEC 2 curve as eccoxide implements it. Every method is a direct
/// forward to the inherent eccoxide item of the same purpose.
pub(super) trait Sec2Curve {
    /// Bit length of the group order `n` (256 for P-256): eccoxide's own
    /// `Scalar::SIZE_BITS`, never a hand-typed literal.
    const ORDER_BITS: usize;
    /// Byte length of a big-endian scalar encoding.
    const SCALAR_SIZE: usize;
    /// Byte length of a big-endian field-element (coordinate) encoding.
    const FE_SIZE: usize;

    type Scalar: PartialEq;
    type FieldElement;
    type PointAffine;
    type Point;
    /// `[u8; FE_SIZE]`, what `FieldElement::to_bytes` returns.
    type FeBytes: AsRef<[u8]>;

    fn scalar_from_slice(bytes: &[u8]) -> Option<Self::Scalar>;
    fn scalar_zero() -> Self::Scalar;
    fn fe_from_slice(bytes: &[u8]) -> Option<Self::FieldElement>;
    fn fe_to_bytes(fe: &Self::FieldElement) -> Self::FeBytes;
    fn fe_neg(fe: &Self::FieldElement) -> Self::FieldElement;
    fn affine_from_coordinate(
        x: &Self::FieldElement,
        y: &Self::FieldElement,
    ) -> Option<Self::PointAffine>;
    fn affine_decompress(x: &Self::FieldElement, sign: Sign) -> Option<Self::PointAffine>;
    fn affine_coordinates(p: &Self::PointAffine) -> (&Self::FieldElement, &Self::FieldElement);
    fn point_from_affine(p: Self::PointAffine) -> Self::Point;
    fn point_to_affine(p: &Self::Point) -> Option<Self::PointAffine>;
    /// `scalar · G`: `Point::mul_base`, the entry point eccoxide documents as
    /// constant-time.
    fn mul_base(scalar: &Self::Scalar) -> Self::Point;
    /// `scalar · point`: `&Scalar * &Point`, the entry point eccoxide
    /// documents as constant-time (never `mul_vartime`).
    fn mul(scalar: &Self::Scalar, point: &Self::Point) -> Self::Point;
}

/// Stamp the [`Sec2Curve`] forwards for one `eccoxide::curve::sec2` module.
macro_rules! sec2_curve {
    ($(#[$meta:meta])* $marker:ident, $module:ident) => {
        $(#[$meta])*
        pub(super) struct $marker;

        impl Sec2Curve for $marker {
            const ORDER_BITS: usize = eccoxide::curve::sec2::$module::Scalar::SIZE_BITS;
            const SCALAR_SIZE: usize = eccoxide::curve::sec2::$module::Scalar::SIZE_BYTES;
            const FE_SIZE: usize = eccoxide::curve::sec2::$module::FieldElement::SIZE_BYTES;

            type Scalar = eccoxide::curve::sec2::$module::Scalar;
            type FieldElement = eccoxide::curve::sec2::$module::FieldElement;
            type PointAffine = eccoxide::curve::sec2::$module::PointAffine;
            type Point = eccoxide::curve::sec2::$module::Point;
            type FeBytes = [u8; eccoxide::curve::sec2::$module::FieldElement::SIZE_BYTES];

            #[inline]
            fn scalar_from_slice(bytes: &[u8]) -> Option<Self::Scalar> {
                Self::Scalar::from_slice(bytes)
            }
            #[inline]
            fn scalar_zero() -> Self::Scalar {
                Self::Scalar::zero()
            }
            #[inline]
            fn fe_from_slice(bytes: &[u8]) -> Option<Self::FieldElement> {
                Self::FieldElement::from_slice(bytes)
            }
            #[inline]
            fn fe_to_bytes(fe: &Self::FieldElement) -> Self::FeBytes {
                fe.to_bytes()
            }
            #[inline]
            fn fe_neg(fe: &Self::FieldElement) -> Self::FieldElement {
                -fe
            }
            #[inline]
            fn affine_from_coordinate(
                x: &Self::FieldElement,
                y: &Self::FieldElement,
            ) -> Option<Self::PointAffine> {
                Self::PointAffine::from_coordinate(x, y)
            }
            #[inline]
            fn affine_decompress(x: &Self::FieldElement, sign: Sign) -> Option<Self::PointAffine> {
                // `CtOption` cannot be named outside eccoxide; collapse it on
                // this public input (a peer's SEC1 encoding).
                Self::PointAffine::decompress(x, sign).into_option()
            }
            #[inline]
            fn affine_coordinates(
                p: &Self::PointAffine,
            ) -> (&Self::FieldElement, &Self::FieldElement) {
                p.to_coordinate()
            }
            #[inline]
            fn point_from_affine(p: Self::PointAffine) -> Self::Point {
                Self::Point::from(p)
            }
            #[inline]
            fn point_to_affine(p: &Self::Point) -> Option<Self::PointAffine> {
                p.to_affine()
            }
            #[inline]
            fn mul_base(scalar: &Self::Scalar) -> Self::Point {
                Self::Point::mul_base(scalar)
            }
            #[inline]
            fn mul(scalar: &Self::Scalar, point: &Self::Point) -> Self::Point {
                scalar * point
            }
        }
    };
}

sec2_curve!(
    /// secp256r1 (NIST P-256).
    Secp256r1,
    p256r1
);

/// The mask that clears the bits of a big-endian scalar's top byte above
/// the order's bit length: `0xff` when it is a multiple of 8, otherwise
/// the low `bits % 8` bits (`0x01` for a 521-bit order).
pub(super) const fn top_byte_mask(order_bits: usize) -> u8 {
    match order_bits % 8 {
        0 => 0xff,
        r => (1u8 << r) - 1,
    }
}

/// Errors from [`decode_sec1`]; each curve maps them onto its own error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Sec1Error {
    InvalidPublicKeyLength,
    UnknownPrefix(u8),
    InvalidFieldElement,
    InvalidPoint,
}

/// Parse `bytes` as a canonical scalar in `[1, n-1]`.
#[inline]
fn scalar_of<C: Sec2Curve>(bytes: &[u8]) -> Option<C::Scalar> {
    match C::scalar_from_slice(bytes) {
        Some(s) if s != C::scalar_zero() => Some(s),
        _ => None,
    }
}

/// A private key's storage: the canonical big-endian encoding of a scalar
/// in `[1, n-1]`, volatile-wiped on drop.
///
/// Every SEC 2 private-key type holds one of these as its only field, so
/// the wipe cannot be left out of a key type. It deliberately implements
/// neither `Debug` nor `Clone`: a key type cannot derive either and must
/// write its own (redacted) `Debug`.
pub(super) struct PrivateScalar<C: Sec2Curve, const S: usize> {
    bytes: [u8; S],
    curve: PhantomData<C>,
}

impl<C: Sec2Curve, const S: usize> PrivateScalar<C, S> {
    /// Take `bytes` if they encode a scalar in `[1, n-1]`.
    #[inline]
    pub(super) fn from_bytes(bytes: [u8; S]) -> Option<Self> {
        const {
            assert!(S == C::SCALAR_SIZE && S == C::ORDER_BITS.div_ceil(8));
        }
        if scalar_of::<C>(&bytes).is_some() {
            Some(Self {
                bytes,
                curve: PhantomData,
            })
        } else {
            None
        }
    }

    /// Rejection-sample a scalar (see [`generate_into`]) straight into the
    /// returned value's storage; on exhaustion that storage is wiped by
    /// `Drop` before `None` is returned.
    #[inline]
    pub(super) fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Option<Self> {
        let mut key = Self {
            bytes: [0; S],
            curve: PhantomData,
        };
        if generate_into::<C, R, S>(rng, &mut key.bytes) {
            Some(key)
        } else {
            None
        }
    }

    /// The stored big-endian encoding.
    #[inline]
    pub(super) fn as_bytes(&self) -> &[u8; S] {
        &self.bytes
    }

    /// Run `f` on the decoded scalar, held in one place and volatile-wiped
    /// (with [`zeroize_storage`](crate::zeroize::zeroize_storage)) once `f`
    /// returns or unwinds. `f`'s result is returned as is, so a caller that
    /// returns a secret builds it directly in its own return slot.
    #[inline(always)]
    fn with_scalar<T>(&self, f: impl FnOnce(&C::Scalar) -> T) -> T {
        struct Wiped<V>(ManuallyDrop<Option<V>>);
        impl<V> Drop for Wiped<V> {
            fn drop(&mut self) {
                // Called once, from the owner's `Drop`, on a field nothing
                // touches afterwards: `zeroize_storage`'s contract.
                crate::zeroize::zeroize_storage(&mut self.0)
            }
        }
        let d = Wiped(ManuallyDrop::new(C::scalar_from_slice(&self.bytes)));
        match d.0.as_ref() {
            Some(s) if *s != C::scalar_zero() => f(s),
            _ => unreachable!("private key validated on construction"),
        }
    }

    /// `d·G` as an uncompressed SEC1 public key.
    #[inline]
    pub(super) fn public_key<const PK: usize>(&self) -> [u8; PK] {
        self.with_scalar(|d| public_key::<C, PK>(d))
    }

    /// ECDH with `peer`; `identity()` is the error when `d·peer` is the
    /// identity. The `SharedSecret` is constructed in this function's own
    /// return value: no intermediate `Option`/`Result` holds the secret.
    #[inline]
    pub(super) fn shared_secret<E, const N: usize>(
        &self,
        peer: &C::Point,
        identity: impl FnOnce() -> E,
    ) -> Result<SharedSecret<N>, E>
    where
        C: Sec2Curve<FeBytes = [u8; N]>,
    {
        self.with_scalar(|d| shared_secret::<C, E, N>(d, peer, identity))
    }

    /// The decoded scalar, by value and un-wiped: tests only.
    #[cfg(test)]
    pub(super) fn scalar(&self) -> C::Scalar {
        scalar_of::<C>(&self.bytes).expect("private key validated on construction")
    }

    /// Volatile-wipe the stored bytes. Idempotent; also run by `Drop`.
    #[inline]
    pub(super) fn wipe(&mut self) {
        crate::zeroize::zeroize_array(&mut self.bytes);
    }
}

impl<C: Sec2Curve, const S: usize> Drop for PrivateScalar<C, S> {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Rejection-sample a scalar in `[1, n-1]` straight into `out` (the key's
/// own storage, so no candidate lives in a local of this function).
///
/// Each attempt is exactly one `fill_bytes` of `S` bytes. The top byte is
/// masked to the order's bit length before the range check (a no-op for
/// orders that are a whole number of bytes). Returns `false` after
/// [`MAX_SCALAR_RETRIES`] rejected candidates; `out` then holds the last
/// one and the caller's `Drop` wipes it.
fn generate_into<C: Sec2Curve, R: CryptoRng + ?Sized, const S: usize>(
    rng: &mut R,
    out: &mut [u8; S],
) -> bool {
    const {
        assert!(S == C::SCALAR_SIZE && S == C::ORDER_BITS.div_ceil(8));
    }
    for _ in 0..MAX_SCALAR_RETRIES {
        rng.fill_bytes(out);
        out[0] &= const { top_byte_mask(C::ORDER_BITS) };
        if scalar_of::<C>(out).is_some() {
            return true;
        }
    }
    false
}

/// Uncompressed SEC1 encoding (`0x04 ‖ X ‖ Y`) of `point`.
///
/// Internal invariant: only ever called on `d·G` (d ∈ [1, n-1]) or on an
/// already-validated on-curve peer point — never the identity.
pub(super) fn point_to_bytes<C: Sec2Curve, const PK: usize>(point: C::Point) -> [u8; PK] {
    const {
        assert!(PK == 1 + 2 * C::FE_SIZE);
    }
    let point = C::point_to_affine(&point)
        .expect("internal point is never the identity (d·G or validated on-curve parse)");
    let (x, y) = C::affine_coordinates(&point);
    let fe = C::FE_SIZE;

    let mut pk = [0; PK];
    pk[0] = 0x04;
    pk[1..1 + fe].copy_from_slice(C::fe_to_bytes(x).as_ref());
    pk[1 + fe..].copy_from_slice(C::fe_to_bytes(y).as_ref());
    pk
}

/// Compressed SEC1 encoding (`0x02`/`0x03 ‖ X`) of a canonical uncompressed
/// one. The prefix is decided from the parity of the stored canonical
/// big-endian y bytes.
pub(super) fn compressed<C: Sec2Curve, const CB: usize>(uncompressed: &[u8]) -> [u8; CB] {
    const {
        assert!(CB == 1 + C::FE_SIZE);
    }
    let fe = C::FE_SIZE;
    let mut out = [0u8; CB];
    out[0] = if (uncompressed[2 * fe] & 1) == 0 {
        0x02
    } else {
        0x03
    };
    out[1..].copy_from_slice(&uncompressed[1..1 + fe]);
    out
}

/// `scalar · G` as an uncompressed SEC1 public key.
fn public_key<C: Sec2Curve, const PK: usize>(scalar: &C::Scalar) -> [u8; PK] {
    point_to_bytes::<C, PK>(C::mul_base(scalar))
}

/// Decode a SEC1 public key: `0x04 ‖ X ‖ Y` or `0x02`/`0x03 ‖ X`.
///
/// The length is checked against the prefix before any indexing; bytes
/// beyond the encoding's length are ignored (P-256's historical contract;
/// the Noise receive path rejects them through its canonical re-encoding
/// check). Coordinates must be canonical (`< p`); the point must be on the
/// curve. The identity has no accepted encoding: its `0x00` form is an unknown
/// prefix, and all-zero coordinates are off-curve.
pub(super) fn decode_sec1<C: Sec2Curve>(bytes: &[u8]) -> Result<C::Point, Sec1Error> {
    let fe = C::FE_SIZE;
    let prefix = *bytes.first().ok_or(Sec1Error::InvalidPublicKeyLength)?;
    let expected = match prefix {
        0x04 => 1 + 2 * fe,
        0x02 | 0x03 => 1 + fe,
        other => return Err(Sec1Error::UnknownPrefix(other)),
    };
    if bytes.len() < expected {
        return Err(Sec1Error::InvalidPublicKeyLength);
    }

    let x = C::fe_from_slice(&bytes[1..1 + fe]).ok_or(Sec1Error::InvalidFieldElement)?;
    let pa = if prefix == 0x04 {
        let y =
            C::fe_from_slice(&bytes[1 + fe..1 + 2 * fe]).ok_or(Sec1Error::InvalidFieldElement)?;
        C::affine_from_coordinate(&x, &y).ok_or(Sec1Error::InvalidPoint)?
    } else {
        decompress::<C>(&x, prefix == 0x03)?
    };
    Ok(C::point_from_affine(pa))
}

/// Recover the point with x-coordinate `x` and the requested y parity.
///
/// The root is decided from the parity of the canonical big-endian y bytes,
/// not from the library's sign: the requested sign is still passed to
/// `decompress`, and the point is kept only if its encoded y has the
/// requested parity (for P-256 it always does, so the fallback below never
/// runs). All inputs are public (a peer's encoding), so branching here
/// leaks nothing.
fn decompress<C: Sec2Curve>(
    x: &C::FieldElement,
    want_odd: bool,
) -> Result<C::PointAffine, Sec1Error> {
    let sign = if want_odd {
        Sign::Negative
    } else {
        Sign::Positive
    };
    let pa = C::affine_decompress(x, sign).ok_or(Sec1Error::InvalidPoint)?;
    let (_, y) = C::affine_coordinates(&pa);
    let y_odd = C::fe_to_bytes(y).as_ref()[C::FE_SIZE - 1] & 1 == 1;
    if y_odd == want_odd {
        return Ok(pa);
    }
    // The other root, `-y`. No prime-order curve has a point with y = 0, so
    // `-y` has the requested parity; re-validate rather than trust it.
    C::affine_from_coordinate(x, &C::fe_neg(y)).ok_or(Sec1Error::InvalidPoint)
}

/// ECDH: the big-endian x-coordinate of `scalar · peer`, or `identity()`
/// when that is the identity. The `SharedSecret` is built in the `Ok`
/// return value; the error is a closure so no `E` with drop glue is moved
/// through this frame (passing `E` by value measurably re-introduced a
/// stack copy of the secret).
///
/// Private: library code reaches it only through
/// [`PrivateScalar::shared_secret`], which supplies the wiped scalar.
fn shared_secret<C, E, const N: usize>(
    scalar: &C::Scalar,
    peer: &C::Point,
    identity: impl FnOnce() -> E,
) -> Result<SharedSecret<N>, E>
where
    C: Sec2Curve<FeBytes = [u8; N]>,
{
    let shared = C::point_to_affine(&C::mul(scalar, peer)).ok_or_else(identity)?;
    let (x, _) = C::affine_coordinates(&shared);
    Ok(SharedSecret::new(C::fe_to_bytes(x)))
}

/// Tests only: [`shared_secret`] on a caller-supplied scalar, so a curve
/// module's tests can drive the identity-rejection branch of the very
/// function [`PrivateScalar::shared_secret`] reaches, with a peer point
/// (the identity) that no parsed public key can represent.
#[cfg(test)]
pub(super) fn shared_secret_for_test<C, E, const N: usize>(
    scalar: &C::Scalar,
    peer: &C::Point,
    identity: impl FnOnce() -> E,
) -> Result<SharedSecret<N>, E>
where
    C: Sec2Curve<FeBytes = [u8; N]>,
{
    shared_secret::<C, E, N>(scalar, peer, identity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use eccoxide::curve::sec2::p256r1;

    /// A [`Sec2Curve`] that forwards to `C`, but with its order's bit
    /// length replaced by `BITS` (changing only the top-byte mask) and,
    /// when `FLIP`, a `decompress` that returns the *other* root.
    /// Test-only scaffolding for behaviours P-256 itself never exercises.
    struct Patched<C, const BITS: usize, const FLIP: bool>(PhantomData<C>);

    impl<C: Sec2Curve, const BITS: usize, const FLIP: bool> Sec2Curve for Patched<C, BITS, FLIP> {
        const ORDER_BITS: usize = BITS;
        const SCALAR_SIZE: usize = C::SCALAR_SIZE;
        const FE_SIZE: usize = C::FE_SIZE;
        type Scalar = C::Scalar;
        type FieldElement = C::FieldElement;
        type PointAffine = C::PointAffine;
        type Point = C::Point;
        type FeBytes = C::FeBytes;
        fn scalar_from_slice(b: &[u8]) -> Option<Self::Scalar> {
            C::scalar_from_slice(b)
        }
        fn scalar_zero() -> Self::Scalar {
            C::scalar_zero()
        }
        fn fe_from_slice(b: &[u8]) -> Option<Self::FieldElement> {
            C::fe_from_slice(b)
        }
        fn fe_to_bytes(fe: &Self::FieldElement) -> Self::FeBytes {
            C::fe_to_bytes(fe)
        }
        fn fe_neg(fe: &Self::FieldElement) -> Self::FieldElement {
            C::fe_neg(fe)
        }
        fn affine_from_coordinate(
            x: &Self::FieldElement,
            y: &Self::FieldElement,
        ) -> Option<Self::PointAffine> {
            C::affine_from_coordinate(x, y)
        }
        fn affine_decompress(x: &Self::FieldElement, sign: Sign) -> Option<Self::PointAffine> {
            let sign = match (FLIP, sign) {
                (true, Sign::Positive) => Sign::Negative,
                (true, Sign::Negative) => Sign::Positive,
                (false, s) => s,
            };
            C::affine_decompress(x, sign)
        }
        fn affine_coordinates(p: &Self::PointAffine) -> (&Self::FieldElement, &Self::FieldElement) {
            C::affine_coordinates(p)
        }
        fn point_from_affine(p: Self::PointAffine) -> Self::Point {
            C::point_from_affine(p)
        }
        fn point_to_affine(p: &Self::Point) -> Option<Self::PointAffine> {
            C::point_to_affine(p)
        }
        fn mul_base(s: &Self::Scalar) -> Self::Point {
            C::mul_base(s)
        }
        fn mul(s: &Self::Scalar, p: &Self::Point) -> Self::Point {
            C::mul(s, p)
        }
    }

    type FlippedRoot = Patched<Secp256r1, 256, true>;
    type SevenBitTop = Patched<Secp256r1, 255, false>;

    /// Replays fixed blocks; counts bytes served.
    struct Script(Vec<u8>, usize);
    impl rand_core::TryRng for Script {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            unreachable!()
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            unreachable!()
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            let end = self.1 + dst.len();
            dst.copy_from_slice(&self.0[self.1..end]);
            self.1 = end;
            Ok(())
        }
    }
    impl rand_core::TryCryptoRng for Script {}

    #[test]
    fn secp256r1_sizes() {
        assert_eq!(Secp256r1::ORDER_BITS, 256);
        assert_eq!(Secp256r1::SCALAR_SIZE, 32);
        assert_eq!(Secp256r1::FE_SIZE, 32);
    }

    #[test]
    fn top_byte_mask_per_order_length() {
        assert_eq!(top_byte_mask(256), 0xff);
        assert_eq!(top_byte_mask(384), 0xff);
        assert_eq!(top_byte_mask(521), 0x01);
        assert_eq!(top_byte_mask(255), 0x7f);
    }

    #[test]
    fn generate_masks_the_top_byte_before_the_range_check() {
        // 0xff…ff is >= n: P-256 rejects it and takes the second block.
        let mut rng = Script([[0xff; 32], [0x11; 32]].concat(), 0);
        let mut out = [0u8; 32];
        assert!(generate_into::<Secp256r1, _, 32>(&mut rng, &mut out));
        assert_eq!((out, rng.1), ([0x11; 32], 64));

        // Masked to 7 bits, the same first block is 0x7fff…ff < n: taken
        // on the first draw.
        let mut rng = Script([[0xff; 32], [0x11; 32]].concat(), 0);
        let mut out = [0u8; 32];
        assert!(generate_into::<SevenBitTop, _, 32>(&mut rng, &mut out));
        let mut want = [0xff; 32];
        want[0] = 0x7f;
        assert_eq!((out, rng.1), (want, 32));
    }

    #[test]
    fn generate_gives_up_after_the_retry_budget() {
        let mut rng = Script(vec![0xff; 32 * MAX_SCALAR_RETRIES], 0);
        let mut out = [0u8; 32];
        assert!(!generate_into::<Secp256r1, _, 32>(&mut rng, &mut out));
        assert_eq!(rng.1, 32 * MAX_SCALAR_RETRIES);
    }

    #[test]
    fn root_follows_encoded_parity() {
        for k in 1u8..=64 {
            let mut d = [0u8; 32];
            d[31] = k;
            let s = scalar_of::<Secp256r1>(&d).unwrap();
            let pk: [u8; 65] = public_key::<Secp256r1, 65>(&s);
            for prefix in [0x02u8, 0x03] {
                let mut c = [0u8; 33];
                c[0] = prefix;
                c[1..].copy_from_slice(&pk[1..33]);
                let honest = point_to_bytes::<Secp256r1, 65>(decode_sec1::<Secp256r1>(&c).unwrap());
                let flipped =
                    point_to_bytes::<FlippedRoot, 65>(decode_sec1::<FlippedRoot>(&c).unwrap());
                assert_eq!(honest, flipped, "k={k} prefix={prefix:#04x}");
                assert_eq!(honest[64] & 1, prefix & 1, "parity follows the prefix");
                if prefix & 1 == pk[64] & 1 {
                    assert_eq!(honest, pk);
                }
            }
        }
    }

    #[test]
    fn shared_secret_rejects_identity() {
        let s = scalar_of::<Secp256r1>(&[0x11; 32]).unwrap();
        assert!(shared_secret::<Secp256r1, (), 32>(&s, &p256r1::Point::INFINITY, || ()).is_err());
    }
}
