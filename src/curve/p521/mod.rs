//! NIST P-521 (secp521r1) Diffie–Hellman — the Noise `P521` DH function.
//!
//! `P521` is not a curve in the Noise specification. Like
//! [`P256`](super::p256::P256), its protocol-name token is an unofficial
//! registry name, so a `Noise_*_P521_*` handshake interoperates only with a
//! peer that spells the curve the same way and agrees on the encodings
//! below. No other Noise implementation is known to.
//!
//! This module implements the [`Curve`] and [`DhCurve`] traits for P-521;
//! the provider backend that performs its operations lives in
//! [`crate::provider`]. P-521 is **DH-only** here: it does not implement
//! [`SigningCurve`](super::SigningCurve).
//!
//! # Key types and encodings
//!
//! * [`P521r1PublicKey`] — the 133-byte uncompressed SEC1 encoding
//!   (`0x04 ‖ X ‖ Y`), which is also what a handshake sends.
//!   [`from_bytes`](P521r1PublicKey::from_bytes) accepts it or the 67-byte
//!   compressed form (`0x02`/`0x03 ‖ X`), and nothing longer.
//! * [`P521r1PrivateKey`] — the 66-byte big-endian scalar `d`, always in
//!   `[1, n-1]` (`n` is the curve order), zeroised on drop.
//! * The DH output is the 66-byte big-endian x-coordinate of the shared
//!   point (`DHLEN = 66`), with no KDF — the same construction as P-256's.
//!
//! Every 66-byte value here is big-endian with the top seven bits of the
//! first byte zero: the field and the group order are 521 bits wide. A
//! private key or coordinate with any of those bits set is out of range
//! and rejected.
//!
//! # Validation
//!
//! A peer key must have canonical coordinates (each `< p`) and lie on the
//! curve; the point at infinity has no accepted encoding. P-521 has prime
//! order, so a key that parses cannot produce a degenerate shared secret;
//! [`P521r1PrivateKey::dh`] still rejects one rather than return it.
//!
//! # Backend
//!
//! Software only, on every platform, through `eccoxide`'s `secp521r1`:
//! [`public`](P521r1PrivateKey::public) uses its fixed-base comb
//! (`mul_base`) and
//! [`dh`](P521r1PrivateKey::dh) its fixed-window variable-base
//! multiplication. There is no Apple Secure Enclave backend: the enclave
//! is P-256-only.
//!
//! `hiss` makes no constant-time claim for this backend on this release:
//! see the [provider security posture](crate::provider#security-posture).

#[cfg(test)]
mod wycheproof;

use std::fmt;

use packtool::Packed;
use rand_core::CryptoRng;

use super::sec2::{self, PrivateScalar, Sec1Error, Sec2Curve, Secp521r1};
use super::{Curve, DhCurve, SharedSecret};

// ── Curve marker ────────────────────────────────────────────────

/// NIST P-521 (secp521r1) curve marker — the Noise `P521` DH function.
///
/// Zero-sized type implementing [`Curve`] + [`DhCurve`] (but **not**
/// [`SigningCurve`](super::SigningCurve)) that ties together the concrete
/// [`P521r1PublicKey`] and [`SharedSecret`] types. Used as the `Cu` type
/// parameter of a Noise protocol and of
/// [`DhProvider`](crate::provider::DhProvider).
#[derive(Debug, Clone, Copy, Default)]
pub struct P521;

impl Curve for P521 {
    const NAME: &'static str = "P521";
    const PUBLIC_KEY_SIZE: usize = 133;
    const PRIVATE_KEY_SIZE: usize = 66;

    type Error = Error;
    type PublicKey = P521r1PublicKey;

    fn public_key_from_bytes(bytes: &[u8]) -> Result<Self::PublicKey, Self::Error> {
        P521r1PublicKey::from_bytes(bytes)
    }
}

impl DhCurve for P521 {
    const DHLEN: usize = 66;
    type SharedSecret = SharedSecret<66>;
}

// Deliberately no `impl SigningCurve for P521`: P-521 is DH-only here.

// ── Errors ──────────────────────────────────────────────────────

/// Errors raised by P-521 key parsing, key generation and ECDH.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A coordinate did not decode to a canonical P-521 field element
    /// (the big-endian value was `>= p`, the field prime).
    #[error("invalid field element")]
    InvalidFieldElement,
    /// The supplied coordinates (or compressed x-coordinate) do not give a
    /// point on the P-521 curve, or encode the point at infinity.
    #[error("invalid curve point")]
    InvalidPoint,
    /// ECDH yielded the point at infinity. A parsed P-521 public key cannot
    /// produce it (the curve has prime order); the check is kept so `dh`
    /// never returns a degenerate secret.
    #[error("ECDH produced a degenerate shared secret (the point at infinity)")]
    InvalidSharedSecret,
    /// The private-key scalar is zero or `>= n` (the curve order); a valid
    /// P-521 private key is a scalar in `[1, n - 1]`.
    #[error("invalid private key: must be a non-zero scalar less than the P-521 curve order")]
    InvalidPrivateKey,
    /// The leading SEC1 prefix byte was not `0x04` (uncompressed), `0x02`
    /// or `0x03` (compressed). Carries the offending byte.
    #[error("unknown point encoding prefix 0x{0:02x}")]
    UnknownPrefix(u8),
    /// The public-key buffer was not the length its SEC1 prefix implies
    /// (133 bytes for `0x04`, 67 for `0x02`/`0x03`), or was empty.
    #[error("invalid public key length")]
    InvalidPublicKeyLength,
    /// Rejection sampling of a private-key scalar exhausted its retry budget
    /// without the RNG producing a value in `[1, n - 1]`.
    #[error("the RNG repeatedly failed to produce a valid P-521 scalar")]
    ScalarSamplingFailed,
}

impl Error {
    /// The P-521 variant for each SEC1 decoding failure of the shared
    /// `sec2` layer; the variants correspond one to one.
    fn from_sec1(e: Sec1Error) -> Self {
        match e {
            Sec1Error::InvalidPublicKeyLength => Self::InvalidPublicKeyLength,
            Sec1Error::UnknownPrefix(p) => Self::UnknownPrefix(p),
            Sec1Error::InvalidFieldElement => Self::InvalidFieldElement,
            Sec1Error::InvalidPoint => Self::InvalidPoint,
        }
    }
}

// ── Public key ──────────────────────────────────────────────────

/// A P-521 (secp521r1) public key.
///
/// Stored as the 133-byte uncompressed SEC1 encoding (`0x04 ‖ X ‖ Y`),
/// whichever encoding it was parsed from, so every value of this type is a
/// validated, non-identity point on the curve.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct P521r1PublicKey([u8; 133]);

impl P521r1PublicKey {
    /// Parse a SEC1-encoded P-521 public key, validating that it lies on the
    /// curve.
    ///
    /// Accepts either encoding, dispatched on the leading prefix byte:
    ///
    /// * `0x04` — uncompressed, exactly 133 bytes (`0x04 ‖ X ‖ Y`).
    /// * `0x02` / `0x03` — compressed, exactly 67 bytes (prefix ‖ `X`), the
    ///   prefix selecting the even (`0x02`) or odd (`0x03`) y-coordinate.
    ///
    /// Any other length for the prefix — truncated, empty, or with trailing
    /// bytes — is [`Error::InvalidPublicKeyLength`], checked before anything
    /// is decoded. (P-256's `from_bytes` ignores trailing bytes; this one
    /// does not.) A coordinate `>= p` is [`Error::InvalidFieldElement`]; a
    /// point off the curve, an x-coordinate with no square root, and the
    /// point at infinity (e.g. all-zero coordinates) are
    /// [`Error::InvalidPoint`]; any other prefix is
    /// [`Error::UnknownPrefix`].
    ///
    /// On success the key is re-serialised to the uncompressed form.
    pub fn from_bytes(public_key: &[u8]) -> Result<Self, Error> {
        let point = sec2::decode_sec1_exact::<Secp521r1>(public_key).map_err(Error::from_sec1)?;
        Ok(Self(sec2::point_to_bytes::<Secp521r1, 133>(point)))
    }

    /// The 133-byte uncompressed SEC1 encoding (`0x04 ‖ X ‖ Y`).
    ///
    /// For the 67-byte compressed form, use
    /// [`to_compressed`](Self::to_compressed).
    pub fn to_bytes(&self) -> &[u8; 133] {
        &self.0
    }

    /// The 67-byte compressed SEC1 encoding: `0x02` if the y-coordinate is
    /// even, `0x03` if odd, then `X`.
    pub fn to_compressed(&self) -> [u8; 67] {
        sec2::compressed::<Secp521r1, 67>(&self.0)
    }

    /// The stored encoding as an eccoxide point. Cannot fail on a value of
    /// this type: its bytes were validated on construction.
    fn point(&self) -> Result<<Secp521r1 as Sec2Curve>::Point, Error> {
        sec2::decode_sec1::<Secp521r1>(&self.0).map_err(Error::from_sec1)
    }
}

impl Packed for P521r1PublicKey {
    /// Packed as the 67-byte SEC1 compressed encoding.
    const SIZE: usize = 67;

    fn unchecked_read_from_slice(slice: &[u8]) -> Self {
        Self::from_bytes(&slice[..67]).expect("Packed::check should have validated the key")
    }

    fn unchecked_write_to_slice(&self, slice: &mut [u8]) {
        slice[..67].copy_from_slice(&self.to_compressed());
    }

    fn check(slice: &[u8]) -> Result<(), packtool::Error> {
        let prefix = slice[0];
        if prefix != 0x02 && prefix != 0x03 {
            return Err(packtool::Error::invalid_field::<Self>("compressed_prefix"));
        }
        Self::from_bytes(&slice[..67])
            .map_err(|_| packtool::Error::invalid_field::<Self>("point"))?;
        Ok(())
    }
}

impl AsRef<[u8]> for P521r1PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for P521r1PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for P521r1PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

// ── Software private key ────────────────────────────────────────

/// Software (`eccoxide`-backed) secp521r1 private key — the canonical
/// big-endian encoding of the scalar `d`, in `[1, n-1]`.
///
/// The bytes are zeroised on drop. Not `Clone`, and its `Debug` prints no
/// key material.
pub struct P521r1PrivateKey(PrivateScalar<Secp521r1, { Self::SIZE }>);

impl P521r1PrivateKey {
    /// Length in bytes of the secp521r1 private scalar (66).
    pub const SIZE: usize = 66;

    /// Wrap 66 bytes into a private key, validating that they encode a
    /// canonical secp521r1 scalar in `[1, n-1]`.
    ///
    /// Returns [`Error::InvalidPrivateKey`] if the value is zero or
    /// greater than or equal to the curve order `n`.
    #[inline]
    pub fn from_bytes(bytes: [u8; Self::SIZE]) -> Result<Self, Error> {
        match PrivateScalar::from_bytes(bytes) {
            Some(d) => Ok(Self(d)),
            None => Err(Error::InvalidPrivateKey),
        }
    }

    /// The canonical big-endian encoding of the private scalar `d`.
    ///
    /// Secret material: intended for persisting the key.
    #[inline]
    pub fn to_bytes(&self) -> &[u8; Self::SIZE] {
        self.0.as_bytes()
    }

    /// Generate a private key from a caller-supplied CSPRNG.
    ///
    /// Each attempt draws exactly 66 bytes with one `fill_bytes` call,
    /// clears the top seven bits of the first byte (the order is 521 bits),
    /// and keeps the result if it encodes a scalar in `[1, n-1]`; after 128
    /// rejected attempts — which only a broken RNG produces — it returns
    /// [`Error::ScalarSamplingFailed`]. The candidate is written straight
    /// into the key's own storage, which is wiped if generation gives up.
    ///
    /// `rand` is **not** a dependency of `hiss`: to pass `rand::rng()`, add
    /// `rand` to your own `Cargo.toml`. For deterministic tests, pass a
    /// seeded RNG. A `&mut R` is itself `CryptoRng`, so a borrowed RNG works
    /// too.
    pub fn generate<RNG>(mut rng: RNG) -> Result<Self, Error>
    where
        RNG: CryptoRng,
    {
        match PrivateScalar::generate(&mut rng) {
            Some(d) => Ok(Self(d)),
            None => Err(Error::ScalarSamplingFailed),
        }
    }

    /// Derive the corresponding public key `d·G`.
    pub fn public(&self) -> P521r1PublicKey {
        P521r1PublicKey(self.0.public_key::<133>())
    }

    /// Diffie–Hellman key agreement with a peer's public key.
    ///
    /// The returned [`SharedSecret`] is the 66-byte big-endian x-coordinate
    /// of the point `d · peer`, as the Noise DH functions return it.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSharedSecret`] if the result is the point at
    /// infinity, which a parsed [`P521r1PublicKey`] cannot produce.
    pub fn dh(&self, other: &P521r1PublicKey) -> Result<SharedSecret<66>, Error> {
        self.0
            .shared_secret(&other.point()?, || Error::InvalidSharedSecret)
    }
}

#[cfg(not(test))]
impl fmt::Debug for P521r1PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("P521r1PrivateKey").finish_non_exhaustive()
    }
}

#[cfg(test)]
impl fmt::Debug for P521r1PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("P521r1PrivateKey")
            .field(&hex::encode(self.0.as_bytes()))
            .finish()
    }
}

// ── Tests ───────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::curve::sec2::tests::{Script, expect_wiped_on_drop};
    use proptest::prelude::*;

    fn h(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        hex::decode(s).unwrap()
    }

    /// The curve order `n`, big-endian, 66 bytes (SEC 2 §2.6.1).
    const N: &str = "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
                     fffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409";
    /// The field prime `p = 2^521 − 1`, big-endian, 66 bytes.
    const P: &str = "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
                     ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    // RFC 5903 §8.3 (ECDH with the 521-bit random ECP group).
    const RFC5903_I: &str =
        "0037ADE9 319A89F4 DABDB3EF 411AACCC A5123C61 ACAB57B5 393DCE47 608172A0
                             95AA85A3 0FE1C295 2C6771D9 37BA9777 F5957B26 39BAB072 462F68C2 7A57382D
                             4A52";
    const RFC5903_GIX: &str = "0015417E 84DBF28C 0AD3C278 713349DC 7DF153C8 97A1891B D98BAB43 57C9ECBE
                               E1E3BF42 E00B8E38 0AEAE57C 2D107564 94188594 2AF5A7F4 601723C4 195D176C
                               ED3E";
    const RFC5903_GIY: &str = "017CAE20 B6641D2E EB695786 D8C94614 6239D099 E18E1D5A 514C739D 7CB4A10A
                               D8A78801 5AC405D7 799DC75E 7B7D5B6C F2261A6A 7F150743 8BF01BEB 6CA3926F
                               9582";
    const RFC5903_R: &str =
        "0145BA99 A847AF43 793FDD0E 872E7CDF A16BE30F DC780F97 BCCC3F07 8380201E
                             9C677D60 0B343757 A3BDBF2A 3163E4C2 F869CCA7 458AA4A4 EFFC311F 5CB15168
                             5EB9";
    const RFC5903_GRX: &str = "00D0B397 5AC4B799 F5BEA16D 5E13E9AF 971D5E9B 984C9F39 728B5E57 39735A21
                               9B97C356 436ADC6E 95BB0352 F6BE64A6 C2912D4E F2D0433C ED2B6171 640012D9
                               460F";
    const RFC5903_GRY: &str = "015C6822 6383956E 3BD066E7 97B623C2 7CE0EAC2 F551A10C 2C724D98 52077B87
                               220B6536 C5C408A1 D2AEBB8E 86D678AE 49CB5709 1F473229 6579AB44 FCD17F0F
                               C56A";
    const RFC5903_GIRX: &str = "01144C7D 79AE6956 BC8EDB8E 7C787C45 21CB086F A64407F9 7894E5E6 B2D79B04
                                D1427E73 CA4BAA24 0A347868 59810C06 B3C715A3 A8CC3151 F2BEE417 996D19F3
                                DDEA";

    fn sk(hex_str: &str) -> P521r1PrivateKey {
        P521r1PrivateKey::from_bytes(h(hex_str).try_into().unwrap()).unwrap()
    }

    fn uncompressed(x: &str, y: &str) -> Vec<u8> {
        [vec![0x04], h(x), h(y)].concat()
    }

    /// RFC 5903 §8.3: both public keys derive to the listed values, and
    /// both directions agree on the listed shared x-coordinate.
    #[test]
    fn rfc5903_section_8_3_ecdh_known_answer() {
        let i = sk(RFC5903_I);
        let r = sk(RFC5903_R);
        let gi = uncompressed(RFC5903_GIX, RFC5903_GIY);
        let gr = uncompressed(RFC5903_GRX, RFC5903_GRY);
        assert_eq!(i.public().to_bytes().as_slice(), &gi[..]);
        assert_eq!(r.public().to_bytes().as_slice(), &gr[..]);

        let gi = P521r1PublicKey::from_bytes(&gi).unwrap();
        let gr = P521r1PublicKey::from_bytes(&gr).unwrap();
        assert_eq!(
            i.dh(&gr).unwrap().as_bytes().as_slice(),
            &h(RFC5903_GIRX)[..]
        );
        assert_eq!(
            r.dh(&gi).unwrap().as_bytes().as_slice(),
            &h(RFC5903_GIRX)[..]
        );
    }

    /// The wire encoding is pinned: 133 bytes, `0x04 ‖ X ‖ Y`, and the
    /// constants the Noise engine sizes buffers from.
    #[test]
    fn sizes_and_canonical_encoding_pinned() {
        assert_eq!(P521::NAME, "P521");
        assert_eq!(P521::PUBLIC_KEY_SIZE, 133);
        assert_eq!(P521::PRIVATE_KEY_SIZE, 66);
        assert_eq!(P521::DHLEN, 66);
        assert_eq!(P521r1PrivateKey::SIZE, P521::PRIVATE_KEY_SIZE);
        assert_eq!(<P521r1PublicKey as Packed>::SIZE, 67);

        let pk = sk(RFC5903_I).public();
        assert_eq!(pk.as_ref().len(), P521::PUBLIC_KEY_SIZE);
        assert_eq!(pk.as_ref(), &uncompressed(RFC5903_GIX, RFC5903_GIY)[..]);
        assert_eq!(P521r1PublicKey::from_bytes(pk.as_ref()).unwrap(), pk);
    }

    #[test]
    fn compressed_round_trips_both_parities() {
        for k in 1u8..=32 {
            let mut d = [0u8; 66];
            d[65] = k;
            let pk = P521r1PrivateKey::from_bytes(d).unwrap().public();
            let c = pk.to_compressed();
            assert_eq!(c[0], 0x02 | (pk.to_bytes()[132] & 1), "k={k}");
            assert_eq!(&c[1..], &pk.to_bytes()[1..67]);
            assert_eq!(P521r1PublicKey::from_bytes(&c).unwrap(), pk, "k={k}");
            // The other prefix names the other root: the negated point.
            let mut other = c;
            other[0] ^= 1;
            let neg = P521r1PublicKey::from_bytes(&other).unwrap();
            assert_eq!(&neg.to_bytes()[..67], &pk.to_bytes()[..67]);
            assert_ne!(neg.to_bytes()[132] & 1, pk.to_bytes()[132] & 1);
        }
    }

    #[test]
    fn packed_is_the_compressed_form() {
        let pk = sk(RFC5903_R).public();
        let mut buf = [0u8; 67];
        pk.unchecked_write_to_slice(&mut buf);
        assert_eq!(buf, pk.to_compressed());
        assert!(P521r1PublicKey::check(&buf).is_ok());
        assert_eq!(P521r1PublicKey::unchecked_read_from_slice(&buf), pk);

        let mut bad = buf;
        bad[0] = 0x04;
        assert!(P521r1PublicKey::check(&bad).is_err());
    }

    /// Every rejection `from_bytes` documents, each with its variant.
    #[test]
    fn public_key_rejections_pinned() {
        let good = uncompressed(RFC5903_GIX, RFC5903_GIY);
        let good_c = sk(RFC5903_I).public().to_compressed();
        let err = |b: &[u8]| P521r1PublicKey::from_bytes(b).unwrap_err();

        assert!(matches!(err(&[]), Error::InvalidPublicKeyLength));
        for prefix in [0x00u8, 0x01, 0x05, 0x06, 0x07, 0xff] {
            let mut b = good.clone();
            b[0] = prefix;
            assert!(matches!(err(&b), Error::UnknownPrefix(p) if p == prefix));
        }
        // Truncated, and one byte too long, in both encodings.
        assert!(matches!(err(&good[..132]), Error::InvalidPublicKeyLength));
        assert!(matches!(err(&good_c[..66]), Error::InvalidPublicKeyLength));
        assert!(matches!(
            err(&[&good[..], &[0]].concat()),
            Error::InvalidPublicKeyLength
        ));
        assert!(matches!(
            err(&[&good_c[..], &[0]].concat()),
            Error::InvalidPublicKeyLength
        ));
        // A compressed key in an uncompressed-sized buffer is not accepted.
        let mut padded = good_c.to_vec();
        padded.resize(133, 0);
        assert!(matches!(err(&padded), Error::InvalidPublicKeyLength));

        // x = p and y = p (non-canonical), uncompressed and compressed;
        // and a coordinate with a bit above bit 520 set.
        let mut b = good.clone();
        b[1..67].copy_from_slice(&h(P));
        assert!(matches!(err(&b), Error::InvalidFieldElement));
        let mut b = good.clone();
        b[67..].copy_from_slice(&h(P));
        assert!(matches!(err(&b), Error::InvalidFieldElement));
        let mut b = good_c;
        b[1..].copy_from_slice(&h(P));
        assert!(matches!(err(&b), Error::InvalidFieldElement));
        let mut b = good.clone();
        b[1] |= 0x02;
        assert!(matches!(err(&b), Error::InvalidFieldElement));

        // Off the curve, and the all-zero "identity".
        let mut b = good.clone();
        b[132] ^= 1;
        assert!(matches!(err(&b), Error::InvalidPoint));
        let mut zero = vec![0u8; 133];
        zero[0] = 0x04;
        assert!(matches!(err(&zero), Error::InvalidPoint));
    }

    /// An x-coordinate with no point on the curve, in compressed form.
    #[test]
    fn compressed_non_residue_rejected() {
        let mut misses = 0;
        for x in 1u8..=64 {
            for prefix in [0x02u8, 0x03] {
                let mut c = [0u8; 67];
                c[0] = prefix;
                c[66] = x;
                match P521r1PublicKey::from_bytes(&c) {
                    Ok(pk) => assert_eq!(pk.to_bytes()[132] & 1, prefix & 1, "x={x}"),
                    Err(Error::InvalidPoint) => misses += 1,
                    Err(e) => panic!("x={x}: {e:?}"),
                }
            }
        }
        assert!(misses > 0, "some small x must have no point");
    }

    /// Private scalars: 0, n and above (including any of the top seven
    /// bits set) are rejected; 1 and n-1 accepted. Import never masks.
    #[test]
    fn private_key_range_pinned() {
        let n: [u8; 66] = h(N).try_into().unwrap();
        let add = |v: [u8; 66], k: i8| -> [u8; 66] {
            let mut out = v;
            let mut carry = i16::from(k);
            for b in out.iter_mut().rev() {
                let t = i16::from(*b) + carry;
                *b = t.rem_euclid(256) as u8;
                carry = t.div_euclid(256);
            }
            out
        };
        let mut one = [0u8; 66];
        one[65] = 1;
        let mut above_521_bits = one;
        above_521_bits[0] = 0x02; // 2^521 + 1
        let mut two_520 = [0u8; 66];
        two_520[0] = 0x01; // 2^520 < n
        for (bytes, ok) in [
            ([0u8; 66], false),
            (one, true),
            (two_520, true),
            (add(n, -1), true),
            (n, false),
            (add(n, 1), false),
            (above_521_bits, false),
            ([0xff; 66], false),
            (h(P).try_into().unwrap(), false),
        ] {
            match P521r1PrivateKey::from_bytes(bytes) {
                Ok(k) => {
                    assert!(ok, "{} accepted", hex::encode(bytes));
                    assert_eq!(k.to_bytes(), &bytes);
                }
                Err(e) => {
                    assert!(!ok, "{} rejected", hex::encode(bytes));
                    assert!(matches!(e, Error::InvalidPrivateKey));
                }
            }
        }
    }

    /// One `fill_bytes` of 66 bytes per attempt; the top byte is masked to
    /// its low bit before the range check; rejected candidates skipped.
    #[test]
    fn generate_draw_sequence_pinned() {
        // 0xff… masks to 2^521 − 1 (>= n, rejected); zero is rejected;
        // 0x11… masks to 0x01 ‖ 0x11… (< n, taken).
        let mut rng = Script([[0xff; 66], [0; 66], [0x11; 66]].concat(), 0);
        let k = P521r1PrivateKey::generate(&mut rng).unwrap();
        let mut want = [0x11; 66];
        want[0] = 0x01;
        assert_eq!(k.to_bytes(), &want);
        assert_eq!(rng.1, 3 * 66);
    }

    #[test]
    fn generate_exhaustion_pinned() {
        let mut rng = Script(vec![0xff; 66 * 128], 0);
        assert!(matches!(
            P521r1PrivateKey::generate(&mut rng),
            Err(Error::ScalarSamplingFailed)
        ));
        assert_eq!(rng.1, 66 * 128);
    }

    #[test]
    fn private_key_wiped_on_drop() {
        assert_eq!(
            size_of::<P521r1PrivateKey>(),
            66,
            "the scalar bytes, nothing else"
        );
        // SAFETY: the key is a `PrivateScalar`, a `[u8; 66]` plus a ZST.
        unsafe { expect_wiped_on_drop(sk(RFC5903_I)) };
    }

    #[test]
    fn dh_is_symmetric_and_peer_dependent() {
        let a = P521r1PrivateKey::generate(rand::rng()).unwrap();
        let b = P521r1PrivateKey::generate(rand::rng()).unwrap();
        let c = P521r1PrivateKey::generate(rand::rng()).unwrap();
        let ab = a.dh(&b.public()).unwrap();
        assert_eq!(ab.as_bytes(), b.dh(&a.public()).unwrap().as_bytes());
        assert_ne!(ab.as_bytes(), a.dh(&c.public()).unwrap().as_bytes());
    }

    #[test]
    fn dh_rejects_identity() {
        let r = crate::curve::sec2::shared_secret_for_test::<Secp521r1, Error, 66>(
            &eccoxide::curve::sec2::p521r1::Scalar::from_slice(&h(RFC5903_I)).unwrap(),
            &eccoxide::curve::sec2::p521r1::Point::INFINITY,
            || Error::InvalidSharedSecret,
        );
        assert!(matches!(r, Err(Error::InvalidSharedSecret)));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        /// `from_bytes` never panics, and whatever it accepts re-encodes to
        /// 133 canonical bytes that parse back to the same key.
        #[test]
        fn from_bytes_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..160)) {
            if let Ok(pk) = P521r1PublicKey::from_bytes(&bytes) {
                prop_assert_eq!(P521r1PublicKey::from_bytes(pk.to_bytes()).unwrap(), pk);
            }
        }

        /// Random compressed keys: whatever decodes has the prefix's parity
        /// and re-compresses to the input.
        #[test]
        fn compressed_decode_keeps_prefix(mut c in any::<[u8; 67]>()) {
            c[0] = 0x02 | (c[0] & 1);
            c[1] &= 0x01;
            if let Ok(pk) = P521r1PublicKey::from_bytes(&c) {
                prop_assert_eq!(pk.to_compressed(), c);
            }
        }

        #[test]
        fn dh_agrees_for_arbitrary_keys(mut a in any::<[u8; 66]>(), mut b in any::<[u8; 66]>()) {
            a[0] &= 0x01;
            b[0] &= 0x01;
            let (Ok(a), Ok(b)) = (P521r1PrivateKey::from_bytes(a), P521r1PrivateKey::from_bytes(b)) else {
                return Ok(());
            };
            let (ab, ba) = (a.dh(&b.public()).unwrap(), b.dh(&a.public()).unwrap());
            prop_assert_eq!(ab.as_bytes(), ba.as_bytes());
        }
    }
}
