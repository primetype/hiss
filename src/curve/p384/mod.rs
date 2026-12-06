//! NIST P-384 (secp384r1) Diffie–Hellman — the Noise `P384` DH function.
//!
//! `P384` is not a curve in the Noise specification. Like
//! [`P256`](super::p256::P256), its protocol-name token is an unofficial
//! registry name, so a `Noise_*_P384_*` handshake interoperates only with a
//! peer that spells the curve the same way and agrees on the encodings
//! below. No other Noise implementation is known to.
//!
//! This module implements the [`Curve`] and [`DhCurve`] traits for P-384;
//! the provider backend that performs its operations lives in
//! [`crate::provider`]. P-384 is **DH-only** here: it does not implement
//! [`SigningCurve`](super::SigningCurve).
//!
//! # Key types and encodings
//!
//! * [`P384r1PublicKey`] — the 97-byte uncompressed SEC1 encoding
//!   (`0x04 ‖ X ‖ Y`), which is also what a handshake sends.
//!   [`from_bytes`](P384r1PublicKey::from_bytes) accepts it or the 49-byte
//!   compressed form (`0x02`/`0x03 ‖ X`), and nothing longer.
//! * [`P384r1PrivateKey`] — the 48-byte big-endian scalar `d`, always in
//!   `[1, n-1]` (`n` is the curve order), zeroised on drop.
//! * The DH output is the 48-byte big-endian x-coordinate of the shared
//!   point (`DHLEN = 48`), with no KDF — the same construction as P-256's.
//!
//! # Validation
//!
//! A peer key must have canonical coordinates (each `< p`) and lie on the
//! curve; the point at infinity has no accepted encoding. P-384 has prime
//! order, so a key that parses cannot produce a degenerate shared secret;
//! [`P384r1PrivateKey::dh`] still rejects one rather than return it.
//!
//! # Backend
//!
//! Software only, on every platform, through `eccoxide`'s `secp384r1`:
//! [`public`](P384r1PrivateKey::public) uses its fixed-base comb
//! (`mul_base`) and
//! [`dh`](P384r1PrivateKey::dh) its fixed-window variable-base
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

use super::sec2::{self, PrivateScalar, Sec1Error, Sec2Curve, Secp384r1};
use super::{Curve, DhCurve, SharedSecret};

// ── Curve marker ────────────────────────────────────────────────

/// NIST P-384 (secp384r1) curve marker — the Noise `P384` DH function.
///
/// Zero-sized type implementing [`Curve`] + [`DhCurve`] (but **not**
/// [`SigningCurve`](super::SigningCurve)) that ties together the concrete
/// [`P384r1PublicKey`] and [`SharedSecret`] types. Used as the `Cu` type
/// parameter of a Noise protocol and of
/// [`DhProvider`](crate::provider::DhProvider).
#[derive(Debug, Clone, Copy, Default)]
pub struct P384;

impl Curve for P384 {
    const NAME: &'static str = "P384";
    const PUBLIC_KEY_SIZE: usize = 97;
    const PRIVATE_KEY_SIZE: usize = 48;

    type Error = Error;
    type PublicKey = P384r1PublicKey;

    fn public_key_from_bytes(bytes: &[u8]) -> Result<Self::PublicKey, Self::Error> {
        P384r1PublicKey::from_bytes(bytes)
    }
}

impl DhCurve for P384 {
    const DHLEN: usize = 48;
    type SharedSecret = SharedSecret<48>;
}

// Deliberately no `impl SigningCurve for P384`: P-384 is DH-only here.

// ── Errors ──────────────────────────────────────────────────────

/// Errors raised by P-384 key parsing, key generation and ECDH.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A coordinate did not decode to a canonical P-384 field element
    /// (the big-endian value was `>= p`, the field prime).
    #[error("invalid field element")]
    InvalidFieldElement,
    /// The supplied coordinates (or compressed x-coordinate) do not give a
    /// point on the P-384 curve, or encode the point at infinity.
    #[error("invalid curve point")]
    InvalidPoint,
    /// ECDH yielded the point at infinity. A parsed P-384 public key cannot
    /// produce it (the curve has prime order); the check is kept so `dh`
    /// never returns a degenerate secret.
    #[error("ECDH produced a degenerate shared secret (the point at infinity)")]
    InvalidSharedSecret,
    /// The private-key scalar is zero or `>= n` (the curve order); a valid
    /// P-384 private key is a scalar in `[1, n - 1]`.
    #[error("invalid private key: must be a non-zero scalar less than the P-384 curve order")]
    InvalidPrivateKey,
    /// The leading SEC1 prefix byte was not `0x04` (uncompressed), `0x02`
    /// or `0x03` (compressed). Carries the offending byte.
    #[error("unknown point encoding prefix 0x{0:02x}")]
    UnknownPrefix(u8),
    /// The public-key buffer was not the length its SEC1 prefix implies
    /// (97 bytes for `0x04`, 49 for `0x02`/`0x03`), or was empty.
    #[error("invalid public key length")]
    InvalidPublicKeyLength,
    /// Rejection sampling of a private-key scalar exhausted its retry budget
    /// without the RNG producing a value in `[1, n - 1]`.
    #[error("the RNG repeatedly failed to produce a valid P-384 scalar")]
    ScalarSamplingFailed,
}

impl Error {
    /// The P-384 variant for each SEC1 decoding failure of the shared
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

/// A P-384 (secp384r1) public key.
///
/// Stored as the 97-byte uncompressed SEC1 encoding (`0x04 ‖ X ‖ Y`),
/// whichever encoding it was parsed from, so every value of this type is a
/// validated, non-identity point on the curve.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct P384r1PublicKey([u8; 97]);

impl P384r1PublicKey {
    /// Parse a SEC1-encoded P-384 public key, validating that it lies on the
    /// curve.
    ///
    /// Accepts either encoding, dispatched on the leading prefix byte:
    ///
    /// * `0x04` — uncompressed, exactly 97 bytes (`0x04 ‖ X ‖ Y`).
    /// * `0x02` / `0x03` — compressed, exactly 49 bytes (prefix ‖ `X`), the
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
        let point = sec2::decode_sec1_exact::<Secp384r1>(public_key).map_err(Error::from_sec1)?;
        Ok(Self(sec2::point_to_bytes::<Secp384r1, 97>(point)))
    }

    /// The 97-byte uncompressed SEC1 encoding (`0x04 ‖ X ‖ Y`).
    ///
    /// For the 49-byte compressed form, use
    /// [`to_compressed`](Self::to_compressed).
    pub fn to_bytes(&self) -> &[u8; 97] {
        &self.0
    }

    /// The 49-byte compressed SEC1 encoding: `0x02` if the y-coordinate is
    /// even, `0x03` if odd, then `X`.
    pub fn to_compressed(&self) -> [u8; 49] {
        sec2::compressed::<Secp384r1, 49>(&self.0)
    }

    /// The stored encoding as an eccoxide point. Cannot fail on a value of
    /// this type: its bytes were validated on construction.
    fn point(&self) -> Result<<Secp384r1 as Sec2Curve>::Point, Error> {
        sec2::decode_sec1::<Secp384r1>(&self.0).map_err(Error::from_sec1)
    }
}

impl Packed for P384r1PublicKey {
    /// Packed as the 49-byte SEC1 compressed encoding.
    const SIZE: usize = 49;

    fn unchecked_read_from_slice(slice: &[u8]) -> Self {
        Self::from_bytes(&slice[..49]).expect("Packed::check should have validated the key")
    }

    fn unchecked_write_to_slice(&self, slice: &mut [u8]) {
        slice[..49].copy_from_slice(&self.to_compressed());
    }

    fn check(slice: &[u8]) -> Result<(), packtool::Error> {
        let prefix = slice[0];
        if prefix != 0x02 && prefix != 0x03 {
            return Err(packtool::Error::invalid_field::<Self>("compressed_prefix"));
        }
        Self::from_bytes(&slice[..49])
            .map_err(|_| packtool::Error::invalid_field::<Self>("point"))?;
        Ok(())
    }
}

impl AsRef<[u8]> for P384r1PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for P384r1PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for P384r1PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

// ── Software private key ────────────────────────────────────────

/// Software (`eccoxide`-backed) secp384r1 private key — the canonical
/// big-endian encoding of the scalar `d`, in `[1, n-1]`.
///
/// The bytes are zeroised on drop. Not `Clone`, and its `Debug` prints no
/// key material.
pub struct P384r1PrivateKey(PrivateScalar<Secp384r1, { Self::SIZE }>);

impl P384r1PrivateKey {
    /// Length in bytes of the secp384r1 private scalar (48).
    pub const SIZE: usize = 48;

    /// Wrap 48 bytes into a private key, validating that they encode a
    /// canonical secp384r1 scalar in `[1, n-1]`.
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
    /// Each attempt draws exactly 48 bytes with one `fill_bytes` call and
    /// keeps them if they encode a scalar in `[1, n-1]`; after 128 rejected
    /// attempts — which only a broken RNG produces — it returns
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
    pub fn public(&self) -> P384r1PublicKey {
        P384r1PublicKey(self.0.public_key::<97>())
    }

    /// Diffie–Hellman key agreement with a peer's public key.
    ///
    /// The returned [`SharedSecret`] is the 48-byte big-endian x-coordinate
    /// of the point `d · peer`, as the Noise DH functions return it.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSharedSecret`] if the result is the point at
    /// infinity, which a parsed [`P384r1PublicKey`] cannot produce.
    pub fn dh(&self, other: &P384r1PublicKey) -> Result<SharedSecret<48>, Error> {
        self.0
            .shared_secret(&other.point()?, || Error::InvalidSharedSecret)
    }
}

#[cfg(not(test))]
impl fmt::Debug for P384r1PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("P384r1PrivateKey").finish_non_exhaustive()
    }
}

#[cfg(test)]
impl fmt::Debug for P384r1PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("P384r1PrivateKey")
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

    /// The curve order `n`, big-endian (SEC 2 §2.5.1).
    const N: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
                     581a0db248b0a77aecec196accc52973";
    /// The field prime `p`, big-endian (SEC 2 §2.5.1).
    const P: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe\
                     ffffffff0000000000000000ffffffff";

    // RFC 5903 §8.2 (ECDH with the 384-bit random ECP group).
    const RFC5903_I: &str =
        "099F3C70 34D4A2C6 99884D73 A375A67F 7624EF7C 6B3C0F16 0647B674 14DCE655
                             E35B5380 41E649EE 3FAEF896 783AB194";
    const RFC5903_GIX: &str =
        "667842D7 D180AC2C DE6F74F3 7551F557 55C7645C 20EF73E3 1634FE72 B4C55EE6
                               DE3AC808 ACB4BDB4 C88732AE E95F41AA";
    const RFC5903_GIY: &str =
        "9482ED1F C0EEB9CA FC498462 5CCFC23F 65032149 E0E144AD A0241815 35A0F38E
                               EB9FCFF3 C2C947DA E69B4C63 4573A81C";
    const RFC5903_R: &str =
        "41CB0779 B4BDB85D 47846725 FBEC3C94 30FAB46C C8DC5060 855CC9BD A0AA2942
                             E0308312 916B8ED2 960E4BD5 5A7448FC";
    const RFC5903_GRX: &str =
        "E558DBEF 53EECDE3 D3FCCFC1 AEA08A89 A987475D 12FD950D 83CFA417 32BC509D
                               0D1AC43A 0336DEF9 6FDA41D0 774A3571";
    const RFC5903_GRY: &str =
        "DCFBEC7A ACF31964 72169E83 8430367F 66EEBE3C 6E70C416 DD5F0C68 759DD1FF
                               F83FA401 42209DFF 5EAAD96D B9E6386C";
    const RFC5903_GIRX: &str =
        "11187331 C279962D 93D60424 3FD592CB 9D0A926F 422E4718 7521287E 7156C5C4
                                D6031355 69B9E9D0 9CF5D4A2 70F59746";

    fn sk(hex_str: &str) -> P384r1PrivateKey {
        P384r1PrivateKey::from_bytes(h(hex_str).try_into().unwrap()).unwrap()
    }

    fn uncompressed(x: &str, y: &str) -> Vec<u8> {
        [vec![0x04], h(x), h(y)].concat()
    }

    /// RFC 5903 §8.2: both public keys derive to the listed values, and
    /// both directions agree on the listed shared x-coordinate.
    #[test]
    fn rfc5903_section_8_2_ecdh_known_answer() {
        let i = sk(RFC5903_I);
        let r = sk(RFC5903_R);
        let gi = uncompressed(RFC5903_GIX, RFC5903_GIY);
        let gr = uncompressed(RFC5903_GRX, RFC5903_GRY);
        assert_eq!(i.public().to_bytes().as_slice(), &gi[..]);
        assert_eq!(r.public().to_bytes().as_slice(), &gr[..]);

        let gi = P384r1PublicKey::from_bytes(&gi).unwrap();
        let gr = P384r1PublicKey::from_bytes(&gr).unwrap();
        assert_eq!(
            i.dh(&gr).unwrap().as_bytes().as_slice(),
            &h(RFC5903_GIRX)[..]
        );
        assert_eq!(
            r.dh(&gi).unwrap().as_bytes().as_slice(),
            &h(RFC5903_GIRX)[..]
        );
    }

    /// The wire encoding is pinned: 97 bytes, `0x04 ‖ X ‖ Y`, and the
    /// constants the Noise engine sizes buffers from.
    #[test]
    fn sizes_and_canonical_encoding_pinned() {
        assert_eq!(P384::NAME, "P384");
        assert_eq!(P384::PUBLIC_KEY_SIZE, 97);
        assert_eq!(P384::PRIVATE_KEY_SIZE, 48);
        assert_eq!(P384::DHLEN, 48);
        assert_eq!(P384r1PrivateKey::SIZE, P384::PRIVATE_KEY_SIZE);
        assert_eq!(<P384r1PublicKey as Packed>::SIZE, 49);

        let pk = sk(RFC5903_I).public();
        assert_eq!(pk.as_ref().len(), P384::PUBLIC_KEY_SIZE);
        assert_eq!(pk.as_ref(), &uncompressed(RFC5903_GIX, RFC5903_GIY)[..]);
        assert_eq!(P384r1PublicKey::from_bytes(pk.as_ref()).unwrap(), pk);
    }

    #[test]
    fn compressed_round_trips_both_parities() {
        for k in 1u8..=32 {
            let mut d = [0u8; 48];
            d[47] = k;
            let pk = P384r1PrivateKey::from_bytes(d).unwrap().public();
            let c = pk.to_compressed();
            assert_eq!(c[0], 0x02 | (pk.to_bytes()[96] & 1), "k={k}");
            assert_eq!(&c[1..], &pk.to_bytes()[1..49]);
            assert_eq!(P384r1PublicKey::from_bytes(&c).unwrap(), pk, "k={k}");
            // The other prefix names the other root: the negated point.
            let mut other = c;
            other[0] ^= 1;
            let neg = P384r1PublicKey::from_bytes(&other).unwrap();
            assert_eq!(&neg.to_bytes()[..49], &pk.to_bytes()[..49]);
            assert_ne!(neg.to_bytes()[96] & 1, pk.to_bytes()[96] & 1);
        }
    }

    #[test]
    fn packed_is_the_compressed_form() {
        let pk = sk(RFC5903_R).public();
        let mut buf = [0u8; 49];
        pk.unchecked_write_to_slice(&mut buf);
        assert_eq!(buf, pk.to_compressed());
        assert!(P384r1PublicKey::check(&buf).is_ok());
        assert_eq!(P384r1PublicKey::unchecked_read_from_slice(&buf), pk);

        let mut bad = buf;
        bad[0] = 0x04;
        assert!(P384r1PublicKey::check(&bad).is_err());
    }

    /// Every rejection `from_bytes` documents, each with its variant.
    #[test]
    fn public_key_rejections_pinned() {
        let good = uncompressed(RFC5903_GIX, RFC5903_GIY);
        let good_c = sk(RFC5903_I).public().to_compressed();
        let err = |b: &[u8]| P384r1PublicKey::from_bytes(b).unwrap_err();

        assert!(matches!(err(&[]), Error::InvalidPublicKeyLength));
        for prefix in [0x00u8, 0x01, 0x05, 0x06, 0x07, 0xff] {
            let mut b = good.clone();
            b[0] = prefix;
            assert!(matches!(err(&b), Error::UnknownPrefix(p) if p == prefix));
        }
        // Truncated, and one byte too long, in both encodings.
        assert!(matches!(err(&good[..96]), Error::InvalidPublicKeyLength));
        assert!(matches!(err(&good_c[..48]), Error::InvalidPublicKeyLength));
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
        padded.resize(97, 0);
        assert!(matches!(err(&padded), Error::InvalidPublicKeyLength));

        // x = p and y = p (non-canonical), uncompressed and compressed.
        let mut b = good.clone();
        b[1..49].copy_from_slice(&h(P));
        assert!(matches!(err(&b), Error::InvalidFieldElement));
        let mut b = good.clone();
        b[49..].copy_from_slice(&h(P));
        assert!(matches!(err(&b), Error::InvalidFieldElement));
        let mut b = good_c;
        b[1..].copy_from_slice(&h(P));
        assert!(matches!(err(&b), Error::InvalidFieldElement));

        // Off the curve, and the all-zero "identity".
        let mut b = good.clone();
        b[96] ^= 1;
        assert!(matches!(err(&b), Error::InvalidPoint));
        let mut zero = vec![0u8; 97];
        zero[0] = 0x04;
        assert!(matches!(err(&zero), Error::InvalidPoint));
    }

    /// An x-coordinate with no point on the curve, in compressed form.
    #[test]
    fn compressed_non_residue_rejected() {
        let mut misses = 0;
        for x in 1u8..=64 {
            for prefix in [0x02u8, 0x03] {
                let mut c = [0u8; 49];
                c[0] = prefix;
                c[48] = x;
                match P384r1PublicKey::from_bytes(&c) {
                    Ok(pk) => assert_eq!(pk.to_bytes()[96] & 1, prefix & 1, "x={x}"),
                    Err(Error::InvalidPoint) => misses += 1,
                    Err(e) => panic!("x={x}: {e:?}"),
                }
            }
        }
        assert!(misses > 0, "some small x must have no point");
    }

    /// Private scalars: 0, n and above are rejected; 1 and n-1 accepted.
    #[test]
    fn private_key_range_pinned() {
        let n: [u8; 48] = h(N).try_into().unwrap();
        let add = |v: [u8; 48], k: i8| -> [u8; 48] {
            let mut out = v;
            let mut carry = i16::from(k);
            for b in out.iter_mut().rev() {
                let t = i16::from(*b) + carry;
                *b = t.rem_euclid(256) as u8;
                carry = t.div_euclid(256);
            }
            out
        };
        let mut one = [0u8; 48];
        one[47] = 1;
        for (bytes, ok) in [
            ([0u8; 48], false),
            (one, true),
            (add(n, -1), true),
            (n, false),
            (add(n, 1), false),
            ([0xff; 48], false),
            (h(P).try_into().unwrap(), false),
        ] {
            match P384r1PrivateKey::from_bytes(bytes) {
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

    /// One `fill_bytes` of 48 bytes per attempt, rejected candidates
    /// skipped, the accepted one taken verbatim.
    #[test]
    fn generate_draw_sequence_pinned() {
        let mut rng = Script([[0xff; 48], [0; 48], [0x11; 48]].concat(), 0);
        let k = P384r1PrivateKey::generate(&mut rng).unwrap();
        assert_eq!(k.to_bytes(), &[0x11; 48]);
        assert_eq!(rng.1, 3 * 48);
    }

    #[test]
    fn generate_exhaustion_pinned() {
        let mut rng = Script(vec![0xff; 48 * 128], 0);
        assert!(matches!(
            P384r1PrivateKey::generate(&mut rng),
            Err(Error::ScalarSamplingFailed)
        ));
        assert_eq!(rng.1, 48 * 128);
    }

    #[test]
    fn private_key_wiped_on_drop() {
        assert_eq!(
            size_of::<P384r1PrivateKey>(),
            48,
            "the scalar bytes, nothing else"
        );
        // SAFETY: the key is a `PrivateScalar`, a `[u8; 48]` plus a ZST.
        unsafe { expect_wiped_on_drop(sk(RFC5903_I)) };
    }

    #[test]
    fn dh_is_symmetric_and_peer_dependent() {
        let a = P384r1PrivateKey::generate(rand::rng()).unwrap();
        let b = P384r1PrivateKey::generate(rand::rng()).unwrap();
        let c = P384r1PrivateKey::generate(rand::rng()).unwrap();
        let ab = a.dh(&b.public()).unwrap();
        assert_eq!(ab.as_bytes(), b.dh(&a.public()).unwrap().as_bytes());
        assert_ne!(ab.as_bytes(), a.dh(&c.public()).unwrap().as_bytes());
    }

    #[test]
    fn dh_rejects_identity() {
        let r = crate::curve::sec2::shared_secret_for_test::<Secp384r1, Error, 48>(
            &eccoxide::curve::sec2::p384r1::Scalar::from_slice(&h(RFC5903_I)).unwrap(),
            &eccoxide::curve::sec2::p384r1::Point::INFINITY,
            || Error::InvalidSharedSecret,
        );
        assert!(matches!(r, Err(Error::InvalidSharedSecret)));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        /// `from_bytes` never panics, and whatever it accepts re-encodes to
        /// 97 canonical bytes that parse back to the same key.
        #[test]
        fn from_bytes_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..120)) {
            if let Ok(pk) = P384r1PublicKey::from_bytes(&bytes) {
                prop_assert_eq!(P384r1PublicKey::from_bytes(pk.to_bytes()).unwrap(), pk);
            }
        }

        /// Random compressed keys: whatever decodes has the prefix's parity
        /// and re-compresses to the input.
        #[test]
        fn compressed_decode_keeps_prefix(mut c in any::<[u8; 49]>()) {
            c[0] = 0x02 | (c[0] & 1);
            if let Ok(pk) = P384r1PublicKey::from_bytes(&c) {
                prop_assert_eq!(pk.to_compressed(), c);
            }
        }

        #[test]
        fn dh_agrees_for_arbitrary_keys(a in any::<[u8; 48]>(), b in any::<[u8; 48]>()) {
            let (Ok(a), Ok(b)) = (P384r1PrivateKey::from_bytes(a), P384r1PrivateKey::from_bytes(b)) else {
                return Ok(());
            };
            let (ab, ba) = (a.dh(&b.public()).unwrap(), b.dh(&a.public()).unwrap());
            prop_assert_eq!(ab.as_bytes(), ba.as_bytes());
        }
    }
}
