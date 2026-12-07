//! Hash trait for Noise protocol hashing and HMAC.
//!
//! Beyond a plain digest, this trait carries the Noise-specific
//! output length and the Noise name component. Five implementations ship,
//! each delegating the hashing to `cryptoxide`: the specification's four
//! ([`Blake2b`], [`Blake2s`], [`Sha256`] and [`Sha512`]) and [`Sha384`],
//! which is not one of them. Use [`Blake2b`] unless a peer or a policy
//! requires another; `Sha384` is for a policy that requires SHA-384.
//!
//! # `Sha384` and HASHLEN 48
//!
//! The specification allows a HASHLEN of 32 or 64; SHA-384's is 48. `hiss`
//! runs the specification's functions with HASHLEN 48: `h`, the chaining key
//! and every HKDF output are 48 bytes; HMAC is RFC 2104 HMAC-SHA-384, block
//! 128 bytes; a protocol name of at most 48 bytes is zero-padded to 48 and a
//! longer one is hashed. One rule is extended, because the specification
//! writes it for 64 only ("If HASHLEN is 64, then truncates temp_k to 32
//! bytes"): `hiss` keeps the first 32 bytes of the 48-byte output, in
//! `MixKey`, `MixKeyAndHash` and `Split`. The name `SHA384` is not in the
//! specification. A suite over `Sha384` interoperates only with an
//! implementation that makes the same choices: the name `SHA384`,
//! HASHLEN 48, and that truncation.
//!
//! HMAC is delegated too for the SHA-2 hashes: `cryptoxide`'s
//! `hmac::Context<A: Algorithm>` ships `Algorithm` impls for `Sha256`,
//! `Sha384` and `Sha512`. HMAC-BLAKE2 of either width is this crate's own:
//! a private `hmac_blake2` module in this file supplies the RFC 2104 key
//! schedule that the two BLAKE2 hashes drive that same `hmac::Context`
//! with.

/// A hash function usable in Noise handshakes.
///
/// Five ship: the Noise specification's four ([`Blake2b`], [`Blake2s`],
/// [`Sha256`] and [`Sha512`]) and [`Sha384`], which is not one of them
/// ([the module docs](crate::noise::hash#sha384-and-hashlen-48) say what
/// `hiss` does with its HASHLEN of 48). Use [`Blake2b`] unless a peer or a
/// policy requires another.
pub trait Hash {
    /// Noise name component (e.g. `"BLAKE2b"`).
    const NAME: &'static str;

    /// Hash output size in bytes (`HASHLEN` in the Noise spec): 32 or 64 for
    /// the specification's four hashes, 48 for [`Sha384`].
    const HASH_LEN: usize;

    /// Hash `data`, returning `HASH_LEN` bytes.
    fn hash(data: &[u8]) -> Vec<u8>;

    /// Compute HMAC over `data` with the given `key`, returning
    /// `HASH_LEN` bytes.
    fn hmac(key: &[u8], data: &[u8]) -> Vec<u8>;

    /// Incremental hash: `H(a || b)`, returning `HASH_LEN` bytes.
    ///
    /// Used by `mix_hash` to avoid allocating a concatenation buffer.
    fn hash_two(a: &[u8], b: &[u8]) -> Vec<u8>;
}

// ── HMAC-BLAKE2 ─────────────────────────────────────────────────
//
// Kept private: these are an implementation detail of `Blake2b::hmac` and
// `Blake2s::hmac`, not public API. `#![warn(missing_docs)]` therefore does
// not reach them, and no `cryptoxide` type appears in a hiss signature.

/// The RFC 2104 key schedule for BLAKE2b-512 and BLAKE2s-256.
///
/// `cryptoxide` 0.6 replaced the generic `Hmac<D: Digest>` with
/// `hmac::Context<A: hmac::Algorithm>` and ships `Algorithm` impls for the
/// SHA-1 and SHA-2 hashes only (`Sha1`, `Sha224`, `Sha256`, `Sha384`,
/// `Sha512` in 0.6.9) — there is no HMAC-BLAKE2 of either
/// width, and the orphan rule forbids implementing `cryptoxide`'s trait for
/// `cryptoxide`'s type. So the two marker types below stand in for the
/// algorithm, and this module carries the key schedule that `cryptoxide`'s
/// own crate-private `init_key!` macro carries for the hashes it does ship.
///
/// The schedule is RFC 2104 verbatim: `K' = H(K)` when `K` is longer than
/// the block, otherwise `K` zero-padded to the block; the inner context
/// absorbs `K' ⊕ ipad` and the outer `K' ⊕ opad`; `hmac::Context` then feeds
/// the inner digest to the outer context.
mod hmac_blake2 {
    use cryptoxide::hashing::blake2b::{Blake2b as B2b, Context as CtxB};
    use cryptoxide::hashing::blake2s::{Blake2s as B2s, Context as CtxS};
    use cryptoxide::hmac::{Algorithm, Tag};

    /// Inner padding byte (RFC 2104).
    const IPAD: u8 = 0x36;
    /// Outer padding byte (RFC 2104).
    const OPAD: u8 = 0x5c;

    /// HMAC marker for BLAKE2b-512.
    pub(super) struct Blake2bHmac;

    impl Algorithm for Blake2bHmac {
        // Sourced from upstream rather than written as magic literals:
        // `BLOCK_BYTES` resolves to 128 and `OUTPUT_BITS / 8` to 64.
        const BLOCK_SIZE: usize = B2b::<512>::BLOCK_BYTES;
        const OUTPUT_SIZE: usize = B2b::<512>::OUTPUT_BITS / 8;

        type Context = CtxB<512>;
        // Required by the trait; `hmac::Context` never names it.
        type Output = [u8; Self::OUTPUT_SIZE];
        type MacOutput = Tag<{ Self::OUTPUT_SIZE }>;

        fn init(key: &[u8]) -> (Self::Context, Self::Context) {
            let mut k = [0u8; Self::BLOCK_SIZE];
            if key.len() <= Self::BLOCK_SIZE {
                k[..key.len()].copy_from_slice(key);
            } else {
                // RFC 2104: K' = H(K) when |K| > block size, zero-padded.
                let mut kh = B2b::<512>::new();
                kh.update_mut(key);
                // Bound so it can be zeroized: a digest of the key is
                // key-equivalent material.
                let mut kd = kh.finalize();
                k[..Self::OUTPUT_SIZE].copy_from_slice(&kd);
                crate::zeroize::zeroize_array(&mut kd);
            }

            // UNKEYED contexts. `new_keyed` is BLAKE2's *native* keyed mode,
            // a different MAC from HMAC-BLAKE2 — never use it here.
            let mut inner = B2b::<512>::new();
            let mut outer = B2b::<512>::new();

            let mut mix = [0u8; Self::BLOCK_SIZE];
            for (m, kb) in mix.iter_mut().zip(k.iter()) {
                *m = kb ^ IPAD;
            }
            inner.update_mut(&mix);
            for (m, kb) in mix.iter_mut().zip(k.iter()) {
                *m = kb ^ OPAD;
            }
            outer.update_mut(&mix);

            crate::zeroize::zeroize_array(&mut k);
            crate::zeroize::zeroize_array(&mut mix);
            (inner, outer)
        }

        fn update(context: &mut Self::Context, input: &[u8]) {
            context.update_mut(input);
        }

        // NOTE the direction: `hmac::Context::finalize` calls
        // `H::feed(&mut self.outer, &mut self.inner)`, so `context` is OUTER
        // and `other` is INNER. Swapping them silently computes the outer
        // digest fed into the inner context — garbage that is still
        // deterministic and still the right length.
        fn feed(context: &mut Self::Context, other: &mut Self::Context) {
            let inner_digest = other.finalize_reset();
            context.update_mut(&inner_digest);
        }

        fn finalize(context: &mut Self::Context) -> Self::MacOutput {
            Tag(context.finalize_reset())
        }

        fn finalize_at(context: &mut Self::Context, out: &mut [u8]) {
            context.finalize_reset_at(out);
        }
    }

    /// HMAC marker for BLAKE2s-256.
    pub(super) struct Blake2sHmac;

    impl Algorithm for Blake2sHmac {
        // `BLOCK_BYTES` resolves to 64 and `OUTPUT_BITS / 8` to 32.
        const BLOCK_SIZE: usize = B2s::<256>::BLOCK_BYTES;
        const OUTPUT_SIZE: usize = B2s::<256>::OUTPUT_BITS / 8;

        type Context = CtxS<256>;
        // Required by the trait; `hmac::Context` never names it.
        type Output = [u8; Self::OUTPUT_SIZE];
        type MacOutput = Tag<{ Self::OUTPUT_SIZE }>;

        fn init(key: &[u8]) -> (Self::Context, Self::Context) {
            let mut k = [0u8; Self::BLOCK_SIZE];
            if key.len() <= Self::BLOCK_SIZE {
                k[..key.len()].copy_from_slice(key);
            } else {
                // RFC 2104: K' = H(K) when |K| > block size, zero-padded.
                let mut kh = B2s::<256>::new();
                kh.update_mut(key);
                // Bound so it can be zeroized: a digest of the key is
                // key-equivalent material.
                let mut kd = kh.finalize();
                k[..Self::OUTPUT_SIZE].copy_from_slice(&kd);
                crate::zeroize::zeroize_array(&mut kd);
            }

            // UNKEYED contexts. `new_keyed` is BLAKE2's *native* keyed mode,
            // a different MAC from HMAC-BLAKE2 — never use it here.
            let mut inner = B2s::<256>::new();
            let mut outer = B2s::<256>::new();

            let mut mix = [0u8; Self::BLOCK_SIZE];
            for (m, kb) in mix.iter_mut().zip(k.iter()) {
                *m = kb ^ IPAD;
            }
            inner.update_mut(&mix);
            for (m, kb) in mix.iter_mut().zip(k.iter()) {
                *m = kb ^ OPAD;
            }
            outer.update_mut(&mix);

            crate::zeroize::zeroize_array(&mut k);
            crate::zeroize::zeroize_array(&mut mix);
            (inner, outer)
        }

        fn update(context: &mut Self::Context, input: &[u8]) {
            context.update_mut(input);
        }

        // Same direction note as `Blake2bHmac::feed`: `context` is OUTER,
        // `other` is INNER.
        fn feed(context: &mut Self::Context, other: &mut Self::Context) {
            let inner_digest = other.finalize_reset();
            context.update_mut(&inner_digest);
        }

        fn finalize(context: &mut Self::Context) -> Self::MacOutput {
            Tag(context.finalize_reset())
        }

        fn finalize_at(context: &mut Self::Context, out: &mut [u8]) {
            context.finalize_reset_at(out);
        }
    }
}

// ── BLAKE2b ─────────────────────────────────────────────────────

/// BLAKE2b with 512-bit output.
///
/// * HASHLEN = 64 bytes
/// * Block = 128 bytes
#[derive(Debug, Clone, Copy, Default)]
pub struct Blake2b;

impl Hash for Blake2b {
    const NAME: &'static str = "BLAKE2b";
    const HASH_LEN: usize = 64;

    fn hash(data: &[u8]) -> Vec<u8> {
        use cryptoxide::hashing::blake2b::Blake2b as B2b;

        // The const parameter is BITS, not bytes: 512 bits = HASH_LEN.
        let mut ctx = B2b::<512>::new();
        ctx.update_mut(data);
        ctx.finalize().to_vec()
    }

    fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
        use cryptoxide::hmac;

        let mut ctx = hmac::Context::<hmac_blake2::Blake2bHmac>::new(key);
        ctx.update(data);
        ctx.finalize().0.to_vec()
    }

    fn hash_two(a: &[u8], b: &[u8]) -> Vec<u8> {
        use cryptoxide::hashing::blake2b::Blake2b as B2b;

        let mut ctx = B2b::<512>::new();
        ctx.update_mut(a);
        ctx.update_mut(b);
        ctx.finalize().to_vec()
    }
}

// ── BLAKE2s ─────────────────────────────────────────────────────

/// BLAKE2s with 256-bit output.
///
/// * HASHLEN = 32 bytes
/// * Block = 64 bytes
#[derive(Debug, Clone, Copy, Default)]
pub struct Blake2s;

impl Hash for Blake2s {
    const NAME: &'static str = "BLAKE2s";
    const HASH_LEN: usize = 32;

    fn hash(data: &[u8]) -> Vec<u8> {
        use cryptoxide::hashing::blake2s::Blake2s as B2s;

        // The const parameter is BITS, not bytes: 256 bits = HASH_LEN.
        let mut ctx = B2s::<256>::new();
        ctx.update_mut(data);
        ctx.finalize().to_vec()
    }

    fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
        use cryptoxide::hmac;

        let mut ctx = hmac::Context::<hmac_blake2::Blake2sHmac>::new(key);
        ctx.update(data);
        ctx.finalize().0.to_vec()
    }

    fn hash_two(a: &[u8], b: &[u8]) -> Vec<u8> {
        use cryptoxide::hashing::blake2s::Blake2s as B2s;

        let mut ctx = B2s::<256>::new();
        ctx.update_mut(a);
        ctx.update_mut(b);
        ctx.finalize().to_vec()
    }
}

// ── SHA-256 ─────────────────────────────────────────────────────

/// SHA-256.
///
/// * HASHLEN = 32 bytes
/// * Block = 64 bytes
#[derive(Debug, Clone, Copy, Default)]
pub struct Sha256;

impl Hash for Sha256 {
    const NAME: &'static str = "SHA256";
    const HASH_LEN: usize = 32;

    fn hash(data: &[u8]) -> Vec<u8> {
        use cryptoxide::hashing::sha2::Sha256 as S256;

        let mut ctx = S256::new();
        ctx.update_mut(data);
        ctx.finalize().to_vec()
    }

    fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
        use cryptoxide::hashing::sha2::Sha256 as S256;
        use cryptoxide::hmac;

        // Shipped by cryptoxide (`hmac.rs`, gated on `sha2`) — no local
        // marker type needed for the SHA-2 hashes.
        let mut ctx = hmac::Context::<S256>::new(key);
        ctx.update(data);
        ctx.finalize().0.to_vec()
    }

    fn hash_two(a: &[u8], b: &[u8]) -> Vec<u8> {
        use cryptoxide::hashing::sha2::Sha256 as S256;

        let mut ctx = S256::new();
        ctx.update_mut(a);
        ctx.update_mut(b);
        ctx.finalize().to_vec()
    }
}

// ── SHA-512 ─────────────────────────────────────────────────────

/// SHA-512.
///
/// * HASHLEN = 64 bytes
/// * Block = 128 bytes
#[derive(Debug, Clone, Copy, Default)]
pub struct Sha512;

impl Hash for Sha512 {
    const NAME: &'static str = "SHA512";
    const HASH_LEN: usize = 64;

    fn hash(data: &[u8]) -> Vec<u8> {
        use cryptoxide::hashing::sha2::Sha512 as S512;

        let mut ctx = S512::new();
        ctx.update_mut(data);
        ctx.finalize().to_vec()
    }

    fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
        use cryptoxide::hashing::sha2::Sha512 as S512;
        use cryptoxide::hmac;

        // Shipped by cryptoxide (`hmac.rs`, gated on `sha2`) — no local
        // marker type needed for the SHA-2 hashes.
        let mut ctx = hmac::Context::<S512>::new(key);
        ctx.update(data);
        ctx.finalize().0.to_vec()
    }

    fn hash_two(a: &[u8], b: &[u8]) -> Vec<u8> {
        use cryptoxide::hashing::sha2::Sha512 as S512;

        let mut ctx = S512::new();
        ctx.update_mut(a);
        ctx.update_mut(b);
        ctx.finalize().to_vec()
    }
}

// ── SHA-384 ─────────────────────────────────────────────────────

/// SHA-384 (FIPS 180-4 §6.5): SHA-512's compression function with its own
/// initial hash value, the output truncated to 384 bits.
///
/// * HASHLEN = 48 bytes
/// * Block = 128 bytes
///
/// Not one of the Noise specification's hashes, and its HASHLEN is outside
/// the specification's 32 or 64: read
/// [the module docs](crate::noise::hash#sha384-and-hashlen-48) for the rule
/// `hiss` follows. For a policy that requires SHA-384; otherwise use
/// [`Blake2b`].
#[derive(Debug, Clone, Copy, Default)]
pub struct Sha384;

impl Hash for Sha384 {
    const NAME: &'static str = "SHA384";
    const HASH_LEN: usize = 48;

    fn hash(data: &[u8]) -> Vec<u8> {
        use cryptoxide::hashing::sha2::Sha384 as S384;

        let mut ctx = S384::new();
        ctx.update_mut(data);
        ctx.finalize().to_vec()
    }

    fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
        use cryptoxide::hashing::sha2::Sha384 as S384;
        use cryptoxide::hmac;

        // Shipped by cryptoxide since 0.6.5 (`hmac.rs`, gated on `sha2`).
        let mut ctx = hmac::Context::<S384>::new(key);
        ctx.update(data);
        ctx.finalize().0.to_vec()
    }

    fn hash_two(a: &[u8], b: &[u8]) -> Vec<u8> {
        use cryptoxide::hashing::sha2::Sha384 as S384;

        let mut ctx = S384::new();
        ctx.update_mut(a);
        ctx.update_mut(b);
        ctx.finalize().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake2b_hash_deterministic() {
        let a = Blake2b::hash(b"test data");
        let b = Blake2b::hash(b"test data");
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn blake2b_hash_different_inputs() {
        let a = Blake2b::hash(b"input one");
        let b = Blake2b::hash(b"input two");
        assert_ne!(a, b);
    }

    #[test]
    fn blake2b_hash_two_equals_concat() {
        // hash_two(a, b) should equal hash(a || b)
        let a = b"first part";
        let b = b"second part";
        let h1 = Blake2b::hash_two(a, b);
        let mut concat = a.to_vec();
        concat.extend_from_slice(b);
        let h2 = Blake2b::hash(&concat);
        assert_eq!(h1, h2);
    }

    #[test]
    fn blake2b_hmac_deterministic() {
        let a = Blake2b::hmac(b"key", b"data");
        let b = Blake2b::hmac(b"key", b"data");
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn blake2b_hmac_different_keys() {
        let a = Blake2b::hmac(b"key1", b"data");
        let b = Blake2b::hmac(b"key2", b"data");
        assert_ne!(a, b);
    }

    /// HMAC-BLAKE2b over RFC 4231's *inputs* — but the values below are
    /// **not** standards-body vectors, and must not be presented as such.
    ///
    /// No standards body publishes HMAC-BLAKE2 vectors: RFC 7693 defines no
    /// HMAC, Wycheproof ships no HMAC-BLAKE2 file, and macOS's LibreSSL has
    /// no BLAKE2 digest at all. So these are cross-generated, and pinned only
    /// because two implementations independent of `cryptoxide` — Python's
    /// `hmac` over `hashlib.blake2b`, and RustCrypto's `hmac::SimpleHmac`
    /// over `blake2::Blake2b512` — agree on every one of them. The recipe was
    /// validated first against this file's pinned BLAKE2s case-6 value, which
    /// it reproduced exactly.
    ///
    /// These matter more than their BLAKE2s counterparts, because since the
    /// move to `cryptoxide` 0.6 the RFC 2104 key schedule under them is
    /// *hiss's own* (`noise::hash`'s private `hmac_blake2` module) rather
    /// than the library's. `tests/primitive_diag.rs` checks the same code
    /// against a hand-rolled ipad/opad oracle, but that oracle shares an
    /// author with the implementation; these do not, so a shared misreading
    /// of RFC 2104 fails here and passes there.
    ///
    /// The broader check on this code path is elsewhere: `mix_key` runs
    /// `Blake2b::hmac` on every one of the 85 BLAKE2b handshake replays — 68
    /// in `tests/noise_cacophony.rs` (34 vectors, each in both roles) and 17
    /// in `tests/noise_kat.rs` — against implementations neither hiss nor
    /// `snow` wrote.
    ///
    /// Cases 1, 2, 3 and 6 of RFC 4231 §4. Case 6's 131-byte key is the only
    /// one of the four longer than the 128-byte block, so it is the only one
    /// that reaches the hash-the-key branch of the key schedule — a branch no
    /// handshake can reach, since `mix_key` always keys with a 64-byte
    /// chaining key. It is reachable only through the public `Hash` trait.
    #[test]
    fn blake2b_hmac_cross_checked() {
        assert_eq!(
            hex::encode(Blake2b::hmac(&[0x0b; 20], b"Hi There")),
            "358a6a184924894fc34bee5680eedf57d84a37bb38832f288e3b27dc63a98cc8\
             c91e76da476b508bc6b2d408a248857452906e4a20b48c6b4b55d2df0fe1dd24"
        );
        assert_eq!(
            hex::encode(Blake2b::hmac(b"Jefe", b"what do ya want for nothing?")),
            "6ff884f8ddc2a6586b3c98a4cd6ebdf14ec10204b6710073eb5865ade37a2643\
             b8807c1335d107ecdb9ffeaeb6828c4625ba172c66379efcd222c2de11727ab4"
        );
        assert_eq!(
            hex::encode(Blake2b::hmac(&[0xaa; 20], &[0xdd; 50])),
            "f43bc62c7a99353c3b2c60e8ef24fbbd42e9547866dc9c5be4edc6f4a7d4bc0a\
             c620c2c60034d040f0dbaf86f9e9cd7891a095595eed55e2a996215f0c15c018"
        );
        assert_eq!(
            hex::encode(Blake2b::hmac(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "a54b2943b2a20227d41ca46c0945af09bc1faefb2f49894c23aebc557fb79c48\
             89dca74408dc865086667aedee4a3185c53a49c80b814c4c5813ea0c8b38a8f8"
        );
    }

    /// FIPS 180-4 Appendix B short-message digests — a standards-body
    /// oracle, which the BLAKE2b tests above have no equivalent of.
    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            hex::encode(Sha256::hash(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex::encode(Sha256::hash(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // The 448-bit two-block message.
        assert_eq!(
            hex::encode(Sha256::hash(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(Sha256::hash(b"abc").len(), 32);
    }

    #[test]
    fn sha256_hash_two_equals_concat() {
        // hash_two(a, b) should equal hash(a || b)
        let a = b"first part";
        let b = b"second part";
        let h1 = Sha256::hash_two(a, b);
        let mut concat = a.to_vec();
        concat.extend_from_slice(b);
        let h2 = Sha256::hash(&concat);
        assert_eq!(h1, h2);
    }

    /// RFC 4231 §4 HMAC-SHA-256 cases 1, 2, 3 and 6. Case 6's key is
    /// longer than the 64-byte block, which is the only one of the four
    /// that reaches the hash-the-key path inside `Hmac`.
    #[test]
    fn sha256_hmac_rfc4231() {
        assert_eq!(
            hex::encode(Sha256::hmac(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex::encode(Sha256::hmac(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex::encode(Sha256::hmac(&[0xaa; 20], &[0xdd; 50])),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
        assert_eq!(
            hex::encode(Sha256::hmac(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn sha256_hmac_different_keys() {
        let a = Sha256::hmac(b"key1", b"data");
        let b = Sha256::hmac(b"key2", b"data");
        assert_ne!(a, b);
    }

    /// RFC 7693 Appendix B, "Example of BLAKE2s Computation" — the one
    /// standards-body digest that exists for this hash. `snow` vendors the
    /// same value from `draft-saarinen-blake2-06`
    /// (`resolvers/default.rs`, `test_blake2s`), and Python's
    /// `hashlib.blake2s` reproduces it — three independent sources.
    #[test]
    fn blake2s_matches_rfc7693() {
        assert_eq!(
            hex::encode(Blake2s::hash(b"abc")),
            "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
        );
        assert_eq!(Blake2s::hash(b"abc").len(), 32);
    }

    #[test]
    fn blake2s_hash_two_equals_concat() {
        // hash_two(a, b) should equal hash(a || b)
        let a = b"first part";
        let b = b"second part";
        let h1 = Blake2s::hash_two(a, b);
        let mut concat = a.to_vec();
        concat.extend_from_slice(b);
        let h2 = Blake2s::hash(&concat);
        assert_eq!(h1, h2);
    }

    /// HMAC-BLAKE2s over RFC 4231's *inputs* — but the values below are
    /// **not** standards-body vectors, and must not be presented as such.
    ///
    /// No standards body publishes HMAC-BLAKE2 vectors: RFC 7693 defines no
    /// HMAC, Wycheproof ships no HMAC-BLAKE2 file, and macOS's LibreSSL has
    /// no BLAKE2 digest at all. So these are cross-generated, and pinned only
    /// because two implementations independent of `cryptoxide` — Python's
    /// `hmac` over `hashlib.blake2s`, and RustCrypto's `hmac::SimpleHmac`
    /// over `blake2::Blake2s256` — agree on every one of them.
    ///
    /// The stronger check on this code path is elsewhere: `mix_key` runs
    /// `Blake2s::hmac` on every one of the 22 BLAKE2s handshakes in
    /// `tests/noise_cacophony.rs`, against an implementation neither hiss
    /// nor `snow` wrote.
    ///
    /// Cases 1, 2, 3 and 6 of RFC 4231 §4. Case 6's 131-byte key is the only
    /// one of the four longer than the 64-byte block, so it is the only one
    /// that reaches the hash-the-key path inside `Hmac`.
    #[test]
    fn blake2s_hmac_cross_checked() {
        assert_eq!(
            hex::encode(Blake2s::hmac(&[0x0b; 20], b"Hi There")),
            "65a8b7c5cc9136d424e82c37e2707e74e913c0655b99c75f40edf387453a3260"
        );
        assert_eq!(
            hex::encode(Blake2s::hmac(b"Jefe", b"what do ya want for nothing?")),
            "90b6281e2f3038c9056af0b4a7e763cae6fe5d9eb4386a0ec95237890c104ff0"
        );
        assert_eq!(
            hex::encode(Blake2s::hmac(&[0xaa; 20], &[0xdd; 50])),
            "fcc4f59529502e34c3d8da3ffdab82966a2cb637ff5e9bd701135c2e9469e790"
        );
        assert_eq!(
            hex::encode(Blake2s::hmac(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "d23d79394f53d536a096e6514447eeaabb05ded01be32c1937da6a8f7103bc4e"
        );
    }

    #[test]
    fn blake2s_hmac_different_keys() {
        let a = Blake2s::hmac(b"key1", b"data");
        let b = Blake2s::hmac(b"key2", b"data");
        assert_ne!(a, b);
    }

    /// FIPS 180-4 Appendix C short-message digests, plus the 896-bit
    /// two-block message — cross-checked against `openssl dgst -sha512`.
    #[test]
    fn sha512_matches_nist_vectors() {
        assert_eq!(
            hex::encode(Sha512::hash(b"")),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            hex::encode(Sha512::hash(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        // The 896-bit two-block message.
        assert_eq!(
            hex::encode(Sha512::hash(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn\
                  hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            )),
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
             501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        );
        assert_eq!(Sha512::hash(b"abc").len(), 64);
    }

    #[test]
    fn sha512_hash_two_equals_concat() {
        // hash_two(a, b) should equal hash(a || b)
        let a = b"first part";
        let b = b"second part";
        let h1 = Sha512::hash_two(a, b);
        let mut concat = a.to_vec();
        concat.extend_from_slice(b);
        let h2 = Sha512::hash(&concat);
        assert_eq!(h1, h2);
    }

    /// RFC 4231 §4 HMAC-SHA-512 cases 1, 2, 3 and 6 — standards-body
    /// vectors, unlike BLAKE2s, which has none. Case 3 additionally matches
    /// `snow`'s own vendored test verbatim. Case 6's key is longer than the
    /// 128-byte block, the only one of the four that reaches the
    /// hash-the-key path.
    #[test]
    fn sha512_hmac_rfc4231() {
        assert_eq!(
            hex::encode(Sha512::hmac(&[0x0b; 20], b"Hi There")),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
             daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );
        assert_eq!(
            hex::encode(Sha512::hmac(b"Jefe", b"what do ya want for nothing?")),
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
             9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        );
        assert_eq!(
            hex::encode(Sha512::hmac(&[0xaa; 20], &[0xdd; 50])),
            "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39\
             bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb"
        );
        assert_eq!(
            hex::encode(Sha512::hmac(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352\
             6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"
        );
    }

    #[test]
    fn sha512_hmac_different_keys() {
        let a = Sha512::hmac(b"key1", b"data");
        let b = Sha512::hmac(b"key2", b"data");
        assert_ne!(a, b);
    }

    /// SHA-384 (FIPS 180-4 §6.5) digests published by NIST: `"abc"` and the
    /// 896-bit message from the CSRC "Examples with Intermediate Values"
    /// (SHA384.pdf); the empty message from CAVP's SHA384ShortMsg
    /// (Len = 0). Each agrees with two implementations independent of
    /// `cryptoxide`.
    #[test]
    fn sha384_matches_nist_vectors() {
        assert_eq!(
            hex::encode(Sha384::hash(b"")),
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be0743\
             4c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        );
        assert_eq!(
            hex::encode(Sha384::hash(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163\
             1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        // The 896-bit two-block message.
        assert_eq!(
            hex::encode(Sha384::hash(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn\
                  hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            )),
            "09330c33f71147e83d192fc782cd1b4753111b173b3b05d2\
             2fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"
        );
        assert_eq!(Sha384::hash(b"abc").len(), 48);
    }

    #[test]
    fn sha384_hash_two_equals_concat() {
        // hash_two(a, b) should equal hash(a || b)
        let a = b"first part";
        let b = b"second part";
        let h1 = Sha384::hash_two(a, b);
        let mut concat = a.to_vec();
        concat.extend_from_slice(b);
        let h2 = Sha384::hash(&concat);
        assert_eq!(h1, h2);
    }

    /// RFC 4231 §4 HMAC-SHA-384, all seven cases; case 5 is compared on its
    /// 128-bit truncation, as the RFC publishes it. Cases 6 and 7, whose
    /// 131-byte keys are longer than the 128-byte block, are the only ones
    /// that reach the hash-the-key path. No handshake reaches it: every HMAC
    /// key there is the chaining key or HKDF's `temp_key`, both 48 bytes,
    /// under the block.
    #[test]
    fn sha384_hmac_rfc4231() {
        // Case 1.
        assert_eq!(
            hex::encode(Sha384::hmac(&[0x0b; 20], b"Hi There")),
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec6\
             82aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"
        );
        // Case 2.
        assert_eq!(
            hex::encode(Sha384::hmac(b"Jefe", b"what do ya want for nothing?")),
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47\
             e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"
        );
        // Case 3.
        assert_eq!(
            hex::encode(Sha384::hmac(&[0xaa; 20], &[0xdd; 50])),
            "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9feb\
             e83ef4e55966144b2a5ab39dc13814b94e3ab6e101a34f27"
        );
        // Case 4: key 0x01..=0x19.
        let key4: Vec<u8> = (0x01..=0x19).collect();
        assert_eq!(
            hex::encode(Sha384::hmac(&key4, &[0xcd; 50])),
            "3e8a69b7783c25851933ab6290af6ca77a9981480850009c\
             c5577c6e1f573b4e6801dd23c4a7d679ccf8a386c674cffb"
        );
        // Case 5, on the first 16 bytes.
        assert_eq!(
            hex::encode(&Sha384::hmac(&[0x0c; 20], b"Test With Truncation")[..16]),
            "3abf34c3503b2a23a46efc619baef897"
        );
        // Case 6.
        assert_eq!(
            hex::encode(Sha384::hmac(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f\
             3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952"
        );
        // Case 7.
        assert_eq!(
            hex::encode(Sha384::hmac(
                &[0xaa; 131],
                b"This is a test using a larger than block-size key and a \
                  larger than block-size data. The key needs to be hashed \
                  before being used by the HMAC algorithm."
            )),
            "6617178e941f020d351e2f254e8fd32c602420feb0b8fb9a\
             dccebb82461e99c5a678cc31e799176d3860e6110c46523e"
        );
    }

    #[test]
    fn sha384_hmac_different_keys() {
        let a = Sha384::hmac(b"key1", b"data");
        let b = Sha384::hmac(b"key2", b"data");
        assert_ne!(a, b);
    }
}
