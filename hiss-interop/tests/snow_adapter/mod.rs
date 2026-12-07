//! SHA-384 for snow, which does not ship it: RustCrypto `sha2::Sha384`
//! behind snow's public `Hash` trait, a resolver that hands it out, and a
//! builder that routes a `…_SHA384` protocol name through both.
//!
//! snow's name parser refuses `SHA384` (`HashChoice::from_str` returns
//! `UnsupportedHashType`), but `NoiseParams`'s fields are public, and snow
//! reads `params.name` only to initialize its symmetric state (and in its
//! `Debug` output) and `params.hash` only to resolve the hash
//! (snow 0.10.3: `handshakestate.rs:89`, `builder.rs:72,220`). So
//! [`builder`] parses the same name over `SHA512`, puts the `SHA384` name
//! back, and resolves the hash with [`Sha384Resolver`], which returns
//! [`SnowSha384`] whatever it is asked for. snow's own
//! `InitializeSymmetric`, HMAC, HKDF and cipher-key truncation then run
//! over SHA-384. The choices the adapter makes are the name `SHA384`,
//! HASHLEN 48 and BLOCKLEN 128; they are hiss's, and nothing else of hiss
//! is in here.
//!
//! This is public snow surface that snow does not support: a release that
//! made `NoiseParams` non-exhaustive, or read `params.hash` anywhere else,
//! would break it, and the Interop workflow would go red.
//!
//! Shared by `snow_sha384.rs` (live, hiss against snow) and
//! `generate_p256_vectors.rs` (the `#[ignore]` generator of hiss's frozen
//! P-256 / SHA-384 corpus).

#![allow(dead_code)] // each including test binary uses a different subset

use snow::params::{CipherChoice, DHChoice, HashChoice, NoiseParams};
use snow::resolvers::{CryptoResolver, DefaultResolver};
use snow::types::{Cipher, Dh, Hash, Random};

/// RustCrypto `sha2::Sha384` behind snow's `Hash` trait.
#[derive(Default)]
pub struct SnowSha384(sha2::Sha384);

impl Hash for SnowSha384 {
    fn name(&self) -> &'static str {
        "SHA384"
    }

    fn block_len(&self) -> usize {
        128
    }

    fn hash_len(&self) -> usize {
        48
    }

    fn reset(&mut self) {
        self.0 = sha2::Sha384::default();
    }

    fn input(&mut self, data: &[u8]) {
        sha2::Digest::update(&mut self.0, data);
    }

    /// snow hands `result` buffers of `MAXHASHLEN` (64) bytes; this writes
    /// the first 48 and nothing else. Filling the buffer, or asserting its
    /// length is 48, would change or break snow's HKDF.
    fn result(&mut self, out: &mut [u8]) {
        let digest = sha2::Digest::finalize_reset(&mut self.0);
        out[..48].copy_from_slice(&digest);
    }
}

/// snow's default resolver for everything but the hash, which is always
/// [`SnowSha384`].
pub struct Sha384Resolver(pub DefaultResolver);

impl CryptoResolver for Sha384Resolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        self.0.resolve_rng()
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        self.0.resolve_dh(choice)
    }

    fn resolve_hash(&self, _: &HashChoice) -> Option<Box<dyn Hash>> {
        Some(Box::new(SnowSha384::default()))
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        self.0.resolve_cipher(choice)
    }
}

/// A snow builder for `proto`. A name ending `_SHA384` gets hand-built
/// `NoiseParams` (parsed over `SHA512`, then renamed) and [`Sha384Resolver`];
/// every other name goes through `snow::Builder::new(proto.parse())`
/// unchanged, so the corpora snow writes over its own hashes do not move.
pub fn builder(proto: &str) -> snow::Builder<'static> {
    match proto.strip_suffix("_SHA384") {
        None => snow::Builder::new(proto.parse().expect("a protocol name snow parses")),
        Some(stem) => {
            let mut params: NoiseParams = format!("{stem}_SHA512")
                .parse()
                .expect("the same name over SHA512 parses");
            params.name = proto.to_string();
            snow::Builder::with_resolver(params, Box::new(Sha384Resolver(DefaultResolver)))
        }
    }
}
