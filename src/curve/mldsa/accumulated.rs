//! The C2SP/CCTV "accumulated" ML-DSA test, through `hiss`'s public path.
//!
//! Seeds are read from one SHAKE128 stream of the empty input; for each
//! seed, the public key and the deterministic signature of the empty message
//! under the empty context are written to a second SHAKE128, whose first 32
//! bytes are published per parameter set and iteration count
//! (<https://github.com/C2SP/CCTV>, `ML-DSA/accumulated/README.md`; see
//! `tests/vectors/mldsa/PROVENANCE.md`). The keys go through the public
//! `from_seed` and `public_key`, the signatures through
//! [`MlDsaSigner`](crate::provider::MlDsaSigner) over a generator that
//! returns zeros (FIPS 204's deterministic variant) under `NoContext`, and
//! each signature through the public `verify`.
//!
//! It reads no file, so it runs in the published crate as well. The 100
//! iterations run under `cargo test`; the 10,000 iterations are ignored, and
//! run by hand: `cargo test --release --lib -- --ignored accumulated`.

use super::*;
use crate::provider::{MlDsaSigner, SigningProvider};
use cryptoxide::hashing::shake::Shake128;

/// Returns zeros for every request: the signer then makes FIPS 204's
/// deterministic signature.
struct Zeros;

impl rand_core::TryRng for Zeros {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!("ML-DSA draws whole byte blocks")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!("ML-DSA draws whole byte blocks")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        dst.fill(0);
        Ok(())
    }
}
impl rand_core::TryCryptoRng for Zeros {}

/// `(ML-DSA-87, ML-DSA-65)`, hex, after `n` iterations.
fn accumulated(n: usize) -> (String, String) {
    let mut seeds = Shake128::new().finalize_xof();
    let mut acc87 = Shake128::new();
    let mut acc65 = Shake128::new();
    let signer = MlDsaSigner::new(Zeros);
    for _ in 0..n {
        let mut seed = [0u8; 32];
        seeds.fill(&mut seed);

        let key = MlDsa87PrivateKey::from_seed(&seed).unwrap();
        let signature = SigningProvider::<MlDsa87<NoContext>>::sign(&signer, &key, b"").unwrap();
        assert!(key.public_key().verify(&signature, b""));
        acc87.update_mut(key.public_key().as_ref());
        acc87.update_mut(signature.as_ref());

        let key = MlDsa65PrivateKey::from_seed(&seed).unwrap();
        let signature = SigningProvider::<MlDsa65<NoContext>>::sign(&signer, &key, b"").unwrap();
        assert!(key.public_key().verify(&signature, b""));
        acc65.update_mut(key.public_key().as_ref());
        acc65.update_mut(signature.as_ref());
    }
    (
        hex::encode(acc87.finalize::<32>()),
        hex::encode(acc65.finalize::<32>()),
    )
}

#[test]
fn accumulated_100() {
    assert_eq!(
        accumulated(100),
        (
            "8c3ad714777622b8f21ce31bb35f71394f23bc0fcf3c78ace5d608990f3b061b".to_string(),
            "8358a1843220194417cadbc2651295cd8fc65125b5a5c1a239a16dc8b57ca199".to_string(),
        )
    );
}

#[test]
#[ignore = "10,000 iterations: run by hand (see the module docs)"]
fn accumulated_10000() {
    assert_eq!(
        accumulated(10_000),
        (
            "80a8cf39317f7d0be0e24972c51ac152bd2a3e09bc0c32ce29dd82c4e7385e60".to_string(),
            "5ff5e196f0b830c3b10a9eb5358e7c98a3a20136cb677f3ae3b90175c3ace329".to_string(),
        )
    );
}
