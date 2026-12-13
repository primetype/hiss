//! `PreferEnclave` generation on a device where the ML-DSA shim reports no
//! usable Secure Enclave: the key falls back to software custody, with that
//! reason.
//!
//! One `enclave_status()` query decides. Only when it answers
//! `Unavailable(NoSecureEnclave | OsTooOld | UnsupportedTarget)` does the test
//! generate a key per set; on `Available` or `Unavailable(EnclaveUnreachable)`
//! it prints `SKIPPED` and makes no further call.

use hiss::curve::mldsa::{MlDsa65, MlDsa87};
use hiss::provider::ProviderExt;
use hiss_apple::mldsa::{
    AppleMlDsa65PrivateKey, AppleMlDsa87PrivateKey, Custody, EnclaveStatus, Policy,
    SecureEnclaveSigner, SoftwareReason, Unavailable, enclave_status,
};

hiss::mldsa_context! {
    /// 18 bytes.
    pub struct Release = b"example.org/rel/18";
}

#[test]
fn prefer_enclave_falls_back_where_generation_finds_no_enclave() {
    let reason = match enclave_status() {
        EnclaveStatus::Unavailable(
            u @ (Unavailable::NoSecureEnclave
            | Unavailable::OsTooOld
            | Unavailable::UnsupportedTarget),
        ) => u,
        other => {
            println!("SKIPPED (enclave_status: {other:?})");
            return;
        }
    };
    let want = Custody::Software(SoftwareReason::Fallback(reason));
    let mut signer = SecureEnclaveSigner::with_policy(rand::rng(), Policy::PreferEnclave);
    let key: AppleMlDsa87PrivateKey = signer.generate::<MlDsa87<Release>>().unwrap();
    assert_eq!(key.custody(), want);
    let key: AppleMlDsa65PrivateKey = signer.generate::<MlDsa65<Release>>().unwrap();
    assert_eq!(key.custody(), want);
}
