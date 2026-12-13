//! ML-DSA keys in software custody, through the public API: `SoftwareOnly`
//! signers and `from_software` only, so no test here reaches the shim.

use hiss::curve::mldsa::{
    MlDsa65, MlDsa65PrivateKey, MlDsa65Signature, MlDsa87, MlDsa87PrivateKey, MlDsa87Signature,
    NoContext,
};
use hiss::provider::{CryptoKeyProvider, ProviderExt, SigningProvider};
use hiss_apple::mldsa::{
    AppleMlDsa65PrivateKey, AppleMlDsa87PrivateKey, Custody, Error, Policy, SecureEnclaveSigner,
    SoftwareReason, StoredKey,
};

hiss::mldsa_context! {
    /// 18 bytes.
    pub struct Release = b"example.org/rel/18";
}
hiss::mldsa_context! {
    /// 18 bytes, another domain.
    pub struct Other = b"example.org/oth/18";
}

fn software_signer() -> SecureEnclaveSigner<rand::rngs::ThreadRng> {
    SecureEnclaveSigner::with_policy(rand::rng(), Policy::SoftwareOnly)
}

macro_rules! software_suite {
    ($m:ident, $key:ident, $marker:ident, $sig:ident, $private:ident, $check:ident) => {
        mod $m {
            use super::*;

            #[test]
            fn sign_and_verify() {
                let mut signer = software_signer();
                let key: $key = signer.generate::<$marker<Release>>().unwrap();
                assert_eq!(key.custody(), Custody::Software(SoftwareReason::Requested));
                let sig = SigningProvider::<$marker<Release>>::sign(&signer, &key, b"m").unwrap();
                assert!(key.public_key().verify(&sig, b"m"));
                assert!(!key.public_key().verify(&sig, b"n"));
                let relabelled = $sig::<Other>::from_bytes(&sig.as_bytes()[..]).unwrap();
                assert!(!key.public_key().verify(&relabelled, b"m"));

                let sig = SigningProvider::<$marker<NoContext>>::sign(&signer, &key, b"m").unwrap();
                assert!(key.public_key().verify(&sig, b"m"));
                signer.$check(&key).unwrap();
            }

            #[test]
            fn stored_record_round_trip() {
                let key: $key = software_signer().generate::<$marker<Release>>().unwrap();
                let record = key.to_stored().unwrap();
                let pinned = (record.fingerprint(), key.public_key().clone());
                // The fingerprint before `from_stored`.
                let bytes = record.as_bytes().to_vec();
                assert_eq!(StoredKey::from_bytes(bytes.clone()).fingerprint(), pinned.0);
                // A software record never reaches the shim, under either policy.
                for policy in [Policy::SoftwareOnly, Policy::PreferEnclave] {
                    let loaded = $key::from_stored(&bytes, policy).unwrap();
                    assert_eq!(loaded.public_key(), &pinned.1);
                    assert_eq!(loaded.custody(), key.custody());
                    assert_eq!(loaded.to_stored().unwrap().as_bytes(), &bytes[..]);
                }
                assert_eq!(
                    $key::from_stored(&bytes, Policy::RequireEnclave).unwrap_err(),
                    Error::Policy
                );
            }

            #[test]
            fn imported_key() {
                let seed = [9u8; 32];
                let software = $private::from_seed(&seed).unwrap();
                let public = software.public_key().clone();
                let key = $key::from_software(software);
                assert_eq!(key.custody(), Custody::Software(SoftwareReason::Imported));
                assert_eq!(key.public_key(), &public);
                let signer = software_signer();
                assert_eq!(
                    CryptoKeyProvider::<$marker<Release>>::public_key(&signer, &key).unwrap(),
                    public
                );
                signer.$check(&key).unwrap();
            }
        }
    };
}

software_suite!(
    mldsa87,
    AppleMlDsa87PrivateKey,
    MlDsa87,
    MlDsa87Signature,
    MlDsa87PrivateKey,
    check_mldsa87
);
software_suite!(
    mldsa65,
    AppleMlDsa65PrivateKey,
    MlDsa65,
    MlDsa65Signature,
    MlDsa65PrivateKey,
    check_mldsa65
);

/// The module-docs example's flow, run here under `SoftwareOnly` in place of
/// the `no_run` doctest.
#[test]
fn module_docs_flow_in_software() {
    type Scheme = MlDsa87<Release>;
    const POLICY: Policy = Policy::SoftwareOnly;

    // Enrolment.
    let mut signer = SecureEnclaveSigner::with_policy(rand::rng(), POLICY);
    let key: AppleMlDsa87PrivateKey = signer.generate::<Scheme>().unwrap();
    let record = key.to_stored().unwrap();
    let (pinned_public, pinned_fingerprint) = (key.public_key().clone(), record.fingerprint());

    // Start-up: the fingerprint before from_stored, then the public key.
    let bytes: Vec<u8> = record.as_bytes().to_vec();
    assert_eq!(
        StoredKey::from_bytes(bytes.clone()).fingerprint(),
        pinned_fingerprint
    );
    let key = AppleMlDsa87PrivateKey::from_stored(&bytes, POLICY).unwrap();
    assert_eq!(key.public_key(), &pinned_public);
    signer.check_mldsa87(&key).unwrap();

    let signature = SigningProvider::<Scheme>::sign(&signer, &key, b"manifest bytes").unwrap();
    assert!(pinned_public.verify(&signature, b"manifest bytes"));
}

/// ML-DSA-65 is a choice beside ML-KEM-768; the same flow runs for it.
#[test]
fn mldsa65_imported_from_seed_signs() {
    let key =
        AppleMlDsa65PrivateKey::from_software(MlDsa65PrivateKey::from_seed(&[1u8; 32]).unwrap());
    let signer = software_signer();
    let sig = SigningProvider::<MlDsa65<Release>>::sign(&signer, &key, b"m").unwrap();
    assert!(key.public_key().verify(&sig, b"m"));
    let _: MlDsa65Signature<Release> = sig;
}
