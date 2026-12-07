// The compiling twin of every case in `tests/ui_mldsa/`, each named below.
use hiss::curve::mldsa::{
    MlDsa65, MlDsa65PrivateKey, MlDsa87, MlDsa87PrivateKey, MlDsa87Signature, NoContext,
};
use hiss::curve::mlkem::MlKem768;
use hiss::noise::{ChaChaPoly, Sha256};
use hiss::provider::{MlDsaSigner, SigningProvider};

// Twin of `empty_macro.rs` and `long_macro.rs`: a non-empty context of at most
// 255 bytes, declared with the macro.
hiss::mldsa_context! {
    struct Release = b"example.org/release/v1";
}
hiss::mldsa_context! {
    struct Longest = &[0x41; 255];
}

// Twin of `noise_suite.rs`: the same pattern over a KEM.
hiss::noise! {
    /// A handshake.
    pub Good as "pqNN"<MlKem768, ChaChaPoly, Sha256> { -> e <- ekem }
}

fn main() {
    let key = MlDsa87PrivateKey::from_seed(&[1; 32]).unwrap();
    let signer = MlDsaSigner::new(rand::rng());

    // Twin of `bare_name.rs`: the signature type with its domain named.
    let _wire: Option<MlDsa87Signature<Release>> = None;

    let s = SigningProvider::<MlDsa87<Release>>::sign(&signer, &key, b"m").unwrap();
    assert!(key.public_key().verify(&s, b"m"));
    let l = SigningProvider::<MlDsa87<Longest>>::sign(&signer, &key, b"m").unwrap();
    assert!(key.public_key().verify(&l, b"m"));

    // The empty context, when named; relabelled to another domain, its
    // signature does not verify.
    let e = SigningProvider::<MlDsa87<NoContext>>::sign(&signer, &key, b"m").unwrap();
    assert!(key.public_key().verify(&e, b"m"));
    let relabelled = MlDsa87Signature::<Release>::from_bytes(e.to_bytes()).unwrap();
    assert!(!key.public_key().verify(&relabelled, b"m"));

    // Twin of `wrong_set.rs`: an ML-DSA-65 key given to the ML-DSA-65 impl.
    let key65 = MlDsa65PrivateKey::from_seed(&[1; 32]).unwrap();
    let s65 = SigningProvider::<MlDsa65<Release>>::sign(&signer, &key65, b"m").unwrap();
    assert!(key65.public_key().verify(&s65, b"m"));
}
