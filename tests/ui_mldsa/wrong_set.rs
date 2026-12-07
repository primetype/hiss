// A key of one parameter set cannot be passed to the other's provider impl.
use hiss::curve::mldsa::{MlDsa65PrivateKey, MlDsa87};
use hiss::provider::{MlDsaSigner, SigningProvider};

hiss::mldsa_context! {
    struct Release = b"example.org/release/v1";
}

fn main() {
    let key = MlDsa65PrivateKey::from_seed(&[1; 32]).unwrap();
    let signer = MlDsaSigner::new(rand::rng());
    let _ = SigningProvider::<MlDsa87<Release>>::sign(&signer, &key, b"m");
}
