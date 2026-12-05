//! Generates an ML-KEM-768 static key under `Policy::PreferEnclave` and prints
//! its custody, or the error. Nothing is stored.

use hiss::noise::MlKem768;
use hiss::provider::ProviderExt;
use hiss_apple::mlkem::{AppleMlKem768PrivateKey, Policy, SecureEnclaveKem};

fn main() {
    let mut provider = SecureEnclaveKem::with_policy(rand::rng(), Policy::PreferEnclave);
    let key: Result<AppleMlKem768PrivateKey, _> = provider.generate::<MlKem768>();
    match key {
        Ok(key) => println!("custody: {:?}", key.custody()),
        Err(e) => println!("error: {e} ({e:?})"),
    }
}
