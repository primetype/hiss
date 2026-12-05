// Rule 2: a KEM pattern needs a KEM.
use hiss::noise::{ChaChaPoly, Sha256, X25519};

hiss::noise! {
    pub PqNN as "pqNN"<X25519, ChaChaPoly, Sha256> {
        -> e
        <- ekem
    }
}

fn main() {}
