// Rule 8: a handshake message is at most 65535 bytes.
use hiss::noise::{ChaChaPoly, MlKem768, Sha256};

hiss::noise! {
    pub PqNN as "pqNN"<MlKem768, ChaChaPoly, Sha256> {
        -> e [64400]
        <- ekem
    }
}

fn main() {}
