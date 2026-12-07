// Rule 8: at most 65535 bytes. The `e` (1184) and the payload make 65536.
use hiss::noise::{ChaChaPoly, MlKem768, Sha256};

hiss::noise! {
    pub PqNN as "pqNN"<MlKem768, ChaChaPoly, Sha256> {
        -> e [64352]
        <- ekem
    }
}

fn main() {}
