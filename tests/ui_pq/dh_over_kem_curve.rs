// Rule 2: a DH pattern needs a DH curve.
use hiss::noise::{ChaChaPoly, MlKem768, Sha256};

hiss::noise! {
    pub NN<MlKem768, ChaChaPoly, Sha256> {
        -> e
        <- e, ee
    }
}

fn main() {}
