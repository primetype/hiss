// An ML-DSA marker is not a suite type: it is neither a DH curve nor a KEM.
// Pinned over a KEM pattern: rustc's diagnostic lists the implementors of the
// family's trait, and `KemCurve`'s list reads the same on every platform,
// where `DhCurve`'s does not. The compiling twin, the same pattern over
// `MlKem768`, is in `tests/ui_mldsa_pass/ok.rs`.
use hiss::curve::mldsa::{MlDsa87, NoContext};
use hiss::noise::{ChaChaPoly, Sha256};

hiss::noise! {
    /// Not a handshake.
    pub Bad as "pqNN"<MlDsa87<NoContext>, ChaChaPoly, Sha256> { -> e <- ekem }
}

fn main() {}
