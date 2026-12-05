// `noise_message_size!` sizes a token only over a curve of its family.
//
// This is the KEM-token-over-a-DH-curve half. The other half (a DH token
// over a KEM) is a `compile_fail` doctest in
// `src/curve/mlkem/not_a_dh_curve.rs`: rustc's diagnostic for it lists the
// types that implement `DhCurve`, and spells one of them differently from
// one platform to the next, so it cannot be a snapshot.
use hiss::noise::{ChaChaPoly, X25519};

const KEM_OVER_DH: usize = hiss::noise_message_size!(
    curve: X25519,
    cipher: ChaChaPoly,
    has_psk: false,
    keyed: false,
    tokens: [Ekem],
);

fn main() {
    let _ = KEM_OVER_DH;
}
