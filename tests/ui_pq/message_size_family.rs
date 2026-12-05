// `noise_message_size!` sizes a token only over a curve of its family.
use hiss::noise::{ChaChaPoly, MlKem768, X25519};

const DH_OVER_KEM: usize = hiss::noise_message_size!(
    curve: MlKem768,
    cipher: ChaChaPoly,
    has_psk: false,
    keyed: false,
    tokens: [E, Ee],
);

const KEM_OVER_DH: usize = hiss::noise_message_size!(
    curve: X25519,
    cipher: ChaChaPoly,
    has_psk: false,
    keyed: false,
    tokens: [Ekem],
);

fn main() {
    let _ = (DH_OVER_KEM, KEM_OVER_DH);
}
