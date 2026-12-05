// `into_recv_only` hands out the recipient's half only for a one-way
// pattern's responder; asked for an initiator's, it refuses at compile time,
// so the two one-way splitters each serve exactly one side of Noise §7.4.
// Twin: `hand_driven_one_way` in tests/ui_dh_pass/dh_api_twins.rs, which
// asks for the responder's half.
use hiss::noise::pattern::N;
use hiss::noise::support::{into_recv_only, new_handshake};
use hiss::noise::{ChaChaPoly, Initiator, Noise, Sha256, X25519};
use hiss::provider::EphemeralOnly;
use rand::SeedableRng;

type OneWay = Noise<N, X25519, ChaChaPoly, Sha256>;

fn sender() {
    let provider = EphemeralOnly::new(rand::rngs::StdRng::seed_from_u64(0));
    let inner = new_handshake::<OneWay, _>(provider, b"");
    let _transport = into_recv_only::<OneWay, Initiator, _>(inner);
}

fn main() {
    sender();
}
