// A one-way pattern's recipient must not send (Noise §7.4). A handshake
// driven by hand through the `#[doc(hidden)]` support functions cannot mint
// a full `Transport` — which would carry a send cipher — for a one-way
// pattern either: `into_transport` refuses at compile time. Twin:
// `hand_driven_one_way` in tests/ui_dh_pass/dh_api_twins.rs, which
// completes through `into_recv_only`.
use hiss::noise::pattern::N;
use hiss::noise::support::{into_transport, new_handshake};
use hiss::noise::{ChaChaPoly, Noise, Responder, Sha256, X25519};
use hiss::provider::EphemeralOnly;
use rand::SeedableRng;

type OneWay = Noise<N, X25519, ChaChaPoly, Sha256>;

fn recipient() {
    let provider = EphemeralOnly::new(rand::rngs::StdRng::seed_from_u64(0));
    let inner = new_handshake::<OneWay, _>(provider, b"");
    let _transport = into_transport::<OneWay, Responder, _>(inner);
}

fn main() {
    recipient();
}
