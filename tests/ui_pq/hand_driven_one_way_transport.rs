// A one-way pattern's recipient must not send (Noise §7.4). A KEM handshake
// driven by hand through the `#[doc(hidden)]` support functions cannot mint
// a full `Transport` — which would carry a send cipher — for a one-way
// pattern either: `into_transport_kem` refuses at compile time. Twin:
// `hand_driven_one_way` in tests/ui_pq_pass/kem_hand_driven_twins.rs, which
// completes through `into_recv_only_kem`.
use hiss::noise::pattern::pq::PqN;
use hiss::noise::support::{into_transport_kem, new_handshake_kem};
use hiss::noise::{ChaChaPoly, MlKem768, Noise, Responder, Sha256};
use hiss::provider::EphemeralOnly;
use rand::SeedableRng;

type OneWay = Noise<PqN, MlKem768, ChaChaPoly, Sha256>;

fn recipient() {
    let provider = EphemeralOnly::new(rand::rngs::StdRng::seed_from_u64(0));
    let inner = new_handshake_kem::<OneWay, _>(provider, b"");
    let _transport = into_transport_kem::<OneWay, Responder, _>(inner);
}

fn main() {
    recipient();
}
