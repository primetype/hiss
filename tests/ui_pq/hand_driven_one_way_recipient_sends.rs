// A one-way pattern's recipient must not send (Noise §7.4). The
// `#[doc(hidden)]` `into_send_only_kem` hands out the sender's half only for a
// one-way pattern's initiator: asked for a responder's, it refuses at compile
// time instead of returning a send cipher to the recipient. Twin:
// `hand_driven_one_way_sender` in tests/ui_pq_pass/kem_hand_driven_twins.rs,
// which asks for the initiator's half.
use hiss::noise::pattern::pq::PqN;
use hiss::noise::support::{into_send_only_kem, new_handshake_kem};
use hiss::noise::{ChaChaPoly, MlKem768, Noise, Responder, Sha256};
use hiss::provider::EphemeralOnly;
use rand::SeedableRng;

type OneWay = Noise<PqN, MlKem768, ChaChaPoly, Sha256>;

fn recipient() {
    let provider = EphemeralOnly::new(rand::rngs::StdRng::seed_from_u64(0));
    let inner = new_handshake_kem::<OneWay, _>(provider, b"");
    let _transport = into_send_only_kem::<OneWay, Responder, _>(inner);
}

fn main() {
    recipient();
}
