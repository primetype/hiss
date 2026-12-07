// The `#[doc(hidden)]` `into_recv_only_kem` serves a one-way pattern only: for
// an interactive pattern's responder, which must keep its sending cipher, it
// refuses at compile time. Twin: `hand_driven_one_way` in
// tests/ui_pq_pass/kem_hand_driven_twins.rs, the same call on the one-way pqN.
use hiss::noise::pattern::pq::PqXX;
use hiss::noise::support::{into_recv_only_kem, new_handshake_kem};
use hiss::noise::{ChaChaPoly, MlKem768, Noise, Responder, Sha256};
use hiss::provider::EphemeralOnly;
use rand::SeedableRng;

type Interactive = Noise<PqXX, MlKem768, ChaChaPoly, Sha256>;

fn responder() {
    let provider = EphemeralOnly::new(rand::rngs::StdRng::seed_from_u64(0));
    let inner = new_handshake_kem::<Interactive, _>(provider, b"");
    let _transport = into_recv_only_kem::<Interactive, Responder, _>(inner);
}

fn main() {
    responder();
}
