// A one-way pattern's recipient must not send (Noise §7.4), and it has no
// peer static to confirm: `into_pending_kem` refuses a one-way pattern at
// compile time, as `into_transport_kem` does, rather than hand its
// recipient a `PendingTransport` that can send. Twin: `hand_driven_one_way`
// in tests/ui_pq_pass/kem_hand_driven_twins.rs, which completes through
// `into_recv_only_kem`.
use hiss::noise::pattern::pq::PqN;
use hiss::noise::support::{into_pending_kem, new_handshake_kem};
use hiss::noise::{ChaChaPoly, MlKem768, Noise, Responder, Sha256};
use hiss::provider::EphemeralOnly;
use rand::SeedableRng;

type OneWay = Noise<PqN, MlKem768, ChaChaPoly, Sha256>;

fn recipient() {
    let provider = EphemeralOnly::new(rand::rngs::StdRng::seed_from_u64(0));
    let inner = new_handshake_kem::<OneWay, _>(provider, b"");
    let _transport = into_pending_kem::<OneWay, Responder, _>(inner);
}

fn main() {
    recipient();
}
