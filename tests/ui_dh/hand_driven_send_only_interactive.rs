// The `#[doc(hidden)]` `into_send_only` serves a one-way pattern only: for an
// interactive pattern's initiator, which must keep its receiving cipher, it
// refuses at compile time. Twin: `hand_driven_one_way_sender` in
// tests/ui_dh_pass/dh_api_twins.rs, the same call on the one-way N.
use hiss::noise::pattern::XX;
use hiss::noise::support::{into_send_only, new_handshake};
use hiss::noise::{ChaChaPoly, Initiator, Noise, Sha256, X25519};
use hiss::provider::EphemeralOnly;
use rand::SeedableRng;

type Interactive = Noise<XX, X25519, ChaChaPoly, Sha256>;

fn initiator() {
    let provider = EphemeralOnly::new(rand::rngs::StdRng::seed_from_u64(0));
    let inner = new_handshake::<Interactive, _>(provider, b"");
    let _transport = into_send_only::<Interactive, Initiator, _>(inner);
}

fn main() {
    initiator();
}
