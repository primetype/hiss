// The `#[doc(hidden)]` `into_recv_only` serves a one-way pattern only: for an
// interactive pattern's responder, which must keep its sending cipher, it
// refuses at compile time. Twin: `hand_driven_one_way` in
// tests/ui_dh_pass/dh_api_twins.rs, the same call on the one-way N.
use hiss::noise::pattern::XX;
use hiss::noise::support::{into_recv_only, new_handshake};
use hiss::noise::{ChaChaPoly, Noise, Responder, Sha256, X25519};
use hiss::provider::EphemeralOnly;
use rand::SeedableRng;

type Interactive = Noise<XX, X25519, ChaChaPoly, Sha256>;

fn responder() {
    let provider = EphemeralOnly::new(rand::rngs::StdRng::seed_from_u64(0));
    let inner = new_handshake::<Interactive, _>(provider, b"");
    let _transport = into_recv_only::<Interactive, Responder, _>(inner);
}

fn main() {
    responder();
}
