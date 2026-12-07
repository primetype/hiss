// A one-way pattern's recipient must not send (Noise §7.4). The
// `#[doc(hidden)]` `into_send_only` hands out the sender's half only for a
// one-way pattern's initiator: asked for a responder's, it refuses at compile
// time instead of returning a send cipher to the recipient. Twin:
// `hand_driven_one_way_sender` in tests/ui_dh_pass/dh_api_twins.rs, which
// asks for the initiator's half.
use hiss::noise::pattern::N;
use hiss::noise::support::{into_send_only, new_handshake};
use hiss::noise::{ChaChaPoly, Noise, Responder, Sha256, X25519};
use hiss::provider::EphemeralOnly;
use hiss::rand_core::{TryCryptoRng, TryRng};

type OneWay = Noise<N, X25519, ChaChaPoly, Sha256>;

fn recipient() {
    let provider = EphemeralOnly::new(Rng);
    let inner = new_handshake::<OneWay, _>(provider, b"");
    let _transport = into_send_only::<OneWay, Responder, _>(inner);
}

fn main() {
    recipient();
}

// A local RNG, so the types rustc prints in this snapshot name nothing from
// `rand`, whose re-export paths (`rand::prelude::StdRng`) are not hiss's to
// keep stable. Never drawn from: the case does not compile.
struct Rng;

impl TryRng for Rng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!()
    }
    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
        unreachable!()
    }
}
impl TryCryptoRng for Rng {}
