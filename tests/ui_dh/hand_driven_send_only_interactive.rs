// The `#[doc(hidden)]` `into_send_only` serves a one-way pattern only: for an
// interactive pattern's initiator, which must keep its receiving cipher, it
// refuses at compile time. Twin: `hand_driven_one_way_sender` in
// tests/ui_dh_pass/dh_api_twins.rs, the same call on the one-way N.
use hiss::noise::pattern::XX;
use hiss::noise::support::{into_send_only, new_handshake};
use hiss::noise::{ChaChaPoly, Initiator, Noise, Sha256, X25519};
use hiss::provider::EphemeralOnly;
use hiss::rand_core::{TryCryptoRng, TryRng};

type Interactive = Noise<XX, X25519, ChaChaPoly, Sha256>;

fn initiator() {
    let provider = EphemeralOnly::new(Rng);
    let inner = new_handshake::<Interactive, _>(provider, b"");
    let _transport = into_send_only::<Interactive, Initiator, _>(inner);
}

fn main() {
    initiator();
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
