// The `#[doc(hidden)]` `into_recv_only_kem` serves a one-way pattern only: for
// an interactive pattern's responder, which must keep its sending cipher, it
// refuses at compile time. Twin: `hand_driven_one_way` in
// tests/ui_pq_pass/kem_hand_driven_twins.rs, the same call on the one-way pqN.
use hiss::noise::pattern::pq::PqXX;
use hiss::noise::support::{into_recv_only_kem, new_handshake_kem};
use hiss::noise::{ChaChaPoly, MlKem768, Noise, Responder, Sha256};
use hiss::provider::EphemeralOnly;
use hiss::rand_core::{TryCryptoRng, TryRng};

type Interactive = Noise<PqXX, MlKem768, ChaChaPoly, Sha256>;

fn responder() {
    let provider = EphemeralOnly::new(Rng);
    let inner = new_handshake_kem::<Interactive, _>(provider, b"");
    let _transport = into_recv_only_kem::<Interactive, Responder, _>(inner);
}

fn main() {
    responder();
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
