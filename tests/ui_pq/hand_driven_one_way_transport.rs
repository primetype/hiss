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
use hiss::rand_core::{TryCryptoRng, TryRng};

type OneWay = Noise<PqN, MlKem768, ChaChaPoly, Sha256>;

fn recipient() {
    let provider = EphemeralOnly::new(Rng);
    let inner = new_handshake_kem::<OneWay, _>(provider, b"");
    let _transport = into_transport_kem::<OneWay, Responder, _>(inner);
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
