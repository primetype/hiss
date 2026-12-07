// `into_recv_only_kem` hands out the recipient's half only for a one-way
// pattern's responder; asked for an initiator's, it refuses at compile time,
// so the two one-way KEM splitters each serve exactly one side of Noise §7.4.
// Twin: `hand_driven_one_way` in tests/ui_pq_pass/kem_hand_driven_twins.rs,
// which asks for the responder's half.
use hiss::noise::pattern::pq::PqN;
use hiss::noise::support::{into_recv_only_kem, new_handshake_kem};
use hiss::noise::{ChaChaPoly, MlKem768, Noise, Initiator, Sha256};
use hiss::provider::EphemeralOnly;
use hiss::rand_core::{TryCryptoRng, TryRng};

type OneWay = Noise<PqN, MlKem768, ChaChaPoly, Sha256>;

fn sender() {
    let provider = EphemeralOnly::new(Rng);
    let inner = new_handshake_kem::<OneWay, _>(provider, b"");
    let _transport = into_recv_only_kem::<OneWay, Initiator, _>(inner);
}

fn main() {
    sender();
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
