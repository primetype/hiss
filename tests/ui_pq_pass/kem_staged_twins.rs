// Compiling twin of `tests/ui_pq/kem_staged_read_surface.rs`: pqIN reads
// message 1 in one call; pqIK's staged read hands the claimed static out as
// `Claimed` (by value from `read_message_1_intro`, by reference from the
// mid-state, read through `unverified()`), and the mid-state completes.
use hiss::curve::mlkem::MlKem768PublicKey;
use hiss::noise::{ChaChaPoly, Claimed, MlKem768, Sha256};
use hiss::provider::KemProvider;

hiss::noise! {
    pub PqIN as "pqIN"<MlKem768, ChaChaPoly, Sha256> {
        -> e, s
        <- ekem, skem
    }
}

hiss::noise! {
    pub PqIK as "pqIK"<MlKem768, ChaChaPoly, Sha256> {
        <- s
        ...
        -> skem, e, s
        <- ekem, skem
    }
}

fn clear_static<CP: KemProvider<MlKem768>>(hs: PqINResponderMsg1<CP>, m: &[u8; PqIN::MSG1_SIZE]) {
    let _ = hs.read_message_1(m);
}

fn staged<CP: KemProvider<MlKem768>>(hs: PqIKResponderMsg1<CP>, m: &[u8; PqIK::MSG1_SIZE]) {
    if let Ok((claimed, mid)) = hs.read_message_1_intro(m) {
        let _: Claimed<MlKem768PublicKey> = claimed;
        let _: Claimed<&MlKem768PublicKey> = mid.claimed_static();
        let _: &MlKem768PublicKey = mid.claimed_static().unverified();
        let _: Result<PqIKResponderMsg2<CP>, _> = mid.complete();
    }
}

fn main() {
    type P = hiss::provider::EphemeralOnly<rand::rngs::StdRng>;
    let _ = (clear_static::<P>, staged::<P>);
}
