// The staged msg-1 read exists only where an `skem` precedes the `s` that
// ends message 1 (pqIK, pqIKpsk1), not where that `s` travels in the clear
// (pqIN); and its mid-state cannot be cloned. That the mid-state's claimed
// static is a `Claimed`, not the key, is pinned by the twin's annotations.
use hiss::noise::{ChaChaPoly, MlKem768, Sha256};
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
    let _ = hs.read_message_1_intro(m);
}

fn mid<CP: KemProvider<MlKem768>>(mid: PqIKResponderMsg1Intro<CP>) {
    let _ = mid.clone();
}

fn main() {}
