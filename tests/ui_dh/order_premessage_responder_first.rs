// Noise §7.1: the initiator's pre-message is listed first, and hashed
// first; `noise!` hashes pre-message keys in the order written — so the
// responder's pre-message may not be written above the initiator's. Twin:
// `KK` in tests/ui_dh_pass/dh_twins.rs, the same pattern with `-> s` first.
hiss::noise! {
    pub KK<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Blake2s> {
        <- s
        -> s
        ...
        -> e, es, ss
        <- e, ee, se
    }
}

fn main() {}
