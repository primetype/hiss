// Noise §7.3 rule 4: after `es` (its static with the initiator's
// ephemeral) the responder encrypts msg 2's payload without `ee`. A
// replayed msg 1 makes it reuse key and nonce. Twin: `KK` in
// tests/ui_dh_pass/dh_twins.rs.
hiss::noise! {
    pub KKnoe<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Blake2s> {
        -> s
        <- s
        ...
        -> e, es
        <- ss
    }
}

fn main() {}
