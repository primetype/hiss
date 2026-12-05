// Noise §7.3 rule 4: after `se` (its static with the responder's
// ephemeral) the initiator encrypts msg 3's payload without `ee`. Twin:
// `KKee` in tests/ui_dh_pass/dh_twins.rs.
hiss::noise! {
    pub KKnoee<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Blake2s> {
        -> s
        <- s
        ...
        -> e
        <- e, se
        -> es
    }
}

fn main() {}
