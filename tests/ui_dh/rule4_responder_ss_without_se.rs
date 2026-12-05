// Noise §7.3 rule 4: after `ss` the responder encrypts without `se` (its
// own ephemeral with the initiator's static). Twin: `KKss` in
// tests/ui_dh_pass/dh_twins.rs.
hiss::noise! {
    pub KKnose<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Blake2s> {
        -> s
        <- s
        ...
        -> e, es
        <- e, ee, ss [8]
    }
}

fn main() {}
