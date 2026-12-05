// Noise §9.3 at Split: the responder never sends `e`, and the `psk` comes
// in the last message, so its first encryption after the psk is a
// transport message. Reported at the pattern name. Twin: `ResponderE` in
// tests/ui_dh_pass/dh_twins.rs.
hiss::noise! {
    pub NoResponderE {
        -> e
        <- s
        -> psk
    }
}

fn main() {}
