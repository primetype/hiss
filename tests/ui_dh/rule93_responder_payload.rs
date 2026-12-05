// Noise §9.3: after the `psk` the responder encrypts msg 2's payload
// without ever sending `e`. A replayed msg 1 makes it reuse key and nonce.
// Twin: `NNpsk2` in tests/ui_dh_pass/dh_twins.rs.
hiss::noise! {
    pub Psk93<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Blake2s> {
        -> e
        <- psk [64]
    }
}

fn main() {}
