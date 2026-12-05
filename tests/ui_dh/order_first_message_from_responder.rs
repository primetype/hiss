// Noise §7.1: the first handshake message is the initiator's. A one-way
// pattern written from the responder (`<-`) is rejected at its first token,
// not left to fail later inside the one-way completions, which give the
// send-only half to the initiator (Noise §7.4). Twin: `RevCanonical` in
// tests/ui_dh_pass/dh_twins.rs, the same handshake in canonical form.
hiss::noise! {
    pub Rev<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Sha256> {
        -> s
        ...
        <- e, se
    }
}

fn main() {}
