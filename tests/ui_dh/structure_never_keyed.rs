// No DH token and no `psk`: the cipher is never keyed, and the transport
// keys would derive from the public protocol name alone. Reported at the
// pattern name, as no token is at fault. Twin: `NNkeyed` in
// tests/ui_dh_pass/dh_twins.rs.
hiss::noise! {
    pub Unkeyed<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Blake2s> {
        -> e
        <- e
    }
}

fn main() {}
