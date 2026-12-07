// Noise §7.3 rule 1: `es` needs the responder's static, which nothing has
// sent and no pre-message declares. Reported at the `es` token, not
// through the `WellFormed` assertion's notes at the pattern name. Twin:
// `NKpre` in tests/ui_dh_pass/dh_twins.rs.
hiss::noise! {
    pub NoStatic<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Blake2s> {
        -> e, es
        <- e, ee
    }
}

fn main() {}
