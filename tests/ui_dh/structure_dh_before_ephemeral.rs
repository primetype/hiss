// Noise §7.3 rule 1: `es` comes before the initiator's `e` in the same
// message, so the initiator has no ephemeral to take it with. Reported at
// the `es` token. Twin: `EThenEs` in tests/ui_dh_pass/dh_twins.rs.
hiss::noise! {
    pub EsFirst {
        <- s
        ...
        -> es, e
        <- e, ee
    }
}

fn main() {}
