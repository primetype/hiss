// Noise §7.3 rule 4 at Split: the initiator ends the handshake after `se`
// without `ee`, so its transport keys carry no contribution of its own
// ephemeral. Reported at the pattern name, as no token of the handshake
// encrypts. Twin: `KNee` in tests/ui_dh_pass/dh_twins.rs.
hiss::noise! {
    pub KNnoee {
        -> s
        ...
        -> e
        <- e, se
    }
}

fn main() {}
