// Noise §9.3: after the `psk` the initiator encrypts its `s` before it has
// sent `e` ("either before or after the psk token", but before the
// encrypted data). Twin: `INpsk0` in tests/ui_dh_pass/dh_twins.rs.
hiss::noise! {
    pub SBeforeE {
        -> psk, s, e
        <- e, ee, se
    }
}

fn main() {}
