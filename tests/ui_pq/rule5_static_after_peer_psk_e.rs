// Rule 5 at an `s` token, keyed by an `e`: in a pattern with a `psk`, the
// initiator's `e` is `MixKey`ed, so the cipher is keyed when the responder
// writes `s` — under a key only the initiator's message determines.
hiss::noise! {
    pub PqSpsk3 as "pqSpsk3" {
        -> e
        <- s, e
        -> skem, psk
    }
}

fn main() {}
