// Rule 5 at an `s` token: the responder would encrypt its static key under
// a key built from the PSK and the initiator's `e` alone — nothing of its
// own — so a replayed message 1 would make it reuse key and nonce.
hiss::noise! {
    pub PqS as "pqS" {
        -> psk, e
        <- s, e
        -> skem
    }
}

fn main() {}
