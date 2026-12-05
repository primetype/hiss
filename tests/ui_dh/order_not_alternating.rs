// Noise §7.1: after the initiator's first message the parties alternate. Two
// consecutive `->` messages are rejected at the second one's first token.
// Twin: `XNsplit` in tests/ui_dh_pass/dh_twins.rs, which sends the `s` in
// the initiator's next turn instead.
hiss::noise! {
    pub Split {
        -> e
        -> s
        <- e, ee, se
    }
}

fn main() {}
