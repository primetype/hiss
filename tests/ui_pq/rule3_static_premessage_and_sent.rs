// Rule 3 (Noise §7.3 rule 2): a static known from a pre-message is not
// sent again.
hiss::noise! {
    pub PqBad as "pqBad" {
        <- s
        ...
        -> e
        <- ekem, s
        -> skem
    }
}

fn main() {}
