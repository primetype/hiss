// Rule 3 (Noise §7.3 rule 2): a party sends its `e` once. The second
// `ekem` is legitimate only because of the re-sent `e`, which is the error.
hiss::noise! {
    pub PqBad as "pqBad" {
        -> e
        <- ekem
        -> e
        <- ekem
    }
}

fn main() {}
