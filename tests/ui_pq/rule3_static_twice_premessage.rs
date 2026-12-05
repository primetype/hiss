// Rule 3 (Noise §7.3 rule 2): a static is pre-known at most once — two
// pre-message lines from the same party may not both carry it.
hiss::noise! {
    pub PqBad as "pqBad" {
        -> s
        -> s
        ...
        -> e
        <- ekem, skem
    }
}

fn main() {}
