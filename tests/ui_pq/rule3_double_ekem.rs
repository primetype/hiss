// Rule 3: at most one `ekem` per ephemeral.
hiss::noise! {
    pub PqBad as "pqBad" {
        -> e
        <- ekem
        -> s
        <- ekem, skem
    }
}

fn main() {}
