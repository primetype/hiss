// Rule 1: `skem` needs the receiver's static key.
hiss::noise! {
    pub PqBad as "pqBad" {
        -> e
        <- ekem, skem
    }
}

fn main() {}
