// Rule 1: `ekem` needs the receiver's ephemeral key.
hiss::noise! {
    pub PqBad as "pqBad" {
        <- s
        ...
        -> skem
        <- ekem
    }
}

fn main() {}
