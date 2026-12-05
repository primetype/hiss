// PQNoise messages alternate, starting with the initiator.
hiss::noise! {
    pub PqBad as "pqBad" {
        <- s
        ...
        -> skem
        -> e
    }
}

fn main() {}
