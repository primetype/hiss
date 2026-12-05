// Rule 7: a `pq` wire name marks a KEM pattern.
hiss::noise! {
    pub PqXX as "pqXX" {
        -> e
        <- e, ee
    }
}

fn main() {}
