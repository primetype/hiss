// A KEM wire name must name a pattern after its `pq` prefix.
hiss::noise! {
    pub PqNN as "pq" {
        -> e
        <- ekem
    }
}

fn main() {}
