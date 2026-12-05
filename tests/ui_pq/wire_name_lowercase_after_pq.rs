// The pattern name after `pq` starts with an uppercase letter, as Noise
// pattern names do: `pq0` names nothing.
hiss::noise! {
    pub PqNN as "pq0" {
        -> e
        <- ekem
    }
}

fn main() {}
