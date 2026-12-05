// hiss defines the `pq` namespace: a shipped wire name (`pqNN`) on other
// tokens (pqNK's) would claim one handshake on the wire and run another.
hiss::noise! {
    pub PqNN as "pqNN" {
        <- s
        ...
        -> skem, e
        <- ekem
    }
}

fn main() {}
