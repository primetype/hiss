// Rule 6: `ekem`, `skem`, then `e`/`s`.
hiss::noise! {
    pub PqNK as "pqNK" {
        <- s
        ...
        -> e, skem
        <- ekem
    }
}

fn main() {}
