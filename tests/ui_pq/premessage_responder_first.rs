// Noise §7.1: the initiator's pre-message is listed first, and hashed
// first; `noise!` hashes pre-message keys in the order written — so the
// responder's pre-message may not be written above the initiator's. Under a
// wire name hiss does not ship, so that this rule is the only one the
// pattern breaks. Twin: `PqKKx` in tests/ui_pq_pass/kem_twins.rs.
hiss::noise! {
    pub PqKKx as "pqKKx" {
        <- s
        -> s
        ...
        -> skem, e
        <- ekem, skem
    }
}

fn main() {}
