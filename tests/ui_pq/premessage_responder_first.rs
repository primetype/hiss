// Noise §5.3: the initiator's pre-message keys are hashed first, and
// `noise!` hashes pre-message keys in the order written — so the
// responder's pre-message may not be written above the initiator's.
hiss::noise! {
    pub PqKK as "pqKK" {
        <- s
        -> s
        ...
        -> skem, e
        <- ekem, skem
    }
}

fn main() {}
