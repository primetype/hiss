// Rule 5: `-> s, <- s … -> skem / <- skem` — the responder's `skem`
// ciphertext would be encrypted under a key the initiator alone chose.
hiss::noise! {
    pub PqBad as "pqBad" {
        -> s
        <- s
        ...
        -> skem
        <- skem
    }
}

fn main() {}
