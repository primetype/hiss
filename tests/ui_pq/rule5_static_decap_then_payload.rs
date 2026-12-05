// Rule 5: `<- s … -> skem / <- e` — the responder's payload would be
// encrypted under a key the initiator alone chose.
hiss::noise! {
    pub PqBad as "pqBad" {
        <- s
        ...
        -> skem
        <- e
    }
}

fn main() {}
