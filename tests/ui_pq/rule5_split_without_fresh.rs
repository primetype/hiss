// Rule 5 at Split: `-> s … -> e / <- skem` — the initiator's transport
// keys would be the responder's choice alone.
hiss::noise! {
    pub PqBad as "pqBad" {
        -> s
        ...
        -> e
        <- skem
    }
}

fn main() {}
