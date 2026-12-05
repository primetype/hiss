// Rule 5: `psk, skem` — the `skem` ciphertext would be encrypted under a
// key derived from the PSK alone.
hiss::noise! {
    pub PqNpsk0 as "pqNpsk0" {
        <- s
        ...
        -> psk, skem
    }
}

fn main() {}
