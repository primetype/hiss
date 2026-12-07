// Noise §3: a handshake message is at most 65535 bytes. The `e` (32), the
// payload and its tag (16) make 65536, one byte over.
use hiss::noise::{Blake2s, ChaChaPoly, X25519};

hiss::noise! {
    pub NHuge<X25519, ChaChaPoly, Blake2s> {
        <- s
        ...
        -> e, es [65488]
    }
}

fn main() {}
