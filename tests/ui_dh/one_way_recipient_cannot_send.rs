// Classical one-way patterns (Noise §7.4): the recipient of `N` gets a
// receive-only `TransportRecv` (no `send`/`encrypt`), the sender a send-only
// `TransportSend` (no `receive`/`decrypt`). Twins: `one_way` in
// tests/ui_dh_pass/dh_api_twins.rs.
use hiss::noise::{ChaChaPoly, Sha256, TransportRecv, TransportSend, X25519};

hiss::noise! { pub N<X25519, ChaChaPoly, Sha256> { <- s ... -> e, es } }

fn recipient(mut rx: TransportRecv<N>) {
    let _ = rx.send(b"reply", &mut [0u8; 32]);
}

fn sender(mut tx: TransportSend<N>) {
    let _ = tx.receive(&[0u8; 16], &mut []);
}

fn main() {}
