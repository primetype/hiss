// pqN: the recipient gets a receive-only transport, the sender a send-only one.
use hiss::noise::pattern::pq::PqN;
use hiss::noise::{ChaChaPoly, MlKem768, Noise, Sha256, TransportRecv, TransportSend};

type P = Noise<PqN, MlKem768, ChaChaPoly, Sha256>;

fn recipient(mut rx: TransportRecv<P>) {
    let _ = rx.encrypt(b"reply", &mut [0u8; 32]);
}

fn sender(mut tx: TransportSend<P>) {
    let _ = tx.decrypt(&[0u8; 16], &mut []);
}

fn main() {}
