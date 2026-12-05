// A pending transport can send and confirm — nothing that would treat the
// peer as proven, and nothing that would skip confirmation.
use hiss::noise::pattern::pq::PqIK;
use hiss::noise::{ChaChaPoly, MlKem768, Noise, PendingTransport, Sha256};

type P = Noise<PqIK, MlKem768, ChaChaPoly, Sha256>;

fn misuse(mut pending: PendingTransport<P>) {
    let _ = pending.remote_static();
    let _ = pending.receive(&[], &mut []);
    let _ = pending.rekey();
    let _ = pending.session_id();
    let _ = pending.into_datagram();
}

fn split(pending: PendingTransport<P>) {
    let _ = pending.split();
}

fn main() {}
