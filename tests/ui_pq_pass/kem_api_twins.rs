// Compiling twins of the API misuse cases in `tests/ui_pq`.
use hiss::noise::pattern::pq::{PqIK, PqN};
use hiss::noise::{
    ChaChaPoly, Claimed, MlKem768, Noise, PendingTransport, Sha256, Transport, TransportRecv,
    TransportSend,
};

type P = Noise<PqIK, MlKem768, ChaChaPoly, Sha256>;
type One = Noise<PqN, MlKem768, ChaChaPoly, Sha256>;

// pending_transport_surface twin: send and confirm on the pending side;
// what it refused (`remote_static`, `receive`, `rekey`, `session_id`,
// `split`, `into_datagram`) on the confirmed `Transport`.
fn pending(mut pending: PendingTransport<P>, record: &[u8]) {
    let _ = pending.claimed_static();
    let _ = pending.send(b"early", &mut [0u8; 64]);
    if let Ok((_, mut t)) = pending.confirm(record, &mut [0u8; 64]) {
        let _ = t.remote_static();
        let _ = t.rekey();
        let _ = t.session_id();
        let _: (TransportSend<P>, TransportRecv<P>) = t.split();
    }
    if let Ok((_, t)) = pending_again().confirm(record, &mut [0u8; 64]) {
        let _ = t.into_datagram();
    }
}

fn pending_again() -> PendingTransport<P> {
    unimplemented!()
}

fn unverified(pending: PendingTransport<P>) -> Transport<P> {
    pending.into_unverified()
}

// claimed_is_not_the_value twin: the value is reached only through the
// explicitly unverified accessors (or `Transport::vouch`).
fn claimed(claimed: Claimed<[u8; 8]>, key: Claimed<&[u8; 4]>) {
    fn takes_bytes(_: &[u8]) {}
    takes_bytes(claimed.unverified());
    let _: [u8; 8] = claimed.into_unverified();
    let _ = key.unverified().len();
}

// one_way_recipient_cannot_send twin: each pqN half in its own direction.
fn one_way(mut rx: TransportRecv<One>, mut tx: TransportSend<One>) {
    let _ = rx.decrypt(&[0u8; 16], &mut []);
    let _ = tx.encrypt(b"x", &mut [0u8; 32]);
}

fn main() {
    let _ = (pending, unverified, claimed, one_way);
    let _ = pending_again;
}
