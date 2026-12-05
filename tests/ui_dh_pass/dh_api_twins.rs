// Compiling twins of the `tests/ui_dh` typestate cases.
use hiss::noise::{ChaChaPoly, Sha256, TransportRecv, TransportSend, X25519};
use hiss::provider::DhProvider;

hiss::noise! { pub N<X25519, ChaChaPoly, Sha256> { <- s ... -> e, es } }
hiss::noise! { pub K<X25519, ChaChaPoly, Sha256> { -> s <- s ... -> e, es, ss } }

// one_way_recipient_cannot_send / one_way_is_not_transport twins: each end
// of a one-way pattern uses the half it holds.
fn one_way(mut rx: TransportRecv<N>, mut tx: TransportSend<N>) {
    let _ = rx.decrypt(&[0u8; 16], &mut []);
    let _ = tx.encrypt(b"data", &mut [0u8; 32]);
}

fn recipient<CP: DhProvider<X25519>>(hs: KResponderMsg1<CP>, msg: &[u8; K::MSG1_SIZE]) {
    let _transport: TransportRecv<K> = hs.read_message_1(msg).unwrap();
}

// hand_driven_one_way_transport, hand_driven_one_way_sender_receives and
// hand_driven_recv_only_interactive twin: a hand-driven one-way recipient
// completes through `into_recv_only`, as the responder of a one-way pattern.
fn hand_driven_one_way() {
    use hiss::noise::support::{into_recv_only, new_handshake};
    use hiss::noise::{ChaChaPoly, Noise, Responder, Sha256};
    use rand::SeedableRng;
    type OneWay = Noise<hiss::noise::pattern::N, X25519, ChaChaPoly, Sha256>;
    let provider =
        hiss::provider::EphemeralOnly::new(rand::rngs::StdRng::seed_from_u64(0));
    let inner = new_handshake::<OneWay, _>(provider, b"");
    let _transport: TransportRecv<OneWay> = into_recv_only::<OneWay, Responder, _>(inner);
}

// hand_driven_one_way_recipient_sends and hand_driven_send_only_interactive
// twin: the sender's half goes to the one-way pattern's initiator.
fn hand_driven_one_way_sender() {
    use hiss::noise::support::{into_send_only, new_handshake};
    use hiss::noise::{ChaChaPoly, Initiator, Noise, Sha256};
    use rand::SeedableRng;
    type OneWay = Noise<hiss::noise::pattern::N, X25519, ChaChaPoly, Sha256>;
    let provider =
        hiss::provider::EphemeralOnly::new(rand::rngs::StdRng::seed_from_u64(0));
    let inner = new_handshake::<OneWay, _>(provider, b"");
    let _transport: TransportSend<OneWay> = into_send_only::<OneWay, Initiator, _>(inner);
}

fn main() {
    hand_driven_one_way();
    hand_driven_one_way_sender();
}
