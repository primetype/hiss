// Compiling twins of the `hand_driven_*` cases in `tests/ui_pq`: the
// `#[doc(hidden)]` KEM splitters, each called for the pattern and role it
// serves. Each runs on a fresh handshake, so the interactive splitters
// return their run-time refusal; only the types are the point here.
use hiss::noise::pattern::pq::{PqN, PqXX};
use hiss::noise::support::{
    into_pending_kem, into_recv_only_kem, into_send_only_kem, into_transport_kem,
    new_handshake_kem,
};
use hiss::noise::{
    ChaChaPoly, HandshakeError, Initiator, MlKem768, Noise, PendingTransport, Responder, Sha256,
    Transport, TransportRecv, TransportSend,
};
use hiss::provider::EphemeralOnly;
use rand::SeedableRng;
use rand::rngs::StdRng;

type OneWay = Noise<PqN, MlKem768, ChaChaPoly, Sha256>;
type Interactive = Noise<PqXX, MlKem768, ChaChaPoly, Sha256>;

fn provider() -> EphemeralOnly<StdRng> {
    EphemeralOnly::new(StdRng::seed_from_u64(0))
}

// hand_driven_one_way_transport, hand_driven_one_way_pending,
// hand_driven_one_way_sender_receives and hand_driven_recv_only_interactive
// twin: a hand-driven one-way recipient completes through
// `into_recv_only_kem`, as the responder of a one-way pattern.
fn hand_driven_one_way() {
    let inner = new_handshake_kem::<OneWay, _>(provider(), b"");
    let _transport: TransportRecv<OneWay> = into_recv_only_kem::<OneWay, Responder, _>(inner);
}

// hand_driven_one_way_recipient_sends and hand_driven_send_only_interactive
// twin: the sender's half goes to the one-way pattern's initiator.
fn hand_driven_one_way_sender() {
    let inner = new_handshake_kem::<OneWay, _>(provider(), b"");
    let _transport: Result<TransportSend<OneWay>, HandshakeError> =
        into_send_only_kem::<OneWay, Initiator, _>(inner);
}

// hand_driven_one_way_transport and hand_driven_one_way_pending twin: the
// interactive splitters on an interactive pattern.
fn hand_driven_interactive() {
    let inner = new_handshake_kem::<Interactive, _>(provider(), b"");
    let _transport: Result<Transport<Interactive>, HandshakeError> =
        into_transport_kem::<Interactive, Initiator, _>(inner);
    let inner = new_handshake_kem::<Interactive, _>(provider(), b"");
    let _pending: Result<PendingTransport<Interactive>, HandshakeError> =
        into_pending_kem::<Interactive, Responder, _>(inner);
}

fn main() {
    hand_driven_one_way();
    hand_driven_one_way_sender();
    hand_driven_interactive();
}
