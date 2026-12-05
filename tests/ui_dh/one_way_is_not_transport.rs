// Classical one-way patterns: the recipient's final read no longer yields a
// full `Transport`, so code naming `Transport<K>` there stops compiling —
// the migration is `TransportRecv<K>`. Twin: `one_way` in
// tests/ui_dh_pass/dh_api_twins.rs.
use hiss::noise::{ChaChaPoly, Sha256, Transport, X25519};
use hiss::provider::DhProvider;

hiss::noise! { pub K<X25519, ChaChaPoly, Sha256> { -> s <- s ... -> e, es, ss } }

fn recipient<CP: DhProvider<X25519>>(hs: KResponderMsg1<CP>, msg: &[u8; K::MSG1_SIZE]) {
    let _transport: Transport<K> = hs.read_message_1(msg).unwrap();
}

fn main() {}
