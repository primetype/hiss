//! The README quickstart, assembled into one runnable program.
//!
//! The documentation walks this in four steps so each one can be read on its
//! own; this is all of it at once, for copying.
//!
//! Run with:
//!
//! ```text
//! cargo run --example quickstart
//! ```
//!
//! Two peers authenticate each other over a post-quantum handshake — PQNoise
//! `pqXX`, key agreement by ML-KEM-768 — and exchange one encrypted message
//! in each direction. Neither knows the other's key in advance: each sends
//! its static key during the handshake. Both sides run in one process here
//! so the example needs no sockets; in a real deployment `msg1` … `msg4` are
//! the bytes you put on the wire.
//!
//! A KEM proves a static key only when its owner uses a secret encapsulated
//! to it, so each side first reads the other's key as a *claim*. The
//! `read_message_N_with` closures are where each side rejects a key it does
//! not expect; an `Err` aborts the handshake. Proof comes later: Bob's key
//! with message 4, Alice's with her first transport record, which Bob's
//! `PendingTransport` takes with `confirm`.

use hiss::noise::{Blake2b, ChaChaPoly, HandshakeError, MlKem768, Transport};
use hiss::provider::{EphemeralOnly, ProviderExt};

hiss::noise! {
    /// Mutual authentication over ML-KEM; neither side pre-knows the other's key.
    pub PqXX as "pqXX"<MlKem768, ChaChaPoly, Blake2b> {
        -> e
        <- ekem, s
        -> skem, s
        <- skem
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // One long-term ML-KEM key pair per side. Nothing is shared beforehand;
    // the public halves are what each side will check the other against.
    let mut alice_keys = EphemeralOnly::new(rand::rng());
    let alice_static = alice_keys.generate::<MlKem768>()?;
    let alice_pub = alice_keys.public(&alice_static)?;
    let mut bob_keys = EphemeralOnly::new(rand::rng());
    let bob_static = bob_keys.generate::<MlKem768>()?;
    let bob_pub = bob_keys.public(&bob_static)?;

    // Your trust policy: a pin, an enrolment record, an allow-list. Here, the
    // key we expect. `Ok(())` accepts the peer; `Err` aborts the handshake.
    let accept = |ok: bool| match ok {
        true => Ok(()),
        false => Err(HandshakeError::PeerRejected {
            reason: "unknown peer".into(),
        }),
    };

    // Context both sides already agree on — a protocol version, a channel name
    // — mixed into the handshake, so a mismatch fails it. `&[]` if you have none.
    const PROLOGUE: &[u8] = b"prologue";

    // Four messages. hiss hands you bytes; moving them is your job.
    let (msg1, alice) = PqXX::initiator(alice_keys, PROLOGUE).write_message_1()?;
    let bob = PqXX::responder(bob_keys, PROLOGUE).read_message_1(&msg1)?;
    let (msg2, bob) = bob.write_message_2(bob_static)?;
    // Each `peer` is a claim: reject it unless it is the key you expect; do not
    // act on it yet. Bob's is proven by message 4, Alice's by her first record.
    let alice =
        alice.read_message_2_with(&msg2, |peer| accept(peer.into_unverified() == &bob_pub))?;
    let (msg3, alice) = alice.write_message_3(alice_static)?;
    let bob =
        bob.read_message_3_with(&msg3, |peer| accept(peer.into_unverified() == &alice_pub))?;
    let (msg4, bob) = bob.write_message_4()?; // Bob: a `PendingTransport`; Alice still a claim
    let mut alice = alice.read_message_4(&msg4)?; // Alice: a `Transport`; Bob is proven

    // Encrypted, both directions. `send` needs `plaintext.len() + OVERHEAD`;
    // `confirm` and `receive` need room for the plaintext. `b"ping"` is 4 bytes.
    let mut wire = [0u8; 4 + Transport::<PqXX>::OVERHEAD];
    let mut got = [0u8; 4];

    let n = alice.send(b"ping", &mut wire)?;
    let (m, mut bob) = bob.confirm(&wire[..n], &mut got)?; // Bob: a `Transport`; Alice is proven
    assert_eq!(&got[..m], b"ping");
    println!("bob received: {}", String::from_utf8_lossy(&got[..m]));

    let n = bob.send(b"pong", &mut wire)?;
    let m = alice.receive(&wire[..n], &mut got)?;
    assert_eq!(&got[..m], b"pong");
    println!("alice received: {}", String::from_utf8_lossy(&got[..m]));

    Ok(())
}
