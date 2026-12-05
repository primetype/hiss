//! What a handshake payload's encryption is worth, by position — the three
//! cases `noise!` documents on every payload-carrying message: in the clear,
//! keyed **only from public values**, and keyed by a secret.
//!
//! In a pattern with a `psk`, every `e` is also `MixKey`ed (Noise §9.2), so
//! the cipher is keyed from the first `e` on — but from the ephemeral
//! *public* key and the protocol name alone until a DH, a KEM secret or the
//! PSK is mixed. A payload sealed there is readable by anyone who sees the
//! message; the generated docs say so rather than calling it "readable only
//! by a peer that can follow this handshake's key schedule". These tests pin
//! the fact the wording rests on, for both families, and the control: a
//! secret-keyed payload is not readable by an outsider.

use hiss::noise::{ChaChaPoly, HandshakeError, MlKem768, Sha256, X25519};
use hiss::provider::{CryptoKeyProvider, EphemeralOnly};
use rand::SeedableRng;
use rand::rngs::StdRng;

const PAYLOAD: [u8; 8] = *b"payload!";

fn provider(seed: u64) -> EphemeralOnly<StdRng> {
    EphemeralOnly::new(StdRng::seed_from_u64(seed))
}

// NNpsk2 with a payload on msg 1: keyed by the initiator's `e` alone.
hiss::noise! {
    pub NNpsk2<X25519, ChaChaPoly, Sha256> {
        -> e [8]
        <- e, ee, psk [8]
    }
}

// The control: NN's msg-2 payload, keyed by `ee`.
hiss::noise! {
    pub NN<X25519, ChaChaPoly, Sha256> {
        -> e
        <- e, ee [8]
    }
}

// The KEM shape from the stage-1 review: msg 1 keyed by the initiator's `e`
// under the psk, before any KEM secret.
hiss::noise! {
    pub PqKNpsk2 as "pqKNpsk2"<MlKem768, ChaChaPoly, Sha256> {
        -> s
        ...
        -> e [8]
        <- ekem, skem, psk [8]
    }
}

#[test]
fn classical_psk_mode_payload_before_any_secret_is_readable_by_anyone() {
    let (msg1, _initiator) = NNpsk2::initiator(provider(1), b"")
        .write_message_1(&PAYLOAD)
        .unwrap();
    // The tail is encrypted (not the payload bytes in the clear)...
    assert!(!msg1.windows(PAYLOAD.len()).any(|w| w == PAYLOAD));
    // ...but an outsider holding no secret at all — a fresh responder
    // instance, with no PSK and unrelated randomness — reads it.
    let (read, _state) = NNpsk2::responder(provider(99), b"")
        .read_message_1(&msg1)
        .unwrap();
    assert_eq!(read, PAYLOAD);
}

#[test]
fn classical_secret_keyed_payload_is_not_readable_by_an_outsider() {
    let (msg1, initiator) = NN::initiator(provider(1), b"").write_message_1().unwrap();
    let (msg2, _responder) = NN::responder(provider(2), b"")
        .read_message_1(&msg1)
        .unwrap()
        .write_message_2(&PAYLOAD)
        .unwrap();
    // The genuine initiator reads it...
    let (read, _transport) = initiator.read_message_2(&msg2).unwrap();
    assert_eq!(read, PAYLOAD);
    // ...an outsider replaying msg 1 under its own ephemeral does not.
    let (_msg1, outsider) = NN::initiator(provider(3), b"").write_message_1().unwrap();
    assert!(matches!(
        outsider.read_message_2(&msg2),
        Err(HandshakeError::DecryptionFailed)
    ));
}

#[test]
fn kem_psk_mode_payload_before_any_secret_is_readable_by_anyone() {
    let mut keys = provider(5);
    let initiator_static = CryptoKeyProvider::<MlKem768>::generate_static_key(&mut keys).unwrap();
    let initiator_public = initiator_static.public_key().clone();
    let (msg1, _initiator) = PqKNpsk2::initiator(provider(1), b"", initiator_static)
        .unwrap()
        .write_message_1(&PAYLOAD)
        .unwrap();
    assert!(!msg1.windows(PAYLOAD.len()).any(|w| w == PAYLOAD));
    // An outsider who knows only the initiator's public key reads it.
    let (read, _state) = PqKNpsk2::responder(provider(99), b"", initiator_public)
        .read_message_1(&msg1)
        .unwrap();
    assert_eq!(read.unverified(), &PAYLOAD);
}
