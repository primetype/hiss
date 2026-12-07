//! The run-time side of hiss's PQNoise rules, on hand-driven sequences of
//! the `#[doc(hidden)]` support functions — the sequences `noise!` refuses
//! to generate. A handshake driven outside `noise!` must still fail closed:
//!
//! * own freshness: no encryption under a keyed cipher, and no transport
//!   for a sending role, before this party has mixed fresh material of its
//!   own — refused with `FreshnessViolation`, before any randomness is
//!   drawn (an empty `ScriptedRng` panics on any draw);
//! * single use: an ephemeral decapsulates once;
//! * confirmation: no `Transport` — which can `vouch` for the handshake's
//!   `Claimed` values — for a role whose peer static is still unconfirmed;
//!   refused with `UnconfirmedPeer`. Such a role completes into a
//!   `PendingTransport`.

mod common;

use hiss::noise::pattern::pq;
use hiss::noise::support::{
    claim, into_pending_kem, into_recv_only_kem, into_send_only_kem, into_transport_kem,
    new_handshake_kem, psk, recv_e_kem, recv_ekem, recv_s_kem, recv_skem, recv_tail_kem,
    send_e_kem, send_ekem, send_s_kem, send_skem, send_tail_kem, set_rs, set_s,
};
use hiss::noise::{ChaChaPoly, HandshakeError, Initiator, MlKem768, Noise, Responder, Sha256};
use hiss::provider::{CryptoKeyProvider, EphemeralOnly};
use hiss::psk::Psk;
use rand::SeedableRng;
use rand::rngs::StdRng;

use common::ScriptedRng;

type OneWay = Noise<pq::PqN, MlKem768, ChaChaPoly, Sha256>;
type WithPsk = Noise<pq::PqIKpsk1, MlKem768, ChaChaPoly, Sha256>;
type Interactive = Noise<pq::PqNN, MlKem768, ChaChaPoly, Sha256>;
type Mutual = Noise<pq::PqIK, MlKem768, ChaChaPoly, Sha256>;

const PRO: &[u8] = b"guard";

fn rng(seed: u64) -> EphemeralOnly<StdRng> {
    EphemeralOnly::new(StdRng::seed_from_u64(seed))
}

/// A provider that panics on any random draw.
fn no_draws() -> EphemeralOnly<ScriptedRng> {
    EphemeralOnly::new(ScriptedRng::new(&[]))
}

fn static_key(seed: u64) -> hiss::curve::mlkem::MlKem768PrivateKey {
    CryptoKeyProvider::<MlKem768>::generate_static_key(&mut rng(seed)).unwrap()
}

/// `psk, skem` (pqNpsk0's shape): the `skem` ciphertext would be encrypted
/// under a key derived from the PSK alone.
#[test]
fn psk_then_skem_is_refused_before_any_draw() {
    let r_pub = static_key(2).public_key().clone();
    let mut inner = new_handshake_kem::<WithPsk, _>(no_draws(), PRO);
    set_rs(&mut inner, r_pub);
    psk(&mut inner, &Psk::from_bytes([9; 32])).unwrap();
    let mut out = [0u8; 2048];
    assert!(matches!(
        send_skem(&mut inner, &mut out),
        Err(HandshakeError::FreshnessViolation)
    ));
}

/// After decapsulating only with its *static* key, a party holds a keyed
/// cipher but nothing of its own: every encrypting step is refused.
#[test]
fn static_decapsulation_alone_never_licenses_encryption() {
    let r = static_key(2);
    let r_pub = r.public_key().clone();
    let i = static_key(3);
    let i_pub = i.public_key().clone();

    let mut initiator = new_handshake_kem::<OneWay, _>(rng(1), PRO);
    set_rs(&mut initiator, r_pub);
    let mut skem = [0u8; 1088];
    assert_eq!(send_skem(&mut initiator, &mut skem).unwrap(), 1088);

    let fresh_responder = || {
        let mut responder = new_handshake_kem::<OneWay, _>(no_draws(), PRO);
        set_s(&mut responder, static_key(2)).unwrap();
        assert_eq!(recv_skem(&mut responder, &skem).unwrap(), 1088);
        responder
    };
    let mut out = [0u8; 4096];

    let mut responder = fresh_responder();
    assert!(matches!(
        send_tail_kem(&mut responder, &mut out, b"payload"),
        Err(HandshakeError::FreshnessViolation)
    ));
    assert!(matches!(
        send_s_kem(&mut responder, &mut out, static_key(2)),
        Err(HandshakeError::FreshnessViolation)
    ));
    set_rs(&mut responder, i_pub);
    assert!(matches!(
        send_skem(&mut responder, &mut out),
        Err(HandshakeError::FreshnessViolation)
    ));

    // Split: refused for every role that would hold a send cipher. For this
    // one-way recipient a `Transport`, a `PendingTransport` or a
    // `TransportSend` does not compile (`hand_driven_one_way_transport`,
    // `hand_driven_one_way_pending` and `hand_driven_one_way_recipient_sends`
    // in tests/ui_pq); an interactive responder in the same position — its
    // static decapsulated, nothing of its own mixed — is refused at run
    // time …
    let mut ik_initiator = new_handshake_kem::<Mutual, _>(rng(7), PRO);
    set_rs(&mut ik_initiator, static_key(2).public_key().clone());
    let mut ik_skem = [0u8; 1088];
    assert_eq!(send_skem(&mut ik_initiator, &mut ik_skem).unwrap(), 1088);
    let ik_responder = || {
        let mut responder = new_handshake_kem::<Mutual, _>(no_draws(), PRO);
        set_s(&mut responder, static_key(2)).unwrap();
        assert_eq!(recv_skem(&mut responder, &ik_skem).unwrap(), 1088);
        responder
    };
    assert!(matches!(
        into_transport_kem::<Mutual, Responder, _>(ik_responder()),
        Err(HandshakeError::FreshnessViolation)
    ));
    assert!(matches!(
        into_pending_kem::<Mutual, Responder, _>(ik_responder()),
        Err(HandshakeError::FreshnessViolation)
    ));
    // … as is a one-way sender that has mixed nothing of its own …
    assert!(matches!(
        into_send_only_kem::<OneWay, Initiator, _>(new_handshake_kem::<OneWay, _>(no_draws(), PRO)),
        Err(HandshakeError::FreshnessViolation)
    ));
    // … and allowed for the receive-only recipient, which never encrypts.
    let _receive_only = into_recv_only_kem::<OneWay, Responder, _>(fresh_responder());
    drop(i);
}

/// An unkeyed write travels in the clear and is not encryption: it needs no
/// fresh material (pqNN's and pqXX's first message, pqIK's clear `skem`).
#[test]
fn unkeyed_writes_pass_the_guard() {
    let mut inner = new_handshake_kem::<Interactive, _>(rng(1), PRO);
    let mut out = [0u8; 2048];
    let n = send_e_kem(&mut inner, &mut out).unwrap();
    assert_eq!(n, 1184);
    assert_eq!(
        send_tail_kem(&mut inner, &mut out[n..], b"clear").unwrap(),
        5
    );
}

/// Fresh material of one's own licenses encryption: an `skem` sent, an
/// `ekem` received on one's own ephemeral, one's own `e` mixed by a PSK.
#[test]
fn own_fresh_material_licenses_encryption() {
    let mut out = [0u8; 4096];

    // skem sent (then keyed): the payload after it encrypts.
    let mut sender = new_handshake_kem::<OneWay, _>(rng(1), PRO);
    set_rs(&mut sender, static_key(2).public_key().clone());
    let n = send_skem(&mut sender, &mut out).unwrap();
    assert_eq!(send_tail_kem(&mut sender, &mut out[n..], b"x").unwrap(), 17);
    let _send_only = into_send_only_kem::<OneWay, Initiator, _>(sender).unwrap();

    // ekem received on our own ephemeral.
    let mut initiator = new_handshake_kem::<Interactive, _>(rng(3), PRO);
    let mut responder = new_handshake_kem::<Interactive, _>(rng(4), PRO);
    let n = send_e_kem(&mut initiator, &mut out).unwrap();
    recv_e_kem(&mut responder, &out[..n]).unwrap();
    let mut ct = [0u8; 1088];
    send_ekem(&mut responder, &mut ct).unwrap();
    recv_ekem(&mut initiator, &ct).unwrap();
    assert_eq!(send_tail_kem(&mut initiator, &mut out, b"").unwrap(), 16);
    let _ = into_transport_kem::<Interactive, Initiator, _>(initiator).unwrap();

    // Our own `e`, mixed by the PSK (psk mode): `s` may follow encrypted.
    let mut inner = new_handshake_kem::<WithPsk, _>(rng(5), PRO);
    let n = send_e_kem(&mut inner, &mut out).unwrap();
    assert_eq!(
        send_s_kem(&mut inner, &mut out[n..], static_key(6)).unwrap(),
        1184 + 16
    );
}

/// A second decapsulation with the same ephemeral fails: the key left the
/// state after its first use.
#[test]
fn an_ephemeral_decapsulates_once() {
    let mut initiator = new_handshake_kem::<Interactive, _>(rng(1), PRO);
    let mut responder = new_handshake_kem::<Interactive, _>(rng(2), PRO);
    let mut e = [0u8; 1184];
    send_e_kem(&mut initiator, &mut e).unwrap();
    recv_e_kem(&mut responder, &e).unwrap();
    let mut ct = [0u8; 1088];
    send_ekem(&mut responder, &mut ct).unwrap();
    recv_ekem(&mut initiator, &ct).unwrap();
    assert!(matches!(
        recv_ekem(&mut initiator, &ct),
        Err(HandshakeError::MissingEphemeralKey)
    ));
}

/// The KEM steps that need a peer key refuse cleanly without one.
#[test]
fn missing_keys_are_errors_not_panics() {
    let mut out = [0u8; 4096];
    let mut inner = new_handshake_kem::<Interactive, _>(no_draws(), PRO);
    assert!(matches!(
        send_ekem(&mut inner, &mut out),
        Err(HandshakeError::MissingRemoteEphemeral)
    ));
    assert!(matches!(
        send_skem(&mut inner, &mut out),
        Err(HandshakeError::MissingRemoteStatic)
    ));
    assert!(matches!(
        recv_ekem(&mut inner, &[0u8; 1088]),
        Err(HandshakeError::MissingEphemeralKey)
    ));
    assert!(matches!(
        recv_skem(&mut inner, &[0u8; 1088]),
        Err(HandshakeError::MissingStaticKey)
    ));
    assert!(matches!(
        recv_ekem(&mut inner, &[0u8; 10]),
        Err(HandshakeError::MessageTooShort)
    ));
    // A pending split needs a peer static to be pending on.
    let mut fresh = new_handshake_kem::<Interactive, _>(rng(1), PRO);
    let mut responder = new_handshake_kem::<Interactive, _>(rng(2), PRO);
    let n = send_e_kem(&mut fresh, &mut out).unwrap();
    recv_e_kem(&mut responder, &out[..n]).unwrap();
    send_ekem(&mut responder, &mut out).unwrap();
    assert!(matches!(
        into_pending_kem::<Interactive, Responder, _>(responder),
        Err(HandshakeError::MissingRemoteStatic)
    ));
}

/// pqIK by hand: `<- s ... -> skem, e, s <- ekem, skem`. The responder ends
/// having sent its `skem` to the initiator's static and received nothing
/// after it, so that static is unconfirmed: `noise!` gives the responder a
/// `PendingTransport`. Driving the support functions by hand to mint a full
/// `Transport` instead — one that would `vouch` for the initiator's claimed
/// static — fails closed. The initiator, whose `skem` the responder's msg 2
/// answered, is confirmed and completes.
#[test]
fn an_unconfirmed_peer_static_never_mints_a_vouching_transport() {
    let r = static_key(2);
    let r_pub = r.public_key().clone();
    let mut out = [0u8; 8192];

    // msg 1, initiator → responder.
    let mut initiator = new_handshake_kem::<Mutual, _>(rng(1), PRO);
    set_rs(&mut initiator, r_pub);
    let mut n = send_skem(&mut initiator, &mut out).unwrap();
    n += send_e_kem(&mut initiator, &mut out[n..]).unwrap();
    n += send_s_kem(&mut initiator, &mut out[n..], static_key(3)).unwrap();
    n += send_tail_kem(&mut initiator, &mut out[n..], b"").unwrap();
    let msg1 = out[..n].to_vec();

    let mut responder = new_handshake_kem::<Mutual, _>(rng(4), PRO);
    set_s(&mut responder, r).unwrap();
    let mut at = recv_skem(&mut responder, &msg1).unwrap();
    at += recv_e_kem(&mut responder, &msg1[at..]).unwrap().1;
    let (claimed_static, used) = recv_s_kem(&mut responder, &msg1[at..]).unwrap();
    at += used;
    recv_tail_kem(&mut responder, &msg1[at..], &mut []).unwrap();
    let claimed = claim(&responder, claimed_static);

    // msg 2, responder → initiator.
    let mut n = send_ekem(&mut responder, &mut out).unwrap();
    n += send_skem(&mut responder, &mut out[n..]).unwrap();
    n += send_tail_kem(&mut responder, &mut out[n..], b"").unwrap();
    let msg2 = out[..n].to_vec();

    // The responder's peer static is unconfirmed: no vouching Transport.
    assert!(matches!(
        into_transport_kem::<Mutual, Responder, _>(responder),
        Err(HandshakeError::UnconfirmedPeer)
    ));

    // The same state through the generated path's completion: pending.
    let mut responder = new_handshake_kem::<Mutual, _>(rng(4), PRO);
    set_s(&mut responder, static_key(2)).unwrap();
    let mut at = recv_skem(&mut responder, &msg1).unwrap();
    at += recv_e_kem(&mut responder, &msg1[at..]).unwrap().1;
    let (claimed_static, used) = recv_s_kem(&mut responder, &msg1[at..]).unwrap();
    at += used;
    recv_tail_kem(&mut responder, &msg1[at..], &mut []).unwrap();
    let own_claim = claim(&responder, claimed_static);
    let mut scratch = [0u8; 8192];
    let mut n = send_ekem(&mut responder, &mut scratch).unwrap();
    n += send_skem(&mut responder, &mut scratch[n..]).unwrap();
    send_tail_kem(&mut responder, &mut scratch[n..], b"").unwrap();
    let pending = into_pending_kem::<Mutual, Responder, _>(responder).unwrap();
    // A transport taken with `into_unverified` cannot vouch: not for this
    // handshake's own claim, nor for the first run's.
    let unverified = pending.into_unverified();
    assert!(matches!(
        unverified.vouch(own_claim),
        Err(HandshakeError::UnrelatedClaim)
    ));
    assert!(matches!(
        unverified.vouch(claimed),
        Err(HandshakeError::UnrelatedClaim)
    ));

    // The initiator reads msg 2 — its tag verifies after its own `skem` to
    // the responder's static — and is confirmed.
    let mut at = recv_ekem(&mut initiator, &msg2).unwrap();
    at += recv_skem(&mut initiator, &msg2[at..]).unwrap();
    // Before the tail is verified the static is not yet confirmed...
    let mut early = new_handshake_kem::<Mutual, _>(rng(1), PRO);
    set_rs(&mut early, static_key(2).public_key().clone());
    let mut n = send_skem(&mut early, &mut scratch).unwrap();
    n += send_e_kem(&mut early, &mut scratch[n..]).unwrap();
    n += send_s_kem(&mut early, &mut scratch[n..], static_key(3)).unwrap();
    send_tail_kem(&mut early, &mut scratch[n..], b"").unwrap();
    assert!(matches!(
        into_transport_kem::<Mutual, Initiator, _>(early),
        Err(HandshakeError::UnconfirmedPeer)
    ));
    // ...and after it, it is.
    recv_tail_kem(&mut initiator, &msg2[at..], &mut []).unwrap();
    let _transport = into_transport_kem::<Mutual, Initiator, _>(initiator).unwrap();
}

/// A tail whose tag fails does not confirm: the flag is set only after
/// `recv_tail_kem` verifies.
#[test]
fn a_failed_tail_does_not_confirm() {
    let mut out = [0u8; 8192];
    let mut initiator = new_handshake_kem::<Mutual, _>(rng(1), PRO);
    set_rs(&mut initiator, static_key(2).public_key().clone());
    let mut n = send_skem(&mut initiator, &mut out).unwrap();
    n += send_e_kem(&mut initiator, &mut out[n..]).unwrap();
    n += send_s_kem(&mut initiator, &mut out[n..], static_key(3)).unwrap();
    send_tail_kem(&mut initiator, &mut out[n..], b"").unwrap();
    // A forged 16-byte tail: its tag cannot verify.
    assert!(matches!(
        recv_tail_kem(&mut initiator, &[0u8; 16], &mut []),
        Err(HandshakeError::DecryptionFailed)
    ));
    assert!(matches!(
        into_transport_kem::<Mutual, Initiator, _>(initiator),
        Err(HandshakeError::UnconfirmedPeer)
    ));
}

/// One pqIK msg 1 to the responder static `a`, answered (by `a`'s holder)
/// with a msg 2 — returns the initiator after it read msg 2's `ekem, skem`
/// and, when `second_static` is given, a second `s` carrying it, with the
/// tail verified — the point where `into_transport_kem` decides.
type Inner =
    hiss::noise::support::HandshakeInner<MlKem768, ChaChaPoly, Sha256, EphemeralOnly<StdRng>>;
type ClaimedKey = hiss::noise::Claimed<hiss::curve::mlkem::MlKem768PublicKey>;

fn initiator_after_msg2(
    second_static: Option<hiss::curve::mlkem::MlKem768PrivateKey>,
) -> (Inner, Option<ClaimedKey>) {
    let a = static_key(2);
    let mut out = [0u8; 16384];
    let mut initiator = new_handshake_kem::<Mutual, _>(rng(1), PRO);
    set_rs(&mut initiator, a.public_key().clone());
    let mut n = send_skem(&mut initiator, &mut out).unwrap();
    n += send_e_kem(&mut initiator, &mut out[n..]).unwrap();
    n += send_s_kem(&mut initiator, &mut out[n..], static_key(3)).unwrap();
    n += send_tail_kem(&mut initiator, &mut out[n..], b"").unwrap();
    let msg1 = out[..n].to_vec();

    let mut holder = new_handshake_kem::<Mutual, _>(rng(4), PRO);
    set_s(&mut holder, a).unwrap();
    let mut at = recv_skem(&mut holder, &msg1).unwrap();
    at += recv_e_kem(&mut holder, &msg1[at..]).unwrap().1;
    at += recv_s_kem(&mut holder, &msg1[at..]).unwrap().1;
    recv_tail_kem(&mut holder, &msg1[at..], &mut []).unwrap();
    let mut n = send_ekem(&mut holder, &mut out).unwrap();
    n += send_skem(&mut holder, &mut out[n..]).unwrap();
    let second = second_static.is_some();
    if let Some(b) = second_static {
        n += send_s_kem(&mut holder, &mut out[n..], b).unwrap();
    }
    n += send_tail_kem(&mut holder, &mut out[n..], b"").unwrap();
    let msg2 = out[..n].to_vec();

    let mut at = recv_ekem(&mut initiator, &msg2).unwrap();
    at += recv_skem(&mut initiator, &msg2[at..]).unwrap();
    let mut claimed = None;
    if second {
        let (b_pub, used) = recv_s_kem(&mut initiator, &msg2[at..]).unwrap();
        at += used;
        claimed = Some(claim(&initiator, b_pub));
    }
    recv_tail_kem(&mut initiator, &msg2[at..], &mut []).unwrap();
    (initiator, claimed)
}

/// A confirmation belongs to the key it challenged: the holder of `a`
/// answers the initiator's `skem` to `a` with a second static `b` (a
/// sequence `noise!` never generates). Nothing challenged `b`, so no
/// `Transport` — which would `vouch` for `b` — is minted.
#[test]
fn a_static_replaced_after_skem_is_unconfirmed() {
    let (initiator, claimed) = initiator_after_msg2(Some(static_key(7)));
    assert!(claimed.is_some());
    assert!(matches!(
        into_transport_kem::<Mutual, Initiator, _>(initiator),
        Err(HandshakeError::UnconfirmedPeer)
    ));
    // Control: without the second static the same initiator is confirmed.
    let (initiator, _) = initiator_after_msg2(None);
    assert!(into_transport_kem::<Mutual, Initiator, _>(initiator).is_ok());
}

/// The same with the hand-driver's own `set_rs` after confirmation.
#[test]
fn set_rs_after_confirmation_is_unconfirmed() {
    let (mut initiator, _) = initiator_after_msg2(None);
    set_rs(&mut initiator, static_key(7).public_key().clone());
    assert!(matches!(
        into_transport_kem::<Mutual, Initiator, _>(initiator),
        Err(HandshakeError::UnconfirmedPeer)
    ));
}

/// A responder that never sent `skem` to the claimed static `b` cannot
/// complete pending: the peer's first transport record would be keyed by
/// nothing only `b`'s holder can compute, so `confirm` must not see it.
#[test]
fn no_pending_transport_without_an_skem_to_the_claimed_static() {
    let a = static_key(2);
    let mut out = [0u8; 16384];
    let mut sender = new_handshake_kem::<Mutual, _>(rng(1), PRO);
    set_rs(&mut sender, a.public_key().clone());
    let mut n = send_skem(&mut sender, &mut out).unwrap();
    n += send_e_kem(&mut sender, &mut out[n..]).unwrap();
    // Only `b`'s public half goes out.
    n += send_s_kem(&mut sender, &mut out[n..], static_key(7)).unwrap();
    n += send_tail_kem(&mut sender, &mut out[n..], b"").unwrap();
    let msg1 = out[..n].to_vec();

    let mut responder = new_handshake_kem::<Mutual, _>(rng(4), PRO);
    set_s(&mut responder, a).unwrap();
    let mut at = recv_skem(&mut responder, &msg1).unwrap();
    at += recv_e_kem(&mut responder, &msg1[at..]).unwrap().1;
    at += recv_s_kem(&mut responder, &msg1[at..]).unwrap().1;
    recv_tail_kem(&mut responder, &msg1[at..], &mut []).unwrap();
    // msg 2 without the `skem` to `b`.
    let n = send_ekem(&mut responder, &mut out).unwrap();
    send_tail_kem(&mut responder, &mut out[n..], b"").unwrap();
    assert!(matches!(
        into_pending_kem::<Mutual, Responder, _>(responder),
        Err(HandshakeError::UnconfirmedPeer)
    ));
}

/// A confirmed peer static that a later message replaces is unconfirmed
/// again: the initiator's `skem` to `a` is answered at msg 2 (confirming
/// `a`), then `a`'s holder sends a third message carrying a second static
/// `b`. Reading `b` must clear the confirmation itself, not only the record
/// of the `skem`.
#[test]
fn a_static_received_after_confirmation_is_unconfirmed() {
    let a = static_key(2);
    let mut out = [0u8; 16384];
    let mut initiator = new_handshake_kem::<Mutual, _>(rng(1), PRO);
    set_rs(&mut initiator, a.public_key().clone());
    let mut n = send_skem(&mut initiator, &mut out).unwrap();
    n += send_e_kem(&mut initiator, &mut out[n..]).unwrap();
    n += send_s_kem(&mut initiator, &mut out[n..], static_key(3)).unwrap();
    n += send_tail_kem(&mut initiator, &mut out[n..], b"").unwrap();
    let msg1 = out[..n].to_vec();

    let mut holder = new_handshake_kem::<Mutual, _>(rng(4), PRO);
    set_s(&mut holder, a).unwrap();
    let mut at = recv_skem(&mut holder, &msg1).unwrap();
    at += recv_e_kem(&mut holder, &msg1[at..]).unwrap().1;
    at += recv_s_kem(&mut holder, &msg1[at..]).unwrap().1;
    recv_tail_kem(&mut holder, &msg1[at..], &mut []).unwrap();
    let mut n = send_ekem(&mut holder, &mut out).unwrap();
    n += send_skem(&mut holder, &mut out[n..]).unwrap();
    n += send_tail_kem(&mut holder, &mut out[n..], b"").unwrap();
    let msg2 = out[..n].to_vec();
    let mut at = recv_ekem(&mut initiator, &msg2).unwrap();
    at += recv_skem(&mut initiator, &msg2[at..]).unwrap();
    recv_tail_kem(&mut initiator, &msg2[at..], &mut []).unwrap();

    // msg 3, a sequence `noise!` never generates for pqIK: a second static.
    let mut n = send_s_kem(&mut holder, &mut out, static_key(7)).unwrap();
    n += send_tail_kem(&mut holder, &mut out[n..], b"").unwrap();
    let msg3 = out[..n].to_vec();
    let (_b, used) = recv_s_kem(&mut initiator, &msg3).unwrap();
    recv_tail_kem(&mut initiator, &msg3[used..], &mut []).unwrap();
    assert!(matches!(
        into_transport_kem::<Mutual, Initiator, _>(initiator),
        Err(HandshakeError::UnconfirmedPeer)
    ));
}

/// An `skem` sent to `a` does not license a confirmation of `b`: both
/// hand-drivers `set_rs(b)` between the initiator's `skem` and the message
/// that would confirm it. Assigning `b` must forget the `skem`, so the
/// verified tail that follows confirms nothing.
#[test]
fn set_rs_between_skem_and_confirmation_is_unconfirmed() {
    let a = static_key(2);
    let b_pub = static_key(7).public_key().clone();
    let mut out = [0u8; 16384];
    let mut initiator = new_handshake_kem::<Mutual, _>(rng(1), PRO);
    set_rs(&mut initiator, a.public_key().clone());
    let mut n = send_skem(&mut initiator, &mut out).unwrap();
    n += send_e_kem(&mut initiator, &mut out[n..]).unwrap();
    n += send_tail_kem(&mut initiator, &mut out[n..], b"").unwrap();
    let msg1 = out[..n].to_vec();

    let mut holder = new_handshake_kem::<Mutual, _>(rng(4), PRO);
    set_s(&mut holder, a).unwrap();
    let mut at = recv_skem(&mut holder, &msg1).unwrap();
    at += recv_e_kem(&mut holder, &msg1[at..]).unwrap().1;
    recv_tail_kem(&mut holder, &msg1[at..], &mut []).unwrap();
    set_rs(&mut initiator, b_pub.clone());
    set_rs(&mut holder, b_pub);
    let mut n = send_ekem(&mut holder, &mut out).unwrap();
    n += send_tail_kem(&mut holder, &mut out[n..], b"").unwrap();
    let msg2 = out[..n].to_vec();
    let at = recv_ekem(&mut initiator, &msg2).unwrap();
    // The tail verifies: only the flag decides.
    recv_tail_kem(&mut initiator, &msg2[at..], &mut []).unwrap();
    assert!(matches!(
        into_transport_kem::<Mutual, Initiator, _>(initiator),
        Err(HandshakeError::UnconfirmedPeer)
    ));
}
