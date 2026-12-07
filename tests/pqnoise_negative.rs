//! Negative and API-contract tests for PQNoise handshakes: tampering,
//! malformed and unreduced keys, wrong PSKs, the provider-fault error, the
//! `confirm` / `vouch` contract, a forging initiator, coin
//! order, message sizes, protocol names and a hash mismatch.

mod common;

use std::error::Error as _;

use hiss::curve::mlkem::{
    Error as MlKemError, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey,
    MlKem1024PublicKey,
};
use hiss::noise::pattern::pq;
use hiss::noise::{
    ChaChaPoly, Claimed, ConfirmError, HandshakeError, KemCurve, MlKem768, MlKem1024, Noise,
    PendingTransport, Sha256, Sha384, Sha512, Transport,
};
use hiss::provider::{CryptoKeyProvider, EphemeralOnly, KemProvider};
use hiss::psk::Psk;
use rand::SeedableRng;
use rand::rngs::StdRng;

use common::ScriptedRng;

const PRO: &[u8] = b"hiss pqnoise negative";

hiss::noise! {
    pub PqIK as "pqIK"<MlKem768, ChaChaPoly, Sha256> {
        <- s
        ...
        -> skem, e, s [8]
        <- ekem, skem [8]
    }
}

hiss::noise! {
    pub PqXX as "pqXX"<MlKem768, ChaChaPoly, Sha256> {
        -> e [8]
        <- ekem, s [8]
        -> skem, s [8]
        <- skem [8]
    }
}

hiss::noise! {
    pub PqNN as "pqNN"<MlKem768, ChaChaPoly, Sha256> {
        -> e
        <- ekem
    }
}

hiss::noise! {
    pub PqNK as "pqNK"<MlKem768, ChaChaPoly, Sha256> {
        <- s
        ...
        -> skem, e
        <- ekem
    }
}

hiss::noise! {
    pub PqIN as "pqIN"<MlKem768, ChaChaPoly, Sha256> {
        -> e, s
        <- ekem, skem
    }
}

hiss::noise! {
    pub PqIKpsk1 as "pqIKpsk1"<MlKem768, ChaChaPoly, Sha256> {
        <- s
        ...
        -> skem, e, s, psk
        <- ekem, skem
    }
}

type Prov = EphemeralOnly<StdRng>;

fn prov(seed: u64) -> Prov {
    EphemeralOnly::new(StdRng::seed_from_u64(seed))
}

fn pair(seed: u64) -> (MlKem768PrivateKey, MlKem768PublicKey) {
    let mut p = prov(seed);
    let k = CryptoKeyProvider::<MlKem768>::generate_static_key(&mut p).unwrap();
    let pk = k.public_key().clone();
    (k, pk)
}

/// A completed pqIK: initiator transport, responder pending, the claimed
/// msg-1 payload.
fn pq_ik_pending() -> (Transport<PqIK>, PendingTransport<PqIK>, Claimed<[u8; 8]>) {
    let (i_s, _) = pair(10);
    let (r_s, r_pub) = pair(11);
    let (m1, hs) = PqIK::initiator(prov(1), PRO, r_pub)
        .write_message_1(i_s, &[7; 8])
        .unwrap();
    let (p1, rs) = PqIK::responder(prov(2), PRO, r_s)
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let (m2, pending) = rs.write_message_2(&[8; 8]).unwrap();
    let (_, it) = hs.read_message_2(&m2).unwrap();
    (it, pending, p1)
}

// ── Tampering ───────────────────────────────────────────────────────

/// Every byte of both pqIK messages, flipped one at a time, fails the
/// read. The ciphertexts, the encrypted static and the payload fail as
/// `DecryptionFailed`; a flipped clear ephemeral key fails either its
/// validation (an unreduced coefficient) or, as a different key, the tag.
#[test]
fn every_byte_of_pq_ik_is_authenticated() {
    let (i_s, _) = pair(10);
    let (r_s, r_pub) = pair(11);
    let (m1, hs) = PqIK::initiator(prov(1), PRO, r_pub.clone())
        .write_message_1(i_s, &[7; 8])
        .unwrap();
    let mut invalid_key = 0;
    for i in 0..m1.len() {
        let mut bad = m1;
        bad[i] ^= 0x01;
        let (r_s, _) = pair(11);
        let err = PqIK::responder(prov(2), PRO, r_s)
            .unwrap()
            .read_message_1(&bad)
            .err()
            .unwrap_or_else(|| panic!("msg1 byte {i} not authenticated"));
        let in_e = (1088..1088 + 1184).contains(&i);
        match err {
            HandshakeError::DecryptionFailed => {}
            HandshakeError::InvalidPublicKey(_) if in_e => invalid_key += 1,
            other => panic!("msg1 byte {i}: unexpected {other:?}"),
        }
    }
    assert!(invalid_key > 0, "some e flips must be caught as unreduced");

    drop(hs);
    let (_, rs) = PqIK::responder(prov(2), PRO, r_s)
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let (m2, _pending) = rs.write_message_2(&[8; 8]).unwrap();
    for i in 0..m2.len() {
        let mut bad = m2;
        bad[i] ^= 0x80;
        // A fresh initiator per attempt: replay msg 1 with the same coins.
        let (i_s, _) = pair(10);
        let (_, hs) = PqIK::initiator(prov(1), PRO, r_pub.clone())
            .write_message_1(i_s, &[7; 8])
            .unwrap();
        match hs.read_message_2(&bad) {
            Err(HandshakeError::DecryptionFailed) => {}
            Err(other) => panic!("msg2 byte {i}: unexpected {other:?}"),
            Ok(_) => panic!("msg2 byte {i} not authenticated"),
        }
    }
}

/// pqXX's first message travels in the clear (no key yet), so a flip there
/// is caught either at once (an unreduced ephemeral key) or by the first
/// authenticated read after it; every later message is authenticated
/// where it is read.
#[test]
fn pq_xx_tamper_sweep() {
    let run = |tamper: Option<(usize, usize)>| -> Result<(), HandshakeError> {
        let flip = |msg: usize, bytes: &mut [u8]| {
            if let Some((m, i)) = tamper
                && m == msg
            {
                bytes[i] ^= 0x04;
            }
        };
        let (i_s, _) = pair(20);
        let (r_s, _) = pair(21);
        let (mut m1, hs) = PqXX::initiator(prov(3), PRO).write_message_1(&[1; 8])?;
        flip(1, &mut m1);
        let (_, rs) = PqXX::responder(prov(4), PRO).read_message_1(&m1)?;
        let (mut m2, rs) = rs.write_message_2(r_s, &[2; 8])?;
        flip(2, &mut m2);
        let (_, hs) = hs.read_message_2(&m2)?;
        let (mut m3, hs) = hs.write_message_3(i_s, &[3; 8])?;
        flip(3, &mut m3);
        let (_, rs) = rs.read_message_3(&m3)?;
        let (mut m4, _pending) = rs.write_message_4(&[4; 8])?;
        flip(4, &mut m4);
        let _ = hs.read_message_4(&m4)?;
        Ok(())
    };
    run(None).unwrap();
    for (msg, len) in [
        (1, PqXX::MSG1_SIZE),
        (2, PqXX::MSG2_SIZE),
        (3, PqXX::MSG3_SIZE),
        (4, PqXX::MSG4_SIZE),
    ] {
        for i in (0..len).step_by(7).chain([len - 1]) {
            assert!(run(Some((msg, i))).is_err(), "msg{msg} byte {i} accepted");
        }
    }
}

// ── Keys ────────────────────────────────────────────────────────────

/// An unreduced coefficient: the first 12-bit coefficient set to 4095.
fn unreduce(bytes: &mut [u8]) {
    bytes[0] = 0xFF;
    bytes[1] |= 0x0F;
}

#[test]
fn unreduced_clear_ephemeral_is_rejected() {
    let (mut m1, _) = PqNN::initiator(prov(1), PRO).write_message_1().unwrap();
    unreduce(&mut m1[..1184]);
    let err = PqNN::responder(prov(2), PRO)
        .read_message_1(&m1)
        .err()
        .unwrap();
    assert!(
        matches!(err, HandshakeError::InvalidPublicKey(_)),
        "{err:?}"
    );
    let source = err.source().unwrap().downcast_ref::<MlKemError>().unwrap();
    assert!(matches!(source, MlKemError::PublicKeyNotReduced));
}

#[test]
fn unreduced_static_is_rejected() {
    // pqIN's `s` travels in the clear (no key before it), so the reader's
    // validation of a static key can be reached by editing the bytes.
    let (i_s, _) = pair(5);
    let (mut m1, _) = PqIN::initiator(prov(1), PRO).write_message_1(i_s).unwrap();
    unreduce(&mut m1[1184..2368]);
    let err = PqIN::responder(prov(2), PRO)
        .read_message_1(&m1)
        .err()
        .unwrap();
    assert!(
        matches!(err, HandshakeError::InvalidPublicKey(_)),
        "{err:?}"
    );
}

#[test]
fn configured_keys_are_validated_when_typed() {
    // A configured `rs` is a typed key: it cannot exist unvalidated.
    assert!(matches!(
        MlKem768PublicKey::from_bytes(&[0; 1183]),
        Err(MlKemError::InvalidPublicKeyLength)
    ));
    assert!(matches!(
        MlKem1024PublicKey::from_bytes(&[0; 1184]),
        Err(MlKemError::InvalidPublicKeyLength)
    ));
    let mut bytes = pair(1).1.as_ref().to_vec();
    unreduce(&mut bytes);
    assert!(matches!(
        MlKem768PublicKey::from_bytes(&bytes),
        Err(MlKemError::PublicKeyNotReduced)
    ));
}

#[test]
fn wrong_psk_fails_the_first_tag() {
    let (i_s, _) = pair(10);
    let (r_s, r_pub) = pair(11);
    let (m1, _) = PqIKpsk1::initiator(prov(1), PRO, r_pub)
        .write_message_1(i_s, &Psk::from_bytes([1; 32]))
        .unwrap();
    let err = PqIKpsk1::responder(prov(2), PRO, r_s)
        .unwrap()
        .read_message_1(&m1, &Psk::from_bytes([2; 32]))
        .err()
        .unwrap();
    assert!(matches!(err, HandshakeError::DecryptionFailed));
}

// ── Hash mismatch ───────────────────────────────────────────────────

hiss::noise! {
    pub PqNN384 as "pqNN"<MlKem768, ChaChaPoly, Sha384> {
        -> e
        <- ekem
    }
}

hiss::noise! {
    pub PqNN512 as "pqNN"<MlKem768, ChaChaPoly, Sha512> {
        -> e
        <- ekem
    }
}

/// A `Sha384` initiator and a `Sha512` responder, with the same cipher and
/// the same coins, do not complete: message 1 carries no tag, and the read
/// of message 2 fails on its tag. The same coins over `Sha384` on both
/// sides complete, so the hash is what differs.
#[test]
fn sha384_and_sha512_parties_do_not_complete() {
    let (m1, hs) = PqNN384::initiator(prov(1), PRO).write_message_1().unwrap();
    let (m2, _) = PqNN512::responder(prov(2), PRO)
        .read_message_1(&m1)
        .unwrap()
        .write_message_2()
        .unwrap();
    let err = hs.read_message_2(&m2).err().unwrap();
    assert!(matches!(err, HandshakeError::DecryptionFailed), "{err:?}");

    let (m1, hs) = PqNN384::initiator(prov(1), PRO).write_message_1().unwrap();
    let (m2, _) = PqNN384::responder(prov(2), PRO)
        .read_message_1(&m1)
        .unwrap()
        .write_message_2()
        .unwrap();
    assert!(hs.read_message_2(&m2).is_ok());
}

// ── Provider faults ─────────────────────────────────────────────────

#[derive(Debug)]
struct Boom;
impl std::fmt::Display for Boom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("provider fault")
    }
}
impl std::error::Error for Boom {}

#[derive(Debug)]
enum WrapError {
    Inner(MlKemError),
    Boom(Boom),
}
impl std::fmt::Display for WrapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inner(e) => e.fmt(f),
            Self::Boom(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for WrapError {}

/// A provider that is honest except where told otherwise.
struct Wrap {
    inner: Prov,
    /// Every decapsulation fails with a provider error.
    fail_decaps: bool,
    /// Only decapsulations with the static key whose public half this is
    /// fail (an enclave-held static beside software ephemerals).
    fail_static: Option<MlKem768PublicKey>,
    /// Claim `victim` as the public half of `own` (a forger's static).
    forge: Option<(MlKem768PublicKey, MlKem768PublicKey)>,
}

impl Wrap {
    fn honest(seed: u64) -> Self {
        Self {
            inner: prov(seed),
            fail_decaps: false,
            fail_static: None,
            forge: None,
        }
    }
}

impl CryptoKeyProvider<MlKem768> for Wrap {
    type Error = WrapError;
    type PrivateKey = MlKem768PrivateKey;
    fn public_key(&self, key: &MlKem768PrivateKey) -> Result<MlKem768PublicKey, WrapError> {
        let real = CryptoKeyProvider::<MlKem768>::public_key(&self.inner, key)
            .map_err(WrapError::Inner)?;
        match &self.forge {
            Some((own, victim)) if *own == real => Ok(victim.clone()),
            _ => Ok(real),
        }
    }
    fn generate_static_key(&mut self) -> Result<MlKem768PrivateKey, WrapError> {
        CryptoKeyProvider::<MlKem768>::generate_static_key(&mut self.inner)
            .map_err(WrapError::Inner)
    }
    fn generate_ephemeral_key(&mut self) -> Result<MlKem768PrivateKey, WrapError> {
        CryptoKeyProvider::<MlKem768>::generate_ephemeral_key(&mut self.inner)
            .map_err(WrapError::Inner)
    }
}

impl KemProvider<MlKem768> for Wrap {
    fn encapsulate(
        &mut self,
        peer: &MlKem768PublicKey,
    ) -> Result<(MlKem768Ciphertext, <MlKem768 as KemCurve>::SharedSecret), WrapError> {
        KemProvider::<MlKem768>::encapsulate(&mut self.inner, peer).map_err(WrapError::Inner)
    }
    fn decapsulate(
        &self,
        key: &MlKem768PrivateKey,
        ciphertext: &MlKem768Ciphertext,
    ) -> Result<<MlKem768 as KemCurve>::SharedSecret, WrapError> {
        if self.fail_decaps || self.fail_static.as_ref() == Some(key.public_key()) {
            return Err(WrapError::Boom(Boom));
        }
        KemProvider::<MlKem768>::decapsulate(&self.inner, key, ciphertext).map_err(WrapError::Inner)
    }
}

/// A KEM provider error while reading is `HandshakeError::Crypto`, carrying
/// the provider's own error as its source, whether it comes from the
/// ephemeral (`ekem`) or the static (`skem`) decapsulation; a failed tag is
/// still `DecryptionFailed`, with no source.
#[test]
fn kem_provider_errors_are_distinct_from_a_bad_tag() {
    // A genuine tag failure, for reference.
    let (mut m1, _) = PqNK::initiator(prov(1), PRO, pair(11).1)
        .write_message_1()
        .unwrap();
    let last = m1.len() - 1;
    m1[last] ^= 1;
    let tag_failure = PqNK::responder(prov(2), PRO, pair(11).0)
        .unwrap()
        .read_message_1(&m1)
        .err()
        .unwrap();
    assert!(matches!(tag_failure, HandshakeError::DecryptionFailed));
    assert!(tag_failure.source().is_none());

    // `skem`: the responder's static decapsulation fails.
    let (m1, _) = PqNK::initiator(Wrap::honest(1), PRO, pair(11).1)
        .write_message_1()
        .unwrap();
    let mut failing = Wrap::honest(2);
    failing.fail_decaps = true;
    let skem_failure = PqNK::responder(failing, PRO, pair(11).0)
        .unwrap()
        .read_message_1(&m1)
        .err()
        .unwrap();

    // `ekem`: the initiator's ephemeral decapsulation fails.
    let rs = PqNK::responder(Wrap::honest(2), PRO, pair(11).0)
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let (m2, _) = rs.write_message_2().unwrap();
    let mut failing = Wrap::honest(1);
    failing.fail_decaps = true;
    let (_, hs) = PqNK::initiator(failing, PRO, pair(11).1)
        .write_message_1()
        .unwrap();
    let ekem_failure = hs.read_message_2(&m2).err().unwrap();

    for e in [&skem_failure, &ekem_failure] {
        assert!(matches!(e, HandshakeError::Crypto(_)), "{e:?}");
        let source = e.source().expect("the provider's error is the source");
        assert!(matches!(
            source.downcast_ref::<WrapError>(),
            Some(WrapError::Boom(_))
        ));
        assert_ne!(e.to_string(), tag_failure.to_string());
        assert_eq!(e.to_string(), "crypto operation failed");
    }
}

/// A responder whose provider fails transiently on message 1 retries by
/// reading the same message with a fresh responder state: the handshake then
/// completes as if the fault never happened.
#[test]
fn a_transient_decapsulation_fault_is_retried_with_a_fresh_responder() {
    let (r_static, r_pub) = pair(11);
    let (m1, ini) = PqNK::initiator(Wrap::honest(1), PRO, r_pub)
        .write_message_1()
        .unwrap();
    let mut failing = Wrap::honest(2);
    failing.fail_decaps = true;
    let first = PqNK::responder(failing, PRO, r_static.duplicate())
        .unwrap()
        .read_message_1(&m1);
    assert!(matches!(first, Err(HandshakeError::Crypto(_))));
    // Retry: a new responder state over the same static, the same bytes.
    let rs = PqNK::responder(Wrap::honest(3), PRO, r_static)
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let (m2, mut r_tr) = rs.write_message_2().unwrap();
    let mut i_tr = ini.read_message_2(&m2).unwrap();
    let mut ct = [0u8; 2 + 16];
    let n = i_tr.send(b"hi", &mut ct).unwrap();
    let mut pt = [0u8; 2];
    assert_eq!(r_tr.receive(&ct[..n], &mut pt).unwrap(), 2);
}

/// A static-key decapsulation fault in a later message is `Crypto` too, but
/// it cannot be retried by re-reading: the state that read it is consumed,
/// and a new state expects message 1. The handshake restarts from message 1.
#[test]
fn a_static_key_fault_after_message_1_restarts_the_handshake() {
    // pqIK initiator, message 2 `ekem, skem`: the `skem` is decapsulated with
    // the initiator's static key; the `ekem` before it already used and
    // destroyed the ephemeral.
    let (i_static, i_pub) = pair(10);
    let (r_static, r_pub) = pair(11);
    let mut enclave = Wrap::honest(1);
    enclave.fail_static = Some(i_pub.clone());
    let (m1, ini) = PqIK::initiator(enclave, PRO, r_pub.clone())
        .write_message_1(i_static.duplicate(), &[7; 8])
        .unwrap();
    let (_p1, rs) = PqIK::responder(prov(2), PRO, r_static.duplicate())
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let (m2, _pending) = rs.write_message_2(&[8; 8]).unwrap();
    let Err(HandshakeError::Crypto(source)) = ini.read_message_2(&m2) else {
        panic!("a static-key fault at message 2 is Crypto");
    };
    assert!(matches!(
        source.downcast_ref::<WrapError>(),
        Some(WrapError::Boom(_))
    ));
    // Restart: a fresh initiation, a fresh responder, the same statics.
    let (m1, ini) = PqIK::initiator(Wrap::honest(3), PRO, r_pub)
        .write_message_1(i_static, &[7; 8])
        .unwrap();
    let (_p1, rs) = PqIK::responder(prov(4), PRO, r_static)
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let (m2, _pending) = rs.write_message_2(&[8; 8]).unwrap();
    assert!(ini.read_message_2(&m2).is_ok());

    // pqXX responder, message 3 `skem, s`: the `skem` is to the responder's
    // static, read after two messages.
    let (i_static, _) = pair(20);
    let (r_static, r_pub) = pair(21);
    let mut enclave = Wrap::honest(5);
    enclave.fail_static = Some(r_pub);
    let (m1, ih) = PqXX::initiator(prov(6), PRO)
        .write_message_1(&[1; 8])
        .unwrap();
    let (_, rh) = PqXX::responder(enclave, PRO).read_message_1(&m1).unwrap();
    let (m2, rh) = rh.write_message_2(r_static.duplicate(), &[2; 8]).unwrap();
    let (_, ih) = ih.read_message_2(&m2).unwrap();
    let (m3, _ih) = ih.write_message_3(i_static.duplicate(), &[3; 8]).unwrap();
    let Err(HandshakeError::Crypto(_)) = rh.read_message_3(&m3) else {
        panic!("a static-key fault at message 3 is Crypto");
    };
    // Restart from message 1.
    let (m1, ih) = PqXX::initiator(prov(7), PRO)
        .write_message_1(&[1; 8])
        .unwrap();
    let (_, rh) = PqXX::responder(Wrap::honest(8), PRO)
        .read_message_1(&m1)
        .unwrap();
    let (m2, rh) = rh.write_message_2(r_static, &[2; 8]).unwrap();
    let (_, ih) = ih.read_message_2(&m2).unwrap();
    let (m3, ih) = ih.write_message_3(i_static, &[3; 8]).unwrap();
    let (_, rh) = rh.read_message_3(&m3).unwrap();
    let (m4, _r_tr) = rh.write_message_4(&[4; 8]).unwrap();
    assert!(ih.read_message_4(&m4).is_ok());
}

// ── Deferred authentication ─────────────────────────────────────────

/// A forger that knows only the victim's *public* static key can make the
/// responder complete — into a `PendingTransport` whose claimed static is
/// the victim's — but cannot follow the handshake, and nothing it sends
/// confirms.
#[test]
fn a_forged_initiator_never_confirms() {
    let (_, victim_pub) = pair(30);
    let (forger_s, forger_pub) = pair(31);
    let (r_s, r_pub) = pair(32);

    let mut forger = Wrap::honest(33);
    forger.forge = Some((forger_pub, victim_pub.clone()));
    let (m1, forger_hs) = PqIK::initiator(forger, PRO, r_pub)
        .write_message_1(forger_s, &[0xEE; 8])
        .unwrap();

    let (p1, rs) = PqIK::responder(prov(34), PRO, r_s)
        .unwrap()
        .read_message_1_with(&m1, |claimed| {
            // The hook sees the victim's key: a claim, nothing more.
            assert_eq!(*claimed.unverified(), &victim_pub);
            Ok(())
        })
        .unwrap();
    let (m2, mut pending) = rs.write_message_2(&[0; 8]).unwrap();
    assert_eq!(*pending.claimed_static().unverified(), &victim_pub);

    // The forger cannot decapsulate the `skem` to the victim: its read of
    // message 2 fails, so it has no transport keys.
    assert!(matches!(
        forger_hs.read_message_2(&m2),
        Err(HandshakeError::DecryptionFailed)
    ));

    // What the pending side sends is unreadable to the forger, and nothing
    // the forger can produce confirms: garbage, a record of another
    // genuine session, a record of the right length.
    let mut wire = [0u8; 64];
    let _ = pending.send(b"secret", &mut wire).unwrap();
    let (mut other_it, _, _) = pq_ik_pending();
    let n = other_it.send(b"confirm", &mut wire).unwrap();
    let mut out = [0u8; 64];
    match pending.confirm(&wire[..n], &mut out) {
        Err(ConfirmError::Failed(HandshakeError::DecryptionFailed)) => {}
        Err(e) => panic!("unexpected {e:?}"),
        Ok(_) => panic!("a foreign record confirmed"),
    }
    // The claimed payload stays a claim: nothing can vouch for it.
    let _ = p1.into_unverified();

    // Control: the same flow with the genuine key pair confirms.
    let (it, pending, p1) = pq_ik_pending();
    let mut it = it;
    let n = it.send(b"confirm", &mut wire).unwrap();
    let (_, rt) = pending.confirm(&wire[..n], &mut out).unwrap();
    assert_eq!(rt.vouch(p1).unwrap(), [7; 8]);
}

#[test]
fn confirm_rejects_garbage_and_consumes_the_pending_transport() {
    for record in [vec![0u8; 0], vec![0u8; 15], vec![0xA5u8; 40], vec![0u8; 16]] {
        let (_, pending, _) = pq_ik_pending();
        let mut out = [0u8; 64];
        match pending.confirm(&record, &mut out) {
            Err(ConfirmError::Failed(HandshakeError::DecryptionFailed)) => {}
            other => panic!("record of {} bytes: {:?}", record.len(), other.map(|r| r.0)),
        }
    }
    let (_, pending, _) = pq_ik_pending();
    let mut out = vec![0u8; 70_000];
    match pending.confirm(&vec![0u8; 65_536], &mut out) {
        Err(ConfirmError::Failed(HandshakeError::MessageTooLong { len: 65_536 })) => {}
        other => panic!("{:?}", other.map(|r| r.0)),
    }
    // An over-long record is terminal even when the buffer is also too
    // small for it: the record, not the buffer, is what is wrong.
    let (_, pending, _) = pq_ik_pending();
    let mut small = [0u8; 16];
    match pending.confirm(&vec![0u8; 65_536], &mut small) {
        Err(ConfirmError::Failed(HandshakeError::MessageTooLong { len: 65_536 })) => {}
        other => panic!("{:?}", other.map(|r| r.0)),
    }
}

#[test]
fn confirm_with_a_small_buffer_hands_the_state_back() {
    let (mut it, pending, p1) = pq_ik_pending();
    let mut wire = [0u8; 64];
    let n = it.send(b"twelve bytes", &mut wire).unwrap();
    let mut small = [0u8; 11];
    let pending = match pending.confirm(&wire[..n], &mut small) {
        Err(ConfirmError::Retry { pending, error, .. }) => {
            assert!(matches!(
                error,
                HandshakeError::OutputBufferTooSmall {
                    needed: 12,
                    actual: 11
                }
            ));
            pending
        }
        other => panic!("{:?}", other.map(|r| r.0)),
    };
    // The record was not consumed: the same record confirms on retry.
    let mut out = [0u8; 12];
    let (m, rt) = pending.confirm(&wire[..n], &mut out).unwrap();
    assert_eq!(&out[..m], b"twelve bytes");
    assert_eq!(rt.vouch(p1).unwrap(), [7; 8]);
}

#[test]
fn confirm_error_converts_and_displays() {
    let (_, pending, _) = pq_ik_pending();
    let err = pending.confirm(&[0u8; 20], &mut [0u8; 3]).err().unwrap();
    assert_eq!(err.to_string(), "confirmation not attempted, retry");
    assert!(err.source().is_some());
    assert!(format!("{err:?}").contains("claimed, not yet confirmed"));
    let plain: HandshakeError = err.into();
    assert!(matches!(plain, HandshakeError::OutputBufferTooSmall { .. }));

    let (_, pending, _) = pq_ik_pending();
    let err = pending.confirm(&[0u8; 20], &mut [0u8; 4096]).err().unwrap();
    assert_eq!(err.to_string(), "peer not confirmed");
    assert!(err.source().is_some());
    assert!(matches!(err.error(), HandshakeError::DecryptionFailed));
}

#[test]
fn vouch_only_for_its_own_handshake() {
    let (mut it_a, pending_a, p1_a) = pq_ik_pending();
    let (_, _, p1_b) = pq_ik_pending();
    let mut wire = [0u8; 64];
    let n = it_a.send(b"", &mut wire).unwrap();
    let (_, rt_a) = pending_a.confirm(&wire[..n], &mut []).unwrap();
    assert!(matches!(
        rt_a.vouch(p1_b),
        Err(HandshakeError::UnrelatedClaim)
    ));
    assert_eq!(rt_a.vouch(p1_a).unwrap(), [7; 8]);
}

#[test]
fn an_unverified_transport_vouches_for_nothing() {
    let (_, pending, p1) = pq_ik_pending();
    let claimed_key = pending.claimed_static().unverified().as_ref().to_vec();
    let rt = pending.into_unverified();
    assert_eq!(rt.remote_static().unwrap().as_ref(), &claimed_key[..]);
    assert!(matches!(rt.vouch(p1), Err(HandshakeError::UnrelatedClaim)));
}

#[test]
fn pending_transport_debug_hides_the_key() {
    let (_, pending, p1) = pq_ik_pending();
    let shown = format!("{pending:?}");
    assert!(shown.contains("claimed"), "{shown}");
    assert!(shown.len() < 100, "{shown}");
    assert!(format!("{p1:?}").starts_with("Claimed { unverified:"));
}

// ── Coins, sizes, names ─────────────────────────────────────────────

/// The initiator of pqNN draws exactly `d` then `z` (64 bytes) and the
/// responder exactly `m` (32 bytes) — `ScriptedRng` panics past its script.
#[test]
fn coin_order_is_d_z_then_m() {
    let d = [0x11u8; 32];
    let z = [0x22u8; 32];
    let m = [0x33u8; 32];
    let (m1, hs) = PqNN::initiator(EphemeralOnly::new(ScriptedRng::new(&[&d, &z])), PRO)
        .write_message_1()
        .unwrap();
    let mut seed = [0u8; 64];
    seed[..32].copy_from_slice(&d);
    seed[32..].copy_from_slice(&z);
    let expected = MlKem768PrivateKey::from_seed(&seed).unwrap();
    assert_eq!(&m1[..], expected.public_key().as_ref());
    let (m2, mut rt) = PqNN::responder(EphemeralOnly::new(ScriptedRng::new(&[&m])), PRO)
        .read_message_1(&m1)
        .unwrap()
        .write_message_2()
        .unwrap();
    let mut it = hs.read_message_2(&m2).unwrap();
    let mut wire = [0u8; 32];
    let n = rt.send(b"ok", &mut wire).unwrap();
    assert_eq!(it.receive(&wire[..n], &mut [0u8; 2]).unwrap(), 2);
}

macro_rules! sizes {
    ($m:ident, $kem:ident, [$($size:expr),* $(,)?]) => {
        // Only the size consts are used here.
        #[allow(dead_code)]
        mod $m {
            use hiss::noise::{ChaChaPoly, Sha512, $kem};
            hiss::noise! { pub PqN as "pqN"<$kem, ChaChaPoly, Sha512> { <- s ... -> skem } }
            hiss::noise! { pub PqNN as "pqNN"<$kem, ChaChaPoly, Sha512> { -> e <- ekem } }
            hiss::noise! { pub PqNK as "pqNK"<$kem, ChaChaPoly, Sha512> { <- s ... -> skem, e <- ekem } }
            hiss::noise! { pub PqNX as "pqNX"<$kem, ChaChaPoly, Sha512> { -> e <- ekem, s -> skem } }
            hiss::noise! { pub PqKN as "pqKN"<$kem, ChaChaPoly, Sha512> { -> s ... -> e <- ekem, skem } }
            hiss::noise! { pub PqKK as "pqKK"<$kem, ChaChaPoly, Sha512> { -> s <- s ... -> skem, e <- ekem, skem } }
            hiss::noise! { pub PqKX as "pqKX"<$kem, ChaChaPoly, Sha512> { -> s ... -> e <- ekem, skem, s -> skem } }
            hiss::noise! { pub PqXN as "pqXN"<$kem, ChaChaPoly, Sha512> { -> e <- ekem -> s <- skem } }
            hiss::noise! { pub PqXK as "pqXK"<$kem, ChaChaPoly, Sha512> { <- s ... -> skem, e <- ekem -> s <- skem } }
            hiss::noise! { pub PqXX as "pqXX"<$kem, ChaChaPoly, Sha512> { -> e <- ekem, s -> skem, s <- skem } }
            hiss::noise! { pub PqIN as "pqIN"<$kem, ChaChaPoly, Sha512> { -> e, s <- ekem, skem } }
            hiss::noise! { pub PqIK as "pqIK"<$kem, ChaChaPoly, Sha512> { <- s ... -> skem, e, s <- ekem, skem } }
            hiss::noise! { pub PqIX as "pqIX"<$kem, ChaChaPoly, Sha512> { -> e, s <- ekem, skem, s -> skem } }
            hiss::noise! { pub PqIKpsk1 as "pqIKpsk1"<$kem, ChaChaPoly, Sha512> { <- s ... -> skem, e, s, psk <- ekem, skem } }

            #[test]
            fn sizes_match_the_specification() {
                let measured: Vec<usize> = vec![
                    PqN::MSG1_SIZE,
                    PqNN::MSG1_SIZE, PqNN::MSG2_SIZE,
                    PqNK::MSG1_SIZE, PqNK::MSG2_SIZE,
                    PqNX::MSG1_SIZE, PqNX::MSG2_SIZE, PqNX::MSG3_SIZE,
                    PqKN::MSG1_SIZE, PqKN::MSG2_SIZE,
                    PqKK::MSG1_SIZE, PqKK::MSG2_SIZE,
                    PqKX::MSG1_SIZE, PqKX::MSG2_SIZE, PqKX::MSG3_SIZE,
                    PqXN::MSG1_SIZE, PqXN::MSG2_SIZE, PqXN::MSG3_SIZE, PqXN::MSG4_SIZE,
                    PqXK::MSG1_SIZE, PqXK::MSG2_SIZE, PqXK::MSG3_SIZE, PqXK::MSG4_SIZE,
                    PqXX::MSG1_SIZE, PqXX::MSG2_SIZE, PqXX::MSG3_SIZE, PqXX::MSG4_SIZE,
                    PqIN::MSG1_SIZE, PqIN::MSG2_SIZE,
                    PqIK::MSG1_SIZE, PqIK::MSG2_SIZE,
                    PqIX::MSG1_SIZE, PqIX::MSG2_SIZE, PqIX::MSG3_SIZE,
                    PqIKpsk1::MSG1_SIZE, PqIKpsk1::MSG2_SIZE,
                ];
                assert_eq!(measured, vec![$($size),*]);
            }
        }
    };
}

// docs/pqnoise.md § Message sizes (ChaChaPoly or AESGCM, empty payloads).
sizes!(
    sizes_768,
    MlKem768,
    [
        1104, 1184, 1104, 2288, 1104, 1184, 2304, 1120, 1184, 2208, 2288, 2208, 1184, 3408, 1120,
        1184, 1104, 1216, 1120, 2288, 1104, 1216, 1120, 1184, 2304, 2320, 1120, 2368, 2208, 3488,
        2208, 2368, 3408, 1120, 3488, 2208,
    ]
);
sizes!(
    sizes_1024,
    MlKem1024,
    [
        1584, 1568, 1584, 3152, 1584, 1568, 3168, 1600, 1568, 3168, 3152, 3168, 1568, 4752, 1600,
        1568, 1584, 1600, 1600, 3152, 1584, 1600, 1600, 1568, 3168, 3184, 1600, 3136, 3168, 4736,
        3168, 3136, 4752, 1600, 4736, 3168,
    ]
);

#[test]
fn noise_message_size_knows_the_kem_tokens() {
    use hiss::noise_message_size;
    const PQ_IK_MSG1: usize = noise_message_size!(
        curve: MlKem768,
        cipher: ChaChaPoly,
        has_psk: false,
        keyed: false,
        tokens: [Skem, E, S],
    );
    assert_eq!(PQ_IK_MSG1, 3488);
    const PQ_KX_MSG2: usize = noise_message_size!(
        curve: MlKem1024,
        cipher: ChaChaPoly,
        has_psk: false,
        keyed: false,
        tokens: [Ekem, Skem, S],
    );
    assert_eq!(PQ_KX_MSG2, 4752);
}

#[test]
fn protocol_names_and_constants() {
    assert_eq!(
        Noise::<pq::PqXX, MlKem768, ChaChaPoly, Sha256>::new().to_string(),
        "Noise_pqXX_MLKEM768_ChaChaPoly_SHA256"
    );
    assert_eq!(
        Noise::<pq::PqIKpsk1, MlKem1024, ChaChaPoly, Sha512>::new().to_string(),
        "Noise_pqIKpsk1_MLKEM1024_ChaChaPoly_SHA512"
    );
    type N768 = Noise<pq::PqIK, MlKem768, ChaChaPoly, Sha256>;
    assert_eq!(N768::PUBLIC_KEY_SIZE, 1184);
    assert_eq!(N768::CIPHERTEXT_SIZE, 1088);
    assert_eq!(N768::NUM_MESSAGES, 2);
    type N1024 = Noise<pq::PqXX, MlKem1024, ChaChaPoly, Sha256>;
    assert_eq!(N1024::CIPHERTEXT_SIZE, 1568);
    assert_eq!(N1024::NUM_MESSAGES, 4);
    type N384 = Noise<pq::PqXX, MlKem768, ChaChaPoly, Sha384>;
    assert_eq!(
        N384::new().to_string(),
        "Noise_pqXX_MLKEM768_ChaChaPoly_SHA384"
    );
    assert_eq!(N384::HASH_LEN, 48);
}
