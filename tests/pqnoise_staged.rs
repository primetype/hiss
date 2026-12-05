//! The staged first-message read of pqIK and pqIKpsk1:
//! `read_message_1_intro`, which pays the `skem` decapsulation with the
//! responder's static key and returns the claimed static, and `complete`,
//! which takes pqIKpsk1's PSK and reads the tail. Which KEM operations each
//! stage performs, where a fault or a tampered byte fails, that the two
//! calls give exactly what the one-shot read gives, and that completing
//! proves nothing about the peer.

use std::cell::Cell;
use std::error::Error as _;
use std::rc::Rc;

use hiss::curve::mlkem::{
    Error as MlKemError, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey,
    MlKem1024PrivateKey, MlKem1024PublicKey,
};
use hiss::noise::{
    Blake2b, ChaChaPoly, Claimed, HandshakeError, KemCurve, MlKem768, MlKem1024, PendingTransport,
    Transport,
};
use hiss::provider::{CryptoKeyProvider, EphemeralOnly, KemProvider};
use hiss::psk::Psk;
use rand::SeedableRng;
use rand::rngs::StdRng;

const PRO: &[u8] = b"hiss pqnoise staged";

hiss::noise! {
    pub PqIK as "pqIK"<MlKem768, ChaChaPoly, Blake2b> {
        <- s
        ...
        -> skem, e, s [8]
        <- ekem, skem
    }
}
hiss::noise! {
    pub PqIKpsk1 as "pqIKpsk1"<MlKem768, ChaChaPoly, Blake2b> {
        <- s
        ...
        -> skem, e, s, psk [8]
        <- ekem, skem
    }
}
hiss::noise! {
    pub PqIK1024 as "pqIK"<MlKem1024, ChaChaPoly, Blake2b> {
        <- s
        ...
        -> skem, e, s
        <- ekem, skem
    }
}
hiss::noise! {
    pub PqIKpsk1x1024 as "pqIKpsk1"<MlKem1024, ChaChaPoly, Blake2b> {
        <- s
        ...
        -> skem, e, s, psk [8]
        <- ekem, skem [4]
    }
}

type Prov = EphemeralOnly<StdRng>;

fn prov(seed: u64) -> Prov {
    EphemeralOnly::new(StdRng::seed_from_u64(seed))
}

fn keys(seed: u64) -> (MlKem768PrivateKey, MlKem768PublicKey) {
    let k = CryptoKeyProvider::<MlKem768>::generate_static_key(&mut prov(seed)).unwrap();
    let pk = k.public_key().clone();
    (k, pk)
}

fn keys1024(seed: u64) -> (MlKem1024PrivateKey, MlKem1024PublicKey) {
    let k = CryptoKeyProvider::<MlKem1024>::generate_static_key(&mut prov(seed)).unwrap();
    let pk = k.public_key().clone();
    (k, pk)
}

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

/// A software provider that counts its KEM calls, can fail every
/// decapsulation, and can claim another key as its static's public half (a
/// forger that holds only public keys).
struct Wrap {
    inner: Prov,
    decaps: Rc<Cell<u32>>,
    encaps: Rc<Cell<u32>>,
    fail_decaps: bool,
    /// Report `victim` as the public half of `own`.
    forge: Option<(MlKem768PublicKey, MlKem768PublicKey)>,
}

impl Wrap {
    fn new(seed: u64) -> Self {
        Self {
            inner: prov(seed),
            decaps: Rc::new(Cell::new(0)),
            encaps: Rc::new(Cell::new(0)),
            fail_decaps: false,
            forge: None,
        }
    }
    /// (decapsulations, encapsulations) so far.
    fn counts(&self) -> (Rc<Cell<u32>>, Rc<Cell<u32>>) {
        (self.decaps.clone(), self.encaps.clone())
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
        self.encaps.set(self.encaps.get() + 1);
        KemProvider::<MlKem768>::encapsulate(&mut self.inner, peer).map_err(WrapError::Inner)
    }
    fn decapsulate(
        &self,
        key: &MlKem768PrivateKey,
        ciphertext: &MlKem768Ciphertext,
    ) -> Result<<MlKem768 as KemCurve>::SharedSecret, WrapError> {
        self.decaps.set(self.decaps.get() + 1);
        if self.fail_decaps {
            return Err(WrapError::Boom(Boom));
        }
        KemProvider::<MlKem768>::decapsulate(&self.inner, key, ciphertext).map_err(WrapError::Inner)
    }
}

/// The initiator's first transport record confirms the pending responder.
fn confirm<P: hiss::noise::Protocol>(
    pending: PendingTransport<P>,
    initiator: &mut Transport<P>,
) -> Transport<P> {
    let mut wire = [0u8; 64];
    let n = initiator.send(b"confirm", &mut wire).unwrap();
    let mut out = [0u8; 64];
    let (m, transport) = pending
        .confirm(&wire[..n], &mut out)
        .map_err(HandshakeError::from)
        .unwrap();
    assert_eq!(&out[..m], b"confirm");
    transport
}

// ── What each stage pays ────────────────────────────────────────────

/// `intro` performs the one `skem` decapsulation with the static key and
/// nothing else; `complete` performs no KEM operation; `write_message_2`
/// then encapsulates twice (`ekem`, `skem`) — for both patterns. The
/// one-shot read pays the same single decapsulation.
#[test]
fn intro_pays_one_decapsulation_and_complete_none() {
    let (i_s, i_pub) = keys(1);
    let (r_s, r_pub) = keys(2);
    let psk = Psk::from_bytes([7; 32]);

    // pqIK.
    let (m1, ini) = PqIK::initiator(prov(3), PRO, r_pub.clone())
        .write_message_1(i_s.duplicate(), b"payload1")
        .unwrap();
    let rp = Wrap::new(4);
    let (decaps, encaps) = rp.counts();
    let count = || (decaps.get(), encaps.get());
    let rsp = PqIK::responder(rp, PRO, r_s.duplicate()).unwrap();
    assert_eq!(count(), (0, 0));
    let (claimed, mid) = rsp.read_message_1_intro(&m1).unwrap();
    assert_eq!(count(), (1, 0), "intro: the skem decapsulation, once");
    assert_eq!(claimed.unverified(), &i_pub);
    assert_eq!(mid.claimed_static().unverified(), &&i_pub);
    let (p1, rs2) = mid.complete().unwrap();
    assert_eq!(count(), (1, 0), "complete: no KEM operation");
    let (m2, pending) = rs2.write_message_2().unwrap();
    assert_eq!(count(), (1, 2), "message 2: ekem + skem");
    let mut it = ini.read_message_2(&m2).unwrap();
    // The claimed payload is released after confirmation, as with the
    // one-shot read.
    let rt = confirm(pending, &mut it);
    assert_eq!(rt.vouch(p1).unwrap(), *b"payload1");
    assert_eq!(rt.remote_static(), Some(&i_pub));

    // pqIKpsk1.
    let (m1, _) = PqIKpsk1::initiator(prov(5), PRO, r_pub.clone())
        .write_message_1(i_s.duplicate(), &psk, b"payload1")
        .unwrap();
    let rp = Wrap::new(6);
    let (decaps, encaps) = rp.counts();
    let count = || (decaps.get(), encaps.get());
    let (_, mid) = PqIKpsk1::responder(rp, PRO, r_s.duplicate())
        .unwrap()
        .read_message_1_intro(&m1)
        .unwrap();
    assert_eq!(count(), (1, 0), "intro: the skem decapsulation, once");
    let (_, rs2) = mid.complete(&psk).unwrap();
    assert_eq!(count(), (1, 0), "complete: the psk and the tail only");
    let _ = rs2.write_message_2().unwrap();
    assert_eq!(count(), (1, 2), "message 2: ekem + skem");

    // The one-shot read, for comparison: the same single decapsulation.
    let (m1, _) = PqIK::initiator(prov(7), PRO, r_pub)
        .write_message_1(i_s, b"payload1")
        .unwrap();
    let rp = Wrap::new(8);
    let (decaps, encaps) = rp.counts();
    let _ = PqIK::responder(rp, PRO, r_s)
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    assert_eq!((decaps.get(), encaps.get()), (1, 0));
}

/// The mid-state carries exactly the payload and its tag; every byte before
/// that is read by `intro`.
#[test]
fn the_intro_tail_is_the_payload_and_its_tag() {
    assert_eq!(PqIK::MSG1_INTRO_TAIL, 8 + 16);
    assert_eq!(PqIKpsk1::MSG1_INTRO_TAIL, 8 + 16);
    assert_eq!(PqIK1024::MSG1_INTRO_TAIL, 16);
    assert_eq!(PqIKpsk1x1024::MSG1_INTRO_TAIL, 8 + 16);
    // skem ciphertext (in clear: nothing keyed yet), e, s with its tag.
    assert_eq!(
        PqIK::MSG1_SIZE - PqIK::MSG1_INTRO_TAIL,
        1088 + 1184 + 1184 + 16
    );
    assert_eq!(
        PqIK1024::MSG1_SIZE - PqIK1024::MSG1_INTRO_TAIL,
        1568 + 1568 + 1568 + 16
    );
}

// ── The same transcript as the one-shot read ────────────────────────

/// Driven from the same coins, a staged responder and a one-shot responder
/// write the same message 2, reach the same handshake hash, and both confirm
/// on the initiator's first record — over both parameter sets, with and
/// without a PSK. A different transcript changes message 2's tag.
#[test]
fn the_staged_read_gives_the_one_shot_transcript() {
    let psk = Psk::from_bytes([9; 32]);

    // pqIK, ML-KEM-768.
    let (i_s, i_pub) = keys(10);
    let (r_s, r_pub) = keys(11);
    let run = |staged: bool| {
        let (m1, ini) = PqIK::initiator(prov(12), PRO, r_pub.clone())
            .write_message_1(i_s.duplicate(), b"payload1")
            .unwrap();
        let rsp = PqIK::responder(prov(13), PRO, r_s.duplicate()).unwrap();
        let (p1, rs2) = if staged {
            let (claimed, mid) = rsp.read_message_1_intro(&m1).unwrap();
            assert_eq!(claimed.unverified(), &i_pub);
            mid.complete().unwrap()
        } else {
            rsp.read_message_1(&m1).unwrap()
        };
        let (m2, pending) = rs2.write_message_2().unwrap();
        let mut it = ini.read_message_2(&m2).unwrap();
        let rt = confirm(pending, &mut it);
        assert_eq!(rt.session_id(), it.session_id());
        assert_eq!(rt.vouch(p1).unwrap(), *b"payload1");
        (m2, rt.session_id().as_bytes().to_vec())
    };
    let one_shot = run(false);
    assert_eq!(
        run(true),
        one_shot,
        "pqIK/768: message 2 and handshake hash"
    );

    // pqIKpsk1, ML-KEM-768.
    let run = |staged: bool| {
        let (m1, ini) = PqIKpsk1::initiator(prov(14), PRO, r_pub.clone())
            .write_message_1(i_s.duplicate(), &psk, b"payload1")
            .unwrap();
        let rsp = PqIKpsk1::responder(prov(15), PRO, r_s.duplicate()).unwrap();
        let (p1, rs2) = if staged {
            let (claimed, mid) = rsp.read_message_1_intro(&m1).unwrap();
            // The PSK is chosen by the claimed identity, after `intro`.
            assert_eq!(claimed.unverified(), &i_pub);
            mid.complete(&psk).unwrap()
        } else {
            rsp.read_message_1(&m1, &psk).unwrap()
        };
        let (m2, pending) = rs2.write_message_2().unwrap();
        let mut it = ini.read_message_2(&m2).unwrap();
        let rt = confirm(pending, &mut it);
        assert_eq!(rt.vouch(p1).unwrap(), *b"payload1");
        (m2, rt.session_id().as_bytes().to_vec())
    };
    let one_shot = run(false);
    assert_eq!(
        run(true),
        one_shot,
        "pqIKpsk1/768: message 2 and handshake hash"
    );

    // pqIK and pqIKpsk1, ML-KEM-1024.
    let (i_s, i_pub) = keys1024(16);
    let (r_s, r_pub) = keys1024(17);
    let run = |staged: bool| {
        let (m1, ini) = PqIK1024::initiator(prov(18), PRO, r_pub.clone())
            .write_message_1(i_s.duplicate())
            .unwrap();
        let rsp = PqIK1024::responder(prov(19), PRO, r_s.duplicate()).unwrap();
        let rs2 = if staged {
            let (claimed, mid) = rsp.read_message_1_intro(&m1).unwrap();
            assert_eq!(claimed.unverified(), &i_pub);
            mid.complete().unwrap()
        } else {
            rsp.read_message_1(&m1).unwrap()
        };
        let (m2, pending) = rs2.write_message_2().unwrap();
        let mut it = ini.read_message_2(&m2).unwrap();
        let rt = confirm(pending, &mut it);
        (m2.to_vec(), rt.session_id().as_bytes().to_vec())
    };
    let one_shot = run(false);
    assert_eq!(
        run(true),
        one_shot,
        "pqIK/1024: message 2 and handshake hash"
    );
    let run = |staged: bool| {
        let (m1, ini) = PqIKpsk1x1024::initiator(prov(20), PRO, r_pub.clone())
            .write_message_1(i_s.duplicate(), &psk, b"payload1")
            .unwrap();
        let rsp = PqIKpsk1x1024::responder(prov(21), PRO, r_s.duplicate()).unwrap();
        let (p1, rs2) = if staged {
            let (_, mid) = rsp.read_message_1_intro(&m1).unwrap();
            mid.complete(&psk).unwrap()
        } else {
            rsp.read_message_1(&m1, &psk).unwrap()
        };
        let (m2, pending) = rs2.write_message_2(b"two!").unwrap();
        let (p2, mut it) = ini.read_message_2(&m2).unwrap();
        assert_eq!(&p2, b"two!");
        let rt = confirm(pending, &mut it);
        assert_eq!(rt.vouch(p1).unwrap(), *b"payload1");
        (m2.to_vec(), rt.session_id().as_bytes().to_vec())
    };
    let one_shot = run(false);
    assert_eq!(
        run(true),
        one_shot,
        "pqIKpsk1/1024: message 2 and handshake hash"
    );
}

// ── Where a failure lands ───────────────────────────────────────────

/// A byte flipped in the tokens fails `intro` (`DecryptionFailed`, or
/// `InvalidPublicKey` for an unreduced ephemeral); one flipped in the tail
/// passes `intro` and fails `complete` with `DecryptionFailed`.
#[test]
fn tamper_fails_at_the_stage_that_reads_the_byte() {
    let (i_s, _) = keys(1);
    let (r_s, r_pub) = keys(2);
    let (m1, _) = PqIK::initiator(prov(3), PRO, r_pub)
        .write_message_1(i_s, b"payload1")
        .unwrap();
    let token_bytes = PqIK::MSG1_SIZE - PqIK::MSG1_INTRO_TAIL;
    let (mut at_intro, mut at_complete, mut invalid_key) = (0, 0, 0);
    for i in (0..PqIK::MSG1_SIZE)
        .step_by(7)
        .chain(token_bytes - 2..token_bytes + 2)
        .chain([PqIK::MSG1_SIZE - 1])
    {
        let mut m = m1;
        m[i] ^= 0x01;
        let rsp = PqIK::responder(prov(4), PRO, r_s.duplicate()).unwrap();
        match rsp.read_message_1_intro(&m) {
            Err(e) => {
                assert!(i < token_bytes, "byte {i} is in the tail but failed intro");
                let in_e = (1088..1088 + 1184).contains(&i);
                match e {
                    HandshakeError::DecryptionFailed => {}
                    HandshakeError::InvalidPublicKey(_) if in_e => invalid_key += 1,
                    other => panic!("byte {i}: unexpected {other:?}"),
                }
                at_intro += 1;
            }
            Ok((_, mid)) => {
                assert!(
                    i >= token_bytes,
                    "byte {i} is a token byte but intro passed"
                );
                assert!(matches!(
                    mid.complete(),
                    Err(HandshakeError::DecryptionFailed)
                ));
                at_complete += 1;
            }
        }
    }
    assert!(at_intro > 0 && at_complete > 0 && invalid_key > 0);
}

/// pqIKpsk1's PSK is `complete`'s argument: the right one completes, a wrong
/// one fails `complete` with `DecryptionFailed` (exactly as the one-shot read
/// fails), and dropping the mid-state is the rejection.
#[test]
fn the_psk_is_completes_argument_and_a_wrong_one_fails_there() {
    let (i_s, i_pub) = keys(1);
    let (r_s, r_pub) = keys(2);
    let psk = Psk::from_bytes([7; 32]);
    let wrong = Psk::from_bytes([8; 32]);
    let (m1, _) = PqIKpsk1::initiator(prov(3), PRO, r_pub)
        .write_message_1(i_s, &psk, b"payload1")
        .unwrap();

    let (claimed, mid) = PqIKpsk1::responder(prov(4), PRO, r_s.duplicate())
        .unwrap()
        .read_message_1_intro(&m1)
        .unwrap();
    assert_eq!(claimed.unverified(), &i_pub);
    let (p1, _) = mid.complete(&psk).unwrap();
    assert_eq!(p1.unverified(), b"payload1");

    let (_, mid) = PqIKpsk1::responder(prov(4), PRO, r_s.duplicate())
        .unwrap()
        .read_message_1_intro(&m1)
        .unwrap();
    assert!(matches!(
        mid.complete(&wrong),
        Err(HandshakeError::DecryptionFailed)
    ));
    assert!(matches!(
        PqIKpsk1::responder(prov(4), PRO, r_s.duplicate())
            .unwrap()
            .read_message_1(&m1, &wrong),
        Err(HandshakeError::DecryptionFailed)
    ));

    let (_, mid) = PqIKpsk1::responder(prov(4), PRO, r_s)
        .unwrap()
        .read_message_1_intro(&m1)
        .unwrap();
    drop(mid);
}

/// A provider fault in `intro`'s decapsulation is `HandshakeError::Crypto`
/// with the provider's error as its source. The state is consumed; a fresh
/// responder over the same static reads the same bytes, staged, and the
/// handshake completes and confirms.
#[test]
fn a_decapsulation_fault_at_intro_is_crypto_and_a_fresh_responder_retries() {
    let (i_s, _) = keys(1);
    let (r_s, r_pub) = keys(2);
    let psk = Psk::from_bytes([7; 32]);
    let (m1, ini) = PqIKpsk1::initiator(prov(3), PRO, r_pub)
        .write_message_1(i_s, &psk, b"payload1")
        .unwrap();

    let mut failing = Wrap::new(4);
    failing.fail_decaps = true;
    let Err(e) = PqIKpsk1::responder(failing, PRO, r_s.duplicate())
        .unwrap()
        .read_message_1_intro(&m1)
    else {
        panic!("a provider fault at intro is an error");
    };
    let HandshakeError::Crypto(_) = &e else {
        panic!("a provider fault is Crypto, got {e:?}");
    };
    assert!(matches!(
        e.source().and_then(|s| s.downcast_ref::<WrapError>()),
        Some(WrapError::Boom(_))
    ));

    let (_, mid) = PqIKpsk1::responder(Wrap::new(5), PRO, r_s)
        .unwrap()
        .read_message_1_intro(&m1)
        .unwrap();
    let (p1, rs2) = mid.complete(&psk).unwrap();
    let (m2, pending) = rs2.write_message_2().unwrap();
    let mut it = ini.read_message_2(&m2).unwrap();
    let rt = confirm(pending, &mut it);
    assert_eq!(rt.vouch(p1).unwrap(), *b"payload1");
}

// ── What completing does not prove ──────────────────────────────────

/// A forger holding only public keys — the responder's, and the victim's it
/// claims as its own — writes a pqIK message 1 that passes `intro` (claiming
/// the victim) and `complete`: the staged read proves nothing about the
/// peer. Its pending transport never confirms, and its claims stay claims.
/// Under pqIKpsk1 the same forgery, without the PSK, fails `complete`.
#[test]
fn completing_proves_nothing_about_the_peer() {
    let (_, victim) = keys(30);
    let (forger_s, forger_pub) = keys(31);
    let (r_s, r_pub) = keys(32);

    let mut forger = Wrap::new(33);
    forger.forge = Some((forger_pub.clone(), victim.clone()));
    let (m1, forger_hs) = PqIK::initiator(forger, PRO, r_pub.clone())
        .write_message_1(forger_s.duplicate(), b"forged!!")
        .unwrap();
    let (claimed, mid) = PqIK::responder(prov(34), PRO, r_s.duplicate())
        .unwrap()
        .read_message_1_intro(&m1)
        .unwrap();
    assert_eq!(
        claimed.unverified(),
        &victim,
        "intro: the claim is the victim"
    );
    let (p1, rs2): (Claimed<[u8; 8]>, _) = mid.complete().unwrap();
    let (m2, pending) = rs2.write_message_2().unwrap();
    assert_eq!(*pending.claimed_static().unverified(), &victim);
    // The forger cannot decapsulate the `skem` to the victim's key.
    assert!(matches!(
        forger_hs.read_message_2(&m2),
        Err(HandshakeError::DecryptionFailed)
    ));
    let mut out = [0u8; 64];
    assert!(pending.confirm(&[0u8; 23], &mut out).is_err());
    assert_eq!(p1.into_unverified(), *b"forged!!", "a claim, never vouched");

    // pqIKpsk1: the forger lacks the PSK, and `complete` is where that
    // shows.
    let psk = Psk::from_bytes([7; 32]);
    let mut forger = Wrap::new(35);
    forger.forge = Some((forger_pub, victim.clone()));
    let (m1, _) = PqIKpsk1::initiator(forger, PRO, r_pub)
        .write_message_1(forger_s, &Psk::from_bytes([1; 32]), b"forged!!")
        .unwrap();
    let (claimed, mid) = PqIKpsk1::responder(prov(36), PRO, r_s)
        .unwrap()
        .read_message_1_intro(&m1)
        .unwrap();
    assert_eq!(claimed.unverified(), &victim);
    assert!(matches!(
        mid.complete(&psk),
        Err(HandshakeError::DecryptionFailed)
    ));
}
