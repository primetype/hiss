//! The supported path for an application that confirms the peer itself: a
//! pending side takes its transport with `PendingTransport::into_unverified`
//! and runs it in datagram mode (`into_datagram` / `into_datagram_with_epoch`),
//! where the in-order `confirm` does not apply.
//!
//! What such an application builds on, pinned here over ML-KEM-1024: the
//! first record from the peer that opens — at any counter, under any
//! associated data — is the same proof `confirm` gives; forged, truncated,
//! reflected and replayed-from-the-handshake records, and records of another
//! session, never open and leave the receive half usable; a forger holding
//! only public keys reaches a pending state but never produces a record that
//! opens; the session id is available on the unverified transport and both
//! datagram halves and equals the peer's; and the unverified transport
//! cannot `vouch`, so `Claimed` values are released with
//! `Claimed::into_unverified`. Responder side over pqIK and pqIKpsk1 (and
//! pqIK again over AES-GCM), initiator side over pqIX.

use std::num::NonZeroU64;

use hiss::curve::mlkem::{
    Error as MlKemError, MlKem1024Ciphertext, MlKem1024PrivateKey, MlKem1024PublicKey,
};
use hiss::noise::{
    AesGcm, Blake2b, ChaChaPoly, Claimed, DatagramRecv, DatagramSend, HandshakeError, KemCurve,
    MlKem1024, PendingTransport, Protocol, Sha512, Transport,
};
use hiss::provider::{CryptoKeyProvider, EphemeralOnly, KemProvider};
use hiss::psk::Psk;
use rand::SeedableRng;
use rand::rngs::StdRng;

const PRO: &[u8] = b"hiss pqnoise unverified datagram";
const TAG: usize = 16;

hiss::noise! {
    pub PqIK as "pqIK"<MlKem1024, ChaChaPoly, Blake2b> {
        <- s
        ...
        -> skem, e, s [8]
        <- ekem, skem [8]
    }
}
hiss::noise! {
    pub PqIKpsk1 as "pqIKpsk1"<MlKem1024, ChaChaPoly, Blake2b> {
        <- s
        ...
        -> skem, e, s, psk [8]
        <- ekem, skem [8]
    }
}
hiss::noise! {
    pub PqIKAes as "pqIK"<MlKem1024, AesGcm, Sha512> {
        <- s
        ...
        -> skem, e, s [8]
        <- ekem, skem [8]
    }
}
hiss::noise! {
    pub PqIX as "pqIX"<MlKem1024, ChaChaPoly, Blake2b> {
        -> e, s [8]
        <- ekem, skem, s [8]
        -> skem [8]
    }
}

type Prov = EphemeralOnly<StdRng>;

fn prov(seed: u64) -> Prov {
    EphemeralOnly::new(StdRng::seed_from_u64(seed))
}

fn keys(seed: u64) -> (MlKem1024PrivateKey, MlKem1024PublicKey) {
    let k = CryptoKeyProvider::<MlKem1024>::generate_static_key(&mut prov(seed)).unwrap();
    let pk = k.public_key().clone();
    (k, pk)
}

/// A provider that holds only its own key pair and reports `victim` as the
/// public half of `own`: a forger claiming a static key it does not hold.
struct Forger {
    inner: Prov,
    own: MlKem1024PublicKey,
    victim: MlKem1024PublicKey,
}

impl CryptoKeyProvider<MlKem1024> for Forger {
    type Error = MlKemError;
    type PrivateKey = MlKem1024PrivateKey;
    fn public_key(&self, key: &MlKem1024PrivateKey) -> Result<MlKem1024PublicKey, MlKemError> {
        let real = CryptoKeyProvider::<MlKem1024>::public_key(&self.inner, key)?;
        Ok(if real == self.own {
            self.victim.clone()
        } else {
            real
        })
    }
    fn generate_static_key(&mut self) -> Result<MlKem1024PrivateKey, MlKemError> {
        CryptoKeyProvider::<MlKem1024>::generate_static_key(&mut self.inner)
    }
    fn generate_ephemeral_key(&mut self) -> Result<MlKem1024PrivateKey, MlKemError> {
        CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut self.inner)
    }
}

impl KemProvider<MlKem1024> for Forger {
    fn encapsulate(
        &mut self,
        peer: &MlKem1024PublicKey,
    ) -> Result<(MlKem1024Ciphertext, <MlKem1024 as KemCurve>::SharedSecret), MlKemError> {
        KemProvider::<MlKem1024>::encapsulate(&mut self.inner, peer)
    }
    fn decapsulate(
        &self,
        key: &MlKem1024PrivateKey,
        ciphertext: &MlKem1024Ciphertext,
    ) -> Result<<MlKem1024 as KemCurve>::SharedSecret, MlKemError> {
        KemProvider::<MlKem1024>::decapsulate(&self.inner, key, ciphertext)
    }
}

// ── Datagram plumbing ───────────────────────────────────────────────

#[derive(Clone, Copy, Debug)]
enum Mode {
    Plain,
    /// `into_datagram_with_epoch` with this many counters per epoch.
    Epoch(u64),
}

const MODES: [Mode; 2] = [Mode::Plain, Mode::Epoch(2)];

fn convert<P: Protocol>(t: Transport<P>, mode: Mode) -> (DatagramSend<P>, DatagramRecv<P>) {
    match mode {
        Mode::Plain => t.into_datagram(),
        Mode::Epoch(n) => t.into_datagram_with_epoch(NonZeroU64::new(n).unwrap()),
    }
}

/// The packet header a datagram protocol would authenticate as associated
/// data: in clear, not secret, and never empty here.
fn header(counter: u64) -> Vec<u8> {
    let mut h = b"hdr:".to_vec();
    h.extend_from_slice(&counter.to_be_bytes());
    h
}

/// Seal `n` records, counters `0..n`, each under its header.
fn seal_all<P: Protocol>(tx: &mut DatagramSend<P>, n: u64, label: &[u8]) -> Vec<(u64, Vec<u8>)> {
    (0..n)
        .map(|i| {
            let pt = [label, &i.to_be_bytes()].concat();
            let mut out = vec![0u8; pt.len() + TAG];
            let (counter, len) = tx.encrypt_next(&header(i), &pt, &mut out).unwrap();
            assert_eq!(counter, i);
            out.truncate(len);
            (counter, out)
        })
        .collect()
}

/// Whether `record` opens at `counter` under `ad`.
fn opens<P: Protocol>(rx: &mut DatagramRecv<P>, counter: u64, ad: &[u8], record: &[u8]) -> bool {
    let mut out = vec![0u8; record.len().max(TAG)];
    rx.decrypt_at(counter, ad, record, &mut out).is_ok()
}

fn open<P: Protocol>(rx: &mut DatagramRecv<P>, counter: u64, record: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; record.len()];
    let n = rx
        .decrypt_at(counter, &header(counter), record, &mut out)
        .unwrap_or_else(|e| panic!("genuine record at counter {counter}: {e}"));
    out.truncate(n);
    out
}

/// Everything a forger can send without the peer's transport keys, against
/// a receive half that has opened nothing yet: none of it opens. `genuine`
/// are the proven side's records of this session (not yet delivered),
/// `reflected` this side's own records, `foreign` records of another
/// session sealed under the same headers, `handshake` the handshake
/// messages as they crossed the wire.
fn no_forgery_opens<P: Protocol>(
    rx: &mut DatagramRecv<P>,
    genuine: &[(u64, Vec<u8>)],
    reflected: &[(u64, Vec<u8>)],
    foreign: &[(u64, Vec<u8>)],
    handshake: &[&[u8]],
) {
    let (c, rec) = &genuine[genuine.len() - 1];
    let (c, rec) = (*c, rec.as_slice());
    let mut tried = 0;
    let mut refuse = |what: &str, counter: u64, ad: &[u8], record: &[u8]| {
        assert!(
            !opens(rx, counter, ad, record),
            "{what} opened at counter {counter}"
        );
        tried += 1;
    };
    // Garbage, at counters in every reachable epoch and far beyond.
    for counter in [0, 1, 2, 3, 4, 5, 6, 7, 1 << 20, u64::MAX - 1, u64::MAX] {
        refuse("garbage", counter, &header(counter), &[0xA5; 40]);
        refuse("all-zero", counter, &header(counter), &[0; 40]);
    }
    // A genuine record under the wrong header, no header, the wrong counter.
    refuse("wrong AD", c, &header(c + 1), rec);
    refuse("empty AD", c, &[], rec);
    for other in [0, c.saturating_sub(1), c + 1, c + 2] {
        if other != c {
            refuse("wrong counter", other, &header(other), rec);
        }
    }
    // Truncated: one byte short, a bare tag's worth, shorter than a tag,
    // nothing.
    refuse("truncated", c, &header(c), &rec[..rec.len() - 1]);
    refuse("tag only", c, &header(c), &rec[rec.len() - TAG..]);
    refuse("shorter than a tag", c, &header(c), &rec[..TAG - 1]);
    refuse("empty", c, &header(c), &[]);
    // One bit flipped anywhere.
    for i in 0..rec.len() {
        let mut bad = rec.to_vec();
        bad[i] ^= 0x01;
        refuse("bit-flipped", c, &header(c), &bad);
    }
    // This side's own records, reflected back at it.
    for (counter, record) in reflected {
        refuse("reflected", *counter, &header(*counter), record);
    }
    // Records of another session, under the same headers.
    for (counter, record) in foreign {
        refuse("another session's", *counter, &header(*counter), record);
    }
    // The handshake's own bytes, whole and as their trailing payload-and-tag.
    for msg in handshake {
        for counter in 0..4 {
            refuse("a handshake message", counter, &header(counter), msg);
            refuse(
                "a handshake message's tail",
                counter,
                &header(counter),
                &msg[msg.len() - (8 + TAG)..],
            );
        }
    }
    assert!(tried > 80, "{tried} attempts");
}

/// The whole path for one pending side: take the transport unverified, check
/// what it can and cannot vouch for and its session id, convert both sides
/// to datagrams, show every forgery fails and leaves the receive half
/// usable, then open the peer's first record at a non-zero counter under a
/// non-empty header — the proof — and release the claim.
#[allow(clippy::too_many_arguments)]
fn the_unverified_path<P: Protocol<Curve = MlKem1024>>(
    pending: PendingTransport<P>,
    proven: Transport<P>,
    claimed: Claimed<[u8; 8]>,
    payload: [u8; 8],
    foreign: Transport<P>,
    handshake: &[&[u8]],
    mode: Mode,
) {
    let claimed_static = pending.claimed_static().into_unverified().clone();
    let unverified = pending.into_unverified();

    // What the unverified transport is, and is not.
    assert_eq!(unverified.session_id(), proven.session_id());
    assert_eq!(unverified.remote_static(), Some(&claimed_static));
    assert!(
        matches!(
            unverified.vouch(claimed),
            Err(HandshakeError::UnrelatedClaim)
        ),
        "an unverified transport vouches for nothing"
    );

    let sid = proven.session_id().clone();
    let (mut tx, mut rx) = convert(unverified, mode);
    let (mut ptx, mut prx) = convert(proven, mode);
    let (mut ftx, _) = convert(foreign, mode);
    assert_eq!(tx.session_id(), &sid);
    assert_eq!(rx.session_id(), &sid);
    assert_eq!(ptx.session_id(), &sid);
    assert_ne!(ftx.session_id(), &sid);

    // This side may send before the proof (weak forward secrecy until it):
    // the proven peer reads it.
    let early = seal_all(&mut tx, 2, b"early");
    assert_eq!(
        open(&mut prx, 1, &early[1].1),
        [&b"early"[..], &1u64.to_be_bytes()].concat()
    );

    let genuine = seal_all(&mut ptx, 6, b"peer");
    let foreign = seal_all(&mut ftx, 6, b"peer");
    let first = match mode {
        Mode::Plain => 3,
        // Counter 1 is still epoch 0: had a forgery in epoch 1 or 2 been
        // committed, this would no longer open.
        Mode::Epoch(_) => 1,
    };
    no_forgery_opens(&mut rx, &genuine, &early, &foreign, handshake);

    // The first record that opens — here at a non-zero counter, under a
    // non-empty header — is the proof.
    assert_eq!(
        open(&mut rx, first, &genuine[first as usize].1),
        [&b"peer"[..], &first.to_be_bytes()].concat()
    );
    // From here on the claimed static and the handshake's claims stand; this
    // path releases them itself.
    assert_eq!(claimed.into_unverified(), payload);

    // The receive half goes on as for any datagram session.
    match mode {
        Mode::Plain => {
            for c in [0, 5, 4] {
                open(&mut rx, c, &genuine[c as usize].1);
            }
        }
        Mode::Epoch(_) => {
            // Epoch 2 commits; epoch 1, the previous one, still opens; epoch
            // 0 is ratcheted away.
            open(&mut rx, 4, &genuine[4].1);
            open(&mut rx, 2, &genuine[2].1);
            assert!(!opens(&mut rx, 0, &header(0), &genuine[0].1));
        }
    }
}

// ── Responder side: pqIK and pqIKpsk1 ───────────────────────────────

/// A completed handshake: the pending side, the proven side, the claimed
/// payload the pending side read, and the handshake messages as sent.
type Completed<P> = (
    PendingTransport<P>,
    Transport<P>,
    Claimed<[u8; 8]>,
    Vec<Vec<u8>>,
);

fn pq_ik(seed: u64) -> Completed<PqIK> {
    let (i_s, _) = keys(1);
    let (r_s, r_pub) = keys(2);
    let (m1, ini) = PqIK::initiator(prov(seed), PRO, r_pub)
        .write_message_1(i_s, b"payload1")
        .unwrap();
    let (p1, rs) = PqIK::responder(prov(seed + 1), PRO, r_s)
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let (m2, pending) = rs.write_message_2(b"payload2").unwrap();
    let (p2, it) = ini.read_message_2(&m2).unwrap();
    assert_eq!(&p2, b"payload2");
    (pending, it, p1, vec![m1.to_vec(), m2.to_vec()])
}

fn pq_ikpsk1(seed: u64) -> Completed<PqIKpsk1> {
    let (i_s, _) = keys(1);
    let (r_s, r_pub) = keys(2);
    let psk = Psk::from_bytes([3; 32]);
    let (m1, ini) = PqIKpsk1::initiator(prov(seed), PRO, r_pub)
        .write_message_1(i_s, &psk, b"payload1")
        .unwrap();
    // The staged read, as a consumer drives it: the PSK chosen after the
    // claimed identity is in hand.
    let (_, mid) = PqIKpsk1::responder(prov(seed + 1), PRO, r_s)
        .unwrap()
        .read_message_1_intro(&m1)
        .unwrap();
    let (p1, rs) = mid.complete(&psk).unwrap();
    let (m2, pending) = rs.write_message_2(b"payload2").unwrap();
    let (_, it) = ini.read_message_2(&m2).unwrap();
    (pending, it, p1, vec![m1.to_vec(), m2.to_vec()])
}

#[test]
fn pq_ik_responder_confirms_itself_over_datagrams() {
    for mode in MODES {
        let (pending, it, p1, msgs) = pq_ik(10);
        let (_, foreign, _, _) = pq_ik(20);
        let hs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
        the_unverified_path(pending, it, p1, *b"payload1", foreign, &hs, mode);
    }
}

/// The same path over the other cipher: AES-GCM's tag is also 16 bytes,
/// and nothing in the argument depends on which AEAD seals the records.
fn pq_ik_aes(seed: u64) -> Completed<PqIKAes> {
    let (i_s, _) = keys(1);
    let (r_s, r_pub) = keys(2);
    let (m1, ini) = PqIKAes::initiator(prov(seed), PRO, r_pub)
        .write_message_1(i_s, b"payload1")
        .unwrap();
    let (_, mid) = PqIKAes::responder(prov(seed + 1), PRO, r_s)
        .unwrap()
        .read_message_1_intro(&m1)
        .unwrap();
    let (p1, rs) = mid.complete().unwrap();
    let (m2, pending) = rs.write_message_2(b"payload2").unwrap();
    let (_, it) = ini.read_message_2(&m2).unwrap();
    (pending, it, p1, vec![m1.to_vec(), m2.to_vec()])
}

#[test]
fn pq_ik_over_aes_gcm_responder_confirms_itself_over_datagrams() {
    for mode in MODES {
        let (pending, it, p1, msgs) = pq_ik_aes(100);
        let (_, foreign, _, _) = pq_ik_aes(110);
        let hs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
        the_unverified_path(pending, it, p1, *b"payload1", foreign, &hs, mode);
    }
}

#[test]
fn pq_ikpsk1_responder_confirms_itself_over_datagrams() {
    for mode in MODES {
        let (pending, it, p1, msgs) = pq_ikpsk1(30);
        let (_, foreign, _, _) = pq_ikpsk1(40);
        let hs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
        the_unverified_path(pending, it, p1, *b"payload1", foreign, &hs, mode);
    }
}

// ── Initiator side: pqIX ────────────────────────────────────────────

fn pq_ix(seed: u64) -> Completed<PqIX> {
    let (i_s, _) = keys(1);
    let (r_s, _) = keys(2);
    let (m1, ini) = PqIX::initiator(prov(seed), PRO)
        .write_message_1(i_s, b"payload1")
        .unwrap();
    let (_, rs) = PqIX::responder(prov(seed + 1), PRO)
        .read_message_1(&m1)
        .unwrap();
    let (m2, rs) = rs.write_message_2(r_s, b"payload2").unwrap();
    let (p2, ini) = ini.read_message_2(&m2).unwrap();
    let (m3, pending) = ini.write_message_3(b"payload3").unwrap();
    let (p3, rt) = rs.read_message_3(&m3).unwrap();
    assert_eq!(&p3, b"payload3");
    (pending, rt, p2, vec![m1.to_vec(), m2.to_vec(), m3.to_vec()])
}

#[test]
fn pq_ix_initiator_confirms_itself_over_datagrams() {
    for mode in MODES {
        let (pending, rt, p2, msgs) = pq_ix(50);
        let (_, foreign, _, _) = pq_ix(60);
        let hs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
        the_unverified_path(pending, rt, p2, *b"payload2", foreign, &hs, mode);
    }
}

// ── A forger holding only public keys ───────────────────────────────

/// What a forger without the session keys has to send: garbage, and every
/// record of a session it genuinely ran with the same peer under its own
/// key, at every counter of three epochs (each counter under its own header,
/// and under the record's own).
fn forger_never_opens<P: Protocol, Q: Protocol>(
    rx: &mut DatagramRecv<P>,
    own_session: Transport<Q>,
) {
    let (mut ftx, _) = convert(own_session, Mode::Epoch(2));
    let own = seal_all(&mut ftx, 6, b"peer");
    for counter in 0..6 {
        assert!(!opens(rx, counter, &header(counter), &[0x5A; 40]));
        for (sealed_at, record) in &own {
            assert!(!opens(rx, counter, &header(counter), record));
            assert!(!opens(rx, counter, &header(*sealed_at), record));
        }
    }
}

/// pqIK: a forger claiming the victim's static writes a message 1 the
/// responder reads, staged or not, and answers; the responder ends pending,
/// takes its transport unverified and goes to datagrams. The forger cannot
/// read message 2, and nothing it can send opens — in either mode — so the
/// unverified path never mistakes it for the victim.
#[test]
fn a_forged_pq_ik_initiator_never_opens_a_record() {
    let (_, victim) = keys(70);
    let (forger_s, forger_pub) = keys(71);
    let (r_s, r_pub) = keys(72);
    for mode in MODES {
        let forger = Forger {
            inner: prov(73),
            own: forger_pub.clone(),
            victim: victim.clone(),
        };
        let (m1, forger_hs) = PqIK::initiator(forger, PRO, r_pub.clone())
            .write_message_1(forger_s.duplicate(), b"forged!!")
            .unwrap();
        let (claimed, mid) = PqIK::responder(prov(74), PRO, r_s.duplicate())
            .unwrap()
            .read_message_1_intro(&m1)
            .unwrap();
        assert_eq!(claimed.unverified(), &victim);
        let (_, rs) = mid.complete().unwrap();
        let (m2, pending) = rs.write_message_2(b"payload2").unwrap();
        assert_eq!(*pending.claimed_static().unverified(), &victim);
        assert!(matches!(
            forger_hs.read_message_2(&m2),
            Err(HandshakeError::DecryptionFailed)
        ));
        let (_, mut rx) = convert(pending.into_unverified(), mode);

        // The forger's best material: a genuine session of its own with the
        // same responder, under its own key.
        let (m1, own) = PqIK::initiator(prov(75), PRO, r_pub.clone())
            .write_message_1(forger_s.duplicate(), b"its own!")
            .unwrap();
        let (_, rs) = PqIK::responder(prov(76), PRO, r_s.duplicate())
            .unwrap()
            .read_message_1(&m1)
            .unwrap();
        let (m2, _) = rs.write_message_2(b"payload2").unwrap();
        let (_, own) = own.read_message_2(&m2).unwrap();
        forger_never_opens(&mut rx, own);
    }
}

/// pqIKpsk1: a forger that holds the PSK as well as the public keys
/// reaches a pending responder the same way, and still never opens a
/// record.
#[test]
fn a_forged_pq_ikpsk1_initiator_with_the_psk_never_opens_a_record() {
    let (_, victim) = keys(80);
    let (forger_s, forger_pub) = keys(81);
    let (r_s, r_pub) = keys(82);
    let psk = Psk::from_bytes([3; 32]);
    let forger = Forger {
        inner: prov(83),
        own: forger_pub,
        victim: victim.clone(),
    };
    let (m1, forger_hs) = PqIKpsk1::initiator(forger, PRO, r_pub.clone())
        .write_message_1(forger_s.duplicate(), &psk, b"forged!!")
        .unwrap();
    let (claimed, mid) = PqIKpsk1::responder(prov(84), PRO, r_s.duplicate())
        .unwrap()
        .read_message_1_intro(&m1)
        .unwrap();
    assert_eq!(claimed.unverified(), &victim);
    let (_, rs) = mid.complete(&psk).unwrap();
    let (m2, pending) = rs.write_message_2(b"payload2").unwrap();
    assert!(matches!(
        forger_hs.read_message_2(&m2),
        Err(HandshakeError::DecryptionFailed)
    ));
    let (_, mut rx) = convert(pending.into_unverified(), Mode::Epoch(2));

    let (m1, own) = PqIKpsk1::initiator(prov(85), PRO, r_pub)
        .write_message_1(forger_s, &psk, b"its own!")
        .unwrap();
    let (_, rs) = PqIKpsk1::responder(prov(86), PRO, r_s)
        .unwrap()
        .read_message_1(&m1, &psk)
        .unwrap();
    let (m2, _) = rs.write_message_2(b"payload2").unwrap();
    let (_, own) = own.read_message_2(&m2).unwrap();
    forger_never_opens(&mut rx, own);
}

/// pqIX, initiator side: a forging responder claims the victim's static in
/// message 2. The initiator ends pending; the forger cannot read message 3,
/// and nothing it can send opens.
#[test]
fn a_forged_pq_ix_responder_never_opens_a_record() {
    let (_, victim) = keys(90);
    let (forger_s, forger_pub) = keys(91);
    let (i_s, _) = keys(92);
    for mode in MODES {
        let (m1, ini) = PqIX::initiator(prov(93), PRO)
            .write_message_1(i_s.duplicate(), b"payload1")
            .unwrap();
        let forger = Forger {
            inner: prov(94),
            own: forger_pub.clone(),
            victim: victim.clone(),
        };
        let (_, forger_hs) = PqIX::responder(forger, PRO).read_message_1(&m1).unwrap();
        let (m2, forger_hs) = forger_hs
            .write_message_2(forger_s.duplicate(), b"forged!!")
            .unwrap();
        let (_, ini) = ini.read_message_2(&m2).unwrap();
        let (m3, pending) = ini.write_message_3(b"payload3").unwrap();
        assert_eq!(*pending.claimed_static().unverified(), &victim);
        assert!(matches!(
            forger_hs.read_message_3(&m3),
            Err(HandshakeError::DecryptionFailed)
        ));
        let (_, mut rx) = convert(pending.into_unverified(), mode);

        // The forger's own genuine session with the same initiator.
        let (m1, ini) = PqIX::initiator(prov(95), PRO)
            .write_message_1(i_s.duplicate(), b"payload1")
            .unwrap();
        let (_, rs) = PqIX::responder(prov(96), PRO).read_message_1(&m1).unwrap();
        let (m2, rs) = rs
            .write_message_2(forger_s.duplicate(), b"its own!")
            .unwrap();
        let (_, ini) = ini.read_message_2(&m2).unwrap();
        let (m3, _) = ini.write_message_3(b"payload3").unwrap();
        let (_, own) = rs.read_message_3(&m3).unwrap();
        forger_never_opens(&mut rx, own);
    }
}
