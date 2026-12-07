//! Examples of what happens to a party whose whole state repeats: the
//! examples `docs/pqnoise.md` gives in § Randomness: a state that repeats,
//! each run against hiss's public API.
//!
//! A party's state repeats here in the plainest way: its provider is an
//! `EphemeralOnly<StdRng>` seeded with the same value in two lives, so its
//! generator returns the same values again. No other generator is used,
//! except in `cloned_provider_repeats_coins`, whose generator is a small one
//! of this file's own whose clone copies its state.
//!
//! The file holds examples. Each test asserts what happened in the run it
//! makes, and nothing about what did not; no test here sets a bound on what
//! a repeated state allows. The controls run the same steps with a party
//! whose state did not repeat, to show that the outcome comes from the
//! repeat.
//!
//! Some tests need a party that holds no private key: its "ephemeral" is a
//! recorded public key, or its "static" is a public key it claims together
//! with a coin. Where the handshake asks such a party to decapsulate with
//! that static, it encapsulates again to the claimed key from the coin
//! instead (`docs/pqnoise.md`, § Randomness: coin order: decapsulation
//! recovers `m`). The two tests that hand a party a coin
//! (`repeated_coin_is_sent_to_a_later_peer`,
//! `repeated_coin_lets_an_earlier_peer_pass_as_another`) read that coin from
//! a log of the generator that drew it. What a known coin allows without
//! any repeat is pinned by `tests/pqnoise_known_coin.rs`.
//!
//! PQNoise patterns are over ML-KEM-1024 and classical ones over X25519,
//! except where P-256 is named.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::rc::Rc;

use hiss::curve::mlkem::{MlKem1024PrivateKey, MlKem1024PublicKey};
use hiss::curve::x25519::{SoftwareX25519PrivateKey as XSk, X25519PublicKey};
use hiss::noise::{
    AesGcm, Blake2b, ChaChaPoly, Claimed, DhCurve, KemCurve, MlKem1024, Sha512, X25519,
};
use hiss::provider::{CryptoKeyProvider, DhProvider, EphemeralOnly, KemProvider};
use hiss::psk::Psk;
use rand::rngs::StdRng;
use rand::{SeedableRng, TryCryptoRng, TryRng};

const PRO: &[u8] = b"hiss pqnoise repeated state";
const PRO2: &[u8] = b"another prologue altogether";
/// The pqIKpsk1 first payload.
const TS: [u8; 12] = *b"timestamp-12";
/// ML-KEM-1024: the size of a public key and of a ciphertext.
const KEM: usize = 1568;

hiss::noise! {
    pub PqIKpsk1 as "pqIKpsk1"<MlKem1024, AesGcm, Sha512> {
        <- s
        ...
        -> skem, e, s, psk [12]
        <- ekem, skem
    }
}
hiss::noise! {
    pub PqXX as "pqXX"<MlKem1024, AesGcm, Sha512> {
        -> e [8]
        <- ekem, s [8]
        -> skem, s [8]
        <- skem [8]
    }
}
hiss::noise! {
    pub PqKN as "pqKN"<MlKem1024, AesGcm, Sha512> {
        -> s
        ...
        -> e [8]
        <- ekem, skem [8]
    }
}
hiss::noise! {
    pub PqNN as "pqNN"<MlKem1024, AesGcm, Sha512> {
        -> e [8]
        <- ekem [8]
    }
}
hiss::noise! {
    pub PqNK as "pqNK"<MlKem1024, AesGcm, Sha512> {
        <- s
        ...
        -> skem, e [8]
        <- ekem [8]
    }
}
hiss::noise! {
    pub PqN as "pqN"<MlKem1024, AesGcm, Sha512> {
        <- s
        ...
        -> skem [8]
    }
}
hiss::noise! {
    pub XX<X25519, ChaChaPoly, Blake2b> {
        -> e [8]
        <- e, ee, s, es [8]
        -> s, se [8]
    }
}
hiss::noise! {
    pub N<X25519, ChaChaPoly, Blake2b> {
        <- s
        ...
        -> e, es [8]
    }
}
hiss::noise! {
    pub K<X25519, ChaChaPoly, Blake2b> {
        -> s
        <- s
        ...
        -> e, es, ss [8]
    }
}
hiss::noise! {
    pub KN<X25519, ChaChaPoly, Blake2b> {
        -> s
        ...
        -> e [8]
        <- e, ee, se [8]
    }
}
hiss::noise! {
    pub KNp256<hiss::noise::P256, ChaChaPoly, Blake2b> {
        -> s
        ...
        -> e [8]
        <- e, ee, se [8]
    }
}
hiss::noise! {
    pub KNpsk2<X25519, ChaChaPoly, Blake2b> {
        -> s
        ...
        -> e [8]
        <- e, ee, se, psk [8]
    }
}
hiss::noise! {
    pub KNpsk0<X25519, ChaChaPoly, Blake2b> {
        -> s
        ...
        -> psk, e [8]
        <- e, ee, se [8]
    }
}

// ── Harness ─────────────────────────────────────────────────────────────

/// A party's provider. Two calls with one seed are one state in two lives.
fn plain(seed: u64) -> EphemeralOnly<StdRng> {
    EphemeralOnly::new(StdRng::seed_from_u64(seed))
}

fn static_key(seed: u64) -> MlKem1024PrivateKey {
    MlKem1024PrivateKey::generate(StdRng::seed_from_u64(seed)).unwrap()
}

fn psk() -> Psk {
    Psk::from_bytes([0x5a; 32])
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

/// What a generator returned, one entry per request.
type Log = Rc<RefCell<Vec<Vec<u8>>>>;

/// A `StdRng` that logs every value it returns.
struct Tap {
    inner: StdRng,
    log: Log,
}

impl TryRng for Tap {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let v = self.inner.try_next_u32()?;
        self.log.borrow_mut().push(v.to_le_bytes().to_vec());
        Ok(v)
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let v = self.inner.try_next_u64()?;
        self.log.borrow_mut().push(v.to_le_bytes().to_vec());
        Ok(v)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.inner.try_fill_bytes(dst)?;
        self.log.borrow_mut().push(dst.to_vec());
        Ok(())
    }
}

impl TryCryptoRng for Tap {}

fn tapped(seed: u64, log: &Log) -> EphemeralOnly<Tap> {
    EphemeralOnly::new(Tap {
        inner: StdRng::seed_from_u64(seed),
        log: log.clone(),
    })
}

fn coin(log: &Log, i: usize) -> [u8; 32] {
    log.borrow()[i].clone().try_into().unwrap()
}

/// Hands out the given 32-byte blocks in order.
struct Script(VecDeque<[u8; 32]>);

impl TryRng for Script {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unreachable!("only 32-byte requests are expected")
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unreachable!("only 32-byte requests are expected")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let block = self.0.pop_front().expect("script exhausted");
        dst.copy_from_slice(&block);
        Ok(())
    }
}

// Marker only: a script replays a coin the test already holds.
impl TryCryptoRng for Script {}

fn script(coin: [u8; 32]) -> EphemeralOnly<Script> {
    EphemeralOnly::new(Script([coin].into_iter().collect()))
}

// ── Parties that hold no private key ────────────────────────────────────

/// A public key standing where a party's private key would be.
struct PubKem(MlKem1024PublicKey);

/// A party whose "ephemeral" is a recorded public key and whose "static", if
/// any, is a public key. It encapsulates from its own generator and never
/// decapsulates.
struct SpliceKem {
    e: MlKem1024PublicKey,
    inner: EphemeralOnly<StdRng>,
}

impl CryptoKeyProvider<MlKem1024> for SpliceKem {
    type Error = hiss::curve::mlkem::Error;
    type PrivateKey = PubKem;
    fn public_key(&self, key: &PubKem) -> Result<MlKem1024PublicKey, Self::Error> {
        Ok(key.0.clone())
    }
    fn generate_static_key(&mut self) -> Result<PubKem, Self::Error> {
        unreachable!("this party has no static key")
    }
    fn generate_ephemeral_key(&mut self) -> Result<PubKem, Self::Error> {
        Ok(PubKem(self.e.clone()))
    }
}

impl KemProvider<MlKem1024> for SpliceKem {
    fn encapsulate(
        &mut self,
        peer: &MlKem1024PublicKey,
    ) -> Result<
        (
            <MlKem1024 as KemCurve>::Ciphertext,
            <MlKem1024 as KemCurve>::SharedSecret,
        ),
        Self::Error,
    > {
        KemProvider::<MlKem1024>::encapsulate(&mut self.inner, peer)
    }
    fn decapsulate(
        &self,
        _: &PubKem,
        _: &<MlKem1024 as KemCurve>::Ciphertext,
    ) -> Result<<MlKem1024 as KemCurve>::SharedSecret, Self::Error> {
        unreachable!("this party holds no private key")
    }
}

/// A static key held, or one claimed: its public key and the coin the
/// party expects its peer to encapsulate to that key with.
enum CKey {
    Real(MlKem1024PrivateKey),
    Claimed {
        public: MlKem1024PublicKey,
        coin: [u8; 32],
    },
}

/// A party that claims a static key it has no private key for. Asked to
/// decapsulate with that static, it encapsulates to it again from the coin,
/// and records whether that reproduced the peer's ciphertext.
struct Claimer {
    inner: EphemeralOnly<StdRng>,
    matched: Rc<RefCell<Vec<bool>>>,
}

fn claimer(seed: u64) -> (Claimer, Rc<RefCell<Vec<bool>>>) {
    let matched = Rc::new(RefCell::new(Vec::new()));
    let c = Claimer {
        inner: plain(seed),
        matched: matched.clone(),
    };
    (c, matched)
}

impl CryptoKeyProvider<MlKem1024> for Claimer {
    type Error = hiss::curve::mlkem::Error;
    type PrivateKey = CKey;
    fn public_key(&self, key: &CKey) -> Result<MlKem1024PublicKey, Self::Error> {
        match key {
            CKey::Real(k) => CryptoKeyProvider::<MlKem1024>::public_key(&self.inner, k),
            CKey::Claimed { public, .. } => Ok(public.clone()),
        }
    }
    fn generate_static_key(&mut self) -> Result<CKey, Self::Error> {
        CryptoKeyProvider::<MlKem1024>::generate_static_key(&mut self.inner).map(CKey::Real)
    }
    fn generate_ephemeral_key(&mut self) -> Result<CKey, Self::Error> {
        CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut self.inner).map(CKey::Real)
    }
}

impl KemProvider<MlKem1024> for Claimer {
    fn encapsulate(
        &mut self,
        peer: &MlKem1024PublicKey,
    ) -> Result<
        (
            <MlKem1024 as KemCurve>::Ciphertext,
            <MlKem1024 as KemCurve>::SharedSecret,
        ),
        Self::Error,
    > {
        KemProvider::<MlKem1024>::encapsulate(&mut self.inner, peer)
    }
    fn decapsulate(
        &self,
        key: &CKey,
        ct: &<MlKem1024 as KemCurve>::Ciphertext,
    ) -> Result<<MlKem1024 as KemCurve>::SharedSecret, Self::Error> {
        match key {
            CKey::Real(k) => KemProvider::<MlKem1024>::decapsulate(&self.inner, k, ct),
            CKey::Claimed { public, coin } => {
                let (again, secret) =
                    KemProvider::<MlKem1024>::encapsulate(&mut script(*coin), public)?;
                self.matched
                    .borrow_mut()
                    .push(again.as_ref() == ct.as_ref());
                Ok(secret)
            }
        }
    }
}

/// A public X25519 key standing where a private key would be.
struct PubOnly(X25519PublicKey);

/// A classical party with no private key: its "ephemeral" is a recorded
/// public key. It writes a first message that needs no Diffie–Hellman.
struct ForgeDh {
    e: X25519PublicKey,
}

impl CryptoKeyProvider<X25519> for ForgeDh {
    type Error = hiss::curve::x25519::Error;
    type PrivateKey = PubOnly;
    fn public_key(&self, key: &PubOnly) -> Result<X25519PublicKey, Self::Error> {
        Ok(key.0)
    }
    fn generate_static_key(&mut self) -> Result<PubOnly, Self::Error> {
        unreachable!("this party has no static key")
    }
    fn generate_ephemeral_key(&mut self) -> Result<PubOnly, Self::Error> {
        Ok(PubOnly(self.e))
    }
}

impl DhProvider<X25519> for ForgeDh {
    fn dh(
        &self,
        _: &PubOnly,
        _: &X25519PublicKey,
    ) -> Result<<X25519 as DhCurve>::SharedSecret, Self::Error> {
        unreachable!("this party computes no Diffie–Hellman")
    }
}

// ── A recording is taken for a live peer ────────────────────────────────

/// pqIKpsk1. A responder whose state repeated is sent the recorded first
/// message: it writes the identical second message, and `confirm` succeeds
/// on the initiator's recorded first record, with no initiator present.
#[test]
fn repeated_responder_accepts_a_recorded_session() {
    let psk = psk();
    let r_pub = static_key(12).public_key().clone();
    let (m1, ini) = PqIKpsk1::initiator(plain(601), PRO, r_pub)
        .write_message_1(static_key(11), &psk, &TS)
        .unwrap();
    let life = || {
        let (_p1, rs2) = PqIKpsk1::responder(plain(602), PRO, static_key(12))
            .unwrap()
            .read_message_1(&m1, &psk)
            .unwrap();
        rs2.write_message_2().unwrap()
    };
    let (m2a, pending_a) = life();
    let mut it = ini.read_message_2(&m2a).unwrap();
    let mut rec = [0u8; 64];
    let n = it.send(b"confirm", &mut rec).unwrap();
    let mut out = [0u8; 64];
    assert!(pending_a.confirm(&rec[..n], &mut out).is_ok());

    let (m2b, pending_b) = life();
    assert_eq!(m2a.to_vec(), m2b.to_vec(), "the identical message 2");
    let (len, _) = pending_b
        .confirm(&rec[..n], &mut out)
        .expect("confirm succeeds on the recorded first record");
    assert_eq!(&out[..len], b"confirm");
}

/// An initiator whose state repeated writes the same first message again
/// and accepts the responder's recorded answer; what it then sends that
/// differs from the first time is under a key and nonce already used (the
/// two ciphertexts differ by the XOR of the plaintexts).
///
/// pqIKpsk1: the recorded message 2, then a transport record. pqXX: the
/// recorded messages 2 and 4, then a transport record; and, given the
/// recorded message 2 alone, a message 3 with another payload, identical up
/// to the payload. Classical XX: the recorded message 2, then a transport
/// record.
#[test]
fn repeated_initiator_accepts_a_recorded_answer() {
    // pqIKpsk1.
    let psk = psk();
    let r_pub = static_key(12).public_key().clone();
    let dial = || {
        PqIKpsk1::initiator(plain(603), PRO, r_pub.clone())
            .write_message_1(static_key(11), &psk, &TS)
            .unwrap()
    };
    let (m1a, ia) = dial();
    let (_p, rs2) = PqIKpsk1::responder(plain(604), PRO, static_key(12))
        .unwrap()
        .read_message_1(&m1a, &psk)
        .unwrap();
    let (m2rec, _pending) = rs2.write_message_2().unwrap();
    let mut ta = ia.read_message_2(&m2rec).unwrap();
    let mut wa = [0u8; 64];
    let na = ta.send(b"first", &mut wa).unwrap();
    let (m1b, ib) = dial();
    assert_eq!(m1a.to_vec(), m1b.to_vec(), "pqIKpsk1: the same message 1");
    let mut tb = ib
        .read_message_2(&m2rec)
        .expect("pqIKpsk1: the recorded message 2 is accepted");
    let mut wb = [0u8; 64];
    let nb = tb.send(b"other", &mut wb).unwrap();
    assert_eq!(na, nb);
    assert_eq!(
        xor(&wa[..5], &wb[..5]),
        xor(b"first", b"other"),
        "pqIKpsk1: one key and nonce"
    );

    // pqXX, messages 2 and 4 recorded, then a transport record.
    let i_s = || static_key(11);
    let run_i = || {
        PqXX::initiator(plain(841), PRO)
            .write_message_1(&[1u8; 8])
            .unwrap()
    };
    let (m1a, ia) = run_i();
    let (_, r) = PqXX::responder(plain(555), PRO)
        .read_message_1(&m1a)
        .unwrap();
    let (m2rec, r) = r.write_message_2(static_key(12), &[2u8; 8]).unwrap();
    let (_, ia) = ia.read_message_2(&m2rec).unwrap();
    let (m3a, ia) = ia.write_message_3(i_s(), &[3u8; 8]).unwrap();
    let (_, r) = r.read_message_3(&m3a).unwrap();
    let (m4rec, _r) = r.write_message_4(&[4u8; 8]).unwrap();
    let (_, mut ta) = ia.read_message_4(&m4rec).unwrap();
    let mut wa = [0u8; 64];
    let na = ta.send(b"first", &mut wa).unwrap();

    let (m1b, ib) = run_i();
    assert_eq!(m1a.to_vec(), m1b.to_vec(), "pqXX: the same message 1");
    let (_, ib) = ib
        .read_message_2(&m2rec)
        .expect("pqXX: the recorded message 2 is accepted");
    let (_m3b, ib) = ib.write_message_3(i_s(), &[3u8; 8]).unwrap();
    let (_, mut tb) = ib
        .read_message_4(&m4rec)
        .expect("pqXX: the recorded message 4 is accepted");
    let mut wb = [0u8; 64];
    let nb = tb.send(b"other", &mut wb).unwrap();
    assert_eq!(na, nb);
    assert_eq!(
        xor(&wa[..5], &wb[..5]),
        xor(b"first", b"other"),
        "pqXX: the first transport record, one key and nonce"
    );

    // pqXX, message 2 recorded, message 3 with another payload.
    let (m1a, ia) = run_i();
    let (_, r) = PqXX::responder(plain(555), PRO)
        .read_message_1(&m1a)
        .unwrap();
    let (m2rec, _r) = r.write_message_2(static_key(12), &[2u8; 8]).unwrap();
    let (_, ia) = ia.read_message_2(&m2rec).unwrap();
    let (m3a, _ia) = ia.write_message_3(i_s(), b"payload3").unwrap();
    let (_, ib) = run_i().1.read_message_2(&m2rec).unwrap();
    let (m3b, _ib) = ib.write_message_3(i_s(), b"another!").unwrap();
    let (a, b) = (m3a.to_vec(), m3b.to_vec());
    let n = a.len();
    // the encrypted skem ciphertext and its tag, the encrypted s and its
    // tag, 8 payload bytes, a 16-byte tag
    assert_eq!(n, (KEM + 16) + (KEM + 16) + 8 + 16);
    assert_eq!(
        a[..n - 24],
        b[..n - 24],
        "pqXX: message 3 is identical up to the payload"
    );
    assert_eq!(
        xor(&a[n - 24..n - 16], &b[n - 24..n - 16]),
        xor(b"payload3", b"another!"),
        "pqXX: the message-3 payloads, one key and nonce"
    );

    // Classical XX.
    let ini = || {
        XX::initiator(plain(842), PRO)
            .write_message_1(&[1u8; 8])
            .unwrap()
    };
    let (m1a, ia) = ini();
    let (_, r) = XX::responder(plain(321), PRO).read_message_1(&m1a).unwrap();
    let (m2rec, _r) = r
        .write_message_2(XSk::from_bytes([7; 32]), &[2u8; 8])
        .unwrap();
    let (_, ia) = ia.read_message_2(&m2rec).unwrap();
    let (_m3a, mut ta) = ia
        .write_message_3(XSk::from_bytes([8; 32]), &[3u8; 8])
        .unwrap();
    let mut wa = [0u8; 64];
    let na = ta.send(b"first", &mut wa).unwrap();
    let (m1b, ib) = ini();
    assert_eq!(m1a.to_vec(), m1b.to_vec(), "XX: the same message 1");
    let (_, ib) = ib
        .read_message_2(&m2rec)
        .expect("XX: the recorded message 2 is accepted");
    let (_m3b, mut tb) = ib
        .write_message_3(XSk::from_bytes([8; 32]), &[3u8; 8])
        .unwrap();
    let mut wb = [0u8; 64];
    let nb = tb.send(b"other", &mut wb).unwrap();
    assert_eq!(na, nb);
    assert_eq!(
        xor(&wa[..5], &wb[..5]),
        xor(b"first", b"other"),
        "XX: one key and nonce"
    );
}

// ── Nobody replays anything ─────────────────────────────────────────────

/// pqIKpsk1. An initiator whose state repeated dials the same responder
/// with another first payload: message 1 is identical up to the payload,
/// and the two payload ciphertexts differ by the XOR of the plaintexts.
#[test]
fn repeated_initiator_reuses_first_message_keys() {
    let run = |payload: &[u8; 12]| {
        let r_pub = static_key(12).public_key().clone();
        let (m1, _) = PqIKpsk1::initiator(plain(831), PRO, r_pub)
            .write_message_1(static_key(11), &psk(), payload)
            .unwrap();
        m1.to_vec()
    };
    let a = run(b"timestamp-12");
    let b = run(b"timestamp-34");
    let n = a.len();
    assert_eq!(
        a[..n - 28],
        b[..n - 28],
        "everything before the payload is identical"
    );
    assert_eq!(
        xor(&a[n - 28..n - 16], &b[n - 28..n - 16]),
        xor(b"timestamp-12", b"timestamp-34"),
        "the two payloads, one key and nonce"
    );
}

/// A one-way sender whose state repeated sends another first payload and
/// other records to the same recipient. Its first payload and the
/// transport records after it are under a key and nonce already used: the
/// ciphertexts of the two lives differ by the XOR of the plaintexts. pqN
/// (two records), classical N and K (one record each).
#[test]
fn repeated_one_way_sender_reuses_its_whole_stream() {
    let (p_a, p_b) = ([1u8; 8], [9u8; 8]);
    let (t_a, t_b) = (b"first record", b"other thing!");
    let (u_a, u_b) = (b"second rec a", b"second rec b");

    // pqN: skem ciphertext | payload 8 | tag 16
    let r_pub = static_key(12).public_key().clone();
    let pqn = |payload: &[u8; 8], t1: &[u8], t2: &[u8]| {
        let (m1, mut tx) = PqN::initiator(plain(901), PRO, r_pub.clone())
            .write_message_1(payload)
            .unwrap();
        let mut w1 = [0u8; 64];
        let n1 = tx.encrypt(t1, &mut w1).unwrap();
        let mut w2 = [0u8; 64];
        let n2 = tx.encrypt(t2, &mut w2).unwrap();
        (m1.to_vec(), w1[..n1].to_vec(), w2[..n2].to_vec())
    };
    let a = pqn(&p_a, t_a, u_a);
    let b = pqn(&p_b, t_b, u_b);
    assert_eq!(a.0[..KEM], b.0[..KEM], "pqN: the skem ciphertext repeats");
    assert_eq!(
        xor(&a.0[KEM..KEM + 8], &b.0[KEM..KEM + 8]),
        xor(&p_a, &p_b),
        "pqN: the first payload, one key and nonce"
    );
    assert_eq!(
        xor(&a.1[..12], &b.1[..12]),
        xor(t_a, t_b),
        "pqN: the first record, one key and nonce"
    );
    assert_eq!(
        xor(&a.2[..12], &b.2[..12]),
        xor(u_a, u_b),
        "pqN: the second record, one key and nonce"
    );

    // N: e 32 | payload 8 | tag 16
    let x_pub = XSk::from_bytes([7; 32]).public_key();
    let n = |payload: &[u8; 8], t1: &[u8]| {
        let (m1, mut tx) = N::initiator(plain(902), PRO, x_pub)
            .write_message_1(payload)
            .unwrap();
        let mut w = [0u8; 64];
        let k = tx.encrypt(t1, &mut w).unwrap();
        (m1.to_vec(), w[..k].to_vec())
    };
    let a = n(&p_a, t_a);
    let b = n(&p_b, t_b);
    assert_eq!(a.0[..32], b.0[..32], "N: the ephemeral repeats");
    assert_eq!(
        xor(&a.0[32..40], &b.0[32..40]),
        xor(&p_a, &p_b),
        "N: the first payload, one key and nonce"
    );
    assert_eq!(
        xor(&a.1[..12], &b.1[..12]),
        xor(t_a, t_b),
        "N: the record, one key and nonce"
    );

    // K: e 32 | payload 8 | tag 16
    let k = |payload: &[u8; 8], t1: &[u8]| {
        let (m1, mut tx) = K::initiator(plain(903), PRO, XSk::from_bytes([8; 32]), x_pub)
            .unwrap()
            .write_message_1(payload)
            .unwrap();
        let mut w = [0u8; 64];
        let k = tx.encrypt(t1, &mut w).unwrap();
        (m1.to_vec(), w[..k].to_vec())
    };
    let a = k(&p_a, t_a);
    let b = k(&p_b, t_b);
    assert_eq!(a.0[..32], b.0[..32], "K: the ephemeral repeats");
    assert_eq!(
        xor(&a.0[32..40], &b.0[32..40]),
        xor(&p_a, &p_b),
        "K: the first payload, one key and nonce"
    );
    assert_eq!(
        xor(&a.1[..12], &b.1[..12]),
        xor(t_a, t_b),
        "K: the record, one key and nonce"
    );
}

/// Both ends repeat together. The second session has another prologue and
/// other payloads; both directions of its transport are under the first
/// session's keys and nonces (the ciphertexts of the two sessions differ by
/// the XOR of the plaintexts). pqIKpsk1 and classical XX. Control: the same
/// with a responder whose state did not repeat.
#[test]
fn both_ends_repeated_run_on_the_first_keys() {
    let (i_a, i_b) = (b"initiator rec A", b"initiator rec B");
    let (r_a, r_b) = (b"responder rec A", b"responder rec B");

    // pqIKpsk1.
    let psk = psk();
    let r_pub = static_key(12).public_key().clone();
    let session = |r_seed: u64, prologue: &[u8], payload: &[u8; 12], t1: &[u8], t2: &[u8]| {
        let (m1, ini) = PqIKpsk1::initiator(plain(811), prologue, r_pub.clone())
            .write_message_1(static_key(11), &psk, payload)
            .unwrap();
        let (_p1, rs2) = PqIKpsk1::responder(plain(r_seed), prologue, static_key(12))
            .unwrap()
            .read_message_1(&m1, &psk)
            .unwrap();
        let (m2, pending) = rs2.write_message_2().unwrap();
        let mut it = ini.read_message_2(&m2).unwrap();
        let mut w1 = [0u8; 64];
        let n1 = it.send(t1, &mut w1).unwrap();
        let mut out = [0u8; 64];
        let (_len, mut rt) = pending.confirm(&w1[..n1], &mut out).unwrap();
        let mut w2 = [0u8; 64];
        let n2 = rt.send(t2, &mut w2).unwrap();
        (m2.to_vec(), w1[..n1].to_vec(), w2[..n2].to_vec())
    };
    let a = session(812, PRO, b"timestamp-12", i_a, r_a);
    let b = session(812, PRO2, b"another-12by", i_b, r_b);
    assert_eq!(
        a.0[..KEM],
        b.0[..KEM],
        "pqIKpsk1: the ekem ciphertext repeats"
    );
    assert_eq!(
        xor(&a.1[..15], &b.1[..15]),
        xor(i_a, i_b),
        "pqIKpsk1: the initiator's transport, one key and nonce"
    );
    assert_eq!(
        xor(&a.2[..15], &b.2[..15]),
        xor(r_a, r_b),
        "pqIKpsk1: the responder's transport, one key and nonce"
    );
    let c = session(999, PRO2, b"another-12by", i_b, r_b);
    assert_ne!(
        xor(&a.1[..15], &c.1[..15]),
        xor(i_a, i_b),
        "pqIKpsk1 control: a responder whose state did not repeat"
    );

    // Classical XX.
    let xx = |r_seed: u64, prologue: &[u8], p: [&[u8; 8]; 3], t1: &[u8], t2: &[u8]| {
        let (m1, i) = XX::initiator(plain(821), prologue)
            .write_message_1(p[0])
            .unwrap();
        let (_p, r) = XX::responder(plain(r_seed), prologue)
            .read_message_1(&m1)
            .unwrap();
        let (m2, r) = r.write_message_2(XSk::from_bytes([7; 32]), p[1]).unwrap();
        let (_p, i) = i.read_message_2(&m2).unwrap();
        let (m3, mut it) = i.write_message_3(XSk::from_bytes([8; 32]), p[2]).unwrap();
        let (_p, mut rt) = r.read_message_3(&m3).unwrap();
        let mut w1 = [0u8; 64];
        let n1 = it.send(t1, &mut w1).unwrap();
        let mut w2 = [0u8; 64];
        let n2 = rt.send(t2, &mut w2).unwrap();
        (w1[..n1].to_vec(), w2[..n2].to_vec())
    };
    let a = xx(822, PRO, [&[1; 8], &[2; 8], &[3; 8]], i_a, r_a);
    let b = xx(822, PRO2, [&[4; 8], &[5; 8], &[6; 8]], i_b, r_b);
    assert_eq!(
        xor(&a.0[..15], &b.0[..15]),
        xor(i_a, i_b),
        "XX: the initiator's transport, one key and nonce"
    );
    assert_eq!(
        xor(&a.1[..15], &b.1[..15]),
        xor(r_a, r_b),
        "XX: the responder's transport, one key and nonce"
    );
    let c = xx(999, PRO2, [&[4; 8], &[5; 8], &[6; 8]], i_b, r_b);
    assert_ne!(
        xor(&a.0[..15], &c.0[..15]),
        xor(i_a, i_b),
        "XX control: a responder whose state did not repeat"
    );
}

// ── Content the peer never sent is accepted ─────────────────────────────

/// pqKN: a responder whose state repeated is sent the recorded `e` with
/// another payload, then the initiator's recorded first record; `confirm`
/// succeeds and `vouch` returns the payload the initiator never sent.
/// pqNN: the responder whose state repeated takes the recorded `e` with
/// another payload and accepts the initiator's recorded first record.
/// Control for each: the same with a responder whose state did not repeat.
#[test]
fn repeated_responder_vouches_for_a_spliced_first_payload() {
    // pqKN: e | payload 8, in clear.
    let i_pub = static_key(11).public_key().clone();
    let (m1a, hs) = PqKN::initiator(plain(77), PRO, static_key(11))
        .unwrap()
        .write_message_1(&[1u8; 8])
        .unwrap();
    let life = |m1: &[u8; KEM + 8], seed: u64| {
        let (p1, rs) = PqKN::responder(plain(seed), PRO, i_pub.clone())
            .read_message_1(m1)
            .unwrap();
        let (m2, pending) = rs.write_message_2(&[2u8; 8]).unwrap();
        (p1, m2, pending)
    };
    let (_p1a, m2a, _pending_a) = life(&m1a, 610);
    let (_p2, mut it) = hs.read_message_2(&m2a).unwrap();
    let mut rec = [0u8; 64];
    let n = it.send(b"confirm", &mut rec).unwrap();
    let mut out = [0u8; 64];
    let mut m1b = m1a;
    m1b[KEM..].copy_from_slice(&[9u8; 8]);
    let (p1b, _m2b, pending_b) = life(&m1b, 610);
    let (_, rt_b) = pending_b
        .confirm(&rec[..n], &mut out)
        .expect("pqKN: confirm succeeds on the recorded first record");
    assert_eq!(
        rt_b.vouch(p1b).unwrap(),
        [9u8; 8],
        "pqKN: vouch returns a payload the initiator never sent"
    );
    let (_p, _m, pending_c) = life(&m1b, 611);
    assert!(
        pending_c.confirm(&rec[..n], &mut out).is_err(),
        "pqKN control: a responder whose state did not repeat"
    );

    // pqNN: e | payload 8, in clear.
    let (m1, hs) = PqNN::initiator(plain(77), PRO)
        .write_message_1(&[1u8; 8])
        .unwrap();
    let life = |m: &[u8; KEM + 8], seed: u64| {
        let (p1, r) = PqNN::responder(plain(seed), PRO).read_message_1(m).unwrap();
        let (m2, t) = r.write_message_2(&[2u8; 8]).unwrap();
        (p1, m2, t)
    };
    let (_p, m2a, _t) = life(&m1, 42);
    let (_p2, mut it) = hs.read_message_2(&m2a).unwrap();
    let mut rec = [0u8; 64];
    let n = it.send(b"first record", &mut rec).unwrap();
    let mut m1s = m1;
    m1s[KEM..].copy_from_slice(&[9u8; 8]);
    let (p1b, _m2b, mut tb) = life(&m1s, 42);
    assert_eq!(p1b, [9u8; 8]);
    let len = tb
        .receive(&rec[..n], &mut out)
        .expect("pqNN: the recorded first record is accepted");
    assert_eq!(&out[..len], b"first record");
    let (_p, _m, mut tc) = life(&m1s, 43);
    assert!(
        tc.receive(&rec[..n], &mut out).is_err(),
        "pqNN control: a responder whose state did not repeat"
    );
}

/// A responder whose state repeated takes the recorded `e` with another
/// clear payload and writes a second message with the same `ekem`
/// ciphertext (pqXX) or the same `e` (classical XX), the same ciphertext
/// bodies for `s` and for the payload, and other tags: one key and nonce
/// under another transcript. A second message with another payload shows
/// the XOR of the plaintexts (pqXX). Control: a responder whose state did
/// not repeat.
#[test]
fn repeated_responder_reuses_keys_under_another_transcript() {
    // pqXX: ekem ct | s + tag 16 | payload 8 + tag 16
    let (m1a, _ia) = PqXX::initiator(plain(77), PRO)
        .write_message_1(&[1u8; 8])
        .unwrap();
    let mut m1b = m1a;
    m1b[KEM..].copy_from_slice(&[9u8; 8]);
    let life = |m1: &[u8; KEM + 8], seed: u64, payload: &[u8; 8]| {
        let (_, r) = PqXX::responder(plain(seed), PRO)
            .read_message_1(m1)
            .unwrap();
        let (m2, _r) = r.write_message_2(static_key(12), payload).unwrap();
        m2.to_vec()
    };
    let a = life(&m1a, 851, &[2u8; 8]);
    let b = life(&m1b, 851, &[2u8; 8]);
    let (s, p) = (KEM, 2 * KEM + 16);
    assert_eq!(a[..KEM], b[..KEM], "pqXX: the same ekem ciphertext");
    assert_eq!(a[s..s + KEM], b[s..s + KEM], "pqXX: s, the same body");
    assert_ne!(a[s + KEM..p], b[s + KEM..p], "pqXX: s, another tag");
    assert_eq!(a[p..p + 8], b[p..p + 8], "pqXX: payload, the same body");
    assert_ne!(a[p + 8..], b[p + 8..], "pqXX: payload, another tag");
    let c = life(&m1b, 851, &[7u8; 8]);
    assert_eq!(
        xor(&a[p..p + 8], &c[p..p + 8]),
        xor(&[2u8; 8], &[7u8; 8]),
        "pqXX: another responder payload, one key and nonce"
    );
    let d = life(&m1b, 999, &[2u8; 8]);
    assert_ne!(
        a[..KEM],
        d[..KEM],
        "pqXX control: a responder whose state did not repeat"
    );

    // Classical XX: e 32 | s 32 + tag 16 | payload 8 + tag 16
    let (m1, _i) = XX::initiator(plain(77), PRO)
        .write_message_1(&[1u8; 8])
        .unwrap();
    let mut m1s = m1;
    m1s[32..].copy_from_slice(&[9u8; 8]);
    let life = |m: &[u8; 40], seed: u64| {
        let (_, r) = XX::responder(plain(seed), PRO).read_message_1(m).unwrap();
        let (m2, _r) = r
            .write_message_2(XSk::from_bytes([7; 32]), &[2u8; 8])
            .unwrap();
        m2.to_vec()
    };
    let a = life(&m1, 852);
    let b = life(&m1s, 852);
    assert_eq!(a[..32], b[..32], "XX: the responder's e repeats");
    assert_eq!(a[32..64], b[32..64], "XX: s, the same body");
    assert_ne!(a[64..80], b[64..80], "XX: s, another tag");
    assert_eq!(a[80..88], b[80..88], "XX: payload, the same body");
    assert_ne!(a[88..], b[88..], "XX: payload, another tag");
    let d = life(&m1s, 999);
    assert_ne!(
        a[..32],
        d[..32],
        "XX control: a responder whose state did not repeat"
    );
}

/// Classical KN, a responder whose state repeated. In place of the
/// recorded `e` it is sent bytes it has never seen, with another payload:
/// over X25519 the same key in another encoding (the unused high bit of
/// the recorded `e` set), over P-256 another public key, the negated point,
/// which has the same x-coordinate and so gives the same Diffie–Hellman
/// result. In both, the responder takes the payload, its own `e` is the
/// first life's, and it accepts the initiator's recorded first record.
#[test]
fn reencoded_ephemeral_gives_the_first_keys() {
    // X25519: e 32 | payload 8
    let i_s = || XSk::from_bytes([8; 32]);
    let i_pub = i_s().public_key();
    let (m1, hs) = KN::initiator(plain(77), PRO, i_s())
        .unwrap()
        .write_message_1(&[1u8; 8])
        .unwrap();
    let life = |m: &[u8; 40]| {
        let (p1, r) = KN::responder(plain(42), PRO, i_pub)
            .read_message_1(m)
            .unwrap();
        let (m2, t) = r.write_message_2(&[2u8; 8]).unwrap();
        (p1, m2, t)
    };
    let (_p, m2a, _t) = life(&m1);
    let (_p2, mut it) = hs.read_message_2(&m2a).unwrap();
    let mut rec = [0u8; 64];
    let n = it.send(b"first record", &mut rec).unwrap();
    let mut out = [0u8; 64];
    let mut m1s = m1;
    m1s[31] ^= 0x80;
    m1s[32..].copy_from_slice(&[9u8; 8]);
    assert_ne!(m1[..32], m1s[..32], "X25519: bytes the responder never saw");
    let (p1b, m2b, mut tb) = life(&m1s);
    assert_eq!(p1b, [9u8; 8]);
    assert_eq!(
        m2a[..32],
        m2b[..32],
        "X25519: the responder's own e repeats"
    );
    let len = tb
        .receive(&rec[..n], &mut out)
        .expect("X25519: the recorded first record is accepted");
    assert_eq!(&out[..len], b"first record");

    // P-256: e 65 (0x04 | x | y) | payload 8
    use hiss::curve::p256::P256r1PrivateKey as PSk;
    let i_s = || PSk::from_bytes([8; 32]).unwrap();
    let i_pub = i_s().public();
    let (m1, hs) = KNp256::initiator(plain(77), PRO, i_s())
        .unwrap()
        .write_message_1(&[1u8; 8])
        .unwrap();
    assert_eq!(m1.len(), 65 + 8);
    let life = |m: &[u8; 73]| {
        let (p1, r) = KNp256::responder(plain(42), PRO, i_pub)
            .read_message_1(m)
            .ok()?;
        let (m2, t) = r.write_message_2(&[2u8; 8]).unwrap();
        Some((p1, m2, t))
    };
    let (_p, m2a, _t) = life(&m1).unwrap();
    let (_p2, mut it) = hs.read_message_2(&m2a).unwrap();
    let mut rec = [0u8; 64];
    let n = it.send(b"first record", &mut rec).unwrap();
    // The negated point: y := p - y, p = 2^256 - 2^224 + 2^192 + 2^96 - 1.
    let p: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];
    let mut m1s = m1;
    let mut borrow = 0i16;
    for k in (0..32).rev() {
        let d = i16::from(p[k]) - i16::from(m1[33 + k]) - borrow;
        (m1s[33 + k], borrow) = if d < 0 {
            ((d + 256) as u8, 1)
        } else {
            (d as u8, 0)
        };
    }
    assert_eq!(borrow, 0);
    m1s[65..].copy_from_slice(&[9u8; 8]);
    assert_eq!(m1[..33], m1s[..33], "P-256: the same x-coordinate");
    assert_ne!(
        m1[33..65],
        m1s[33..65],
        "P-256: bytes the responder never saw"
    );
    let (p1b, m2b, mut tb) = life(&m1s).expect("P-256: the negated point is read");
    assert_eq!(p1b, [9u8; 8]);
    assert_eq!(m2a[..65], m2b[..65], "P-256: the responder's own e repeats");
    let len = tb
        .receive(&rec[..n], &mut out)
        .expect("P-256: the recorded first record is accepted");
    assert_eq!(&out[..len], b"first record");
}

/// Custom classical KNpsk2 (`-> e`, `<- e, ee, se, psk`), a responder whose
/// state repeated. Its first payload is encrypted under a key made of the
/// public `e` alone. A party with no key and no pre-shared key writes
/// another first payload around the recorded `e`; the responder takes it,
/// its own `e` is the first life's, and it accepts the initiator's recorded
/// first record. Control: a responder whose state did not repeat.
#[test]
fn late_psk_first_payload_is_replaced_by_anyone_classical() {
    let psk = psk();
    let i_s = || XSk::from_bytes([8; 32]);
    let i_pub = i_s().public_key();
    let (m1, hs) = KNpsk2::initiator(plain(77), PRO, i_s())
        .unwrap()
        .write_message_1(&[1u8; 8])
        .unwrap();
    assert_eq!(m1.len(), 32 + 8 + 16, "the first payload is encrypted");
    let life = |m: &[u8; 56], seed: u64| {
        let (p1, r) = KNpsk2::responder(plain(seed), PRO, i_pub)
            .read_message_1(m)
            .unwrap();
        let (m2, t) = r.write_message_2(&psk, &[2u8; 8]).unwrap();
        (p1, m2, t)
    };
    let (p1a, m2a, _ta) = life(&m1, 42);
    assert_eq!(p1a, [1u8; 8]);
    let (_p2, mut it) = hs.read_message_2(&m2a, &psk).unwrap();
    let mut rec = [0u8; 64];
    let n = it.send(b"first record", &mut rec).unwrap();
    let mut out = [0u8; 64];

    // The recorded e, the initiator's public static, no pre-shared key.
    let e_rec = X25519PublicKey::from_bytes(&m1[..32]).unwrap();
    let (m1s, _) = KNpsk2::initiator(ForgeDh { e: e_rec }, PRO, PubOnly(i_pub))
        .unwrap()
        .write_message_1(&[9u8; 8])
        .unwrap();
    assert_eq!(m1s[..32], m1[..32], "the recorded e");
    let (p1b, m2b, mut tb) = life(&m1s, 42);
    assert_eq!(p1b, [9u8; 8], "the responder takes the replaced payload");
    assert_eq!(m2a[..32], m2b[..32], "the responder's own e repeats");
    let len = tb
        .receive(&rec[..n], &mut out)
        .expect("the recorded first record is accepted");
    assert_eq!(&out[..len], b"first record");
    let (_p, _m, mut tc) = life(&m1s, 43);
    assert!(
        tc.receive(&rec[..n], &mut out).is_err(),
        "control: a responder whose state did not repeat"
    );
}

/// Custom classical KNpsk0 (`-> psk, e`, `<- e, ee, se`), a responder whose
/// state repeated. A holder of the pre-shared key with no private key
/// writes another first payload around the recorded `e`; the responder
/// takes it and accepts the initiator's recorded first record. Control: a
/// responder whose state did not repeat.
#[test]
fn psk_first_payload_is_replaced_by_a_psk_holder_classical() {
    let psk = psk();
    let i_s = || XSk::from_bytes([8; 32]);
    let i_pub = i_s().public_key();
    let (m1, hs) = KNpsk0::initiator(plain(77), PRO, i_s())
        .unwrap()
        .write_message_1(&psk, &[1u8; 8])
        .unwrap();
    let life = |m: &[u8; 56], seed: u64| {
        let (p1, r) = KNpsk0::responder(plain(seed), PRO, i_pub)
            .read_message_1(m, &psk)
            .unwrap();
        let (m2, t) = r.write_message_2(&[2u8; 8]).unwrap();
        (p1, m2, t)
    };
    let (_p1a, m2a, _ta) = life(&m1, 42);
    let (_p2, mut it) = hs.read_message_2(&m2a).unwrap();
    let mut rec = [0u8; 64];
    let n = it.send(b"first record", &mut rec).unwrap();
    let mut out = [0u8; 64];

    let e_rec = X25519PublicKey::from_bytes(&m1[..32]).unwrap();
    let (m1s, _) = KNpsk0::initiator(ForgeDh { e: e_rec }, PRO, PubOnly(i_pub))
        .unwrap()
        .write_message_1(&psk, &[9u8; 8])
        .unwrap();
    assert_eq!(m1s[..32], m1[..32], "the recorded e");
    let (p1b, _m2b, mut tb) = life(&m1s, 42);
    assert_eq!(p1b, [9u8; 8], "the responder takes the replaced payload");
    let len = tb
        .receive(&rec[..n], &mut out)
        .expect("the recorded first record is accepted");
    assert_eq!(&out[..len], b"first record");
    let (_p, _m, mut tc) = life(&m1s, 43);
    assert!(
        tc.receive(&rec[..n], &mut out).is_err(),
        "control: a responder whose state did not repeat"
    );
}

// ── A first message written anew is answered with the old coins ────────

/// A responder whose state repeated is sent a first message written anew
/// around a recorded `e`, by a party with its own `skem` ciphertext and its
/// own payload: on pqNK a party with no key, on pqIKpsk1 a holder of the
/// pre-shared key with no private key, claiming another party's static. The
/// read accepts the message, and the `ekem` ciphertext of message 2 is the
/// first life's, byte for byte. Control: a responder whose state did not
/// repeat.
#[test]
fn first_message_written_anew_is_answered_with_the_first_coins() {
    let r_pub = static_key(12).public_key().clone();

    // pqNK: skem ct | e | payload 8 + tag 16
    let (m1a, _ia) = PqNK::initiator(plain(77), PRO, r_pub.clone())
        .write_message_1(&[1u8; 8])
        .unwrap();
    let e_rec = MlKem1024PublicKey::from_bytes(&m1a[KEM..2 * KEM]).unwrap();
    let (m1b, _) = PqNK::initiator(
        SpliceKem {
            e: e_rec,
            inner: plain(999),
        },
        PRO,
        r_pub.clone(),
    )
    .write_message_1(&[9u8; 8])
    .unwrap();
    assert_ne!(m1a[..KEM], m1b[..KEM], "pqNK: its own skem ciphertext");
    assert_eq!(m1a[KEM..2 * KEM], m1b[KEM..2 * KEM], "pqNK: the recorded e");
    let life = |m: &[u8; 2 * KEM + 8 + 16], seed: u64| {
        let (p1, r) = PqNK::responder(plain(seed), PRO, static_key(12))
            .unwrap()
            .read_message_1(m)
            .expect("pqNK: the read accepts the message");
        let (m2, _t) = r.write_message_2(&[2u8; 8]).unwrap();
        (p1, m2.to_vec())
    };
    let (_pa, m2a) = life(&m1a, 42);
    let (pb, m2b) = life(&m1b, 42);
    assert_eq!(
        pb, [9u8; 8],
        "pqNK: the responder takes the writer's payload"
    );
    assert_eq!(
        m2a[..KEM],
        m2b[..KEM],
        "pqNK: the ekem ciphertext of message 2 is the first life's"
    );
    let (_pc, m2c) = life(&m1b, 999);
    assert_ne!(
        m2a[..KEM],
        m2c[..KEM],
        "pqNK control: a responder whose state did not repeat"
    );

    // pqIKpsk1: skem ct | e | s + tag 16 | payload 12 + tag 16
    let psk = psk();
    let a_pub = static_key(31).public_key().clone();
    let (m1a, _ini) = PqIKpsk1::initiator(plain(131), PRO, r_pub.clone())
        .write_message_1(static_key(31), &psk, &TS)
        .unwrap();
    let e_rec = MlKem1024PublicKey::from_bytes(&m1a[KEM..2 * KEM]).unwrap();
    let (m1b, _) = PqIKpsk1::initiator(
        SpliceKem {
            e: e_rec,
            inner: plain(999),
        },
        PRO,
        r_pub.clone(),
    )
    .write_message_1(PubKem(a_pub), &psk, b"another-12by")
    .unwrap();
    assert_ne!(m1a[..KEM], m1b[..KEM], "pqIKpsk1: its own skem ciphertext");
    assert_eq!(
        m1a[KEM..2 * KEM],
        m1b[KEM..2 * KEM],
        "pqIKpsk1: the recorded e"
    );
    let life = |m: &[u8; 3 * KEM + 16 + 12 + 16], seed: u64| {
        let (p1, rs2): (Claimed<[u8; 12]>, _) =
            PqIKpsk1::responder(plain(seed), PRO, static_key(12))
                .unwrap()
                .read_message_1(m, &psk)
                .expect("pqIKpsk1: the read accepts the message");
        let (m2, _pending) = rs2.write_message_2().unwrap();
        (*p1.unverified(), m2.to_vec())
    };
    let (_pa, m2a) = life(&m1a, 871);
    let (pb, m2b) = life(&m1b, 871);
    assert_eq!(
        &pb, b"another-12by",
        "pqIKpsk1: the responder takes the writer's payload, as a claim"
    );
    assert_eq!(
        m2a[..KEM],
        m2b[..KEM],
        "pqIKpsk1: the ekem ciphertext of message 2 is the first life's"
    );
    let (_pc, m2c) = life(&m1b, 999);
    assert_ne!(
        m2a[..KEM],
        m2c[..KEM],
        "pqIKpsk1 control: a responder whose state did not repeat"
    );
}

// ── A repeated coin reaches someone else ────────────────────────────────

/// pqNN. A responder answers an initiator; its state then repeats, and a
/// stranger with an ephemeral of its own dials it. The `ekem` coin the
/// responder draws for the stranger is the coin of the earlier session
/// (read from a log of the responder's generator). With that coin and the
/// recorded message 1, the stranger writes the earlier message 2 again and
/// reads the initiator's recorded first record.
#[test]
fn repeated_coin_is_sent_to_a_later_peer() {
    // The earlier session, recorded.
    let (m1a, ia) = PqNN::initiator(plain(77), PRO)
        .write_message_1(&[1u8; 8])
        .unwrap();
    let log1 = Log::default();
    let (_p, r1) = PqNN::responder(tapped(602, &log1), PRO)
        .read_message_1(&m1a)
        .unwrap();
    let (m2a, _t1) = r1.write_message_2(&[2u8; 8]).unwrap();
    let (_p2, mut ta) = ia.read_message_2(&m2a).unwrap();
    let mut rec = [0u8; 64];
    let n = ta.send(b"secret of A", &mut rec).unwrap();
    assert_eq!(log1.borrow().len(), 1, "the responder draws one coin");
    let coin1 = coin(&log1, 0);

    // The same responder state, a stranger.
    let (m1e, ie) = PqNN::initiator(plain(88), PRO)
        .write_message_1(&[5u8; 8])
        .unwrap();
    assert_ne!(m1a[..KEM], m1e[..KEM], "another ephemeral");
    let log2 = Log::default();
    let (_p, r2) = PqNN::responder(tapped(602, &log2), PRO)
        .read_message_1(&m1e)
        .unwrap();
    let (m2e, _t2) = r2.write_message_2(&[2u8; 8]).unwrap();
    assert!(
        ie.read_message_2(&m2e).is_ok(),
        "the stranger's own session"
    );
    assert_eq!(
        coin(&log2, 0),
        coin1,
        "the coin sent to the stranger is the earlier session's"
    );

    // With the coin and the recording.
    let (_p, rf) = PqNN::responder(script(coin1), PRO)
        .read_message_1(&m1a)
        .unwrap();
    let (m2f, mut tf) = rf.write_message_2(&[2u8; 8]).unwrap();
    assert_eq!(m2f.to_vec(), m2a.to_vec(), "the earlier message 2 again");
    let mut out = [0u8; 64];
    let len = tf
        .receive(&rec[..n], &mut out)
        .expect("the stranger reads the recorded first record");
    assert_eq!(&out[..len], b"secret of A");
}

/// pqIKpsk1, both directions, with coins read from a log of the generator.
///
/// The responder's side. A holder of the pre-shared key dials the
/// responder as itself and is sent the responder's `skem` coin. The
/// responder's state then repeats, and the same party, with no private key
/// for it, claims another party's static key: the responder shows that
/// static, the coin it encapsulates to it is the coin the party was sent,
/// the party reads message 2, and `confirm` succeeds on the party's first
/// record. Control: a responder whose state did not repeat.
///
/// The initiator's side. An initiator dials a first responder, which is
/// sent the initiator's `skem` coin. The initiator's state then repeats and
/// it dials another responder; the first responder, with the pre-shared
/// key and that coin and no private key of the other, answers in its
/// place: it reads message 1, the initiator accepts its message 2, and the
/// initiator's first record opens at it. Control: an initiator whose state
/// did not repeat.
#[test]
fn repeated_coin_lets_an_earlier_peer_pass_as_another() {
    let psk = psk();
    let v_s = || static_key(12);
    let v_pub = v_s().public_key().clone();

    // ── The responder's side. ──
    // The party dials the responder (generator 861) as itself.
    let log1 = Log::default();
    let (m1, _) = PqIKpsk1::initiator(plain(132), PRO, v_pub.clone())
        .write_message_1(static_key(32), &psk, &TS)
        .unwrap();
    let (_p, rs2) = PqIKpsk1::responder(tapped(861, &log1), PRO, v_s())
        .unwrap()
        .read_message_1(&m1, &psk)
        .unwrap();
    let _ = rs2.write_message_2().unwrap();
    assert_eq!(
        log1.borrow().len(),
        2,
        "the responder draws ekem, then skem"
    );
    let sent = coin(&log1, 1);

    // The party claims another static, holding the coin it was sent.
    let other = static_key(31).public_key().clone();
    let claim = |r_seed: u64, log: &Log| {
        let (c, matched) = claimer(4242);
        let (m1, ini) = PqIKpsk1::initiator(c, PRO, v_pub.clone())
            .write_message_1(
                CKey::Claimed {
                    public: other.clone(),
                    coin: sent,
                },
                &psk,
                &TS,
            )
            .unwrap();
        let (_c, mid) = PqIKpsk1::responder(tapped(r_seed, log), PRO, v_s())
            .unwrap()
            .read_message_1_intro(&m1)
            .unwrap();
        let shows_other = mid.claimed_static().unverified().as_ref() == other.as_ref();
        let (_p1, rs2): (Claimed<[u8; 12]>, _) = mid.complete(&psk).unwrap();
        let (m2, pending) = rs2.write_message_2().unwrap();
        let confirmed = match ini.read_message_2(&m2) {
            Ok(mut it) => {
                let mut wire = [0u8; 64];
                let n = it.send(b"as the other party", &mut wire).unwrap();
                let mut out = [0u8; 64];
                Some(pending.confirm(&wire[..n], &mut out).is_ok())
            }
            Err(_) => None,
        };
        let reproduced = matched.borrow().iter().any(|m| *m);
        (shows_other, reproduced, confirmed)
    };
    let log2 = Log::default();
    assert_eq!(
        claim(861, &log2),
        (true, true, Some(true)),
        "the responder shows the other static; the party reads message 2; confirm succeeds"
    );
    assert_eq!(
        coin(&log2, 1),
        sent,
        "the coin for the other static is the coin the party was sent"
    );
    let log3 = Log::default();
    assert_eq!(
        claim(999, &log3),
        (true, false, None),
        "control: a responder whose state did not repeat"
    );

    // ── The initiator's side. ──
    // The initiator (generator 871) dials the first responder (static 32).
    let y_pub = static_key(32).public_key().clone();
    let log1 = Log::default();
    let _ = PqIKpsk1::initiator(tapped(871, &log1), PRO, y_pub)
        .write_message_1(static_key(11), &psk, &TS)
        .unwrap();
    assert_eq!(log1.borrow().len(), 3, "the initiator draws skem, d, z");
    let sent = coin(&log1, 0);

    let answer = |i_seed: u64, log: &Log| {
        let (m1, ini) = PqIKpsk1::initiator(tapped(i_seed, log), PRO, v_pub.clone())
            .write_message_1(static_key(11), &psk, &TS)
            .unwrap();
        let (c, _matched) = claimer(4343);
        let rsp = PqIKpsk1::responder(
            c,
            PRO,
            CKey::Claimed {
                public: v_pub.clone(),
                coin: sent,
            },
        )
        .unwrap();
        let Ok((_p, rs2)) = rsp.read_message_1(&m1, &psk) else {
            return (false, false, false);
        };
        let (m2, pending) = rs2.write_message_2().unwrap();
        let Ok(mut it) = ini.read_message_2(&m2) else {
            return (true, false, false);
        };
        let mut wire = [0u8; 64];
        let n = it.send(b"to the other responder", &mut wire).unwrap();
        let mut out = [0u8; 64];
        (true, true, pending.confirm(&wire[..n], &mut out).is_ok())
    };
    let log2 = Log::default();
    assert_eq!(
        answer(871, &log2),
        (true, true, true),
        "the first responder reads message 1; the initiator accepts its message 2"
    );
    assert_eq!(
        coin(&log2, 0),
        sent,
        "the coin to the other responder's static is the coin the first was sent"
    );
    let log3 = Log::default();
    assert_eq!(
        answer(999, &log3),
        (false, false, false),
        "control: an initiator whose state did not repeat"
    );
}

// ── A cloned provider ───────────────────────────────────────────────────

/// A small generator of this file's own whose clone copies its state
/// (splitmix64). Not a cryptographic generator.
#[derive(Clone)]
struct Copied(u64);

impl TryRng for Copied {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.try_next_u64()? as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Ok(z ^ (z >> 31))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for chunk in dst.chunks_mut(8) {
            let v = self.try_next_u64()?.to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
        Ok(())
    }
}

// Marker only: a test generator whose clone copies its state.
impl TryCryptoRng for Copied {}

/// Two clones of an `EphemeralOnly` over a generator whose clone copies its
/// state draw the same coins (the same ciphertext to one key) and the same
/// next ephemeral key. Control: one provider encapsulating twice gives two
/// ciphertexts.
#[test]
fn cloned_provider_repeats_coins() {
    let mut p = EphemeralOnly::new(Copied(7));
    let sk = CryptoKeyProvider::<MlKem1024>::generate_static_key(&mut p).unwrap();
    let pk = CryptoKeyProvider::<MlKem1024>::public_key(&p, &sk).unwrap();
    let mut a = p.clone();
    let mut b = p.clone();
    let (ca, _) = KemProvider::<MlKem1024>::encapsulate(&mut a, &pk).unwrap();
    let (cb, _) = KemProvider::<MlKem1024>::encapsulate(&mut b, &pk).unwrap();
    assert_eq!(
        ca.as_ref(),
        cb.as_ref(),
        "the same coin, the same ciphertext"
    );
    let ea = CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut a).unwrap();
    let eb = CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut b).unwrap();
    let pa = CryptoKeyProvider::<MlKem1024>::public_key(&a, &ea).unwrap();
    let pb = CryptoKeyProvider::<MlKem1024>::public_key(&b, &eb).unwrap();
    assert_eq!(pa.as_ref(), pb.as_ref(), "the same next ephemeral key");

    let (c1, _) = KemProvider::<MlKem1024>::encapsulate(&mut p, &pk).unwrap();
    let (c2, _) = KemProvider::<MlKem1024>::encapsulate(&mut p, &pk).unwrap();
    assert_ne!(c1.as_ref(), c2.as_ref(), "control: one provider, two coins");
}
