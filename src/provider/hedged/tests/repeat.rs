//! Unit tests under a repeated generator state: the seed, the source's
//! output and the block counter all the same in two lives. Only a unit
//! test can repeat the counter, through the per-instance `counting_from`.
//!
//! "The generator alone" is `EphemeralOnly<Hedged<_>>`; "the wrapper" is
//! `HedgedKem<EphemeralOnly<Hedged<_>>>`. Coins are compared through a
//! log inside the provider (`Tap`), since ciphertexts to two keys always
//! differ. Each test asserts what was observed in the runs it makes, and
//! nothing about runs it does not make.

#![allow(clippy::too_many_lines)]

use std::cell::RefCell;
use std::convert::Infallible;
use std::fmt;
use std::sync::{Arc, Mutex};

use cryptoxide::hashing::sha2::Sha512 as CxSha512;
use cryptoxide::hmac;
use hiss::curve::Curve;
use hiss::curve::mlkem::{MlKem768PrivateKey, MlKem1024PrivateKey, MlKem1024PublicKey};
use hiss::noise::{
    AesGcm, Blake2b, ChaChaPoly, Claimed, HandshakeError, KemCurve, MlKem768, MlKem1024, Sha512,
    X25519,
};
use hiss::provider::{CryptoKeyProvider, EphemeralOnly, KemProvider, SharedKem};
use hiss::psk::Psk;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng, TryCryptoRng, TryRng};

use super::super::{
    ENCAPSULATION as ENCAPSULATE, Hedged, HedgedKem, HedgedKemError, HedgedSeed, LABEL,
    bind_step as binding, lock,
};

const PRO: &[u8] = b"hedged unit tests";
const TS: [u8; 12] = *b"timestamp-12";

thread_local! {
    /// A context that `hedged` gives every generator it builds on this
    /// thread, for the controls that run a whole scenario with the same
    /// context in both lives.
    static LIFE_CONTEXT: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

/// Runs `scenario` with every generator `hedged` builds given `context`.
fn with_life_context<T>(context: &[u8], scenario: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            LIFE_CONTEXT.with(|c| *c.borrow_mut() = None);
        }
    }
    LIFE_CONTEXT.with(|c| *c.borrow_mut() = Some(context.to_vec()));
    let _reset = Reset;
    scenario()
}

/// A generator over `entropy` from the seed bytes `seed`, counting on its
/// own from 0 (a caller's `counting_from` moves the start), with the
/// context of `with_life_context` if one is set.
fn hedged<E>(seed: &[u8; 32], entropy: E) -> Hedged<E> {
    let g = Hedged::new(
        &HedgedSeed::from_bytes(seed).expect("a test seed is not all zero"),
        entropy,
    )
    .counting_from(0);
    match LIFE_CONTEXT.with(|c| c.borrow().clone()) {
        Some(context) => g.with_context(&context),
        None => g,
    }
}

hiss::noise! {
    pub PqIKpsk1 as "pqIKpsk1"<MlKem1024, AesGcm, Sha512> {
        <- s
        ...
        -> skem, e, s, psk [12]
        <- ekem, skem
    }
}
hiss::noise! {
    pub PqIKpsk1S as "pqIKpsk1"<MlKem768, AesGcm, Sha512> {
        <- s
        ...
        -> skem, e, s, psk [12]
        <- ekem, skem
    }
}
hiss::noise! {
    pub XX<X25519, ChaChaPoly, Blake2b> {
        -> e
        <- e, ee, s, es
        -> s, se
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

// ── A log of what a generator was asked ─────────────────────────────────

type Log = Arc<Mutex<Vec<(&'static str, Vec<u8>)>>>;

/// Logs every request, by method, with the bytes returned.
struct Tap<G> {
    inner: G,
    log: Log,
}
impl<G: TryRng> TryRng for Tap<G> {
    type Error = G::Error;
    fn try_next_u32(&mut self) -> Result<u32, G::Error> {
        let v = self.inner.try_next_u32()?;
        self.log
            .lock()
            .unwrap()
            .push(("next_u32", v.to_le_bytes().to_vec()));
        Ok(v)
    }
    fn try_next_u64(&mut self) -> Result<u64, G::Error> {
        let v = self.inner.try_next_u64()?;
        self.log
            .lock()
            .unwrap()
            .push(("next_u64", v.to_le_bytes().to_vec()));
        Ok(v)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), G::Error> {
        self.inner.try_fill_bytes(dst)?;
        self.log.lock().unwrap().push(("fill_bytes", dst.to_vec()));
        Ok(())
    }
}
impl<G: TryCryptoRng> TryCryptoRng for Tap<G> {}

fn draws(log: &Log) -> Vec<Vec<u8>> {
    log.lock().unwrap().iter().map(|(_, b)| b.clone()).collect()
}
fn all_fill_32(log: &Log) -> bool {
    log.lock()
        .unwrap()
        .iter()
        .all(|(m, b)| *m == "fill_bytes" && b.len() == 32)
}

// ── Harness ─────────────────────────────────────────────────────────────

fn static_key(seed: u64) -> MlKem1024PrivateKey {
    MlKem1024PrivateKey::generate(StdRng::seed_from_u64(seed)).unwrap()
}
fn psk() -> Psk {
    Psk::from_bytes([0x5a; 32])
}

/// A plain software provider over `StdRng`, for the side not under test.
fn plain(seed: u64) -> EphemeralOnly<StdRng> {
    EphemeralOnly::new(StdRng::seed_from_u64(seed))
}

/// What one provider under test was asked, at both levels.
#[derive(Default, Clone)]
struct Taps {
    /// Requests the hedged generator made of the entropy source.
    entropy: Log,
    /// Requests the software provider made of the hedged generator: the coins.
    coins: Log,
}

/// Mechanism 1 alone: `EphemeralOnly<Tap<Hedged<Tap<StdRng>>>>`.
fn m1(seed: u8, entropy: u64, counter: u64, t: &Taps) -> EphemeralOnly<Tap<Hedged<Tap<StdRng>>>> {
    EphemeralOnly::new(Tap {
        inner: hedged(
            &[seed; 32],
            Tap {
                inner: StdRng::seed_from_u64(entropy),
                log: t.entropy.clone(),
            },
        )
        .counting_from(counter),
        log: t.coins.clone(),
    })
}

/// Mechanisms 1 and 2: the wrapper over the same stack.
fn m2(
    seed: u8,
    entropy: u64,
    counter: u64,
    t: &Taps,
) -> HedgedKem<EphemeralOnly<Tap<Hedged<Tap<StdRng>>>>> {
    let hedged = hedged(
        &[seed; 32],
        Tap {
            inner: StdRng::seed_from_u64(entropy),
            log: t.entropy.clone(),
        },
    )
    .counting_from(counter);
    let coins = t.coins.clone();
    HedgedKem::new(hedged, move |h| {
        EphemeralOnly::new(Tap {
            inner: h,
            log: coins,
        })
    })
}

/// Message 1 from an honest initiator with static `i_seed`, then the
/// responder under test answers. Returns the responder's coins.
fn answer<PR>(pr: PR, i_seed: u64, i_rng: u64, t: &Taps) -> Vec<Vec<u8>>
where
    PR: KemProvider<MlKem1024, PrivateKey = MlKem1024PrivateKey>,
{
    let r_s = static_key(12);
    let r_pub = r_s.public_key().clone();
    let psk = psk();
    let (m1, _) = PqIKpsk1::initiator(plain(i_rng), PRO, r_pub)
        .write_message_1(static_key(i_seed), &psk, &TS)
        .unwrap();
    let (_, rs2) = PqIKpsk1::responder(pr, PRO, r_s)
        .unwrap()
        .read_message_1(&m1, &psk)
        .unwrap();
    let _ = rs2.write_message_2().unwrap();
    draws(&t.coins)
}

/// The initiator under test writes message 1 to the responder with static
/// `r_seed`. Returns the initiator's coins: `m` (skem), `d`, `z`.
fn dial<PI>(pi: PI, r_seed: u64, t: &Taps) -> Vec<Vec<u8>>
where
    PI: KemProvider<MlKem1024, PrivateKey = MlKem1024PrivateKey>,
{
    let r_pub = static_key(r_seed).public_key().clone();
    let _ = PqIKpsk1::initiator(pi, PRO, r_pub)
        .write_message_1(static_key(11), &psk(), &TS)
        .unwrap();
    draws(&t.coins)
}

/// The responder's whole state repeats (seed, counter, entropy).
/// Mechanism 1 alone gives two different claimed initiators the same skem
/// coin; with the wrapper the coin follows the recipient.
pub(super) fn responder_state_repeats() {
    // Mechanism 1 alone.
    let (ta, tb) = (Taps::default(), Taps::default());
    let to_b = answer(m1(9, 42, 0, &tb), 32, 132, &tb); // earlier: peer B, static 32
    let to_a = answer(m1(9, 42, 0, &ta), 31, 131, &ta); // repeated state: claimed static 31
    assert_eq!(
        to_a, to_b,
        "M1: the same ekem and skem coins, whoever the peer is"
    );

    // Mechanisms 1 and 2.
    let (ta, tb) = (Taps::default(), Taps::default());
    let to_b = answer(m2(9, 42, 0, &tb), 32, 132, &tb);
    let to_a = answer(m2(9, 42, 0, &ta), 31, 131, &ta);
    assert_eq!((to_a.len(), to_b.len()), (2, 2));
    assert_ne!(
        to_a[1], to_b[1],
        "M2: the skem coin differs with the claimed static"
    );
    assert_ne!(
        to_a[0], to_b[0],
        "M2: the ekem coin differs with the ephemeral"
    );
    // The entropy drawn was the same in both runs: only the binding differs.
    assert_eq!(draws(&ta.entropy), draws(&tb.entropy));

    // Same claimed static, another ephemeral (the initiator's generator
    // differs): the ekem coin differs, and so does the skem coin, because
    // the wrapper chains what it has been asked so far.
    let tc = Taps::default();
    let to_a_again = answer(m2(9, 42, 0, &tc), 31, 999, &tc);
    assert_ne!(to_a_again[0], to_a[0]);
    assert_ne!(to_a_again[1], to_a[1]);

    // The identical message 1 (same ephemeral, same static): everything
    // repeats. No randomness-side mechanism changes that.
    let td = Taps::default();
    assert_eq!(answer(m2(9, 42, 0, &td), 31, 131, &td), to_a);
}

/// The initiator's whole state repeats. Its skem coin follows the
/// responder's static; so does its ephemeral, because in pqIK-shaped
/// patterns `skem` is drawn before `e` and the wrapper chains. M1-alone
/// control: the same three blocks towards two responders.
pub(super) fn initiator_state_repeats() {
    let (t1, t2) = (Taps::default(), Taps::default());
    let to_v = dial(m1(9, 42, 0, &t1), 12, &t1);
    let to_w = dial(m1(9, 42, 0, &t2), 13, &t2);
    assert_eq!(
        to_v, to_w,
        "M1: same m, d, z towards two different responders"
    );

    let (t1, t2) = (Taps::default(), Taps::default());
    let to_v = dial(m2(9, 42, 0, &t1), 12, &t1);
    let to_w = dial(m2(9, 42, 0, &t2), 13, &t2);
    assert_eq!(to_v.len(), 3);
    assert_ne!(
        to_v[0], to_w[0],
        "M2: the skem coin differs with the responder"
    );
    assert_ne!(
        to_v[1], to_w[1],
        "M2 (chained): d differs with the responder"
    );
    assert_ne!(
        to_v[2], to_w[2],
        "M2 (chained): z differs with the responder"
    );
    let t3 = Taps::default();
    assert_eq!(
        dial(m2(9, 42, 0, &t3), 12, &t3),
        to_v,
        "same responder: all repeat"
    );
}

/// A fallible entropy source that fails on its `n`-th request.
struct Failing(u32);
#[derive(Debug)]
struct Dry;
impl fmt::Display for Dry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("entropy source failed")
    }
}
impl std::error::Error for Dry {}
impl TryRng for Failing {
    type Error = Dry;
    fn try_next_u32(&mut self) -> Result<u32, Dry> {
        Err(Dry)
    }
    fn try_next_u64(&mut self) -> Result<u64, Dry> {
        Err(Dry)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Dry> {
        if self.0 == 0 {
            return Err(Dry);
        }
        self.0 -= 1;
        dst.fill(0xEE);
        Ok(())
    }
}
impl TryCryptoRng for Failing {}

/// A generator that returns scripted 32-byte blocks, in order.
struct Script(std::collections::VecDeque<[u8; 32]>);
impl TryRng for Script {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unreachable!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unreachable!()
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let b = self.0.pop_front().expect("script exhausted");
        dst.copy_from_slice(&b);
        Ok(())
    }
}
impl TryCryptoRng for Script {}

/// Repeated state, DIFFERENT ROLE the second time. Under mechanism 1
/// alone a block is a block: what was handed out as the responder's `skem`
/// coin (disclosed to that peer) comes out again as `d`, the first half of
/// the initiator's ephemeral seed. Under the wrapper it does not.
pub(super) fn cross_role_repeat() {
    let (tr, ti) = (Taps::default(), Taps::default());
    let as_responder = answer(m1(9, 42, 0, &tr), 32, 132, &tr); // m2, m3
    let as_initiator = dial(m1(9, 42, 0, &ti), 12, &ti); // m1, d, z
    assert_eq!(as_responder.len(), 2);
    assert_eq!(as_initiator.len(), 3);
    assert_eq!(as_initiator[0], as_responder[0], "M1: m1 is the earlier m2");
    assert_eq!(as_initiator[1], as_responder[1], "M1: d is the earlier m3");

    let (tr, ti) = (Taps::default(), Taps::default());
    let as_responder = answer(m2(9, 42, 0, &tr), 32, 132, &tr);
    let as_initiator = dial(m2(9, 42, 0, &ti), 12, &ti);
    assert!(
        as_initiator.iter().all(|c| !as_responder.contains(c)),
        "M2: no coin in common"
    );
}

/// Repeated responder state under the wrapper. The attacker reuses the
/// SAME ephemeral it used before and changes only the claimed static: the
/// `ekem` coin repeats (it holds that anyway), the `skem` coin does not.
pub(super) fn same_ephemeral_other_static() {
    let (ta, tb) = (Taps::default(), Taps::default());
    let to_b = answer(m2(9, 42, 0, &tb), 32, 132, &tb);
    let to_a = answer(m2(9, 42, 0, &ta), 31, 132, &ta); // same initiator rng: same e
    assert_eq!(to_a[0], to_b[0], "same ephemeral: same ekem coin");
    assert_ne!(to_a[1], to_b[1], "other static: other skem coin");
    // M1-alone control in the same state: the skem coin is the same.
    let (ta, tb) = (Taps::default(), Taps::default());
    let to_b = answer(m1(9, 42, 0, &tb), 32, 132, &tb);
    let to_a = answer(m1(9, 42, 0, &ta), 31, 132, &ta);
    assert_eq!(to_a, to_b, "M1: the same two coins");
}

/// Repeated responder state under the wrapper; message 1 differs (another
/// `skem` coin, hence another K1 and another transcript) but carries the same
/// ephemeral and the same static. Both responder coins repeat: the binding is
/// the recipient keys, not the transcript.
pub(super) fn same_keys_other_transcript() {
    let run = |m1_coin: u8| {
        let t = Taps::default();
        let r_s = static_key(12);
        let r_pub = r_s.public_key().clone();
        let psk = psk();
        let script = Script(
            [[m1_coin; 32], [0xd0; 32], [0x2a; 32]]
                .into_iter()
                .collect(),
        );
        let (msg1, _) = PqIKpsk1::initiator(EphemeralOnly::new(script), PRO, r_pub)
            .write_message_1(static_key(31), &psk, &TS)
            .unwrap();
        let (_, rs2) = PqIKpsk1::responder(m2(9, 42, 0, &t), PRO, r_s)
            .unwrap()
            .read_message_1(&msg1, &psk)
            .unwrap();
        let (msg2, _) = rs2.write_message_2().unwrap();
        (msg1.to_vec(), msg2.to_vec(), draws(&t.coins))
    };
    let (a1, a2, ac) = run(1);
    let (b1, b2, bc) = run(2);
    assert_ne!(a1, b1, "two different first messages");
    assert_eq!(
        ac, bc,
        "same ephemeral and static: both responder coins repeat"
    );
    // ekem ciphertext is in clear at the head of message 2: identical.
    assert_eq!(a2[..1568], b2[..1568]);
    assert_ne!(a2[1568..], b2[1568..]);
}

/// Repeated INITIATOR state under the wrapper, same responder, another
/// payload: message 1 is the same up to the payload, which is then encrypted
/// under the same key and nonce.
pub(super) fn initiator_repeats_other_payload() {
    let run = |payload: &[u8; 12]| {
        let t = Taps::default();
        let r_pub = static_key(12).public_key().clone();
        let (msg1, _) = PqIKpsk1::initiator(m2(9, 42, 0, &t), PRO, r_pub)
            .write_message_1(static_key(11), &psk(), payload)
            .unwrap();
        msg1.to_vec()
    };
    let a = run(b"timestamp-12");
    let b = run(b"timestamp-34");
    let n = a.len();
    assert_eq!(a.len(), b.len());
    // payload = 12 bytes + 16-byte tag at the tail
    assert_eq!(
        a[..n - 28],
        b[..n - 28],
        "everything before the payload is identical"
    );
    let xor: Vec<u8> = a[n - 28..n - 16]
        .iter()
        .zip(&b[n - 28..n - 16])
        .map(|(x, y)| x ^ y)
        .collect();
    let want: Vec<u8> = b"timestamp-12"
        .iter()
        .zip(b"timestamp-34")
        .map(|(x, y)| x ^ y)
        .collect();
    assert_eq!(
        xor, want,
        "the two payload ciphertexts differ by the XOR of the plaintexts"
    );
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

/// A wrapper stack over a scripted entropy source, with an optional context.
fn m2_ctx(context: Option<&[u8]>, t: &Taps) -> HedgedKem<EphemeralOnly<Tap<Hedged<Tap<StdRng>>>>> {
    let mut hedged = hedged(
        &[9; 32],
        Tap {
            inner: StdRng::seed_from_u64(42),
            log: t.entropy.clone(),
        },
    );
    if let Some(c) = context {
        hedged = hedged.with_context(c);
    }
    let coins = t.coins.clone();
    HedgedKem::new(hedged, move |h| {
        EphemeralOnly::new(Tap {
            inner: h,
            log: coins,
        })
    })
}

/// B1 end to end at the KEM level. Mechanism 1 alone, state repeated,
/// the device answers first and dials after the restore. The earlier
/// initiator was sent `m3`; that block is now `d` of the dialing device's
/// ephemeral. From `m3` alone it rebuilds a key for that ephemeral and
/// decapsulates the `ekem` of the new session, which it never took part in.
pub(super) fn cross_role_gives_away_the_ephemeral() {
    let run = |wrapped: bool| {
        let (tr, ti) = (Taps::default(), Taps::default());
        let (as_responder, coins, msg1) = if wrapped {
            let as_responder = answer(m2(9, 42, 0, &tr), 32, 132, &tr);
            let r_pub = static_key(12).public_key().clone();
            let (msg1, ini) = PqIKpsk1::initiator(m2(9, 42, 0, &ti), PRO, r_pub)
                .write_message_1(static_key(11), &psk(), &TS)
                .unwrap();
            {
                let coins = draws(&ti.coins);
                drop(ini);
                (as_responder, coins, msg1.to_vec())
            }
        } else {
            let as_responder = answer(m1(9, 42, 0, &tr), 32, 132, &tr);
            let r_pub = static_key(12).public_key().clone();
            let (msg1, ini) = PqIKpsk1::initiator(m1(9, 42, 0, &ti), PRO, r_pub)
                .write_message_1(static_key(11), &psk(), &TS)
                .unwrap();
            {
                let coins = draws(&ti.coins);
                drop(ini);
                (as_responder, coins, msg1.to_vec())
            }
        };
        (as_responder, coins, msg1)
    };

    // Mechanism 1 alone.
    let (as_responder, coins, msg1) = run(false);
    assert_eq!(
        coins[0], as_responder[0],
        "m1 is the m2 the earlier initiator was sent"
    );
    assert_eq!(
        coins[1], as_responder[1],
        "d is the m3 the earlier initiator was sent"
    );
    let mut seed = [0x77u8; 64]; // a z of the attacker's own
    seed[..32].copy_from_slice(&as_responder[1]);
    let theirs = MlKem1024PrivateKey::from_seed(&seed).unwrap();
    assert_eq!(
        theirs.public_key().as_ref(),
        &msg1[1568..3136],
        "it holds a key for the e on the wire"
    );
    // The honest responder answers the restored device.
    let msg1_arr: [u8; 4748] = msg1.clone().try_into().unwrap();
    let (_, rs2) = PqIKpsk1::responder(plain(20), PRO, static_key(12))
        .unwrap()
        .read_message_1(&msg1_arr, &psk())
        .unwrap();
    let (msg2, _pending) = rs2.write_message_2().unwrap();
    let ct = <MlKem1024 as KemCurve>::ciphertext_from_bytes(&msg2[..1568]).unwrap();
    let mut honest_seed = [0u8; 64];
    honest_seed[..32].copy_from_slice(&coins[1]);
    honest_seed[32..].copy_from_slice(&coins[2]);
    let honest = MlKem1024PrivateKey::from_seed(&honest_seed).unwrap();
    let p = plain(1);
    let k_honest = KemProvider::<MlKem1024>::decapsulate(&p, &honest, &ct).unwrap();
    let k_theirs = KemProvider::<MlKem1024>::decapsulate(&p, &theirs, &ct).unwrap();
    assert_eq!(
        k_honest.as_ref(),
        k_theirs.as_ref(),
        "the earlier peer computes the ekem secret (K2)"
    );

    // Under the wrapper the block is not the same block.
    let (as_responder, coins, msg1) = run(true);
    assert!(coins.iter().all(|c| !as_responder.contains(c)));
    let mut seed = [0x77u8; 64];
    seed[..32].copy_from_slice(&as_responder[1]);
    let theirs = MlKem1024PrivateKey::from_seed(&seed).unwrap();
    assert_ne!(theirs.public_key().as_ref(), &msg1[1568..3136]);
}

/// B1(c). One seed, one process, mechanism 1 alone: a block once sent
/// out as an encapsulation coin returns as an X25519 ephemeral scalar. A
/// context of its own for the classical generator, or the wrapper on the KEM
/// side, keeps them apart.
pub(super) fn kem_coin_returns_as_a_classical_scalar() {
    let tr = Taps::default();
    let kem = answer(m1(9, 42, 0, &tr), 32, 132, &tr); // m2, m3: both sent to a peer
    let classical = |context: Option<&[u8]>| {
        let t = Taps::default();
        let mut hedged = hedged(
            &[9; 32],
            Tap {
                inner: StdRng::seed_from_u64(42),
                log: t.entropy.clone(),
            },
        );
        if let Some(c) = context {
            hedged = hedged.with_context(c);
        }
        let p = EphemeralOnly::new(Tap {
            inner: hedged,
            log: t.coins.clone(),
        });
        let (msg1, _hs) = XX::initiator(p, PRO).write_message_1().unwrap();
        (draws(&t.coins), msg1.to_vec())
    };
    let (scalar, msg1) = classical(None);
    assert_eq!(scalar.len(), 1);
    assert_eq!(
        scalar[0], kem[0],
        "the X25519 scalar is the earlier ekem coin"
    );
    let sk = hiss::curve::x25519::SoftwareX25519PrivateKey::from_bytes(
        kem[0].clone().try_into().unwrap(),
    );
    assert_eq!(
        sk.public_key().as_ref(),
        &msg1[..32],
        "its holder has the private key of the e on the wire"
    );

    // A context of its own for the classical generator.
    let (scalar, _) = classical(Some(b"classical"));
    assert!(!kem.contains(&scalar[0]));

    // Or the wrapper on the KEM side: a bound coin is never an unbound draw.
    let tr = Taps::default();
    let kem = answer(m2(9, 42, 0, &tr), 32, 132, &tr);
    let (scalar, _) = classical(None);
    assert!(!kem.contains(&scalar[0]));
}

/// B2, initiator. Restored initiator under the wrapper, same responder,
/// another payload. With what it is about to send in the generator's context
/// the two first messages share no coin, so no key.
pub(super) fn initiator_context_removes_the_reuse() {
    let run = |payload: &[u8; 12], with_context: bool| {
        let t = Taps::default();
        let p = m2_ctx(with_context.then_some(&payload[..]), &t);
        let r_pub = static_key(12).public_key().clone();
        let (msg1, _) = PqIKpsk1::initiator(p, PRO, r_pub)
            .write_message_1(static_key(11), &psk(), payload)
            .unwrap();
        (msg1.to_vec(), draws(&t.coins))
    };
    // Without a context: the payload is the only thing that differs.
    let (a, ac) = run(b"timestamp-12", false);
    let (b, bc) = run(b"timestamp-34", false);
    let n = a.len();
    assert_eq!(n, 4748);
    assert_eq!(ac, bc);
    assert_eq!(a[..n - 28], b[..n - 28]);
    assert_eq!(
        xor(&a[n - 28..n - 16], &b[n - 28..n - 16]),
        xor(b"timestamp-12", b"timestamp-34")
    );
    // With the payload in the context.
    let (a, ac) = run(b"timestamp-12", true);
    let (b, bc) = run(b"timestamp-34", true);
    assert!(ac.iter().all(|c| !bc.contains(c)), "no coin in common");
    assert_ne!(
        a[..1568],
        b[..1568],
        "another skem ciphertext, so another K1"
    );
    assert_ne!(a[1568..3136], b[1568..3136], "another ephemeral");
    assert_ne!(
        xor(&a[n - 28..n - 16], &b[n - 28..n - 16]),
        xor(b"timestamp-12", b"timestamp-34")
    );
    // Same payload, same context, same state: the same message, so the
    // restored initiator accepts the recorded answer of its first life.
    assert_eq!(run(b"timestamp-12", true).0, a);
}

/// B2, responder. A restored responder under the wrapper is sent the
/// recorded message 1 and then the recorded first record; no initiator is
/// present the second time. It answers identically, `confirm` succeeds on the
/// replayed record, and what it then sends is under a key and nonce already
/// used. A context the restore did not roll back changes all of it.
pub(super) fn restored_responder_and_a_replay() {
    let r_pub = static_key(12).public_key().clone();
    let psk = psk();
    let (msg1, ini) = PqIKpsk1::initiator(plain(131), PRO, r_pub)
        .write_message_1(static_key(31), &psk, &TS)
        .unwrap();
    let life = |context: Option<&[u8]>| {
        let t = Taps::default();
        let (_, rs2) = PqIKpsk1::responder(m2_ctx(context, &t), PRO, static_key(12))
            .unwrap()
            .read_message_1(&msg1, &psk)
            .unwrap();
        rs2.write_message_2().unwrap()
    };
    // First life: an honest session.
    let (msg2_a, pending_a) = life(None);
    let mut it = ini.read_message_2(&msg2_a).unwrap();
    let mut record = [0u8; 64];
    let n = it.send(b"confirm", &mut record).unwrap();
    let mut out = [0u8; 64];
    let (_, mut transport_a) = pending_a.confirm(&record[..n], &mut out).ok().unwrap();
    let mut wire_a = [0u8; 64];
    let na = transport_a.send(b"first", &mut wire_a).unwrap();

    // Second life: the same state, fed the recording.
    let (msg2_b, pending_b) = life(None);
    assert_eq!(msg2_a.to_vec(), msg2_b.to_vec(), "the identical message 2");
    let (len, mut transport_b) = pending_b
        .confirm(&record[..n], &mut out)
        .expect("confirm succeeds on the replayed first record");
    assert_eq!(&out[..len], b"confirm");
    let mut wire_b = [0u8; 64];
    let nb = transport_b.send(b"other", &mut wire_b).unwrap();
    assert_eq!((na, nb), (21, 21));
    assert_eq!(
        xor(&wire_a[..5], &wire_b[..5]),
        xor(b"first", b"other"),
        "one key and nonce, two plaintexts"
    );

    // Third life: the same state, with a context that differs.
    let (msg2_c, pending_c) = life(Some(b"boot 2"));
    assert_ne!(msg2_a[..1568], msg2_c[..1568], "another ekem ciphertext");
    drop(pending_c);
}

/// Fails on exactly one call (counted from 0), succeeds otherwise.
struct FailsOnce {
    at: u32,
    calls: u32,
}
impl TryRng for FailsOnce {
    type Error = Dry;
    fn try_next_u32(&mut self) -> Result<u32, Dry> {
        Err(Dry)
    }
    fn try_next_u64(&mut self) -> Result<u64, Dry> {
        Err(Dry)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Dry> {
        let call = self.calls;
        self.calls += 1;
        if call == self.at {
            return Err(Dry);
        }
        dst.fill(0xEE);
        Ok(())
    }
}
impl TryCryptoRng for FailsOnce {}

/// `E` panics in the middle of a wrapped call, through `UnwrapErr`: the
/// panic unwinds through the wrapper, the register is left cleared and its
/// lock is not poisoned (it is never held across the read of `E`), and the
/// next call is bound and passes the check.
#[test]
fn failure_under_the_wrapper_unwinds_and_clears() {
    use rand::rand_core::UnwrapErr;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let seed = HedgedSeed::from_bytes(&[9; 32]).unwrap();

    // Through a handshake: the initiator's second draw (d) fails, inside
    // generate_ephemeral_key, while the register is armed.
    let p = HedgedKem::new(
        Hedged::new(&seed, UnwrapErr(FailsOnce { at: 1, calls: 0 })),
        EphemeralOnly::new,
    );
    let link = Arc::clone(p.register_for_test());
    let r_pub = static_key(12).public_key().clone();
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        PqIKpsk1::initiator(p, PRO, r_pub)
            .write_message_1(static_key(11), &psk(), &TS)
            .map(|_| ())
    }));
    let payload = outcome.expect_err("the draw panics");
    let text = payload
        .downcast_ref::<String>()
        .cloned()
        .unwrap_or_default();
    assert!(text.contains("entropy source failed"), "{text}");
    assert!(!link.is_poisoned());
    assert!(lock(&link).armed.is_none());
    assert_eq!(lock(&link).drawn, 0);

    // Directly: the provider survives the unwind.
    let mut p = HedgedKem::new(
        Hedged::new(&seed, UnwrapErr(FailsOnce { at: 0, calls: 0 })),
        EphemeralOnly::new,
    );
    let peer = static_key(31).public_key().clone();
    let first = catch_unwind(AssertUnwindSafe(|| {
        KemProvider::<MlKem1024>::encapsulate(&mut p, &peer).map(|_| ())
    }));
    assert!(first.is_err());
    assert!(!p.register_for_test().is_poisoned());
    assert!(lock(p.register_for_test()).armed.is_none());
    assert!(
        KemProvider::<MlKem1024>::encapsulate(&mut p, &peer).is_ok(),
        "bound, and the check passes"
    );
}

/// A register lock poisoned from elsewhere does not stop the wrapper: every
/// acquisition recovers, and the calls are bound and pass the check.
#[test]
fn poisoned_register_is_recovered() {
    let mut p = HedgedKem::new(
        hedged(&[9; 32], StdRng::seed_from_u64(42)),
        EphemeralOnly::new,
    );
    let peer = static_key(31).public_key().clone();
    let other = Arc::clone(p.register_for_test());
    let _ = std::thread::spawn(move || {
        let _held = other.lock().unwrap();
        panic!("poisoning the register lock on purpose");
    })
    .join();
    assert!(p.register_for_test().is_poisoned());
    assert!(KemProvider::<MlKem1024>::encapsulate(&mut p, &peer).is_ok());
    assert!(CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut p).is_ok());
    assert!(CryptoKeyProvider::<MlKem1024>::generate_static_key(&mut p).is_ok());
    assert!(lock(p.register_for_test()).armed.is_none());
}

/// An inner provider that draws the coin for the NEXT encapsulation at the
/// end of this one. It draws from the linked generator in every call.
struct Ahead<G> {
    generator: G,
    next: Option<[u8; 32]>,
}
impl<G: rand::CryptoRng> CryptoKeyProvider<MlKem1024> for Ahead<G> {
    type Error = hiss::curve::mlkem::Error;
    type PrivateKey = MlKem1024PrivateKey;
    fn public_key(&self, key: &MlKem1024PrivateKey) -> Result<MlKem1024PublicKey, Self::Error> {
        Ok(key.public_key().clone())
    }
    fn generate_static_key(&mut self) -> Result<MlKem1024PrivateKey, Self::Error> {
        MlKem1024PrivateKey::generate(&mut self.generator)
    }
    fn generate_ephemeral_key(&mut self) -> Result<MlKem1024PrivateKey, Self::Error> {
        MlKem1024PrivateKey::generate(&mut self.generator)
    }
}
impl<G: rand::CryptoRng> KemProvider<MlKem1024> for Ahead<G> {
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
        let coin = match self.next.take() {
            Some(coin) => coin,
            None => {
                let mut coin = [0u8; 32];
                self.generator.fill_bytes(&mut coin);
                coin
            }
        };
        let mut ahead = [0u8; 32];
        self.generator.fill_bytes(&mut ahead);
        self.next = Some(ahead);
        let mut once = EphemeralOnly::new(Script([coin].into_iter().collect()));
        KemProvider::<MlKem1024>::encapsulate(&mut once, peer)
    }
    fn decapsulate(
        &self,
        key: &MlKem1024PrivateKey,
        ct: &<MlKem1024 as KemCurve>::Ciphertext,
    ) -> Result<<MlKem1024 as KemCurve>::SharedSecret, Self::Error> {
        KemProvider::<MlKem1024>::decapsulate(&plain(0), key, ct)
    }
}

/// B4(b). What the wrapper's check counts is bytes drawn during the
/// call, not that those bytes became the coin. A provider that draws ahead
/// passes the check at every call, and from its second call on its coin was
/// drawn under the previous call's binding: under a repeated state two
/// different second recipients get the same coin.
pub(super) fn a_provider_that_draws_ahead_passes_the_check() {
    let run = |ahead: bool, second: u64| {
        let t = Taps::default();
        let hedged = hedged(
            &[9; 32],
            Tap {
                inner: StdRng::seed_from_u64(42),
                log: t.entropy.clone(),
            },
        );
        let first = static_key(31).public_key().clone();
        let peer = static_key(second).public_key().clone();
        let coins = t.coins.clone();
        let ct = if ahead {
            let mut p = HedgedKem::new(hedged, move |h| Ahead {
                generator: Tap {
                    inner: h,
                    log: coins,
                },
                next: None,
            });
            KemProvider::<MlKem1024>::encapsulate(&mut p, &first).expect("check passes");
            KemProvider::<MlKem1024>::encapsulate(&mut p, &peer)
                .expect("check passes")
                .0
        } else {
            let mut p = HedgedKem::new(hedged, move |h| {
                EphemeralOnly::new(Tap {
                    inner: h,
                    log: coins,
                })
            });
            KemProvider::<MlKem1024>::encapsulate(&mut p, &first).unwrap();
            KemProvider::<MlKem1024>::encapsulate(&mut p, &peer)
                .unwrap()
                .0
        };
        (draws(&t.coins), ct.as_ref().to_vec())
    };
    // Draw-ahead: the draws are [coin 1, coin 2 (drawn in call 1), spare].
    let (to_b, ct_b) = run(true, 32);
    let (to_c, ct_c) = run(true, 33);
    assert_eq!(to_b.len(), 3);
    assert_eq!(
        to_b[1], to_c[1],
        "the second recipient's coin does not depend on the second recipient"
    );
    assert_ne!(ct_b, ct_c);
    // And it is the coin actually used: replay it to recipient 32.
    let mut once = EphemeralOnly::new(Script(
        [<[u8; 32]>::try_from(&to_b[1][..]).unwrap()]
            .into_iter()
            .collect(),
    ));
    let (ct, _) =
        KemProvider::<MlKem1024>::encapsulate(&mut once, static_key(32).public_key()).unwrap();
    assert_eq!(ct.as_ref(), &ct_b[..]);
    // A provider that draws during the call for that call: bound.
    let (to_b, _) = run(false, 32);
    let (to_c, _) = run(false, 33);
    assert_eq!(to_b.len(), 2);
    assert_ne!(to_b[1], to_c[1]);
}

/// The offset in `info`. A stuck source and a counter one further on:
/// without the offset the `d` of the second state would be the `z` of the
/// first (same x, same n, same purpose and binding). With it they differ.
pub(super) fn offset_separates_d_from_z_run() {
    let run = |start: u64| {
        let t = Taps::default();
        let hedged =
            hedged(&[9; 32], rand::rand_core::UnwrapErr(Failing(u32::MAX))).counting_from(start);
        let coins = t.coins.clone();
        let mut p = HedgedKem::new(hedged, move |h| {
            EphemeralOnly::new(Tap {
                inner: h,
                log: coins,
            })
        });
        CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut p).unwrap();
        draws(&t.coins)
    };
    let (a, b) = (run(5), run(6));
    assert_eq!((a.len(), b.len()), (2, 2));
    assert_ne!(b[0], a[1], "d at n = 6 is not z at n = 6");
    assert_eq!(run(5), a);
}

/// Restored INITIATOR under M1+M2, same responder, SAME payload, with
/// the payload in the generator's context. Message 1
/// is byte-identical. No responder is present the second time: the recorded
/// message 2 of the first life is replayed. The initiator accepts it, holds
/// the first life's transport keys, encrypts another plaintext under a key
/// and nonce already used, and accepts the responder's recorded record as
/// fresh. A context that differs between the lives gives another message 1.
pub(super) fn restored_initiator_and_a_replayed_message_2() {
    let psk = psk();
    let dial = |context: &[u8]| {
        let t = Taps::default();
        let p = m2_ctx(Some(context), &t);
        let r_pub = static_key(12).public_key().clone();
        PqIKpsk1::initiator(p, PRO, r_pub)
            .write_message_1(static_key(11), &psk, &TS)
            .unwrap()
    };
    // First life: an honest session with a live responder (fresh coins).
    let (msg1_a, ini_a) = dial(&TS);
    let (_, rs2) = PqIKpsk1::responder(plain(777), PRO, static_key(12))
        .unwrap()
        .read_message_1(&msg1_a, &psk)
        .unwrap();
    let (msg2_rec, pending) = rs2.write_message_2().unwrap();
    let mut it_a = ini_a.read_message_2(&msg2_rec).unwrap();
    let mut rec_i = [0u8; 64];
    let ni = it_a.send(b"pay 10 to X", &mut rec_i).unwrap();
    let mut out = [0u8; 64];
    let (_, mut rt) = pending.confirm(&rec_i[..ni], &mut out).ok().unwrap();
    let mut rec_r = [0u8; 64];
    let nr = rt.send(b"responder says A", &mut rec_r).unwrap();

    // Second life: same state, same payload in the context. Nobody answers;
    // an observer replays what the responder sent the first time.
    let (msg1_b, ini_b) = dial(&TS);
    assert_eq!(msg1_a.to_vec(), msg1_b.to_vec(), "identical message 1");
    let mut it_b = ini_b
        .read_message_2(&msg2_rec)
        .expect("the restored initiator accepts the RECORDED message 2");
    let mut rec_i2 = [0u8; 64];
    let ni2 = it_b.send(b"pay 99 to Y", &mut rec_i2).unwrap();
    assert_eq!(ni, ni2);
    assert_eq!(
        xor(&rec_i[..11], &rec_i2[..11]),
        xor(b"pay 10 to X", b"pay 99 to Y"),
        "initiator transport: one key and nonce, two plaintexts"
    );
    let len = it_b
        .receive(&rec_r[..nr], &mut out)
        .expect("accepts the responder's recorded record");
    assert_eq!(&out[..len], b"responder says A");

    // A context that differs between the lives: another message 1.
    let (msg1_c, _ini_c) = dial(b"timestamp-12|boot 2");
    assert_ne!(
        msg1_a[..3136],
        msg1_c[..3136],
        "another skem ciphertext and ephemeral"
    );
}

/// The payload as context is a check value when seed and system
/// randomness are both known: the ephemeral key on the wire is a
/// deterministic public function of them and the payload. Someone WITHOUT
/// the pre-shared key recovers a low-entropy payload from `e` alone.
pub(super) fn payload_context_is_guessable_from_e() {
    let secret_payload = *b"timestamp-37";
    let t = Taps::default();
    let r_pub = static_key(12).public_key().clone();
    let (wire, _) = PqIKpsk1::initiator(m2_ctx(Some(&secret_payload), &t), PRO, r_pub.clone())
        .write_message_1(static_key(11), &psk(), &secret_payload)
        .unwrap();
    let e_on_wire = wire[1568..3136].to_vec();
    // The guesser knows seed [9;32], entropy StdRng(42), the counter, the
    // responder's public key. It does not know the PSK or any static private
    // key: it uses a PSK and a static of its own.
    let wrong_psk = Psk::from_bytes([0x11; 32]);
    let mut found = None;
    for g in 0..100u8 {
        let guess: [u8; 12] = format!("timestamp-{g:02}").into_bytes().try_into().unwrap();
        let t = Taps::default();
        let (w, _) = PqIKpsk1::initiator(m2_ctx(Some(&guess), &t), PRO, r_pub.clone())
            .write_message_1(static_key(999), &wrong_psk, &guess)
            .unwrap();
        if w[1568..3136] == e_on_wire[..] {
            found = Some(guess);
        }
    }
    assert_eq!(found, Some(secret_payload));
}

/// pqXX: restored initiator, the whole responder side of the first life
/// is replayed (messages 2 and 4). The dialed party is not in message 1, so
/// this needs no "same responder" premise at the initiator.
pub(super) fn pqxx_restored_initiator_full_replay() {
    let i_s = || static_key(11);
    let run_i = || {
        let t = Taps::default();
        PqXX::initiator(m2_ctx(None, &t), PRO)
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
    let _ = ia.read_message_4(&m4rec).unwrap();

    let (m1b, ib) = run_i();
    assert_eq!(m1a.to_vec(), m1b.to_vec());
    let (_, ib) = ib
        .read_message_2(&m2rec)
        .expect("recorded message 2 accepted");
    let (m3b, ib) = ib.write_message_3(i_s(), &[3u8; 8]).unwrap();
    assert_eq!(m3a.to_vec(), m3b.to_vec(), "identical message 3");
    assert!(
        ib.read_message_4(&m4rec).is_ok(),
        "recorded message 4 accepted"
    );
}

/// Classical XX over `Hedged` alone (the use the rustdoc recommends for
/// the generator by itself): a restored initiator accepts the recorded
/// message 2 and reuses the first life's transport key and nonce.
pub(super) fn classical_restored_initiator_replay() {
    use hiss::curve::x25519::SoftwareX25519PrivateKey as Sk;
    let ini = || {
        let hedged = hedged(&[9; 32], StdRng::seed_from_u64(42)).with_context(b"classical");
        XX::initiator(EphemeralOnly::new(hedged), PRO)
            .write_message_1()
            .unwrap()
    };
    let (m1a, ia) = ini();
    let r = XX::responder(plain(321), PRO).read_message_1(&m1a).unwrap();
    let (m2rec, _r) = r.write_message_2(Sk::from_bytes([7; 32])).unwrap();
    let ia = ia.read_message_2(&m2rec).unwrap();
    let (m3a, mut ta) = ia.write_message_3(Sk::from_bytes([8; 32])).unwrap();
    let mut wa = [0u8; 64];
    let na = ta.send(b"first", &mut wa).unwrap();

    let (m1b, ib) = ini();
    assert_eq!(m1a.to_vec(), m1b.to_vec());
    let ib = ib
        .read_message_2(&m2rec)
        .expect("recorded message 2 accepted");
    let (m3b, mut tb) = ib.write_message_3(Sk::from_bytes([8; 32])).unwrap();
    assert_eq!(m3a.to_vec(), m3b.to_vec());
    let mut wb = [0u8; 64];
    let nb = tb.send(b"other", &mut wb).unwrap();
    assert_eq!(na, nb);
    assert_eq!(xor(&wa[..5], &wb[..5]), xor(b"first", b"other"));
}

/// pqXX: the restored initiator of `pqxx_restored_initiator_full_replay`,
/// with a context. The same context in both lives: the recording is
/// accepted. A context that differs: another opening ephemeral.
pub(super) fn pqxx_context_controls() {
    let run_i = |context: Option<&[u8]>| {
        let t = Taps::default();
        PqXX::initiator(m2_ctx(context, &t), PRO)
            .write_message_1(&[1u8; 8])
            .unwrap()
    };
    let (m1a, _ia) = run_i(Some(b"boot 1"));
    let (_, r) = PqXX::responder(plain(555), PRO)
        .read_message_1(&m1a)
        .unwrap();
    let (m2rec, _r) = r.write_message_2(static_key(12), &[2u8; 8]).unwrap();
    // Same context: the recording is accepted (the context is no remedy if
    // it repeats).
    let (m1b, ib) = run_i(Some(b"boot 1"));
    assert_eq!(m1a.to_vec(), m1b.to_vec());
    assert!(
        ib.read_message_2(&m2rec).is_ok(),
        "same context: recorded message 2 accepted"
    );
    // Another context: another opening ephemeral.
    let (m1c, _ic) = run_i(Some(b"boot 2"));
    assert_ne!(m1a[..1568], m1c[..1568], "another opening ephemeral");
}

/// Classical XX over `Hedged` alone, the restored initiator of
/// `classical_restored_initiator_replay`, with a context. The same context
/// in both lives: the recording is accepted. A context that differs:
/// another opening ephemeral.
pub(super) fn classical_context_controls() {
    use hiss::curve::x25519::SoftwareX25519PrivateKey as Sk;
    let ini = |context: &[u8]| {
        let hedged = hedged(&[9; 32], StdRng::seed_from_u64(42)).with_context(context);
        XX::initiator(EphemeralOnly::new(hedged), PRO)
            .write_message_1()
            .unwrap()
    };
    let (m1a, _ia) = ini(b"classical|boot 1");
    let r = XX::responder(plain(321), PRO).read_message_1(&m1a).unwrap();
    let (m2rec, _r) = r.write_message_2(Sk::from_bytes([7; 32])).unwrap();
    let (m1b, ib) = ini(b"classical|boot 1");
    assert_eq!(m1a.to_vec(), m1b.to_vec());
    assert!(ib.read_message_2(&m2rec).is_ok(), "same context: accepted");
    let (m1c, _ic) = ini(b"classical|boot 2");
    assert_ne!(m1a.to_vec(), m1c.to_vec(), "another opening ephemeral");
}

/// The context as a check value, on the other public values and with the
/// controls. Seed and entropy known, no PSK, no static private key:
/// (a) the `skem` ciphertext of message 1 identifies the context as well as
///     the ephemeral key does;
/// (b) with ANOTHER seed (the guesser does not know the seed) no guess
///     matches;
/// (c) with no context, the public values do not depend on the payload at
///     all, so there is nothing to check a guess against.
pub(super) fn secret_context_check_values_and_controls() {
    let secret = *b"timestamp-37";
    let r_pub = static_key(12).public_key().clone();
    let write = |seed: u8, context: Option<&[u8]>, payload: &[u8; 12], s: u64, k: Psk| {
        let mut hedged = hedged(&[seed; 32], StdRng::seed_from_u64(42));
        if let Some(c) = context {
            hedged = hedged.with_context(c);
        }
        let p = HedgedKem::new(hedged, EphemeralOnly::new);
        let (w, _) = PqIKpsk1::initiator(p, PRO, r_pub.clone())
            .write_message_1(static_key(s), &k, payload)
            .unwrap();
        w.to_vec()
    };
    let wire = write(9, Some(&secret), &secret, 11, psk());
    let guesses: Vec<[u8; 12]> = (0..100u8)
        .map(|g| format!("timestamp-{g:02}").into_bytes().try_into().unwrap())
        .collect();
    let wrong = || Psk::from_bytes([0x11; 32]);
    // (a) the skem ciphertext (bytes 0..1568) and the ephemeral (1568..3136).
    let by_ct: Vec<_> = guesses
        .iter()
        .filter(|g| write(9, Some(&g[..]), g, 999, wrong())[..1568] == wire[..1568])
        .collect();
    let by_e: Vec<_> = guesses
        .iter()
        .filter(|g| write(9, Some(&g[..]), g, 999, wrong())[1568..3136] == wire[1568..3136])
        .collect();
    assert_eq!(by_ct, vec![&secret]);
    assert_eq!(by_e, vec![&secret]);
    // (b) the seed is not known: nothing matches.
    assert!(
        guesses
            .iter()
            .all(|g| write(8, Some(&g[..]), g, 999, wrong())[..3136] != wire[..3136])
    );
    // (c) no context: the first 3136 bytes are the same for every payload.
    let plain_wire = write(9, None, &secret, 11, psk());
    assert!(
        guesses
            .iter()
            .all(|g| write(9, None, g, 999, wrong())[..3136] == plain_wire[..3136])
    );
}

/// The same check on the responder's side, by an observer that holds no
/// key at all. The responder's context is a guessable secret; the observer
/// knows the responder's seed and entropy and reads the initiator's
/// ephemeral key off message 1. It recomputes the `ekem` ciphertext of
/// message 2 for each guess, with no handshake and no private key.
pub(super) fn responder_secret_context_is_checkable_from_message_2() {
    let r_pub = static_key(12).public_key().clone();
    let k = psk();
    let (msg1, _ini) = PqIKpsk1::initiator(plain(131), PRO, r_pub)
        .write_message_1(static_key(31), &k, &TS)
        .unwrap();
    let t = Taps::default();
    let (_, rs2) = PqIKpsk1::responder(m2_ctx(Some(b"room-42"), &t), PRO, static_key(12))
        .unwrap()
        .read_message_1(&msg1, &k)
        .unwrap();
    let (msg2, _pending) = rs2.write_message_2().unwrap();
    // The observer: e from the wire, no key.
    let e_pub = MlKem1024PublicKey::from_bytes(&msg1[1568..3136]).unwrap();
    let mut found = Vec::new();
    for g in 0..100u8 {
        let guess = format!("room-{g:02}");
        let t = Taps::default();
        let mut p = m2_ctx(Some(guess.as_bytes()), &t);
        let (ct, _k) = KemProvider::<MlKem1024>::encapsulate(&mut p, &e_pub).unwrap();
        if ct.to_bytes()[..] == msg2[..1568] {
            found.push(guess);
        }
    }
    assert_eq!(found, vec!["room-42".to_string()]);
}

/// The static "private key" of a party that holds no private key for the
/// static it claims: only the public key and a coin it believes the peer
/// will encapsulate to that key with.
enum BKey {
    Real(MlKem1024PrivateKey),
    Claimed {
        public: MlKem1024PublicKey,
        coin: [u8; 32],
    },
}

/// The provider of a party that claims a static it has no private key for.
/// Where the handshake asks it to decapsulate with that static, it
/// recomputes the encapsulation from the coin. Public API only.
struct Claimer {
    inner: EphemeralOnly<StdRng>,
    /// For each such "decapsulation": did the ciphertext recomputed from the
    /// coin equal the one the peer sent?
    matched: Arc<Mutex<Vec<bool>>>,
}
impl CryptoKeyProvider<MlKem1024> for Claimer {
    type Error = hiss::curve::mlkem::Error;
    type PrivateKey = BKey;
    fn public_key(&self, key: &BKey) -> Result<MlKem1024PublicKey, Self::Error> {
        match key {
            BKey::Real(k) => CryptoKeyProvider::<MlKem1024>::public_key(&self.inner, k),
            BKey::Claimed { public, .. } => Ok(public.clone()),
        }
    }
    fn generate_static_key(&mut self) -> Result<BKey, Self::Error> {
        CryptoKeyProvider::<MlKem1024>::generate_static_key(&mut self.inner).map(BKey::Real)
    }
    fn generate_ephemeral_key(&mut self) -> Result<BKey, Self::Error> {
        CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut self.inner).map(BKey::Real)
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
        key: &BKey,
        ct: &<MlKem1024 as KemCurve>::Ciphertext,
    ) -> Result<<MlKem1024 as KemCurve>::SharedSecret, Self::Error> {
        match key {
            BKey::Real(k) => KemProvider::<MlKem1024>::decapsulate(&self.inner, k, ct),
            BKey::Claimed { public, coin } => {
                let mut replay = EphemeralOnly::new(Script([*coin].into_iter().collect()));
                let (again, secret) = KemProvider::<MlKem1024>::encapsulate(&mut replay, public)?;
                self.matched
                    .lock()
                    .unwrap()
                    .push(again.as_ref() == ct.as_ref());
                Ok(secret)
            }
        }
    }
}

/// What the restored responder `pr` does when a holder of the pre-shared key
/// claims `claimed` as its static and holds `coin`.
/// Returns (the responder shows `claimed` as the claimed static, the coin
/// reproduced the `skem` ciphertext, message 2 was accepted, `confirm` passed).
fn claim_with_a_coin<PR>(
    pr: PR,
    claimed: &MlKem1024PublicKey,
    coin: [u8; 32],
) -> (bool, bool, bool, bool)
where
    PR: KemProvider<MlKem1024, PrivateKey = MlKem1024PrivateKey>,
{
    let psk = psk();
    let r_s = static_key(12);
    let r_pub = r_s.public_key().clone();
    let matched = Arc::new(Mutex::new(Vec::new()));
    let claimer = Claimer {
        inner: plain(4242),
        matched: matched.clone(),
    };
    let (msg1, ini) = PqIKpsk1::initiator(claimer, PRO, r_pub)
        .write_message_1(
            BKey::Claimed {
                public: claimed.clone(),
                coin,
            },
            &psk,
            &TS,
        )
        .unwrap();
    let rsp = PqIKpsk1::responder(pr, PRO, r_s).unwrap();
    let (_c, mid) = rsp.read_message_1_intro(&msg1).unwrap();
    let shows_claimed = mid.claimed_static().unverified() == &claimed;
    let (_p1, rs2): (Claimed<[u8; 12]>, _) = mid.complete(&psk).unwrap();
    let (msg2, pending) = rs2.write_message_2().unwrap();
    let (accepted, confirmed) = match ini.read_message_2(&msg2).ok() {
        Some(mut it) => {
            let mut wire = [0u8; 64];
            let n = it.send(b"as the sibling", &mut wire).unwrap();
            let mut out = [0u8; 64];
            (true, pending.confirm(&wire[..n], &mut out).is_ok())
        }
        None => (false, false),
    };
    let ct_matched = matched.lock().unwrap().iter().any(|m| *m);
    (shows_claimed, ct_matched, accepted, confirmed)
}

/// The named threat, end to end, with the responder's WHOLE
/// state repeated (seed, entropy, counter). `B` (static 32) and `A` (static
/// 31) are siblings of the responder `V` (static 12) and share the PSK.
/// Life 1: `B` dials `V` as itself and is sent `m2`, `m3`. `V` is restored.
/// Life 2: `B` claims `A`'s static, with no private key for it.
///   - generator alone (M1): the coin `V` uses for `A`'s static is the `m3`
///     `B` already holds; `B` reads message 2 and `confirm` passes at `V`.
///   - with the wrapper (M1+M2): the coin is another one; in this run `B`
///     does not read message 2 and nothing is confirmed.
pub(super) fn named_case_end_to_end() {
    let a_pub = static_key(31).public_key().clone();

    // M1 alone.
    let t = Taps::default();
    let life1 = answer(m1(9, 42, 0, &t), 32, 132, &t); // B as itself: m2, m3
    let m3: [u8; 32] = life1[1].clone().try_into().unwrap();
    let t = Taps::default();
    let got = claim_with_a_coin(m1(9, 42, 0, &t), &a_pub, m3);
    assert_eq!(
        got,
        (true, true, true, true),
        "M1 alone: B passes as A, confirm included"
    );
    assert_eq!(
        draws(&t.coins)[1],
        m3.to_vec(),
        "the coin for A's static is the m3 B was sent"
    );

    // Control: without a restore (another entropy stream) the same attempt fails.
    let t = Taps::default();
    let got = claim_with_a_coin(m1(9, 43, 0, &t), &a_pub, m3);
    assert_eq!(
        got,
        (true, false, false, false),
        "M1, state not repeated: nothing confirmed"
    );

    // M1 + M2, the whole state repeated, counter included.
    let t = Taps::default();
    let life1 = answer(m2(9, 42, 0, &t), 32, 132, &t);
    let m3: [u8; 32] = life1[1].clone().try_into().unwrap();
    let t = Taps::default();
    let got = claim_with_a_coin(m2(9, 42, 0, &t), &a_pub, m3);
    assert_eq!(
        got,
        (true, false, false, false),
        "M1+M2: in this run, nothing confirmed"
    );
    assert_ne!(draws(&t.coins)[1], m3.to_vec());

    // M1 + M2, and B tries the other coin it holds as well.
    let m2c: [u8; 32] = life1[0].clone().try_into().unwrap();
    let t = Taps::default();
    let got = claim_with_a_coin(m2(9, 42, 0, &t), &a_pub, m2c);
    assert_eq!(got, (true, false, false, false));
}

/// pqXX, restored RESPONDER
/// under M1+M2. Message 1 is `e` and a payload in clear, authenticated by
/// nothing. Someone with no key splices ANOTHER payload onto the recorded
/// `e`. The `ekem` coin is bound to `e` alone, so it repeats, and with it
/// the key of message 2; the transcript differs. Message 2 then carries the
/// same plaintexts under the same key and nonces with two different
/// associated data: identical ciphertext bodies, two tags. Nothing the
/// responder sends differs, and no record of the responder's is needed.
pub(super) fn pqxx_restored_responder_recorded_e_other_payload() {
    let (m1a, _ia) = PqXX::initiator(plain(77), PRO)
        .write_message_1(&[1u8; 8])
        .unwrap();
    assert_eq!(m1a.len(), 1568 + 8);
    let mut m1b = m1a;
    m1b[1568..].copy_from_slice(&[9u8; 8]); // spliced by anyone
    let life = |m1: &_, context: Option<&[u8]>, payload: &[u8; 8]| {
        let t = Taps::default();
        let (_, r) = PqXX::responder(m2_ctx(context, &t), PRO)
            .read_message_1(m1)
            .unwrap();
        let (m2, _r) = r.write_message_2(static_key(12), payload).unwrap();
        m2.to_vec()
    };
    let a = life(&m1a, None, &[2u8; 8]);
    let b = life(&m1b, None, &[2u8; 8]);
    // ekem ct 1568 | s 1568 + tag 16 | payload 8 + tag 16
    assert_eq!(a.len(), 1568 + 1568 + 16 + 8 + 16);
    assert_eq!(
        a[..1568],
        b[..1568],
        "same ekem ciphertext: same K2, same key"
    );
    assert_eq!(
        a[1568..3136],
        b[1568..3136],
        "s: same keystream over the same plaintext"
    );
    assert_ne!(
        a[3136..3152],
        b[3136..3152],
        "s: two tags under one key and nonce"
    );
    assert_eq!(a[3152..3160], b[3152..3160], "payload: same body");
    assert_ne!(
        a[3160..],
        b[3160..],
        "payload: two tags under one key and nonce"
    );
    // And if the responder's payload differs, the XOR as well.
    let c = life(&m1b, None, &[7u8; 8]);
    assert_eq!(
        xor(&a[3152..3160], &c[3152..3160]),
        xor(&[2u8; 8], &[7u8; 8])
    );
    // A context that differs between the lives removes it, as elsewhere.
    let d = life(&m1b, Some(b"boot 2"), &[2u8; 8]);
    assert_ne!(a[..1568], d[..1568]);
}

/// One seed over both parameter sets. Under M1 alone the first coin a
/// repeated state gives a 768 handshake is the first coin it gives a 1024
/// one; under the wrapper the parameter-set name in the binding separates
/// them even for the opening encapsulation.
pub(super) fn one_seed_two_parameter_sets() {
    let psk = psk();
    let dial768 = |wrapped: bool| {
        let t = Taps::default();
        let r_pub = MlKem768PrivateKey::generate(StdRng::seed_from_u64(12))
            .unwrap()
            .public_key()
            .clone();
        let i_s = MlKem768PrivateKey::generate(StdRng::seed_from_u64(11)).unwrap();
        if wrapped {
            let _ = PqIKpsk1S::initiator(m2(9, 42, 0, &t), PRO, r_pub)
                .write_message_1(i_s, &psk, &TS)
                .unwrap();
        } else {
            let _ = PqIKpsk1S::initiator(m1(9, 42, 0, &t), PRO, r_pub)
                .write_message_1(i_s, &psk, &TS)
                .unwrap();
        }
        draws(&t.coins)
    };
    let t = Taps::default();
    let big = dial(m1(9, 42, 0, &t), 12, &t);
    assert_eq!(
        dial768(false),
        big,
        "M1 alone: the same three blocks whatever the parameter set"
    );
    let t = Taps::default();
    let big = dial(m2(9, 42, 0, &t), 12, &t);
    let small = dial768(true);
    assert!(
        small.iter().all(|c| !big.contains(c)),
        "M1+M2: no coin in common"
    );
}

/// The mirror of `named_case_end_to_end`: a restored INITIATOR `A`
/// (static 11). Life 1: it dials `B` (static 32), which is sent `m1`.
/// Life 2: it dials `V` (static 12). `B`, with the PSK and no private key
/// of `V`, answers as `V`.
///   - M1 alone: the coin to `V`'s static is the `m1` `B` holds; `B` reads
///     message 1, answers, `A` accepts message 2 and `B` confirms.
///   - M1+M2: in this run `B` does not read message 1.
pub(super) fn the_mirror_case() {
    // (b) the mirror.
    fn mirror<PI>(pi: PI, coin: [u8; 32]) -> (bool, bool, bool)
    where
        PI: KemProvider<MlKem1024, PrivateKey = MlKem1024PrivateKey>,
    {
        let psk = psk();
        let v_pub = static_key(12).public_key().clone();
        let (msg1, ini) = PqIKpsk1::initiator(pi, PRO, v_pub.clone())
            .write_message_1(static_key(11), &psk, &TS)
            .unwrap();
        let claimer = Claimer {
            inner: plain(4343),
            matched: Arc::new(Mutex::new(Vec::new())),
        };
        let rsp = PqIKpsk1::responder(
            claimer,
            PRO,
            BKey::Claimed {
                public: v_pub,
                coin,
            },
        )
        .unwrap();
        let Some((_p, rs2)) = rsp.read_message_1(&msg1, &psk).ok() else {
            return (false, false, false);
        };
        let (msg2, pending) = rs2.write_message_2().unwrap();
        let Some(mut it) = ini.read_message_2(&msg2).ok() else {
            return (true, false, false);
        };
        let mut wire = [0u8; 64];
        let n = it.send(b"to V, it believes", &mut wire).unwrap();
        let mut out = [0u8; 64];
        (true, true, pending.confirm(&wire[..n], &mut out).is_ok())
    }
    let t = Taps::default();
    let life1 = dial(m1(9, 42, 0, &t), 32, &t); // A dials B: m1, d, z
    let coin: [u8; 32] = life1[0].clone().try_into().unwrap();
    let t = Taps::default();
    assert_eq!(
        mirror(m1(9, 42, 0, &t), coin),
        (true, true, true),
        "M1 alone: B answers as V"
    );
    let t = Taps::default();
    assert_eq!(
        mirror(m1(9, 43, 0, &t), coin),
        (false, false, false),
        "M1, state not repeated"
    );
    let t = Taps::default();
    let life1 = dial(m2(9, 42, 0, &t), 32, &t);
    let coin: [u8; 32] = life1[0].clone().try_into().unwrap();
    let t = Taps::default();
    assert_eq!(
        mirror(m2(9, 42, 0, &t), coin),
        (false, false, false),
        "M1+M2: in this run B does not read message 1"
    );
}

hiss::noise! {
    pub PqKN as "pqKN"<MlKem1024, AesGcm, Sha512> {
        -> s
        ...
        -> e [8]
        <- ekem, skem [8]
    }
}

/// More than a replay. pqKN, restored RESPONDER under M1+M2. Message 1
/// is `e` and a payload in clear. Someone with no key sends the recorded `e`
/// with ANOTHER payload, then the initiator's recorded first record. Both
/// responder coins are bound to keys that did not change (`e`, the
/// pre-known static), so they repeat; the transport keys come from the
/// chaining key, which does not cover the payload. `confirm` passes on the
/// recorded record and `vouch` returns a payload the initiator never sent.
pub(super) fn pqkn_restored_responder_vouches_for_a_payload_never_sent() {
    let i_pub = static_key(11).public_key().clone();
    let (m1a, hs) = PqKN::initiator(plain(77), PRO, static_key(11))
        .unwrap()
        .write_message_1(&[1u8; 8])
        .unwrap();
    assert_eq!(m1a.len(), 1568 + 8);
    let life = |m1: &[u8; 1576], context: Option<&[u8]>, entropy_shift: bool| {
        let t = Taps::default();
        let p = if entropy_shift {
            m2(9, 43, 0, &t)
        } else {
            m2_ctx(context, &t)
        };
        let rs = PqKN::responder(p, PRO, i_pub.clone());
        let (p1, rs) = rs.read_message_1(m1).unwrap();
        let (m2, pending) = rs.write_message_2(&[2u8; 8]).unwrap();
        (p1, m2.to_vec(), pending)
    };
    // Life 1: an honest session.
    let (p1a, m2a, pending_a) = life(&m1a, None, false);
    let m2a_arr = m2a.clone().try_into().unwrap();
    let (_p2, mut it) = hs.read_message_2(&m2a_arr).unwrap();
    let mut rec = [0u8; 64];
    let n = it.send(b"confirm", &mut rec).unwrap();
    let mut out = [0u8; 64];
    let (_, rt_a) = pending_a.confirm(&rec[..n], &mut out).ok().unwrap();
    assert_eq!(rt_a.vouch(p1a).unwrap(), [1u8; 8]);

    // Life 2: the same responder state; nobody holds a key.
    let mut m1b = m1a;
    m1b[1568..].copy_from_slice(&[9u8; 8]);
    let (p1b, m2b, pending_b) = life(&m1b, None, false);
    assert_ne!(m2a, m2b, "not the message 2 of the first life");
    assert_eq!(m2a[..1568], m2b[..1568], "the same ekem ciphertext");
    let (_, rt_b) = pending_b
        .confirm(&rec[..n], &mut out)
        .expect("confirm passes on the recorded first record");
    assert_eq!(
        rt_b.vouch(p1b).unwrap(),
        [9u8; 8],
        "vouch returns a payload the initiator never sent"
    );

    // Controls: a state that did not repeat, and a context that differs,
    // which gives another `ekem` ciphertext.
    let (_p, _m, pending_c) = life(&m1b, None, true);
    assert!(pending_c.confirm(&rec[..n], &mut out).is_err());
    let (_p, m2d, _pending_d) = life(&m1b, Some(b"boot 2"), false);
    assert_ne!(m2a[..1568], m2d[..1568]);
}

hiss::noise! {
    pub PqIN as "pqIN"<MlKem1024, AesGcm, Sha512> {
        -> e, s [8]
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
    pub PqNX as "pqNX"<MlKem1024, AesGcm, Sha512> {
        -> e [8]
        <- ekem, s [8]
        -> skem [8]
    }
}
hiss::noise! {
    pub PqKX as "pqKX"<MlKem1024, AesGcm, Sha512> {
        -> s
        ...
        -> e [8]
        <- ekem, skem, s [8]
        -> skem [8]
    }
}
hiss::noise! {
    pub PqXN as "pqXN"<MlKem1024, AesGcm, Sha512> {
        -> e [8]
        <- ekem [8]
        -> s [8]
        <- skem [8]
    }
}
hiss::noise! {
    pub PqIX as "pqIX"<MlKem1024, AesGcm, Sha512> {
        -> e, s [8]
        <- ekem, skem, s [8]
        -> skem [8]
    }
}
hiss::noise! {
    pub XXp<X25519, ChaChaPoly, Blake2b> {
        -> e [8]
        <- e, ee, s, es [8]
        -> s, se [8]
    }
}
hiss::noise! {
    pub KNp<X25519, ChaChaPoly, Blake2b> {
        -> s
        ...
        -> e [8]
        <- e, ee, se [8]
    }
}

fn accept_any<K>(_: Claimed<&K>) -> Result<(), HandshakeError> {
    Ok(())
}

/// pqIN under M1+M2, restored responder. Message 1 is `e`, `s` and a
/// payload, all in clear.
/// (a) Another payload on the recorded `e, s`: both responder coins are
///     bound to keys that did not change; the recorded first record
///     confirms and `vouch` returns a payload the initiator never sent.
/// (b) Another STATIC on the recorded `e`: the `ekem` coin repeats (bound
///     to `e` alone), the `skem` coin does not. The two `skem` ciphertexts, which differ, are
///     encrypted under one key and nonce: their encryptions differ by the
///     XOR of the two ciphertexts.
pub(super) fn pqin_restored_responder_spliced_payload_and_spliced_static() {
    let (m1a, hs) = PqIN::initiator(plain(77), PRO)
        .write_message_1(static_key(11), &[1u8; 8])
        .unwrap();
    assert_eq!(m1a.len(), 1568 + 1568 + 8);
    let life = |m1: &[u8; 3144], context: Option<&[u8]>| {
        let t = Taps::default();
        let rs = PqIN::responder(m2_ctx(context, &t), PRO);
        let (p1, rs) = rs.read_message_1_with(m1, accept_any).unwrap();
        let (m2, pending) = rs.write_message_2(&[2u8; 8]).unwrap();
        (p1, m2.to_vec(), pending, draws(&t.coins))
    };
    let (p1a, m2a, pending_a, coins_a) = life(&m1a, None);
    // ekem ct 1568 (clear) | skem ct 1568 + tag 16 | payload 8 + tag 16
    assert_eq!(m2a.len(), 1568 + 1568 + 16 + 8 + 16);
    let m2a_arr = m2a.clone().try_into().unwrap();
    let (_p2, mut it) = hs.read_message_2(&m2a_arr).unwrap();
    let mut rec = [0u8; 64];
    let n = it.send(b"confirm", &mut rec).unwrap();
    let mut out = [0u8; 64];
    let (_, rt_a) = pending_a.confirm(&rec[..n], &mut out).ok().unwrap();
    assert_eq!(rt_a.vouch(p1a).unwrap(), [1u8; 8]);

    // (a) another payload.
    let mut m1b = m1a;
    m1b[3136..].copy_from_slice(&[9u8; 8]);
    let (p1b, m2b, pending_b, coins_b) = life(&m1b, None);
    assert_eq!(coins_a, coins_b, "both coins repeat");
    assert_ne!(m2a, m2b);
    let (_, rt_b) = pending_b
        .confirm(&rec[..n], &mut out)
        .expect("confirm passes");
    assert_eq!(
        rt_b.vouch(p1b).unwrap(),
        [9u8; 8],
        "vouch returns a payload never sent"
    );
    // A context that differs: other coins.
    let (_p, _m, _pending_d, coins_d) = life(&m1b, Some(b"boot 2"));
    assert!(coins_d.iter().all(|c| !coins_a.contains(c)));

    // (b) another static.
    let other = static_key(31).public_key().clone();
    let mut m1c = m1a;
    m1c[1568..3136].copy_from_slice(other.as_ref());
    let (_p1c, m2c, pending_c, coins_c) = life(&m1c, None);
    assert_eq!(coins_a[0], coins_c[0], "the ekem coin repeats");
    assert_ne!(coins_a[1], coins_c[1], "the skem coin does not");
    assert_eq!(m2a[..1568], m2c[..1568], "same ekem ciphertext");
    drop(pending_c);
    // The two skem ciphertexts, recomputed from the logged coins.
    let ct = |coin: &Vec<u8>, to: &MlKem1024PublicKey| {
        let coin: [u8; 32] = coin.clone().try_into().unwrap();
        let mut replay = EphemeralOnly::new(Script([coin].into_iter().collect()));
        let (ct, _k) = KemProvider::<MlKem1024>::encapsulate(&mut replay, to).unwrap();
        ct.as_ref().to_vec()
    };
    let ct_a = ct(&coins_a[1], static_key(11).public_key());
    let ct_c = ct(&coins_c[1], &other);
    assert_ne!(ct_a, ct_c);
    assert_eq!(
        xor(&m2a[1568..3136], &m2c[1568..3136]),
        xor(&ct_a, &ct_c),
        "two skem ciphertexts under one key and nonce"
    );
}

/// Classical counterparts, X25519, over `Hedged` alone with a context
/// of its own (the use the rustdoc recommends for the bare generator).
/// (a) XX: restored responder, recorded `e`, another clear payload: the
///     responder's `e` repeats, and message 2 differs only in its tags.
/// (b) KN: restored responder, recorded `e`, another clear payload: the
///     responder completes with the first life's transport keys and accepts
///     the initiator's recorded first record. A context that differs gives
///     another responder ephemeral.
pub(super) fn classical_restored_responder_recorded_e_other_payload() {
    use hiss::curve::x25519::SoftwareX25519PrivateKey as Sk;
    let rsp = |context: &[u8]| {
        EphemeralOnly::new(hedged(&[9; 32], StdRng::seed_from_u64(42)).with_context(context))
    };
    // (a) XX.
    let (m1, _i) = XXp::initiator(plain(77), PRO)
        .write_message_1(&[1u8; 8])
        .unwrap();
    assert_eq!(m1.len(), 32 + 8);
    let mut m1s = m1;
    m1s[32..].copy_from_slice(&[9u8; 8]);
    let life = |m: &_, context: &[u8]| {
        let (_, r) = XXp::responder(rsp(context), PRO).read_message_1(m).unwrap();
        let (m2, _r) = r
            .write_message_2(Sk::from_bytes([7; 32]), &[2u8; 8])
            .unwrap();
        m2.to_vec()
    };
    let a = life(&m1, b"classical");
    let b = life(&m1s, b"classical");
    // e 32 | s 32 + tag 16 | payload 8 + tag 16
    assert_eq!(a.len(), 32 + 32 + 16 + 8 + 16);
    assert_eq!(a[..32], b[..32], "the responder's ephemeral repeats");
    assert_eq!(a[32..64], b[32..64], "s: same body");
    assert_ne!(a[64..80], b[64..80], "s: two tags under one key and nonce");
    assert_eq!(a[80..88], b[80..88], "payload: same body");
    assert_ne!(
        a[88..],
        b[88..],
        "payload: two tags under one key and nonce"
    );
    let d = life(&m1s, b"classical|boot 2");
    assert_ne!(a[..32], d[..32]);

    // (b) KN.
    let i_s = || Sk::from_bytes([8; 32]);
    let i_pub = i_s().public_key();
    let (m1, hs) = KNp::initiator(plain(77), PRO, i_s())
        .unwrap()
        .write_message_1(&[1u8; 8])
        .unwrap();
    let life = |m: &_, context: &[u8]| {
        let (p1, r) = KNp::responder(rsp(context), PRO, i_pub)
            .read_message_1(m)
            .unwrap();
        let (m2, t) = r.write_message_2(&[2u8; 8]).unwrap();
        (p1, m2, t)
    };
    let (_p1a, m2a, _ta) = life(&m1, b"classical");
    let (_p2, mut it) = hs.read_message_2(&m2a).unwrap();
    let mut rec = [0u8; 64];
    let n = it.send(b"first record", &mut rec).unwrap();
    let mut out = [0u8; 64];
    let mut m1s = m1;
    m1s[32..].copy_from_slice(&[9u8; 8]);
    let (p1b, m2b, mut tb) = life(&m1s, b"classical");
    assert_eq!(
        p1b, [9u8; 8],
        "the responder was given a payload the initiator never sent"
    );
    assert_ne!(m2a.to_vec(), m2b.to_vec());
    let len = tb
        .receive(&rec[..n], &mut out)
        .expect("the recorded first record is accepted");
    assert_eq!(&out[..len], b"first record");
    let (_p, m2d, _td) = life(&m1s, b"classical|boot 2");
    assert_ne!(m2a[..32], m2d[..32]);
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
    pub PqKK as "pqKK"<MlKem1024, AesGcm, Sha512> {
        -> s
        <- s
        ...
        -> skem, e [8]
        <- ekem, skem [8]
    }
}
hiss::noise! {
    pub PqXK as "pqXK"<MlKem1024, AesGcm, Sha512> {
        <- s
        ...
        -> skem, e [8]
        <- ekem [8]
        -> s [8]
        <- skem [8]
    }
}
hiss::noise! {
    pub PqIK as "pqIK"<MlKem1024, AesGcm, Sha512> {
        <- s
        ...
        -> skem, e, s [8]
        <- ekem, skem [8]
    }
}

mod forge {
    use super::*;

    /// A party that holds no private key: its "ephemeral" is a recorded
    /// public key, its "static" a public key. It can write a first message
    /// that needs no decapsulation.
    pub struct ForgeKem {
        pub e: MlKem1024PublicKey,
    }
    pub struct PubKem(pub MlKem1024PublicKey);
    impl CryptoKeyProvider<MlKem1024> for ForgeKem {
        type Error = hiss::curve::mlkem::Error;
        type PrivateKey = PubKem;
        fn public_key(&self, key: &PubKem) -> Result<MlKem1024PublicKey, Self::Error> {
            Ok(key.0.clone())
        }
        fn generate_static_key(&mut self) -> Result<PubKem, Self::Error> {
            unreachable!()
        }
        fn generate_ephemeral_key(&mut self) -> Result<PubKem, Self::Error> {
            Ok(PubKem(self.e.clone()))
        }
    }
    impl KemProvider<MlKem1024> for ForgeKem {
        fn encapsulate(
            &mut self,
            _: &MlKem1024PublicKey,
        ) -> Result<
            (
                <MlKem1024 as KemCurve>::Ciphertext,
                <MlKem1024 as KemCurve>::SharedSecret,
            ),
            Self::Error,
        > {
            unreachable!()
        }
        fn decapsulate(
            &self,
            _: &PubKem,
            _: &<MlKem1024 as KemCurve>::Ciphertext,
        ) -> Result<<MlKem1024 as KemCurve>::SharedSecret, Self::Error> {
            unreachable!()
        }
    }

    hiss::noise! {
        pub PqKNpsk2 as "pqKNpsk2"<MlKem1024, AesGcm, Sha512> {
            -> s
            ...
            -> e [8]
            <- ekem, skem, psk [8]
        }
    }
    hiss::noise! {
        pub PqKNpsk0 as "pqKNpsk0"<MlKem1024, AesGcm, Sha512> {
            -> s
            ...
            -> psk, e [8]
            <- ekem, skem [8]
        }
    }

    /// A custom PQNoise pattern with a late `psk`, pqKNpsk2, restored
    /// responder under M1+M2. The first payload is encrypted under a key
    /// made of the public `e`. A party with no key and no PSK replaces it;
    /// `confirm` passes on the recorded record and `vouch` returns it.
    pub(super) fn pqknpsk2_under_m1_m2_payload_under_a_public_key_is_spliced_by_nobody() {
        let psk = psk();
        let i_pub = static_key(11).public_key().clone();
        let (m1a, hs) = PqKNpsk2::initiator(plain(77), PRO, static_key(11))
            .unwrap()
            .write_message_1(&[1u8; 8])
            .unwrap();
        assert_eq!(m1a.len(), 1568 + 8 + 16);
        let life = |m1: &_, context: Option<&[u8]>| {
            let t = Taps::default();
            let rs = PqKNpsk2::responder(m2_ctx(context, &t), PRO, i_pub.clone());
            let (p1, rs) = rs.read_message_1(m1).unwrap();
            let (m2, pending) = rs.write_message_2(&psk, &[2u8; 8]).unwrap();
            (p1, m2, pending)
        };
        let (_p1a, m2a, _pa) = life(&m1a, None);
        let (_p2, mut it) = hs.read_message_2(&m2a, &psk).unwrap();
        let mut rec = [0u8; 64];
        let n = it.send(b"confirm", &mut rec).unwrap();
        let mut out = [0u8; 64];

        let e_rec = MlKem1024PublicKey::from_bytes(&m1a[..1568]).expect("e parses");
        let (m1b, _) = PqKNpsk2::initiator(ForgeKem { e: e_rec }, PRO, PubKem(i_pub.clone()))
            .unwrap()
            .write_message_1(&[9u8; 8])
            .unwrap();
        assert_eq!(m1a[..1568], m1b[..1568]);
        let (p1b, m2b, pending_b) = life(&m1b, None);
        assert_eq!(m2a[..1568], m2b[..1568], "the same ekem ciphertext");
        let (_, rt_b) = pending_b
            .confirm(&rec[..n], &mut out)
            .expect("confirm passes on the recorded first record");
        assert_eq!(
            rt_b.vouch(p1b).unwrap(),
            [9u8; 8],
            "vouch returns a payload the initiator never sent"
        );
        // Control: a context that differs gives another `ekem` ciphertext.
        let (_p, m2d, _pending_d) = life(&m1b, Some(b"boot 2"));
        assert_ne!(m2a[..1568], m2d[..1568]);
    }

    /// pqKNpsk0 (custom), restored responder under M1+M2: the PSK
    /// holder, with no private key, replaces the first payload around the
    /// recorded `e`; `vouch` returns it.
    pub(super) fn pqknpsk0_under_m1_m2_psk_holder_splices_the_first_payload() {
        let psk = psk();
        let i_pub = static_key(11).public_key().clone();
        let (m1a, hs) = PqKNpsk0::initiator(plain(77), PRO, static_key(11))
            .unwrap()
            .write_message_1(&psk, &[1u8; 8])
            .unwrap();
        let life = |m1: &_, context: Option<&[u8]>| {
            let t = Taps::default();
            let rs = PqKNpsk0::responder(m2_ctx(context, &t), PRO, i_pub.clone());
            let (p1, rs) = rs.read_message_1(m1, &psk).ok()?;
            let (m2, pending) = rs.write_message_2(&[2u8; 8]).unwrap();
            Some((p1, m2, pending))
        };
        let (_p1a, m2a, _pa) = life(&m1a, None).unwrap();
        let (_p2, mut it) = hs.read_message_2(&m2a).unwrap();
        let mut rec = [0u8; 64];
        let n = it.send(b"confirm", &mut rec).unwrap();
        let mut out = [0u8; 64];

        let forge = |k: &Psk| {
            let e_rec = MlKem1024PublicKey::from_bytes(&m1a[..1568]).expect("e parses");
            PqKNpsk0::initiator(ForgeKem { e: e_rec }, PRO, PubKem(i_pub.clone()))
                .unwrap()
                .write_message_1(k, &[9u8; 8])
                .unwrap()
                .0
        };
        let m1b = forge(&psk);
        let (p1b, m2b, pending_b) = life(&m1b, None).expect("accepted with the PSK");
        let (_, rt_b) = pending_b
            .confirm(&rec[..n], &mut out)
            .expect("confirm passes on the recorded first record");
        assert_eq!(
            rt_b.vouch(p1b).unwrap(),
            [9u8; 8],
            "vouch returns a payload the initiator never sent"
        );
        // Control: a context that differs gives another `ekem` ciphertext.
        let (_p, m2d, _pending_d) = life(&m1b, Some(b"boot 2")).unwrap();
        assert_ne!(m2b[..1568], m2d[..1568]);
    }
}

mod splice {
    use super::forge::PubKem;
    use super::*;

    /// A holder of the pre-shared key with NO private key and NO coin. Its
    /// "ephemeral" is a recorded public key, its "static" a public key, and
    /// it encapsulates for real. It can write a first message; it cannot
    /// decapsulate anything. Public API only.
    pub struct SpliceKem {
        pub e: MlKem1024PublicKey,
        pub inner: EphemeralOnly<StdRng>,
    }
    impl CryptoKeyProvider<MlKem1024> for SpliceKem {
        type Error = hiss::curve::mlkem::Error;
        type PrivateKey = PubKem;
        fn public_key(&self, key: &PubKem) -> Result<MlKem1024PublicKey, Self::Error> {
            Ok(key.0.clone())
        }
        fn generate_static_key(&mut self) -> Result<PubKem, Self::Error> {
            unreachable!("the forger has no static")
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
            unreachable!("the forger holds no private key")
        }
    }

    /// pqIKpsk1, a restored responder under M1+M2, and a holder of the PSK
    /// with no private key and no coin, who writes a first message of its
    /// own: its own `skem`, the recorded `e`, `A`'s public static and its
    /// own payload. The read accepts it and shows `A` as the claimed
    /// static; the responder's coins are the first life's (the binding is
    /// keys, not transcript), and the `ekem` ciphertext of message 2 is the
    /// first life's byte for byte.
    pub(super) fn pqikpsk1_psk_holder_writes_around_a_recorded_e() {
        let psk = psk();
        let r_pub = static_key(12).public_key().clone();
        let a_pub = static_key(31).public_key().clone();
        let (m1a, _ini) = PqIKpsk1::initiator(plain(131), PRO, r_pub.clone())
            .write_message_1(static_key(31), &psk, &TS)
            .unwrap();
        assert_eq!(m1a.len(), 4748);

        // The writer's first message: own skem, the recorded e, A's public static.
        let e_rec = MlKem1024PublicKey::from_bytes(&m1a[1568..3136]).expect("e parses");
        let (m1b, _) = PqIKpsk1::initiator(
            SpliceKem {
                e: e_rec,
                inner: plain(999),
            },
            PRO,
            r_pub,
        )
        .write_message_1(PubKem(a_pub.clone()), &psk, b"another-12by")
        .unwrap();
        assert_ne!(m1a[..1568], m1b[..1568], "its own skem ciphertext");
        assert_eq!(m1a[1568..3136], m1b[1568..3136], "the recorded e");

        let life = |m: &_, context: Option<&[u8]>| {
            let t = Taps::default();
            let rsp = PqIKpsk1::responder(m2_ctx(context, &t), PRO, static_key(12)).unwrap();
            let (_c, mid) = rsp.read_message_1_intro(m).expect("the intro reads");
            let shows_a = mid.claimed_static().unverified() == &&a_pub;
            let (_p1, rs2): (Claimed<[u8; 12]>, _) =
                mid.complete(&psk).expect("the read accepts it");
            let (m2, _pending) = rs2.write_message_2().unwrap();
            (shows_a, m2.to_vec(), draws(&t.coins))
        };
        let (_, m2a, coins_a) = life(&m1a, None);
        let (shows_a, m2b, coins_b) = life(&m1b, None);
        assert!(shows_a, "the responder shows A as the claimed static");
        assert_eq!(coins_a.len(), 2);
        assert_eq!(
            coins_a, coins_b,
            "both responder coins are the first life's: same e, same static"
        );
        assert_eq!(
            m2a[..1568],
            m2b[..1568],
            "the ekem ciphertext of message 2 is the first life's"
        );
        // Control: a context that differs gives other coins.
        let (_, m2d, coins_d) = life(&m1b, Some(b"boot 2"));
        assert!(coins_d.iter().all(|c| !coins_a.contains(c)));
        assert_ne!(m2a[..1568], m2d[..1568]);
    }

    hiss::noise! {
        pub PqKNpsk1 as "pqKNpsk1"<MlKem1024, AesGcm, Sha512> {
            -> s
            ...
            -> e, psk [8]
            <- ekem, skem [8]
        }
    }

    /// The third place a `psk` can stand relative to the first payload:
    /// after `e`, still in the first message (custom pqKNpsk1,
    /// `-> e, psk`). Restored responder under M1+M2. As with `psk, e`,
    /// the first payload is under a key made of the PSK and the public `e`:
    /// a PSK holder with no private key replaces it around the recorded `e`,
    /// `confirm` passes on the recorded record and `vouch` returns the
    /// forged payload.
    pub(super) fn pqknpsk1_under_m1_m2_psk_holder_splices_the_first_payload() {
        use super::forge::ForgeKem;
        let psk = psk();
        let i_pub = static_key(11).public_key().clone();
        let (m1a, hs) = PqKNpsk1::initiator(plain(77), PRO, static_key(11))
            .unwrap()
            .write_message_1(&psk, &[1u8; 8])
            .unwrap();
        assert_eq!(m1a.len(), 1568 + 8 + 16);
        let life = |m1: &_, context: Option<&[u8]>| {
            let t = Taps::default();
            let rs = PqKNpsk1::responder(m2_ctx(context, &t), PRO, i_pub.clone());
            let (p1, rs) = rs.read_message_1(m1, &psk).ok()?;
            let (m2, pending) = rs.write_message_2(&[2u8; 8]).unwrap();
            Some((p1, m2, pending))
        };
        let (_p1a, m2a, _pa) = life(&m1a, None).unwrap();
        let (_p2, mut it) = hs.read_message_2(&m2a).unwrap();
        let mut rec = [0u8; 64];
        let n = it.send(b"confirm", &mut rec).unwrap();
        let mut out = [0u8; 64];

        let forge = |k: &Psk| {
            let e_rec = MlKem1024PublicKey::from_bytes(&m1a[..1568]).expect("e parses");
            PqKNpsk1::initiator(ForgeKem { e: e_rec }, PRO, PubKem(i_pub.clone()))
                .unwrap()
                .write_message_1(k, &[9u8; 8])
                .unwrap()
                .0
        };
        let m1b = forge(&psk);
        assert_eq!(m1a[..1568], m1b[..1568]);
        let (p1b, m2b, pending_b) = life(&m1b, None).expect("accepted with the PSK");
        assert_eq!(m2a[..1568], m2b[..1568], "the same ekem ciphertext");
        let (_, rt_b) = pending_b
            .confirm(&rec[..n], &mut out)
            .expect("confirm passes on the recorded first record");
        assert_eq!(
            rt_b.vouch(p1b).unwrap(),
            [9u8; 8],
            "vouch returns a payload the initiator never sent"
        );
        // Control: a context that differs gives another `ekem` ciphertext.
        let (_p, m2d, _pending_d) = life(&m1b, Some(b"boot 2")).unwrap();
        assert_ne!(m2b[..1568], m2d[..1568]);
    }
}

hiss::noise! {
    pub PqNg as "pqN"<MlKem1024, AesGcm, Sha512> {
        <- s
        ...
        -> skem [8]
    }
}
hiss::noise! {
    pub Ng<X25519, ChaChaPoly, Blake2b> {
        <- s
        ...
        -> e, es [8]
    }
}
hiss::noise! {
    pub Kg<X25519, ChaChaPoly, Blake2b> {
        -> s
        <- s
        ...
        -> e, es, ss [8]
    }
}

/// A ONE-WAY sender whose state repeats. No answer exists, so nothing
/// has to be replayed to it and nobody has to act: it completes at once into
/// the first life's sending key, whatever its first payload is, and every
/// transport record it then writes is under a key and nonce already used.
/// pqN: (a) plain generator, hiss as released; (b) M1+M2; controls: (c) a
/// context that differs, (d) the control that the reuse is by recipient.
pub(super) fn one_way_pqn_sender_restored_reuses_its_whole_stream() {
    let r_pub = static_key(12).public_key().clone();
    const CT: usize = 1568; // ML-KEM-1024 ciphertext
    let p_a = [1u8; 8];
    let p_b = [9u8; 8];
    let t_a = b"first record";
    let t_b = b"other thing!";
    let u_a = b"second rec a";
    let u_b = b"second rec b";

    // One life of the sender: message 1 with `payload`, then two records.
    fn life<P>(
        prov: P,
        r_pub: &MlKem1024PublicKey,
        payload: &[u8; 8],
        t1: &[u8],
        t2: &[u8],
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>)
    where
        P: KemProvider<MlKem1024, PrivateKey = MlKem1024PrivateKey>,
    {
        let (m1, mut tx) = PqNg::initiator(prov, PRO, r_pub.clone())
            .write_message_1(payload)
            .unwrap();
        let mut w1 = [0u8; 64];
        let n1 = tx.encrypt(t1, &mut w1).unwrap();
        let mut w2 = [0u8; 64];
        let n2 = tx.encrypt(t2, &mut w2).unwrap();
        (m1.to_vec(), w1[..n1].to_vec(), w2[..n2].to_vec())
    }
    let check_reuse =
        |a: &(Vec<u8>, Vec<u8>, Vec<u8>), b: &(Vec<u8>, Vec<u8>, Vec<u8>), what: &str| {
            assert_eq!(a.0[..CT], b.0[..CT], "{what}: the skem ciphertext repeats");
            assert_eq!(
                xor(&a.0[CT..CT + 8], &b.0[CT..CT + 8]),
                xor(&p_a, &p_b),
                "{what}: message-1 payloads, one key and nonce"
            );
            assert_eq!(
                xor(&a.1[..12], &b.1[..12]),
                xor(t_a, t_b),
                "{what}: first transport record, one key and nonce"
            );
            assert_eq!(
                xor(&a.2[..12], &b.2[..12]),
                xor(u_a, u_b),
                "{what}: second transport record, one key and nonce"
            );
        };

    // (a) plain generator that repeats: no hedged type at all.
    let a = life(plain(901), &r_pub, &p_a, t_a, u_a);
    let b = life(plain(901), &r_pub, &p_b, t_b, u_b);
    check_reuse(&a, &b, "plain");
    // The recipient reads both lives as two good sessions.
    for (l, p, t) in [(&a, &p_a, &t_a[..]), (&b, &p_b, &t_b[..])] {
        let m1: [u8; PqNg::MSG1_SIZE] = l.0.clone().try_into().unwrap();
        let (p1, mut rx) = PqNg::responder(plain(5), PRO, static_key(12))
            .unwrap()
            .read_message_1(&m1)
            .unwrap();
        assert_eq!(&p1, p);
        let mut o = [0u8; 64];
        let k = rx.decrypt(&l.1, &mut o).unwrap();
        assert_eq!(&o[..k], t);
    }

    // (b) M1+M2, whole state repeated (seed, entropy, counter from 0).
    let t = Taps::default();
    let a2 = life(m2_ctx(None, &t), &r_pub, &p_a, t_a, u_a);
    let b2 = life(m2_ctx(None, &t), &r_pub, &p_b, t_b, u_b);
    check_reuse(&a2, &b2, "M1+M2");
    // M1 alone likewise.
    let a1 = life(m1(9, 42, 0, &t), &r_pub, &p_a, t_a, u_a);
    let b1 = life(m1(9, 42, 0, &t), &r_pub, &p_b, t_b, u_b);
    check_reuse(&a1, &b1, "M1");

    // (c) a context that differs between the two lives: nothing in common.
    let c1 = life(m2_ctx(Some(b"boot 1"), &t), &r_pub, &p_a, t_a, u_a);
    let c2 = life(m2_ctx(Some(b"boot 2"), &t), &r_pub, &p_b, t_b, u_b);
    assert_ne!(c1.0[..CT], c2.0[..CT]);
    assert_ne!(xor(&c1.1[..12], &c2.1[..12]), xor(t_a, t_b));
    // the same context in both lives stops nothing.
    let c3 = life(m2_ctx(Some(b"boot 1"), &t), &r_pub, &p_b, t_b, u_b);
    check_reuse(&c1, &c3, "M1+M2, same context");

    // (d) M1+M2, another recipient: the coin differs, so nothing is shared.
    let other = static_key(13).public_key().clone();
    let d = life(m2_ctx(None, &t), &other, &p_b, t_b, u_b);
    assert_ne!(xor(&a2.1[..12], &d.1[..12]), xor(t_a, t_b));
}

/// The same for the classical one-way patterns: N and K over X25519,
/// with a plain generator and with `Hedged` alone.
pub(super) fn one_way_classical_sender_restored_reuses_its_whole_stream() {
    use hiss::curve::x25519::SoftwareX25519PrivateKey as Sk;
    let r_pub = Sk::from_bytes([7; 32]).public_key();
    let p_a = [1u8; 8];
    let p_b = [9u8; 8];
    let t_a = b"first record";
    let t_b = b"other thing!";
    let hedged = |context: Option<&[u8]>| {
        let mut h = hedged(&[9; 32], StdRng::seed_from_u64(42));
        if let Some(c) = context {
            h = h.with_context(c);
        }
        EphemeralOnly::new(h)
    };

    // N, plain.
    let n_plain = |payload: &[u8; 8], t1: &[u8]| {
        let (m1, mut tx) = Ng::initiator(plain(902), PRO, r_pub)
            .write_message_1(payload)
            .unwrap();
        let mut w = [0u8; 64];
        let n = tx.encrypt(t1, &mut w).unwrap();
        (m1.to_vec(), w[..n].to_vec())
    };
    let a = n_plain(&p_a, t_a);
    let b = n_plain(&p_b, t_b);
    assert_eq!(a.0[..32], b.0[..32], "N plain: the ephemeral repeats");
    assert_eq!(xor(&a.0[32..40], &b.0[32..40]), xor(&p_a, &p_b));
    assert_eq!(
        xor(&a.1[..12], &b.1[..12]),
        xor(t_a, t_b),
        "N plain: transport record under one key and nonce"
    );

    // N, Hedged alone, repeated; and with a differing context.
    let n_hedged = |context: Option<&[u8]>, payload: &[u8; 8], t1: &[u8]| {
        let (m1, mut tx) = Ng::initiator(hedged(context), PRO, r_pub)
            .write_message_1(payload)
            .unwrap();
        let mut w = [0u8; 64];
        let n = tx.encrypt(t1, &mut w).unwrap();
        (m1.to_vec(), w[..n].to_vec())
    };
    let a = n_hedged(None, &p_a, t_a);
    let b = n_hedged(None, &p_b, t_b);
    assert_eq!(a.0[..32], b.0[..32]);
    assert_eq!(
        xor(&a.1[..12], &b.1[..12]),
        xor(t_a, t_b),
        "N Hedged: transport record under one key and nonce"
    );
    let c = n_hedged(Some(b"boot 2"), &p_b, t_b);
    assert_ne!(a.0[..32], c.0[..32]);
    assert_ne!(xor(&a.1[..12], &c.1[..12]), xor(t_a, t_b));

    // K, plain and Hedged alone.
    let i_s = || Sk::from_bytes([8; 32]);
    let k_plain = |payload: &[u8; 8], t1: &[u8]| {
        let (m1, mut tx) = Kg::initiator(plain(903), PRO, i_s(), r_pub)
            .unwrap()
            .write_message_1(payload)
            .unwrap();
        let mut w = [0u8; 64];
        let n = tx.encrypt(t1, &mut w).unwrap();
        (m1.to_vec(), w[..n].to_vec())
    };
    let a = k_plain(&p_a, t_a);
    let b = k_plain(&p_b, t_b);
    assert_eq!(a.0[..32], b.0[..32]);
    assert_eq!(
        xor(&a.1[..12], &b.1[..12]),
        xor(t_a, t_b),
        "K plain: transport record under one key and nonce"
    );
    let k_hedged = |payload: &[u8; 8], t1: &[u8]| {
        let (m1, mut tx) = Kg::initiator(hedged(None), PRO, i_s(), r_pub)
            .unwrap()
            .write_message_1(payload)
            .unwrap();
        let mut w = [0u8; 64];
        let n = tx.encrypt(t1, &mut w).unwrap();
        (m1.to_vec(), w[..n].to_vec())
    };
    let a = k_hedged(&p_a, t_a);
    let b = k_hedged(&p_b, t_b);
    assert_eq!(
        xor(&a.1[..12], &b.1[..12]),
        xor(t_a, t_b),
        "K Hedged: transport record under one key and nonce"
    );
}

/// pqNN, a responder whose state repeats; an initiator in life 1, then a
/// stranger with another ephemeral. Over the generator alone both are sent
/// the same `ekem` coin; over the wrapper two different ones. A comparison
/// of coins only.
#[test]
fn later_peer_is_sent_another_coin() {
    let (m1a, _ia) = PqNN::initiator(plain(77), PRO)
        .write_message_1(&[1u8; 8])
        .unwrap();
    let (m1e, _ie) = PqNN::initiator(plain(88), PRO)
        .write_message_1(&[5u8; 8])
        .unwrap();
    assert_ne!(m1a.to_vec(), m1e.to_vec());
    let coin = |wrapped: bool, msg1: &[u8; PqNN::MSG1_SIZE]| {
        let t = Taps::default();
        if wrapped {
            let (_p, r) = PqNN::responder(m2(9, 42, 0, &t), PRO)
                .read_message_1(msg1)
                .unwrap();
            let _ = r.write_message_2(&[2u8; 8]).unwrap();
        } else {
            let (_p, r) = PqNN::responder(m1(9, 42, 0, &t), PRO)
                .read_message_1(msg1)
                .unwrap();
            let _ = r.write_message_2(&[2u8; 8]).unwrap();
        }
        draws(&t.coins)
    };
    let (a, e) = (coin(false, &m1a), coin(false, &m1e));
    assert_eq!(a.len(), 1);
    assert_eq!(
        a, e,
        "M1 alone: the stranger is sent the earlier session's coin"
    );
    let (a, e) = (coin(true, &m1a), coin(true, &m1e));
    assert_ne!(a, e, "M1+M2: another ephemeral, another coin");
}

/// pqNK and pqIK, restored responder under M1+M2. A party with no key
/// writes its own `skem`, the RECORDED `e`, and its own payload (pqNK), or
/// also `A`'s public static (pqIK). The responder's read accepts it; it
/// repeats its coins (same `e`, same static) and the `ekem` ciphertext of
/// message 2 is the first life's, byte for byte.
pub(super) fn skem_first_patterns_a_stranger_writes_around_a_recorded_e() {
    use forge::PubKem;
    use splice::SpliceKem;
    let r_pub = static_key(12).public_key().clone();
    let a_pub = static_key(11).public_key().clone();
    const CT: usize = 1568;

    // pqNK. skem ct | e | payload 8 | tag 16
    let (m1a, ia) = PqNK::initiator(plain(77), PRO, r_pub.clone())
        .write_message_1(&[1u8; 8])
        .unwrap();
    let e_rec = MlKem1024PublicKey::from_bytes(&m1a[CT..2 * CT]).expect("e parses");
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
    assert_ne!(m1a[..CT], m1b[..CT]);
    assert_eq!(m1a[CT..2 * CT], m1b[CT..2 * CT]);
    for hardened in [true, false] {
        let life = |m: &_| {
            let t = Taps::default();
            if hardened {
                let (p1, r) = PqNK::responder(m2_ctx(None, &t), PRO, static_key(12))
                    .unwrap()
                    .read_message_1(m)
                    .ok()?;
                let (m2, tr) = r.write_message_2(&[2u8; 8]).unwrap();
                Some((p1, m2.to_vec(), tr, draws(&t.coins)))
            } else {
                let (p1, r) = PqNK::responder(plain(42), PRO, static_key(12))
                    .unwrap()
                    .read_message_1(m)
                    .ok()?;
                let (m2, tr) = r.write_message_2(&[2u8; 8]).unwrap();
                Some((p1, m2.to_vec(), tr, Vec::new()))
            }
        };
        let (_p, m2a, _tr, coins_a) = life(&m1a).unwrap();
        let m2a_arr: [u8; PqNK::MSG2_SIZE] = m2a.clone().try_into().unwrap();
        let (m1a2, ia2) = PqNK::initiator(plain(77), PRO, r_pub.clone())
            .write_message_1(&[1u8; 8])
            .unwrap();
        assert_eq!(m1a.to_vec(), m1a2.to_vec());
        let (_p2, mut it) = ia2.read_message_2(&m2a_arr).unwrap();
        let mut rec = [0u8; 64];
        let n = it.send(b"first record", &mut rec).unwrap();
        let mut out = [0u8; 64];
        // the exact recording: case 1
        let (_p, m2r, mut tr_r, _c) = life(&m1a).unwrap();
        assert_eq!(m2a, m2r);
        assert!(
            tr_r.receive(&rec[..n], &mut out).is_ok(),
            "pqNK: the exact recording gets through"
        );
        // the stranger's own first message around the recorded e
        let (p1b, m2b, tr_b, coins_b) = life(&m1b).expect("pqNK: the read accepts it");
        assert_eq!(
            p1b, [9u8; 8],
            "the responder is handed the stranger's payload"
        );
        assert_eq!(
            m2a[..CT],
            m2b[..CT],
            "the ekem ciphertext of message 2 is the first life's"
        );
        assert_ne!(m2a[CT..], m2b[CT..], "under another key: K1 differs");
        if hardened {
            assert_eq!(
                coins_a, coins_b,
                "M1+M2: the same coin, bound to the same e"
            );
        }
        drop(tr_b);
    }
    drop(ia);

    // pqIK. skem ct | e | s + tag | payload 8 + tag
    let (m1a, ini) = PqIK::initiator(plain(77), PRO, r_pub.clone())
        .write_message_1(static_key(11), &[1u8; 8])
        .unwrap();
    let e_rec = MlKem1024PublicKey::from_bytes(&m1a[CT..2 * CT]).expect("e parses");
    let (m1b, _) = PqIK::initiator(
        SpliceKem {
            e: e_rec,
            inner: plain(999),
        },
        PRO,
        r_pub.clone(),
    )
    .write_message_1(PubKem(a_pub.clone()), &[9u8; 8])
    .unwrap();
    let life = |m: &_| {
        let t = Taps::default();
        let (p1, r) = PqIK::responder(m2_ctx(None, &t), PRO, static_key(12))
            .unwrap()
            .read_message_1_with(m, accept_any)
            .ok()?;
        let (m2, pending) = r.write_message_2(&[2u8; 8]).unwrap();
        Some((p1, m2, pending, draws(&t.coins)))
    };
    let (_p, m2a, pending_a, coins_a) = life(&m1a).unwrap();
    let (_p2, mut it) = ini.read_message_2(&m2a).unwrap();
    let mut rec = [0u8; 64];
    let n = it.send(b"first record", &mut rec).unwrap();
    let mut out = [0u8; 64];
    assert!(pending_a.confirm(&rec[..n], &mut out).is_ok());
    let (_p, _m2r, pending_r, _c) = life(&m1a).unwrap();
    assert!(
        pending_r.confirm(&rec[..n], &mut out).is_ok(),
        "pqIK: the exact recording confirms"
    );
    let (_p1b, m2b, _pending_b, coins_b) = life(&m1b).expect("pqIK: the read accepts it");
    assert_eq!(coins_a.len(), 2);
    assert_eq!(
        coins_a, coins_b,
        "both responder coins are the first life's"
    );
    assert_eq!(
        m2a[..CT],
        m2b[..CT],
        "the ekem ciphertext of message 2 is the first life's"
    );
}

/// Another first payload when BOTH ends repeat (a pair restored or cloned
/// together, or one fixed test seed on each side). The initiator dials the same
/// responder with ANOTHER first payload. The answer is not a recording: the
/// live responder, whose coins repeat as well, accepts the new message 1 and
/// answers it. The session keys cover no payload, so the whole session runs
/// on the first life's keys: nobody replays anything. pqIKpsk1, plain
/// generators and M1+M2 on both sides. Control: a responder with fresh
/// coins gives other keys.
pub(super) fn both_ends_repeat_another_payload_whole_session_on_old_keys() {
    let psk = psk();
    let r_pub = static_key(12).public_key().clone();
    fn session<PI, PR>(
        pi: PI,
        pr: PR,
        r_pub: &MlKem1024PublicKey,
        psk: &Psk,
        payload: &[u8; 12],
        t1: &[u8],
        t2: &[u8],
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>)
    where
        PI: KemProvider<MlKem1024, PrivateKey = MlKem1024PrivateKey>,
        PR: KemProvider<MlKem1024, PrivateKey = MlKem1024PrivateKey>,
    {
        let (m1, ini) = PqIKpsk1::initiator(pi, PRO, r_pub.clone())
            .write_message_1(static_key(11), psk, payload)
            .unwrap();
        let (_p1, rs2) = PqIKpsk1::responder(pr, PRO, static_key(12))
            .unwrap()
            .read_message_1(&m1, psk)
            .unwrap();
        let (m2, pending) = rs2.write_message_2().unwrap();
        let mut it = ini.read_message_2(&m2).unwrap();
        let mut w1 = [0u8; 64];
        let n1 = it.send(t1, &mut w1).unwrap();
        let mut out = [0u8; 64];
        let (_len, mut rt) = pending
            .confirm(&w1[..n1], &mut out)
            .expect("a live session: confirm passes");
        let mut w2 = [0u8; 64];
        let n2 = rt.send(t2, &mut w2).unwrap();
        (m2.to_vec(), w1[..n1].to_vec(), w2[..n2].to_vec())
    }
    let p_a = *b"timestamp-12";
    let p_b = *b"another-12by";
    let (i_a, i_b) = (b"initiator rec A", b"initiator rec B");
    let (r_a, r_b) = (b"responder rec A", b"responder rec B");
    let t = Taps::default();
    for hardened in [false, true] {
        let (a, b) = if hardened {
            (
                session(
                    m2_ctx(None, &t),
                    m2_ctx(None, &t),
                    &r_pub,
                    &psk,
                    &p_a,
                    i_a,
                    r_a,
                ),
                session(
                    m2_ctx(None, &t),
                    m2_ctx(None, &t),
                    &r_pub,
                    &psk,
                    &p_b,
                    i_b,
                    r_b,
                ),
            )
        } else {
            (
                session(plain(801), plain(802), &r_pub, &psk, &p_a, i_a, r_a),
                session(plain(801), plain(802), &r_pub, &psk, &p_b, i_b, r_b),
            )
        };
        assert_ne!(
            a.0, b.0,
            "message 2 differs: its tags cover another transcript"
        );
        assert_eq!(a.0[..1568], b.0[..1568], "the ekem ciphertext repeats");
        assert_eq!(
            xor(&a.1[..15], &b.1[..15]),
            xor(i_a, i_b),
            "initiator's transport: one key and nonce"
        );
        assert_eq!(
            xor(&a.2[..15], &b.2[..15]),
            xor(r_a, r_b),
            "responder's transport: one key and nonce"
        );
    }
    // Control: the initiator repeats, the responder's coins are fresh.
    let a = session(plain(801), plain(802), &r_pub, &psk, &p_a, i_a, r_a);
    let c = session(plain(801), plain(999), &r_pub, &psk, &p_b, i_b, r_b);
    assert_ne!(xor(&a.1[..15], &c.1[..15]), xor(i_a, i_b));
}

mod both_ends {
    use super::*;

    const PRO2: &[u8] = b"another prologue altogether";

    /// The rule itself. Both ends repeat (a pair restored or cloned
    /// together, one fixed seed on each side). Life 2 differs from life 1 in
    /// the first payload AND in the prologue, which both ends agree on. The
    /// handshake hash differs from its first byte on; the transport keys do
    /// not. pqIKpsk1 with plain generators and under M1+M2; classical XX over
    /// X25519 with plain generators.
    pub(super) fn other_prologue_and_payload_same_transport_keys() {
        let psk = psk();
        let r_pub = static_key(12).public_key().clone();
        #[allow(clippy::too_many_arguments)]
        fn session<PI, PR>(
            pi: PI,
            pr: PR,
            prologue: &[u8],
            r_pub: &MlKem1024PublicKey,
            psk: &Psk,
            payload: &[u8; 12],
            t1: &[u8],
            t2: &[u8],
        ) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>)
        where
            PI: KemProvider<MlKem1024, PrivateKey = MlKem1024PrivateKey>,
            PR: KemProvider<MlKem1024, PrivateKey = MlKem1024PrivateKey>,
        {
            let (m1, ini) = PqIKpsk1::initiator(pi, prologue, r_pub.clone())
                .write_message_1(static_key(11), psk, payload)
                .unwrap();
            let (_p1, rs2) = PqIKpsk1::responder(pr, prologue, static_key(12))
                .unwrap()
                .read_message_1(&m1, psk)
                .unwrap();
            let (m2, pending) = rs2.write_message_2().unwrap();
            let mut it = ini.read_message_2(&m2).unwrap();
            let mut w1 = [0u8; 64];
            let n1 = it.send(t1, &mut w1).unwrap();
            let mut out = [0u8; 64];
            let (_len, mut rt) = pending
                .confirm(&w1[..n1], &mut out)
                .expect("a live session: confirm passes");
            let mut w2 = [0u8; 64];
            let n2 = rt.send(t2, &mut w2).unwrap();
            (
                m1.to_vec(),
                m2.to_vec(),
                w1[..n1].to_vec(),
                w2[..n2].to_vec(),
            )
        }
        let p_a = *b"timestamp-12";
        let p_b = *b"another-12by";
        let (i_a, i_b) = (b"initiator rec A", b"initiator rec B");
        let (r_a, r_b) = (b"responder rec A", b"responder rec B");
        let t = Taps::default();
        for hardened in [false, true] {
            let (a, b) = if hardened {
                (
                    session(
                        m2_ctx(None, &t),
                        m2_ctx(None, &t),
                        PRO,
                        &r_pub,
                        &psk,
                        &p_a,
                        i_a,
                        r_a,
                    ),
                    session(
                        m2_ctx(None, &t),
                        m2_ctx(None, &t),
                        PRO2,
                        &r_pub,
                        &psk,
                        &p_b,
                        i_b,
                        r_b,
                    ),
                )
            } else {
                (
                    session(plain(811), plain(812), PRO, &r_pub, &psk, &p_a, i_a, r_a),
                    session(plain(811), plain(812), PRO2, &r_pub, &psk, &p_b, i_b, r_b),
                )
            };
            // skem ct 1568 | e 1568 | s 1568 + tag 16 | payload 12 + tag 16
            assert_eq!(
                a.0[..3136],
                b.0[..3136],
                "message 1: the same skem ciphertext and the same e"
            );
            assert_eq!(
                a.0[3136..3136 + 1568],
                b.0[3136..3136 + 1568],
                "message 1: the same body for s (one key, one nonce, one plaintext)"
            );
            assert_ne!(
                a.0[3136 + 1568..3136 + 1568 + 16],
                b.0[3136 + 1568..3136 + 1568 + 16],
                "message 1: another tag on s, the prologue is in the associated data"
            );
            assert_eq!(
                a.1[..1568],
                b.1[..1568],
                "message 2: the ekem ciphertext repeats"
            );
            assert_ne!(
                a.1, b.1,
                "message 2 differs: its tags cover another transcript"
            );
            assert_eq!(
                xor(&a.2[..15], &b.2[..15]),
                xor(i_a, i_b),
                "initiator's transport: one key and nonce"
            );
            assert_eq!(
                xor(&a.3[..15], &b.3[..15]),
                xor(r_a, r_b),
                "responder's transport: one key and nonce"
            );
        }
        // Control: the initiator repeats, the responder's coins are fresh.
        let a = session(plain(811), plain(812), PRO, &r_pub, &psk, &p_a, i_a, r_a);
        let c = session(plain(811), plain(999), PRO2, &r_pub, &psk, &p_b, i_b, r_b);
        assert_ne!(xor(&a.2[..15], &c.2[..15]), xor(i_a, i_b));

        // Classical XX over X25519, plain generators on both sides.
        use hiss::curve::x25519::SoftwareX25519PrivateKey as Sk;
        let xx =
            |prologue: &[u8], i_seed: u64, r_seed: u64, p: [&[u8; 8]; 3], t1: &[u8], t2: &[u8]| {
                let (m1, i) = XXp::initiator(plain(i_seed), prologue)
                    .write_message_1(p[0])
                    .unwrap();
                let (_p, r) = XXp::responder(plain(r_seed), prologue)
                    .read_message_1(&m1)
                    .unwrap();
                let (m2, r) = r.write_message_2(Sk::from_bytes([7; 32]), p[1]).unwrap();
                let (_p, i) = i.read_message_2(&m2).unwrap();
                let (m3, mut it) = i.write_message_3(Sk::from_bytes([8; 32]), p[2]).unwrap();
                let (_p, mut rt) = r.read_message_3(&m3).unwrap();
                let mut w1 = [0u8; 64];
                let n1 = it.send(t1, &mut w1).unwrap();
                let mut w2 = [0u8; 64];
                let n2 = rt.send(t2, &mut w2).unwrap();
                (
                    m1.to_vec(),
                    m2.to_vec(),
                    w1[..n1].to_vec(),
                    w2[..n2].to_vec(),
                )
            };
        let a = xx(PRO, 821, 822, [&[1; 8], &[2; 8], &[3; 8]], i_a, r_a);
        let b = xx(PRO2, 821, 822, [&[4; 8], &[5; 8], &[6; 8]], i_b, r_b);
        assert_eq!(a.0[..32], b.0[..32], "XX: the initiator's e repeats");
        assert_eq!(a.1[..32], b.1[..32], "XX: the responder's e repeats");
        assert_eq!(
            xor(&a.2[..15], &b.2[..15]),
            xor(i_a, i_b),
            "XX initiator's transport: one key and nonce"
        );
        assert_eq!(
            xor(&a.3[..15], &b.3[..15]),
            xor(r_a, r_b),
            "XX responder's transport: one key and nonce"
        );
        let c = xx(PRO2, 821, 999, [&[4; 8], &[5; 8], &[6; 8]], i_b, r_b);
        assert_ne!(
            xor(&a.2[..15], &c.2[..15]),
            xor(i_a, i_b),
            "XX control: a responder with other coins"
        );
    }
}

mod roles {
    use super::*;

    // ── A spy outside the wrapper: what the handshake asked the provider ──

    // ── The victim, always from the same whole state: seed 9, entropy 42,
    //    counter 0 ─────────────────────────────────────────────────────────

    /// A forger that submits a key it holds as its ephemeral, and may claim
    /// a static it holds only a coin for (as `Claimer`, with a fixed `e`).
    struct Claimer2 {
        inner: EphemeralOnly<StdRng>,
        /// `Some(seed)`: the "ephemeral" is `static_key(seed)`.
        eph: Option<u64>,
        matched: Arc<Mutex<Vec<bool>>>,
    }
    impl CryptoKeyProvider<MlKem1024> for Claimer2 {
        type Error = hiss::curve::mlkem::Error;
        type PrivateKey = BKey;
        fn public_key(&self, key: &BKey) -> Result<MlKem1024PublicKey, Self::Error> {
            match key {
                BKey::Real(k) => CryptoKeyProvider::<MlKem1024>::public_key(&self.inner, k),
                BKey::Claimed { public, .. } => Ok(public.clone()),
            }
        }
        fn generate_static_key(&mut self) -> Result<BKey, Self::Error> {
            CryptoKeyProvider::<MlKem1024>::generate_static_key(&mut self.inner).map(BKey::Real)
        }
        fn generate_ephemeral_key(&mut self) -> Result<BKey, Self::Error> {
            match self.eph {
                Some(seed) => Ok(BKey::Real(static_key(seed))),
                None => CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut self.inner)
                    .map(BKey::Real),
            }
        }
    }
    impl KemProvider<MlKem1024> for Claimer2 {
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
            key: &BKey,
            ct: &<MlKem1024 as KemCurve>::Ciphertext,
        ) -> Result<<MlKem1024 as KemCurve>::SharedSecret, Self::Error> {
            match key {
                BKey::Real(k) => KemProvider::<MlKem1024>::decapsulate(&self.inner, k, ct),
                BKey::Claimed { public, coin } => {
                    let mut replay = EphemeralOnly::new(Script([*coin].into_iter().collect()));
                    let (again, secret) =
                        KemProvider::<MlKem1024>::encapsulate(&mut replay, public)?;
                    self.matched
                        .lock()
                        .unwrap()
                        .push(again.as_ref() == ct.as_ref());
                    Ok(secret)
                }
            }
        }
    }
    fn claimer2(rng: u64, eph: Option<u64>) -> Claimer2 {
        Claimer2 {
            inner: plain(rng),
            eph,
            matched: Arc::new(Mutex::new(Vec::new())),
        }
    }

    // ── Lives of the victim `V` (static 12). Peers: B = 32, A = 31, W = 13.

    // ── The consequence, with the roles swapped between the two lives ─────

    /// The restored responder `pr` and a PSK holder that claims `claimed`,
    /// holds `coin`, and may submit `static_key(eph)` as its ephemeral.
    /// Returns (shows the claim, coin reproduced the skem ciphertext, message
    /// 2 accepted, confirm passed) and the responder's two coins.
    fn claim2<PR>(
        pr: PR,
        claimed: &MlKem1024PublicKey,
        coin: [u8; 32],
        eph: Option<u64>,
    ) -> (bool, bool, bool, bool)
    where
        PR: KemProvider<MlKem1024, PrivateKey = MlKem1024PrivateKey>,
    {
        let psk = psk();
        let r_s = static_key(12);
        let r_pub = r_s.public_key().clone();
        let c = claimer2(4242, eph);
        let matched = c.matched.clone();
        let (msg1, ini) = PqIKpsk1::initiator(c, PRO, r_pub)
            .write_message_1(
                BKey::Claimed {
                    public: claimed.clone(),
                    coin,
                },
                &psk,
                &TS,
            )
            .unwrap();
        let rsp = PqIKpsk1::responder(pr, PRO, r_s).unwrap();
        let (_c, mid) = rsp.read_message_1_intro(&msg1).unwrap();
        let shows = mid.claimed_static().unverified() == &claimed;
        let (_p1, rs2): (Claimed<[u8; 12]>, _) = mid.complete(&psk).unwrap();
        let (msg2, pending) = rs2.write_message_2().unwrap();
        let (accepted, confirmed) = match ini.read_message_2(&msg2).ok() {
            Some(mut it) => {
                let mut wire = [0u8; 64];
                let n = it.send(b"as the sibling", &mut wire).unwrap();
                let mut out = [0u8; 64];
                (true, pending.confirm(&wire[..n], &mut out).is_ok())
            }
            None => (false, false),
        };
        let ct_matched = matched.lock().unwrap().iter().any(|m| *m);
        (shows, ct_matched, accepted, confirmed)
    }

    /// The restored initiator `pi` (static 11) dials `V'` = static 13; a PSK
    /// holder with `coin` and no private key of `V'` answers as `V'`.
    fn answer_as<PI>(pi: PI, coin: [u8; 32]) -> (bool, bool, bool)
    where
        PI: KemProvider<MlKem1024, PrivateKey = MlKem1024PrivateKey>,
    {
        let psk = psk();
        let w_pub = static_key(13).public_key().clone();
        let (msg1, ini) = PqIKpsk1::initiator(pi, PRO, w_pub.clone())
            .write_message_1(static_key(11), &psk, &TS)
            .unwrap();
        let rsp = PqIKpsk1::responder(
            claimer2(4343, None),
            PRO,
            BKey::Claimed {
                public: w_pub,
                coin,
            },
        )
        .unwrap();
        let Some((_p, rs2)) = rsp.read_message_1(&msg1, &psk).ok() else {
            return (false, false, false);
        };
        let (msg2, pending) = rs2.write_message_2().unwrap();
        let Some(mut it) = ini.read_message_2(&msg2).ok() else {
            return (true, false, false);
        };
        let mut wire = [0u8; 64];
        let n = it.send(b"to W, it believes", &mut wire).unwrap();
        let mut out = [0u8; 64];
        (true, true, pending.confirm(&wire[..n], &mut out).is_ok())
    }

    /// A party that answers in one life and dials in the next, pqIKpsk1.
    /// Life 1: `V` ANSWERS `B` (static 32), which is sent `m2` and `m3`.
    /// Life 2, same state: `V` DIALS `W` (static 13). `B`, with the PSK and
    /// no private key of `W`, answers as `W` with a coin it holds. M1 alone:
    /// `V`'s `m1` is the earlier `m2`, and `B` is accepted and confirmed as
    /// `W`. M1+M2: in this run, not with either coin.
    pub(super) fn answers_then_dials() {
        let t = Taps::default();
        let life1 = answer(m1(9, 42, 0, &t), 32, 132, &t);
        let held: Vec<[u8; 32]> = life1
            .iter()
            .map(|c| c.clone().try_into().unwrap())
            .collect();
        let t = Taps::default();
        assert_eq!(
            answer_as(m1(9, 42, 0, &t), held[0]),
            (true, true, true),
            "M1 alone: the earlier m2 is the new m1; B answers as W"
        );
        assert_eq!(draws(&t.coins)[0], held[0].to_vec());
        let t = Taps::default();
        assert_eq!(
            answer_as(m1(9, 43, 0, &t), held[0]),
            (false, false, false),
            "control: state not repeated"
        );
        let t = Taps::default();
        let life1 = answer(m2(9, 42, 0, &t), 32, 132, &t);
        for c in &life1 {
            let t = Taps::default();
            let coin: [u8; 32] = c.clone().try_into().unwrap();
            assert_eq!(
                answer_as(m2(9, 42, 0, &t), coin),
                (false, false, false),
                "M1+M2: in this run B does not read message 1"
            );
            assert!(!draws(&t.coins).contains(c));
        }
    }

    /// A party that dials in one life and answers in the next, pqIKpsk1.
    /// Life 1: `V` DIALS `B`, which is sent `m1`. Life 2: `V` ANSWERS. `B`
    /// claims `A` (static 31) and submits ITS OWN STATIC as its ephemeral,
    /// so that `V`'s first coin is to the key of life 1. M1+M2: the `ekem`
    /// coin IS the earlier `m1` (same key), the `skem` coin to `A` is not,
    /// and in this run nothing is confirmed.
    pub(super) fn dials_then_answers() {
        let a_pub = static_key(31).public_key().clone();
        let t = Taps::default();
        let life1 = dial(m2(9, 42, 0, &t), 32, &t); // V dials B: m1 (to s_B), d, z
        let m1c: [u8; 32] = life1[0].clone().try_into().unwrap();
        let t = Taps::default();
        let got = claim2(m2(9, 42, 0, &t), &a_pub, m1c, Some(32));
        let life2 = draws(&t.coins);
        assert_eq!(
            life2[0],
            m1c.to_vec(),
            "M1+M2: the ekem coin to e := s_B is the m1 of life 1, to the same key"
        );
        assert!(
            !life1.contains(&life2[1]),
            "the skem coin to A's static is no block of life 1"
        );
        assert_eq!(
            got,
            (true, false, false, false),
            "M1+M2: in this run, nothing confirmed"
        );
    }

    /// Under M1+M2, whole state repeated, the same party `B`
    /// (PSK holder, sent a coin in a session of its own) claims `A`'s static
    /// by presenting `A`'s RECORDED first message and first record. `V`
    /// shows `A` as the claimed static and `confirm` passes.
    pub(super) fn the_same_party_with_a_recording_is_confirmed_under_the_wrapper() {
        let psk = psk();
        let v_pub = static_key(12).public_key().clone();
        let a_pub = static_key(31).public_key().clone();
        // A's honest session with V at state S, recorded by B.
        let (msg1_a, ini_a) = PqIKpsk1::initiator(plain(131), PRO, v_pub)
            .write_message_1(static_key(31), &psk, &TS)
            .unwrap();
        let t = Taps::default();
        let (_, rs2) = PqIKpsk1::responder(m2(9, 42, 0, &t), PRO, static_key(12))
            .unwrap()
            .read_message_1(&msg1_a, &psk)
            .ok()
            .unwrap();
        let (msg2_a, _pending) = rs2.write_message_2().unwrap();
        let mut it = ini_a.read_message_2(&msg2_a).ok().unwrap();
        let mut rec = [0u8; 64];
        let n = it.send(b"from A, once", &mut rec).unwrap();
        // B's own session with V at state S: B is sent two coins.
        let t = Taps::default();
        let held = answer(m2(9, 42, 0, &t), 32, 132, &t);
        assert_eq!(held.len(), 2);
        // State S again. B presents the recording.
        let t = Taps::default();
        let rsp = PqIKpsk1::responder(m2(9, 42, 0, &t), PRO, static_key(12)).unwrap();
        let (_c, mid) = rsp.read_message_1_intro(&msg1_a).unwrap();
        assert!(
            mid.claimed_static().unverified() == &&a_pub,
            "V is shown A's static"
        );
        let (_p1, rs2): (Claimed<[u8; 12]>, _) = mid.complete(&psk).ok().unwrap();
        let (msg2_b, pending) = rs2.write_message_2().unwrap();
        assert_eq!(msg2_a.to_vec(), msg2_b.to_vec());
        let mut out = [0u8; 64];
        assert!(
            pending.confirm(&rec[..n], &mut out).is_ok(),
            "M1+M2: confirm passes for A, with no A there"
        );
    }

    // ── The second sentence needs the seed to be secret ───────────────────

    /// One block, recomputed outside the generator's code.
    fn block_fn(
        seed: &[u8; 32],
        x: &[u8; 32],
        purpose: u8,
        n: u64,
        offset: u32,
        context: &[u8; 64],
        bind: &[u8; 64],
    ) -> [u8; 32] {
        let mut extract = hmac::Context::<CxSha512>::new(&seed[..]);
        extract.update(x);
        let prk = extract.finalize().0;
        let mut expand = hmac::Context::<CxSha512>::new(&prk);
        expand.update(LABEL);
        expand.update(&[purpose]);
        expand.update(&n.to_be_bytes());
        expand.update(&offset.to_be_bytes());
        expand.update(context);
        expand.update(bind);
        expand.update(&[0x01]);
        let okm = expand.finalize().0;
        okm[..32].try_into().unwrap()
    }

    /// "A party that was sent a coin in an earlier session of its own
    /// does not thereby hold a coin encapsulated to another key" needs the
    /// seed to be secret. Here the seed is known to `B` (a seed that was synchronised, backed
    /// up, or a test seed) and the system randomness is weak: one of 4,096
    /// start-up states, unknown to `B`, repeating. The coin `B` was sent is
    /// the check value that singles the state out; from it `B` computes the
    /// coin `V` will encapsulate to `A`'s static, and is confirmed as `A`
    /// UNDER THE WRAPPER. With a wrong seed nothing matches.
    pub(super) fn with_a_known_seed_the_coin_is_a_check_value_for_weak_entropy() {
        let psk = psk();
        let name = <MlKem1024 as Curve>::NAME;
        let v_pub = static_key(12).public_key().clone();
        let a_pub = static_key(31).public_key().clone();
        let b_pub = static_key(32).public_key().clone();
        const SECRET_STATE: u64 = 2917; // V's start-up state, one of 4096
        // Life 1: B's own session. It is sent m3.
        let t = Taps::default();
        let held = answer(m2(9, SECRET_STATE, 0, &t), 32, 132, &t);
        let m3: [u8; 32] = held[1].clone().try_into().unwrap();
        // What B knows of life 1: its own keys, on the wire.
        let (m1_b, _) = PqIKpsk1::initiator(plain(132), PRO, v_pub.clone())
            .write_message_1(static_key(32), &psk, &TS)
            .unwrap();
        let e_b = &m1_b[1568..3136];
        let chain_b = binding(
            &binding(&[0; 64], ENCAPSULATE, name, e_b),
            ENCAPSULATE,
            name,
            b_pub.as_ref(),
        );
        let search = |seed: &[u8; 32]| -> Option<[u8; 32]> {
            (0u64..4096).find_map(|k| {
                let mut rng = StdRng::seed_from_u64(k);
                let (mut x0, mut x1) = ([0u8; 32], [0u8; 32]);
                rng.fill_bytes(&mut x0);
                rng.fill_bytes(&mut x1);
                (block_fn(seed, &x1, ENCAPSULATE, 1, 0, &[0; 64], &chain_b) == m3).then_some(x1)
            })
        };
        assert!(
            search(&[8; 32]).is_none(),
            "seed not known: the coin singles nothing out"
        );
        let x1 = search(&[9; 32]).expect("seed known: the coin B was sent identifies the entropy");
        // The ephemeral B will use in life 2 (the claimer's generator, 4242).
        let (m1_next, _) = PqIKpsk1::initiator(plain(4242), PRO, v_pub.clone())
            .write_message_1(static_key(32), &psk, &TS)
            .unwrap();
        let e_next = &m1_next[1568..3136];
        let chain_a = binding(
            &binding(&[0; 64], ENCAPSULATE, name, e_next),
            ENCAPSULATE,
            name,
            a_pub.as_ref(),
        );
        let predicted = block_fn(&[9; 32], &x1, ENCAPSULATE, 1, 0, &[0; 64], &chain_a);
        assert_ne!(predicted, m3, "it is another coin than the one B was sent");
        // Life 2: V's state repeats; B claims A's static.
        let t = Taps::default();
        let got = claim_with_a_coin(m2(9, SECRET_STATE, 0, &t), &a_pub, predicted);
        assert_eq!(
            draws(&t.coins)[1],
            predicted.to_vec(),
            "B computed the coin V encapsulates to A's static"
        );
        assert_eq!(
            got,
            (true, true, true, true),
            "M1+M2, seed known, weak entropy: B passes as A, confirm included"
        );
        // Control: with the seed secret B has only the coin it was sent.
        let t = Taps::default();
        assert_eq!(
            claim_with_a_coin(m2(9, SECRET_STATE, 0, &t), &a_pub, m3),
            (true, false, false, false)
        );
    }
}

mod classical {
    use super::*;

    /// Classical KN over X25519, a responder over `Hedged` alone whose
    /// state repeats, sent the recorded `e` with its unused high bit flipped
    /// and another payload, now with a context. The same context in
    /// both lives changes nothing: the responder takes the payload, its own
    /// `e` is the first life's, and the initiator's recorded first record is
    /// accepted. A context that differs gives another `e` and other keys.
    pub(super) fn reencoded_ephemeral_over_hedged_alone_with_context_controls() {
        use hiss::curve::x25519::SoftwareX25519PrivateKey as Sk;
        let i_s = || Sk::from_bytes([8; 32]);
        let i_pub = i_s().public_key();
        let life = |context: Option<&[u8]>, m: &_| {
            let mut h = hedged(&[9; 32], StdRng::seed_from_u64(42));
            if let Some(c) = context {
                h = h.with_context(c);
            }
            let (p1, r) = KNp::responder(EphemeralOnly::new(h), PRO, i_pub)
                .read_message_1(m)
                .unwrap();
            let (m2, t) = r.write_message_2(&[2u8; 8]).unwrap();
            (p1, m2.to_vec(), t)
        };
        /// The first life's context, the second's, and whether they repeat.
        type Case<'a> = (Option<&'a [u8]>, Option<&'a [u8]>, bool);
        let cases: [Case<'_>; 3] = [
            (None, None, true),
            (Some(b"boot 1"), Some(b"boot 1"), true),
            (Some(b"boot 1"), Some(b"boot 2"), false),
        ];
        for (first, second, repeats) in cases {
            let (m1, hs) = KNp::initiator(plain(77), PRO, i_s())
                .unwrap()
                .write_message_1(&[1u8; 8])
                .unwrap();
            let (_p, m2a, _t) = life(first, &m1);
            let m2a_arr: [u8; KNp::MSG2_SIZE] = m2a.clone().try_into().unwrap();
            let (_p2, mut it) = hs.read_message_2(&m2a_arr).unwrap();
            let mut rec = [0u8; 64];
            let n = it.send(b"first record", &mut rec).unwrap();
            let mut out = [0u8; 64];
            let mut m1s = m1;
            m1s[31] ^= 0x80;
            m1s[32..].copy_from_slice(&[9u8; 8]);
            assert_ne!(m1[..32], m1s[..32]);
            let (p1b, m2b, mut tb) = life(second, &m1s);
            assert_eq!(p1b, [9u8; 8], "the responder is handed the other payload");
            assert_eq!(m2a[..32] == m2b[..32], repeats, "the responder's own e");
            assert_eq!(
                tb.receive(&rec[..n], &mut out).is_ok(),
                repeats,
                "the recorded first record"
            );
        }
    }

    /// Classical K over X25519, a one-way sender over `Hedged` alone
    /// whose state repeats, now with a context. The same context in
    /// both lives changes nothing; a context that differs gives another
    /// ephemeral and another stream.
    pub(super) fn one_way_k_sender_over_hedged_alone_with_context_controls() {
        use hiss::curve::x25519::SoftwareX25519PrivateKey as Sk;
        let r_pub = Sk::from_bytes([7; 32]).public_key();
        let i_s = || Sk::from_bytes([8; 32]);
        let p_a = [1u8; 8];
        let p_b = [9u8; 8];
        let t_a = b"first record";
        let t_b = b"other thing!";
        let send = |context: Option<&[u8]>, payload: &[u8; 8], t1: &[u8]| {
            let mut h = hedged(&[9; 32], StdRng::seed_from_u64(42));
            if let Some(c) = context {
                h = h.with_context(c);
            }
            let (m1, mut tx) = Kg::initiator(EphemeralOnly::new(h), PRO, i_s(), r_pub)
                .unwrap()
                .write_message_1(payload)
                .unwrap();
            let mut w = [0u8; 64];
            let n = tx.encrypt(t1, &mut w).unwrap();
            (m1.to_vec(), w[..n].to_vec())
        };
        let a = send(Some(b"boot 1"), &p_a, t_a);
        let b = send(Some(b"boot 1"), &p_b, t_b);
        assert_eq!(
            a.0[..32],
            b.0[..32],
            "the same context: the ephemeral repeats"
        );
        assert_eq!(
            xor(&a.0[32..40], &b.0[32..40]),
            xor(&p_a, &p_b),
            "first payload under one key and nonce"
        );
        assert_eq!(
            xor(&a.1[..12], &b.1[..12]),
            xor(t_a, t_b),
            "transport record under one key and nonce"
        );
        let c = send(Some(b"boot 2"), &p_b, t_b);
        assert_ne!(
            a.0[..32],
            c.0[..32],
            "a context that differs: another ephemeral"
        );
        assert_ne!(xor(&a.1[..12], &c.1[..12]), xor(t_a, t_b));
    }
}

mod sequences {
    use super::*;

    fn pk(seed: u64) -> MlKem1024PublicKey {
        static_key(seed).public_key().clone()
    }

    // ── A recorder outside the wrapper (as h3::Spy, which is private) ─────

    /// One 32-byte block the victim drew, with what it was used for.
    #[derive(Clone, Debug)]
    struct Block {
        life: String,
        name: &'static str,
        /// 1 an encapsulation coin, 2 `d`, 3 `z` (ephemeral), 4/5 `d`/`z` of
        /// a static key generated through the wrapper, 9 a draw made outside
        /// a wrapped call, 8 a block drawn in a call that then failed.
        kind: u8,
        key: Vec<u8>,
        before: Vec<Vec<u8>>,
        bytes: Vec<u8>,
    }

    /// The statement, mechanically. Two blocks with the same bytes must be
    /// two coins to the same key bytes, of the same parameter set, after the
    /// same recipient keys. Two equal `d` (or `z`) after the same recipient
    /// keys are a repeated ephemeral (or static) key, which the statement
    /// does not deny; two equal draws made outside a wrapped call are not
    /// coins. Anything else that is equal is a violation.
    fn check(blocks: &[Block]) -> (usize, usize, usize, Vec<String>) {
        let (mut coins, mut keys, mut unbound, mut bad) = (0, 0, 0, Vec::new());
        for i in 0..blocks.len() {
            for j in i + 1..blocks.len() {
                let (a, b) = (&blocks[i], &blocks[j]);
                if a.bytes != b.bytes {
                    continue;
                }
                let same_place = a.before == b.before && a.name == b.name;
                // Kind 8 is the block of an encapsulation whose inner call
                // failed after it drew: it IS the coin of an encapsulation
                // to that key at that place, and its result was discarded.
                let coin = |k: u8| k == 1 || k == 8;
                if a.kind == 1 && b.kind == 1 && a.key == b.key && same_place {
                    coins += 1;
                } else if coin(a.kind) && coin(b.kind) && a.key == b.key && same_place {
                    // one of the two calls failed: the same key, the same place
                    unbound += 1;
                } else if a.kind == b.kind && (2..=5).contains(&a.kind) && same_place {
                    keys += 1;
                } else if a.kind == 9 && b.kind == 9 {
                    unbound += 1;
                } else {
                    bad.push(format!(
                        "{}[kind {} {} after {}] == {}[kind {} {} after {}]",
                        a.life,
                        a.kind,
                        a.name,
                        a.before.len(),
                        b.life,
                        b.kind,
                        b.name,
                        b.before.len()
                    ));
                }
            }
        }
        (coins, keys, unbound, bad)
    }

    // ── J-2: sequences of provider calls, at the provider level ────────────

    /// An inner provider that can be told to fail AFTER it drew.
    struct Flaky<G> {
        inner: EphemeralOnly<G>,
        fail_next: bool,
    }
    #[derive(Debug)]
    struct Fault;
    impl fmt::Display for Fault {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("fault")
        }
    }
    impl std::error::Error for Fault {}
    macro_rules! flaky {
        ($curve:ty, $private:ty) => {
            impl<G: rand::CryptoRng> CryptoKeyProvider<$curve> for Flaky<G> {
                type Error = Fault;
                type PrivateKey = $private;
                fn public_key(
                    &self,
                    key: &$private,
                ) -> Result<<$curve as Curve>::PublicKey, Fault> {
                    CryptoKeyProvider::<$curve>::public_key(&self.inner, key).map_err(|_| Fault)
                }
                fn generate_static_key(&mut self) -> Result<$private, Fault> {
                    CryptoKeyProvider::<$curve>::generate_static_key(&mut self.inner)
                        .map_err(|_| Fault)
                }
                fn generate_ephemeral_key(&mut self) -> Result<$private, Fault> {
                    CryptoKeyProvider::<$curve>::generate_ephemeral_key(&mut self.inner)
                        .map_err(|_| Fault)
                }
            }
            impl<G: rand::CryptoRng> KemProvider<$curve> for Flaky<G> {
                fn encapsulate(
                    &mut self,
                    peer: &<$curve as Curve>::PublicKey,
                ) -> Result<
                    (
                        <$curve as KemCurve>::Ciphertext,
                        <$curve as KemCurve>::SharedSecret,
                    ),
                    Fault,
                > {
                    let r = KemProvider::<$curve>::encapsulate(&mut self.inner, peer)
                        .map_err(|_| Fault)?;
                    if std::mem::take(&mut self.fail_next) {
                        return Err(Fault);
                    }
                    Ok(r)
                }
                fn decapsulate(
                    &self,
                    key: &$private,
                    ct: &<$curve as KemCurve>::Ciphertext,
                ) -> Result<<$curve as KemCurve>::SharedSecret, Fault> {
                    KemProvider::<$curve>::decapsulate(&self.inner, key, ct).map_err(|_| Fault)
                }
            }
        };
    }
    flaky!(MlKem1024, MlKem1024PrivateKey);
    flaky!(MlKem768, MlKem768PrivateKey);

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Call {
        /// Encapsulate to ML-KEM-1024 key number k.
        Enc(u64),
        /// Encapsulate to ML-KEM-768 key number k.
        Enc768(u64),
        /// The same, and the inner provider fails after drawing.
        EncFails(u64),
        Eph,
        Eph768,
        /// A static key generated through the wrapper (purpose 3).
        Static,
        /// A static key generated through `get_mut`: outside any wrapped call.
        Outside,
    }

    /// One life of one provider from the repeated state; returns its blocks.
    fn run(
        life: usize,
        calls: &[Call],
        wrapped: bool,
        big: &[MlKem1024PublicKey],
        small: &[<MlKem768 as Curve>::PublicKey],
    ) -> Vec<Block> {
        let t = Taps::default();
        let hedged = hedged(
            &[9; 32],
            Tap {
                inner: StdRng::seed_from_u64(42),
                log: t.entropy.clone(),
            },
        )
        .counting_from(0);
        let coins = t.coins.clone();
        let build = move |h| Flaky {
            inner: EphemeralOnly::new(Tap {
                inner: h,
                log: coins,
            }),
            fail_next: false,
        };
        // `wrapped == false` is the control: the same stack with no wrapper.
        let (mut w, mut bare) = if wrapped {
            (Some(HedgedKem::new(hedged, build)), None)
        } else {
            (None, Some(build(hedged)))
        };
        let mut out = Vec::new();
        let mut before: Vec<Vec<u8>> = Vec::new();
        let mut at = 0;
        let life = format!("life {life} {calls:?}");
        let mut push = |kind: u8,
                        name: &'static str,
                        key: &[u8],
                        before: &Vec<Vec<u8>>,
                        n: usize,
                        at: &mut usize,
                        t: &Taps| {
            let d = draws(&t.coins);
            for k in 0..n {
                out.push(Block {
                    life: life.clone(),
                    name,
                    kind: kind + k as u8,
                    key: key.to_vec(),
                    before: before.clone(),
                    bytes: d[*at].clone(),
                });
                *at += 1;
            }
        };
        for call in calls {
            match *call {
                Call::Enc(k) | Call::EncFails(k) => {
                    let fails = matches!(call, Call::EncFails(_));
                    let key = &big[k as usize];
                    let ok = match (&mut w, &mut bare) {
                        (Some(w), _) => {
                            w.get_mut().fail_next = fails;
                            KemProvider::<MlKem1024>::encapsulate(w, key).is_ok()
                        }
                        (_, Some(b)) => {
                            b.fail_next = fails;
                            KemProvider::<MlKem1024>::encapsulate(b, key).is_ok()
                        }
                        _ => unreachable!(),
                    };
                    assert_eq!(ok, !fails);
                    push(
                        if fails { 8 } else { 1 },
                        "MLKEM1024",
                        key.as_ref(),
                        &before,
                        1,
                        &mut at,
                        &t,
                    );
                    if !fails {
                        before.push(key.as_ref().to_vec());
                    }
                }
                Call::Enc768(k) => {
                    let key = &small[k as usize];
                    match (&mut w, &mut bare) {
                        (Some(w), _) => drop(KemProvider::<MlKem768>::encapsulate(w, key).unwrap()),
                        (_, Some(b)) => drop(KemProvider::<MlKem768>::encapsulate(b, key).unwrap()),
                        _ => unreachable!(),
                    }
                    push(1, "MLKEM768", key.as_ref(), &before, 1, &mut at, &t);
                    before.push(key.as_ref().to_vec());
                }
                Call::Eph => {
                    match (&mut w, &mut bare) {
                        (Some(w), _) => {
                            drop(CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(w).unwrap())
                        }
                        (_, Some(b)) => {
                            drop(CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(b).unwrap())
                        }
                        _ => unreachable!(),
                    }
                    push(2, "MLKEM1024", &[], &before, 2, &mut at, &t);
                }
                Call::Eph768 => {
                    match (&mut w, &mut bare) {
                        (Some(w), _) => {
                            drop(CryptoKeyProvider::<MlKem768>::generate_ephemeral_key(w).unwrap())
                        }
                        (_, Some(b)) => {
                            drop(CryptoKeyProvider::<MlKem768>::generate_ephemeral_key(b).unwrap())
                        }
                        _ => unreachable!(),
                    }
                    push(2, "MLKEM768", &[], &before, 2, &mut at, &t);
                }
                Call::Static => {
                    match (&mut w, &mut bare) {
                        (Some(w), _) => {
                            drop(CryptoKeyProvider::<MlKem1024>::generate_static_key(w).unwrap())
                        }
                        (_, Some(b)) => {
                            drop(CryptoKeyProvider::<MlKem1024>::generate_static_key(b).unwrap())
                        }
                        _ => unreachable!(),
                    }
                    push(4, "MLKEM1024", &[], &before, 2, &mut at, &t);
                }
                Call::Outside => {
                    match (&mut w, &mut bare) {
                        (Some(w), _) => drop(
                            CryptoKeyProvider::<MlKem1024>::generate_static_key(w.get_mut())
                                .unwrap(),
                        ),
                        (_, Some(b)) => {
                            drop(CryptoKeyProvider::<MlKem1024>::generate_static_key(b).unwrap())
                        }
                        _ => unreachable!(),
                    }
                    // kind 9 for both blocks: `push` adds k to the kind.
                    push(9, "-", &[], &Vec::new(), 1, &mut at, &t);
                    push(9, "-", &[], &Vec::new(), 1, &mut at, &t);
                }
            }
        }
        assert_eq!(at, draws(&t.coins).len(), "every draw is accounted for");
        assert!(all_fill_32(&t.coins));
        out
    }

    /// The first sentence at the provider level, over call sequences no
    /// handshake of hiss makes: 600 pseudo-random lives of up to six calls
    /// from ONE repeated state, over three ML-KEM-1024 keys and two
    /// ML-KEM-768 keys on the SAME provider, with static key generations
    /// through the wrapper, draws made through `get_mut` between calls, and
    /// encapsulations that fail after the inner provider drew (the chain
    /// then does not advance and the counter does).
    pub(super) fn provider_call_sequences_from_one_state() {
        let big: Vec<MlKem1024PublicKey> = [31u64, 32, 13].iter().map(|s| pk(*s)).collect();
        let small: Vec<_> = [31u64, 32]
            .iter()
            .map(|s| {
                MlKem768PrivateKey::generate(StdRng::seed_from_u64(*s))
                    .unwrap()
                    .public_key()
                    .clone()
            })
            .collect();
        let mut pick = StdRng::seed_from_u64(20261206);
        // A few by hand first: the orders the wording is about.
        let mut plans: Vec<Vec<Call>> = vec![
            vec![Call::Enc(0), Call::Enc(1)],
            vec![Call::Enc(1), Call::Enc(0)],
            vec![Call::Enc(0), Call::Enc(0)],
            vec![Call::EncFails(0), Call::Enc(1)],
        ];
        plans.push(vec![Call::EncFails(1), Call::Enc(1)]);
        plans.push(vec![Call::Outside, Call::Enc(1)]);
        plans.push(vec![Call::Static, Call::Enc(1)]);
        plans.push(vec![Call::Eph, Call::Enc(1)]);
        plans.push(vec![Call::Eph768, Call::Enc(1)]);
        plans.push(vec![Call::Enc768(1), Call::Enc(1)]);
        while plans.len() < 600 {
            let n = 1 + (pick.next_u32() % 6) as usize;
            let plan = (0..n)
                .map(|_| match pick.next_u32() % 12 {
                    0..=3 => Call::Enc((pick.next_u32() % 3) as u64),
                    4 | 5 => Call::Enc768((pick.next_u32() % 2) as u64),
                    6 => Call::EncFails((pick.next_u32() % 3) as u64),
                    7 => Call::Eph,
                    8 => Call::Eph768,
                    9 => Call::Static,
                    _ => Call::Outside,
                })
                .collect();
            plans.push(plan);
        }
        let mut blocks = Vec::new();
        for (i, plan) in plans.iter().enumerate() {
            blocks.extend(run(i, plan, true, &big, &small));
        }
        let (coins, keys, unbound, bad) = check(&blocks);
        assert!(
            bad.is_empty(),
            "M1+M2: {} violations, first: {:#?}",
            bad.len(),
            &bad[..bad.len().min(5)]
        );
        assert!(coins > 0 && keys > 0 && unbound > 0, "not vacuous");
        // The same key after the same recipient keys is NOT always the same
        // coin: a key generation, a failed call or an outside draw in between
        // moves it (the chain, the counter).
        let first = |plan: &[Call]| {
            run(0, plan, true, &big, &small)
                .into_iter()
                .rev()
                .find(|b| b.kind == 1)
                .unwrap()
                .bytes
        };
        let base = first(&[Call::Enc(1)]);
        assert_ne!(base, first(&[Call::Eph, Call::Enc(1)]));
        assert_ne!(base, first(&[Call::Static, Call::Enc(1)]));
        assert_ne!(base, first(&[Call::Outside, Call::Enc(1)]));
        assert_ne!(base, first(&[Call::EncFails(0), Call::Enc(1)]));
        assert_eq!(base, first(&[Call::Enc(1)]));

        // Control: the same lives with no wrapper violate the statement.
        let mut blocks = Vec::new();
        for (i, plan) in plans.iter().take(60).enumerate() {
            blocks.extend(run(i, plan, false, &big, &small));
        }
        let (_c, _k, _u, bad) = check(&blocks);
        assert!(!bad.is_empty());
    }
}

mod sweep {
    use super::*;

    // ── A recorder outside the wrapper (j4::Spy and h3::Spy are private) ──

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Op {
        Eph,
        Enc(Vec<u8>),
    }
    type Ops = Arc<Mutex<Vec<(&'static str, Op)>>>;

    struct Spy<P> {
        inner: P,
        ops: Ops,
    }
    impl<C, P> CryptoKeyProvider<C> for Spy<P>
    where
        C: KemCurve,
        C::PublicKey: AsRef<[u8]>,
        P: KemProvider<C>,
    {
        type Error = P::Error;
        type PrivateKey = P::PrivateKey;
        fn public_key(&self, key: &Self::PrivateKey) -> Result<C::PublicKey, Self::Error> {
            self.inner.public_key(key)
        }
        fn generate_static_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
            self.inner.generate_static_key()
        }
        fn generate_ephemeral_key(&mut self) -> Result<Self::PrivateKey, Self::Error> {
            let k = self.inner.generate_ephemeral_key()?;
            self.ops.lock().unwrap().push((<C as Curve>::NAME, Op::Eph));
            Ok(k)
        }
    }
    impl<C, P> KemProvider<C> for Spy<P>
    where
        C: KemCurve,
        C::PublicKey: AsRef<[u8]>,
        P: KemProvider<C>,
    {
        fn encapsulate(
            &mut self,
            peer: &C::PublicKey,
        ) -> Result<(C::Ciphertext, C::SharedSecret), Self::Error> {
            let r = self.inner.encapsulate(peer)?;
            self.ops
                .lock()
                .unwrap()
                .push((<C as Curve>::NAME, Op::Enc(peer.as_ref().to_vec())));
            Ok(r)
        }
        fn decapsulate(
            &self,
            key: &Self::PrivateKey,
            ct: &C::Ciphertext,
        ) -> Result<C::SharedSecret, Self::Error> {
            self.inner.decapsulate(key, ct)
        }
    }

    /// One 32-byte block the device drew, with what it was used for.
    #[derive(Clone, Debug)]
    struct Block {
        life: String,
        /// The parameter set of the provider call that drew it.
        name: &'static str,
        /// "dial" or "answer": the role of the device in that life.
        role: &'static str,
        /// 1 an encapsulation coin, 2 `d`, 3 `z`.
        kind: u8,
        key: Vec<u8>,
        before: Vec<Vec<u8>>,
        bytes: Vec<u8>,
    }

    fn trace(life: &str, role: &'static str, ops: &Ops, t: &Taps) -> Vec<Block> {
        let coins = draws(&t.coins);
        assert!(
            all_fill_32(&t.coins),
            "{life}: every draw is one 32-byte fill"
        );
        let mut at = 0;
        let mut before: Vec<Vec<u8>> = Vec::new();
        let mut out = Vec::new();
        for (name, op) in ops.lock().unwrap().iter() {
            match op {
                Op::Eph => {
                    for kind in [2u8, 3] {
                        out.push(Block {
                            life: life.into(),
                            name,
                            role,
                            kind,
                            key: Vec::new(),
                            before: before.clone(),
                            bytes: coins[at].clone(),
                        });
                        at += 1;
                    }
                }
                Op::Enc(key) => {
                    out.push(Block {
                        life: life.into(),
                        name,
                        role,
                        kind: 1,
                        key: key.clone(),
                        before: before.clone(),
                        bytes: coins[at].clone(),
                    });
                    at += 1;
                    before.push(key.clone());
                }
            }
        }
        assert_eq!(
            at,
            coins.len(),
            "{life}: every draw is accounted for by a provider call"
        );
        out
    }

    struct Tally {
        /// Equal pairs of coins: the same key bytes, the same parameter set,
        /// the same recipient keys before.
        coins: usize,
        /// Of those, pairs whose two lives have different roles.
        coins_across_roles: usize,
        /// Equal pairs of `d` or of `z`, after the same recipient keys.
        seeds: usize,
        /// Equal pairs in which the two blocks belong to different parameter sets.
        across_sets: usize,
        bad: Vec<String>,
    }

    /// The first sentence, mechanically, as j4::check does it: two blocks
    /// with the same bytes must be two coins to the same key bytes, of the
    /// same parameter set, after the same recipient keys; two equal `d` (or
    /// `z`) of the same parameter set after the same recipient keys are a
    /// repeated ephemeral key, which the sentence does not deny. Anything
    /// else that is equal is a violation.
    fn check(blocks: &[Block]) -> Tally {
        let mut t = Tally {
            coins: 0,
            coins_across_roles: 0,
            seeds: 0,
            across_sets: 0,
            bad: Vec::new(),
        };
        for i in 0..blocks.len() {
            for j in i + 1..blocks.len() {
                let (a, b) = (&blocks[i], &blocks[j]);
                if a.bytes != b.bytes {
                    continue;
                }
                if a.name != b.name {
                    t.across_sets += 1;
                }
                let same_place = a.before == b.before && a.name == b.name;
                if a.kind == 1 && b.kind == 1 && a.key == b.key && same_place {
                    t.coins += 1;
                    if a.role != b.role {
                        t.coins_across_roles += 1;
                    }
                } else if a.kind == b.kind && (a.kind == 2 || a.kind == 3) && same_place {
                    t.seeds += 1;
                } else {
                    t.bad.push(format!(
                        "{} [{} kind {} after {}] == {} [{} kind {} after {}]",
                        a.life,
                        a.name,
                        a.kind,
                        a.before.len(),
                        b.life,
                        b.name,
                        b.kind,
                        b.before.len()
                    ));
                }
            }
        }
        t
    }

    type Wrapped = Spy<HedgedKem<EphemeralOnly<Tap<Hedged<Tap<StdRng>>>>>>;
    type Bare = Spy<EphemeralOnly<Tap<Hedged<Tap<StdRng>>>>>;
    /// The one repeated state: seed 9, entropy 42, counter 0.
    fn v2(t: &Taps, ops: &Ops) -> Wrapped {
        Spy {
            inner: m2(9, 42, 0, t),
            ops: ops.clone(),
        }
    }
    fn v1(t: &Taps, ops: &Ops) -> Bare {
        Spy {
            inner: m1(9, 42, 0, t),
            ops: ops.clone(),
        }
    }

    const P: [u8; 8] = [7u8; 8];

    /// The fourteen shipped patterns over one parameter set, with the device
    /// `V` (static 12) dialing or answering in each, and a peer that may
    /// submit a key it holds as its ephemeral. The bodies follow j4's `dial`
    /// and `answer`, which are written for ML-KEM-1024 only.
    macro_rules! family {
        ($m:ident, $C:ident, $SK:ident) => {
            mod $m {
                use super::*;

                hiss::noise! { pub PN as "pqN"<$C, AesGcm, Sha512> { <- s ... -> skem [8] } }
                hiss::noise! { pub PqNN as "pqNN"<$C, AesGcm, Sha512> { -> e [8] <- ekem [8] } }
                hiss::noise! { pub PqNK as "pqNK"<$C, AesGcm, Sha512> { <- s ... -> skem, e [8] <- ekem [8] } }
                hiss::noise! { pub PqNX as "pqNX"<$C, AesGcm, Sha512> { -> e [8] <- ekem, s [8] -> skem [8] } }
                hiss::noise! { pub PqKN as "pqKN"<$C, AesGcm, Sha512> { -> s ... -> e [8] <- ekem, skem [8] } }
                hiss::noise! { pub PqKK as "pqKK"<$C, AesGcm, Sha512> { -> s <- s ... -> skem, e [8] <- ekem, skem [8] } }
                hiss::noise! { pub PqKX as "pqKX"<$C, AesGcm, Sha512> { -> s ... -> e [8] <- ekem, skem, s [8] -> skem [8] } }
                hiss::noise! { pub PqXN as "pqXN"<$C, AesGcm, Sha512> { -> e [8] <- ekem [8] -> s [8] <- skem [8] } }
                hiss::noise! { pub PqXK as "pqXK"<$C, AesGcm, Sha512> { <- s ... -> skem, e [8] <- ekem [8] -> s [8] <- skem [8] } }
                hiss::noise! { pub PqXX as "pqXX"<$C, AesGcm, Sha512> { -> e [8] <- ekem, s [8] -> skem, s [8] <- skem [8] } }
                hiss::noise! { pub PqIN as "pqIN"<$C, AesGcm, Sha512> { -> e, s [8] <- ekem, skem [8] } }
                hiss::noise! { pub PqIK as "pqIK"<$C, AesGcm, Sha512> { <- s ... -> skem, e, s [8] <- ekem, skem [8] } }
                hiss::noise! { pub PqIX as "pqIX"<$C, AesGcm, Sha512> { -> e, s [8] <- ekem, skem, s [8] -> skem [8] } }
                hiss::noise! { pub PIKpsk1 as "pqIKpsk1"<$C, AesGcm, Sha512> { <- s ... -> skem, e, s, psk [12] <- ekem, skem } }

                type Pk = <$C as Curve>::PublicKey;

                pub fn sk(seed: u64) -> $SK {
                    $SK::generate(StdRng::seed_from_u64(seed)).unwrap()
                }
                pub fn pk(seed: u64) -> Pk {
                    sk(seed).public_key().clone()
                }

                /// The other party. It may submit a key it holds as its ephemeral.
                pub struct Peer {
                    inner: EphemeralOnly<StdRng>,
                    eph: Option<u64>,
                }
                impl CryptoKeyProvider<$C> for Peer {
                    type Error = hiss::curve::mlkem::Error;
                    type PrivateKey = $SK;
                    fn public_key(&self, key: &$SK) -> Result<Pk, Self::Error> {
                        CryptoKeyProvider::<$C>::public_key(&self.inner, key)
                    }
                    fn generate_static_key(&mut self) -> Result<$SK, Self::Error> {
                        CryptoKeyProvider::<$C>::generate_static_key(&mut self.inner)
                    }
                    fn generate_ephemeral_key(&mut self) -> Result<$SK, Self::Error> {
                        match self.eph {
                            Some(seed) => Ok(sk(seed)),
                            None => CryptoKeyProvider::<$C>::generate_ephemeral_key(&mut self.inner),
                        }
                    }
                }
                impl KemProvider<$C> for Peer {
                    fn encapsulate(&mut self, peer: &Pk) -> Result<(<$C as KemCurve>::Ciphertext, <$C as KemCurve>::SharedSecret), Self::Error> {
                        KemProvider::<$C>::encapsulate(&mut self.inner, peer)
                    }
                    fn decapsulate(&self, key: &$SK, ct: &<$C as KemCurve>::Ciphertext) -> Result<<$C as KemCurve>::SharedSecret, Self::Error> {
                        KemProvider::<$C>::decapsulate(&self.inner, key, ct)
                    }
                }
                fn peer(rng: u64, eph: Option<u64>) -> Peer {
                    Peer { inner: plain(rng), eph }
                }

                /// `V` (static 12) DIALS; `r` is the responder's static where
                /// the pattern has one. Runs to the last provider call `V` makes.
                pub fn dial<Pv>(pattern: &str, v: Pv, r: u64)
                where
                    Pv: KemProvider<$C, PrivateKey = $SK>,
                {
                    let me = || sk(12);
                    match pattern {
                        "pqN" => {
                            let _ = PN::initiator(v, PRO, pk(r)).write_message_1(&P).unwrap();
                        }
                        "pqNN" => {
                            let _ = PqNN::initiator(v, PRO).write_message_1(&P).unwrap();
                        }
                        "pqNK" => {
                            let _ = PqNK::initiator(v, PRO, pk(r)).write_message_1(&P).unwrap();
                        }
                        "pqNX" => {
                            let (m1, i) = PqNX::initiator(v, PRO).write_message_1(&P).unwrap();
                            let (_, rs) = PqNX::responder(plain(555), PRO).read_message_1(&m1).unwrap();
                            let (m2, _) = rs.write_message_2(sk(r), &P).unwrap();
                            let (_, i) = i.read_message_2(&m2).ok().expect("pqNX message 2");
                            let _ = i.write_message_3(&P).unwrap();
                        }
                        "pqKN" => {
                            let _ = PqKN::initiator(v, PRO, me()).unwrap().write_message_1(&P).unwrap();
                        }
                        "pqKK" => {
                            let _ = PqKK::initiator(v, PRO, me(), pk(r)).unwrap().write_message_1(&P).unwrap();
                        }
                        "pqKX" => {
                            let (m1, i) = PqKX::initiator(v, PRO, me()).unwrap().write_message_1(&P).unwrap();
                            let (_, rs) = PqKX::responder(plain(555), PRO, pk(12)).read_message_1(&m1).unwrap();
                            let (m2, _) = rs.write_message_2(sk(r), &P).unwrap();
                            let (_, i) = i.read_message_2(&m2).ok().expect("pqKX message 2");
                            let _ = i.write_message_3(&P).unwrap();
                        }
                        "pqXN" => {
                            let _ = PqXN::initiator(v, PRO).write_message_1(&P).unwrap();
                        }
                        "pqXK" => {
                            let _ = PqXK::initiator(v, PRO, pk(r)).write_message_1(&P).unwrap();
                        }
                        "pqXX" => {
                            let (m1, i) = PqXX::initiator(v, PRO).write_message_1(&P).unwrap();
                            let (_, rs) = PqXX::responder(plain(555), PRO).read_message_1(&m1).unwrap();
                            let (m2, _) = rs.write_message_2(sk(r), &P).unwrap();
                            let (_, i) = i.read_message_2(&m2).ok().expect("pqXX message 2");
                            let _ = i.write_message_3(me(), &P).unwrap();
                        }
                        "pqIN" => {
                            let _ = PqIN::initiator(v, PRO).write_message_1(me(), &P).unwrap();
                        }
                        "pqIK" => {
                            let _ = PqIK::initiator(v, PRO, pk(r)).write_message_1(me(), &P).unwrap();
                        }
                        "pqIX" => {
                            let (m1, i) = PqIX::initiator(v, PRO).write_message_1(me(), &P).unwrap();
                            let (_, rs) = PqIX::responder(plain(555), PRO).read_message_1_with(&m1, accept_any).unwrap();
                            let (m2, _) = rs.write_message_2(sk(r), &P).unwrap();
                            let (_, i) = i.read_message_2(&m2).ok().expect("pqIX message 2");
                            let _ = i.write_message_3(&P).unwrap();
                        }
                        "pqIKpsk1" => {
                            let _ = PIKpsk1::initiator(v, PRO, pk(r)).write_message_1(me(), &psk(), &TS).unwrap();
                        }
                        other => panic!("no such pattern {other}"),
                    }
                }

                /// `V` (static 12) ANSWERS an initiator whose ephemeral is the
                /// key `sk(e)` when `e` is given, and whose static is `sk(s)`
                /// where the pattern has one.
                pub fn answer<Pv>(pattern: &str, v: Pv, e: Option<u64>, s: u64, rng: u64)
                where
                    Pv: KemProvider<$C, PrivateKey = $SK>,
                {
                    let me = || sk(12);
                    let c = peer(rng, e);
                    match pattern {
                        "pqN" => {
                            let (m1, _) = PN::initiator(c, PRO, pk(12)).write_message_1(&P).unwrap();
                            let _ = PN::responder(v, PRO, me()).unwrap().read_message_1(&m1).ok().expect("pqN reads");
                        }
                        "pqNN" => {
                            let (m1, _) = PqNN::initiator(c, PRO).write_message_1(&P).unwrap();
                            let (_, r) = PqNN::responder(v, PRO).read_message_1(&m1).unwrap();
                            let _ = r.write_message_2(&P).unwrap();
                        }
                        "pqNK" => {
                            let (m1, _) = PqNK::initiator(c, PRO, pk(12)).write_message_1(&P).unwrap();
                            let (_, r) = PqNK::responder(v, PRO, me()).unwrap().read_message_1(&m1).ok().expect("pqNK reads");
                            let _ = r.write_message_2(&P).unwrap();
                        }
                        "pqNX" => {
                            let (m1, _) = PqNX::initiator(c, PRO).write_message_1(&P).unwrap();
                            let (_, r) = PqNX::responder(v, PRO).read_message_1(&m1).unwrap();
                            let _ = r.write_message_2(me(), &P).unwrap();
                        }
                        "pqKN" => {
                            let (m1, _) = PqKN::initiator(c, PRO, sk(s)).unwrap().write_message_1(&P).unwrap();
                            let (_, r) = PqKN::responder(v, PRO, pk(s)).read_message_1(&m1).unwrap();
                            let _ = r.write_message_2(&P).unwrap();
                        }
                        "pqKK" => {
                            let (m1, _) = PqKK::initiator(c, PRO, sk(s), pk(12)).unwrap().write_message_1(&P).unwrap();
                            let (_, r) = PqKK::responder(v, PRO, pk(s), me()).unwrap().read_message_1(&m1).ok().expect("pqKK reads");
                            let _ = r.write_message_2(&P).unwrap();
                        }
                        "pqKX" => {
                            let (m1, _) = PqKX::initiator(c, PRO, sk(s)).unwrap().write_message_1(&P).unwrap();
                            let (_, r) = PqKX::responder(v, PRO, pk(s)).read_message_1(&m1).unwrap();
                            let _ = r.write_message_2(me(), &P).unwrap();
                        }
                        "pqXN" => {
                            let (m1, i) = PqXN::initiator(c, PRO).write_message_1(&P).unwrap();
                            let (_, r) = PqXN::responder(v, PRO).read_message_1(&m1).unwrap();
                            let (m2, r) = r.write_message_2(&P).unwrap();
                            let (_, i) = i.read_message_2(&m2).ok().expect("pqXN message 2");
                            let (m3, _) = i.write_message_3(sk(s), &P).unwrap();
                            let (_, r) = r.read_message_3(&m3).ok().expect("pqXN message 3");
                            let _ = r.write_message_4(&P).unwrap();
                        }
                        "pqXK" => {
                            let (m1, i) = PqXK::initiator(c, PRO, pk(12)).write_message_1(&P).unwrap();
                            let (_, r) = PqXK::responder(v, PRO, me()).unwrap().read_message_1(&m1).ok().expect("pqXK reads");
                            let (m2, r) = r.write_message_2(&P).unwrap();
                            let (_, i) = i.read_message_2(&m2).ok().expect("pqXK message 2");
                            let (m3, _) = i.write_message_3(sk(s), &P).unwrap();
                            let (_, r) = r.read_message_3(&m3).ok().expect("pqXK message 3");
                            let _ = r.write_message_4(&P).unwrap();
                        }
                        "pqXX" => {
                            let (m1, i) = PqXX::initiator(c, PRO).write_message_1(&P).unwrap();
                            let (_, r) = PqXX::responder(v, PRO).read_message_1(&m1).unwrap();
                            let (m2, r) = r.write_message_2(me(), &P).unwrap();
                            let (_, i) = i.read_message_2(&m2).ok().expect("pqXX message 2");
                            let (m3, _) = i.write_message_3(sk(s), &P).unwrap();
                            let (_, r) = r.read_message_3(&m3).ok().expect("pqXX message 3");
                            let _ = r.write_message_4(&P).unwrap();
                        }
                        "pqIN" => {
                            let (m1, _) = PqIN::initiator(c, PRO).write_message_1(sk(s), &P).unwrap();
                            let (_, r) = PqIN::responder(v, PRO).read_message_1(&m1).unwrap();
                            let _ = r.write_message_2(&P).unwrap();
                        }
                        "pqIK" => {
                            let (m1, _) = PqIK::initiator(c, PRO, pk(12)).write_message_1(sk(s), &P).unwrap();
                            let (_, r) = PqIK::responder(v, PRO, me()).unwrap().read_message_1_with(&m1, accept_any).ok().expect("pqIK reads");
                            let _ = r.write_message_2(&P).unwrap();
                        }
                        "pqIX" => {
                            let (m1, _) = PqIX::initiator(c, PRO).write_message_1(sk(s), &P).unwrap();
                            let (_, r) = PqIX::responder(v, PRO).read_message_1_with(&m1, accept_any).unwrap();
                            let _ = r.write_message_2(me(), &P).unwrap();
                        }
                        "pqIKpsk1" => {
                            let (m1, _) = PIKpsk1::initiator(c, PRO, pk(12)).write_message_1(sk(s), &psk(), &TS).unwrap();
                            let (_, r) = PIKpsk1::responder(v, PRO, me()).unwrap().read_message_1(&m1, &psk()).ok().expect("pqIKpsk1 reads");
                            let _ = r.write_message_2().unwrap();
                        }
                        other => panic!("no such pattern {other}"),
                    }
                }
            }
        };
    }
    family!(big, MlKem1024, MlKem1024PrivateKey);
    family!(small, MlKem768, MlKem768PrivateKey);

    const PATTERNS: [&str; 14] = [
        "pqN", "pqNN", "pqNK", "pqNX", "pqKN", "pqKK", "pqKX", "pqXN", "pqXK", "pqXX", "pqIN",
        "pqIK", "pqIX", "pqIKpsk1",
    ];

    /// Every life of `V` in one family, each from the one repeated state,
    /// under `$mk`. Peers: B = 32 (the party that is sent coins), A = 31,
    /// W = 13.
    macro_rules! lives {
        ($fam:ident, $tag:expr, $mk:ident) => {{
            let mut all: Vec<Block> = Vec::new();
            let mut per_pattern: Vec<(&str, usize, usize)> = Vec::new();
            for pattern in PATTERNS {
                let (mut dialing, mut answering) = (0, 0);
                for r in [32u64, 13] {
                    let (t, ops) = (Taps::default(), Ops::default());
                    $fam::dial(pattern, $mk(&t, &ops), r);
                    let b = trace(&format!("{} {pattern} dial {r}", $tag), "dial", &ops, &t);
                    dialing = b.len();
                    all.extend(b);
                }
                for (e, s, rng) in [
                    (None, 31u64, 700u64),
                    (None, 32, 700), // the same fresh ephemeral, another static
                    (Some(32), 31, 701),
                    (Some(32), 32, 702),
                    (Some(31), 32, 703),
                    (Some(13), 13, 704),
                ] {
                    let (t, ops) = (Taps::default(), Ops::default());
                    $fam::answer(pattern, $mk(&t, &ops), e, s, rng);
                    let b = trace(
                        &format!("{} {pattern} answer e={e:?} s={s}", $tag),
                        "answer",
                        &ops,
                        &t,
                    );
                    answering = b.len();
                    all.extend(b);
                }
                per_pattern.push((pattern, dialing, answering));
            }
            (all, per_pattern)
        }};
    }

    /// The first sentence over all fourteen shipped patterns in BOTH
    /// parameter sets, pooled: 224 lives of one device from one repeated
    /// state (seed 9, entropy 42, counter 0), as initiator and as responder,
    /// the other party choosing the key in every slot. Real hiss
    /// handshakes through `HedgedKem`.
    pub(super) fn both_parameter_sets_all_fourteen_patterns_pooled() {
        let (b1024, per1024) = lives!(big, "1024", v2);
        let (b768, per768) = lives!(small, "768", v2);
        let expect: [(&str, usize, usize); 14] = [
            ("pqN", 1, 0),
            ("pqNN", 2, 1),
            ("pqNK", 3, 1),
            ("pqNX", 3, 1),
            ("pqKN", 2, 2),
            ("pqKK", 3, 2),
            ("pqKX", 3, 2),
            ("pqXN", 2, 2),
            ("pqXK", 3, 2),
            ("pqXX", 3, 2),
            ("pqIN", 2, 2),
            ("pqIK", 3, 2),
            ("pqIX", 3, 2),
            ("pqIKpsk1", 3, 2),
        ];
        assert_eq!(
            per1024,
            expect.to_vec(),
            "ML-KEM-1024: the draws of every pattern, both roles"
        );
        assert_eq!(
            per768,
            expect.to_vec(),
            "ML-KEM-768: the draws of every pattern, both roles"
        );
        assert!(
            b1024.iter().all(|b| b.name == "MLKEM1024")
                && b768.iter().all(|b| b.name == "MLKEM768")
        );

        // Each family alone, then the two pooled.
        let t768 = check(&b768);
        assert!(
            t768.bad.is_empty(),
            "M1+M2, ML-KEM-768: the statement fails: {:#?}",
            t768.bad
        );
        assert!(
            t768.coins > 0 && t768.seeds > 0 && t768.coins_across_roles > 0,
            "not vacuous"
        );
        let mut pooled = b1024.clone();
        pooled.extend(b768.clone());
        let t = check(&pooled);
        assert!(
            t.bad.is_empty(),
            "M1+M2, pooled: the statement fails: {:#?}",
            t.bad
        );
        assert_eq!(
            t.across_sets, 0,
            "no block is shared between the two parameter sets"
        );

        // The second sentence, as far as a sweep can bear on it: the coins
        // one party was sent (every coin encapsulated to B's static key of
        // either parameter set, as a static or submitted as an ephemeral)
        // equal no block used for anything else, in either parameter set.
        let (b_big, b_small) = (big::pk(32), small::pk(32));
        let is_held =
            |b: &Block| b.kind == 1 && (b.key == b_big.as_ref() || b.key == b_small.as_ref());
        let held: Vec<&Block> = pooled.iter().filter(|b| is_held(b)).collect();
        let others: Vec<&Block> = pooled.iter().filter(|b| !is_held(b)).collect();
        assert!(!held.is_empty());
        for h in &held {
            assert!(
                others.iter().all(|o| o.bytes != h.bytes),
                "a coin B was sent is a block used for something else: {}",
                h.life
            );
        }

        // Controls: the generator alone fails the same check, and shares
        // blocks between the two parameter sets.
        let (c1024, _) = lives!(big, "1024", v1);
        let (c768, _) = lives!(small, "768", v1);
        let mut pooled = c1024;
        pooled.extend(c768);
        let t = check(&pooled);
        assert!(!t.bad.is_empty() && t.across_sets > 0);
    }

    // ── P-2: a provider that encapsulates inside another call ─────────────

    /// The shape of hiss-apple's `SecureEnclaveKem` under an enclave policy,
    /// from reading it: `generate_static_key` takes a key from the enclave
    /// and makes one self-check encapsulation to it with a coin from the
    /// provider's generator; `check()` does the same for a key it is given.
    /// `enclave` stands for the enclave's own randomness, which a repeated
    /// state of the process does not contain. Nothing of hiss-apple is used.
    struct Enclavish<G> {
        inner: EphemeralOnly<G>,
        enclave: u64,
        /// The ciphertext of each self-check, for the reader of the test.
        checks: Vec<Vec<u8>>,
    }
    impl<G: rand::CryptoRng> Enclavish<G> {
        fn check(&mut self, key: &MlKem1024PrivateKey) {
            let public = CryptoKeyProvider::<MlKem1024>::public_key(&self.inner, key).unwrap();
            let (ct, sent) =
                KemProvider::<MlKem1024>::encapsulate(&mut self.inner, &public).unwrap();
            let got = KemProvider::<MlKem1024>::decapsulate(&self.inner, key, &ct).unwrap();
            assert_eq!(sent.as_ref(), got.as_ref());
            self.checks.push(ct.as_ref().to_vec());
        }
    }
    impl<G: rand::CryptoRng> CryptoKeyProvider<MlKem1024> for Enclavish<G> {
        type Error = hiss::curve::mlkem::Error;
        type PrivateKey = MlKem1024PrivateKey;
        fn public_key(&self, key: &MlKem1024PrivateKey) -> Result<MlKem1024PublicKey, Self::Error> {
            CryptoKeyProvider::<MlKem1024>::public_key(&self.inner, key)
        }
        fn generate_static_key(&mut self) -> Result<MlKem1024PrivateKey, Self::Error> {
            let key = static_key(self.enclave); // made by the "enclave", not by this generator
            self.enclave += 1;
            let public = key.public_key().clone();
            let (ct, sent) = KemProvider::<MlKem1024>::encapsulate(&mut self.inner, &public)?;
            let got = KemProvider::<MlKem1024>::decapsulate(&self.inner, &key, &ct)?;
            assert_eq!(sent.as_ref(), got.as_ref());
            self.checks.push(ct.as_ref().to_vec());
            Ok(key)
        }
        fn generate_ephemeral_key(&mut self) -> Result<MlKem1024PrivateKey, Self::Error> {
            CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut self.inner)
        }
    }
    impl<G: rand::CryptoRng> KemProvider<MlKem1024> for Enclavish<G> {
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
            key: &MlKem1024PrivateKey,
            ct: &<MlKem1024 as KemCurve>::Ciphertext,
        ) -> Result<<MlKem1024 as KemCurve>::SharedSecret, Self::Error> {
            KemProvider::<MlKem1024>::decapsulate(&self.inner, key, ct)
        }
    }

    /// The ciphertext of an encapsulation to `key` with the coin `m`, by a
    /// plain `EphemeralOnly` whose generator returns `m` and nothing else.
    fn ciphertext_with(key: &MlKem1024PublicKey, m: &[u8]) -> Vec<u8> {
        let mut script = std::collections::VecDeque::new();
        script.push_back(<[u8; 32]>::try_from(m).unwrap());
        let mut p = EphemeralOnly::new(Script(script));
        let (ct, _) = KemProvider::<MlKem1024>::encapsulate(&mut p, key).unwrap();
        ct.as_ref().to_vec()
    }

    /// Under the wrapper, from one repeated state, an inner
    /// provider that draws each coin from the linked generator during the
    /// call that uses it, and uses it for that operation only, had one coin
    /// computed again as the coin of an encapsulation to ANOTHER key: the
    /// self-check coin of a static key generation whose key the repeated
    /// state does not determine. No call failed and nothing returned
    /// `NotBound`. The same for `check()` through `get_mut`. An
    /// encapsulation made through the wrapper's own `encapsulate` after
    /// them is bound as the statement says.
    pub(super) fn a_coin_drawn_inside_a_static_key_generation_is_not_bound() {
        struct Life {
            draws: Vec<Vec<u8>>,
            key: MlKem1024PublicKey,
            checks: Vec<Vec<u8>>,
            to_b: Vec<u8>,
        }
        let life = |enclave: u64, peer: u64| -> Life {
            let t = Taps::default();
            let hedged = hedged(
                &[9; 32],
                Tap {
                    inner: StdRng::seed_from_u64(42),
                    log: t.entropy.clone(),
                },
            )
            .counting_from(0);
            let coins = t.coins.clone();
            let mut hk = HedgedKem::new(hedged, move |h| Enclavish {
                inner: EphemeralOnly::new(Tap {
                    inner: h,
                    log: coins,
                }),
                enclave,
                checks: Vec::new(),
            });
            // 1. a static key generation THROUGH the wrapper (purpose 3)
            let key = CryptoKeyProvider::<MlKem1024>::generate_static_key(&mut hk)
                .expect("no NotBound, no failure");
            // 2. `check()` through `get_mut` (outside any wrapped call)
            hk.get_mut().check(&key);
            // 3. an encapsulation through the wrapper
            let (ct, _) = KemProvider::<MlKem1024>::encapsulate(
                &mut hk,
                &static_key(peer).public_key().clone(),
            )
            .unwrap();
            assert!(all_fill_32(&t.coins));
            Life {
                draws: draws(&t.coins),
                key: key.public_key().clone(),
                checks: hk.get_ref().checks.clone(),
                to_b: ct.as_ref().to_vec(),
            }
        };
        let (l1, l2) = (life(5001, 32), life(6001, 32));
        assert_eq!(l1.draws.len(), 3);
        assert_ne!(
            l1.key.as_ref(),
            l2.key.as_ref(),
            "the two lives were given two different enclave keys"
        );
        // The logged draws are the coins: each reproduces the ciphertext.
        for l in [&l1, &l2] {
            assert_eq!(ciphertext_with(&l.key, &l.draws[0]), l.checks[0]);
            assert_eq!(ciphertext_with(&l.key, &l.draws[1]), l.checks[1]);
            assert_eq!(
                ciphertext_with(&static_key(32).public_key().clone(), &l.draws[2]),
                l.to_b
            );
        }
        // One coin, two recipient keys, under the wrapper.
        assert_eq!(
            l1.draws[0], l2.draws[0],
            "the self-check coin of the static key generation repeats"
        );
        assert_ne!(l1.checks[0], l2.checks[0]);
        assert_eq!(l1.draws[1], l2.draws[1], "the coin of check() repeats");
        assert_ne!(l1.checks[1], l2.checks[1]);
        // What goes through the wrapper's `encapsulate` is bound: the same
        // key after the same calls gets the same coin, another key another.
        assert_eq!(l1.draws[2], l2.draws[2]);
        let l3 = life(5001, 13);
        assert_eq!(l3.draws[0], l1.draws[0]);
        assert_ne!(l3.draws[2], l1.draws[2]);
        assert!(l3.draws[2] != l1.draws[0] && l3.draws[2] != l1.draws[1]);
        // The same block in a life that generates the static key in software
        // (the provider's fallback, or `EphemeralOnly`): it is that key's `d`.
        let t = Taps::default();
        let mut soft = m2(9, 42, 0, &t);
        let _ = CryptoKeyProvider::<MlKem1024>::generate_static_key(&mut soft).unwrap();
        assert_eq!(draws(&t.coins)[0], l1.draws[0]);
    }
}

mod inside {
    use super::*;

    /// The ciphertext of an encapsulation to `key` with the coin `m`, by a
    /// plain `EphemeralOnly` whose generator returns `m` and nothing else.
    fn ciphertext_with(key: &MlKem1024PublicKey, m: &[u8]) -> Vec<u8> {
        let mut script = std::collections::VecDeque::new();
        script.push_back(<[u8; 32]>::try_from(m).unwrap());
        let mut p = EphemeralOnly::new(Script(script));
        let (ct, _) = KemProvider::<MlKem1024>::encapsulate(&mut p, key).unwrap();
        ct.as_ref().to_vec()
    }

    // ── A second encapsulation inside `encapsulate` ─────────────────────

    /// An inner provider whose `encapsulate(peer)` first makes one
    /// encapsulation to a key of its own (a self-check, a health check), with
    /// a coin drawn from the provider's generator during that same call, and
    /// then encapsulates to `peer`. `own` stands for a key that a repeated
    /// state of the process does not determine (a key held in hardware).
    struct ChecksFirst<G> {
        inner: EphemeralOnly<G>,
        own: MlKem1024PrivateKey,
        /// The ciphertext of each self-check, for the reader of the test.
        checks: Vec<Vec<u8>>,
    }
    impl<G: rand::CryptoRng> CryptoKeyProvider<MlKem1024> for ChecksFirst<G> {
        type Error = hiss::curve::mlkem::Error;
        type PrivateKey = MlKem1024PrivateKey;
        fn public_key(&self, key: &MlKem1024PrivateKey) -> Result<MlKem1024PublicKey, Self::Error> {
            CryptoKeyProvider::<MlKem1024>::public_key(&self.inner, key)
        }
        fn generate_static_key(&mut self) -> Result<MlKem1024PrivateKey, Self::Error> {
            CryptoKeyProvider::<MlKem1024>::generate_static_key(&mut self.inner)
        }
        fn generate_ephemeral_key(&mut self) -> Result<MlKem1024PrivateKey, Self::Error> {
            CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut self.inner)
        }
    }
    impl<G: rand::CryptoRng> KemProvider<MlKem1024> for ChecksFirst<G> {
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
            let own = self.own.public_key().clone();
            let (ct, sent) = KemProvider::<MlKem1024>::encapsulate(&mut self.inner, &own)?;
            let got = KemProvider::<MlKem1024>::decapsulate(&self.inner, &self.own, &ct)?;
            assert_eq!(sent.as_ref(), got.as_ref());
            self.checks.push(ct.as_ref().to_vec());
            KemProvider::<MlKem1024>::encapsulate(&mut self.inner, peer)
        }
        fn decapsulate(
            &self,
            key: &MlKem1024PrivateKey,
            ct: &<MlKem1024 as KemCurve>::Ciphertext,
        ) -> Result<<MlKem1024 as KemCurve>::SharedSecret, Self::Error> {
            KemProvider::<MlKem1024>::decapsulate(&self.inner, key, ct)
        }
    }

    /// Under the wrapper, from one repeated state, a coin that the
    /// inner provider drew from the linked generator during the `encapsulate`
    /// call that used it was computed again as the coin of an encapsulation
    /// to ANOTHER key. The wrapper binds to the key the call was given. No
    /// call failed and nothing returned `NotBound`.
    pub(super) fn a_coin_drawn_inside_encapsulate_for_another_key_follows_the_key_the_call_was_given()
     {
        struct Life {
            draws: Vec<Vec<u8>>,
            own: MlKem1024PublicKey,
            check: Vec<u8>,
            to_peer: Vec<u8>,
        }
        let life = |own: u64, peer: u64| -> Life {
            let t = Taps::default();
            let hedged = hedged(
                &[9; 32],
                Tap {
                    inner: StdRng::seed_from_u64(42),
                    log: t.entropy.clone(),
                },
            )
            .counting_from(0);
            let coins = t.coins.clone();
            let mut hk = HedgedKem::new(hedged, move |h| ChecksFirst {
                inner: EphemeralOnly::new(Tap {
                    inner: h,
                    log: coins,
                }),
                own: static_key(own),
                checks: Vec::new(),
            });
            let (ct, _) = KemProvider::<MlKem1024>::encapsulate(
                &mut hk,
                &static_key(peer).public_key().clone(),
            )
            .expect("no NotBound, no failure");
            assert!(all_fill_32(&t.coins));
            Life {
                draws: draws(&t.coins),
                own: static_key(own).public_key().clone(),
                check: hk.get_ref().checks[0].clone(),
                to_peer: ct.as_ref().to_vec(),
            }
        };
        let (l1, l2) = (life(5001, 32), life(6001, 32));
        assert_eq!(
            l1.draws.len(),
            2,
            "two coins drawn during the one `encapsulate` call"
        );
        assert_ne!(l1.own.as_ref(), l2.own.as_ref());
        // The logged draws are the coins: each reproduces its ciphertext.
        for l in [&l1, &l2] {
            assert_eq!(ciphertext_with(&l.own, &l.draws[0]), l.check);
            assert_eq!(
                ciphertext_with(&static_key(32).public_key().clone(), &l.draws[1]),
                l.to_peer
            );
        }
        // One coin, drawn during the `encapsulate` call that uses it, two keys.
        assert_eq!(
            l1.draws[0], l2.draws[0],
            "the first coin of the call repeats"
        );
        assert_ne!(
            l1.check, l2.check,
            "and is encapsulated to two different keys"
        );
        // The coin for the key the call was given: the same key the same coin.
        assert_eq!(l1.draws[1], l2.draws[1]);
        assert_eq!(l1.to_peer, l2.to_peer);
        // Both coins follow the key the call was GIVEN: with another peer and
        // the same own key, the self-check coin is another block too.
        let l3 = life(5001, 13);
        assert_ne!(
            l3.draws[0], l1.draws[0],
            "the self-check coin moved with the peer, not with the key it is used with"
        );
        assert_ne!(l3.draws[1], l1.draws[1]);
    }

    // ── The binding with `SharedKem` in either nesting ───────────────────

    /// One repeated state (seed, entropy, counter). `SharedKem` inside
    /// the wrapper and `SharedKem` outside it: an encapsulation to the same
    /// key after the same keys gets the same coin, to another key another
    /// coin, and after another first key another coin. Control: over the
    /// generator alone under `SharedKem`, two different keys get one coin.
    pub(super) fn the_binding_with_shared_kem_in_either_nesting() {
        let key = |n: u64| static_key(n).public_key().clone();
        // Each closure: encapsulate to `first`, then to `second`; the coins.
        let inside = |first: u64, second: u64| -> Vec<Vec<u8>> {
            let t = Taps::default();
            let hedged = hedged(
                &[9; 32],
                Tap {
                    inner: StdRng::seed_from_u64(42),
                    log: t.entropy.clone(),
                },
            )
            .counting_from(0);
            let coins = t.coins.clone();
            let mut p = HedgedKem::new(hedged, move |h| {
                SharedKem::new(EphemeralOnly::new(Tap {
                    inner: h,
                    log: coins,
                }))
            });
            let (c1, _) = KemProvider::<MlKem1024>::encapsulate(&mut p, &key(first)).unwrap();
            let (c2, _) = KemProvider::<MlKem1024>::encapsulate(&mut p, &key(second)).unwrap();
            let d = draws(&t.coins);
            assert_eq!(ciphertext_with(&key(first), &d[0]), c1.as_ref());
            assert_eq!(ciphertext_with(&key(second), &d[1]), c2.as_ref());
            d
        };
        let outside = |first: u64, second: u64| -> Vec<Vec<u8>> {
            let t = Taps::default();
            let mut p = SharedKem::new(m2(9, 42, 0, &t));
            let (c1, _) = KemProvider::<MlKem1024>::encapsulate(&mut p, &key(first)).unwrap();
            let (c2, _) = KemProvider::<MlKem1024>::encapsulate(&mut p, &key(second)).unwrap();
            let d = draws(&t.coins);
            assert_eq!(ciphertext_with(&key(first), &d[0]), c1.as_ref());
            assert_eq!(ciphertext_with(&key(second), &d[1]), c2.as_ref());
            d
        };
        let alone = |first: u64, second: u64| -> Vec<Vec<u8>> {
            let t = Taps::default();
            let mut p = SharedKem::new(m1(9, 42, 0, &t));
            let _ = KemProvider::<MlKem1024>::encapsulate(&mut p, &key(first)).unwrap();
            let _ = KemProvider::<MlKem1024>::encapsulate(&mut p, &key(second)).unwrap();
            draws(&t.coins)
        };
        for (name, run) in [
            (
                "SharedKem inside HedgedKem",
                &inside as &dyn Fn(u64, u64) -> Vec<Vec<u8>>,
            ),
            ("SharedKem around HedgedKem", &outside),
        ] {
            let (a, again, other, after) = (run(31, 32), run(31, 32), run(33, 32), run(31, 34));
            assert_eq!(a.len(), 2);
            assert_eq!(
                a, again,
                "{name}: the same keys in the same order, the same coins"
            );
            assert_ne!(a[0], other[0], "{name}: another key, another coin");
            assert_ne!(
                a[1], other[1],
                "{name}: the same key after another key, another coin"
            );
            assert_eq!(a[0], after[0]);
            assert_ne!(
                a[1], after[1],
                "{name}: another key after the same key, another coin"
            );
            // No coin of any of these lives is the coin of two keys.
            let all = [
                (31u64, &a[0]),
                (32, &a[1]),
                (33, &other[0]),
                (32, &other[1]),
                (34, &after[1]),
            ];
            for (k1, c1) in all {
                for (k2, c2) in all {
                    assert!(c1 != c2 || k1 == k2, "{name}: one coin, two keys");
                }
            }
        }
        // The two nestings give the same coins: `SharedKem` forwards.
        assert_eq!(inside(31, 32), outside(31, 32));
        // Control: the generator alone.
        let (a, other) = (alone(31, 32), alone(33, 32));
        assert_eq!(a[0], other[0], "M1 alone: two different keys, one coin");
    }
}

mod through_get_mut {
    use super::*;

    fn ciphertext_with(key: &MlKem1024PublicKey, m: &[u8]) -> Vec<u8> {
        let mut script = std::collections::VecDeque::new();
        script.push_back(<[u8; 32]>::try_from(m).unwrap());
        let mut p = EphemeralOnly::new(Script(script));
        let (ct, _) = KemProvider::<MlKem1024>::encapsulate(&mut p, key).unwrap();
        ct.as_ref().to_vec()
    }
    fn key(n: u64) -> MlKem1024PublicKey {
        static_key(n).public_key().clone()
    }

    /// `HedgedKem<EphemeralOnly<_>>`, one repeated state (seed, entropy,
    /// counter). The application calls `encapsulate` on the inner provider,
    /// reached through `get_mut`. `EphemeralOnly` is the inner provider; it
    /// draws the coin from the linked generator during the `encapsulate` call
    /// that uses it, for the key that call was given; nothing else draws.
    pub(super) fn an_encapsulation_on_the_inner_provider_through_get_mut() {
        let (a, b, c, d) = (key(31), key(32), key(33), key(34));
        // Two lives; in each, one encapsulation on the inner provider, then
        // one through the wrapper.
        let life = |direct: &MlKem1024PublicKey, wrapped: &MlKem1024PublicKey| {
            let t = Taps::default();
            let mut hk = m2(9, 42, 0, &t);
            let (ct, _) = KemProvider::<MlKem1024>::encapsulate(hk.get_mut(), direct)
                .expect("no error, no NotBound");
            let (ct2, _) = KemProvider::<MlKem1024>::encapsulate(&mut hk, wrapped).unwrap();
            let coins = draws(&t.coins);
            assert_eq!(coins.len(), 2);
            assert_eq!(
                ciphertext_with(direct, &coins[0]),
                ct.as_ref(),
                "the logged draw is the coin of the direct call"
            );
            assert_eq!(ciphertext_with(wrapped, &coins[1]), ct2.as_ref());
            coins
        };
        let (one, two) = (life(&a, &c), life(&b, &c));
        assert_eq!(
            one[0], two[0],
            "one coin, two keys: A in one life, B in the other"
        );
        assert_eq!(
            one[1], two[1],
            "the wrapped call after it: the same key, the same coin"
        );
        let three = life(&a, &d);
        assert_ne!(
            one[1], three[1],
            "the wrapped call after it: another key, another coin"
        );

        // The same block, in a third life, is half of a static key's seed and,
        // in a fourth, of an ephemeral key's seed, when those are generated
        // on the inner provider.
        let t = Taps::default();
        let mut hk = m2(9, 42, 0, &t);
        let _ = CryptoKeyProvider::<MlKem1024>::generate_static_key(hk.get_mut()).unwrap();
        assert_eq!(
            draws(&t.coins)[0],
            one[0],
            "the coin sent to A's holder is `d` of a static key in another life"
        );
        let t = Taps::default();
        let mut hk = m2(9, 42, 0, &t);
        let _ = CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(hk.get_mut()).unwrap();
        assert_eq!(draws(&t.coins)[0], one[0]);

        // And it is not the coin of a call made through the wrapper from the
        // same state, to either key.
        for k in [&a, &b] {
            let t = Taps::default();
            let mut hk = m2(9, 42, 0, &t);
            let _ = KemProvider::<MlKem1024>::encapsulate(&mut hk, k).unwrap();
            assert_ne!(draws(&t.coins)[0], one[0]);
        }

        // `SharedKem` inside the wrapper: the same.
        let inside = |direct: &MlKem1024PublicKey| {
            let t = Taps::default();
            let hedged = hedged(
                &[9; 32],
                Tap {
                    inner: StdRng::seed_from_u64(42),
                    log: t.entropy.clone(),
                },
            )
            .counting_from(0);
            let coins = t.coins.clone();
            let mut hk = HedgedKem::new(hedged, move |h| {
                SharedKem::new(EphemeralOnly::new(Tap {
                    inner: h,
                    log: coins,
                }))
            });
            let (ct, _) = KemProvider::<MlKem1024>::encapsulate(hk.get_mut(), direct).unwrap();
            let coins = draws(&t.coins);
            assert_eq!(ciphertext_with(direct, &coins[0]), ct.as_ref());
            coins[0].clone()
        };
        assert_eq!(inside(&a), inside(&b));
        assert_eq!(inside(&a), one[0]);
    }
}

// ── The rows ────────────────────────────────────────────────────────────
//
// Group (i): what the generator alone repeats, and what the binding is.

/// The generator alone, a responder whose state repeats: two different
/// claimed initiators get the same `ekem` and `skem` coins.
#[test]
fn generator_alone_repeats_across_recipients() {
    let (ta, tb) = (Taps::default(), Taps::default());
    let to_b = answer(m1(9, 42, 0, &tb), 32, 132, &tb);
    let to_a = answer(m1(9, 42, 0, &ta), 31, 131, &ta);
    assert_eq!(to_a.len(), 2);
    assert_eq!(
        to_a, to_b,
        "M1: the same ekem and skem coins, whoever the peer is"
    );
}

/// The generator alone: the device answers, then dials from the same
/// state. Its `m1` is the earlier `m2`, its `d` the earlier `m3`, and a
/// key rebuilt from the earlier `m3` has the public key on the wire.
#[test]
fn generator_alone_repeats_across_roles() {
    cross_role_gives_away_the_ephemeral();
}

/// The generator alone, one seed: an `ekem` coin is the next X25519
/// ephemeral scalar; a context of its own separates them.
#[test]
fn generator_alone_repeats_into_a_classical_scalar() {
    kem_coin_returns_as_a_classical_scalar();
}

/// The wrapper: the `skem` coin differs with the static, the `ekem` coin
/// with the ephemeral, the initiator's `skem` coin and ephemeral with the
/// responder's static. Each beside the generator-alone control in the same
/// state, which gives the same coins.
#[test]
fn binding_separates_recipients() {
    responder_state_repeats();
    initiator_state_repeats();
    same_ephemeral_other_static();
}

/// The wrapper: answer then dial, no coin in common; generator-alone
/// control: the same blocks.
#[test]
fn binding_separates_roles() {
    cross_role_repeat();
}

/// Another message 1 with the same ephemeral and static gets the same two
/// coins: the binding is the recipient keys, not the transcript.
#[test]
fn binding_is_keys_not_transcript() {
    same_keys_other_transcript();
}

/// The wrapper with `SharedKem` inside it and around it.
#[test]
fn binding_holds_under_shared_kem() {
    inside::the_binding_with_shared_kem_in_either_nesting();
}

/// One seed, one repeated state, an ML-KEM-768 dial and an ML-KEM-1024
/// dial: no coin in common under the wrapper; the same three blocks over
/// the generator alone.
#[test]
fn binding_separates_parameter_sets() {
    one_seed_two_parameter_sets();
}

/// A coin computed again is only ever the coin of an encapsulation to the
/// same recipient key, after the same recipient keys: every shipped
/// pattern, both roles, both parameter sets, pooled.
#[test]
fn repeated_coin_is_only_ever_to_the_same_key() {
    sweep::both_parameter_sets_all_fourteen_patterns_pooled();
}

/// The same sentence for sequences of provider calls that no handshake
/// makes and an application can.
#[test]
fn repeated_coin_at_the_provider_level() {
    sequences::provider_call_sequences_from_one_state();
}

// Group (ii): the one positive statement, and its condition on the seed.

/// The named threat end to end, and the half with the roles swapped
/// between the lives.
#[test]
fn sibling_with_a_learned_coin() {
    named_case_end_to_end();
    roles::dials_then_answers();
}

/// The mirror: an earlier responder answers a restored initiator as
/// another responder; and the half with the roles swapped.
#[test]
fn earlier_responder_with_a_learned_coin() {
    the_mirror_case();
    roles::answers_then_dials();
}

/// The condition "while the seed is secret".
#[test]
fn known_seed_makes_the_coin_a_check_value() {
    roles::with_a_known_seed_the_coin_is_a_check_value_for_weak_entropy();
}

// Group (iii): the rule holds under the wrapper. Each row runs its
// scenarios as they are, then again with one context given to every
// generator in both lives (which must change nothing), and checks that a
// context that differs between the lives gives other coins.

/// Coins of one life of a pqIKpsk1 responder under the wrapper.
fn ikpsk1_answer_life() -> Vec<Vec<u8>> {
    let t = Taps::default();
    answer(m2(9, 42, 0, &t), 31, 131, &t)
}

/// Coins of one life of a pqIKpsk1 initiator under the wrapper.
fn ikpsk1_dial_life() -> Vec<Vec<u8>> {
    let t = Taps::default();
    dial(m2(9, 42, 0, &t), 12, &t)
}

/// Coins of one life of a pqXX initiator under the wrapper, to message 1.
fn pqxx_dial_life() -> Vec<Vec<u8>> {
    let t = Taps::default();
    let _ = PqXX::initiator(m2(9, 42, 0, &t), PRO)
        .write_message_1(&[1u8; 8])
        .unwrap();
    draws(&t.coins)
}

/// Coins of one life of a pqXX responder under the wrapper, to message 2.
fn pqxx_answer_life() -> Vec<Vec<u8>> {
    let (m1, _i) = PqXX::initiator(plain(77), PRO)
        .write_message_1(&[1u8; 8])
        .unwrap();
    let t = Taps::default();
    let (_, r) = PqXX::responder(m2(9, 42, 0, &t), PRO)
        .read_message_1(&m1)
        .unwrap();
    let _ = r.write_message_2(static_key(12), &[2u8; 8]).unwrap();
    draws(&t.coins)
}

/// Coins of one life of a pqKN responder under the wrapper.
fn pqkn_answer_life() -> Vec<Vec<u8>> {
    let (m1, _i) = PqKN::initiator(plain(77), PRO, static_key(11))
        .unwrap()
        .write_message_1(&[1u8; 8])
        .unwrap();
    let t = Taps::default();
    let (_, r) = PqKN::responder(m2(9, 42, 0, &t), PRO, static_key(11).public_key().clone())
        .read_message_1(&m1)
        .unwrap();
    let _ = r.write_message_2(&[2u8; 8]).unwrap();
    draws(&t.coins)
}

/// Coins of one life of a pqNK responder under the wrapper.
fn pqnk_answer_life() -> Vec<Vec<u8>> {
    let r_pub = static_key(12).public_key().clone();
    let (m1, _i) = PqNK::initiator(plain(77), PRO, r_pub)
        .write_message_1(&[1u8; 8])
        .unwrap();
    let t = Taps::default();
    let (_, r) = PqNK::responder(m2(9, 42, 0, &t), PRO, static_key(12))
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let _ = r.write_message_2(&[2u8; 8]).unwrap();
    draws(&t.coins)
}

/// Coins of one life of a pqN sender under the wrapper.
fn pqn_send_life() -> Vec<Vec<u8>> {
    let t = Taps::default();
    let _ = PqNg::initiator(m2(9, 42, 0, &t), PRO, static_key(12).public_key().clone())
        .write_message_1(&[1u8; 8])
        .unwrap();
    draws(&t.coins)
}

/// Coins of one life of a pqKNpsk2 responder under the wrapper.
fn pqknpsk2_answer_life() -> Vec<Vec<u8>> {
    let (m1, _i) = forge::PqKNpsk2::initiator(plain(77), PRO, static_key(11))
        .unwrap()
        .write_message_1(&[1u8; 8])
        .unwrap();
    let t = Taps::default();
    let (_, r) =
        forge::PqKNpsk2::responder(m2(9, 42, 0, &t), PRO, static_key(11).public_key().clone())
            .read_message_1(&m1)
            .unwrap();
    let _ = r.write_message_2(&psk(), &[2u8; 8]).unwrap();
    draws(&t.coins)
}

/// Coins of one life of a classical generator alone, X25519, as the
/// initiator of XX (one block: its ephemeral scalar).
fn classical_dial_life() -> Vec<Vec<u8>> {
    let t = Taps::default();
    let p = EphemeralOnly::new(Tap {
        inner: hedged(&[9; 32], StdRng::seed_from_u64(42)),
        log: t.coins.clone(),
    });
    let _ = XX::initiator(p, PRO).write_message_1().unwrap();
    draws(&t.coins)
}

/// Coins of one life of a classical generator alone, X25519, as the
/// responder of KN (one block: its ephemeral scalar).
fn classical_answer_life() -> Vec<Vec<u8>> {
    use hiss::curve::x25519::SoftwareX25519PrivateKey as Sk;
    let i_s = || Sk::from_bytes([8; 32]);
    let (m1, _i) = KNp::initiator(plain(77), PRO, i_s())
        .unwrap()
        .write_message_1(&[1u8; 8])
        .unwrap();
    let t = Taps::default();
    let p = EphemeralOnly::new(Tap {
        inner: hedged(&[9; 32], StdRng::seed_from_u64(42)),
        log: t.coins.clone(),
    });
    let (_, r) = KNp::responder(p, PRO, i_s().public_key())
        .read_message_1(&m1)
        .unwrap();
    let _ = r.write_message_2(&[2u8; 8]).unwrap();
    draws(&t.coins)
}

/// The two controls of a group (iii) row, on one life of the repeated
/// party: the same context in both lives gives the same coins, and a
/// context that differs gives other coins, none in common.
fn context_controls(life: fn() -> Vec<Vec<u8>>) {
    let same = (
        with_life_context(b"the same in both lives", life),
        with_life_context(b"the same in both lives", life),
    );
    assert!(!same.0.is_empty());
    assert_eq!(same.0, same.1, "the same context: the same coins");
    let (a, b) = (
        with_life_context(b"boot 1", life),
        with_life_context(b"boot 2", life),
    );
    assert!(
        a.iter().all(|c| !b.contains(c)),
        "a context that differs: other coins"
    );
}

/// Runs `scenario` as it is, then with one context given to every
/// generator the harness builds, in both lives: what it asserts still holds.
fn as_is_and_under_the_same_context(scenario: fn()) {
    scenario();
    with_life_context(b"the same in both lives", scenario);
}

/// Examples 1 and 2: a recorded session presented again to a responder
/// and to an initiator whose whole state repeats, under the wrapper; pqXX
/// with the recorded messages 2 and 4; classical XX over `Hedged` alone;
/// and the recording presented by a party that holds the PSK and was sent
/// a coin, which is confirmed as the other party.
#[test]
fn rule_under_the_wrapper_recorded_session() {
    for scenario in [
        restored_responder_and_a_replay as fn(),
        restored_initiator_and_a_replayed_message_2,
        pqxx_restored_initiator_full_replay,
        classical_restored_initiator_replay,
        roles::the_same_party_with_a_recording_is_confirmed_under_the_wrapper,
    ] {
        as_is_and_under_the_same_context(scenario);
    }
    pqxx_context_controls();
    classical_context_controls();
    for life in [
        ikpsk1_answer_life as fn() -> Vec<Vec<u8>>,
        ikpsk1_dial_life,
        pqxx_dial_life,
        classical_dial_life,
    ] {
        context_controls(life);
    }
}

/// Examples 3, 4 and 5: another payload from a sender whose state repeats.
/// pqIKpsk1 initiator; pqN sender; classical N and K over `Hedged` alone;
/// pqIKpsk1 with both ends repeated, another prologue and another payload.
#[test]
fn rule_under_the_wrapper_another_payload() {
    for scenario in [
        initiator_repeats_other_payload as fn(),
        initiator_context_removes_the_reuse,
        one_way_pqn_sender_restored_reuses_its_whole_stream,
        one_way_classical_sender_restored_reuses_its_whole_stream,
        classical::one_way_k_sender_over_hedged_alone_with_context_controls,
        both_ends_repeat_another_payload_whole_session_on_old_keys,
        both_ends::other_prologue_and_payload_same_transport_keys,
    ] {
        as_is_and_under_the_same_context(scenario);
    }
    for life in [
        ikpsk1_dial_life as fn() -> Vec<Vec<u8>>,
        pqn_send_life,
        classical_dial_life,
    ] {
        context_controls(life);
    }
}

/// Examples 6, 7 and 8: the recorded `e` in another first message. pqKN,
/// pqXX, pqIN, and classical XX over `Hedged` alone.
#[test]
fn rule_under_the_wrapper_recorded_e_in_another_first_message() {
    for scenario in [
        pqkn_restored_responder_vouches_for_a_payload_never_sent as fn(),
        pqxx_restored_responder_recorded_e_other_payload,
        pqin_restored_responder_spliced_payload_and_spliced_static,
        classical_restored_responder_recorded_e_other_payload,
    ] {
        as_is_and_under_the_same_context(scenario);
    }
    for life in [
        pqkn_answer_life as fn() -> Vec<Vec<u8>>,
        pqxx_answer_life,
        classical_answer_life,
    ] {
        context_controls(life);
    }
}

/// Example 11, its X25519 half: classical KN over `Hedged` alone, the
/// recorded `e` with its unused high bit flipped.
#[test]
fn rule_under_the_wrapper_reencoded_ephemeral() {
    as_is_and_under_the_same_context(
        classical::reencoded_ephemeral_over_hedged_alone_with_context_controls,
    );
    context_controls(classical_answer_life);
}

/// Example 9: custom pqKNpsk2, pqKNpsk0 and pqKNpsk1.
#[test]
fn rule_under_the_wrapper_custom_psk() {
    for scenario in [
        forge::pqknpsk2_under_m1_m2_payload_under_a_public_key_is_spliced_by_nobody as fn(),
        forge::pqknpsk0_under_m1_m2_psk_holder_splices_the_first_payload,
        splice::pqknpsk1_under_m1_m2_psk_holder_splices_the_first_payload,
    ] {
        as_is_and_under_the_same_context(scenario);
    }
    context_controls(pqknpsk2_answer_life);
}

/// Example 10: a first message written anew around the recorded `e`. pqNK
/// and pqIK, a party with no key; pqIKpsk1, a holder of the PSK with no
/// private key and no coin.
#[test]
fn rule_under_the_wrapper_first_message_written_anew() {
    for scenario in [
        skem_first_patterns_a_stranger_writes_around_a_recorded_e as fn(),
        splice::pqikpsk1_psk_holder_writes_around_a_recorded_e,
    ] {
        as_is_and_under_the_same_context(scenario);
    }
    for life in [pqnk_answer_life as fn() -> Vec<Vec<u8>>, ikpsk1_answer_life] {
        context_controls(life);
    }
}

/// The payload as context, and any other context that is equal in both
/// lives: the same payload gives the same message and the same accepted
/// recording.
#[test]
fn same_context_changes_nothing() {
    // The payload as context (it is the same payload in both lives).
    restored_initiator_and_a_replayed_message_2();
    // A context equal in both lives, pqXX and classical XX.
    pqxx_context_controls();
    classical_context_controls();
    // Every generator given one context in both lives: pqN and the
    // restored pqXX initiator run as without it.
    with_life_context(
        b"the same in both lives",
        one_way_pqn_sender_restored_reuses_its_whole_stream,
    );
    with_life_context(
        b"the same in both lives",
        pqxx_restored_initiator_full_replay,
    );
}

/// Seed and entropy known, no PSK and no private key: a low-entropy
/// context is recovered from message 1's ephemeral key, from its `skem`
/// ciphertext, and from message 2's `ekem` ciphertext; with no context
/// the first two do not depend on the payload.
#[test]
fn secret_context_is_checkable_on_the_wire() {
    payload_context_is_guessable_from_e();
    secret_context_check_values_and_controls();
    responder_secret_context_is_checkable_from_message_2();
}

/// pqXX's `e` repeats with the state, and does not across two contexts;
/// control without a context: equal.
#[test]
fn opening_ephemeral_follows_the_context() {
    // pqXX: `e` is the first thing drawn and nothing is known yet, so under
    // a repeated state the ephemeral repeats unless the application gave the
    // generator a context of its own.
    let xx_e = |context: Option<&[u8]>| {
        let t = Taps::default();
        let mut hedged = hedged(
            &[9; 32],
            Tap {
                inner: StdRng::seed_from_u64(42),
                log: t.entropy.clone(),
            },
        );
        if let Some(c) = context {
            hedged = hedged.with_context(c);
        }
        let coins = t.coins.clone();
        let p = HedgedKem::new(hedged, move |h| {
            EphemeralOnly::new(Tap {
                inner: h,
                log: coins,
            })
        });
        let (_m1, _hs) = PqXX::initiator(p, PRO).write_message_1(&[0u8; 8]).unwrap();
        draws(&t.coins)
    };
    assert_eq!(xx_e(None), xx_e(None), "pqXX: e repeats with the state");
    assert_ne!(xx_e(Some(b"to alice")), xx_e(Some(b"to bob")));
    assert_eq!(xx_e(Some(b"to alice")), xx_e(Some(b"to alice")));
}

// The wrapper's own mechanics.

/// What the check counts is bytes drawn during the call, not that those
/// bytes became the coin.
#[test]
fn draw_ahead_provider_passes_the_check() {
    a_provider_that_draws_ahead_passes_the_check();
}

/// A coin an inner provider draws inside another call, or in a call made
/// on the inner provider directly, is not bound to a key: with a test
/// provider that encapsulates inside `generate_static_key` and in a method
/// of its own, and with `EphemeralOnly` through `get_mut`.
#[test]
fn coin_drawn_inside_another_call_is_not_bound() {
    sweep::a_coin_drawn_inside_a_static_key_generation_is_not_bound();
    through_get_mut::an_encapsulation_on_the_inner_provider_through_get_mut();
}

/// What is drawn during an `encapsulate` call is bound to the key the call
/// was given, whatever key the inner provider encapsulates to.
#[test]
fn second_encapsulation_inside_encapsulate_follows_the_call() {
    inside::a_coin_drawn_inside_encapsulate_for_another_key_follows_the_key_the_call_was_given();
}

/// The offset of a block is kept apart from the counter.
#[test]
fn offset_separates_d_from_z() {
    offset_separates_d_from_z_run();
}

/// An inner provider that, during the wrapped call, sets the count of
/// bytes drawn past 2^32 - 1 through the test hook, then draws as
/// `EphemeralOnly` does.
struct Overrun {
    generator: Hedged<StdRng>,
    at: Option<u64>,
}

impl Overrun {
    fn soft(&mut self) -> EphemeralOnly<&mut Hedged<StdRng>> {
        if let Some(count) = self.at {
            self.generator.set_drawn_for_test(count);
        }
        EphemeralOnly::new(&mut self.generator)
    }
}

impl CryptoKeyProvider<MlKem1024> for Overrun {
    type Error = hiss::curve::mlkem::Error;
    type PrivateKey = MlKem1024PrivateKey;
    fn public_key(&self, key: &MlKem1024PrivateKey) -> Result<MlKem1024PublicKey, Self::Error> {
        Ok(key.public_key().clone())
    }
    fn generate_static_key(&mut self) -> Result<MlKem1024PrivateKey, Self::Error> {
        CryptoKeyProvider::<MlKem1024>::generate_static_key(&mut self.soft())
    }
    fn generate_ephemeral_key(&mut self) -> Result<MlKem1024PrivateKey, Self::Error> {
        CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut self.soft())
    }
}

impl KemProvider<MlKem1024> for Overrun {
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
        KemProvider::<MlKem1024>::encapsulate(&mut self.soft(), peer)
    }
    fn decapsulate(
        &self,
        key: &MlKem1024PrivateKey,
        ct: &<MlKem1024 as KemCurve>::Ciphertext,
    ) -> Result<<MlKem1024 as KemCurve>::SharedSecret, Self::Error> {
        KemProvider::<MlKem1024>::decapsulate(&plain(0), key, ct)
    }
}

/// A block whose offset does not fit its four bytes marks the call, and
/// the wrapped call returns `NotBound`; a count that still fits passes.
#[test]
fn offset_overrun_is_not_bound() {
    let peer = static_key(31).public_key().clone();
    let provider = |at: Option<u64>| {
        HedgedKem::new(
            hedged(&[9; 32], StdRng::seed_from_u64(42)),
            move |generator| Overrun { generator, at },
        )
    };
    let past = Some(u64::from(u32::MAX) + 1);
    let mut p = provider(past);
    assert!(matches!(
        KemProvider::<MlKem1024>::encapsulate(&mut p, &peer),
        Err(HedgedKemError::NotBound)
    ));
    assert!(matches!(
        CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut p),
        Err(HedgedKemError::NotBound)
    ));
    assert!(matches!(
        CryptoKeyProvider::<MlKem1024>::generate_static_key(&mut p),
        Err(HedgedKemError::NotBound)
    ));
    // The last offset that fits, and no hook at all: bound.
    let mut p = provider(Some(u64::from(u32::MAX)));
    assert!(KemProvider::<MlKem1024>::encapsulate(&mut p, &peer).is_ok());
    let mut p = provider(None);
    assert!(KemProvider::<MlKem1024>::encapsulate(&mut p, &peer).is_ok());
    assert!(CryptoKeyProvider::<MlKem1024>::generate_ephemeral_key(&mut p).is_ok());
}

/// SHA-512 of `bytes`, as hex.
fn digest(bytes: &[u8]) -> String {
    use cryptoxide::hashing::sha2::Sha512 as Digest;
    hex::encode(Digest::new().update(bytes).finalize())
}

/// The handshake lock: pqIKpsk1 over both parameter sets, both sides under
/// the wrapper, each with a fixed seed, scripted reads of its source and a
/// counter of its own from 0, and static keys from fixed seeds. Messages 1
/// and 2 are pinned by digest: a change to the derivation, the binding or
/// the draws of a handshake moves them. Nothing here depends on a
/// generator outside this crate.
#[test]
fn handshake_lock() {
    let side = |seed: u8, reads: &[u8]| {
        let script = Script(reads.iter().map(|b| [*b; 32]).collect());
        HedgedKem::new(hedged(&[seed; 32], script), EphemeralOnly::new)
    };
    macro_rules! lock {
        ($pattern:ident, $key:ident, $msg1:literal, $msg2:literal) => {{
            let r_s = $key::from_seed(&[0x12; 64]).unwrap();
            let r_pub = r_s.public_key().clone();
            let (msg1, ini) = $pattern::initiator(side(1, &[0xa0, 0xa1, 0xa2]), PRO, r_pub)
                .write_message_1($key::from_seed(&[0x11; 64]).unwrap(), &psk(), &TS)
                .unwrap();
            let (_, rs2) = $pattern::responder(side(2, &[0xb0, 0xb1]), PRO, r_s)
                .unwrap()
                .read_message_1(&msg1, &psk())
                .unwrap();
            let (msg2, _pending) = rs2.write_message_2().unwrap();
            assert!(ini.read_message_2(&msg2).is_ok());
            assert_eq!(digest(&msg1), $msg1);
            assert_eq!(digest(&msg2), $msg2);
        }};
    }
    lock!(
        PqIKpsk1,
        MlKem1024PrivateKey,
        "5613ee8b692bf6ddf37bb788aaee3e3396e64a71164a62451a6da6a1049352bc780662e0ebeb9b39a5c27622f4beaa24a081a63d06dbefa75ca99bf2cd7ed5a1",
        "7c9fe1a528912d56a5e729dcfbfaee81e08ba0f997e670be42e20c38ddadd6b51f6067cfd4665a40e599f83ca40f4549a2f1a9188dde81094803e3b863d82c8e"
    );
    lock!(
        PqIKpsk1S,
        MlKem768PrivateKey,
        "e061ec72047a786d9a9deb0f7e46977a1c02fbfbb53f1e31de8f00b120a74d5866f35152260447d4a8c06a1e3f422c45041a99f89c54035a0251f38e17801143",
        "33d1632f6247daf9f56b4d17b2ed6a17c29eaad17ef376dffd393b8f097b402dd651988ff3348231f261ae3e24ca3b9611a394bbe1d33f71d044c9d0d3182ddb"
    );
}
