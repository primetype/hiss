//! Replay freshness for every shipped PQNoise pattern — the property hiss's
//! own-freshness rule exists for.
//!
//! * **Responder side**: one initiator message 1, replayed to two responder
//!   instances with different RNGs. The responders' first encrypted output
//!   (the payload and tag of message 2 — and, for a two-message pattern,
//!   their first transport record) must differ: no responder key is
//!   determined by the initiator's message alone.
//! * **Initiator side**: two initiator instances with different RNGs,
//!   facing a responder that repeats its coins. The initiators' first
//!   encrypted output after message 2 (message 3, or their first transport
//!   record) must differ; and message 2 of one session, replayed into the
//!   other, must be refused (its tag covers the initiator's own fresh
//!   material).
//!
//! `pqN` is one-way: its recipient never sends (it gets a receive-only
//! transport, pinned by a compile-fail test), so a replayed `pqN` message
//! repeats a decryption and no encryption — there is nothing to reuse.

use hiss::noise::{ChaChaPoly, MlKem768, Sha256};
use hiss::provider::{CryptoKeyProvider, EphemeralOnly};
use hiss::psk::Psk;
use rand::SeedableRng;
use rand::rngs::StdRng;

hiss::noise! { pub PqNN as "pqNN"<MlKem768, ChaChaPoly, Sha256> { -> e [8] <- ekem [8] } }
hiss::noise! { pub PqNK as "pqNK"<MlKem768, ChaChaPoly, Sha256> { <- s ... -> skem, e [8] <- ekem [8] } }
hiss::noise! { pub PqNX as "pqNX"<MlKem768, ChaChaPoly, Sha256> { -> e [8] <- ekem, s [8] -> skem [8] } }
hiss::noise! { pub PqKN as "pqKN"<MlKem768, ChaChaPoly, Sha256> { -> s ... -> e [8] <- ekem, skem [8] } }
hiss::noise! { pub PqKK as "pqKK"<MlKem768, ChaChaPoly, Sha256> { -> s <- s ... -> skem, e [8] <- ekem, skem [8] } }
hiss::noise! { pub PqKX as "pqKX"<MlKem768, ChaChaPoly, Sha256> { -> s ... -> e [8] <- ekem, skem, s [8] -> skem [8] } }
hiss::noise! { pub PqXN as "pqXN"<MlKem768, ChaChaPoly, Sha256> { -> e [8] <- ekem [8] -> s [8] <- skem [8] } }
hiss::noise! { pub PqXK as "pqXK"<MlKem768, ChaChaPoly, Sha256> { <- s ... -> skem, e [8] <- ekem [8] -> s [8] <- skem [8] } }
hiss::noise! { pub PqXX as "pqXX"<MlKem768, ChaChaPoly, Sha256> { -> e [8] <- ekem, s [8] -> skem, s [8] <- skem [8] } }
hiss::noise! { pub PqIN as "pqIN"<MlKem768, ChaChaPoly, Sha256> { -> e, s [8] <- ekem, skem [8] } }
hiss::noise! { pub PqIK as "pqIK"<MlKem768, ChaChaPoly, Sha256> { <- s ... -> skem, e, s [8] <- ekem, skem [8] } }
hiss::noise! { pub PqIX as "pqIX"<MlKem768, ChaChaPoly, Sha256> { -> e, s [8] <- ekem, skem, s [8] -> skem [8] } }
hiss::noise! { pub PqIKpsk1 as "pqIKpsk1"<MlKem768, ChaChaPoly, Sha256> { <- s ... -> skem, e, s, psk [8] <- ekem, skem [8] } }

const PRO: &[u8] = b"replay";
const P: [u8; 8] = [0x42; 8];
/// Seeds of the two static key pairs; the RNG seeds of instances differ
/// from these and from each other.
const I_STATIC: u64 = 900;
const R_STATIC: u64 = 901;

type Prov = EphemeralOnly<StdRng>;
type Priv = hiss::curve::mlkem::MlKem768PrivateKey;
type Pub = hiss::curve::mlkem::MlKem768PublicKey;

fn prov(seed: u64) -> Prov {
    EphemeralOnly::new(StdRng::seed_from_u64(seed))
}
fn st(seed: u64) -> Priv {
    CryptoKeyProvider::<MlKem768>::generate_static_key(&mut prov(seed)).unwrap()
}
fn i_s() -> Priv {
    st(I_STATIC)
}
fn r_s() -> Priv {
    st(R_STATIC)
}
fn i_pub() -> Pub {
    i_s().public_key().clone()
}
fn r_pub() -> Pub {
    r_s().public_key().clone()
}
fn psk() -> Psk {
    Psk::from_bytes([3; 32])
}

/// The encrypted payload and tag closing a message.
fn tail(m: &[u8]) -> Vec<u8> {
    m[m.len() - 24..].to_vec()
}

fn record<F: FnOnce(&[u8], &mut [u8]) -> usize>(send: F) -> Vec<u8> {
    let mut wire = [0u8; 64];
    let n = send(b"same plaintext", &mut wire);
    wire[..n].to_vec()
}

/// One pattern's three replay probes.
struct Probes {
    /// Initiator message 1 from an instance with RNG `seed`.
    msg1: fn(u64) -> Vec<u8>,
    /// A responder instance with RNG `seed` reads `msg1`; its first
    /// encrypted outputs, one entry per encryption (each compared on its
    /// own, so a repeat in one cannot hide behind a difference in another).
    responder_out: fn(&[u8], u64) -> Vec<Vec<u8>>,
    /// Initiator with RNG `i`, responder with RNG `r`: message 2, and the
    /// initiator's first encrypted output after reading it.
    initiator_out: fn(u64, u64) -> (Vec<u8>, Vec<u8>),
    /// Initiator with RNG `i` writes message 1, then reads `msg2`: whether
    /// it accepts.
    accepts_msg2: fn(u64, &[u8]) -> bool,
}

fn check(name: &str, p: Probes) {
    let m1 = (p.msg1)(1);
    let (a, b) = ((p.responder_out)(&m1, 10), (p.responder_out)(&m1, 11));
    assert_eq!(a.len(), b.len());
    for (k, (x, y)) in a.iter().zip(&b).enumerate() {
        assert_ne!(
            x, y,
            "{name}: replayed message 1 gave two responders the same keystream \
             (encryption {k})"
        );
    }
    let (m2_a, out_a) = (p.initiator_out)(2, 20);
    let (_, out_b) = (p.initiator_out)(3, 20);
    assert_ne!(
        out_a, out_b,
        "{name}: a responder repeating its coins gave two initiators the same keystream"
    );
    assert!(
        (p.accepts_msg2)(2, &m2_a),
        "{name}: control — the genuine message 2 must be accepted"
    );
    assert!(
        !(p.accepts_msg2)(3, &m2_a),
        "{name}: message 2 replayed into another initiator session was accepted"
    );
}

#[test]
fn pq_nn() {
    check(
        "pqNN",
        Probes {
            msg1: |s| {
                PqNN::initiator(prov(s), PRO)
                    .write_message_1(&P)
                    .unwrap()
                    .0
                    .to_vec()
            },
            responder_out: |m1, s| {
                let (_, rs) = PqNN::responder(prov(s), PRO)
                    .read_message_1(m1.try_into().unwrap())
                    .unwrap();
                let (m2, mut t) = rs.write_message_2(&P).unwrap();
                vec![tail(&m2), record(|p, o| t.send(p, o).unwrap())]
            },
            initiator_out: |i, r| {
                let (m1, hs) = PqNN::initiator(prov(i), PRO).write_message_1(&P).unwrap();
                let (_, rs) = PqNN::responder(prov(r), PRO).read_message_1(&m1).unwrap();
                let (m2, _) = rs.write_message_2(&P).unwrap();
                let (_, mut t) = hs.read_message_2(&m2).unwrap();
                (m2.to_vec(), record(|p, o| t.send(p, o).unwrap()))
            },
            accepts_msg2: |i, m2| {
                let (_, hs) = PqNN::initiator(prov(i), PRO).write_message_1(&P).unwrap();
                hs.read_message_2(m2.try_into().unwrap()).is_ok()
            },
        },
    );
}

#[test]
fn pq_nk() {
    check(
        "pqNK",
        Probes {
            msg1: |s| {
                PqNK::initiator(prov(s), PRO, r_pub())
                    .write_message_1(&P)
                    .unwrap()
                    .0
                    .to_vec()
            },
            responder_out: |m1, s| {
                let (_, rs) = PqNK::responder(prov(s), PRO, r_s())
                    .unwrap()
                    .read_message_1(m1.try_into().unwrap())
                    .unwrap();
                let (m2, mut t) = rs.write_message_2(&P).unwrap();
                vec![tail(&m2), record(|p, o| t.send(p, o).unwrap())]
            },
            initiator_out: |i, r| {
                let (m1, hs) = PqNK::initiator(prov(i), PRO, r_pub())
                    .write_message_1(&P)
                    .unwrap();
                let (_, rs) = PqNK::responder(prov(r), PRO, r_s())
                    .unwrap()
                    .read_message_1(&m1)
                    .unwrap();
                let (m2, _) = rs.write_message_2(&P).unwrap();
                let (_, mut t) = hs.read_message_2(&m2).unwrap();
                (m2.to_vec(), record(|p, o| t.send(p, o).unwrap()))
            },
            accepts_msg2: |i, m2| {
                let (_, hs) = PqNK::initiator(prov(i), PRO, r_pub())
                    .write_message_1(&P)
                    .unwrap();
                hs.read_message_2(m2.try_into().unwrap()).is_ok()
            },
        },
    );
}

#[test]
fn pq_nx() {
    check(
        "pqNX",
        Probes {
            msg1: |s| {
                PqNX::initiator(prov(s), PRO)
                    .write_message_1(&P)
                    .unwrap()
                    .0
                    .to_vec()
            },
            responder_out: |m1, s| {
                let (_, rs) = PqNX::responder(prov(s), PRO)
                    .read_message_1(m1.try_into().unwrap())
                    .unwrap();
                vec![tail(&rs.write_message_2(r_s(), &P).unwrap().0)]
            },
            initiator_out: |i, r| {
                let (m1, hs) = PqNX::initiator(prov(i), PRO).write_message_1(&P).unwrap();
                let (_, rs) = PqNX::responder(prov(r), PRO).read_message_1(&m1).unwrap();
                let (m2, _) = rs.write_message_2(r_s(), &P).unwrap();
                let (_, hs) = hs.read_message_2(&m2).unwrap();
                (m2.to_vec(), tail(&hs.write_message_3(&P).unwrap().0))
            },
            accepts_msg2: |i, m2| {
                let (_, hs) = PqNX::initiator(prov(i), PRO).write_message_1(&P).unwrap();
                hs.read_message_2(m2.try_into().unwrap()).is_ok()
            },
        },
    );
}

#[test]
fn pq_kn() {
    check(
        "pqKN",
        Probes {
            msg1: |s| {
                PqKN::initiator(prov(s), PRO, i_s())
                    .unwrap()
                    .write_message_1(&P)
                    .unwrap()
                    .0
                    .to_vec()
            },
            responder_out: |m1, s| {
                let (_, rs) = PqKN::responder(prov(s), PRO, i_pub())
                    .read_message_1(m1.try_into().unwrap())
                    .unwrap();
                let (m2, mut t) = rs.write_message_2(&P).unwrap();
                vec![tail(&m2), record(|p, o| t.send(p, o).unwrap())]
            },
            initiator_out: |i, r| {
                let (m1, hs) = PqKN::initiator(prov(i), PRO, i_s())
                    .unwrap()
                    .write_message_1(&P)
                    .unwrap();
                let (_, rs) = PqKN::responder(prov(r), PRO, i_pub())
                    .read_message_1(&m1)
                    .unwrap();
                let (m2, _) = rs.write_message_2(&P).unwrap();
                let (_, mut t) = hs.read_message_2(&m2).unwrap();
                (m2.to_vec(), record(|p, o| t.send(p, o).unwrap()))
            },
            accepts_msg2: |i, m2| {
                let (_, hs) = PqKN::initiator(prov(i), PRO, i_s())
                    .unwrap()
                    .write_message_1(&P)
                    .unwrap();
                hs.read_message_2(m2.try_into().unwrap()).is_ok()
            },
        },
    );
}

#[test]
fn pq_kk() {
    check(
        "pqKK",
        Probes {
            msg1: |s| {
                PqKK::initiator(prov(s), PRO, i_s(), r_pub())
                    .unwrap()
                    .write_message_1(&P)
                    .unwrap()
                    .0
                    .to_vec()
            },
            responder_out: |m1, s| {
                let (_, rs) = PqKK::responder(prov(s), PRO, i_pub(), r_s())
                    .unwrap()
                    .read_message_1(m1.try_into().unwrap())
                    .unwrap();
                let (m2, mut t) = rs.write_message_2(&P).unwrap();
                vec![tail(&m2), record(|p, o| t.send(p, o).unwrap())]
            },
            initiator_out: |i, r| {
                let (m1, hs) = PqKK::initiator(prov(i), PRO, i_s(), r_pub())
                    .unwrap()
                    .write_message_1(&P)
                    .unwrap();
                let (_, rs) = PqKK::responder(prov(r), PRO, i_pub(), r_s())
                    .unwrap()
                    .read_message_1(&m1)
                    .unwrap();
                let (m2, _) = rs.write_message_2(&P).unwrap();
                let (_, mut t) = hs.read_message_2(&m2).unwrap();
                (m2.to_vec(), record(|p, o| t.send(p, o).unwrap()))
            },
            accepts_msg2: |i, m2| {
                let (_, hs) = PqKK::initiator(prov(i), PRO, i_s(), r_pub())
                    .unwrap()
                    .write_message_1(&P)
                    .unwrap();
                hs.read_message_2(m2.try_into().unwrap()).is_ok()
            },
        },
    );
}

#[test]
fn pq_kx() {
    check(
        "pqKX",
        Probes {
            msg1: |s| {
                PqKX::initiator(prov(s), PRO, i_s())
                    .unwrap()
                    .write_message_1(&P)
                    .unwrap()
                    .0
                    .to_vec()
            },
            responder_out: |m1, s| {
                let (_, rs) = PqKX::responder(prov(s), PRO, i_pub())
                    .read_message_1(m1.try_into().unwrap())
                    .unwrap();
                vec![tail(&rs.write_message_2(r_s(), &P).unwrap().0)]
            },
            initiator_out: |i, r| {
                let (m1, hs) = PqKX::initiator(prov(i), PRO, i_s())
                    .unwrap()
                    .write_message_1(&P)
                    .unwrap();
                let (_, rs) = PqKX::responder(prov(r), PRO, i_pub())
                    .read_message_1(&m1)
                    .unwrap();
                let (m2, _) = rs.write_message_2(r_s(), &P).unwrap();
                let (_, hs) = hs.read_message_2(&m2).unwrap();
                (m2.to_vec(), tail(&hs.write_message_3(&P).unwrap().0))
            },
            accepts_msg2: |i, m2| {
                let (_, hs) = PqKX::initiator(prov(i), PRO, i_s())
                    .unwrap()
                    .write_message_1(&P)
                    .unwrap();
                hs.read_message_2(m2.try_into().unwrap()).is_ok()
            },
        },
    );
}

#[test]
fn pq_xn() {
    check(
        "pqXN",
        Probes {
            msg1: |s| {
                PqXN::initiator(prov(s), PRO)
                    .write_message_1(&P)
                    .unwrap()
                    .0
                    .to_vec()
            },
            responder_out: |m1, s| {
                let (_, rs) = PqXN::responder(prov(s), PRO)
                    .read_message_1(m1.try_into().unwrap())
                    .unwrap();
                vec![tail(&rs.write_message_2(&P).unwrap().0)]
            },
            initiator_out: |i, r| {
                let (m1, hs) = PqXN::initiator(prov(i), PRO).write_message_1(&P).unwrap();
                let (_, rs) = PqXN::responder(prov(r), PRO).read_message_1(&m1).unwrap();
                let (m2, _) = rs.write_message_2(&P).unwrap();
                let (_, hs) = hs.read_message_2(&m2).unwrap();
                (m2.to_vec(), tail(&hs.write_message_3(i_s(), &P).unwrap().0))
            },
            accepts_msg2: |i, m2| {
                let (_, hs) = PqXN::initiator(prov(i), PRO).write_message_1(&P).unwrap();
                hs.read_message_2(m2.try_into().unwrap()).is_ok()
            },
        },
    );
}

#[test]
fn pq_xk() {
    check(
        "pqXK",
        Probes {
            msg1: |s| {
                PqXK::initiator(prov(s), PRO, r_pub())
                    .write_message_1(&P)
                    .unwrap()
                    .0
                    .to_vec()
            },
            responder_out: |m1, s| {
                let (_, rs) = PqXK::responder(prov(s), PRO, r_s())
                    .unwrap()
                    .read_message_1(m1.try_into().unwrap())
                    .unwrap();
                vec![tail(&rs.write_message_2(&P).unwrap().0)]
            },
            initiator_out: |i, r| {
                let (m1, hs) = PqXK::initiator(prov(i), PRO, r_pub())
                    .write_message_1(&P)
                    .unwrap();
                let (_, rs) = PqXK::responder(prov(r), PRO, r_s())
                    .unwrap()
                    .read_message_1(&m1)
                    .unwrap();
                let (m2, _) = rs.write_message_2(&P).unwrap();
                let (_, hs) = hs.read_message_2(&m2).unwrap();
                (m2.to_vec(), tail(&hs.write_message_3(i_s(), &P).unwrap().0))
            },
            accepts_msg2: |i, m2| {
                let (_, hs) = PqXK::initiator(prov(i), PRO, r_pub())
                    .write_message_1(&P)
                    .unwrap();
                hs.read_message_2(m2.try_into().unwrap()).is_ok()
            },
        },
    );
}

#[test]
fn pq_xx() {
    check(
        "pqXX",
        Probes {
            msg1: |s| {
                PqXX::initiator(prov(s), PRO)
                    .write_message_1(&P)
                    .unwrap()
                    .0
                    .to_vec()
            },
            responder_out: |m1, s| {
                let (_, rs) = PqXX::responder(prov(s), PRO)
                    .read_message_1(m1.try_into().unwrap())
                    .unwrap();
                vec![tail(&rs.write_message_2(r_s(), &P).unwrap().0)]
            },
            initiator_out: |i, r| {
                let (m1, hs) = PqXX::initiator(prov(i), PRO).write_message_1(&P).unwrap();
                let (_, rs) = PqXX::responder(prov(r), PRO).read_message_1(&m1).unwrap();
                let (m2, _) = rs.write_message_2(r_s(), &P).unwrap();
                let (_, hs) = hs.read_message_2(&m2).unwrap();
                (m2.to_vec(), tail(&hs.write_message_3(i_s(), &P).unwrap().0))
            },
            accepts_msg2: |i, m2| {
                let (_, hs) = PqXX::initiator(prov(i), PRO).write_message_1(&P).unwrap();
                hs.read_message_2(m2.try_into().unwrap()).is_ok()
            },
        },
    );
}

#[test]
fn pq_in() {
    check(
        "pqIN",
        Probes {
            msg1: |s| {
                PqIN::initiator(prov(s), PRO)
                    .write_message_1(i_s(), &P)
                    .unwrap()
                    .0
                    .to_vec()
            },
            responder_out: |m1, s| {
                let (_, rs) = PqIN::responder(prov(s), PRO)
                    .read_message_1(m1.try_into().unwrap())
                    .unwrap();
                let (m2, mut t) = rs.write_message_2(&P).unwrap();
                vec![tail(&m2), record(|p, o| t.send(p, o).unwrap())]
            },
            initiator_out: |i, r| {
                let (m1, hs) = PqIN::initiator(prov(i), PRO)
                    .write_message_1(i_s(), &P)
                    .unwrap();
                let (_, rs) = PqIN::responder(prov(r), PRO).read_message_1(&m1).unwrap();
                let (m2, _) = rs.write_message_2(&P).unwrap();
                let (_, mut t) = hs.read_message_2(&m2).unwrap();
                (m2.to_vec(), record(|p, o| t.send(p, o).unwrap()))
            },
            accepts_msg2: |i, m2| {
                let (_, hs) = PqIN::initiator(prov(i), PRO)
                    .write_message_1(i_s(), &P)
                    .unwrap();
                hs.read_message_2(m2.try_into().unwrap()).is_ok()
            },
        },
    );
}

#[test]
fn pq_ik() {
    check(
        "pqIK",
        Probes {
            msg1: |s| {
                PqIK::initiator(prov(s), PRO, r_pub())
                    .write_message_1(i_s(), &P)
                    .unwrap()
                    .0
                    .to_vec()
            },
            responder_out: |m1, s| {
                let (_, rs) = PqIK::responder(prov(s), PRO, r_s())
                    .unwrap()
                    .read_message_1(m1.try_into().unwrap())
                    .unwrap();
                let (m2, mut t) = rs.write_message_2(&P).unwrap();
                vec![tail(&m2), record(|p, o| t.send(p, o).unwrap())]
            },
            initiator_out: |i, r| {
                let (m1, hs) = PqIK::initiator(prov(i), PRO, r_pub())
                    .write_message_1(i_s(), &P)
                    .unwrap();
                let (_, rs) = PqIK::responder(prov(r), PRO, r_s())
                    .unwrap()
                    .read_message_1(&m1)
                    .unwrap();
                let (m2, _) = rs.write_message_2(&P).unwrap();
                let (_, mut t) = hs.read_message_2(&m2).unwrap();
                (m2.to_vec(), record(|p, o| t.send(p, o).unwrap()))
            },
            accepts_msg2: |i, m2| {
                let (_, hs) = PqIK::initiator(prov(i), PRO, r_pub())
                    .write_message_1(i_s(), &P)
                    .unwrap();
                hs.read_message_2(m2.try_into().unwrap()).is_ok()
            },
        },
    );
}

#[test]
fn pq_ix() {
    check(
        "pqIX",
        Probes {
            msg1: |s| {
                PqIX::initiator(prov(s), PRO)
                    .write_message_1(i_s(), &P)
                    .unwrap()
                    .0
                    .to_vec()
            },
            responder_out: |m1, s| {
                let (_, rs) = PqIX::responder(prov(s), PRO)
                    .read_message_1(m1.try_into().unwrap())
                    .unwrap();
                vec![tail(&rs.write_message_2(r_s(), &P).unwrap().0)]
            },
            initiator_out: |i, r| {
                let (m1, hs) = PqIX::initiator(prov(i), PRO)
                    .write_message_1(i_s(), &P)
                    .unwrap();
                let (_, rs) = PqIX::responder(prov(r), PRO).read_message_1(&m1).unwrap();
                let (m2, _) = rs.write_message_2(r_s(), &P).unwrap();
                let (_, hs) = hs.read_message_2(&m2).unwrap();
                (m2.to_vec(), tail(&hs.write_message_3(&P).unwrap().0))
            },
            accepts_msg2: |i, m2| {
                let (_, hs) = PqIX::initiator(prov(i), PRO)
                    .write_message_1(i_s(), &P)
                    .unwrap();
                hs.read_message_2(m2.try_into().unwrap()).is_ok()
            },
        },
    );
}

#[test]
fn pq_ikpsk1() {
    check(
        "pqIKpsk1",
        Probes {
            msg1: |s| {
                PqIKpsk1::initiator(prov(s), PRO, r_pub())
                    .write_message_1(i_s(), &psk(), &P)
                    .unwrap()
                    .0
                    .to_vec()
            },
            responder_out: |m1, s| {
                let (_, rs) = PqIKpsk1::responder(prov(s), PRO, r_s())
                    .unwrap()
                    .read_message_1(m1.try_into().unwrap(), &psk())
                    .unwrap();
                let (m2, mut t) = rs.write_message_2(&P).unwrap();
                vec![tail(&m2), record(|p, o| t.send(p, o).unwrap())]
            },
            initiator_out: |i, r| {
                let (m1, hs) = PqIKpsk1::initiator(prov(i), PRO, r_pub())
                    .write_message_1(i_s(), &psk(), &P)
                    .unwrap();
                let (_, rs) = PqIKpsk1::responder(prov(r), PRO, r_s())
                    .unwrap()
                    .read_message_1(&m1, &psk())
                    .unwrap();
                let (m2, _) = rs.write_message_2(&P).unwrap();
                let (_, mut t) = hs.read_message_2(&m2).unwrap();
                (m2.to_vec(), record(|p, o| t.send(p, o).unwrap()))
            },
            accepts_msg2: |i, m2| {
                let (_, hs) = PqIKpsk1::initiator(prov(i), PRO, r_pub())
                    .write_message_1(i_s(), &psk(), &P)
                    .unwrap();
                hs.read_message_2(m2.try_into().unwrap()).is_ok()
            },
        },
    );
}
