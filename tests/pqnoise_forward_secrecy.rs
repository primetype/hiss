//! The forward-secrecy table of `docs/pqnoise.md` (§ Forward secrecy of
//! payloads sent to an unproven peer), pinned row by row, and its footnote
//! on which payloads travel in clear.
//!
//! **Weak forward secrecy** (second column). A forger F plays the peer's
//! role knowing only the impersonated peer P's *public* static key (F's
//! provider reports `pk_P` as the public half of F's own static). The
//! honest party V runs the generated API against it and sends a secret.
//! "Later compromise" is an honest instance that holds `sk_P` and F's coins:
//! if the messages it writes are byte-identical to F's, F needed nothing
//! secret, and whatever that instance reads of V's output, an attacker who
//! later obtains `sk_P` reads too.
//!
//! **No forward secrecy** (first column, 0-RTT). A passive recorder keeps
//! message 1 (and, for pqN, transport records); an instance holding only
//! the recipient's static key — plus the PSK for pqIKpsk1 — and unrelated
//! coins reads the payload. Nobody forged anything.
//!
//! **Controls.** Where the table claims no weakness, V refuses F before it
//! sends the payload in question.
//!
//! **In clear.** The first-message payload of exactly the eight patterns
//! with a dash in the first column is the message's clear tail; no other
//! handshake payload of any pattern appears anywhere in its message.

use std::convert::Infallible;

use hiss::curve::mlkem::{MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey};
use hiss::noise::{ChaChaPoly, HandshakeError, KemCurve, MlKem768, Sha256};
use hiss::provider::{CryptoKeyProvider, EphemeralOnly, KemProvider};
use hiss::psk::Psk;
use rand::{TryCryptoRng, TryRng};

hiss::noise! { pub PqN as "pqN"<MlKem768, ChaChaPoly, Sha256> { <- s ... -> skem [8] } }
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

#[derive(Clone)]
struct Xs(u64);
impl TryRng for Xs {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), Infallible> {
        for b in d.iter_mut() {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b = (self.0 >> 24) as u8;
        }
        Ok(())
    }
}
// Marker only: a deterministic test stream.
impl TryCryptoRng for Xs {}

type Prov = EphemeralOnly<Xs>;
type PErr = <Prov as CryptoKeyProvider<MlKem768>>::Error;
type Priv = MlKem768PrivateKey;
type Pub = MlKem768PublicKey;

fn prov(seed: u64) -> Prov {
    EphemeralOnly::new(Xs(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1))
}
fn st(seed: u64) -> Priv {
    CryptoKeyProvider::<MlKem768>::generate_static_key(&mut prov(seed)).unwrap()
}
fn pb(seed: u64) -> Pub {
    st(seed).public_key().clone()
}

/// Honest coins; reports the impersonated peer's public key as the public
/// half of the forger's own static key.
struct Forge {
    inner: Prov,
    own: Pub,
    claim: Pub,
}
fn forge(seed: u64) -> Forge {
    Forge {
        inner: prov(seed),
        own: pb(F),
        claim: pb(P),
    }
}
impl CryptoKeyProvider<MlKem768> for Forge {
    type Error = PErr;
    type PrivateKey = Priv;
    fn public_key(&self, key: &Priv) -> Result<Pub, PErr> {
        let real = CryptoKeyProvider::<MlKem768>::public_key(&self.inner, key)?;
        Ok(if real == self.own {
            self.claim.clone()
        } else {
            real
        })
    }
    fn generate_static_key(&mut self) -> Result<Priv, PErr> {
        CryptoKeyProvider::<MlKem768>::generate_static_key(&mut self.inner)
    }
    fn generate_ephemeral_key(&mut self) -> Result<Priv, PErr> {
        CryptoKeyProvider::<MlKem768>::generate_ephemeral_key(&mut self.inner)
    }
}
impl KemProvider<MlKem768> for Forge {
    fn encapsulate(
        &mut self,
        peer: &Pub,
    ) -> Result<(MlKem768Ciphertext, <MlKem768 as KemCurve>::SharedSecret), PErr> {
        KemProvider::<MlKem768>::encapsulate(&mut self.inner, peer)
    }
    fn decapsulate(
        &self,
        key: &Priv,
        ct: &MlKem768Ciphertext,
    ) -> Result<<MlKem768 as KemCurve>::SharedSecret, PErr> {
        KemProvider::<MlKem768>::decapsulate(&self.inner, key, ct)
    }
}

const PRO: &[u8] = b"pqnoise forward secrecy";
/// The honest victim V's static; the impersonated peer P; the forger's own.
const V: u64 = 900;
const P: u64 = 901;
const F: u64 = 902;
const SECRET: [u8; 8] = *b"V-secret";
const PEND: &[u8] = b"pending-send secret";

fn dec<Pr: hiss::noise::Protocol>(t: &mut hiss::noise::Transport<Pr>, rec: &[u8]) -> Vec<u8> {
    let mut o = vec![0u8; rec.len()];
    let n = t.receive(rec, &mut o).unwrap();
    o.truncate(n);
    o
}

// ── Second column: weak forward secrecy against an active attacker ──

/// pqKN: msg 2, responder's pending sends.
#[test]
fn pqkn_msg2_and_pending_sends_are_weak() {
    // F = initiator claiming pk_P (pre-message), V = responder.
    let (m1, _f) = PqKN::initiator(forge(1), PRO, st(F))
        .unwrap()
        .write_message_1(&[1; 8])
        .unwrap();
    let (_c, rs) = PqKN::responder(prov(2), PRO, pb(P))
        .read_message_1(&m1)
        .unwrap();
    let (m2, mut pending) = rs.write_message_2(&SECRET).unwrap();
    let mut w = [0u8; 64];
    let n = pending.send(PEND, &mut w).unwrap();
    // later: sk_P and F's coins
    let (m1b, hs) = PqKN::initiator(prov(1), PRO, st(P))
        .unwrap()
        .write_message_1(&[1; 8])
        .unwrap();
    assert_eq!(m1, m1b);
    let (p2, mut t) = hs.read_message_2(&m2).unwrap();
    assert_eq!(p2, SECRET);
    assert_eq!(dec(&mut t, &w[..n]), PEND);
}

/// pqIN: msg 2, responder's pending sends.
#[test]
fn pqin_msg2_and_pending_sends_are_weak() {
    let (m1, _f) = PqIN::initiator(forge(1), PRO)
        .write_message_1(st(F), &[1; 8])
        .unwrap();
    let (_c, rs) = PqIN::responder(prov(2), PRO).read_message_1(&m1).unwrap();
    let (m2, mut pending) = rs.write_message_2(&SECRET).unwrap();
    assert_eq!(*pending.claimed_static().unverified(), &pb(P));
    let mut w = [0u8; 64];
    let n = pending.send(PEND, &mut w).unwrap();
    let (m1b, hs) = PqIN::initiator(prov(1), PRO)
        .write_message_1(st(P), &[1; 8])
        .unwrap();
    assert_eq!(m1, m1b);
    let (p2, mut t) = hs.read_message_2(&m2).unwrap();
    assert_eq!(p2, SECRET);
    assert_eq!(dec(&mut t, &w[..n]), PEND);
}

/// pqKK: msg 2, responder's pending sends.
#[test]
fn pqkk_msg2_and_pending_sends_are_weak() {
    // F = initiator claiming pk_P; V = responder with its own static.
    let (m1, _f) = PqKK::initiator(forge(1), PRO, st(F), pb(V))
        .unwrap()
        .write_message_1(&[1; 8])
        .unwrap();
    let (_c, rs) = PqKK::responder(prov(2), PRO, pb(P), st(V))
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let (m2, mut pending) = rs.write_message_2(&SECRET).unwrap();
    let mut w = [0u8; 64];
    let n = pending.send(PEND, &mut w).unwrap();
    let (m1b, hs) = PqKK::initiator(prov(1), PRO, st(P), pb(V))
        .unwrap()
        .write_message_1(&[1; 8])
        .unwrap();
    assert_eq!(m1, m1b);
    let (p2, mut t) = hs.read_message_2(&m2).unwrap();
    assert_eq!(p2, SECRET);
    assert_eq!(dec(&mut t, &w[..n]), PEND);
}

/// pqIK: msg 2, responder's pending sends.
#[test]
fn pqik_msg2_and_pending_sends_are_weak() {
    // F = initiator claiming pk_P (its encrypted `s`), V = responder.
    let (m1, _f) = PqIK::initiator(forge(1), PRO, pb(V))
        .write_message_1(st(F), &[1; 8])
        .unwrap();
    let (c, rs) = PqIK::responder(prov(2), PRO, st(V))
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let _ = c;
    let (m2, mut pending) = rs.write_message_2(&SECRET).unwrap();
    assert_eq!(*pending.claimed_static().unverified(), &pb(P));
    let mut w = [0u8; 64];
    let n = pending.send(PEND, &mut w).unwrap();
    let (m1b, hs) = PqIK::initiator(prov(1), PRO, pb(V))
        .write_message_1(st(P), &[1; 8])
        .unwrap();
    assert_eq!(m1, m1b);
    let (p2, mut t) = hs.read_message_2(&m2).unwrap();
    assert_eq!(p2, SECRET);
    assert_eq!(dec(&mut t, &w[..n]), PEND);
}

/// pqIKpsk1: msg 2, responder's pending sends — "the forger also needs the
/// PSK": with it, as pqIK; without it, V refuses message 1.
#[test]
fn pqikpsk1_msg2_and_pending_sends_are_weak_given_the_psk() {
    let psk = Psk::from_bytes([7; 32]);
    let (m1, _f) = PqIKpsk1::initiator(forge(1), PRO, pb(V))
        .write_message_1(st(F), &psk, &[1; 8])
        .unwrap();
    let (_c, rs) = PqIKpsk1::responder(prov(2), PRO, st(V))
        .unwrap()
        .read_message_1(&m1, &psk)
        .unwrap();
    let (m2, mut pending) = rs.write_message_2(&SECRET).unwrap();
    let mut w = [0u8; 64];
    let n = pending.send(PEND, &mut w).unwrap();
    let (m1b, hs) = PqIKpsk1::initiator(prov(1), PRO, pb(V))
        .write_message_1(st(P), &psk, &[1; 8])
        .unwrap();
    assert_eq!(m1, m1b);
    let (p2, mut t) = hs.read_message_2(&m2).unwrap();
    assert_eq!(p2, SECRET);
    assert_eq!(dec(&mut t, &w[..n]), PEND);

    // Control: a forger without the PSK gets no message 2 at all.
    let wrong = Psk::from_bytes([8; 32]);
    let (m1, _f) = PqIKpsk1::initiator(forge(1), PRO, pb(V))
        .write_message_1(st(F), &wrong, &[1; 8])
        .unwrap();
    assert!(matches!(
        PqIKpsk1::responder(prov(2), PRO, st(V))
            .unwrap()
            .read_message_1(&m1, &psk),
        Err(HandshakeError::DecryptionFailed)
    ));
}

/// pqNX: msg 3, initiator's pending sends.
#[test]
fn pqnx_msg3_and_pending_sends_are_weak() {
    // F = responder claiming pk_P, V = initiator.
    let (m1, hs) = PqNX::initiator(prov(1), PRO)
        .write_message_1(&[1; 8])
        .unwrap();
    let (_p, fr) = PqNX::responder(forge(2), PRO).read_message_1(&m1).unwrap();
    let (m2, _fr) = fr.write_message_2(st(F), &[2; 8]).unwrap();
    let (_c, hs) = hs.read_message_2(&m2).unwrap();
    let (m3, mut pending) = hs.write_message_3(&SECRET).unwrap();
    assert_eq!(*pending.claimed_static().unverified(), &pb(P));
    let mut w = [0u8; 64];
    let n = pending.send(PEND, &mut w).unwrap();
    // later
    let (_p, rs) = PqNX::responder(prov(2), PRO).read_message_1(&m1).unwrap();
    let (m2b, rs) = rs.write_message_2(st(P), &[2; 8]).unwrap();
    assert_eq!(m2, m2b);
    let (p3, mut t) = rs.read_message_3(&m3).unwrap();
    assert_eq!(p3, SECRET);
    assert_eq!(dec(&mut t, &w[..n]), PEND);
}

/// pqKX: msg 2; msg 3, initiator's pending sends.
#[test]
fn pqkx_msg2_then_msg3_and_pending_sends_are_weak() {
    // msg 2: F = initiator claiming pk_P (pre-message), V = responder.
    let (m1, _f) = PqKX::initiator(forge(1), PRO, st(F))
        .unwrap()
        .write_message_1(&[1; 8])
        .unwrap();
    let (_c, rs) = PqKX::responder(prov(2), PRO, pb(P))
        .read_message_1(&m1)
        .unwrap();
    let (m2, _rs) = rs.write_message_2(st(V), &SECRET).unwrap();
    let (m1b, hs) = PqKX::initiator(prov(1), PRO, st(P))
        .unwrap()
        .write_message_1(&[1; 8])
        .unwrap();
    assert_eq!(m1, m1b);
    let (c2, _hs) = hs.read_message_2(&m2).unwrap();
    assert_eq!(c2.into_unverified(), SECRET);

    // msg 3: F = responder claiming pk_P, V = initiator with its own static.
    let (m1, hs) = PqKX::initiator(prov(3), PRO, st(V))
        .unwrap()
        .write_message_1(&[1; 8])
        .unwrap();
    let (_c, fr) = PqKX::responder(forge(4), PRO, pb(V))
        .read_message_1(&m1)
        .unwrap();
    let (m2, _fr) = fr.write_message_2(st(F), &[2; 8]).unwrap();
    let (_c, hs) = hs.read_message_2(&m2).unwrap();
    let (m3, mut pending) = hs.write_message_3(&SECRET).unwrap();
    let mut w = [0u8; 64];
    let n = pending.send(PEND, &mut w).unwrap();
    let (_c, rs) = PqKX::responder(prov(4), PRO, pb(V))
        .read_message_1(&m1)
        .unwrap();
    let (m2b, rs) = rs.write_message_2(st(P), &[2; 8]).unwrap();
    assert_eq!(m2, m2b);
    let (p3, mut t) = rs.read_message_3(&m3).unwrap();
    assert_eq!(p3, SECRET);
    assert_eq!(dec(&mut t, &w[..n]), PEND);
}

/// pqIX: msg 2; msg 3, initiator's pending sends.
#[test]
fn pqix_msg2_then_msg3_and_pending_sends_are_weak() {
    let (m1, _f) = PqIX::initiator(forge(1), PRO)
        .write_message_1(st(F), &[1; 8])
        .unwrap();
    let (_c, rs) = PqIX::responder(prov(2), PRO).read_message_1(&m1).unwrap();
    let (m2, _rs) = rs.write_message_2(st(V), &SECRET).unwrap();
    let (m1b, hs) = PqIX::initiator(prov(1), PRO)
        .write_message_1(st(P), &[1; 8])
        .unwrap();
    assert_eq!(m1, m1b);
    let (c2, _hs) = hs.read_message_2(&m2).unwrap();
    assert_eq!(c2.into_unverified(), SECRET);

    let (m1, hs) = PqIX::initiator(prov(3), PRO)
        .write_message_1(st(V), &[1; 8])
        .unwrap();
    let (_c, fr) = PqIX::responder(forge(4), PRO).read_message_1(&m1).unwrap();
    let (m2, _fr) = fr.write_message_2(st(F), &[2; 8]).unwrap();
    let (_c, hs) = hs.read_message_2(&m2).unwrap();
    let (m3, mut pending) = hs.write_message_3(&SECRET).unwrap();
    let mut w = [0u8; 64];
    let n = pending.send(PEND, &mut w).unwrap();
    let (_c, rs) = PqIX::responder(prov(4), PRO).read_message_1(&m1).unwrap();
    let (m2b, rs) = rs.write_message_2(st(P), &[2; 8]).unwrap();
    assert_eq!(m2, m2b);
    let (p3, mut t) = rs.read_message_3(&m3).unwrap();
    assert_eq!(p3, SECRET);
    assert_eq!(dec(&mut t, &w[..n]), PEND);
}

/// pqXX: msg 3; msg 4, responder's pending sends.
#[test]
fn pqxx_msg3_then_msg4_and_pending_sends_are_weak() {
    // msg 3: F = responder claiming pk_P, V = initiator.
    let (m1, hs) = PqXX::initiator(prov(1), PRO)
        .write_message_1(&[1; 8])
        .unwrap();
    let (_p, fr) = PqXX::responder(forge(2), PRO).read_message_1(&m1).unwrap();
    let (m2, _fr) = fr.write_message_2(st(F), &[2; 8]).unwrap();
    let (_c, hs) = hs.read_message_2(&m2).unwrap();
    let (m3, _hs) = hs.write_message_3(st(V), &SECRET).unwrap();
    let (_p, rs) = PqXX::responder(prov(2), PRO).read_message_1(&m1).unwrap();
    let (m2b, rs) = rs.write_message_2(st(P), &[2; 8]).unwrap();
    assert_eq!(m2, m2b);
    let (c3, _rs) = rs.read_message_3(&m3).unwrap();
    assert_eq!(c3.into_unverified(), SECRET);

    // msg 4: F = initiator claiming pk_P, V = responder.
    let (m1, fh) = PqXX::initiator(forge(3), PRO)
        .write_message_1(&[1; 8])
        .unwrap();
    let (_p, rs) = PqXX::responder(prov(4), PRO).read_message_1(&m1).unwrap();
    let (m2, rs) = rs.write_message_2(st(V), &[2; 8]).unwrap();
    let (_c, fh) = fh.read_message_2(&m2).unwrap();
    let (m3, _fh) = fh.write_message_3(st(F), &[3; 8]).unwrap();
    let (_c, rs) = rs.read_message_3(&m3).unwrap();
    let (m4, mut pending) = rs.write_message_4(&SECRET).unwrap();
    assert_eq!(*pending.claimed_static().unverified(), &pb(P));
    let mut w = [0u8; 64];
    let n = pending.send(PEND, &mut w).unwrap();
    let (m1b, hs) = PqXX::initiator(prov(3), PRO)
        .write_message_1(&[1; 8])
        .unwrap();
    let (_c, hs) = hs.read_message_2(&m2).unwrap();
    let (m3b, hs) = hs.write_message_3(st(P), &[3; 8]).unwrap();
    assert_eq!((m1, m3), (m1b, m3b));
    let (p4, mut t) = hs.read_message_4(&m4).unwrap();
    assert_eq!(p4, SECRET);
    assert_eq!(dec(&mut t, &w[..n]), PEND);
}

/// pqXN and pqXK: msg 4, responder's pending sends.
#[test]
fn pqxn_and_pqxk_msg4_and_pending_sends_are_weak() {
    let (m1, fh) = PqXN::initiator(forge(3), PRO)
        .write_message_1(&[1; 8])
        .unwrap();
    let (_p, rs) = PqXN::responder(prov(4), PRO).read_message_1(&m1).unwrap();
    let (m2, rs) = rs.write_message_2(&[2; 8]).unwrap();
    let (_p, fh) = fh.read_message_2(&m2).unwrap();
    let (m3, _fh) = fh.write_message_3(st(F), &[3; 8]).unwrap();
    let (_c, rs) = rs.read_message_3(&m3).unwrap();
    let (m4, mut pending) = rs.write_message_4(&SECRET).unwrap();
    let mut w = [0u8; 64];
    let n = pending.send(PEND, &mut w).unwrap();
    let (m1b, hs) = PqXN::initiator(prov(3), PRO)
        .write_message_1(&[1; 8])
        .unwrap();
    let (_p, hs) = hs.read_message_2(&m2).unwrap();
    let (m3b, hs) = hs.write_message_3(st(P), &[3; 8]).unwrap();
    assert_eq!((m1, m3), (m1b, m3b));
    let (p4, mut t) = hs.read_message_4(&m4).unwrap();
    assert_eq!(p4, SECRET);
    assert_eq!(dec(&mut t, &w[..n]), PEND);

    let (m1, fh) = PqXK::initiator(forge(5), PRO, pb(V))
        .write_message_1(&[1; 8])
        .unwrap();
    let (_p, rs) = PqXK::responder(prov(6), PRO, st(V))
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let (m2, rs) = rs.write_message_2(&[2; 8]).unwrap();
    let (_p, fh) = fh.read_message_2(&m2).unwrap();
    let (m3, _fh) = fh.write_message_3(st(F), &[3; 8]).unwrap();
    let (_c, rs) = rs.read_message_3(&m3).unwrap();
    let (m4, mut pending) = rs.write_message_4(&SECRET).unwrap();
    let mut w = [0u8; 64];
    let n = pending.send(PEND, &mut w).unwrap();
    let (m1b, hs) = PqXK::initiator(prov(5), PRO, pb(V))
        .write_message_1(&[1; 8])
        .unwrap();
    let (_p, hs) = hs.read_message_2(&m2).unwrap();
    let (m3b, hs) = hs.write_message_3(st(P), &[3; 8]).unwrap();
    assert_eq!((m1, m3), (m1b, m3b));
    let (p4, mut t) = hs.read_message_4(&m4).unwrap();
    assert_eq!(p4, SECRET);
    assert_eq!(dec(&mut t, &w[..n]), PEND);
}

// ── Controls: cells the table does not list as weak ─────────────────

/// pqNK (second column "—"): a responder forged with only `pk_P` cannot
/// read message 1, so has no message 2 for V. pqXK msg 3 likewise. pqKX
/// msg 3 and pqXX msg 4 (the side that completes with `Transport`): the
/// forger cannot produce a final message V accepts.
#[test]
fn strong_cells_refuse_the_forger_first() {
    let (m1, _hs) = PqNK::initiator(prov(1), PRO, pb(P))
        .write_message_1(&[1; 8])
        .unwrap();
    assert!(matches!(
        PqNK::responder(forge(2), PRO, st(F))
            .unwrap()
            .read_message_1(&m1),
        Err(HandshakeError::DecryptionFailed)
    ));

    let (m1, _hs) = PqXK::initiator(prov(1), PRO, pb(P))
        .write_message_1(&[1; 8])
        .unwrap();
    assert!(matches!(
        PqXK::responder(forge(2), PRO, st(F))
            .unwrap()
            .read_message_1(&m1),
        Err(HandshakeError::DecryptionFailed)
    ));

    let (m1, fh) = PqKX::initiator(forge(3), PRO, st(F))
        .unwrap()
        .write_message_1(&[1; 8])
        .unwrap();
    let (_c, rs) = PqKX::responder(prov(4), PRO, pb(P))
        .read_message_1(&m1)
        .unwrap();
    let (m2, rs) = rs.write_message_2(st(V), &[2; 8]).unwrap();
    assert!(matches!(
        fh.read_message_2(&m2),
        Err(HandshakeError::DecryptionFailed)
    ));
    assert!(matches!(
        rs.read_message_3(&[0u8; PqKX::MSG3_SIZE]),
        Err(HandshakeError::DecryptionFailed)
    ));

    let (m1, hs) = PqXX::initiator(prov(5), PRO)
        .write_message_1(&[1; 8])
        .unwrap();
    let (_p, fr) = PqXX::responder(forge(6), PRO).read_message_1(&m1).unwrap();
    let (m2, fr) = fr.write_message_2(st(F), &[2; 8]).unwrap();
    let (_c, hs) = hs.read_message_2(&m2).unwrap();
    let (m3, hs) = hs.write_message_3(st(V), &SECRET).unwrap();
    assert!(matches!(
        fr.read_message_3(&m3),
        Err(HandshakeError::DecryptionFailed)
    ));
    assert!(matches!(
        hs.read_message_4(&[0u8; PqXX::MSG4_SIZE]),
        Err(HandshakeError::DecryptionFailed)
    ));
}

// ── First column: 0-RTT payloads have no forward secrecy ────────────

#[test]
fn zero_rtt_payloads_are_read_with_the_recipients_static_key_alone() {
    // pqNK
    let (m1, _hs) = PqNK::initiator(prov(1), PRO, pb(P))
        .write_message_1(&SECRET)
        .unwrap();
    let (p, _) = PqNK::responder(prov(77), PRO, st(P))
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    assert_eq!(p, SECRET);
    // pqKK
    let (m1, _hs) = PqKK::initiator(prov(1), PRO, st(V), pb(P))
        .unwrap()
        .write_message_1(&SECRET)
        .unwrap();
    let (p, _) = PqKK::responder(prov(77), PRO, pb(V), st(P))
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    assert_eq!(p.into_unverified(), SECRET);
    // pqXK
    let (m1, _hs) = PqXK::initiator(prov(1), PRO, pb(P))
        .write_message_1(&SECRET)
        .unwrap();
    let (p, _) = PqXK::responder(prov(77), PRO, st(P))
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    assert_eq!(p, SECRET);
    // pqIK
    let (m1, _hs) = PqIK::initiator(prov(1), PRO, pb(P))
        .write_message_1(st(V), &SECRET)
        .unwrap();
    let (p, _) = PqIK::responder(prov(77), PRO, st(P))
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    assert_eq!(p.into_unverified(), SECRET);
    // pqIKpsk1: the recipient's static key and the PSK
    let psk = Psk::from_bytes([7; 32]);
    let (m1, _hs) = PqIKpsk1::initiator(prov(1), PRO, pb(P))
        .write_message_1(st(V), &psk, &SECRET)
        .unwrap();
    let (p, _) = PqIKpsk1::responder(prov(77), PRO, st(P))
        .unwrap()
        .read_message_1(&m1, &psk)
        .unwrap();
    assert_eq!(p.into_unverified(), SECRET);
    // pqN: message 1 and all transport data
    let (m1, mut tx) = PqN::initiator(prov(1), PRO, pb(P))
        .write_message_1(&SECRET)
        .unwrap();
    let mut w = [0u8; 64];
    let n = tx.encrypt(PEND, &mut w).unwrap();
    let (p, mut rx) = PqN::responder(prov(77), PRO, st(P))
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    assert_eq!(p, SECRET);
    let mut o = [0u8; 64];
    let k = rx.decrypt(&w[..n], &mut o).unwrap();
    assert_eq!(&o[..k], PEND);
}

// ── Which payloads travel in clear ──────────────────────────────────

fn has(h: &[u8], n: &[u8]) -> bool {
    h.windows(n.len()).any(|w| w == n)
}

/// Payload `k` of a run: distinctive, so a clear copy cannot be a fluke.
const fn pl(k: u8) -> [u8; 8] {
    [0xA0 | k, 0x5C, 0xC5, 0x3A, k, 0x99, 0x66, 0xF0 | k]
}

/// Every handshake message of every pattern: its payload is the message's
/// clear tail exactly for message 1 of the eight patterns the footnote
/// names, and appears nowhere in any other message.
#[test]
fn clear_payloads_are_exactly_the_first_messages_the_footnote_names() {
    let psk = Psk::from_bytes([7; 32]);
    let (p1, p2, p3, p4) = (pl(1), pl(2), pl(3), pl(4));
    // (pattern, messages in order)
    let mut runs: Vec<(&str, Vec<Vec<u8>>)> = Vec::new();

    let (m1, tx) = PqN::initiator(prov(1), PRO, pb(P))
        .write_message_1(&p1)
        .unwrap();
    drop(tx);
    runs.push(("pqN", vec![m1.to_vec()]));

    let (m1, i) = PqNN::initiator(prov(1), PRO).write_message_1(&p1).unwrap();
    let (_, r) = PqNN::responder(prov(2), PRO).read_message_1(&m1).unwrap();
    let (m2, _) = r.write_message_2(&p2).unwrap();
    let _ = i.read_message_2(&m2).unwrap();
    runs.push(("pqNN", vec![m1.to_vec(), m2.to_vec()]));

    let (m1, i) = PqNK::initiator(prov(1), PRO, pb(P))
        .write_message_1(&p1)
        .unwrap();
    let (_, r) = PqNK::responder(prov(2), PRO, st(P))
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let (m2, _) = r.write_message_2(&p2).unwrap();
    let _ = i.read_message_2(&m2).unwrap();
    runs.push(("pqNK", vec![m1.to_vec(), m2.to_vec()]));

    let (m1, i) = PqNX::initiator(prov(1), PRO).write_message_1(&p1).unwrap();
    let (_, r) = PqNX::responder(prov(2), PRO).read_message_1(&m1).unwrap();
    let (m2, r) = r.write_message_2(st(P), &p2).unwrap();
    let (_, i) = i.read_message_2(&m2).unwrap();
    let (m3, _) = i.write_message_3(&p3).unwrap();
    let _ = r.read_message_3(&m3).unwrap();
    runs.push(("pqNX", vec![m1.to_vec(), m2.to_vec(), m3.to_vec()]));

    let (m1, i) = PqKN::initiator(prov(1), PRO, st(V))
        .unwrap()
        .write_message_1(&p1)
        .unwrap();
    let (_, r) = PqKN::responder(prov(2), PRO, pb(V))
        .read_message_1(&m1)
        .unwrap();
    let (m2, _) = r.write_message_2(&p2).unwrap();
    let _ = i.read_message_2(&m2).unwrap();
    runs.push(("pqKN", vec![m1.to_vec(), m2.to_vec()]));

    let (m1, i) = PqKK::initiator(prov(1), PRO, st(V), pb(P))
        .unwrap()
        .write_message_1(&p1)
        .unwrap();
    let (_, r) = PqKK::responder(prov(2), PRO, pb(V), st(P))
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let (m2, _) = r.write_message_2(&p2).unwrap();
    let _ = i.read_message_2(&m2).unwrap();
    runs.push(("pqKK", vec![m1.to_vec(), m2.to_vec()]));

    let (m1, i) = PqKX::initiator(prov(1), PRO, st(V))
        .unwrap()
        .write_message_1(&p1)
        .unwrap();
    let (_, r) = PqKX::responder(prov(2), PRO, pb(V))
        .read_message_1(&m1)
        .unwrap();
    let (m2, r) = r.write_message_2(st(P), &p2).unwrap();
    let (_, i) = i.read_message_2(&m2).unwrap();
    let (m3, _) = i.write_message_3(&p3).unwrap();
    let _ = r.read_message_3(&m3).unwrap();
    runs.push(("pqKX", vec![m1.to_vec(), m2.to_vec(), m3.to_vec()]));

    let (m1, i) = PqXN::initiator(prov(1), PRO).write_message_1(&p1).unwrap();
    let (_, r) = PqXN::responder(prov(2), PRO).read_message_1(&m1).unwrap();
    let (m2, r) = r.write_message_2(&p2).unwrap();
    let (_, i) = i.read_message_2(&m2).unwrap();
    let (m3, i) = i.write_message_3(st(V), &p3).unwrap();
    let (_, r) = r.read_message_3(&m3).unwrap();
    let (m4, _) = r.write_message_4(&p4).unwrap();
    let _ = i.read_message_4(&m4).unwrap();
    runs.push((
        "pqXN",
        vec![m1.to_vec(), m2.to_vec(), m3.to_vec(), m4.to_vec()],
    ));

    let (m1, i) = PqXK::initiator(prov(1), PRO, pb(P))
        .write_message_1(&p1)
        .unwrap();
    let (_, r) = PqXK::responder(prov(2), PRO, st(P))
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let (m2, r) = r.write_message_2(&p2).unwrap();
    let (_, i) = i.read_message_2(&m2).unwrap();
    let (m3, i) = i.write_message_3(st(V), &p3).unwrap();
    let (_, r) = r.read_message_3(&m3).unwrap();
    let (m4, _) = r.write_message_4(&p4).unwrap();
    let _ = i.read_message_4(&m4).unwrap();
    runs.push((
        "pqXK",
        vec![m1.to_vec(), m2.to_vec(), m3.to_vec(), m4.to_vec()],
    ));

    let (m1, i) = PqXX::initiator(prov(1), PRO).write_message_1(&p1).unwrap();
    let (_, r) = PqXX::responder(prov(2), PRO).read_message_1(&m1).unwrap();
    let (m2, r) = r.write_message_2(st(P), &p2).unwrap();
    let (_, i) = i.read_message_2(&m2).unwrap();
    let (m3, i) = i.write_message_3(st(V), &p3).unwrap();
    let (_, r) = r.read_message_3(&m3).unwrap();
    let (m4, _) = r.write_message_4(&p4).unwrap();
    let _ = i.read_message_4(&m4).unwrap();
    runs.push((
        "pqXX",
        vec![m1.to_vec(), m2.to_vec(), m3.to_vec(), m4.to_vec()],
    ));

    let (m1, i) = PqIN::initiator(prov(1), PRO)
        .write_message_1(st(V), &p1)
        .unwrap();
    let (_, r) = PqIN::responder(prov(2), PRO).read_message_1(&m1).unwrap();
    let (m2, _) = r.write_message_2(&p2).unwrap();
    let _ = i.read_message_2(&m2).unwrap();
    runs.push(("pqIN", vec![m1.to_vec(), m2.to_vec()]));

    let (m1, i) = PqIK::initiator(prov(1), PRO, pb(P))
        .write_message_1(st(V), &p1)
        .unwrap();
    let (_, r) = PqIK::responder(prov(2), PRO, st(P))
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let (m2, _) = r.write_message_2(&p2).unwrap();
    let _ = i.read_message_2(&m2).unwrap();
    runs.push(("pqIK", vec![m1.to_vec(), m2.to_vec()]));

    let (m1, i) = PqIX::initiator(prov(1), PRO)
        .write_message_1(st(V), &p1)
        .unwrap();
    let (_, r) = PqIX::responder(prov(2), PRO).read_message_1(&m1).unwrap();
    let (m2, r) = r.write_message_2(st(P), &p2).unwrap();
    let (_, i) = i.read_message_2(&m2).unwrap();
    let (m3, _) = i.write_message_3(&p3).unwrap();
    let _ = r.read_message_3(&m3).unwrap();
    runs.push(("pqIX", vec![m1.to_vec(), m2.to_vec(), m3.to_vec()]));

    let (m1, i) = PqIKpsk1::initiator(prov(1), PRO, pb(P))
        .write_message_1(st(V), &psk, &p1)
        .unwrap();
    let (_, r) = PqIKpsk1::responder(prov(2), PRO, st(P))
        .unwrap()
        .read_message_1(&m1, &psk)
        .unwrap();
    let (m2, _) = r.write_message_2(&p2).unwrap();
    let _ = i.read_message_2(&m2).unwrap();
    runs.push(("pqIKpsk1", vec![m1.to_vec(), m2.to_vec()]));

    const CLEAR: [&str; 8] = [
        "pqNN", "pqNX", "pqKN", "pqKX", "pqXN", "pqXX", "pqIN", "pqIX",
    ];
    assert_eq!(runs.len(), 14);
    let mut clear = Vec::new();
    for (name, msgs) in &runs {
        for (i, m) in msgs.iter().enumerate() {
            let p = pl(i as u8 + 1);
            if m.ends_with(&p) {
                clear.push((*name, i + 1));
            } else {
                assert!(
                    !has(m, &p),
                    "{name}: payload {} appears inside message {}",
                    i + 1,
                    i + 1
                );
            }
        }
    }
    let want: Vec<(&str, usize)> = CLEAR.iter().map(|n| (*n, 1)).collect();
    let mut clear_sorted = clear.clone();
    clear_sorted.sort();
    let mut want_sorted = want.clone();
    want_sorted.sort();
    assert_eq!(clear_sorted, want_sorted, "payloads in clear");
}
