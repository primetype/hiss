//! What the result card's bullets say about each PQNoise pattern — which
//! side finishes pending, which payloads arrive as `Claimed`, when each
//! static key is proven, which statics travel in the clear — checked
//! against the types hiss generates. Every annotation below is a
//! compile-time assertion; the asserts check the bytes. A change in hiss
//! that moves any of these breaks this test, and the bullets in
//! `src/fixtures.rs` must be reviewed with it.
//!
//! The declarations carry an 8-byte payload on every message so the
//! `Claimed` / plain split is visible; the traces the page replays
//! (`tests/fixtures.rs`) use empty payloads.

use hiss::curve::Curve;
use hiss::noise::{
    Blake2b, ChaChaPoly, Claimed, HandshakeError, MlKem768, PendingTransport, Protocol, Transport,
};
use hiss::provider::{CryptoKeyProvider, EphemeralOnly};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

hiss::noise! { pub PqNN as "pqNN"<MlKem768, ChaChaPoly, Blake2b> { -> e [8] <- ekem [8] } }
hiss::noise! { pub PqNK as "pqNK"<MlKem768, ChaChaPoly, Blake2b> { <- s ... -> skem, e [8] <- ekem [8] } }
hiss::noise! { pub PqNX as "pqNX"<MlKem768, ChaChaPoly, Blake2b> { -> e [8] <- ekem, s [8] -> skem [8] } }
hiss::noise! { pub PqXN as "pqXN"<MlKem768, ChaChaPoly, Blake2b> { -> e [8] <- ekem [8] -> s [8] <- skem [8] } }
hiss::noise! { pub PqXX as "pqXX"<MlKem768, ChaChaPoly, Blake2b> { -> e [8] <- ekem, s [8] -> skem, s [8] <- skem [8] } }
hiss::noise! { pub PqIK as "pqIK"<MlKem768, ChaChaPoly, Blake2b> { <- s ... -> skem, e, s [8] <- ekem, skem [8] } }
hiss::noise! { pub PqXK as "pqXK"<MlKem768, ChaChaPoly, Blake2b> { <- s ... -> skem, e [8] <- ekem [8] -> s [8] <- skem [8] } }
hiss::noise! { pub PqIX as "pqIX"<MlKem768, ChaChaPoly, Blake2b> { -> e, s [8] <- ekem, skem, s [8] -> skem [8] } }

type Prov = EphemeralOnly<ChaCha20Rng>;
type Pk = <MlKem768 as Curve>::PublicKey;
type Plain = [u8; 8];
type Claim = Claimed<[u8; 8]>;
const PRO: &[u8] = &[];
const P: [u8; 8] = [7; 8];
const PK: usize = 1184;
const CT: usize = 1088;

fn prov(seed: u64) -> Prov {
    EphemeralOnly::new(ChaCha20Rng::seed_from_u64(seed))
}

fn static_pair(p: &mut Prov) -> (<Prov as CryptoKeyProvider<MlKem768>>::PrivateKey, Pk) {
    let k = CryptoKeyProvider::<MlKem768>::generate_static_key(p).unwrap();
    let pk = CryptoKeyProvider::<MlKem768>::public_key(p, &k).unwrap();
    (k, pk)
}

fn accept(_: Claimed<&Pk>) -> Result<(), HandshakeError> {
    Ok(())
}

/// Responder pending: confirms on the initiator's first record.
fn ping_confirms<Pr: Protocol>(i: &mut Transport<Pr>, r: PendingTransport<Pr>) -> Transport<Pr> {
    let mut w = [0u8; 20];
    let mut o = [0u8; 4];
    let n = i.send(b"ping", &mut w).unwrap();
    let (m, mut r) = r.confirm(&w[..n], &mut o).ok().unwrap();
    assert_eq!(&o[..m], b"ping");
    let n = r.send(b"pong", &mut w).unwrap();
    let m = i.receive(&w[..n], &mut o).unwrap();
    assert_eq!(&o[..m], b"pong");
    r
}

/// Initiator pending: sends while pending, confirms on the responder's first record.
fn pong_confirms<Pr: Protocol>(
    mut i: PendingTransport<Pr>,
    r: &mut Transport<Pr>,
) -> Transport<Pr> {
    let mut w = [0u8; 20];
    let mut o = [0u8; 4];
    let n = i.send(b"ping", &mut w).unwrap();
    let m = r.receive(&w[..n], &mut o).unwrap();
    assert_eq!(&o[..m], b"ping");
    let n = r.send(b"pong", &mut w).unwrap();
    let (m, i) = i.confirm(&w[..n], &mut o).ok().unwrap();
    assert_eq!(&o[..m], b"pong");
    i
}

#[test]
fn pq_nn() {
    let (m1, i) = PqNN::initiator(prov(1), PRO).write_message_1(&P).unwrap();
    let (p1, r): (Plain, _) = PqNN::responder(prov(2), PRO).read_message_1(&m1).unwrap();
    let (m2, rt): (_, Transport<PqNN>) = r.write_message_2(&P).unwrap();
    let (p2, it): (Plain, Transport<PqNN>) = i.read_message_2(&m2).unwrap();
    assert!(it.remote_static().is_none() && rt.remote_static().is_none());
    // message 1: e in clear, payload in clear, no tag
    assert_eq!(m1.len(), PK + 8);
    assert_eq!(&m1[PK..], &P);
    let _ = (p1, p2);
}

#[test]
fn pq_nk() {
    let mut rp = prov(2);
    let (rs, rpk) = static_pair(&mut rp);
    let (m1, i) = PqNK::initiator(prov(1), PRO, rpk.clone())
        .write_message_1(&P)
        .unwrap();
    let (p1, r): (Plain, _) = PqNK::responder(rp, PRO, rs)
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let (m2, rt): (_, Transport<PqNK>) = r.write_message_2(&P).unwrap();
    let (p2, it): (Plain, Transport<PqNK>) = i.read_message_2(&m2).unwrap();
    assert_eq!(it.remote_static().unwrap().as_ref(), rpk.as_ref());
    assert!(rt.remote_static().is_none());
    // message 1 payload is encrypted (key set by skem)
    assert_eq!(m1.len(), CT + PK + 8 + 16);
    assert_ne!(&m1[CT + PK..CT + PK + 8], &P);
    let _ = (p1, p2);
}

#[test]
fn pq_nx() {
    let mut rp = prov(2);
    let (rs, rpk) = static_pair(&mut rp);
    let (m1, i) = PqNX::initiator(prov(1), PRO).write_message_1(&P).unwrap();
    let (p1, r): (Plain, _) = PqNX::responder(rp, PRO).read_message_1(&m1).unwrap();
    let (m2, r) = r.write_message_2(rs, &P).unwrap();
    // hook exists, sees the key as a claim
    let (p2, i): (Claim, _) = i
        .read_message_2_with(&m2, |c: Claimed<&Pk>| {
            assert_eq!(c.unverified().as_ref(), rpk.as_ref());
            Ok(())
        })
        .unwrap();
    let _: Claimed<&Pk> = i.claimed_static();
    let (m3, ip): (_, PendingTransport<PqNX>) = i.write_message_3(&P).unwrap();
    let (p3, mut rt): (Plain, Transport<PqNX>) = r.read_message_3(&m3).unwrap();
    assert!(rt.remote_static().is_none());
    let it = pong_confirms(ip, &mut rt);
    assert_eq!(it.remote_static().unwrap().as_ref(), rpk.as_ref());
    assert_eq!(it.vouch(p2).unwrap(), P);
    // msg 1 payload in clear
    assert_eq!(&m1[PK..], &P);
    // msg 2: ekem CT, then s encrypted (PK+16): differs from the public key
    assert_eq!(m2.len(), CT + PK + 16 + 8 + 16);
    assert_ne!(&m2[CT..CT + PK], rpk.as_ref());
    let _ = (p1, p3);
}

#[test]
fn pq_xn() {
    let mut ip = prov(1);
    let (is, ipk) = static_pair(&mut ip);
    let (m1, i) = PqXN::initiator(ip, PRO).write_message_1(&P).unwrap();
    let (p1, r): (Plain, _) = PqXN::responder(prov(2), PRO).read_message_1(&m1).unwrap();
    let (m2, r) = r.write_message_2(&P).unwrap();
    let (p2, i): (Plain, _) = i.read_message_2(&m2).unwrap();
    let (m3, i) = i.write_message_3(is, &P).unwrap();
    let (p3, r): (Claim, _) = r.read_message_3_with(&m3, accept).unwrap();
    let _: Claimed<&Pk> = r.claimed_static();
    let (m4, rp): (_, PendingTransport<PqXN>) = r.write_message_4(&P).unwrap();
    let (p4, mut it): (Plain, Transport<PqXN>) = i.read_message_4(&m4).unwrap();
    assert!(it.remote_static().is_none());
    let rt = ping_confirms(&mut it, rp);
    assert_eq!(rt.remote_static().unwrap().as_ref(), ipk.as_ref());
    assert_eq!(rt.vouch(p3).unwrap(), P);
    // msg 3: s encrypted
    assert_eq!(m3.len(), PK + 16 + 8 + 16);
    assert_ne!(&m3[..PK], ipk.as_ref());
    let _ = (p1, p2, p4);
}

#[test]
fn pq_xx() {
    let mut ip = prov(1);
    let (is, ipk) = static_pair(&mut ip);
    let mut rp = prov(2);
    let (rs, rpk) = static_pair(&mut rp);
    let (m1, i) = PqXX::initiator(ip, PRO).write_message_1(&P).unwrap();
    let (p1, r): (Plain, _) = PqXX::responder(rp, PRO).read_message_1(&m1).unwrap();
    let (m2, r) = r.write_message_2(rs, &P).unwrap();
    let (p2, i): (Claim, _) = i.read_message_2_with(&m2, accept).unwrap();
    let _: Claimed<&Pk> = i.claimed_static();
    let (m3, i) = i.write_message_3(is, &P).unwrap();
    let (p3, r): (Claim, _) = r.read_message_3_with(&m3, accept).unwrap();
    let (m4, rpend): (_, PendingTransport<PqXX>) = r.write_message_4(&P).unwrap();
    let (p4, mut it): (Plain, Transport<PqXX>) = i.read_message_4(&m4).unwrap();
    assert_eq!(it.remote_static().unwrap().as_ref(), rpk.as_ref());
    assert_eq!(it.vouch(p2).unwrap(), P);
    let rt = ping_confirms(&mut it, rpend);
    assert_eq!(rt.remote_static().unwrap().as_ref(), ipk.as_ref());
    assert_eq!(rt.vouch(p3).unwrap(), P);
    assert_eq!(&m1[PK..], &P); // msg 1 payload in clear
    assert_ne!(&m2[CT..CT + PK], rpk.as_ref()); // responder s encrypted
    assert_ne!(&m3[CT + 16..CT + 16 + PK], ipk.as_ref()); // initiator s encrypted
    let _ = (p1, p4);
}

#[test]
fn pq_ik() {
    let mut ip = prov(1);
    let (is, ipk) = static_pair(&mut ip);
    let mut rp = prov(2);
    let (rs, rpk) = static_pair(&mut rp);
    let (m1, i) = PqIK::initiator(ip, PRO, rpk.clone())
        .write_message_1(is, &P)
        .unwrap();
    let (p1, r): (Claim, _) = PqIK::responder(rp, PRO, rs)
        .unwrap()
        .read_message_1_with(&m1, accept)
        .unwrap();
    let (m2, rpend): (_, PendingTransport<PqIK>) = r.write_message_2(&P).unwrap();
    let (p2, mut it): (Plain, Transport<PqIK>) = i.read_message_2(&m2).unwrap();
    assert_eq!(it.remote_static().unwrap().as_ref(), rpk.as_ref());
    let rt = ping_confirms(&mut it, rpend);
    assert_eq!(rt.remote_static().unwrap().as_ref(), ipk.as_ref());
    assert_eq!(rt.vouch(p1).unwrap(), P);
    // msg 1: skem CT clear, e PK clear, s PK+16 encrypted, payload 8+16
    assert_eq!(m1.len(), CT + PK + PK + 16 + 8 + 16);
    assert_ne!(&m1[CT + PK..CT + PK + PK], ipk.as_ref());
    let _ = p2;
}

#[test]
fn pq_xk() {
    let mut ip = prov(1);
    let (is, ipk) = static_pair(&mut ip);
    let mut rp = prov(2);
    let (rs, rpk) = static_pair(&mut rp);
    let (m1, i) = PqXK::initiator(ip, PRO, rpk.clone())
        .write_message_1(&P)
        .unwrap();
    let (p1, r): (Plain, _) = PqXK::responder(rp, PRO, rs)
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    let (m2, r) = r.write_message_2(&P).unwrap();
    let (p2, i): (Plain, _) = i.read_message_2(&m2).unwrap();
    // proven after message 2: remote_static, not claimed_static
    assert_eq!(i.remote_static().as_ref(), rpk.as_ref());
    let (m3, i) = i.write_message_3(is, &P).unwrap();
    let (p3, r): (Claim, _) = r.read_message_3_with(&m3, accept).unwrap();
    let (m4, rpend): (_, PendingTransport<PqXK>) = r.write_message_4(&P).unwrap();
    let (p4, mut it): (Plain, Transport<PqXK>) = i.read_message_4(&m4).unwrap();
    let rt = ping_confirms(&mut it, rpend);
    assert_eq!(rt.remote_static().unwrap().as_ref(), ipk.as_ref());
    assert_eq!(rt.vouch(p3).unwrap(), P);
    assert_ne!(&m3[..PK], ipk.as_ref());
    let _ = (p1, p2, p4);
}

#[test]
fn pq_ix() {
    let mut ip = prov(1);
    let (is, ipk) = static_pair(&mut ip);
    let mut rp = prov(2);
    let (rs, rpk) = static_pair(&mut rp);
    let (m1, i) = PqIX::initiator(ip, PRO).write_message_1(is, &P).unwrap();
    let (p1, r): (Claim, _) = PqIX::responder(rp, PRO)
        .read_message_1_with(&m1, accept)
        .unwrap();
    let (m2, r) = r.write_message_2(rs, &P).unwrap();
    let (p2, i): (Claim, _) = i.read_message_2_with(&m2, accept).unwrap();
    let (m3, ipend): (_, PendingTransport<PqIX>) = i.write_message_3(&P).unwrap();
    let (p3, mut rt): (Plain, Transport<PqIX>) = r.read_message_3(&m3).unwrap();
    assert_eq!(rt.remote_static().unwrap().as_ref(), ipk.as_ref());
    assert_eq!(rt.vouch(p1).unwrap(), P);
    let it = pong_confirms(ipend, &mut rt);
    assert_eq!(it.remote_static().unwrap().as_ref(), rpk.as_ref());
    assert_eq!(it.vouch(p2).unwrap(), P);
    // msg 1: e clear, s IN CLEAR, payload in clear
    assert_eq!(m1.len(), PK + PK + 8);
    assert_eq!(&m1[PK..2 * PK], ipk.as_ref());
    assert_eq!(&m1[2 * PK..], &P);
    // msg 2: ekem CT, skem CT+16, s PK+16 (encrypted)
    assert_ne!(&m2[CT + CT + 16..CT + CT + 16 + PK], rpk.as_ref());
    let _ = p3;
}
