//! hiss ↔ hiss round trips of every shipped PQNoise pattern, through the
//! state machines `noise!` generates.
//!
//! Each of the 14 patterns (the 13 of the PQNoise paper plus the
//! `pqIKpsk1` extension) is driven end to end, both roles, over eleven
//! suites that cover both ML-KEM parameter sets, both ciphers and all five
//! hashes, the README Quickstart's `MlKem768` / `ChaChaPoly` / `Blake2b`
//! among them. Every message carries a payload, so each read exercises the
//! `Claimed` / plain split the confirmation analysis decides; the pending
//! side confirms on its peer's first transport record and then `vouch`es
//! for what it read as a claim; transport traffic is checked in both
//! directions (one direction for the one-way `pqN`).

use hiss::curve::Curve;
use hiss::noise::{Claimed, HandshakeError, PendingTransport, Protocol, Transport};
use hiss::noise::{TransportRecv, TransportSend};
use hiss::provider::{CryptoKeyProvider, EphemeralOnly};
use hiss::psk::Psk;
use rand::SeedableRng;
use rand::rngs::StdRng;

const PRO: &[u8] = b"hiss pqnoise round trip";
const P1: [u8; 8] = [1; 8];
const P2: [u8; 8] = [2; 8];
const P3: [u8; 8] = [3; 8];
const P4: [u8; 8] = [4; 8];

type Prov = EphemeralOnly<StdRng>;

fn prov(seed: u64) -> Prov {
    EphemeralOnly::new(StdRng::seed_from_u64(seed))
}

fn static_pair<Cu>(p: &mut Prov) -> (<Prov as CryptoKeyProvider<Cu>>::PrivateKey, Cu::PublicKey)
where
    Cu: Curve,
    Prov: CryptoKeyProvider<Cu>,
{
    let key = p.generate_static_key().unwrap();
    let public = p.public_key(&key).unwrap();
    (key, public)
}

fn same<K: AsRef<[u8]>>(a: &K, b: &K) -> bool {
    a.as_ref() == b.as_ref()
}

/// Both directions of a full transport pair.
fn exchange<P: Protocol>(a: &mut Transport<P>, b: &mut Transport<P>) {
    one_direction(a, b);
    one_direction(b, a);
}

fn one_direction<P: Protocol>(from: &mut Transport<P>, to: &mut Transport<P>) {
    for msg in [&b"first"[..], b"", b"third record"] {
        let mut wire = [0u8; 64];
        let n = from.send(msg, &mut wire).unwrap();
        let mut out = [0u8; 64];
        let m = to.receive(&wire[..n], &mut out).unwrap();
        assert_eq!(&out[..m], msg);
    }
}

/// The pending side sends early (allowed), then confirms on the peer's
/// first record.
fn confirm<P: Protocol>(mut pending: PendingTransport<P>, peer: &mut Transport<P>) -> Transport<P> {
    let mut wire = [0u8; 64];
    let n = pending.send(b"before confirmation", &mut wire).unwrap();
    let mut out = [0u8; 64];
    let m = peer.receive(&wire[..n], &mut out).unwrap();
    assert_eq!(&out[..m], b"before confirmation");

    let n = peer.send(b"confirm", &mut wire).unwrap();
    let (m, confirmed) = pending.confirm(&wire[..n], &mut out).unwrap();
    assert_eq!(&out[..m], b"confirm");
    confirmed
}

fn accept<K>(_: Claimed<&K>) -> Result<(), HandshakeError> {
    Ok(())
}

macro_rules! pq_suite {
    ($m:ident, $curve:ident, $cipher:ident, $hash:ident) => {
        mod $m {
            use super::*;
            use hiss::noise::{$cipher, $curve, $hash};

            type Cu = $curve;

            hiss::noise! {
                pub PqN as "pqN"<$curve, $cipher, $hash> {
                    <- s
                    ...
                    -> skem [8]
                }
            }
            hiss::noise! {
                pub PqNN as "pqNN"<$curve, $cipher, $hash> {
                    -> e [8]
                    <- ekem [8]
                }
            }
            hiss::noise! {
                pub PqNK as "pqNK"<$curve, $cipher, $hash> {
                    <- s
                    ...
                    -> skem, e [8]
                    <- ekem [8]
                }
            }
            hiss::noise! {
                pub PqNX as "pqNX"<$curve, $cipher, $hash> {
                    -> e [8]
                    <- ekem, s [8]
                    -> skem [8]
                }
            }
            hiss::noise! {
                pub PqKN as "pqKN"<$curve, $cipher, $hash> {
                    -> s
                    ...
                    -> e [8]
                    <- ekem, skem [8]
                }
            }
            hiss::noise! {
                pub PqKK as "pqKK"<$curve, $cipher, $hash> {
                    -> s
                    <- s
                    ...
                    -> skem, e [8]
                    <- ekem, skem [8]
                }
            }
            hiss::noise! {
                pub PqKX as "pqKX"<$curve, $cipher, $hash> {
                    -> s
                    ...
                    -> e [8]
                    <- ekem, skem, s [8]
                    -> skem [8]
                }
            }
            hiss::noise! {
                pub PqXN as "pqXN"<$curve, $cipher, $hash> {
                    -> e [8]
                    <- ekem [8]
                    -> s [8]
                    <- skem [8]
                }
            }
            hiss::noise! {
                pub PqXK as "pqXK"<$curve, $cipher, $hash> {
                    <- s
                    ...
                    -> skem, e [8]
                    <- ekem [8]
                    -> s [8]
                    <- skem [8]
                }
            }
            hiss::noise! {
                pub PqXX as "pqXX"<$curve, $cipher, $hash> {
                    -> e [8]
                    <- ekem, s [8]
                    -> skem, s [8]
                    <- skem [8]
                }
            }
            hiss::noise! {
                pub PqIN as "pqIN"<$curve, $cipher, $hash> {
                    -> e, s [8]
                    <- ekem, skem [8]
                }
            }
            hiss::noise! {
                pub PqIK as "pqIK"<$curve, $cipher, $hash> {
                    <- s
                    ...
                    -> skem, e, s [8]
                    <- ekem, skem [8]
                }
            }
            hiss::noise! {
                pub PqIX as "pqIX"<$curve, $cipher, $hash> {
                    -> e, s [8]
                    <- ekem, skem, s [8]
                    -> skem [8]
                }
            }
            hiss::noise! {
                pub PqIKpsk1 as "pqIKpsk1"<$curve, $cipher, $hash> {
                    <- s
                    ...
                    -> skem, e, s, psk [8]
                    <- ekem, skem [8]
                }
            }

            #[test]
            fn pq_n() {
                let (mut ip, mut rp) = (prov(1), prov(2));
                let _ = &mut ip;
                let (r_s, r_pub) = static_pair::<Cu>(&mut rp);
                let hs = PqN::initiator(ip, PRO, r_pub.clone());
                assert!(same(*hs.claimed_static().unverified(), &r_pub));
                let (m1, mut tx): (_, TransportSend<PqN>) = hs.write_message_1(&P1).unwrap();
                let (p1, mut rx): (_, TransportRecv<PqN>) = PqN::responder(rp, PRO, r_s)
                    .unwrap()
                    .read_message_1(&m1)
                    .unwrap();
                assert_eq!(p1, P1);
                assert!(same(tx.remote_static().unwrap(), &r_pub));
                assert!(rx.remote_static().is_none());
                for msg in [&b"one way"[..], b""] {
                    let mut wire = [0u8; 64];
                    let n = tx.encrypt(msg, &mut wire).unwrap();
                    let mut out = [0u8; 64];
                    let m = rx.decrypt(&wire[..n], &mut out).unwrap();
                    assert_eq!(&out[..m], msg);
                }
            }

            #[test]
            fn pq_nn() {
                let (m1, hs) = PqNN::initiator(prov(1), PRO).write_message_1(&P1).unwrap();
                let (p1, rs) = PqNN::responder(prov(2), PRO).read_message_1(&m1).unwrap();
                assert_eq!(p1, P1);
                let (m2, mut rt) = rs.write_message_2(&P2).unwrap();
                let (p2, mut it) = hs.read_message_2(&m2).unwrap();
                assert_eq!(p2, P2);
                assert!(it.remote_static().is_none() && rt.remote_static().is_none());
                exchange(&mut it, &mut rt);
            }

            #[test]
            fn pq_nk() {
                let mut rp = prov(2);
                let (r_s, r_pub) = static_pair::<Cu>(&mut rp);
                let hs = PqNK::initiator(prov(1), PRO, r_pub.clone());
                assert!(same(*hs.claimed_static().unverified(), &r_pub));
                let (m1, hs) = hs.write_message_1(&P1).unwrap();
                let (p1, rs) = PqNK::responder(rp, PRO, r_s)
                    .unwrap()
                    .read_message_1(&m1)
                    .unwrap();
                assert_eq!(p1, P1);
                let (m2, mut rt): (_, Transport<PqNK>) = rs.write_message_2(&P2).unwrap();
                let (p2, mut it): ([u8; 8], Transport<PqNK>) = hs.read_message_2(&m2).unwrap();
                assert_eq!(p2, P2);
                assert!(same(it.remote_static().unwrap(), &r_pub));
                exchange(&mut it, &mut rt);
            }

            #[test]
            fn pq_nx() {
                let mut rp = prov(2);
                let (r_s, r_pub) = static_pair::<Cu>(&mut rp);
                let (m1, hs) = PqNX::initiator(prov(1), PRO).write_message_1(&P1).unwrap();
                let (p1, rs) = PqNX::responder(rp, PRO).read_message_1(&m1).unwrap();
                assert_eq!(p1, P1);
                let (m2, rs) = rs.write_message_2(r_s, &P2).unwrap();
                let (p2, hs) = hs
                    .read_message_2_with(&m2, |c| {
                        assert!(same(*c.unverified(), &r_pub));
                        Ok(())
                    })
                    .unwrap();
                let p2: Claimed<[u8; 8]> = p2;
                assert!(same(*hs.claimed_static().unverified(), &r_pub));
                let (m3, pending): (_, PendingTransport<PqNX>) = hs.write_message_3(&P3).unwrap();
                assert!(same(*pending.claimed_static().unverified(), &r_pub));
                let (p3, mut rt): ([u8; 8], Transport<PqNX>) = rs.read_message_3(&m3).unwrap();
                assert_eq!(p3, P3);
                let it = confirm(pending, &mut rt);
                assert!(same(it.remote_static().unwrap(), &r_pub));
                assert_eq!(it.vouch(p2).unwrap(), P2);
                let mut it = it;
                exchange(&mut it, &mut rt);
            }

            #[test]
            fn pq_kn() {
                let mut ip = prov(1);
                let (i_s, i_pub) = static_pair::<Cu>(&mut ip);
                let (m1, hs) = PqKN::initiator(ip, PRO, i_s)
                    .unwrap()
                    .write_message_1(&P1)
                    .unwrap();
                let rs = PqKN::responder(prov(2), PRO, i_pub.clone());
                assert!(same(*rs.claimed_static().unverified(), &i_pub));
                let (p1, rs) = rs.read_message_1(&m1).unwrap();
                let p1: Claimed<[u8; 8]> = p1;
                let (m2, pending): (_, PendingTransport<PqKN>) = rs.write_message_2(&P2).unwrap();
                let (p2, mut it): ([u8; 8], Transport<PqKN>) = hs.read_message_2(&m2).unwrap();
                assert_eq!(p2, P2);
                let mut rt = confirm(pending, &mut it);
                assert!(same(rt.remote_static().unwrap(), &i_pub));
                assert_eq!(rt.vouch(p1).unwrap(), P1);
                exchange(&mut it, &mut rt);
            }

            #[test]
            fn pq_kk() {
                let (mut ip, mut rp) = (prov(1), prov(2));
                let (i_s, i_pub) = static_pair::<Cu>(&mut ip);
                let (r_s, r_pub) = static_pair::<Cu>(&mut rp);
                let hs = PqKK::initiator(ip, PRO, i_s, r_pub.clone()).unwrap();
                assert!(same(*hs.claimed_static().unverified(), &r_pub));
                let (m1, hs) = hs.write_message_1(&P1).unwrap();
                let rs = PqKK::responder(rp, PRO, i_pub.clone(), r_s).unwrap();
                assert!(same(*rs.claimed_static().unverified(), &i_pub));
                let (p1, rs) = rs.read_message_1(&m1).unwrap();
                let p1: Claimed<[u8; 8]> = p1;
                let (m2, pending) = rs.write_message_2(&P2).unwrap();
                let (p2, mut it): ([u8; 8], Transport<PqKK>) = hs.read_message_2(&m2).unwrap();
                assert_eq!(p2, P2);
                assert!(same(it.remote_static().unwrap(), &r_pub));
                let mut rt = confirm(pending, &mut it);
                assert!(same(rt.remote_static().unwrap(), &i_pub));
                assert_eq!(rt.vouch(p1).unwrap(), P1);
                exchange(&mut it, &mut rt);
            }

            #[test]
            fn pq_kx() {
                let (mut ip, mut rp) = (prov(1), prov(2));
                let (i_s, i_pub) = static_pair::<Cu>(&mut ip);
                let (r_s, r_pub) = static_pair::<Cu>(&mut rp);
                let (m1, hs) = PqKX::initiator(ip, PRO, i_s)
                    .unwrap()
                    .write_message_1(&P1)
                    .unwrap();
                let (p1, rs) = PqKX::responder(rp, PRO, i_pub.clone())
                    .read_message_1(&m1)
                    .unwrap();
                let p1: Claimed<[u8; 8]> = p1;
                let (m2, rs) = rs.write_message_2(r_s, &P2).unwrap();
                assert!(same(*rs.claimed_static().unverified(), &i_pub));
                let (p2, hs) = hs.read_message_2_with(&m2, accept).unwrap();
                let p2: Claimed<[u8; 8]> = p2;
                let (m3, pending) = hs.write_message_3(&P3).unwrap();
                let (p3, mut rt): ([u8; 8], Transport<PqKX>) = rs.read_message_3(&m3).unwrap();
                assert_eq!(p3, P3);
                assert!(same(rt.remote_static().unwrap(), &i_pub));
                assert_eq!(rt.vouch(p1).unwrap(), P1);
                let mut it = confirm(pending, &mut rt);
                assert!(same(it.remote_static().unwrap(), &r_pub));
                assert_eq!(it.vouch(p2).unwrap(), P2);
                exchange(&mut it, &mut rt);
            }

            #[test]
            fn pq_xn() {
                let mut ip = prov(1);
                let (i_s, i_pub) = static_pair::<Cu>(&mut ip);
                let (m1, hs) = PqXN::initiator(ip, PRO).write_message_1(&P1).unwrap();
                let (p1, rs) = PqXN::responder(prov(2), PRO).read_message_1(&m1).unwrap();
                assert_eq!(p1, P1);
                let (m2, rs) = rs.write_message_2(&P2).unwrap();
                let (p2, hs) = hs.read_message_2(&m2).unwrap();
                assert_eq!(p2, P2);
                let (m3, hs) = hs.write_message_3(i_s, &P3).unwrap();
                let (p3, rs) = rs
                    .read_message_3_with(&m3, |c| {
                        assert!(same(*c.unverified(), &i_pub));
                        Ok(())
                    })
                    .unwrap();
                let p3: Claimed<[u8; 8]> = p3;
                assert!(same(*rs.claimed_static().unverified(), &i_pub));
                let (m4, pending) = rs.write_message_4(&P4).unwrap();
                let (p4, mut it): ([u8; 8], Transport<PqXN>) = hs.read_message_4(&m4).unwrap();
                assert_eq!(p4, P4);
                let mut rt = confirm(pending, &mut it);
                assert_eq!(rt.vouch(p3).unwrap(), P3);
                exchange(&mut it, &mut rt);
            }

            #[test]
            fn pq_xk() {
                let (mut ip, mut rp) = (prov(1), prov(2));
                let (i_s, i_pub) = static_pair::<Cu>(&mut ip);
                let (r_s, r_pub) = static_pair::<Cu>(&mut rp);
                let (m1, hs) = PqXK::initiator(ip, PRO, r_pub.clone())
                    .write_message_1(&P1)
                    .unwrap();
                let (p1, rs) = PqXK::responder(rp, PRO, r_s)
                    .unwrap()
                    .read_message_1(&m1)
                    .unwrap();
                assert_eq!(p1, P1);
                let (m2, rs) = rs.write_message_2(&P2).unwrap();
                let (p2, hs) = hs.read_message_2(&m2).unwrap();
                assert_eq!(p2, P2);
                // The responder sent under the `skem` to its static: proven.
                assert!(same(hs.remote_static(), &r_pub));
                let (m3, hs) = hs.write_message_3(i_s, &P3).unwrap();
                let (p3, rs) = rs.read_message_3(&m3).unwrap();
                let p3: Claimed<[u8; 8]> = p3;
                let (m4, pending) = rs.write_message_4(&P4).unwrap();
                let (p4, mut it): ([u8; 8], Transport<PqXK>) = hs.read_message_4(&m4).unwrap();
                assert_eq!(p4, P4);
                let mut rt = confirm(pending, &mut it);
                assert!(same(rt.remote_static().unwrap(), &i_pub));
                assert_eq!(rt.vouch(p3).unwrap(), P3);
                exchange(&mut it, &mut rt);
            }

            #[test]
            fn pq_xx() {
                let (mut ip, mut rp) = (prov(1), prov(2));
                let (i_s, i_pub) = static_pair::<Cu>(&mut ip);
                let (r_s, r_pub) = static_pair::<Cu>(&mut rp);
                let (m1, hs) = PqXX::initiator(ip, PRO).write_message_1(&P1).unwrap();
                let (p1, rs) = PqXX::responder(rp, PRO).read_message_1(&m1).unwrap();
                assert_eq!(p1, P1);
                let (m2, rs) = rs.write_message_2(r_s, &P2).unwrap();
                let (p2, hs) = hs.read_message_2(&m2).unwrap();
                let p2: Claimed<[u8; 8]> = p2;
                assert!(same(*hs.claimed_static().unverified(), &r_pub));
                let (m3, hs) = hs.write_message_3(i_s, &P3).unwrap();
                let (p3, rs) = rs.read_message_3_with(&m3, accept).unwrap();
                let p3: Claimed<[u8; 8]> = p3;
                let (m4, pending) = rs.write_message_4(&P4).unwrap();
                let (p4, mut it): ([u8; 8], Transport<PqXX>) = hs.read_message_4(&m4).unwrap();
                assert_eq!(p4, P4);
                assert!(same(it.remote_static().unwrap(), &r_pub));
                assert_eq!(it.vouch(p2).unwrap(), P2);
                let mut rt = confirm(pending, &mut it);
                assert!(same(rt.remote_static().unwrap(), &i_pub));
                assert_eq!(rt.vouch(p3).unwrap(), P3);
                exchange(&mut it, &mut rt);
            }

            #[test]
            fn pq_in() {
                let mut ip = prov(1);
                let (i_s, i_pub) = static_pair::<Cu>(&mut ip);
                let (m1, hs) = PqIN::initiator(ip, PRO).write_message_1(i_s, &P1).unwrap();
                let (p1, rs) = PqIN::responder(prov(2), PRO)
                    .read_message_1_with(&m1, accept)
                    .unwrap();
                let p1: Claimed<[u8; 8]> = p1;
                let (m2, pending) = rs.write_message_2(&P2).unwrap();
                let (p2, mut it): ([u8; 8], Transport<PqIN>) = hs.read_message_2(&m2).unwrap();
                assert_eq!(p2, P2);
                let mut rt = confirm(pending, &mut it);
                assert!(same(rt.remote_static().unwrap(), &i_pub));
                assert_eq!(rt.vouch(p1).unwrap(), P1);
                exchange(&mut it, &mut rt);
            }

            #[test]
            fn pq_ik() {
                let (mut ip, mut rp) = (prov(1), prov(2));
                let (i_s, i_pub) = static_pair::<Cu>(&mut ip);
                let (r_s, r_pub) = static_pair::<Cu>(&mut rp);
                let hs = PqIK::initiator(ip, PRO, r_pub.clone());
                assert!(same(*hs.claimed_static().unverified(), &r_pub));
                let (m1, hs) = hs.write_message_1(i_s, &P1).unwrap();
                let (p1, rs) = PqIK::responder(rp, PRO, r_s)
                    .unwrap()
                    .read_message_1_with(&m1, |c| {
                        assert!(same(*c.unverified(), &i_pub));
                        Ok(())
                    })
                    .unwrap();
                let p1: Claimed<[u8; 8]> = p1;
                assert!(same(*rs.claimed_static().unverified(), &i_pub));
                let (m2, pending) = rs.write_message_2(&P2).unwrap();
                let (p2, mut it): ([u8; 8], Transport<PqIK>) = hs.read_message_2(&m2).unwrap();
                assert_eq!(p2, P2);
                assert!(same(it.remote_static().unwrap(), &r_pub));
                let mut rt = confirm(pending, &mut it);
                assert!(same(rt.remote_static().unwrap(), &i_pub));
                assert_eq!(rt.vouch(p1).unwrap(), P1);
                exchange(&mut it, &mut rt);
            }

            #[test]
            fn pq_ix() {
                let (mut ip, mut rp) = (prov(1), prov(2));
                let (i_s, i_pub) = static_pair::<Cu>(&mut ip);
                let (r_s, r_pub) = static_pair::<Cu>(&mut rp);
                let (m1, hs) = PqIX::initiator(ip, PRO).write_message_1(i_s, &P1).unwrap();
                let (p1, rs) = PqIX::responder(rp, PRO)
                    .read_message_1_with(&m1, accept)
                    .unwrap();
                let p1: Claimed<[u8; 8]> = p1;
                let (m2, rs) = rs.write_message_2(r_s, &P2).unwrap();
                let (p2, hs) = hs.read_message_2_with(&m2, accept).unwrap();
                let p2: Claimed<[u8; 8]> = p2;
                let (m3, pending) = hs.write_message_3(&P3).unwrap();
                let (p3, mut rt): ([u8; 8], Transport<PqIX>) = rs.read_message_3(&m3).unwrap();
                assert_eq!(p3, P3);
                assert!(same(rt.remote_static().unwrap(), &i_pub));
                assert_eq!(rt.vouch(p1).unwrap(), P1);
                let mut it = confirm(pending, &mut rt);
                assert!(same(it.remote_static().unwrap(), &r_pub));
                assert_eq!(it.vouch(p2).unwrap(), P2);
                exchange(&mut it, &mut rt);
            }

            #[test]
            fn pq_ikpsk1() {
                let (mut ip, mut rp) = (prov(1), prov(2));
                let (i_s, i_pub) = static_pair::<Cu>(&mut ip);
                let (r_s, r_pub) = static_pair::<Cu>(&mut rp);
                let psk = Psk::from_bytes([0x5A; 32]);
                let (m1, hs) = PqIKpsk1::initiator(ip, PRO, r_pub.clone())
                    .write_message_1(i_s, &psk, &P1)
                    .unwrap();
                let (p1, rs) = PqIKpsk1::responder(rp, PRO, r_s)
                    .unwrap()
                    .read_message_1_with(&m1, |c| {
                        assert!(same(*c.unverified(), &i_pub));
                        Ok(Psk::from_bytes([0x5A; 32]))
                    })
                    .unwrap();
                let p1: Claimed<[u8; 8]> = p1;
                let (m2, pending) = rs.write_message_2(&P2).unwrap();
                let (p2, mut it): ([u8; 8], Transport<PqIKpsk1>) = hs.read_message_2(&m2).unwrap();
                assert_eq!(p2, P2);
                assert!(same(it.remote_static().unwrap(), &r_pub));
                let mut rt = confirm(pending, &mut it);
                assert!(same(rt.remote_static().unwrap(), &i_pub));
                assert_eq!(rt.vouch(p1).unwrap(), P1);
                exchange(&mut it, &mut rt);
            }
        }
    };
}

pq_suite!(mlkem768_chachapoly_sha256, MlKem768, ChaChaPoly, Sha256);
pq_suite!(mlkem768_aesgcm_sha512, MlKem768, AesGcm, Sha512);
pq_suite!(mlkem768_chachapoly_blake2s, MlKem768, ChaChaPoly, Blake2s);
pq_suite!(mlkem768_aesgcm_blake2b, MlKem768, AesGcm, Blake2b);
pq_suite!(mlkem1024_aesgcm_sha256, MlKem1024, AesGcm, Sha256);
pq_suite!(mlkem1024_chachapoly_sha512, MlKem1024, ChaChaPoly, Sha512);
pq_suite!(mlkem1024_aesgcm_blake2s, MlKem1024, AesGcm, Blake2s);
pq_suite!(mlkem1024_chachapoly_blake2b, MlKem1024, ChaChaPoly, Blake2b);
pq_suite!(mlkem768_chachapoly_sha384, MlKem768, ChaChaPoly, Sha384);
pq_suite!(mlkem1024_aesgcm_sha384, MlKem1024, AesGcm, Sha384);
// The README Quickstart's suite.
pq_suite!(mlkem768_chachapoly_blake2b, MlKem768, ChaChaPoly, Blake2b);
