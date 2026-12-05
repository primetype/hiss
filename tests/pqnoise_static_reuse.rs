//! One long-lived static key per party, reused across PQNoise handshakes the
//! way a server reuses its own: each handshake consumes a `duplicate` of the
//! key, and the original stays with the caller.
//!
//! pqIK and pqXX run several handshakes in a row from the same two keys,
//! and pqN reuses its recipient's key the same way. Every handshake must
//! complete, confirm and carry transport traffic, and the peer must see the
//! original's public key as the static every time.

use hiss::curve::mlkem::{MlKem768PrivateKey, MlKem1024PrivateKey};
use hiss::noise::{Claimed, HandshakeError, PendingTransport, Protocol, Transport};
use hiss::provider::{CryptoKeyProvider, EphemeralOnly};
use rand::SeedableRng;
use rand::rngs::StdRng;

const PRO: &[u8] = b"hiss pqnoise static reuse";
const ROUNDS: u64 = 4;

type Prov = EphemeralOnly<StdRng>;

fn prov(seed: u64) -> Prov {
    EphemeralOnly::new(StdRng::seed_from_u64(seed))
}

fn same<K: AsRef<[u8]>>(a: &K, b: &K) -> bool {
    a.as_ref() == b.as_ref()
}

fn accept<K>(_: Claimed<&K>) -> Result<(), HandshakeError> {
    Ok(())
}

/// The pending side confirms on the peer's first record; then one record in
/// each direction.
fn finish<P: Protocol>(pending: PendingTransport<P>, it: &mut Transport<P>) {
    let mut wire = [0u8; 64];
    let mut out = [0u8; 64];
    let n = it.send(b"confirm", &mut wire).unwrap();
    let (m, mut rt) = pending.confirm(&wire[..n], &mut out).unwrap();
    assert_eq!(&out[..m], b"confirm");
    let n = rt.send(b"reply", &mut wire).unwrap();
    let m = it.receive(&wire[..n], &mut out).unwrap();
    assert_eq!(&out[..m], b"reply");
}

macro_rules! reuse_suite {
    ($m:ident, $curve:ident, $private:ident) => {
        mod $m {
            use super::*;
            use hiss::noise::{Blake2b, ChaChaPoly, $curve};

            hiss::noise! {
                pub PqN as "pqN"<$curve, ChaChaPoly, Blake2b> {
                    <- s
                    ...
                    -> skem
                }
            }
            hiss::noise! {
                pub PqIK as "pqIK"<$curve, ChaChaPoly, Blake2b> {
                    <- s
                    ...
                    -> skem, e, s
                    <- ekem, skem
                }
            }
            hiss::noise! {
                pub PqXX as "pqXX"<$curve, ChaChaPoly, Blake2b> {
                    -> e
                    <- ekem, s
                    -> skem, s
                    <- skem
                }
            }

            /// The two long-lived statics, generated once.
            fn statics() -> ($private, $private) {
                let i: $private =
                    CryptoKeyProvider::<$curve>::generate_static_key(&mut prov(1)).unwrap();
                let r: $private =
                    CryptoKeyProvider::<$curve>::generate_static_key(&mut prov(2)).unwrap();
                (i, r)
            }

            #[test]
            fn pq_ik_reuses_both_statics() {
                let (i_static, r_static) = statics();
                let r_pub = r_static.public_key().clone();
                for round in 0..ROUNDS {
                    let (m1, hs) = PqIK::initiator(prov(10 + 2 * round), PRO, r_pub.clone())
                        .write_message_1(i_static.duplicate())
                        .unwrap();
                    let rs = PqIK::responder(prov(11 + 2 * round), PRO, r_static.duplicate())
                        .unwrap()
                        .read_message_1_with(&m1, |c| {
                            assert!(same(*c.unverified(), i_static.public_key()));
                            Ok(())
                        })
                        .unwrap();
                    let (m2, pending) = rs.write_message_2().unwrap();
                    let mut it = hs.read_message_2(&m2).unwrap();
                    assert!(same(it.remote_static().unwrap(), r_static.public_key()));
                    finish(pending, &mut it);
                }
            }

            #[test]
            fn pq_xx_reuses_both_statics() {
                let (i_static, r_static) = statics();
                for round in 0..ROUNDS {
                    let (m1, hs) = PqXX::initiator(prov(20 + 2 * round), PRO)
                        .write_message_1()
                        .unwrap();
                    let rs = PqXX::responder(prov(21 + 2 * round), PRO)
                        .read_message_1(&m1)
                        .unwrap();
                    let (m2, rs) = rs.write_message_2(r_static.duplicate()).unwrap();
                    let hs = hs.read_message_2(&m2).unwrap();
                    assert!(same(
                        *hs.claimed_static().unverified(),
                        r_static.public_key()
                    ));
                    let (m3, hs) = hs.write_message_3(i_static.duplicate()).unwrap();
                    let rs = rs.read_message_3_with(&m3, accept).unwrap();
                    let (m4, pending) = rs.write_message_4().unwrap();
                    let mut it = hs.read_message_4(&m4).unwrap();
                    assert!(same(it.remote_static().unwrap(), r_static.public_key()));
                    finish(pending, &mut it);
                }
            }

            #[test]
            fn pq_n_reuses_the_recipient_static() {
                let (_, r_static) = statics();
                let r_pub = r_static.public_key().clone();
                for round in 0..ROUNDS {
                    let (m1, mut tx) = PqN::initiator(prov(30 + 2 * round), PRO, r_pub.clone())
                        .write_message_1()
                        .unwrap();
                    let mut rx = PqN::responder(prov(31 + 2 * round), PRO, r_static.duplicate())
                        .unwrap()
                        .read_message_1(&m1)
                        .unwrap();
                    let mut wire = [0u8; 64];
                    let n = tx.encrypt(b"one way", &mut wire).unwrap();
                    let mut out = [0u8; 64];
                    let m = rx.decrypt(&wire[..n], &mut out).unwrap();
                    assert_eq!(&out[..m], b"one way");
                }
            }
        }
    };
}

reuse_suite!(mlkem768, MlKem768, MlKem768PrivateKey);
reuse_suite!(mlkem1024, MlKem1024, MlKem1024PrivateKey);
