//! `SharedKem` in real PQNoise handshakes, over ML-KEM-768 and ML-KEM-1024:
//! pqIK and pqIKpsk1 (one-shot and staged reads) and pqXX end to end over
//! handles to one static; byte-identical messages and equal session ids
//! against the inner provider under the same randomness; many states over one
//! static, concurrently, on several threads; and the static's lifetime: it
//! outlives its owner for as long as an unfinished handshake holds a handle,
//! and is dropped exactly once, when the last holder goes.
//!
//! Integration tests link the library built without `cfg(test)`, so they
//! cannot see the wipe log. They observe "the key is dropped, once, here"
//! through `Counting`, an inner provider whose key counts its own drops; the
//! unit tests in `src/provider/shared/tests.rs` pin that the drop of an ML-KEM
//! key behind a handle is its wipe, and `tests/shared_kem_heap.rs` observes the
//! wipe of the real key in a handshake.

use std::error::Error as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use hiss::curve::mlkem::Error as MlKemError;
use hiss::noise::{Claimed, HandshakeError, PendingTransport, Protocol, Transport};
use hiss::provider::{
    CryptoKeyProvider, EphemeralOnly, KemProvider, ProviderExt, SharedKem, SharedKemKey,
    SharedKemStatic,
};
use hiss::psk::Psk;
use rand::SeedableRng;
use rand::rngs::StdRng;

const PRO: &[u8] = b"hiss shared kem";
const ROUNDS: u64 = 4;
/// Handshakes per pattern in the concurrency test, and the threads they run on.
const PARKED: usize = 64;
const THREADS: usize = 4;

type Prov = EphemeralOnly<StdRng>;

fn prov(seed: u64) -> Prov {
    EphemeralOnly::new(StdRng::seed_from_u64(seed))
}

fn shared(seed: u64) -> SharedKem<Prov> {
    SharedKem::new(prov(seed))
}

fn drops(c: &AtomicUsize) -> usize {
    c.load(Ordering::SeqCst)
}

fn send_sync<T: Send + Sync>(_: &T) {}

fn accept<K>(_: Claimed<&K>) -> Result<(), HandshakeError> {
    Ok(())
}

/// The pending side confirms on the initiator's first record; then one record
/// back. Returns both transports and the first record's bytes.
fn confirm<P: Protocol>(
    pending: PendingTransport<P>,
    it: &mut Transport<P>,
) -> (Transport<P>, Vec<u8>) {
    let mut wire = [0u8; 64];
    let mut out = [0u8; 64];
    let n = it.send(b"confirm", &mut wire).unwrap();
    let record = wire[..n].to_vec();
    let (m, mut rt) = pending
        .confirm(&wire[..n], &mut out)
        .map_err(HandshakeError::from)
        .unwrap();
    assert_eq!(&out[..m], b"confirm");
    let n = rt.send(b"reply", &mut wire).unwrap();
    let m = it.receive(&wire[..n], &mut out).unwrap();
    assert_eq!(&out[..m], b"reply");
    assert_eq!(rt.session_id(), it.session_id());
    (rt, record)
}

/// What a run leaves on the wire, and the session id both sides reached.
#[derive(Debug, PartialEq, Eq)]
struct Transcript {
    messages: Vec<Vec<u8>>,
    first_record: Vec<u8>,
    session_id: Vec<u8>,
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
enum CountingError {
    Inner(MlKemError),
    Boom(Boom),
}
impl std::fmt::Display for CountingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inner(e) => e.fmt(f),
            Self::Boom(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for CountingError {}

macro_rules! shared_suite {
    ($m:ident, $curve:ident, $private:ident, $public:ident, $ciphertext:ident) => {
        mod $m {
            use super::*;
            use hiss::curve::mlkem::{$ciphertext, $private, $public};
            use hiss::noise::{Blake2b, ChaChaPoly, KemCurve, $curve};

            hiss::noise! {
                pub PqIK as "pqIK"<$curve, ChaChaPoly, Blake2b> {
                    <- s
                    ...
                    -> skem, e, s [8]
                    <- ekem, skem
                }
            }
            hiss::noise! {
                pub PqIKpsk1 as "pqIKpsk1"<$curve, ChaChaPoly, Blake2b> {
                    <- s
                    ...
                    -> skem, e, s, psk [8]
                    <- ekem, skem
                }
            }
            hiss::noise! {
                pub PqIX as "pqIX"<$curve, ChaChaPoly, Blake2b> {
                    -> e, s
                    <- ekem, skem, s
                    -> skem
                }
            }
            hiss::noise! {
                pub PqKX as "pqKX"<$curve, ChaChaPoly, Blake2b> {
                    -> s
                    ...
                    -> e
                    <- ekem, skem, s
                    -> skem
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

            // ── A key that counts its drops ─────────────────────────

            /// An ML-KEM key that counts its own drops in a shared counter.
            struct Counted {
                key: $private,
                drops: Arc<AtomicUsize>,
            }

            impl Counted {
                fn new(key: $private, drops: &Arc<AtomicUsize>) -> Self {
                    Self {
                        key,
                        drops: Arc::clone(drops),
                    }
                }
            }

            impl Drop for Counted {
                fn drop(&mut self) {
                    self.drops.fetch_add(1, Ordering::SeqCst);
                }
            }

            /// `EphemeralOnly`, with keys that count their drops (ephemerals
            /// in the provider's own counter) and decapsulation that can be
            /// made to fail. Draws exactly what `EphemeralOnly` draws.
            struct Counting {
                inner: Prov,
                ephemeral_drops: Arc<AtomicUsize>,
                fail_decaps: bool,
            }

            impl Counting {
                fn new(seed: u64) -> Self {
                    Self {
                        inner: prov(seed),
                        ephemeral_drops: Arc::new(AtomicUsize::new(0)),
                        fail_decaps: false,
                    }
                }
            }

            impl CryptoKeyProvider<$curve> for Counting {
                type Error = CountingError;
                type PrivateKey = Counted;
                fn public_key(&self, key: &Counted) -> Result<$public, CountingError> {
                    CryptoKeyProvider::<$curve>::public_key(&self.inner, &key.key)
                        .map_err(CountingError::Inner)
                }
                fn generate_static_key(&mut self) -> Result<Counted, CountingError> {
                    let key = CryptoKeyProvider::<$curve>::generate_static_key(&mut self.inner)
                        .map_err(CountingError::Inner)?;
                    Ok(Counted::new(key, &Arc::new(AtomicUsize::new(0))))
                }
                fn generate_ephemeral_key(&mut self) -> Result<Counted, CountingError> {
                    let key = CryptoKeyProvider::<$curve>::generate_ephemeral_key(&mut self.inner)
                        .map_err(CountingError::Inner)?;
                    Ok(Counted::new(key, &self.ephemeral_drops))
                }
            }

            impl KemProvider<$curve> for Counting {
                fn encapsulate(
                    &mut self,
                    peer: &$public,
                ) -> Result<($ciphertext, <$curve as KemCurve>::SharedSecret), CountingError>
                {
                    KemProvider::<$curve>::encapsulate(&mut self.inner, peer)
                        .map_err(CountingError::Inner)
                }
                fn decapsulate(
                    &self,
                    key: &Counted,
                    ciphertext: &$ciphertext,
                ) -> Result<<$curve as KemCurve>::SharedSecret, CountingError> {
                    if self.fail_decaps {
                        return Err(CountingError::Boom(Boom));
                    }
                    KemProvider::<$curve>::decapsulate(&self.inner, &key.key, ciphertext)
                        .map_err(CountingError::Inner)
                }
            }

            fn counting(seed: u64) -> SharedKem<Counting> {
                SharedKem::new(Counting::new(seed))
            }

            /// A static generated from `seed`, with its public key.
            fn static_key(seed: u64) -> ($private, $public) {
                let key = prov(seed).generate::<$curve>().unwrap();
                let public = key.public_key().clone();
                (key, public)
            }

            /// A counted static's owner, its public key and its drop counter.
            fn counted_static(seed: u64) -> (SharedKemStatic<Counted>, $public, Arc<AtomicUsize>) {
                let (key, public) = static_key(seed);
                let drops = Arc::new(AtomicUsize::new(0));
                (
                    SharedKemStatic::new(Counted::new(key, &drops)),
                    public,
                    drops,
                )
            }

            // ── What the wrapper does not hide ──────────────────────

            /// Pins "That is not a barrier around the key" (`SharedKem`,
            /// "What it does not do"): a handle is typed by the key, so a
            /// `SharedKem` over an inner provider of the caller's own, with
            /// the same private key type, is handed `&K` for a static that was
            /// generated through another `SharedKem` and made an owner with
            /// `into_shared`. It reads the seed, and a `duplicate` it takes
            /// outlives every holder of the shared key.
            #[test]
            fn an_inner_provider_of_your_own_is_handed_the_key() {
                type Seen = Arc<Mutex<Option<[u8; 64]>>>;
                type Kept = Arc<Mutex<Option<$private>>>;
                struct Peek {
                    seed: Seen,
                    copy: Kept,
                }
                impl CryptoKeyProvider<$curve> for Peek {
                    type Error = MlKemError;
                    type PrivateKey = $private;
                    fn public_key(&self, key: &$private) -> Result<$public, MlKemError> {
                        *self.seed.lock().unwrap() = Some(*key.to_seed());
                        *self.copy.lock().unwrap() = Some(key.duplicate());
                        Ok(key.public_key().clone())
                    }
                    fn generate_static_key(&mut self) -> Result<$private, MlKemError> {
                        unreachable!("not used by this test")
                    }
                    fn generate_ephemeral_key(&mut self) -> Result<$private, MlKemError> {
                        unreachable!("not used by this test")
                    }
                }
                impl KemProvider<$curve> for Peek {
                    fn encapsulate(
                        &mut self,
                        _: &$public,
                    ) -> Result<($ciphertext, <$curve as KemCurve>::SharedSecret), MlKemError>
                    {
                        unreachable!("not used by this test")
                    }
                    fn decapsulate(
                        &self,
                        _: &$private,
                        _: &$ciphertext,
                    ) -> Result<<$curve as KemCurve>::SharedSecret, MlKemError> {
                        unreachable!("not used by this test")
                    }
                }

                let (expected, public) = static_key(90);
                let server: SharedKemStatic<$private> =
                    shared(90).generate::<$curve>().unwrap().into_shared();
                let seed: Seen = Arc::new(Mutex::new(None));
                let copy: Kept = Arc::new(Mutex::new(None));
                let peek = SharedKem::new(Peek {
                    seed: Arc::clone(&seed),
                    copy: Arc::clone(&copy),
                });
                let handle: SharedKemKey<$private> = server.handle();
                assert_eq!(peek.public(&handle).unwrap(), public);
                drop(handle);
                drop(server);
                drop(peek);

                let seen = seed
                    .lock()
                    .unwrap()
                    .take()
                    .expect("the inner provider saw &K");
                assert_eq!(&seen, expected.to_seed());
                let copy = copy
                    .lock()
                    .unwrap()
                    .take()
                    .expect("the inner provider kept a copy");
                assert_eq!(copy.to_seed(), expected.to_seed());
                assert_eq!(copy.public_key(), &public);
            }

            // ── End to end over handles ─────────────────────────────

            /// pqIK (one-shot with the identity hook, and staged) and
            /// pqIKpsk1 (one-shot and staged), several rounds from one owner
            /// per side: every handshake completes, confirms, releases its
            /// claimed payload and carries a record each way, and both sides
            /// see the owners' public keys.
            #[test]
            fn pq_ik_one_shot_and_staged_over_handles() {
                let (i_key, i_pub) = static_key(1);
                let (r_key, r_pub) = static_key(2);
                let client = SharedKemStatic::new(i_key);
                let server = SharedKemStatic::new(r_key);
                let psk = Psk::from_bytes([7; 32]);
                for round in 0..ROUNDS {
                    for staged in [false, true] {
                        let base = 100 + 10 * round + if staged { 5 } else { 0 };

                        let (m1, ini) = PqIK::initiator(shared(base), PRO, r_pub.clone())
                            .write_message_1(client.handle(), b"payload1")
                            .unwrap();
                        let rsp = PqIK::responder(shared(base + 1), PRO, server.handle()).unwrap();
                        let (p1, rs2) = if staged {
                            let (claimed, mid) = rsp.read_message_1_intro(&m1).unwrap();
                            assert_eq!(claimed.unverified(), &i_pub);
                            mid.complete().unwrap()
                        } else {
                            rsp.read_message_1_with(&m1, |c| {
                                assert_eq!(*c.unverified(), &i_pub);
                                Ok(())
                            })
                            .unwrap()
                        };
                        let (m2, pending) = rs2.write_message_2().unwrap();
                        let mut it = ini.read_message_2(&m2).unwrap();
                        assert_eq!(it.remote_static(), Some(&r_pub));
                        let (rt, _) = confirm(pending, &mut it);
                        assert_eq!(rt.vouch(p1).unwrap(), *b"payload1");
                        assert_eq!(rt.remote_static(), Some(&i_pub));

                        let (m1, ini) = PqIKpsk1::initiator(shared(base + 2), PRO, r_pub.clone())
                            .write_message_1(client.handle(), &psk, b"payload1")
                            .unwrap();
                        let rsp =
                            PqIKpsk1::responder(shared(base + 3), PRO, server.handle()).unwrap();
                        let (p1, rs2) = if staged {
                            let (claimed, mid) = rsp.read_message_1_intro(&m1).unwrap();
                            assert_eq!(claimed.unverified(), &i_pub);
                            mid.complete(&psk).unwrap()
                        } else {
                            rsp.read_message_1(&m1, &psk).unwrap()
                        };
                        let (m2, pending) = rs2.write_message_2().unwrap();
                        let mut it = ini.read_message_2(&m2).unwrap();
                        assert_eq!(it.remote_static(), Some(&r_pub));
                        let (rt, _) = confirm(pending, &mut it);
                        assert_eq!(rt.vouch(p1).unwrap(), *b"payload1");
                        assert_eq!(rt.remote_static(), Some(&i_pub));
                    }
                }
            }

            /// pqXX over handles: the responder's goes in at message 2, the
            /// initiator's at message 3.
            #[test]
            fn pq_xx_over_handles() {
                let (i_key, i_pub) = static_key(3);
                let (r_key, r_pub) = static_key(4);
                let client = SharedKemStatic::new(i_key);
                let server = SharedKemStatic::new(r_key);
                for round in 0..ROUNDS {
                    let (m1, hs) = PqXX::initiator(shared(200 + 2 * round), PRO)
                        .write_message_1()
                        .unwrap();
                    let rs = PqXX::responder(shared(201 + 2 * round), PRO)
                        .read_message_1(&m1)
                        .unwrap();
                    let (m2, rs) = rs.write_message_2(server.handle()).unwrap();
                    let hs = hs.read_message_2(&m2).unwrap();
                    assert_eq!(*hs.claimed_static().unverified(), &r_pub);
                    let (m3, hs) = hs.write_message_3(client.handle()).unwrap();
                    let rs = rs.read_message_3_with(&m3, accept).unwrap();
                    let (m4, pending) = rs.write_message_4().unwrap();
                    let mut it = hs.read_message_4(&m4).unwrap();
                    assert_eq!(it.remote_static(), Some(&r_pub));
                    let (rt, _) = confirm(pending, &mut it);
                    assert_eq!(rt.remote_static(), Some(&i_pub));
                }
            }

            // ── The same bytes as the inner provider ────────────────

            fn ik_run<CP: KemProvider<$curve>>(
                provider: impl Fn(u64) -> CP,
                i_static: CP::PrivateKey,
                r_static: CP::PrivateKey,
                r_pub: &$public,
                staged: bool,
            ) -> Transcript {
                let (m1, ini) = PqIK::initiator(provider(300), PRO, r_pub.clone())
                    .write_message_1(i_static, b"payload1")
                    .unwrap();
                let rsp = PqIK::responder(provider(301), PRO, r_static).unwrap();
                let (p1, rs2) = if staged {
                    rsp.read_message_1_intro(&m1).unwrap().1.complete().unwrap()
                } else {
                    rsp.read_message_1(&m1).unwrap()
                };
                let (m2, pending) = rs2.write_message_2().unwrap();
                let mut it = ini.read_message_2(&m2).unwrap();
                let (rt, first_record) = confirm(pending, &mut it);
                assert_eq!(rt.vouch(p1).unwrap(), *b"payload1");
                Transcript {
                    messages: vec![m1.to_vec(), m2.to_vec()],
                    first_record,
                    session_id: it.session_id().as_bytes().to_vec(),
                }
            }

            fn ikpsk1_run<CP: KemProvider<$curve>>(
                provider: impl Fn(u64) -> CP,
                i_static: CP::PrivateKey,
                r_static: CP::PrivateKey,
                r_pub: &$public,
                staged: bool,
            ) -> Transcript {
                let psk = Psk::from_bytes([9; 32]);
                let (m1, ini) = PqIKpsk1::initiator(provider(310), PRO, r_pub.clone())
                    .write_message_1(i_static, &psk, b"payload1")
                    .unwrap();
                let rsp = PqIKpsk1::responder(provider(311), PRO, r_static).unwrap();
                let (p1, rs2) = if staged {
                    rsp.read_message_1_intro(&m1)
                        .unwrap()
                        .1
                        .complete(&psk)
                        .unwrap()
                } else {
                    rsp.read_message_1(&m1, &psk).unwrap()
                };
                let (m2, pending) = rs2.write_message_2().unwrap();
                let mut it = ini.read_message_2(&m2).unwrap();
                let (rt, first_record) = confirm(pending, &mut it);
                assert_eq!(rt.vouch(p1).unwrap(), *b"payload1");
                Transcript {
                    messages: vec![m1.to_vec(), m2.to_vec()],
                    first_record,
                    session_id: it.session_id().as_bytes().to_vec(),
                }
            }

            fn xx_run<CP: KemProvider<$curve>>(
                provider: impl Fn(u64) -> CP,
                i_static: CP::PrivateKey,
                r_static: CP::PrivateKey,
            ) -> Transcript {
                let (m1, hs) = PqXX::initiator(provider(320), PRO)
                    .write_message_1()
                    .unwrap();
                let rs = PqXX::responder(provider(321), PRO)
                    .read_message_1(&m1)
                    .unwrap();
                let (m2, rs) = rs.write_message_2(r_static).unwrap();
                let hs = hs.read_message_2(&m2).unwrap();
                let (m3, hs) = hs.write_message_3(i_static).unwrap();
                let rs = rs.read_message_3_with(&m3, accept).unwrap();
                let (m4, pending) = rs.write_message_4().unwrap();
                let mut it = hs.read_message_4(&m4).unwrap();
                let (_, first_record) = confirm(pending, &mut it);
                Transcript {
                    messages: vec![m1.to_vec(), m2.to_vec(), m3.to_vec(), m4.to_vec()],
                    first_record,
                    session_id: it.session_id().as_bytes().to_vec(),
                }
            }

            /// Under the same coins and statics, a run with `EphemeralOnly` and
            /// a `duplicate` per handshake, and one with `SharedKem` and a
            /// handle per handshake, write byte-identical messages and first
            /// records and reach the same session id (the runs check that both
            /// sides of each agree).
            #[test]
            fn same_coins_same_bytes() {
                let (i_key, _) = static_key(5);
                let (r_key, r_pub) = static_key(6);
                let client = SharedKemStatic::new(i_key.duplicate());
                let server = SharedKemStatic::new(r_key.duplicate());

                for staged in [false, true] {
                    let bare = ik_run(prov, i_key.duplicate(), r_key.duplicate(), &r_pub, staged);
                    let wrapped = ik_run(shared, client.handle(), server.handle(), &r_pub, staged);
                    assert_eq!(wrapped, bare, "pqIK, staged: {staged}");

                    let bare =
                        ikpsk1_run(prov, i_key.duplicate(), r_key.duplicate(), &r_pub, staged);
                    let wrapped =
                        ikpsk1_run(shared, client.handle(), server.handle(), &r_pub, staged);
                    assert_eq!(wrapped, bare, "pqIKpsk1, staged: {staged}");
                }
                let bare = xx_run(prov, i_key.duplicate(), r_key.duplicate());
                let wrapped = xx_run(shared, client.handle(), server.handle());
                assert_eq!(wrapped, bare, "pqXX");
            }

            // ── Many states over one static, on several threads ─────

            /// Many pqIK and pqIKpsk1 responders over one static: each worker
            /// thread makes handles from a shared `&SharedKemStatic`, runs
            /// staged intros (which decapsulate with the shared key) and
            /// one-shot handshakes concurrently with the others, and parks its
            /// mid-states. The owners are then dropped (retired) and nothing
            /// is dropped; every mid-state is completed on a thread other
            /// than the one that read its intro; the static is dropped exactly
            /// once, after the last one completes.
            #[test]
            fn many_states_share_one_static_across_threads() {
                let (server, r_pub, server_drops) = counted_static(7);
                let (client, _, client_drops) = counted_static(8);
                let psk = Psk::from_bytes([3; 32]);

                // Phase 1: concurrent intros and one-shot handshakes.
                let parked = std::thread::scope(|s| {
                    let workers: Vec<_> = (0..THREADS)
                        .map(|t| {
                            let (server, client, r_pub, psk) = (&server, &client, &r_pub, &psk);
                            s.spawn(move || {
                                let me = std::thread::current().id();
                                let mut ik = Vec::new();
                                let mut ikpsk1 = Vec::new();
                                for j in 0..PARKED / THREADS {
                                    let seed = 1000 + 100 * t as u64 + 10 * j as u64;
                                    // pqIK, staged and parked.
                                    let (m1, ini) =
                                        PqIK::initiator(counting(seed), PRO, r_pub.clone())
                                            .write_message_1(client.handle(), b"payload1")
                                            .unwrap();
                                    let (_, mid) =
                                        PqIK::responder(counting(seed + 1), PRO, server.handle())
                                            .unwrap()
                                            .read_message_1_intro(&m1)
                                            .unwrap();
                                    send_sync(&mid);
                                    ik.push((me, mid, ini));
                                    // pqIKpsk1, staged and parked.
                                    let (m1, ini) =
                                        PqIKpsk1::initiator(counting(seed + 2), PRO, r_pub.clone())
                                            .write_message_1(client.handle(), psk, b"payload1")
                                            .unwrap();
                                    let (_, mid) = PqIKpsk1::responder(
                                        counting(seed + 3),
                                        PRO,
                                        server.handle(),
                                    )
                                    .unwrap()
                                    .read_message_1_intro(&m1)
                                    .unwrap();
                                    send_sync(&mid);
                                    ikpsk1.push((me, mid, ini));
                                    // A one-shot pqIK handshake, start to finish.
                                    let (m1, ini) =
                                        PqIK::initiator(counting(seed + 4), PRO, r_pub.clone())
                                            .write_message_1(client.handle(), b"payload1")
                                            .unwrap();
                                    let (p1, rs2) =
                                        PqIK::responder(counting(seed + 5), PRO, server.handle())
                                            .unwrap()
                                            .read_message_1(&m1)
                                            .unwrap();
                                    let (m2, pending) = rs2.write_message_2().unwrap();
                                    let mut it = ini.read_message_2(&m2).unwrap();
                                    let (rt, _) = confirm(pending, &mut it);
                                    assert_eq!(rt.vouch(p1).unwrap(), *b"payload1");
                                }
                                (ik, ikpsk1)
                            })
                        })
                        .collect();
                    workers
                        .into_iter()
                        .map(|w| w.join().unwrap())
                        .collect::<Vec<_>>()
                });

                // Retire both keys while every parked state holds them.
                drop(server);
                drop(client);
                assert_eq!(
                    drops(&server_drops),
                    0,
                    "retired, still held by parked states"
                );
                assert_eq!(drops(&client_drops), 0, "retired, still held by initiators");

                // Phase 2: complete each worker's states on the next worker.
                let mut batches: Vec<_> = parked.into_iter().collect();
                batches.rotate_left(1);
                let completed = std::thread::scope(|s| {
                    let workers: Vec<_> = batches
                        .into_iter()
                        .map(|(ik, ikpsk1)| {
                            let psk = &psk;
                            s.spawn(move || {
                                let me = std::thread::current().id();
                                let mut n = 0;
                                for (intro_thread, mid, ini) in ik {
                                    assert_ne!(intro_thread, me, "completed elsewhere");
                                    let (p1, rs2) = mid.complete().unwrap();
                                    let (m2, pending) = rs2.write_message_2().unwrap();
                                    let mut it = ini.read_message_2(&m2).unwrap();
                                    let (rt, _) = confirm(pending, &mut it);
                                    assert_eq!(rt.vouch(p1).unwrap(), *b"payload1");
                                    n += 1;
                                }
                                for (intro_thread, mid, ini) in ikpsk1 {
                                    assert_ne!(intro_thread, me, "completed elsewhere");
                                    let (p1, rs2) = mid.complete(psk).unwrap();
                                    let (m2, pending) = rs2.write_message_2().unwrap();
                                    let mut it = ini.read_message_2(&m2).unwrap();
                                    let (rt, _) = confirm(pending, &mut it);
                                    assert_eq!(rt.vouch(p1).unwrap(), *b"payload1");
                                    n += 1;
                                }
                                n
                            })
                        })
                        .collect();
                    workers
                        .into_iter()
                        .map(|w| w.join().unwrap())
                        .sum::<usize>()
                });
                assert_eq!(completed, 2 * PARKED);
                assert_eq!(
                    drops(&server_drops),
                    1,
                    "dropped once, after the last state"
                );
                assert_eq!(
                    drops(&client_drops),
                    1,
                    "dropped once, after the last state"
                );
            }

            // ── A retired key outlives retirement while held ────────

            /// (a) A parked staged responder keeps a retired key until it
            /// writes message 2, which completes it; (d) one dropped unfinished
            /// releases it at the drop.
            #[test]
            fn retired_key_outlives_retirement_in_a_parked_responder() {
                let (i_key, _) = static_key(9);
                let (server, r_pub, d) = counted_static(10);
                let (m1, ini) = PqIK::initiator(prov(11), PRO, r_pub.clone())
                    .write_message_1(i_key.duplicate(), b"payload1")
                    .unwrap();
                let (_, mid) = PqIK::responder(counting(12), PRO, server.handle())
                    .unwrap()
                    .read_message_1_intro(&m1)
                    .unwrap();
                drop(server);
                assert_eq!(drops(&d), 0, "retired, held by the parked mid-state");
                let (p1, rs2) = mid.complete().unwrap();
                assert_eq!(drops(&d), 0, "complete does not finish the handshake");
                let (m2, pending) = rs2.write_message_2().unwrap();
                assert_eq!(drops(&d), 1, "message 2 completes it: the last holder");
                let mut it = ini.read_message_2(&m2).unwrap();
                let (rt, _) = confirm(pending, &mut it);
                assert_eq!(rt.vouch(p1).unwrap(), *b"payload1");

                // (d) Parked, retired, then dropped unfinished.
                let (server, r_pub, d) = counted_static(13);
                let (m1, _) = PqIK::initiator(prov(14), PRO, r_pub)
                    .write_message_1(i_key, b"payload1")
                    .unwrap();
                let (_, mid) = PqIK::responder(counting(15), PRO, server.handle())
                    .unwrap()
                    .read_message_1_intro(&m1)
                    .unwrap();
                drop(server);
                assert_eq!(drops(&d), 0);
                drop(mid);
                assert_eq!(drops(&d), 1, "the unfinished state was the last holder");
            }

            /// (b) A pqIK initiator decapsulates message 2's `skem` with its
            /// static: it keeps a retired key until it reads message 2.
            #[test]
            fn retired_key_outlives_retirement_in_an_initiator() {
                let (client, _, d) = counted_static(16);
                let (r_key, r_pub) = static_key(17);
                let (m1, ini) = PqIK::initiator(counting(18), PRO, r_pub)
                    .write_message_1(client.handle(), b"payload1")
                    .unwrap();
                drop(client);
                assert_eq!(drops(&d), 0, "the dial holds it");
                let (p1, rs2) = PqIK::responder(prov(19), PRO, r_key)
                    .unwrap()
                    .read_message_1(&m1)
                    .unwrap();
                let (m2, pending) = rs2.write_message_2().unwrap();
                assert_eq!(drops(&d), 0, "the answer has not been read");
                let mut it = ini.read_message_2(&m2).unwrap();
                assert_eq!(drops(&d), 1, "read with the retired key, then dropped");
                let (rt, _) = confirm(pending, &mut it);
                assert_eq!(rt.vouch(p1).unwrap(), *b"payload1");
            }

            /// (b') The initiators of the other patterns: a pqXX initiator
            /// decapsulates the last message's `skem` with its static and keeps
            /// it until that read; a pqIX or pqKX initiator decapsulates
            /// message 2's `skem` with it and keeps it one step longer, until it
            /// writes message 3, which completes it.
            #[test]
            fn retired_key_outlives_retirement_in_other_initiators() {
                // pqXX: the static goes in at message 3.
                let (client, _, d) = counted_static(50);
                let (r_key, _) = static_key(51);
                let (m1, hs) = PqXX::initiator(counting(52), PRO)
                    .write_message_1()
                    .unwrap();
                let rs = PqXX::responder(prov(53), PRO).read_message_1(&m1).unwrap();
                let (m2, rs) = rs.write_message_2(r_key).unwrap();
                let hs = hs.read_message_2(&m2).unwrap();
                let (m3, hs) = hs.write_message_3(client.handle()).unwrap();
                drop(client);
                let rs = rs.read_message_3_with(&m3, accept).unwrap();
                let (m4, pending) = rs.write_message_4().unwrap();
                assert_eq!(drops(&d), 0, "message 4 not read yet");
                let mut it = hs.read_message_4(&m4).unwrap();
                assert_eq!(drops(&d), 1, "message 4 read with the retired key");
                confirm(pending, &mut it);

                // pqIX: the static goes in at message 1.
                let (client, i_pub, d) = counted_static(54);
                let (r_key, _) = static_key(55);
                let (m1, hs) = PqIX::initiator(counting(56), PRO)
                    .write_message_1(client.handle())
                    .unwrap();
                drop(client);
                let rs = PqIX::responder(prov(57), PRO)
                    .read_message_1_with(&m1, accept)
                    .unwrap();
                let (m2, rs) = rs.write_message_2(r_key).unwrap();
                let hs = hs.read_message_2_with(&m2, accept).unwrap();
                assert_eq!(drops(&d), 0, "read with the retired key, not complete");
                let (m3, pending) = hs.write_message_3().unwrap();
                assert_eq!(drops(&d), 1, "message 3 completes it");
                let mut rt = rs.read_message_3(&m3).unwrap();
                assert_eq!(rt.remote_static(), Some(&i_pub));
                confirm(pending, &mut rt);

                // pqKX: the static goes in at construction.
                let (client, i_pub, d) = counted_static(58);
                let (r_key, _) = static_key(59);
                let hs = PqKX::initiator(counting(60), PRO, client.handle()).unwrap();
                drop(client);
                let (m1, hs) = hs.write_message_1().unwrap();
                let rs = PqKX::responder(prov(61), PRO, i_pub)
                    .read_message_1(&m1)
                    .unwrap();
                let (m2, rs) = rs.write_message_2(r_key).unwrap();
                let hs = hs.read_message_2_with(&m2, accept).unwrap();
                assert_eq!(drops(&d), 0, "read with the retired key, not complete");
                let (m3, pending) = hs.write_message_3().unwrap();
                assert_eq!(drops(&d), 1, "message 3 completes it");
                let mut rt = rs.read_message_3(&m3).unwrap();
                confirm(pending, &mut rt);
            }

            /// (c) A pqXX responder decapsulates message 3's `skem` with its
            /// static and keeps it until it writes message 4.
            #[test]
            fn retired_key_outlives_retirement_in_a_pq_xx_responder() {
                let (server, _, d) = counted_static(20);
                let (i_key, _) = static_key(21);
                let (m1, hs) = PqXX::initiator(prov(22), PRO).write_message_1().unwrap();
                let rs = PqXX::responder(counting(23), PRO)
                    .read_message_1(&m1)
                    .unwrap();
                let (m2, rs) = rs.write_message_2(server.handle()).unwrap();
                drop(server);
                let hs = hs.read_message_2(&m2).unwrap();
                let (m3, hs) = hs.write_message_3(i_key).unwrap();
                let rs = rs.read_message_3_with(&m3, accept).unwrap();
                assert_eq!(drops(&d), 0, "message 3 read with the retired key");
                let (m4, pending) = rs.write_message_4().unwrap();
                assert_eq!(drops(&d), 1, "message 4 completes it");
                let mut it = hs.read_message_4(&m4).unwrap();
                confirm(pending, &mut it);
            }

            /// (e) A failed read consumes the state and releases its handle at
            /// the error; (f) with two holders, the key is dropped when the
            /// second finishes, not the first.
            #[test]
            fn retired_key_released_by_a_failure_and_by_the_last_of_two() {
                let (i_key, _) = static_key(24);
                let (server, r_pub, d) = counted_static(25);
                let (m1, ini) = PqIK::initiator(prov(26), PRO, r_pub.clone())
                    .write_message_1(i_key.duplicate(), b"payload1")
                    .unwrap();
                let rsp = PqIK::responder(counting(27), PRO, server.handle()).unwrap();
                drop(server);
                let mut bad = m1;
                bad[0] ^= 0x01;
                assert!(matches!(
                    rsp.read_message_1_intro(&bad),
                    Err(HandshakeError::DecryptionFailed)
                ));
                assert_eq!(drops(&d), 1, "the failed state was the last holder");

                // (f) Two holders.
                let (server, r_pub, d) = counted_static(28);
                let (m1b, ini_b) = PqIK::initiator(prov(29), PRO, r_pub)
                    .write_message_1(i_key, b"payload1")
                    .unwrap();
                let first = PqIK::responder(counting(30), PRO, server.handle()).unwrap();
                let second = PqIK::responder(counting(31), PRO, server.handle()).unwrap();
                drop(server);
                let (_, rs2) = first.read_message_1(&m1b).unwrap();
                let (m2, _) = rs2.write_message_2().unwrap();
                assert_eq!(drops(&d), 0, "the second still holds it");
                let (_, rs2) = second.read_message_1(&m1b).unwrap();
                let (_, _) = rs2.write_message_2().unwrap();
                assert_eq!(drops(&d), 1, "the second was the last holder");
                // The initiator answers the first.
                let _ = ini_b.read_message_2(&m2).unwrap();
                drop(ini);
            }

            /// A fault of the inner provider passes through unchanged: the
            /// intro fails with `HandshakeError::Crypto` whose source is the
            /// inner provider's error, and the consumed state releases its
            /// handle.
            #[test]
            fn errors_pass_through() {
                let (i_key, _) = static_key(32);
                let (server, r_pub, d) = counted_static(33);
                let (m1, _) = PqIK::initiator(prov(34), PRO, r_pub)
                    .write_message_1(i_key, b"payload1")
                    .unwrap();
                let mut failing = Counting::new(35);
                failing.fail_decaps = true;
                let rsp = PqIK::responder(SharedKem::new(failing), PRO, server.handle()).unwrap();
                drop(server);
                let Err(e) = rsp.read_message_1_intro(&m1) else {
                    panic!("a provider fault at intro is an error");
                };
                assert!(matches!(e, HandshakeError::Crypto(_)), "got {e:?}");
                assert!(matches!(
                    e.source().and_then(|s| s.downcast_ref::<CountingError>()),
                    Some(CountingError::Boom(_))
                ));
                assert_eq!(drops(&d), 1, "the consumed state released its handle");
            }

            /// A static generated through the wrapper is the inner provider's
            /// key; `into_shared` makes it an owner that serves handshakes,
            /// and `public` reads its public key through the handle.
            #[test]
            fn generate_through_the_wrapper() {
                let (_, expected) = static_key(36);
                let mut p = shared(36);
                let generated: SharedKemKey<$private> = p.generate::<$curve>().unwrap();
                assert_eq!(p.public(&generated).unwrap(), expected);
                let server = generated.into_shared();
                let h = server.handle();
                assert_eq!(p.public(&h).unwrap(), expected);

                let (i_key, _) = static_key(37);
                let (m1, ini) = PqIK::initiator(prov(38), PRO, expected.clone())
                    .write_message_1(i_key, b"payload1")
                    .unwrap();
                let (p1, rs2) = PqIK::responder(shared(39), PRO, h)
                    .unwrap()
                    .read_message_1(&m1)
                    .unwrap();
                let (m2, pending) = rs2.write_message_2().unwrap();
                let mut it = ini.read_message_2(&m2).unwrap();
                assert_eq!(it.remote_static(), Some(&expected));
                let (rt, _) = confirm(pending, &mut it);
                assert_eq!(rt.vouch(p1).unwrap(), *b"payload1");
            }

            /// The `Debug` a consumer gets prints no key material.
            #[test]
            fn debug_is_redacted() {
                let (key, _) = static_key(40);
                let server = SharedKemStatic::new(key);
                assert_eq!(format!("{server:?}"), "SharedKemStatic(..)");
                assert_eq!(format!("{:?}", server.handle()), "SharedKemKey(..)");
                let e = shared(41).generate_ephemeral::<$curve>().unwrap();
                assert_eq!(format!("{e:?}"), "SharedKemKey(..)");
            }

            /// The public types, and pqIK states over the wrapper, are `Send`
            /// and `Sync`.
            #[test]
            fn send_sync_bounds() {
                let (i_key, _) = static_key(42);
                let (r_key, r_pub) = static_key(43);
                let server = SharedKemStatic::new(r_key);
                let client = SharedKemStatic::new(i_key);
                let p = shared(44);
                let h = server.handle();
                send_sync(&server);
                send_sync(&h);
                send_sync(&p);
                let ini = PqIK::initiator(shared(45), PRO, r_pub.clone());
                send_sync(&ini);
                let (m1, ini) = ini.write_message_1(client.handle(), b"payload1").unwrap();
                send_sync(&ini);
                let rsp = PqIK::responder(p, PRO, h).unwrap();
                send_sync(&rsp);
                let (_, mid) = rsp.read_message_1_intro(&m1).unwrap();
                send_sync(&mid);
            }
        }
    };
}

shared_suite!(
    mlkem768,
    MlKem768,
    MlKem768PrivateKey,
    MlKem768PublicKey,
    MlKem768Ciphertext
);
shared_suite!(
    mlkem1024,
    MlKem1024,
    MlKem1024PrivateKey,
    MlKem1024PublicKey,
    MlKem1024Ciphertext
);
