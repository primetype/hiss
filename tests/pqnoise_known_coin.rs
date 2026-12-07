//! Pins a documented limitation of the PQNoise handshakes: with no
//! randomness hardening, "a predictable random number generator on either
//! side costs authentication as well as confidentiality"
//! (`docs/pqnoise.md`, § What is unstandardised or unproven, "No randomness
//! hardening by default"; the same statement in `SECURITY.md`, `README.md`,
//! `src/lib.rs` and `src/noise/pattern.rs`).
//!
//! What is measured is the active case: a forger who knows an honest
//! party's coins impersonates that party's peer. The tests that accept the
//! forger pin the authentication half. The rest are controls (unknown coins,
//! a missing PSK, classical IK) or a check of what the forger knows. The
//! confidentiality half is pinned only in passing, where the forger reads
//! the honest party's message-2 payload (pqIK) or first record (pqIK,
//! pqIKpsk1). No passive eavesdropper is tested.
//!
//! Every test runs in-process between test parties. A party's coins are
//! "predictable" when its generator is a script the forger also holds. The
//! forger holds public keys only: it runs the generated state machine with
//! a provider whose static "private key" is the public key it claims plus
//! the coin it expects the honest party to encapsulate to that key with;
//! asked to decapsulate with that static, it re-encapsulates from the coin
//! instead. Coins are drawn in the documented order (`docs/pqnoise.md`,
//! § Randomness: coin order): `d`, `z` for an `e` and `m` for each `ekem`
//! or `skem`, in token order.
//!
//! The classical control does the same over X25519 `IK`: the forger knows
//! the honest party's ephemeral private key (re-derived from its coins), and
//! computes every DH it can from it; the one it cannot compute is `ss`.

use std::cell::Cell;
use std::convert::Infallible;
use std::rc::Rc;

use hiss::noise::{Curve, DhCurve, HandshakeError, KemCurve, Transport, X25519};
use hiss::provider::{CryptoKeyProvider, DhProvider, EphemeralOnly, KemProvider};
use hiss::psk::Psk;
use rand::rngs::StdRng;
use rand::{SeedableRng, TryCryptoRng, TryRng};

const PRO: &[u8] = b"hiss pqnoise known coin";
const P1: [u8; 8] = [1; 8];
const P2: [u8; 8] = [2; 8];
const P3: [u8; 8] = [3; 8];
const P4: [u8; 8] = [4; 8];

/// The coins of the honest party in the tests where the forger knows them.
const KNOWN: u8 = 0xC1;
/// The coins of the honest party in the controls: the forger still uses
/// the [`KNOWN`] ones.
const UNKNOWN: u8 = 0xD7;

/// A scripted generator: hands out `bytes` in order and counts what it has
/// handed out. Panics when exhausted, so a test also pins how many coins a
/// party draws.
#[derive(Clone)]
struct Script {
    bytes: Rc<Vec<u8>>,
    pos: Rc<Cell<usize>>,
}

impl Script {
    /// `blocks` 32-byte coins, block `i` filled with `fill + i`.
    fn new(fill: u8, blocks: usize) -> Self {
        let bytes = (0..blocks)
            .flat_map(|i| [fill.wrapping_add(i as u8); 32])
            .collect();
        Self {
            bytes: Rc::new(bytes),
            pos: Rc::new(Cell::new(0)),
        }
    }
    /// Coin `i` (32 bytes) of the script, as the forger knows it.
    fn coin(&self, i: usize) -> [u8; 32] {
        self.bytes[32 * i..32 * (i + 1)].try_into().unwrap()
    }
    /// Bytes drawn so far, by every clone of this script.
    fn used(&self) -> usize {
        self.pos.get()
    }
}

impl TryRng for Script {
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
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let at = self.pos.get();
        let end = at + dst.len();
        assert!(end <= self.bytes.len(), "script exhausted at offset {at}");
        dst.copy_from_slice(&self.bytes[at..end]);
        self.pos.set(end);
        Ok(())
    }
}

// Marker only: a script stands in for the predictable generator under test.
impl TryCryptoRng for Script {}

fn rng(seed: u64) -> EphemeralOnly<StdRng> {
    EphemeralOnly::new(StdRng::seed_from_u64(seed))
}

fn script(s: &Script) -> EphemeralOnly<Script> {
    EphemeralOnly::new(s.clone())
}

fn record<P: hiss::noise::Protocol>(tr: &mut Transport<P>, text: &[u8]) -> Vec<u8> {
    let mut wire = vec![0u8; text.len() + 16];
    let n = tr.send(text, &mut wire).unwrap();
    wire.truncate(n);
    wire
}

macro_rules! kem_suite {
    ($m:ident, $curve:ident) => {
        mod $m {
            use super::*;
            use hiss::noise::{Blake2b, ChaChaPoly, Claimed, $curve};

            type Pk = <$curve as Curve>::PublicKey;
            type Sk = <EphemeralOnly<StdRng> as CryptoKeyProvider<$curve>>::PrivateKey;
            type Ct = <$curve as KemCurve>::Ciphertext;
            type Ss = <$curve as KemCurve>::SharedSecret;

            hiss::noise! {
                pub PqIK as "pqIK"<$curve, ChaChaPoly, Blake2b> {
                    <- s
                    ...
                    -> skem, e, s [8]
                    <- ekem, skem [8]
                }
            }
            hiss::noise! {
                pub PqIKpsk1 as "pqIKpsk1"<$curve, ChaChaPoly, Blake2b> {
                    <- s
                    ...
                    -> skem, e, s, psk [8]
                    <- ekem, skem [8]
                }
            }
            hiss::noise! {
                pub PqXX as "pqXX"<$curve, ChaChaPoly, Blake2b> {
                    -> e [8]
                    <- ekem, s [8]
                    -> skem, s [8]
                    <- skem [8]
                }
            }

            fn static_key(seed: u64) -> (Sk, Pk) {
                let mut p = rng(seed);
                let key = CryptoKeyProvider::<$curve>::generate_static_key(&mut p).unwrap();
                let public = CryptoKeyProvider::<$curve>::public_key(&p, &key).unwrap();
                (key, public)
            }

            fn same(a: &Pk, b: &Pk) -> bool {
                a.as_ref() == b.as_ref()
            }

            /// The forger's static "private key": a key it holds, or a
            /// public key it claims and the coin it expects the peer to
            /// encapsulate to that key with.
            enum FKey {
                Real(Sk),
                Claimed { public: Pk, coin: [u8; 32] },
            }

            /// The forger's provider. Its own ephemerals and encapsulations
            /// come from its own generator; asked to decapsulate with a
            /// claimed static, it re-encapsulates to that static from the
            /// coin. Records whether the re-encapsulation reproduced the
            /// peer's ciphertext.
            struct Forger {
                inner: EphemeralOnly<StdRng>,
                reproduced: Rc<Cell<Option<bool>>>,
            }

            fn forger(seed: u64) -> (Forger, Rc<Cell<Option<bool>>>) {
                let reproduced = Rc::new(Cell::new(None));
                let f = Forger {
                    inner: rng(seed),
                    reproduced: reproduced.clone(),
                };
                (f, reproduced)
            }

            impl CryptoKeyProvider<$curve> for Forger {
                type Error = hiss::curve::mlkem::Error;
                type PrivateKey = FKey;
                fn public_key(&self, key: &FKey) -> Result<Pk, Self::Error> {
                    match key {
                        FKey::Real(k) => CryptoKeyProvider::<$curve>::public_key(&self.inner, k),
                        FKey::Claimed { public, .. } => Ok(public.clone()),
                    }
                }
                fn generate_static_key(&mut self) -> Result<FKey, Self::Error> {
                    CryptoKeyProvider::<$curve>::generate_static_key(&mut self.inner)
                        .map(FKey::Real)
                }
                fn generate_ephemeral_key(&mut self) -> Result<FKey, Self::Error> {
                    CryptoKeyProvider::<$curve>::generate_ephemeral_key(&mut self.inner)
                        .map(FKey::Real)
                }
            }

            impl KemProvider<$curve> for Forger {
                fn encapsulate(&mut self, peer: &Pk) -> Result<(Ct, Ss), Self::Error> {
                    KemProvider::<$curve>::encapsulate(&mut self.inner, peer)
                }
                fn decapsulate(&self, key: &FKey, ct: &Ct) -> Result<Ss, Self::Error> {
                    match key {
                        FKey::Real(k) => KemProvider::<$curve>::decapsulate(&self.inner, k, ct),
                        FKey::Claimed { public, coin } => {
                            let replay = Script {
                                bytes: Rc::new(coin.to_vec()),
                                pos: Rc::new(Cell::new(0)),
                            };
                            let (again, secret) =
                                KemProvider::<$curve>::encapsulate(&mut script(&replay), public)?;
                            self.reproduced.set(Some(again.as_ref() == ct.as_ref()));
                            Ok(secret)
                        }
                    }
                }
            }

            // ── pqIK ────────────────────────────────────────────────────

            /// The forger dials the honest responder `R` (whose generator is
            /// `r_coins`) as the victim initiator, holding `R`'s static
            /// public key, the victim's static public key, and the coin it
            /// believes `R` encapsulates to the victim's static with.
            /// Returns the forger's read of message 2 and, if it succeeded,
            /// `R`'s `confirm` on the forger's first record.
            fn pqik_forge_initiator(
                r_coins: &Script,
                coin: [u8; 32],
            ) -> (Option<bool>, Result<(), HandshakeError>, Option<bool>) {
                let (r_s, r_pub) = static_key(2);
                let (_, i_pub) = static_key(1); // the victim's; its private key is dropped here
                let (f, reproduced) = forger(77);
                let (m1, hs) = PqIK::initiator(f, PRO, r_pub)
                    .write_message_1(
                        FKey::Claimed {
                            public: i_pub.clone(),
                            coin,
                        },
                        &P1,
                    )
                    .unwrap();
                let (p1, rs) = PqIK::responder(script(r_coins), PRO, r_s)
                    .unwrap()
                    .read_message_1(&m1)
                    .unwrap();
                let p1: Claimed<[u8; 8]> = p1;
                assert!(same(*rs.claimed_static().unverified(), &i_pub));
                assert_eq!(
                    r_coins.used(),
                    0,
                    "the responder draws when it writes message 2"
                );
                let (m2, pending) = rs.write_message_2(&P2).unwrap();
                assert_eq!(r_coins.used(), 64, "message 2: m for ekem, m for skem");
                let (p2, mut it): ([u8; 8], Transport<PqIK>) = match hs.read_message_2(&m2) {
                    Ok(ok) => ok,
                    Err(e) => return (reproduced.get(), Err(e), None),
                };
                assert_eq!(p2, P2);
                let rec = record(&mut it, b"as the victim");
                let mut out = [0u8; 64];
                let (n, rt) = pending
                    .confirm(&rec, &mut out)
                    .expect("the responder's confirm on the forger's first record");
                assert_eq!(&out[..n], b"as the victim");
                let victim = same(rt.remote_static().unwrap(), &i_pub);
                let released = rt.vouch(p1).unwrap();
                assert_eq!(
                    released, P1,
                    "the message-1 payload is released as the victim's"
                );
                (reproduced.get(), Ok(()), Some(victim))
            }

            /// "a responder whose coins can be predicted can be made to
            /// accept an impersonated initiator by anyone who knows that
            /// initiator's public key" (pqIK).
            #[test]
            fn pqik_responder_with_predictable_coins_accepts_an_impersonated_initiator() {
                let r_coins = Script::new(KNOWN, 2);
                // Coin 1 of message 2 is the `skem` to the initiator's static.
                let (reproduced, read2, victim) = pqik_forge_initiator(&r_coins, r_coins.coin(1));
                assert_eq!(
                    reproduced,
                    Some(true),
                    "the coin reproduces the skem ciphertext"
                );
                assert!(read2.is_ok(), "the forger reads message 2");
                assert_eq!(
                    victim,
                    Some(true),
                    "confirm passes; the static is the victim's"
                );
            }

            /// Control: the same forger against a responder whose coins it
            /// does not know fails at its own read of message 2 (the tag of
            /// the message-2 payload, keyed by the `skem` secret it cannot
            /// recompute), so it has no record for the responder's
            /// `confirm`.
            #[test]
            fn pqik_responder_with_unknown_coins_the_same_forger_fails() {
                let known = Script::new(KNOWN, 2);
                let r_coins = Script::new(UNKNOWN, 2);
                let (reproduced, read2, victim) = pqik_forge_initiator(&r_coins, known.coin(1));
                assert_eq!(
                    reproduced,
                    Some(false),
                    "the known coin does not reproduce the skem ciphertext"
                );
                assert!(
                    matches!(read2, Err(HandshakeError::DecryptionFailed)),
                    "{read2:?}"
                );
                assert_eq!(victim, None);
            }

            /// The honest initiator (generator `i_coins`) dials the
            /// responder; the forger, holding the responder's static public
            /// key and the coin it believes the initiator encapsulates to it
            /// with, answers in its place. Returns the forger's read of
            /// message 1 and, if it succeeded, the initiator's read of the
            /// forger's message 2 and the forger's `confirm` on the
            /// initiator's first record.
            fn pqik_forge_responder(
                i_coins: &Script,
                coin: [u8; 32],
            ) -> (
                Option<bool>,
                Result<(), HandshakeError>,
                Option<(bool, bool)>,
            ) {
                let (i_s, _) = static_key(1);
                let (_, r_pub) = static_key(2); // the victim's; its private key is dropped here
                let (m1, hs) = PqIK::initiator(script(i_coins), PRO, r_pub.clone())
                    .write_message_1(i_s, &P1)
                    .unwrap();
                assert_eq!(i_coins.used(), 96, "message 1: m for skem, then d, z for e");
                let (f, reproduced) = forger(78);
                let claimed = FKey::Claimed {
                    public: r_pub.clone(),
                    coin,
                };
                let rs = PqIK::responder(f, PRO, claimed).unwrap();
                let (p1, rs) = match rs.read_message_1(&m1) {
                    Ok(ok) => ok,
                    Err(e) => return (reproduced.get(), Err(e), None),
                };
                assert_eq!(p1.unverified(), &P1);
                let (m2, pending) = rs.write_message_2(&P2).unwrap();
                let (p2, mut it): ([u8; 8], Transport<PqIK>) = hs
                    .read_message_2(&m2)
                    .expect("the initiator accepts the forger's message 2");
                assert_eq!(p2, P2);
                let victim = same(it.remote_static().unwrap(), &r_pub);
                let rec = record(&mut it, b"to the responder");
                let mut out = [0u8; 64];
                let confirmed = pending.confirm(&rec, &mut out).is_ok();
                (reproduced.get(), Ok(()), Some((victim, confirmed)))
            }

            /// "an initiator whose coins can be predicted can be made to
            /// accept an impersonated responder" (pqIK).
            #[test]
            fn pqik_initiator_with_predictable_coins_accepts_an_impersonated_responder() {
                let i_coins = Script::new(KNOWN, 3);
                // Coin 0 of message 1 is the `skem` to the responder's static.
                let (reproduced, read1, accepted) = pqik_forge_responder(&i_coins, i_coins.coin(0));
                assert_eq!(
                    reproduced,
                    Some(true),
                    "the coin reproduces the skem ciphertext"
                );
                assert!(read1.is_ok(), "the forger reads message 1");
                assert_eq!(
                    accepted,
                    Some((true, true)),
                    "the initiator shows the victim's static; the forger reads its records"
                );
            }

            /// Control: against an initiator whose coins it does not know,
            /// the same forger fails at its own read of message 1 (the
            /// encrypted `s`, keyed by the `skem` secret it cannot
            /// recompute), so it has no message 2 to send.
            #[test]
            fn pqik_initiator_with_unknown_coins_the_same_forger_fails() {
                let known = Script::new(KNOWN, 3);
                let i_coins = Script::new(UNKNOWN, 3);
                let (reproduced, read1, accepted) = pqik_forge_responder(&i_coins, known.coin(0));
                assert_eq!(
                    reproduced,
                    Some(false),
                    "the known coin does not reproduce the skem ciphertext"
                );
                assert!(
                    matches!(read1, Err(HandshakeError::DecryptionFailed)),
                    "{read1:?}"
                );
                assert_eq!(accepted, None);
            }

            // ── pqIKpsk1 ────────────────────────────────────────────────

            /// The PSK the honest parties share.
            fn psk() -> Psk {
                Psk::from_bytes([0x5A; 32])
            }
            /// The forger's PSK when it does not hold theirs.
            fn not_the_psk() -> Psk {
                Psk::from_bytes([0xA5; 32])
            }

            /// "the forger also needs the PSK" (`docs/pqnoise.md`, § Forward
            /// secrecy of payloads sent to an unproven peer: a forger of
            /// pqIKpsk1 message 1), here against a responder with
            /// predictable coins: without it, the responder refuses
            /// message 1 at `complete`, after the claimed static is shown
            /// and before the responder draws anything.
            #[test]
            fn pqikpsk1_responder_with_predictable_coins_refuses_a_forger_without_the_psk() {
                let r_coins = Script::new(KNOWN, 2);
                let (r_s, r_pub) = static_key(2);
                let (_, i_pub) = static_key(1);
                let (f, _) = forger(79);
                let (m1, _hs) = PqIKpsk1::initiator(f, PRO, r_pub)
                    .write_message_1(
                        FKey::Claimed {
                            public: i_pub.clone(),
                            coin: r_coins.coin(1),
                        },
                        &not_the_psk(),
                        &P1,
                    )
                    .unwrap();
                let rs = PqIKpsk1::responder(script(&r_coins), PRO, r_s).unwrap();
                let (_c, mid) = rs.read_message_1_intro(&m1).unwrap();
                assert!(same(*mid.claimed_static().unverified(), &i_pub));
                let refused = mid.complete(&psk());
                let refused = refused.err();
                assert!(
                    matches!(refused, Some(HandshakeError::DecryptionFailed)),
                    "{refused:?}"
                );
                assert_eq!(r_coins.used(), 0, "refused before the responder draws");
            }

            /// "the forger also needs the PSK" (`docs/pqnoise.md`, § Forward
            /// secrecy of payloads sent to an unproven peer: a forger of
            /// pqIKpsk1 message 1), here against a responder with
            /// predictable coins: with it, the responder accepts the
            /// impersonated initiator, `confirm` included.
            #[test]
            fn pqikpsk1_responder_with_predictable_coins_accepts_a_forger_with_the_psk() {
                let r_coins = Script::new(KNOWN, 2);
                let (r_s, r_pub) = static_key(2);
                let (_, i_pub) = static_key(1);
                let (f, reproduced) = forger(80);
                let (m1, hs) = PqIKpsk1::initiator(f, PRO, r_pub)
                    .write_message_1(
                        FKey::Claimed {
                            public: i_pub.clone(),
                            coin: r_coins.coin(1),
                        },
                        &psk(),
                        &P1,
                    )
                    .unwrap();
                let (p1, rs) = PqIKpsk1::responder(script(&r_coins), PRO, r_s)
                    .unwrap()
                    .read_message_1(&m1, &psk())
                    .unwrap();
                let p1: Claimed<[u8; 8]> = p1;
                let (m2, pending) = rs.write_message_2(&P2).unwrap();
                assert_eq!(r_coins.used(), 64);
                let (_p2, mut it): ([u8; 8], Transport<PqIKpsk1>) = hs.read_message_2(&m2).unwrap();
                assert_eq!(reproduced.get(), Some(true));
                let rec = record(&mut it, b"as the victim");
                let mut out = [0u8; 64];
                let (_, rt) = pending.confirm(&rec, &mut out).expect("confirm passes");
                assert!(same(rt.remote_static().unwrap(), &i_pub));
                assert_eq!(rt.vouch(p1).unwrap(), P1);
            }

            /// In pqIKpsk1 a forger answering as the responder, against an
            /// initiator with predictable coins, also needs the PSK. The
            /// documentation states the PSK requirement only for a forger
            /// of message 1 (`docs/pqnoise.md`, § Forward secrecy of
            /// payloads sent to an unproven peer); this direction is
            /// measured here, not quoted. Without the PSK, the forger reads
            /// the initiator's `s` (the coin works) and fails at the PSK,
            /// so it has no message 2 to send.
            #[test]
            fn pqikpsk1_initiator_with_predictable_coins_a_forger_without_the_psk_cannot_answer() {
                let i_coins = Script::new(KNOWN, 3);
                let (i_s, i_pub) = static_key(1);
                let (_, r_pub) = static_key(2);
                let (m1, _hs) = PqIKpsk1::initiator(script(&i_coins), PRO, r_pub.clone())
                    .write_message_1(i_s, &psk(), &P1)
                    .unwrap();
                let (f, reproduced) = forger(81);
                let claimed = FKey::Claimed {
                    public: r_pub,
                    coin: i_coins.coin(0),
                };
                let rs = PqIKpsk1::responder(f, PRO, claimed).unwrap();
                let (_c, mid) = rs.read_message_1_intro(&m1).unwrap();
                assert_eq!(reproduced.get(), Some(true));
                assert!(same(*mid.claimed_static().unverified(), &i_pub));
                let refused = mid.complete(&not_the_psk());
                let refused = refused.err();
                assert!(
                    matches!(refused, Some(HandshakeError::DecryptionFailed)),
                    "{refused:?}"
                );
            }

            /// In pqIKpsk1 a forger answering as the responder, against an
            /// initiator with predictable coins, also needs the PSK (stated
            /// in the documentation only for a forger of message 1:
            /// `docs/pqnoise.md`, § Forward secrecy of payloads sent to an
            /// unproven peer). With it, the initiator accepts the
            /// impersonated responder.
            #[test]
            fn pqikpsk1_initiator_with_predictable_coins_accepts_a_forger_with_the_psk() {
                let i_coins = Script::new(KNOWN, 3);
                let (i_s, _) = static_key(1);
                let (_, r_pub) = static_key(2);
                let (m1, hs) = PqIKpsk1::initiator(script(&i_coins), PRO, r_pub.clone())
                    .write_message_1(i_s, &psk(), &P1)
                    .unwrap();
                let (f, _) = forger(82);
                let (_p1, rs) = PqIKpsk1::responder(
                    f,
                    PRO,
                    FKey::Claimed {
                        public: r_pub.clone(),
                        coin: i_coins.coin(0),
                    },
                )
                .unwrap()
                .read_message_1(&m1, &psk())
                .unwrap();
                let (m2, pending) = rs.write_message_2(&P2).unwrap();
                let (p2, mut it): ([u8; 8], Transport<PqIKpsk1>) = hs.read_message_2(&m2).unwrap();
                assert_eq!(p2, P2);
                assert!(same(it.remote_static().unwrap(), &r_pub));
                let rec = record(&mut it, b"to the responder");
                let mut out = [0u8; 64];
                assert!(pending.confirm(&rec, &mut out).is_ok());
            }

            // ── pqXX ────────────────────────────────────────────────────

            /// The forger dials the honest pqXX responder as the victim
            /// initiator. Returns the forger's read of message 4 and, if it
            /// succeeded, whether `R`'s `confirm` shows the victim.
            fn pqxx_forge_initiator(
                r_coins: &Script,
                coin: [u8; 32],
            ) -> (Option<bool>, Result<(), HandshakeError>, Option<bool>) {
                let (r_s, _) = static_key(2);
                let (_, i_pub) = static_key(1);
                let (f, reproduced) = forger(83);
                let (m1, hs) = PqXX::initiator(f, PRO).write_message_1(&P1).unwrap();
                let (_p1, rs) = PqXX::responder(script(r_coins), PRO)
                    .read_message_1(&m1)
                    .unwrap();
                let (m2, rs) = rs.write_message_2(r_s, &P2).unwrap();
                let (_p2, hs) = hs.read_message_2(&m2).unwrap();
                let (m3, hs) = hs
                    .write_message_3(
                        FKey::Claimed {
                            public: i_pub.clone(),
                            coin,
                        },
                        &P3,
                    )
                    .unwrap();
                let (p3, rs) = rs.read_message_3_with(&m3, |_| Ok(())).unwrap();
                let p3: Claimed<[u8; 8]> = p3;
                let (m4, pending) = rs.write_message_4(&P4).unwrap();
                assert_eq!(
                    r_coins.used(),
                    64,
                    "m for ekem (message 2), m for skem (message 4)"
                );
                let (_p4, mut it): ([u8; 8], Transport<PqXX>) = match hs.read_message_4(&m4) {
                    Ok(ok) => ok,
                    Err(e) => return (reproduced.get(), Err(e), None),
                };
                let rec = record(&mut it, b"as the victim");
                let mut out = [0u8; 64];
                let (_, rt) = pending.confirm(&rec, &mut out).expect("confirm passes");
                let victim = same(rt.remote_static().unwrap(), &i_pub);
                assert_eq!(rt.vouch(p3).unwrap(), P3);
                (reproduced.get(), Ok(()), Some(victim))
            }

            /// "a responder whose coins can be predicted can be made to
            /// accept an impersonated initiator by anyone who knows that
            /// initiator's public key" (pqXX).
            #[test]
            fn pqxx_responder_with_predictable_coins_accepts_an_impersonated_initiator() {
                let r_coins = Script::new(KNOWN, 2);
                // Coin 1 is message 4's `skem` to the initiator's static.
                let (reproduced, read4, victim) = pqxx_forge_initiator(&r_coins, r_coins.coin(1));
                assert_eq!(
                    reproduced,
                    Some(true),
                    "the coin reproduces the skem ciphertext"
                );
                assert!(read4.is_ok(), "the forger reads message 4");
                assert_eq!(
                    victim,
                    Some(true),
                    "confirm passes; the static is the victim's"
                );
            }

            /// Control: with coins it does not know, the same forger fails
            /// at its own read of message 4 (the payload tag).
            #[test]
            fn pqxx_responder_with_unknown_coins_the_same_forger_fails() {
                let known = Script::new(KNOWN, 2);
                let r_coins = Script::new(UNKNOWN, 2);
                let (reproduced, read4, victim) = pqxx_forge_initiator(&r_coins, known.coin(1));
                assert_eq!(
                    reproduced,
                    Some(false),
                    "the known coin does not reproduce the skem ciphertext"
                );
                assert!(
                    matches!(read4, Err(HandshakeError::DecryptionFailed)),
                    "{read4:?}"
                );
                assert_eq!(victim, None);
            }

            /// The honest pqXX initiator dials; the forger answers as the
            /// victim responder. Returns the forger's read of message 3 and,
            /// if it succeeded, whether the initiator's transport shows the
            /// victim and releases the forger's message-2 payload.
            fn pqxx_forge_responder(
                i_coins: &Script,
                coin: [u8; 32],
            ) -> (Option<bool>, Result<(), HandshakeError>, Option<bool>) {
                let (i_s, _) = static_key(1);
                let (_, r_pub) = static_key(2);
                let (m1, hs) = PqXX::initiator(script(i_coins), PRO)
                    .write_message_1(&P1)
                    .unwrap();
                let (f, reproduced) = forger(84);
                let (_p1, rs) = PqXX::responder(f, PRO).read_message_1(&m1).unwrap();
                let (m2, rs) = rs
                    .write_message_2(
                        FKey::Claimed {
                            public: r_pub.clone(),
                            coin,
                        },
                        &P2,
                    )
                    .unwrap();
                let (p2, hs) = hs.read_message_2(&m2).unwrap();
                let p2: Claimed<[u8; 8]> = p2;
                assert!(same(*hs.claimed_static().unverified(), &r_pub));
                let (m3, hs) = hs.write_message_3(i_s, &P3).unwrap();
                assert_eq!(
                    i_coins.used(),
                    96,
                    "d, z for e (message 1), m for skem (message 3)"
                );
                let rs = match rs.read_message_3_with(&m3, |_| Ok(())) {
                    Ok((_p3, rs)) => rs,
                    Err(e) => return (reproduced.get(), Err(e), None),
                };
                let (m4, _pending) = rs.write_message_4(&P4).unwrap();
                let (p4, it): ([u8; 8], Transport<PqXX>) = hs
                    .read_message_4(&m4)
                    .expect("the initiator accepts the forger's message 4");
                assert_eq!(p4, P4);
                assert_eq!(
                    it.vouch(p2).unwrap(),
                    P2,
                    "the forger's message-2 payload is released"
                );
                (
                    reproduced.get(),
                    Ok(()),
                    Some(same(it.remote_static().unwrap(), &r_pub)),
                )
            }

            /// "an initiator whose coins can be predicted can be made to
            /// accept an impersonated responder" (pqXX).
            #[test]
            fn pqxx_initiator_with_predictable_coins_accepts_an_impersonated_responder() {
                let i_coins = Script::new(KNOWN, 3);
                // Coin 2 is message 3's `skem` to the responder's static.
                let (reproduced, read3, victim) = pqxx_forge_responder(&i_coins, i_coins.coin(2));
                assert_eq!(
                    reproduced,
                    Some(true),
                    "the coin reproduces the skem ciphertext"
                );
                assert!(read3.is_ok(), "the forger reads message 3");
                assert_eq!(
                    victim,
                    Some(true),
                    "the initiator's transport shows the victim's static"
                );
            }

            /// Control: with coins it does not know, the same forger fails
            /// at its own read of message 3 (the encrypted `s`), so it has
            /// no message 4 to send.
            #[test]
            fn pqxx_initiator_with_unknown_coins_the_same_forger_fails() {
                let known = Script::new(KNOWN, 3);
                let i_coins = Script::new(UNKNOWN, 3);
                let (reproduced, read3, victim) = pqxx_forge_responder(&i_coins, known.coin(2));
                assert_eq!(
                    reproduced,
                    Some(false),
                    "the known coin does not reproduce the skem ciphertext"
                );
                assert!(
                    matches!(read3, Err(HandshakeError::DecryptionFailed)),
                    "{read3:?}"
                );
                assert_eq!(victim, None);
            }
        }
    };
}

kem_suite!(mlkem1024_chachapoly_blake2b, MlKem1024);
kem_suite!(mlkem768_chachapoly_blake2b, MlKem768);

// ── Classical IK over X25519 ─────────────────────────────────────────

mod classical_ik {
    use super::*;
    use hiss::noise::{Blake2b, ChaChaPoly};

    type Pk = <X25519 as Curve>::PublicKey;
    type Sk = <EphemeralOnly<StdRng> as CryptoKeyProvider<X25519>>::PrivateKey;
    type Ss = <X25519 as DhCurve>::SharedSecret;

    hiss::noise! {
        pub IK<X25519, ChaChaPoly, Blake2b> {
            <- s
            ...
            -> e, es, s, ss [8]
            <- e, ee, se [8]
        }
    }

    fn static_key(seed: u64) -> (Sk, Pk) {
        let mut p = rng(seed);
        let key = CryptoKeyProvider::<X25519>::generate_static_key(&mut p).unwrap();
        let public = CryptoKeyProvider::<X25519>::public_key(&p, &key).unwrap();
        (key, public)
    }

    /// The ephemeral private key a party with generator `coins` makes,
    /// re-derived by the forger from the coins.
    fn ephemeral_from(coins: &Script) -> Sk {
        let replay = Script {
            bytes: coins.bytes.clone(),
            pos: Rc::new(Cell::new(0)),
        };
        CryptoKeyProvider::<X25519>::generate_ephemeral_key(&mut script(&replay)).unwrap()
    }

    /// The forger's static "private key": a key it holds, or a public key
    /// it claims and the honest party's ephemeral private key, re-derived
    /// from its coins.
    enum DKey {
        Real(Sk),
        Claimed { public: Pk, known: Sk },
    }

    /// The forger's provider. A DH between a claimed static and the honest
    /// party's ephemeral is computed from the ephemeral's private key; any
    /// other DH with a claimed static it cannot compute, and it puts in a
    /// DH of its own (counted).
    struct DhForger {
        inner: EphemeralOnly<StdRng>,
        guess: Sk,
        guessed: Rc<Cell<usize>>,
    }

    fn forger(seed: u64) -> (DhForger, Rc<Cell<usize>>) {
        let mut inner = rng(seed);
        let guess = CryptoKeyProvider::<X25519>::generate_static_key(&mut inner).unwrap();
        let guessed = Rc::new(Cell::new(0));
        let f = DhForger {
            inner,
            guess,
            guessed: guessed.clone(),
        };
        (f, guessed)
    }

    impl CryptoKeyProvider<X25519> for DhForger {
        type Error = hiss::curve::x25519::Error;
        type PrivateKey = DKey;
        fn public_key(&self, key: &DKey) -> Result<Pk, Self::Error> {
            match key {
                DKey::Real(k) => CryptoKeyProvider::<X25519>::public_key(&self.inner, k),
                DKey::Claimed { public, .. } => Ok(*public),
            }
        }
        fn generate_static_key(&mut self) -> Result<DKey, Self::Error> {
            CryptoKeyProvider::<X25519>::generate_static_key(&mut self.inner).map(DKey::Real)
        }
        fn generate_ephemeral_key(&mut self) -> Result<DKey, Self::Error> {
            CryptoKeyProvider::<X25519>::generate_ephemeral_key(&mut self.inner).map(DKey::Real)
        }
    }

    impl DhProvider<X25519> for DhForger {
        fn dh(&self, key: &DKey, peer: &Pk) -> Result<Ss, Self::Error> {
            match key {
                DKey::Real(k) => DhProvider::<X25519>::dh(&self.inner, k, peer),
                DKey::Claimed { public, known } => {
                    let known_pub = CryptoKeyProvider::<X25519>::public_key(&self.inner, known)?;
                    if &known_pub == peer {
                        DhProvider::<X25519>::dh(&self.inner, known, public)
                    } else {
                        self.guessed.set(self.guessed.get() + 1);
                        DhProvider::<X25519>::dh(&self.inner, &self.guess, peer)
                    }
                }
            }
        }
    }

    /// The forger's knowledge is real: the key it re-derives from the
    /// responder's coins is the ephemeral the responder sends, and the DH it
    /// computes from it is the initiator's `se`.
    #[test]
    fn the_rederived_ephemeral_is_the_responders() {
        let r_coins = Script::new(KNOWN, 1);
        let (i_s, i_pub) = static_key(1);
        let (r_s, r_pub) = static_key(2);
        let e_r = ephemeral_from(&r_coins);
        let e_r_pub = CryptoKeyProvider::<X25519>::public_key(&rng(0), &e_r).unwrap();
        let (m1, hs) = IK::initiator(rng(3), PRO, r_pub)
            .write_message_1(i_s, &P1)
            .unwrap();
        let (_p1, rs) = IK::responder(script(&r_coins), PRO, r_s)
            .unwrap()
            .read_message_1(&m1)
            .unwrap();
        let (m2, _rt) = rs.write_message_2(&P2).unwrap();
        assert_eq!(r_coins.used(), 32);
        assert_eq!(&m2[..32], e_r_pub.as_ref());
        let _ = hs.read_message_2(&m2).unwrap();
        let (i_s, _) = static_key(1);
        let honest = DhProvider::<X25519>::dh(&rng(0), &i_s, &e_r_pub).unwrap();
        let forged = DhProvider::<X25519>::dh(&rng(0), &e_r, &i_pub).unwrap();
        assert_eq!(honest.as_ref(), forged.as_ref());
    }

    /// "Classical IK keeps both authentications in that case through `ss`"
    /// (responder whose coins can be predicted): a forger who knows the
    /// initiator's public key and the responder's coins, but not the
    /// initiator's static private key, is refused at message 1. The
    /// responder reads the claimed static (`es` holds) and refuses at the
    /// payload, keyed by `ss`, the one DH the forger put in a guess for.
    /// The responder's coins do not come into it: its only draw is the `e`
    /// of message 2. That the forger's knowledge of them is real is
    /// `the_rederived_ephemeral_is_the_responders`.
    #[test]
    fn ik_responder_with_predictable_coins_refuses_an_impersonated_initiator() {
        let r_coins = Script::new(KNOWN, 1);
        let (r_s, r_pub) = static_key(2);
        let (_, i_pub) = static_key(1);
        let (f, guessed) = forger(85);
        let claimed = DKey::Claimed {
            public: i_pub,
            known: ephemeral_from(&r_coins),
        };
        let (m1, _hs) = IK::initiator(f, PRO, r_pub)
            .write_message_1(claimed, &P1)
            .unwrap();
        assert_eq!(guessed.get(), 1, "ss only");
        let seen = Cell::new(false);
        let refused = IK::responder(script(&r_coins), PRO, r_s)
            .unwrap()
            .read_message_1_with(&m1, |s| {
                seen.set(s == &i_pub);
                Ok(())
            });
        assert!(seen.get(), "the claimed static decrypted");
        assert!(
            matches!(refused, Err(HandshakeError::DecryptionFailed)),
            "{:?}",
            refused.err()
        );
        assert_eq!(r_coins.used(), 0, "refused before the responder draws");
    }

    /// "Classical IK keeps both authentications in that case through `ss`"
    /// (initiator whose coins can be predicted): a forger who knows the
    /// responder's public key and the initiator's coins, but not the
    /// responder's static private key, cannot read message 1. It reads the
    /// initiator's static (`es` holds, from the initiator's ephemeral) and
    /// fails at the payload, keyed by `ss`.
    #[test]
    fn ik_initiator_with_predictable_coins_a_forger_cannot_read_message_1() {
        let i_coins = Script::new(KNOWN, 1);
        let (i_s, i_pub) = static_key(1);
        let (_, r_pub) = static_key(2);
        let (m1, _hs) = IK::initiator(script(&i_coins), PRO, r_pub)
            .write_message_1(i_s, &P1)
            .unwrap();
        assert_eq!(i_coins.used(), 32);
        let (f, guessed) = forger(86);
        let claimed = DKey::Claimed {
            public: r_pub,
            known: ephemeral_from(&i_coins),
        };
        let seen = Cell::new(false);
        let refused = IK::responder(f, PRO, claimed)
            .unwrap()
            .read_message_1_with(&m1, |s| {
                seen.set(s == &i_pub);
                Ok(())
            });
        assert!(seen.get(), "the initiator's static decrypted");
        assert_eq!(guessed.get(), 1, "ss only");
        assert!(
            matches!(refused, Err(HandshakeError::DecryptionFailed)),
            "{:?}",
            refused.err()
        );
    }
}
