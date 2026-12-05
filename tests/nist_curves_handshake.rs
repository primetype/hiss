//! End-to-end Noise handshakes over **P-384** and **P-521**, hiss ↔ hiss.
//!
//! No other Noise implementation is known to speak `P384` or `P521`
//! (`snow` has neither), so — as for X448 — there is no live interop to
//! run. Instead, for each curve:
//!
//! * full handshakes through the macro API (`XX`, `IN`, `N`) and the staged
//!   read (`IK`, `IKpsk1`: `read_message_1_intro` → `complete`), checking
//!   revealed statics, equal handshake hashes, transport in both directions
//!   and the on-wire message sizes;
//! * a tampered message and a non-canonical ephemeral, both rejected;
//! * a **regression lock**: `N`, `IK` and `XX` with fixed statics and
//!   scripted ephemerals, pinned to the handshake hash and first transport
//!   message **this crate produced** when the curves were added. These
//!   values come from hiss itself, not from a second implementation or a
//!   standard, so they prove no conformance. What they hold still is the
//!   wire contract an unofficial curve name has no specification for — the
//!   `P384`/`P521` protocol-name token, the uncompressed key encoding on the
//!   wire, the full-width x-coordinate as the DH output — against a change
//!   that both sides of a hiss ↔ hiss round trip would make together. Never
//!   regenerate them to make a failure go away.
//!
//! The DH primitives themselves are pinned against RFC 5903, Wycheproof and
//! NIST CAVP vectors in `curve::p384`, `curve::p521` and
//! `tests/cavp_ecc_cdh.rs`.

mod common;

use common::ScriptedRng;
use hiss::noise::{Blake2b, ChaChaPoly, P384, P521};
use hiss::provider::{EphemeralOnly, ProviderExt};
use hiss::psk::Psk;
use rand::rngs::StdRng;

const PROLOGUE: &[u8] = b"hiss nist curves";

fn provider() -> EphemeralOnly<StdRng> {
    EphemeralOnly::new(rand::make_rng::<StdRng>())
}

/// One test module per curve. `$block` is a valid scalar block: drawn as
/// is by the curve's rejection sampling (for P-521 its first byte is at
/// most `0x01`, so the top-byte mask leaves it unchanged).
macro_rules! curve_suite {
    (
        $module:ident, $curve:ident, $sk:ty, $pk_size:expr, $dhlen:expr,
        block: $block:expr,
        lock: { n: $n_lock:expr, ik: $ik_lock:expr, xx: $xx_lock:expr $(,)? } $(,)?
    ) => {
        mod $module {
            use super::*;

            hiss::noise! { pub XX<$curve, ChaChaPoly, Blake2b> { -> e <- e, ee, s, es -> s, se } }
            hiss::noise! { pub IK<$curve, ChaChaPoly, Blake2b> { <- s ... -> e, es, s, ss <- e, ee, se } }
            hiss::noise! {
                pub IKpsk1<$curve, ChaChaPoly, Blake2b> { <- s ... -> e, es, s, ss, psk <- e, ee, se }
            }
            hiss::noise! { pub IN<$curve, ChaChaPoly, Blake2b> { -> e, s <- e, ee, se } }
            hiss::noise! { pub N<$curve, ChaChaPoly, Blake2b> { <- s ... -> e, es } }

            const PK: usize = $pk_size;
            const TAG: usize = 16;

            /// A fixed static key: scalar bytes `byte` repeated, under the
            /// curve's block shape.
            fn fixed(byte: u8) -> $sk {
                let mut b = $block;
                for x in b.iter_mut().skip(1) {
                    *x = byte;
                }
                <$sk>::from_bytes(b).unwrap()
            }

            /// A provider whose ephemeral draws are the scripted blocks.
            fn scripted(bytes: &[u8]) -> EphemeralOnly<ScriptedRng> {
                let mut block = $block;
                for x in block.iter_mut().skip(1) {
                    *x = bytes[0];
                }
                EphemeralOnly::new(ScriptedRng::new(&[&block]))
            }

            fn round_trip<P: hiss::noise::Protocol>(
                i: &mut hiss::noise::Transport<P>,
                r: &mut hiss::noise::Transport<P>,
            ) {
                let mut ct = [0u8; 64];
                let mut pt = [0u8; 64];
                let n = i.send(b"to the responder", &mut ct).unwrap();
                let m = r.receive(&ct[..n], &mut pt).unwrap();
                assert_eq!(&pt[..m], b"to the responder");
                let n = r.send(b"to the initiator", &mut ct).unwrap();
                let m = i.receive(&ct[..n], &mut pt).unwrap();
                assert_eq!(&pt[..m], b"to the initiator");
            }

            #[test]
            fn protocol_name_and_sizes() {
                assert_eq!(
                    hiss::noise::Noise::<hiss::noise::pattern::XX, $curve, ChaChaPoly, Blake2b>::new().to_string(),
                    concat!("Noise_XX_", stringify!($curve), "_ChaChaPoly_BLAKE2b")
                );
                assert_eq!((XX::MSG1_SIZE, XX::MSG2_SIZE, XX::MSG3_SIZE), (PK, 2 * PK + TAG + TAG, PK + TAG + TAG));
                assert_eq!((IK::MSG1_SIZE, IK::MSG2_SIZE), (2 * PK + TAG + TAG, PK + TAG));
                assert_eq!(IN::MSG1_SIZE, 2 * PK);
                assert_eq!(N::MSG1_SIZE, PK + TAG);
                assert_eq!(<$curve as hiss::noise::DhCurve>::DHLEN, $dhlen);
            }

            #[test]
            fn xx_round_trip() {
                let mut p = provider();
                let i_static = p.generate::<$curve>().unwrap();
                let i_pub = p.public(&i_static).unwrap();
                let r_static = p.generate::<$curve>().unwrap();
                let r_pub = p.public(&r_static).unwrap();

                let (msg1, i_hs) = XX::initiator(provider(), PROLOGUE).write_message_1().unwrap();
                let r_hs = XX::responder(provider(), PROLOGUE).read_message_1(&msg1).unwrap();
                let (msg2, r_hs) = r_hs.write_message_2(r_static).unwrap();
                let i_hs = i_hs.read_message_2(&msg2).unwrap();
                assert_eq!(i_hs.remote_static(), &r_pub);
                let (msg3, mut i_t) = i_hs.write_message_3(i_static).unwrap();
                let mut r_t = r_hs.read_message_3(&msg3).unwrap();
                assert_eq!(r_t.remote_static(), Some(&i_pub));
                assert_eq!(i_t.session_id(), r_t.session_id());
                round_trip(&mut i_t, &mut r_t);
            }

            /// The staged read on `IK` (`read_message_1_intro` →
            /// `complete`) reveals the initiator's static and, with the same
            /// responder ephemeral, writes the same msg2 and reaches the same
            /// session id as the one-shot `read_message_1`.
            #[test]
            fn ik_staged_read() {
                let mut p = provider();
                let i_static = p.generate::<$curve>().unwrap();
                let i_pub = p.public(&i_static).unwrap();
                let r_static = p.generate::<$curve>().unwrap();
                let r_pub = p.public(&r_static).unwrap();
                let r_static2 = <$sk>::from_bytes(*r_static.to_bytes()).unwrap();

                let (msg1, i_hs) = IK::initiator(provider(), PROLOGUE, r_pub)
                    .write_message_1(i_static)
                    .unwrap();
                let (claimed, mid) = IK::responder(scripted(&[0xe2]), PROLOGUE, r_static)
                    .unwrap()
                    .read_message_1_intro(&msg1)
                    .unwrap();
                assert_eq!(claimed, i_pub);
                let r_hs = mid.complete().unwrap();
                let (msg2, mut r_t) = r_hs.write_message_2().unwrap();

                let one_shot = IK::responder(scripted(&[0xe2]), PROLOGUE, r_static2)
                    .unwrap()
                    .read_message_1(&msg1)
                    .unwrap();
                let (msg2_one_shot, r_t_one_shot) = one_shot.write_message_2().unwrap();
                assert_eq!(msg2, msg2_one_shot);
                assert_eq!(r_t.session_id(), r_t_one_shot.session_id());

                let mut i_t = i_hs.read_message_2(&msg2).unwrap();
                assert_eq!(i_t.session_id(), r_t.session_id());
                round_trip(&mut i_t, &mut r_t);
            }

            /// `IKpsk1`: the PSK is chosen after the claimed static is seen.
            #[test]
            fn ikpsk1_staged_read_and_wrong_psk() {
                let psk = Psk::from_bytes([0x5a; 32]);
                let mut p = provider();
                let i_static = p.generate::<$curve>().unwrap();
                let i_pub = p.public(&i_static).unwrap();
                let r_static = p.generate::<$curve>().unwrap();
                let r_pub = p.public(&r_static).unwrap();
                let r_static2 = <$sk>::from_bytes(*r_static.to_bytes()).unwrap();

                let (msg1, i_hs) = IKpsk1::initiator(provider(), PROLOGUE, r_pub)
                    .write_message_1(i_static, &psk)
                    .unwrap();

                let (_, mid) = IKpsk1::responder(provider(), PROLOGUE, r_static2)
                    .unwrap()
                    .read_message_1_intro(&msg1)
                    .unwrap();
                assert!(mid.complete(&Psk::from_bytes([0xa5; 32])).is_err());

                let (claimed, mid) = IKpsk1::responder(provider(), PROLOGUE, r_static)
                    .unwrap()
                    .read_message_1_intro(&msg1)
                    .unwrap();
                assert_eq!(claimed, i_pub);
                let r_hs = mid.complete(&psk).unwrap();
                let (msg2, mut r_t) = r_hs.write_message_2().unwrap();
                let mut i_t = i_hs.read_message_2(&msg2).unwrap();
                assert_eq!(i_t.session_id(), r_t.session_id());
                round_trip(&mut i_t, &mut r_t);
            }

            /// `IN` sends the initiator's static in the clear: the
            /// uncompressed SEC1 key sits verbatim in msg1.
            #[test]
            fn in_static_in_the_clear() {
                let mut p = provider();
                let i_static = p.generate::<$curve>().unwrap();
                let i_pub = p.public(&i_static).unwrap();
                let (msg1, i_hs) = IN::initiator(provider(), PROLOGUE).write_message_1(i_static).unwrap();
                assert_eq!(&msg1[PK..], i_pub.as_ref());
                assert_eq!(msg1[PK], 0x04);
                let r_hs = IN::responder(provider(), PROLOGUE).read_message_1(&msg1).unwrap();
                let (msg2, mut r_t) = r_hs.write_message_2().unwrap();
                let mut i_t = i_hs.read_message_2(&msg2).unwrap();
                assert_eq!(r_t.remote_static(), Some(&i_pub));
                assert_eq!(i_t.session_id(), r_t.session_id());
                round_trip(&mut i_t, &mut r_t);
            }

            /// Every byte of `N`'s msg1 tampered in turn is rejected, and
            /// so is the ephemeral re-sent in compressed form (padded to
            /// the slot): only the canonical encoding is accepted.
            #[test]
            fn n_rejects_tampering_and_non_canonical_ephemeral() {
                let mut p = provider();
                let r_static = p.generate::<$curve>().unwrap();
                let r_pub = p.public(&r_static).unwrap();
                let r_bytes = *r_static.to_bytes();
                let (msg1, _) = N::initiator(provider(), PROLOGUE, r_pub).write_message_1().unwrap();
                let read = |m: &[u8; N::MSG1_SIZE]| {
                    N::responder(provider(), PROLOGUE, <$sk>::from_bytes(r_bytes).unwrap())
                        .unwrap()
                        .read_message_1(m)
                };
                assert!(read(&msg1).is_ok());
                for i in 0..msg1.len() {
                    let mut bad = msg1;
                    bad[i] ^= 0x01;
                    assert!(read(&bad).is_err(), "byte {i}");
                }
                let e = <$curve as hiss::noise::Curve>::public_key_from_bytes(&msg1[..PK]).unwrap();
                let mut bad = msg1;
                bad[..PK].fill(0);
                let compressed = e.to_compressed();
                bad[..compressed.len()].copy_from_slice(&compressed);
                assert!(read(&bad).is_err());
            }

            fn sid_hex(sid: &hiss::noise::SessionId) -> String {
                hex::encode(sid.as_ref())
            }

            /// Regression lock (see the module docs): hiss's own output.
            #[test]
            fn regression_lock() {
                // N: one message.
                let (msg1, mut i_t) = N::initiator(scripted(&[0xe1]), PROLOGUE, fixed(0x22).public())
                    .write_message_1()
                    .unwrap();
                let mut r_t = N::responder(provider(), PROLOGUE, fixed(0x22))
                    .unwrap()
                    .read_message_1(&msg1)
                    .unwrap();
                let mut ct = [0u8; 32];
                let n = i_t.encrypt(b"lock", &mut ct).unwrap();
                let mut pt = [0u8; 32];
                r_t.decrypt(&ct[..n], &mut pt).unwrap();
                assert_eq!((sid_hex(i_t.session_id()), hex::encode(&ct[..n])), ($n_lock.0.to_string(), $n_lock.1.to_string()), "N");

                // IK: two messages.
                let (msg1, i_hs) = IK::initiator(scripted(&[0xe1]), PROLOGUE, fixed(0x22).public())
                    .write_message_1(fixed(0x11))
                    .unwrap();
                let r_hs = IK::responder(scripted(&[0xe2]), PROLOGUE, fixed(0x22))
                    .unwrap()
                    .read_message_1(&msg1)
                    .unwrap();
                let (msg2, mut r_t) = r_hs.write_message_2().unwrap();
                let i_t = i_hs.read_message_2(&msg2).unwrap();
                let n = r_t.send(b"lock", &mut ct).unwrap();
                assert_eq!(i_t.session_id(), r_t.session_id());
                assert_eq!((sid_hex(i_t.session_id()), hex::encode(&ct[..n])), ($ik_lock.0.to_string(), $ik_lock.1.to_string()), "IK");

                // XX: three messages.
                let (msg1, i_hs) = XX::initiator(scripted(&[0xe1]), PROLOGUE).write_message_1().unwrap();
                let r_hs = XX::responder(scripted(&[0xe2]), PROLOGUE).read_message_1(&msg1).unwrap();
                let (msg2, r_hs) = r_hs.write_message_2(fixed(0x22)).unwrap();
                let i_hs = i_hs.read_message_2(&msg2).unwrap();
                let (msg3, mut i_t) = i_hs.write_message_3(fixed(0x11)).unwrap();
                let r_t = r_hs.read_message_3(&msg3).unwrap();
                let n = i_t.send(b"lock", &mut ct).unwrap();
                assert_eq!(i_t.session_id(), r_t.session_id());
                assert_eq!((sid_hex(i_t.session_id()), hex::encode(&ct[..n])), ($xx_lock.0.to_string(), $xx_lock.1.to_string()), "XX");
            }
        }
    };
}

curve_suite!(
    p384, P384, hiss::curve::p384::P384r1PrivateKey, 97, 48,
    block: [0x5c_u8; 48],
    lock: {
        n: (
            "4464ec1b2269236f0e0509ec8a0219de244d8897a617516b5cccad4a21d26159f89b22e78cf781399f82cade2edfd45740c6585d1c274aab71dbb51c9c7e76e1",
            "bf659997634fd5efd2b909715d9869f1c4a8fad9",
        ),
        ik: (
            "0f4deef4b326acf44f49020962ad7d1457cdc16aad6b2177b26d4c636f48efb4edd7ab35d53159d8bb367a56307f78c0a7c59c055d0aa05c31b425b06f661ed2",
            "a6e3281019137879128603c21cb92a923cbae2b7",
        ),
        xx: (
            "287b76493c54de23a2d774f99b26a32976c4d811e8be655241c778557bcd34834d551a9fc4bf1ac1cb4d0c0739d39c3e28d41d1df364914bbb866b8afe7b5493",
            "e8d00a809b1fb78c1d575fe5966a6f997a22813f",
        ),
    },
);

curve_suite!(
    p521, P521, hiss::curve::p521::P521r1PrivateKey, 133, 66,
    block: { let mut b = [0x5c_u8; 66]; b[0] = 0x01; b },
    lock: {
        n: (
            "14216bef509e2a464d9837800830744e0ec9b483869dee51ea732731536059afb61a55f9bcd0c4e9437fcd9077ed52a66c181c69d5035efafb6fbdd846c41ec0",
            "495f7cf61a70550553f463730edcecd46223c41c",
        ),
        ik: (
            "1cc9619b7aa50f365f7d5b73f3bbdb0da585b5d7f79e108e292c421e705de8c489d8c2a670247bbffc787dbcb7ddb243578aa9247645e750770375a3c45de624",
            "e81bb77d9437e9f7a3b92c5252948dd2e02b7eca",
        ),
        xx: (
            "feee3e492e23060dbc3785277f29709a0011ce079c8645f8af20a4fc96367103b1179473b8756dfbc791bad637c6ba2b9d1e0d8903f8c6fa946a3b00ddbf9050",
            "686220ac9c0cfba0fe1d87da81d5956a515dfb5f",
        ),
    },
);
