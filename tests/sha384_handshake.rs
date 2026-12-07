//! End-to-end classical Noise handshakes over **`Sha384`**, hiss ↔ hiss.
//!
//! `Sha384` is not one of the Noise specification's hashes, and its HASHLEN
//! of 48 is outside the specification's 32 or 64; the rule hiss follows is
//! in the `hiss::noise::hash` module docs. This drives an `XX` over X25519
//! and an `IKpsk1` over P-384 (through the staged read,
//! `read_message_1_intro` → `complete`) and checks that both parties agree
//! on a 48-byte session id and that transport records round-trip in both
//! directions. The engine at HASHLEN 48 is pinned against a reference
//! written outside hiss in `noise::symmetric_state`'s unit tests.

use hiss::noise::{AesGcm, ChaChaPoly, P384, Sha384, X25519};
use hiss::provider::{EphemeralOnly, ProviderExt};
use hiss::psk::Psk;
use rand::rngs::StdRng;

// The declared identifier is the Noise pattern name, which goes into the
// protocol name: these must be `XX` and `IKpsk1`.
mod x25519 {
    use super::*;
    hiss::noise! { pub XX<X25519, ChaChaPoly, Sha384> { -> e <- e, ee, s, es -> s, se } }
}

mod p384 {
    use super::*;
    hiss::noise! {
        pub IKpsk1<P384, AesGcm, Sha384> { <- s ... -> e, es, s, ss, psk <- e, ee, se }
    }
}

const PROLOGUE: &[u8] = b"hiss sha384 round trip";

fn provider() -> EphemeralOnly<StdRng> {
    EphemeralOnly::new(rand::make_rng::<StdRng>())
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
fn xx_round_trip_over_sha384() {
    use x25519::XX;

    assert_eq!(
        hiss::noise::Noise::<hiss::noise::pattern::XX, X25519, ChaChaPoly, Sha384>::new()
            .to_string(),
        "Noise_XX_25519_ChaChaPoly_SHA384"
    );

    let mut p = provider();
    let i_static = p.generate::<X25519>().unwrap();
    let i_pub = p.public(&i_static).unwrap();
    let r_static = p.generate::<X25519>().unwrap();
    let r_pub = p.public(&r_static).unwrap();

    let (msg1, i_hs) = XX::initiator(provider(), PROLOGUE)
        .write_message_1()
        .unwrap();
    let r_hs = XX::responder(provider(), PROLOGUE)
        .read_message_1(&msg1)
        .unwrap();
    let (msg2, r_hs) = r_hs.write_message_2(r_static).unwrap();
    let i_hs = i_hs.read_message_2(&msg2).unwrap();
    assert_eq!(i_hs.remote_static().as_bytes(), r_pub.as_bytes());
    let (msg3, mut i_t) = i_hs.write_message_3(i_static).unwrap();
    let mut r_t = r_hs.read_message_3(&msg3).unwrap();
    assert_eq!(r_t.remote_static().unwrap().as_bytes(), i_pub.as_bytes());

    assert_eq!(i_t.session_id().as_ref(), r_t.session_id().as_ref());
    assert_eq!(i_t.session_id().as_ref().len(), 48);
    round_trip(&mut i_t, &mut r_t);
}

/// `IKpsk1` over P-384 and `AesGcm`, with the PSK chosen after the claimed
/// static is seen: `ss` and `psk` both reach `MixKey` / `MixKeyAndHash` at
/// HASHLEN 48.
#[test]
fn ikpsk1_round_trip_over_sha384_p384() {
    use p384::IKpsk1;

    assert_eq!(
        hiss::noise::Noise::<hiss::noise::pattern::IKpsk1, P384, AesGcm, Sha384>::new().to_string(),
        "Noise_IKpsk1_P384_AESGCM_SHA384"
    );

    let psk = Psk::from_bytes([0x5a; 32]);
    let mut p = provider();
    let i_static = p.generate::<P384>().unwrap();
    let i_pub = p.public(&i_static).unwrap();
    let r_static = p.generate::<P384>().unwrap();
    let r_pub = p.public(&r_static).unwrap();

    let (msg1, i_hs) = IKpsk1::initiator(provider(), PROLOGUE, r_pub)
        .write_message_1(i_static, &psk)
        .unwrap();
    let (claimed, mid) = IKpsk1::responder(provider(), PROLOGUE, r_static)
        .unwrap()
        .read_message_1_intro(&msg1)
        .unwrap();
    assert_eq!(claimed, i_pub);
    let r_hs = mid.complete(&psk).unwrap();
    let (msg2, mut r_t) = r_hs.write_message_2().unwrap();
    let mut i_t = i_hs.read_message_2(&msg2).unwrap();

    assert_eq!(i_t.session_id().as_ref(), r_t.session_id().as_ref());
    assert_eq!(i_t.session_id().as_ref().len(), 48);
    round_trip(&mut i_t, &mut r_t);
}
