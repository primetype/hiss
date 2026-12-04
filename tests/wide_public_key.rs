//! The handshake engine carries a 133-byte public key through every place
//! a static key is transmitted: encrypted (`XX`, `IK` with its staged read)
//! and in the clear (`IN`).
//!
//! `recv_s` decrypts a remote static key into a fixed stack buffer, because
//! a buffer sized from the curve and cipher constants cannot be written on
//! stable Rust. This test is what fails to *compile* if that buffer is ever
//! shrunk below `133 + 16`.
//!
//! [`Wide133`] is **not a curve and not cryptography**. It is X25519 with
//! its 32-byte public key repeated to fill 133 bytes and its 32-byte shared
//! secret repeated to 66, so the engine sees those sizes while the
//! arithmetic stays the one it already trusts. Its Noise name is
//! deliberately not a registered DH name.

use hiss::curve::x25519::{SoftwareX25519PrivateKey, X25519PublicKey};
use hiss::curve::{Curve, DhCurve, SharedSecret};
use hiss::noise::{Blake2b, ChaChaPoly};
use hiss::provider::{CryptoKeyProvider, DhProvider};
use rand::SeedableRng;
use rand::rngs::StdRng;

const PK: usize = 133;
const DHLEN: usize = 66;

/// Test-only size stand-in; see the module docs.
#[derive(Debug, Clone, Copy, Default)]
pub struct Wide133;

#[derive(Debug)]
pub struct WideError;

impl std::fmt::Display for WideError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("not a Wide133 key")
    }
}

impl std::error::Error for WideError {}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WidePublicKey([u8; PK]);

impl AsRef<[u8]> for WidePublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// `0x04 ‖ x ‖ x ‖ …` truncated to 133 bytes. Decoding reads `x` back and
/// re-pads, so anything but this exact layout fails hiss's canonical
/// re-encoding check — as a real SEC1 key would.
fn widen(x: &[u8; 32]) -> WidePublicKey {
    let mut b = [0u8; PK];
    b[0] = 0x04;
    for (i, byte) in b.iter_mut().enumerate().skip(1) {
        *byte = x[(i - 1) % 32];
    }
    WidePublicKey(b)
}

impl Curve for Wide133 {
    const NAME: &'static str = "TestOnlyWide133";
    const PUBLIC_KEY_SIZE: usize = PK;
    const PRIVATE_KEY_SIZE: usize = 32;
    type Error = WideError;
    type PublicKey = WidePublicKey;

    fn public_key_from_bytes(bytes: &[u8]) -> Result<WidePublicKey, WideError> {
        let x: [u8; 32] = bytes.get(1..33).ok_or(WideError)?.try_into().unwrap();
        Ok(widen(&x))
    }
}

impl DhCurve for Wide133 {
    const DHLEN: usize = DHLEN;
    type SharedSecret = SharedSecret<DHLEN>;
}

pub struct WideProvider(StdRng);

impl CryptoKeyProvider<Wide133> for WideProvider {
    type Error = WideError;
    type PrivateKey = SoftwareX25519PrivateKey;

    fn public_key(&self, k: &Self::PrivateKey) -> Result<WidePublicKey, WideError> {
        Ok(widen(k.public_key().as_bytes()))
    }
    fn generate_static_key(&mut self) -> Result<Self::PrivateKey, WideError> {
        Ok(SoftwareX25519PrivateKey::generate(&mut self.0))
    }
    fn generate_ephemeral_key(&mut self) -> Result<Self::PrivateKey, WideError> {
        Ok(SoftwareX25519PrivateKey::generate(&mut self.0))
    }
}

impl DhProvider<Wide133> for WideProvider {
    fn dh(
        &self,
        k: &Self::PrivateKey,
        p: &WidePublicKey,
    ) -> Result<SharedSecret<DHLEN>, WideError> {
        let peer = X25519PublicKey::from_bytes(&p.0[1..33]).map_err(|_| WideError)?;
        let s = k.dh(&peer);
        let mut out = [0u8; DHLEN];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = s.as_bytes()[i % 32];
        }
        Ok(SharedSecret::new(out))
    }
}

hiss::noise! { pub XX<Wide133, ChaChaPoly, Blake2b> { -> e <- e, ee, s, es -> s, se } }
hiss::noise! { pub IK<Wide133, ChaChaPoly, Blake2b> { <- s ... -> e, es, s, ss <- e, ee, se } }
hiss::noise! { pub IN<Wide133, ChaChaPoly, Blake2b> { -> e, s <- e, ee, se } }

fn provider(seed: u64) -> WideProvider {
    WideProvider(StdRng::seed_from_u64(seed))
}

#[test]
fn xx_carries_an_encrypted_133_byte_static_key() {
    let mut keys = provider(1);
    let i_s = keys.generate_static_key().unwrap();
    let r_s = keys.generate_static_key().unwrap();
    let i_pub = keys.public_key(&i_s).unwrap();
    let r_pub = keys.public_key(&r_s).unwrap();

    assert_eq!(
        (XX::MSG1_SIZE, XX::MSG2_SIZE, XX::MSG3_SIZE),
        (133, 298, 165)
    );

    let (m1, i) = XX::initiator(provider(2), &[]).write_message_1().unwrap();
    let r = XX::responder(provider(3), &[]).read_message_1(&m1).unwrap();
    let (m2, r) = r.write_message_2(r_s).unwrap();
    let i = i.read_message_2(&m2).unwrap();
    assert_eq!(i.remote_static(), &r_pub);
    let (m3, mut it) = i.write_message_3(i_s).unwrap();
    let mut rt = r.read_message_3(&m3).unwrap();
    assert_eq!(rt.remote_static(), Some(&i_pub));

    let (mut ct, mut pt) = ([0u8; 64], [0u8; 64]);
    let n = it.send(b"wide", &mut ct).unwrap();
    let m = rt.receive(&ct[..n], &mut pt).unwrap();
    assert_eq!(&pt[..m], b"wide");
}

#[test]
fn ik_and_in_carry_a_133_byte_static_key() {
    let mut keys = provider(4);
    let i_s = keys.generate_static_key().unwrap();
    let r_s = keys.generate_static_key().unwrap();
    let i_pub = keys.public_key(&i_s).unwrap();
    let r_pub = keys.public_key(&r_s).unwrap();

    // IK: the responder's staged read decrypts the initiator's static.
    assert_eq!((IK::MSG1_SIZE, IK::MSG2_SIZE), (298, 149));
    let (m1, _i) = IK::initiator(provider(5), &[], r_pub)
        .write_message_1(i_s)
        .unwrap();
    let r = IK::responder(provider(6), &[], r_s)
        .unwrap()
        .read_message_1(&m1)
        .unwrap();
    assert_eq!(r.remote_static(), &i_pub);

    // IN: the static travels in the clear (no key yet): 133 bytes, no tag.
    let i_s = keys.generate_static_key().unwrap();
    let i_pub = keys.public_key(&i_s).unwrap();
    assert_eq!(IN::MSG1_SIZE, 133 + 133);
    let (m1, _i) = IN::initiator(provider(7), &[])
        .write_message_1(i_s)
        .unwrap();
    let r = IN::responder(provider(8), &[]).read_message_1(&m1).unwrap();
    assert_eq!(r.remote_static(), &i_pub);
}
