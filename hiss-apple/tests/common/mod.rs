//! Patterns and handshake drivers shared by the integration tests.
//!
//! Every driver takes a provider and a static key per side, so the same code
//! runs enclave and software mixes.
#![allow(dead_code)]

use hiss::noise::{HandshakeError, PendingTransport, Protocol, Transport};
use hiss::psk::Psk;
use hiss_apple::mlkem::{EnclaveStatus, Policy, SecureEnclaveKem, enclave_status};

pub const PROLOGUE: &[u8] = b"hiss-apple handshake";

pub type Provider = SecureEnclaveKem<rand::rngs::ThreadRng>;

pub fn provider(policy: Policy) -> Provider {
    SecureEnclaveKem::with_policy(rand::rng(), policy)
}

pub fn psk() -> Psk {
    Psk::from_bytes([0x5A; 32])
}

/// The pending side confirms on its peer's first record; then both directions.
pub fn confirm_and_exchange<P: Protocol>(pending: PendingTransport<P>, mut peer: Transport<P>) {
    let (mut wire, mut out) = ([0u8; 64], [0u8; 64]);
    let n = peer.send(b"confirm", &mut wire).unwrap();
    let (m, mut confirmed) = pending.confirm(&wire[..n], &mut out).unwrap();
    assert_eq!(&out[..m], b"confirm");
    let n = confirmed.send(b"reply", &mut wire).unwrap();
    let m = peer.receive(&wire[..n], &mut out).unwrap();
    assert_eq!(&out[..m], b"reply");
}

/// Accept any claimed identity.
pub fn accept<K>(_: hiss::noise::Claimed<&K>) -> Result<(), HandshakeError> {
    Ok(())
}

/// True when CryptoKit reports a Secure Enclave and one key can be generated
/// in it. Otherwise prints `SKIPPED` and returns false, or panics when
/// `HISS_APPLE_REQUIRE_ENCLAVE=1`.
pub fn enclave_or_skip() -> bool {
    use hiss::noise::MlKem768;
    use hiss::provider::ProviderExt;
    use hiss_apple::mlkem::AppleMlKem768PrivateKey;

    let status = enclave_status();
    let generated = (status == EnclaveStatus::Available).then(|| {
        provider(Policy::RequireEnclave)
            .generate::<MlKem768>()
            .map(|_: AppleMlKem768PrivateKey| ())
    });
    if let Some(Ok(())) = generated {
        return true;
    }
    if std::env::var_os("HISS_APPLE_REQUIRE_ENCLAVE").is_some_and(|v| v == "1") {
        panic!("HISS_APPLE_REQUIRE_ENCLAVE=1: enclave {status:?} / {generated:?}");
    }
    eprintln!("SKIPPED: enclave {status:?} / {generated:?}");
    false
}

/// Handshake drivers for one parameter set.
macro_rules! handshakes {
    ($marker:ident, $key:ident) => {
        use hiss::noise::{Blake2b, ChaChaPoly, HandshakeError, $marker};
        use hiss::provider::ProviderExt;
        use hiss_apple::mlkem::{Policy, $key};

        use $crate::common::*;

        pub type Key = $key;

        hiss::noise! {
            pub PqIK as "pqIK"<$marker, ChaChaPoly, Blake2b> {
                <- s
                ...
                -> skem, e, s
                <- ekem, skem
            }
        }
        hiss::noise! {
            pub PqIKpsk1 as "pqIKpsk1"<$marker, ChaChaPoly, Blake2b> {
                <- s
                ...
                -> skem, e, s, psk
                <- ekem, skem
            }
        }
        hiss::noise! {
            pub PqXX as "pqXX"<$marker, ChaChaPoly, Blake2b> {
                -> e
                <- ekem, s
                -> skem, s
                <- skem
            }
        }
        hiss::noise! {
            pub PqN as "pqN"<$marker, ChaChaPoly, Blake2b> {
                <- s
                ...
                -> skem
            }
        }

        pub fn static_key(policy: Policy) -> Key {
            provider(policy).generate::<$marker>().unwrap()
        }

        /// pqIK: the responder holds `r_s` under `r_policy`.
        pub fn pq_ik(i_policy: Policy, i_s: Key, r_policy: Policy, r_s: Key) {
            let (m1, hs) = PqIK::initiator(provider(i_policy), PROLOGUE, r_s.public_key().clone())
                .write_message_1(i_s)
                .unwrap();
            let rs = PqIK::responder(provider(r_policy), PROLOGUE, r_s)
                .unwrap()
                .read_message_1_with(&m1, accept)
                .unwrap();
            let (m2, pending) = rs.write_message_2().unwrap();
            let it = hs.read_message_2(&m2).unwrap();
            confirm_and_exchange(pending, it);
        }

        /// pqIKpsk1, the PSK chosen after the claimed initiator is seen.
        pub fn pq_ikpsk1(i_policy: Policy, i_s: Key, r_policy: Policy, r_s: Key) {
            let i_pub = i_s.public_key().clone();
            let (m1, hs) =
                PqIKpsk1::initiator(provider(i_policy), PROLOGUE, r_s.public_key().clone())
                    .write_message_1(i_s, &psk())
                    .unwrap();
            let rs = PqIKpsk1::responder(provider(r_policy), PROLOGUE, r_s)
                .unwrap()
                .read_message_1_with(&m1, |claimed| {
                    assert_eq!(*claimed.unverified(), &i_pub);
                    Ok(psk())
                })
                .unwrap();
            let (m2, pending) = rs.write_message_2().unwrap();
            let it = hs.read_message_2(&m2).unwrap();
            confirm_and_exchange(pending, it);
        }

        /// pqIK message 1 with one bit flipped at `at`: the responder's read fails.
        pub fn pq_ik_tampered(r_policy: Policy, r_s: Key, at: usize) -> HandshakeError {
            let i_s = static_key(Policy::SoftwareOnly);
            let (m1, _hs) = PqIK::initiator(
                provider(Policy::SoftwareOnly),
                PROLOGUE,
                r_s.public_key().clone(),
            )
            .write_message_1(i_s)
            .unwrap();
            let mut m1 = m1;
            m1[at] ^= 1;
            PqIK::responder(provider(r_policy), PROLOGUE, r_s)
                .unwrap()
                .read_message_1_with(&m1, accept)
                .err()
                .expect("a tampered message 1 was accepted")
        }

        /// pqXX.
        pub fn pq_xx(i_policy: Policy, i_s: Key, r_policy: Policy, r_s: Key) {
            let (m1, hs) = PqXX::initiator(provider(i_policy), PROLOGUE)
                .write_message_1()
                .unwrap();
            let rs = PqXX::responder(provider(r_policy), PROLOGUE)
                .read_message_1(&m1)
                .unwrap();
            let (m2, rs) = rs.write_message_2(r_s).unwrap();
            let hs = hs.read_message_2(&m2).unwrap();
            let (m3, hs) = hs.write_message_3(i_s).unwrap();
            let rs = rs.read_message_3_with(&m3, accept).unwrap();
            let (m4, pending) = rs.write_message_4().unwrap();
            let it = hs.read_message_4(&m4).unwrap();
            confirm_and_exchange(pending, it);
        }

        /// pqN: one-way, to the recipient's static `r_s`.
        pub fn pq_n(r_policy: Policy, r_s: Key) {
            let (m1, mut tx) = PqN::initiator(
                provider(Policy::SoftwareOnly),
                PROLOGUE,
                r_s.public_key().clone(),
            )
            .write_message_1()
            .unwrap();
            let mut rx = PqN::responder(provider(r_policy), PROLOGUE, r_s)
                .unwrap()
                .read_message_1(&m1)
                .unwrap();
            let (mut wire, mut out) = ([0u8; 64], [0u8; 64]);
            for msg in [&b"one way"[..], b""] {
                let n = tx.encrypt(msg, &mut wire).unwrap();
                let m = rx.decrypt(&wire[..n], &mut out).unwrap();
                assert_eq!(&out[..m], msg);
            }
        }

        /// A responder static refused by its provider's policy fails when the
        /// role is constructed, with `Crypto` downcasting to `Error::Policy`.
        pub fn refused_at_construction(r_policy: Policy, r_s: Key) {
            match PqIK::responder(provider(r_policy), PROLOGUE, r_s) {
                Err(HandshakeError::Crypto(e)) => assert_eq!(
                    e.downcast_ref::<hiss_apple::mlkem::Error>(),
                    Some(&hiss_apple::mlkem::Error::Policy)
                ),
                Err(e) => panic!("unexpected error {e:?}"),
                Ok(_) => panic!("a refused static was accepted"),
            }
        }
    };
}
