//! Cross-checks of Secure Enclave keys against hiss's software ML-KEM, both
//! parameter sets. Each test runs only where CryptoKit reports a Secure
//! Enclave and a key can be generated in it (see `common::enclave_or_skip`).
//!
//! Only blobs produced by `generate_static_key` are used here.

#[macro_use]
mod common;

/// 100 cross-checks per set when the enclave is required, 32 otherwise.
fn rounds() -> usize {
    if std::env::var_os("HISS_APPLE_REQUIRE_ENCLAVE").is_some_and(|v| v == "1") {
        100
    } else {
        32
    }
}

macro_rules! enclave_checks {
    ($m:ident, $marker:ident, $key:ident, $ct:ident) => {
        // The generated message types of patterns a suite does not drive in full.
        #[allow(dead_code)]
        mod $m {
            handshakes!($marker, $key);

            use hiss::curve::mlkem::$ct;
            use hiss::provider::{EphemeralOnly, KemProvider};
            use hiss_apple::mlkem::{Custody, enclave_decapsulation_failures};

            fn enclave() -> Policy {
                Policy::RequireEnclave
            }

            fn enclave_static() -> Key {
                let key = static_key(enclave());
                assert_eq!(key.custody(), Custody::SecureEnclave);
                key
            }

            fn decapsulate(key: &Key, ct: &$ct) -> [u8; 32] {
                let secret = KemProvider::<$marker>::decapsulate(&provider(enclave()), key, ct)
                    .expect("enclave decapsulation");
                secret.as_ref().try_into().unwrap()
            }

            fn encapsulate(key: &Key) -> ($ct, [u8; 32]) {
                let mut sw = EphemeralOnly::new(rand::rng());
                let (ct, secret) =
                    KemProvider::<$marker>::encapsulate(&mut sw, key.public_key()).unwrap();
                (ct, secret.as_ref().try_into().unwrap())
            }

            fn flipped(ct: &$ct, byte: usize, bit: u8) -> $ct {
                let mut bytes = ct.as_ref().to_vec();
                bytes[byte] ^= 1 << bit;
                $ct::from_bytes(&bytes).unwrap()
            }

            #[test]
            fn hiss_encapsulates_enclave_decapsulates() {
                if !enclave_or_skip() {
                    return;
                }
                let key = enclave_static();
                let before = enclave_decapsulation_failures();
                for _ in 0..crate::rounds() {
                    let (ct, sent) = encapsulate(&key);
                    assert_eq!(decapsulate(&key, &ct), sent);
                }
                assert_eq!(enclave_decapsulation_failures(), before);
            }

            #[test]
            fn implicit_rejection() {
                if !enclave_or_skip() {
                    return;
                }
                let key = enclave_static();
                let record = key.to_stored().unwrap();
                let reloaded = $key::from_stored(record.as_bytes(), enclave()).unwrap();
                let (ct, valid) = encapsulate(&key);
                let len = ct.as_ref().len();

                // One-bit-tampered ciphertexts: no error, a secret other than
                // the valid one, the same on repeat and through a reloaded key.
                let positions = 48;
                for i in 0..positions {
                    let byte = i * (len - 1) / (positions - 1);
                    let bad = flipped(&ct, byte, (i % 8) as u8);
                    let first = decapsulate(&key, &bad);
                    assert_ne!(first, valid, "byte {byte}");
                    assert_eq!(decapsulate(&key, &bad), first, "byte {byte}");
                    assert_eq!(decapsulate(&reloaded, &bad), first, "byte {byte}");
                }

                // Fixed patterns and random ciphertexts: no error.
                let mut patterns: Vec<Vec<u8>> = [0x00u8, 0xFF, 0x55, 0xAA]
                    .iter()
                    .map(|&b| vec![b; len])
                    .collect();
                for _ in 0..8 {
                    let mut bytes = vec![0u8; len];
                    rand::RngExt::fill(&mut rand::rng(), &mut bytes[..]);
                    patterns.push(bytes);
                }
                for bytes in patterns {
                    let ct = $ct::from_bytes(&bytes).unwrap();
                    let secret = decapsulate(&key, &ct);
                    assert_ne!(secret, valid);
                }

                // The same rejected ciphertext under two independent keys.
                let other = enclave_static();
                for i in 0..4 {
                    let bad = flipped(&ct, 17 + 101 * i, 3);
                    assert_ne!(decapsulate(&key, &bad), decapsulate(&other, &bad));
                }
                // A valid ciphertext for one key does not give its secret under another.
                assert_ne!(decapsulate(&other, &ct), valid);
            }

            #[test]
            fn record_round_trip() {
                if !enclave_or_skip() {
                    return;
                }
                let key = enclave_static();
                let record = key.to_stored().unwrap();
                let loaded = $key::from_stored(record.as_bytes(), enclave()).unwrap();
                assert_eq!(loaded.custody(), Custody::SecureEnclave);
                assert_eq!(loaded.public_key(), key.public_key());
                let again = loaded.to_stored().unwrap();
                assert_eq!(again.as_bytes(), record.as_bytes());
                assert_eq!(again.fingerprint(), record.fingerprint());
                let (ct, sent) = encapsulate(&key);
                assert_eq!(decapsulate(&loaded, &ct), sent);
                // The default policy loads it too; `SoftwareOnly` refuses it.
                $key::from_stored(record.as_bytes(), Policy::PreferEnclave).unwrap();
                assert_eq!(
                    $key::from_stored(record.as_bytes(), Policy::SoftwareOnly).unwrap_err(),
                    hiss_apple::mlkem::Error::Policy
                );
            }

            #[test]
            fn prefer_enclave_generates_in_the_enclave() {
                if !enclave_or_skip() {
                    return;
                }
                let key = static_key(Policy::PreferEnclave);
                assert_eq!(key.custody(), Custody::SecureEnclave);
            }

            #[test]
            fn threads_share_one_key() {
                if !enclave_or_skip() {
                    return;
                }
                let key = enclave_static();
                let before = enclave_decapsulation_failures();
                std::thread::scope(|s| {
                    for _ in 0..4 {
                        s.spawn(|| {
                            for _ in 0..25 {
                                let (ct, sent) = encapsulate(&key);
                                assert_eq!(decapsulate(&key, &ct), sent);
                            }
                        });
                    }
                });
                assert_eq!(enclave_decapsulation_failures(), before);
            }

            #[test]
            fn check_passes_on_a_fresh_key() {
                if !enclave_or_skip() {
                    return;
                }
                let key = enclave_static();
                provider(enclave()).check::<$marker>(&key).unwrap();
                provider(Policy::PreferEnclave)
                    .check::<$marker>(&key.duplicate())
                    .unwrap();
            }
        }
    };
}

enclave_checks!(
    mlkem768,
    MlKem768,
    AppleMlKem768PrivateKey,
    MlKem768Ciphertext
);
enclave_checks!(
    mlkem1024,
    MlKem1024,
    AppleMlKem1024PrivateKey,
    MlKem1024Ciphertext
);
