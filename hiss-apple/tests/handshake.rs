//! Full handshakes with Secure Enclave statics, both parameter sets. Each test
//! runs only where CryptoKit reports a Secure Enclave and a key can be
//! generated in it (see `common::enclave_or_skip`).
//!
//! Only blobs produced by `generate_static_key` are used here.

#[macro_use]
mod common;

macro_rules! enclave_suite {
    ($m:ident, $marker:ident, $key:ident) => {
        // The generated message types of patterns a suite does not drive in full.
        #[allow(dead_code)]
        mod $m {
            handshakes!($marker, $key);

            use hiss_apple::mlkem::{Custody, enclave_decapsulation_failures};

            fn enclave() -> Policy {
                Policy::RequireEnclave
            }
            fn sw() -> Policy {
                Policy::SoftwareOnly
            }

            fn enclave_static() -> Key {
                let key = static_key(enclave());
                assert_eq!(key.custody(), Custody::SecureEnclave);
                key
            }

            /// An enclave responder and a software initiator, three rounds on
            /// one key through `duplicate`, the key reloaded from its record.
            #[test]
            fn pq_ik_enclave_responder() {
                if !enclave_or_skip() {
                    return;
                }
                let record = enclave_static().to_stored().unwrap();
                let server = $key::from_stored(record.as_bytes(), enclave()).unwrap();
                for _ in 0..3 {
                    pq_ik(sw(), static_key(sw()), enclave(), server.duplicate());
                }
                // The default policy accepts the same enclave key.
                pq_ik(sw(), static_key(sw()), Policy::PreferEnclave, server);
            }

            #[test]
            fn pq_ikpsk1_enclave_responder() {
                if !enclave_or_skip() {
                    return;
                }
                let server = enclave_static();
                for _ in 0..2 {
                    pq_ikpsk1(sw(), static_key(sw()), enclave(), server.duplicate());
                }
                pq_ikpsk1(sw(), static_key(sw()), Policy::PreferEnclave, server);
            }

            #[test]
            fn pq_ik_both_enclave() {
                if !enclave_or_skip() {
                    return;
                }
                pq_ik(enclave(), enclave_static(), enclave(), enclave_static());
                pq_ikpsk1(enclave(), enclave_static(), enclave(), enclave_static());
            }

            #[test]
            fn pq_xx_both_enclave() {
                if !enclave_or_skip() {
                    return;
                }
                pq_xx(enclave(), enclave_static(), enclave(), enclave_static());
            }

            #[test]
            fn pq_xx_enclave_initiator_only() {
                if !enclave_or_skip() {
                    return;
                }
                pq_xx(enclave(), enclave_static(), sw(), static_key(sw()));
            }

            #[test]
            fn pq_n_enclave_recipient() {
                if !enclave_or_skip() {
                    return;
                }
                pq_n(enclave(), enclave_static());
            }

            /// A flipped bit in the `skem` ciphertext or in the encrypted
            /// static: the read fails as a decryption failure, and the enclave
            /// reports no error (implicit rejection).
            #[test]
            fn pq_ik_tampered_message_1() {
                if !enclave_or_skip() {
                    return;
                }
                let server = enclave_static();
                let before = enclave_decapsulation_failures();
                for at in [0, 5, 600] {
                    assert!(matches!(
                        pq_ik_tampered(enclave(), server.duplicate(), at),
                        HandshakeError::DecryptionFailed
                    ));
                }
                assert_eq!(enclave_decapsulation_failures(), before);
            }

            /// `SoftwareOnly` refuses an enclave static when the role is built.
            #[test]
            fn software_only_refuses_an_enclave_static() {
                if !enclave_or_skip() {
                    return;
                }
                refused_at_construction(sw(), enclave_static());
            }
        }
    };
}

enclave_suite!(mlkem768, MlKem768, AppleMlKem768PrivateKey);
enclave_suite!(mlkem1024, MlKem1024, AppleMlKem1024PrivateKey);
