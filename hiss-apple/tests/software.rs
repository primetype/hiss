//! Software custody: handshakes over both parameter sets, with
//! `Policy::SoftwareOnly` on one or both sides and against hiss's own
//! `EphemeralOnly`. Runs on every platform.

#[macro_use]
mod common;

macro_rules! software_suite {
    ($m:ident, $marker:ident, $key:ident) => {
        // The generated message types of patterns a suite does not drive in full.
        #[allow(dead_code)]
        mod $m {
            handshakes!($marker, $key);

            use hiss::provider::EphemeralOnly;

            fn sw() -> Policy {
                Policy::SoftwareOnly
            }

            #[test]
            fn pq_ik_software_both_sides() {
                pq_ik(sw(), static_key(sw()), sw(), static_key(sw()));
            }

            #[test]
            fn pq_ikpsk1_software_both_sides() {
                pq_ikpsk1(sw(), static_key(sw()), sw(), static_key(sw()));
            }

            #[test]
            fn pq_xx_software_both_sides() {
                pq_xx(sw(), static_key(sw()), sw(), static_key(sw()));
            }

            #[test]
            fn pq_n_software_recipient() {
                pq_n(sw(), static_key(sw()));
            }

            /// A `SoftwareOnly` responder against an `EphemeralOnly` initiator,
            /// and the reverse.
            #[test]
            fn against_ephemeral_only() {
                let r_s = static_key(sw());
                let i_s = EphemeralOnly::new(rand::rng())
                    .generate::<$marker>()
                    .unwrap();
                let (m1, hs) = PqIK::initiator(
                    EphemeralOnly::new(rand::rng()),
                    PROLOGUE,
                    r_s.public_key().clone(),
                )
                .write_message_1(i_s)
                .unwrap();
                let rs = PqIK::responder(provider(sw()), PROLOGUE, r_s)
                    .unwrap()
                    .read_message_1_with(&m1, accept)
                    .unwrap();
                let (m2, pending) = rs.write_message_2().unwrap();
                confirm_and_exchange(pending, hs.read_message_2(&m2).unwrap());

                let r_s = EphemeralOnly::new(rand::rng())
                    .generate::<$marker>()
                    .unwrap();
                let r_pub = r_s.public_key().clone();
                let (m1, hs) = PqIK::initiator(provider(sw()), PROLOGUE, r_pub)
                    .write_message_1(static_key(sw()))
                    .unwrap();
                let rs = PqIK::responder(EphemeralOnly::new(rand::rng()), PROLOGUE, r_s)
                    .unwrap()
                    .read_message_1_with(&m1, accept)
                    .unwrap();
                let (m2, pending) = rs.write_message_2().unwrap();
                confirm_and_exchange(pending, hs.read_message_2(&m2).unwrap());
            }

            #[test]
            fn require_enclave_refuses_a_software_static() {
                refused_at_construction(Policy::RequireEnclave, static_key(sw()));
                let imported = $key::from_software(
                    EphemeralOnly::new(rand::rng())
                        .generate::<$marker>()
                        .unwrap(),
                );
                refused_at_construction(Policy::RequireEnclave, imported);
            }

            #[test]
            fn tampered_message_1_fails_to_decrypt() {
                assert!(matches!(
                    pq_ik_tampered(sw(), static_key(sw()), 5),
                    HandshakeError::DecryptionFailed
                ));
            }

            #[test]
            fn software_record_round_trip() {
                let key = static_key(sw());
                let record = key.to_stored().unwrap();
                let loaded = $key::from_stored(record.as_bytes(), Policy::PreferEnclave).unwrap();
                assert_eq!(loaded.custody(), key.custody());
                assert_eq!(loaded.to_stored().unwrap().as_bytes(), record.as_bytes());
                pq_ik(sw(), static_key(sw()), Policy::PreferEnclave, loaded);
            }
        }
    };
}

software_suite!(mlkem768, MlKem768, AppleMlKem768PrivateKey);
software_suite!(mlkem1024, MlKem1024, AppleMlKem1024PrivateKey);

/// On a build without the shim every policy but `RequireEnclave` gives a
/// software key; with it, `enclave_status` decides nothing at generation.
#[test]
fn prefer_enclave_generates_a_key_or_reports_why_not() {
    use hiss::noise::MlKem768;
    use hiss::provider::ProviderExt;
    use hiss_apple::mlkem::{AppleMlKem768PrivateKey, Custody, Error, Policy, Unavailable};

    let key: Result<AppleMlKem768PrivateKey, Error> =
        common::provider(Policy::PreferEnclave).generate::<MlKem768>();
    match key {
        Ok(key) => match key.custody() {
            Custody::SecureEnclave => {}
            Custody::Software(reason) => eprintln!("software custody: {reason:?}"),
            other => panic!("unexpected custody {other:?}"),
        },
        Err(Error::Unavailable(Unavailable::EnclaveUnreachable)) => {
            eprintln!("enclave unreachable")
        }
        Err(e) => panic!("unexpected error {e:?}"),
    }
}
