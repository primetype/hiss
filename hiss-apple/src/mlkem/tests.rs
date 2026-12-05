//! Policy, fallback, record and reply-validation tests, against the fake
//! backend only.

use hiss::curve::mlkem::{Error as MlKemError, MlKem768, MlKem1024};
use hiss::provider::{CryptoKeyProvider, EphemeralOnly, KemProvider, ProviderExt};

use crate::mlkem::ffi::code;
use crate::mlkem::ffi::fake::{self, Calls, Fake, FakeStatus};
use crate::mlkem::*;

fn prefer() -> Policy {
    Policy::PreferEnclave
}
fn require() -> Policy {
    Policy::RequireEnclave
}
fn software_only() -> Policy {
    Policy::SoftwareOnly
}

fn provider(policy: Policy) -> SecureEnclaveKem<rand::rngs::ThreadRng> {
    SecureEnclaveKem::with_policy(rand::rng(), policy)
}

/// Run `f` with `fake` installed and return its result and the calls it made.
fn with_fake<T>(fake: Fake, f: impl FnOnce() -> T) -> (T, Calls) {
    let _guard = fake::install(fake);
    let before = fake::calls();
    let out = f();
    (out, fake::calls().since(before))
}

fn unavailable(u: Unavailable) -> Error {
    Error::Unavailable(u)
}

fn answer(code: i32) -> Option<i32> {
    Some(code)
}

#[test]
fn status_mapping() {
    let cases = [
        (FakeStatus::Ok, false, EnclaveStatus::Available),
        (FakeStatus::Ok, true, EnclaveStatus::Available),
        (
            FakeStatus::OsTooOld,
            false,
            EnclaveStatus::Unavailable(Unavailable::OsTooOld),
        ),
        (
            FakeStatus::OsTooOld,
            true,
            EnclaveStatus::Unavailable(Unavailable::OsTooOld),
        ),
        (
            FakeStatus::NoEnclave,
            false,
            EnclaveStatus::Unavailable(Unavailable::NoSecureEnclave),
        ),
        (
            FakeStatus::NoEnclave,
            true,
            EnclaveStatus::Unavailable(Unavailable::EnclaveUnreachable),
        ),
    ];
    for (status, expected, want) in cases {
        let fake = Fake {
            status,
            enclave_expected: expected,
            ..Fake::default()
        };
        assert_eq!(
            with_fake(fake, enclave_status).0,
            want,
            "{status:?} {expected}"
        );
    }
    let fake = Fake {
        no_shim: true,
        ..Fake::default()
    };
    assert_eq!(
        with_fake(fake, enclave_status).0,
        EnclaveStatus::Unavailable(Unavailable::UnsupportedTarget)
    );
}

/// Two threads with opposite `enclave_expected` answers, many times over: the
/// fake answers from the installed value with no cache.
#[test]
fn status_mapping_is_per_thread() {
    let run = |expected: bool, want: Unavailable| {
        std::thread::spawn(move || {
            for _ in 0..200 {
                let fake = Fake {
                    status: FakeStatus::NoEnclave,
                    enclave_expected: expected,
                    ..Fake::default()
                };
                assert_eq!(
                    with_fake(fake, enclave_status).0,
                    EnclaveStatus::Unavailable(want)
                );
            }
        })
    };
    let a = run(true, Unavailable::EnclaveUnreachable);
    let b = run(false, Unavailable::NoSecureEnclave);
    a.join().unwrap();
    b.join().unwrap();
}

#[test]
#[should_panic(expected = "unit tests must install ffi::fake")]
fn uninstalled_fake_panics() {
    let _ = enclave_status();
}

macro_rules! per_set {
    ($m:ident, $marker:ident, $key:ident) => {
        mod $m {
            use super::*;

            type Key = $key;

            fn generate(policy: Policy, fake: Fake) -> (Result<Key, Error>, Calls) {
                with_fake(fake, || provider(policy).generate::<$marker>())
            }

            fn enclave_key() -> Key {
                let (key, calls) = generate(require(), Fake::default());
                let key = key.unwrap();
                assert_eq!(key.custody(), Custody::SecureEnclave);
                assert_eq!(calls.generate, 1);
                assert_eq!(calls.decapsulate, 1, "pairwise check");
                key
            }

            fn software_key(reason: SoftwareReason) -> Key {
                let inner = CryptoKeyProvider::<$marker>::generate_static_key(
                    &mut EphemeralOnly::new(rand::rng()),
                )
                .unwrap();
                Key::software(inner, reason)
            }

            // ---- generation: the single decision point -------------------------

            #[test]
            fn generate_success() {
                for policy in [prefer(), require()] {
                    let (key, calls) = generate(policy, Fake::default());
                    assert_eq!(key.unwrap().custody(), Custody::SecureEnclave);
                    assert_eq!(calls.status, 0);
                    assert_eq!(calls.generate, 1);
                }
            }

            #[test]
            fn software_only_makes_no_enclave_call() {
                let (key, calls) = generate(software_only(), Fake::default());
                assert_eq!(
                    key.unwrap().custody(),
                    Custody::Software(SoftwareReason::Requested)
                );
                assert_eq!(calls, Calls::default());
            }

            #[test]
            fn no_enclave_on_unconfirmed_hardware_falls_back_under_prefer() {
                for status in [FakeStatus::Ok, FakeStatus::NoEnclave] {
                    let fake = || Fake {
                        status,
                        generate_answer: answer(code::NO_ENCLAVE),
                        ..Fake::default()
                    };
                    let (key, calls) = generate(prefer(), fake());
                    assert_eq!(
                        key.unwrap().custody(),
                        Custody::Software(SoftwareReason::Fallback(Unavailable::NoSecureEnclave))
                    );
                    // Generation does not consult the status, even when it says Ok.
                    assert_eq!(calls.status, 0);
                    assert_eq!(calls.generate, 1);
                    let (key, calls) = generate(require(), fake());
                    assert_eq!(key.unwrap_err(), unavailable(Unavailable::NoSecureEnclave));
                    assert_eq!(calls.status, 0);
                }
            }

            #[test]
            fn no_enclave_on_enclave_hardware_is_an_error() {
                for policy in [prefer(), require()] {
                    let fake = Fake {
                        status: FakeStatus::Ok,
                        enclave_expected: true,
                        generate_answer: answer(code::NO_ENCLAVE),
                        ..Fake::default()
                    };
                    let (key, calls) = generate(policy, fake);
                    assert_eq!(key.unwrap_err(), unavailable(Unavailable::EnclaveUnreachable));
                    assert_eq!(calls.status, 0);
                    assert_eq!(calls.generate, 1);
                }
            }

            #[test]
            fn os_too_old_falls_back_under_prefer() {
                let fake = || Fake {
                    generate_answer: answer(code::OS_TOO_OLD),
                    enclave_expected: true,
                    ..Fake::default()
                };
                let (key, _) = generate(prefer(), fake());
                assert_eq!(
                    key.unwrap().custody(),
                    Custody::Software(SoftwareReason::Fallback(Unavailable::OsTooOld))
                );
                let (key, _) = generate(require(), fake());
                assert_eq!(key.unwrap_err(), unavailable(Unavailable::OsTooOld));
            }

            #[test]
            fn unsupported_target_falls_back_under_prefer() {
                let fake = || Fake {
                    no_shim: true,
                    ..Fake::default()
                };
                let (key, _) = generate(prefer(), fake());
                assert_eq!(
                    key.unwrap().custody(),
                    Custody::Software(SoftwareReason::Fallback(Unavailable::UnsupportedTarget))
                );
                let (key, _) = generate(require(), fake());
                assert_eq!(key.unwrap_err(), unavailable(Unavailable::UnsupportedTarget));
            }

            #[test]
            fn enclave_failures_never_fall_back() {
                let failures = [
                    (code::GENERATE_FAILED, EnclaveFailure::Generate),
                    (code::ACCESS_CONTROL, EnclaveFailure::AccessControl),
                    (code::BAD_ARGUMENT, EnclaveFailure::BadArgument),
                    (code::BAD_PUBLIC_KEY_LENGTH, EnclaveFailure::BadPublicKeyLength),
                ];
                for (rc, failure) in failures {
                    for policy in [prefer(), require()] {
                        let fake = Fake {
                            generate_answer: answer(rc),
                            ..Fake::default()
                        };
                        let (key, _) = generate(policy, fake);
                        assert!(
                            matches!(
                                key.unwrap_err(),
                                Error::Enclave { operation: Operation::Generate, failure: f, .. }
                                    if f == failure
                            ),
                            "{rc}"
                        );
                    }
                }
            }

            #[test]
            fn buffer_too_small_is_not_retried() {
                let fake = Fake {
                    generate_answer: answer(code::BUFFER_TOO_SMALL),
                    ..Fake::default()
                };
                let (key, calls) = generate(prefer(), fake);
                assert!(matches!(
                    key.unwrap_err(),
                    Error::Enclave {
                        operation: Operation::Generate,
                        failure: EnclaveFailure::BufferTooSmall,
                        ..
                    }
                ));
                assert_eq!(calls.generate, 1);
            }

            #[test]
            fn pairwise_check_on_generation() {
                let fake = Fake {
                    wrong_secret: true,
                    ..Fake::default()
                };
                let (key, _) = generate(prefer(), fake);
                assert_eq!(key.unwrap_err(), Error::MlKem(MlKemError::PairwiseConsistency));

                let before = enclave_decapsulation_failures();
                let fake = Fake {
                    decap_answer: answer(code::DECAPSULATE_FAILED),
                    ..Fake::default()
                };
                let (key, _) = generate(prefer(), fake);
                assert!(matches!(
                    key.unwrap_err(),
                    Error::Enclave {
                        operation: Operation::Decapsulate,
                        failure: EnclaveFailure::Decapsulate,
                        ..
                    }
                ));
                // Process-wide: other tests may add to it concurrently.
                assert!(enclave_decapsulation_failures() > before);
            }

            #[test]
            fn ephemeral_keys_are_software_under_every_policy() {
                for policy in [prefer(), require(), software_only()] {
                    let (key, calls) = with_fake(Fake::default(), || {
                        provider(policy).generate_ephemeral::<$marker>()
                    });
                    assert_eq!(
                        key.unwrap().custody(),
                        Custody::Software(SoftwareReason::Ephemeral)
                    );
                    assert_eq!(calls, Calls::default());
                }
            }

            // ---- reply validation ------------------------------------------------

            #[test]
            fn generate_blob_length_out_of_range() {
                for (len, detail) in [(0isize, 0i64), (16385, 16385), (-1, -1)] {
                    let fake = Fake {
                        generate_blob_len: Some(len),
                        ..Fake::default()
                    };
                    let (key, _) = generate(prefer(), fake);
                    assert_eq!(
                        key.unwrap_err(),
                        Error::Enclave {
                            operation: Operation::Generate,
                            failure: EnclaveFailure::UnexpectedReply,
                            detail,
                        }
                    );
                }
            }

            #[test]
            fn unknown_status_codes() {
                let unexpected = |operation| Error::Enclave {
                    operation,
                    failure: EnclaveFailure::UnexpectedReply,
                    detail: 99,
                };
                let fake = Fake {
                    generate_answer: answer(99),
                    ..Fake::default()
                };
                assert_eq!(generate(prefer(), fake).0.unwrap_err(), unexpected(Operation::Generate));
                let fake = Fake {
                    generate_answer: answer(code::OK),
                    ..Fake::default()
                };
                // OK without a blob length: nothing to copy.
                assert_eq!(
                    generate(prefer(), fake).0.unwrap_err(),
                    Error::Enclave {
                        operation: Operation::Generate,
                        failure: EnclaveFailure::UnexpectedReply,
                        detail: 0,
                    }
                );

                let record = enclave_key().to_stored().unwrap();
                let fake = Fake {
                    load_answer: answer(99),
                    ..Fake::default()
                };
                let (loaded, _) = with_fake(fake, || Key::from_stored(record.as_bytes(), prefer()));
                assert_eq!(loaded.unwrap_err(), unexpected(Operation::Load));

                let key = enclave_key();
                let fake = Fake {
                    decap_answer: answer(99),
                    ..Fake::default()
                };
                let (checked, _) = with_fake(fake, || provider(prefer()).check::<$marker>(&key));
                assert_eq!(checked.unwrap_err(), unexpected(Operation::Decapsulate));
            }

            // ---- records -----------------------------------------------------------

            #[test]
            fn round_trip_is_byte_for_byte() {
                let mut keys = vec![enclave_key()];
                for reason in [
                    SoftwareReason::Requested,
                    SoftwareReason::Imported,
                    SoftwareReason::Fallback(Unavailable::OsTooOld),
                    SoftwareReason::Fallback(Unavailable::NoSecureEnclave),
                    SoftwareReason::Fallback(Unavailable::UnsupportedTarget),
                ] {
                    keys.push(software_key(reason));
                }
                for key in keys {
                    let record = key.to_stored().unwrap();
                    let (loaded, calls) =
                        with_fake(Fake::default(), || Key::from_stored(record.as_bytes(), prefer()));
                    let loaded = loaded.unwrap();
                    assert_eq!(loaded.custody(), key.custody());
                    assert_eq!(loaded.public_key(), key.public_key());
                    let again = loaded.to_stored().unwrap();
                    assert_eq!(again.as_bytes(), record.as_bytes());
                    assert_eq!(again.fingerprint(), record.fingerprint());
                    let enclave = key.custody() == Custody::SecureEnclave;
                    assert_eq!(calls.load, u32::from(enclave));
                    assert_eq!(calls.enclave(), u32::from(enclave));
                }
            }

            #[test]
            fn rejected_enclave_records_make_no_enclave_call() {
                let record = enclave_key().to_stored().unwrap();
                let r = record.as_bytes();
                let mut cases: Vec<(Vec<u8>, StoredKeyError)> = Vec::new();
                let mut b = r.to_vec();
                let last = b.len() - 1;
                b[last] ^= 1;
                cases.push((b, StoredKeyError::ChecksumMismatch));
                let mut b = r.to_vec();
                b[50] ^= 0x80;
                cases.push((b, StoredKeyError::ChecksumMismatch));
                let mut b = r.to_vec();
                b[5] ^= 3;
                cases.push((b, StoredKeyError::WrongParameterSet));
                let mut b = r.to_vec();
                b.pop();
                cases.push((b, StoredKeyError::ChecksumMismatch));
                cases.push((r[..40].to_vec(), StoredKeyError::Truncated));
                for (bytes, want) in cases {
                    for policy in [prefer(), require(), software_only()] {
                        let (loaded, calls) =
                            with_fake(Fake::default(), || Key::from_stored(&bytes, policy));
                        assert_eq!(loaded.unwrap_err(), Error::StoredKey(want));
                        assert_eq!(calls, Calls::default());
                    }
                }
            }

            #[test]
            fn ephemeral_keys_are_not_stored() {
                let key = provider(prefer()).generate_ephemeral::<$marker>().unwrap();
                assert_eq!(key.to_stored().unwrap_err(), Error::Policy);
                let key = software_key(SoftwareReason::Fallback(Unavailable::EnclaveUnreachable));
                assert_eq!(key.to_stored().unwrap_err(), Error::Policy);
            }

            // ---- from_stored, every cell -------------------------------------------

            #[test]
            fn from_stored_enclave_record() {
                let record = enclave_key().to_stored().unwrap();
                for policy in [prefer(), require()] {
                    let (loaded, calls) =
                        with_fake(Fake::default(), || Key::from_stored(record.as_bytes(), policy));
                    assert_eq!(loaded.unwrap().custody(), Custody::SecureEnclave);
                    assert_eq!(calls.load, 1);
                    assert_eq!(calls.enclave(), 1);
                }
                let (loaded, calls) = with_fake(Fake::default(), || {
                    Key::from_stored(record.as_bytes(), software_only())
                });
                assert_eq!(loaded.unwrap_err(), Error::Policy);
                assert_eq!(calls, Calls::default());
            }

            #[test]
            fn from_stored_enclave_record_unavailable_is_never_software() {
                let record = enclave_key().to_stored().unwrap();
                let cases = [
                    (
                        Fake { load_answer: answer(code::OS_TOO_OLD), ..Fake::default() },
                        Unavailable::OsTooOld,
                    ),
                    (
                        Fake { load_answer: answer(code::NO_ENCLAVE), ..Fake::default() },
                        Unavailable::NoSecureEnclave,
                    ),
                    (
                        Fake {
                            load_answer: answer(code::NO_ENCLAVE),
                            enclave_expected: true,
                            ..Fake::default()
                        },
                        Unavailable::EnclaveUnreachable,
                    ),
                    (Fake { no_shim: true, ..Fake::default() }, Unavailable::UnsupportedTarget),
                ];
                for (fake, want) in cases {
                    for policy in [prefer(), require()] {
                        let fake = Fake {
                            load_answer: fake.load_answer,
                            enclave_expected: fake.enclave_expected,
                            no_shim: fake.no_shim,
                            ..Fake::default()
                        };
                        let (loaded, calls) =
                            with_fake(fake, || Key::from_stored(record.as_bytes(), policy));
                        assert_eq!(loaded.unwrap_err(), unavailable(want));
                        assert_eq!(calls.load, 1);
                        assert_eq!(calls.generate, 0);
                    }
                }
                let fake = Fake {
                    load_answer: answer(code::KEY_REJECTED),
                    ..Fake::default()
                };
                let (loaded, _) = with_fake(fake, || Key::from_stored(record.as_bytes(), prefer()));
                assert!(matches!(
                    loaded.unwrap_err(),
                    Error::Enclave { operation: Operation::Load, failure: EnclaveFailure::KeyRejected, .. }
                ));
            }

            #[test]
            fn from_stored_software_record() {
                let record = software_key(SoftwareReason::Requested).to_stored().unwrap();
                for policy in [prefer(), software_only()] {
                    let (loaded, calls) =
                        with_fake(Fake::default(), || Key::from_stored(record.as_bytes(), policy));
                    assert_eq!(
                        loaded.unwrap().custody(),
                        Custody::Software(SoftwareReason::Requested)
                    );
                    assert_eq!(calls, Calls::default());
                }
                let (loaded, calls) = with_fake(Fake::default(), || {
                    Key::from_stored(record.as_bytes(), require())
                });
                assert_eq!(loaded.unwrap_err(), Error::Policy);
                assert_eq!(calls, Calls::default());
            }

            // ---- public_key / decapsulate / encapsulate, every cell ------------------

            #[test]
            fn use_policy_cells() {
                let enclave = enclave_key();
                let software = software_key(SoftwareReason::Requested);
                let ephemeral = provider(prefer()).generate_ephemeral::<$marker>().unwrap();
                let cells = [
                    (&enclave, prefer(), true),
                    (&enclave, require(), true),
                    (&enclave, software_only(), false),
                    (&software, prefer(), true),
                    (&software, require(), false),
                    (&software, software_only(), true),
                    // Documented: an Ephemeral-reason key passes RequireEnclave.
                    (&ephemeral, prefer(), true),
                    (&ephemeral, require(), true),
                    (&ephemeral, software_only(), true),
                ];
                for (key, policy, ok) in cells {
                    let (result, calls) = with_fake(Fake::default(), || {
                        let mut p = provider(policy);
                        let public = CryptoKeyProvider::<$marker>::public_key(&p, key);
                        let (ct, sent) =
                            KemProvider::<$marker>::encapsulate(&mut p, key.public_key()).unwrap();
                        let got = KemProvider::<$marker>::decapsulate(&p, key, &ct);
                        (public, got.map(|got| got.as_ref() == sent.as_ref()))
                    });
                    let (public, got) = result;
                    if ok {
                        assert_eq!(&public.unwrap(), key.public_key());
                        assert!(got.unwrap());
                    } else {
                        assert_eq!(public.unwrap_err(), Error::Policy);
                        assert_eq!(got.unwrap_err(), Error::Policy);
                        assert_eq!(calls, Calls::default());
                    }
                    // Encapsulation is software; only an enclave decapsulation reaches the enclave.
                    let enclave_use = ok && key.custody() == Custody::SecureEnclave;
                    assert_eq!(calls.enclave(), u32::from(enclave_use));
                    assert_eq!(calls.decapsulate, u32::from(enclave_use));
                }
            }

            #[test]
            fn decapsulation_failure_is_counted() {
                let key = enclave_key();
                let before = enclave_decapsulation_failures();
                let fake = Fake {
                    decap_answer: answer(code::DECAPSULATE_FAILED),
                    ..Fake::default()
                };
                let (got, _) = with_fake(fake, || {
                    let mut p = provider(prefer());
                    let (ct, _) = KemProvider::<$marker>::encapsulate(&mut p, key.public_key()).unwrap();
                    KemProvider::<$marker>::decapsulate(&p, &key, &ct).map(|_| ())
                });
                assert!(matches!(got.unwrap_err(), Error::Enclave { operation: Operation::Decapsulate, .. }));
                assert!(enclave_decapsulation_failures() > before);
            }

            // ---- a failing enclave inside a handshake ----------------------------------

            /// pqIK over this parameter set, driven with the fake backend.
            #[allow(dead_code)]
            mod pq {
                use super::*;
                use hiss::noise::{Blake2b, ChaChaPoly};

                hiss::noise! {
                    pub PqIK as "pqIK"<$marker, ChaChaPoly, Blake2b> {
                        <- s
                        ...
                        -> skem, e, s
                        <- ekem, skem
                    }
                }
            }
            use pq::PqIK;

            const PROLOGUE: &[u8] = b"hiss-apple unit";

            /// Whether `e` is `HandshakeError::Crypto` whose source is this
            /// crate's enclave decapsulation error.
            fn is_enclave_decapsulation_fault(e: &hiss::noise::HandshakeError) -> bool {
                let hiss::noise::HandshakeError::Crypto(source) = e else {
                    return false;
                };
                matches!(
                    source.downcast_ref::<Error>(),
                    Some(Error::Enclave { operation: Operation::Decapsulate, .. })
                )
            }

            /// The pending responder confirms on the initiator's first record.
            fn confirm(
                pending: hiss::noise::PendingTransport<PqIK>,
                mut initiator: hiss::noise::Transport<PqIK>,
            ) {
                let (mut wire, mut out) = ([0u8; 64], [0u8; 64]);
                let n = initiator.send(b"confirm", &mut wire).unwrap();
                let (m, _) = pending.confirm(&wire[..n], &mut out).unwrap();
                assert_eq!(&out[..m], b"confirm");
            }

            /// An enclave fault in the responder's message-1 `skem` is
            /// `HandshakeError::Crypto` carrying this crate's error; a fresh
            /// responder over the same static reads the same bytes and the
            /// handshake completes.
            #[test]
            fn responder_decapsulation_fault_is_crypto_and_retried() {
                let server = enclave_key();
                let client = software_key(SoftwareReason::Requested);
                let ((m1, initiator), _) = with_fake(Fake::default(), || {
                    PqIK::initiator(provider(prefer()), PROLOGUE, server.public_key().clone())
                        .write_message_1(client)
                        .unwrap()
                });

                let before = enclave_decapsulation_failures();
                let fault = Fake {
                    decap_answer: answer(code::DECAPSULATE_FAILED),
                    ..Fake::default()
                };
                let (got, calls) = with_fake(fault, || {
                    PqIK::responder(provider(prefer()), PROLOGUE, server.duplicate())
                        .unwrap()
                        .read_message_1(&m1)
                        .map(|_| ())
                });
                let e = got.unwrap_err();
                assert!(is_enclave_decapsulation_fault(&e), "{e:?}");
                assert_eq!(calls.decapsulate, 1);
                assert!(enclave_decapsulation_failures() > before);

                let ((pending, initiator), calls) = with_fake(Fake::default(), || {
                    let rs = PqIK::responder(provider(prefer()), PROLOGUE, server)
                        .unwrap()
                        .read_message_1(&m1)
                        .unwrap();
                    let (m2, pending) = rs.write_message_2().unwrap();
                    (pending, initiator.read_message_2(&m2).unwrap())
                });
                assert_eq!(calls.decapsulate, 1);
                confirm(pending, initiator);
            }

            /// An enclave fault in the initiator's message-2 `skem` (its
            /// static) is `HandshakeError::Crypto` carrying this crate's
            /// error; the state is spent, and a fresh initiation completes.
            #[test]
            fn initiator_decapsulation_fault_is_crypto_and_restarts() {
                let client = enclave_key();
                let server = software_key(SoftwareReason::Requested);
                let run = |fake: Fake| {
                    let ((m1, initiator), _) = with_fake(Fake::default(), || {
                        PqIK::initiator(provider(prefer()), PROLOGUE, server.public_key().clone())
                            .write_message_1(client.duplicate())
                            .unwrap()
                    });
                    let ((m2, pending), _) = with_fake(Fake::default(), || {
                        PqIK::responder(provider(prefer()), PROLOGUE, server.duplicate())
                            .unwrap()
                            .read_message_1(&m1)
                            .unwrap()
                            .write_message_2()
                            .unwrap()
                    });
                    let (read, calls) = with_fake(fake, || initiator.read_message_2(&m2));
                    assert_eq!(calls.decapsulate, 1, "the static `skem`, in the enclave");
                    (read, pending)
                };

                let (read, _) = run(Fake {
                    decap_answer: answer(code::DECAPSULATE_FAILED),
                    ..Fake::default()
                });
                let e = read.err().unwrap();
                assert!(is_enclave_decapsulation_fault(&e), "{e:?}");

                let (read, pending) = run(Fake::default());
                confirm(pending, read.unwrap());
            }

            // ---- check::<C> ------------------------------------------------------------

            #[test]
            fn check() {
                let enclave = enclave_key();
                let software = software_key(SoftwareReason::Requested);
                let (r, calls) =
                    with_fake(Fake::default(), || provider(prefer()).check::<$marker>(&enclave));
                r.unwrap();
                assert_eq!(calls.decapsulate, 1);
                let (r, calls) =
                    with_fake(Fake::default(), || provider(prefer()).check::<$marker>(&software));
                r.unwrap();
                assert_eq!(calls, Calls::default());
                let fake = Fake {
                    wrong_secret: true,
                    ..Fake::default()
                };
                let (r, _) = with_fake(fake, || provider(prefer()).check::<$marker>(&enclave));
                assert_eq!(r.unwrap_err(), Error::MlKem(MlKemError::PairwiseConsistency));
                let (r, _) =
                    with_fake(Fake::default(), || provider(require()).check::<$marker>(&software));
                assert_eq!(r.unwrap_err(), Error::Policy);
            }

            // ---- keys ------------------------------------------------------------------

            #[test]
            fn duplicate_keeps_custody_and_public_key() {
                for key in [enclave_key(), software_key(SoftwareReason::Imported)] {
                    let dup = key.duplicate();
                    assert_eq!(dup.custody(), key.custody());
                    assert_eq!(dup.public_key(), key.public_key());
                    let (r, _) =
                        with_fake(Fake::default(), || provider(prefer()).check::<$marker>(&dup));
                    r.unwrap();
                }
            }

            #[test]
            fn from_software_is_imported() {
                let inner = CryptoKeyProvider::<$marker>::generate_static_key(
                    &mut EphemeralOnly::new(rand::rng()),
                )
                .unwrap();
                let public = inner.public_key().clone();
                let key = Key::from_software(inner);
                assert_eq!(key.custody(), Custody::Software(SoftwareReason::Imported));
                assert_eq!(key.public_key(), &public);
            }

            #[test]
            fn debug_prints_custody_only() {
                let key = software_key(SoftwareReason::Requested);
                assert_eq!(
                    format!("{key:?}"),
                    concat!(stringify!($key), " { custody: Software(Requested) }")
                );
                let record = key.to_stored().unwrap();
                assert_eq!(format!("{record:?}"), format!("StoredKey({} bytes)", record.as_bytes().len()));
            }
        }
    };
}

per_set!(set768, MlKem768, AppleMlKem768PrivateKey);
per_set!(set1024, MlKem1024, AppleMlKem1024PrivateKey);

#[test]
fn send_and_sync() {
    fn check<T: Send + Sync>() {}
    check::<AppleMlKem768PrivateKey>();
    check::<AppleMlKem1024PrivateKey>();
    check::<StoredKey>();
    check::<Error>();
    check::<SecureEnclaveKem<rand::rngs::StdRng>>();
}

#[test]
fn provider_policy_and_default() {
    assert_eq!(Policy::default(), Policy::PreferEnclave);
    assert_eq!(
        SecureEnclaveKem::new(rand::rng()).policy(),
        Policy::PreferEnclave
    );
    assert_eq!(provider(require()).policy(), Policy::RequireEnclave);
    assert_eq!(
        format!("{:?}", provider(software_only())),
        "SecureEnclaveKem { policy: SoftwareOnly, .. }"
    );
}
