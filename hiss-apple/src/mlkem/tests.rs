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

// ---- characterisation: 0.1.1's records, errors and text, through the public API ----

/// What `from_stored`, `to_stored`, `StoredKey`, `Debug` and `Display` did in
/// 0.1.1, pinned through the public API only (the fake backend stands in for
/// the enclave). The record bytes are frozen: each record's 40-byte header and
/// checksum is a literal, and its payload is fixed, `seed()` or the fake
/// backend's blob over it.
mod characterisation {
    use hiss::curve::mlkem::{MlKem768PrivateKey, MlKem1024PrivateKey};

    use super::*;

    /// The payload of every golden software record: byte i is 37 i + 11.
    fn seed() -> [u8; 64] {
        core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
    }

    /// The fake backend's blob over `seed()` for `set`; the fake reloads it.
    fn fake_blob(set: u16) -> Vec<u8> {
        let mut blob = b"hapq-fake\0".to_vec();
        blob.extend_from_slice(&set.to_le_bytes());
        blob.extend_from_slice(&seed());
        blob
    }

    fn hex(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// A frozen 40-byte header and checksum, then `payload`.
    fn record(prefix: &str, payload: &[u8]) -> Vec<u8> {
        let mut r = hex(prefix);
        assert_eq!(r.len(), 40);
        r.extend_from_slice(payload);
        r
    }

    const REQUESTED: SoftwareReason = SoftwareReason::Requested;
    const OS_TOO_OLD: SoftwareReason = SoftwareReason::Fallback(Unavailable::OsTooOld);
    const NO_SE: SoftwareReason = SoftwareReason::Fallback(Unavailable::NoSecureEnclave);
    const UNSUPPORTED: SoftwareReason = SoftwareReason::Fallback(Unavailable::UnsupportedTarget);
    const IMPORTED: SoftwareReason = SoftwareReason::Imported;

    const SOFTWARE_768: [(SoftwareReason, &str); 5] = [
        (
            REQUESTED,
            "6861707101010201c3b2bb87b3c2a4ce2d270c482f66bc89700eada69f5c61d8c844fc549269df7d",
        ),
        (
            OS_TOO_OLD,
            "6861707101010202f69aaaf2cb3c1f0fc8ed5e53ec7a6158ec291b1aa00a2b24e57f6f2b4d82b2b9",
        ),
        (
            NO_SE,
            "68617071010102035f078a1a30c7c0f46c386870ae4f3c9e427dfc0c40c3fa4f5ab6e787ea5821b3",
        ),
        (
            UNSUPPORTED,
            "68617071010102046682131e7607c8494a2d9d0e8a384976ec6c207d6371246628ad2ca7fb83bb11",
        ),
        (
            IMPORTED,
            "6861707101010205a05d91e078a3eef78806dc1f1b525ab282098b9aa65e0eac929dfce6f7493c0d",
        ),
    ];
    const ENCLAVE_768: &str =
        "686170710101010033e9d3c48a29647ba0bb7fb8211c0b2366971eb4fa85238d9b0b35d9734517b7";

    const SOFTWARE_1024: [(SoftwareReason, &str); 5] = [
        (
            REQUESTED,
            "6861707101020201351af7052646556c41635d88c6e1bf322d59048550cdda1abd95aa712e7866f0",
        ),
        (
            OS_TOO_OLD,
            "6861707101020202a6536a68c2f0e53ad893564f972cfc59deb4918c818c7e6715792902563311e0",
        ),
        (
            NO_SE,
            "686170710102020309d300bd6059e70e3672728427e8dd74932ac7bf95a109dce2fafc5eecabebf7",
        ),
        (
            UNSUPPORTED,
            "6861707101020204533f55406966db0df96db8a0e3781a2952b5bea20ad4ef4d19c657a9894ac28e",
        ),
        (
            IMPORTED,
            "6861707101020205efe1612372eefb74cad22d53d98531cc7d371fcf4110e03f17c3002d4313d308",
        ),
    ];
    const ENCLAVE_1024: &str =
        "686170710102010040da4b9b756bba7831f10cff7b8bc4d2c50fb0863751fd09880347863b42ec6a";

    fn stored(e: StoredKeyError) -> Error {
        Error::StoredKey(e)
    }

    macro_rules! characterise {
        ($m:ident, $key:ident, $private:ident, $marker:ident, $set:literal, $software:ident, $enclave:ident, $other:ident) => {
            mod $m {
                use super::*;

                type Key = $key;

                fn software_golden(reason: SoftwareReason) -> Vec<u8> {
                    let (_, prefix) = $software.iter().find(|(r, _)| *r == reason).unwrap();
                    record(prefix, &seed())
                }

                fn enclave_golden() -> Vec<u8> {
                    record($enclave, &fake_blob($set))
                }

                /// `from_stored` with the fake installed; the calls it made.
                fn load(bytes: &[u8], policy: Policy) -> (Result<Key, Error>, Calls) {
                    with_fake(Fake::default(), || Key::from_stored(bytes, policy))
                }

                /// The error, and that refusing made no backend call.
                fn refused(bytes: &[u8], policy: Policy) -> Error {
                    let (result, calls) = load(bytes, policy);
                    assert_eq!(calls, Calls::default());
                    result.unwrap_err()
                }

                #[test]
                fn golden_software_records() {
                    let public = $private::from_seed(&seed()).unwrap().public_key().clone();
                    for (reason, prefix) in $software {
                        let golden = record(prefix, &seed());
                        for policy in [prefer(), software_only()] {
                            let (key, calls) = load(&golden, policy);
                            let key = key.unwrap();
                            assert_eq!(calls, Calls::default());
                            assert_eq!(key.custody(), Custody::Software(reason));
                            assert_eq!(key.public_key(), &public);
                            let again = key.to_stored().unwrap();
                            assert_eq!(again.as_bytes(), &golden[..]);
                            assert_eq!(
                                again.fingerprint(),
                                StoredKey::from_bytes(golden.clone()).fingerprint()
                            );
                        }
                        assert_eq!(refused(&golden, require()), Error::Policy);
                    }
                    // `from_software` writes the Imported record.
                    let imported = Key::from_software($private::from_seed(&seed()).unwrap());
                    assert_eq!(
                        imported.to_stored().unwrap().as_bytes(),
                        &software_golden(IMPORTED)[..]
                    );
                }

                #[test]
                fn golden_enclave_record() {
                    let public = $private::from_seed(&seed()).unwrap().public_key().clone();
                    let golden = enclave_golden();
                    for policy in [prefer(), require()] {
                        let (key, calls) = load(&golden, policy);
                        let key = key.unwrap();
                        assert_eq!(calls.load, 1);
                        assert_eq!(calls.enclave(), 1);
                        assert_eq!(key.custody(), Custody::SecureEnclave);
                        assert_eq!(key.public_key(), &public);
                        assert_eq!(key.to_stored().unwrap().as_bytes(), &golden[..]);
                    }
                    assert_eq!(refused(&golden, software_only()), Error::Policy);
                }

                #[test]
                fn every_stored_key_error() {
                    let g = software_golden(REQUESTED);
                    let e = enclave_golden();
                    let with = |base: &[u8], at: usize, v: u8| {
                        let mut b = base.to_vec();
                        b[at] = v;
                        b
                    };
                    let p = prefer();
                    assert_eq!(refused(&g[..40], p), stored(StoredKeyError::Truncated));
                    assert_eq!(
                        refused(&g[..g.len() - 1], p),
                        stored(StoredKeyError::Truncated)
                    );
                    assert_eq!(
                        refused(&with(&g, 0, b'x'), p),
                        stored(StoredKeyError::BadMagic)
                    );
                    assert_eq!(
                        refused(&with(&g, 4, 2), p),
                        stored(StoredKeyError::UnknownVersion)
                    );
                    assert_eq!(
                        refused(&with(&g, 4, 0), p),
                        stored(StoredKeyError::UnknownVersion)
                    );
                    assert_eq!(
                        refused(&with(&g, 5, 9), p),
                        stored(StoredKeyError::WrongParameterSet)
                    );
                    assert_eq!(
                        refused(&$other::software(), p),
                        stored(StoredKeyError::WrongParameterSet)
                    );
                    assert_eq!(
                        refused(&$other::enclave(), p),
                        stored(StoredKeyError::WrongParameterSet)
                    );
                    assert_eq!(
                        refused(&with(&g, 6, 0), p),
                        stored(StoredKeyError::UnknownCustody)
                    );
                    assert_eq!(
                        refused(&with(&g, 6, 3), p),
                        stored(StoredKeyError::UnknownCustody)
                    );
                    assert_eq!(
                        refused(&with(&g, 7, 0), p),
                        stored(StoredKeyError::UnknownReason)
                    );
                    assert_eq!(
                        refused(&with(&g, 7, 6), p),
                        stored(StoredKeyError::UnknownReason)
                    );
                    assert_eq!(
                        refused(&with(&e, 7, 1), p),
                        stored(StoredKeyError::UnknownReason)
                    );
                    let mut long = g.clone();
                    long.push(0);
                    assert_eq!(refused(&long, p), stored(StoredKeyError::TooLong));
                    let mut long = e[..40].to_vec();
                    long.resize(40 + 16 * 1024 + 1, 7);
                    assert_eq!(refused(&long, p), stored(StoredKeyError::TooLong));
                    assert_eq!(
                        refused(&with(&g, 40, g[40] ^ 1), p),
                        stored(StoredKeyError::ChecksumMismatch)
                    );
                    assert_eq!(
                        refused(&with(&e, 60, e[60] ^ 1), p),
                        stored(StoredKeyError::ChecksumMismatch)
                    );
                }

                /// Records with two faults each: the first check in the order
                /// length, magic, version, set, custody and reason, payload
                /// length, checksum, policy wins.
                #[test]
                fn error_precedence() {
                    let g = software_golden(REQUESTED);
                    let e = enclave_golden();
                    let set = |base: &[u8], changes: &[(usize, u8)]| {
                        let mut b = base.to_vec();
                        for &(at, v) in changes {
                            b[at] = v;
                        }
                        b
                    };
                    let p = prefer();
                    let mut short = set(&g, &[(0, b'x')]);
                    short.truncate(39);
                    assert_eq!(refused(&short, p), stored(StoredKeyError::Truncated));
                    assert_eq!(
                        refused(&set(&g, &[(0, b'x'), (4, 9)]), p),
                        stored(StoredKeyError::BadMagic)
                    );
                    assert_eq!(
                        refused(&set(&g, &[(0, b'x'), (50, g[50] ^ 1)]), p),
                        stored(StoredKeyError::BadMagic)
                    );
                    assert_eq!(
                        refused(&set(&g, &[(4, 9), (5, 9)]), p),
                        stored(StoredKeyError::UnknownVersion)
                    );
                    assert_eq!(
                        refused(&set(&g, &[(5, 9), (6, 9)]), p),
                        stored(StoredKeyError::WrongParameterSet)
                    );
                    assert_eq!(
                        refused(&set(&g, &[(5, 9), (50, g[50] ^ 1)]), p),
                        stored(StoredKeyError::WrongParameterSet)
                    );
                    assert_eq!(
                        refused(&set(&g, &[(6, 9), (7, 9)]), p),
                        stored(StoredKeyError::UnknownCustody)
                    );
                    let mut b = set(&g, &[(7, 9)]);
                    b.pop();
                    assert_eq!(refused(&b, p), stored(StoredKeyError::UnknownReason));
                    let mut b = set(&e, &[(7, 1)]);
                    b.resize(40 + 16 * 1024 + 1, 7);
                    assert_eq!(refused(&b, p), stored(StoredKeyError::UnknownReason));
                    let mut b = set(&g, &[(8, g[8] ^ 1)]);
                    b.pop();
                    assert_eq!(refused(&b, p), stored(StoredKeyError::Truncated));
                    let mut b = set(&g, &[(8, g[8] ^ 1)]);
                    b.push(0);
                    assert_eq!(refused(&b, p), stored(StoredKeyError::TooLong));
                    let mut b = set(&e, &[(8, e[8] ^ 1)]);
                    b.resize(40 + 16 * 1024 + 1, 7);
                    assert_eq!(refused(&b, p), stored(StoredKeyError::TooLong));
                    // The policy comes after the checksum.
                    let b = set(&g, &[(60, g[60] ^ 1)]);
                    assert_eq!(
                        refused(&b, require()),
                        stored(StoredKeyError::ChecksumMismatch)
                    );
                    let b = set(&e, &[(60, e[60] ^ 1)]);
                    assert_eq!(
                        refused(&b, software_only()),
                        stored(StoredKeyError::ChecksumMismatch)
                    );
                }

                #[test]
                fn every_bit_flip_is_refused() {
                    let mut goldens: Vec<Vec<u8>> = $software
                        .iter()
                        .map(|(_, prefix)| record(prefix, &seed()))
                        .collect();
                    goldens.push(enclave_golden());
                    for golden in goldens {
                        for i in 0..golden.len() {
                            for bit in 0..8 {
                                let mut b = golden.clone();
                                b[i] ^= 1 << bit;
                                let e = refused(&b, prefer());
                                if i >= 8 {
                                    assert_eq!(
                                        e,
                                        stored(StoredKeyError::ChecksumMismatch),
                                        "byte {i}"
                                    );
                                }
                            }
                        }
                    }
                }

                #[test]
                fn debug_text() {
                    for (reason, text) in [
                        (REQUESTED, "Software(Requested)"),
                        (OS_TOO_OLD, "Software(Fallback(OsTooOld))"),
                        (NO_SE, "Software(Fallback(NoSecureEnclave))"),
                        (UNSUPPORTED, "Software(Fallback(UnsupportedTarget))"),
                        (IMPORTED, "Software(Imported)"),
                    ] {
                        let golden = software_golden(reason);
                        let key = load(&golden, prefer()).0.unwrap();
                        assert_eq!(
                            format!("{key:?}"),
                            format!("{} {{ custody: {text} }}", stringify!($key))
                        );
                        assert_eq!(
                            format!("{:?}", key.to_stored().unwrap()),
                            "StoredKey(104 bytes)"
                        );
                    }
                    let key = load(&enclave_golden(), prefer()).0.unwrap();
                    assert_eq!(
                        format!("{key:?}"),
                        concat!(stringify!($key), " { custody: SecureEnclave }")
                    );
                    assert_eq!(
                        format!("{:?}", key.to_stored().unwrap()),
                        "StoredKey(116 bytes)"
                    );
                    let key = provider(prefer()).generate_ephemeral::<$marker>().unwrap();
                    assert_eq!(
                        format!("{key:?}"),
                        concat!(stringify!($key), " { custody: Software(Ephemeral) }")
                    );
                }

                #[test]
                fn fingerprint_is_the_checksum_field() {
                    for golden in [software_golden(REQUESTED), enclave_golden()] {
                        let fingerprint = StoredKey::from_bytes(golden.clone()).fingerprint();
                        assert_eq!(&fingerprint[..], &golden[8..40]);
                    }
                }
            }
        };
    }

    /// Records of the other set, for the wrong-set checks.
    mod other768 {
        use super::*;
        pub(super) fn software() -> Vec<u8> {
            record(SOFTWARE_768[0].1, &seed())
        }
        pub(super) fn enclave() -> Vec<u8> {
            record(ENCLAVE_768, &fake_blob(768))
        }
    }
    mod other1024 {
        use super::*;
        pub(super) fn software() -> Vec<u8> {
            record(SOFTWARE_1024[0].1, &seed())
        }
        pub(super) fn enclave() -> Vec<u8> {
            record(ENCLAVE_1024, &fake_blob(1024))
        }
    }

    characterise!(
        set768,
        AppleMlKem768PrivateKey,
        MlKem768PrivateKey,
        MlKem768,
        768,
        SOFTWARE_768,
        ENCLAVE_768,
        other1024
    );
    characterise!(
        set1024,
        AppleMlKem1024PrivateKey,
        MlKem1024PrivateKey,
        MlKem1024,
        1024,
        SOFTWARE_1024,
        ENCLAVE_1024,
        other768
    );

    #[test]
    fn short_records_have_the_zero_fingerprint() {
        for n in [0, 1, 12, 39] {
            assert_eq!(
                StoredKey::from_bytes(vec![0xAB; n]).fingerprint(),
                [0u8; 32]
            );
        }
        assert_eq!(
            StoredKey::from_bytes(vec![0xAB; 40]).fingerprint(),
            [0xAB; 32]
        );
        assert_eq!(
            format!("{:?}", StoredKey::from_bytes(vec![1; 7])),
            "StoredKey(7 bytes)"
        );
    }

    #[test]
    fn error_display() {
        let cases: Vec<(Error, &str)> = vec![
            (
                unavailable(Unavailable::OsTooOld),
                "Secure Enclave unavailable: OsTooOld",
            ),
            (
                unavailable(Unavailable::NoSecureEnclave),
                "Secure Enclave unavailable: NoSecureEnclave",
            ),
            (
                unavailable(Unavailable::EnclaveUnreachable),
                "Secure Enclave unavailable: EnclaveUnreachable",
            ),
            (
                unavailable(Unavailable::UnsupportedTarget),
                "Secure Enclave unavailable: UnsupportedTarget",
            ),
            (
                Error::Policy,
                "key custody not allowed by the provider's policy",
            ),
            (
                stored(StoredKeyError::Truncated),
                "malformed stored key record: Truncated",
            ),
            (
                stored(StoredKeyError::BadMagic),
                "malformed stored key record: BadMagic",
            ),
            (
                stored(StoredKeyError::UnknownVersion),
                "malformed stored key record: UnknownVersion",
            ),
            (
                stored(StoredKeyError::WrongParameterSet),
                "malformed stored key record: WrongParameterSet",
            ),
            (
                stored(StoredKeyError::UnknownCustody),
                "malformed stored key record: UnknownCustody",
            ),
            (
                stored(StoredKeyError::UnknownReason),
                "malformed stored key record: UnknownReason",
            ),
            (
                stored(StoredKeyError::ChecksumMismatch),
                "malformed stored key record: ChecksumMismatch",
            ),
            (
                stored(StoredKeyError::TooLong),
                "malformed stored key record: TooLong",
            ),
        ];
        for (e, text) in cases {
            assert_eq!(e.to_string(), text);
        }
        let failures = [
            (EnclaveFailure::AccessControl, "AccessControl"),
            (EnclaveFailure::Generate, "Generate"),
            (EnclaveFailure::KeyRejected, "KeyRejected"),
            (EnclaveFailure::Decapsulate, "Decapsulate"),
            (EnclaveFailure::BadSecretLength, "BadSecretLength"),
            (EnclaveFailure::BadPublicKeyLength, "BadPublicKeyLength"),
            (EnclaveFailure::BufferTooSmall, "BufferTooSmall"),
            (EnclaveFailure::BadArgument, "BadArgument"),
            (EnclaveFailure::UnexpectedReply, "UnexpectedReply"),
        ];
        for (operation, op) in [
            (Operation::Generate, "Generate"),
            (Operation::Load, "Load"),
            (Operation::Decapsulate, "Decapsulate"),
        ] {
            for (failure, f) in failures {
                let e = Error::Enclave {
                    operation,
                    failure,
                    detail: -7,
                };
                assert_eq!(
                    e.to_string(),
                    format!("Secure Enclave {op} failed: {f} (-7)")
                );
            }
        }
        for inner in [
            MlKemError::PairwiseConsistency,
            MlKemError::InvalidPublicKeyLength,
        ] {
            assert_eq!(Error::MlKem(inner).to_string(), inner.to_string());
        }
    }

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    #[test]
    fn keychain_text() {
        use crate::mlkem::keychain::{KeychainError, KeychainSlot};
        assert_eq!(
            format!("{:?}", KeychainSlot::new_768("com.example.app")),
            r#"KeychainSlot { service: "com.example.app.mlkem768", set: 1 }"#
        );
        assert_eq!(
            format!("{:?}", KeychainSlot::new_1024("com.example.app")),
            r#"KeychainSlot { service: "com.example.app.mlkem1024", set: 2 }"#
        );
        let cases = [
            (
                KeychainError::MissingEntitlement,
                "missing keychain entitlement",
            ),
            (KeychainError::Locked, "keychain locked"),
            (
                KeychainError::WrongParameterSet,
                "record is for another algorithm or parameter set than the slot's",
            ),
            (
                KeychainError::Other {
                    code: -25299,
                    message: "duplicate".into(),
                },
                "keychain error -25299: duplicate",
            ),
        ];
        for (e, text) in cases {
            assert_eq!(e.to_string(), text);
        }
    }
}
