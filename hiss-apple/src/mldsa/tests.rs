//! Policy, fallback, owner-check, signature, record and reply-validation
//! tests, against the fake backend only.

use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use hiss::curve::mldsa::{
    self, MlDsa65, MlDsa65PrivateKey, MlDsa65Signature, MlDsa87, MlDsa87PrivateKey,
    MlDsa87Signature,
};
use hiss::noise::{Hash, Sha256};
use hiss::provider::{
    CryptoKeyProvider, CryptoKeyProviderAsync, ProviderExt, SigningProvider, SigningProviderAsync,
};

use crate::mldsa::ffi::fake::{self, Calls, Fake, FakeStatus};
use crate::mldsa::ffi::test_domains::{Long, NoContext, Other, Release};
use crate::mldsa::ffi::{self as dsa_ffi, SigSet};
use crate::mldsa::key::Secret;
use crate::mldsa::*;
use crate::mlkem::ffi::code;
use crate::mlkem::ffi::{Set768, Set1024};
use crate::mlkem::record::{Algorithm, write_enclave, write_software};
use crate::mlkem::{AppleMlKem768PrivateKey, AppleMlKem1024PrivateKey};

fn prefer() -> Policy {
    Policy::PreferEnclave
}
fn require() -> Policy {
    Policy::RequireEnclave
}
fn software_only() -> Policy {
    Policy::SoftwareOnly
}

fn signer(policy: Policy) -> SecureEnclaveSigner<rand::rngs::ThreadRng> {
    SecureEnclaveSigner::with_policy(rand::rng(), policy)
}

/// Run `f` with `fake` installed; return its result, the ML-DSA calls it
/// made, and the enclave calls the ML-KEM fake answered meanwhile.
fn with_fake<T>(fake: Fake, f: impl FnOnce() -> T) -> (T, Calls, u32) {
    let guard = fake::install(fake);
    let out = f();
    (out, fake::calls(), guard.kem_enclave_calls())
}

fn unavailable(u: Unavailable) -> Error {
    Error::Unavailable(u)
}

fn enclave(operation: Operation, failure: EnclaveFailure, detail: i64) -> Error {
    Error::Enclave {
        operation,
        failure,
        detail,
    }
}

fn stored(e: StoredKeyError) -> Error {
    Error::StoredKey(e)
}

/// The fallback causes of key generation, as fakes, with the cause and
/// whether `PreferEnclave` falls back on it.
fn fallback_fakes() -> [(Fake, Unavailable, bool); 4] {
    [
        (
            Fake {
                generate_answer: Some(code::OS_TOO_OLD),
                ..Fake::default()
            },
            Unavailable::OsTooOld,
            true,
        ),
        (
            Fake {
                generate_answer: Some(code::NO_ENCLAVE),
                enclave_expected: false,
                ..Fake::default()
            },
            Unavailable::NoSecureEnclave,
            true,
        ),
        (
            Fake {
                no_shim: true,
                ..Fake::default()
            },
            Unavailable::UnsupportedTarget,
            true,
        ),
        (
            Fake {
                generate_answer: Some(code::NO_ENCLAVE),
                enclave_expected: true,
                ..Fake::default()
            },
            Unavailable::EnclaveUnreachable,
            false,
        ),
    ]
}

/// The error a shim status code maps to, for `operation`, with the fake's
/// `detail` of 0.
fn mapped(operation: Operation, rc: i32) -> Error {
    let failure = match rc {
        code::BAD_ARGUMENT => EnclaveFailure::BadArgument,
        code::BUFFER_TOO_SMALL => EnclaveFailure::BufferTooSmall,
        code::ACCESS_CONTROL => EnclaveFailure::AccessControl,
        code::GENERATE_FAILED => EnclaveFailure::Generate,
        code::KEY_REJECTED => EnclaveFailure::KeyRejected,
        code::DECAPSULATE_FAILED => EnclaveFailure::Decapsulate,
        code::BAD_SECRET_LENGTH => EnclaveFailure::BadSecretLength,
        code::BAD_PUBLIC_KEY_LENGTH => EnclaveFailure::BadPublicKeyLength,
        code::SIGN_FAILED => EnclaveFailure::Sign,
        code::BAD_SIGNATURE_LENGTH => EnclaveFailure::BadSignatureLength,
        code::BAD_CONTEXT_LENGTH | code::BAD_ACCESS_FLAGS => {
            return enclave(operation, EnclaveFailure::BadArgument, i64::from(rc));
        }
        code::OWNER_CHECK_CANCELED => EnclaveFailure::OwnerCheckCanceled,
        code::OWNER_CHECK_FAILED => EnclaveFailure::OwnerCheckFailed,
        code::OWNER_CHECK_UNAVAILABLE => EnclaveFailure::OwnerCheckUnavailable,
        other => return enclave(operation, EnclaveFailure::UnexpectedReply, i64::from(other)),
    };
    enclave(operation, failure, 0)
}

/// Every status code past `NO_ENCLAVE` the shim declares, then one it does not.
const FAILURE_CODES: [i32; 16] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 99];

/// The payload of every golden software record: byte i is 37 i + 11.
fn seed32() -> [u8; 32] {
    core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
}

/// The fake backend's blob over `seed32()` for `set`.
fn fake_blob(set: i32) -> Vec<u8> {
    fake::blob_of(set, &seed32())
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

/// `header`, a checksum computed over it and `payload`, then `payload`.
fn sealed(header: [u8; 8], payload: &[u8]) -> Vec<u8> {
    let mut r = header.to_vec();
    r.extend_from_slice(&<Sha256 as Hash>::hash_two(&header, payload));
    r.extend_from_slice(payload);
    r
}

const REQUESTED: SoftwareReason = SoftwareReason::Requested;
const OS_TOO_OLD: SoftwareReason = SoftwareReason::Fallback(Unavailable::OsTooOld);
const NO_SE: SoftwareReason = SoftwareReason::Fallback(Unavailable::NoSecureEnclave);
const UNSUPPORTED: SoftwareReason = SoftwareReason::Fallback(Unavailable::UnsupportedTarget);
const IMPORTED: SoftwareReason = SoftwareReason::Imported;

// Frozen: a record of code 4 (ML-DSA-87) or 3 (ML-DSA-65) is these bytes for
// as long as any released crate reads them.
const SOFTWARE_87: [(SoftwareReason, &str); 5] = [
    (
        REQUESTED,
        "686170710104020119b5c8db3f81a2640d6b15616cc78940dd0d8784fd887e7dc3a11cb3d26a0fe5",
    ),
    (
        OS_TOO_OLD,
        "686170710104020287e1fd11d81b5ef3135e1bbb50ebf177188faaf22a5a862f8023f937b53ca48a",
    ),
    (
        NO_SE,
        "6861707101040203ca0612b68187dc463dd5eed0e9e8779bbf673dd374372a2dd65058fc69d72052",
    ),
    (
        UNSUPPORTED,
        "6861707101040204d17a98c7f22a68b127e67bfe4453054fca8b82b73f86e2df4f9e425f96b9fc87",
    ),
    (
        IMPORTED,
        "6861707101040205403864ea325fabc8f4f84acd244fb30336f4842989ab893b367fcb21233cf0d5",
    ),
];
const ENCLAVE_87: &str =
    "68617071010401008f155e63523db6143aa169a539f5f2646c6c2ac203e7dd1ca6552e8784f2897c";

const SOFTWARE_65: [(SoftwareReason, &str); 5] = [
    (
        REQUESTED,
        "6861707101030201a7ffc4d82bbaf73d1b27b45afb7fd583a6c5ff569e38d91b4adfad205f93ca6a",
    ),
    (
        OS_TOO_OLD,
        "68617071010302026a28b52d9d7cf40e5161ddc3507145efe27f1493ab19c67082627922f8df4e0f",
    ),
    (
        NO_SE,
        "6861707101030203145320308cfd989c84a5dd7e453ed995b768dd2b42a49aae5aeaf19aad16105e",
    ),
    (
        UNSUPPORTED,
        "686170710103020464a7cbb24cd6bbe0ddcbcfd7247b8f0ab4d0003cb6a713610ece15025fc8d859",
    ),
    (
        IMPORTED,
        "6861707101030205057892e5f7e1cd97e2eaeec9b7b30f18dd3903d5434bc69b2457ebd0742123b8",
    ),
];
const ENCLAVE_65: &str =
    "686170710103010075c3786932f1a025f1ea469562b54f53ce904d8a38728d86b65074d12f79ace3";

/// ML-KEM records of both sets and both custodies.
fn mlkem_records() -> Vec<StoredKey> {
    let seed = [5u8; 64];
    vec![
        write_software::<Set768>(&seed, REQUESTED).unwrap(),
        write_software::<Set1024>(&seed, REQUESTED).unwrap(),
        write_enclave::<Set768>(&[1u8; 100]),
        write_enclave::<Set1024>(&[1u8; 100]),
    ]
}

#[test]
fn status_mapping() {
    let cases = [
        (FakeStatus::Ok, false, EnclaveStatus::Available),
        (FakeStatus::Ok, true, EnclaveStatus::Available),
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
        let (got, calls, kem) = with_fake(fake, enclave_status);
        assert_eq!(got, want, "{status:?} {expected}");
        assert_eq!((calls.status, calls.enclave(), kem), (1, 1, 0));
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

#[test]
#[should_panic(expected = "unit tests must install mldsa::ffi::fake")]
fn uninstalled_fake_panics() {
    let _ = enclave_status();
}

#[test]
fn send_and_sync() {
    fn check<T: Send + Sync>() {}
    check::<SecureEnclaveSigner<rand::rngs::StdRng>>();
    check::<AppleMlDsa87PrivateKey>();
    check::<AppleMlDsa65PrivateKey>();
    check::<Error>();
    check::<OwnerCheck>();
}

#[test]
fn signer_debug_prints_policy_and_owner_check_only() {
    assert_eq!(
        format!("{:?}", signer(require())),
        "SecureEnclaveSigner { policy: RequireEnclave, owner_check: None, .. }"
    );
    let s = SecureEnclaveSigner::with_owner_check(rand::rng(), OwnerCheck::BiometryCurrentSet);
    assert_eq!(
        format!("{s:?}"),
        "SecureEnclaveSigner { policy: RequireEnclave, owner_check: Some(BiometryCurrentSet), .. }"
    );
}

#[test]
fn error_display() {
    assert_eq!(
        Error::Policy.to_string(),
        "key custody not allowed by the signer's policy"
    );
    assert_eq!(
        stored(StoredKeyError::WrongParameterSet).to_string(),
        "malformed stored key record: WrongParameterSet"
    );
    assert_eq!(
        Error::from(hiss::curve::mldsa::Error::PairwiseConsistency).to_string(),
        hiss::curve::mldsa::Error::PairwiseConsistency.to_string()
    );
}

#[test]
fn with_policy_asks_for_usage_only_access_control() {
    for policy in [prefer(), require()] {
        let s = signer(policy);
        assert_eq!((s.policy(), s.owner_check()), (policy, None));
        let (_, calls, _) = with_fake(Fake::default(), || {
            signer(policy).generate::<MlDsa87<Release>>().unwrap()
        });
        assert_eq!(calls.last_flags, Some(0x4000_0000));
    }
}

macro_rules! per_set {
    (
        $m:ident, $set:ident, $key:ident, $marker:ident, $sig:ident, $private:ident,
        $setnum:literal, $code:literal, $pk:literal, $siglen:literal, $check:ident,
        $other_key:ident, $software:ident, $enclave:ident
    ) => {
        mod $m {
            use super::*;

            type Key = $key;

            fn generate(policy: Policy, fake: Fake) -> (Result<Key, Error>, Calls, u32) {
                with_fake(fake, || signer(policy).generate::<$marker<Release>>())
            }

            /// An enclave key, made under a fake of its own.
            fn enclave_key() -> Key {
                let (key, _, _) = generate(require(), Fake::default());
                key.unwrap()
            }

            fn software_key() -> Key {
                Key::from_software($private::generate(rand::rng()).unwrap())
            }

            fn sign<D: mldsa::MlDsaContext>(
                s: &SecureEnclaveSigner<rand::rngs::ThreadRng>,
                key: &Key,
                msg: &[u8],
            ) -> Result<$sig<D>, Error> {
                SigningProvider::<$marker<D>>::sign(s, key, msg)
            }

            fn software_golden(reason: SoftwareReason) -> Vec<u8> {
                let (_, prefix) = $software.iter().find(|(r, _)| *r == reason).unwrap();
                record(prefix, &seed32())
            }

            fn enclave_golden() -> Vec<u8> {
                record($enclave, &fake_blob($setnum))
            }

            fn header(custody: u8, reason: u8) -> [u8; 8] {
                [b'h', b'a', b'p', b'q', 1, $code, custody, reason]
            }

            // ---- the parameter set ------------------------------------------

            #[test]
            fn set_constants() {
                assert_eq!(<dsa_ffi::$set as SigSet>::SET, $setnum);
                assert_eq!(<dsa_ffi::$set as SigSet>::PK, $pk);
                assert_eq!(<dsa_ffi::$set as SigSet>::SIG, $siglen);
                assert_eq!(<dsa_ffi::$set as Algorithm>::CODE, $code);
                assert_eq!(<dsa_ffi::$set as Algorithm>::SEED, 32);
            }

            // ---- generation and fallback -------------------------------------

            #[test]
            fn generation_by_policy() {
                let (key, calls, kem) = generate(prefer(), Fake::default());
                assert_eq!(key.unwrap().custody(), Custody::SecureEnclave);
                assert_eq!(
                    (calls.status, calls.generate, calls.load, calls.sign),
                    (0, 1, 0, 1)
                );
                assert_eq!(calls.last_set, Some($setnum));
                assert_eq!(kem, 0);

                let (key, calls, kem) = generate(software_only(), Fake::default());
                assert_eq!(key.unwrap().custody(), Custody::Software(REQUESTED));
                assert_eq!(calls, Calls::default());
                assert_eq!(kem, 0);

                let (key, calls, kem) = generate(require(), Fake::default());
                assert_eq!(key.unwrap().custody(), Custody::SecureEnclave);
                assert_eq!((calls.generate, calls.sign, kem), (1, 1, 0));
            }

            #[test]
            fn fallback_on_generations_answer_only() {
                for (fake, u, falls_back) in fallback_fakes() {
                    let (key, calls, _) = generate(prefer(), fake);
                    if falls_back {
                        assert_eq!(
                            key.unwrap().custody(),
                            Custody::Software(SoftwareReason::Fallback(u))
                        );
                    } else {
                        assert_eq!(key.unwrap_err(), unavailable(u));
                    }
                    assert_eq!((calls.generate, calls.sign), (1, 0), "{u:?}");
                }
                for (fake, u, _) in fallback_fakes() {
                    let (key, _, _) = generate(require(), fake);
                    assert_eq!(key.unwrap_err(), unavailable(u));
                }
            }

            #[test]
            fn check_signature_never_falls_back() {
                for (answer, expected, u) in [
                    (code::NO_ENCLAVE, false, Unavailable::NoSecureEnclave),
                    (code::OS_TOO_OLD, false, Unavailable::OsTooOld),
                    (code::NO_ENCLAVE, true, Unavailable::EnclaveUnreachable),
                ] {
                    let fake = Fake {
                        sign_answer: Some(answer),
                        enclave_expected: expected,
                        ..Fake::default()
                    };
                    let (key, calls, _) = generate(prefer(), fake);
                    assert_eq!(key.unwrap_err(), unavailable(u));
                    assert_eq!((calls.generate, calls.sign), (1, 1));
                }
            }

            #[test]
            fn enclave_failures_never_fall_back() {
                for rc in FAILURE_CODES {
                    let fake = Fake {
                        generate_answer: Some(rc),
                        ..Fake::default()
                    };
                    let (key, calls, _) = generate(prefer(), fake);
                    assert_eq!(key.unwrap_err(), mapped(Operation::Generate, rc), "{rc}");
                    assert_eq!(calls.sign, 0);
                }
            }

            #[test]
            fn ephemeral_role_is_the_static_one() {
                let (key, _, _) = with_fake(Fake::default(), || {
                    signer(require()).generate_ephemeral::<$marker<Release>>()
                });
                assert_eq!(key.unwrap().custody(), Custody::SecureEnclave);
                let fake = Fake {
                    no_shim: true,
                    ..Fake::default()
                };
                let (key, _, _) = with_fake(fake, || {
                    signer(prefer()).generate_ephemeral::<$marker<Release>>()
                });
                assert_eq!(
                    key.unwrap().custody(),
                    Custody::Software(SoftwareReason::Fallback(Unavailable::UnsupportedTarget))
                );
            }

            // ---- policy at use and owner check --------------------------------

            /// `public_key`, `sign` and the check of `key` under `s`.
            fn uses(
                s: &SecureEnclaveSigner<rand::rngs::ThreadRng>,
                key: &Key,
            ) -> [Option<Error>; 3] {
                [
                    CryptoKeyProvider::<$marker<Release>>::public_key(s, key).err(),
                    sign::<Release>(s, key, b"m").err(),
                    s.$check(key).err(),
                ]
            }

            const REFUSED: [Option<Error>; 3] = [Some(Error::Policy); 3];

            #[test]
            fn policy_at_use() {
                let key = software_key();
                let (out, calls, kem) =
                    with_fake(Fake::default(), || uses(&signer(require()), &key));
                assert_eq!(out, REFUSED);
                assert_eq!((calls, kem), (Calls::default(), 0));

                // A software record loaded under PreferEnclave.
                let record = key.to_stored().unwrap();
                let loaded = Key::from_stored(record.as_bytes(), prefer()).unwrap();
                let (out, calls, _) =
                    with_fake(Fake::default(), || uses(&signer(require()), &loaded));
                assert_eq!(out, REFUSED);
                assert_eq!(calls, Calls::default());
                assert_eq!(
                    Key::from_stored(record.as_bytes(), require()).unwrap_err(),
                    Error::Policy
                );

                // Every software reason, under RequireEnclave.
                for reason in [REQUESTED, OS_TOO_OLD, NO_SE, UNSUPPORTED, IMPORTED] {
                    let key = Key::from_stored(&software_golden(reason), prefer()).unwrap();
                    let (out, _, _) = with_fake(Fake::default(), || uses(&signer(require()), &key));
                    assert_eq!(out, REFUSED, "{reason:?}");
                }

                let key = enclave_key();
                let (out, calls, _) =
                    with_fake(Fake::default(), || uses(&signer(software_only()), &key));
                assert_eq!(out, REFUSED);
                assert_eq!(calls, Calls::default());

                for policy in [prefer(), require()] {
                    let (out, _, _) = with_fake(Fake::default(), || uses(&signer(policy), &key));
                    assert_eq!(out, [None; 3]);
                }
                let key = software_key();
                for policy in [prefer(), software_only()] {
                    let (out, calls, _) =
                        with_fake(Fake::default(), || uses(&signer(policy), &key));
                    assert_eq!(out, [None; 3]);
                    assert_eq!(calls, Calls::default());
                }
            }

            #[test]
            fn owner_check() {
                let checks = [
                    (OwnerCheck::UserPresence, 0x4000_0001),
                    (OwnerCheck::BiometryAny, 0x4000_0002),
                    (OwnerCheck::BiometryCurrentSet, 0x4000_0008),
                    (OwnerCheck::DevicePasscode, 0x4000_0010),
                ];
                let without_check = enclave_key();
                for (check, flags) in checks {
                    let s = || SecureEnclaveSigner::with_owner_check(rand::rng(), check);
                    assert_eq!((s().policy(), s().owner_check()), (require(), Some(check)));

                    let (key, calls, _) =
                        with_fake(Fake::default(), || s().generate::<$marker<Release>>());
                    assert_eq!(key.unwrap().custody(), Custody::SecureEnclave);
                    assert_eq!(calls.last_flags, Some(flags));
                    assert_eq!((calls.generate, calls.sign), (1, 1));

                    for (fake, u, _) in fallback_fakes() {
                        let (key, _, _) = with_fake(fake, || s().generate::<$marker<Release>>());
                        assert_eq!(key.unwrap_err(), unavailable(u), "{check:?}");
                    }

                    let software = software_key();
                    let (out, calls, _) = with_fake(Fake::default(), || uses(&s(), &software));
                    assert_eq!(out, REFUSED);
                    assert_eq!(calls, Calls::default());

                    // Documented: a key created without an owner check is
                    // accepted.
                    let (out, _, _) = with_fake(Fake::default(), || uses(&s(), &without_check));
                    assert_eq!(out, [None; 3]);
                }
            }

            // ---- status mapping and the generation check ------------------------

            #[test]
            fn status_mapping_for_every_operation() {
                let enclave_record = enclave_key().to_stored().unwrap();
                for rc in FAILURE_CODES {
                    let fake = Fake {
                        generate_answer: Some(rc),
                        ..Fake::default()
                    };
                    let (key, _, _) = generate(require(), fake);
                    assert_eq!(key.unwrap_err(), mapped(Operation::Generate, rc), "{rc}");

                    let fake = Fake {
                        load_answer: Some(rc),
                        ..Fake::default()
                    };
                    let (key, calls, _) = with_fake(fake, || {
                        Key::from_stored(enclave_record.as_bytes(), require())
                    });
                    assert_eq!(key.unwrap_err(), mapped(Operation::Load, rc), "{rc}");
                    assert_eq!(calls.load, 1);

                    let key = enclave_key();
                    let fake = Fake {
                        sign_answer: Some(rc),
                        ..Fake::default()
                    };
                    let (out, _, _) = with_fake(fake, || {
                        sign::<Release>(&signer(require()), &key, b"m").err()
                    });
                    assert_eq!(out, Some(mapped(Operation::Sign, rc)), "{rc}");
                }
            }

            #[test]
            fn generate_blob_length_out_of_range() {
                for len in [0isize, 16385, -1] {
                    let fake = Fake {
                        generate_blob_len: Some(len),
                        ..Fake::default()
                    };
                    let (key, calls, _) = generate(prefer(), fake);
                    assert_eq!(
                        key.unwrap_err(),
                        enclave(
                            Operation::Generate,
                            EnclaveFailure::UnexpectedReply,
                            len as i64
                        )
                    );
                    assert_eq!(calls.sign, 0);
                }
            }

            #[test]
            fn generation_check() {
                let fake = Fake {
                    sign_answer: Some(code::OWNER_CHECK_CANCELED),
                    ..Fake::default()
                };
                let (key, calls, _) = generate(require(), fake);
                assert_eq!(
                    key.unwrap_err(),
                    enclave(Operation::Sign, EnclaveFailure::OwnerCheckCanceled, 0)
                );
                assert_eq!((calls.generate, calls.sign), (1, 1));

                let fake = Fake {
                    sign_flip: true,
                    ..Fake::default()
                };
                let (key, _, _) = generate(prefer(), fake);
                assert_eq!(
                    key.unwrap_err(),
                    Error::MlDsa(mldsa::Error::PairwiseConsistency)
                );

                let key = enclave_key();
                let fake = Fake {
                    sign_flip: true,
                    ..Fake::default()
                };
                let (out, _, _) = with_fake(fake, || signer(require()).$check(&key));
                assert_eq!(out, Err(Error::MlDsa(mldsa::Error::PairwiseConsistency)));
                let (out, calls, _) = with_fake(Fake::default(), || signer(require()).$check(&key));
                assert_eq!(out, Ok(()));
                assert_eq!((calls.load, calls.sign), (0, 1));
            }

            // ---- signatures ------------------------------------------------------

            #[test]
            fn context_crosses_the_boundary() {
                let key = enclave_key();
                let s = signer(require());
                let ctx = |f: &dyn Fn()| with_fake(Fake::default(), f).1.last_ctx;

                let got = ctx(&|| {
                    let _ = sign::<Release>(&s, &key, b"m").unwrap();
                });
                assert_eq!(got.as_deref(), Some(&b"example.org/rel/18"[..]));
                assert_eq!(got.as_deref(), Some(mldsa::context::<Release>()));
                let got = ctx(&|| {
                    let _ = sign::<NoContext>(&s, &key, b"m").unwrap();
                });
                assert_eq!(got.as_deref(), Some(&b""[..]));
                let got = ctx(&|| {
                    let _ = sign::<Long>(&s, &key, b"m").unwrap();
                });
                assert_eq!(got.as_deref(), Some(&[b'L'; 255][..]));
                let got = ctx(&|| s.$check(&key).unwrap());
                assert_eq!(got.as_deref(), Some(&b"hiss-apple/mldsa/check/v1"[..]));
            }

            #[test]
            fn signatures_verify_under_their_domain_only() {
                for key in [enclave_key(), software_key()] {
                    let (sig, _, _) = with_fake(Fake::default(), || {
                        sign::<Release>(&signer(prefer()), &key, b"message").unwrap()
                    });
                    let public = key.public_key();
                    assert!(public.verify(&sig, b"message"));
                    assert!(!public.verify(&sig, b"messagf"));
                    let relabelled = $sig::<Other>::from_bytes(&sig.as_bytes()[..]).unwrap();
                    assert!(!public.verify(&relabelled, b"message"));
                }
            }

            #[test]
            fn empty_and_long_messages() {
                let key = enclave_key();
                let s = signer(require());
                let (sig, calls, _) =
                    with_fake(Fake::default(), || sign::<Release>(&s, &key, b"").unwrap());
                assert!(key.public_key().verify(&sig, b""));
                assert_eq!(calls.last_msg_len, Some(0));
                let long = vec![0xa5u8; 1 << 20];
                let (sig, calls, _) = with_fake(Fake::default(), || {
                    sign::<Release>(&s, &key, &long).unwrap()
                });
                assert!(key.public_key().verify(&sig, &long));
                assert_eq!(calls.last_msg_len, Some(1 << 20));
            }

            // ---- records -----------------------------------------------------------

            #[test]
            fn round_trips() {
                let key = enclave_key();
                let record = key.to_stored().unwrap();
                let (loaded, calls, kem) = with_fake(Fake::default(), || {
                    Key::from_stored(record.as_bytes(), require()).unwrap()
                });
                assert_eq!(loaded.custody(), Custody::SecureEnclave);
                assert_eq!(loaded.public_key(), key.public_key());
                assert_eq!(loaded.to_stored().unwrap().as_bytes(), record.as_bytes());
                assert_eq!((calls.load, calls.enclave(), kem), (1, 1, 0));

                let key = software_key();
                let record = key.to_stored().unwrap();
                assert_eq!(record.as_bytes().len(), 40 + 32);
                for policy in [prefer(), software_only()] {
                    let (loaded, calls, _) = with_fake(Fake::default(), || {
                        Key::from_stored(record.as_bytes(), policy).unwrap()
                    });
                    assert_eq!(loaded.custody(), Custody::Software(IMPORTED));
                    assert_eq!(loaded.public_key(), key.public_key());
                    assert_eq!(loaded.to_stored().unwrap().as_bytes(), record.as_bytes());
                    assert_eq!(calls, Calls::default());
                }
            }

            #[test]
            fn every_stored_key_error() {
                let software = software_golden(REQUESTED);
                let edit = |i: usize, v: u8| {
                    let mut r = software.clone();
                    r[i] = v;
                    r
                };
                let mut corrupt = software.clone();
                *corrupt.last_mut().unwrap() ^= 1;
                let cases = [
                    (software[..40].to_vec(), StoredKeyError::Truncated),
                    (edit(0, b'x'), StoredKeyError::BadMagic),
                    (edit(4, 2), StoredKeyError::UnknownVersion),
                    (edit(5, 9), StoredKeyError::WrongParameterSet),
                    (edit(6, 3), StoredKeyError::UnknownCustody),
                    (edit(7, 6), StoredKeyError::UnknownReason),
                    (corrupt, StoredKeyError::ChecksumMismatch),
                    (sealed(header(2, 1), &[0u8; 33]), StoredKeyError::TooLong),
                    (sealed(header(1, 0), &[0u8; 16385]), StoredKeyError::TooLong),
                ];
                for (bytes, e) in cases {
                    let (out, calls, kem) =
                        with_fake(Fake::default(), || Key::from_stored(&bytes, prefer()));
                    assert_eq!(out.unwrap_err(), stored(e));
                    assert_eq!((calls, kem), (Calls::default(), 0));
                }
            }

            #[test]
            fn seed_is_32_bytes() {
                for (n, e) in [
                    (31, StoredKeyError::Truncated),
                    (33, StoredKeyError::TooLong),
                    (64, StoredKeyError::TooLong),
                ] {
                    let bytes = sealed(header(2, 1), &vec![7u8; n]);
                    assert_eq!(Key::from_stored(&bytes, prefer()).unwrap_err(), stored(e));
                }
                let bytes = sealed(header(2, 1), &[7u8; 32]);
                assert!(Key::from_stored(&bytes, prefer()).is_ok());
            }

            #[test]
            fn every_bit_flip_is_refused() {
                for golden in [software_golden(REQUESTED), enclave_golden()] {
                    let (_, calls, kem) = with_fake(Fake::default(), || {
                        for i in 0..golden.len() * 8 {
                            let mut r = golden.clone();
                            r[i / 8] ^= 1 << (i % 8);
                            assert!(Key::from_stored(&r, prefer()).is_err(), "bit {i}");
                        }
                    });
                    assert_eq!((calls, kem), (Calls::default(), 0));
                }
            }

            #[test]
            fn policy_comes_after_the_checksum() {
                let mut enclave = enclave_golden();
                *enclave.last_mut().unwrap() ^= 1;
                let mut software = software_golden(REQUESTED);
                *software.last_mut().unwrap() ^= 1;
                let check = stored(StoredKeyError::ChecksumMismatch);
                assert_eq!(
                    Key::from_stored(&enclave, software_only()).unwrap_err(),
                    check
                );
                assert_eq!(Key::from_stored(&software, require()).unwrap_err(), check);
                assert_eq!(
                    Key::from_stored(&enclave_golden(), software_only()).unwrap_err(),
                    Error::Policy
                );
                assert_eq!(
                    Key::from_stored(&software_golden(REQUESTED), require()).unwrap_err(),
                    Error::Policy
                );
            }

            #[test]
            fn byte_7() {
                let blob = fake_blob($setnum);
                let (_, calls, kem) = with_fake(Fake::default(), || {
                    for v in 1..=255u8 {
                        let mut kept = enclave_golden();
                        kept[7] = v;
                        let resealed = sealed(header(1, v), &blob);
                        for r in [kept, resealed] {
                            assert_eq!(
                                Key::from_stored(&r, prefer()).unwrap_err(),
                                stored(StoredKeyError::UnknownReason),
                                "enclave, byte 7 = {v}"
                            );
                        }
                    }
                    for v in (0..=255u8).filter(|v| !(1..=5).contains(v)) {
                        let r = sealed(header(2, v), &seed32());
                        assert_eq!(
                            Key::from_stored(&r, prefer()).unwrap_err(),
                            stored(StoredKeyError::UnknownReason),
                            "software, byte 7 = {v}"
                        );
                    }
                });
                assert_eq!((calls, kem), (Calls::default(), 0));
            }

            #[test]
            fn golden_records() {
                let public = $private::from_seed(&seed32()).unwrap().public_key().clone();
                for (reason, _) in $software {
                    let golden = software_golden(reason);
                    let key = Key::from_stored(&golden, prefer()).unwrap();
                    assert_eq!(key.custody(), Custody::Software(reason));
                    assert_eq!(key.public_key(), &public);
                    assert_eq!(key.to_stored().unwrap().as_bytes(), &golden[..]);
                    assert_eq!(key.to_stored().unwrap().fingerprint()[..], golden[8..40]);
                }
                let imported = Key::from_software($private::from_seed(&seed32()).unwrap());
                assert_eq!(
                    imported.to_stored().unwrap().as_bytes(),
                    &software_golden(IMPORTED)[..]
                );

                let golden = enclave_golden();
                let (key, calls, _) = with_fake(Fake::default(), || {
                    Key::from_stored(&golden, require()).unwrap()
                });
                assert_eq!(key.custody(), Custody::SecureEnclave);
                assert_eq!(key.public_key(), &public);
                assert_eq!(key.to_stored().unwrap().as_bytes(), &golden[..]);
                assert_eq!(calls.load, 1);
            }

            #[test]
            fn other_algorithms_records_are_refused_before_any_load() {
                let other =
                    $other_key::from_software(<$other_key as OtherSoftware>::generate_software());
                let other_enclave = with_fake(Fake::default(), || {
                    <$other_key as OtherSoftware>::generate_enclave()
                })
                .0;
                let mut records = mlkem_records();
                records.push(other.to_stored().unwrap());
                records.push(other_enclave.to_stored().unwrap());
                for r in &records {
                    let (out, calls, kem) =
                        with_fake(Fake::default(), || Key::from_stored(r.as_bytes(), prefer()));
                    assert_eq!(out.unwrap_err(), stored(StoredKeyError::WrongParameterSet));
                    assert_eq!((calls, kem), (Calls::default(), 0));
                }

                // The reverse: this set's records, to the ML-KEM loaders.
                let ours = [software_golden(REQUESTED), enclave_golden()];
                let wrong = crate::mlkem::Error::StoredKey(StoredKeyError::WrongParameterSet);
                for r in &ours {
                    let (out, calls, kem) = with_fake(Fake::default(), || {
                        (
                            AppleMlKem768PrivateKey::from_stored(r, prefer()).err(),
                            AppleMlKem1024PrivateKey::from_stored(r, prefer()).err(),
                        )
                    });
                    assert_eq!(out, (Some(wrong), Some(wrong)));
                    assert_eq!((calls, kem), (Calls::default(), 0));
                }
            }

            // ---- types and async -----------------------------------------------------

            #[test]
            fn duplicate_shares_the_handle() {
                let key = enclave_key();
                let (copy, calls, kem) = with_fake(Fake::default(), || key.duplicate());
                assert_eq!((calls, kem), (Calls::default(), 0));
                match (key.secret(), copy.secret()) {
                    (Secret::Enclave(a), Secret::Enclave(b)) => assert!(Arc::ptr_eq(a, b)),
                    _ => panic!("enclave custody expected"),
                }
                assert_eq!(copy.public_key(), key.public_key());

                let key = software_key();
                let copy = key.duplicate();
                assert_eq!(copy.custody(), key.custody());
                assert_eq!(
                    copy.to_stored().unwrap().as_bytes(),
                    key.to_stored().unwrap().as_bytes()
                );
            }

            #[test]
            fn debug_prints_custody_only() {
                assert_eq!(
                    format!("{:?}", enclave_key()),
                    concat!(stringify!($key), " { custody: SecureEnclave }")
                );
                assert_eq!(
                    format!("{:?}", software_key()),
                    concat!(stringify!($key), " { custody: Software(Imported) }")
                );
            }

            #[test]
            fn async_resolves_on_the_first_poll() {
                fn send<T: Send>(_: &T) {}
                let key = enclave_key();
                // `R: Send`, as the async impls require.
                let mut s = SecureEnclaveSigner::with_policy(
                    rand::make_rng::<rand::rngs::StdRng>(),
                    require(),
                );
                let cx = &mut Context::from_waker(Waker::noop());
                let (ready, calls, _) = with_fake(Fake::default(), || {
                    let fut = SigningProviderAsync::<$marker<Release>>::sign_async(&s, &key, b"m");
                    send(&fut);
                    matches!(std::pin::pin!(fut).poll(cx), Poll::Ready(Ok(_)))
                });
                assert!(ready);
                assert_eq!(calls.sign, 1);
                let (ready, calls, _) = with_fake(Fake::default(), || {
                    let fut = CryptoKeyProviderAsync::<$marker<Release>>::generate_static_key_async(
                        &mut s,
                    );
                    send(&fut);
                    matches!(std::pin::pin!(fut).poll(cx), Poll::Ready(Ok(_)))
                });
                assert!(ready);
                assert_eq!((calls.generate, calls.sign), (1, 1));
            }
        }
    };
}

/// The other ML-DSA set's keys, for the cross-set tests.
trait OtherSoftware: Sized {
    type Private;
    fn generate_software() -> Self::Private;
    fn generate_enclave() -> Self;
}

impl OtherSoftware for AppleMlDsa87PrivateKey {
    type Private = MlDsa87PrivateKey;
    fn generate_software() -> MlDsa87PrivateKey {
        MlDsa87PrivateKey::generate(rand::rng()).unwrap()
    }
    fn generate_enclave() -> Self {
        signer(require()).generate::<MlDsa87<Release>>().unwrap()
    }
}

impl OtherSoftware for AppleMlDsa65PrivateKey {
    type Private = MlDsa65PrivateKey;
    fn generate_software() -> MlDsa65PrivateKey {
        MlDsa65PrivateKey::generate(rand::rng()).unwrap()
    }
    fn generate_enclave() -> Self {
        signer(require()).generate::<MlDsa65<Release>>().unwrap()
    }
}

per_set!(
    set87,
    Set87,
    AppleMlDsa87PrivateKey,
    MlDsa87,
    MlDsa87Signature,
    MlDsa87PrivateKey,
    87,
    4,
    2592,
    4627,
    check_mldsa87,
    AppleMlDsa65PrivateKey,
    SOFTWARE_87,
    ENCLAVE_87
);

per_set!(
    set65,
    Set65,
    AppleMlDsa65PrivateKey,
    MlDsa65,
    MlDsa65Signature,
    MlDsa65PrivateKey,
    65,
    3,
    1952,
    3309,
    check_mldsa65,
    AppleMlDsa87PrivateKey,
    SOFTWARE_65,
    ENCLAVE_65
);
