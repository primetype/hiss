//! The Secure Enclave seam: the two parameter sets, the enclave key handle,
//! and the backend that answers enclave calls.
//!
//! Three backends, chosen at compile time: the Swift shim (Apple builds with
//! the shim), stubs that report `UnsupportedTarget` (every other build), and,
//! for this crate's own unit tests only, a fake that runs hiss's software
//! ML-KEM behind the same interface.

use std::marker::PhantomData;

use hiss::curve::SharedSecret;
use hiss::curve::mlkem::{
    MlKem768PrivateKey, MlKem768PublicKey, MlKem1024PrivateKey, MlKem1024PublicKey,
};

use crate::mlkem::record::{Algorithm, MAX_BLOB, RecordError, VerifiedBlob, seed_array};
use crate::mlkem::{EnclaveFailure, EnclaveStatus, Error, Operation, Unavailable};

/// The shim's status codes.
pub(crate) mod code {
    pub(crate) const OK: i32 = 0;
    pub(crate) const OS_TOO_OLD: i32 = 1;
    pub(crate) const NO_ENCLAVE: i32 = 2;
    pub(crate) const BAD_ARGUMENT: i32 = 3;
    pub(crate) const BUFFER_TOO_SMALL: i32 = 4;
    pub(crate) const ACCESS_CONTROL: i32 = 5;
    pub(crate) const GENERATE_FAILED: i32 = 6;
    pub(crate) const KEY_REJECTED: i32 = 7;
    pub(crate) const DECAPSULATE_FAILED: i32 = 8;
    pub(crate) const BAD_SECRET_LENGTH: i32 = 9;
    pub(crate) const BAD_PUBLIC_KEY_LENGTH: i32 = 10;
    pub(crate) const SIGN_FAILED: i32 = 11;
    pub(crate) const BAD_SIGNATURE_LENGTH: i32 = 12;
    pub(crate) const BAD_CONTEXT_LENGTH: i32 = 13;
    pub(crate) const BAD_ACCESS_FLAGS: i32 = 14;
    pub(crate) const OWNER_CHECK_CANCELED: i32 = 15;
    pub(crate) const OWNER_CHECK_FAILED: i32 = 16;
    pub(crate) const OWNER_CHECK_UNAVAILABLE: i32 = 17;
}

/// An ML-KEM parameter set, fixed at the type level. Its record code, seed
/// length and software key are [`Algorithm`]'s.
pub(crate) trait ParamSet: Algorithm<KeyError = hiss::curve::mlkem::Error> {
    /// The shim's `set` argument.
    const SET: i32;
    /// Public key length.
    const PK: usize;
    /// Ciphertext length.
    const CT: usize;
    type Public;
    fn public_from(bytes: &[u8]) -> Result<Self::Public, Error>;
}

/// ML-KEM-768.
pub(crate) struct Set768;
/// ML-KEM-1024.
pub(crate) struct Set1024;

impl Algorithm for Set768 {
    const CODE: u8 = 1;
    const SEED: usize = 64;
    type Private = MlKem768PrivateKey;
    type KeyError = hiss::curve::mlkem::Error;
    fn from_seed(seed: &[u8]) -> Result<Self::Private, RecordError<Self::KeyError>> {
        MlKem768PrivateKey::from_seed(seed_array::<64, _>(seed)?).map_err(RecordError::Key)
    }
}

impl ParamSet for Set768 {
    const SET: i32 = 768;
    const PK: usize = 1184;
    const CT: usize = 1088;
    type Public = MlKem768PublicKey;
    fn public_from(bytes: &[u8]) -> Result<Self::Public, Error> {
        Ok(MlKem768PublicKey::from_bytes(bytes)?)
    }
}

impl Algorithm for Set1024 {
    const CODE: u8 = 2;
    const SEED: usize = 64;
    type Private = MlKem1024PrivateKey;
    type KeyError = hiss::curve::mlkem::Error;
    fn from_seed(seed: &[u8]) -> Result<Self::Private, RecordError<Self::KeyError>> {
        MlKem1024PrivateKey::from_seed(seed_array::<64, _>(seed)?).map_err(RecordError::Key)
    }
}

impl ParamSet for Set1024 {
    const SET: i32 = 1024;
    const PK: usize = 1568;
    const CT: usize = 1568;
    type Public = MlKem1024PublicKey;
    fn public_from(bytes: &[u8]) -> Result<Self::Public, Error> {
        Ok(MlKem1024PublicKey::from_bytes(bytes)?)
    }
}

/// Created only by generate, or from the [`VerifiedBlob`] that
/// `record::parse` returned for this parameter set; the parameter set is
/// fixed by the type. Not `Clone`.
pub(crate) struct EnclaveHandle<S: ParamSet> {
    blob: Box<[u8]>,
    _set: PhantomData<S>,
}

impl<S: ParamSet> Drop for EnclaveHandle<S> {
    fn drop(&mut self) {
        hiss::zeroize::zeroize_bytes(&mut self.blob);
    }
}

impl<S: ParamSet> EnclaveHandle<S> {
    /// Generate a key in the Secure Enclave.
    pub(crate) fn generate() -> Result<(Self, S::Public), Error> {
        let mut buf = vec![0u8; MAX_BLOB];
        let result = Self::generate_into(&mut buf);
        hiss::zeroize::zeroize_bytes(&mut buf);
        result
    }

    fn generate_into(buf: &mut [u8]) -> Result<(Self, S::Public), Error> {
        let mut pk = vec![0u8; S::PK];
        let mut blob_len: isize = 0;
        let mut detail: i64 = 0;
        let Some(rc) = backend::generate(S::SET, buf, &mut blob_len, &mut pk, &mut detail) else {
            return Err(Error::Unavailable(Unavailable::UnsupportedTarget));
        };
        match rc {
            code::OK => {
                let Some(n) = usize::try_from(blob_len)
                    .ok()
                    .filter(|n| (1..=MAX_BLOB).contains(n))
                else {
                    return Err(Error::Enclave {
                        operation: Operation::Generate,
                        failure: EnclaveFailure::UnexpectedReply,
                        detail: wide(blob_len),
                    });
                };
                let public = S::public_from(&pk)?;
                Ok((Self::new(&buf[..n]), public))
            }
            code::BUFFER_TOO_SMALL => Err(Error::Enclave {
                operation: Operation::Generate,
                failure: EnclaveFailure::BufferTooSmall,
                detail: wide(blob_len),
            }),
            rc => Err(map(Operation::Generate, rc, detail).into()),
        }
    }

    /// The handle for a stored record's blob, once [`parse`](crate::mlkem::record::parse) has checked it for this parameter set.
    pub(crate) fn from_verified_record(blob: VerifiedBlob<'_, S>) -> Self {
        Self::new(blob.bytes())
    }

    fn new(blob: &[u8]) -> Self {
        Self {
            blob: blob.into(),
            _set: PhantomData,
        }
    }

    /// The key blob, for `to_stored`.
    pub(crate) fn blob(&self) -> &[u8] {
        &self.blob
    }
}

fn wide(n: isize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MIN)
}

/// Reload a key blob and return its public key.
pub(crate) fn load<S: ParamSet>(h: &EnclaveHandle<S>) -> Result<S::Public, Error> {
    let mut pk = vec![0u8; S::PK];
    let mut detail: i64 = 0;
    match backend::load(S::SET, &h.blob, &mut pk, &mut detail) {
        None => Err(Error::Unavailable(Unavailable::UnsupportedTarget)),
        Some(code::OK) => S::public_from(&pk),
        Some(rc) => Err(map(Operation::Load, rc, detail).into()),
    }
}

/// `ct` is a typed ciphertext's bytes; the shim checks its length against `S::SET`.
/// Receives into a stack buffer that is wiped on every path.
pub(crate) fn decapsulate<S: ParamSet>(
    h: &EnclaveHandle<S>,
    ct: &[u8],
) -> Result<SharedSecret<32>, Error> {
    debug_assert_eq!(ct.len(), S::CT);
    let mut ss = [0u8; 32];
    let mut detail: i64 = 0;
    let result = match backend::decapsulate(S::SET, &h.blob, ct, &mut ss, &mut detail) {
        None => Err(Error::Unavailable(Unavailable::UnsupportedTarget)),
        Some(code::OK) => Ok(SharedSecret::new(ss)),
        Some(rc) => Err(map(Operation::Decapsulate, rc, detail).into()),
    };
    hiss::zeroize::zeroize_array(&mut ss);
    result
}

/// What CryptoKit reports right now.
pub(crate) fn status() -> EnclaveStatus {
    match backend::status() {
        None => EnclaveStatus::Unavailable(Unavailable::UnsupportedTarget),
        Some(code::OK) => EnclaveStatus::Available,
        Some(code::OS_TOO_OLD) => EnclaveStatus::Unavailable(Unavailable::OsTooOld),
        Some(code::NO_ENCLAVE) => EnclaveStatus::Unavailable(no_enclave()),
        // The status call has no other answer, and `EnclaveStatus` has no
        // variant for an unexpected reply: this diagnostic classifies one
        // like NO_ENCLAVE. Key paths never read it.
        Some(_) => EnclaveStatus::Unavailable(no_enclave()),
    }
}

/// Whether this hardware is known to have a Secure Enclave.
pub(crate) fn enclave_expected() -> bool {
    backend::enclave_expected()
}

/// `NO_ENCLAVE`, as the reason it stands for on this hardware.
pub(crate) fn no_enclave() -> Unavailable {
    if enclave_expected() {
        Unavailable::EnclaveUnreachable
    } else {
        Unavailable::NoSecureEnclave
    }
}

/// A shim status other than `OK`, as the error both modules report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    /// `Error::Unavailable`.
    Unavailable(Unavailable),
    /// `Error::Enclave`.
    Enclave {
        operation: Operation,
        failure: EnclaveFailure,
        detail: i64,
    },
}

/// Map a shim status other than `OK`. A code this crate does not know is
/// never success and never `NO_ENCLAVE`. One table for both modules: the
/// ML-KEM shim never returns codes 11 to 17.
pub(crate) fn map(operation: Operation, rc: i32, detail: i64) -> Failure {
    let failure = match rc {
        code::OS_TOO_OLD => return Failure::Unavailable(Unavailable::OsTooOld),
        code::NO_ENCLAVE => return Failure::Unavailable(no_enclave()),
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
        // Argument refusals of the ML-DSA shim's own: `detail` is the code.
        code::BAD_CONTEXT_LENGTH | code::BAD_ACCESS_FLAGS => {
            return Failure::Enclave {
                operation,
                failure: EnclaveFailure::BadArgument,
                detail: i64::from(rc),
            };
        }
        code::OWNER_CHECK_CANCELED => EnclaveFailure::OwnerCheckCanceled,
        code::OWNER_CHECK_FAILED => EnclaveFailure::OwnerCheckFailed,
        code::OWNER_CHECK_UNAVAILABLE => EnclaveFailure::OwnerCheckUnavailable,
        unknown => {
            return Failure::Enclave {
                operation,
                failure: EnclaveFailure::UnexpectedReply,
                detail: i64::from(unknown),
            };
        }
    };
    Failure::Enclave {
        operation,
        failure,
        detail,
    }
}

// ---- the Swift shim --------------------------------------------------------

#[cfg(all(hiss_apple_shim, not(test)))]
mod backend {
    use std::sync::OnceLock;

    use super::code;

    unsafe extern "C-unwind" {
        fn hiss_apple_mlkem_status() -> i32;
        fn hiss_apple_enclave_expected() -> i32;
        fn hiss_apple_mlkem_generate(
            set: i32,
            blob_out: *mut u8,
            blob_cap: isize,
            blob_len: *mut isize,
            pk_out: *mut u8,
            pk_len: isize,
            detail: *mut i64,
        ) -> i32;
        fn hiss_apple_mlkem_load(
            set: i32,
            blob: *const u8,
            blob_len: isize,
            pk_out: *mut u8,
            pk_len: isize,
            detail: *mut i64,
        ) -> i32;
        fn hiss_apple_mlkem_decapsulate(
            set: i32,
            blob: *const u8,
            blob_len: isize,
            ct: *const u8,
            ct_len: isize,
            ss_out: *mut u8,
            detail: *mut i64,
        ) -> i32;
    }

    fn len(n: usize) -> Option<isize> {
        isize::try_from(n).ok()
    }

    pub(super) fn status() -> Option<i32> {
        // SAFETY: no arguments.
        Some(unsafe { hiss_apple_mlkem_status() })
    }

    pub(super) fn enclave_expected() -> bool {
        static EXPECTED: OnceLock<bool> = OnceLock::new();
        // SAFETY: no arguments.
        *EXPECTED.get_or_init(|| unsafe { hiss_apple_enclave_expected() } == 1)
    }

    pub(super) fn generate(
        set: i32,
        blob: &mut [u8],
        blob_len: &mut isize,
        pk: &mut [u8],
        detail: &mut i64,
    ) -> Option<i32> {
        let (Some(cap), Some(pk_len)) = (len(blob.len()), len(pk.len())) else {
            return Some(code::BAD_ARGUMENT);
        };
        // SAFETY: every pointer is valid for the length passed with it, and
        // the shim keeps none of them after it returns.
        Some(unsafe {
            hiss_apple_mlkem_generate(
                set,
                blob.as_mut_ptr(),
                cap,
                blob_len,
                pk.as_mut_ptr(),
                pk_len,
                detail,
            )
        })
    }

    pub(super) fn load(set: i32, blob: &[u8], pk: &mut [u8], detail: &mut i64) -> Option<i32> {
        let (Some(blob_len), Some(pk_len)) = (len(blob.len()), len(pk.len())) else {
            return Some(code::BAD_ARGUMENT);
        };
        // SAFETY: as in `generate`.
        Some(unsafe {
            hiss_apple_mlkem_load(
                set,
                blob.as_ptr(),
                blob_len,
                pk.as_mut_ptr(),
                pk_len,
                detail,
            )
        })
    }

    pub(super) fn decapsulate(
        set: i32,
        blob: &[u8],
        ct: &[u8],
        ss: &mut [u8; 32],
        detail: &mut i64,
    ) -> Option<i32> {
        let (Some(blob_len), Some(ct_len)) = (len(blob.len()), len(ct.len())) else {
            return Some(code::BAD_ARGUMENT);
        };
        // SAFETY: as in `generate`; `ss` is the 32 writable bytes the shim requires.
        Some(unsafe {
            hiss_apple_mlkem_decapsulate(
                set,
                blob.as_ptr(),
                blob_len,
                ct.as_ptr(),
                ct_len,
                ss.as_mut_ptr(),
                detail,
            )
        })
    }
}

// ---- no shim: every key is software custody ---------------------------------

#[cfg(all(not(hiss_apple_shim), not(test)))]
mod backend {
    pub(super) fn status() -> Option<i32> {
        None
    }
    pub(super) fn enclave_expected() -> bool {
        false
    }
    pub(super) fn generate(
        _: i32,
        _: &mut [u8],
        _: &mut isize,
        _: &mut [u8],
        _: &mut i64,
    ) -> Option<i32> {
        None
    }
    pub(super) fn load(_: i32, _: &[u8], _: &mut [u8], _: &mut i64) -> Option<i32> {
        None
    }
    pub(super) fn decapsulate(
        _: i32,
        _: &[u8],
        _: &[u8],
        _: &mut [u8; 32],
        _: &mut i64,
    ) -> Option<i32> {
        None
    }
}

// ---- unit tests: a fake over hiss's software ML-KEM --------------------------

#[cfg(test)]
use fake as backend;

/// The unit-test backend. A fake blob is `b"hapq-fake\0" ‖ set as u16 ‖ seed`;
/// it exists only in unit-test memory, and only the fake ever sees it.
#[cfg(test)]
pub(crate) mod fake {
    use std::cell::{Cell, RefCell};

    use hiss::curve::mlkem::{
        MlKem768, MlKem768Ciphertext, MlKem768PrivateKey, MlKem1024, MlKem1024Ciphertext,
        MlKem1024PrivateKey,
    };
    use hiss::provider::{EphemeralOnly, KemProvider};

    use super::code;

    /// What the fake's `hiss_apple_mlkem_status` answers.
    #[derive(Debug, Clone, Copy, Default)]
    pub(crate) enum FakeStatus {
        #[default]
        Ok,
        OsTooOld,
        NoEnclave,
    }

    /// The installed answers. Every answer comes from here, with no cache.
    #[derive(Debug, Default)]
    pub(crate) struct Fake {
        pub(crate) status: FakeStatus,
        pub(crate) enclave_expected: bool,
        /// Force a status code from `generate`.
        pub(crate) generate_answer: Option<i32>,
        /// Report this blob length from a successful `generate`.
        pub(crate) generate_blob_len: Option<isize>,
        /// Force a status code from `load`.
        pub(crate) load_answer: Option<i32>,
        /// Force a status code from `decapsulate`.
        pub(crate) decap_answer: Option<i32>,
        /// Decapsulation succeeds but flips one byte of the correct secret.
        pub(crate) wrong_secret: bool,
        /// Answer every call as a build without the shim does.
        pub(crate) no_shim: bool,
    }

    /// Per-function call counts on this thread.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub(crate) struct Calls {
        pub(crate) status: u32,
        pub(crate) enclave_expected: u32,
        pub(crate) generate: u32,
        pub(crate) load: u32,
        pub(crate) decapsulate: u32,
    }

    impl Calls {
        /// Calls made since `before`.
        pub(crate) fn since(self, before: Calls) -> Calls {
            Calls {
                status: self.status - before.status,
                enclave_expected: self.enclave_expected - before.enclave_expected,
                generate: self.generate - before.generate,
                load: self.load - before.load,
                decapsulate: self.decapsulate - before.decapsulate,
            }
        }

        /// Calls that reach the enclave (`enclave_expected` reads system information only).
        pub(crate) fn enclave(self) -> u32 {
            self.status + self.generate + self.load + self.decapsulate
        }
    }

    thread_local! {
        static FAKE: RefCell<Option<Fake>> = const { RefCell::new(None) };
        static CALLS: Cell<Calls> = Cell::new(Calls::default());
    }

    /// Uninstalls the fake when dropped.
    pub(crate) struct FakeGuard(());

    impl Drop for FakeGuard {
        fn drop(&mut self) {
            FAKE.with(|f| *f.borrow_mut() = None);
        }
    }

    /// Install `fake` for this thread.
    #[must_use = "the fake is uninstalled when the guard drops"]
    pub(crate) fn install(fake: Fake) -> FakeGuard {
        FAKE.with(|f| *f.borrow_mut() = Some(fake));
        FakeGuard(())
    }

    /// This thread's call counts so far.
    pub(crate) fn calls() -> Calls {
        CALLS.with(Cell::get)
    }

    fn with<T>(count: impl FnOnce(&mut Calls), answer: impl FnOnce(&Fake) -> T) -> T {
        CALLS.with(|c| {
            let mut calls = c.get();
            count(&mut calls);
            c.set(calls);
        });
        FAKE.with(|f| {
            answer(
                f.borrow()
                    .as_ref()
                    .expect("unit tests must install ffi::fake"),
            )
        })
    }

    const TAG: &[u8] = b"hapq-fake\0";

    fn pk_len(set: i32) -> Option<usize> {
        match set {
            768 => Some(1184),
            1024 => Some(1568),
            _ => None,
        }
    }

    fn ct_len(set: i32) -> Option<usize> {
        match set {
            768 => Some(1088),
            1024 => Some(1568),
            _ => None,
        }
    }

    fn seed_of(set: i32, blob: &[u8]) -> Option<[u8; 64]> {
        let rest = blob.strip_prefix(TAG)?;
        let (s, seed) = rest.split_first_chunk::<2>()?;
        (i32::from(u16::from_le_bytes(*s)) == set)
            .then(|| seed.try_into().ok())
            .flatten()
    }

    fn public_of(set: i32, seed: &[u8; 64], pk: &mut [u8]) {
        if set == 768 {
            pk.copy_from_slice(
                MlKem768PrivateKey::from_seed(seed)
                    .unwrap()
                    .public_key()
                    .as_ref(),
            );
        } else {
            pk.copy_from_slice(
                MlKem1024PrivateKey::from_seed(seed)
                    .unwrap()
                    .public_key()
                    .as_ref(),
            );
        }
    }

    pub(super) fn status() -> Option<i32> {
        with(
            |c| c.status += 1,
            |f| {
                if f.no_shim {
                    return None;
                }
                Some(match f.status {
                    FakeStatus::Ok => code::OK,
                    FakeStatus::OsTooOld => code::OS_TOO_OLD,
                    FakeStatus::NoEnclave => code::NO_ENCLAVE,
                })
            },
        )
    }

    pub(super) fn enclave_expected() -> bool {
        with(
            |c| c.enclave_expected += 1,
            |f| f.enclave_expected && !f.no_shim,
        )
    }

    pub(super) fn generate(
        set: i32,
        blob: &mut [u8],
        blob_len: &mut isize,
        pk: &mut [u8],
        detail: &mut i64,
    ) -> Option<i32> {
        with(
            |c| c.generate += 1,
            |f| {
                if f.no_shim {
                    return None;
                }
                *detail = 0;
                *blob_len = 0;
                if pk_len(set) != Some(pk.len()) {
                    return Some(code::BAD_ARGUMENT);
                }
                if let Some(answer) = f.generate_answer {
                    return Some(answer);
                }
                let seed = if set == 768 {
                    *MlKem768PrivateKey::generate(rand::rng()).unwrap().to_seed()
                } else {
                    *MlKem1024PrivateKey::generate(rand::rng())
                        .unwrap()
                        .to_seed()
                };
                let n = TAG.len() + 2 + seed.len();
                blob[..TAG.len()].copy_from_slice(TAG);
                blob[TAG.len()..TAG.len() + 2].copy_from_slice(&(set as u16).to_le_bytes());
                blob[TAG.len() + 2..n].copy_from_slice(&seed);
                public_of(set, &seed, pk);
                *blob_len = f.generate_blob_len.unwrap_or(n as isize);
                Some(code::OK)
            },
        )
    }

    pub(super) fn load(set: i32, blob: &[u8], pk: &mut [u8], detail: &mut i64) -> Option<i32> {
        with(
            |c| c.load += 1,
            |f| {
                if f.no_shim {
                    return None;
                }
                *detail = 0;
                if pk_len(set) != Some(pk.len()) || blob.is_empty() {
                    return Some(code::BAD_ARGUMENT);
                }
                if let Some(answer) = f.load_answer {
                    return Some(answer);
                }
                let Some(seed) = seed_of(set, blob) else {
                    return Some(code::KEY_REJECTED);
                };
                public_of(set, &seed, pk);
                Some(code::OK)
            },
        )
    }

    pub(super) fn decapsulate(
        set: i32,
        blob: &[u8],
        ct: &[u8],
        ss: &mut [u8; 32],
        detail: &mut i64,
    ) -> Option<i32> {
        with(
            |c| c.decapsulate += 1,
            |f| {
                if f.no_shim {
                    return None;
                }
                *detail = 0;
                if ct_len(set) != Some(ct.len()) || blob.is_empty() {
                    return Some(code::BAD_ARGUMENT);
                }
                if let Some(answer) = f.decap_answer {
                    return Some(answer);
                }
                let Some(seed) = seed_of(set, blob) else {
                    return Some(code::KEY_REJECTED);
                };
                let p = EphemeralOnly::new(rand::rng());
                if set == 768 {
                    let k = MlKem768PrivateKey::from_seed(&seed).unwrap();
                    let c = MlKem768Ciphertext::from_bytes(ct).unwrap();
                    let s = KemProvider::<MlKem768>::decapsulate(&p, &k, &c).unwrap();
                    ss.copy_from_slice(s.as_ref());
                } else {
                    let k = MlKem1024PrivateKey::from_seed(&seed).unwrap();
                    let c = MlKem1024Ciphertext::from_bytes(ct).unwrap();
                    let s = KemProvider::<MlKem1024>::decapsulate(&p, &k, &c).unwrap();
                    ss.copy_from_slice(s.as_ref());
                }
                if f.wrong_secret {
                    ss[0] ^= 1;
                }
                Some(code::OK)
            },
        )
    }
}

// ---- the status-code tables, compared as source text ---------------------------

/// `code` above and the Swift shim's constants are two copies of one table.
/// A code that moves in one of them alone would be mapped to the wrong error,
/// and `OS_TOO_OLD` or `NO_ENCLAVE` falls back to software under
/// `PreferEnclave`. This reads both sources, so it needs no shim and no
/// CryptoKit and runs on every target (and in the packaged crate, which ships
/// `swift/`). The Swift table lives in `swift/common.swift` alone: no other
/// shim file may declare a status constant of its own.
#[cfg(test)]
mod code_tables {
    use std::collections::BTreeMap;

    use super::code;

    const SWIFT: &str = include_str!("../../swift/common.swift");
    /// The shim's other files, which must declare no status constant.
    const OTHER_SWIFT: [(&str, &str); 2] = [
        ("swift/mlkem.swift", include_str!("../../swift/mlkem.swift")),
        ("swift/mldsa.swift", include_str!("../../swift/mldsa.swift")),
    ];
    const RUST: &str = include_str!("ffi.rs");

    /// Every `{prefix}NAME: {ty} = N` line of `source`, as `NAME -> N`.
    fn constants(source: &str, prefix: &str, ty: &str) -> BTreeMap<String, i32> {
        let mut table = BTreeMap::new();
        for line in source.lines() {
            let Some(rest) = line.trim().strip_prefix(prefix) else {
                continue;
            };
            let Some((name, value)) = rest.split_once(&format!(": {ty} = ")) else {
                continue;
            };
            let value = value.trim().trim_end_matches(';');
            let value = value
                .parse()
                .unwrap_or_else(|_| panic!("{name}: {value:?} is not a number"));
            assert!(
                table.insert(name.to_owned(), value).is_none(),
                "{name} is defined twice"
            );
        }
        table
    }

    #[test]
    fn swift_and_rust_status_codes_match() {
        let swift = constants(SWIFT, "let ", "Int32");
        let rust = constants(RUST, "pub(crate) const ", "i32");
        // The parsed Rust table is the `code` module, value for value.
        let expected: BTreeMap<String, i32> = [
            ("OK", code::OK),
            ("OS_TOO_OLD", code::OS_TOO_OLD),
            ("NO_ENCLAVE", code::NO_ENCLAVE),
            ("BAD_ARGUMENT", code::BAD_ARGUMENT),
            ("BUFFER_TOO_SMALL", code::BUFFER_TOO_SMALL),
            ("ACCESS_CONTROL", code::ACCESS_CONTROL),
            ("GENERATE_FAILED", code::GENERATE_FAILED),
            ("KEY_REJECTED", code::KEY_REJECTED),
            ("DECAPSULATE_FAILED", code::DECAPSULATE_FAILED),
            ("BAD_SECRET_LENGTH", code::BAD_SECRET_LENGTH),
            ("BAD_PUBLIC_KEY_LENGTH", code::BAD_PUBLIC_KEY_LENGTH),
            ("SIGN_FAILED", code::SIGN_FAILED),
            ("BAD_SIGNATURE_LENGTH", code::BAD_SIGNATURE_LENGTH),
            ("BAD_CONTEXT_LENGTH", code::BAD_CONTEXT_LENGTH),
            ("BAD_ACCESS_FLAGS", code::BAD_ACCESS_FLAGS),
            ("OWNER_CHECK_CANCELED", code::OWNER_CHECK_CANCELED),
            ("OWNER_CHECK_FAILED", code::OWNER_CHECK_FAILED),
            ("OWNER_CHECK_UNAVAILABLE", code::OWNER_CHECK_UNAVAILABLE),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect();
        assert_eq!(rust, expected, "ffi.rs's `code` module");
        assert_eq!(swift, rust, "swift/common.swift and ffi.rs's `code` module");
        // Distinct values: one code cannot stand for two failures.
        let mut values: Vec<i32> = rust.values().copied().collect();
        values.sort_unstable();
        values.dedup();
        assert_eq!(values.len(), rust.len(), "two status codes share a value");
    }

    #[test]
    fn status_constants_live_in_common_swift_only() {
        for (name, source) in OTHER_SWIFT {
            for prefix in ["let ", "private let ", "fileprivate let ", "public let "] {
                let found = constants(source, prefix, "Int32");
                assert!(
                    found.is_empty(),
                    "{name} declares status constants: {found:?}"
                );
            }
        }
        // The check above sees a constant written the way common.swift writes them.
        assert!(!constants(SWIFT, "let ", "Int32").is_empty());
    }
}

// ---- the shared status map -------------------------------------------------------

#[cfg(test)]
mod map_tests {
    use super::*;

    const OPERATIONS: [Operation; 4] = [
        Operation::Generate,
        Operation::Load,
        Operation::Decapsulate,
        Operation::Sign,
    ];

    fn enclave(operation: Operation, failure: EnclaveFailure, detail: i64) -> Failure {
        Failure::Enclave {
            operation,
            failure,
            detail,
        }
    }

    #[test]
    fn every_code_for_every_operation() {
        let _guard = fake::install(fake::Fake::default());
        for operation in OPERATIONS {
            let same_detail = [
                (code::BAD_ARGUMENT, EnclaveFailure::BadArgument),
                (code::BUFFER_TOO_SMALL, EnclaveFailure::BufferTooSmall),
                (code::ACCESS_CONTROL, EnclaveFailure::AccessControl),
                (code::GENERATE_FAILED, EnclaveFailure::Generate),
                (code::KEY_REJECTED, EnclaveFailure::KeyRejected),
                (code::DECAPSULATE_FAILED, EnclaveFailure::Decapsulate),
                (code::BAD_SECRET_LENGTH, EnclaveFailure::BadSecretLength),
                (
                    code::BAD_PUBLIC_KEY_LENGTH,
                    EnclaveFailure::BadPublicKeyLength,
                ),
                (code::SIGN_FAILED, EnclaveFailure::Sign),
                (
                    code::BAD_SIGNATURE_LENGTH,
                    EnclaveFailure::BadSignatureLength,
                ),
                (
                    code::OWNER_CHECK_CANCELED,
                    EnclaveFailure::OwnerCheckCanceled,
                ),
                (code::OWNER_CHECK_FAILED, EnclaveFailure::OwnerCheckFailed),
                (
                    code::OWNER_CHECK_UNAVAILABLE,
                    EnclaveFailure::OwnerCheckUnavailable,
                ),
            ];
            for (rc, failure) in same_detail {
                assert_eq!(
                    map(operation, rc, -42),
                    enclave(operation, failure, -42),
                    "{rc}"
                );
            }
            // The ML-DSA shim's own argument refusals: BadArgument, detail = the code.
            for rc in [code::BAD_CONTEXT_LENGTH, code::BAD_ACCESS_FLAGS] {
                assert_eq!(
                    map(operation, rc, -42),
                    enclave(operation, EnclaveFailure::BadArgument, i64::from(rc))
                );
            }
            // Unknown codes, OK included: never success, never NO_ENCLAVE.
            for rc in [code::OK, 18, 99, -1, i32::MAX, i32::MIN] {
                assert_eq!(
                    map(operation, rc, -42),
                    enclave(operation, EnclaveFailure::UnexpectedReply, i64::from(rc))
                );
            }
            assert_eq!(
                map(operation, code::OS_TOO_OLD, -42),
                Failure::Unavailable(Unavailable::OsTooOld)
            );
            assert_eq!(
                map(operation, code::NO_ENCLAVE, -42),
                Failure::Unavailable(Unavailable::NoSecureEnclave)
            );
        }
        drop(_guard);
        let _guard = fake::install(fake::Fake {
            enclave_expected: true,
            ..fake::Fake::default()
        });
        assert_eq!(
            map(Operation::Sign, code::NO_ENCLAVE, 0),
            Failure::Unavailable(Unavailable::EnclaveUnreachable)
        );
    }
}

// ---- argument checks, called on the shim directly ------------------------------

/// Calls the shim's exported functions with arguments it must refuse before
/// any CryptoKit call, and pins the code it returns for them, `BAD_ARGUMENT`.
/// The other codes are compared with the Swift source by `code_tables`.
#[cfg(all(test, hiss_apple_shim))]
mod abi_pin {
    use std::ptr;

    use super::code;

    unsafe extern "C-unwind" {
        fn hiss_apple_enclave_expected() -> i32;
        fn hiss_apple_mlkem_generate(
            set: i32,
            blob_out: *mut u8,
            blob_cap: isize,
            blob_len: *mut isize,
            pk_out: *mut u8,
            pk_len: isize,
            detail: *mut i64,
        ) -> i32;
        fn hiss_apple_mlkem_load(
            set: i32,
            blob: *const u8,
            blob_len: isize,
            pk_out: *mut u8,
            pk_len: isize,
            detail: *mut i64,
        ) -> i32;
        fn hiss_apple_mlkem_decapsulate(
            set: i32,
            blob: *const u8,
            blob_len: isize,
            ct: *const u8,
            ct_len: isize,
            ss_out: *mut u8,
            detail: *mut i64,
        ) -> i32;
    }

    // Only null pointers, a zero parameter set and wrong constant lengths are passed here; these calls return before CryptoKit. hiss_apple_enclave_expected reads system information only.
    #[test]
    fn bad_arguments_return_before_cryptokit() {
        let mut pk = [0u8; 1184];
        let mut blob_len: isize = 0;
        let mut detail: i64 = 0;
        let mut ss = [0u8; 32];
        // SAFETY: every non-null buffer is at least as long as the length
        // passed with it; the shim rejects these arguments before using them.
        unsafe {
            // Zero parameter set.
            assert_eq!(
                hiss_apple_mlkem_generate(
                    0,
                    ptr::null_mut(),
                    0,
                    &mut blob_len,
                    pk.as_mut_ptr(),
                    1184,
                    &mut detail
                ),
                code::BAD_ARGUMENT
            );
            // Null blob buffer.
            assert_eq!(
                hiss_apple_mlkem_generate(
                    768,
                    ptr::null_mut(),
                    0,
                    &mut blob_len,
                    pk.as_mut_ptr(),
                    1184,
                    &mut detail
                ),
                code::BAD_ARGUMENT
            );
            // Null blob.
            assert_eq!(
                hiss_apple_mlkem_load(768, ptr::null(), 0, pk.as_mut_ptr(), 1184, &mut detail),
                code::BAD_ARGUMENT
            );
            // Zero parameter set, null blob.
            assert_eq!(
                hiss_apple_mlkem_load(0, ptr::null(), 0, pk.as_mut_ptr(), 1184, &mut detail),
                code::BAD_ARGUMENT
            );
            // Wrong public key length for the set (1184 is ML-KEM-768's, not 1024's).
            assert_eq!(
                hiss_apple_mlkem_load(1024, ptr::null(), 0, pk.as_mut_ptr(), 1184, &mut detail),
                code::BAD_ARGUMENT
            );
            // Null blob and ciphertext.
            assert_eq!(
                hiss_apple_mlkem_decapsulate(
                    768,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    ss.as_mut_ptr(),
                    &mut detail
                ),
                code::BAD_ARGUMENT
            );
            // Zero parameter set.
            assert_eq!(
                hiss_apple_mlkem_decapsulate(
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    0,
                    ss.as_mut_ptr(),
                    &mut detail
                ),
                code::BAD_ARGUMENT
            );
            let expected = hiss_apple_enclave_expected();
            assert!(expected == 0 || expected == 1);
        }
    }
}
