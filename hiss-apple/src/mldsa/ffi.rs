//! The ML-DSA Secure Enclave seam: the two parameter sets, the enclave key
//! handle, and the backend that answers enclave calls.
//!
//! Three backends, chosen at compile time under exactly the `cfg`s of
//! `mlkem::ffi`: the Swift shim (Apple builds with the shim), stubs that
//! report `UnsupportedTarget` (every other build), and, for this crate's own
//! unit tests only, a fake that signs with hiss's software ML-DSA behind the
//! same interface. The status codes, their map and `enclave_expected` are
//! shared with `mlkem::ffi`.

use std::marker::PhantomData;

use hiss::curve::mldsa::{
    MlDsa65PrivateKey, MlDsa65PublicKey, MlDsa65Signature, MlDsa87PrivateKey, MlDsa87PublicKey,
    MlDsa87Signature,
};

use crate::mldsa::Error;
use crate::mlkem::ffi::{Set768, Set1024, code, map, no_enclave};
use crate::mlkem::record::{Algorithm, MAX_BLOB, RecordError, VerifiedBlob, seed_array};
use crate::mlkem::{EnclaveFailure, EnclaveStatus, Operation, Unavailable};

/// An ML-DSA parameter set, fixed at the type level. Its record code, seed
/// length and software key are [`Algorithm`]'s.
pub(crate) trait SigSet: Algorithm<KeyError = hiss::curve::mldsa::Error> {
    /// The shim's `set` argument.
    const SET: i32;
    /// Public key length.
    const PK: usize;
    /// Signature length.
    const SIG: usize;
    type Public;
    fn public_from(bytes: &[u8]) -> Result<Self::Public, Error>;
    /// The software key's 32-byte seed, for its record.
    fn private_seed(key: &Self::Private) -> &[u8; 32];
}

/// ML-DSA-87.
pub(crate) struct Set87;
/// ML-DSA-65.
pub(crate) struct Set65;

impl Algorithm for Set87 {
    const CODE: u8 = 4;
    const SEED: usize = 32;
    type Private = MlDsa87PrivateKey;
    type KeyError = hiss::curve::mldsa::Error;
    fn from_seed(seed: &[u8]) -> Result<Self::Private, RecordError<Self::KeyError>> {
        MlDsa87PrivateKey::from_seed(seed_array::<32, _>(seed)?).map_err(RecordError::Key)
    }
}

impl SigSet for Set87 {
    const SET: i32 = 87;
    const PK: usize = 2592;
    const SIG: usize = 4627;
    type Public = MlDsa87PublicKey;
    fn public_from(bytes: &[u8]) -> Result<Self::Public, Error> {
        Ok(MlDsa87PublicKey::from_bytes(bytes)?)
    }
    fn private_seed(key: &Self::Private) -> &[u8; 32] {
        key.seed()
    }
}

impl Algorithm for Set65 {
    const CODE: u8 = 3;
    const SEED: usize = 32;
    type Private = MlDsa65PrivateKey;
    type KeyError = hiss::curve::mldsa::Error;
    fn from_seed(seed: &[u8]) -> Result<Self::Private, RecordError<Self::KeyError>> {
        MlDsa65PrivateKey::from_seed(seed_array::<32, _>(seed)?).map_err(RecordError::Key)
    }
}

impl SigSet for Set65 {
    const SET: i32 = 65;
    const PK: usize = 1952;
    const SIG: usize = 3309;
    type Public = MlDsa65PublicKey;
    fn public_from(bytes: &[u8]) -> Result<Self::Public, Error> {
        Ok(MlDsa65PublicKey::from_bytes(bytes)?)
    }
    fn private_seed(key: &Self::Private) -> &[u8; 32] {
        key.seed()
    }
}

// The four record codes are pairwise distinct: one header byte tells the
// four record kinds apart before anything else of a record is used.
const _: () = {
    let codes = [Set768::CODE, Set1024::CODE, Set65::CODE, Set87::CODE];
    let mut i = 0;
    while i < codes.len() {
        let mut j = i + 1;
        while j < codes.len() {
            assert!(codes[i] != codes[j], "two record codes share a value");
            j += 1;
        }
        i += 1;
    }
};

// The lengths the shim is given are hiss's.
const _: () = {
    assert!(Set87::PK == MlDsa87PublicKey::SIZE);
    assert!(Set87::SIG == MlDsa87Signature::<hiss::curve::mldsa::NoContext>::SIZE);
    assert!(Set87::SEED == MlDsa87PrivateKey::SEED_SIZE);
    assert!(Set65::PK == MlDsa65PublicKey::SIZE);
    assert!(Set65::SIG == MlDsa65Signature::<hiss::curve::mldsa::NoContext>::SIZE);
    assert!(Set65::SEED == MlDsa65PrivateKey::SEED_SIZE);
};

/// Created only by [`generate`](Self::generate), or from the
/// [`VerifiedBlob`] that `record::parse` returned for this parameter set;
/// the parameter set is fixed by the type. There is no constructor from raw
/// bytes, and it is not `Clone`.
pub(crate) struct EnclaveHandle<S: SigSet> {
    blob: Box<[u8]>,
    _set: PhantomData<S>,
}

// The only route from a stored record to the enclave takes a blob checked for
// this very parameter set.
const _: fn(VerifiedBlob<'_, Set87>) -> EnclaveHandle<Set87> =
    EnclaveHandle::<Set87>::from_verified_record;
const _: fn(VerifiedBlob<'_, Set65>) -> EnclaveHandle<Set65> =
    EnclaveHandle::<Set65>::from_verified_record;

impl<S: SigSet> Drop for EnclaveHandle<S> {
    fn drop(&mut self) {
        hiss::zeroize::zeroize_bytes(&mut self.blob);
    }
}

impl<S: SigSet> EnclaveHandle<S> {
    /// Generate a key in the Secure Enclave, with the access-control value
    /// `flags` (see `owner::flags`).
    pub(crate) fn generate(flags: u32) -> Result<(Self, S::Public), Error> {
        let mut buf = vec![0u8; MAX_BLOB];
        let result = Self::generate_into(flags, &mut buf);
        hiss::zeroize::zeroize_bytes(&mut buf);
        result
    }

    fn generate_into(flags: u32, buf: &mut [u8]) -> Result<(Self, S::Public), Error> {
        let mut pk = vec![0u8; S::PK];
        let mut blob_len: isize = 0;
        let mut detail: i64 = 0;
        let Some(rc) = backend::generate(S::SET, flags, buf, &mut blob_len, &mut pk, &mut detail)
        else {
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

    /// The handle for a stored record's blob, once
    /// [`parse`](crate::mlkem::record::parse) has checked it for this
    /// parameter set.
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
pub(crate) fn load<S: SigSet>(h: &EnclaveHandle<S>) -> Result<S::Public, Error> {
    let mut pk = vec![0u8; S::PK];
    let mut detail: i64 = 0;
    match backend::load(S::SET, &h.blob, &mut pk, &mut detail) {
        None => Err(Error::Unavailable(Unavailable::UnsupportedTarget)),
        Some(code::OK) => S::public_from(&pk),
        Some(rc) => Err(map(Operation::Load, rc, detail).into()),
    }
}

/// Sign `msg` under the context bytes `ctx` (a domain's
/// `hiss::curve::mldsa::context`, at most 255 bytes, empty for
/// `NoContext`). The shim reloads the key and signs in one call; it returns
/// exactly `S::SIG` bytes or an error.
pub(crate) fn sign<S: SigSet>(
    h: &EnclaveHandle<S>,
    msg: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut sig = vec![0u8; S::SIG];
    let mut detail: i64 = 0;
    match backend::sign(S::SET, &h.blob, msg, ctx, &mut sig, &mut detail) {
        None => Err(Error::Unavailable(Unavailable::UnsupportedTarget)),
        Some(code::OK) => Ok(sig),
        Some(rc) => Err(map(Operation::Sign, rc, detail).into()),
    }
}

/// What CryptoKit reports right now.
pub(crate) fn status() -> EnclaveStatus {
    match backend::status() {
        None => EnclaveStatus::Unavailable(Unavailable::UnsupportedTarget),
        Some(code::OK) => EnclaveStatus::Available,
        Some(code::OS_TOO_OLD) => EnclaveStatus::Unavailable(Unavailable::OsTooOld),
        Some(code::NO_ENCLAVE) => EnclaveStatus::Unavailable(no_enclave()),
        // As in `mlkem::ffi::status`: the status call has no other answer, and
        // a diagnostic classifies one like NO_ENCLAVE. Key paths never read it.
        Some(_) => EnclaveStatus::Unavailable(no_enclave()),
    }
}

// ---- the Swift shim --------------------------------------------------------

#[cfg(all(hiss_apple_shim, not(test)))]
mod backend {
    use super::code;

    unsafe extern "C-unwind" {
        fn hiss_apple_mldsa_status() -> i32;
        fn hiss_apple_mldsa_generate(
            set: i32,
            access_flags: u32,
            blob_out: *mut u8,
            blob_cap: isize,
            blob_len: *mut isize,
            pk_out: *mut u8,
            pk_len: isize,
            detail: *mut i64,
        ) -> i32;
        fn hiss_apple_mldsa_load(
            set: i32,
            blob: *const u8,
            blob_len: isize,
            pk_out: *mut u8,
            pk_len: isize,
            detail: *mut i64,
        ) -> i32;
        fn hiss_apple_mldsa_sign(
            set: i32,
            blob: *const u8,
            blob_len: isize,
            msg: *const u8,
            msg_len: isize,
            ctx: *const u8,
            ctx_len: isize,
            sig_out: *mut u8,
            sig_len: isize,
            detail: *mut i64,
        ) -> i32;
    }

    fn len(n: usize) -> Option<isize> {
        isize::try_from(n).ok()
    }

    pub(super) fn status() -> Option<i32> {
        // SAFETY: no arguments.
        Some(unsafe { hiss_apple_mldsa_status() })
    }

    pub(super) fn generate(
        set: i32,
        flags: u32,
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
            hiss_apple_mldsa_generate(
                set,
                flags,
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
            hiss_apple_mldsa_load(
                set,
                blob.as_ptr(),
                blob_len,
                pk.as_mut_ptr(),
                pk_len,
                detail,
            )
        })
    }

    pub(super) fn sign(
        set: i32,
        blob: &[u8],
        msg: &[u8],
        ctx: &[u8],
        sig: &mut [u8],
        detail: &mut i64,
    ) -> Option<i32> {
        let (Some(blob_len), Some(msg_len), Some(ctx_len), Some(sig_len)) = (
            len(blob.len()),
            len(msg.len()),
            len(ctx.len()),
            len(sig.len()),
        ) else {
            return Some(code::BAD_ARGUMENT);
        };
        // SAFETY: as in `generate`. An empty message or context is passed
        // with length 0, and the shim reads no byte of it.
        Some(unsafe {
            hiss_apple_mldsa_sign(
                set,
                blob.as_ptr(),
                blob_len,
                msg.as_ptr(),
                msg_len,
                ctx.as_ptr(),
                ctx_len,
                sig.as_mut_ptr(),
                sig_len,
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
    pub(super) fn generate(
        _: i32,
        _: u32,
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
    pub(super) fn sign(
        _: i32,
        _: &[u8],
        _: &[u8],
        _: &[u8],
        _: &mut [u8],
        _: &mut i64,
    ) -> Option<i32> {
        None
    }
}

// ---- unit tests: a fake over hiss's software ML-DSA --------------------------

#[cfg(test)]
use fake as backend;

/// The signing domains the fake knows, for the unit tests. A context the fake
/// does not know is refused with `BAD_ARGUMENT`.
#[cfg(test)]
pub(crate) mod test_domains {
    hiss::mldsa_context! {
        /// 18 bytes.
        pub(crate) struct Release = b"example.org/rel/18";
    }
    hiss::mldsa_context! {
        /// 18 bytes, another domain.
        pub(crate) struct Other = b"example.org/oth/18";
    }
    hiss::mldsa_context! {
        /// 255 bytes, the longest context.
        pub(crate) struct Long = &[b'L'; 255];
    }
    pub(crate) use hiss::curve::mldsa::NoContext;
}

/// The unit-test backend. A fake blob is `b"hapq-fake-dsa\0" ‖ set as u16 LE ‖
/// a 32-byte seed`; it exists only in unit-test memory, and only the fake ever
/// sees it. Load and sign refuse with `KEY_REJECTED` any blob that is not
/// exactly that shape for the set they are given.
#[cfg(test)]
pub(crate) mod fake {
    use std::cell::RefCell;

    use hiss::curve::mldsa::{
        self, MlDsa65, MlDsa65PrivateKey, MlDsa87, MlDsa87PrivateKey, MlDsaContext,
    };
    use hiss::provider::{MlDsaSigner, SigningProvider};

    use super::code;
    use super::test_domains::{Long, NoContext, Other, Release};
    use crate::mldsa::provider::Check;
    use crate::mlkem::ffi::fake as kem;

    /// What the fake's `hiss_apple_mldsa_status` answers.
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
        /// What the shared `enclave_expected` answers (through the ML-KEM
        /// fake that [`install`] installs beside this one).
        pub(crate) enclave_expected: bool,
        /// Force a status code from `generate`.
        pub(crate) generate_answer: Option<i32>,
        /// Report this blob length from a successful `generate`.
        pub(crate) generate_blob_len: Option<isize>,
        /// Force a status code from `load`.
        pub(crate) load_answer: Option<i32>,
        /// Force a status code from `sign`.
        pub(crate) sign_answer: Option<i32>,
        /// Signing succeeds but flips one bit of the correct signature.
        pub(crate) sign_flip: bool,
        /// Answer every call as a build without the shim does.
        pub(crate) no_shim: bool,
    }

    /// Calls since [`install`], on this thread, and what the last ones carried.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub(crate) struct Calls {
        pub(crate) status: u32,
        pub(crate) generate: u32,
        pub(crate) load: u32,
        pub(crate) sign: u32,
        pub(crate) last_flags: Option<u32>,
        pub(crate) last_set: Option<i32>,
        pub(crate) last_ctx: Option<Vec<u8>>,
        pub(crate) last_msg_len: Option<usize>,
    }

    impl Calls {
        /// Calls that reach the enclave.
        pub(crate) fn enclave(&self) -> u32 {
            self.status + self.generate + self.load + self.sign
        }
    }

    thread_local! {
        static FAKE: RefCell<Option<Fake>> = const { RefCell::new(None) };
        static CALLS: RefCell<Calls> = RefCell::new(Calls::default());
    }

    /// Uninstalls both fakes when dropped.
    pub(crate) struct FakeGuard {
        _kem: kem::FakeGuard,
        kem_before: kem::Calls,
    }

    impl FakeGuard {
        /// Enclave calls the ML-KEM fake answered since [`install`].
        pub(crate) fn kem_enclave_calls(&self) -> u32 {
            kem::calls().since(self.kem_before).enclave()
        }
    }

    impl Drop for FakeGuard {
        fn drop(&mut self) {
            FAKE.with(|f| *f.borrow_mut() = None);
        }
    }

    /// Install `fake` for this thread, with an ML-KEM fake beside it that
    /// gives the shared `enclave_expected` the same answer, and reset the
    /// call counts.
    #[must_use = "the fake is uninstalled when the guard drops"]
    pub(crate) fn install(fake: Fake) -> FakeGuard {
        let kem_guard = kem::install(kem::Fake {
            enclave_expected: fake.enclave_expected,
            no_shim: fake.no_shim,
            ..kem::Fake::default()
        });
        FAKE.with(|f| *f.borrow_mut() = Some(fake));
        CALLS.with(|c| *c.borrow_mut() = Calls::default());
        FakeGuard {
            _kem: kem_guard,
            kem_before: kem::calls(),
        }
    }

    /// This thread's calls since [`install`].
    pub(crate) fn calls() -> Calls {
        CALLS.with(|c| c.borrow().clone())
    }

    fn with<T>(count: impl FnOnce(&mut Calls), answer: impl FnOnce(&Fake) -> T) -> T {
        CALLS.with(|c| count(&mut c.borrow_mut()));
        FAKE.with(|f| {
            answer(
                f.borrow()
                    .as_ref()
                    .expect("unit tests must install mldsa::ffi::fake"),
            )
        })
    }

    const TAG: &[u8] = b"hapq-fake-dsa\0";
    const SEED: usize = 32;

    pub(crate) const FLAGS: [u32; 5] = [
        0x4000_0000,
        0x4000_0001,
        0x4000_0002,
        0x4000_0008,
        0x4000_0010,
    ];

    fn pk_len(set: i32) -> Option<usize> {
        match set {
            87 => Some(2592),
            65 => Some(1952),
            _ => None,
        }
    }

    fn sig_len(set: i32) -> Option<usize> {
        match set {
            87 => Some(4627),
            65 => Some(3309),
            _ => None,
        }
    }

    /// The fake blob for `seed`.
    pub(crate) fn blob_of(set: i32, seed: &[u8; SEED]) -> Vec<u8> {
        let mut blob = TAG.to_vec();
        blob.extend_from_slice(&(set as u16).to_le_bytes());
        blob.extend_from_slice(seed);
        blob
    }

    /// The seed of a blob that is exactly the fake's shape for `set`.
    fn seed_of(set: i32, blob: &[u8]) -> Option<[u8; SEED]> {
        let rest = blob.strip_prefix(TAG)?;
        let (s, seed) = rest.split_first_chunk::<2>()?;
        (i32::from(u16::from_le_bytes(*s)) == set)
            .then(|| seed.try_into().ok())
            .flatten()
    }

    fn public_of(set: i32, seed: &[u8; SEED], pk: &mut [u8]) {
        match set {
            87 => pk.copy_from_slice(
                MlDsa87PrivateKey::from_seed(seed)
                    .unwrap()
                    .public_key()
                    .as_bytes(),
            ),
            65 => pk.copy_from_slice(
                MlDsa65PrivateKey::from_seed(seed)
                    .unwrap()
                    .public_key()
                    .as_bytes(),
            ),
            _ => unreachable!("checked by the caller"),
        }
    }

    fn sign87<D: MlDsaContext>(seed: &[u8; SEED], msg: &[u8]) -> Vec<u8> {
        let key = MlDsa87PrivateKey::from_seed(seed).unwrap();
        SigningProvider::<MlDsa87<D>>::sign(&MlDsaSigner::new(rand::rng()), &key, msg)
            .unwrap()
            .as_bytes()
            .to_vec()
    }

    fn sign65<D: MlDsaContext>(seed: &[u8; SEED], msg: &[u8]) -> Vec<u8> {
        let key = MlDsa65PrivateKey::from_seed(seed).unwrap();
        SigningProvider::<MlDsa65<D>>::sign(&MlDsaSigner::new(rand::rng()), &key, msg)
            .unwrap()
            .as_bytes()
            .to_vec()
    }

    /// Sign under the run-time context bytes, through hiss's public API: the
    /// typed domain whose bytes they are, or `BAD_ARGUMENT`.
    fn software_sign(set: i32, seed: &[u8; SEED], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, i32> {
        macro_rules! dispatch {
            ($f:ident, [$($d:ty),*]) => {{
                $(
                    if ctx == mldsa::context::<$d>() {
                        return Ok($f::<$d>(seed, msg));
                    }
                )*
                Err(code::BAD_ARGUMENT)
            }};
        }
        match set {
            87 => dispatch!(sign87, [Release, Other, NoContext, Check, Long]),
            65 => dispatch!(sign65, [Release, Other, NoContext, Check, Long]),
            _ => Err(code::BAD_ARGUMENT),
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

    pub(super) fn generate(
        set: i32,
        flags: u32,
        blob: &mut [u8],
        blob_len: &mut isize,
        pk: &mut [u8],
        detail: &mut i64,
    ) -> Option<i32> {
        with(
            |c| {
                c.generate += 1;
                c.last_flags = Some(flags);
                c.last_set = Some(set);
            },
            |f| {
                if f.no_shim {
                    return None;
                }
                // The shim's order: the flags, then the arguments.
                if !FLAGS.contains(&flags) {
                    return Some(code::BAD_ACCESS_FLAGS);
                }
                if pk_len(set) != Some(pk.len()) {
                    return Some(code::BAD_ARGUMENT);
                }
                *detail = 0;
                *blob_len = 0;
                if let Some(answer) = f.generate_answer {
                    return Some(answer);
                }
                let seed = *MlDsa87PrivateKey::generate(rand::rng()).unwrap().seed();
                let new = blob_of(set, &seed);
                if new.len() > blob.len() {
                    *blob_len = new.len() as isize;
                    return Some(code::BUFFER_TOO_SMALL);
                }
                blob[..new.len()].copy_from_slice(&new);
                public_of(set, &seed, pk);
                *blob_len = f.generate_blob_len.unwrap_or(new.len() as isize);
                Some(code::OK)
            },
        )
    }

    pub(super) fn load(set: i32, blob: &[u8], pk: &mut [u8], detail: &mut i64) -> Option<i32> {
        with(
            |c| {
                c.load += 1;
                c.last_set = Some(set);
            },
            |f| {
                if f.no_shim {
                    return None;
                }
                if pk_len(set) != Some(pk.len()) || blob.is_empty() {
                    return Some(code::BAD_ARGUMENT);
                }
                *detail = 0;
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

    pub(super) fn sign(
        set: i32,
        blob: &[u8],
        msg: &[u8],
        ctx: &[u8],
        sig: &mut [u8],
        detail: &mut i64,
    ) -> Option<i32> {
        with(
            |c| {
                c.sign += 1;
                c.last_set = Some(set);
                c.last_ctx = Some(ctx.to_vec());
                c.last_msg_len = Some(msg.len());
            },
            |f| {
                if f.no_shim {
                    return None;
                }
                // The shim's order: the context length, then the arguments.
                if ctx.len() > 255 {
                    return Some(code::BAD_CONTEXT_LENGTH);
                }
                if sig_len(set) != Some(sig.len()) || blob.is_empty() {
                    return Some(code::BAD_ARGUMENT);
                }
                *detail = 0;
                if let Some(answer) = f.sign_answer {
                    return Some(answer);
                }
                let Some(seed) = seed_of(set, blob) else {
                    return Some(code::KEY_REJECTED);
                };
                let bytes = match software_sign(set, &seed, msg, ctx) {
                    Ok(bytes) => bytes,
                    Err(rc) => return Some(rc),
                };
                sig.copy_from_slice(&bytes);
                if f.sign_flip {
                    sig[0] ^= 1;
                }
                Some(code::OK)
            },
        )
    }

    #[test]
    fn refuses_flags_outside_the_allow_list() {
        let _guard = install(Fake::default());
        let mut pk = vec![0u8; 2592];
        let (mut blob, mut len, mut detail) = (vec![0u8; 64], 0isize, 0i64);
        for bad in [0u32, 1, 0x4000_0004, 0x4000_0011, 0xC000_0000] {
            assert_eq!(
                generate(87, bad, &mut blob, &mut len, &mut pk, &mut detail),
                Some(code::BAD_ACCESS_FLAGS)
            );
        }
        assert_eq!(calls().generate, 5);
    }

    #[test]
    fn refuses_any_blob_not_exactly_its_own() {
        let _guard = install(Fake::default());
        let seed = [7u8; SEED];
        let mut pk = vec![0u8; 2592];
        let mut sig = vec![0u8; 4627];
        let mut detail = 0;
        let good = blob_of(87, &seed);
        assert_eq!(load(87, &good, &mut pk, &mut detail), Some(code::OK));
        let mut shorter = good.clone();
        shorter.pop();
        let mut longer = good.clone();
        longer.push(0);
        let mut other_tag = good.clone();
        other_tag[0] ^= 1;
        let mut bad_blobs = vec![shorter, longer, other_tag, blob_of(65, &seed)];
        bad_blobs.push(good[..TAG.len() + 2].to_vec());
        for blob in &bad_blobs {
            assert_eq!(
                load(87, blob, &mut pk, &mut detail),
                Some(code::KEY_REJECTED)
            );
            assert_eq!(
                sign(87, blob, b"m", b"", &mut sig, &mut detail),
                Some(code::KEY_REJECTED)
            );
        }
        let mut pk65 = vec![0u8; 1952];
        assert_eq!(
            load(65, &good, &mut pk65, &mut detail),
            Some(code::KEY_REJECTED)
        );
    }
}

// ---- argument checks, called on the shim directly ------------------------------

/// Calls the ML-DSA shim's exported functions with arguments it must refuse
/// before any CryptoKit call, and pins the codes it returns for them. Only
/// null pointers and the parameter sets 0 and 44 are passed, and no status
/// function is called.
#[cfg(all(test, hiss_apple_shim))]
mod abi_pin {
    use std::ptr;

    use super::code;

    unsafe extern "C-unwind" {
        fn hiss_apple_mldsa_generate(
            set: i32,
            access_flags: u32,
            blob_out: *mut u8,
            blob_cap: isize,
            blob_len: *mut isize,
            pk_out: *mut u8,
            pk_len: isize,
            detail: *mut i64,
        ) -> i32;
        fn hiss_apple_mldsa_load(
            set: i32,
            blob: *const u8,
            blob_len: isize,
            pk_out: *mut u8,
            pk_len: isize,
            detail: *mut i64,
        ) -> i32;
        fn hiss_apple_mldsa_sign(
            set: i32,
            blob: *const u8,
            blob_len: isize,
            msg: *const u8,
            msg_len: isize,
            ctx: *const u8,
            ctx_len: isize,
            sig_out: *mut u8,
            sig_len: isize,
            detail: *mut i64,
        ) -> i32;
    }

    /// Parameter sets that name no CryptoKit type.
    const SETS: [i32; 2] = [0, 44];

    // Null pointers and sets 0 and 44 only: every call below returns before
    // CryptoKit.
    #[test]
    fn bad_arguments_return_before_cryptokit() {
        let accepted = super::fake::FLAGS;
        let refused: [u32; 4] = [0, 1, 0x4000_0004, 0xC000_0000];
        for set in SETS {
            // SAFETY: every pointer is null and every length is 0 or a
            // context length the shim checks before reading any pointer.
            unsafe {
                for flags in accepted {
                    assert_eq!(
                        hiss_apple_mldsa_generate(
                            set,
                            flags,
                            ptr::null_mut(),
                            0,
                            ptr::null_mut(),
                            ptr::null_mut(),
                            0,
                            ptr::null_mut()
                        ),
                        code::BAD_ARGUMENT,
                        "generate({set}, {flags:#x})"
                    );
                }
                for flags in refused {
                    assert_eq!(
                        hiss_apple_mldsa_generate(
                            set,
                            flags,
                            ptr::null_mut(),
                            0,
                            ptr::null_mut(),
                            ptr::null_mut(),
                            0,
                            ptr::null_mut()
                        ),
                        code::BAD_ACCESS_FLAGS,
                        "generate({set}, {flags:#x})"
                    );
                }
                for (ctx_len, want) in [
                    (256, code::BAD_CONTEXT_LENGTH),
                    (255, code::BAD_ARGUMENT),
                    (0, code::BAD_ARGUMENT),
                ] {
                    assert_eq!(
                        hiss_apple_mldsa_sign(
                            set,
                            ptr::null(),
                            0,
                            ptr::null(),
                            0,
                            ptr::null(),
                            ctx_len,
                            ptr::null_mut(),
                            0,
                            ptr::null_mut()
                        ),
                        want,
                        "sign({set}, ctx {ctx_len})"
                    );
                }
                assert_eq!(
                    hiss_apple_mldsa_load(set, ptr::null(), 0, ptr::null_mut(), 0, ptr::null_mut()),
                    code::BAD_ARGUMENT,
                    "load({set})"
                );
            }
        }
    }
}
