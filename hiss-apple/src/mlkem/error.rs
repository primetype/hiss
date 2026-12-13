//! Errors.

use crate::mlkem::Unavailable;
use crate::mlkem::ffi::Failure;
use crate::mlkem::record::RecordError;

/// The Secure Enclave operation that failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Operation {
    /// Key generation.
    Generate,
    /// Reloading a stored key.
    Load,
    /// Decapsulation.
    Decapsulate,
    /// ML-DSA signing: one shim call that reloads the key and signs.
    Sign,
}

/// How a Secure Enclave operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EnclaveFailure {
    /// The key's access control could not be created.
    AccessControl,
    /// CryptoKit could not generate a key.
    Generate,
    /// CryptoKit did not accept a stored key.
    KeyRejected,
    /// CryptoKit could not decapsulate.
    Decapsulate,
    /// CryptoKit returned a shared secret of the wrong length.
    BadSecretLength,
    /// CryptoKit returned a public key of the wrong length.
    BadPublicKeyLength,
    /// The key did not fit the buffer this crate provides.
    BufferTooSmall,
    /// The shim rejected an argument. For ML-DSA, `detail` 13 is a context
    /// longer than 255 bytes and `detail` 14 an access-control value the shim
    /// does not accept; this crate's typed API produces neither.
    BadArgument,
    /// The shim answered with a status code this crate does not know, or
    /// reported a blob length outside 1..=16384; `detail` carries that value.
    UnexpectedReply,
    /// CryptoKit could not sign (ML-DSA).
    Sign,
    /// CryptoKit returned a signature of the wrong length (ML-DSA); `detail`
    /// carries the length it returned.
    BadSignatureLength,
    /// An owner check (user presence, biometry or the device passcode) was
    /// canceled: by the user, by the system or by another authentication
    /// (ML-DSA). Classified from the codes the SDK declares; a prompt
    /// canceled by the user came back as this, observed on one Mac (Mac16,6,
    /// macOS 27.2.1). `detail` carries the code without its domain.
    OwnerCheckCanceled,
    /// An owner check failed: the user could not be authenticated (ML-DSA).
    /// Classified from the codes the SDK declares; not observed. `detail`
    /// carries the code without its domain.
    OwnerCheckFailed,
    /// The system could not run an authentication or interaction that the
    /// operation needed (ML-DSA): for example before the device's first unlock
    /// after boot (`errSecInteractionNotAllowed`), or with no passcode or
    /// biometry set up. It does not show that the key has an owner check: the
    /// classification runs for every key, and `errSecInteractionNotAllowed`
    /// can arise for a key created without one. Classified from the codes the
    /// SDK declares; not observed. `detail` carries the code without its
    /// domain.
    OwnerCheckUnavailable,
}

/// Errors from this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The Secure Enclave cannot be used.
    #[error("Secure Enclave unavailable: {0:?}")]
    Unavailable(Unavailable),
    /// A Secure Enclave operation failed.
    #[error("Secure Enclave {operation:?} failed: {failure:?} ({detail})")]
    Enclave {
        /// The operation.
        operation: Operation,
        /// How it failed.
        failure: EnclaveFailure,
        /// A diagnostic code from CryptoKit or the shim. Never show it to a peer.
        detail: i64,
    },
    /// The key's custody is not allowed by the provider's [`Policy`](crate::mlkem::Policy),
    /// or the key cannot be stored.
    #[error("key custody not allowed by the provider's policy")]
    Policy,
    /// A stored key record is malformed.
    #[error("malformed stored key record: {0:?}")]
    StoredKey(StoredKeyError),
    /// An error from hiss's ML-KEM, including a failed pairwise check.
    #[error(transparent)]
    MlKem(#[from] hiss::curve::mlkem::Error),
}

impl From<Failure> for Error {
    fn from(f: Failure) -> Self {
        match f {
            Failure::Unavailable(u) => Error::Unavailable(u),
            Failure::Enclave {
                operation,
                failure,
                detail,
            } => Error::Enclave {
                operation,
                failure,
                detail,
            },
        }
    }
}

impl From<RecordError<hiss::curve::mlkem::Error>> for Error {
    fn from(e: RecordError<hiss::curve::mlkem::Error>) -> Self {
        match e {
            RecordError::StoredKey(e) => Error::StoredKey(e),
            RecordError::Policy => Error::Policy,
            RecordError::Key(e) => Error::MlKem(e),
        }
    }
}

/// Why a stored key record was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoredKeyError {
    /// Shorter than the header, checksum and payload it must carry.
    Truncated,
    /// Not a record written by this crate.
    BadMagic,
    /// A record format version this crate does not know.
    UnknownVersion,
    /// A record for another algorithm or parameter set than the loader's
    /// (ML-KEM-768, ML-KEM-1024, ML-DSA-65 and ML-DSA-87 records are told
    /// apart by one header byte, checked before the custody, the payload and
    /// the checksum).
    WrongParameterSet,
    /// An unknown custody byte.
    UnknownCustody,
    /// An unknown software-reason byte, or a reason on an enclave record.
    UnknownReason,
    /// The checksum does not match the header and payload.
    ChecksumMismatch,
    /// Longer than the record format allows.
    TooLong,
}
