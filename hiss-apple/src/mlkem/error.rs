//! Errors.

use crate::mlkem::Unavailable;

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
    /// The shim rejected an argument.
    BadArgument,
    /// The shim answered with a status code this crate does not know, or
    /// reported a blob length outside 1..=16384; `detail` carries that value.
    UnexpectedReply,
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
    /// A record for the other ML-KEM parameter set.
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
