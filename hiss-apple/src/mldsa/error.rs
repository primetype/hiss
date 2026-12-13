//! Errors.

use crate::mlkem::ffi::Failure;
use crate::mlkem::record::RecordError;
use crate::mlkem::{EnclaveFailure, Operation, StoredKeyError, Unavailable};

/// Errors from [`hiss_apple::mldsa`](crate::mldsa).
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
    /// The key's custody is not allowed by the signer's
    /// [`Policy`](crate::mldsa::Policy).
    #[error("key custody not allowed by the signer's policy")]
    Policy,
    /// A stored key record is malformed, or is not a record of this
    /// parameter set.
    #[error("malformed stored key record: {0:?}")]
    StoredKey(StoredKeyError),
    /// An error from hiss's ML-DSA, including a failed check signature
    /// (`PairwiseConsistency`).
    #[error(transparent)]
    MlDsa(#[from] hiss::curve::mldsa::Error),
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

impl From<RecordError<hiss::curve::mldsa::Error>> for Error {
    fn from(e: RecordError<hiss::curve::mldsa::Error>) -> Self {
        match e {
            RecordError::StoredKey(e) => Error::StoredKey(e),
            RecordError::Policy => Error::Policy,
            RecordError::Key(e) => Error::MlDsa(e),
        }
    }
}
