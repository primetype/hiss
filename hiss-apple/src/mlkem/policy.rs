//! Availability, custody and policy.

/// Why the Secure Enclave cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unavailable {
    /// The OS is older than macOS/iOS 26, which CryptoKit's Secure Enclave
    /// ML-KEM and ML-DSA APIs need.
    OsTooOld,
    /// CryptoKit reported no Secure Enclave available to this process, on
    /// hardware the crate cannot confirm has one (a virtual machine, the iOS
    /// simulator, an Intel Mac).
    NoSecureEnclave,
    /// CryptoKit reported no Secure Enclave available to this process on
    /// hardware that has one (an iOS device; an Apple-silicon Mac that is not a
    /// virtual machine). Usually the system token service could not be reached;
    /// that may be transient, or persistent for a process that cannot reach it.
    /// [`Policy::PreferEnclave`] does not fall back on this.
    EnclaveUnreachable,
    /// Built without the shim: non-Apple target, Mac Catalyst, arm64e, a
    /// build-script override, or `DOCS_RS`.
    UnsupportedTarget,
}

/// What CryptoKit reports about the Secure Enclave, from
/// [`mlkem::enclave_status`](crate::mlkem::enclave_status) or
/// [`mldsa::enclave_status`](crate::mldsa::enclave_status).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EnclaveStatus {
    /// CryptoKit reports a Secure Enclave available to this process.
    Available,
    /// It does not, for this reason.
    Unavailable(Unavailable),
}

/// Why a key is held in software.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SoftwareReason {
    /// Generated under [`Policy::SoftwareOnly`].
    Requested,
    /// Generated under [`Policy::PreferEnclave`] after key generation reported
    /// [`Unavailable::OsTooOld`], [`Unavailable::NoSecureEnclave`] or
    /// [`Unavailable::UnsupportedTarget`].
    Fallback(Unavailable),
    /// Wrapped from an existing hiss software key with `from_software`.
    Imported,
    /// A handshake ephemeral key. hiss never persists these, and `to_stored`
    /// refuses them.
    Ephemeral,
}

/// Where a key's secret lives. Fixed when the key value is created.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Custody {
    /// The secret is held by the Secure Enclave and cannot be exported.
    SecureEnclave,
    /// The secret is held in process memory by hiss's software
    /// implementation (ML-KEM or ML-DSA).
    Software(SoftwareReason),
}

/// Which custody a [`SecureEnclaveKem`](crate::mlkem::SecureEnclaveKem) or a
/// [`SecureEnclaveSigner`](crate::mldsa::SecureEnclaveSigner) generates and
/// accepts. (`PreferEnclave` is the default of `SecureEnclaveKem::new`; the
/// signer has no default and is always built with an explicit policy.)
///
/// Choose it once per deployment and use the same value at enrolment and at
/// every start-up; never derive it from a stored record or from
/// [`enclave_status`](crate::mlkem::enclave_status).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Policy {
    /// Generate static keys in the Secure Enclave, and fall back to software
    /// only when key generation reports [`Unavailable::OsTooOld`],
    /// [`Unavailable::NoSecureEnclave`] or [`Unavailable::UnsupportedTarget`].
    /// Any other failure is returned as an error. Keys of either custody are
    /// accepted.
    #[default]
    PreferEnclave,
    /// Static keys must be enclave keys.
    ///
    /// ML-KEM: keys whose custody is `Software(Ephemeral)` pass, because hiss
    /// passes its handshake ephemerals through the same provider: a key from
    /// `generate_ephemeral` used as a static therefore also passes. Do not do
    /// that; `to_stored` refuses it.
    ///
    /// ML-DSA has no such exception: every software key is refused.
    RequireEnclave,
    /// Generate and accept software keys only; enclave keys are refused, and
    /// no Secure Enclave call is made.
    SoftwareOnly,
}
