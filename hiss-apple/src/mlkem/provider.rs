//! The provider: [`CryptoKeyProvider`] and [`KemProvider`] for both parameter sets.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use hiss::curve::mlkem::{
    MlKem768, MlKem768Ciphertext, MlKem768PublicKey, MlKem1024, MlKem1024Ciphertext,
    MlKem1024PublicKey,
};
use hiss::curve::{KemCurve, SharedSecret};
use hiss::provider::{CryptoKeyProvider, EphemeralOnly, KemProvider};
use hiss::rand_core::CryptoRng;

use crate::mlkem::ffi::{self, EnclaveHandle, ParamSet};
use crate::mlkem::key::Secret;
use crate::mlkem::{
    AppleMlKem768PrivateKey, AppleMlKem1024PrivateKey, Error, Policy, SoftwareReason, Unavailable,
};

static DECAPSULATION_FAILURES: AtomicU64 = AtomicU64::new(0);

/// Process-wide count of enclave decapsulations that returned an error,
/// including those made by the pairwise checks in key generation and
/// [`SecureEnclaveKem::check`].
///
/// A handshake reports an enclave decapsulation failure as
/// [`HandshakeError::Crypto`](hiss::noise::HandshakeError::Crypto), with this
/// crate's [`Error`] as its source. Wrapped in `hiss`'s `HedgedKem`, the
/// source is that wrapper's `HedgedKemError`, which holds this crate's
/// [`Error`] in its `Provider` variant; its `NotBound` variant is not an
/// enclave error and is not worth a retry. The counter remains as a diagnostic: it
/// also covers the pairwise checks, and errors an application discarded.
pub fn enclave_decapsulation_failures() -> u64 {
    DECAPSULATION_FAILURES.load(Ordering::Relaxed)
}

/// Decapsulate with an enclave key, counting failures.
fn enclave_decapsulate<S: ParamSet>(
    handle: &EnclaveHandle<S>,
    ct: &[u8],
) -> Result<SharedSecret<32>, Error> {
    ffi::decapsulate(handle, ct).inspect_err(|_| {
        DECAPSULATION_FAILURES.fetch_add(1, Ordering::Relaxed);
    })
}

fn pairwise_mismatch() -> Error {
    Error::MlKem(hiss::curve::mlkem::Error::PairwiseConsistency)
}

/// A hiss [`KemProvider`] for ML-KEM-768 and ML-KEM-1024 whose static keys
/// live in the Secure Enclave where the device has one available, and in
/// software otherwise, as its [`Policy`] decides.
///
/// - **Static keys** (`generate_static_key`): under `PreferEnclave` and
///   `RequireEnclave`, generated in the Secure Enclave and given a pairwise
///   check (one encapsulation, one enclave decapsulation). Under
///   `PreferEnclave` the key is generated in software instead when generation
///   reports `OsTooOld`, `NoSecureEnclave` or `UnsupportedTarget`; any other
///   failure, `EnclaveUnreachable` included, is returned as an error.
/// - **Ephemeral keys and encapsulation** are always software.
/// - **`public_key` and `decapsulate`** refuse a key whose custody the policy
///   does not accept, with [`Error::Policy`]. hiss calls `public_key` when a
///   handshake role is constructed, so a refused static fails there.
///
/// An enclave operation is a synchronous request to a system service and can
/// block for an extended time. In pqIK, every message 1 costs one enclave
/// decapsulation before the initiator is authenticated: rate-limit per source
/// and globally before reading it, cap handshakes in flight, give each
/// handshake its own deadline, and run enclave work on a bounded worker pool,
/// never on the iOS main thread.
#[derive(Clone)]
pub struct SecureEnclaveKem<R> {
    inner: EphemeralOnly<R>,
    policy: Policy,
}

impl<R> fmt::Debug for SecureEnclaveKem<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureEnclaveKem")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl<R> SecureEnclaveKem<R> {
    /// A provider with [`Policy::PreferEnclave`]. `rng` drives every software
    /// operation (ephemeral keys, encapsulation, software static keys).
    pub fn new(rng: R) -> Self {
        Self::with_policy(rng, Policy::PreferEnclave)
    }

    /// A provider with `policy`.
    pub fn with_policy(rng: R, policy: Policy) -> Self {
        Self {
            inner: EphemeralOnly::new(rng),
            policy,
        }
    }

    /// The provider's policy.
    pub fn policy(&self) -> Policy {
        self.policy
    }
}

impl<R: CryptoRng> SecureEnclaveKem<R> {
    /// Pairwise check of a loaded static, e.g. `check::<MlKem768>(&key)`:
    /// `public_key` (policy-checked), encapsulate to it, decapsulate, compare.
    /// A mismatch is `Err(MlKem(PairwiseConsistency))`.
    ///
    /// Returns the error itself; a handshake reports the same failure as
    /// [`HandshakeError::Crypto`](hiss::noise::HandshakeError::Crypto) with
    /// this crate's [`Error`] as its source. Wrapped in `hiss`'s `HedgedKem`,
    /// the source is that wrapper's `HedgedKemError`, which holds this
    /// crate's [`Error`] in its `Provider` variant; its `NotBound` variant is
    /// not an enclave error and is not worth a retry. An enclave key's check
    /// makes one enclave request.
    pub fn check<C: KemCurve>(
        &mut self,
        key: &<Self as CryptoKeyProvider<C>>::PrivateKey,
    ) -> Result<(), Error>
    where
        Self: KemProvider<C, Error = Error>,
    {
        let public = CryptoKeyProvider::<C>::public_key(self, key)?;
        let (ct, sent) = KemProvider::<C>::encapsulate(self, &public)?;
        let got = KemProvider::<C>::decapsulate(self, key, &ct)?;
        if sent.as_ref() != got.as_ref() {
            return Err(pairwise_mismatch());
        }
        Ok(())
    }
}

macro_rules! provider_impls {
    ($marker:ident, $key:ident, $set:ident, $public:ident, $ct:ident) => {
        impl<R: CryptoRng> CryptoKeyProvider<$marker> for SecureEnclaveKem<R> {
            type Error = Error;
            type PrivateKey = $key;

            /// The key's public key, if the policy accepts the key's custody.
            fn public_key(&self, key: &$key) -> Result<$public, Error> {
                key.secret().allowed(self.policy)?;
                Ok(key.public_key().clone())
            }

            /// See [`SecureEnclaveKem`] and [`Policy`]. Never consults
            /// [`enclave_status`](crate::mlkem::enclave_status).
            fn generate_static_key(&mut self) -> Result<$key, Error> {
                let software = |inner: &mut EphemeralOnly<R>, reason| -> Result<$key, Error> {
                    let key = CryptoKeyProvider::<$marker>::generate_static_key(inner)?;
                    Ok($key::software(key, reason))
                };
                match self.policy {
                    Policy::SoftwareOnly => software(&mut self.inner, SoftwareReason::Requested),
                    Policy::PreferEnclave | Policy::RequireEnclave => {
                        match EnclaveHandle::<ffi::$set>::generate() {
                            Ok((handle, public)) => {
                                let (ct, sent) =
                                    KemProvider::<$marker>::encapsulate(&mut self.inner, &public)?;
                                let got = enclave_decapsulate(&handle, ct.as_ref())?;
                                if sent.as_ref() != got.as_ref() {
                                    return Err(pairwise_mismatch());
                                }
                                Ok($key::enclave(handle, public))
                            }
                            // The only causes that fall back to software.
                            Err(Error::Unavailable(
                                u @ (Unavailable::OsTooOld
                                | Unavailable::NoSecureEnclave
                                | Unavailable::UnsupportedTarget),
                            )) if self.policy == Policy::PreferEnclave => {
                                software(&mut self.inner, SoftwareReason::Fallback(u))
                            }
                            Err(e) => Err(e),
                        }
                    }
                }
            }

            /// Always software, custody `Software(Ephemeral)`.
            fn generate_ephemeral_key(&mut self) -> Result<$key, Error> {
                let key = CryptoKeyProvider::<$marker>::generate_ephemeral_key(&mut self.inner)?;
                Ok($key::software(key, SoftwareReason::Ephemeral))
            }
        }

        impl<R: CryptoRng> KemProvider<$marker> for SecureEnclaveKem<R> {
            /// Always software.
            fn encapsulate(&mut self, peer: &$public) -> Result<($ct, SharedSecret<32>), Error> {
                Ok(KemProvider::<$marker>::encapsulate(&mut self.inner, peer)?)
            }

            /// In the Secure Enclave for an enclave key, in software otherwise,
            /// if the policy accepts the key's custody.
            fn decapsulate(&self, key: &$key, ct: &$ct) -> Result<SharedSecret<32>, Error> {
                key.secret().allowed(self.policy)?;
                match key.secret() {
                    Secret::Software(software, _) => Ok(KemProvider::<$marker>::decapsulate(
                        &self.inner,
                        software,
                        ct,
                    )?),
                    Secret::Enclave(handle) => enclave_decapsulate(handle, ct.as_ref()),
                }
            }
        }
    };
}

provider_impls!(
    MlKem768,
    AppleMlKem768PrivateKey,
    Set768,
    MlKem768PublicKey,
    MlKem768Ciphertext
);
provider_impls!(
    MlKem1024,
    AppleMlKem1024PrivateKey,
    Set1024,
    MlKem1024PublicKey,
    MlKem1024Ciphertext
);
