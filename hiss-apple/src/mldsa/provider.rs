//! The signer: [`CryptoKeyProvider`] and [`SigningProvider`], and their async
//! mirrors, for both parameter sets.

use std::fmt;

use hiss::curve::mldsa::{
    MlDsa65, MlDsa65PublicKey, MlDsa65Signature, MlDsa87, MlDsa87PublicKey, MlDsa87Signature,
    MlDsaContext,
};
use hiss::provider::{
    CryptoKeyProvider, CryptoKeyProviderAsync, MlDsaSigner, SigningProvider, SigningProviderAsync,
};
use hiss::rand_core::CryptoRng;

use crate::mldsa::ffi::{self, EnclaveHandle};
use crate::mldsa::key::Secret;
use crate::mldsa::owner::{self, OwnerCheck};
use crate::mldsa::{AppleMlDsa65PrivateKey, AppleMlDsa87PrivateKey, Error};
use crate::mlkem::{Policy, SoftwareReason, Unavailable};

hiss::mldsa_context! {
    /// The domain of the check signature that key generation and `check_*`
    /// make. Reserved for this crate: no caller domain may begin `hiss-apple/`.
    pub(crate) struct Check = b"hiss-apple/mldsa/check/v1";
}

/// The fixed message of the check signature.
const CHECK_MESSAGE: &[u8] = b"hiss-apple ML-DSA key check";

fn check_failed() -> Error {
    Error::MlDsa(hiss::curve::mldsa::Error::PairwiseConsistency)
}

/// A hiss [`SigningProvider`] for ML-DSA-87 and ML-DSA-65 whose keys live in
/// the Secure Enclave where the device has one available, and in software
/// only where the signer's [`Policy`] allows it. ML-DSA-87 is the recommended
/// set; ML-DSA-65 is a choice for a caller that pairs it with ML-KEM-768.
///
/// There is no default policy: build it with
/// [`with_policy`](Self::with_policy) or
/// [`with_owner_check`](Self::with_owner_check). For an identity, prefer
/// [`Policy::RequireEnclave`].
///
/// - **Key generation** (static and ephemeral alike: a signing key has no
///   ephemeral role). Under `PreferEnclave` and `RequireEnclave`, the signer
///   asks CryptoKit to generate the key in the Secure Enclave and to sign with
///   it there; the key makes one check signature, verified in software. Under `PreferEnclave` the key is generated in software
///   instead only when generation itself reports `OsTooOld`,
///   `NoSecureEnclave` or `UnsupportedTarget`; any other failure, the check
///   signature's included, is returned as an error. Under `SoftwareOnly` the
///   key is generated in software with no enclave call.
/// - **`public_key`, `sign` and the `check_*` methods** refuse a key whose
///   custody the policy does not accept, with [`Error::Policy`]:
///   `SoftwareOnly` refuses enclave keys and `RequireEnclave` refuses every
///   software key.
/// - **Randomness.** `R` serves software keys only: their generation and
///   their signatures. An enclave signature draws nothing from `R`.
///
/// An enclave operation is a synchronous request to a system service and can
/// block for an extended time; see the [module docs](crate::mldsa#blocking).
///
/// Not `Clone`. `Send` and `Sync` when `R` is `Send`. `Debug` prints the
/// policy and the owner check, nothing of `R`.
pub struct SecureEnclaveSigner<R> {
    inner: MlDsaSigner<R>,
    policy: Policy,
    owner_check: Option<OwnerCheck>,
}

impl<R> fmt::Debug for SecureEnclaveSigner<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecureEnclaveSigner")
            .field("policy", &self.policy)
            .field("owner_check", &self.owner_check)
            .finish_non_exhaustive()
    }
}

impl<R: CryptoRng> SecureEnclaveSigner<R> {
    /// A signer with `policy` and no owner check: its enclave keys are
    /// created with usage-only access control
    /// (`kSecAccessControlPrivateKeyUsage`, no user-presence, biometric or
    /// passcode requirement). `rng` serves software keys only.
    pub fn with_policy(rng: R, policy: Policy) -> Self {
        Self {
            inner: MlDsaSigner::new(rng),
            policy,
            owner_check: None,
        }
    }

    /// A signer whose policy is [`Policy::RequireEnclave`], and that asks
    /// CryptoKit to create every key it generates with `check` (see
    /// [`OwnerCheck`]). It never generates or accepts a software key.
    ///
    /// The owner check governs the keys this signer **generates**. The signer
    /// **accepts an enclave key that was created without one** (from an
    /// earlier enrolment, say): CryptoKit's API offers no way to read a key's
    /// access control back, so this crate cannot. Nobody can tell from a
    /// signature or a public key whether the key had an owner check; a
    /// relying party learns it only from the enrolling party's word.
    ///
    /// With an owner check, `generate` and every `check_*` make a signature
    /// and so are expected to ask the user (seen for `generate` and `sign`
    /// in runs by hand with `UserPresence`; this crate's automated tests
    /// never create such a key).
    pub fn with_owner_check(rng: R, check: OwnerCheck) -> Self {
        Self {
            inner: MlDsaSigner::new(rng),
            policy: Policy::RequireEnclave,
            owner_check: Some(check),
        }
    }

    /// Check a loaded ML-DSA-87 key: the policy, then one signature over a
    /// fixed message under this crate's own domain, verified with the key's
    /// public key. A mismatch is `Err(MlDsa(PairwiseConsistency))`. An
    /// enclave key's check makes one shim call (a reload, then a
    /// signature).
    pub fn check_mldsa87(&self, key: &AppleMlDsa87PrivateKey) -> Result<(), Error> {
        key.secret().allowed(self.policy)?;
        let signature = SigningProvider::<MlDsa87<Check>>::sign(self, key, CHECK_MESSAGE)?;
        if !key.public_key().verify(&signature, CHECK_MESSAGE) {
            return Err(check_failed());
        }
        Ok(())
    }

    /// [`check_mldsa87`](Self::check_mldsa87) for an ML-DSA-65 key.
    pub fn check_mldsa65(&self, key: &AppleMlDsa65PrivateKey) -> Result<(), Error> {
        key.secret().allowed(self.policy)?;
        let signature = SigningProvider::<MlDsa65<Check>>::sign(self, key, CHECK_MESSAGE)?;
        if !key.public_key().verify(&signature, CHECK_MESSAGE) {
            return Err(check_failed());
        }
        Ok(())
    }
}

impl<R> SecureEnclaveSigner<R> {
    /// The signer's policy.
    pub fn policy(&self) -> Policy {
        self.policy
    }

    /// The owner check this signer asks for when it generates a key, if it
    /// was built with [`with_owner_check`](SecureEnclaveSigner::with_owner_check).
    ///
    /// It governs generation only: the signer accepts an enclave key that was
    /// created without one, and CryptoKit's API offers no way to read a
    /// key's access control back, so this crate cannot.
    pub fn owner_check(&self) -> Option<OwnerCheck> {
        self.owner_check
    }
}

macro_rules! signer_impls {
    ($marker:ident, $key:ident, $set:ident, $public:ident, $signature:ident, $check:ident) => {
        impl<D: MlDsaContext, R: CryptoRng> CryptoKeyProvider<$marker<D>>
            for SecureEnclaveSigner<R>
        {
            type Error = Error;
            type PrivateKey = $key;

            /// The key's public key, if the policy accepts the key's custody.
            fn public_key(&self, key: &$key) -> Result<$public, Error> {
                key.secret().allowed(self.policy)?;
                Ok(key.public_key().clone())
            }

            /// See [`SecureEnclaveSigner`] and [`Policy`]. Never consults
            /// [`enclave_status`](crate::mldsa::enclave_status).
            fn generate_static_key(&mut self) -> Result<$key, Error> {
                let software = |inner: &mut MlDsaSigner<R>, reason| -> Result<$key, Error> {
                    let key = CryptoKeyProvider::<$marker<D>>::generate_static_key(inner)?;
                    Ok($key::software(key, reason))
                };
                match self.policy {
                    Policy::SoftwareOnly => software(&mut self.inner, SoftwareReason::Requested),
                    Policy::PreferEnclave | Policy::RequireEnclave => {
                        match EnclaveHandle::<ffi::$set>::generate(owner::flags(self.owner_check)) {
                            Ok((handle, public)) => {
                                let key = $key::enclave(handle, public);
                                // A failed check, `Unavailable` included, is
                                // returned as is: the key is dropped, and
                                // nothing falls back to software.
                                self.$check(&key)?;
                                Ok(key)
                            }
                            // The only causes that fall back to software:
                            // generation's own answer, under PreferEnclave.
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

            /// The same as `generate_static_key`: a signing key has no
            /// ephemeral role.
            fn generate_ephemeral_key(&mut self) -> Result<$key, Error> {
                CryptoKeyProvider::<$marker<D>>::generate_static_key(self)
            }
        }

        impl<D: MlDsaContext, R: CryptoRng> SigningProvider<$marker<D>> for SecureEnclaveSigner<R> {
            /// Sign `message` under the domain `D`, if the policy accepts the
            /// key's custody. An enclave key signs in the Secure Enclave: one
            /// shim call (a reload, then a signature), with `D`'s context
            /// passed on each call; a key is not bound to a domain. A
            /// software key signs with hiss's software ML-DSA, drawing from
            /// `R`.
            ///
            /// An owner check applies to the keys a signer **generates**.
            /// This signer **signs with an enclave key that was created
            /// without one** (from an earlier enrolment, say): CryptoKit's API
            /// offers no way to read a key's access control back, so this
            /// crate cannot. Nobody can tell from a signature or a public key
            /// whether the key had an owner check; a relying party learns it
            /// only from the enrolling party's word.
            fn sign(&self, key: &$key, message: &[u8]) -> Result<$signature<D>, Error> {
                key.secret().allowed(self.policy)?;
                match key.secret() {
                    Secret::Software(software, _) => Ok(SigningProvider::<$marker<D>>::sign(
                        &self.inner,
                        software,
                        message,
                    )?),
                    Secret::Enclave(handle) => {
                        let bytes = ffi::sign(handle, message, hiss::curve::mldsa::context::<D>())?;
                        Ok($signature::<D>::from_bytes(&bytes)?)
                    }
                }
            }
        }

        /// The work is done on the thread that polls the future, which
        /// resolves on the first poll.
        impl<D: MlDsaContext, R: CryptoRng + Send> CryptoKeyProviderAsync<$marker<D>>
            for SecureEnclaveSigner<R>
        {
            async fn generate_static_key_async(&mut self) -> Result<$key, Error> {
                CryptoKeyProvider::<$marker<D>>::generate_static_key(self)
            }

            async fn generate_ephemeral_key_async(&mut self) -> Result<$key, Error> {
                CryptoKeyProvider::<$marker<D>>::generate_ephemeral_key(self)
            }
        }

        /// The work is done on the thread that polls the future, which
        /// resolves on the first poll.
        impl<D: MlDsaContext, R: CryptoRng + Send> SigningProviderAsync<$marker<D>>
            for SecureEnclaveSigner<R>
        {
            async fn sign_async(&self, key: &$key, message: &[u8]) -> Result<$signature<D>, Error> {
                SigningProvider::<$marker<D>>::sign(self, key, message)
            }
        }
    };
}

signer_impls!(
    MlDsa87,
    AppleMlDsa87PrivateKey,
    Set87,
    MlDsa87PublicKey,
    MlDsa87Signature,
    check_mldsa87
);
signer_impls!(
    MlDsa65,
    AppleMlDsa65PrivateKey,
    Set65,
    MlDsa65PublicKey,
    MlDsa65Signature,
    check_mldsa65
);
