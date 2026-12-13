//! Static ML-DSA signing keys in the Secure Enclave on macOS and iOS 26 or
//! later, with hiss's software ML-DSA where there is none and the caller's
//! policy allows it.
//!
//! [`SecureEnclaveSigner`] is a hiss
//! [`SigningProvider`](hiss::provider::SigningProvider) for
//! [`MlDsa87`](hiss::curve::mldsa::MlDsa87) and
//! [`MlDsa65`](hiss::curve::mldsa::MlDsa65) under every signing domain.
//! **ML-DSA-87 is the recommended parameter set.** ML-DSA-65 is a choice for a
//! caller that pairs it with ML-KEM-768; it is not recommended. Each key,
//! [`AppleMlDsa87PrivateKey`] or [`AppleMlDsa65PrivateKey`], reports its
//! [`Custody`].
//!
//! The policy, custody, status and record types are the same types as in
//! [`mlkem`](crate::mlkem), re-exported here: one record format and one
//! keychain helper hold both kinds of key, and a record of one kind is
//! refused by the other's loader.
//!
//! # Policy
//!
//! The signer has no default policy: build it with
//! [`SecureEnclaveSigner::with_policy`] or
//! [`SecureEnclaveSigner::with_owner_check`], and use the same policy at
//! enrolment and at every start-up. **For an identity, prefer
//! [`Policy::RequireEnclave`].** Under `PreferEnclave` a key can be a
//! software key whose record is the plaintext seed, so check `custody()`.
//!
//! Key generation alone decides when to fall back (it never consults
//! [`enclave_status`]):
//!
//! | Key generation reports | `PreferEnclave` | `RequireEnclave` | `SoftwareOnly` |
//! |---|---|---|---|
//! | success | enclave key, after a check signature | enclave key, after a check signature | software key, no enclave call |
//! | `OsTooOld`, `NoSecureEnclave`, `UnsupportedTarget` | software key, `Software(Fallback(_))` | `Err(Unavailable(_))` | — |
//! | `EnclaveUnreachable` | `Err(Unavailable(EnclaveUnreachable))` | the same | — |
//! | any other enclave failure, or a failed check signature | `Err(..)` | the same | — |
//!
//! A signing key has no ephemeral role: `generate_ephemeral_key` is
//! `generate_static_key`. `RequireEnclave` refuses every software key at
//! `public_key`, `sign` and the `check_*` methods (ML-KEM's exception for
//! ephemeral keys does not exist here), and `SoftwareOnly` refuses every
//! enclave key.
//!
//! # Randomness
//!
//! An enclave signature draws nothing from the signer's `R`; `R` serves
//! software keys only. Whether the enclave's signing is FIPS 204's hedged
//! variant is not known. Two signatures of one message differed, observed on
//! one Mac (Mac16,6, macOS 27.2.1), in one run; that does not show the hedged
//! variant.
//!
//! # Keys and domains
//!
//! The enclave is given the context with each call, and a key is not bound to
//! a domain. Anything that holds the key, or its record on that device, can
//! sign under any domain, `NoContext` included. For a key without an owner
//! check, it can do so without the owner being asked.
//!
//! The key record is bound to the device, not to the app: another process of
//! the same user that obtains a copy can use it. Keep it in the keychain under
//! your access group (`keychain`). Apple states that a Secure Enclave key
//! cannot be used on another device. This crate has not tested it.
//!
//! # Owner check
//!
//! A signer built with [`with_policy`](SecureEnclaveSigner::with_policy)
//! asks CryptoKit to create its enclave keys with usage-only access control:
//! `kSecAccessControlPrivateKeyUsage` under
//! `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, with no user-presence,
//! biometric or passcode requirement.
//!
//! A signer built with
//! [`with_owner_check`](SecureEnclaveSigner::with_owner_check) has the policy
//! `RequireEnclave`, and asks CryptoKit to create each key it generates with
//! `kSecAccessControlPrivateKeyUsage` and the [`OwnerCheck`]'s flag, under
//! `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`; it never passes an
//! authentication context. [`OwnerCheck`] quotes the Security framework's
//! description of each flag. In runs by hand with `UserPresence`, on one
//! Mac (Mac16,6, macOS 27.2.1), the system asked for the account password
//! once at generation and once at each signature, a reloaded key's included.
//! Nothing else about what CryptoKit asks the user, or when, is verified by
//! this crate: its automated tests never create such a key.
//! With `BiometryCurrentSet`, Security says the item is invalidated when
//! biometry changes; the identity is then lost: re-enrol, as for a lost
//! device.
//!
//! The owner check governs the keys the signer **generates**. The signer
//! **accepts an enclave key that was created without one** (from an earlier
//! enrolment, say): CryptoKit's API offers no way to read a key's access
//! control back, so this crate cannot. Nobody can tell from a signature or a
//! public key whether the key had an owner check; a relying party learns it
//! only from the enrolling party's word.
//!
//! Failures an owner check can cause are
//! [`EnclaveFailure::OwnerCheckCanceled`],
//! [`EnclaveFailure::OwnerCheckFailed`] and
//! [`EnclaveFailure::OwnerCheckUnavailable`]. `OwnerCheckUnavailable` means
//! the system could not run an authentication or interaction the operation
//! needed; it does not show that the key has an owner check (the
//! classification runs for every key, and `errSecInteractionNotAllowed` can
//! arise for a key created without one, before the device's first unlock
//! after boot). All three are classified from the codes the SDK declares.
//! Only one was observed: a prompt canceled by the user came back as
//! `OwnerCheckCanceled`, on one Mac (Mac16,6, macOS 27.2.1). `detail` carries
//! the code without its domain.
//!
//! ```rust,no_run
//! use hiss::curve::mldsa::MlDsa87;
//! use hiss::provider::ProviderExt;
//! use hiss_apple::mldsa::{
//!     AppleMlDsa87PrivateKey, EnclaveFailure, Error, OwnerCheck, SecureEnclaveSigner,
//! };
//!
//! hiss::mldsa_context! { pub struct Release = b"example.org/release/v1"; }
//!
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // Policy `RequireEnclave`; the key is created with user presence.
//!     let mut signer = SecureEnclaveSigner::with_owner_check(rand::rng(), OwnerCheck::UserPresence);
//!     // Generation makes a check signature, so it is expected to ask the user.
//!     let key: AppleMlDsa87PrivateKey = match signer.generate::<MlDsa87<Release>>() {
//!         Ok(key) => key,
//!         Err(Error::Enclave { failure: EnclaveFailure::OwnerCheckCanceled, .. }) => {
//!             eprintln!("enrolment canceled");
//!             return Ok(());
//!         }
//!         Err(e) => return Err(e.into()),
//!     };
//!     let _record = key.to_stored()?;
//!     Ok(())
//! }
//! ```
//!
//! # Start-up
//!
//! At enrolment, keep the public key and the record's fingerprint
//! ([`StoredKey::fingerprint`]) in the app's configuration, where whoever can
//! write the record cannot write. At start-up:
//!
//! 1. compare the fingerprint of the record you read with the pinned value
//!    **before** `from_stored`, so a rewritten record is never loaded (for
//!    bytes read from a file, [`StoredKey::from_bytes`] gives the value to
//!    call `fingerprint()` on);
//! 2. `from_stored(bytes, POLICY)`, which verifies that the record matches its
//!    fingerprint;
//! 3. compare `public_key()` with the pinned public key;
//! 4. [`check_mldsa87`](SecureEnclaveSigner::check_mldsa87) (or
//!    [`check_mldsa65`](SecureEnclaveSigner::check_mldsa65)) makes one
//!    signature and verifies it.
//!
//! For an owner-checked key, `generate` and every `check_*` make a signature
//! and so are expected to ask the user.
//!
//! # Blocking
//!
//! An enclave operation is a synchronous request to a system service and can
//! block for an extended time. For keys created with an owner check, the
//! Security framework says that operations on keys protected by access
//! control "can block the execution because of UI which can appear to satisfy
//! the access control conditions". Never call [`enclave_status`],
//! `generate`, `from_stored`, `sign` or a `check_*` method on the iOS main
//! thread; run them on a bounded worker pool.
//!
//! The async mirrors (`CryptoKeyProviderAsync`, `SigningProviderAsync`) do the
//! work on whatever thread polls them and resolve on the first poll; they
//! never suspend. For an owner-checked key that is expected to be as long as
//! the prompt is up. On an executor that must not block, wrap them in what
//! your runtime provides (`spawn_blocking`, a dedicated thread).
//!
//! Concurrency, as advice: for ML-KEM decapsulation, the Secure Enclave was
//! measured to serve one request at a time for the whole device (see the
//! crate README); concurrent ML-DSA requests have not been measured. Cap the
//! signatures in flight.
//!
//! # Public keys
//!
//! No ML-DSA key implements hiss's `SecretKey`, so `ProviderExt::public` does
//! not apply. Use [`AppleMlDsa87PrivateKey::public_key`] (not checked against
//! any policy) or `CryptoKeyProvider::<MlDsa87<D>>::public_key(&signer, &key)`
//! (policy-checked).
//!
//! # What this module does not claim
//!
//! - It makes no timing or constant-time statement about ML-DSA, in the
//!   enclave or in software.
//! - That a key is generated in the Secure Enclave and signs there is what
//!   CryptoKit's API is declared to do; this crate holds the handle CryptoKit
//!   returns.
//! - Sizes and behaviours of the enclave path were observed on one Mac
//!   (Mac16,6, macOS 27.2.1): public keys of 2592 (ML-DSA-87) and 1952
//!   (ML-DSA-65) bytes, signatures of 4627 and 3309 bytes, contexts of 0, 18
//!   and 255 bytes, messages of 0 and 8192 bytes.
//!
//! # Example
//!
//! Enrolment and start-up, in the order above. `no_run`: executing it needs a
//! Secure Enclave, as `RequireEnclave` never gives a software key.
//!
//! ```rust,no_run
//! use hiss::curve::mldsa::MlDsa87;
//! use hiss::provider::{ProviderExt, SigningProvider};
//! use hiss_apple::mldsa::{AppleMlDsa87PrivateKey, Custody, Policy, SecureEnclaveSigner, StoredKey};
//!
//! hiss::mldsa_context! { pub struct Release = b"example.org/release/v1"; }
//! type Scheme = MlDsa87<Release>;
//!
//! /// Fixed by the deployment, never read from a record.
//! const POLICY: Policy = Policy::RequireEnclave;
//!
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // ---- Enrolment, once. --------------------------------------------------
//!     let mut signer = SecureEnclaveSigner::with_policy(rand::rng(), POLICY);
//!     let key: AppleMlDsa87PrivateKey = signer.generate::<Scheme>()?;
//!     assert_eq!(key.custody(), Custody::SecureEnclave); // RequireEnclave: never software
//!     let record = key.to_stored()?;
//!     let (pinned_public, pinned_fingerprint) = (key.public_key().clone(), record.fingerprint());
//!     // ... store `record` (`keychain::KeychainSlot` on Apple platforms); keep the
//!     // pinned values where whoever writes the record cannot ...
//!
//!     // ---- Start-up: the fingerprint BEFORE from_stored, then the public key.
//!     let bytes: Vec<u8> = record.as_bytes().to_vec();
//!     if StoredKey::from_bytes(bytes.clone()).fingerprint() != pinned_fingerprint {
//!         return Err("stored key does not match the enrolled identity".into());
//!     }
//!     let key = AppleMlDsa87PrivateKey::from_stored(&bytes, POLICY)?;
//!     if key.public_key() != &pinned_public {
//!         return Err("stored key does not match the enrolled identity".into());
//!     }
//!     signer.check_mldsa87(&key)?;
//!
//!     let signature = SigningProvider::<Scheme>::sign(&signer, &key, b"manifest bytes")?;
//!     assert!(pinned_public.verify(&signature, b"manifest bytes"));
//!     Ok(())
//! }
//! ```

mod error;
pub(crate) mod ffi;
mod key;
mod owner;
pub(crate) mod provider;

pub use crate::mlkem::{
    Custody, EnclaveFailure, EnclaveStatus, Operation, Policy, SoftwareReason, StoredKey,
    StoredKeyError, Unavailable,
};
pub use error::Error;
pub use key::{AppleMlDsa65PrivateKey, AppleMlDsa87PrivateKey};
pub use owner::OwnerCheck;
pub use provider::SecureEnclaveSigner;

/// Keychain storage for ML-DSA key records (macOS and iOS).
///
/// The same [`KeychainSlot`](keychain::KeychainSlot) as
/// [`mlkem::keychain`](crate::mlkem::keychain), with its ML-DSA slots:
/// [`new_mldsa87`](keychain::KeychainSlot::new_mldsa87) (service
/// `{namespace}.mldsa87`) and
/// [`new_mldsa65`](keychain::KeychainSlot::new_mldsa65) (service
/// `{namespace}.mldsa65`), account `static-key`, in the Data Protection
/// Keychain (`AfterFirstUnlockThisDeviceOnly`, not synchronised). An ML-KEM
/// key and an ML-DSA key under one namespace are two items. `store` refuses a
/// record of another algorithm or parameter set than the slot's before any
/// keychain call.
///
/// It needs the entitlement described in
/// [`mlkem::keychain`](crate::mlkem::keychain#entitlements); without it,
/// `load` can return `Ok(None)` as if the slot were empty.
///
/// # Example
///
/// Enrolment, then start-up in the order of the
/// [module docs](crate::mldsa#start-up).
///
/// ```no_run
/// use hiss::curve::mldsa::MlDsa87;
/// use hiss::provider::ProviderExt;
/// use hiss_apple::mldsa::keychain::KeychainSlot;
/// use hiss_apple::mldsa::{AppleMlDsa87PrivateKey, Policy, SecureEnclaveSigner};
///
/// hiss::mldsa_context! { pub struct Release = b"example.org/release/v1"; }
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// const POLICY: Policy = Policy::RequireEnclave;
/// let slot = KeychainSlot::new_mldsa87("com.example.app");
/// let signer = &mut SecureEnclaveSigner::with_policy(rand::rng(), POLICY);
///
/// // Enrolment: store the record; pin its fingerprint and the public key.
/// let key: AppleMlDsa87PrivateKey = signer.generate::<MlDsa87<Release>>()?;
/// let record = key.to_stored()?;
/// slot.store(&record)?;
/// let (pinned_fingerprint, pinned_public) = (record.fingerprint(), key.public_key().clone());
///
/// // Start-up: compare the fingerprint before loading, then the public key.
/// let record = slot.load()?.ok_or("not enrolled")?;
/// if record.fingerprint() != pinned_fingerprint {
///     return Err("stored key does not match the enrolled identity".into());
/// }
/// let key = AppleMlDsa87PrivateKey::from_stored(record.as_bytes(), POLICY)?;
/// if key.public_key() != &pinned_public {
///     return Err("stored key does not match the enrolled identity".into());
/// }
/// signer.check_mldsa87(&key)?;
/// # Ok(())
/// # }
/// ```
#[cfg(any(target_os = "macos", target_os = "ios"))]
#[cfg_attr(docsrs, doc(cfg(any(target_os = "macos", target_os = "ios"))))]
pub mod keychain {
    pub use crate::mlkem::keychain::{KeychainError, KeychainSlot};
}

/// Diagnostic only: what CryptoKit reports right now, through the ML-DSA
/// shim. Key generation does not consult it. Each call is a synchronous
/// request to a system service and can block for an extended time if that
/// service is unwell. Do not call it per signature or on the main thread.
pub fn enclave_status() -> EnclaveStatus {
    ffi::status()
}

#[cfg(test)]
mod tests;
