//! Secure Enclave custody of hiss's static ML-KEM keys on macOS and iOS, with
//! a software fallback.
//!
//! [`SecureEnclaveKem`] is a hiss [`KemProvider`](hiss::provider::KemProvider)
//! for ML-KEM-768 and ML-KEM-1024. On macOS and iOS 26 or later it keeps a
//! party's **static** key in the Secure Enclave through CryptoKit:
//! decapsulation with that key runs inside the Secure Enclave and the key
//! cannot be exported. Ephemeral keys and encapsulation stay in software.
//! Where the device has no Secure Enclave available, static keys fall back to
//! hiss's software ML-KEM, and each key reports its [`Custody`].
//!
//! Enclave keys are created with usage-only access control
//! (`AfterFirstUnlockThisDeviceOnly`, no user-presence requirement), so using
//! one never raises a password or biometric prompt.
//!
//! # Fallback
//!
//! The [`Policy`] decides, and key generation alone decides when to fall back
//! (it never consults [`enclave_status`]):
//!
//! | Key generation reports | `PreferEnclave` (default) | `RequireEnclave` | `SoftwareOnly` |
//! |---|---|---|---|
//! | success | enclave key, after a pairwise check | enclave key | software key, no enclave call |
//! | `OsTooOld`, `NoSecureEnclave`, `UnsupportedTarget` | software key, `Software(Fallback(_))` | `Err(Unavailable(_))` | — |
//! | `EnclaveUnreachable` | `Err(Unavailable(EnclaveUnreachable))` | the same | — |
//! | any other enclave failure | `Err(Enclave { .. })` | the same | — |
//!
//! Fallback happens only at generation. A stored enclave record that cannot
//! be loaded is an error, never a new software key. Non-Apple targets build
//! the same API, minus the keychain helper, with software custody only.
//!
//! # Persistence
//!
//! `to_stored` and `from_stored` convert a key to and from a [`StoredKey`]
//! record. A software record is the plaintext seed: treat it as the secret
//! key. On Apple platforms, keep records with the keychain helper,
//! `keychain::KeychainSlot`, where only your app can write them. The checksum
//! a record carries detects damage, not tampering: pin the enrolled public key
//! and [`StoredKey::fingerprint`], and compare both at start-up, as the
//! example below does.
//!
//! # Blocking
//!
//! An enclave operation is a synchronous request to a system service and can
//! block for an extended time. Do not call [`enclave_status`], `from_stored`,
//! [`SecureEnclaveKem::check`] or a responder read on the iOS main thread; run
//! them on a bounded worker pool with a per-handshake deadline.
//!
//! # Example
//!
//! Enrolment, start-up and one pqIK handshake. It runs on any platform: in the
//! Secure Enclave, or in software where none is available.
//!
//! ```rust
//! use hiss::noise::{Blake2b, ChaChaPoly, HandshakeError, MlKem768};
//! use hiss::provider::{EphemeralOnly, ProviderExt};
//! use hiss_apple::mlkem::{
//!     AppleMlKem768PrivateKey, Custody, Error, Operation, Policy, SecureEnclaveKem, Unavailable,
//! };
//!
//! hiss::noise! {
//!     pub PqIK as "pqIK"<MlKem768, ChaChaPoly, Blake2b> {
//!         <- s
//!         ...
//!         -> skem, e, s
//!         <- ekem, skem
//!     }
//! }
//!
//! /// Fixed by the deployment, never read from a record: the same value at
//! /// enrolment and at every start-up. Use `RequireEnclave` where every device is
//! /// known to have a Secure Enclave.
//! const KEM_POLICY: Policy = Policy::PreferEnclave;
//!
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // ---- Enrolment, once. --------------------------------------------------
//!     let key: AppleMlKem768PrivateKey =
//!         match SecureEnclaveKem::with_policy(rand::rng(), KEM_POLICY).generate::<MlKem768>() {
//!             Ok(key) => key,
//!             // The device has a Secure Enclave but it cannot be used right now.
//!             // Retry later, or enrol deliberately with `Policy::SoftwareOnly`.
//!             Err(e @ (Error::Unavailable(Unavailable::EnclaveUnreachable)
//!                    | Error::Enclave { operation: Operation::Generate, .. })) => {
//!                 eprintln!("cannot enrol now: {e}");
//!                 return Ok(());
//!             }
//!             Err(e) => return Err(e.into()),
//!         };
//!     if let Custody::Software(why) = key.custody() {
//!         eprintln!("ML-KEM static key is in software: {why:?}");
//!     }
//!     // Store the record where only this app can write (`keychain::KeychainSlot`
//!     // on Apple platforms). Publish the public key to peers. Keep the public
//!     // key and the record's fingerprint in the app's configuration.
//!     let record = key.to_stored()?;
//!     let enrolled_public = key.public_key().clone();
//!     let enrolled_fingerprint = record.fingerprint();
//!     drop(key);
//!     // The client's static key, generated on the client; its public key reaches
//!     // the server out of band and is kept in the server's list of enrolled clients.
//!     let mut client_keys = EphemeralOnly::new(rand::rng());
//!     let client = client_keys.generate::<MlKem768>()?;
//!     let enrolled_clients = [client_keys.public(&client)?];
//!
//!     // ---- Start-up: only the record, the deployment's policy, the pinned values.
//!     // Compare the record's fingerprint before loading it, so a rewritten record
//!     // is never loaded; `from_stored` then verifies the fingerprint matches the
//!     // record. (A key loaded from bytes you hold only as a slice can be checked
//!     // after loading instead, with `server.to_stored()?.fingerprint()`.)
//!     if record.fingerprint() != enrolled_fingerprint {
//!         return Err("stored key does not match the enrolled identity".into());
//!     }
//!     let server = AppleMlKem768PrivateKey::from_stored(record.as_bytes(), KEM_POLICY)?;
//!     if server.public_key().as_ref() != enrolled_public.as_ref() {
//!         return Err("stored key does not match the enrolled identity".into());
//!     }
//!     SecureEnclaveKem::with_policy(rand::rng(), KEM_POLICY).check::<MlKem768>(&server)?;
//!
//!     // ---- Per connection. Rate-limit BEFORE reading message 1: it costs one
//!     // enclave decapsulation. Keep this off the main thread.
//!     let (msg1, initiator) =
//!         PqIK::initiator(EphemeralOnly::new(rand::rng()), b"prologue", server.public_key().clone())
//!             .write_message_1(client)?;
//!     let responder = PqIK::responder(
//!         SecureEnclaveKem::with_policy(rand::rng(), KEM_POLICY), b"prologue", server.duplicate(),
//!     )?
//!     // Your trust policy goes here: a hook that returns `Ok(())` for every claim
//!     // accepts ANY initiator. The key is only a claim until `confirm` below.
//!     .read_message_1_with(&msg1, |claimed| {
//!         if enrolled_clients.contains(claimed.into_unverified()) {
//!             Ok(())
//!         } else {
//!             Err(HandshakeError::PeerRejected { reason: "client not enrolled".into() })
//!         }
//!     })?;
//!     let (msg2, pending) = responder.write_message_2()?;
//!     let mut initiator = initiator.read_message_2(&msg2)?;
//!     let (mut wire, mut out) = ([0u8; 64], [0u8; 64]);
//!     let n = initiator.send(b"hello", &mut wire)?;
//!     let (m, _transport) = pending.confirm(&wire[..n], &mut out)?;
//!     assert_eq!(&out[..m], b"hello");
//!     Ok(())
//! }
//! ```

pub(crate) mod error;
pub(crate) mod ffi;
mod key;
#[cfg(any(target_os = "macos", target_os = "ios"))]
#[cfg_attr(docsrs, doc(cfg(any(target_os = "macos", target_os = "ios"))))]
pub mod keychain;
pub(crate) mod policy;
mod provider;
pub(crate) mod record;

pub use error::{EnclaveFailure, Error, Operation, StoredKeyError};
pub use key::{AppleMlKem768PrivateKey, AppleMlKem1024PrivateKey};
pub use policy::{Custody, EnclaveStatus, Policy, SoftwareReason, Unavailable};
pub use provider::{SecureEnclaveKem, enclave_decapsulation_failures};
pub use record::StoredKey;

/// Diagnostic only: what CryptoKit reports right now. Key generation does not
/// consult it. Each call is a synchronous request to a system service and can
/// block for an extended time if that service is unwell. Do not call it per
/// connection or on the main thread.
pub fn enclave_status() -> EnclaveStatus {
    ffi::status()
}

#[cfg(test)]
mod tests;
