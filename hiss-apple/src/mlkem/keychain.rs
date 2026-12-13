//! Keychain storage for key records (macOS and iOS).
//!
//! A [`KeychainSlot`] keeps one [`StoredKey`] as a generic-password item in
//! the Data Protection Keychain, under one of four services:
//! `{namespace}.mlkem768`, `{namespace}.mlkem1024`
//! ([`new_768`](KeychainSlot::new_768), [`new_1024`](KeychainSlot::new_1024)),
//! `{namespace}.mldsa87` and `{namespace}.mldsa65`
//! ([`new_mldsa87`](KeychainSlot::new_mldsa87),
//! [`new_mldsa65`](KeychainSlot::new_mldsa65), also at
//! [`mldsa::keychain`](crate::mldsa::keychain)). Each item is accessible
//! after the first unlock, on this device only, never synchronised. Only your
//! app's keychain access group can read or write it, which keeps the record
//! away from other processes of the same user, and `ThisDeviceOnly` items are
//! not migrated to another device.
//!
//! # Entitlements
//!
//! The Data Protection Keychain needs a team-prefixed `keychain-access-groups`
//! entitlement and, on macOS, a provisioning profile; ordinary app signing
//! provides it on iOS. Without it, [`KeychainSlot::store`] is expected to fail
//! with [`KeychainError::MissingEntitlement`] (not tested by this crate).
//! [`KeychainSlot::load`] does not necessarily report it: from a binary without
//! the entitlement it can return `Ok(None)`, as if the slot were empty, so an
//! app missing the entitlement can see "not enrolled" at start-up instead of an
//! error. The Secure Enclave key itself needs no entitlement: only storing its
//! record here does.
//!
//! # Copies
//!
//! The keychain framework makes its own copies of a record while storing and
//! loading it. A software record contains the plaintext seed; those copies are
//! not wiped by this crate. The [`StoredKey`] that [`KeychainSlot::load`]
//! returns is wiped on drop.
//!
//! # Example
//!
//! ```no_run
//! use hiss::noise::MlKem768;
//! use hiss::provider::ProviderExt;
//! use hiss_apple::mlkem::keychain::KeychainSlot;
//! use hiss_apple::mlkem::{AppleMlKem768PrivateKey, Policy, SecureEnclaveKem};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! const KEM_POLICY: Policy = Policy::PreferEnclave;
//! let slot = KeychainSlot::new_768("com.example.app");
//!
//! // Enrolment: store the record; pin its fingerprint and the public key.
//! let key: AppleMlKem768PrivateKey =
//!     SecureEnclaveKem::with_policy(rand::rng(), KEM_POLICY).generate::<MlKem768>()?;
//! let record = key.to_stored()?;
//! slot.store(&record)?;
//! let (pinned_fingerprint, pinned_public) = (record.fingerprint(), key.public_key().clone());
//!
//! // Start-up: compare the fingerprint before loading, then the public key.
//! let record = slot.load()?.ok_or("not enrolled")?;
//! if record.fingerprint() != pinned_fingerprint {
//!     return Err("stored key does not match the enrolled identity".into());
//! }
//! let key = AppleMlKem768PrivateKey::from_stored(record.as_bytes(), KEM_POLICY)?;
//! if key.public_key().as_ref() != pinned_public.as_ref() {
//!     return Err("stored key does not match the enrolled identity".into());
//! }
//! # Ok(())
//! # }
//! ```

use security_framework::access_control::{ProtectionMode, SecAccessControl};
use security_framework::base::Error as SecError;
use security_framework::passwords::{
    PasswordOptions, delete_generic_password_options, generic_password,
    set_generic_password_options,
};
use security_framework_sys::base::errSecItemNotFound;

use crate::mldsa::ffi::{Set65, Set87};
use crate::mlkem::StoredKey;
use crate::mlkem::ffi::{Set768, Set1024};
use crate::mlkem::record::Algorithm;

/// The keychain account of every slot; the service names the slot.
const ACCOUNT: &str = "static-key";
/// errSecMissingEntitlement.
const ERR_SEC_MISSING_ENTITLEMENT: i32 = -34018;
/// errSecInteractionNotAllowed.
const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;
/// The record's parameter-set byte.
const SET_BYTE: usize = 5;

/// Errors from the keychain helper.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeychainError {
    /// errSecMissingEntitlement (-34018): the binary lacks a
    /// `keychain-access-groups` entitlement.
    #[error("missing keychain entitlement")]
    MissingEntitlement,
    /// errSecInteractionNotAllowed (-25308): for example, before the first
    /// unlock after a restart.
    #[error("keychain locked")]
    Locked,
    /// [`store`](KeychainSlot::store) was given a record of another
    /// algorithm or parameter set than the slot's, or one too short to say
    /// which.
    #[error("record is for another algorithm or parameter set than the slot's")]
    WrongParameterSet,
    /// Any other keychain error.
    #[error("keychain error {code}: {message}")]
    Other {
        /// The `OSStatus`.
        code: i32,
        /// The Security framework's description of it.
        message: String,
    },
}

impl From<SecError> for KeychainError {
    fn from(e: SecError) -> Self {
        match e.code() {
            ERR_SEC_MISSING_ENTITLEMENT => KeychainError::MissingEntitlement,
            ERR_SEC_INTERACTION_NOT_ALLOWED => KeychainError::Locked,
            code => KeychainError::Other {
                code,
                message: e.to_string(),
            },
        }
    }
}

/// One key record in the Data Protection Keychain, for one algorithm and
/// parameter set.
///
/// The item is a generic password with service `{namespace}.mlkem768`,
/// `{namespace}.mlkem1024`, `{namespace}.mldsa87` or `{namespace}.mldsa65`,
/// and account `static-key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeychainSlot {
    service: String,
    set: u8,
}

impl KeychainSlot {
    /// The ML-KEM-768 slot under `namespace` (a reverse-DNS base such as
    /// `"com.example.app"`): service `{namespace}.mlkem768`.
    pub fn new_768(namespace: impl Into<String>) -> Self {
        Self::new::<Set768>(namespace.into(), "mlkem768")
    }

    /// The ML-KEM-1024 slot under `namespace`: service `{namespace}.mlkem1024`.
    pub fn new_1024(namespace: impl Into<String>) -> Self {
        Self::new::<Set1024>(namespace.into(), "mlkem1024")
    }

    /// The ML-DSA-87 slot under `namespace`: service `{namespace}.mldsa87`.
    pub fn new_mldsa87(namespace: impl Into<String>) -> Self {
        Self::new::<Set87>(namespace.into(), "mldsa87")
    }

    /// The ML-DSA-65 slot under `namespace`: service `{namespace}.mldsa65`.
    pub fn new_mldsa65(namespace: impl Into<String>) -> Self {
        Self::new::<Set65>(namespace.into(), "mldsa65")
    }

    fn new<A: Algorithm>(namespace: String, suffix: &str) -> Self {
        Self {
            service: format!("{namespace}.{suffix}"),
            set: A::CODE,
        }
    }

    /// Add the record, or update it in place if the item exists. Never
    /// deletes first, so a failed store leaves the previous record intact. A
    /// record whose parameter-set byte is not the slot's is refused with
    /// [`KeychainError::WrongParameterSet`] before any keychain call.
    pub fn store(&self, key: &StoredKey) -> Result<(), KeychainError> {
        self.store_with(key, set_generic_password_options)
    }

    /// `store`, with the keychain call passed in.
    fn store_with(
        &self,
        key: &StoredKey,
        add_or_update: impl FnOnce(&[u8], PasswordOptions) -> Result<(), SecError>,
    ) -> Result<(), KeychainError> {
        self.check_set(key.as_bytes())?;
        add_or_update(key.as_bytes(), self.options()?)?;
        Ok(())
    }

    /// The stored record, or `None` if the slot is empty.
    ///
    /// `None` is also what a binary without the `keychain-access-groups`
    /// entitlement can get, instead of
    /// [`KeychainError::MissingEntitlement`] (see the
    /// [module documentation](crate::mlkem::keychain#entitlements)).
    ///
    /// The bytes are returned unparsed, as a [`StoredKey`] (wiped on drop):
    /// parse them with `from_stored`. When a fingerprint was pinned at
    /// enrolment, compare [`StoredKey::fingerprint`] with it first, so a
    /// rewritten record is never loaded.
    pub fn load(&self) -> Result<Option<StoredKey>, KeychainError> {
        match generic_password(self.options()?) {
            Ok(bytes) => Ok(Some(StoredKey::from_bytes(bytes))),
            Err(e) if e.code() == errSecItemNotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Delete the stored record. Idempotent: an empty slot is `Ok(())`.
    pub fn delete(&self) -> Result<(), KeychainError> {
        match delete_generic_password_options(self.options()?) {
            Ok(()) => Ok(()),
            Err(e) if e.code() == errSecItemNotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn check_set(&self, record: &[u8]) -> Result<(), KeychainError> {
        match record.get(SET_BYTE) {
            Some(&set) if set == self.set => Ok(()),
            _ => Err(KeychainError::WrongParameterSet),
        }
    }

    /// The item's query: Data Protection Keychain, accessible after first
    /// unlock on this device only, not synchronised.
    fn options(&self) -> Result<PasswordOptions, KeychainError> {
        let mut options = PasswordOptions::new_generic_password(&self.service, ACCOUNT);
        let access = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleAfterFirstUnlockThisDeviceOnly),
            0,
        )?;
        options.set_access_control(access);
        options.set_access_synchronized(Some(false));
        options.use_protected_keychain();
        Ok(options)
    }
}

#[cfg(test)]
mod tests {
    use core_foundation::base::{CFType, TCFType as _};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::string::{CFString, CFStringRef};
    use security_framework_sys::item::{
        kSecAttrAccessControl, kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecClass,
        kSecClassGenericPassword, kSecUseDataProtectionKeychain,
    };

    use super::*;
    use crate::mlkem::record::{write_enclave, write_software};
    use crate::mlkem::{AppleMlKem768PrivateKey, SoftwareReason};

    #[allow(deprecated)] // `query` is the only view of the options' contents.
    fn query(slot: &KeychainSlot) -> CFDictionary<CFString, CFType> {
        CFDictionary::from_CFType_pairs(&slot.options().unwrap().query)
    }

    fn key(k: CFStringRef) -> CFString {
        // SAFETY: callers pass process-lifetime `kSec*` string constants.
        unsafe { CFString::wrap_under_get_rule(k) }
    }

    fn string(q: &CFDictionary<CFString, CFType>, k: CFStringRef) -> String {
        q.get(key(k))
            .downcast::<CFString>()
            .expect("a CFString")
            .to_string()
    }

    fn boolean(q: &CFDictionary<CFString, CFType>, k: CFStringRef) -> bool {
        bool::from(q.get(key(k)).downcast::<CFBoolean>().expect("a CFBoolean"))
    }

    fn seed() -> [u8; 64] {
        core::array::from_fn(|i| i as u8)
    }

    /// A keychain call that must not happen.
    fn no_keychain_call(_: &[u8], _: PasswordOptions) -> Result<(), SecError> {
        panic!("the keychain was called for a refused record")
    }

    #[test]
    fn slot_names() {
        let a = KeychainSlot::new_768("com.example.app");
        let b = KeychainSlot::new_1024(String::from("com.example.app"));
        assert_eq!(a.service, "com.example.app.mlkem768");
        assert_eq!(b.service, "com.example.app.mlkem1024");
        assert_eq!((a.set, b.set), (Set768::CODE, Set1024::CODE));
    }

    #[test]
    fn query_shape() {
        for slot in [
            KeychainSlot::new_768("com.example.hiss-apple-query-test"),
            KeychainSlot::new_1024("com.example.hiss-apple-query-test"),
        ] {
            let q = query(&slot);
            // SAFETY: process-lifetime Security-framework constants.
            unsafe {
                assert_eq!(
                    string(&q, kSecClass),
                    key(kSecClassGenericPassword).to_string()
                );
                assert_eq!(string(&q, kSecAttrService), slot.service);
                assert_eq!(string(&q, kSecAttrAccount), ACCOUNT);
                assert!(boolean(&q, kSecUseDataProtectionKeychain));
                assert!(!boolean(&q, kSecAttrSynchronizable));
                assert!(q.contains_key(&key(kSecAttrAccessControl)));
            }
            assert_eq!(q.len(), 6);
        }
    }

    #[test]
    fn store_refuses_the_other_parameter_set_without_a_keychain_call() {
        let s768 = write_software::<Set768>(&seed(), SoftwareReason::Requested).unwrap();
        let s1024 = write_software::<Set1024>(&seed(), SoftwareReason::Requested).unwrap();
        let e768 = write_enclave::<Set768>(&[1u8; 100]);
        let e1024 = write_enclave::<Set1024>(&[1u8; 100]);
        let slot768 = KeychainSlot::new_768("com.example.hiss-apple-query-test");
        let slot1024 = KeychainSlot::new_1024("com.example.hiss-apple-query-test");
        for (slot, record) in [
            (&slot768, &s1024),
            (&slot768, &e1024),
            (&slot1024, &s768),
            (&slot1024, &e768),
        ] {
            assert!(matches!(
                slot.store_with(record, no_keychain_call),
                Err(KeychainError::WrongParameterSet)
            ));
        }
        // Too short to carry the parameter-set byte.
        for n in 0..=SET_BYTE {
            let short = StoredKey::from_bytes(vec![Set768::CODE; n]);
            assert!(matches!(
                slot768.store_with(&short, no_keychain_call),
                Err(KeychainError::WrongParameterSet)
            ));
        }
    }

    #[test]
    fn mldsa_slot_names() {
        let a = KeychainSlot::new_mldsa87("ns");
        let b = KeychainSlot::new_mldsa65(String::from("ns"));
        assert_eq!(a.service, "ns.mldsa87");
        assert_eq!(b.service, "ns.mldsa65");
        assert_eq!((a.set, b.set), (Set87::CODE, Set65::CODE));
        let q = query(&a);
        // SAFETY: process-lifetime Security-framework constants.
        unsafe {
            assert_eq!(string(&q, kSecAttrService), "ns.mldsa87");
            assert_eq!(string(&q, kSecAttrAccount), ACCOUNT);
            assert!(boolean(&q, kSecUseDataProtectionKeychain));
            assert!(!boolean(&q, kSecAttrSynchronizable));
        }
        assert_eq!(q.len(), 6);
    }

    #[test]
    fn store_refuses_another_algorithm_without_a_keychain_call() {
        let seed32 = [3u8; 32];
        let s768 = write_software::<Set768>(&seed(), SoftwareReason::Requested).unwrap();
        let e768 = write_enclave::<Set768>(&[1u8; 100]);
        let s87 = write_software::<Set87>(&seed32, SoftwareReason::Requested).unwrap();
        let e87 = write_enclave::<Set87>(&[1u8; 100]);
        let s65 = write_software::<Set65>(&seed32, SoftwareReason::Requested).unwrap();
        let e65 = write_enclave::<Set65>(&[1u8; 100]);
        let slot768 = KeychainSlot::new_768("com.example.hiss-apple-query-test");
        let slot87 = KeychainSlot::new_mldsa87("com.example.hiss-apple-query-test");
        let slot65 = KeychainSlot::new_mldsa65("com.example.hiss-apple-query-test");
        for (slot, record) in [
            (&slot87, &s768),
            (&slot87, &e768),
            (&slot87, &s65),
            (&slot87, &e65),
            (&slot65, &s87),
            (&slot65, &e87),
            (&slot768, &s87),
            (&slot768, &e87),
            (&slot768, &s65),
        ] {
            assert!(matches!(
                slot.store_with(record, no_keychain_call),
                Err(KeychainError::WrongParameterSet)
            ));
        }
        let mut seen = None;
        slot87
            .store_with(&e87, |bytes, _| {
                seen = Some(bytes.to_vec());
                Ok(())
            })
            .unwrap();
        assert_eq!(seen.as_deref(), Some(e87.as_bytes()));
    }

    #[test]
    fn store_passes_the_matching_record_unchanged() {
        let record = write_software::<Set1024>(&seed(), SoftwareReason::Requested).unwrap();
        let slot = KeychainSlot::new_1024("com.example.hiss-apple-query-test");
        let mut seen = None;
        slot.store_with(&record, |bytes, options| {
            seen = Some(bytes.to_vec());
            drop(options);
            Ok(())
        })
        .unwrap();
        assert_eq!(seen.as_deref(), Some(record.as_bytes()));
    }

    #[test]
    fn error_mapping() {
        let map = |code| KeychainError::from(SecError::from_code(code));
        assert!(matches!(map(-34018), KeychainError::MissingEntitlement));
        assert!(matches!(map(-25308), KeychainError::Locked));
        assert!(matches!(
            map(-25299),
            KeychainError::Other { code: -25299, .. }
        ));
    }

    /// Stores twice into the same slot, so the second store takes the
    /// update path, then loads, parses and deletes. Software records only.
    #[test]
    #[ignore = "requires codesigned test binary with keychain-access-groups"]
    fn keychain_round_trip() {
        fn software_768(byte: u8) -> AppleMlKem768PrivateKey {
            let mut seed = [byte; 64];
            seed[0] ^= 1;
            let key = hiss::curve::mlkem::MlKem768PrivateKey::from_seed(&seed).unwrap();
            AppleMlKem768PrivateKey::from_software(key)
        }
        let slot = KeychainSlot::new_768("com.example.hiss-apple-keychain-test");
        slot.delete().unwrap();
        assert!(slot.load().unwrap().is_none());

        let first = software_768(1).to_stored().unwrap();
        let second = software_768(2).to_stored().unwrap();
        slot.store(&first).unwrap();
        slot.store(&second).unwrap();

        let loaded = slot.load().unwrap().expect("a stored record");
        assert_eq!(loaded.as_bytes(), second.as_bytes());
        assert_eq!(loaded.fingerprint(), second.fingerprint());
        let key = AppleMlKem768PrivateKey::from_stored(
            loaded.as_bytes(),
            crate::mlkem::Policy::PreferEnclave,
        )
        .unwrap();
        assert_eq!(key.to_stored().unwrap().as_bytes(), second.as_bytes());

        // The 1024 slot under the same namespace is a different item.
        assert!(
            KeychainSlot::new_1024("com.example.hiss-apple-keychain-test")
                .load()
                .unwrap()
                .is_none()
        );

        slot.delete().unwrap();
        slot.delete().unwrap();
        assert!(slot.load().unwrap().is_none());
    }
}
