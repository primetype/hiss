//! The owner check a signer asks for when it generates a key.

/// The owner check that a [`SecureEnclaveSigner`](crate::mldsa::SecureEnclaveSigner)
/// built with [`with_owner_check`](crate::mldsa::SecureEnclaveSigner::with_owner_check)
/// asks CryptoKit to create each key with.
///
/// hiss-apple asks CryptoKit to create the key with
/// `kSecAccessControlPrivateKeyUsage` and the variant's flag, under
/// `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, and never passes an
/// authentication context. Each variant below quotes the Security framework's
/// description of its flag (`SecAccessControl.h`). In runs by hand with
/// `UserPresence`, on one Mac (Mac16,6, macOS 27.2.1), the system asked for
/// the account password once at generation and once at each signature.
/// Nothing else about what CryptoKit asks the user, or when, is verified by
/// this crate: its automated tests never create such a key.
///
/// The check governs the keys the signer **generates**. The signer accepts
/// an enclave key that was created without one (from an earlier enrolment,
/// say): CryptoKit's API offers no way to read a key's access control back,
/// so this crate cannot. Nobody can tell from a signature or a public key
/// whether the key had an owner check; a relying party learns it only from
/// the enrolling party's word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OwnerCheck {
    /// `kSecAccessControlUserPresence`. Security: "User presence policy using
    /// biometry or Passcode. Biometry does not have to be available or
    /// enrolled. Item is still accessible by Touch ID even if fingers are
    /// added or removed. Item is still accessible by Face ID if user is
    /// re-enrolled."
    UserPresence,
    /// `kSecAccessControlBiometryAny`. Security: "Constraint: Touch ID (any
    /// finger) or Face ID. Touch ID or Face ID must be available. With Touch
    /// ID at least one finger must be enrolled. With Face ID user has to be
    /// enrolled. Item is still accessible by Touch ID even if fingers are
    /// added or removed. Item is still accessible by Face ID if user is
    /// re-enrolled."
    BiometryAny,
    /// `kSecAccessControlBiometryCurrentSet`. Security: "Constraint: Touch ID
    /// from the set of currently enrolled fingers. Touch ID must be available
    /// and at least one finger must be enrolled. When fingers are added or
    /// removed, the item is invalidated. When Face ID is re-enrolled this item
    /// is invalidated."
    ///
    /// A key invalidated that way is a lost identity: re-enrol, as for a lost
    /// device, and give peers the new public key.
    BiometryCurrentSet,
    /// `kSecAccessControlDevicePasscode`. Security: "Constraint: Device
    /// passcode".
    DevicePasscode,
}

/// `kSecAccessControlPrivateKeyUsage`.
const PRIVATE_KEY_USAGE: u32 = 1 << 30;

/// The access-control value passed to the shim: `kSecAccessControlPrivateKeyUsage`
/// alone, or with the owner check's flag (`SecAccessControl.h`). The shim
/// accepts exactly these five values, compared for equality.
pub(crate) const fn flags(check: Option<OwnerCheck>) -> u32 {
    PRIVATE_KEY_USAGE
        | match check {
            None => 0,
            Some(OwnerCheck::UserPresence) => 1 << 0,
            Some(OwnerCheck::BiometryAny) => 1 << 1,
            Some(OwnerCheck::BiometryCurrentSet) => 1 << 3,
            Some(OwnerCheck::DevicePasscode) => 1 << 4,
        }
}

/// Every value [`flags`] returns, `None` first.
#[cfg(test)]
pub(crate) const ALL: [Option<OwnerCheck>; 5] = [
    None,
    Some(OwnerCheck::UserPresence),
    Some(OwnerCheck::BiometryAny),
    Some(OwnerCheck::BiometryCurrentSet),
    Some(OwnerCheck::DevicePasscode),
];

#[cfg(test)]
mod tests {
    use super::*;

    /// The values of `SecAccessControl.h`, copied as literals.
    #[test]
    fn flags_are_security_frameworks_values() {
        assert_eq!(flags(None), 0x4000_0000);
        assert_eq!(flags(Some(OwnerCheck::UserPresence)), 0x4000_0001);
        assert_eq!(flags(Some(OwnerCheck::BiometryAny)), 0x4000_0002);
        assert_eq!(flags(Some(OwnerCheck::BiometryCurrentSet)), 0x4000_0008);
        assert_eq!(flags(Some(OwnerCheck::DevicePasscode)), 0x4000_0010);
        let values = ALL.map(flags);
        assert_eq!(values, crate::mldsa::ffi::fake::FLAGS);
    }
}
