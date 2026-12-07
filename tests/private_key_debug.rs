//! Integration tests link the library built without `cfg(test)`, so this
//! sees the `Debug` a consumer gets: the private key must not print.

use hiss::curve::p256::P256r1PrivateKey;

#[test]
fn p256_private_key_debug_is_redacted() {
    let key = P256r1PrivateKey::from_bytes([0x11; 32]).unwrap();
    let shown = format!("{key:?}");
    assert_eq!(shown, "P256r1PrivateKey(..)");
}

#[test]
fn p384_private_key_debug_is_redacted() {
    let key = hiss::curve::p384::P384r1PrivateKey::from_bytes([0x11; 48]).unwrap();
    assert_eq!(format!("{key:?}"), "P384r1PrivateKey(..)");
}

#[test]
fn p521_private_key_debug_is_redacted() {
    let mut bytes = [0x11; 66];
    bytes[0] = 0x01;
    let key = hiss::curve::p521::P521r1PrivateKey::from_bytes(bytes).unwrap();
    assert_eq!(format!("{key:?}"), "P521r1PrivateKey(..)");
}

#[test]
fn mlkem_private_key_debug_is_redacted() {
    use hiss::curve::mlkem::{MlKem768PrivateKey, MlKem1024PrivateKey};
    let key = MlKem768PrivateKey::from_seed(&[0x11; 64]).unwrap();
    assert_eq!(format!("{key:?}"), "MlKem768PrivateKey(..)");
    let key = MlKem1024PrivateKey::from_seed(&[0x11; 64]).unwrap();
    assert_eq!(format!("{key:?}"), "MlKem1024PrivateKey(..)");
}

#[test]
fn mldsa_private_key_debug_is_redacted() {
    use hiss::curve::mldsa::{MlDsa65PrivateKey, MlDsa87PrivateKey};
    let key = MlDsa87PrivateKey::from_seed(&[0x11; 32]).unwrap();
    assert_eq!(format!("{key:?}"), "MlDsa87PrivateKey(..)");
    let key = MlDsa65PrivateKey::from_seed(&[0x11; 32]).unwrap();
    assert_eq!(format!("{key:?}"), "MlDsa65PrivateKey(..)");
}

#[test]
fn x25519_x448_ed25519_private_key_debug_is_redacted() {
    use hiss::curve::ed25519::SoftwareEd25519PrivateKey;
    use hiss::curve::x448::SoftwareX448PrivateKey;
    use hiss::curve::x25519::SoftwareX25519PrivateKey;
    let key = SoftwareX25519PrivateKey::from_bytes([0x11; 32]);
    assert_eq!(format!("{key:?}"), "SoftwareX25519PrivateKey { .. }");
    let key = SoftwareX448PrivateKey::from_bytes([0x11; 56]);
    assert_eq!(format!("{key:?}"), "SoftwareX448PrivateKey { .. }");
    let key = SoftwareEd25519PrivateKey::from_seed([0x11; 32]);
    assert_eq!(format!("{key:?}"), "SoftwareEd25519PrivateKey { .. }");
}

/// Not a private key, but as secret: a PSK and a DH or KEM shared secret.
#[test]
fn psk_and_shared_secret_debug_are_redacted() {
    let psk = hiss::psk::Psk::from_bytes([0x11; 32]);
    assert_eq!(format!("{psk:?}"), "Psk(..)");
    let secret = hiss::curve::SharedSecret::new([0x11; 32]);
    assert_eq!(format!("{secret:?}"), "SharedSecret(..)");
}
