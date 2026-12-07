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
