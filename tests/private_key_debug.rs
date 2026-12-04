//! Integration tests link the library built without `cfg(test)`, so this
//! sees the `Debug` a consumer gets: the private key must not print.

use hiss::curve::p256::P256r1PrivateKey;

#[test]
fn p256_private_key_debug_is_redacted() {
    let key = P256r1PrivateKey::from_bytes([0x11; 32]).unwrap();
    let shown = format!("{key:?}");
    assert_eq!(shown, "P256r1PrivateKey(..)");
}
