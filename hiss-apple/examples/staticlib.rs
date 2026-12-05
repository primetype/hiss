//! A static library for the plain-clang link check: `ci/staticlib-main.c`
//! calls the function below, which pulls the Swift shim into the link.

/// 0 when CryptoKit reports a Secure Enclave available, 1 otherwise.
#[unsafe(no_mangle)]
pub extern "C" fn hiss_apple_mlkem_example_status() -> i32 {
    match hiss_apple::mlkem::enclave_status() {
        hiss_apple::mlkem::EnclaveStatus::Available => 0,
        _ => 1,
    }
}
