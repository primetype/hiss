//! Prints what CryptoKit reports about the Secure Enclave, through each shim.

fn main() {
    println!(
        "mlkem enclave_status: {:?}",
        hiss_apple::mlkem::enclave_status()
    );
    println!(
        "mldsa enclave_status: {:?}",
        hiss_apple::mldsa::enclave_status()
    );
}
