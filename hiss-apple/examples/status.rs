//! Prints what CryptoKit reports about the Secure Enclave.

fn main() {
    println!("enclave_status: {:?}", hiss_apple::mlkem::enclave_status());
}
