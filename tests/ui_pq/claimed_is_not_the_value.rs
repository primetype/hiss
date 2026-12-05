// A claimed payload is not usable as the payload.
use hiss::noise::Claimed;

fn takes_bytes(_: &[u8]) {}

fn misuse(claimed: Claimed<[u8; 8]>, key: Claimed<&[u8; 4]>) {
    takes_bytes(&claimed);
    let _: [u8; 8] = claimed;
    let _ = key.len();
}

fn main() {}
