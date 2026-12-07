//! Pre-shared key type for the patterns with a `psk` token (`Kpsk0`,
//! `IKpsk1`, `pqIKpsk1`).
//!
//! A [`Psk`] is a 32-byte symmetric secret established out of band
//! (e.g. at an enrolment ceremony: a physical pairing or a QR code) and
//! reused in every later session between the same pair of peers. It is
//! zeroed on drop to prevent lingering in memory.

use rand_core::CryptoRng;
use std::fmt;

/// A 32-byte pre-shared key.
///
/// Zeroed on drop. Neither `Display` nor `Debug` reveals the bytes: there is
/// no `Display`, and `Debug` prints `Psk(..)`.
#[derive(Clone)]
pub struct Psk([u8; Self::SIZE]);

impl Psk {
    /// PSK length in bytes.
    pub const SIZE: usize = 32;

    /// Wrap existing bytes into a `Psk`.
    ///
    /// Use this to load a PSK provisioned out of band. The bytes must be a
    /// uniformly random 32-byte secret (for example, made once with
    /// [`Psk::generate`] at enrolment and stored as a secret); never a
    /// constant, a password, or a hash of a password or short code. A PSK
    /// anyone can guess adds nothing to the handshake.
    #[inline]
    pub fn from_bytes(bytes: [u8; Self::SIZE]) -> Self {
        Self(bytes)
    }

    /// Generate a random PSK from a caller-supplied CSPRNG.
    ///
    /// The caller owns the entropy source: supply your own cryptographically
    /// secure `R: CryptoRng` — the trait from [`rand_core`], re-exported at
    /// the crate root so you can name the exact version `hiss` compiled
    /// against. `rand` is **not** a dependency of `hiss`, so a consumer who
    /// wants to pass `rand::rng()` must add the `rand` crate to their own
    /// `Cargo.toml`; for deterministic tests, pass a seeded RNG instead. A
    /// `&mut R` is itself `CryptoRng`, so a borrowed RNG works too.
    pub fn generate<R: CryptoRng>(mut rng: R) -> Self {
        let mut bytes = [0u8; Self::SIZE];
        rng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Borrow the raw bytes.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; Self::SIZE] {
        &self.0
    }
}

impl AsRef<[u8]> for Psk {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes().as_slice()
    }
}

impl Drop for Psk {
    fn drop(&mut self) {
        crate::zeroize::zeroize_array(&mut self.0);
    }
}

#[cfg(not(test))]
impl fmt::Debug for Psk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Psk").finish_non_exhaustive()
    }
}

#[cfg(test)]
impl fmt::Debug for Psk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Psk").field(&hex::encode(self.0)).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_bytes_round_trip() {
        let bytes = [0x42u8; 32];
        let psk = Psk::from_bytes(bytes);
        assert_eq!(*psk.as_bytes(), bytes);
    }

    #[test]
    fn generate_produces_non_zero() {
        let psk = Psk::generate(rand::rng());
        // Vanishingly unlikely to be all zeros from a CSPRNG.
        assert_ne!(*psk.as_bytes(), [0u8; 32]);
    }

    /// The bytes are wiped in place when the `Psk` drops.
    #[test]
    fn wiped_on_drop() {
        // SAFETY: a `Psk` is a `[u8; 32]` and nothing else.
        unsafe { crate::zeroize::test_probe::expect_wiped_on_drop(Psk::from_bytes([0xAB; 32])) };
    }

    /// The crate's own test builds print the hex (the `cfg(test)` impl above);
    /// every other build prints `Psk(..)`, which `tests/private_key_debug.rs`
    /// pins.
    #[test]
    fn test_only_debug_shows_hex() {
        let psk = Psk::from_bytes([0xAB; 32]);
        let dbg = format!("{psk:?}");
        assert!(dbg.starts_with("Psk(\""));
        assert!(dbg.contains(&hex::encode([0xAB; 32])));
    }

    #[test]
    fn clone_preserves_bytes() {
        let psk = Psk::generate(rand::rng());
        let cloned = psk.clone();
        assert_eq!(psk.as_bytes(), cloned.as_bytes());
    }
}
