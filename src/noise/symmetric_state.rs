//! Noise SymmetricState — chaining key, handshake hash, and embedded
//! CipherState.
//!
//! This is the core mixing state of the handshake: every DH output,
//! PSK, and encrypted payload is folded into the chaining key (`ck`)
//! and handshake hash (`h`) through `mix_key`, `mix_hash`, and their
//! combined variant `mix_key_and_hash`.

use super::cipher::Cipher;
use super::cipher_state::CipherState;
use super::error::HandshakeError;
use super::hash::Hash;
use crate::zeroize::{zeroize_array, zeroize_bytes};
use std::marker::PhantomData;

/// Noise HKDF with 2 outputs.
///
/// ```text
/// temp_key = HMAC-HASH(ck, ikm)
/// output1  = HMAC-HASH(temp_key, 0x01)
/// output2  = HMAC-HASH(temp_key, output1 || 0x02)
/// ```
fn noise_hkdf_2<H: Hash>(ck: &[u8], ikm: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut temp_key = H::hmac(ck, ikm);
    let output1 = H::hmac(&temp_key, &[0x01]);
    let mut input2 = Vec::with_capacity(output1.len() + 1);
    input2.extend_from_slice(&output1);
    input2.push(0x02);
    let output2 = H::hmac(&temp_key, &input2);
    zeroize_bytes(&mut temp_key);
    zeroize_bytes(&mut input2);
    (output1, output2)
}

/// Noise HKDF with 3 outputs.
///
/// ```text
/// temp_key = HMAC-HASH(ck, ikm)
/// output1  = HMAC-HASH(temp_key, 0x01)
/// output2  = HMAC-HASH(temp_key, output1 || 0x02)
/// output3  = HMAC-HASH(temp_key, output2 || 0x03)
/// ```
fn noise_hkdf_3<H: Hash>(ck: &[u8], ikm: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut temp_key = H::hmac(ck, ikm);
    let output1 = H::hmac(&temp_key, &[0x01]);
    let mut input2 = Vec::with_capacity(output1.len() + 1);
    input2.extend_from_slice(&output1);
    input2.push(0x02);
    let output2 = H::hmac(&temp_key, &input2);
    let mut input3 = Vec::with_capacity(output2.len() + 1);
    input3.extend_from_slice(&output2);
    input3.push(0x03);
    let output3 = H::hmac(&temp_key, &input3);
    zeroize_bytes(&mut temp_key);
    zeroize_bytes(&mut input2);
    zeroize_bytes(&mut input3);
    (output1, output2, output3)
}

/// The Noise SymmetricState.
///
/// Maintains the chaining key (`ck`), handshake hash (`h`), and an
/// embedded [`CipherState`] that is used for encrypting static keys
/// and payloads once keying material has been established.
///
/// Internal to the handshake: it cannot be keyed from outside hiss (every
/// mixing operation is crate-private). Use [`Transport`](super::Transport)
/// for records.
pub struct SymmetricState<Ci: Cipher, H: Hash> {
    /// Chaining key — updated by each `mix_key` call.
    ck: Vec<u8>,
    /// Handshake hash — updated by each `mix_hash` call.
    h: Vec<u8>,
    /// Embedded CipherState for encrypt-and-hash / decrypt-and-hash.
    cipher_state: CipherState<Ci>,
    _hash: PhantomData<H>,
}

impl<Ci: Cipher, H: Hash> SymmetricState<Ci, H> {
    /// Initialise from a protocol name string.
    ///
    /// If the protocol name is ≤ `HASHLEN` bytes, it is padded with
    /// zeroes to `HASHLEN`. Otherwise it is hashed.
    pub fn initialize(protocol_name: &str) -> Self {
        let h = if protocol_name.len() <= H::HASH_LEN {
            let mut h = vec![0u8; H::HASH_LEN];
            h[..protocol_name.len()].copy_from_slice(protocol_name.as_bytes());
            h
        } else {
            H::hash(protocol_name.as_bytes())
        };
        let ck = h.clone();
        Self {
            ck,
            h,
            cipher_state: CipherState::empty(),
            _hash: PhantomData,
        }
    }

    /// Returns `true` if the embedded CipherState has a key.
    ///
    /// Callers check this to learn whether a static key written by the
    /// `s` token will be sent encrypted (with an AEAD tag, once a key
    /// has been established) or in the clear.
    pub fn has_key(&self) -> bool {
        self.cipher_state.has_key()
    }

    /// Mix key material into the chaining key via HKDF.
    ///
    /// Derives a new `ck` and optionally a new cipher key.
    pub(crate) fn mix_key(&mut self, input_key_material: &[u8]) {
        let (new_ck, mut temp_k) = noise_hkdf_2::<H>(&self.ck, input_key_material);
        zeroize_bytes(&mut self.ck);
        self.ck = new_ck;
        let mut key = [0u8; 32];
        // Noise §5.2 truncates a 64-byte temp_k to 32 bytes; hiss keeps the
        // first 32 bytes of any longer output, Sha384's 48 included (an
        // extension: the specification writes the rule for 64 only).
        key.copy_from_slice(&temp_k[..32]);
        self.cipher_state = CipherState::from_key(key);
        zeroize_array(&mut key);
        zeroize_bytes(&mut temp_k);
    }

    /// Mix data into the handshake hash.
    pub(crate) fn mix_hash(&mut self, data: &[u8]) {
        self.h = H::hash_two(&self.h, data);
    }

    /// Mix a PSK into both the chaining key and the handshake hash.
    ///
    /// `HKDF(ck, psk)` → `(new_ck, temp_h, temp_k)`.
    /// `temp_h` is mixed into `h`; `temp_k` becomes the cipher key.
    pub(crate) fn mix_key_and_hash(&mut self, input_key_material: &[u8]) {
        let (new_ck, mut temp_h, mut temp_k) = noise_hkdf_3::<H>(&self.ck, input_key_material);
        zeroize_bytes(&mut self.ck);
        self.ck = new_ck;
        self.mix_hash(&temp_h);
        let mut key = [0u8; 32];
        // Noise §5.2 truncates a 64-byte temp_k to 32 bytes; hiss keeps the
        // first 32 bytes of any longer output, Sha384's 48 included (an
        // extension: the specification writes the rule for 64 only).
        key.copy_from_slice(&temp_k[..32]);
        self.cipher_state = CipherState::from_key(key);
        zeroize_array(&mut key);
        zeroize_bytes(&mut temp_h);
        zeroize_bytes(&mut temp_k);
    }

    /// Encrypt `plaintext` under the current cipher key with `h` as
    /// associated data, writing the result into `output`.
    ///
    /// Updates `h` with the output bytes. Returns the number of bytes
    /// written.
    pub(crate) fn encrypt_and_hash(
        &mut self,
        plaintext: &[u8],
        output: &mut [u8],
    ) -> Result<usize, HandshakeError> {
        let len = self
            .cipher_state
            .encrypt_with_ad(&self.h, plaintext, output)?;
        self.mix_hash(&output[..len]);
        Ok(len)
    }

    /// Decrypt `ciphertext` under the current cipher key with `h` as
    /// associated data, writing the plaintext into `output`.
    ///
    /// Updates `h` with the ciphertext (before decryption). Returns
    /// the number of plaintext bytes written.
    pub(crate) fn decrypt_and_hash(
        &mut self,
        ciphertext: &[u8],
        output: &mut [u8],
    ) -> Result<usize, HandshakeError> {
        let len = self
            .cipher_state
            .decrypt_with_ad(&self.h, ciphertext, output)?;
        self.mix_hash(ciphertext);
        Ok(len)
    }

    /// Split into two CipherStates for transport.
    ///
    /// Returns `(initiator_to_responder, responder_to_initiator)`.
    pub(crate) fn split(mut self) -> (CipherState<Ci>, CipherState<Ci>) {
        let (mut temp_k1, mut temp_k2) = noise_hkdf_2::<H>(&self.ck, &[]);
        // Noise §5.2 truncates a 64-byte temp_k to 32 bytes; hiss keeps the
        // first 32 bytes of any longer output, Sha384's 48 included (an
        // extension: the specification writes the rule for 64 only).
        let mut key1 = [0u8; 32];
        key1.copy_from_slice(&temp_k1[..32]);
        let mut key2 = [0u8; 32];
        key2.copy_from_slice(&temp_k2[..32]);
        let result = (CipherState::from_key(key1), CipherState::from_key(key2));
        zeroize_array(&mut key1);
        zeroize_array(&mut key2);
        zeroize_bytes(&mut temp_k1);
        zeroize_bytes(&mut temp_k2);
        // ck is zeroed by our Drop impl
        zeroize_bytes(&mut self.ck);
        result
    }

    /// The current handshake hash — used as the channel binding value
    /// after the handshake completes.
    pub fn handshake_hash(&self) -> &[u8] {
        &self.h
    }
}

impl<Ci: Cipher, H: Hash> Drop for SymmetricState<Ci, H> {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.ck);
        // h is the handshake hash — not secret, but zero it anyway
        // for defence in depth. CipherState handles its own key.
        zeroize_bytes(&mut self.h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise::cipher::ChaChaPoly;
    use crate::noise::hash::Sha384;

    type Ss = SymmetricState<ChaChaPoly, Sha384>;

    fn key(hex_key: &str) -> [u8; 32] {
        hex::decode(hex_key).unwrap().try_into().unwrap()
    }

    /// One AEAD seal under `cs` at its current nonce: two states seal the
    /// same bytes only if they hold the same key.
    fn seal(cs: &mut CipherState<ChaChaPoly>) -> Vec<u8> {
        let mut out = [0u8; 64];
        let n = cs.encrypt_with_ad(b"ad", b"plaintext", &mut out).unwrap();
        out[..n].to_vec()
    }

    fn assert_keyed_with(cs: &mut CipherState<ChaChaPoly>, hex_key: &str) {
        let mut want = CipherState::<ChaChaPoly>::from_key(key(hex_key));
        assert_eq!(seal(cs), seal(&mut want), "cipher key {hex_key}");
    }

    /// `h`, the chaining key, every cipher key and both `Split` keys at
    /// HASHLEN 48, against a reference written from the Noise
    /// specification (rev 34, §4.3 and §5.2) with Python's `hashlib` and
    /// `hmac`, independent of `cryptoxide`:
    ///
    /// ```text
    /// H = sha384; HMAC = hmac(k, d, sha384)
    /// def hkdf(ck, ikm, n):
    ///     t = HMAC(ck, ikm); o1 = HMAC(t, b"\x01"); o2 = HMAC(t, o1 + b"\x02")
    ///     return (o1, o2) if n == 2 else (o1, o2, HMAC(t, o2 + b"\x03"))
    /// initialize: h = name + zeros to 48 if len(name) <= 48 else H(name); ck = h
    /// mix_hash(d): h = H(h + d)
    /// mix_key(i): ck, t = hkdf(ck, i, 2); k = t[:32]
    /// mix_key_and_hash(i): ck, th, t = hkdf(ck, i, 3); mix_hash(th); k = t[:32]
    /// split: t1, t2 = hkdf(ck, b"", 2); keys t1[:32], t2[:32]
    /// ```
    ///
    /// The `[:32]` is the rule `hiss` extends to HASHLEN 48 (the
    /// specification writes it for 64 only).
    #[test]
    fn hashlen_48_matches_a_reference_outside_hiss() {
        let mut ss = Ss::initialize("Noise_NN_25519_ChaChaPoly_SHA384");
        assert_eq!(
            hex::encode(&ss.h),
            "4e6f6973655f4e4e5f32353531395f436861436861506f6c\
             795f53484133383400000000000000000000000000000000"
        );
        assert_eq!(ss.h, ss.ck);

        ss.mix_hash(b"pro");
        assert_eq!(
            hex::encode(&ss.h),
            "f1f49cf0750f76a9bc65d193ddb66e5bf3439f902127b408\
             fc311e3d6a563e2a35f6196f99385d7b038c5f7b7ceffe56"
        );

        ss.mix_key(&[0x11; 32]);
        assert_eq!(
            hex::encode(&ss.ck),
            "7ae75b0cb8c3672e552d9f30b88e371ea2b798503d7d985c\
             de1512156e5e97390fd1eac9c251d081b2687dd63752b2c3"
        );
        assert_keyed_with(
            &mut ss.cipher_state,
            "fefae78c776cc80e98e427eed34b1417ecb97905fcc5b3a265114af93746f4f6",
        );

        ss.mix_key_and_hash(&[0x22; 32]);
        assert_eq!(
            hex::encode(&ss.ck),
            "9d6d23b3a39360f404528da04f01898d7430ec3bc17c509f\
             17ff9ebf581b6c140338b8787df718fa7465d32f4f2f5b0c"
        );
        assert_eq!(
            hex::encode(&ss.h),
            "14a97fc9418158c47954ec6b9541f43f5143c3208401e8cf\
             2e2beed75f29f423ed4533eaaf4cf3e74ead1ab0d2376a58"
        );
        assert_keyed_with(
            &mut ss.cipher_state,
            "6e1ebee2ced216f535812ed696ab46f53bb8b5574e785598ea9e81f5c3e337d6",
        );

        let (mut k1, mut k2) = ss.split();
        assert_keyed_with(
            &mut k1,
            "72ffdcbb206d4e48253d7e0167cfe8cca6a1a5102c9adbe6d48a99a9aab23caf",
        );
        assert_keyed_with(
            &mut k2,
            "939e8d12df3414b8e2f3387174612033f45f4188f5ba595a63e0388f52a900a3",
        );
    }

    /// The cipher key is the *first* 32 bytes of the 48-byte HKDF output:
    /// keyed with the last 32 (from the same reference), the state seals
    /// different bytes.
    #[test]
    fn hashlen_48_cipher_key_is_the_first_32_bytes() {
        let mut ss = Ss::initialize("Noise_NN_25519_ChaChaPoly_SHA384");
        ss.mix_hash(b"pro");
        ss.mix_key(&[0x11; 32]);
        let mut last_32 = CipherState::<ChaChaPoly>::from_key(key(
            "ecb97905fcc5b3a265114af93746f4f636cc0141e0f81c7ad28133fd7092fcf8",
        ));
        assert_ne!(seal(&mut ss.cipher_state), seal(&mut last_32));
    }
}
