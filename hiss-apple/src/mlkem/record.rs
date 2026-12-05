//! The persisted key record.
//!
//! Version 1, all bytes:
//!
//! ```text
//! 0..4   magic "hapq"
//! 4      version = 1
//! 5      parameter set: 1 = ML-KEM-768, 2 = ML-KEM-1024
//! 6      custody: 1 = Secure Enclave, 2 = software
//! 7      reason (software only; 0 for enclave): 1 Requested, 2 Fallback(OsTooOld),
//!        3 Fallback(NoSecureEnclave), 4 Fallback(UnsupportedTarget), 5 Imported
//! 8..40  check = SHA-256(bytes[0..8] ‖ payload)
//! 40..   payload: the enclave key blob (1..=16384 bytes) | the 64-byte seed d ‖ z
//! ```

use std::fmt;

use hiss::noise::{Hash, Sha256};

use crate::mlkem::ffi::ParamSet;
use crate::mlkem::{Error, Policy, SoftwareReason, StoredKeyError, Unavailable};

const MAGIC: &[u8; 4] = b"hapq";
const VERSION: u8 = 1;
const HEADER: usize = 8;
const CHECK: usize = 32;
const SEED: usize = 64;
/// The largest enclave blob the format holds.
pub(crate) const MAX_BLOB: usize = 16 * 1024;

const CUSTODY_ENCLAVE: u8 = 1;
const CUSTODY_SOFTWARE: u8 = 2;

/// A persisted key record.
///
/// For software custody it contains the plaintext 64-byte seed: it is wiped
/// on drop, but treat stored copies as the secret key. Wiping copies the
/// caller makes of [`as_bytes`](Self::as_bytes) is the caller's job.
///
/// Produced by `to_stored` on the key types and by the keychain helper;
/// parsed by `from_stored`. Not `Clone`; `Debug` prints the length only.
pub struct StoredKey(Vec<u8>);

impl StoredKey {
    /// The record's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The record's checksum field: SHA-256 over the header and the whole
    /// payload (the enclave blob, or the full 64-byte seed).
    ///
    /// Pin it at enrolment beside the public key. At start-up, compare it
    /// with `key.to_stored()?.fingerprint()` after `from_stored`, or, before
    /// loading, with the fingerprint of an unparsed `StoredKey` (what the
    /// keychain helper returns, or [`from_bytes`](Self::from_bytes) over
    /// bytes read from elsewhere). The second form is sound only together with a
    /// successful `from_stored` of the same bytes, which is what verifies
    /// that the checksum field matches the record; comparing it first means
    /// a rewritten record is never loaded.
    ///
    /// It changes whenever the record does, including a change to the seed
    /// that the public key does not reflect. It is not needed by peers.
    ///
    /// A value too short to carry the field has the all-zero fingerprint;
    /// `from_stored` rejects it.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        if let Some(field) = self.0.get(HEADER..HEADER + CHECK) {
            out.copy_from_slice(field);
        }
        out
    }

    /// Wrap bytes read back from storage (a file, for example), unparsed.
    ///
    /// Nothing is checked here: `from_stored` is what parses and verifies a
    /// record. This exists so that a record kept outside the keychain helper
    /// has a [`fingerprint`](Self::fingerprint) to compare before it is
    /// loaded, and is wiped on drop like any other `StoredKey`.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for StoredKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for StoredKey {
    fn drop(&mut self) {
        hiss::zeroize::zeroize_bytes(&mut self.0);
    }
}

impl fmt::Debug for StoredKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StoredKey({} bytes)", self.0.len())
    }
}

// The checksum covers the header and the whole payload, all 64 seed bytes included, and is checked before the payload is used.
fn checksum(header: &[u8], payload: &[u8]) -> Vec<u8> {
    <Sha256 as Hash>::hash_two(header, payload)
}

fn reason_code(reason: SoftwareReason) -> Option<u8> {
    Some(match reason {
        SoftwareReason::Requested => 1,
        SoftwareReason::Fallback(Unavailable::OsTooOld) => 2,
        SoftwareReason::Fallback(Unavailable::NoSecureEnclave) => 3,
        SoftwareReason::Fallback(Unavailable::UnsupportedTarget) => 4,
        SoftwareReason::Imported => 5,
        SoftwareReason::Ephemeral | SoftwareReason::Fallback(Unavailable::EnclaveUnreachable) => {
            return None;
        }
    })
}

fn reason_from(code: u8) -> Option<SoftwareReason> {
    Some(match code {
        1 => SoftwareReason::Requested,
        2 => SoftwareReason::Fallback(Unavailable::OsTooOld),
        3 => SoftwareReason::Fallback(Unavailable::NoSecureEnclave),
        4 => SoftwareReason::Fallback(Unavailable::UnsupportedTarget),
        5 => SoftwareReason::Imported,
        _ => return None,
    })
}

fn write<S: ParamSet>(custody: u8, reason: u8, payload: &[u8]) -> StoredKey {
    let header = [
        MAGIC[0],
        MAGIC[1],
        MAGIC[2],
        MAGIC[3],
        VERSION,
        S::CODE,
        custody,
        reason,
    ];
    let check = checksum(&header, payload);
    // Exact capacity: no reallocation can leave a copy of a seed behind.
    let mut out = Vec::with_capacity(HEADER + CHECK + payload.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&check);
    out.extend_from_slice(payload);
    StoredKey(out)
}

/// The record for an enclave key's blob.
pub(crate) fn write_enclave<S: ParamSet>(blob: &[u8]) -> StoredKey {
    debug_assert!((1..=MAX_BLOB).contains(&blob.len()));
    write::<S>(CUSTODY_ENCLAVE, 0, blob)
}

/// The record for a software key's seed; `Err(Policy)` for a reason that is
/// never stored (`Ephemeral`, `Fallback(EnclaveUnreachable)`).
pub(crate) fn write_software<S: ParamSet>(
    seed: &[u8; SEED],
    reason: SoftwareReason,
) -> Result<StoredKey, Error> {
    let code = reason_code(reason).ok_or(Error::Policy)?;
    Ok(write::<S>(CUSTODY_SOFTWARE, code, seed))
}

/// Returned by parse, together with the payload slice it checked, once the
/// header, parameter set, lengths, checksum and policy have been checked. The
/// private field means only this module can construct it; parse is the only
/// place that does.
pub(crate) struct Verified(());

/// What [`parse`] found.
pub(crate) enum Parsed<'a, S: ParamSet> {
    /// The token and the checked blob.
    Enclave(Verified, &'a [u8]),
    /// The software key and its recorded reason.
    Software(S::Private, SoftwareReason),
}

/// Parse and check a record for parameter set `S`, then apply `policy`.
/// Makes no FFI call.
pub(crate) fn parse<S: ParamSet>(bytes: &[u8], policy: Policy) -> Result<Parsed<'_, S>, Error> {
    let bad = |e| Err(Error::StoredKey(e));

    // 1. length, magic, version
    if bytes.len() < HEADER + CHECK + 1 {
        return bad(StoredKeyError::Truncated);
    }
    let (header, rest) = bytes.split_at(HEADER);
    let (check, payload) = rest.split_at(CHECK);
    if header[..4] != MAGIC[..] {
        return bad(StoredKeyError::BadMagic);
    }
    if header[4] != VERSION {
        return bad(StoredKeyError::UnknownVersion);
    }
    // 2. parameter set
    if header[5] != S::CODE {
        return bad(StoredKeyError::WrongParameterSet);
    }
    // 3. custody and reason
    let reason = match header[6] {
        CUSTODY_ENCLAVE if header[7] == 0 => None,
        CUSTODY_ENCLAVE => return bad(StoredKeyError::UnknownReason),
        CUSTODY_SOFTWARE => match reason_from(header[7]) {
            Some(reason) => Some(reason),
            None => return bad(StoredKeyError::UnknownReason),
        },
        _ => return bad(StoredKeyError::UnknownCustody),
    };
    // 4. payload length
    match reason {
        None if payload.len() > MAX_BLOB => return bad(StoredKeyError::TooLong),
        Some(_) if payload.len() < SEED => return bad(StoredKeyError::Truncated),
        Some(_) if payload.len() > SEED => return bad(StoredKeyError::TooLong),
        _ => {}
    }
    // 5. checksum, before the payload is used in any way
    if checksum(header, payload) != check {
        return bad(StoredKeyError::ChecksumMismatch);
    }
    // 6. policy
    match (reason, policy) {
        (None, Policy::SoftwareOnly) | (Some(_), Policy::RequireEnclave) => {
            return Err(Error::Policy);
        }
        _ => {}
    }
    // 7. the result
    match reason {
        None => Ok(Parsed::Enclave(Verified(()), payload)),
        Some(reason) => {
            let mut seed = [0u8; SEED];
            seed.copy_from_slice(payload);
            let key = S::from_seed(&seed);
            hiss::zeroize::zeroize_array(&mut seed);
            Ok(Parsed::Software(key?, reason))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mlkem::ffi::{Set768, Set1024};

    fn software_record<S: ParamSet>(seed: &[u8; SEED]) -> StoredKey {
        write_software::<S>(seed, SoftwareReason::Requested).unwrap()
    }

    fn seed() -> [u8; SEED] {
        core::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ 0x5a)
    }

    fn err<S: ParamSet>(bytes: &[u8]) -> Error {
        match parse::<S>(bytes, Policy::PreferEnclave) {
            Ok(_) => panic!("record accepted"),
            Err(e) => e,
        }
    }

    #[test]
    fn fingerprint_is_the_check_field_and_zero_when_short() {
        let rec = software_record::<Set768>(&seed());
        assert_eq!(&rec.fingerprint()[..], &rec.as_bytes()[8..40]);
        for n in [0, 1, 12, 39] {
            assert_eq!(
                StoredKey::from_bytes(vec![0xAB; n]).fingerprint(),
                [0u8; 32]
            );
        }
        assert_eq!(
            StoredKey::from_bytes(vec![0xAB; 40]).fingerprint(),
            [0xAB; 32]
        );
    }

    #[test]
    fn every_stored_key_error() {
        let rec = software_record::<Set768>(&seed());
        let r = rec.as_bytes();
        let sk = |e| Error::StoredKey(e);

        assert_eq!(err::<Set768>(&r[..40]), sk(StoredKeyError::Truncated));
        let mut b = r.to_vec();
        b[0] = b'x';
        assert_eq!(err::<Set768>(&b), sk(StoredKeyError::BadMagic));
        let mut b = r.to_vec();
        b[4] = 2;
        assert_eq!(err::<Set768>(&b), sk(StoredKeyError::UnknownVersion));
        assert_eq!(err::<Set1024>(r), sk(StoredKeyError::WrongParameterSet));
        let mut b = r.to_vec();
        b[6] = 3;
        assert_eq!(err::<Set768>(&b), sk(StoredKeyError::UnknownCustody));
        let mut b = r.to_vec();
        b[7] = 0;
        assert_eq!(err::<Set768>(&b), sk(StoredKeyError::UnknownReason));
        let mut b = r.to_vec();
        b[7] = 6;
        assert_eq!(err::<Set768>(&b), sk(StoredKeyError::UnknownReason));
        // A software record one byte short or long.
        assert_eq!(
            err::<Set768>(&r[..r.len() - 1]),
            sk(StoredKeyError::Truncated)
        );
        let mut b = r.to_vec();
        b.push(0);
        assert_eq!(err::<Set768>(&b), sk(StoredKeyError::TooLong));
        let mut b = r.to_vec();
        b[40] ^= 1;
        assert_eq!(err::<Set768>(&b), sk(StoredKeyError::ChecksumMismatch));
        // An enclave record with a reason byte, and one longer than the format allows.
        let blob = [7u8; 100];
        let mut b = write_enclave::<Set768>(&blob).as_bytes().to_vec();
        b[7] = 1;
        assert_eq!(err::<Set768>(&b), sk(StoredKeyError::UnknownReason));
        let long = write::<Set768>(CUSTODY_ENCLAVE, 0, &vec![7u8; MAX_BLOB + 1]);
        assert_eq!(err::<Set768>(long.as_bytes()), sk(StoredKeyError::TooLong));
        let max = write::<Set768>(CUSTODY_ENCLAVE, 0, &vec![7u8; MAX_BLOB]);
        assert!(parse::<Set768>(max.as_bytes(), Policy::PreferEnclave).is_ok());
    }

    fn every_bit_flip_rejected<S: ParamSet>() {
        let rec = software_record::<S>(&seed());
        let r = rec.as_bytes();
        assert!(parse::<S>(r, Policy::PreferEnclave).is_ok());
        for i in 0..r.len() {
            for bit in 0..8 {
                let mut b = r.to_vec();
                b[i] ^= 1 << bit;
                let e = err::<S>(&b);
                if i >= 8 {
                    // The checksum and all 64 seed bytes, z included.
                    assert_eq!(
                        e,
                        Error::StoredKey(StoredKeyError::ChecksumMismatch),
                        "byte {i}"
                    );
                }
            }
        }
    }

    #[test]
    fn every_bit_flip_of_a_software_record_is_rejected() {
        every_bit_flip_rejected::<Set768>();
        every_bit_flip_rejected::<Set1024>();
    }

    #[test]
    fn policy_after_checksum() {
        let rec = software_record::<Set768>(&seed());
        assert_eq!(
            parse::<Set768>(rec.as_bytes(), Policy::RequireEnclave).err(),
            Some(Error::Policy)
        );
        let mut b = rec.as_bytes().to_vec();
        b[60] ^= 1;
        assert_eq!(
            parse::<Set768>(&b, Policy::RequireEnclave).err(),
            Some(Error::StoredKey(StoredKeyError::ChecksumMismatch))
        );
        let enc = write_enclave::<Set768>(&[1u8; 76]);
        assert_eq!(
            parse::<Set768>(enc.as_bytes(), Policy::SoftwareOnly).err(),
            Some(Error::Policy)
        );
    }

    #[test]
    fn unstored_reasons_are_refused() {
        for reason in [
            SoftwareReason::Ephemeral,
            SoftwareReason::Fallback(Unavailable::EnclaveUnreachable),
        ] {
            assert_eq!(
                write_software::<Set768>(&seed(), reason).err(),
                Some(Error::Policy)
            );
        }
        for code in 1..=5 {
            let reason = reason_from(code).unwrap();
            assert_eq!(reason_code(reason), Some(code));
        }
    }

    /// The checksum is not keyed: whoever can write a record can recompute it. A changed second seed half keeps the public key, so only the record's fingerprint shows the change.
    #[test]
    fn z_only_change_with_recomputed_checksum() {
        use crate::mlkem::{AppleMlKem768PrivateKey, AppleMlKem1024PrivateKey};
        macro_rules! case {
            ($key:ty, $set:ty) => {{
                let rec = software_record::<$set>(&seed());
                let original = <$key>::from_stored(rec.as_bytes(), Policy::PreferEnclave).unwrap();
                let mut b = rec.as_bytes().to_vec();
                b[40 + 32] ^= 1;
                assert_eq!(
                    <$key>::from_stored(&b, Policy::PreferEnclave).err(),
                    Some(Error::StoredKey(StoredKeyError::ChecksumMismatch))
                );
                let sum = checksum(&b[0..8], &b[40..]);
                b[8..40].copy_from_slice(&sum);
                let changed = <$key>::from_stored(&b, Policy::PreferEnclave).unwrap();
                assert_eq!(
                    changed.public_key().as_ref(),
                    original.public_key().as_ref()
                );
                assert_ne!(
                    changed.to_stored().unwrap().fingerprint(),
                    rec.fingerprint()
                );
                assert_eq!(changed.to_stored().unwrap().as_bytes(), &b[..]);
            }};
        }
        case!(AppleMlKem768PrivateKey, Set768);
        case!(AppleMlKem1024PrivateKey, Set1024);
    }
}
