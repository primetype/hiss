//! Google Project Wycheproof ECDH vectors for P-384.
//!
//! Drives [`P384r1PrivateKey::dh`] over the raw-EC-point corpus
//! (`ecdh_secp384r1_ecpoint_test.json`): every `valid` agreement must
//! produce the published shared secret, and every `invalid` peer point —
//! off the curve, malformed, an x-coordinate with no point — must be
//! rejected.
//!
//! The one `acceptable` vector is decided here rather than left open: it
//! is a compressed public key, which [`P384r1PublicKey::from_bytes`]
//! accepts, so it must agree on the published secret. Any other
//! `acceptable` vector appearing in a refreshed corpus fails the test until
//! it is decided too.
//!
//! Vectors are vendored under `tests/vectors/wycheproof/` (Apache-2.0; see
//! that directory's `PROVENANCE.md`).
//!
//! They are in the repository only: the published crate leaves `tests/vectors/`
//! out, and a test run from it checks nothing here (see
//! `tests/common/vectors.rs`).

use super::{P384r1PrivateKey, P384r1PublicKey};
use serde::Deserialize;

/// Under `tests/vectors/`, in the repository only: see [`crate::test_vectors`].
const ECDH_VECTORS: &str = "wycheproof/ecdh_secp384r1_ecpoint_test.json";

/// The `acceptable` vectors, each with the outcome this crate commits to:
/// `true` = accepted and must match the published secret.
const ACCEPTABLE: &[(u32, bool)] = &[
    // tcId 2, "compressed public key" [CompressedPublic, CompressedPoint].
    (2, true),
];

const SCALAR: usize = P384r1PrivateKey::SIZE;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EcdhFile {
    number_of_tests: usize,
    test_groups: Vec<EcdhGroup>,
}

#[derive(Deserialize)]
struct EcdhGroup {
    tests: Vec<EcdhCase>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EcdhCase {
    tc_id: u32,
    comment: String,
    #[serde(default)]
    flags: Vec<String>,
    public: String,
    private: String,
    #[serde(default)]
    shared: String,
    result: String,
}

/// Wycheproof writes the private scalar as a signed big-endian integer, so
/// it may carry a leading `00` or be shorter than the field; left-pad or
/// strip zero bytes to exactly [`SCALAR`] bytes.
fn scalar(hex_str: &str) -> [u8; SCALAR] {
    let raw = hex::decode(hex_str).expect("hex private key");
    let mut out = [0u8; SCALAR];
    if raw.len() <= SCALAR {
        out[SCALAR - raw.len()..].copy_from_slice(&raw);
    } else {
        let (pad, tail) = raw.split_at(raw.len() - SCALAR);
        assert!(
            pad.iter().all(|&b| b == 0),
            "private key wider than the curve"
        );
        out.copy_from_slice(tail);
    }
    out
}

fn ecdh(private: &str, public: &str) -> Option<Vec<u8>> {
    let sk = P384r1PrivateKey::from_bytes(scalar(private))
        .expect("Wycheproof private keys are in range");
    let pk = P384r1PublicKey::from_bytes(&hex::decode(public).ok()?).ok()?;
    Some(
        sk.dh(&pk)
            .expect("a parsed key never gives the identity")
            .as_bytes()
            .to_vec(),
    )
}

#[test]
fn wycheproof_ecdh_secp384r1() {
    let Some(json) = crate::test_vectors::read_to_string(ECDH_VECTORS) else {
        return;
    };
    let file: EcdhFile = serde_json::from_str(&json).expect("valid wycheproof json");

    let mut total = 0usize;
    let mut acceptable_seen = 0usize;
    let mut mismatches = Vec::new();
    for case in file.test_groups.iter().flat_map(|g| &g.tests) {
        total += 1;
        let got = ecdh(&case.private, &case.public);
        let expected = hex::decode(&case.shared).expect("hex shared secret");
        let accept = match case.result.as_str() {
            "valid" => true,
            "invalid" => false,
            "acceptable" => {
                acceptable_seen += 1;
                ACCEPTABLE
                    .iter()
                    .find(|(id, _)| *id == case.tc_id)
                    .unwrap_or_else(|| panic!("tc{}: undecided acceptable vector", case.tc_id))
                    .1
            }
            other => panic!("tc{}: unexpected result {other:?}", case.tc_id),
        };
        let ok = if accept {
            got.as_deref() == Some(&expected[..])
        } else {
            got.is_none()
        };
        if !ok {
            mismatches.push(format!(
                "tc{}: result={} got={:?} | {} | flags={:?}",
                case.tc_id,
                case.result,
                got.map(hex::encode),
                case.comment,
                case.flags
            ));
        }
    }

    assert_eq!(total, file.number_of_tests, "consumed every vector");
    assert_eq!(total, 790, "the pinned file holds 790 vectors");
    assert_eq!(acceptable_seen, ACCEPTABLE.len(), "every decision is used");
    assert!(
        mismatches.is_empty(),
        "{} / {} Wycheproof ECDH mismatches:\n{}",
        mismatches.len(),
        total,
        mismatches.join("\n"),
    );
}
