//! Project Wycheproof ML-KEM vectors, replayed through `hiss`'s API.
//!
//! Three files per parameter set, vendored verbatim under
//! `tests/vectors/mlkem/wycheproof/` (Apache-2.0; see `PROVENANCE.md` in
//! `tests/vectors/mlkem/`):
//!
//! * `mlkem_*_keygen_seed_test.json` — the seed `d ‖ z` is served by a
//!   scripted RNG to key generation: the public key must equal `ek`, the
//!   expanded key `dk`, and `from_seed` must agree.
//! * `mlkem_*_encaps_test.json` — every `valid` case parses `ek` and
//!   encapsulates with `m` served by a scripted RNG, reproducing `c` and
//!   `K`. Every `invalid` case is an `ek` that `from_bytes` must reject, and
//!   the variant is decided by the case: a wrong length is
//!   `InvalidPublicKeyLength`, an unreduced coefficient (`Public key not
//!   reduced`, flag `ModulusOverflow`) is `PublicKeyNotReduced`.
//! * `mlkem_*_test.json` — every `valid` case imports the seed, checks `ek`
//!   when present, and decapsulates `c` to `K`, bit-flipped, malleated and
//!   `strcmp` ciphertexts included (implicit rejection). The `invalid` cases
//!   are a ciphertext of the wrong length, which `from_bytes` must reject,
//!   and a seed of the wrong length, which `from_seed` cannot even be called
//!   with (it takes `&[u8; 64]`); the test asserts the length is indeed not
//!   64.
//!
//! No file holds an `acceptable` case at the pin; one appearing in a
//! refreshed file fails the test until it is decided. The ML-KEM files with
//! an expanded decapsulation key as input
//! (`mlkem_*_semi_expanded_decaps_test.json`) are not vendored: `hiss`
//! imports no expanded key.
//!
//! The vectors are in the repository only: the published crate leaves
//! `tests/vectors/` out, and a test run from it checks nothing here (see
//! `tests/common/vectors.rs`).

use super::tests::Recorder;
use super::*;
use crate::provider::{CryptoKeyProvider, EphemeralOnly, KemProvider};
use serde::Deserialize;

/// `None` only in a crate unpacked from a package, which does not hold the
/// vectors: see [`crate::test_vectors`].
fn load(name: &str) -> Option<File> {
    let rel = format!("mlkem/wycheproof/{name}");
    let text = crate::test_vectors::read_to_string(&rel)?;
    let parsed = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("{}: {e}", crate::test_vectors::path(&rel).display()));
    Some(parsed)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct File {
    number_of_tests: usize,
    test_groups: Vec<Group>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Group {
    parameter_set: String,
    tests: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    tc_id: u32,
    #[serde(default)]
    comment: String,
    #[serde(default)]
    flags: Vec<String>,
    #[serde(default)]
    seed: String,
    #[serde(default)]
    ek: String,
    #[serde(default)]
    dk: String,
    #[serde(default)]
    m: String,
    #[serde(default)]
    c: String,
    #[serde(default, rename = "K")]
    k: String,
    result: String,
}

fn hx(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

/// Every case of a file, checked against the declared count and parameter
/// set; `None` as for [`load`].
fn cases(name: &str, set: &str) -> Option<Vec<Case>> {
    let f = load(name)?;
    let mut out = Vec::new();
    for g in f.test_groups {
        assert_eq!(g.parameter_set, set, "{name}");
        out.extend(g.tests);
    }
    assert_eq!(out.len(), f.number_of_tests, "{name}: numberOfTests");
    Some(out)
}

/// What a file's run decided, by class.
#[derive(Default, Debug, PartialEq, Eq)]
struct Tally {
    valid: usize,
    bad_length: usize,
    not_reduced: usize,
    bad_ciphertext_length: usize,
    bad_seed_length: usize,
}

macro_rules! wycheproof_set {
    ($m:ident, $set:literal, $file:literal, $marker:ident, $public:ident, $private:ident,
     $ciphertext:ident, $ek_len:literal) => {
        mod $m {
            use super::*;

            #[test]
            fn keygen_seed() {
                let mut tally = Tally::default();
                let Some(all) = cases(concat!("mlkem_", $file, "_keygen_seed_test.json"), $set)
                else {
                    return;
                };
                for t in all {
                    let tc = t.tc_id;
                    assert_eq!(t.result, "valid", "tc {tc}: undecided result");
                    let seed = hx(&t.seed);
                    let mut p = EphemeralOnly::new(Recorder::new(&[&seed]));
                    let key = CryptoKeyProvider::<$marker>::generate_static_key(&mut p).unwrap();
                    assert_eq!(
                        &key.public_key().to_bytes()[..],
                        &hx(&t.ek)[..],
                        "tc {tc} ek"
                    );
                    assert_eq!(key.secret.expanded.as_ref(), &hx(&t.dk)[..], "tc {tc} dk");
                    let imported = $private::from_seed(&seed.try_into().unwrap()).unwrap();
                    assert_eq!(imported.public_key(), key.public_key(), "tc {tc}");
                    tally.valid += 1;
                }
                assert_eq!(
                    tally,
                    Tally {
                        valid: 100,
                        ..Tally::default()
                    }
                );
            }

            #[test]
            fn encaps() {
                let mut tally = Tally::default();
                let Some(all) = cases(concat!("mlkem_", $file, "_encaps_test.json"), $set) else {
                    return;
                };
                for t in all {
                    let tc = t.tc_id;
                    let ek = hx(&t.ek);
                    match t.result.as_str() {
                        "valid" => {
                            let pk = $public::from_bytes(&ek).unwrap();
                            let mut p = EphemeralOnly::new(Recorder::new(&[&hx(&t.m)]));
                            let (ct, k) = KemProvider::<$marker>::encapsulate(&mut p, &pk).unwrap();
                            assert_eq!(&ct.to_bytes()[..], &hx(&t.c)[..], "tc {tc} c");
                            assert_eq!(&k.as_bytes()[..], &hx(&t.k)[..], "tc {tc} K");
                            tally.valid += 1;
                        }
                        "invalid" => {
                            let err = $public::from_bytes(&ek).unwrap_err();
                            if ek.len() != $ek_len {
                                assert!(t.comment.contains("too"), "tc {tc}: {}", t.comment);
                                assert_eq!(err, Error::InvalidPublicKeyLength, "tc {tc}");
                                tally.bad_length += 1;
                            } else {
                                assert!(
                                    t.comment == "Public key not reduced"
                                        || t.flags.iter().any(|f| f == "ModulusOverflow"),
                                    "tc {tc}: undecided invalid case: {} {:?}",
                                    t.comment,
                                    t.flags
                                );
                                assert_eq!(err, Error::PublicKeyNotReduced, "tc {tc}");
                                tally.not_reduced += 1;
                            }
                        }
                        other => panic!("tc {tc}: undecided result {other}"),
                    }
                }
                let overflow = if $ek_len == 1184 { 12 } else { 16 };
                assert_eq!(
                    tally,
                    Tally {
                        valid: 133,
                        bad_length: 20,
                        not_reduced: 100 + overflow,
                        ..Tally::default()
                    }
                );
            }

            #[test]
            fn decaps_seed_format() {
                let mut tally = Tally::default();
                let p = EphemeralOnly::new(Recorder::new(&[]));
                let Some(all) = cases(concat!("mlkem_", $file, "_test.json"), $set) else {
                    return;
                };
                for t in all {
                    let tc = t.tc_id;
                    let seed = hx(&t.seed);
                    let c = hx(&t.c);
                    match t.result.as_str() {
                        "valid" => {
                            let key = $private::from_seed(&seed.try_into().unwrap()).unwrap();
                            if !t.ek.is_empty() {
                                assert_eq!(
                                    &key.public_key().to_bytes()[..],
                                    &hx(&t.ek)[..],
                                    "tc {tc} ek"
                                );
                            }
                            let ct = $ciphertext::from_bytes(&c).unwrap();
                            let k = KemProvider::<$marker>::decapsulate(&p, &key, &ct).unwrap();
                            assert_eq!(&k.as_bytes()[..], &hx(&t.k)[..], "tc {tc} K");
                            tally.valid += 1;
                        }
                        "invalid" if t.comment.starts_with("Ciphertext too") => {
                            assert_eq!(
                                $ciphertext::from_bytes(&c).unwrap_err(),
                                Error::InvalidCiphertextLength,
                                "tc {tc}"
                            );
                            tally.bad_ciphertext_length += 1;
                        }
                        "invalid" if t.comment.starts_with("Private key too") => {
                            assert!(<[u8; 64]>::try_from(&seed[..]).is_err(), "tc {tc}");
                            tally.bad_seed_length += 1;
                        }
                        other => panic!("tc {tc}: undecided case {other}: {}", t.comment),
                    }
                }
                let valid = if $ek_len == 1184 { 161 } else { 162 };
                assert_eq!(
                    tally,
                    Tally {
                        valid,
                        bad_ciphertext_length: 20,
                        bad_seed_length: 20,
                        ..Tally::default()
                    }
                );
            }
        }
    };
}

wycheproof_set!(
    set768,
    "ML-KEM-768",
    "768",
    MlKem768,
    MlKem768PublicKey,
    MlKem768PrivateKey,
    MlKem768Ciphertext,
    1184
);
wycheproof_set!(
    set1024,
    "ML-KEM-1024",
    "1024",
    MlKem1024,
    MlKem1024PublicKey,
    MlKem1024PrivateKey,
    MlKem1024Ciphertext,
    1568
);
