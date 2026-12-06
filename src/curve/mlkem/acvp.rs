//! NIST ACVP ML-KEM vectors (FIPS 203), replayed through `hiss`'s API.
//!
//! The vendored files under `tests/vectors/mlkem/acvp/` are the
//! `internalProjection.json` files of `usnistgov/ACVP-Server`, reduced by
//! `filter.py` (beside them) to the ML-KEM-768 and ML-KEM-1024 groups `hiss`
//! can replay; `PROVENANCE.md` there records the pin, the hashes and what
//! was dropped. Each group kind is driven through the public surface:
//!
//! * **keyGen** — `d` and `z` are served, in that order, by a scripted RNG
//!   to [`CryptoKeyProvider::generate_static_key`]: the public key must equal
//!   `ek` and the expanded decapsulation key `dk`. This also pins the coin
//!   order.
//! * **encapsulation** — `m` is served by a scripted RNG to
//!   [`KemProvider::encapsulate`] on the parsed `ek`: the ciphertext and
//!   secret must equal `c` and `k`.
//! * **encapsulationKeyCheck** — `testPassed` must equal whether the public
//!   key's `from_bytes` accepts `ek`; a failure must be the modulus error.
//! * **decapsulation** (seed key format) — the key is imported with
//!   `from_seed(d ‖ z)` and must reproduce `ek` and `dk`; decapsulating `c`
//!   must give `k`, for valid and modified ciphertexts alike (implicit
//!   rejection).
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
    let rel = format!("mlkem/acvp/{name}.json");
    let text = crate::test_vectors::read_to_string(&rel)?;
    let parsed = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("{}: {e}", crate::test_vectors::path(&rel).display()));
    Some(parsed)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct File {
    algorithm: String,
    mode: String,
    test_groups: Vec<Group>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Group {
    parameter_set: String,
    #[serde(default)]
    function: Option<String>,
    #[serde(default)]
    key_format: Option<String>,
    tests: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    tc_id: u32,
    #[serde(default)]
    d: Option<String>,
    #[serde(default)]
    z: Option<String>,
    #[serde(default)]
    ek: Option<String>,
    #[serde(default)]
    dk: Option<String>,
    #[serde(default)]
    m: Option<String>,
    #[serde(default)]
    c: Option<String>,
    #[serde(default)]
    k: Option<String>,
    #[serde(default)]
    test_passed: Option<bool>,
}

fn hx(s: &Option<String>, what: &str, tc: u32) -> Vec<u8> {
    hex::decode(s.as_deref().unwrap_or_else(|| panic!("tc {tc}: no {what}"))).unwrap()
}

/// What one group kind ran, per parameter set.
#[derive(Default, Debug, PartialEq, Eq)]
struct Ran {
    keygen: usize,
    encaps: usize,
    ek_pass: usize,
    ek_fail: usize,
    decaps: usize,
}

macro_rules! run_set {
    ($fn:ident, $marker:ident, $public:ident, $private:ident, $ciphertext:ident) => {
        fn $fn(g: &Group, mode: &str, ran: &mut Ran) {
            for t in &g.tests {
                let tc = t.tc_id;
                // A group without `function` takes the file's `mode`, as in
                // `filter.py`.
                match (g.function.as_deref().unwrap_or(mode), g.key_format.as_deref()) {
                    ("keyGen", _) => {
                        let (d, z) = (hx(&t.d, "d", tc), hx(&t.z, "z", tc));
                        let mut p = EphemeralOnly::new(Recorder::new(&[&d, &z]));
                        let key = CryptoKeyProvider::<$marker>::generate_static_key(&mut p).unwrap();
                        assert_eq!(&key.public_key().to_bytes()[..], &hx(&t.ek, "ek", tc)[..], "tc {tc} ek");
                        assert_eq!(key.secret.expanded.as_ref(), &hx(&t.dk, "dk", tc)[..], "tc {tc} dk");
                        assert_eq!(p.rng_for_test().calls, [32, 32], "tc {tc}");
                        ran.keygen += 1;
                    }
                    ("encapsulation", _) => {
                        let pk = $public::from_bytes(&hx(&t.ek, "ek", tc)).unwrap();
                        let m = hx(&t.m, "m", tc);
                        let mut p = EphemeralOnly::new(Recorder::new(&[&m]));
                        let (ct, k) = KemProvider::<$marker>::encapsulate(&mut p, &pk).unwrap();
                        assert_eq!(&ct.to_bytes()[..], &hx(&t.c, "c", tc)[..], "tc {tc} c");
                        assert_eq!(&k.as_bytes()[..], &hx(&t.k, "k", tc)[..], "tc {tc} k");
                        ran.encaps += 1;
                    }
                    ("encapsulationKeyCheck", _) => {
                        let parsed = $public::from_bytes(&hx(&t.ek, "ek", tc));
                        match t.test_passed {
                            Some(true) => {
                                assert!(parsed.is_ok(), "tc {tc}: valid ek rejected");
                                ran.ek_pass += 1;
                            }
                            Some(false) => {
                                assert_eq!(parsed.unwrap_err(), Error::PublicKeyNotReduced, "tc {tc}");
                                ran.ek_fail += 1;
                            }
                            None => panic!("tc {tc}: no testPassed"),
                        }
                    }
                    ("decapsulation", Some("seed")) => {
                        let mut seed = [0u8; 64];
                        seed[..32].copy_from_slice(&hx(&t.d, "d", tc));
                        seed[32..].copy_from_slice(&hx(&t.z, "z", tc));
                        let key = $private::from_seed(&seed).unwrap();
                        assert_eq!(&key.public_key().to_bytes()[..], &hx(&t.ek, "ek", tc)[..], "tc {tc} ek");
                        assert_eq!(key.secret.expanded.as_ref(), &hx(&t.dk, "dk", tc)[..], "tc {tc} dk");
                        let ct = $ciphertext::from_bytes(&hx(&t.c, "c", tc)).unwrap();
                        let p = EphemeralOnly::new(Recorder::new(&[]));
                        let k = KemProvider::<$marker>::decapsulate(&p, &key, &ct).unwrap();
                        assert_eq!(&k.as_bytes()[..], &hx(&t.k, "k", tc)[..], "tc {tc} k");
                        ran.decaps += 1;
                    }
                    (f, kf) => panic!("tc {tc}: group {f}/{kf:?} is not replayed; filter.py should have dropped it"),
                }
            }
        }
    };
}

run_set!(
    run768,
    MlKem768,
    MlKem768PublicKey,
    MlKem768PrivateKey,
    MlKem768Ciphertext
);
run_set!(
    run1024,
    MlKem1024,
    MlKem1024PublicKey,
    MlKem1024PrivateKey,
    MlKem1024Ciphertext
);

fn run(name: &str) -> Option<[Ran; 2]> {
    let f = load(name)?;
    assert_eq!(f.algorithm, "ML-KEM");
    let mut ran = [Ran::default(), Ran::default()];
    for g in &f.test_groups {
        match g.parameter_set.as_str() {
            "ML-KEM-768" => run768(g, &f.mode, &mut ran[0]),
            "ML-KEM-1024" => run1024(g, &f.mode, &mut ran[1]),
            other => panic!("{name}: parameter set {other} should have been filtered out"),
        }
    }
    Some(ran)
}

#[test]
fn acvp_keygen() {
    let want = || Ran {
        keygen: 25,
        ..Ran::default()
    };
    let Some(ran) = run("ML-KEM-keyGen-FIPS203") else {
        return;
    };
    assert_eq!(ran, [want(), want()]);
}

#[test]
fn acvp_encap_decap() {
    let want = || Ran {
        encaps: 25,
        ek_pass: 5,
        ek_fail: 5,
        ..Ran::default()
    };
    let Some(ran) = run("ML-KEM-encapDecap-FIPS203") else {
        return;
    };
    assert_eq!(ran, [want(), want()]);
}

#[test]
fn acvp_encap_decap_tr1() {
    let want = || Ran {
        encaps: 25,
        ek_pass: 5,
        ek_fail: 5,
        decaps: 15,
        ..Ran::default()
    };
    let Some(ran) = run("ML-KEM-encapDecap-FIPS203-tr1") else {
        return;
    };
    assert_eq!(ran, [want(), want()]);
}
