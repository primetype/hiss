//! Project Wycheproof ML-DSA vectors, replayed through `hiss`'s API.
//!
//! Two files per parameter set, vendored verbatim under
//! `tests/vectors/mldsa/wycheproof/` (Apache-2.0; see `PROVENANCE.md` in
//! `tests/vectors/mldsa/`):
//!
//! * `mldsa_*_verify_test.json` — through the **public** path: the public
//!   key with `from_bytes`, the signature with the signature type's
//!   `from_bytes` under a domain declared here for the vector's context
//!   (`NoContext` for an absent or empty one), then `verify`. A wrong-length
//!   key must be refused as `InvalidPublicKeyLength` and a wrong-length
//!   signature as `InvalidSignatureLength`. Only the cases with a 256-byte
//!   context, which no domain type can carry, go through the crate-private
//!   `verify_with_context`, which must reject them. The class counts and the
//!   per-flag counts are asserted as literals, so that a class that silently
//!   stops reaching `verify` turns red.
//! * `mldsa_*_sign_seed_test.json` — the key is imported with the public
//!   `from_seed` and must reproduce the group's public key; then
//!   [`MlDsaSigner`](crate::provider::MlDsaSigner) →
//!   `SigningProvider::sign`, under a domain declared here for the vector's
//!   context and over a generator that returns the vector's `rnd` (zeros
//!   where it has none: the deterministic variant) for exactly one request,
//!   must reproduce `sig` byte for byte, and the signature, rebuilt with the public
//!   `from_bytes`, must pass the public `verify` under the public key rebuilt
//!   with `from_bytes`. The cases that carry only `mu` are skipped and
//!   counted (there is no external-μ entry); the cases whose seed is not 32
//!   bytes are counted as unrepresentable (`from_seed` takes `&[u8; 32]`),
//!   not as rejected; the case with a 256-byte context goes through the
//!   crate-private `sign_with_context`, which must refuse it.
//!
//! No file holds an `acceptable` case at the pin; one appearing in a
//! refreshed file fails the test until it is decided. The `noseed` signing
//! files (an expanded private key as input) are not vendored: `hiss`
//! imports no expanded key.
//!
//! The vectors are in the repository only: the published crate leaves
//! `tests/vectors/` out, and a test run from it checks nothing here (see
//! `tests/common/vectors.rs`).

use super::tests::Recorder;
use super::*;
use crate::provider::{MlDsaSigner, SigningProvider};
use serde::Deserialize;

/// `None` only in a crate unpacked from a package, which does not hold the
/// vectors: see [`crate::test_vectors`].
fn load(name: &str) -> Option<File> {
    let rel = format!("mldsa/wycheproof/{name}");
    let text = crate::test_vectors::read_to_string(&rel)?;
    let parsed = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("{}: {e}", crate::test_vectors::path(&rel).display()));
    Some(parsed)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct File {
    algorithm: String,
    number_of_tests: usize,
    test_groups: Vec<Group>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Group {
    /// `null` in the groups whose seed has the wrong length.
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    private_seed: Option<String>,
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
    msg: Option<String>,
    #[serde(default)]
    mu: Option<String>,
    #[serde(default)]
    ctx: Option<String>,
    #[serde(default)]
    rnd: Option<String>,
    #[serde(default)]
    sig: String,
    result: String,
}

fn hx(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

/// A case with its group's public key and seed (both absent in the groups
/// whose seed has the wrong length).
type Entry = (Option<String>, Option<String>, Case);

/// Every case of a file with its group's public key and seed, checked
/// against the declared count and algorithm; `None` as for [`load`].
fn cases(name: &str, set: &str) -> Option<Vec<Entry>> {
    let f = load(name)?;
    assert_eq!(f.algorithm, set, "{name}");
    let mut out = Vec::new();
    for g in f.test_groups {
        for t in g.tests {
            out.push((g.public_key.clone(), g.private_seed.clone(), t));
        }
    }
    assert_eq!(out.len(), f.number_of_tests, "{name}: numberOfTests");
    Some(out)
}

crate::mldsa_context! {
    /// The seven-byte context of the vectors, `b"Context"`.
    struct Seven = b"Context";
}

crate::mldsa_context! {
    /// The vectors' longest valid context: 255 bytes `0x41`.
    struct Longest41 = &[0x41; 255];
}

/// The bytes `00 01 … fe`.
const COUNTING: [u8; 255] = {
    let mut out = [0u8; 255];
    let mut i = 0;
    while i < 255 {
        out[i] = i as u8;
        i += 1;
    }
    out
};

crate::mldsa_context! {
    /// The sign-from-seed vectors' other 255-byte context, `00 01 … fe`.
    struct Counting = &COUNTING;
}

/// Which domain type carries a vector's context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Domain {
    Empty,
    Seven,
    Longest41,
    Counting,
    TooLong,
}

fn domain(ctx: &[u8]) -> Domain {
    match ctx {
        [] => Domain::Empty,
        c if c == Seven::CONTEXT => Domain::Seven,
        c if c == Longest41::CONTEXT => Domain::Longest41,
        c if c == Counting::CONTEXT => Domain::Counting,
        c if c.len() > MAX_CONTEXT_SIZE => Domain::TooLong,
        c => panic!("a context of {} bytes no domain here carries", c.len()),
    }
}

/// What a verification file's run decided, by class, through the public
/// path, and the contexts of the cases that reached `verify`.
#[derive(Default, Debug, PartialEq, Eq)]
struct VerifyTally {
    accepted: usize,
    rejected: usize,
    bad_public_key_length: usize,
    bad_signature_length: usize,
    too_long_context: usize,
    context_empty: usize,
    context_seven: usize,
    context_255: usize,
}

/// What a sign-from-seed file's run decided.
#[derive(Default, Debug, PartialEq, Eq)]
struct SignTally {
    signed: usize,
    context_empty: usize,
    context_seven: usize,
    context_255: usize,
    with_rnd: usize,
    mu_only: usize,
    bad_seed_length: usize,
    too_long_context: usize,
}

/// Per flag, `(valid, invalid)` counts among the cases that reached `verify`.
type FlagCounts = std::collections::BTreeMap<String, (usize, usize)>;

fn flags(want: &[(&str, usize, usize)]) -> FlagCounts {
    want.iter()
        .map(|&(f, v, i)| (f.to_string(), (v, i)))
        .collect()
}

macro_rules! wycheproof_set {
    ($m:ident, $set:literal, $file:literal, $marker:ident, $public:ident, $private:ident,
     $signature:ident, $pk_len:literal, $sig_len:literal) => {
        mod $m {
            use super::*;

            /// Verify through the public path under domain `D`.
            fn verify_as<D: MlDsaContext>(
                pk: &$public,
                sig: &[u8],
                msg: &[u8],
            ) -> Result<bool, Error> {
                let sig = $signature::<D>::from_bytes(sig)?;
                Ok(pk.verify(&sig, msg))
            }

            /// Sign through `MlDsaSigner` under domain `D`, over a generator
            /// that returns `rnd` for exactly one request, then verify
            /// through the public path.
            fn sign_as<D: MlDsaContext>(key: &$private, msg: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
                let signer = MlDsaSigner::new(Recorder::new(&[rnd]));
                let sig = SigningProvider::<$marker<D>>::sign(&signer, key, msg).unwrap();
                assert_eq!(signer.into_inner().unwrap().calls, [32]);
                let pk = $public::from_bytes(key.public_key().as_ref()).unwrap();
                let back = $signature::<D>::from_bytes(sig.as_ref()).unwrap();
                assert!(pk.verify(&back, msg));
                sig.as_ref().to_vec()
            }

            pub(super) fn verify() -> Option<(VerifyTally, FlagCounts)> {
                let mut tally = VerifyTally::default();
                let mut per_flag = FlagCounts::new();
                for (pk, _, t) in cases(concat!("mldsa_", $file, "_verify_test.json"), $set)? {
                    let tc = t.tc_id;
                    let valid = match t.result.as_str() {
                        "valid" => true,
                        "invalid" => false,
                        other => panic!("tc {tc}: undecided result {other}"),
                    };
                    let has = |f: &str| t.flags.iter().any(|x| x == f);
                    let (pk, sig, msg) = (
                        hx(pk.as_deref().unwrap()),
                        hx(&t.sig),
                        hx(t.msg.as_deref().unwrap()),
                    );
                    let ctx = t.ctx.as_deref().map(hx).unwrap_or_default();
                    let d = domain(&ctx);
                    if d == Domain::TooLong {
                        assert!(!valid && has("InvalidContext"), "tc {tc}");
                        let pk = $public::from_bytes(&pk).unwrap();
                        assert!(!pk.verify_with_context(&ctx, &sig, &msg), "tc {tc}");
                        tally.too_long_context += 1;
                        continue;
                    }
                    let pk = match $public::from_bytes(&pk) {
                        Ok(pk) => pk,
                        Err(e) => {
                            assert_ne!(pk.len(), $pk_len, "tc {tc}");
                            assert_eq!(e, Error::InvalidPublicKeyLength(pk.len()), "tc {tc}");
                            assert!(!valid && has("IncorrectPublicKeyLength"), "tc {tc}");
                            tally.bad_public_key_length += 1;
                            continue;
                        }
                    };
                    let decided = match d {
                        Domain::Empty => verify_as::<NoContext>(&pk, &sig, &msg),
                        Domain::Seven => verify_as::<Seven>(&pk, &sig, &msg),
                        Domain::Longest41 => verify_as::<Longest41>(&pk, &sig, &msg),
                        Domain::Counting => verify_as::<Counting>(&pk, &sig, &msg),
                        Domain::TooLong => unreachable!(),
                    };
                    let accepted = match decided {
                        Ok(accepted) => accepted,
                        Err(e) => {
                            assert_ne!(sig.len(), $sig_len, "tc {tc}");
                            assert_eq!(e, Error::InvalidSignatureLength(sig.len()), "tc {tc}");
                            assert!(!valid && has("IncorrectSignatureLength"), "tc {tc}");
                            tally.bad_signature_length += 1;
                            continue;
                        }
                    };
                    assert_eq!(accepted, valid, "tc {tc}: {} {:?}", t.comment, t.flags);
                    if valid {
                        tally.accepted += 1;
                    } else {
                        tally.rejected += 1;
                    }
                    match ctx.len() {
                        0 => tally.context_empty += 1,
                        7 => tally.context_seven += 1,
                        255 => tally.context_255 += 1,
                        n => panic!("tc {tc}: context of {n} bytes"),
                    }
                    for f in &t.flags {
                        let e = per_flag.entry(f.clone()).or_default();
                        if valid {
                            e.0 += 1;
                        } else {
                            e.1 += 1;
                        }
                    }
                }
                Some((tally, per_flag))
            }

            pub(super) fn sign_seed() -> Option<SignTally> {
                let mut tally = SignTally::default();
                for (pk, seed, t) in cases(concat!("mldsa_", $file, "_sign_seed_test.json"), $set)?
                {
                    let tc = t.tc_id;
                    let has = |f: &str| t.flags.iter().any(|x| x == f);
                    let seed = hx(seed.as_deref().unwrap());
                    let Ok(seed) = <[u8; 32]>::try_from(&seed[..]) else {
                        assert!(
                            t.result == "invalid" && has("IncorrectPrivateKeyLength"),
                            "tc {tc}"
                        );
                        tally.bad_seed_length += 1;
                        continue;
                    };
                    let Some(msg) = t.msg.as_deref().map(hx) else {
                        assert!(
                            t.mu.is_some() && has("Internal"),
                            "tc {tc}: neither msg nor mu"
                        );
                        assert_eq!(t.result, "valid", "tc {tc}");
                        tally.mu_only += 1;
                        continue;
                    };
                    let key = $private::from_seed(&seed).unwrap();
                    assert_eq!(
                        &key.public_key().as_bytes()[..],
                        &hx(pk.as_deref().unwrap())[..],
                        "tc {tc} public key"
                    );
                    let rnd: [u8; 32] = match t.rnd.as_deref() {
                        Some(r) => {
                            tally.with_rnd += 1;
                            hx(r).try_into().unwrap()
                        }
                        None => [0; 32],
                    };
                    let ctx = t.ctx.as_deref().map(hx).unwrap_or_default();
                    let sig = match domain(&ctx) {
                        Domain::TooLong => {
                            assert!(t.result == "invalid" && has("InvalidContext"), "tc {tc}");
                            assert_eq!(
                                key.sign_with_context(&ctx, &msg, &rnd).unwrap_err(),
                                Error::Signing,
                                "tc {tc}"
                            );
                            tally.too_long_context += 1;
                            continue;
                        }
                        Domain::Empty => sign_as::<NoContext>(&key, &msg, &rnd),
                        Domain::Seven => sign_as::<Seven>(&key, &msg, &rnd),
                        Domain::Longest41 => sign_as::<Longest41>(&key, &msg, &rnd),
                        Domain::Counting => sign_as::<Counting>(&key, &msg, &rnd),
                    };
                    assert_eq!(t.result, "valid", "tc {tc}: undecided case: {}", t.comment);
                    assert_eq!(sig, hx(&t.sig), "tc {tc} signature");
                    tally.signed += 1;
                    match ctx.len() {
                        0 => tally.context_empty += 1,
                        7 => tally.context_seven += 1,
                        255 => tally.context_255 += 1,
                        n => panic!("tc {tc}: context of {n} bytes"),
                    }
                }
                Some(tally)
            }
        }
    };
}

wycheproof_set!(
    set87,
    "ML-DSA-87",
    "87",
    MlDsa87,
    MlDsa87PublicKey,
    MlDsa87PrivateKey,
    MlDsa87Signature,
    2592,
    4627
);
wycheproof_set!(
    set65,
    "ML-DSA-65",
    "65",
    MlDsa65,
    MlDsa65PublicKey,
    MlDsa65PrivateKey,
    MlDsa65Signature,
    1952,
    3309
);

#[test]
fn verify_87() {
    let Some((tally, per_flag)) = set87::verify() else {
        return;
    };
    assert_eq!(
        tally,
        VerifyTally {
            accepted: 71,
            rejected: 158,
            bad_public_key_length: 4,
            bad_signature_length: 3,
            too_long_context: 5,
            context_empty: 227,
            context_seven: 1,
            context_255: 1,
        }
    );
    assert_eq!(
        per_flag,
        flags(&[
            ("ValidSignature", 57, 0),
            ("ManySteps", 39, 0),
            ("BoundaryCondition", 24, 67),
            ("InfinityNormViolation", 0, 72),
            ("InvalidSignature", 0, 65),
            ("ZeroPublicKey", 2, 65),
            ("ModifiedSignature", 0, 10),
            ("InvalidHintsEncoding", 0, 9),
            ("InvalidPrivateKey", 2, 0),
            ("MissingReduction", 1, 1),
        ])
    );
}

#[test]
fn verify_65() {
    let Some((tally, per_flag)) = set65::verify() else {
        return;
    };
    assert_eq!(
        tally,
        VerifyTally {
            accepted: 79,
            rejected: 119,
            bad_public_key_length: 4,
            bad_signature_length: 3,
            too_long_context: 5,
            context_empty: 196,
            context_seven: 1,
            context_255: 1,
        }
    );
    // No `MissingReduction` pair exists upstream for ML-DSA-65 at the pin.
    assert_eq!(
        per_flag,
        flags(&[
            ("ValidSignature", 66, 0),
            ("ManySteps", 48, 0),
            ("BoundaryCondition", 24, 51),
            ("InfinityNormViolation", 0, 52),
            ("InvalidSignature", 0, 49),
            ("ZeroPublicKey", 2, 49),
            ("ModifiedSignature", 0, 8),
            ("InvalidHintsEncoding", 0, 9),
            ("InvalidPrivateKey", 2, 0),
        ])
    );
}

#[test]
fn sign_seed_87() {
    let Some(tally) = set87::sign_seed() else {
        return;
    };
    assert_eq!(
        tally,
        SignTally {
            signed: 75,
            context_empty: 72,
            context_seven: 1,
            context_255: 2,
            with_rnd: 1,
            mu_only: 17,
            bad_seed_length: 3,
            too_long_context: 1,
        }
    );
}

#[test]
fn sign_seed_65() {
    let Some(tally) = set65::sign_seed() else {
        return;
    };
    assert_eq!(
        tally,
        SignTally {
            signed: 84,
            context_empty: 81,
            context_seven: 1,
            context_255: 2,
            with_rnd: 1,
            mu_only: 17,
            bad_seed_length: 3,
            too_long_context: 1,
        }
    );
}
