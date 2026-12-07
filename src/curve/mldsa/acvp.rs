//! NIST ACVP ML-DSA vectors (FIPS 204), replayed through `hiss`'s API.
//!
//! The vendored files under `tests/vectors/mldsa/acvp/` are the
//! `internalProjection.json` files of `usnistgov/ACVP-Server`, reduced by
//! `filter.py` (beside them) to the ML-DSA-65 and ML-DSA-87 groups `hiss`
//! can replay, whole groups and no test case edited; `PROVENANCE.md` there
//! records the pin, the hashes and what was dropped. Each group kind is
//! driven as follows:
//!
//! * **keyGen** — the key is imported with the public `from_seed(seed)`: its
//!   public key must equal `pk` and its expanded signing key `sk`, byte for
//!   byte. The same seed is then served by a scripted generator, for exactly
//!   one 32-byte request, to the public `generate`: its public key must
//!   equal `pk` too, so key generation uses the bytes it draws as ξ and
//!   nothing else; and once more through
//!   [`MlDsaSigner`](crate::provider::MlDsaSigner) and
//!   `ProviderExt::generate::<MlDsaNN<NoContext>>()`, over the same
//!   generator, with the same check.
//! * **sigGen** (`keyFormat: seed`, external interface, pure; deterministic
//!   and hedged) — the key is imported with `from_seed(seed)` and must
//!   reproduce `pk` and `sk`; then the crate-private `sign_with_context`,
//!   with the vector's context and its `rnd` (zeros for the deterministic
//!   groups), must reproduce `signature` byte for byte, and the
//!   crate-private `verify_with_context` must accept it. Contexts run from 0
//!   to 255 bytes. Three hedged vectors per set also go through the
//!   **public** signing path ([`acvp_hedged_siggen_through_the_public_path`]):
//!   a domain declared here with the vector's context, `MlDsaSigner` over a
//!   generator that returns the vector's `rnd` for exactly one request,
//!   `SigningProvider::sign`, and the public `from_bytes` and `verify`.
//! * **sigVer** (external interface, pure) — the public key is parsed with
//!   the public `from_bytes`; the crate-private `verify_with_context` must
//!   decide `testPassed`, for valid signatures and for a modified message,
//!   commitment, hint or `z`.
//!
//! The signing and verification vectors carry a different context in every
//! test, which a domain fixed in a type cannot replay; that is why they go
//! through the two crate-private entry points, which take the context (and
//! the signing randomness) as arguments.
//!
//! The vectors are in the repository only: the published crate leaves
//! `tests/vectors/` out, and a test run from it checks nothing here (see
//! `tests/common/vectors.rs`).

use super::tests::Recorder;
use super::*;
use crate::provider::{MlDsaSigner, ProviderExt, SigningProvider};
use serde::Deserialize;

/// `None` only in a crate unpacked from a package, which does not hold the
/// vectors: see [`crate::test_vectors`].
fn load(name: &str) -> Option<File> {
    let rel = format!("mldsa/acvp/{name}.json");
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
    tg_id: u32,
    parameter_set: String,
    #[serde(default)]
    key_format: Option<String>,
    #[serde(default)]
    deterministic: Option<bool>,
    #[serde(default)]
    signature_interface: Option<String>,
    #[serde(default)]
    pre_hash: Option<String>,
    #[serde(default)]
    external_mu: Option<bool>,
    tests: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    tc_id: u32,
    #[serde(default)]
    seed: Option<String>,
    #[serde(default)]
    pk: Option<String>,
    #[serde(default)]
    sk: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    context: Option<String>,
    #[serde(default)]
    rnd: Option<String>,
    #[serde(default)]
    signature: Option<String>,
    #[serde(default)]
    test_passed: Option<bool>,
    #[serde(default)]
    reason: Option<String>,
}

fn hx(s: &Option<String>, what: &str, tc: u32) -> Vec<u8> {
    hex::decode(s.as_deref().unwrap_or_else(|| panic!("tc {tc}: no {what}"))).unwrap()
}

fn seed_of(t: &Case) -> [u8; 32] {
    hx(&t.seed, "seed", t.tc_id)
        .try_into()
        .unwrap_or_else(|_| panic!("tc {}: seed is not 32 bytes", t.tc_id))
}

/// What one group kind ran, per parameter set.
#[derive(Default, Debug, PartialEq, Eq)]
struct Ran {
    keygen: usize,
    keygen_through_generator: usize,
    keygen_through_signer: usize,
    siggen_deterministic: usize,
    siggen_hedged: usize,
    siggen_nonempty_context: usize,
    siggen_longest_context: usize,
    sigver_pass: usize,
    sigver_fail: usize,
}

/// The group must be pure ML-DSA through the external interface: the
/// filter keeps no other signing or verification group.
fn assert_pure_external(g: &Group) {
    assert_eq!(
        g.signature_interface.as_deref(),
        Some("external"),
        "tg {}",
        g.tg_id
    );
    assert_eq!(g.pre_hash.as_deref(), Some("pure"), "tg {}", g.tg_id);
    assert_ne!(g.external_mu, Some(true), "tg {}", g.tg_id);
}

macro_rules! run_set {
    ($fn:ident, $marker:ident, $public:ident, $private:ident) => {
        fn $fn(g: &Group, mode: &str, ran: &mut Ran) {
            for t in &g.tests {
                let tc = t.tc_id;
                match mode {
                    "keyGen" => {
                        let seed = seed_of(t);
                        let key = $private::from_seed(&seed).unwrap();
                        assert_eq!(
                            &key.public_key().to_bytes()[..],
                            &hx(&t.pk, "pk", tc)[..],
                            "tc {tc} pk"
                        );
                        assert_eq!(
                            &key.secret.expanded.bytes()[..],
                            &hx(&t.sk, "sk", tc)[..],
                            "tc {tc} sk"
                        );
                        ran.keygen += 1;
                        let mut rng = Recorder::new(&[&seed]);
                        let generated = $private::generate(&mut rng).unwrap();
                        assert_eq!(rng.calls, [32], "tc {tc}: one 32-byte request");
                        assert_eq!(
                            &generated.public_key().to_bytes()[..],
                            &hx(&t.pk, "pk", tc)[..],
                            "tc {tc} pk through a generator"
                        );
                        ran.keygen_through_generator += 1;
                        let mut signer = MlDsaSigner::new(Recorder::new(&[&seed]));
                        let generated = signer.generate::<$marker<NoContext>>().unwrap();
                        assert_eq!(
                            &generated.public_key().to_bytes()[..],
                            &hx(&t.pk, "pk", tc)[..],
                            "tc {tc} pk through the signer"
                        );
                        assert_eq!(signer.into_inner().unwrap().calls, [32], "tc {tc}");
                        ran.keygen_through_signer += 1;
                    }
                    "sigGen" => {
                        assert_eq!(g.key_format.as_deref(), Some("seed"), "tg {}", g.tg_id);
                        assert_pure_external(g);
                        let key = $private::from_seed(&seed_of(t)).unwrap();
                        assert_eq!(
                            &key.public_key().to_bytes()[..],
                            &hx(&t.pk, "pk", tc)[..],
                            "tc {tc} pk"
                        );
                        assert_eq!(
                            &key.secret.expanded.bytes()[..],
                            &hx(&t.sk, "sk", tc)[..],
                            "tc {tc} sk"
                        );
                        let deterministic = g
                            .deterministic
                            .unwrap_or_else(|| panic!("tg {}: no deterministic", g.tg_id));
                        let rnd: [u8; 32] = if deterministic {
                            assert!(t.rnd.is_none(), "tc {tc}: a deterministic case with rnd");
                            [0; 32]
                        } else {
                            hx(&t.rnd, "rnd", tc).try_into().unwrap()
                        };
                        let context = hx(&t.context, "context", tc);
                        let message = hx(&t.message, "message", tc);
                        let signature = key.sign_with_context(&context, &message, &rnd).unwrap();
                        assert_eq!(
                            &signature[..],
                            &hx(&t.signature, "signature", tc)[..],
                            "tc {tc} signature"
                        );
                        assert!(
                            key.public_key().verify_with_context(
                                &context,
                                &signature[..],
                                &message
                            ),
                            "tc {tc}"
                        );
                        if deterministic {
                            ran.siggen_deterministic += 1;
                        } else {
                            ran.siggen_hedged += 1;
                        }
                        if !context.is_empty() {
                            ran.siggen_nonempty_context += 1;
                        }
                        if context.len() == MAX_CONTEXT_SIZE {
                            ran.siggen_longest_context += 1;
                        }
                    }
                    "sigVer" => {
                        assert_pure_external(g);
                        let pk = $public::from_bytes(&hx(&t.pk, "pk", tc)).unwrap();
                        let accepted = pk.verify_with_context(
                            &hx(&t.context, "context", tc),
                            &hx(&t.signature, "signature", tc),
                            &hx(&t.message, "message", tc),
                        );
                        match t.test_passed {
                            Some(true) => {
                                assert!(accepted, "tc {tc}: valid signature rejected");
                                ran.sigver_pass += 1;
                            }
                            Some(false) => {
                                assert!(!accepted, "tc {tc}: {:?} accepted", t.reason);
                                ran.sigver_fail += 1;
                            }
                            None => panic!("tc {tc}: no testPassed"),
                        }
                    }
                    other => panic!("tc {tc}: mode {other} is not replayed"),
                }
            }
        }
    };
}

run_set!(run87, MlDsa87, MlDsa87PublicKey, MlDsa87PrivateKey);
run_set!(run65, MlDsa65, MlDsa65PublicKey, MlDsa65PrivateKey);

/// `[ML-DSA-87, ML-DSA-65]`; `None` as for [`load`].
fn run(name: &str) -> Option<[Ran; 2]> {
    let f = load(name)?;
    assert_eq!(f.algorithm, "ML-DSA");
    let mut ran = [Ran::default(), Ran::default()];
    for g in &f.test_groups {
        match g.parameter_set.as_str() {
            "ML-DSA-87" => run87(g, &f.mode, &mut ran[0]),
            "ML-DSA-65" => run65(g, &f.mode, &mut ran[1]),
            other => panic!("{name}: parameter set {other} should have been filtered out"),
        }
    }
    Some(ran)
}

#[test]
fn acvp_keygen() {
    let want = || Ran {
        keygen: 25,
        keygen_through_generator: 25,
        keygen_through_signer: 25,
        ..Ran::default()
    };
    let Some(ran) = run("ML-DSA-keyGen-FIPS204") else {
        return;
    };
    assert_eq!(ran, [want(), want()]);
}

#[test]
fn acvp_siggen() {
    let want = || Ran {
        siggen_deterministic: 15,
        siggen_hedged: 15,
        siggen_nonempty_context: 28,
        siggen_longest_context: 2,
        ..Ran::default()
    };
    let Some(ran) = run("ML-DSA-sigGen-FIPS204-tr1") else {
        return;
    };
    assert_eq!(ran, [want(), want()]);
}

#[test]
fn acvp_sigver() {
    let want = || Ran {
        sigver_pass: 3,
        sigver_fail: 12,
        ..Ran::default()
    };
    let Some(ran) = run("ML-DSA-sigVer-FIPS204") else {
        return;
    };
    assert_eq!(ran, [want(), want()]);
}

// ── Through the public signing path ─────────────────────────────

/// Hex to bytes at compile time, for the contexts written below.
const fn unhex<const N: usize>(s: &str) -> [u8; N] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("upper-case hex only"),
        }
    }
    let s = s.as_bytes();
    assert!(s.len() == 2 * N);
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = (nibble(s[2 * i]) << 4) | nibble(s[2 * i + 1]);
        i += 1;
    }
    out
}

const CONTEXT_87_490: [u8; 255] = unhex(concat!(
    "6870AC8C9A8CDD02C8397289F7AA0D89C6989C57DA0E9EE1A32BDB7545FB03F1",
    "24D2E78C99A041578A5D89AEFA10F1BEF50A2849C8EF7D4FFD462CDCE3685F52",
    "E76C99E8690394EEE26547575D9B27D008BFDDA54DEB5DBEBB50902D8F24BCD1",
    "B4E74921E1F97DD3B0763526AE38A08D74BB009F391439318E7BE1E6D7446418",
    "8BF68FFE299B8B095F17BA861DEC399C376772F33C47C844E573BD6D02DCEA6A",
    "FC5312E8D4D7F5E6AF3DE702581FA44CE8E4C3C1AE616B9EDE64D51E823B4646",
    "1912A6C2392280FA292155A7E5A7A8BB9140A84923047CA2154C0A55D11E0805",
    "E5CDA901DA368D902DE6C52B0480EAE9BAA73C8A402C14C21480F8C6B2AEE1",
));

const CONTEXT_65_423: [u8; 255] = unhex(concat!(
    "44E7903FD8A24BD14A3B3C739FB7568C93808D4C402580E27C0B759DCA67F0CF",
    "D5B2956F4BE1D98DF6BBB587404CFBD47DF0A162C0F034D956DB21B22F428CFF",
    "C27DC09A8CD37D34E24E3D74FED7BE9EBEA5DF5666B34D954C2142C916BCDC34",
    "30B45EFFEAB97A5C4708160E8681FB99A5386F0C76BCB3217CAB540730C43DF8",
    "5CC4F6F97063D62DB155121AD4CA41A028728E54B538F826ADCE62C1E72BB259",
    "23EBD8C822240B338C24446EE261F0DF6D3B32E21E60E3348C181D7B966352F6",
    "C4F47BC5A9AEDC5B55ACB4996D843ECB4AF9243921774E9FB08176FE7F61DF41",
    "BEB2F3212D3AD89275545A6CFF94B603169DDD76A510A8B716A900824051B0",
));

crate::mldsa_context! {
    /// tcId 490's context (ML-DSA-87, 255 bytes).
    struct Tc490 = &CONTEXT_87_490;
}

crate::mldsa_context! {
    /// tcId 488's context (ML-DSA-87, 13 bytes).
    struct Tc488 = &unhex::<13>("BCD5DB49075A6F097F6B6FE2BE");
}

crate::mldsa_context! {
    /// tcId 423's context (ML-DSA-65, 255 bytes).
    struct Tc423 = &CONTEXT_65_423;
}

crate::mldsa_context! {
    /// tcId 425's context (ML-DSA-65, 16 bytes).
    struct Tc425 = &unhex::<16>("A835E1C989704BC12B198E5A179D7339");
}

macro_rules! public_path {
    ($fn:ident, $marker:ident, $public:ident, $private:ident, $signature:ident) => {
        /// One hedged sigGen vector through the public signing path, under
        /// the domain `D`, which must carry the vector's context. Returns
        /// the context's length.
        fn $fn<D: MlDsaContext>(f: &File, tg_id: u32, tc_id: u32) -> usize {
            let g = f.test_groups.iter().find(|g| g.tg_id == tg_id).unwrap();
            assert_eq!(g.deterministic, Some(false), "tg {tg_id}: hedged");
            assert_pure_external(g);
            let t = g.tests.iter().find(|t| t.tc_id == tc_id).unwrap();
            let tc = t.tc_id;
            assert_eq!(
                D::CONTEXT,
                &hx(&t.context, "context", tc)[..],
                "tc {tc} context"
            );
            let key = $private::from_seed(&seed_of(t)).unwrap();
            assert_eq!(
                &key.public_key().to_bytes()[..],
                &hx(&t.pk, "pk", tc)[..],
                "tc {tc} pk"
            );
            let rnd = hx(&t.rnd, "rnd", tc);
            let message = hx(&t.message, "message", tc);
            let signer = MlDsaSigner::new(Recorder::new(&[&rnd]));
            let signature = SigningProvider::<$marker<D>>::sign(&signer, &key, &message).unwrap();
            assert_eq!(
                signer.into_inner().unwrap().calls,
                [32],
                "tc {tc}: one request"
            );
            assert_eq!(
                &signature.to_bytes()[..],
                &hx(&t.signature, "signature", tc)[..],
                "tc {tc} signature"
            );
            let pk = $public::from_bytes(key.public_key().as_ref()).unwrap();
            let received = $signature::<D>::from_bytes(signature.as_ref()).unwrap();
            assert!(pk.verify(&received, &message), "tc {tc}");
            D::CONTEXT.len()
        }
    };
}

public_path!(
    public_path_87,
    MlDsa87,
    MlDsa87PublicKey,
    MlDsa87PrivateKey,
    MlDsa87Signature
);
public_path!(
    public_path_65,
    MlDsa65,
    MlDsa65PublicKey,
    MlDsa65PrivateKey,
    MlDsa65Signature
);

/// Three hedged sigGen vectors per set through `MlDsaSigner` and
/// `SigningProvider::sign`, under domains whose bytes are written above and
/// checked against the file: contexts of 255 bytes, 13 or 16 bytes, and
/// none (`NoContext`).
#[test]
fn acvp_hedged_siggen_through_the_public_path() {
    let Some(f) = load("ML-DSA-sigGen-FIPS204-tr1") else {
        return;
    };
    let lengths = [
        public_path_87::<Tc490>(&f, 33, 490),
        public_path_87::<Tc488>(&f, 33, 488),
        public_path_87::<NoContext>(&f, 33, 487),
        public_path_65::<Tc423>(&f, 29, 423),
        public_path_65::<Tc425>(&f, 29, 425),
        public_path_65::<NoContext>(&f, 29, 429),
    ];
    assert_eq!(lengths, [255, 13, 0, 255, 16, 0]);
}
