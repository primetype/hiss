//! ML-DSA keys in the real Secure Enclave, both sets, in three phases, each
//! in its own child process.
//!
//! It runs only with `HISS_APPLE_REQUIRE_ENCLAVE=1`. Without it the parent
//! runs one child that prints `SKIPPED` and makes no hiss-apple call, which
//! still exercises the spawn, deadline and reaping path.
//!
//! - **A**, one process: generate, sign, reload from the record in the same
//!   process, sign, check; then write the record, the public key and the
//!   record's fingerprint to a temporary directory.
//! - **B**, a later process: compare the fingerprint of the record file with
//!   the pinned one, then load that exact file, compare the public key, sign
//!   and check.
//! - **C**, edge inputs one at a time: a 255-byte context, an 8192-byte
//!   message, the empty message.
//!
//! `HISS_APPLE_MLDSA_STOP_AFTER=A` (or `B`) stops after that phase; by default
//! all three run, and each runs only if the one before passed.
//!
//! Assertions are boolean, and nothing prints a key, record, blob or
//! signature.
#![cfg(unix)]

mod harness;

use std::ffi::OsString;
use std::path::Path;
use std::time::{Duration, Instant};

use hiss::curve::mldsa::{
    MlDsa65, MlDsa65PublicKey, MlDsa65Signature, MlDsa87, MlDsa87PublicKey, MlDsa87Signature,
    NoContext,
};
use hiss::provider::{ProviderExt, SigningProvider};
use hiss_apple::mldsa::{
    AppleMlDsa65PrivateKey, AppleMlDsa87PrivateKey, Custody, EnclaveStatus, Policy,
    SecureEnclaveSigner, StoredKey, enclave_status,
};

const MARKER: &str = "HISS_APPLE_MLDSA_CHILD";
const DIR: &str = "HISS_APPLE_MLDSA_DIR";
const STOP_AFTER: &str = "HISS_APPLE_MLDSA_STOP_AFTER";
const CHILD_TEST: &str = "mldsa_enclave_child";
/// The parent kills a child still running after this long.
const KILL_AT: Duration = Duration::from_secs(120);

const _: () = assert!(
    harness::ORDINARY.budget.as_secs() + harness::ORDINARY.hang.as_secs() < KILL_AT.as_secs()
);

// The inputs are those of the earlier device run, byte for byte.

/// `m`, 32 bytes.
const MSG: &[u8; 32] = b"hiss mldsa device measurement m.";
/// `m'`: differs from `m` in its last byte (software verification only).
const MSG_OTHER: &[u8; 32] = b"hiss mldsa device measurement m!";

/// `c255`: the bytes 0x00, 0x01, ..., 0xfe.
const C255: [u8; 255] = {
    let mut c = [0u8; 255];
    let mut i = 0;
    while i < 255 {
        c[i] = i as u8;
        i += 1;
    }
    c
};

hiss::mldsa_context! {
    /// `c18`, 18 bytes.
    pub struct Release = b"hiss-mldsa-measure";
}
hiss::mldsa_context! {
    /// `c18'`: differs from `c18` in its last byte (software verification
    /// only).
    pub struct Other = b"hiss-mldsa-measurf";
}
hiss::mldsa_context! {
    /// `c255`, the longest context.
    pub struct Long = &C255;
}

fn require_enclave() -> bool {
    std::env::var("HISS_APPLE_REQUIRE_ENCLAVE").as_deref() == Ok("1")
}

// ---- the parent ----------------------------------------------------------------

#[test]
fn mldsa_enclave() {
    harness::refuse_marker_in_parent(MARKER);
    if !require_enclave() {
        let out = harness::run_child(CHILD_TEST, MARKER, "skip", &[], KILL_AT);
        assert!(out.succeeded(), "the skip child did not exit 0: {out:?}");
        return;
    }
    let stop_after = std::env::var(STOP_AFTER).ok();
    assert!(
        matches!(stop_after.as_deref(), None | Some("A" | "B" | "C")),
        "{STOP_AFTER} must be A, B or C; nothing was run"
    );
    let dir = harness::TempDir::create();
    let env = [(DIR, OsString::from(dir.path()))];
    for phase in ["A", "B", "C"] {
        println!("mldsa_enclave: phase {phase}");
        let start = Instant::now();
        let out = harness::run_child(CHILD_TEST, MARKER, phase, &env, KILL_AT);
        assert!(
            !out.killed(),
            "phase {phase} was killed at the {} s deadline; nothing more is run",
            KILL_AT.as_secs()
        );
        assert!(
            out.succeeded(),
            "phase {phase} failed ({out:?}); nothing more is run"
        );
        println!(
            "mldsa_enclave: phase {phase} passed in {:.1} s",
            start.elapsed().as_secs_f64()
        );
        if stop_after.as_deref() == Some(phase) {
            println!("mldsa_enclave: stopping after phase {phase} ({STOP_AFTER})");
            break;
        }
    }
}

/// The parent's deadline kills and reaps a child that does not return.
#[test]
fn deadline_kills_a_sleeping_child() {
    harness::refuse_marker_in_parent(MARKER);
    let start = Instant::now();
    let out = harness::run_child(CHILD_TEST, MARKER, "sleep", &[], Duration::from_secs(2));
    assert!(out.killed(), "the sleeping child was not killed: {out:?}");
    assert!(start.elapsed() < Duration::from_secs(30));
}

// ---- the child -------------------------------------------------------------------

#[test]
fn mldsa_enclave_child() {
    let Some(phase) = harness::child_phase(MARKER) else {
        return;
    };
    match phase.as_str() {
        "skip" => println!("SKIPPED (set HISS_APPLE_REQUIRE_ENCLAVE=1)"),
        "sleep" => std::thread::sleep(Duration::from_secs(60)),
        "A" | "B" | "C" => {
            assert!(
                require_enclave(),
                "phase {phase} needs HISS_APPLE_REQUIRE_ENCLAVE=1; no call made"
            );
            let dir = std::env::var_os(DIR).expect("HISS_APPLE_MLDSA_DIR");
            let dir = Path::new(&dir);
            harness::start(harness::ORDINARY);
            let available =
                harness::call("enclave_status", 1, enclave_status) == EnclaveStatus::Available;
            assert!(available, "enclave_status is not Available; stopping");
            let want = match phase.as_str() {
                "A" => {
                    phase_a87(dir);
                    phase_a65(dir);
                    25
                }
                "B" => {
                    phase_b87(dir);
                    phase_b65(dir);
                    11
                }
                _ => {
                    phase_c(dir);
                    15
                }
            };
            assert!(
                harness::calls() == want,
                "phase {phase}: {} CryptoKit calls, {want} expected",
                harness::calls()
            );
            harness::finish();
            println!("phase {phase}: {want} CryptoKit calls, all assertions passed");
        }
        other => panic!("unknown phase `{other}`; no call made"),
    }
}

type Signer = SecureEnclaveSigner<rand::rngs::ThreadRng>;

fn signer() -> Signer {
    SecureEnclaveSigner::with_policy(rand::rng(), Policy::RequireEnclave)
}

fn ok<T>(label: &str, r: Result<T, hiss_apple::mldsa::Error>) -> T {
    r.unwrap_or_else(|e| panic!("{label}: {e:?}"))
}

macro_rules! phases {
    (
        $name:literal, $key:ident, $marker:ident, $public:ident, $sig:ident, $check:ident,
        $a:ident, $b:ident, $load:ident
    ) => {
        /// Phase A for this set.
        fn $a(dir: &Path) {
            let mut signer = signer();
            let key: $key = ok(
                concat!($name, " generate"),
                harness::call(concat!($name, " generate"), 3, || {
                    signer.generate::<$marker<Release>>()
                }),
            );
            assert!(
                key.custody() == Custody::SecureEnclave,
                concat!($name, ": enclave custody")
            );
            let public = key.public_key().clone();

            let sig = ok(
                concat!($name, " sign Release"),
                harness::call(concat!($name, " sign Release"), 2, || {
                    SigningProvider::<$marker<Release>>::sign(&signer, &key, MSG)
                }),
            );
            assert!(public.verify(&sig, MSG), concat!($name, ": verifies"));
            assert!(
                !public.verify(&sig, MSG_OTHER),
                concat!($name, ": not for another message")
            );
            let relabelled = $sig::<Other>::from_bytes(&sig.as_bytes()[..]).unwrap();
            assert!(
                !public.verify(&relabelled, MSG),
                concat!($name, ": not under another domain")
            );

            let sig = ok(
                concat!($name, " sign NoContext"),
                harness::call(concat!($name, " sign NoContext"), 2, || {
                    SigningProvider::<$marker<NoContext>>::sign(&signer, &key, MSG)
                }),
            );
            assert!(
                public.verify(&sig, MSG),
                concat!($name, ": NoContext verifies")
            );

            let record = ok(concat!($name, " to_stored"), key.to_stored());
            let fingerprint = record.fingerprint();
            assert!(
                StoredKey::from_bytes(record.as_bytes().to_vec()).fingerprint() == fingerprint,
                concat!($name, ": fingerprint")
            );
            let loaded = ok(
                concat!($name, " from_stored"),
                harness::call(concat!($name, " from_stored"), 1, || {
                    $key::from_stored(record.as_bytes(), Policy::RequireEnclave)
                }),
            );
            assert!(
                loaded.public_key() == &public,
                concat!($name, ": reloaded public key")
            );
            let sig = ok(
                concat!($name, " sign Release, reloaded"),
                harness::call(concat!($name, " sign Release, reloaded"), 2, || {
                    SigningProvider::<$marker<Release>>::sign(&signer, &loaded, MSG)
                }),
            );
            assert!(
                public.verify(&sig, MSG),
                concat!($name, ": reloaded verifies")
            );
            ok(
                concat!($name, " check"),
                harness::call(concat!($name, " check"), 2, || signer.$check(&loaded)),
            );

            // Written only now, after every assertion of this set passed.
            harness::write_new(
                &dir.join(concat!("record-", $name, ".bin")),
                record.as_bytes(),
            );
            harness::write_new(
                &dir.join(concat!("public-", $name, ".bin")),
                public.as_bytes(),
            );
            harness::write_new(
                &dir.join(concat!("fingerprint-", $name, ".bin")),
                &fingerprint,
            );
        }

        /// Read this set's record and pinned values, compare the record's
        /// fingerprint before loading, load it and compare the public key.
        fn $load(dir: &Path) -> ($key, $public) {
            let bytes = harness::read(&dir.join(concat!("record-", $name, ".bin")));
            let pinned_fingerprint =
                harness::read(&dir.join(concat!("fingerprint-", $name, ".bin")));
            let pinned_public =
                $public::from_bytes(&harness::read(&dir.join(concat!("public-", $name, ".bin"))))
                    .unwrap();
            assert!(
                StoredKey::from_bytes(bytes.clone()).fingerprint()[..] == pinned_fingerprint[..],
                concat!($name, ": the record file matches the pinned fingerprint")
            );
            let key = ok(
                concat!($name, " from_stored, file"),
                harness::call(concat!($name, " from_stored, file"), 1, || {
                    $key::from_stored(&bytes, Policy::RequireEnclave)
                }),
            );
            assert!(
                key.public_key() == &pinned_public,
                concat!($name, ": the pinned public key")
            );
            (key, pinned_public)
        }

        /// Phase B for this set.
        fn $b(dir: &Path) {
            let signer = signer();
            let (key, public) = $load(dir);
            let sig = ok(
                concat!($name, " sign Release, later process"),
                harness::call(concat!($name, " sign Release, later process"), 2, || {
                    SigningProvider::<$marker<Release>>::sign(&signer, &key, MSG)
                }),
            );
            assert!(
                public.verify(&sig, MSG),
                concat!($name, ": verifies with phase A's key")
            );
            ok(
                concat!($name, " check, later process"),
                harness::call(concat!($name, " check, later process"), 2, || {
                    signer.$check(&key)
                }),
            );
        }
    };
}

phases!(
    "mldsa87",
    AppleMlDsa87PrivateKey,
    MlDsa87,
    MlDsa87PublicKey,
    MlDsa87Signature,
    check_mldsa87,
    phase_a87,
    phase_b87,
    load87
);
phases!(
    "mldsa65",
    AppleMlDsa65PrivateKey,
    MlDsa65,
    MlDsa65PublicKey,
    MlDsa65Signature,
    check_mldsa65,
    phase_a65,
    phase_b65,
    load65
);

/// Phase C: edge inputs, one per call, edge-major across the two sets.
fn phase_c(dir: &Path) {
    let signer = signer();
    let (key87, public87) = load87(dir);
    let (key65, public65) = load65(dir);
    let big: Vec<u8> = (0..8192usize).map(|i| (i * 31 + 7) as u8).collect();

    let s = ok(
        "mldsa87 sign Long",
        harness::call("mldsa87 sign Long", 2, || {
            SigningProvider::<MlDsa87<Long>>::sign(&signer, &key87, MSG)
        }),
    );
    assert!(
        public87.verify(&s, MSG),
        "mldsa87: 255-byte context verifies"
    );
    let s = ok(
        "mldsa65 sign Long",
        harness::call("mldsa65 sign Long", 2, || {
            SigningProvider::<MlDsa65<Long>>::sign(&signer, &key65, MSG)
        }),
    );
    assert!(
        public65.verify(&s, MSG),
        "mldsa65: 255-byte context verifies"
    );

    let s = ok(
        "mldsa87 sign 8192 bytes",
        harness::call("mldsa87 sign 8192 bytes", 2, || {
            SigningProvider::<MlDsa87<Release>>::sign(&signer, &key87, &big)
        }),
    );
    assert!(
        public87.verify(&s, &big),
        "mldsa87: 8192-byte message verifies"
    );
    let s = ok(
        "mldsa65 sign 8192 bytes",
        harness::call("mldsa65 sign 8192 bytes", 2, || {
            SigningProvider::<MlDsa65<Release>>::sign(&signer, &key65, &big)
        }),
    );
    assert!(
        public65.verify(&s, &big),
        "mldsa65: 8192-byte message verifies"
    );

    let s = ok(
        "mldsa87 sign empty",
        harness::call("mldsa87 sign empty", 2, || {
            SigningProvider::<MlDsa87<Release>>::sign(&signer, &key87, b"")
        }),
    );
    assert!(public87.verify(&s, b""), "mldsa87: empty message verifies");
    let s = ok(
        "mldsa65 sign empty",
        harness::call("mldsa65 sign empty", 2, || {
            SigningProvider::<MlDsa65<Release>>::sign(&signer, &key65, b"")
        }),
    );
    assert!(public65.verify(&s, b""), "mldsa65: empty message verifies");
}
