//! By hand only: an ML-DSA-87 key created with an owner check
//! (`OwnerCheck::UserPresence`) in the real Secure Enclave, with a person
//! answering each prompt.
//!
//! Ignored, and it spawns nothing without `HISS_APPLE_OWNER_CHECK_BY_HAND=1`.
//! Run it from a Terminal in the logged-in session (not over ssh):
//!
//! ```text
//! HISS_APPLE_OWNER_CHECK_BY_HAND=1 cargo test --test mldsa_owner_check -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Each step prints `APPROVE the prompt` or `CANCEL the prompt` before its
//! call. The cancel is last. Assertions are boolean, and nothing prints a
//! key, record, blob or signature.
#![cfg(unix)]

mod harness;

use std::time::Duration;

use hiss::curve::mldsa::MlDsa87;
use hiss::provider::{ProviderExt, SigningProvider};
use hiss_apple::mldsa::{
    AppleMlDsa87PrivateKey, Custody, EnclaveFailure, EnclaveStatus, Error, Operation, OwnerCheck,
    SecureEnclaveSigner, enclave_status,
};

const MARKER: &str = "HISS_APPLE_MLDSA_OWNER_CHILD";
const CHILD_TEST: &str = "mldsa_owner_check_child";
/// The parent kills a child still running after this long: time for a person
/// to answer every prompt.
const DEADLINE: Duration = Duration::from_secs(600);

const _: () =
    assert!(harness::PROMPT.budget.as_secs() + harness::PROMPT.hang.as_secs() < DEADLINE.as_secs());

/// `m`, the 32-byte message of the earlier device run.
const MSG: &[u8; 32] = b"hiss mldsa device measurement m.";

hiss::mldsa_context! {
    /// `c18`, the 18-byte context of the earlier device run.
    pub struct Release = b"hiss-mldsa-measure";
}

fn by_hand() -> bool {
    std::env::var("HISS_APPLE_OWNER_CHECK_BY_HAND").as_deref() == Ok("1")
}

#[test]
#[ignore = "by hand: prompts for the device owner"]
fn mldsa_owner_check() {
    harness::refuse_marker_in_parent(MARKER);
    if !by_hand() {
        println!("SKIPPED (set HISS_APPLE_OWNER_CHECK_BY_HAND=1)");
        return;
    }
    let out = harness::run_child(CHILD_TEST, MARKER, "owner", &[], DEADLINE);
    assert!(
        !out.killed(),
        "killed at the {} s deadline",
        DEADLINE.as_secs()
    );
    assert!(out.succeeded(), "the owner-check child failed: {out:?}");
}

fn ok<T>(label: &str, r: Result<T, Error>) -> T {
    r.unwrap_or_else(|e| panic!("{label}: {e:?}"))
}

fn say(what: &str) {
    println!("\n>>> {what}");
}

#[test]
fn mldsa_owner_check_child() {
    let Some(phase) = harness::child_phase(MARKER) else {
        return;
    };
    assert!(phase == "owner", "unknown phase `{phase}`; no call made");
    assert!(
        by_hand(),
        "the owner-check child needs HISS_APPLE_OWNER_CHECK_BY_HAND=1; no call made"
    );
    harness::start(harness::PROMPT);
    let available = harness::call("enclave_status", 1, enclave_status) == EnclaveStatus::Available;
    assert!(available, "enclave_status is not Available; stopping");

    let mut signer = SecureEnclaveSigner::with_owner_check(rand::rng(), OwnerCheck::UserPresence);
    say("APPROVE the prompt (generation makes a check signature)");
    let key: AppleMlDsa87PrivateKey = ok(
        "generate",
        harness::call("generate", 3, || signer.generate::<MlDsa87<Release>>()),
    );
    assert!(key.custody() == Custody::SecureEnclave, "enclave custody");
    let public = key.public_key().clone();

    say("APPROVE the prompt (sign)");
    let sig = ok(
        "sign",
        harness::call("sign", 2, || {
            SigningProvider::<MlDsa87<Release>>::sign(&signer, &key, MSG)
        }),
    );
    assert!(public.verify(&sig, MSG), "verifies");

    let record = ok("to_stored", key.to_stored());
    let loaded = ok(
        "from_stored",
        harness::call("from_stored", 1, || {
            AppleMlDsa87PrivateKey::from_stored(record.as_bytes(), signer.policy())
        }),
    );
    assert!(loaded.public_key() == &public, "reloaded public key");
    say("APPROVE the prompt (sign with the reloaded key)");
    let sig = ok(
        "sign, reloaded",
        harness::call("sign, reloaded", 2, || {
            SigningProvider::<MlDsa87<Release>>::sign(&signer, &loaded, MSG)
        }),
    );
    assert!(public.verify(&sig, MSG), "reloaded verifies");

    say("CANCEL the prompt");
    let canceled = harness::call("sign, canceled", 2, || {
        SigningProvider::<MlDsa87<Release>>::sign(&signer, &loaded, MSG).err()
    });
    let mapped = matches!(
        canceled,
        Some(Error::Enclave {
            operation: Operation::Sign,
            failure: EnclaveFailure::OwnerCheckCanceled,
            ..
        })
    );
    assert!(
        mapped,
        "a canceled prompt is OwnerCheckCanceled: {canceled:?}"
    );
    harness::finish();
    println!("owner check: all steps passed");
}
