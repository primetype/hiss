//! Compile-fail (UI) tests pinning the twelve surface-syntax diagnostics the
//! `noise!` parser emits (`hiss-macros/src/parse.rs`).
//!
//! Each case in `tests/ui/*.rs` invokes `hiss::noise! { … }` with a
//! deliberately malformed pattern and is matched against its committed
//! `.stderr`. Ten of the twelve pinned messages are `compile_error!`s
//! produced during **parsing** (before code generation runs), so the
//! diagnostics are stable across compiler versions — the usual source of
//! trybuild stderr churn. The exceptions are `suite_arity`, which pins syn's
//! generic ``expected `,` `` from the suite-header parse, and
//! `payload_not_integer`, which pins syn's `expected integer literal` from
//! the `[N]` payload suffix; if those snapshots churn on a syn upgrade,
//! regenerate them with `TRYBUILD=overwrite`. In every
//! case the unresolved `X25519`/`ChaChaPoly`/`Blake2b` suite paths never
//! matter (a parse error aborts before any `::hiss` path is emitted).
//!
//! The later groups (`ui_dh`, `ui_pq`, `ui_mldsa`) pin type-level rules
//! rather than parse errors, each case beside a compiling twin; `ui_mldsa`
//! pins the ML-DSA conventions (a signature type names its domain, a
//! declared context is 1 to 255 bytes, an ML-DSA marker is no Noise suite
//! type, a key of one parameter set is not the other's).
//!
//! Placement: this harness and its cases live in the **root** crate, not in
//! `hiss-macros`. `hiss` is a non-virtual workspace whose CI gate commands are
//! package-scoped to the root (`cargo test --all-features`), so a suite under
//! `hiss-macros/tests/` would never execute. The cases sit in the `tests/ui/`
//! **subdirectory**, which cargo does not treat as integration-test targets:
//! they are compiled only by trybuild at test time (never by `cargo build`,
//! `clippy`, `fmt`, or the MSRV `cargo check` job), so their intentionally
//! malformed input is never linted and the stderr snapshots are only ever
//! compared under `cargo test` on stable.
//!
//! Toolchain: the snapshots that pin rustc's own text (the E0599, E0308,
//! E0277 and E0080 cases under `tests/ui_pq/` and `tests/ui_dh/`) were
//! blessed on rustc 1.100.0 and also pass on the 1.97 MSRV. A newer rustc
//! may render them differently: 1.102 prints every `hand_driven_*` E0080
//! excerpt with more context lines. That is a re-bless, not a regression:
//! run `TRYBUILD=overwrite cargo test --test macro_ui` on the new
//! toolchain, check that only the rendering moved, and commit the snapshots
//! with the change that moves the toolchain the Test workflow runs them on.
//! No snapshot names a type from `rand`, whose re-export paths hiss does not
//! control (the `hand_driven_*` cases define their own RNG), so a `rand`
//! upgrade alone does not churn them; [`ui_snapshots_name_no_rand_path`]
//! keeps it so.

#[test]
fn ui() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui/*.rs");
}

/// PQNoise: the macro's KEM rules (`tests/ui_pq/*.rs`, each a diagnostic
/// raised by `noise!` or a trait bound it emits) and the typestate of the
/// KEM handshake's results (`PendingTransport`, `Claimed`, the one-way
/// halves of `pqN`), including the `#[doc(hidden)]` KEM splitters refusing,
/// at compile time, a handshake driven by hand into the wrong transport
/// (`hand_driven_*`). Unlike the parse errors above, the API-misuse cases
/// pin rustc's own E0599/E0308/E0277 text, and the splitter cases its
/// E0080 text, which can churn across compiler releases; regenerate with
/// `TRYBUILD=overwrite` and review the diff. Every failing case has a
/// compiling twin under
/// `tests/ui_pq_pass/`, so a case cannot pass by failing for an unrelated
/// reason.
#[test]
fn ui_pq() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui_pq/*.rs");
    t.pass("tests/ui_pq_pass/*.rs");
}

/// Classical (DH) patterns: the Noise rules `noise!` enforces — §7.1's
/// message order (the first message from the initiator, then strict
/// alternation) and pre-message order (the initiator's written first), the
/// structure of the `WellFormed` fold reported at the offending token
/// (`structure_*`: §7.3 rules 1 and 2, and a cipher never keyed, at the
/// pattern name), §7.3 rule 4, for `psk` patterns §9.3, and §3's
/// 65535-byte cap on a message (a const assertion, so its case pins
/// rustc's E0080 text) — and the one-way typestate (Noise §7.4: the recipient of `N`, `K`, `X` and
/// `Kpsk0` holds a receive-only `TransportRecv`), including the
/// `#[doc(hidden)]` splitters refusing, at compile time, a handshake driven
/// by hand into the wrong transport. The rule diagnostics are
/// `noise!`'s own; the typestate cases pin rustc's E0599/E0308 text and the
/// splitter cases its E0080 text (regenerate with `TRYBUILD=overwrite`).
/// Every failing case has a compiling twin under `tests/ui_dh_pass/`, named
/// in a comment there.
#[test]
fn ui_dh() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui_dh/*.rs");
    t.pass("tests/ui_dh_pass/*.rs");
}

/// ML-DSA (`hiss::curve::mldsa`): the conventions whose diagnostic reads the
/// same on every machine — no default signing domain (`E0107` on a bare
/// signature type), `mldsa_context!`'s definition-site checks (over 255
/// bytes, and empty: `E0080`), a key of one parameter set refused by the
/// other's provider impl (`E0308`), and an ML-DSA marker refused as a
/// `noise!` suite type (`E0277`). The cases whose text differs between
/// machines are `compile_fail` doctests in `src/curve/mldsa/compile_pins.rs`.
/// Every failing case has a compiling twin in `tests/ui_mldsa_pass/ok.rs`,
/// named in a comment there; with a pass case in the group, trybuild builds
/// rather than only checks. Regenerate with `TRYBUILD=overwrite` and review
/// the diff.
#[test]
fn ui_mldsa() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui_mldsa/*.rs");
    t.pass("tests/ui_mldsa_pass/*.rs");
}

/// A case that fails for no reason of its own pins nothing: an empty `.rs`
/// fails to compile with E0601 (no `main`) whatever `noise!` does, and a
/// snapshot of that error passes every time. Every case under the UI
/// directories must hold code, and no snapshot may be E0601's.
#[test]
fn ui_cases_are_not_vacuous() {
    let dirs = [
        "tests/ui",
        "tests/ui_pq",
        "tests/ui_pq_pass",
        "tests/ui_dh",
        "tests/ui_dh_pass",
        "tests/ui_mldsa",
        "tests/ui_mldsa_pass",
    ];
    let mut cases = 0;
    for dir in dirs {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let text = std::fs::read_to_string(&path).unwrap();
            match path.extension().and_then(|e| e.to_str()) {
                Some("rs") => {
                    cases += 1;
                    assert!(
                        text.contains("fn main()"),
                        "{} has no `fn main()`: a case must fail for its own reason",
                        path.display()
                    );
                }
                Some("stderr") => assert!(
                    !text.contains("E0601"),
                    "{} pins E0601 (no `main`), which any empty case produces",
                    path.display()
                ),
                _ => {}
            }
        }
    }
    assert!(cases > 0, "no UI cases found");
}

/// rustc prints a dependency's type by whichever path it finds visible
/// (`EphemeralOnly<rand::prelude::StdRng>`), and that path is the
/// dependency's to move in any release. A failing case that names a `rand`
/// type therefore pins text hiss does not control: the `hand_driven_*`
/// cases each define a local RNG instead. No snapshot may mention `rand::`.
#[test]
fn ui_snapshots_name_no_rand_path() {
    let mut snapshots = 0;
    for dir in ["tests/ui", "tests/ui_pq", "tests/ui_dh", "tests/ui_mldsa"] {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("stderr") {
                continue;
            }
            snapshots += 1;
            let text = std::fs::read_to_string(&path).unwrap();
            assert!(
                !text.contains("rand::"),
                "{} pins a `rand` path; give the case a local RNG type",
                path.display()
            );
        }
    }
    assert!(snapshots > 0, "no UI snapshots found");
}
