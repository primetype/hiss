//! Pins the one decision every vector-driven test goes through
//! (`tests/common/vectors.rs`): a missing vector is skipped only in a crate
//! unpacked from a package, and is a failure everywhere else, the repository
//! first of all.

mod common;

use common::vectors::{
    Decision, NORMALIZED_MANIFEST, SOURCE_TREE, decide, normalized_manifest, path, read_quietly,
    read_to_string, same_root,
};
use std::path::Path;

/// The whole table, one row per input: (vector present, normalized
/// manifest, `hiss-macros/` at the root) and the decision.
#[test]
fn the_decision_table() {
    use Decision::{Missing, NotPublished, Read, SourceTree};
    let table = [
        ((false, false, false), Missing),
        ((false, false, true), Missing),
        ((false, true, false), NotPublished),
        ((false, true, true), SourceTree),
        ((true, false, false), Read),
        ((true, false, true), Read),
        ((true, true, false), Read),
        ((true, true, true), Read),
    ];
    for ((present, normalized, source), want) in table {
        assert_eq!(
            decide(present, normalized, source),
            want,
            "present {present}, normalized manifest {normalized}, source tree {source}"
        );
    }
}

#[test]
fn a_present_vector_is_always_read() {
    for normalized in [false, true] {
        for source in [false, true] {
            assert_eq!(
                decide(true, normalized, source),
                Decision::Read,
                "normalized manifest {normalized}, source tree {source}"
            );
        }
    }
}

#[test]
fn a_missing_vector_beside_a_source_manifest_fails() {
    // The repository, or a path dependency on it, with or without `.git`:
    // its own Cargo.toml starts with `[workspace]`, never with cargo's
    // header. Whether `hiss-macros/` is there changes nothing.
    for source in [false, true] {
        assert_eq!(decide(false, false, source), Decision::Missing);
    }
}

#[test]
fn a_tree_holding_hiss_macros_never_skips() {
    // Cargo's header copied into the repository: the workspace member the
    // package excludes is still there, so a missing vector fails.
    assert_eq!(decide(false, true, true), Decision::SourceTree);
    for normalized in [false, true] {
        assert_ne!(
            decide(false, normalized, true),
            Decision::NotPublished,
            "normalized manifest {normalized}"
        );
    }
}

#[test]
fn only_an_unpacked_package_skips() {
    // Cargo's manifest and no `hiss-macros/`: the crate from crates.io, a
    // copy vendored from the registry or from git, a package built outside
    // git. `.git` and `.cargo_vcs_info.json` are not looked at.
    assert_eq!(decide(false, true, false), Decision::NotPublished);
    let mut skips = Vec::new();
    for present in [false, true] {
        for normalized in [false, true] {
            for source in [false, true] {
                if decide(present, normalized, source) == Decision::NotPublished {
                    skips.push((present, normalized, source));
                }
            }
        }
    }
    assert_eq!(
        skips,
        [(false, true, false)],
        "the one input of eight that skips"
    );
}

#[test]
fn only_a_manifest_that_starts_with_cargos_header_is_normalized() {
    // One directory per process, so two runs sharing a target directory do
    // not write the same file.
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("vector-source-manifest-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let cases = [
        (format!("{NORMALIZED_MANIFEST}\n#\n[package]\n"), true),
        (
            "[workspace]\n\n[package]\nname = \"hiss\"\n".to_owned(),
            false,
        ),
        (format!("[package]\n{NORMALIZED_MANIFEST}\n"), false),
        (String::new(), false),
    ];
    for (manifest, want) in cases {
        std::fs::write(dir.join("Cargo.toml"), &manifest).expect("write manifest");
        assert_eq!(normalized_manifest(&dir), want, "{manifest:?}");
    }
    std::fs::remove_file(dir.join("Cargo.toml")).expect("remove manifest");
    assert!(!normalized_manifest(&dir), "no Cargo.toml at all");
    std::fs::remove_dir(&dir).expect("remove scratch dir");
}

#[test]
fn a_binary_runs_only_for_the_root_it_was_built_for() {
    let built = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(same_root(None, built), "run by hand: nothing to compare");
    assert!(same_root(Some(built), built));
    let elsewhere = built.join("no-such-copy-of-this-tree");
    assert!(!same_root(Some(&elsewhere), built));
    assert!(!same_root(Some(built), &elsewhere));
}

/// The decision this tree actually takes, for a file that exists nowhere:
/// in the repository a panic naming the path; in an unpacked package,
/// `None`. Read without the stderr note: this probes the decision and reads
/// no real vector, so a package's test output carries one note per vector
/// test and none for this check.
#[test]
fn a_missing_file_in_this_tree() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let packaged = normalized_manifest(root) && !root.join(SOURCE_TREE).exists();
    let rel = "no-such-corpus/never-vendored.json";
    let got = std::panic::catch_unwind(|| read_quietly(rel));
    if packaged {
        assert!(matches!(got, Ok(None)), "an unpacked package skips");
    } else {
        let payload = got.expect_err("outside a package a missing vector must fail");
        let message = payload
            .downcast_ref::<String>()
            .expect("a formatted panic message");
        let want = path(rel).display().to_string();
        assert!(message.contains(&want), "{message:?} names {want}");
    }
}

/// In the repository the vectors are there to be read: the corpus directory
/// exists and one known file reads.
///
/// Whether this is the repository is first told by a fact the helper never
/// looks at: `hiss-interop/` sits at the root of the repository and is
/// excluded from the package. Where it is, the helper must not take this
/// tree for a package, so a wrong package test cannot agree with itself.
#[test]
fn the_repository_holds_the_vectors() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    if root.join("hiss-interop/Cargo.toml").is_file() {
        assert!(
            !normalized_manifest(root),
            "{}: the repository's own Cargo.toml read as cargo's normalized manifest",
            root.display(),
        );
        assert_ne!(
            decide(
                false,
                normalized_manifest(root),
                root.join(SOURCE_TREE).exists()
            ),
            Decision::NotPublished,
            "the repository would skip a missing vector",
        );
    } else if normalized_manifest(root) && !root.join(SOURCE_TREE).exists() {
        return;
    }
    assert!(path("").is_dir(), "{} is missing", path("").display());
    let text = read_to_string("wycheproof/PROVENANCE.md").expect("read in the repository");
    assert!(!text.is_empty());
}
