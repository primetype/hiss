//! Holds `docs/CONTRIBUTING-suites.md`, the checklist for extending the
//! suite, to the repository it describes.
//!
//! The checklist names files, tests, functions, macros and constants, and
//! says of each step whether a test catches it when forgotten. A rename that
//! leaves it pointing at nothing would make it quietly wrong, the one thing
//! a checklist must not be. So every repository path it names in backticks
//! must exist; every `snake_case` name must be a `fn` (or, written `name!`,
//! a macro) somewhere in the sources; every `UPPER_CASE` name a
//! `const` or a string literal there (the protocol-name spellings are
//! literals); and every item of a checklist says **gated** or **silent**.
//!
//! The checklist names `hiss-macros/`, `hiss-interop/` and `scripts/`, which
//! the published crate leaves out. There the test says so and checks
//! nothing, on the rule `tests/common/vectors.rs` applies to a missing
//! vector file.

mod common;

use common::vectors::{Decision, SOURCE_TREE, decide, normalized_manifest};
use std::io::Write;
use std::path::{Path, PathBuf};

const ROOT: &str = env!("CARGO_MANIFEST_DIR");
const CHECKLIST: &str = "docs/CONTRIBUTING-suites.md";
/// Where the names the checklist cites are defined.
const SOURCE_DIRS: &[&str] = &[
    "src",
    "tests",
    "benches",
    "hiss-macros/src",
    "hiss-interop/tests",
];
/// The section that follows the checklists, and is not one.
const NAMING: &str = "## Naming new public items";

/// The checklist, or `None` in a crate unpacked from a package.
fn checklist() -> Option<String> {
    let root = Path::new(ROOT);
    let codegen = root.join("hiss-macros/src/codegen.rs");
    match decide(
        codegen.exists(),
        normalized_manifest(root),
        root.join(SOURCE_TREE).exists(),
    ) {
        Decision::Read => {}
        Decision::NotPublished => {
            // To the stderr handle: the harness would hide `eprintln!`.
            let _ = std::io::stderr().write_all(
                b"\ncontributing: the sources the checklist names are not in the published crate; nothing checked\n",
            );
            return None;
        }
        Decision::Missing | Decision::SourceTree => {
            panic!("{}: missing from a source tree", codegen.display())
        }
    }
    let path = root.join(CHECKLIST);
    Some(std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
}

/// Every `` `…` `` span of `text`.
fn backticked(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

/// Whether `token` is written as a repository path.
fn is_path(token: &str) -> bool {
    let plain = !token.contains(char::is_whitespace)
        && !token.contains(['<', '*', '…', '(', '"'])
        && !token.contains("::");
    let shaped = token.contains('/')
        || [".md", ".rs", ".sh", ".json", ".toml", ".stderr"]
            .iter()
            .any(|ext| token.ends_with(ext));
    plain && shaped
}

/// Every `.rs` file under `dir`.
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn sources() -> String {
    let mut files = Vec::new();
    for dir in SOURCE_DIRS {
        rust_files(&Path::new(ROOT).join(dir), &mut files);
    }
    files
        .iter()
        .map(|f| std::fs::read_to_string(f).unwrap_or_else(|e| panic!("{}: {e}", f.display())))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn every_path_the_checklist_names_exists() {
    let Some(text) = checklist() else { return };
    let mut checked = 0;
    for token in backticked(&text).into_iter().filter(|t| is_path(t)) {
        checked += 1;
        assert!(
            Path::new(ROOT).join(token).exists(),
            "{CHECKLIST} names `{token}`, which is not in the repository",
        );
    }
    assert!(checked >= 20, "{CHECKLIST} names only {checked} paths");
}

#[test]
fn every_name_the_checklist_cites_is_defined() {
    let Some(text) = checklist() else { return };
    let src = sources();
    let mut checked = 0;
    for token in backticked(&text) {
        let token = token.strip_suffix("()").unwrap_or(token);
        let ident = |s: &str, upper: bool| {
            s.chars().next().is_some_and(|c| {
                if upper {
                    c.is_ascii_uppercase()
                } else {
                    c.is_ascii_lowercase()
                }
            }) && s.chars().all(|c| {
                c == '_'
                    || c.is_ascii_digit()
                    || if upper {
                        c.is_ascii_uppercase()
                    } else {
                        c.is_ascii_lowercase()
                    }
            })
        };
        let found = if let Some(name) = token.strip_suffix('!') {
            if !ident(name, false) {
                continue;
            }
            // A `macro_rules!`, or a proc macro (`noise!`).
            src.contains(&format!("macro_rules! {name} ")) || src.contains(&format!("fn {name}("))
        } else if ident(token, false) && token.contains('_') {
            src.contains(&format!("fn {token}(")) || src.contains(&format!("fn {token}<"))
        } else if ident(token, true) && token.len() > 1 {
            src.contains(&format!("const {token}:")) || src.contains(&format!("\"{token}\""))
        } else {
            continue;
        };
        checked += 1;
        assert!(
            found,
            "{CHECKLIST} cites `{token}`, which no source under {SOURCE_DIRS:?} defines",
        );
    }
    assert!(checked >= 20, "{CHECKLIST} cites only {checked} names");
}

#[test]
fn every_checklist_item_says_whether_a_test_catches_it() {
    let Some(text) = checklist() else { return };
    let checklists = &text[..text
        .find(NAMING)
        .unwrap_or_else(|| panic!("{CHECKLIST} has no {NAMING:?} section"))];
    let (mut gated, mut silent) = (0, 0);
    let mut in_checklist = false;
    for line in checklists.lines() {
        if line.starts_with("## ") {
            in_checklist = true;
            continue;
        }
        if !in_checklist || !line.starts_with("- ") {
            continue;
        }
        if line.starts_with("- **gated**: ") {
            gated += 1;
        } else if line.starts_with("- **silent**: ") {
            silent += 1;
        } else {
            panic!("{CHECKLIST}: {line:?} says neither **gated** nor **silent**");
        }
    }
    assert!(
        gated > 0 && silent > 0,
        "{CHECKLIST}: {gated} gated and {silent} silent items"
    );
}
