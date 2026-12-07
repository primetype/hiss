//! The lists `hiss-macros` keeps by hand, checked against what `hiss`
//! exports, in both directions.
//!
//! A proc macro has no name resolution, so `noise!` knows hiss's suite types
//! and shipped patterns by name:
//!
//! - `HISS_SUITE_TYPES` (`hiss-macros/src/codegen.rs`): the suite types a
//!   `# Usage` walkthrough can respell as `::hiss::noise::…`. A type
//!   `hiss::noise` exports and the list lacks turns every walkthrough over
//!   it into an uncompiled sketch, silently.
//! - `DH_CURVES` and `KEM_CURVES` (same file): the curves of each family,
//!   for the diagnostic given when a suite names a curve of the other one.
//! - `SHIPPED_PQ` (`hiss-macros/src/parse.rs`): the PQNoise wire names hiss
//!   ships, which a custom pattern may not reuse for other tokens. A marker
//!   left out of it is a name users can redefine.
//!
//! This test reads those files and `hiss`'s own as text, and checks each
//! list against the types and markers `hiss` really has. The types are
//! known to it by [`SUITE`], where each entry compiles only if it names a
//! type `hiss::noise` exports with the trait its family claims; every name
//! the `curve`, `cipher` and `hash` re-exports of `hiss::noise` bring in is
//! either there or in [`NOT_SUITE`], which only traits and cipher key types
//! may enter.
//!
//! It also reads `scripts/downstream-build.sh`, whose arms must spell every
//! suite type (its sketch check only fires for a type an arm writes) and
//! whose sketch check must grep for the words `SKETCH_NOTE` opens with.
//!
//! Neither `hiss-macros/` nor `scripts/` is in the published package. There
//! the test says so and checks nothing, on exactly the rule
//! `tests/common/vectors.rs` applies to a missing vector file: anywhere but
//! in a crate unpacked from a package, a missing source file is a failure.

mod common;

use common::vectors::{Decision, SOURCE_TREE, decide, normalized_manifest};
use hiss::noise::{Cipher, DhCurve, Hash, KemCurve};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;

/// What makes a suite type one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Dh,
    Kem,
    Cipher,
    Hash,
}

// Each bound is the whole point: a call compiles only for a type with
// that trait.
#[allow(clippy::extra_unused_type_parameters)]
const fn dh<T: DhCurve>() -> Kind {
    Kind::Dh
}
#[allow(clippy::extra_unused_type_parameters)]
const fn kem<T: KemCurve>() -> Kind {
    Kind::Kem
}
#[allow(clippy::extra_unused_type_parameters)]
const fn cipher<T: Cipher>() -> Kind {
    Kind::Cipher
}
#[allow(clippy::extra_unused_type_parameters)]
const fn hash<T: Hash>() -> Kind {
    Kind::Hash
}

/// `kind Name, …` → `("Name", kind::<hiss::noise::Name>())`, so an entry
/// compiles only if `hiss::noise::Name` exists and has the trait of `kind`.
macro_rules! suite {
    ($($kind:ident $name:ident),* $(,)?) => {
        &[$((stringify!($name), $kind::<hiss::noise::$name>())),*]
    };
}

/// Every suite type `hiss::noise` exports, by family.
const SUITE: &[(&str, Kind)] = suite![
    dh P256, dh P384, dh P521, dh X25519, dh X448,
    kem MlKem768, kem MlKem1024,
    cipher AesGcm, cipher ChaChaPoly,
    hash Blake2b, hash Blake2s, hash Sha256, hash Sha384, hash Sha512,
];

/// What the `curve`, `cipher` and `hash` re-exports of `hiss::noise` bring
/// in besides suite types. [`not_suite_holds_only_traits_and_cipher_keys`]
/// checks each is a trait or a cipher's key type.
const NOT_SUITE: &[&str] = &[
    "Curve",
    "DhCurve",
    "KemCurve",
    "Cipher",
    "AesGcmKey",
    "ChaChaPolyKey",
    "Hash",
];

/// The repository's source files, or `None` in a crate unpacked from a
/// package, after saying so on stderr.
fn sources() -> Option<Sources> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let codegen = root.join("hiss-macros/src/codegen.rs");
    match decide(
        codegen.exists(),
        normalized_manifest(root),
        root.join(SOURCE_TREE).exists(),
    ) {
        Decision::Read => {}
        Decision::NotPublished => {
            // To the stderr handle, as `tests/common/vectors.rs` does: the
            // harness would hide `eprintln!` output for a passing test.
            let _ = std::io::stderr().write_all(
                b"\nmacro_mirrors: hiss-macros/ is not in the published crate; nothing checked\n",
            );
            return None;
        }
        Decision::Missing | Decision::SourceTree => panic!(
            "{}: missing from a source tree; the hand-kept lists cannot be checked",
            codegen.display()
        ),
    }
    let read = |rel: &str| {
        let path = root.join(rel);
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        strip_line_comments(&text)
    };
    Some(Sources {
        codegen: std::fs::read_to_string(&codegen)
            .unwrap_or_else(|e| panic!("{}: {e}", codegen.display())),
        parse: read("hiss-macros/src/parse.rs"),
        noise_mod: read("src/noise/mod.rs"),
        noise_curve: read("src/noise/curve.rs"),
        pattern: read("src/noise/pattern.rs"),
        traits: [
            read("src/curve/mod.rs"),
            read("src/noise/cipher.rs"),
            read("src/noise/hash.rs"),
        ]
        .concat(),
        cipher: read("src/noise/cipher.rs"),
        downstream: std::fs::read_to_string(root.join("scripts/downstream-build.sh"))
            .expect("scripts/downstream-build.sh"),
    })
}

struct Sources {
    /// Kept whole: `SKETCH_NOTE` is read from it, and comments do not
    /// matter to the lists.
    codegen: String,
    parse: String,
    noise_mod: String,
    noise_curve: String,
    pattern: String,
    traits: String,
    cipher: String,
    downstream: String,
}

/// `text` with every `//` comment (doc comments included) cut, so a name
/// quoted in prose is not read as code.
fn strip_line_comments(text: &str) -> String {
    text.lines()
        .map(|line| line.find("//").map_or(line, |at| &line[..at]))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The body of `const <name>: … = &[ … ];` in `src`.
fn const_array<'a>(src: &'a str, name: &str) -> &'a str {
    let decl = format!("const {name}:");
    let start = src.find(&decl).unwrap_or_else(|| panic!("no `{decl}`"));
    let rest = &src[start..];
    let open = rest
        .find("= &[")
        .unwrap_or_else(|| panic!("`{name}` is not `= &[…]`"))
        + 4;
    let close = rest[open..].find("];").expect("closing `];`") + open;
    &rest[open..close]
}

/// The string literals of a `&[&str]` const.
fn str_list(src: &str, name: &str) -> BTreeSet<String> {
    const_array(src, name)
        .split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

/// The first string of each tuple of a `&[(&str, …)]` const.
fn first_of_tuples(src: &str, name: &str) -> BTreeSet<String> {
    const_array(src, name)
        .split("(\"")
        .skip(1)
        .map(|item| item[..item.find('"').expect("closing quote")].to_owned())
        .collect()
}

/// The names `pub use <prefix>…` statements in `src` bring in (the alias,
/// where one is given), with the module each comes from.
fn pub_uses(src: &str, prefix: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for statement in src.split(&format!("pub use {prefix}")).skip(1) {
        let statement = &statement[..statement.find(';').expect("`;`")];
        let (module, names) = match statement.find('{') {
            Some(open) => (
                statement[..open].trim_end_matches("::"),
                &statement[open + 1..statement.rfind('}').expect("`}`")],
            ),
            None => {
                let at = statement.rfind("::").expect("a path");
                (&statement[..at], &statement[at + 2..])
            }
        };
        for name in names.split(',').map(str::trim).filter(|n| !n.is_empty()) {
            let name = name.rsplit(" as ").next().expect("a name").trim();
            out.push((module.trim().to_owned(), name.to_owned()));
        }
    }
    out
}

/// The names `hiss::noise` re-exports from its `curve`, `cipher` and `hash`
/// modules: every suite type, and what comes with them.
fn root_suite_exports(src: &Sources) -> BTreeSet<String> {
    pub_uses(&src.noise_mod, "self::")
        .into_iter()
        .filter(|(module, _)| ["curve", "cipher", "hash"].contains(&module.as_str()))
        .map(|(_, name)| name)
        .collect()
}

fn names_of(kinds: &[Kind]) -> BTreeSet<String> {
    SUITE
        .iter()
        .filter(|(_, kind)| kinds.contains(kind))
        .map(|(name, _)| (*name).to_owned())
        .collect()
}

fn owned(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

/// Both differences, for a failure message that says which side lacks what.
fn assert_same(
    left: &BTreeSet<String>,
    left_name: &str,
    right: &BTreeSet<String>,
    right_name: &str,
) {
    assert!(
        left == right,
        "in {left_name} but not in {right_name}: {:?}; in {right_name} but not in {left_name}: {:?}",
        left.difference(right).collect::<Vec<_>>(),
        right.difference(left).collect::<Vec<_>>(),
    );
}

#[test]
fn every_curve_of_noise_curve_is_exported_at_the_root() {
    let Some(src) = sources() else { return };
    let module: BTreeSet<String> = pub_uses(&src.noise_curve, "crate::curve")
        .into_iter()
        .map(|(_, name)| name)
        .collect();
    let root: BTreeSet<String> = pub_uses(&src.noise_mod, "self::")
        .into_iter()
        .filter(|(module, _)| module == "curve")
        .map(|(_, name)| name)
        .collect();
    assert!(!module.is_empty());
    assert_same(
        &module,
        "src/noise/curve.rs",
        &root,
        "hiss::noise's re-exports",
    );
}

#[test]
fn the_suite_table_covers_every_root_export() {
    let Some(src) = sources() else { return };
    let exports = root_suite_exports(&src);
    let suite = names_of(&[Kind::Dh, Kind::Kem, Kind::Cipher, Kind::Hash]);
    let not_suite = owned(NOT_SUITE);
    assert!(suite.is_disjoint(&not_suite));
    assert_same(
        &exports,
        "hiss::noise's curve/cipher/hash re-exports",
        &suite.union(&not_suite).cloned().collect(),
        "SUITE + NOT_SUITE (tests/macro_mirrors.rs)",
    );
}

#[test]
fn not_suite_holds_only_traits_and_cipher_keys() {
    let Some(src) = sources() else { return };
    for name in NOT_SUITE {
        let is_trait = [" ", ":", "<", "{"]
            .iter()
            .any(|next| src.traits.contains(&format!("pub trait {name}{next}")));
        let is_key = src.cipher.contains(&format!("type Key = {name};"));
        assert!(
            is_trait || is_key,
            "`{name}` is in NOT_SUITE but is neither a trait nor a cipher's key type"
        );
    }
}

#[test]
fn hiss_suite_types_lists_every_suite_type_and_nothing_else() {
    let Some(src) = sources() else { return };
    assert_same(
        &str_list(&src.codegen, "HISS_SUITE_TYPES"),
        "HISS_SUITE_TYPES (hiss-macros/src/codegen.rs)",
        &names_of(&[Kind::Dh, Kind::Kem, Kind::Cipher, Kind::Hash]),
        "hiss::noise's suite types",
    );
}

#[test]
fn the_curve_families_match_the_traits() {
    let Some(src) = sources() else { return };
    assert_same(
        &str_list(&src.codegen, "DH_CURVES"),
        "DH_CURVES (hiss-macros/src/codegen.rs)",
        &names_of(&[Kind::Dh]),
        "hiss::noise's DhCurve types",
    );
    assert_same(
        &str_list(&src.codegen, "KEM_CURVES"),
        "KEM_CURVES (hiss-macros/src/codegen.rs)",
        &names_of(&[Kind::Kem]),
        "hiss::noise's KemCurve types",
    );
}

#[test]
fn shipped_pq_names_every_pqnoise_marker_and_nothing_else() {
    let Some(src) = sources() else { return };
    let markers: BTreeSet<String> = src
        .pattern
        .split(" as \"")
        .skip(1)
        .map(|rest| rest[..rest.find('"').expect("closing quote")].to_owned())
        .filter(|wire| wire.starts_with("pq"))
        .collect();
    assert!(!markers.is_empty());
    assert_same(
        &first_of_tuples(&src.parse, "SHIPPED_PQ"),
        "SHIPPED_PQ (hiss-macros/src/parse.rs)",
        &markers,
        "the `as \"pq…\"` markers of src/noise/pattern.rs",
    );
}

#[test]
fn the_downstream_arms_spell_every_suite_type() {
    let Some(src) = sources() else { return };
    // `pub Name<Curve, Cipher, Hash> {` or `pub Name as "wire"<…> {`, as
    // the script's `noise!` invocations write them.
    let spelled: BTreeSet<String> = src
        .downstream
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("pub ") && line.ends_with('{'))
        .filter_map(|line| Some(&line[line.find('<')? + 1..line.find('>')?]))
        .flat_map(|suite| suite.split(','))
        .map(|name| name.trim().to_owned())
        .collect();
    assert!(!spelled.is_empty(), "no `noise!` suite found in the script");
    assert_same(
        &spelled,
        "the suites scripts/downstream-build.sh spells",
        &str_list(&src.codegen, "HISS_SUITE_TYPES"),
        "HISS_SUITE_TYPES (hiss-macros/src/codegen.rs)",
    );
}

#[test]
fn the_downstream_sketch_check_greps_for_the_sketch_notes_opening() {
    let Some(src) = sources() else { return };
    let decl = "const SKETCH_NOTE: &str = \"";
    let start = src.codegen.find(decl).expect("SKETCH_NOTE") + decl.len();
    let note = &src.codegen[start..];
    let opening = &note[..note
        .find(':')
        .expect("SKETCH_NOTE opens with a phrase and a colon")];
    assert!(opening.split(' ').count() >= 3, "{opening}");
    assert!(
        src.downstream.contains(&format!("'{opening}'")),
        "scripts/downstream-build.sh no longer greps for `{opening}`, the words \
         SKETCH_NOTE opens with: a walkthrough degraded to a sketch would pass it"
    );
}
