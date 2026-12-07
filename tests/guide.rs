//! Holds `docs/choosing.md` (the guide to choosing a pattern and a suite)
//! and `llms.txt` (the index for agents) to the repository they describe.
//!
//! The guide's code blocks are compiled and run as doctests through
//! `hiss::noise::ChoosingGuide`, a `cfg(doctest)` item: rustdoc collects
//! doctests from the library alone, so an item in this file would compile
//! nothing. What is checked here is what a doctest cannot check: that the
//! hook is there, that every pattern `hiss` ships is placed by the guide and
//! no other is named, that its size figures are those of `docs/pqnoise.md`,
//! that `llms.txt` stays a short index whose rules are quotes of the guide,
//! and that the repository links of both resolve.

mod common;

use common::vectors::{Decision, SOURCE_TREE, decide, normalized_manifest};
use std::collections::BTreeSet;
use std::path::Path;

const ROOT: &str = env!("CARGO_MANIFEST_DIR");
const GUIDE: &str = "docs/choosing.md";
const LLMS: &str = "llms.txt";
const REPO_LINK: &str = "https://github.com/primetype/hiss/";

/// Longest `llms.txt` may get: past this it is a second guide, not an index.
const LLMS_MAX_LINES: usize = 60;

fn read(rel: &str) -> String {
    let path = Path::new(ROOT).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Runs of whitespace, line breaks included, as one space: a quote may wrap
/// differently from its source.
fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Every `` `…` `` span of `text`.
fn backticked(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

/// Whether `token` is spelled like a Noise pattern name: an optional `pq`,
/// one or two of `N`, `K`, `X`, `I`, and an optional `psk` with a digit.
fn is_pattern_name(token: &str) -> bool {
    let rest = token.strip_prefix("pq").unwrap_or(token);
    let (letters, psk) = match rest.find("psk") {
        Some(at) => (&rest[..at], Some(&rest[at + 3..])),
        None => (rest, None),
    };
    (1..=2).contains(&letters.len())
        && letters.chars().all(|c| matches!(c, 'N' | 'K' | 'X' | 'I'))
        && psk.is_none_or(|d| d.len() == 1 && d.chars().all(|c| c.is_ascii_digit()))
}

/// The patterns README.md's "Supported suite" table lists in the row that
/// starts with `header`.
fn readme_row(readme: &str, header: &str) -> BTreeSet<String> {
    let line = readme
        .lines()
        .find(|l| l.starts_with(header))
        .unwrap_or_else(|| panic!("README.md has no row starting with {header:?}"));
    let names: BTreeSet<String> = backticked(line).into_iter().map(String::from).collect();
    assert!(
        !names.is_empty(),
        "README.md's {header:?} row names no pattern"
    );
    names
}

#[test]
fn guide_code_blocks_are_doctests() {
    let guide = read(GUIDE);
    let fences: Vec<&str> = guide
        .lines()
        .filter(|l| l.starts_with("```"))
        .step_by(2)
        .collect();
    assert!(
        fences.contains(&"```rust"),
        "{GUIDE} has no Rust example left"
    );
    for fence in fences {
        assert!(
            fence == "```rust" || fence == "```text",
            "{GUIDE}: {fence:?} is not run as written; a Rust block must be a plain ```rust \
             block, which the doctest runs (```text for anything that is not Rust)",
        );
    }
    let hook = squash(
        r#"#[cfg(doctest)] #[doc = include_str!("../../docs/choosing.md")] pub struct ChoosingGuide;"#,
    );
    assert!(
        squash(&read("src/noise/mod.rs")).contains(&hook),
        "src/noise/mod.rs no longer includes {GUIDE} as a doctest; nothing compiles its examples",
    );
}

#[test]
fn guide_places_every_shipped_pattern_and_names_no_other() {
    let readme = read("README.md");
    let pq = readme_row(&readme, "| PQNoise patterns |");
    let classical = readme_row(&readme, "| Classical patterns |");
    assert_eq!(pq.len(), 14, "README.md's PQNoise row: {pq:?}");
    assert_eq!(
        classical.len(),
        17,
        "README.md's classical row: {classical:?}"
    );
    let shipped: BTreeSet<String> = pq.union(&classical).cloned().collect();

    let guide = read(GUIDE);
    let named: BTreeSet<String> = backticked(&guide)
        .into_iter()
        .filter(|t| is_pattern_name(t))
        .map(String::from)
        .collect();

    let unplaced: Vec<_> = shipped.difference(&named).collect();
    assert!(
        unplaced.is_empty(),
        "{GUIDE} does not say where these shipped patterns fit: {unplaced:?}",
    );
    let unknown: Vec<_> = named.difference(&shipped).collect();
    assert!(
        unknown.is_empty(),
        "{GUIDE} names patterns hiss does not ship: {unknown:?}",
    );
}

/// The guide's comparison of the two parameter sets is computed from the
/// empty-payload size table of `docs/pqnoise.md`, the wire specification.
#[test]
fn guide_size_figures_are_the_wire_specification_s() {
    let spec = read("docs/pqnoise.md");
    let total = |cell: &str| -> u32 {
        cell.split(',')
            .map(|n| {
                n.trim()
                    .parse::<u32>()
                    .unwrap_or_else(|e| panic!("{cell:?}: {e}"))
            })
            .sum()
    };
    let rows: Vec<(String, u32, u32)> = spec
        .lines()
        .filter(|l| l.starts_with("| pq"))
        .filter_map(|l| {
            let cells: Vec<&str> = l.split('|').map(str::trim).collect();
            // `| pqXX | 1184, 2304, … | 1568, 3168, … |`: the size table's
            // rows are the only `| pq…` rows whose two cells are numbers.
            let numeric = |c: &str| {
                c.chars()
                    .all(|ch| ch.is_ascii_digit() || ch == ',' || ch == ' ')
            };
            (cells.len() == 5 && numeric(cells[2]) && numeric(cells[3]) && !cells[2].is_empty())
                .then(|| (cells[1].to_string(), total(cells[2]), total(cells[3])))
        })
        .collect();
    assert_eq!(rows.len(), 14, "docs/pqnoise.md's size table: {rows:?}");

    let growth: Vec<f64> = rows
        .iter()
        .map(|(_, small, large)| f64::from(*large) / f64::from(*small) * 100.0 - 100.0)
        .collect();
    let low = growth.iter().copied().fold(f64::INFINITY, f64::min).floor();
    let high = growth
        .iter()
        .copied()
        .fold(f64::NEG_INFINITY, f64::max)
        .ceil();
    let (_, xx768, xx1024) = rows
        .iter()
        .find(|(name, _, _)| name == "pqXX")
        .expect("docs/pqnoise.md's size table has a pqXX row");

    let guide = squash(&read(GUIDE));
    for claim in [
        format!("{low}% to {high}% larger"),
        format!("`pqXX` sends {xx1024} bytes in all, against {xx768}"),
    ] {
        assert!(
            guide.contains(&claim),
            "{GUIDE} should say {claim:?}, from docs/pqnoise.md's size table",
        );
    }
}

#[test]
fn llms_txt_is_a_short_index() {
    let llms = read(LLMS);
    let lines = llms.lines().count();
    assert!(
        lines <= LLMS_MAX_LINES,
        "{LLMS} is {lines} lines, over {LLMS_MAX_LINES}: it is an index, and the rules belong in {GUIDE}",
    );
    assert!(
        llms.contains(&format!("{REPO_LINK}blob/main/{GUIDE}")),
        "{LLMS} does not link the guide"
    );
}

/// The only rules `llms.txt` states are quotes, and each is the guide's,
/// word for word, so the two cannot drift apart.
#[test]
fn llms_txt_quotes_the_guide_word_for_word() {
    let llms = read(LLMS);
    let guide = squash(&read(GUIDE));
    let mut quotes = 0;
    for (n, line) in llms.lines().enumerate() {
        let parts: Vec<&str> = line.split('"').collect();
        assert!(
            parts.len() % 2 == 1,
            "{LLMS}:{}: a quote must open and close on one line",
            n + 1,
        );
        for quote in parts.iter().skip(1).step_by(2) {
            quotes += 1;
            assert!(
                guide.contains(&squash(quote)),
                "{LLMS}:{}: {quote:?} is not in {GUIDE} word for word",
                n + 1,
            );
        }
    }
    assert!(
        quotes >= 5,
        "{LLMS} quotes only {quotes} of the guide's rules"
    );
}

/// Every link into this repository from the guide or the index names a file
/// or directory that exists. In a crate unpacked from a package, a path the
/// package leaves out (`hiss-apple/`) is skipped, as the vectors are.
#[test]
fn repository_links_resolve() {
    let root = Path::new(ROOT);
    let mut checked = 0;
    for file in [GUIDE, LLMS] {
        let text = read(file);
        for (at, _) in text.match_indices(REPO_LINK) {
            let rest = &text[at + REPO_LINK.len()..];
            let end = rest
                .find(|c: char| c == ')' || c == '>' || c.is_whitespace())
                .unwrap_or(rest.len());
            let link = &rest[..end];
            let rel = link
                .strip_prefix("blob/main/")
                .or_else(|| link.strip_prefix("tree/main/"))
                .unwrap_or_else(|| panic!("{file}: {link:?} does not point into main"));
            let rel = rel.split('#').next().unwrap_or(rel);
            let present = root.join(rel).exists();
            match decide(
                present,
                normalized_manifest(root),
                root.join(SOURCE_TREE).exists(),
            ) {
                Decision::Read => checked += 1,
                Decision::NotPublished => {}
                Decision::Missing | Decision::SourceTree => {
                    panic!("{file}: {REPO_LINK}{link} names {rel}, which does not exist")
                }
            }
        }
    }
    assert!(checked > 0, "no repository link was checked");
}
