//! The page, held to its sources, its budgets and the release gate.
//!
//! `src/copy.rs` holds every sentence the page shows, each with the file it
//! rests on, and `src/fixtures.rs` the cards; both are included here by
//! `#[path]`, so these tests read the same constants the WASM is built from.
//! Std only: no new dependency, git through `std::process::Command`.
//!
//! The release gate is checked in both states on every run: as built now
//! (`HISS_VERSION`), and as the next release commit will build it (the
//! version one patch higher, with and without a hiss-apple that admits it).
//!
//! Two tests are ignored and run by the deploy workflow after `trunk build`:
//! `write_llms_txt` (writes `$HISS_LLMS_OUT`) and
//! `dist_carries_no_unreleased_text` (reads `$HISS_DIST`, default `dist`).

#[path = "../src/copy.rs"]
mod copy;
#[allow(dead_code)]
#[path = "../src/fixtures.rs"]
mod fixtures;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use copy::{Line, Seg, Shown, Tone, Zone};

// ── helpers ─────────────────────────────────────────────────────────────

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn site(rel: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel))
        .unwrap_or_else(|e| panic!("site/{rel}: {e}"))
}

/// Whitespace, backticks, emphasis and blockquote marks removed: what makes
/// a quote "the same words" across line wrapping and Markdown.
fn squash(s: &str) -> String {
    s.lines()
        .map(|l| l.trim_start().trim_start_matches('>'))
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '`' && *c != '*')
        .collect()
}

/// Markdown inline links `[x](y)` reduced to `x`.
fn md_plain(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('[') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        match after
            .find("](")
            .and_then(|c| after[c..].find(')').map(|e| (c, c + e)))
        {
            Some((c, e)) => {
                out.push_str(&after[..c]);
                rest = &after[e + 1..];
            }
            None => {
                out.push('[');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out.replace('`', "").replace("**", "")
}

/// Whitespace tokens holding a letter or a digit (arrows and dots do not
/// count; a hyphenated word counts once).
fn words(t: &str) -> usize {
    copy::plain(t)
        .split_whitespace()
        .filter(|w| w.chars().any(char::is_alphanumeric))
        .count()
}

fn sentences(t: &str) -> Vec<String> {
    let p = copy::plain(t);
    let mut out = vec![];
    let mut cur = String::new();
    let chars: Vec<char> = p.chars().collect();
    for (i, ch) in chars.iter().enumerate() {
        cur.push(*ch);
        let end = matches!(ch, '.' | '?' | '!') && chars.get(i + 1).is_none_or(|n| *n == ' ');
        if end {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

/// GitHub's heading anchors of a Markdown text.
fn slugs(md: &str) -> BTreeSet<String> {
    let mut fenced = false;
    md.lines()
        .filter(|l| {
            if l.starts_with("```") {
                fenced = !fenced;
            }
            !fenced && l.starts_with('#')
        })
        .filter_map(|l| {
            let t = l.trim_start_matches('#');
            t.starts_with(' ').then(|| {
                t.trim()
                    .to_lowercase()
                    .chars()
                    .filter_map(|c| match c {
                        ' ' => Some('-'),
                        c if c.is_alphanumeric() || c == '-' || c == '_' => Some(c),
                        _ => None,
                    })
                    .collect()
            })
        })
        .collect()
}

/// Case-sensitive, at word boundaries.
fn mentions(hay: &str, name: &str) -> bool {
    let is_word = |c: char| c.is_alphanumeric() || c == '_';
    hay.match_indices(name).any(|(i, _)| {
        let before = hay[..i].chars().next_back();
        let after = hay[i + name.len()..].chars().next();
        !before.is_some_and(is_word) && !after.is_some_and(is_word)
    })
}

/// The version one patch higher: what the next release commit builds.
fn bumped(v: &str) -> String {
    let mut p: Vec<u64> = v.split('.').map(|x| x.parse().unwrap()).collect();
    p[2] += 1;
    format!("{}.{}.{}", p[0], p[1], p[2])
}

/// The gate states every run checks: now, and at the next release with and
/// without a hiss-apple that admits it.
fn states() -> Vec<(String, bool)> {
    let v = copy::HISS_VERSION.to_string();
    vec![
        (v.clone(), copy::HISS_APPLE_ADMITS),
        (bumped(&v), copy::HISS_APPLE_ADMITS),
        (bumped(&v), !copy::HISS_APPLE_ADMITS),
    ]
}

/// Every line shown at `(v, apple)`.
fn shown(v: &str, apple: bool) -> Vec<&'static Line> {
    copy::SLOTS
        .iter()
        .flat_map(|s| s.iter())
        .filter(|l| copy::shown_at(v, apple, l.shown))
        .collect()
}

fn all_lines() -> impl Iterator<Item = &'static Line> {
    copy::SLOTS.iter().flat_map(|s| s.iter())
}

/// A line's text as the page renders it (the fixture's sizes filled in).
fn rendered(t: &str) -> String {
    t.replace("{pqXX}", &fixtures::sizes(fixtures::fixture("pqXX")))
}

fn section(id: &str) -> &str {
    id.split('.').next().unwrap()
}

/// Every text the page can show at `(v, apple)`, beyond `copy.rs`'s slots:
/// the cards, the common cases.
fn card_texts() -> Vec<&'static str> {
    let mut out = vec![];
    for i in fixtures::INFO {
        out.push(i.summary);
        out.extend(i.gets.iter().chain(i.cautions).chain(i.more).chain(i.code));
        out.extend(i.alternates.iter().map(|a| a.note));
        if let Some(d) = &i.diag {
            out.extend([d.intro, d.caption]);
        }
    }
    for k in &copy::CASES {
        out.push(k.when);
        out.extend(k.caveat);
    }
    out
}

/// The text a visitor or an agent can read at `(v, apple)`.
fn corpus(v: &str, apple: bool) -> String {
    let mut s: Vec<String> = shown(v, apple).iter().map(|l| rendered(l.text)).collect();
    s.extend(card_texts().into_iter().map(String::from));
    s.push(site("index.html"));
    s.push(llms(v, apple));
    s.join("\n")
}

// ── the CHANGELOG ───────────────────────────────────────────────────────

/// `(heading version or None for [Unreleased], body)` per section.
fn changelog() -> Vec<(Option<String>, String)> {
    let log = read("CHANGELOG.md");
    log.split("\n## [")
        .skip(1)
        .map(|s| {
            let (head, body) = s.split_once('\n').unwrap_or((s, ""));
            let name = head.split(']').next().unwrap();
            let v = (name != "Unreleased").then(|| name.to_string());
            (v, body.to_string())
        })
        .collect()
}

/// The public names a CHANGELOG text mentions: backticked identifiers (their
/// last path segment, without call parentheses), and capitalised hyphenated
/// terms such as `ML-DSA`.
fn names_in(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (k, span) in text.split('`').enumerate() {
        if k % 2 == 1 {
            let last = span
                .rsplit("::")
                .next()
                .unwrap()
                .rsplit('/')
                .next()
                .unwrap();
            let last = last.trim_end_matches("()");
            let ident = last.chars().all(|c| c.is_alphanumeric() || c == '_');
            if ident && last.chars().next().is_some_and(char::is_alphabetic) && last.len() >= 3 {
                out.insert(last.to_string());
            }
        }
    }
    for w in text.split(|c: char| !(c.is_alphanumeric() || c == '-')) {
        let w = w.trim_matches('-');
        if w.contains('-') && w.chars().next().is_some_and(char::is_uppercase) {
            let first = w.split('-').next().unwrap();
            if first
                .chars()
                .all(|c| c.is_uppercase() || c.is_ascii_digit())
            {
                out.insert(w.to_string());
            }
        }
    }
    out
}

/// Names the CHANGELOG has only in sections newer than `v`: named there,
/// and mentioned nowhere in a released section.
fn unreleased_names(v: &str) -> BTreeSet<String> {
    let mut newer = BTreeSet::new();
    let mut older = String::new();
    for (sv, body) in changelog() {
        if sv.as_deref().is_none_or(|s| copy::newer(s, v)) {
            newer.extend(names_in(&body));
        } else {
            older.push_str(&body);
        }
    }
    newer
        .into_iter()
        .filter(|n| !mentions(&older, n) && !NOT_HISS_NAMES.contains(&n.as_str()))
        .collect()
}

/// Words an unreleased CHANGELOG section may put in backticks that are not
/// names of anything `hiss` ships: tools and crates the page may mention at
/// any version. Add a word here only when it names nothing in `hiss`'s API;
/// anything else is kept off the page until its release, which is the point.
const NOT_HISS_NAMES: &[&str] = &["trybuild"];

/// Names known to be on their way, whether or not the CHANGELOG lists them
/// yet: over-matching fails safe.
const KNOWN_UNRELEASED: &[&str] = &[
    "SharedKem",
    "SharedKemStatic",
    "SharedKemKey",
    "Hedged",
    "HedgedKem",
    "HedgedSeed",
    "ML-DSA",
    "MlDsa",
    "MlDsaSigner",
];

/// Every name that must not be shown at `v`. A known name counts as
/// released once a released section of the CHANGELOG lists it.
fn forbidden(v: &str) -> BTreeSet<String> {
    let mut released = BTreeSet::new();
    for (sv, body) in changelog() {
        if sv.as_deref().is_some_and(|s| !copy::newer(s, v)) {
            released.extend(names_in(&body));
            for n in KNOWN_UNRELEASED {
                if mentions(&body, n) {
                    released.insert(n.to_string());
                }
            }
        }
    }
    let mut out = unreleased_names(v);
    out.extend(
        KNOWN_UNRELEASED
            .iter()
            .filter(|n| !released.contains(**n))
            .map(|n| n.to_string()),
    );
    out
}

// ── llms.txt ────────────────────────────────────────────────────────────

/// A text for an agent: links written out.
fn llms_text(t: &str) -> String {
    copy::segments(&rendered(t))
        .into_iter()
        .map(|s| match s {
            Seg::Text(x) | Seg::Code(x) => x.to_string(),
            Seg::Link(label, url) if url.starts_with('#') || url == "llms.txt" => label.to_string(),
            Seg::Link(label, url) => {
                let label = label.trim_end_matches(['↗', '↓', '→', ' ']);
                format!("{label} ({})", expand_at(url))
            }
        })
        .collect()
}

/// `copy::expand` for the version being rendered (llms.txt follows the gate
/// state it is rendered at).
fn expand_at(url: &str) -> String {
    copy::expand(url)
}

/// The README's `<!-- site:… -->` block.
fn readme_block(name: &str) -> Vec<String> {
    let readme = read("README.md");
    let open = format!("<!-- site:{name} -->");
    let close = format!("<!-- /site:{name} -->");
    let start = readme
        .find(&open)
        .unwrap_or_else(|| panic!("README has {open}"))
        + open.len();
    let end = readme[start..]
        .find(&close)
        .unwrap_or_else(|| panic!("README has {close}"))
        + start;
    readme[start..end]
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect()
}

fn table_cells(row: &str) -> Vec<String> {
    row.trim()
        .trim_matches('|')
        .split('|')
        .map(|c| md_plain(c.trim()))
        .collect()
}

/// The pick table: header cells, then rows.
fn pick_table() -> (Vec<String>, Vec<Vec<String>>) {
    let lines = readme_block("pick");
    let header = table_cells(&lines[0]);
    let rows = lines[2..].iter().map(|r| table_cells(r)).collect();
    (header, rows)
}

/// pqNN's caveat in llms.txt: the README's "Reach for it when" cell.
const PQNN_NOTE: &str = ": only with authentication layered on top";

fn llms(v: &str, apple: bool) -> String {
    let at = |slot: &[Line]| copy::resolve_at(v, apple, slot);
    let one = |slot: &[Line]| at(slot).expect("an always-shown slot");
    let mut o = String::new();
    let mut put = |s: &str| {
        o.push_str(s);
        o.push('\n');
    };
    put("# hiss");
    put("");
    put(&format!(
        "> {} {}",
        one(copy::HERO_H1_LINES),
        copy::plain(one(copy::HERO_SUB_LINES))
    ));
    put(&format!(
        "> {} This file describes hiss {v}.",
        one(copy::LLMS_STATUS_LINES)
    ));
    put("");
    put("## Start");
    put(&format!("- {}", copy::INSTALL));
    put(&format!("- {}", llms_text(one(copy::START_2_LINES))));
    put(&format!("- {}", llms_text(one(copy::START_3_LINES))));
    put(&format!("- {}", llms_text(one(copy::S3_WARN_LINES))));
    put("");
    put(&format!(
        "## Choose a pattern ({})",
        one(copy::S3_CAPTION_LINES)
    ));
    let (header, rows) = pick_table();
    put(&format!(
        "- Answers: {} -> pattern",
        header[..3].join(" · ")
    ));
    for r in &rows {
        // The README's own words for pqNN ("Reach for it when"), beside the offer.
        let note = if r[3] == "pqNN" { PQNN_NOTE } else { "" };
        put(&format!("- {} -> {}{note}", r[..3].join(" · "), r[3]));
    }
    for k in &copy::CASES {
        let caveat = k.caveat.map(|c| format!(": {c}")).unwrap_or_default();
        put(&format!("- {} -> {}{caveat}", k.when, k.pattern));
    }
    put(&format!("- {}", llms_text(one(copy::CARD_LINK_ALL_LINES))));
    put("");
    put("## Choose a suite");
    put(&format!("- {}", llms_text(one(copy::SUITE_LEAD_LINES))));
    for (label, text) in [
        (copy::SUITE_KEM_LABEL_LINES, copy::SUITE_KEM_LINES),
        (copy::SUITE_CIPHER_LABEL_LINES, copy::SUITE_CIPHER_LINES),
        (copy::SUITE_HASH_LABEL_LINES, copy::SUITE_HASH_LINES),
        (copy::SUITE_RNG_LABEL_LINES, copy::SUITE_RNG_LINES),
        (
            copy::SUITE_CLASSICAL_LABEL_LINES,
            copy::SUITE_CLASSICAL_LINES,
        ),
    ] {
        put(&format!("- {}: {}", one(label), llms_text(one(text))));
    }
    if let Some(t) = at(copy::SUITE_SIGNATURES_LINES) {
        put(&format!("- {}", llms_text(t)));
    }
    put("");
    put("## Keys");
    put(&format!("- {}", llms_text(one(copy::S4_IO_LINES))));
    put(&format!("- {}", llms_text(one(copy::S4_KEYS_LINES))));
    for slot in [
        copy::CUSTODY_APPLE_LINES,
        copy::CUSTODY_MEMORY_LINES,
        copy::CUSTODY_NO_ATTESTATION_LINES,
        copy::CUSTODY_EXPOSED_LINES,
        copy::CUSTODY_SHARED_KEM_LINES,
        copy::CUSTODY_NO_SIGNER_LINES,
    ] {
        if let Some(t) = at(slot) {
            put(&format!("- {}", llms_text(t)));
        }
    }
    put("");
    put(&format!("## {}", one(copy::LIMITS_SUMMARY_LINES)));
    for slot in [
        copy::LIMIT_AUDIT_LINES,
        copy::LIMIT_HYBRID_LINES,
        copy::LIMIT_STANDARD_LINES,
        copy::LIMIT_PROOF_LINES,
        copy::LIMIT_RNG_LINES,
        copy::LIMIT_REPLAY_LINES,
        copy::LIMIT_DATAGRAM_LINES,
        copy::LIMIT_SIZES_LINES,
        copy::LIMIT_SURFACE_LINES,
    ] {
        put(&format!("- {}", llms_text(one(slot))));
    }
    put("");
    put("## Read next");
    for (label, url) in copy::LLMS_READ_NEXT {
        put(&format!("- {label}: {}", expand_at(url)));
    }
    o
}

fn llms_now() -> String {
    llms(copy::HISS_VERSION, copy::HISS_APPLE_ADMITS)
}

// ── app.rs, read as source ──────────────────────────────────────────────

/// `src/app.rs` up to its test module: the code the WASM is built from.
fn app_code() -> String {
    let app = site("src/app.rs");
    let end = app.find("#[cfg(test)]").unwrap_or(app.len());
    app[..end].to_string()
}

/// Skips a char literal or a lifetime at `i` (a `'`); returns the next index.
fn skip_quote_mark(b: &[u8], i: usize) -> usize {
    if b.get(i + 1) == Some(&b'\\') {
        // An escaped char literal: up to its closing quote.
        let mut j = i + 2;
        while j < b.len() && b[j] != b'\'' {
            j += 1;
        }
        return j + 1;
    }
    // One (possibly multi-byte) char, then a closing quote: a char literal.
    let next = std::str::from_utf8(&b[i + 1..])
        .ok()
        .and_then(|s| s.chars().next())
        .map_or(1, char::len_utf8);
    if b.get(i + 1 + next) == Some(&b'\'') {
        i + 2 + next
    } else {
        i + 1 // a lifetime
    }
}

/// Reads the string literal whose opening `"` is at `i`: its decoded text
/// and the index after its closing `"`.
fn read_literal(src: &str, i: usize) -> (String, usize) {
    let b = src.as_bytes();
    let mut out = String::new();
    let mut j = i + 1;
    while j < b.len() {
        match b[j] {
            b'"' => return (out, j + 1),
            b'\\' => {
                match b.get(j + 1) {
                    Some(b'\n') => {
                        j += 2;
                        while j < b.len() && b[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        continue;
                    }
                    Some(b'n') | Some(b't') => out.push(' '),
                    Some(&c) => out.push(c as char),
                    None => {}
                }
                j += 2;
            }
            _ => {
                let ch = src[j..].chars().next().unwrap();
                out.push(ch);
                j += ch.len_utf8();
            }
        }
    }
    (out, j)
}

/// Every string literal of `src` outside comments, with its line number,
/// decoded. Raw strings are not lexed: `app_has_no_prose_literals` fails
/// on one in app.rs.
fn literals(src: &str) -> Vec<(usize, String)> {
    let b = src.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2 + src[i + 2..].find("*/").expect("a closed block comment") + 2;
            }
            b'\'' => i = skip_quote_mark(b, i),
            b'"' => {
                let line = src[..i].matches('\n').count() + 1;
                let (lit, next) = read_literal(src, i);
                out.push((line, lit));
                i = next;
            }
            _ => i += 1,
        }
    }
    out
}

/// What a literal can put in front of a reader: text outside HTML tags,
/// and inside them the values of `title`, `aria-label` and `alt`; format
/// placeholders (`{…}`) dropped.
fn visible_text(lit: &str) -> String {
    let mut out = String::new();
    let mut rest = lit;
    while let Some(lt) = rest.find('<') {
        let opens_tag = rest[lt + 1..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '/');
        if !opens_tag {
            out.push_str(&rest[..=lt]);
            rest = &rest[lt + 1..];
            continue;
        }
        out.push_str(&rest[..lt]);
        let end = rest[lt..].find('>').map_or(rest.len(), |e| lt + e + 1);
        let tag = &rest[lt..end];
        for attr in ["title=\"", "aria-label=\"", "alt=\""] {
            if let Some(a) = tag.find(attr) {
                let v = &tag[a + attr.len()..];
                out.push(' ');
                out.push_str(v.split('"').next().unwrap());
                out.push(' ');
            }
        }
        out.push(' ');
        rest = &rest[end..];
    }
    out.push_str(rest);
    let mut text = String::new();
    let mut depth = 0;
    for ch in out.chars() {
        match ch {
            '{' => depth += 1,
            '}' if depth > 0 => {
                depth -= 1;
                text.push(' ');
            }
            _ if depth == 0 => text.push(ch),
            _ => {}
        }
    }
    text
}

/// Single-word Tailwind utilities, which are not prose.
const TAILWIND_WORDS: &[&str] = &[
    "block",
    "border",
    "contents",
    "disclose",
    "fixed",
    "flex",
    "grid",
    "grow",
    "hidden",
    "inline",
    "italic",
    "outline",
    "relative",
    "absolute",
    "rounded",
    "shrink",
    "static",
    "sticky",
    "truncate",
    "underline",
];

/// Whether a literal's visible text is prose: two words or more, or one
/// that ends a sentence (`Extra.`).
fn is_prose(t: &str) -> bool {
    let words = prose_words(t);
    words.len() >= 2
        || !words.is_empty()
            && t.split_whitespace().any(|w| {
                w.trim_end_matches(['.', '!', '?', ':']).len() < w.len()
                    && w.chars().any(char::is_alphabetic)
            })
}

/// The words of a text that read as prose: two or more letters (an
/// apostrophe allowed), not a Tailwind utility.
fn prose_words(t: &str) -> Vec<&str> {
    t.split_whitespace()
        .map(|w| w.trim_matches(|c: char| !(c.is_alphanumeric() || c == '\'')))
        .filter(|w| {
            w.chars().filter(|c| c.is_alphabetic()).count() >= 2
                && w.chars().all(|c| c.is_alphabetic() || c == '\'')
                && !TAILWIND_WORDS.contains(&w.to_lowercase().as_str())
        })
        .collect()
}

/// Literals of app.rs that hold prose and are never shown: messages of a
/// panic the release profile aborts on.
const APP_PROSE_ALLOWED: &[&str] = &["pqNX's rule-4 diagnostic"];

/// The arguments of every call `name(…)` in `src` (definitions skipped),
/// split at top-level commas and trimmed.
fn call_args(src: &str, name: &str) -> Vec<Vec<String>> {
    let b = src.as_bytes();
    let is_ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut calls = vec![];
    for (at, _) in src.match_indices(&format!("{name}(")) {
        if at > 0 && is_ident(b[at - 1]) || src[..at].trim_end().ends_with("fn") {
            continue;
        }
        let mut args = vec![String::new()];
        let mut depth = 0usize;
        let mut i = at + name.len() + 1;
        while i < b.len() {
            let c = b[i];
            match c {
                b'"' => {
                    let (_, next) = read_literal(src, i);
                    args.last_mut().unwrap().push_str(&src[i..next]);
                    i = next;
                    continue;
                }
                b'\'' => {
                    let next = skip_quote_mark(b, i);
                    args.last_mut().unwrap().push_str(&src[i..next]);
                    i = next;
                    continue;
                }
                b'(' | b'[' | b'{' => depth += 1,
                b')' if depth == 0 => break,
                b')' | b']' | b'}' => depth -= 1,
                b',' if depth == 0 => {
                    args.push(String::new());
                    i += 1;
                    continue;
                }
                _ => {}
            }
            let ch = src[i..].chars().next().unwrap();
            args.last_mut().unwrap().push(ch);
            i += ch.len_utf8();
        }
        let args: Vec<String> = args
            .into_iter()
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .collect();
        calls.push(args);
    }
    calls
}

/// The slot `app.rs` reads as `c::NAME`.
fn slot_named(name: &str) -> &'static [Line] {
    copy::SLOT_NAMES
        .iter()
        .find(|(n, _)| *n == name)
        .unwrap_or_else(|| panic!("c::{name} is a slot of copy.rs"))
        .1
}

/// The `c::NAME` right after `at` in `src`.
fn next_slot_after(src: &str, at: usize) -> &str {
    let rest = &src[at..];
    let i = rest.find("c::").expect("a copy constant follows") + 3;
    let n = rest[i..]
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap();
    &rest[i..i + n]
}

/// Every dotted number of `t` (`0.5`, `0.5.2`) that is not part of a class
/// or a CSS value (`py-2.5`, `text-[12.5px]`, `clamp(…,3.6vw,…)`) or of
/// `pre-1.0`: its text.
fn dotted_numbers(t: &str) -> Vec<&str> {
    let b = t.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_digit() || (i > 0 && (b[i - 1].is_ascii_digit() || b[i - 1] == b'.')) {
            i += 1;
            continue;
        }
        let start = i;
        let mut parts = 1;
        loop {
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            if b.get(i) == Some(&b'.') && b.get(i + 1).is_some_and(u8::is_ascii_digit) {
                parts += 1;
                i += 1;
            } else {
                break;
            }
        }
        let css = start > 0 && matches!(b[start - 1], b'-' | b'[' | b'(' | b',');
        if parts >= 3 || parts == 2 && !css {
            out.push(&t[start..i]);
        }
    }
    out
}

// ── T1–T3, T6: the release gate ─────────────────────────────────────────

/// T1. No name the CHANGELOG lists only as unreleased (or a known one not
/// yet released) appears in anything shown at `HISS_VERSION`.
#[test]
fn nothing_unreleased_is_shown() {
    let v = copy::HISS_VERSION;
    let text = corpus(v, copy::HISS_APPLE_ADMITS);
    let bad: Vec<String> = forbidden(v)
        .into_iter()
        .filter(|n| mentions(&text, n))
        .collect();
    assert!(bad.is_empty(), "unreleased names shown at {v}: {bad:?}");
}

/// The gate's arithmetic.
#[test]
fn gate_logic() {
    assert!(copy::newer("0.5.3", "0.5.2"));
    assert!(copy::newer("0.6.0", "0.5.9"));
    assert!(copy::newer("1.0.0", "0.99.99"));
    assert!(!copy::newer("0.5.2", "0.5.2"));
    assert!(!copy::newer("0.5.10", "0.6.0"));
    assert!(copy::newer("0.5.10", "0.5.9"));
    let after = Shown::After("0.5.2");
    let until = Shown::Until("0.5.2");
    assert!(!copy::shown_at("0.5.2", true, after) && copy::shown_at("0.5.2", true, until));
    assert!(copy::shown_at("0.5.3", true, after) && !copy::shown_at("0.5.3", true, until));
    assert!(copy::shown_at("0.6.0", false, after));
    assert!(copy::shown_at("0.5.2", true, Shown::WithApple));
    assert!(!copy::shown_at("0.5.2", false, Shown::WithApple));
    assert!(copy::shown_at("0.5.2", false, Shown::WithoutApple));
    let base = copy::HERO_H1_LINES[0];
    let slot = [
        Line {
            text: "old",
            shown: until,
            ..base
        },
        Line {
            text: "new",
            shown: after,
            ..base
        },
    ];
    assert_eq!(copy::resolve_at("0.5.2", true, &slot), Some("old"));
    assert_eq!(copy::resolve_at("0.5.3", true, &slot), Some("new"));
    assert_eq!(copy::resolve_at("0.6.0", false, &slot), Some("new"));
    assert_eq!(copy::resolve_at("0.5.2", true, &[]), None);
}

/// A slot that retires its wording at a release names what replaces it: an
/// `Until(v)` line without an `After(v)` partner would silently drop a
/// caveat at the release commit.
#[test]
fn until_lines_have_a_replacement() {
    for slot in copy::SLOTS {
        for l in slot.iter() {
            if let Shown::Until(v) = l.shown {
                assert!(
                    slot.iter().any(|m| m.shown == Shown::After(v)),
                    "{}: Until({v}) has no After({v}) in its slot",
                    l.id
                );
            }
        }
    }
}

/// T2's check, over any lines and any CHANGELOG state.
fn check_gates(lines: &[&Line], v: &str, log: &[(Option<String>, String)]) -> Result<(), String> {
    let released: Vec<&str> = log.iter().filter_map(|(s, _)| s.as_deref()).collect();
    let mentioned = |pred: &dyn Fn(Option<&str>) -> bool, name: &str| {
        log.iter()
            .filter(|(s, _)| pred(s.as_deref()))
            .any(|(_, b)| mentions(b, name))
    };
    for l in lines {
        let (Shown::After(w) | Shown::Until(w)) = l.shown else {
            continue;
        };
        if !released.contains(&w) {
            return Err(format!("{}: {w} is not a released CHANGELOG heading", l.id));
        }
        let Shown::After(w) = l.shown else { continue };
        for n in l.names {
            let ok = if copy::newer(v, w) {
                // Open: released after w, at or before v.
                mentioned(
                    &|s| s.is_some_and(|s| copy::newer(s, w) && !copy::newer(s, v)),
                    n,
                )
            } else {
                // Closed: still on its way (a section newer than v).
                mentioned(&|s| s.is_none_or(|s| copy::newer(s, v)), n)
            };
            if !ok {
                return Err(format!(
                    "{}: {n} is not in the CHANGELOG where After({w}) at {v} needs it",
                    l.id
                ));
            }
        }
    }
    Ok(())
}

/// T2. Every gate names a released version, and every `After` line's names
/// sit where the CHANGELOG says they should: still unreleased while the
/// line is closed (a feature that slips out goes red at once), released
/// after its `v` once open.
#[test]
fn gates_match_the_changelog() {
    let lines: Vec<&Line> = all_lines().collect();
    check_gates(&lines, copy::HISS_VERSION, &changelog()).unwrap();

    // The checker itself, on a made-up feature.
    let log = |unreleased: &str| {
        vec![
            (None, unreleased.to_string()),
            (Some("0.5.2".to_string()), "old".to_string()),
        ]
    };
    let feature = Line {
        id: "test.after",
        text: "`Widget` does things.",
        shown: Shown::After("0.5.2"),
        names: &["Widget"],
        ..copy::HERO_H1_LINES[0]
    };
    assert!(check_gates(&[&feature], "0.5.2", &log("- `Widget`")).is_ok());
    assert!(
        check_gates(&[&feature], "0.5.2", &log("- nothing")).is_err(),
        "a feature removed from [Unreleased] fails while its line is closed"
    );
    let released = vec![
        (None, String::new()),
        (Some("0.5.3".to_string()), "- `Widget`".to_string()),
        (Some("0.5.2".to_string()), "old".to_string()),
    ];
    assert!(check_gates(&[&feature], "0.5.3", &released).is_ok());
    let guess = Line {
        shown: Shown::After("0.5.3"),
        ..feature
    };
    assert!(
        check_gates(&[&guess], "0.5.2", &log("- `Widget`")).is_err(),
        "After takes the last release, never a guess at the next"
    );
}

/// T6's check: an `After` line quotes its file, and the README or the crate
/// docs name what it names.
fn check_documented(
    l: &Line,
    readme: &str,
    lib: &str,
    file: &dyn Fn(&str) -> String,
) -> Result<(), String> {
    if !matches!(l.shown, Shown::After(_)) {
        return Ok(());
    }
    let Some((f, frag)) = l.quote.first() else {
        return Err(format!("{}: an After line quotes the docs", l.id));
    };
    let want = if frag.is_empty() {
        copy::plain(l.text)
    } else {
        frag.to_string()
    };
    if !squash(&file(f)).contains(&squash(&want)) {
        return Err(format!("{}: not in {f}: {want}", l.id));
    }
    for n in l.names {
        if !mentions(readme, n) && !mentions(lib, n) {
            return Err(format!(
                "{}: {n} is in neither README.md nor src/lib.rs",
                l.id
            ));
        }
    }
    Ok(())
}

/// T6. An `After` line is written only once the docs on main say it: it is
/// a quote of its file, and its names are in the README or the crate docs.
/// Checked for every line, whatever the gate state.
#[test]
fn after_lines_are_documented() {
    let (readme, lib) = (read("README.md"), read("src/lib.rs"));
    for l in all_lines() {
        check_documented(l, &readme, &lib, &|f| read(f)).unwrap();
    }
    let ahead = Line {
        id: "test.after",
        text: "Widgets are undocumented.",
        shown: Shown::After("0.5.2"),
        names: &["Widget"],
        quote: &[("README.md", "")],
        ..copy::HERO_H1_LINES[0]
    };
    assert!(check_documented(&ahead, &readme, &lib, &|f| read(f)).is_err());
}

/// T3. After `trunk build`: no text that is not shown at this build, and no
/// unreleased name, is in the deployed files. Run by the deploy workflow.
#[test]
#[ignore = "reads dist/: run after trunk build"]
fn dist_carries_no_unreleased_text() {
    let dist = std::env::var("HISS_DIST")
        .map(PathBuf::from)
        .unwrap_or_else(|_| Path::new(env!("CARGO_MANIFEST_DIR")).join("dist"));
    let mut files = vec![];
    for e in std::fs::read_dir(&dist).expect("a dist/ directory") {
        let p = e.unwrap().path();
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        let name = p.file_name().unwrap().to_str().unwrap().to_string();
        if ext == "wasm" || name == "index.html" || name == "llms.txt" {
            files.push((name, std::fs::read(&p).unwrap()));
        }
    }
    assert!(
        files.iter().any(|(n, _)| n.ends_with(".wasm")),
        "a .wasm in {}",
        dist.display()
    );
    assert!(
        files.iter().any(|(n, _)| n == "llms.txt"),
        "llms.txt in {}",
        dist.display()
    );
    let has = |hay: &[u8], needle: &str| hay.windows(needle.len()).any(|w| w == needle.as_bytes());
    // The scan reads the right bytes: a shown line is there.
    let wasm = &files.iter().find(|(n, _)| n.ends_with(".wasm")).unwrap().1;
    assert!(has(wasm, copy::HERO_H1), "the shown H1 is in the WASM");

    let (v, apple) = (copy::HISS_VERSION, copy::HISS_APPLE_ADMITS);
    for l in all_lines().filter(|l| !copy::shown_at(v, apple, l.shown)) {
        for (name, bytes) in &files {
            assert!(
                !has(bytes, l.text),
                "{name} carries hidden {}: {}",
                l.id,
                l.text
            );
        }
    }
    for n in forbidden(v) {
        for (name, bytes) in &files {
            let text = String::from_utf8_lossy(bytes);
            assert!(
                !mentions(&text, &n),
                "{name} carries the unreleased name {n}"
            );
        }
    }
}

// ── T4, T5, common cases: the README leads ──────────────────────────────

/// T4. The suite rows are the README's "In short" block, in order. The
/// README on main describes the next release, so the rows compared are
/// those the next release commit shows.
#[test]
fn suite_rows_match_readme() {
    let block = readme_block("suite");
    let (v, apple) = (bumped(copy::HISS_VERSION), copy::HISS_APPLE_ADMITS);
    let site = [
        (copy::SUITE_KEM_LABEL, copy::SUITE_KEM_LINES),
        (copy::SUITE_CIPHER_LABEL, copy::SUITE_CIPHER_LINES),
        (copy::SUITE_HASH_LABEL, copy::SUITE_HASH_LINES),
        (copy::SUITE_RNG_LABEL, copy::SUITE_RNG_LINES),
        (copy::SUITE_CLASSICAL_LABEL, copy::SUITE_CLASSICAL_LINES),
    ];
    assert_eq!(
        block.len(),
        site.len(),
        "README's site:suite block: {block:?}"
    );
    for (row, (label, slot)) in block.iter().zip(site) {
        let row = row.strip_prefix("- **").expect("- **Label:** text");
        let (l, text) = row.split_once(":** ").expect("- **Label:** text");
        assert_eq!(l.to_lowercase(), label, "README row {row}");
        let shown = copy::resolve_at(&v, apple, slot).unwrap();
        assert_eq!(md_plain(text), copy::plain(shown), "README row {l}");
    }
}

/// T5. The README's three-question table is the wizard's `pick`, row for
/// row, and covers every answer.
#[test]
fn pattern_tree_matches_readme() {
    let (header, rows) = pick_table();
    assert_eq!(header.len(), 4);
    assert_eq!(rows.len(), 6, "six outcomes");
    let yes = |c: &str| match c {
        "yes" => vec![true],
        "no" => vec![false],
        "—" => vec![false, true],
        x => panic!("a cell is yes, no or —: {x}"),
    };
    let mut seen = BTreeSet::new();
    for r in &rows {
        for you in yes(&r[0]) {
            for peer in yes(&r[1]) {
                for known in yes(&r[2]) {
                    assert_eq!(fixtures::pick(you, peer, known), r[3], "README row {r:?}");
                    assert!(
                        seen.insert((you, peer, known)),
                        "row {r:?} repeats an answer"
                    );
                }
            }
        }
    }
    assert_eq!(seen.len(), 8, "every combination of answers");
}

/// pqNN's note in llms.txt is the README's pqNN row.
#[test]
fn pqnn_note_is_the_readmes() {
    let readme = read("README.md");
    let row = readme
        .lines()
        .find(|l| l.starts_with("| `pqNN` |"))
        .expect("README's pqNN row");
    assert!(md_plain(row)
        .to_lowercase()
        .contains(PQNN_NOTE.trim_start_matches(": ")));
}

/// The common cases are the README's "Reach for it when" words, with the
/// README's caveat beside pqIKpsk1; only patterns with a card get no link.
#[test]
fn common_cases_match_readme() {
    let readme = read("README.md");
    let which = readme
        .split("## Which pattern?")
        .nth(1)
        .unwrap()
        .split("### Classical")
        .next()
        .unwrap();
    for k in &copy::CASES {
        let row = which
            .lines()
            .find(|l| {
                let cells = table_cells(l);
                l.starts_with('|') && cells.first().is_some_and(|c| c == k.pattern)
            })
            .unwrap_or_else(|| panic!("README's pattern table has a {} row", k.pattern));
        let row = md_plain(row).to_lowercase();
        assert!(
            row.contains(&k.when.to_lowercase()),
            "{}: {}",
            k.pattern,
            k.when
        );
        if let Some(c) = k.caveat {
            assert!(
                row.contains(&c.trim_end_matches('.').to_lowercase()),
                "{}: {c}",
                k.pattern
            );
        }
        let has_card = fixtures::FIXTURES.iter().any(|f| f.name == k.pattern);
        assert_eq!(
            !k.readme_only, has_card,
            "{}: a card, or a README link",
            k.pattern
        );
    }
}

// ── T7: links ───────────────────────────────────────────────────────────

fn git_show(rev: &str, path: &str) -> String {
    let out = std::process::Command::new("git")
        .args(["show", &format!("{rev}:{path}")])
        .current_dir(root())
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git show {rev}:{path} failed (are the tags fetched? CI checks out with \
         fetch-depth: 0): {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// Every link URL (placeholders unexpanded) in a text.
fn links(t: &str) -> Vec<&str> {
    copy::segments(t)
        .into_iter()
        .filter_map(|s| match s {
            Seg::Link(_, u) => Some(u),
            _ => None,
        })
        .collect()
}

/// Checks one link: a page anchor exists, a release link's file and anchor
/// exist at its tag (or, on an opened `After` line, in the working tree).
fn check_link(url: &str, after: bool) {
    let app = site("src/app.rs");
    let anchor_ok = |md: &str, a: Option<&str>| a.is_none_or(|a| slugs(md).contains(a));
    let split = |rest: &str| -> (String, Option<String>) {
        match rest.split_once('#') {
            Some((p, a)) => (p.to_string(), Some(a.to_string())),
            None => (rest.to_string(), None),
        }
    };
    if let Some(id) = url.strip_prefix('#') {
        // An `id` in the page's HTML strings, or a section's id argument.
        let found = [
            format!("id=\\\"{id}\\\""),
            format!("section(out, \"{id}\""),
            format!("out,\n        \"{id}\","),
        ]
        .iter()
        .any(|n| app.contains(n.as_str()));
        assert!(found, "no element #{id} on the page");
    } else if let Some(rest) = url.strip_prefix("{T}") {
        let (path, a) = split(rest);
        let md = if after {
            read(&path)
        } else {
            git_show(&format!("v{}", copy::HISS_VERSION), &path)
        };
        assert!(
            anchor_ok(&md, a.as_deref()),
            "{path}#{a:?} at v{}",
            copy::HISS_VERSION
        );
    } else if let Some(rest) = url.strip_prefix("{A}") {
        let (path, a) = split(rest);
        let path = format!("hiss-apple/{path}");
        let md = if after {
            read(&path)
        } else {
            git_show(&format!("hiss-apple-v{}", copy::HISS_APPLE_VERSION), &path)
        };
        assert!(
            anchor_ok(&md, a.as_deref()),
            "{path}#{a:?} at hiss-apple-v{}",
            copy::HISS_APPLE_VERSION
        );
    } else if let Some(rest) = url.strip_prefix("{C}") {
        assert!(
            rest.starts_with("site/"),
            "{{C}} links only into site/: {url}"
        );
        assert!(root().join(rest).exists(), "{rest} exists");
    }
}

/// T7. Every link resolves where it points: release links at the tag the
/// page shows (`git show`), page anchors on the page, `site/` links in the
/// tree. An opened `After` line may link an anchor that is new on main.
#[test]
fn links_resolve() {
    let (v, apple) = (copy::HISS_VERSION, copy::HISS_APPLE_ADMITS);
    for l in shown(v, apple) {
        for u in links(l.text) {
            check_link(u, matches!(l.shown, Shown::After(_)));
        }
    }
    for (_, u) in copy::LLMS_READ_NEXT {
        check_link(u, false);
    }
    // The literal links app.rs builds itself.
    let app = site("src/app.rs");
    for chunk in app.split("c::expand(\"").skip(1) {
        check_link(chunk.split('"').next().unwrap(), false);
    }
    // Closed `After` lines resolve once the release ships their docs: the
    // working tree now.
    for l in all_lines().filter(|l| matches!(l.shown, Shown::After(_))) {
        for u in links(l.text) {
            check_link(u, true);
        }
    }
}

/// Release links only: nothing points at `main`, and the build commit only
/// into `site/`.
#[test]
fn links_point_at_a_release() {
    let mut texts: Vec<String> = all_lines().map(|l| l.text.to_string()).collect();
    texts.push(site("src/app.rs"));
    texts.push(site("index.html"));
    texts.push(llms_now());
    for t in &texts {
        for bad in ["/blob/main/", "/tree/main/", "/blob/HEAD/"] {
            assert!(!t.contains(bad), "a link to {bad}: {t}");
        }
        for (i, _) in t.match_indices("{C}") {
            assert!(t[i + 3..].starts_with("site/"), "{{C}} outside site/: {t}");
        }
    }
}

// ── T8–T12: budgets and elements ────────────────────────────────────────

/// T8. The calm budgets (site/README.md, "Keeping the page calm"), in every
/// gate state.
#[test]
fn page_budgets() {
    for (v, apple) in states() {
        let lines = shown(&v, apple);
        let sum = |pred: &dyn Fn(&Line) -> bool| -> usize {
            lines
                .iter()
                .filter(|l| pred(l))
                .map(|l| words(&rendered(l.text)))
                .sum()
        };
        let first = sum(&|l| l.zone == Zone::FirstScreen);
        assert!(first <= 50, "first screen at {v}: {first} words");
        for (s, cap) in [
            ("s1", 65),
            ("s2", 65),
            ("s3", 65),
            ("s4", 65),
            ("suite", 75),
            ("start", 50),
        ] {
            let n = sum(&|l| l.zone == Zone::InView && section(l.id) == s);
            assert!(n <= cap, "{s} in view at {v}: {n} words (cap {cap})");
        }
        let page = sum(&|l| matches!(l.zone, Zone::FirstScreen | Zone::InView));
        assert!(page <= 400, "page in view at {v}: {page} words");
        for l in &lines {
            let cap = match l.zone {
                Zone::FirstScreen | Zone::InView => 24,
                _ => 40,
            };
            for s in sentences(&rendered(l.text)) {
                assert!(
                    words(&s) <= cap,
                    "{} at {v}: {} words: {s}",
                    l.id,
                    words(&s)
                );
            }
        }
        // Rows; the signatures slot is one line (an `Option`) by its type.
        assert!(copy::SUITE_ROWS.len() <= 6, "suite rows");
    }
    assert!(copy::FOOTER.len() <= 5, "footer items");
    let app = site("src/app.rs");
    // Link rows: the card's (its links and Start over) and Start's.
    let card = app.matches("c::CARD_LINK_").count();
    let start = app.matches("c::START_LINK_").count();
    assert!(
        (1..5).contains(&card),
        "card link row: {card} links and Start over"
    );
    assert!((1..=5).contains(&start), "Start link row: {start} links");
}

/// T10. One pill, one large cyan button, at most three warn elements in
/// view and one on a card; warn orange only through the named class
/// constants, and never on a link.
#[test]
fn orange_and_pill_counts() {
    let app = site("src/app.rs");
    assert_eq!(
        app.matches("WARN_PILL").count(),
        2,
        "WARN_PILL: defined, used once"
    );
    assert_eq!(
        app.matches("WIZARD_BTN").count(),
        2,
        "WIZARD_BTN: defined, used once"
    );
    for (v, apple) in states() {
        let lines = shown(&v, apple);
        let in_view = lines
            .iter()
            .filter(|l| l.tone == Tone::Warn && matches!(l.zone, Zone::FirstScreen | Zone::InView))
            .count();
        assert!(in_view <= 3, "warn elements in view at {v}: {in_view}");
        let card = lines
            .iter()
            .filter(|l| l.tone == Tone::Warn && l.zone == Zone::Card)
            .count();
        assert_eq!(card, 1, "warn elements on a card at {v}");
    }
    for (i, _) in app.match_indices("-warn") {
        let before = &app[..i];
        let def = before.rfind("const ").expect("warn orange only in a const");
        let stmt = &before[def + 6..];
        assert!(
            ["WARN_PILL", "WARN_LINE", "WARN_HEAD"]
                .iter()
                .any(|n| stmt.starts_with(n))
                && !stmt.contains(';'),
            "warn orange outside WARN_PILL / WARN_LINE / WARN_HEAD: {}",
            &app[def..i + 10]
        );
    }
    for tag in app.split("<a").skip(1) {
        let tag = tag.split('>').next().unwrap();
        assert!(!tag.contains("WARN_"), "a link in warn orange: <a{tag}>");
    }

    // What is rendered orange, not only what the data calls a caveat.
    let code = app_code();
    let is_warn = |name: &str| slot_named(name).iter().all(|l| l.tone == Tone::Warn);
    assert_eq!(
        app.matches("WARN_LINE").count(),
        2,
        "WARN_LINE: defined, used once (in section())"
    );
    assert_eq!(
        app.matches("WARN_HEAD").count(),
        2,
        "WARN_HEAD: defined, used once"
    );
    let builder = code.find("fn section(").expect("the section builder");
    let builder_end = builder + code[builder..].find("\n}\n").unwrap();
    let use_at = code.rfind("WARN_LINE").unwrap();
    assert!(
        (builder..builder_end).contains(&use_at),
        "WARN_LINE is used only by section(), for its `warn` argument"
    );
    // The pill and the card's heading: the text set right after the class.
    for class in ["WARN_PILL", "WARN_HEAD"] {
        let at = code.rfind(class).unwrap();
        let name = next_slot_after(&code, at);
        assert!(
            is_warn(name),
            "{class} renders c::{name}, which is not a caveat"
        );
    }
    // Each section's `warn`: `None`, or a caveat.
    let mut warned = BTreeSet::from(["HERO_PILL".to_string()]);
    for args in call_args(&code, "section") {
        assert_eq!(args.len(), 7, "section() takes 7 arguments: {args:?}");
        let warn = &args[5];
        if warn == "None" {
            continue;
        }
        let name = warn
            .strip_prefix("Some(c::")
            .and_then(|w| w.strip_suffix(')'))
            .unwrap_or_else(|| panic!("section()'s warn is None or Some(c::NAME): {warn}"));
        assert!(
            is_warn(name),
            "section() renders c::{name} orange, which is not a caveat"
        );
        assert!(
            warned.insert(name.to_string()),
            "c::{name} rendered orange twice"
        );
    }
    for (v, apple) in states() {
        // Every caveat in view is rendered orange, and nothing else is.
        let in_view: BTreeSet<String> = copy::SLOT_NAMES
            .iter()
            .filter(|(_, slot)| {
                slot.iter().any(|l| {
                    copy::shown_at(&v, apple, l.shown)
                        && l.tone == Tone::Warn
                        && matches!(l.zone, Zone::FirstScreen | Zone::InView)
                })
            })
            .map(|(n, _)| n.to_string())
            .collect();
        assert_eq!(warned, in_view, "orange in view at {v}");
        assert!(warned.len() <= 3, "warn elements rendered in view at {v}");
    }
}

/// Every sentence is a constant of copy.rs: no literal in app.rs holds
/// prose (two or more words, or one ending a sentence, in text or in a
/// `title`, `aria-label` or `alt`), so none escapes the budgets, the sources
/// and the gate. One-word labels are not caught; by convention they are in
/// copy.rs too.
#[test]
fn app_has_no_prose_literals() {
    let code = app_code();
    let raw = ["r\"", "r#"].iter().any(|open| {
        code.match_indices(open).any(|(i, _)| {
            !code[..i]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_')
        })
    });
    assert!(
        !raw,
        "app.rs holds a raw string, which this scan does not read"
    );
    let mut found = vec![];
    for (line, lit) in literals(&code) {
        if APP_PROSE_ALLOWED.contains(&lit.as_str()) {
            continue;
        }
        if is_prose(&visible_text(&lit)) {
            found.push(format!("app.rs:{line}: {lit:?}"));
        }
    }
    assert!(
        found.is_empty(),
        "prose outside copy.rs:\n{}",
        found.join("\n")
    );
    // The scanner itself.
    let probe = "fn f() { el(out, \"p\", \"\", \"Extra words here.\"); let c = '\"'; }\n\
                 el(out, \"p\", \"\", \"Extra.\");\n\
                 // \"a comment, not prose\"\n\
                 const K: &str = \"flex border text-xs\";\n\
                 let t = \"<div class=\\\"text-xs\\\" title=\\\"hidden prose here\\\">{x}</div>\";";
    let hits: Vec<String> = literals(probe)
        .into_iter()
        .filter(|(_, l)| is_prose(&visible_text(l)))
        .map(|(_, l)| l)
        .collect();
    assert_eq!(
        hits.len(),
        3,
        "the scanner finds text, a lone sentence and tooltips: {hits:?}"
    );
    for allowed in APP_PROSE_ALLOWED {
        assert!(
            app_code().contains(&format!("\"{allowed}\"")),
            "an allowance with no literal left: {allowed}"
        );
    }
}

/// No hard-coded version anywhere the page's text comes from: a version is
/// `{V}`, filled from the manifest. A dotted number in a line of copy.rs
/// (every variant, shown or not), a card or the common cases must be in a
/// quote the docs pin (`clatter 2.3.0`); app.rs's literals hold none outside
/// class names and CSS. The install line is pinned by
/// `install_line_is_the_readmes`.
#[test]
fn no_literal_version() {
    for l in all_lines() {
        for n in dotted_numbers(l.text) {
            assert!(
                l.quote.iter().any(|(_, q)| q.contains(n)),
                "{}: {n} is hard-coded (use {{V}}, or quote the docs): {}",
                l.id,
                l.text
            );
        }
    }
    let mut texts: Vec<String> = card_texts().into_iter().map(String::from).collect();
    texts.push(copy::QUICKSTART_EXCERPT.to_string());
    for (label, url) in copy::LLMS_READ_NEXT {
        texts.extend([label.to_string(), url.to_string()]);
    }
    for t in &texts {
        assert!(dotted_numbers(t).is_empty(), "a hard-coded version: {t}");
    }
    for (line, lit) in literals(&app_code()) {
        assert!(
            dotted_numbers(&lit).is_empty(),
            "app.rs:{line}: a hard-coded version: {lit:?}"
        );
    }
    // The scanner itself.
    assert_eq!(dotted_numbers("hiss = \"0.5\" or 0.5.2"), ["0.5", "0.5.2"]);
    assert!(dotted_numbers("py-2.5 text-[12.5px] clamp(32px,3.6vw) pre-1.0 3 December").is_empty());
    assert_eq!(dotted_numbers("[Quickstart 0.5.2 →](#start)"), ["0.5.2"]);
}

/// T11. Nothing on the page, in llms.txt or in the static files talks about
/// timing, names snow, or reaches for a superlative; no ✓, ★ or uppercase
/// eyebrow in the UI.
#[test]
fn no_out_of_scope_words() {
    const BANNED: &[&str] = &[
        "snow",
        "constant-time",
        "constant time",
        "side-channel",
        "side channel",
        "timing",
        "fastest",
        "best",
        "most secure",
        "unbreakable",
        "military",
        "ultimate",
        "harvest",
    ];
    let mut texts: Vec<(String, String)> = all_lines()
        .map(|l| (l.id.to_string(), l.text.to_string()))
        .collect();
    texts.extend(
        card_texts()
            .into_iter()
            .map(|t| ("card".to_string(), t.to_string())),
    );
    texts.push(("app.rs".into(), site("src/app.rs")));
    texts.push(("fixtures.rs".into(), site("src/fixtures.rs")));
    texts.push(("index.html".into(), site("index.html")));
    for (v, apple) in states() {
        texts.push((format!("llms.txt at {v}"), llms(&v, apple)));
    }
    for (name, t) in &texts {
        let lower = t.to_lowercase();
        for w in BANNED {
            assert!(!mentions(&lower, w), "{name}: out of scope: {w}");
        }
    }
    let app = site("src/app.rs");
    for bad in ["✓", "★", "uppercase"] {
        assert!(!app.contains(bad), "app.rs: {bad}");
    }
}

/// T12. Nothing under 12 px, and the faint silver (3.1:1) only on
/// decoration hidden from assistive technology.
#[test]
fn type_floor() {
    let app = site("src/app.rs");
    for bad in ["text-[10", "text-[11", "text-[9", "text-[8"] {
        assert!(!app.contains(bad), "app.rs: {bad} is under 12 px");
    }
    assert_eq!(
        app.matches("text-silver-faint").count(),
        1,
        "silver-faint only in DECOR"
    );
    let uses = app.matches("DECOR").count();
    let tagged = app.matches("{DECOR}\\\" aria-hidden=\\\"true\\\"").count();
    assert!(tagged > 0, "DECOR is used");
    assert_eq!(uses, tagged + 1, "every DECOR element is aria-hidden");
}

// ── T9: llms.txt ────────────────────────────────────────────────────────

/// T9. llms.txt renders under 4096 bytes, at the version it names, with
/// nothing unreleased in it, in every gate state.
#[test]
fn llms_txt_renders() {
    for (v, apple) in states() {
        let t = llms(&v, apple);
        assert!(t.len() <= 4096, "llms.txt at {v}: {} bytes", t.len());
        assert!(t.contains(&format!("This file describes hiss {v}.")));
        assert!(!t.contains("{T}") && !t.contains("{V}") && !t.contains("{pqXX}"));
        for l in all_lines().filter(|l| !copy::shown_at(&v, apple, l.shown)) {
            assert!(
                !t.contains(&llms_text(l.text)),
                "llms.txt at {v} carries hidden {}",
                l.id
            );
        }
    }
    let t = llms_now();
    for n in forbidden(copy::HISS_VERSION) {
        assert!(!mentions(&t, &n), "llms.txt names unreleased {n}");
    }
}

/// Writes llms.txt for the deploy: `HISS_LLMS_OUT=dist/llms.txt`.
#[test]
#[ignore = "writes $HISS_LLMS_OUT: run by the deploy workflow"]
fn write_llms_txt() {
    let out = std::env::var("HISS_LLMS_OUT").expect("HISS_LLMS_OUT");
    std::fs::write(out, llms_now()).unwrap();
}

// ── T13–T20: truth ──────────────────────────────────────────────────────

/// T13. Every line rests on a file of the repository, at a heading that
/// exists.
#[test]
fn every_line_cites_a_source() {
    for l in all_lines() {
        assert!(!l.source.is_empty(), "{}: a source", l.id);
        for s in l.source.split_whitespace() {
            let (path, anchor) = s.split_once('#').map_or((s, None), |(p, a)| (p, Some(a)));
            assert!(root().join(path).exists(), "{}: {path} exists", l.id);
            if let Some(a) = anchor {
                assert!(
                    path.ends_with(".md"),
                    "{}: anchors are Markdown headings",
                    l.id
                );
                assert!(slugs(&read(path)).contains(a), "{}: {path} has #{a}", l.id);
            }
        }
    }
}

/// T14. Quoted words are the docs' words: the NIST statement, the agreed
/// caveat, hiss-apple's custody lines and every other quote.
#[test]
fn quoted_lines_are_the_docs() {
    for l in all_lines() {
        for (file, frag) in l.quote {
            let want = if frag.is_empty() {
                copy::plain(l.text)
            } else {
                frag.to_string()
            };
            assert!(
                squash(&copy::plain(l.text)).contains(&squash(&want)),
                "{}: the fragment is part of the line: {want}",
                l.id
            );
            assert!(
                squash(&read(file)).contains(&squash(&want)),
                "{}: not in {file}: {want}",
                l.id
            );
        }
    }
    // hiss-apple's custody lines are its README's words, not a paraphrase.
    for l in all_lines()
        .filter(|l| l.id.starts_with("s4.custody.") && l.source.contains("hiss-apple/README.md"))
    {
        assert!(
            !l.quote.is_empty(),
            "{}: a custody line from hiss-apple is quoted",
            l.id
        );
    }
    // The agreed caveat, on the page and on every card.
    let agreed = "PQNoise is a published design (ACM CCS 2022), not yet a standard.";
    assert!(copy::S1_WARN.ends_with(agreed) && copy::EVERY_CARD_PQ.ends_with(agreed));
}

/// T15. The static files hold only released text: no version number, no
/// unreleased name, no link to main.
#[test]
fn static_files_hold_only_released_text() {
    let html = site("index.html");
    let bytes = html.as_bytes();
    for (i, _) in html.match_indices('.') {
        let digits_around = |j: usize| bytes.get(j).is_some_and(u8::is_ascii_digit);
        if i > 0 && digits_around(i - 1) && digits_around(i + 1) {
            let rest = &html[i + 1..];
            let n = rest.chars().take_while(char::is_ascii_digit).count();
            assert!(
                !(rest[n..].starts_with('.') && digits_around(i + 2 + n)),
                "index.html holds a version number near: {}",
                &html[i.saturating_sub(20)..(i + 20).min(html.len())]
            );
        }
    }
    for n in forbidden(copy::HISS_VERSION) {
        assert!(!mentions(&html, &n), "index.html names unreleased {n}");
    }
}

/// T16. The H1 is the README's tagline, up to its dash.
#[test]
fn headline_is_the_readme_tagline() {
    let readme = read("README.md");
    let bold = readme
        .split("**")
        .nth(1)
        .expect("the README's bold tagline");
    let tagline = bold.split_whitespace().collect::<Vec<_>>().join(" ");
    let h1 = copy::HERO_H1.trim_end_matches('.');
    assert!(
        tagline.starts_with(&format!("{h1} —")),
        "README tagline: {tagline}"
    );
}

/// The meta and og descriptions are the hero's sub-line.
#[test]
fn head_matches_the_hero() {
    let html = site("index.html");
    let sub = copy::plain(copy::HERO_SUB);
    for key in ["name=\"description\"", "property=\"og:description\""] {
        let at = html
            .find(key)
            .unwrap_or_else(|| panic!("index.html has {key}"));
        let content = html[at..]
            .split("content=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        assert_eq!(content, sub, "{key}");
    }
}

/// The noscript block says what the page's first screen says.
#[test]
fn noscript_mirrors_the_page() {
    let html = site("index.html");
    let ns = html
        .split("<noscript>")
        .nth(1)
        .unwrap()
        .split("</noscript>")
        .next()
        .unwrap();
    let mut text = String::new();
    let mut in_tag = false;
    for ch in ns.chars() {
        match ch {
            '<' => in_tag = true,
            '>' if in_tag => in_tag = false,
            _ if !in_tag => text.push(ch),
            _ => {}
        }
    }
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    for want in [
        copy::HERO_H1.to_string(),
        copy::plain(copy::HERO_SUB),
        copy::HERO_PILL.to_string(),
        copy::plain(copy::S1_WARN),
        format!("$ {}", copy::INSTALL),
        "llms.txt".to_string(),
    ] {
        assert!(text.contains(&want), "noscript lacks: {want}");
    }
    assert!(
        !ns.contains("<code>$"),
        "the install line is not the first <code>"
    );
}

/// T17. The Quickstart excerpt is `examples/quickstart.rs`: every group of
/// code lines between comments is, whitespace aside, a part of the file.
#[test]
fn code_block_is_the_quickstart() {
    let file: String = read("examples/quickstart.rs")
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .flat_map(str::chars)
        .filter(|c| !c.is_whitespace())
        .collect();
    let mut groups = vec![String::new()];
    for line in copy::QUICKSTART_EXCERPT.lines() {
        if line.trim_start().starts_with("//") {
            groups.push(String::new());
        } else {
            groups
                .last_mut()
                .unwrap()
                .extend(line.chars().filter(|c| !c.is_whitespace()));
        }
    }
    for g in groups.iter().filter(|g| !g.is_empty()) {
        assert!(
            file.contains(g.as_str()),
            "not in examples/quickstart.rs: {g}"
        );
    }
    for call in ["read_message_2_with", "confirm"] {
        assert!(
            copy::QUICKSTART_EXCERPT.contains(call),
            "the excerpt shows {call}"
        );
    }
}

/// T18. The install line pairs hiss with the README's `rand`.
#[test]
fn install_line_is_the_readmes() {
    let readme = read("README.md");
    let quick = readme
        .split("## Quickstart")
        .nth(1)
        .unwrap()
        .split("\n## ")
        .next()
        .unwrap();
    let rand = quick
        .lines()
        .find_map(|l| l.trim().strip_prefix("rand = \""))
        .and_then(|r| r.split('"').next())
        .expect("the Quickstart's rand line");
    assert!(quick.lines().any(|l| l.trim().starts_with("hiss = \"")));
    assert_eq!(copy::INSTALL, format!("cargo add hiss rand@{rand}"));
}

/// T19's check.
fn hedged_ok(t: &str) -> bool {
    !mentions(t, "Hedged") && !mentions(t, "HedgedKem")
        || ["opt-in", "unreviewed", "SEEC"]
            .iter()
            .all(|w| t.contains(w))
}

/// T19. A line naming the hedged generator carries its caveats.
#[test]
fn hedged_lines_carry_their_caveats() {
    for l in all_lines() {
        assert!(hedged_ok(l.text), "{}: Hedged without its caveats", l.id);
    }
    assert!(!hedged_ok("Use `Hedged` for a better RNG."));
    assert!(hedged_ok(
        "`Hedged` is opt-in, unreviewed and not the paper's SEEC."
    ));
}

/// T20's check, over one slot.
fn mldsa_ok(slot: &[Line]) -> Result<(), String> {
    for l in slot {
        if !l.text.contains("ML-DSA") {
            continue;
        }
        if !slot.iter().any(|m| m.text.contains("never signs")) {
            return Err(format!(
                "{}: ML-DSA beside the suite without \"never signs\"",
                l.id
            ));
        }
        let t = l.text.to_lowercase();
        if t.contains("ml-dsa-65") && t.contains("recommend") && !mentions(&t, "not") {
            return Err(format!("{}: ML-DSA-65 recommended", l.id));
        }
    }
    Ok(())
}

/// T20. ML-DSA appears only outside the handshake, and ML-DSA-65 is never
/// the recommendation.
#[test]
fn mldsa_lines_are_outside_the_suite() {
    for slot in copy::SLOTS {
        mldsa_ok(slot).unwrap();
    }
    let base = copy::HERO_H1_LINES[0];
    let bad = [Line {
        text: "ML-DSA-87 beside ML-KEM-1024.",
        ..base
    }];
    assert!(mldsa_ok(&bad).is_err());
    let bad = [Line {
        text: "The handshake never signs. ML-DSA-65 is recommended.",
        ..base
    }];
    assert!(mldsa_ok(&bad).is_err());
    let good = [Line {
        text: "The handshake never signs. ML-DSA-87 beside ML-KEM-1024 is the recommended pairing.",
        ..base
    }];
    assert!(mldsa_ok(&good).is_ok());
}

/// Prints the page's measured numbers (`cargo test --test page -- --nocapture
/// measure`): words per zone and section, warn marks, llms.txt's size.
#[test]
fn measure() {
    for (v, apple) in states() {
        let lines = shown(&v, apple);
        let w = |pred: &dyn Fn(&Line) -> bool| -> usize {
            lines
                .iter()
                .filter(|l| pred(l))
                .map(|l| words(&rendered(l.text)))
                .sum()
        };
        let longest = lines
            .iter()
            .filter(|l| matches!(l.zone, Zone::FirstScreen | Zone::InView))
            .flat_map(|l| sentences(&rendered(l.text)))
            .map(|s| words(&s))
            .max()
            .unwrap();
        println!(
            "{v} apple={apple}: first screen {} · nav {} · s1 {} · s2 {} · s3 {} · s4 {} · suite {} · start {} · limits {} · foot {} · in view {} · longest sentence in view {longest} · llms.txt {} B",
            w(&|l| l.zone == Zone::FirstScreen),
            w(&|l| section(l.id) == "nav"),
            w(&|l| l.zone == Zone::InView && section(l.id) == "s1"),
            w(&|l| l.zone == Zone::InView && section(l.id) == "s2"),
            w(&|l| l.zone == Zone::InView && section(l.id) == "s3"),
            w(&|l| l.zone == Zone::InView && section(l.id) == "s4"),
            w(&|l| l.zone == Zone::InView && section(l.id) == "suite"),
            w(&|l| l.zone == Zone::InView && section(l.id) == "start"),
            w(&|l| l.zone == Zone::InView && section(l.id) == "limits"),
            w(&|l| l.zone == Zone::InView && section(l.id) == "foot"),
            w(&|l| matches!(l.zone, Zone::FirstScreen | Zone::InView)),
            llms(&v, apple).len(),
        );
    }
    println!(
        "unreleased names at {}: {:?}",
        copy::HISS_VERSION,
        forbidden(copy::HISS_VERSION)
    );
}
