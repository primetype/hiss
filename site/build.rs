//! Reads, at build time, what the page needs to know about the releases, so
//! it names the release it was built with — no runtime request, and no hiss
//! dependency in the shipped WASM. Fails the build if anything is missing.
//!
//! * `HISS_VERSION`: the root `Cargo.toml`'s `[package] version`. Only
//!   `cargo release -p hiss` moves it, in the release commit it pushes after
//!   publishing, so it is also the page's release gate (`src/copy.rs`).
//! * `HISS_APPLE_VERSION`: `hiss-apple/Cargo.toml`'s `[package] version`,
//!   moved only by hiss-apple's own release commit.
//! * `HISS_APPLE_ADMITS`: `1` when that release's CHANGELOG section says
//!   "Requires `hiss` `<range>`." and the range admits `HISS_VERSION`, else
//!   `0`. After a hiss 0.x minor the page drops its hiss-apple sentences
//!   until a hiss-apple release that admits it is committed.
//! * `SITE_COMMIT`: the commit being built (`GITHUB_SHA`), for links into
//!   `site/`; the hiss release tag when unset.

use std::path::Path;

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let hiss = root.join("Cargo.toml");
    let apple = root.join("hiss-apple/Cargo.toml");
    let apple_log = root.join("hiss-apple/CHANGELOG.md");
    for p in [&hiss, &apple, &apple_log] {
        println!("cargo:rerun-if-changed={}", p.display());
    }
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");

    let version = release_of(&hiss);
    let apple_version = release_of(&apple);
    let log = read(&apple_log);
    let range = requires_line(&log, &apple_version).unwrap_or_else(|| {
        panic!(
            "{}: no \"## [{apple_version}]\" section with a line \"Requires `hiss` `<range>`.\"",
            apple_log.display()
        )
    });
    let admits = admits(&range, &version)
        .unwrap_or_else(|| panic!("{}: cannot read the range {range:?}", apple_log.display()));
    let commit = std::env::var("GITHUB_SHA")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("v{version}"));

    println!("cargo:rustc-env=HISS_VERSION={version}");
    println!("cargo:rustc-env=HISS_APPLE_VERSION={apple_version}");
    println!("cargo:rustc-env=HISS_APPLE_ADMITS={}", u8::from(admits));
    println!("cargo:rustc-env=SITE_COMMIT={commit}");
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()))
}

/// A manifest's `[package] version`, which must look like a release.
fn release_of(manifest: &Path) -> String {
    let text = read(manifest);
    let v = package_version(&text)
        .unwrap_or_else(|| panic!("no [package] version in {}", manifest.display()));
    assert!(
        numbers(v).is_some_and(|n| n.len() == 3),
        "{}: [package] version {v:?} is not x.y.z",
        manifest.display()
    );
    v.to_string()
}

/// The `version = "…"` line of the `[package]` table.
fn package_version(text: &str) -> Option<&str> {
    let mut in_package = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            in_package = line == "[package]";
        } else if in_package {
            if let Some(rest) = line.strip_prefix("version") {
                let rest = rest.trim_start().strip_prefix('=')?.trim();
                return rest.strip_prefix('"')?.split('"').next();
            }
        }
    }
    None
}

/// The range in "Requires `hiss` `>=0.5.0, <0.6`." under `## [version]`.
fn requires_line(log: &str, version: &str) -> Option<String> {
    let head = format!("\n## [{version}]");
    let start = log.find(&head)? + head.len();
    let section = &log[start..];
    let section = &section[..section.find("\n## ").unwrap_or(section.len())];
    section.lines().find_map(|l| {
        let r = l.trim().strip_prefix("Requires `hiss` `")?;
        Some(r.split('`').next()?.to_string())
    })
}

/// Dot-separated numbers.
fn numbers(v: &str) -> Option<Vec<u64>> {
    v.split('.').map(|p| p.parse().ok()).collect()
}

/// Whether `v` satisfies every comparator of a range such as
/// `>=0.5.0, <0.6` (missing parts count as zero).
fn admits(range: &str, v: &str) -> Option<bool> {
    let v = numbers(v)?;
    let mut ok = true;
    for c in range.split(',').map(str::trim) {
        let (op, rest) = [">=", "<=", ">", "<", "="]
            .iter()
            .find_map(|op| c.strip_prefix(op).map(|r| (*op, r)))?;
        let mut b = numbers(rest.trim())?;
        b.resize(3, 0);
        let ord = v.cmp(&b);
        ok &= match op {
            ">=" => ord.is_ge(),
            "<=" => ord.is_le(),
            ">" => ord.is_gt(),
            "<" => ord.is_lt(),
            _ => ord.is_eq(),
        };
    }
    Some(ok)
}
