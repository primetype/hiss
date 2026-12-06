//! Reads the hiss version from the repository's root `Cargo.toml` at build
//! time, so the page names the release it was built with — no runtime
//! request, and no hiss dependency in the shipped WASM. Fails the build if
//! the version cannot be read.

use std::path::Path;

fn main() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../Cargo.toml");
    println!("cargo:rerun-if-changed={}", manifest.display());
    let text = std::fs::read_to_string(&manifest)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", manifest.display()));
    let version = package_version(&text)
        .unwrap_or_else(|| panic!("no [package] version in {}", manifest.display()));
    assert!(
        is_release(version),
        "{}: [package] version {version:?} is not x.y.z",
        manifest.display()
    );
    println!("cargo:rustc-env=HISS_VERSION={version}");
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

/// Three dot-separated numbers, as every hiss release is.
fn is_release(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}
