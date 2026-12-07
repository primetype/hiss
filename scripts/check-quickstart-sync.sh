#!/usr/bin/env bash
# Check that the README's code blocks match the doctests they are copied from.
#
# The README's blocks are not compiled: nothing include_str!s the README. They
# are only trustworthy if they are exactly what a reader of the rendered
# docs.rs page sees, so this compares them line for line with the *visible*
# lines of their doctests. Hidden `#` doctest lines are dropped first, since
# those never reach the reader on either surface.
#
#   1. README "## Quickstart": every ```rust block, against every ```rust
#      block of the "# Quickstart" section of src/lib.rs's crate docs.
#   2. README "## Providers" (up to its first "### "): every ```rust block,
#      against the ```no_run doctest of src/provider/apple.rs.
#
# A side that comes out empty is an error, not a match: it means a heading or
# a fence moved and the comparison would otherwise pass on nothing.
#
# Run in CI by the `rustfmt` job of .github/workflows/check.yml.
#
# usage: scripts/check-quickstart-sync.sh   (from anywhere in the repository)
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Fails when either extract is empty, then diffs them: `want` is the doctest
# side (-), `got` the README side (+).
compare() {
  local what="$1" want="$2" got="$3"
  if [[ ! -s "$want" ]]; then
    echo "error: $what: no doctest lines extracted; did a heading or fence move?" >&2
    exit 1
  fi
  if [[ ! -s "$got" ]]; then
    echo "error: $what: no README lines extracted; did a heading or fence move?" >&2
    exit 1
  fi
  if diff -u "$want" "$got"; then
    echo "in sync: $what ($(wc -l <"$got" | tr -d ' ') lines)"
  else
    echo "drift: $what (diff above: the doctest is -, README.md is +)" >&2
    exit 1
  fi
}

# 1. Quickstart.
awk '/^## Quickstart$/{f=1;next} /^## /{if(f)exit} f' README.md \
  | awk '/^```rust$/{f=1;next} /^```$/{f=0;next} f' >"$work/readme-quickstart"

sed -n '/^\/\/! # Quickstart$/,/^\/\/! # Suite and breadth$/p' src/lib.rs \
  | awk '/^\/\/! ```rust$/{f=1;next} /^\/\/! ```$/{f=0;next} f' \
  | sed 's|^//! ||; s|^//!$||' \
  | sed '/^# /d; /^#$/d' >"$work/lib-quickstart"

compare "README Quickstart vs src/lib.rs" "$work/lib-quickstart" "$work/readme-quickstart"

# 2. The Secure Enclave snippet under "## Providers".
awk '/^## Providers$/{f=1;next} /^### /{if(f)exit} f' README.md \
  | awk '/^```rust$/{f=1;next} /^```$/{f=0;next} f' >"$work/readme-providers"

awk '/^\/\/\/ ```no_run$/{f=1;next} /^\/\/\/ ```$/{f=0;next} f' src/provider/apple.rs \
  | sed 's|^/// ||; s|^///$||' \
  | sed '/^# /d; /^#$/d' >"$work/apple-doctest"

compare "README Providers vs src/provider/apple.rs" "$work/apple-doctest" "$work/readme-providers"
