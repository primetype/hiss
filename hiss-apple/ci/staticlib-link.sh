#!/usr/bin/env bash
# A plain-clang link of a staticlib consumer, the way a non-Swift app links
# it: no Swift driver, no extra library search paths. Links the `staticlib`
# example for iOS 13.0 and macOS 11.0 with `ci/staticlib-main.c`, then runs
# the macOS binary. Needs a Mac with Xcode 26 or later and the
# aarch64-apple-ios target installed.
#
# The Apple workflow's staticlib step runs this, and so does the release check
# of the packaged crate (CLAUDE.md, "Releasing"), from the unpacked `.crate`:
#
#     RUNNER_TEMP="$(mktemp -d)" bash -eo pipefail ci/staticlib-link.sh
#
# It runs from the crate's directory, wherever it is called from. The linked
# binaries go to $RUNNER_TEMP (a new temporary directory when it is unset).
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
out_dir="${RUNNER_TEMP:-$(mktemp -d)}"

# The native libraries rustc reports are split into an array, one word per
# argument. `--color never` because that line is a rustc note: with
# CARGO_TERM_COLOR=always its last word carries a colour reset.
link() {
  local target="$1" sdk="$2" triple="$3" out="$4" line
  line="$(cargo rustc --color never --release --example staticlib --target "$target" -- --print native-static-libs 2>&1 \
    | sed -n 's/.*native-static-libs: //p' | tail -1)"
  echo "$target: $line"
  # Swift's autolink entries let the link succeed even with no
  # libraries at all, so a missing line must fail here.
  [ -n "$line" ] || { echo "::error::no native-static-libs line for $target"; exit 1; }
  read -ra LIBS <<< "$line"
  xcrun --sdk "$sdk" clang -target "$triple" ci/staticlib-main.c \
    "${CARGO_TARGET_DIR:-target}/$target/release/examples/libstaticlib.a" "${LIBS[@]}" -o "$out"
  # Both shims are in the binary. The symbols are captured first, so that
  # neither pipefail nor a SIGPIPE from an early-exiting grep can bite.
  local syms
  syms="$(nm -U "$out")"
  grep -q _hiss_apple_mldsa_sign <<< "$syms" \
    || { echo "::error::$target: the ML-DSA shim is not in the link"; exit 1; }
  grep -q _hiss_apple_mlkem_decapsulate <<< "$syms" \
    || { echo "::error::$target: the ML-KEM shim is not in the link"; exit 1; }
}

IPHONEOS_DEPLOYMENT_TARGET=13.0 \
  link aarch64-apple-ios iphoneos arm64-apple-ios13.0 "$out_dir/staticlib-ios"
link aarch64-apple-darwin macosx arm64-apple-macos11.0 "$out_dir/staticlib-macos"
"$out_dir/staticlib-macos"
