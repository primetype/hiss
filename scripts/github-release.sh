#!/usr/bin/env bash
# Create (or update) the GitHub Release for one release tag.
#
# `cargo release` pushes one tag per released crate (CLAUDE.md, "Releasing"):
# `v<x.y.z>` for hiss, `hiss-macros-v<x.y.z>` and `hiss-apple-v<x.y.z>`.
# .github/workflows/release.yml calls this script for each of them. The
# notes are that version's section of the crate's changelog, read from the
# checked-out tree: on a tag push that is the tagged commit; when the
# workflow is dispatched by hand for an older tag it is the default branch,
# so a later correction to an old entry is what gets published.
#
# Only a hiss release can be marked "latest", and only when it is the
# highest hiss version tagged, so /releases/latest always names the newest
# hiss. It publishes nothing to crates.io and builds nothing.
#
# usage: scripts/github-release.sh [--dry-run] <tag>
#   --dry-run  print the title, the "latest" decision and the notes; call
#              nothing on GitHub. Like a real run, it exits 1 when a hiss
#              or hiss-apple tag has no section in its changelog.
set -euo pipefail

dry_run=0
if [[ "${1:-}" == "--dry-run" ]]; then
  dry_run=1
  shift
fi
tag="${1:?usage: scripts/github-release.sh [--dry-run] <tag>}"

cd "$(git rev-parse --show-toplevel)"

# The three tag shapes `cargo release` produces, and nothing else.
if [[ "$tag" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
  crate="hiss"
  changelog="CHANGELOG.md"
elif [[ "$tag" =~ ^hiss-macros-v([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
  crate="hiss-macros"
  changelog=""
elif [[ "$tag" =~ ^hiss-apple-v([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
  crate="hiss-apple"
  changelog="hiss-apple/CHANGELOG.md"
else
  echo "error: '$tag' is not a release tag (v<x.y.z>, hiss-macros-v<x.y.z> or hiss-apple-v<x.y.z>)" >&2
  exit 1
fi
version="${BASH_REMATCH[1]}"

if ! git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
  echo "error: tag '$tag' does not exist in this clone" >&2
  exit 1
fi

notes="$(mktemp)"
trap 'rm -f "$notes"' EXIT

# The body of `## [<version>] ...`, up to the next `## [` heading, without
# its leading and trailing blank lines.
section() {
  awk -v want="## [$1]" '
    index($0, "## [") == 1 { found = (index($0, want) == 1); next }
    found {
      if ($0 ~ /[^[:space:]]/) { if (!first) first = NR; last = NR }
      line[NR] = $0
    }
    END { if (first) for (i = first; i <= last; i++) print line[i] }
  ' "$2"
}

# GitHub renders a release body the way it renders a comment: every newline
# inside a paragraph is a line break. The changelogs are wrapped at 78
# columns, so each paragraph and each list item is joined onto one line
# here. Headings, table rows, block quotes and fenced code are left alone.
unwrap() {
  awk '
    function flush() { if (have) { print buf; have = 0; buf = "" } }
    /^[ \t]*(```|~~~)/ { flush(); print; fence = !fence; next }
    fence { print; next }
    /^[ \t]*$/ { flush(); print ""; next }
    /^#/ || /^\|/ || /^>/ { flush(); print; next }
    /^[ \t]*([-*+]|[0-9]+[.)])[ \t]/ { flush(); buf = $0; have = 1; next }
    {
      if (have) { sub(/^[ \t]+/, ""); buf = buf " " $0 }
      else { buf = $0; have = 1 }
    }
    END { flush() }
  '
}

# hiss and hiss-apple must have a non-empty `## [<version>]` section: a
# missing one means Releasing step 2 (hiss) or step 6 (hiss-apple) was
# skipped, so this stops rather than publish a Release without notes.
# `--dry-run <tag>` runs the same check before anything is published.
# hiss-macros has no changelog and always gets the fixed text below.
if [[ "$crate" == "hiss-macros" ]]; then
  {
    echo "\`hiss-macros\` $version: the \`noise!\` proc-macro crate behind \`hiss\`."
    echo
    echo "It has no changelog of its own. Its changes are recorded in the \`hiss\` release it shipped with: see [CHANGELOG.md](https://github.com/primetype/hiss/blob/main/CHANGELOG.md)."
  } >"$notes"
else
  if [[ ! -f "$changelog" ]]; then
    echo "error: $changelog not found" >&2
    exit 1
  fi
  section "$version" "$changelog" | unwrap >"$notes"
  if [[ ! -s "$notes" ]]; then
    echo "error: $changelog has no non-empty '## [$version]' section for $tag" >&2
    exit 1
  fi
fi

{
  echo
  echo "---"
  echo
  echo "[crates.io](https://crates.io/crates/$crate/$version) · [docs.rs](https://docs.rs/$crate/$version)"
} >>"$notes"

# "Latest" is the highest hiss version, whatever was tagged last.
latest=false
if [[ "$crate" == "hiss" ]]; then
  highest="$(git tag -l 'v[0-9]*' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sed 's/^v//' | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)"
  if [[ "$highest" == "$version" ]]; then
    latest=true
  fi
fi

title="$crate $version"

if [[ "$dry_run" == 1 ]]; then
  echo "tag:    $tag"
  echo "title:  $title"
  echo "latest: $latest"
  echo "notes:"
  cat "$notes"
  exit 0
fi

if gh release view "$tag" >/dev/null 2>&1; then
  gh release edit "$tag" --title "$title" --notes-file "$notes" --latest="$latest"
else
  gh release create "$tag" --verify-tag --title "$title" --notes-file "$notes" --latest="$latest"
fi
