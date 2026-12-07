#!/usr/bin/env python3
"""Reduce the NIST ACVP ML-DSA projections to what hiss replays.

Usage: python3 -I filter.py <ACVP-Server checkout or download> <output dir>

<source> must hold gen-val/json-files/<DIR>/internalProjection.json (or
<DIR>/internalProjection.json) for the three DIRs below, at the commit pinned
in ../PROVENANCE.md. Each input is checked against its pinned sha256 before
anything is written; a mismatch aborts.

The filter keeps whole test groups, never edits a test case, and keeps the
upstream key order. A group is kept when its parameter set is ML-DSA-65 or
ML-DSA-87 and its kind is one hiss's API can replay (see keep()). Output is
compact JSON (no whitespace) with a trailing newline.
"""
import hashlib
import json
import os
import sys

SOURCES = {
    "ML-DSA-keyGen-FIPS204":
        "d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c",
    "ML-DSA-sigGen-FIPS204-tr1":
        "b2dc5c6a0659c5550385be95a711fbf324e42707dfc9dd7e048c0c322ad5421e",
    "ML-DSA-sigVer-FIPS204":
        "4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a",
}

PARAMETER_SETS = {"ML-DSA-65", "ML-DSA-87"}


def keep(mode, group):
    """Whether hiss can replay this group.

    keyGen                                   seed -> pk, sk  (from_seed / generate)
    sigGen, keyFormat=seed, external, pure   seed, message, context, rnd -> signature
                                             (both values of `deterministic`)
    sigVer, external, pure                   pk, message, context, signature -> pass/fail

    Dropped: ML-DSA-44 (not offered); preHash groups (no HashML-DSA);
    internal-interface and externalMu groups (no mu entry); keyFormat=expanded
    groups (no expanded-key import).
    """
    pure_external = (group.get("signatureInterface") == "external"
                     and group.get("preHash") == "pure"
                     and not group.get("externalMu", False))
    if mode == "keyGen":
        return True
    if mode == "sigGen":
        return group.get("keyFormat") == "seed" and pure_external
    if mode == "sigVer":
        return pure_external
    sys.exit(f"unexpected mode {mode}")


def locate(root, name):
    for rel in (("gen-val", "json-files", name), (name,)):
        path = os.path.join(root, *rel, "internalProjection.json")
        if os.path.exists(path):
            return path
    sys.exit(f"missing {name}/internalProjection.json under {root}")


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    root, out_dir = sys.argv[1], sys.argv[2]
    for name, want in SOURCES.items():
        path = locate(root, name)
        raw = open(path, "rb").read()
        got = hashlib.sha256(raw).hexdigest()
        if got != want:
            sys.exit(f"{path}: sha256 {got}, pinned {want}")
        doc = json.loads(raw)
        mode = doc.get("mode")
        groups = [
            group for group in doc["testGroups"]
            if group["parameterSet"] in PARAMETER_SETS and keep(mode, group)
        ]
        doc["testGroups"] = groups
        out = os.path.join(out_dir, name + ".json")
        with open(out, "w") as f:
            json.dump(doc, f, separators=(",", ":"))
            f.write("\n")
        tests = sum(len(g["tests"]) for g in groups)
        print(f"{out}: groups {[g['tgId'] for g in groups]}, {tests} tests, "
              f"sha256 {hashlib.sha256(open(out, 'rb').read()).hexdigest()}")


if __name__ == "__main__":
    main()
