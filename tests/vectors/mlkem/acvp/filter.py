#!/usr/bin/env python3
"""Reduce the NIST ACVP ML-KEM projections to what hiss replays.

Usage: python3 -I filter.py <ACVP-Server checkout or download> <output dir>

<source> must hold gen-val/json-files/<DIR>/internalProjection.json (or
<DIR>/internalProjection.json) for the three DIRs below, at the commit pinned
in ../PROVENANCE.md. Each input is checked against its pinned sha256 before
anything is written; a mismatch aborts.

The filter keeps whole test groups, never edits a test case, and keeps the
upstream key order. A group is kept when its parameter set is ML-KEM-768 or
ML-KEM-1024 and its function is one hiss's API can replay (see KEEP). Output
is compact JSON (no whitespace) with a trailing newline.
"""
import hashlib
import json
import os
import sys

SOURCES = {
    "ML-KEM-keyGen-FIPS203":
        "1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713",
    "ML-KEM-encapDecap-FIPS203":
        "42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055",
    "ML-KEM-encapDecap-FIPS203-tr1":
        "d27b2713e9080430de259dc7dead23cdbec7debf392f09c0d032d444fe94c87f",
}

PARAMETER_SETS = {"ML-KEM-768", "ML-KEM-1024"}

# (function, keyFormat) pairs hiss can replay. Absent keyFormat is None.
#   keyGen                       d, z -> ek, dk          (from_seed / generate)
#   encapsulation                ek, m -> c, k           (encapsulate)
#   encapsulationKeyCheck        ek -> pass/fail         (public-key from_bytes)
#   decapsulation, keyFormat=seed d, z, c -> k           (from_seed + decapsulate)
# Dropped: decapsulation over an expanded key only, and decapsulationKeyCheck
# (the FIPS 203 section 7.3 hash check): hiss imports no expanded key.
KEEP = {
    ("keyGen", None),
    ("encapsulation", None),
    ("encapsulation", "none"),
    ("encapsulationKeyCheck", None),
    ("encapsulationKeyCheck", "none"),
    ("decapsulation", "seed"),
}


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
        groups = []
        for group in doc["testGroups"]:
            function = group.get("function", mode)
            if group["parameterSet"] not in PARAMETER_SETS:
                continue
            if (function, group.get("keyFormat")) not in KEEP:
                continue
            groups.append(group)
        doc["testGroups"] = groups
        out = os.path.join(out_dir, name + ".json")
        with open(out, "w") as f:
            json.dump(doc, f, separators=(",", ":"))
            f.write("\n")
        tests = sum(len(g["tests"]) for g in groups)
        print(f"{out}: {len(groups)} groups, {tests} tests, "
              f"sha256 {hashlib.sha256(open(out, 'rb').read()).hexdigest()}")


if __name__ == "__main__":
    main()
