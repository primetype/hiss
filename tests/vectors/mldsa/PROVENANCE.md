# ML-DSA test vectors (vendored)

Third-party known-answer vectors for ML-DSA-87 and ML-DSA-65 (FIPS 204),
vendored so the test suite is hermetic. Neither source was written by `hiss`
or by `cryptoxide`. Both are replayed through `hiss`'s own types —
`src/curve/mldsa/wycheproof.rs` and `src/curve/mldsa/acvp.rs`, run as lib
unit tests under `cargo test` — not against `cryptoxide` directly. A third
source, the C2SP/CCTV accumulated test, is a published value rather than a
file, and is described at the end. Every
file is read through `tests/common/vectors.rs`. The files are in the
repository only: the published crate leaves `tests/vectors/` out, and a
vector test run from it prints a note and checks nothing.

ML-DSA-44 is not vendored: `hiss` does not offer it. An unreplayed vector in
a KAT directory is a claim with nothing behind it, so nothing is kept that no
test replays, and each section below says which entry points a file's replay
goes through: "replayed" is not "replayed through the public API" unless it
says so.

The standard: FIPS 204,
<https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf>, sha256
`57239b9f84c03227eda3ca0991204dc7764c79af9ce2e6824eda774918d46b6b`. Read
beside it: NIST's "potential updates" sheet for FIPS 204,
<https://csrc.nist.gov/files/pubs/fips/204/final/docs/fips-204-potential-updates.xlsx>,
last updated 2026-07-31, sha256
`5bc93ce63bc647e6d1d456cb2d3a171426c15aca4a7a0e0edd40d08b7a34c793`, which
states that it introduces no new technical requirement.

## Project Wycheproof — `wycheproof/`

- **Source:** <https://github.com/C2SP/wycheproof>
- **Pinned commit:** `c0cfeee0654850a5f407628a00381e6e685227cd` (2026-11-29)
- **Path in upstream:** `testvectors_v1/`
- **License:** Apache-2.0 (`wycheproof/LICENSE`, identical to the copies in
  `tests/vectors/wycheproof/` and `tests/vectors/mlkem/wycheproof/`).

Verbatim copies of upstream's bytes; nothing is filtered, so each sha256
below is upstream's own.

| File | Bytes | Tests | sha256 |
|------|-------|-------|--------|
| `mldsa_87_verify_test.json` | 2,590,324 | 241 | `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14` |
| `mldsa_87_sign_seed_test.json` | 1,114,925 | 96 | `6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e` |
| `mldsa_65_verify_test.json` | 1,664,284 | 210 | `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034` |
| `mldsa_65_sign_seed_test.json` | 886,331 | 105 | `e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0` |

No file holds an `acceptable` case at this pin.

### Verification files

Replayed through the **public** `from_bytes` (public key and signature) and
`verify::<D>`, with `NoContext` for an absent or empty context and two
domains the test declares for `b"Context"` and for 255 bytes `0x41`. Only
the cases with a 256-byte context, which no domain type can carry, go
through the crate-private `verify_with_context`. The test asserts every
count below.

| Class | ML-DSA-87 | ML-DSA-65 |
|---|---|---|
| valid, accepted by `verify` | 71 | 79 |
| invalid, rejected by `verify` | 158 | 119 |
| invalid, refused by the public key's `from_bytes` as `InvalidPublicKeyLength` | 4 | 4 |
| invalid, refused by the signature's `from_bytes` as `InvalidSignatureLength` | 3 | 3 |
| invalid, 256-byte context (`InvalidContext`): crate-private entry, rejected there | 5 | 5 |
| **total** | **241** | **210** |
| of those reaching `verify`: context empty / 7 bytes / 255 bytes | 227 / 1 / 1 | 196 / 1 / 1 |

Per flag, among the cases that reach `verify`, valid / invalid (a case can
carry more than one flag):

| Flag | ML-DSA-87 | ML-DSA-65 |
|---|---|---|
| `ValidSignature` | 57 / 0 | 66 / 0 |
| `ManySteps` | 39 / 0 | 48 / 0 |
| `BoundaryCondition` | 24 / 67 | 24 / 51 |
| `InfinityNormViolation` | 0 / 72 | 0 / 52 |
| `InvalidSignature` | 0 / 65 | 0 / 49 |
| `ZeroPublicKey` | 2 / 65 | 2 / 49 |
| `ModifiedSignature` | 0 / 10 | 0 / 8 |
| `InvalidHintsEncoding` | 0 / 9 | 0 / 9 |
| `InvalidPrivateKey` | 2 / 0 | 2 / 0 |
| `MissingReduction` | 1 / 1 | — |

`MissingReduction` marks a pair of vectors that a verifier omitting a
modular reduction in its verification NTT path decides wrongly. Upstream has
the pair for ML-DSA-87 only; its absence from the ML-DSA-65 file is
upstream's, not a skipped class. `ZeroPublicKey` cases are well-formed public
keys: every byte string of the right length is one.

### Sign-from-seed files

The key is imported with the public `from_seed`, and its public key must
equal the group's. The signature is then made through the public signing
path, `MlDsaSigner` and `SigningProvider::sign`, under a domain the test
declares for the vector's context, over a generator that returns the
vector's `rnd` — zeros where it has none, which is FIPS 204's deterministic
variant — for exactly one 32-byte request, and must equal `sig` byte for
byte; it is then
rebuilt with the public `from_bytes`, with the public key rebuilt the same
way, and must pass the public `verify`. The case with a 256-byte context
goes through the crate-private `sign_with_context`, which must refuse it.
The test asserts every count below.

| Class | ML-DSA-87 | ML-DSA-65 |
|---|---|---|
| signed byte-exact, then verified | 75 | 84 |
| — of which context empty / 7 bytes (`b"Context"`) / 255 bytes (`0x41` repeated, and `00 01 … fe`) | 72 / 1 / 2 | 81 / 1 / 2 |
| — of which with the vector's own `rnd` | 1 | 1 |
| `mu` only (`Internal`): not replayed, skipped and counted | 17 | 17 |
| seed of 0, 31 or 33 bytes (`IncorrectPrivateKeyLength`): unrepresentable | 3 | 3 |
| 256-byte context (`InvalidContext`): crate-private entry, refused there | 1 | 1 |
| **total** | **96** | **105** |

What these classes cannot show, and must not be counted as `hiss`
rejecting an input:

- A wrong-length seed cannot reach the API, whose seed import takes
  `&[u8; 32]`; the test asserts only that the conversion to that type fails.
- A 256-byte context cannot reach the API either: a domain over 255 bytes
  does not build. These cases (one per set here, five per set in the
  verification files) are the only Wycheproof cases on the crate-private
  entries, where `cryptoxide` refuses the context.
- The 17 `mu`-only cases per set are not replayed: `hiss` has no external-μ
  entry. They stay in the files because the files are upstream's bytes.

Not vendored, and why: `mldsa_{87,65}_sign_noseed_test.json` take an
expanded private key as input, which `hiss` cannot import.

## NIST ACVP — `acvp/`

- **Source:** <https://github.com/usnistgov/ACVP-Server>
- **Pinned commit:** `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01)
- **Path in upstream:** `gen-val/json-files/<DIR>/internalProjection.json`
- **License:** NIST-developed software, provided by NIST as a public service;
  not subject to copyright protection within the United States. The notice
  from the repository's `README.md` is reproduced in full below, as it asks.

### Originals

| `<DIR>` | Bytes | sha256 |
|---------|-------|--------|
| `ML-DSA-keyGen-FIPS204` | 882,437 | `d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c` |
| `ML-DSA-sigGen-FIPS204-tr1` | 17,914,201 | `b2dc5c6a0659c5550385be95a711fbf324e42707dfc9dd7e048c0c322ad5421e` |
| `ML-DSA-sigVer-FIPS204` | 4,641,144 | `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a` |

`ML-DSA-sigGen-FIPS204` (without `-tr1`) is not used: its signing groups
give only expanded keys, no seed.

### Filter

`acvp/filter.py` (Python 3, standard library only) checks each original
against the hash above, then keeps whole test groups whose parameter set is
ML-DSA-65 or ML-DSA-87 and whose kind `hiss` can replay. It never edits a
test case (the expanded keys `sk` stay in the sigGen and sigVer cases) and
keeps upstream key order; the output is compact JSON with a trailing
newline. This is a modification of NIST's files within the meaning of the
notice below: made on 2026-12-06, removing groups only.

| Output (`acvp/`) | Kept groups (tgId) | Tests | Bytes | sha256 |
|------------------|--------------------|-------|-------|--------|
| `ML-DSA-keyGen-FIPS204.json` | keyGen: 2 (ML-DSA-65), 3 (ML-DSA-87) | 50 | 679,782 | `ea1aeecd9b6b8e8062c45a78212f2522359732781e8f947bfa0e4ea7b2a33db9` |
| `ML-DSA-sigGen-FIPS204-tr1.json` | `keyFormat: seed`, external, pure: deterministic 5 (65), 9 (87); hedged 29 (65), 33 (87) | 60 | 1,789,651 | `b56c00dad8d3c6e7aad997c4523c690caef5e116fbe55641b2ea30472fef9443` |
| `ML-DSA-sigVer-FIPS204.json` | external, pure: 3 (65), 5 (87) | 30 | 912,762 | `e70140c3c0650a348b88a51d197d6a0b0508e98e7488679068a62e18d91bd26c` |

What each replay goes through, and the counts it asserts per set:

- **keyGen** (25 per set): the public `from_seed`, whose public key must
  equal `pk` and whose expanded key (read inside the crate) must equal `sk`,
  byte for byte; and the public `generate`, over a generator that returns
  the vector's seed for exactly one 32-byte request, whose public key must
  equal `pk` (25 per set), so that key generation uses the bytes it draws
  as ξ and nothing else; and `MlDsaSigner`'s key generation over the same
  generator, whose public key must equal `pk` too (25 per set).
- **sigGen** (15 deterministic and 15 hedged per set): `from_seed` must
  reproduce `pk` and `sk`; the crate-private `sign_with_context`, with the
  vector's context and `rnd` (zeros for the deterministic groups), must
  reproduce `signature` byte for byte, and the crate-private
  `verify_with_context` must accept it. Contexts run from 0 to 255 bytes
  (28 of the 30 per set non-empty, 2 of 255 bytes), messages from 1 to 8192
  bytes.
- **sigVer** (15 per set: 3 valid; 12 invalid, three each of a modified
  message, commitment, hint and `z`): the public key's public `from_bytes`,
  then the crate-private `verify_with_context`, which must decide
  `testPassed`.

The signing and verification vectors carry a different context in every
test, which a domain fixed in a type cannot replay; that is why they go
through the two crate-private entry points, which take the context (and the
signing randomness) as arguments. Three hedged sigGen vectors per set are
replayed a second time through the public signing path, under domains the
test writes out byte for byte and checks against the file: tcId 490 (a
255-byte context), 488 (13 bytes) and 487 (none) for ML-DSA-87, and 423
(255 bytes), 425 (16 bytes) and 429 (none) for ML-DSA-65. Each goes through
`MlDsaSigner` and `SigningProvider::sign` over a generator that returns the
vector's `rnd` for exactly one 32-byte request, must reproduce `signature`
byte for byte, and must pass the public `from_bytes` and `verify`.

Dropped, and why:

- every ML-DSA-44 group: not offered;
- every `preHash` group: no HashML-DSA;
- every `internal`-interface and `externalMu` group: no μ entry;
- every `keyFormat: expanded` group: no expanded-key import.

### Refresh

```
python3 -I tests/vectors/mldsa/acvp/filter.py <ACVP-Server checkout> tests/vectors/mldsa/acvp
```

then update the commit, the original hashes in `filter.py` and above, and the
output hashes above. For Wycheproof, copy the four files from the new commit
and update the commit and hashes above. The tests assert the per-class
counts, so a refresh that changes them fails until the counts are updated
too.

### NIST notice (from `README.md` at the pinned commit)

> NIST-developed software is provided by NIST as a public service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire notice. You may improve, modify, and create derivative works of the software or any portion of the software, and you may copy and distribute such modifications or works. Modified works should carry a notice stating that you changed the software and should note the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and Technology as the source of the software.
>
> NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.
>
> You are solely responsible for determining the appropriateness of using and distributing the software and you assume all risks associated with its use, including but not limited to the risks and costs of program errors, compliance with applicable laws, damage to or loss of data, programs or equipment, and the unavailability or interruption of operation. This software is not intended to be used in any situation where a failure could cause risk of injury or damage to property. The software developed by NIST employees is not subject to copyright protection within the United States.

## C2SP/CCTV accumulated test — no file

- **Source:** <https://github.com/C2SP/CCTV>, `ML-DSA/accumulated/README.md`
- **Pinned commit:** `2ad7bcfdbf32721f43e10ccac78c3ecac1c9dfb5`
- **sha256 of that README:**
  `5ed7ba86b92d5529ddc7d18ec92d30855757478ba80fb468ae0968cb61ca0844`

Seeds are read from one SHAKE128 stream of the empty input; for each seed,
the public key and the deterministic signature of the empty message under
the empty context are written to a second SHAKE128, whose first 32 bytes
are published per parameter set for 100 and for 10,000 iterations.
`src/curve/mldsa/accumulated.rs` computes them through the public
`from_seed` and `public_key`, signs through `MlDsaSigner` over a generator
that returns zeros under `NoContext`, checks each signature with the public
`verify`, and compares with the four published values, which are written in
the source. It reads no file, so it runs from the published crate as well.
The 100 iterations run under `cargo test`; the 10,000 are `#[ignore]`d, and
run by hand:

```
cargo test --release --lib -- --ignored accumulated
```

The same README's accumulated value for ML-DSA's internal field operations
is not replayed: `hiss`'s API does not reach those functions.
