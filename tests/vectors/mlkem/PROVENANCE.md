# ML-KEM test vectors (vendored)

Third-party known-answer vectors for ML-KEM-768 and ML-KEM-1024 (FIPS 203),
vendored so the test suite is hermetic. Neither source was written by `hiss`
or by `cryptoxide`. Both are replayed through `hiss`'s own API —
`src/curve/mlkem/wycheproof.rs` and `src/curve/mlkem/acvp.rs`, run as lib
unit tests under `cargo test` — not against `cryptoxide` directly.
ML-KEM-512 is not vendored: `hiss` does not offer it.

## Project Wycheproof — `wycheproof/`

- **Source:** <https://github.com/C2SP/wycheproof>
- **Pinned commit:** `c0cfeee0654850a5f407628a00381e6e685227cd` (2026-11-29)
- **Path in upstream:** `testvectors_v1/`
- **License:** Apache-2.0 (`wycheproof/LICENSE`, identical to the copy in
  `tests/vectors/wycheproof/`).

Verbatim copies; nothing is filtered.

| File | Tests | Decided as | sha256 |
|------|-------|------------|--------|
| `mlkem_768_keygen_seed_test.json` | 100 | 100 `valid` | `fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4` |
| `mlkem_768_encaps_test.json` | 265 | 133 `valid`; 20 wrong-length and 112 unreduced keys rejected | `9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713` |
| `mlkem_768_test.json` | 201 | 161 `valid`; 20 wrong-length ciphertexts rejected; 20 wrong-length seeds unrepresentable | `c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90` |
| `mlkem_1024_keygen_seed_test.json` | 100 | 100 `valid` | `cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5` |
| `mlkem_1024_encaps_test.json` | 269 | 133 `valid`; 20 wrong-length and 116 unreduced keys rejected | `da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e` |
| `mlkem_1024_test.json` | 202 | 162 `valid`; 20 wrong-length ciphertexts rejected; 20 wrong-length seeds unrepresentable | `17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a` |

No file holds an `acceptable` case at this pin. A "wrong-length seed" case
cannot be expressed through `hiss`'s API, whose seed import takes exactly 64
bytes; the test asserts that its length is indeed not 64.

Not vendored, and why: `mlkem_{768,1024}_semi_expanded_decaps_test.json`
take an expanded decapsulation key as input, which `hiss` cannot import; an
unreplayed vector in a KAT directory is a claim with nothing behind it.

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
| `ML-KEM-keyGen-FIPS203` | 558,841 | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| `ML-KEM-encapDecap-FIPS203` | 1,466,549 | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |
| `ML-KEM-encapDecap-FIPS203-tr1` | 2,420,205 | `d27b2713e9080430de259dc7dead23cdbec7debf392f09c0d032d444fe94c87f` |

### Filter

`acvp/filter.py` (Python 3, standard library only) checks each original
against the hash above, then keeps whole test groups whose parameter set is
ML-KEM-768 or ML-KEM-1024 and whose function `hiss` can replay. It never
edits a test case and keeps upstream key order; the output is compact JSON.
This is a modification of NIST's files within the meaning of the notice
below: made on 2026-12-04, removing groups only.

| Output (`acvp/`) | Kept groups (per parameter set) | Tests | sha256 |
|------------------|---------------------------------|-------|--------|
| `ML-KEM-keyGen-FIPS203.json` | keyGen (25) | 50 | `83e3df2703731cd98200233e2781aeb46a864b6ba075336599bd6fafaa1964db` |
| `ML-KEM-encapDecap-FIPS203.json` | encapsulation (25), encapsulationKeyCheck (5 pass, 5 fail) | 70 | `3e3606f62ab7dceb03d1bdae0c18f4e38a79f10b3d5eb5b8d6890fbbad10032e` |
| `ML-KEM-encapDecap-FIPS203-tr1.json` | encapsulation (25), encapsulationKeyCheck (5 pass, 5 fail), decapsulation with `keyFormat: seed` (15: 5 valid, 5 modified ciphertext, 5 "decrypt pass decapsulation fail") | 100 | `46573f65dd3678ccbd376cf70a6c33702e1e4c782abd5ef446951bde60b2f514` |

Dropped, and why:

- every ML-KEM-512 group;
- `decapsulation` groups that give only an expanded decapsulation key
  (`ML-KEM-encapDecap-FIPS203`, and `keyFormat: expanded` in `-tr1`), and every
  `decapsulationKeyCheck` group (the FIPS 203 §7.3 hash check): `hiss` imports
  no expanded key. The `-tr1` expanded groups also carry `d` and `z`, but 12
  of their 27 cases per parameter set ("m′ mismatch") use a decapsulation key
  that is not the expansion of that seed, so they cannot be replayed from it.

### Refresh

```
python3 -I tests/vectors/mlkem/acvp/filter.py <ACVP-Server checkout> tests/vectors/mlkem/acvp
```

then update the commit, the original hashes in `filter.py` and above, and the
output hashes above. The tests assert the per-class counts, so a refresh that
changes them fails until the counts are updated too.

### NIST notice (from `README.md` at the pinned commit)

> NIST-developed software is provided by NIST as a public service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire notice. You may improve, modify, and create derivative works of the software or any portion of the software, and you may copy and distribute such modifications or works. Modified works should carry a notice stating that you changed the software and should note the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and Technology as the source of the software.
>
> NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.
>
> You are solely responsible for determining the appropriateness of using and distributing the software and you assume all risks associated with its use, including but not limited to the risks and costs of program errors, compliance with applicable laws, damage to or loss of data, programs or equipment, and the unavailability or interruption of operation. This software is not intended to be used in any situation where a failure could cause risk of injury or damage to property. The software developed by NIST employees is not subject to copyright protection within the United States.
