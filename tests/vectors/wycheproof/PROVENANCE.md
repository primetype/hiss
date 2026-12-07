# Wycheproof test vectors (vendored)

These JSON files are verbatim copies from Google's **Project Wycheproof**,
vendored so the test suite is hermetic and offline-reproducible.

- **Source:** <https://github.com/C2SP/wycheproof>
- **Pinned commit:** `6d7cccd0fcb1917368579adeeac10fe802f1b521`
- **Path in upstream:** `testvectors_v1/`
- **License:** Apache-2.0 (see `LICENSE` in this directory).

## Files

| File | Upstream path | Tests |
|------|---------------|-------|
| `ecdsa_secp256r1_sha256_test.json` | `testvectors_v1/ecdsa_secp256r1_sha256_test.json` | 484 (DER/ASN.1-encoded signatures) |
| `ecdh_secp256r1_ecpoint_test.json` | `testvectors_v1/ecdh_secp256r1_ecpoint_test.json` | 355 (raw SEC1 EC-point public keys) |
| `ecdh_secp384r1_ecpoint_test.json` | `testvectors_v1/ecdh_secp384r1_ecpoint_test.json` | 790 (771 `valid`, 18 `invalid`, 1 `acceptable`) |
| `ecdh_secp521r1_ecpoint_test.json` | `testvectors_v1/ecdh_secp521r1_ecpoint_test.json` | 661 (632 `valid`, 28 `invalid`, 1 `acceptable`) |
| `aes_gcm_test.json` | `testvectors_v1/aes_gcm_test.json` | 316 in the file (229 `valid`, 87 `invalid`); **66 run** — see below |
| `hkdf_sha512_test.json` | `testvectors_v1/hkdf_sha512_test.json` | 83 in the file (80 `valid`, 3 `invalid`); **72 run** — see below |

All six files are at the **same** pinned commit. To refresh, re-fetch the same
paths at a newer commit and update the pin above.

## ECDH over P-384 and P-521

`ecdh_secp384r1_ecpoint_test.json` (sha256
`ffa7835fe1de359dff762c8f1272b98acebd5578e2f855d969051ff956c6dca3`, 549,253
bytes) and `ecdh_secp521r1_ecpoint_test.json` (sha256
`87aba8739c96de2bde8c75b60ffea09d0493192c4d9543d1d969e5e998931f35`, 553,688
bytes) run in full as `src/curve/p384/wycheproof.rs` and
`src/curve/p521/wycheproof.rs`. Every `valid` vector must agree on the
published secret and every `invalid` one must be rejected. Each file has one
`acceptable` vector — tcId 2, a compressed public key — and both tests
decide it explicitly: `from_bytes` accepts the compressed form, so the
agreement must match. A refreshed file with any other `acceptable` vector
fails until that vector is decided too.

## AES-GCM: the applicable subset

`aes_gcm_test.json` (sha256
`985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7`, 213,177
bytes) is the primitive-level leg of the `AesGcm` validation: it never touches
a handshake. What it pins is that `cryptoxide::aes_gcm::AesGcm256` is
AES-256-GCM, against a corpus written by neither cryptoxide nor hiss nor
`snow`. It runs as `src/noise/cipher/wycheproof.rs`.

Noise **§12.4** AESGCM is AES-**256** with a **96**-bit nonce and a **128**-bit
tag, so most of the file is out of scope:

| Dimension | File contains | Noise §12.4 needs | Filter |
|---|---|---|---|
| `keySize` | 128 → 108, **256 → 105**, 192 → 103 | 256 | keep 256 |
| `ivSize` | **96 → 197**, plus 0, 8, 16, 32, 48, 64, 80, 120, 128, 160, 256, 512, 1024, 2056 | 96 | keep 96 |
| `tagSize` | **128 — all 316 tests** | 128 | no-op |

**Applicable subset: 66 tests — 39 `valid`, 27 `invalid`** (measured, and
asserted by the test, which fails if the count moves). For each `valid`
vector, encryption must reproduce the recorded ciphertext **and** tag exactly
— pinning the tag matters, because a round-trip alone would pass under a
wrong-but-self-consistent GHASH — and decryption must verify and recover the
plaintext. For each `invalid` vector, decryption must report a mismatch.

The out-of-scope groups are dropped rather than run-and-ignored on purpose: an
unreplayed vector in a KAT directory is a claim with nothing behind it. The
same rule governs the `cacophony` subset next door.

**The gap this corpus does not close.** At this pin **every** vector in the
file has a 128-bit tag — there are no truncated-tag vectors at all — so
accepting a short tag, or comparing only a prefix, is *not* covered here. That
risk is carried by bespoke negative tests in `src/noise/cipher.rs`
(`truncated_tags_rejected`, `every_flipped_tag_bit_rejected`), which is why
they exist rather than being redundant with this file.

## HKDF-SHA-512: the applicable subset

`hkdf_sha512_test.json` (sha256
`bb9a21f4e86041caf5d7792b030349f8ff289087f195b2fbc0fc0afc39deca6f`,
141,660 bytes) pins the HKDF core of `provider::Hedged`: two
HMAC-SHA-512 calls that compute the first output block, `T(1)`, and
no other. It runs as a unit test of `src/provider/hedged/`.

**Applicable subset: 72 tests, all `valid`** — those whose output
is at most 64 bytes (measured, and asserted by the test, which
fails if the count moves). The other 11 need a second output block
or more: three of maximal output size, the three `invalid` ones,
which ask for more than HKDF can give, and five with outputs of 80,
120 or 256 bytes. They are dropped rather than run and ignored, as
for AES-GCM above.

This pins the core against a corpus written by neither cryptoxide
nor hiss. It does not pin what `Hedged` puts into `info`, which is
hiss's own and is held by hiss's own vectors.
