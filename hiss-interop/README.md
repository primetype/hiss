# hiss-interop

Cross-implementation interop tests and comparison benchmarks for
[`hiss`](..), against [`snow`](https://crates.io/crates/snow) for the
classical suites and [`clatter`](https://crates.io/crates/clatter) for
PQNoise.

Unpublished, out-of-workspace, and depends on `hiss` by path. It exists so
that `snow` — and the entire RustCrypto stack, `ring`, and ten `windows-*`
crates it pulls in — is **not** in the dependency graph a hiss contributor
compiles. Moving it out took that graph from 195 packages to 132. `clatter`
and its RustCrypto ML-KEM live here for the same reason: hiss's own tests
link neither.

## What is here

| Target | Covers |
|---|---|
| `tests/snow_interop.rs` | 28 tests, P-256: one side `hiss`, the other `snow`, across the pattern and hash matrix |
| `tests/snow_interop_25519.rs` | 5 tests, X25519, same shape |
| `tests/snow_aesgcm.rs` | 43 tests, X25519 × **AESGCM** × all four hashes: `N`/`NN`/`XX`/`IK`/`Kpsk0` in both role assignments against snow's RustCrypto AES-GCM, plus three guards |
| `tests/snow_diag.rs` | 2 primitive/handshake diagnostics against snow's own dependencies |
| `tests/generate_p256_vectors.rs` | the `#[ignore]` regenerators for hiss's frozen P-256 corpora |
| `tests/clatter_interop.rs` | 24 tests, PQNoise: one side `hiss`, the other `clatter` 2.3.0 over RustCrypto's `ml-kem`. The 13 hiss patterns clatter also implements (the paper's 12 interactive ones and pqIKpsk1; clatter has 13 further PSK variants hiss does not ship) × ML-KEM-768/1024 × ChaChaPoly/AESGCM × the four hashes × both role assignments — 416 runs, each byte for byte against a clatter-to-clatter run on the same coins: every handshake message, four transport records, the handshake hash, and the number of coins drawn. Plus clatter's built-in constructors against the pattern table (pinning that its `noise_pqkn()` is named "pqNK"), that built-in pqKN failing against hiss's, go-clatter's two published plain-PQNoise vectors (pqIK, pqXX) against clatter, `Rekey` after the handshake against clatter's (both ciphers), and three negative controls |
| `tests/generate_pqnoise_vectors.rs` | the `#[ignore]` regenerators for hiss's frozen PQNoise corpus (`clatter.json` driven by clatter alone; the pqN self-lock driven by hiss), and `clatter_still_writes_the_frozen_corpus`, which is not ignored |
| `tests/pq_clatter/` | the clatter side shared by those two: coin streams, the pattern table, a clatter party, the reference run |
| `benches/comparison.rs` | the hiss-vs-snow benchmark, both arms in one Criterion run — handshakes over five curves, transport over **both ciphers** (round trip, encrypt-only, decrypt-only) |
| `benches/suite_25519_aesgcm_sha256.rs` | one suite end to end, `Noise_*_25519_AESGCM_SHA256`: `N`/`IK`/`XX` handshakes and transport at 64 B / 1 KiB / 16 KiB / 65519 B, hiss vs snow, with bytes-per-second throughput |
| `benches/pq_comparison.rs` | the hiss-vs-clatter PQNoise benchmark, both arms in one Criterion run — `pqN`/`pqIK`/`pqXX` handshakes over ML-KEM-768 and ML-KEM-1024 (ChaChaPoly, BLAKE2b) through to two confirmed transports (for pqIK and pqXX that includes the initiator's first record, on which the pending responder confirms, on both arms); `pqN` is hiss only, clatter has none. Each party reuses one long-lived static, and the timed routine includes what reusing it costs per handshake: a `KeyPair` clone on clatter's arm, a `from_seed` import on hiss's — hiss's ML-KEM private key is not `Clone` and the handshake consumes it, so a hiss caller reusing a static with `EphemeralOnly` pays one `from_seed` (key expansion plus the pairwise consistency test) per handshake per party holding a static |

## Running it

```sh
cargo test                        # default: hiss's cryptoxide X25519 backend
cargo test --no-default-features  # hiss's eccoxide Montgomery ladder
cargo test --test clatter_interop # the PQNoise checks alone
cargo bench                       # all three benches; `--no-run` just to check they build
cargo bench --bench suite_25519_aesgcm_sha256   # the one-suite bench alone
cargo bench --bench pq_comparison               # the PQNoise handshake bench alone
open target/criterion/report/index.html         # criterion's HTML report (always on here)
```

Both feature legs matter here for **interop completeness** — the comparison
should exercise snow against both of hiss's backends, mirroring hiss's own
matrix. It is *not* what proves those backends agree byte-for-byte: that proof
is hiss's own and runs on every commit, via the ungated RFC 7748 known-answer
tests in `src/curve/x25519.rs` and the 328 ungated X25519 `cacophony` replays
(eight suites × forty-one) in `tests/noise_cacophony.rs`.

## Which AES-GCM the bench measures

Both AESGCM arms pick their implementation per host, and they do not pick the
same way:

| Host | hiss (cryptoxide) | snow (RustCrypto `aes-gcm`) |
|---|---|---|
| `aarch64-apple-darwin` (a Mac) | ARMv8 AES + `pmull` GHASH (`target_feature = "aes"` is on by default) | ARMv8 AES + PMULL, runtime-detected |
| `x86_64` (CI's `ubuntu-latest`) | portable fixsliced AES + portable GHASH (no AES-NI/CLMUL path) | AES-NI + CLMUL, runtime-detected |
| `aarch64-unknown-linux-gnu` | portable (the `aes` target feature is **not** on by default there) | ARMv8 AES + PMULL, runtime-detected |

So on a Mac both stacks run hardware AES and hardware carry-less multiply; on
CI, and on Linux `aarch64`, hiss is fully portable while snow is hardware.
**Never compare a number from one host against a number from the other**, and
state the host beside any AESGCM figure.

No build flag is involved. RustCrypto's `aarch64` hardware paths used to be
opt-in (`--cfg aes_armv8`, `--cfg polyval_armv8`, for `aes` 0.8 and `polyval`
0.6), and this crate carried a `.cargo/config.toml` that set them. `aes` 0.9
and `polyval` 0.7 detect the CPU features at run time and no longer read those
cfgs, so the file is gone. To measure RustCrypto's *software* path on purpose,
the current switches are `--cfg 'aes_backend="soft"'` and
`--cfg 'polyval_backend="soft"'`. Do not try `-C target-feature=-aes` to reach
hiss's portable path on a Mac: `ring` (in snow's default graph) fails
const-eval under it.

## Last measured

On an M-series Mac, 2026-12-04, rustc 1.100, `--warm-up-time 1
--measurement-time 3`. hiss 0.4.2 on cryptoxide 0.6.8 and eccoxide 0.5.0; snow
0.10.3 on `aes-gcm` 0.11.1, `chacha20poly1305` 0.11.0, `curve25519-dalek` 5.1.0
and `p256` 0.14.0. Figures are criterion means from one run; a second run
straight after agreed to within 3 % on every row, so treat a difference
smaller than that as none.

`benches/comparison.rs`:

| Group | hiss | snow |
|---|---|---|
| `handshake_N` / `IK` / `XX`, X25519 | 81.6 / 246.8 / 202.1 µs | 82.1 / 243.5 / 203.9 µs |
| `handshake_N` / `IK` / `XX`, P-256 | 207.9 / 739.6 / 578.3 µs | 556.0 µs / 1.66 ms / 1.37 ms |
| `handshake_N` / `IK` / `XX`, X448 | 403.6 µs / 1.21 ms / 1.00 ms | — (snow has no `448`) |
| `handshake_N` / `IK` / `XX`, P-384 † | 701.9 µs / 2.54 ms / 2.02 ms | — (snow has no P-384) |
| `handshake_N` / `IK` / `XX`, P-521 † | 582.3 µs / 2.07 ms / 1.64 ms | — (snow has no P-521) |
| `transport_1KiB` round trip, AESGCM | 370 ns | 635 ns |
| `transport_1KiB` round trip, ChaChaPoly | 1.94 µs | 2.06 µs |
| `transport_1KiB_encrypt`, AESGCM / ChaChaPoly | 170 ns / 962 ns | 304 ns / 1.02 µs |
| `transport_1KiB_decrypt`, AESGCM / ChaChaPoly | 222 ns / 1.01 µs | 336 ns / 1.06 µs |

† The P-384 and P-521 rows come from a later run, 2026-12-05: hiss `main`
after 0.4.3 (the commits that add the two curves and PQNoise), same toolchain
and flags, on a machine carrying some background load. In that run the
other handshake rows came out 1–5 % above their figures in this table, and
one, X448 `N`, 9 % (hiss X25519: 84.1 / 256.0 / 207.8 µs; hiss P-256:
214.4 / 759.5 / 603.9 µs), so read these two rows as high by about that
much. Two runs agreed to within
2 % on them. The ratio inside that run is the steadier figure: P-384 costs
about 3.3× P-256 and P-521 about 2.7×, in every pattern and in both runs.

`benches/suite_25519_aesgcm_sha256.rs`, `Noise_*_25519_AESGCM_SHA256`:

| Group | hiss | snow |
|---|---|---|
| `handshake_N` / `IK` / `XX` | 80.2 / 234.4 / 195.3 µs | 78.6 / 233.7 / 195.0 µs |
| `transport_round_trip` 64 B | 85.2 ns (717 MiB/s) | 337 ns (181 MiB/s) |
| `transport_round_trip` 1 KiB | 380 ns (2.51 GiB/s) | 631 ns (1.51 GiB/s) |
| `transport_round_trip` 16 KiB | 4.71 µs (3.24 GiB/s) | 5.71 µs (2.67 GiB/s) |
| `transport_round_trip` 65519 B | 19.1 µs (3.19 GiB/s) | 23.1 µs (2.64 GiB/s) |
| `transport_encrypt` 65519 B | 8.46 µs (7.21 GiB/s) | 11.2 µs (5.45 GiB/s) |
| `transport_decrypt` 65519 B | 11.8 µs (5.19 GiB/s) | 13.0 µs (4.71 GiB/s) |

What the tables say, in order of how much it matters:

- **X25519 handshakes and ChaChaPoly transport are level.** Every row is inside
  the 3 % run-to-run spread, or just outside it (ChaChaPoly round trip: hiss
  6 % ahead).
- **P-256 handshakes are where hiss is clearly faster**: 2.3× to 2.7×.
- **P-384 and P-521 have no snow column**: snow has neither curve. P-521 is
  faster than P-384 in every pattern.
- **hiss leads on AES-GCM, and the lead is mostly a per-message cost.** It is
  4.0× at 64 B, 1.7× at 1 KiB and 1.2× from 16 KiB up, where both stacks are
  at their bulk rate.

Those are not the figures this file carried before, and almost all of the
movement is snow's. Against the previous measurement (2026-08-20, same class
of host, hiss 0.4.0, snow on `aes-gcm` 0.10), hiss's rows moved by under 4 %.
snow's AESGCM round trip went from 1.34 µs to 635 ns at 1 KiB and from 67.0 µs
to 23.1 µs at 65519 B (934 MiB/s to 2.64 GiB/s); its ChaChaPoly 1 KiB round
trip from 3.15 µs to 2.06 µs; and its X25519 handshakes from 8–10 % behind hiss
to level. One snow row did not move: the 64 B AESGCM round trip, 330 ns then
and 337 ns now. Its bulk rate improved; its fixed cost per message did not.

hiss removed a cost of that kind in 0.4.0, by hoisting the AES key schedule
out of the per-message path — `Cipher` holds an expanded key — which took its
64 B round trip from 314 ns to 84 ns and its 1 KiB one from 611 ns to 372 ns,
and left the 65519 B rows, which are all bulk rate, where they were.

hiss still decrypts slower than it encrypts at every size — +13 % at 64 B,
+35…46 % at 1 KiB and above — because cryptoxide's `decrypt` makes a GHASH
pass over the whole ciphertext *before* the CTR pass (verify-then-write, see
`src/noise/cipher.rs`), where its `encrypt` stitches the two into one pass.
snow's two directions are closer, decrypt 8–16 % behind encrypt: RustCrypto's
`aes-gcm` 0.11 runs CTR and GHASH as two separate passes in *both* directions
(it verifies before writing too: `decrypt_inout_detached` computes the tag,
compares, and only then applies the keystream), so its encrypt pays the same
two passes its decrypt does.

### PQNoise handshakes

`benches/pq_comparison.rs`, from the same 2026-12-05 run as the † rows above
(so compare with that run's classical figures, not with the table's): hiss
`main` with PQNoise on cryptoxide 0.6.8, clatter 2.3.0 on RustCrypto
`ml-kem`; ChaChaPoly, BLAKE2b. Criterion means; a second run agreed to
within 2 % on every row.

| Group | hiss | clatter |
|---|---|---|
| `pq_handshake_N`, ML-KEM-768 / ML-KEM-1024 | 100.7 / 144.7 µs | — (clatter has no pqN) |
| `pq_handshake_IK`, ML-KEM-768 / ML-KEM-1024 | 267.1 / 384.9 µs | 207.2 / 304.1 µs |
| `pq_handshake_XX`, ML-KEM-768 / ML-KEM-1024 | 273.1 / 393.3 µs | 217.2 / 315.2 µs |

- **clatter is ahead by 25–29 % on both patterns it has, and the gap is the
  static key, not the handshake.** Each arm reuses one long-lived static per
  party. clatter clones its key pair; a hiss ML-KEM private key is consumed
  by the handshake and is not `Clone`, so reusing one means a `from_seed`
  per handshake per party — a key expansion plus the pairwise consistency
  test, inside the timed routine. `pqIK` and `pqXX` pay it twice, `pqN`
  once. hiss's own bench (`benches/noise.rs` in the parent crate), which
  generates each static outside the timed routine and stops before the
  confirming record, gave 48.1 / 161.2 / 167.6 µs for `pqN` / `pqIK` /
  `pqXX` over ML-KEM-768 in the same session, and 67.7 / 231.7 / 240.7 µs
  over ML-KEM-1024: the import costs about 53 µs per static over
  ML-KEM-768 and about 77 µs over ML-KEM-1024.
- **A pqIK handshake over ML-KEM-768 costs about what classical IK over
  X25519 does** (267 µs against 256 µs in the same run), and about a third
  of IK over P-256. What PQNoise costs is bytes, not time: pqIK's two
  messages are 3488 and 2208 bytes with empty payloads, against 96 and 48.
- **`pqIK` and `pqXX` land together** because they do the same ML-KEM work:
  one key generation, three encapsulations and three decapsulations.
- **ML-KEM-1024 costs about 1.45× ML-KEM-768**, in every pattern and on both
  implementations.

## This is not a release gate

Nothing here runs under hiss's `cargo test` or any gate in `CLAUDE.md`. CI runs
it monthly, on pushes to `main`, and on `workflow_dispatch`. The scheduled run
does `cargo update` first, deliberately defeating the committed lockfile, so a
new `snow` or `clatter` release is noticed within a month (`clatter` only
within `>=2.3.0, <2.4`: a minor release must be read before it is compared
against).

**A red run here is a finding about this harness or about `snow` or `clatter`
— not a hiss regression the gates missed — except on a PQNoise pair outside
the frozen matrix, where it may be one.** hiss's own wire bytes are pinned by
frozen vectors that involve no second implementation at runtime; for PQNoise
that is agreement with clatter on the frozen matrix, which is narrower than
the live matrix here, and not conformance.

The PQNoise checks share their hiss side with hiss's own known-answer test:
`tests/clatter_interop.rs` includes hiss's `tests/pqnoise_common/mod.rs` by
path, the driver `tests/pqnoise_kat.rs` replays the frozen corpus with, so
the live comparison and the frozen replay drive hiss through the same code.
The vector schema is still duplicated, as for P-256 (see
`tests/generate_p256_vectors.rs`).

`Cargo.lock` **is** committed (as `site/`'s is, and unlike hiss's own): this
crate is unpublished and has no consumers to resolve it fresh, and a comparison
benchmark whose `snow` version moves silently is not comparable across time.

## Regenerating the frozen P-256 vectors

`tests/generate_p256_vectors.rs` writes into **hiss's** corpus directory —
`CARGO_MANIFEST_DIR/../tests/vectors/noise/` — because the generators link
`snow` and the replays do not.

```sh
cargo test --test generate_p256_vectors generate_noise_kat_vectors -- --ignored
cargo test --test generate_p256_vectors generate_noise_kat_sha256_vectors -- --ignored
```

Then, from the repo root, inspect the diff:

```sh
git diff --stat tests/vectors/noise/
git diff tests/vectors/noise/
```

**Only *additions* are legitimate.** Any modification to a pre-existing vector
means `snow`'s output moved: that is a **stop-and-investigate**, not a
re-freeze. A regenerated corpus and regenerated replays passing together proves
nothing — they were produced by the same run. The point of a frozen corpus is
that it disagrees with you when something changes.

If you added a pattern, expect exactly the new entries plus a widened `note`
string, and nothing else.

## Regenerating the frozen PQNoise vectors

`tests/generate_pqnoise_vectors.rs` writes into hiss's
`tests/vectors/pqnoise/`. `clatter.json` is generated by clatter alone —
both parties clatter, hiss not involved — which is what makes it a
cross-implementation lock; `pqn_hiss.json` is hiss's own pqN, which clatter
does not implement, so its bytes have been compared with no other
implementation, and its `note` says it is self-generated.

```sh
cargo test --test generate_pqnoise_vectors generate_pqnoise_clatter_vectors -- --ignored
cargo test --test generate_pqnoise_vectors generate_pqnoise_pqn_vectors -- --ignored
```

The same rule applies: **only additions are legitimate**. The format, the
coin order and the provenance are in `tests/vectors/pqnoise/PROVENANCE.md`.
