# PQNoise handshake vectors

Frozen handshake transcripts for hiss's PQNoise patterns, replayed by
`tests/pqnoise_kat.rs` through the state machines `noise!` generates, with
no second implementation at run time.

**What these are, and are not.** There is no standard PQNoise and no
standards-body test vector for it (see `docs/pqnoise.md`, § What is
unstandardised or unproven). Nothing here is a conformance vector. The four
sources below differ in what they prove:

| File | Produced by | What a passing replay shows |
|---|---|---|
| `clatter.json` | **clatter 2.3.0, a third-party implementation**; hiss took no part | hiss writes and reads the same bytes as clatter for the same coins — a cross-implementation regression lock |
| `clatter_sha384.json` | **clatter 2.3.0, a third-party implementation**, over SHA-384, which clatter does not ship, through an adapter written in `hiss-interop`; the hiss library computed none of these bytes | hiss writes and reads the same bytes as clatter over SHA-384 when both make the same choices (name `SHA384`, HASHLEN 48, BLOCKLEN 128), and those choices are hiss's — a cross-implementation regression lock |
| `go-clatter/*.txt` | go-clatter's published vectors, generated from Rust clatter 2.2.0 | the same, against vectors a third party published; not independent of `clatter.json` (same lineage) |
| `pqn_hiss.json` | **hiss itself**: clatter has no pqN, so hiss's pqN bytes have been compared with no other implementation | hiss's pqN bytes have not moved; nothing about their correctness |

## `clatter.json`

- **Generator:** `hiss-interop/tests/generate_pqnoise_vectors.rs`,
  `generate_pqnoise_clatter_vectors` (`#[ignore]`), as committed alongside
  this file. Both parties are clatter's `PqHandshakeCore`; hiss is not
  called.
- **Versions** (`hiss-interop/Cargo.lock` at generation): clatter 2.3.0
  (MIT), features `alloc`, `use-aes-gcm`, `use-chacha20poly1305`, `use-sha`,
  `use-blake2`, `use-rust-crypto-ml-kem`; its ML-KEM is RustCrypto `ml-kem`
  0.2.3, independent of hiss's cryptoxide; `chacha20poly1305` 0.10.1,
  `aes-gcm` 0.10.3, `sha2` 0.10.9, `blake2` 0.10.6. rustc 1.100.0.
- **sha256 at generation:**
  `86e91d18c3d852eccc3a43b266d2f2c45087aa33ecf355a48ddf2aedb832c20f`
  (52 vectors, 753,220 bytes). The first 40 vectors are byte for byte those
  of the earlier corpus
  (`5a3321cff5b7563d92b5153eff4ff9ef4c4ad0f3c1ddecc4a5c22d0195a93a2f`,
  604,845 bytes); the last 12 were added after it.
- **Matrix:** the 13 hiss patterns clatter also implements — pqNN, pqNK,
  pqNX, pqKN, pqKK, pqKX, pqXN, pqXK, pqXX, pqIN, pqIK, pqIX and pqIKpsk1;
  clatter has 13 further PSK variants hiss does not ship — over three
  suites: `MLKEM768_ChaChaPoly_SHA256` and `MLKEM1024_AESGCM_SHA512` (26
  vectors), and the README Quickstart's `MLKEM768_ChaChaPoly_BLAKE2b` (13).
  pqIKpsk1, which has every token kind (`skem`, `e`, `s`, `psk`, `ekem`), is
  also over the other 13 of the 16 suites (both parameter sets × both
  ciphers × SHA256, SHA512, BLAKE2s, BLAKE2b). In file order: the first two
  suites' 26, then pqIKpsk1 over the other 14 suites (the Quickstart's
  among them), then the Quickstart suite's 12 other patterns. Each vector's
  coins derive from its index in the file, which is why the later
  additions come last. clatter's own `noise_pqkn()` carries
  the name "pqNK"; the generator builds pqKN with the same tokens under its
  correct name (`hiss-interop/tests/clatter_interop.rs` pins that).
- **Fixed inputs:** prologue `hiss PQNoise corpus`; PSK `5a` × 32
  (pqIKpsk1); handshake payloads of 13, 32, 7 and 1 bytes for messages 1 to
  4; four transport records — initiator `T_I #1`, responder
  `T_R #1 (longer than the first)`, initiator empty, responder `T_R #2`.
  All are recorded in each vector.

## `clatter_sha384.json`

- **Generator:** `hiss-interop/tests/generate_pqnoise_vectors.rs`,
  `generate_pqnoise_clatter_sha384_vectors` (`#[ignore]`), as committed
  alongside this file. Both parties are clatter's `PqHandshakeCore`, as for
  `clatter.json`; hiss is not called. The hash is
  `hiss-interop/tests/pq_clatter/mod.rs`'s `ClatterSha384`: RustCrypto
  `sha2`'s SHA-384 behind clatter's public `Hash` trait, which sets the name
  `SHA384`, HASHLEN 48 (`Output`) and BLOCKLEN 128 (`Block`). clatter's own
  HMAC, HKDF, `InitializeSymmetric` and cipher-key truncation run over it.
  Those three choices are hiss's, which is why this file is separate from
  `clatter.json`, whose note says hiss took no part.
- **Versions** (`hiss-interop/Cargo.lock` at generation): as for
  `clatter.json`, and `sha2` 0.10.9 for SHA-384. rustc 1.100.0.
- **sha256 at generation:**
  `f45dccb8641f2acb856770928f09c7c690af7e97a995d0f5298c078a1e637d42`
  (26 vectors, 374,389 bytes).
- **Matrix:** the same 13 patterns as `clatter.json`, over
  `MLKEM768_ChaChaPoly_SHA384` and `MLKEM1024_AESGCM_SHA384` (both
  parameter sets, both ciphers), in that order. Every protocol name is at
  most 48 bytes, so padded; the hashing branch at HASHLEN 48 is pinned by
  hiss's unit tests and checked live in `hiss-interop`.
- **Coin labels:** each vector's coins derive from its index plus `0x80`
  (`SHA384_FIRST_INDEX`), past the 52 of `clatter.json` with room for that
  file to grow, so no vector draws another file's coins.
- **Fixed inputs:** those of `clatter.json`.

## `pqn_hiss.json`

- **Generator:** the same file, `generate_pqnoise_pqn_vectors`
  (`#[ignore]`): hiss's own pqN, initiator and responder.
- **sha256 at generation:**
  `02ffef99bc9ae357cae05f37140f45fce33cbecc0c0456eb94742eddbc9b6751`
  (5 vectors, 19,622 bytes). The first 4 are byte for byte those of the
  earlier lock
  (`d68fd94e5c5c0bcfd80c4d39b8515018488fead30a1e706d88b919da36dc8e6e`);
  the fifth, over SHA-384, was appended after it.
- **Matrix:** pqN over `MLKEM768_ChaChaPoly_SHA256`,
  `MLKEM1024_AESGCM_SHA512`, `MLKEM768_AESGCM_BLAKE2b`,
  `MLKEM1024_ChaChaPoly_BLAKE2s` and `MLKEM768_ChaChaPoly_SHA384`, in that
  order (each vector's coins derive from its index); a 13-byte payload; two
  initiator records (`T_I #1`, empty). The `implicit_rejection` value of
  the recipient's static seed is computed with clatter's ML-KEM (RustCrypto
  `ml-kem`), not hiss's: only the pqN handshake itself is hiss's own output.
  For the first two of these suites, `tests/pqnoise_kat.rs` also flips one
  bit in every byte of the frozen message 1 and of each record through
  hiss's reader, and tries the message under a wrong prologue and to a
  wrong recipient and each record truncated, extended and replayed: each is
  refused.

## Schema (the three JSON files)

`{ "note": …, "vectors": [ … ] }`; each vector has exactly these fields
(the replay denies any other):

| Field | Content |
|---|---|
| `protocol_name` | `Noise_pq<PATTERN>_<KEM>_<CIPHER>_<HASH>` |
| `prologue`, `psk` | hex; `psk` only for pqIKpsk1 |
| `init_coins`, `resp_coins` | every coin the party draws, in order: `{ "use", "message", "bytes", "implicit_rejection" }` (`message` absent on `static`; `implicit_rejection` on `static` and `e` only) |
| `messages` | handshake message `i + 1` at index `i`: `{ "payload", "ciphertext" }` |
| `handshake_hash` | `h` after the last message (hiss's `session_id`) |
| `transport` | `{ "sender", "payload", "ciphertext" }`, in sending order |

**The coin order.** Each party draws from its own stream, in this order:

1. `static` — its static key pair's seed `d ‖ z` (64 bytes), if the role
   has a static key, drawn before the handshake (FIPS 203 key generation:
   `d`, then `z`);
2. then, token by token through each message the party writes, tagged
   with the message number: `e` — the ephemeral's `d ‖ z` (64 bytes);
   `ekem` and `skem` — the encapsulation's `m` (32 bytes).

Nothing else draws. The replay derives the expected list for each pattern
and role on its own, checks it entry by entry, feeds the bytes to hiss in
that order, and requires every byte to be consumed.

**What that pins, and `implicit_rejection`.** The transcript pins the order
and length of every coin, and the value of every coin that reaches it. The
`z` half of a `static` or `e` seed does not reach it: ML-KEM uses `z` only
for implicit rejection, which an honest handshake never takes. So each
`static` and `e` coin also records `implicit_rejection`: the 32 bytes
clatter's ML-KEM (RustCrypto `ml-kem`) decapsulation returned, under the key
pair generated from that seed, for the all-zero ciphertext of the parameter
set (1,088 or 1,568 zero bytes) — not an honest encapsulation, so the
rejection secret `J(z ‖ c)`. The generator checks that a different `z`
gives a different value; the replay requires hiss's public
`KemProvider::decapsulate` to return the same bytes. With it, a change to
any byte of any coin fails the replay. ML-KEM's own use of `z` is pinned
separately by the ACVP decapsulation vectors. The other party's
public static key, where a pre-message needs it, is derived from its
`static` seed. `docs/pqnoise.md`, § Randomness: coin order, states the
same contract.

## `go-clatter/`

- **Source:** <https://github.com/shurlinet/go-clatter>, directory
  `vectors/`, at commit `1b5cdc59d7b5b95ae3c85ea7b60a7edb08c09e1d`; both
  files last changed by `35393a676d2b29d8ea18ff7924ec12cdf0d4ee68`. Vendored
  verbatim, with go-clatter's `LICENSE` (MIT).
- **sha256** (also checked by the replay):
  - `pq_ik_mlkem768_aes_sha512.txt`:
    `4db6444e72e529ee0bdfbd896fb1fb3eb8c47c19469e271e4e05d2d4ca75bc90`
  - `pq_xx_mlkem768_chacha_sha256.txt`:
    `6a692ca26b08a54afb91142c429f9ba9efeffa2dba6dd96993c208636bcd15f4`
- **How they were made** (go-clatter's `vectors/README.md`): generated
  from Rust clatter 2.2.0 with `DummyRng(0xdeadbeef)` — one counter shared
  by both parties, byte `i` being `(0xdeadbeef + i) mod 256`; statics first
  (initiator, then responder), then the handshake's draws in message order.
  Empty handshake payloads; three transport records. The replay reads each
  role's slices of that counter, so each role is replayed on its own.
- **Not independent** of `clatter.json`: same implementation lineage. They
  are kept because a third party published them, and because they are the
  corpus's only handshakes with empty payloads.

## Regenerating

From `hiss-interop/`:

```sh
cargo test --test generate_pqnoise_vectors generate_pqnoise_clatter_vectors -- --ignored
cargo test --test generate_pqnoise_vectors generate_pqnoise_clatter_sha384_vectors -- --ignored
cargo test --test generate_pqnoise_vectors generate_pqnoise_pqn_vectors -- --ignored
```

then, from the repository root, `git diff --stat tests/vectors/pqnoise/`
and `git diff tests/vectors/pqnoise/`.

**Only additions are legitimate.** A change to a vector already here means
the generator's output moved — for `clatter.json` and `clatter_sha384.json`,
that clatter (or, for the latter, RustCrypto `sha2`) changed its bytes; for
`pqn_hiss.json`, that hiss did. That is a stop-and-investigate,
not a re-freeze: a regenerated corpus and its replay passing together
prove nothing, since one run produced both. To add a vector, extend the
generator's matrix and the replay's instantiation together, and expect
exactly the new entries in the diff. `clatter_still_writes_the_frozen_corpus`
and `clatter_still_writes_the_frozen_sha384_corpus` in `hiss-interop`
regenerate `clatter.json` and `clatter_sha384.json` in memory on every run
of that crate's tests and fail if clatter's output has moved. The
go-clatter files are never regenerated here; replace them only from
upstream, recording the new commit and hashes above.
