# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.4] - 2026-12-07

One addition: SHA-384 as a fifth hash, for a policy that requires it. Nothing
existing changes, and nothing on the wire moves for any existing suite.
Requires `hiss-macros` 0.4.4, whose list of suite names gains `Sha384`.

### Added

- **SHA-384 as a hash: `hiss::noise::Sha384`.** For a policy that requires
  SHA-384. Name `SHA384`, HASHLEN 48, usable with every KEM, curve and
  cipher, in PQNoise and classical patterns. It is **not** one of the
  Noise specification's hashes, and its HASHLEN is outside the
  specification's 32 or 64: `hiss` runs the specification's functions with
  HASHLEN 48 — `h`, the chaining key and every HKDF output are 48 bytes, a
  protocol name of up to 48 bytes is padded and a longer one hashed — and
  extends the truncation rule the specification writes for 64 only: each
  cipher key is the first 32 bytes of its HKDF output. A suite over it
  interoperates only with an implementation that makes the same choices
  (`hiss::noise::hash`). `Blake2b` stays the recommendation. HMAC-SHA-384
  is `cryptoxide`'s; the requirement is unchanged. Pinned by NIST SHA-384
  digests and RFC 4231's seven HMAC-SHA-384 cases, and by frozen
  handshakes that `snow` (P-256: `N`, `IKpsk1`, `XX`) and clatter (26
  PQNoise vectors) wrote through a SHA-384 adapter written in
  `hiss-interop`, since neither ships it (`snow` driven outside the
  surface it supports); `hiss-interop` also runs both live. The
  self-generated `pqN` lock gains one vector over SHA-384, appended; no
  existing vector changed. No third-party Noise vectors over SHA-384 are
  known. Additive: no existing item changes, and nothing on the wire moves
  for any existing suite.

  `hiss-macros`: `Sha384` joins the suite names a `# Usage` walkthrough can
  respell, so a walkthrough over it compiles as a doctest instead of
  degrading to a sketch.

## [0.5.3] - 2026-12-07

A static ML-KEM key shared between handshakes (`SharedKem`), opt-in hardening
of handshake randomness (`Hedged`, `HedgedKem`), ML-DSA-87 and ML-DSA-65
signatures beside the channel, and a guide to choosing a handshake and a suite
(`docs/choosing.md`, rendered as `hiss::guide`). No documented public item is
removed, none changes type but `P256r1PublicKey::to_point` (below), and
nothing on the wire moves for any pattern hiss ships: no frozen vector
changed. Four entries under Changed can reach an existing build: the
`eccoxide` and `cryptoxide` requirements move up, to `>=0.6.0, <0.7` and
`>=0.6.9, <0.7`; the test vectors are no longer in the published package;
`noise!` refuses a classical handshake message longer than Noise allows; and
the `#[doc(hidden)]` KEM splitters, which semver does not cover and `noise!`
never misuses, refuse a one-way pattern or the wrong role at build time. Two
more change what existing code sees: `HandshakeError`'s `Crypto`,
`InvalidPublicKey` and `Io` variants and `ConfirmError` no longer repeat their
cause in their message (it is still their `source()`), and a call to
`P256r1PublicKey::to_point`, now deprecated and hidden, warns and returns
`eccoxide` 0.6's `Point`. The entries under Security withdraw statements about
the software NIST curves and, in the rustdoc, about X448 and X25519 without
default features: read them if you rely on those. Requires `hiss-macros`
0.4.3, which carries the `noise!` checks, fixes and generated documentation
listed below.

### Added

- **`SharedKem`: one static ML-KEM key shared between handshakes.**
  `hiss::provider::SharedKem<P>` wraps any `KemProvider` (such as
  `EphemeralOnly`), for ML-KEM-768 and ML-KEM-1024, and delegates every
  operation to it. A `SharedKemStatic` holds the static key once; each
  handshake gets a `SharedKemKey` handle to it from `handle()`, where it
  would otherwise take a `duplicate()`. Ephemerals stay owned by their
  handshake. Under the same randomness the messages and session ids are
  those of the inner provider. The static is wiped once, when its last
  holder (owner or handle) is dropped; a retired key stays in memory until
  every unfinished handshake that holds it completes or is dropped; the
  handle is deliberately not `Clone`, whatever the key type. KEM-only: it
  implements no Diffie–Hellman or signing trait. Additive: no existing
  item, bound or behaviour changes, and `SharedKem` needs no change to
  `hiss-macros`.
  `SECURITY.md`'s "Secret handling and zeroization" now says how long a
  reused static key stays in memory.
- **`Hedged` and `HedgedKem`: opt-in hardening of handshake
  randomness.** `hiss::provider::Hedged<E>` is a generator that mixes
  a 32-byte device seed (`HedgedSeed`) into every output of a system
  source `E`, with HKDF-SHA-512, in the shape of RFC 8937: system
  randomness that is predicted or later exposed does not reveal a
  coin while the seed is secret. `hiss::provider::HedgedKem<P>` wraps
  a `KemProvider` built on that generator, for ML-KEM-1024 and
  ML-KEM-768, and tells the generator which key each encapsulation
  coin is for. For an encapsulation made through `HedgedKem`, with
  `EphemeralOnly` as the inner provider, which draws each coin during
  the call that uses it, and with nothing else drawing from the
  generator, if the generator's whole state repeats, a coin that is
  computed again is only ever the coin of an encapsulation to the
  same recipient key; with another inner provider this is not
  established, and a coin drawn in a call made on the inner provider
  directly is not bound to a key. Off unless a caller builds its
  provider with them; the wire, the frozen vectors and `EphemeralOnly`
  are unchanged, and `Hedged` needs no change to the code `noise!`
  generates.
  Neither protects a party whose whole state repeats
  (`docs/pqnoise.md`, § Randomness: a state that repeats). Unreviewed,
  and not the paper's SEEC: the paper's theorems are not claimed for
  it. KEM only; for peers that speak classical Noise, `Hedged` is used
  directly as the provider's generator.

- **ML-DSA-87 and ML-DSA-65 signatures (FIPS 204), beside the channel.**
  `hiss::curve::mldsa` adds the markers `MlDsa87<D>` and `MlDsa65<D>`
  (`Curve` and `SigningCurve`; not suite types: the handshake never signs),
  their public keys, private keys and signatures, and the shared `Error`.
  ML-DSA-87 beside ML-KEM-1024 is the recommended pairing; ML-DSA-65 is
  offered as a choice beside ML-KEM-768; ML-DSA-44 is not offered. Pure
  ML-DSA only: no HashML-DSA, no external-μ or streaming interface, no
  expanded-key import, no hybrid or composite signatures. The FIPS 204
  context string is fixed in the type: a domain implements `MlDsaContext`,
  declared with the new `hiss::mldsa_context!` macro, which refuses an empty
  or over-255-byte context at build time, or written by hand; `NoContext` is
  the empty context, and there is no default. A key is not bound to a
  domain, and the separation is in the context's bytes, not in the type's
  name. Private keys are built from a 32-byte seed (`from_seed`, exported by
  reference with `seed`), run a pairwise consistency test, and are wiped
  on drop; they do not implement `SecretKey`, so a call site names the
  signing scheme. Verification is a method of the public key and returns
  `bool`.
- **`MlDsaSigner<R>`: software ML-DSA key generation and hedged signing.**
  `hiss::provider::MlDsaSigner` owns a caller-supplied `R: CryptoRng` behind
  a lock and implements `CryptoKeyProvider`, `SigningProvider` and their
  async mirrors for both parameter sets under every domain; it is not a
  handshake provider. Each signature draws 32 bytes from the generator (FIPS
  204's hedged variant); there is no deterministic signing in the API. If
  the generator panics during a draw, that call unwinds, and every later
  call that draws, and `into_inner`, returns `Error::GeneratorPoisoned`.
  `SigningProvider` and `SigningCurve` are unchanged. `SecretKey` now
  carries a diagnostic that points at the scheme-naming call when a key type
  does not implement it.
- **ML-DSA test vectors, in the repository.** NIST ACVP (key generation,
  pure deterministic and hedged signing, pure verification) and Project
  Wycheproof (verification and sign-from-seed) for both sets, under
  `tests/vectors/mldsa/` with their provenance, replayed by `cargo test` in
  the repository and not published with the crate; and the C2SP/CCTV
  accumulated test, whose 100-iteration values run from the published crate
  too. Five `trybuild` cases pin the ML-DSA diagnostics, and
  `tests/mldsa_heap.rs` pins the allocations of key generation, signing and
  verification and that a dropped key's seed and secret `K` are wiped.
  `cryptoxide`'s `mldsa` feature is now enabled.

- **`DatagramSend::OVERHEAD` and `DatagramRecv::OVERHEAD`.** The datagram
  halves' docs sized buffers with an `OVERHEAD` neither half defined; both
  now carry it, equal to `Transport::OVERHEAD` (the cipher's tag size), and
  the docs link to it. Additive.
- **`Debug` on the session and provider types.** `Transport`,
  `TransportSend`, `TransportRecv`, `DatagramSend` and `DatagramRecv` print
  their type name and session id; `EphemeralOnly`, `SharedKem` and `Noise`
  their type name only; on Apple targets, `AppleSecureEnclave` prints its
  keychain namespace and `apple::P256r1PrivateKey` whether it is deletable.
  None prints a key, a counter or generator state. A struct that holds one
  can now derive `Debug`. Additive. The new `SharedKemStatic`,
  `SharedKemKey`, `Hedged`, `HedgedSeed`, `HedgedKem` and `MlDsaSigner`
  print their type name only.

### Changed

- **`eccoxide` moved from `>=0.5.0, <0.5.1` to `>=0.6.0, <0.7`, and
  `cryptoxide` from `>=0.6.3, <0.7` to `>=0.6.9, <0.7`.** Each floor is the
  newest release of its crate on the day of this release: the policy for
  these two dependencies is latest-only. Consumer-visible as dependency
  requirements, not as an API change: nothing in `hiss`'s documented public
  surface moves but the return type of `P256r1PublicKey::to_point`, no type
  of either crate appears in any documented `hiss` signature (the one that
  does, `P256r1PublicKey::to_point`, is now hidden and deprecated: see
  below), and every wire byte is unchanged. No code change was needed: the
  same code builds and passes the whole suite on both X25519 backends, and
  the frozen vectors and the live `snow` and `clatter` interop pass
  unchanged. In `eccoxide` 0.6.0 the P-384 field multiplication and squaring
  are hand-written for that prime (its `p384r1` feature turns them on); the
  P-384 Wycheproof, RFC 5903 and NIST CAVP vectors pass on them. For
  `eccoxide` this comes with the security note below.

  What a consumer sees. `cryptoxide`: a lockfile holding 0.6.3 to 0.6.8 moves
  to 0.6.9; a graph in which something else admits only 0.6.x releases older
  than 0.6.9 (`=0.6.8`, for instance) no longer resolves with `hiss`.
  `eccoxide`: 0.6 is a new minor, which cargo resolves beside 0.5.x instead of
  unifying with it. The exact pin of `hiss` 0.4.3 to 0.5.2 made `eccoxide`
  0.5.1 anywhere else in a graph a resolution failure; that failure is gone,
  and a graph in which something else names `eccoxide` 0.5.x now holds two
  copies, 0.5.x for that dependent and 0.6.x for `hiss`, which no longer share
  features: code that uses an `eccoxide` 0.5 module its own requirement does
  not enable (`p256r1`, say), and compiled only because `hiss` enabled it,
  stops compiling until that requirement names the feature. The one place the
  two meet is `P256r1PublicKey::to_point`, which now returns `eccoxide` 0.6's
  `Point`: a caller that hands it to code written against `eccoxide` 0.5 stops
  compiling, and should move to `to_bytes` or `to_compressed` (or to
  `eccoxide` 0.6). `eccoxide` 0.6.0 declares `rust-version` 1.90, below
  `hiss`'s 1.97.

- **The test vectors are no longer published with the crate.**
  `tests/vectors/` (Wycheproof, NIST ACVP and CAVP, the Noise and PQNoise
  known-answer corpora) stays in the repository and is left out of the
  package, which keeps the package well under crates.io's 10 MB limit as
  corpora are added. The rest of `tests/` still ships, and `cargo test` on
  the published crate still builds and passes: each vector-driven test
  finds no vectors there, says on stderr that they are not part of the
  published crate and live in the repository, and checks nothing. To run
  the known-answer and Wycheproof tests, run `cargo test` in a clone of the
  repository. There a missing or renamed vector file is a test failure
  naming the path, never a skip: one helper, `tests/common/vectors.rs`,
  makes that decision for every vector reader. It takes a tree for a
  package only when its `Cargo.toml` starts with the generated-file header
  cargo writes into every package (and that `cargo vendor` keeps, from the
  registry or from git) and `hiss-macros/`, which the package leaves out,
  is absent; the repository meets neither condition. The vector tests that
  read their files at compile time (Wycheproof P-256, P-384, P-521 and
  AES-GCM, and NIST CAVP) now read them at run time; no test was removed
  or renamed and no assertion changed, and `tests/vector_source.rs` pins
  the helper's decision.

- **The `#[doc(hidden)]` KEM splitters check the pattern and role at
  build time, as the classical ones do.** The one that mints a `Transport`
  and the one that mints a `PendingTransport` fail to build for a one-way
  pattern; the send-only splitter fails to build for an interactive
  pattern or for the responder, the receive-only one for an interactive
  pattern or for the initiator (Noise §7.4). Before, a KEM handshake
  driven by hand could split `pqXX` into one half, or a one-way pattern
  into the wrong role's half; a one-way recipient asking for a cipher to
  send with was refused only at run time, with `FreshnessViolation`.
  `noise!` never makes those calls, so no generated API changes; like the
  classical guards, these are post-monomorphisation errors, raised by
  `cargo build`, not by `cargo check`.

- **`hiss-macros`: a structurally broken classical pattern is reported at
  the token that breaks it.** A DH token over a key not yet sent
  (`-> e, es` with no `<- s` pre-message), a re-sent `e` or `s`, or a
  pattern that never keys the cipher used to fail through the generated
  `WellFormed` assertion: an error at the pattern's name, followed by
  notes about type-level `Step` and `WalkTokens` states. `noise!` now
  checks the same structure itself and names the token, the message and
  the missing or repeated key, as it already did for PQNoise patterns; a
  never-keyed pattern is reported at its name. The same patterns are
  rejected as before, and the `WellFormed` assertion is still generated.
- **`hiss-macros`: an over-long classical handshake message now fails to
  compile.** A suite-mode `noise!` declaration for a DH pattern whose `[N]`
  payload takes a handshake message past Noise's maximum of 65535 bytes
  (Noise §3) is refused at build time, with an error at the declaration
  naming the message, as a PQNoise pattern's already was. Before, it
  compiled, and its `write_message_N` returned a message longer than a
  conformant Noise peer accepts. A declaration that compiled before and
  breaks the limit stops compiling: shrink its payload. Declarations
  within the limit, and marker-mode declarations (no suite, so no sizes),
  are unaffected. The check is in `hiss-macros`, so it ships in `hiss-macros`
  0.4.3 and reaches every `hiss` 0.5.x whose lockfile updates to it, not
  only `hiss` 0.5.3.
- **clatter's frozen PQNoise vectors cover every shared pattern over the
  Quickstart's suite.** `tests/vectors/pqnoise/clatter.json` gains twelve
  vectors, the patterns other than `pqIKpsk1` over
  `MLKEM768_ChaChaPoly_BLAKE2b`, generated by clatter 2.3.0 with hiss
  taking no part and replayed in both roles by `tests/pqnoise_kat.rs`: 52
  vectors, up from 40. The 40 earlier vectors are unchanged byte for byte.
  Test-only: the vectors are not in the published crate.

- **Error messages no longer repeat their cause.**
  `HandshakeError::Crypto`, `HandshakeError::InvalidPublicKey`,
  `HandshakeError::Io` and `ConfirmError` print their own message only
  (`crypto operation failed`, `invalid public key`, `handshake I/O error`,
  `confirmation not attempted, retry`, `peer not confirmed`); the cause is
  still their `source()`, so a reporter that walks the chain prints it once
  instead of twice. Code that looked for the cause's text in `to_string()`
  reads `source()` instead.

### Deprecated

- **`P256r1PublicKey::to_point` is deprecated and hidden from the docs.**
  It returns an `eccoxide` type, which lets a change in that dependency
  change `hiss`'s public API, as the move to `eccoxide` 0.6 in this release
  does: the `Point` it returns is now `eccoxide` 0.6's. It still works, and
  becomes private in a future 0.x minor; for the key's encoding use
  `to_bytes` or `to_compressed`.

### Fixed

- **`hiss-macros`: a `#[cfg(…)]` on a pattern gates everything `noise!`
  generates for it.** Outer attributes inside the invocation went on the
  pattern type alone, so a false `cfg` removed the type and left its
  impls and state machines behind, failing to build ("cannot find type").
  A `cfg` now goes on every generated item; every other attribute,
  `cfg_attr` included, still goes on the type alone, as the macro's
  Limitations section now says. An invocation without a `cfg` expands
  exactly as before. `tests/noise_macro_cfg.rs` builds every arm of both
  generators under a false `cfg` and runs one under a true one.
- **`hiss-macros`: a pattern or suite type named `CP` expands.** The
  generated states and constructors took their key provider as a generic
  named `CP`, which shadowed a caller's `CP` inside them. The generic is now
  `__HissCP`, the name rustdoc shows on the generated items. A generic's
  name cannot be written from outside the item, so no caller changes.

### Security

- **Security note: no constant-time claim for the software P-256, P-384 and
  P-521 backend on this release.** Releases up to 0.5.2 claimed
  constant-time secret-scalar point multiplication for software P-256, and
  0.4.3 to 0.5.2 held `eccoxide` at 0.5.0 to keep that claim: 0.5.1 replaced
  every field's modular inversion with a batched Bernstein–Yang (safegcd)
  one, and at opt-level 3 — cargo's default release profile — its compiled
  code branched on the sign of secret-derived values, 48 times per
  inversion (seen on aarch64, x86_64 and wasm32; the 0.4.3 entry below has
  the detail). This release requires `eccoxide` 0.6.0, which changes that
  inversion again; its changelog says "Safegcd: use Choice/CtSelect instead
  of hand-rolled masking". That describes its source; the source of
  0.5.1 selected with masks and read as constant-time. So the claim is
  not carried over to 0.6.0: `SECURITY.md`, the README and the rustdoc no
  longer claim constant-time P-256 scalar multiplication, and say so where
  the claim stood; no caveat was removed. `hiss` reaches the field
  inversion with the secret-derived `Z` coordinate at the end of every
  P-256 `public()`, `dh()` and ECDSA `k·G`, and with the ECDSA nonce's
  `k⁻¹`; P-384 and P-521 key agreement goes through the same `hiss` code
  and ends with the same projective-to-affine conversion.

  Who is concerned: callers of the software NIST-curve backend, that is
  `EphemeralOnly` and the software private-key types for P-256, P-384 and
  P-521. Who is not: the Secure Enclave P-256 path, which does not use
  `eccoxide` for any private-key operation. The withdrawn claim was about
  P-256 only: `hiss` made no constant-time claim for P-384 or P-521 on any
  release.

  Status: the claim stays withdrawn until `SECURITY.md` records, for a
  named `eccoxide` release, a reading of the compiled code.

- **X448, and X25519 without default features: the rustdoc no longer says
  constant-time.** Both run on `eccoxide`, and their module docs called its
  code a constant-time Montgomery ladder. That statement is not carried
  over to `eccoxide` 0.6.0 either; `SECURITY.md` never made it. With the
  `table` feature `hiss` enables, 0.6.0 also derives an X25519 public key
  through a fixed-base comb on the Edwards curve, not the ladder, so the
  X25519 docs no longer call the `eccoxide` fallback a ladder; X448's still
  say Montgomery ladder, without the adjective. X25519 under default
  features runs on `cryptoxide`; what the rustdoc says of that backend is
  unchanged, in a sentence reworded to keep it apart from `eccoxide`'s.

### Documentation

- `docs/pqnoise.md` gains § Randomness: a state that repeats, which says
  that `hiss` offers no protection to a party whose whole state repeats
  and gives measured examples (`tests/pqnoise_repeated_state.rs`);
  `SECURITY.md` says what a generator seeded once does after a fork or a restore
  and lists a generator whose state repeats, and a handshake or session that
  is copied, as out of scope, and `Transport`, `PendingTransport`,
  `Transport::vouch` and § Why `vouch` is sound say what they assume.
- `docs/pqnoise.md` gains § Randomness: hardening the generator;
  `SECURITY.md` lists the device seed among the secrets `hiss` wipes; the
  sentences that said randomness hardening "is not implemented" now say it
  is off by default; `SECURITY.md`, the README and
  `tests/vectors/wycheproof/PROVENANCE.md` list the 72 Wycheproof
  HKDF-SHA-512 vectors the generator's HKDF core is run against.
- **`Psk` docs say what a PSK must be, and what `Debug` prints.** The `psk`
  module names every pattern that takes one (`Kpsk0`, `IKpsk1`,
  `pqIKpsk1`); `Psk::from_bytes` says the bytes must be a uniformly random
  secret made at enrolment, never a constant, a password or a hash of one;
  and the type's doc no longer says `Debug` shows the hex encoding, which
  only the crate's own test build did: `Debug` prints `Psk(..)`. The
  classical ceremony example made its PSK from a constant and now generates
  it, as the post-quantum one does; both ceremony examples say why they use
  `StdRng`. The unit test that checks the test-only hex output is renamed
  to say so.
- **`examples/tcp_xx_channel.rs` runs over X25519.** The classical XX
  example ran `Noise_XX_P256_ChaChaPoly_BLAKE2b`, which a stock Noise peer
  does not speak; it now runs `Noise_XX_25519_ChaChaPoly_BLAKE2b` and says
  that with a classical peer the whole suite is the peer's.
- **`SessionId` is documented as the Noise handshake hash.** It is exactly
  `h` after the final handshake message, the value `snow` returns from
  `get_handshake_hash()`, usable as channel binding; the docs said only
  "derived from" it.
- **The `*Async` provider traits are documented as not backing a
  handshake.** The README, the crate docs, `hiss::provider` and
  `hiss::noise` offered `DhProviderAsync` and its siblings as a way to back
  a handshake; no `noise!` handshake takes them. They now say that a
  handshake takes only `DhProvider` or `KemProvider`, that a backend whose
  calls suspend must block inside those, and that `DhProviderAsync` still
  requires synchronous key generation through its supertraits.
- **ML-KEM static keys: persisting and sharing.** The `mlkem` module and
  `to_seed` say how to persist a static key (store the seed as a secret,
  rebuild it with `from_seed`, compare the public key and a digest of the
  seed pinned at enrolment), with a doctest; `duplicate()` and the module
  docs point to `SharedKem` for one copy shared by every handshake.
- **Smaller corrections.** The `hiss::noise::pattern::pq` docs say a marker
  has no constructors and is declared with `noise!`, and to start with
  `pqXX`; the handshake token `hiss::noise::Psk` says it is not the key;
  the Secure Enclave bullet in `hiss::noise` no longer says it may prompt
  for biometrics (its keys use usage-only access control); the
  architecture text no longer describes per-token methods that do not
  exist, and the wire-size text counts four tokens that carry bytes, not
  two; five `HandshakeError` variants say a `noise!` handshake never
  returns them; `CipherState` and `SymmetricState` say they cannot be keyed
  from outside hiss; `Curve::PublicKey` and `DhCurve::SharedSecret` name
  the `AsRef<[u8]>` a handshake needs; the `curve` module leads with
  ML-KEM. The mentions of `docs/pqnoise.md` in `hiss::noise` and
  `hiss::curve` are now links.
- **`docs/choosing.md` and `hiss::guide`: choosing a handshake and a
  suite.** One page that starts from `pqXX` over `MlKem768`, `ChaChaPoly`
  and `Blake2b`, and says when to move off it: a pattern per situation
  (`pqNX` and `pqXN` among them, as the README's three questions place
  them), the suite axis by axis (with a classical peer, the whole suite is
  the peer's), when to move to `MlKem1024`, how to keep and check a static
  key, the checks an application must write, the limits, and what never to
  do. It also covers `SharedKem`, the opt-in `Hedged` and `HedgedKem` (in
  the words of `SECURITY.md` and `docs/pqnoise.md`), and ML-DSA beside the
  channel, with a compiled example for each of the last two. The page is
  the documentation of an empty public module, `hiss::guide`, linked from
  the end of the Quickstart and from "Suite and breadth"; its examples run
  as that module's doctests. `tests/guide.rs` checks that it places every
  shipped pattern and that its size figures are those of `docs/pqnoise.md`,
  and `llms.txt` quotes its rules.
- **README: the suite in short, and three questions that pick a
  pattern.** "Suite and breadth" opens with a five-line summary of what to
  declare: the Quickstart's key agreement, cipher and hash, a generator the
  caller chooses, and a classical suite only for peers that speak classical
  Noise. "Which pattern?" gains three questions (do you prove who you are,
  does the peer, and do you already hold its key) that lead to a starting
  pattern among the interactive ones that need no pre-shared key, and
  advises a responder whose static key is in the Secure Enclave to prefer
  `pqXX` to `pqIK`, since every `pqIK` message 1 costs a decapsulation
  before the initiator is authenticated.
- **`llms.txt`: an index for agents** at the repository root. It links the
  guide, the security documents, the API reference and the examples; the
  only rules it states are quotes of the guide, which `tests/guide.rs`
  checks word for word, along with its length and its links.
- **`AesGcm` size figures.** A `P256`/`ChaChaPoly`/`SHA256` `IK`
  `Transport`, given for comparison, is 320 bytes, not 312.
- **The `WellFormed` examples each have a compiling twin.** Every
  pattern the docs show rejected is followed by the same type checked as a
  `Pattern` alone, which compiles, so an example cannot pass by failing for
  an unrelated reason.
- **`hiss-macros`: two generated sentences that were false in some
  patterns.** The received-`skem` bullet told every reader that "the next
  thing we send proves our static key to the peer", including the recipient
  of a one-way pattern such as `pqN`, which never sends; a one-way
  recipient's bullet now leaves that out. The classical identity hook said
  that in a pattern whose `s` precedes every DH token the key "arrives
  unencrypted", which a `psk` ahead of it (`-> psk, e, s`) makes false; the
  clause is gone, and the `s` bullet, which derives the keying from the
  tokens, is where the docs say how the key travels.
- **`hiss-macros`: `verify` is listed among the generated parameter
  names**, beside `message`, `payload`, `psk` and the rest: a constant
  named `verify` in scope at the invocation breaks the expansion, as one of
  those names does. The mentions of `docs/pqnoise.md` in the docs `noise!`
  generates for a PQNoise pattern, and in the macro's own docs, are now
  links.
- **`hiss-macros`: the staged PQNoise walkthrough shows the trust
  decision.** In the `# Usage` example of a staged first read (`pqIK`,
  `pqIKpsk1`), `accept_peer` is now called on the claim
  `read_message_1_intro` returns, between the intro and `complete()`, as
  the classical staged example already did. Its PSK still goes to
  `complete()`.
- **`hiss-macros`: a one-way walkthrough seals or opens a record.** The
  `# Usage` example of a one-way role (`N`, `K`, `Kpsk0`, `X`, `pqN`) now
  calls `encrypt` on the sender's `TransportSend`, with the buffer size it
  needs, and `decrypt` on the recipient's `TransportRecv`; it ended at
  binding the half. The `pqIKpsk1` example on `hiss::noise!` carries an
  8-byte message-1 payload, read as `Claimed` and released with `vouch`
  after `confirm`.
- **README and crate docs.** "When you get it wrong" shows the error
  `noise!` emits for a pattern that never keys the cipher, pinned by
  `tests/ui_dh/structure_never_keyed.stderr`, and the test table's counts
  are current. The docs.rs security posture gains the README's ML-KEM
  bullet. `hiss::curve` no longer says that Secure Enclave ECDH runs in
  hardware: handshake ephemerals are software `SecKey`s.
- **`docs/CONTRIBUTING-suites.md`: extending the suite.** A checklist for
  adding a curve, an ML-KEM or ML-DSA parameter set, a cipher, a hash or a
  built-in pattern, naming every file to touch and marking each step gated (a
  test fails when it is forgotten) or silent (a reviewer checks it), and the
  naming convention for new public items, with the existing exceptions.
  `tests/contributing.rs` fails if a path, test or constant it names stops
  existing.
- **`# Errors` sections on the record and provider methods.**
  `Transport::send`, `receive` and `rekey`, the split and one-way halves'
  `encrypt`, `decrypt` and `rekey`, `PendingTransport::send`,
  `DatagramSend::encrypt_next`, and every method of `CryptoKeyProvider`,
  `DhProvider`, `SigningProvider`, `KemProvider`, their async mirrors and
  `ProviderExt` say which errors they return and when.
- **README and `SECURITY.md`: choosing a pattern, and keeping a key.** The
  README's "Which pattern?" gains a `pqKK` row, for peers that exchanged
  public keys in advance; says that a `pqIKpsk1` responder looks the PSK
  up by the initiator's claimed key, that one PSK shared by every device
  lets any holder in under a key of its own, and that the PSK does not hide
  the initiator's key; and says that in the patterns whose message 1 starts
  with `skem` every message 1 costs the responder a static-key
  decapsulation, so an exposed server rate-limits it or prefers `pqXX`.
  `SECURITY.md`'s "Which pattern" says the same. The README also says when
  to use `MlKem1024`; that with a classical peer the whole suite is the
  peer's, with the wire names mapped to the suite types; that a classical
  "proven" peer is not a trusted one; how to persist a static ML-KEM key;
  that `SharedKem` keeps one copy of a reused one; and that `session_id()`
  is the handshake hash. Its testing table gains the ML-KEM primitive
  vectors and the `Hedged` generator's locks, its security section the
  ML-KEM key checks, and both files give the clatter corpus as 52 vectors.
  The README's `duplicate()` example and the `hiss-macros` README's example
  gain their `use` lines. The MSRV section no longer names the current
  stable.
- **Crate docs, `Transport` and `hiss::provider` catch up.** The crate docs
  say when to use `MlKem1024`, and to use `X25519` with a classical peer
  unless it requires another curve; that a pattern marker cannot run a
  handshake (declare the pattern with `noise!`; start with `pqXX`); how to
  persist a static ML-KEM key, and that `SharedKem` keeps one copy of a
  reused one; that `psk` serves `pqIKpsk1` too; and that clatter's frozen
  vectors pin the Quickstart's suite for every pattern the two share. They
  no longer justify `Blake2b` by a crate-internal helper, nor say it is
  pinned as a primitive against a standard, which it is not. The `noise!` page
  links its Syntax and What is generated sections, and its wrong-length
  example has a compiling twin. `Transport::rekey` says to rekey only with
  no record in flight, or else to split the transport and rekey each
  direction after a record count the protocol fixes; the `session_id()`
  methods say they return the handshake hash. The provider `PrivateKey`
  doc covers ML-KEM keys, and `EphemeralOnly` points to `hiss-apple` for
  Secure Enclave custody of static ML-KEM keys. The mentions of
  `docs/pqnoise.md` in `Transport`, `Transport::vouch` and
  `PendingTransport` are now links.

## [0.5.2] - 2026-12-06

Documentation: `SECURITY.md` and the type-level examples lead with the
PQNoise handshakes. No API or wire change. Released with `hiss-macros`
0.4.2, in which only a source comment changes.

### Documentation

- **SECURITY.md leads with the post-quantum handshakes.** The Scope table
  lists the PQNoise patterns and ML-KEM first; the PQNoise section comes
  before the classical per-pattern table and gives pattern advice
  starting from `pqXX`, with a per-pattern table of who is proven when,
  which side completes pending, which payloads are `Claimed` and which
  have weak or no forward secrecy (from `docs/pqnoise.md`). The trust-store
  check points to `examples/tcp_pqxx_channel.rs` first. The classical
  material is unchanged in substance and labelled as the suites for peers
  that speak classical Noise; no caveat or limitation was removed.
- **Post-quantum rustdoc examples.** The `Transport` example is now `pqIK`
  over `MlKem768` / `ChaChaPoly` / `Blake2b`, with the responder's
  `confirm`; the examples for `noise_message_size!`, `PatternFamily`,
  `WellFormed` and the pattern encoding in `hiss::noise` use PQNoise
  patterns too. Examples whose subject is classical (a classical pattern's
  wire name, the classical `IKpsk1` ceremony, the P-256 Secure Enclave
  provider, the Diffie–Hellman token rules) stay classical and say so.
  The `XX` pattern's page describes it as classical Noise's interactive,
  mutually-authenticated handshake. Documentation only: no API or wire
  change.

## [0.5.1] - 2026-12-05

Documentation and examples: the README, the crate documentation, the
Quickstart and the examples lead with the PQNoise handshakes. No API or wire
change. Released with `hiss-macros` 0.4.1, whose `noise!` documentation
changes the same way.

### Added

- **Two post-quantum socket examples.** `examples/tcp_pqxx_channel.rs` runs
  `pqXX` over ML-KEM-768 on a localhost TCP socket (tokio), framing each
  handshake message by its compile-time size; the responder `confirm`s the
  initiator on its first transport record. `examples/tcp_pqikpsk1_ceremony.rs`
  runs a `pqIKpsk1` enrolment ceremony (std), choosing the PSK by the
  identity the device claims and confirming the device on its first record.
- PQNoise round trips of all fourteen patterns over a ninth suite,
  `MlKem768` / `ChaChaPoly` / `Blake2b`, the Quickstart's.

### Documentation

- **Post-quantum first.** The README and the crate documentation lead with
  the PQNoise handshakes: the Quickstart is now `pqXX` over `MlKem768` /
  `ChaChaPoly` / `Blake2b`, with the responder's `PendingTransport` confirmed
  by the initiator's first record; "Supported suite" recommends ML-KEM and
  "Which pattern?" starts from `pqXX`. The README and the crate
  documentation each link NIST's statement of December 3, 2026, as the
  reason. The classical patterns and curves (X25519, X448, P-256, P-384,
  P-521) are unchanged and still documented, as the suites for peers that
  speak classical Noise. `examples/quickstart.rs` is the new
  Quickstart; `tcp_xx_channel.rs` and `tcp_ikpsk1_ceremony.rs` are labelled
  as the classical counterparts.
- The `noise!` documentation (the `hiss::noise!` re-export and
  `hiss-macros`), the `hiss-macros` README and the `hiss::noise` module docs
  lead with PQNoise examples.
- Package metadata: the description names the post-quantum handshakes;
  keywords `post-quantum`, `ml-kem` and `pqnoise` replace `secure-enclave`,
  `x25519` and `keychain`.
- `scripts/downstream-build.sh` follows the Quickstart to `pqXX`, keeps the
  classical `XX` walkthrough compiled and grepped as an arm of its own, and
  executes a classical `XX` over X25519 beside the Quickstart, so the
  `default-features = false` consumer still runs the eccoxide X25519
  backend.

## [0.5.0] - 2026-12-05

PQNoise handshakes over ML-KEM-768 and ML-KEM-1024, P-384 and P-521 as Noise
DH curves, and stricter checks on custom patterns. Upgrading from 0.4.x: the
six breaking changes are the first six entries under Changed — one-way
patterns complete into `TransportSend` / `TransportRecv`, `Protocol::Curve` is
bounded by `Curve`, `DatagramRecv::decrypt_at` reports a datagram claiming
counter `u64::MAX` as `DecryptionFailed`, and `noise!` rejects custom patterns
that break Noise §7.1, §7.3 rule 4 or §9.3, write the responder's pre-message
first, or give a DH pattern a `pq` name. Nothing on the wire moves for any
pattern hiss ships: the frozen vectors are unchanged. Requires `hiss-macros`
0.4.0, which generates the new API (it calls `#[doc(hidden)]` support
functions new in this release) and, like `hiss` since 0.4.3, declares
`rust-version` 1.97.

### Added

- **P-384 and P-521 as Noise DH curves: `hiss::noise::P384` and
  `hiss::noise::P521`.** Their protocol-name tokens are `P384` and `P521` —
  unofficial registry names like `P256`, not curves in the Noise
  specification. Both are DH-only (`Curve` + `DhCurve`, no `SigningCurve`),
  software-only through `EphemeralOnly` (the Secure Enclave is P-256-only),
  and usable in any `noise!` suite. New modules `curve::p384` and
  `curve::p521` hold the marker, an error enum, a public key —
  `P384r1PublicKey` / `P521r1PublicKey`, 97 / 133 bytes of uncompressed SEC1
  on the wire, with the 49 / 67-byte compressed form also accepted and used
  as the `Packed` form — and a private key — `P384r1PrivateKey` /
  `P521r1PrivateKey`, the 48 / 66-byte big-endian scalar, zeroized on drop,
  redacted `Debug`, not `Clone`. `DHLEN` is 48 and 66: the big-endian
  x-coordinate of the shared point, as for P-256. Both run on the same
  crate-private layer as P-256's key agreement, over `eccoxide`'s
  `secp384r1` and `secp521r1`; its `p384r1` and `p521r1` features are now
  enabled, and the version requirement is unchanged.

  One deliberate difference from P-256: the input to the new public keys'
  `from_bytes` must be exactly one encoding long (uncompressed or
  compressed); trailing bytes are rejected as `InvalidPublicKeyLength`,
  where P-256's `from_bytes` ignores them.

  Pinned by RFC 5903 §8.2 and §8.3, by the Wycheproof ECDH corpora for
  `secp384r1` (790 vectors) and `secp521r1` (661), and by all 25 NIST CAVP
  ECC CDH vectors for each curve, vendored under `tests/vectors/cavp/`.
  Above the primitive there is no second source: no other Noise implementation
  is known to speak these curves, so the handshakes are tested
  `hiss` ↔ `hiss`, plus a small regression lock of `hiss`'s own output
  that holds the wire format still and proves no conformance.

  `hiss-macros`: `P384` and `P521` join the suite names a `# Usage`
  walkthrough can respell, so a walkthrough over either compiles as a
  doctest instead of degrading to a sketch.

- **ML-KEM-768 and ML-KEM-1024 (FIPS 203) as a key-encapsulation layer:
  `hiss::curve::mlkem`.** The key-encapsulation mechanisms of the PQNoise
  handshakes below. New items:
  - the markers `MlKem768` and `MlKem1024` (`Curve` + the new `KemCurve`
    trait; name tokens `MLKEM768` and `MLKEM1024`, which are not part of the
    Noise specification);
  - `KemCurve` in `hiss::curve` (sealed: implemented only by the two
    markers), carrying the ciphertext and shared-secret
    types and sizes, and documenting what a KEM must provide: decapsulation
    binds the shared secret to the decapsulator's key pair, so that the same
    ciphertext decapsulates to different secrets under independently
    generated key pairs, including when it is rejected (key pairs imported
    from seeds that share a half are not independent);
  - `KemProvider` in `hiss::provider` (`encapsulate`, `decapsulate`),
    implemented by `EphemeralOnly` for both parameter sets, which also gains
    key generation for them;
  - per parameter set, a public key (`MlKem768PublicKey` /
    `MlKem1024PublicKey`: 1184 / 1568 bytes, on the heap; `from_bytes`
    applies the FIPS 203 §7.2 length and modulus checks), a ciphertext
    (`MlKem768Ciphertext` / `MlKem1024Ciphertext`: 1088 / 1568 bytes, checked
    by length only) and a private key (`MlKem768PrivateKey` /
    `MlKem1024PrivateKey`), stored and exported as its 64-byte seed `d ‖ z`
    (`from_seed`, `to_seed`), expanded once into a decapsulation key, checked
    by a pairwise consistency test when generated as a static key or
    imported, zeroized on drop, redacted `Debug`, not `Clone`. An expanded
    decapsulation key cannot be imported. The shared secret is the existing
    `SharedSecret<32>`;
  - `duplicate()` on both private keys, for reusing one long-lived static
    across handshakes, each of which consumes its static by value: a second
    key object for the same key pair, its seed and expanded key copied from
    the original's heap allocation straight into one of its own, wiped on
    its own drop. It expands nothing, does not rerun the pairwise
    consistency test and draws nothing, where re-importing with `from_seed`
    would do the first two on every handshake.

  `cryptoxide`'s `mlkem` feature is now enabled; the version requirement is
  unchanged. Pinned by Project Wycheproof and NIST ACVP vectors vendored under
  `tests/vectors/mlkem/`: 1097 Wycheproof and 220 ACVP vectors replayed through
  `hiss`'s API (the Wycheproof files' other 40 cases are wrong-length private keys,
  which the fixed-size seed cannot express).

- **PQNoise handshakes over ML-KEM.** `noise!` gains two tokens, `ekem`
  (encapsulate to the recipient's ephemeral) and `skem` (to its static), and
  an explicit wire name, `pub PqIK as "pqIK"<MlKem768, ChaChaPoly, Sha256>
  { … }`. A KEM pattern's suite names `MlKem768` or `MlKem1024`; protocol
  names have the form `Noise_pqIK_MLKEM768_ChaChaPoly_SHA256`, an unofficial
  convention shared with clatter. Fourteen markers ship in the new
  `hiss::noise::pattern::pq`: the thirteen patterns of the PQNoise paper
  (pqN, pqNN, pqNK, pqNX, pqKN, pqKK, pqKX, pqXN, pqXK, pqXX, pqIN, pqIK,
  pqIX) and `pqIKpsk1`, which the paper does not define. There is no
  PQNoise K, X or Kpsk0. The wire format — clatter 2.3.0's token
  processing, which differs from the paper's pseudocode — the validity
  rules, message sizes and per-pattern properties are specified in the new
  `docs/pqnoise.md`, which ships in the package.

  `noise!` checks KEM patterns against rules of its own: each `ekem`/`skem`
  has a target, each party sends its `e` and its `s` at most once, one
  `ekem` per ephemeral, every static is challenged by a later `skem`,
  tokens in the order `ekem`, `skem`, `e`/`s`, messages alternate, each
  message of a suite at most 65535 bytes, a wire name of `pq` followed by an
  uppercase letter (`pqIK`; not `pq0` or `pqpq…`) — and, for a name hiss
  ships, that pattern's tokens — and
  **own freshness**: a party never encrypts — an `s`, an `skem` ciphertext,
  a payload, transport data — before it has mixed fresh key material of its
  own. Errors point at the offending token, except two that concern the
  whole pattern: own freshness at `Split` (reported at the pattern name)
  and the size cap (a compile-time assertion naming the message). The
  own-freshness rule is hiss's strengthening of Noise §7.3 rule 4 for KEMs;
  it is checked again at run time, so a handshake driven by hand fails with
  the new `HandshakeError::FreshnessViolation` instead of encrypting.

  Authentication in PQNoise is deferred, and the generated API says so:
  - a role that finishes before its peer has proven its static key
    completes into the new `PendingTransport`, which can `send`, exposes the
    peer's key only as `claimed_static()`, and becomes a `Transport` through
    `confirm(record, out)` on the peer's first record (`ConfirmError` hands
    the state back on a too-small buffer and is terminal otherwise), or
    through `into_unverified()` — the supported path for an application that
    confirms the peer itself, for example in datagram mode
    (`into_unverified()`, then `into_datagram()` /
    `into_datagram_with_epoch()`), where the first record from the peer that
    opens, at any counter and with any associated data, is the same proof
    and the application releases `Claimed` values itself;
  - payloads read from a peer not yet proven, and the peer key an identity
    hook or PSK lookup sees, are wrapped in the new `Claimed<T>`;
    `Transport::vouch` releases one, and only for a claim of the same
    handshake (else the new `HandshakeError::UnrelatedClaim`);
  - the one-way `pqN` gives its sender a `TransportSend` and its recipient a
    `TransportRecv`;
  - a first message ending in an `s` (or `s, psk`) that follows an `skem`
    (pqIK, pqIKpsk1) can be read in two calls: `read_message_1_intro` pays
    the static-key decapsulation and returns the `Claimed` static with an
    owned `…ResponderMsg1Intro` mid-state, whose `complete` (taking
    pqIKpsk1's PSK) returns what the one-shot read returns;
    `MSG1_INTRO_TAIL` for those patterns.

  An error from the KEM provider — decapsulation while reading,
  encapsulation while writing — is `HandshakeError::Crypto` with the
  provider's error as its source; a rejected ciphertext is not an error and
  surfaces as the next failed tag (`DecryptionFailed`). Also new: the
  `Ekem`/`Skem` arms of `noise_message_size!`; `Noise::CIPHERTEXT_SIZE` for
  KEM suites; the
  `Dh`/`Kem` family markers and the sealed `CurveFamily` trait in
  `hiss::curve`; `KemCurve`, `MlKem768`, `MlKem1024`, `Claimed`,
  `PendingTransport` and `ConfirmError` re-exported from `hiss::noise`.
  Randomness hardening (the paper's SEEC) is not implemented: without it a
  predictable RNG costs authentication as well as confidentiality.

  Tested by round trips of every pattern over eight suites, tamper sweeps,
  replay tests for every interactive pattern, the run-time guard driven by
  hand, and compile-fail tests for every rule. There are no standard test
  vectors for PQNoise; the wire bytes are pinned against clatter 2.3.0 (see
  "PQNoise wire bytes pinned against clatter 2.3.0" below).

  `hiss-macros`: a KEM pattern's type gets a `# Usage` walkthrough per role,
  compiled as a doctest in the consumer's crate like the classical ones: it
  shows a pre-known peer static as `claimed_static()`, identity hooks and PSK
  lookups over `Claimed` keys, a pending side's `confirm` on the peer's first
  record, `vouch` releasing `Claimed` payloads, and the one-way halves bound
  by type; a pattern with the staged message-1 read gets a third, staged
  walkthrough. Its docs say, per reading role, where a `Claimed` payload is
  released — on the `Transport` the handshake completes into or the one
  `confirm` returns, before any `split` or `into_datagram`. `MlKem768` and
  `MlKem1024` join the suite names it can respell.

  A handshake state also records, at run time, whether the peer's static is
  confirmed (an `skem` sent to it, then a message from the peer that
  verified), and forgets both when the peer's static is replaced. The
  `#[doc(hidden)]` support function that mints a `Transport` refuses with the
  new `HandshakeError::UnconfirmedPeer` while it is not confirmed, and the one
  that mints a `PendingTransport` refuses when no `skem` was sent to that
  static, so a handshake driven by hand cannot produce a transport whose
  `vouch` releases claims from an unproven peer. `noise!` never reaches the
  error: it gives such a role a `PendingTransport`.

- **`PatternFamily` and `FamilyOf<P>` are public** (`hiss::noise`): a
  pattern's key-agreement family, `Dh` or `Kem`, as a trait and its alias.
  They are what `Protocol::Curve` is bounded by, and what a generic
  `Protocol` impl with a fixed curve names (see the `Protocol` entry under
  Changed).

- **Benchmarks** in `benches/noise.rs`: N, IK and XX handshakes over P-384
  and P-521, and pqN, pqIK and pqXX over ML-KEM-768 and ML-KEM-1024.

- **PQNoise wire bytes pinned against clatter 2.3.0.** A new known-answer
  test, `tests/pqnoise_kat.rs`, replays in both roles 40 frozen vectors that
  clatter 2.3.0 (a third-party implementation, over RustCrypto's `ml-kem`)
  generated with hiss taking no part — the thirteen patterns hiss shares
  with clatter over `MLKEM768_ChaChaPoly_SHA256` and
  `MLKEM1024_AESGCM_SHA512`, and `pqIKpsk1` over all sixteen suites —
  checking every coin's order and length and every coin value that reaches
  the transcript, every handshake message, payload, the handshake hash and
  four transport records, and pins each seed's `z` by a known decapsulation
  result. It also replays go-clatter's two published plain-PQNoise vectors
  (`pqIK`, `pqXX`), vendored with their licence. `pqN`, which clatter does not
  implement, gets a lock of hiss's own output and a tamper sweep. This is
  agreement with one implementation, not conformance: there is no PQNoise
  standard. Provenance and regeneration:
  `tests/vectors/pqnoise/PROVENANCE.md`. Also new:
  `tests/pqnoise_forward_secrecy.rs`, which checks each claim of the
  forward-secrecy table in `docs/pqnoise.md` and which first-message
  payloads travel in clear. `hiss-interop` gains live interop with clatter
  (13 patterns × 16 suites × both roles), the corpus generators and a
  hiss-vs-clatter PQNoise handshake bench (`benches/pq_comparison.rs`);
  hiss's own tests do not link clatter.

- Repository: add `hiss-apple/`, an Apple-platform companion crate which
  holds Secure Enclave custody of static ML-KEM keys, excluded from the
  workspace and from the hiss package. It is a separate crate from `hiss`,
  with its own version numbers and its own changelog
  (`hiss-apple/CHANGELOG.md`). The `hiss` crate itself is unchanged.

### Changed

- **Breaking: `Protocol::Curve` is bounded by `Curve`, not `DhCurve`.** A
  protocol's curve is now any `Curve` of the pattern's family: `Noise<P, Cu,
  Ci, H>` implements `Protocol` only when the curve's family (`Dh` or `Kem`,
  through the sealed `CurveFamily`) matches the pattern's, so a DH pattern
  still needs a `DhCurve` and a KEM pattern a `KemCurve`, and mixing them is
  a compile error. Three kinds of generic code break. Code generic over
  `P: Protocol` that relied on `P::Curve: DhCurve` must now state that bound
  itself (`where P::Curve: DhCurve`). Code generic over the *pattern* — for
  example `fn f<P: WellFormed>(t: &Transport<Noise<P, X25519, ChaChaPoly,
  Sha256>>)` — no longer proves `Noise<P, …>: Protocol` from the pattern
  bound alone: add `where Noise<P, X25519, ChaChaPoly, Sha256>: Protocol`
  (or the same over generic curve, cipher and hash). A user type that
  implements `Protocol` generically over the pattern with a fixed curve —
  `impl<P: WellFormed> Protocol for Wrap<P> { type Curve = X25519; … }` —
  also breaks: the compiler cannot see that `X25519` suits every
  `P: WellFormed`. Bound it by the pattern's family, which the impl then
  covers exactly: `impl<P: WellFormed> Protocol for Wrap<P> where X25519:
  CurveFamily<FamilyOf<P>> { … }` (`hiss::curve::CurveFamily`,
  `hiss::noise::FamilyOf`). `Pattern` gains the
  bound `Messages: MessagesFamily` (it is not meant to be implemented by
  hand); `Noise`'s `DHLEN` is now only defined for DH curves, its other
  constants for any curve. The type-level token-size machinery
  (`WireSize` for the DH tokens) is bounded by `DhCurve`.

- **Breaking, small: `noise!` rejects a DH pattern whose wire name starts
  with `pq`**, the prefix that marks a PQNoise pattern.

- **Breaking: one-way patterns complete into one-way transports.** The
  sender of N, K, Kpsk0, X — and of any one-message `noise!` pattern —
  now gets a send-only `TransportSend` from its `write_message_1`, and the
  recipient a receive-only `TransportRecv` from its `read_message_1` (for X,
  also from the staged read's `complete()`), instead of a full `Transport`
  each. Noise §7.4 says the recipient of a one-way
  pattern must not send; before, it could, and a reply was encrypted under
  keys the sender alone chose, so a replayed message 1 made the recipient
  reuse key and nonce. Migration: the sender calls `encrypt` instead of
  `send`, the recipient `decrypt` instead of `receive`; `session_id`,
  `remote_static`, `local_ephemeral`, `remote_ephemeral` and `rekey` are on
  both halves as before. Code that names the type changes `Transport<N>` to
  `TransportSend<N>` or `TransportRecv<N>`. There is no `split`, datagram
  mode or `vouch` on a half; a recipient that sent anything has no
  replacement — it was the bug. The frozen vectors are unchanged. Among the
  `#[doc(hidden)]` support functions, the one that splits a classical
  handshake into a full `Transport` now fails to build for a one-way
  pattern, and the classical one-way splitters fail to build for an
  interactive pattern or the wrong role (the send-only half for anything but
  the initiator, the receive-only half for anything but the responder);
  these are post-monomorphisation errors, raised by `cargo build`, not by
  `cargo check`. Beyond that they take the caller's role on trust, as every
  hidden support function does: the handshake state does not record which
  side drove it, so a recipient driven by hand that names the sender's role
  still gets the sender's cipher. It is the generated API that gives a
  one-way recipient no send cipher.

- **Breaking for custom patterns: `noise!` enforces Noise §7.1, §7.3 rule 4
  and §9.3.** A DH pattern whose handshake messages do not alternate
  starting with the initiator — a first message written `<-`, or two
  consecutive messages in the same direction — is rejected at the first
  message out of turn (§7.1: "The first actual handshake message is sent from
  the initiator to the responder. The next message is sent from the
  responder, the next from the initiator, and so on in alternating
  fashion."), as a PQNoise pattern is; before, it compiled. The
  one-way transports above, and the generated `# Usage` walkthroughs, take
  the initiator to be the party that sends first. A DH pattern is also
  rejected, at the token where it happens, if a party would encrypt after a
  DH with its own static key without having performed the matching DH with
  its ephemeral (rule 4: "After performing a DH between a remote public key
  (either static or ephemeral) and the local static key, the local party
  must not call ENCRYPT() unless it has also performed a DH between its
  local ephemeral key and the remote public key."), or, in a pattern with
  a `psk`, would send encrypted data before it has sent an `e` (§9.3: "A
  party may not send any encrypted data after it processes a "psk" token
  unless it has previously sent an ephemeral public key (an "e" token),
  either before or after the "psk" token."). Encrypting covers an `s`,
  every payload of a keyed message (an empty one included), and transport
  sends; a one-way recipient sends none. Every pattern hiss ships passes
  all three. Before, a pattern breaking rule 4 or §9.3 compiled and its
  victim could reuse key and nonce under a replayed message.
  Migration: add the token the diagnostic names; write a pattern spelled
  Bob-initiated in canonical form (Noise §7.2: reverse the arrows and swap
  `es` with `se`), so the party that sends first is the initiator.

- **Breaking for custom patterns: the initiator's pre-message is written
  first.** A custom pattern, DH or PQNoise, that writes the responder's
  pre-message (`<- s`) above the initiator's (`-> s`) is rejected at the
  `->` line. Noise §7.1: "If both parties have a pre-message, the
  initiator's is listed first, and hashed first." The generated constructors
  hash pre-message keys in the order written, so before, such a pattern
  compiled and hashed the responder's key first: a handshake that agrees
  with itself and with no other implementation of the same pattern. No
  pattern hiss ships is written that way.
  Migration: swap the two lines. The handshake hash changes with them, so
  both ends of such a pattern must move together.

- **Breaking, small: `DatagramRecv::decrypt_at` reports a datagram claiming
  counter `u64::MAX` as `DecryptionFailed`, not `NonceOverflow`.** On the
  receive side the counter is the datagram's: its sender, or anyone forging
  one, writes it. Reported as `NonceOverflow`, whose message said the
  session had to be rekeyed, it invited a consumer to treat a forged header
  as local nonce exhaustion and tear the session down. `NonceOverflow` now
  comes only from this side's own counter (a send, or an in-order receive),
  and its message reads "nonce counter exhausted — start a new session":
  `rekey` changes the key, not the counter. Both datagram halves, plain and
  epoch-ratcheting. The record is still refused before any key is used.
  Migration: code that matched `NonceOverflow` from `decrypt_at` drops that
  arm; the datagram arrives as `DecryptionFailed`, to be dropped like any
  other that does not open.

- **`HandshakeError` gains `FreshnessViolation`, `UnrelatedClaim` and
  `UnconfirmedPeer`** (additive: the enum is `#[non_exhaustive]`).

- **Generated payload docs say when a payload's encryption is public.** In a
  pattern with a `psk`, every `e` keys the cipher, so a payload after the
  first `e` but before any DH, KEM secret or the PSK was documented as
  encrypted and authenticated — it is under a key anyone can compute from the
  public ephemeral and the protocol name. The generated docs now call such a
  payload what it is: cleartext, unauthenticated until a later token. No
  shipped pattern has one; the wire is unchanged. The bullet for an `s` token
  says the same of the static key it carries (and, before any key, that it
  travels in the clear).

- **Generated docs say what reading a peer's static proves.** Every
  generated read that reveals the peer's `s` — its method docs and the
  `# Usage` walkthrough — now states, from the pattern's tokens, what a
  completed read proves about that key (Noise §7.7): that the peer holds it
  (a DH between it and the reader's ephemeral in the same message); only
  `ss`, which anyone holding the reader's own static private key (and the
  PSK, if one is mixed) can forge, and which can be replayed on a first
  message; or nothing yet (then any static can be sent by an active
  attacker — one who knows the PSK, if one is mixed). It also says when the
  peer proves more — a later handshake message or its first transport
  message — or that the handshake never does. The staged mid-state's
  `claimed_static` docs now say that `complete` adds only the `ss` evidence.
  Before, the walkthrough said completing such a read proves the peer holds
  a static key, which is false for the IN and IX responders and
  overstated for IK, IKpsk1 and X. `Transport::remote_static`'s docs are
  corrected the same way. A classical one-way walkthrough now binds
  `TransportSend` / `TransportRecv` by type, like the PQNoise one.

- **Generated code no longer depends on the caller's names.** `noise!`'s
  expansion names `Ok` and `debug_assert_eq!` by absolute path and prefixes
  its local bindings with `__hiss_`, so a consumer module with a constant,
  unit struct or macro called `Ok`, `cursor`, `n`, `buf`, `tail`, `next`,
  `inner`, … now compiles. Parameter names (`message`, `payload`, `psk`,
  `static_key`, `verify`) are unchanged; the `noise!` docs gain a
  "Limitations" section saying a lowercase `const` of one of those names, a
  crate renamed away from `hiss`, and two `psk` tokens in one message are
  not supported.

- **A larger `Curve` public key now fits in a handshake.** The stack buffer a
  remote static key is decrypted into grew from 128 to 160 bytes, so a
  `Curve` whose `PUBLIC_KEY_SIZE` plus its cipher's `TAG_SIZE` is at most 160
  — up to 144 bytes with a 16-byte-tag cipher, as both built-in ones are —
  now compiles in a pattern that receives a static key. Before, the bound on
  that sum was 128.

- **P-256's key-agreement code now runs on a shared, crate-private SEC 2
  layer.** Private-key storage and its wipe, decoding and range check, key
  generation by rejection sampling, public-key derivation, ECDH with identity
  rejection, and SEC1 public-key parsing and encoding moved out of
  `curve::p256` into a crate-private generic layer over `eccoxide`, which
  `P256r1PrivateKey` and `P256r1PublicKey` delegate to. Nothing public
  changes: the same items, signatures, trait impls, error variants and wire
  bytes; `generate` draws the same RNG bytes and accepts the same
  candidates, so the frozen Noise vectors are untouched. ECDSA signing and
  verification and the Secure Enclave code are not part of the move.

- **Two internal hygiene tightenings.** `public` and `dh` now decode the
  private scalar into a single slot that is volatile-wiped when the operation
  returns; before, that value and a moved copy of it were not wiped. Values
  `eccoxide` creates internally are still not wiped. And `generate` samples
  straight into the key's own storage, so when it gives up after its retry
  budget the last rejected candidate is wiped with it rather than left in a
  local.

- **The `hiss-macros` package carries its licence texts.** `LICENSE-MIT` and
  `LICENSE-APACHE` are now part of the published crate, as they are of
  `hiss`.

### Documentation

- **`decrypt_at` lists its errors, and says none of them is about the
  session.** Every input but the output buffer comes off the wire, so a
  datagram that fails is dropped and the receive half carries on; the
  `DatagramRecv` and `PendingTransport::into_unverified` docs say the same.

- **What `MAX_EPOCH_JUMP` costs in lost records.** Its docs said a peer that
  far ahead means at least one whole epoch went unheard. It is at least
  `MAX_EPOCH_JUMP` whole epochs with nothing opened — from
  `MAX_EPOCH_JUMP × epoch_size` consecutive lost records, and
  `(MAX_EPOCH_JUMP + 1) × epoch_size` before the first record opens — after
  which nothing that direction sends later opens, short of a delayed record
  from one of the skipped epochs. `into_datagram_with_epoch` now says that
  `epoch_size` sets this loss tolerance.

- **`Claimed` is a label, not a single-use token.** Its docs now say that it
  is `Clone` and `Copy` when its value is, that a copy is vouched for only by
  the transport that vouches for the original, and that a refused `vouch`
  leaves `into_unverified` on a kept copy available; `Transport::vouch` says
  the same. They also name the one place a peer's static leaves the wrapper
  without a call on `Claimed`: `remote_static()` after
  `PendingTransport::into_unverified`.

- **Sharing one static key between handshakes.**
  `CryptoKeyProvider::PrivateKey` and the ML-KEM private-key types now say
  that a provider's key type may be a handle onto a shared key, such as an
  `Arc`, what such a handle must be able to do, and that the key behind it
  is wiped when its last handle is dropped.

## [0.4.3] - 2026-12-04

### Changed

- **MSRV raised from 1.96 to 1.97**, for `hiss` and `hiss-macros`. This is the
  `stable − 3` policy applied with stable at 1.100, not a response to any
  language feature: nothing in either crate needs 1.97, and both still built
  on 1.96 before the change. A consumer on 1.96 now gets cargo's
  `rust-version` error instead of a build. `hiss-macros` is not re-released
  for this: its only change is that one manifest line, so the published
  0.3.3, which `hiss` 0.4.3 still requires, goes on declaring 1.96.

- **`eccoxide` moved from `>=0.4.3, <0.5` to `>=0.5.0, <0.5.1` — one release, and
  deliberately not the latest.** Consumer-visible as a dependency requirement,
  not as an API change: nothing in `hiss`'s public surface moves, no `eccoxide`
  type appears in any `hiss` signature, and every wire byte is unchanged. No
  source change was needed either — the same code builds and passes the whole
  suite on both X25519 backends against 0.4.3, 0.5.0 and 0.5.1.

  Why not 0.5.1: it replaced every field's modular inversion with a batched
  Bernstein–Yang (safegcd) one. The source selects with masks and reads as
  constant-time, but at opt-level 3 — cargo's default release profile — the
  compiled `mp::safegcd::update_acc` branches on the sign of secret-derived
  values, 48 times per inversion; seen on aarch64, x86_64 and wasm32, on rustc
  1.96 and 1.100, and absent at opt-levels 1, 2, `s` and `z`. `hiss` would
  reach it with the secret-derived `Z` coordinate at the end of every P-256
  `public()`, `dh()` and ECDSA `k·G`, and with the ECDSA nonce's `k⁻¹`. The
  first has no `hiss`-side workaround, and it is the opposite of what
  `SECURITY.md` says about the software P-256 backend. X25519 and X448 are
  not affected (their ladders still invert through a fixed chain), and no
  published `hiss` ever resolved 0.5.1: every release up to 0.4.2 capped
  `eccoxide` at `<0.5`.

  Why 0.5.0 and not staying on 0.4.3: the policy for `eccoxide` is to track
  the newest release that holds the property, and in 0.5.0 the P-256 code
  `hiss` reaches is the same source as 0.4.3 apart from `from_coordinate`,
  which now tests the curve equation in constant time and accepts the same
  inputs. `SECURITY.md` names the release and the exclusion.

  What the pin costs: a consumer naming `eccoxide` 0.5.1 elsewhere in their
  graph gets a resolution failure, not a second copy, until the ceiling is
  raised — which happens when upstream ships an inversion that *compiles*
  branch-free.

### Fixed

- **The RFC 6979 nonce state is wiped after signing.** Software P-256 ECDSA
  derives its nonce with an HMAC-DRBG whose `K` and `V` were plain stack
  arrays, left behind when `sign` returned — and the accepted `V` *is* the
  nonce, from which a signature's private key follows. The state is now a
  private type that is built in place, never moved, takes each HMAC output
  without a copy of `hiss`'s own, and is wiped on drop with the same
  volatile-write-plus-fence as the crate's other secrets. Signatures are
  unchanged byte for byte: the RFC 6979 A.2.5 `(r, s)` vectors still pin
  them, and the published nonce for `"sample"` is now pinned directly.

  This removes `hiss`'s copies of the nonce, not every copy. It still exists
  as `eccoxide` `Scalar` values, in the signer's own stack frame among other
  places, and `cryptoxide` leaves `K` and each HMAC output in scratch of its
  own. `hiss` does not wipe those; `SECURITY.md` says exactly what is left.

### Documentation

- **`SECURITY.md` corrected against the code, section by section.** No behaviour
  changes; these are statements the document made that the repository did not
  support. The ones that change what a reader may rely on:
  - **Signing on the Apple Secure Enclave backend is neither RFC 6979 nor
    low-S.** The document claimed both crate-wide; they hold for the software
    P-256 backend only. The enclave path uses the platform's own nonces and
    `hiss` does not normalize `s`.
  - **Datagram mode does not reject replays or reordering.** The threat model
    listed replay and out-of-order rejection without qualification; it is a
    property of the in-order `Transport`, and `DatagramRecv::decrypt_at` leaves
    it to the caller.
  - **No Secure Enclave path runs in CI.** The document named one `#[ignore]`
    test; every test that reaches a real enclave key is skipped.
  - **The Apple provider draws its own entropy** (`SecRandomCopyBytes` and the
    Security framework); "pulls in no entropy source" is true of the software
    backend only.
  - **Wrong-length handshake messages are a compile error, not a run-time
    sweep**, and the negative sweeps cover eleven of the seventeen built-in
    patterns, not all of them.

  Also: the `KN`, `IN`, `IKpsk1` and `KK` entries give the right cause for the
  properties they state; live snow interop is stated per pattern (eleven of
  seventeen over P-256); stale counts, version strings (`0.1.x`) and pattern
  lists are brought up to date.

- **`NNpsk0`, `NNpsk2` and `XXpsk3` are no longer listed as supported
  patterns**, in `README.md` or `SECURITY.md`. They were added to both lists
  in 0.3.1, but they have only ever existed as `noise!` declarations in the
  cacophony test: no marker in `hiss::noise::pattern`, no P-256 vectors, no
  negative tests, no row in the per-pattern security table. The supported set
  is the seventeen built-in patterns. The tests stay, and say what they are —
  the macro's `psk` token exercised at every position against third-party
  vectors. `README.md` also stops claiming parity with `snow` on PSK
  placement.

- **`README.md` corrected against the code and against `snow` 0.10.3.** The
  comparison no longer credits `snow` with the `fallback` modifier (it rejects
  it, as `hiss` does) or says its handshake calls are accepted in any order
  (they are turn-checked at run time, not at compile time), and it names
  `snow`'s optional `BLAKE3`. The interop row says what those tests assert —
  the handshake hash is compared in most ChaChaPoly interactive tests, not in
  all 73 — and that it is the one row that does not run on every commit. The
  P-256 known-answer row counts 20 tests, not 17 (the three `SHA256` vectors
  were missing). BLAKE2b is no longer said to have a standards vector
  in-tree; the AES-GCM state size is tied to Apple Silicon, not `aarch64`;
  the `AppleSecureEnclave` row lists Ed25519 signing and says handshake
  ephemerals are software keys; and the second compile error shown is
  described as rejected-by-test rather than pinned word for word.

- **`hiss-interop` benchmarks re-measured against `snow` 0.10.3**, and its
  `.cargo/config.toml` removed. The file set `--cfg aes_armv8` and
  `--cfg polyval_armv8` so that snow's AES-GCM ran on hardware on `aarch64`;
  `aes` 0.9 and `polyval` 0.7 detect that at run time and no longer read
  either cfg. The figures in `hiss-interop/README.md` are new, and the
  comparison they describe changed with them: snow's AES-GCM bulk rate nearly
  tripled on the new RustCrypto stack, so `hiss`'s lead there is now 4.0× at
  64 B falling to 1.2× at 65519 B (it was 3.5× at 1 KiB and 3.6× at 65519 B);
  ChaChaPoly transport and X25519 handshakes are level; P-256 handshakes are
  2.3–2.7× faster on `hiss`. `hiss`'s own rows moved by under 4 %.

- **Three pattern doc comments corrected** in `src/noise/pattern.rs`: `KK` is
  not the only built-in interactive pattern with an encrypted first message
  (`IK` and `IKpsk1` have one too); `KX`'s weak-forward-secrecy caveat turns
  on a later compromise of the *initiator's* static key, not the responder's;
  and `IN`'s cleartext initiator identity is shared with `IX`. The crate-level
  example now names `hiss = "0.4"`.

## [0.4.2] - 2026-09-03

### Fixed

- **Persistent Apple Secure Enclave P-256 keys now stay in one Keychain
  domain for their complete lifecycle.** Lookup explicitly selects the Data
  Protection Keychain used at generation, so a fresh provider can recover the
  persisted identity on macOS instead of querying the legacy file-based
  keychain. Deletion selects that same domain while retaining exact
  `SecKey`-reference authority—never the non-unique label—and treats an
  already-absent item as success.

## [0.4.1] - 2026-08-23

### Added

- **The staged msg1 read now admits a trailing `psk` — IKpsk1 gains
  `read_message_1_intro`.** `split_read_on` previously required msg1's token
  sequence to end exactly `…, s, ss`, excluding IKpsk1's `…, s, ss, psk` on
  the grounds that its `complete()` would need the PSK supplied after the
  suspension. That exclusion is now lifted, and `complete()` takes the PSK
  as an argument.

  Why: a PSK-gated handshake's only per-peer surface was
  `read_message_1_with`, whose lookup closure is emitted *at* the `psk`
  token — after the proving `ss` — so rejecting an unenrolled stranger there
  costs **2 DH**. Staged, the claimed identity arrives after **1 DH** and
  the PSK is chosen only if the identity survives: 1-DH rejection with the
  peer named and the PSK as the gate, which is strictly better than either
  surface hiss offered. That is what a consumer's admission gate climbs.

  What is traded, stated rather than dropped: the mid-state's "nothing
  re-supplied later" contract becomes "no bytes of `message` re-supplied" —
  the part the mechanism depends on, since it is what keeps the mid-state
  self-contained and the input buffer unborrowed — plus the pattern's `psk`,
  which `complete()` now takes. The generated docs say so on the mid-state,
  on `complete()`, and on `read_message_1_intro`.

  Shipped as **`hiss-macros` 0.3.3**, which hiss 0.4.1 requires: the staged
  surface is emitted by the macro crate, so hiss over a stale `hiss-macros`
  would document an argument-less `complete()` that the pattern no longer
  has.

  Purely additive. Not a wire change: identical bytes, a second way to read
  the same message. `read_message_1` and `read_message_1_with` are
  untouched, and IK's staged pair is unchanged — its `complete()` still
  takes no argument. Exactly one shipped pattern newly qualifies, `IKpsk1`;
  `Kpsk0` still does not, its `s` tokens being pre-messages. The split point
  was already derived (`rposition(s) + 1`, now `intro_split`) rather than
  enumerated, so it followed the widened predicate on its own, as did
  `MSG1_INTRO_TAIL` (derived by subtraction; a `psk` puts no bytes on the
  wire, so the tail is unchanged) and the generated doc's "exactly 1 DH
  operation".

  What stands behind it: no new runtime crypto — the completion half is the
  same `support` call sequence the one-shot read emits for those tokens — plus
  a seed-twin equivalence test (byte-identical msg2 and session id against the
  one-shot `read_message_1(&msg1, &psk)`), a DH-cost pin through a counting
  provider that measures **both** surfaces on the same message (staged
  reject-by-drop = 1; rejecting inside the lookup closure = 2, asserted at the
  closure itself), a wrong-PSK-at-`complete()` test proving the key is really
  mixed there, the `MSG1_INTRO_TAIL` const, and the Cacophony `IKpsk1` corpus
  replayed **through the split path** on all sixteen suites — a third-party
  oracle that deferring the PSK to `complete()` puts it in the key schedule at
  exactly the reference implementation's point (the cacophony harness goes
  from 656 replays to 672). IKpsk1's emitted `# Usage` docs gain the staged
  walkthrough, compiled downstream by the existing `IKpsk1` arm of
  `scripts/downstream-build.sh` — a sixth walkthrough shape, and the only one
  whose mid-state takes an argument.

## [0.4.0] - 2026-08-20

### Added

- **`hiss::noise::AesGcm`**, the Noise specification's second cipher — §12.4
  `AESGCM`: AES-256-GCM, a 96-bit nonce of four zero bytes and the
  **big**-endian counter, a 128-bit tag appended. `NAME = "AESGCM"`,
  `TAG_SIZE = 16`, so a `noise!` declaration can name it and speak
  `Noise_<pattern>_<curve>_AESGCM_<hash>`. Purely additive: no existing
  protocol name, wire size or handshake hash moves, and `ChaChaPoly` remains
  what the Quickstart, the examples and `seal.rs` use. Backed by
  `cryptoxide::aes_gcm`, released in cryptoxide 0.6.3, which becomes the
  floor. No hiss feature gates it: the crate's rule that no feature turns API
  on or off stands, cryptoxide has no dependencies of its own to save, and a
  suite type that only sometimes exists would be the first name in the
  macro's respelling list that could make an emitted `# Usage` doctest fail
  to compile in a consumer.

  What stands behind it, three legs. The third-party `cacophony` corpus: the
  160 `AESGCM` vectors that mirror the 160 `ChaChaPoly` ones — all twenty
  patterns over `{25519, 448} × {BLAKE2b, BLAKE2s, SHA256, SHA512}` — replayed
  in **both roles** by the same harness (`tests/noise_cacophony.rs`, now 656
  tests from a 320-vector corpus). The 66 Wycheproof AES-GCM vectors matching
  §12.4's parameters, run against the primitive as a library unit test,
  ciphertext *and* tag pinned on every valid vector and every invalid one
  rejected. And 40 live `snow` interop handshakes in `hiss-interop` — `N`,
  `NN`, `XX`, `IK`, `Kpsk0` × all four hashes × both role assignments —
  against RustCrypto's independently written AES-GCM, four transport messages
  per direction. The corpus's six-message vectors are what pin the nonce byte
  order: counter 0 encodes identically little- and big-endian, so a
  wrong-endian `AESGCM` agrees with everyone through the handshake and first
  diverges at transport message 2 (one-way patterns; 4 for interactive
  ones). Bespoke tests cover what no corpus reaches: every single-bit tag
  flip, truncation, AD and counter binding, and the failure-path zeroing.

  One thing worth knowing. cryptoxide's AES-GCM **verifies the tag before
  writing any plaintext** — pinned by a test — which is the opposite of
  `ChaChaPoly`'s decrypt-then-verify, so `AesGcm` zeroes `output` on failure
  not to scrub unverified plaintext but so a reused buffer cannot hand a
  caller the *previous* message; `Cipher::decrypt`'s documented contract now
  states the mechanism-neutral rule both ciphers meet.

- **`hiss-macros`: `AesGcm` joins `HISS_SUITE_TYPES`**, so a `noise!`
  declaration naming it gets a compiled `# Usage` doctest rather than an
  uncompiled sketch. Shipped as `hiss-macros` 0.3.2, which hiss 0.4.0
  requires — a hiss carrying `AesGcm` over an older macro crate would
  document it as a sketch. `scripts/downstream-build.sh`'s `IKpsk0` arm now
  spells `AesGcm`, so every suite type stays covered by the sketch-degrade
  guard.

- **Benchmarks.** `benches/noise.rs` measures `transport_1KiB` over both
  ciphers; `hiss-interop/benches/comparison.rs` gains `AESGCM` arms for hiss
  and `snow`, plus encrypt-only and decrypt-only groups, and
  `hiss-interop/.cargo/config.toml` pins the snow arms to RustCrypto's
  opt-in aarch64 hardware paths so the comparison is against its best. A
  second interop bench, `suite_25519_aesgcm_sha256`, fixes one suite end to
  end — `Noise_*_25519_AESGCM_SHA256`, `N`/`IK`/`XX` handshakes and transport
  at 64 B, 1 KiB, 16 KiB and 65519 B — hiss against snow, with throughput.

### Changed

- **Breaking: `hiss::noise::Cipher` takes an expanded key.** The trait gains an
  associated `type Key: Send + Sync + 'static` and a
  `fn key(&[u8; 32]) -> Self::Key`, and `encrypt`/`decrypt` now take
  `key: &Self::Key` where they took `&[u8; 32]`. The AEAD's key schedule
  therefore runs where a Noise key is *created* — each `MixKey` and
  `MixKeyAndHash`, the `Split`, every `Rekey()` — instead of once per message.
  Two opaque public types come with it, `ChaChaPolyKey` and `AesGcmKey`. What
  breaks: an out-of-tree `Cipher` implementation, and any direct call to
  `ChaChaPoly::encrypt(&[u8; 32], …)`. Nothing else — `hiss-macros` reaches
  `Cipher` only through `TAG_SIZE` and is unaffected, so it stays at 0.3.2.

  Why: `AesGcm` re-expanded the AES-256 round keys and derived the GHASH
  subkey for every single message. On an M-series Mac that is ~117 ns against
  ~160 ns for the rest of a 1 KiB seal. Hoisting it took `benches/noise.rs`'s
  `transport_1KiB` round trip from 594 ns to 365 ns, and in `hiss-interop`'s
  one-suite bench the 64-byte round trip from 314 ns to 84 ns and the 1 KiB one
  from 611 ns to 372 ns. `ChaChaPoly` has no schedule to hoist and does not
  move (1.96 µs against 2.03 µs, inside the noise); its `CipherState` is still
  exactly 48 bytes, pinned by a test.

  It is a scrubbing fix as much as a speed one. cryptoxide zeroes the round
  keys and `H` in its own `Drop` impls, but with ordinary stores — built under
  fat LTO, every one of those stores is gone from the disassembly, which means
  the pre-0.4.0 per-message schedule was scrubbed by nothing at all in an LTO
  build. `Cipher::Key` now *contracts* that a key scrubs itself on drop, and
  `AesGcmKey` meets it by running cryptoxide's destructor and then wiping the
  bytes itself with volatile writes.

  The price is memory, and it is not small: a `CipherState<AesGcm>` is 528
  bytes on `aarch64` and 992 on the portable fixsliced path, against 48 for
  `ChaChaPoly`. On a `P256`/`AESGCM`/`SHA256` `IK`, a `Transport` measures
  1280 / 2200 bytes against 312 over `ChaChaPoly`, and a ratcheting
  `DatagramRecv` — which retains two epoch keys — 1040 / 1992 against 104.

  Nothing on the wire moves: protocol names, message sizes, handshake hashes
  and ciphertexts are untouched, and every frozen vector, all 656 cacophony
  replays and the live `snow` interop pass byte-for-byte unchanged. That is
  the equivalence proof for the change.

- **cryptoxide requirement `>=0.6.0, <0.7` → `>=0.6.3, <0.7`**, for
  `aes_gcm`. 0.6.3 is inside the previous range, so no consumer is cut off.

- **`tests/vectors/cacophony/cacophony.json` grows from 160 to 320 vectors** —
  the `AESGCM` half of the corpus under the same pins and the same filter
  extended to both ciphers. Every vendored vector is replayed, and a new
  coverage test asserts the corpus is exactly the instantiated
  pattern × suite matrix, so a vector nothing replays cannot sit in the KAT
  directory unnoticed.

### Removed

- **`hiss-aesgcm-lab/`** and its workflow — the temporary, out-of-workspace
  crate that validated AES-GCM against a `rev`-pinned unreleased cryptoxide.
  Its exit condition fired with cryptoxide 0.6.3; its `Cipher` impl, vectors,
  tests and bench arms moved into hiss and `hiss-interop` as described above.
  Repository infrastructure only — nothing a consumer of the crate resolved.

## [0.3.2] - 2026-08-14

### Added

- **The staged msg1 read: `read_message_1_intro` → mid-state → `complete()`.**
  A first message whose token sequence ends `…, s, ss` (IK's shape — a msg1
  with a *trailing* `psk`, IKpsk1's shape, is deliberately excluded: its
  `complete()` would need the PSK re-supplied mid-read, and the per-peer
  lookup closure already serves it) now also generates a suspending read
  pair alongside the untouched one-shot and `_with` styles: `read_message_1_intro` processes the message through its
  `s` token — exactly one DH, `es` — returning the peer's **claimed** static
  by value together with a `{Pattern}{Role}Msg1Intro` mid-state that owns
  the message's un-read tail as a fixed-size array (`MSG1_INTRO_TAIL`, a
  `WireSize`-derived const: the declared payload plus its tag). The
  mid-state is a self-contained owned value — no borrow of the input,
  nothing re-supplied later, `#[must_use]`, deliberately not `Clone` —
  built to be parked across event-loop turns while the application judges
  the identity (exposed again via `claimed_static()`); dropping it abandons
  the handshake at exactly the DH already paid, with scrubbing inherited
  from the handshake state's own `Drop` impls. `complete(self)` pays the
  proving `ss`, decrypts the payload, and verifies the tag, returning
  exactly what the one-shot read would have — transcript byte-identical —
  or, on failure, consuming the state so a failed read cannot be retried,
  even by mistake.

  Why: a synchronous identity hook (the `Verify` closure) cannot serve a
  staged accept that **suspends** on the claimed identity — think
  human-in-the-loop accept decisions parked across turns — without
  re-paying `es` afterwards, and a downstream DoS cost ladder priced at
  "1 DH to inspect, 2 cumulative to authenticate" (a consumer's, and anyone
  else's shaped like it) cannot absorb a 3-DH accepted read.

  What stands behind it: no new runtime crypto — intro+complete is the
  one-shot read's exact `support` call sequence split across two methods —
  plus a seed-twin equivalence test (same claimed static, same payload,
  byte-identical msg2 and session id), DH-cost pins through a counting
  provider (intro = 1; reject-by-drop = 1 total; complete = 2), a
  tampered-tail test (intro passes, `complete` fails and consumes), a
  one-way `X` staged read completing into the `Transport`, and the
  Cacophony IK corpus replayed **through the split path** on all eight
  suites — a third-party oracle that suspension leaves no trace in the
  transcript. Qualifying patterns' emitted `# Usage` docs gain a third,
  staged walkthrough, compiled downstream by a fifth `downstream-build.sh`
  arm (payload shape) and the existing IKpsk0 arm (psk shape).

- **`DatagramSend::next_counter()`** — a `&self` accessor for the counter the
  next **successful** `encrypt_next` will seal under (the current cipher-state
  `n`). Until now that counter was only learnable from `encrypt_next`'s return
  value, which is one seal too late for a protocol whose cleartext header
  carries the counter *and* is the seal's associated data: the header must be
  built first, so downstream code was forced to mirror hiss-owned state and
  assert it back into agreement. The accessor's guarantees are documented and
  pinned by tests: it equals the counter the following successful seal
  returns — across many seals and across an epoch-ratchet boundary (the
  ratchet changes the key, never the counter) — a failed seal leaves it
  unchanged, and at `u64::MAX` it still reads `u64::MAX` while the seal
  itself refuses with `NonceOverflow`. Read-only: the counter stays owned by
  `hiss`, and nothing lets a caller choose it.

- **Per-curve canonical-encoding pins.** Every shipped public-key type already
  exposes its canonical encoding through `AsRef<[u8]>` — P-256's 65-byte
  uncompressed SEC1 form (any accepted input, compressed included, normalises
  to it at construction), the raw 32/56-byte u-coordinates for X25519/X448,
  and the 32-byte RFC 8032 form for Ed25519. Those octets are wire-relevant
  the moment a downstream protocol keys a MAC over them or compares them for
  tie-breaks, so each curve now carries a test pinning the encoding —
  length, P-256's leading `0x04` tag, and the exact bytes for an
  authoritative fixed key (RFC 7748 §6.1/§6.2, RFC 8032 §7.1, RFC 6979
  A.2.5) — so a refactor that changes the encoding trips a test instead of
  silently re-keying a downstream MAC.

### Fixed

- **`SymmetricState` now zeroes `h` on drop, as its comment always promised.**
  The `Drop` impl's comment declared the handshake hash zeroed "for defence in
  depth", but the code only zeroed `ck` — the cipher keys already self-scrub.
  `h` is not secret (it is the public transcript hash), so nothing was
  exposed; the code merely did less than it said. It now does what it says.

## [0.3.1] - 2026-08-13

No library changes. README corrections for the crates.io page, and additional
third-party test coverage pinning every `pskN` placement against the
cacophony vectors.

## [0.3.0] - 2026-08-13

### Added

- **`hiss::noise::Sha256`**, a second `Hash` implementation — `NAME = "SHA256"`,
  HASHLEN 32 — so a `noise!` declaration can name it and speak
  `Noise_<pattern>_<curve>_ChaChaPoly_SHA256`. Purely additive: no existing
  protocol name, wire size or handshake hash moves, and `Blake2b` remains what
  the Quickstart, the examples and `seal.rs` use.

  What stands behind it: FIPS 180-4 digest vectors and RFC 4231 HMAC-SHA-256
  cases 1/2/3/6 for the primitive; frozen `snow`-generated KATs over
  `P256 / ChaChaPoly / SHA256` for `N`, `IKpsk1` and `XX`
  (`tests/vectors/noise/p256_chachapoly_sha256.json`); and live `snow` interop
  on `XX` in both directions. `IKpsk1` is the load-bearing one — at HASHLEN 32
  its 35-byte protocol name is the first in this crate to exceed HASHLEN, so
  the hashing branch of `SymmetricState::initialize` is now checked against an
  oracle rather than only a synthetic unit test.

- **`scripts/downstream-build.sh` now fails when a `noise!` walkthrough
  degrades to an uncompiled sketch.** A suite type missing from the macro's
  `HISS_SUITE_TYPES` list silently turns the emitted `# Usage` doctest into a
  ` ```text ` sketch; rustdoc then collects one doctest fewer and every gate,
  including `cargo test --doc`, stays green. The gate now greps the downstream
  crate's rendered docs for the sketch marker.

- **Third-party Noise known-answer vectors (`cacophony`).** 136 frozen vectors
  over `{25519, 448} × ChaChaPoly × {BLAKE2b, BLAKE2s, SHA256, SHA512}` × all
  seventeen patterns, replayed byte-for-byte in `tests/noise_cacophony.rs` —
  **every pattern in both roles on all eight suites, 136 initiator + 136
  responder replays, 272 tests**.

  Two things about this are worth stating plainly. It is the **first
  third-party Noise-level coverage in the crate**: the P-256 corpus is
  agreement-with-`snow` by necessity, because P-256 is not in the Noise
  specification and no third-party P-256 vectors exist. And **X448 had no
  cross-implementation validation of any kind before this** — `snow`'s default
  resolver returns `None` for `448`, so `snow`'s own harness skips every `448`
  vector it ships. That extends to hiss's **responder** path on X448, which
  nothing checked before: the responder-written bytes for the seven interactive
  patterns, and the recipient read path for the four one-way ones (which have
  no responder write, so their replay pins reads and transport receives rather
  than wire bytes). The assertions are also stricter than `snow`'s: they pin
  the `handshake_hash`, a field `snow`'s deserializer does not even declare.

  Provenance, pins and the licence chain are in
  `tests/vectors/cacophony/PROVENANCE.md`. "Third-party" there means
  *independent of `snow`* — not vectors from a standards body.

- **The six missing fundamental patterns: `NX`, `XN`, `KN`, `KK`, `KX`, `IN`.**
  With them `hiss` ships **all fifteen** of the Noise specification's
  fundamental patterns (twelve interactive plus the three one-way) alongside its
  two PSK variants — seventeen markers in `hiss::noise::pattern`. Each token
  sequence is spec §7.5 verbatim.

  Coverage lands with them rather than after them: all six are replayed in
  **both roles** against the third-party `cacophony` corpus on all eight suites
  (the vendored subset grows 88 → 136 vectors, 176 → 272 tests), and all six
  join the frozen `snow`-generated P-256 corpus (11 → 17 vectors, 14 → 20
  tests).

  Two carry warnings worth reading before use. **`IN` transmits the initiator's
  static key in the clear** in msg1, before any DH — a passive observer learns
  the initiator's identity outright, the weakest identity exposure of anything
  here. **`KK` is zero-RTT**, so its msg1 payload is authenticated only by the
  static–static `ss` DH (KCI-forgeable) and is replayable until msg2 lands.
  `SECURITY.md` carries the full per-pattern table.

- **`hiss::noise::Blake2s`**, a third `Hash` implementation — `NAME =
  "BLAKE2s"`, HASHLEN 32. Purely additive.

  What stands behind it: RFC 7693 Appendix B's `BLAKE2s("abc")` digest for the
  primitive, four HMAC cases cross-generated against two implementations
  independent of `cryptoxide` (no standards body publishes HMAC-BLAKE2
  vectors), the 34 BLAKE2s `cacophony` handshakes above, and live `snow`
  interop on `XX` in both directions. One of those handshakes is load-bearing:
  `Noise_IKpsk1_25519_ChaChaPoly_BLAKE2s` is 37 bytes, longer than HASHLEN 32,
  so the hashing branch of `SymmetricState::initialize` now has a
  **third-party** oracle where SHA-256 got only a `snow`-agreement one.

- **`hiss::noise::Sha512`**, a fourth `Hash` implementation — `NAME =
  "SHA512"`, HASHLEN 64. Purely additive.

  What stands behind it: FIPS 180-4 digest vectors and RFC 4231 HMAC-SHA-512
  cases 1/2/3/6 for the primitive, the 34 SHA-512 `cacophony` handshakes, and
  live `snow` interop on `XX` in both directions.

  With `Blake2b`, `Sha256` and `Blake2s` this completes the Noise
  specification's **four official hashes** (§12.5 SHA256, §12.6 SHA512, §12.7
  BLAKE2s, §12.8 BLAKE2b); `ChaChaPoly` remains the only cipher. It also gives
  `X448` a second 512-bit hash to pair with, as §13 recommends.

- **`scripts/downstream-build.sh` now spells every `HISS_SUITE_TYPES` entry.**
  The sketch-degrade guard above only fires for a suite type some arm actually
  writes, so entries no arm spelled were guarded by nothing — which was all
  four arms being `X25519`, leaving `P256` and `X448` unchecked. The four arms
  now cover three curves, one cipher and four hashes between them, with no
  fifth arm and no extra build time. This is also the first time the emitted
  walkthroughs are type-checked on a curve other than `X25519`.

### Fixed

- **`SECURITY.md`'s payload-security table understated three shipped patterns.**
  These are corrections to documentation of behaviour that has always been this
  way — the defects predate this release and did not arrive with the new
  patterns.

  `IK` and `IKpsk1` were listed with unqualified replay resistance ("yes — the
  responder contributes a fresh ephemeral"). That is true of the completed
  handshake but not of the **msg1 (0-RTT) payload**, which `hiss` ships as a
  first-class feature via the `[N]` suffix: per Noise §7.7 that payload is
  source 1 / destination 2 — authenticated only by the static–static `ss` DH, so
  **KCI-forgeable**, and **replayable**, since nothing of the responder's
  contributes to it. For `IKpsk1` the PSK does not help: an attacker replays
  recorded ciphertext and needs no PSK knowledge. `NK` and `XK` (msg1 = source 0
  / destination 2) inherit the replay half and not the KCI half, and their rows
  now say so; `Kpsk0`'s row now carries the same KCI note `K`'s always had,
  since it is `K`'s msg1 with `psk` prepended.

- **The §7.5 `K`/`I` responder caveat was missing for `IK`, `IKpsk1` and `IX`.**
  Their forward-secrecy cells said "**full** once both ephemerals are mixed",
  which understates it: for every pattern whose name begins with `K` or `I`, the
  responder has only **weak** forward secrecy for the transport messages it
  sends until it receives one from the initiator. Now stated once, in the notes,
  covering all seven such patterns.

- **`NN`'s confidentiality claim was unscoped.** It read "a passive observer
  cannot read the traffic", which a payload declared on msg1 falsifies — `-> e`
  closes before any DH, so that payload travels in cleartext (§7.7 destination
  0, the property `tests/noise_macro_shapes.rs` already pins). Now scoped to
  msg2 onward.

### Removed

- **`Ed25519` is no longer a Noise DH curve.** `impl DhCurve for Ed25519`,
  `SoftwareEd25519PrivateKey::dh`, and the `DhProvider` / `DhProviderAsync`
  implementations for `Ed25519` on both shipped providers are gone.

  **Why.** `Noise_<pattern>_Ed25519_<cipher>_<hash>` is in no Noise registry —
  the specification's DH list is `25519` and `448`, and the wiki's unofficial
  list is `secp256k1`, `FourQ`, `P256`, `P384`, `P521`. A protocol built on it
  interoperated with nothing, and the agreement underneath was the
  Ed25519→X25519 birational map, which `hiss` already ships under its
  registered name. The removal also makes a sentence in `lib.rs` true that was
  false before it: Ed25519 really is reserved for identity and signing now,
  enforced by the type system rather than by convention.

  **Migration.** Replace the curve with `hiss::noise::X25519` — the same
  agreement, a registry-valid protocol name, and covered by frozen third-party
  KATs as of this release. If you were calling `SoftwareEd25519PrivateKey::dh`
  or `DhProvider::<Ed25519>::dh` directly, use `SoftwareX25519PrivateKey` /
  `DhProvider::<X25519>`. Note that the X25519 private scalar is **not** the
  Ed25519 seed, so keys do not carry over — generate or import an X25519 key.

  **Ed25519 signing is unaffected**: `SigningProvider<Ed25519>` /
  `SigningProviderAsync<Ed25519>`, `Ed25519PublicKey::verify`,
  `SoftwareEd25519PrivateKey::{generate, from_seed, sign, seed}` and the Apple
  sealed-seed path are all unchanged. `hiss::curve::ed25519::Ed25519` stays
  exported; what changed is that it no longer satisfies `DhCurve`, so naming it
  as a suite's curve is a compile error.

### Changed

- **`cryptoxide` moved from `>=0.5.1, <0.6` to `>=0.6.0, <0.7`, and `hiss` now
  carries its own HMAC-BLAKE2.** Consumer-visible as a dependency floor, not as
  an API change: nothing in `hiss`'s public surface moves, and no `cryptoxide`
  type appears in any `hiss` signature. A consumer pinning `cryptoxide` 0.5.x
  elsewhere in their graph now gets two majors of it, or a resolution failure.

  cryptoxide 0.6.0 deleted the `mac` module and the generic `Hmac<D: Digest>`,
  replacing them with `hmac::Context<A: Algorithm>` — for which it ships
  `Algorithm` impls covering exactly `Sha1`, `Sha256` and `Sha512`. There is no
  HMAC-BLAKE2 of either width, and the orphan rule forbids implementing
  cryptoxide's trait for cryptoxide's type. So `src/noise/hash.rs` now holds a
  private module with a marker type per BLAKE2 variant, and `hiss` owns the
  RFC 2104 key schedule behind `Blake2b::hmac` and `Blake2s::hmac` — the key
  padding, the ipad/opad derivation and the inner/outer contexts — which it
  previously delegated. `Blake2b` is Noise's recommended hash, so this is the
  most load-bearing code in the change. HMAC-SHA-256/512 still delegate to
  cryptoxide; the four `hash`/`hash_two` implementations moved to the
  `hashing::*` submodules, which is a rename.

  Nothing about the protocol moves: no wire bytes, no protocol name, no
  handshake hash. The 292 frozen known-answer replays (272 `cacophony` +
  20 P-256) pass byte-identical, and live interop against `snow` is unchanged
  across all four hashes.

  **What stands behind it.** RFC 4231 cases 1/2/3/6 for HMAC-SHA-256 and
  HMAC-SHA-512, the same four inputs cross-generated for HMAC-BLAKE2s, and
  RFC 6979 A.2.5 for the P-256 HMAC-DRBG, whose digest and HMAC calls moved
  with everything else. New for this change: `blake2b_hmac_cross_checked`
  gives HMAC-BLAKE2b the cross-generated coverage BLAKE2s already had —
  values agreed on by Python's `hmac` over `hashlib.blake2b` and RustCrypto's
  `hmac::SimpleHmac` over `blake2::Blake2b512`, neither of which shares an
  author with `hiss`. Its case 6 closes a real gap: a key longer than
  BLAKE2b's 128-byte block reaches the hash-the-key branch, and **no handshake
  can get there** — `mix_key` only ever keys HMAC with a 64-byte chaining key,
  so none of the 292 replays touches it. The branch is reachable only through
  the public `Hash` trait. `tests/primitive_diag.rs`'s hand-rolled ipad/opad
  oracle grew a matching 131-byte-key case.

  No MSRV change: cryptoxide's own MSRV is 1.78, well under `hiss`'s 1.96.

- **`rand_core` moved from 0.9 to 0.10 — a breaking change to the public API.**
  `rand_core`'s traits are named in `hiss`'s public bounds, so this is not an
  internal dependency bump: an RNG handed to `EphemeralOnly::new`,
  `Psk::generate` or any `*PrivateKey::generate` must now implement the
  **0.10** traits. Two `rand_core` majors in one graph are two unrelated
  traits with no bridging impl, so a consumer still on `rand = "0.9"` gets an
  unsatisfied `CryptoRng` bound rather than a version error. The fix is
  `rand = "0.10"`, which is what `cargo add rand` has resolved to since
  February — the pairing the README advertises was the one a new consumer
  could *not* get.

  Nothing about the protocol moves: no wire bytes, no protocol name, no
  handshake hash. The 292 frozen known-answer replays (272 `cacophony` +
  20 P-256) pass byte-identical, because they are driven by a scripted RNG
  rather than by `rand`.

  **The bounds simplified while passing through.** 0.10 inverts the trait
  hierarchy — `CryptoRng: Rng` where 0.9 had `CryptoRng: RngCore` — so the
  23 sites spelled `RngCore + CryptoRng` (18 `EphemeralOnly` provider impls
  plus five `generate` constructors) are now plain `R: CryptoRng`. The
  conjunction was always redundant; this only changes how it is spelled, and
  `&mut R` still satisfies it via `rand_core`'s `DerefMut` blankets.

  Two call-site renames a consumer will meet in their own code, not in
  `hiss`'s API: `SeedableRng::from_os_rng()` is removed in favour of
  `rand::make_rng::<R>()`, and `rand::Rng` — the extension trait — is now
  `rand::RngExt`. `hiss`'s examples, benchmarks and tests moved with them.
  Custom RNGs are affected more sharply: `RngCore` survives only as a
  deprecated method-less stub, so an `impl RngCore for MyRng` no longer
  compiles at all. Implement `TryRng` with `Error = Infallible` (plus the
  `TryCryptoRng` marker) and let the blankets supply `Rng`/`CryptoRng` — the
  shape the test suite's `ScriptedRng` now uses.

- **`hiss::rand_core` — the crate now re-exports the `rand_core` it compiled
  against.** Public bounds over a foreign trait were previously unnameable: a
  consumer writing their own generic wrapper around `EphemeralOnly` had to
  read `hiss`'s manifest to learn which `rand_core` to declare, and getting it
  wrong surfaced as an unsatisfied trait bound with no mention of versions.
  Writing `hiss::rand_core::CryptoRng` now makes the mismatch impossible to
  express. This is the change that would have made the 0.9-vs-0.10 break above
  diagnosable from the compiler output alone, which is why it lands with it.

- **The `snow` interop suite moved to a new `hiss-interop` crate, and `snow`
  left `[dev-dependencies]`.** Dev-only in effect — no published API, wire
  format or vector changes — but two consequences are worth stating plainly.

  **The dependency graph a contributor compiles drops 63 packages, 195 → 132**
  (32%): the whole RustCrypto stack (`aes-gcm`, `curve25519-dalek`, `p256`,
  `ecdsa`, `elliptic-curve`, `sha2`, `blake2`, `chacha20poly1305`, …), `ring`,
  and ten `windows-*` crates. That makes the README's "production cryptography
  here is `cryptoxide` and `eccoxide`, nothing else" true of what you build,
  not only of what ships.

  **And the interop suite no longer runs on every `cargo test`.** It runs
  weekly, on pushes to `main`, and on `workflow_dispatch`, via the new
  `Interop` workflow — so per-commit coverage genuinely shrinks by those 35
  tests. What did *not* shrink is what they were checking: hiss's conformance
  is pinned by frozen corpora that need no second implementation at runtime
  (272 `cacophony` replays, 20 P-256 known-answer replays, 26 negative sweeps),
  and those still run everywhere they did before. `snow` agreement is now
  stated for what it is — how the P-256 vectors were *generated*, plus an
  occasional live re-check.

  Also moved: the `#[ignore]` vector regenerators (they link `snow`; the
  replays they feed do not) and the hiss-vs-snow comparison benchmark. hiss
  keeps a hiss-only `benches/noise.rs`, so `cargo bench` remains a meaningful
  release gate. `tests/snow_diag.rs` split in two and the half that stayed is
  now `tests/primitive_diag.rs` — its old name no longer described it.

- **`tempfile` removed from `[dev-dependencies]`.** Unrelated to the above and
  unused: it had zero references in any `.rs`, `.sh` or `.yml` file in the
  repo. It remains in the graph transitively via `proptest`, so this changes
  no resolution — it just stops claiming a direct requirement that was not one.

- **`hiss-macros` moved from `syn = "2"` to `syn = "3"`.** `hiss-macros` is a
  regular dependency, so syn sits in every consumer's build graph — and
  `serde_derive`, `thiserror-impl` and `tokio-macros` all require syn 3
  already, so staying on 2 made a consumer with any of them compile *both*
  majors. The macro's parsing surface (`Ident`, `LitInt`, `Path`,
  `Visibility`, token punctuation, `braced!`/`bracketed!`) has no overlap
  with syn 3.0's breaking changes: the migration is the requirement line, no
  code moved, and the UI-diagnostic snapshots (`tests/ui/`) are byte-stable.
  One duplicate remains out of our hands — `packtool-macro` still parses with
  syn 2.

- **The Apple provider no longer offloads to a tokio runtime; the `*Async`
  provider traits poll in place.** The `cfg(macos/ios)` dependency on `tokio`
  is gone — `hiss` now pulls in no async runtime on any platform.
  `CryptoKeyProviderAsync` / `DhProviderAsync` / `SigningProviderAsync` are
  unchanged in signature and remain the integration point for genuinely
  asynchronous backends; what changed is the contract's fine print:
  implementing them is not a promise to yield, and `AppleSecureEnclave`'s
  async surface now **blocks in place** for the duration of the keychain /
  Secure Enclave call instead of hopping to a blocking pool. Callers on a
  cooperative executor that treated those calls as yield points should treat
  them as they would any other short blocking FFI call — `AppleSecureEnclave`'s
  rustdoc carries the details.

- **The `cryptoxide` `<0.6` ceiling is now documented as load-bearing.** The
  requirement string itself did not move — `"0.5.1"` already meant
  `>=0.5.1, <0.6`. What was missing was the reason: cryptoxide 0.6 deletes
  `src/mac.rs` and the generic `Hmac<D: Digest>`, replacing it with an
  `hmac::Context<A: Algorithm>` that ships exactly `Sha1`, `Sha256` and
  `Sha512` — no HMAC-BLAKE2 of either width. Crossing that bound costs `hiss`
  its own HMAC-BLAKE2 implementation, for both `Blake2b::hmac` and
  `Blake2s::hmac`.

## [0.2.0]

`noise!` is now the only way to drive a handshake. The streaming I/O drivers
are gone.

### Removed

- **`SyncHandshake` and `AsyncHandshake`**, along with their `*Sending` /
  `*Receiving` / `*Transport` state types and the four constructors on
  `Noise` — `sync_initiator`, `sync_responder`, `async_initiator`,
  `async_responder`. Together these were 3,037 lines, about 19% of `src/`.

  Their replacement is the state machine `noise!` generates: one method per
  handshake message, each message a fixed-size `[u8; MSGn_SIZE]`, and no I/O.
  Framing is a `read_exact` of a compile-time constant — see
  `examples/tcp_xx_channel.rs`, which does exactly that over a real socket.

- **The `async-io` feature.** `tokio` leaves `[dependencies]` entirely; it
  remains a macOS/iOS platform dependency for the Secure Enclave offload, and
  a dev-dependency.

### Changed

- **A wrong-length handshake message is now a compile error rather than a
  runtime rejection.** `read_message_N` takes `&[u8; MSGn_SIZE]`, so a short
  or over-long buffer cannot be constructed at the call site. The
  truncation sweeps that asserted the old runtime behaviour are gone; the new
  behaviour is pinned by a `compile_fail` doctest on `noise!`.

- **The whole verification suite now runs through `noise!`.** The frozen
  known-answer vectors, both `snow` interop suites, the negative sweeps, the
  benchmarks and the in-crate unit tests previously exercised the driver, so
  the API users were told to reach for was covered only by a two-test bridge
  on a single pattern. All of it was converted; the oracles (frozen hex,
  `snow`) are unchanged, so the conversion is checked against something
  independent of the code path it replaced.

- **Benchmark numbers are not comparable across this release.** `BenchPipe`
  is gone: hiss and `snow` now both write into flat buffers, removing the I/O
  layer that used to sit inside hiss's measured region only.

### Documentation

- The `noise!` documentation now states that **the declared identifier is the
  Noise pattern name.** It becomes `Pattern::NAME`, which forms the protocol
  name seeding the initial handshake hash, so
  `noise! { pub Channel<X25519, ChaChaPoly, Blake2b> { … } }` produces
  `Noise_Channel_25519_ChaChaPoly_BLAKE2b` — self-consistent, and
  interoperable with nothing.

  Every copy-paste surface in the crate previously demonstrated that mistake
  and now names the type for its pattern: the README and crate-level
  Quickstarts and `examples/quickstart.rs` declare `pub XX`, the
  `AppleSecureEnclave` doctest declares `pub XX`, and
  `examples/tcp_ikpsk1_ceremony.rs` declares `pub IKpsk1` with the
  descriptive name on a `type Ceremony = IKpsk1` alias. The Quickstart's
  declaration is now exactly the one the `snow` interop tests drive.

- The README leads with the Quickstart, and the crate docs do too — it was
  the seventh of eight sections on docs.rs, so a reader passed six sections
  before reaching a line of usable code.

### Known issues

- **`demo/` does not build.** The browser playground is generic over pattern
  *and* curve with dispatch on a runtime selection; `noise!` requires both to
  be concrete. Porting it means monomorphising 11 patterns × 3 curves and
  rewiring the dispatch. It is excluded from the workspace, is not published,
  and is not covered by any release gate.

## [0.1.0]

Initial release.
