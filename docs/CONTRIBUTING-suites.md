# Extending the suite: a contributor checklist

Adding an ML-KEM parameter set, an ML-DSA parameter set, a Diffie–Hellman
curve, a cipher, a hash or a built-in pattern touches files across the
workspace. Some of them fail a test when forgotten; others fail nothing and
ship a gap. Every item below is marked:

- **gated**: forgetting it turns the named test or gate red;
- **silent**: nothing fails; a reviewer checks it by hand.

Work through "Every suite type" first for an ML-KEM parameter set, a curve, a
cipher or a hash, then the section for its kind. An ML-DSA parameter set is
not a suite type: its section stands alone. A change is done when every
release gate in `CLAUDE.md` is green, `cargo bench` included. The naming
convention for the new public items is at the end.

Two things hold for the prose a change adds. The crate leads with PQNoise
over ML-KEM; a classical element is documented as being for peers that speak
classical Noise, and no curve is called broken. And `hiss` is pre-1.0 and not
independently audited: new docs make no stronger claim.

## Every suite type (ML-KEM parameter set, curve, cipher or hash)

- **silent**: re-export the marker from `hiss::noise`: a curve through
  `src/noise/curve.rs` and the `curve` re-export in `src/noise/mod.rs`, a
  cipher or a hash in `src/noise/mod.rs`. A marker left out is one users
  cannot name the way they name the others, and nothing below notices it. Once
  it is re-exported, the next three items are gated.
- **gated**: add it to `SUITE` in `tests/macro_mirrors.rs`, under its family
  (`dh`, `kem`, `cipher` or `hash`); an entry compiles only if the type has
  that family's trait. A cipher's key type goes in `NOT_SUITE` instead.
  Checked by `the_suite_table_covers_every_root_export` and
  `not_suite_holds_only_traits_and_cipher_keys`.
- **gated**: add its name to `HISS_SUITE_TYPES` in
  `hiss-macros/src/codegen.rs` (checked by
  `hiss_suite_types_lists_every_suite_type_and_nothing_else`). Without it,
  every `# Usage` walkthrough `noise!` writes over the type is an uncompiled
  sketch. This changes `hiss-macros`, which is then released first
  (`CLAUDE.md`, "Releasing").
- **gated**: spell it in one `noise!` arm of `scripts/downstream-build.sh`
  (checked by `the_downstream_arms_spell_every_suite_type`); the Downstream
  gate then compiles that arm's walkthroughs.
- **silent**: the arm counts that `CLAUDE.md` states under "Why the
  downstream gate exists", if an arm was added.
- **gated**: the list of respellable names in the `noise!` docs in
  `hiss-macros/src/lib.rs` ("written as `hiss::noise`'s own type names"),
  checked by `the_noise_docs_name_exactly_the_suite_types`
  (`cargo test -p hiss-macros`).
- **silent**: benchmarks: `benches/noise.rs`, and the comparison benches in
  `hiss-interop/benches/` where `snow` or `clatter` has the type.
- **silent**: live interop in `hiss-interop/tests/` where `snow` or
  `clatter` has the type, or can be given it through its own trait (an
  adapter in `hiss-interop/tests/`, as `hiss-interop/tests/pq_clatter/mod.rs`
  does for SHA-384) (the Interop workflow; not a gate).
- **silent**: the documents that list or count the suite: `README.md`
  ("Supported suite", "How this is tested"), the "Suite and breadth" section
  of `src/lib.rs`, `SECURITY.md` ("Validated test vectors"),
  `docs/choosing.md` ("Which suite"), and the site's copy under `site/`
  where it names the suite (hiss's gates do not build the site).
- **silent**: a line under `## [Unreleased]` in `CHANGELOG.md`.

## An ML-KEM parameter set

- **gated**: the marker and its key and ciphertext types in
  `src/curve/mlkem/mod.rs`. `KemCurve` is sealed; read its "Requirement on
  implementations" in `src/curve/mod.rs` before adding a KEM that is not
  ML-KEM.
- **gated**: add it to `KEM_CURVES` in `hiss-macros/src/codegen.rs` (checked
  by `the_curve_families_match_the_traits`; the wrong-family diagnostics and
  `tests/ui_pq/kem_over_dh_curve.stderr` must match, as under `DH_CURVES`
  below).
- **gated**: an `ephemeral_only_mlkem!` invocation in `src/provider/mod.rs`
  (one invocation writes every `EphemeralOnly` impl for the parameter set),
  once any PQNoise handshake test over `EphemeralOnly` uses it.
- **silent**: `SharedKem` (`src/provider/shared/`) is generic over the
  parameter set; add the new one to `tests/shared_kem.rs`.
- **silent**: the private key's wipe tests (`src/curve/mlkem/tests.rs`,
  `tests/mlkem_heap.rs`) and its `Debug` pin in `tests/private_key_debug.rs`.
- **silent**: ACVP and Wycheproof vectors under `tests/vectors/mlkem/`, and
  `tests/vectors/mlkem/PROVENANCE.md`.
- **silent**: PQNoise suites over it in `tests/pqnoise_handshake.rs` and
  `tests/pqnoise_kat.rs`. For the frozen clatter corpus, the generator in
  `hiss-interop/tests/generate_pqnoise_vectors.rs` and the replay in
  `tests/pqnoise_kat.rs` change together: once either gains a suite,
  `clatter_corpus_is_the_instantiated_matrix` fails until the other does.
  New vectors are appended, never inserted (each vector's coins derive from
  its index): `tests/vectors/pqnoise/PROVENANCE.md`.
- **silent**: `docs/pqnoise.md` ("Suites and protocol names", "Message
  sizes"); `tests/guide.rs` reads the size table and assumes two parameter
  sets.
- **silent**: `hiss-apple/src/mlkem/`, whose Secure Enclave provider is
  written per parameter set; hiss's gates do not build it (the Apple
  workflow does).

## An ML-DSA parameter set

An ML-DSA marker is not a suite type: it stays out of `SUITE` and
`HISS_SUITE_TYPES`, and `tests/ui_mldsa/noise_suite.rs` pins that `noise!`
refuses one. The shipped sets are written side by side, by macros that take
one set's names and lengths, so a new set is mostly one more invocation of
each, and few of them fail anything when left out.

- **gated**: an `mldsa_set!` invocation in `src/curve/mldsa/mod.rs`, which
  writes the marker, the public key, private key and signature types, and
  their `Curve` and `SigningCurve` impls. It names `cryptoxide`'s
  verifying-key, signing-key and signature types and key-pair function for
  the set, and gives the public-key, signature and expanded signing-key
  lengths; assertions at the top of the macro compare each length with
  `cryptoxide`'s, so a wrong one does not build.
- **silent**: the rest of that invocation is checked by nothing: the
  protocol-name spelling `NAME` (`MLDSA87`), the security strength in bits
  that `generate`'s docs quote, and the marker's doc comment.
  `the_two_sets_differ_everywhere` in `src/curve/mldsa/tests.rs` pins the
  names and sizes of the shipped sets against literals; add the new one.
- **silent**: the private key in the `const _` item at the end of
  `src/curve/mldsa/mod.rs`, which stops the crate from building if an
  ML-DSA private key implements `SecretKey`. A key it does not name is not
  checked.
- **gated**: an `mldsa_signer!` invocation in `src/provider/mldsa/mod.rs`
  (`MlDsaSigner`'s `CryptoKeyProvider` and `SigningProvider` impls and
  their async mirrors, under every domain), once the set has a `per_set!`
  invocation in `src/provider/mldsa/tests.rs`: that module does not build
  without it.
- **silent**: the unit tests: a `per_set!` invocation in
  `src/curve/mldsa/tests.rs`, which takes a second set's public key,
  signature and lengths for its cross-set refusals, and one in
  `src/provider/mldsa/tests.rs`; `one_seed_two_unrelated_keys` compares two
  sets.
- **silent**: Wycheproof: the set's verification and sign-from-seed files
  under `tests/vectors/mldsa/wycheproof/`, verbatim at the pinned commit,
  and a `wycheproof_set!` invocation in `src/curve/mldsa/wycheproof.rs`,
  with tests that pin its counts as `verify_87` and `sign_seed_87` do. The
  files are read by name: a file no invocation names is never read.
- **silent**: ACVP: the parameter-set list in
  `tests/vectors/mldsa/acvp/filter.py`, and the three files it rewrites;
  then, in `src/curve/mldsa/acvp.rs`, a `run_set!` invocation, an arm and a
  slot in `run`, the counts in `acvp_keygen`, `acvp_siggen` and
  `acvp_sigver`, and `public_path!` cases in
  `acvp_hedged_siggen_through_the_public_path`. The filter and the replay
  change together: once the files hold the set's groups, the three count
  tests panic until `run` has its arm.
- **silent**: the C2SP/CCTV accumulated test in
  `src/curve/mldsa/accumulated.rs`, which folds each shipped set into a
  published value of its own, where that source publishes one for the set.
- **silent**: `tests/vectors/mldsa/PROVENANCE.md`: the files, their sizes,
  test counts and sha256, the per-set tables, what the filter drops, and
  the accumulated values.
- **silent**: a `check_set!` line, with the set's expanded signing-key
  length (FIPS 204 Table 2), in `tests/mldsa_heap.rs`, which pins the
  allocations and the wipe of the secret block.
- **silent**: the private key's `Debug` pin in `tests/private_key_debug.rs`
  (`mldsa_private_key_debug_is_redacted`).
- **silent**: `tests/ui_mldsa/` and `tests/ui_mldsa_pass/ok.rs`. The cases
  are written over ML-DSA-87, and `tests/ui_mldsa/wrong_set.rs` hands one
  shipped set's key to the other's provider impl. No snapshot lists the
  ML-DSA markers, so a new set moves none of them; a wrong-set case for it,
  with its compiling twin, is blessed with `TRYBUILD=overwrite`.
- **silent**: `scripts/downstream-build.sh`, whose ML-DSA arm runs
  `README.md`'s ML-DSA-87 snippet and the ML-DSA-65 choice in both
  consumers. A new set runs downstream only if the arm gains it.
- **silent**: the documents that name the sets or their sizes:
  `README.md` (the "Signatures" row of "Supported suite", the
  `MlDsaSigner` row under "Providers", "Signatures", the ML-DSA rows of
  "How this is tested"); `SECURITY.md` ("Scope", "In scope", "Out of
  scope", the ML-DSA rows of "Validated test vectors", "Signature
  malleability and encoding", "Randomness requirements", "Secret handling
  and zeroization", "Known limitations and non-goals"); `docs/choosing.md`
  ("Signatures beside the channel"); `docs/pqnoise.md`'s introduction; the
  module docs of `src/curve/mldsa/mod.rs` (the table under "Which set",
  the lengths in `Error`'s variants); `MlDsaSigner`'s docs,
  `src/provider/mod.rs`, `src/curve/mod.rs` and `src/lib.rs` where they
  list the sets; and the comment on `cryptoxide`'s features in
  `Cargo.toml`. `llms.txt` quotes `docs/choosing.md`'s ML-DSA sentences:
  once one of them changes, `llms_txt_quotes_the_guide_word_for_word` in
  `tests/guide.rs` fails until the quote follows.
- **silent**: a line under `## [Unreleased]` in `CHANGELOG.md`.

## A Diffie–Hellman curve

- **gated**: a module under `src/curve/`, declared in `src/curve/mod.rs`, with
  a zero-sized marker implementing `Curve` and `DhCurve`. `Curve::NAME` is the
  protocol-name component, spelled as the Noise specification spells it where
  it has one (`25519`, `448`).
- **silent**: `Curve::PublicKey` and `DhCurve::SharedSecret` must be
  `AsRef<[u8]>` (the wire encoding, and the `DHLEN` bytes mixed). The traits do
  not require it; a handshake does, so a curve without it compiles until the
  first handshake over it.
- **gated**: add it to `DH_CURVES` in `hiss-macros/src/codegen.rs` (checked
  by `the_curve_families_match_the_traits` in `tests/macro_mirrors.rs`). The
  wrong-family diagnostics beside it spell the list out by hand:
  `the_curve_lists_agree_with_each_other_and_the_diagnostics`
  (`cargo test -p hiss-macros`) fails until they match, and
  `tests/macro_ui.rs` until the snapshot that prints the list is re-blessed:
  `tests/ui_pq/dh_over_kem_curve.stderr` for a DH curve,
  `tests/ui_pq/kem_over_dh_curve.stderr` for an ML-KEM parameter set.
- **silent**: the curve list in the `CurveFamily` diagnostic note in
  `src/curve/mod.rs`.
- **gated**: an `ephemeral_only_keys!` and an `ephemeral_only_dh!`
  invocation in `src/provider/mod.rs` (and `ephemeral_only_sign!` for a
  curve that signs), once any handshake test over `EphemeralOnly` uses the
  curve. Each writes the synchronous impl and its async mirror from one
  body, so the async traits come with it.
- **silent**: the private key wipes itself on drop, pinned in the module's
  tests with `expect_wiped_on_drop` (`src/zeroize.rs`).
- **silent**: the private key's `Debug` is redacted outside `cfg(test)`,
  pinned in `tests/private_key_debug.rs`: integration tests are the only
  tests that see the build a consumer gets.
- **silent**: third-party primitive vectors under `tests/vectors/`, in a
  directory whose PROVENANCE.md says where they came from (as
  `tests/vectors/wycheproof/PROVENANCE.md` does), read through
  `tests/common/vectors.rs`, and their total pinned, as the P-384 and P-521
  Wycheproof tests do.
- **silent**: handshake tests over the curve, as `tests/x448_handshake.rs`
  and `tests/nist_curves_handshake.rs` are for theirs. The third-party
  `cacophony` corpus (`tests/noise_cacophony.rs`) covers only `25519` and
  `448`.

## A cipher

- **gated**: a marker implementing `Cipher` in `src/noise/cipher.rs`:
  `NAME` as the Noise specification spells it (`ChaChaPoly`, `AESGCM`),
  `TAG_SIZE`, and a `Key` type that `Cipher::key` builds once per key.
- **silent**: the key type wipes itself on drop, with a test as
  `chachapoly_key_scrubs_on_drop` does for `ChaChaPolyKey`.
- **silent**: the nonce encoding is the cipher's own (Noise §12.3 and §12.4:
  ChaChaPoly's counter little-endian, AESGCM's big-endian), and the two
  agree at counter 0; `nonces_differ_in_byte_order_from_counter_one` pins
  the two today. Third-party vectors for a new cipher must reach a counter
  of 1 or more.
- **silent**: primitive vectors, as `src/noise/cipher/wycheproof.rs` replays
  Wycheproof's AES-GCM set.
- **silent**: the size figures quoted for a cipher state, in
  `src/noise/cipher.rs`, `src/noise/cipher_state.rs`, `README.md` and
  `src/lib.rs`.
- **silent**: the `transport_1KiB` group in `benches/noise.rs`, and suites
  over the cipher in `tests/noise_cacophony.rs`, `tests/pqnoise_handshake.rs`
  and `tests/pqnoise_kat.rs`.

## A hash

- **gated**: a marker implementing `Hash` in `src/noise/hash.rs`: `NAME` as
  the Noise specification spells it where it has one (`BLAKE2b`, `SHA256`),
  otherwise an unofficial spelling the docs call unofficial (`SHA384`);
  `HASH_LEN` of at least 32, since every cipher key is the first 32 bytes
  of an HKDF output (the specification allows 32 or 64; a length outside
  that, as `Sha384`'s 48, extends its truncation rule, and the module docs
  of `src/noise/hash.rs` say so); and its HMAC.
- **silent**: primitive vectors for the hash and its HMAC from the relevant
  standard, as `sha256_matches_nist_vectors` and `sha256_hmac_rfc4231` are
  for SHA-256.
- **silent**: suites over the hash in `tests/noise_cacophony.rs`,
  `tests/pqnoise_handshake.rs` and `tests/pqnoise_kat.rs`. The `cacophony`
  corpus has only the specification's four hashes; for any other, the
  frozen vectors come from `hiss-interop/tests/generate_p256_vectors.rs`
  and `hiss-interop/tests/generate_pqnoise_vectors.rs`, through an adapter
  where `snow` or `clatter` does not ship the hash
  (`hiss-interop/tests/snow_adapter/mod.rs`,
  `hiss-interop/tests/pq_clatter/mod.rs`), and are replayed by a module in
  `tests/noise_kat.rs` (classical) and by `tests/pqnoise_kat.rs` (PQNoise);
  new vectors are added, never moved.
- **silent**: a `HASH_LEN` other than 32 or 64 also pins the engine at
  that length against values computed outside `hiss`, as
  `hashlen_48_matches_a_reference_outside_hiss` and
  `hashlen_48_cipher_key_is_the_first_32_bytes` in
  `src/noise/symmetric_state.rs` and `symmetric_state_sha384_name_boundary`
  in `src/noise/mod.rs` do for 48, and names the length in the truncation
  comments of `src/noise/symmetric_state.rs`.
- **silent**: an HMAC taken from `cryptoxide` needs the `cryptoxide`
  requirement in `Cargo.toml` to reach the release that ships its
  `Algorithm` impl; the comment above that requirement says which release
  brought what.
- **silent**: a `pqN` vector over the hash, appended to
  `tests/vectors/pqnoise/pqn_hiss.json` by `generate_pqnoise_pqn_vectors`;
  for a hash the `cacophony` corpus lacks, a classical round trip as well,
  as `tests/sha384_handshake.rs` is for `Sha384`.
- **silent**: each new or grown vector file recorded beside its siblings:
  `tests/vectors/pqnoise/PROVENANCE.md`, and the file table and the
  regeneration commands in `hiss-interop/README.md`.
- **silent**: every hash list and hash count: the module docs of
  `src/noise/hash.rs`, the protocol-name grammar in `docs/pqnoise.md`, the
  Hash rows of `docs/choosing.md` and of the Scope table in `SECURITY.md`,
  and `TODO.md`. A hash outside the specification is said to be so wherever
  the hash list appears: those, `README.md` and `src/lib.rs`.

## A built-in pattern

Classical (Diffie–Hellman):

- **gated**: a marker-mode `hiss_macros::noise!` invocation (no suite) in
  `src/noise/pattern.rs`. `noise!` checks the Noise rules and the `WellFormed`
  fold when hiss builds.
- **silent**: a known-answer test in `tests/noise_kat.rs` and its vector,
  appended to `tests/vectors/noise/p256_chachapoly_blake2b.json` by
  `hiss-interop/tests/generate_p256_vectors.rs` (`hiss-interop/README.md`,
  "Regenerating the frozen P-256 vectors": additions only).
- **silent**: `PATTERNS` in `tests/noise_cacophony.rs`, if the `cacophony`
  corpus has the pattern; negative cases in `tests/noise_negative.rs`.
- **silent**: the "Classical patterns" row of `README.md`'s suite table.
  Once it lists the pattern, `guide_places_every_shipped_pattern_and_names_no_other`
  in `tests/guide.rs` fails until `docs/choosing.md` places it and the count
  in that test moves.
- **silent**: the pattern counts in prose ("seventeen") in `README.md`,
  `src/lib.rs` and `SECURITY.md`.

PQNoise:

- **gated**: a marker with its wire name (`as "pq…"`) in the `pq` module of
  `src/noise/pattern.rs`.
- **gated**: the same wire name and tokens in `SHIPPED_PQ` in
  `hiss-macros/src/parse.rs` (checked by
  `shipped_pq_names_every_pqnoise_marker_and_nothing_else`); a marker left out
  is a name users can redefine with other tokens.
- **silent**: `PATTERNS` and a `pq_pattern!` arm in
  `tests/pqnoise_common/mod.rs`, then the pattern in the suites of
  `tests/pqnoise_handshake.rs` and `tests/pqnoise_kat.rs`.
- **silent**: frozen vectors. If `clatter` implements the pattern, a `Shape`
  in `SHAPES` in `hiss-interop/tests/pq_clatter/mod.rs` and the generator's
  matrix, appended at the end; if not, a self-generated lock as for `pqN`
  (`tests/vectors/pqnoise/PROVENANCE.md`).
- **silent**: `docs/pqnoise.md` ("Patterns", "Message sizes"). Once the size
  table has the row, `tests/guide.rs` fails until its row count moves.
- **silent**: the "PQNoise patterns" row of `README.md`'s suite table, then
  `docs/choosing.md` as for a classical pattern; the PQNoise tables of
  `README.md` and `SECURITY.md`.

## Naming new public items

New code follows these names. The items listed as exceptions predate the
convention; renaming them is a breaking change, left for a future 0.x minor
that ships the new names beside deprecated forwards for one release.

- **Markers** are named for the primitive (`MlKem768`, `ChaChaPoly`,
  `Blake2b`); `NAME` holds the protocol-name spelling.
- **Key and ciphertext types** are the marker's name plus `PublicKey`,
  `PrivateKey` or `Ciphertext` (`MlKem768PrivateKey`). Exceptions:
  `SoftwareX25519PrivateKey`, `SoftwareX448PrivateKey`,
  `SoftwareEd25519PrivateKey`, the `P256r1…`, `P384r1…` and `P521r1…` keys,
  and the Secure Enclave `provider::apple::P256r1PrivateKey`, which shares its
  name with the software key.
- **Sizes**: every fixed-size key, ciphertext or secret has `pub const SIZE:
  usize`. Exceptions: the X25519, X448 and Ed25519 keys, the P-curve public
  keys and `SharedSecret` have none; ML-KEM and ML-DSA private keys have
  `SEED_SIZE`.
- **Bytes**: `from_bytes` parses, whether or not it can fail; `as_bytes`
  borrows the encoding as `&[u8; SIZE]`. Exceptions: `to_bytes` on the
  P-curve and ML-KEM types (and `P256r1PublicKey::to_bytes` returns a slice);
  `try_from_bytes` on the Ed25519 and P-256 signatures; `SharedSecret::new`
  wraps its bytes.
- **Seeds**: `from_seed` and `seed()` only where the standard defines the
  private key as a seed (FIPS 203's `d ‖ z`, FIPS 204's `ξ`, RFC 8032's
  Ed25519 seed); every other secret is bytes. Exception: ML-KEM's
  `to_seed()`.
- **Public key**: `public_key()`, returning an owned public key. Exceptions:
  `public()` on the P-curve private keys (a `Result` on the Secure Enclave
  one); ML-KEM's `public_key()` returns a reference, and so does ML-DSA's:
  its public key is 1952 or 2592 bytes, too large to copy on every call.
- **Generation**: `generate<R: CryptoRng>(rng: R) -> Result<Self, Error>`,
  fallible or not, so a later backend can fail without an API change.
  Exceptions: the X25519, X448 and Ed25519 private keys and `Psk` return
  `Self`; the Secure Enclave `provider::apple::P256r1PrivateKey` takes no
  RNG (`generate_ephemeral()`, `generate_secure_enclave_ephemeral()`,
  `generate_secure_enclave(label)`).
- **Errors**: one `Error` enum per module; a length error carries the length
  it got, `InvalidPublicKeyLength(usize)`. Exception: the P-curve and ML-KEM
  errors' unit `InvalidPublicKeyLength`.
- **Secret `Debug`**: the type name and `(..)`, from `Formatter::debug_tuple`, outside
  `cfg(test)`. Exception: the X25519, X448 and Ed25519 private keys print
  `Name { .. }`.
- **Records**: an API that sends and receives records in order uses `send`
  and `receive`, as `Transport` does; a method that takes an explicit
  counter ends in `_at`. Exceptions: `encrypt` and `decrypt` on
  `TransportSend` and `TransportRecv`, and `encrypt_next` on `DatagramSend`.
