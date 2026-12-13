# Changelog

All notable changes to `hiss-apple` are documented here. It is versioned
separately from `hiss`, whose changes are in the repository's
[CHANGELOG.md](https://github.com/primetype/hiss/blob/main/CHANGELOG.md).

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this crate adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.2] - 2026-12-13

Requires `hiss` `>=0.5.4, <0.6`.

### Added

- `hiss_apple::mldsa`: Secure Enclave custody of ML-DSA-87 and ML-DSA-65
  signing keys. `SecureEnclaveSigner` is a hiss `SigningProvider` (and its
  async mirror) for `MlDsa87<D>` and `MlDsa65<D>` under every signing domain,
  built with an explicit policy (`with_policy`) or with an owner check
  (`with_owner_check`, `OwnerCheck`, which fixes `RequireEnclave`); there is
  no default policy. Its keys, `AppleMlDsa87PrivateKey` and
  `AppleMlDsa65PrivateKey`, report their custody and round-trip through the
  same `StoredKey` records as ML-KEM keys. `check_mldsa87` / `check_mldsa65`
  make one signature and verify it; `mldsa::enclave_status` is the ML-DSA
  shim's diagnostic. ML-DSA-87 is the recommended set; ML-DSA-65 is a choice
  for a caller that pairs it with ML-KEM-768.
- `KeychainSlot::new_mldsa87` and `new_mldsa65` (services
  `{namespace}.mldsa87` and `{namespace}.mldsa65`), also at
  `hiss_apple::mldsa::keychain`.
- `Operation::Sign`, and the `EnclaveFailure` variants `Sign`,
  `BadSignatureLength`, `OwnerCheckCanceled`, `OwnerCheckFailed` and
  `OwnerCheckUnavailable` (the owner-check ones classified from the codes the
  SDK declares; of the three, only a prompt canceled by the user was
  observed).
- Record codes 3 (ML-DSA-65) and 4 (ML-DSA-87), whose software payload is the
  32-byte seed. The record layout and version are unchanged; this crate's
  earlier releases refuse codes 3 and 4 as `WrongParameterSet`.

### Changed

- `KeychainError::WrongParameterSet`'s message is now "record is for another
  algorithm or parameter set than the slot's" (it was "record is for the
  other ML-KEM parameter set"). It is the only run-time text that changed.
- The documentation of the types shared by both modules (`Policy`,
  `Custody`, `StoredKey`, `StoredKeyError`, `EnclaveStatus`, `EnclaveFailure`)
  covers ML-DSA keys too.
- The Swift shim is three files: `swift/common.swift` (status codes and the
  helpers both modules use), `swift/mlkem.swift` and `swift/mldsa.swift`.
  The ML-KEM functions and their answers are unchanged.

## [0.1.1] - 2026-12-07

Requires `hiss` `>=0.5.3, <0.6`.

### Changed

- The `hiss` requirement is `>=0.5.3, <0.6` (it was `>=0.5.0, <0.6`): 0.5.3
  is the release this crate is verified with, and the one that has the
  `HedgedKem` wrapper the documentation below refers to.
- Cross-compiling for macOS or iOS from a host that is not a Mac now fails
  with a message that names the build-script override
  (`[target.<triple>.hiss_apple_shim]`, which builds software-only), instead
  of advising to install Xcode. The README's build requirements say so.
- The plain-clang staticlib link check is `ci/staticlib-link.sh`, which
  ships in the package; the Apple workflow runs it, and the release check of
  the packaged crate runs the same script.
- A new unit test compares the Swift shim's status codes with the Rust
  table that maps them, by reading both sources: a code renumbered on one
  side only (for example an enclave failure landing on `OS_TOO_OLD`, which
  falls back to software under `PreferEnclave`) now fails `cargo test` on
  every target.

### Documentation

- The end-to-end example in the `mlkem` module no longer accepts any
  initiator: its pqIK identity hook accepts only an enrolled client key and
  returns `HandshakeError::PeerRejected` otherwise, and says that a hook
  returning `Ok(())` for every claim accepts anyone.
- `SecureEnclaveKem::check`, `enclave_decapsulation_failures` and the
  README's operational advice say what a handshake's error source is when
  the provider is wrapped in `hiss`'s `HedgedKem`: `HedgedKemError`, which
  holds this crate's `Error` in its `Provider` variant. Its `NotBound`
  variant is not an enclave error, and the README's retry advice no longer
  covers it.

## [0.1.0] - 2026-12-05

Requires `hiss` `>=0.5.0, <0.6`.

### Added

- The `mlkem` module: Secure Enclave custody of static ML-KEM keys on macOS
  and iOS 26 or later, with a software fallback. `SecureEnclaveKem` is a hiss
  `KemProvider` for ML-KEM-768 and ML-KEM-1024; `AppleMlKem768PrivateKey` and
  `AppleMlKem1024PrivateKey` report their `Custody`; a `Policy`
  (`PreferEnclave`, `RequireEnclave`, `SoftwareOnly`) decides when key
  generation falls back to software. Keys convert to and from a `StoredKey`
  record, which carries a `fingerprint()` to pin at enrolment;
  `keychain::KeychainSlot` (macOS and iOS) keeps records in the Data
  Protection Keychain. `enclave_status()` and
  `enclave_decapsulation_failures()` are diagnostics. Non-Apple targets build
  the same API, minus the keychain helper, with software custody only.
