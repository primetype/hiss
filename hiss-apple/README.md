# hiss-apple

Apple-platform key custody for [`hiss`](https://github.com/primetype/hiss):
Secure Enclave custody of static ML-KEM keys on macOS and iOS, with a
software fallback. Its API is the `hiss_apple::mlkem` module.

A companion crate in the hiss repository, separate from `hiss` and versioned
on its own; its changes are in
[CHANGELOG.md](https://github.com/primetype/hiss/blob/main/hiss-apple/CHANGELOG.md).
Its types implement `hiss`'s traits, so a project that uses it depends on both
crates, with a `hiss` version that this crate's own `hiss` requirement accepts:
the two must resolve to the same `hiss`.

## What it is

`SecureEnclaveKem` is a hiss `KemProvider` for ML-KEM-768 and ML-KEM-1024. On
macOS and iOS 26 or later it keeps a party's **static** key in the Secure
Enclave through CryptoKit: decapsulation with that key runs inside the Secure
Enclave and the key cannot be exported. **Ephemeral keys and encapsulation
stay in software**, through hiss's own ML-KEM. Where the device has no Secure
Enclave available, static keys fall back to hiss's software ML-KEM, and every
key reports its custody (`custody()`).

The wire format is unchanged: a peer does not need to know where a party's
static key is held.

**No prompts.** An enclave key is created with usage-only access control:
`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` with `.privateKeyUsage`, and
no user-presence, biometric or password requirement. Using it never raises a
Touch ID, Face ID or password prompt, so a pqIK or pqIKpsk1 responder can
decapsulate an unauthenticated (possibly forged) message 1 without involving
the user. The key is usable once the device has been unlocked once since boot.

Usage, end to end (enrolment, start-up, one pqIK handshake), is the example in
the `hiss_apple::mlkem` module documentation (`cargo doc --open`).

## Fallback rules

The policy decides, and key generation alone decides when to fall back. It
never consults `enclave_status()`.

| Situation | `PreferEnclave` (default) | `RequireEnclave` | `SoftwareOnly` |
|---|---|---|---|
| static key generation succeeds | enclave key (after a pairwise check) | enclave key | software key `Requested`, **no enclave call** |
| generation reports an enclave failure (`Enclave { .. }`) | **error, no fallback** | error | — |
| generation reports `OsTooOld`, `NoSecureEnclave` or `UnsupportedTarget` | software key `Fallback(reason)` | `Err(Unavailable(reason))` | — |
| generation reports `EnclaveUnreachable` | `Err(Unavailable(EnclaveUnreachable))` | `Err(Unavailable(EnclaveUnreachable))` | — |
| ephemeral key | software `Ephemeral` | software `Ephemeral` | software `Ephemeral` |
| `from_stored`, enclave record, loads | enclave key | enclave key | `Err(Policy)`, no enclave call |
| `from_stored`, enclave record, `Unavailable(u)` | `Err(Unavailable(u))`, **never a new software key** | `Err(Unavailable(u))` | `Err(Policy)`, no enclave call |
| `from_stored`, software record | software key (reason as recorded) | `Err(Policy)` | software key |
| a software static (not `Ephemeral`) used by the provider | accepted | `Err(Policy)` | accepted |
| an enclave static used by the provider | accepted | accepted | `Err(Policy)` |
| encapsulation | software | software | software |

`NoSecureEnclave` means CryptoKit reported no Secure Enclave available to this
process. `EnclaveUnreachable` means it reported none on hardware that has one;
CryptoKit can report this when the system token service is not reachable. That
may be transient, or persistent for a process that cannot reach the service
(see Unknowns). `PreferEnclave` does not fall back on it. Deployments known to
have an enclave should enrol with `RequireEnclave`.

On Macs where the crate cannot confirm a Secure Enclave (Intel Macs, virtual
machines), a 'no enclave' answer at enrolment yields a software key under
`PreferEnclave`, even if the condition was transient. A build made
software-only (`DOCS_RS`, Mac Catalyst, arm64e, a build-script override) enrols
software keys on any hardware. `custody()` reports this in every case; use
`RequireEnclave` where it matters.

Fallback happens only at generation. Custody is fixed when a key is created:
no API moves a key between the Secure Enclave and software, and a stored
enclave record that cannot be loaded is an error. Re-enrolling creates a new
identity, which peers must learn.

Non-Apple targets build the same API, minus the keychain helper, with software
custody only.

## Policies and the start-up rule

The policy is a deployment constant: use the same value at enrolment and at
every start-up, and never derive it from a stored record or from
`enclave_status()`.

At enrolment, keep the public key and the record's fingerprint
(`StoredKey::fingerprint`) in the app's configuration, where whoever can write
the record cannot write. At start-up:

1. compare the fingerprint of the record you read with the pinned value
   **before** `from_stored`, so a rewritten record is never loaded (for
   bytes read from a file, `StoredKey::from_bytes` gives the value to call
   `fingerprint()` on);
2. `from_stored(bytes, POLICY)`, which verifies that the record matches its
   fingerprint;
3. compare `public_key()` with the pinned public key.

Comparing the public key detects a substituted key pair, under any policy. It
does not detect a change to the second half of a software key's seed, which
leaves the public key unchanged; the fingerprint, which covers the whole
record, does.

`RequireEnclave` lets an `Ephemeral` key pass, because hiss passes its
handshake ephemerals through the same provider: a key from
`generate_ephemeral` used as a static therefore also passes. Do not do that;
`to_stored` refuses it.

If enrolment returns `Unavailable(EnclaveUnreachable)` or an
`Enclave { operation: Generate, .. }` error, the device has a Secure Enclave
that cannot be used right now: retry later, or enrol deliberately with
`SoftwareOnly`.

## Persistence and entitlements

`to_stored` and `from_stored` convert a key to and from a record of bytes. A
software record **is the plaintext 64-byte seed**: treat it as the secret key.
`StoredKey` is wiped on drop; copies you make are yours to wipe.

- Use the keychain helper on Apple platforms,
  `hiss_apple::mlkem::keychain::KeychainSlot` (`new_768` / `new_1024` with
  your reverse-DNS namespace, then `store`, `load`, `delete`). It stores the
  record in the Data Protection Keychain (`AfterFirstUnlockThisDeviceOnly`,
  not synchronised), where only your app's access group can write it, and
  `ThisDeviceOnly` items are not migrated to another device. `store` adds the
  item or updates it in place, and refuses a record of the other parameter
  set. `load` returns the record unparsed: compare its `fingerprint()` with
  the pinned value, then call `from_stored`. The Data Protection Keychain
  needs a team-prefixed `keychain-access-groups` entitlement and a
  provisioning profile on macOS; ordinary app signing provides it on iOS.
  Without it, `store` is expected to fail with `MissingEntitlement` (not
  tested by this crate), but `load` does not necessarily report it: from a
  binary without the entitlement it can return `Ok(None)`, as if the slot
  were empty, so an app missing the entitlement can see "not enrolled" at
  start-up instead of an error. The enclave key itself needs no entitlement.
  The keychain framework's own copies of a record (a software record's seed
  included) are not wiped by this crate.
- If you use a file instead: give it mode 0600, exclude it from backup
  (`isExcludedFromBackup`), and do not copy it between machines. On macOS,
  Migration Assistant may still copy files to a new Mac, so prefer the
  keychain.

A stored record's header and checksum are verified before its blob is passed
to CryptoKit. The checksum covers the whole record and detects damage, not
tampering: it is not keyed, so whoever can rewrite a record can also recompute
it. Load only records this crate wrote, and keep them where only your app can
write. Someone who can rewrite a record can make loading fail, or, under any
policy, substitute a different key (a software key, or another Secure Enclave
key created on the same device) unless you compare the enrolled public key.
For a software record they can also keep the key pair and change the second
half of its seed, which determines ML-KEM's implicit-rejection values and does
not show in the public key; compare `StoredKey::fingerprint` with the value
pinned at enrolment to detect that, or any other change to the record. hiss's
own P-256 Secure Enclave path cannot have a software key substituted; this
crate can, for that reason.

## What enclave custody does and does not protect

- Decapsulation with the static key runs inside the Secure Enclave, and the
  key cannot be exported. An attacker who runs code on the device can use the
  key while that lasts (to impersonate the party, or to decrypt recorded pqIK
  first messages), and loses it when that ends.
- Apple states that a Secure Enclave key cannot be used on another device.
  This crate has not tested it.
- The key record is bound to the device, not to the app: another process of
  the same user that obtains a copy can use it. Keep it in the keychain under
  your access group.
- The shared secret, the session keys, the ephemeral keys and the plaintext
  are in process memory, as with software custody. Enclave custody adds no
  post-quantum strength and gives peers no attestation.

## Operational advice

An enclave operation is a synchronous request to a system service and can
block for an extended time. Do not call `from_stored`, `check`,
`enclave_status` or a responder read on the iOS main thread; run them on a
bounded worker pool with a per-handshake deadline.

Size rate limits from the Secure Enclave's capacity, which is shared by the
whole device. On an Apple M4 Max, one decapsulation by a single caller took a
median of about 2.2 ms (ML-KEM-768) and 2.8 ms (ML-KEM-1024). The Secure
Enclave serves one request at a time for the whole device, so N concurrent
callers, in this process or in others, each wait up to about N times as long,
and the device as a whole completes roughly 450 (ML-KEM-768) or 360
(ML-KEM-1024) decapsulations per second. In pqIK, every message 1 costs one
such decapsulation before the initiator is authenticated: rate-limit per
source and globally before reading it, and cap handshakes in flight. When the
server is exposed, prefer a pattern whose first static decapsulation comes
after a round trip and one software decapsulation (pqXX).

A handshake reports an enclave decapsulation error as
`HandshakeError::Crypto`. With `SecureEnclaveKem` used directly, its source
downcasts to this crate's `Error`
(`Error::Enclave { operation: Operation::Decapsulate, .. }`). With the
provider wrapped in `hiss`'s `HedgedKem`, the source is
`HedgedKemError<Error>`: downcast to that type and match `Provider(e)`, or
take the source's own `source()` and downcast that.
`HedgedKemError::NotBound` is not an enclave error and is not worth a
retry. A forged message is `DecryptionFailed`. Treat `Crypto` exactly like
a failed tag in what you send back to the peer. On an enclave error, a
responder may retry message 1 a bounded number of times with a new
responder state and the same bytes; a fault in a later read, such as an enclave initiator's pqIK message 2, ends that
handshake, which restarts from message 1. `enclave_decapsulation_failures()`
counts the enclave's own errors, and `SecureEnclaveKem::check::<C>(&key)`
runs a pairwise check that returns the error itself: both remain as
diagnostics.

## Build requirements

- Xcode with SDK 26 or later (Command Line Tools older than 26 do not build
  it). iOS builds need the iOS platform installed (Xcode Settings >
  Components, or `xcodebuild -downloadPlatform iOS`).
- The build uses the selected Xcode's Swift toolchain (`DEVELOPER_DIR` or
  `xcode-select`); a `TOOLCHAINS` setting is ignored.
- `IPHONEOS_DEPLOYMENT_TARGET` 13.0 or later. On macOS,
  `MACOSX_DEPLOYMENT_TARGET` 10.15 or later for the Intel slice; the arm64
  slice is built for 11.0 or later (rustc raises a lower value to 11.0), so
  one `MACOSX_DEPLOYMENT_TARGET=10.15` is accepted for both slices of a
  universal app. (The x86_64 slice has not been linked here.)
- A Mac host. Cross-compiling for a macOS or iOS target from another host
  fails with a message that names the override below: an empty
  `[target.<triple>.hiss_apple_shim]` table in `.cargo/config.toml` builds
  that target software-only instead.
- Linking from Xcode: the static library needs no Swift sources in the app
  target and no extra library search paths.
- A `[target.<triple>.hiss_apple_shim]` override, `DOCS_RS`, Mac Catalyst
  or arm64e builds software-only. The build prints a warning for the last
  three, but Cargo shows build warnings only for path and workspace
  dependencies: a project that depends on this crate from a registry or by
  git sees none, and a build-script override prints none at all. Check
  `custody()` at run time.

## Testing

`cargo test` runs everything. The tests that need a Secure Enclave check for
one first; where there is none they return early and still report as passed.
Each prints a `SKIPPED` line, which `cargo test` shows only with
`cargo test -- --nocapture`. Set `HISS_APPLE_REQUIRE_ENCLAVE=1` to make them
fail instead. Run them from a Terminal in the logged-in session (not over
ssh). The keychain round trip (`keychain_round_trip`) is ignored by default:
it needs a codesigned test binary with a `keychain-access-groups`
entitlement, and it writes to the keychain.

This crate has been built and linked for iOS, but never run on an iOS device
or in the iOS simulator. The `OsTooOld` and `NoSecureEnclave` fallbacks are
tested only against a simulated backend in the unit tests.

## Unknowns

- Whether Secure Enclaves other than the one tested (Apple M4) support ML-KEM
  keys: Intel Macs with a T2 chip, earlier Apple-silicon Macs, and A-series
  iPhones and iPads. If one reports a Secure Enclave but cannot create ML-KEM
  keys, generation under `PreferEnclave` returns an error rather than falling
  back; use `SoftwareOnly` there.
- Behaviour on macOS or iOS older than 26 (expected: `Unavailable(OsTooOld)`);
  not run.
- Whether processes outside a logged-in user session (launch daemons, ssh
  sessions, before login) can use Secure Enclave keys; not tested. If they
  cannot, they get `EnclaveUnreachable`.
- Whether App-Sandboxed macOS apps (Mac App Store) can use Secure Enclave keys
  through this crate; not tested.
- Loading a record restored or migrated onto a different device; not tested.
- Use of a key record by another user account on the same Mac; not tested.
- Whether CryptoKit wipes its copy of the shared secret.
- Whether GitHub's macOS runners expose a Secure Enclave.
- iOS devices, the iOS simulator and iOS apps running on a Mac; built and
  linked, not run.
