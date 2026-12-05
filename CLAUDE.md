# hiss — project instructions

## Release gates (hard rules)

A release may be cut **only when every gate below is green on the exact commit
being released**. No exceptions — if a gate fails, the release is blocked until
it is fixed, not deferred to "the next patch."

| Gate | Command | Bar |
|------|---------|-----|
| Compiles | `cargo build --all-features --all-targets` | clean build |
| Format | `cargo fmt --all --check` | no diff |
| Lints | `cargo clippy --all-features --all-targets -- -D warnings` | zero warnings |
| Docs | `cargo doc --no-deps` and `--all-features`, `RUSTDOCFLAGS=-D warnings` | no broken intra-doc links |
| Tests | `cargo test` **and** `cargo test --all-features`, and `cargo test -p hiss-macros` (the macro crate's unit tests, which pin what generated docs say a read proves and the rules `noise!` checks) | all pass |
| KAT | `cargo test --all-features --test noise_kat --test noise_cacophony --test pqnoise_kat` (Noise known-answer vectors: snow-generated P-256 + third-party cacophony over both ciphers + clatter-generated PQNoise, with a self-generated pqN lock) | all pass |
| Wycheproof | P-256 ECDSA/ECDH and AES-GCM Wycheproof vectors — lib unit tests, run under `cargo test --all-features` | all pass |
| MSRV | `cargo +<MSRV> check --all-features --all-targets` | passes on the declared MSRV |
| Coverage | `cargo llvm-cov` (gated total — see `.github/workflows/coverage.yml`) | ≥ 80% lines / 75% regions |
| Benchmarks | `cargo bench` | builds and runs clean |
| Supply chain | `cargo deny check` | clean |
| Downstream | `scripts/downstream-build.sh` | fresh resolve, no lockfile, builds + runs the README quickstart, compiles the doctests `noise!` emits |

These mirror the CI pipeline (`Check` → `Test` → `Coverage`), plus `Downstream`,
which runs alongside `Check` rather than inside it — it is the one gate that
also needs a `schedule:` trigger, and a cron on `Check` would drag `Test` and
`Coverage` along with it. CI green on the release commit satisfies every gate
**except benchmarks**, which CI does not run — validate `cargo bench` locally
before releasing.

### Why the downstream gate exists

Be precise about what this gate does and does not fix, because the obvious
story is wrong. The root `Cargo.lock` is **not** committed (`.gitignore`) and
no CI job passes `--locked`, so CI already re-resolves from the index on every
run. When eccoxide 0.4.3 changed `PointAffine::decompress` from `Option` to
`CtOption` in a *patch* release that `eccoxide = "0.4"` resolved to,
`clippy-doc`, `msrv`, `Test` and `Coverage` would every one of them have gone
red on the next run. They stayed green only because no run happened between
0.4.3 landing and the fix.

Where a stale lockfile genuinely masks a broken requirement is **locally**: a
working tree keeps its untracked `Cargo.lock` indefinitely, and every gate in
the table above is run locally when cutting a release. That is the worst
possible moment to be reading a months-old pin.

So what the gate adds, concretely:

1. The local release-gate run stops being masked by a stale untracked lock.
2. hiss is consumed as an **out-of-workspace path dependency**, so its
   dev-dependencies are absent. In-repo builds unify features across the dev
   graph; a consumer gets none of that, and a feature that only ever arrives
   via a dev-dependency surfaces as a build failure only here.
3. The README quickstart is compiled *and executed* against the exact
   dependency pairing the README advertises (`hiss` + `rand = "0.10"`).
4. The `# Usage` doctests `noise!` emits are compiled — over fourteen patterns
   chosen to reach every arm of its two walkthrough generators. Eight
   classical: pre-message keys (local and remote), a plain PSK and a per-peer
   lookup, declared payloads on a sent and a received message, the identity
   hook on a read that reveals `s`, a one-way role that only writes (its
   halves bound as `TransportSend` / `TransportRecv`), the staged
   intro/complete walkthrough on a msg1 ending `…, s, ss` (with a payload on
   one arm, a psk ahead of the `s` on another, a trailing psk — which
   `complete()` takes as an argument — on a third, and a one-way read on a
   fourth, `X`), a payload and a static keyed only from public values on a
   read no DH has yet proven (`INpsk2`), and a static first proven by a later
   handshake message of its writer (`I1N`). Six PQNoise: a pending responder
   that `confirm`s and `vouch`es a `Claimed` msg-1 payload, with the staged
   `read_message_1_intro` → `complete()` walkthrough (pqIK);
   `claimed_static()` after an `s` read mid-handshake, with `Claimed` payloads
   on msgs 2 and 3 (pqXX); a pending initiator (pqNX); pre-known statics on
   both sides shown as `claimed_static()` right after construction (pqKK); the
   one-way `TransportSend` / `TransportRecv` (pqN); and a PSK lookup over a
   `Claimed` identity, with the staged walkthrough that takes the PSK at
   `complete()` (pqIKpsk1). Nothing else compiles them: doctests do not
   run for binaries, and hiss's own `noise!` invocations are marker-mode,
   which emits no walkthrough. Each arm's rendered walkthroughs are also
   grepped, inside the example blocks only, for the lines it exists for (a
   `vouch`, a `confirm`, the identity hook's call on XX, IK and pqIK, the
   staged intro/complete pair on pqIK and pqIKpsk1 with its comment on what
   completing shows, a one-way half bound by type), and the reading role's
   method docs for the generated sentences on what a read proves and how a
   payload or static is keyed — for the cases these arms reach (proven at
   once; `ss` alone, with and without a PSK, until the first transport
   message or never, including what a staged mid-state's `claimed_static`
   says stands behind the key; unproven until the first transport message or
   a later handshake message; that a KEM staged read pays its `skem`
   decapsulation in the intro, and what its `complete()` does and does not
   show, with and without a PSK; and, on pqXX, where a pending and a
   completing reader each release a `Claimed` payload), not for every
   sentence the generator can write: the rest are pinned by
   `cargo test -p hiss-macros` in the Tests row. Sabotage one arm so that it
   stops compiling or drops one of those lines, and every other gate stays
   green while this one goes red — which is the point. The arms also spell
   every suite type in the macro's `HISS_SUITE_TYPES` list, both KEMs
   included; a per-arm doctest count goes red when a walkthrough vanishes, and
   a sketch-sentinel grep goes red when one silently degrades to an uncompiled
   sketch — the exact failure of a type missing from that list, which leaves
   every other gate green.
5. The `default-features = false` consumer is covered.
6. On its monthly cron it catches an upstream break during an idle window,
   rather than at the next push — which, after a quiet stretch, is the
   release commit itself.

Two rules follow:

1. Every dependency requirement carries an explicit range, and widening one
   needs a green `scripts/downstream-build.sh` behind it — not a lockfile.
2. A caret bound (`"0.4"`) is not by itself protection. It already means
   `>=0.4.0, <0.5.0`; it does nothing about a breaking change shipped *within*
   the `0.4.x` line, which is exactly what happened.

### Occasional checks (not gates)

`hiss-interop/` (out-of-workspace, unpublished, own lockfile) holds everything
that links `snow` or `clatter`: the live interop tests, the `#[ignore]`
generators behind the frozen P-256 and PQNoise corpora, and the hiss-vs-snow
and hiss-vs-clatter comparison benches. It runs on its own workflow
(`interop.yml`: monthly cron with a fresh `cargo update`, manual dispatch,
push to `main`) — no gate above depends on it, and `cargo test` in this repo
builds nothing snow- or clatter-shaped. Convention: **dispatch the Interop
workflow before cutting a release**; it is not a gate and does not block, but
a red run means the comparison harness — usually a moved `snow` or `clatter`
— needs attention before the next vector regeneration.

`hiss-apple/` (out-of-workspace, lockfile untracked) holds the Secure Enclave
custody of static ML-KEM keys: a Swift shim over CryptoKit built by its own
`build.rs`, and a `KemProvider` that falls back to software where the device
has no Secure Enclave available. It runs on its own workflow (`apple.yml`);
hiss's own gates build nothing Swift-shaped. A GitHub macOS runner is a
virtual machine and is not expected to expose a Secure Enclave, so CI
exercises the build, the iOS link, the software path, and whatever
`enclave_status()` reports there. Convention: **before a release that changes
`KemProvider`, the ML-KEM types or the PQNoise engine, run
`HISS_APPLE_REQUIRE_ENCLAVE=1 cargo test` in `hiss-apple/` on a Mac with a
Secure Enclave, from a Terminal in the logged-in session (not over ssh)**; it
is not a gate.

### MSRV policy

The MSRV is declared in `Cargo.toml` (`rust-version`) and pinned by the `msrv`
CI job — keep both in lockstep. It tracks a recent stable **floored at
`stable − 3`**: bumped only once it would fall more than three releases behind
current stable. It is currently **1.97** (stable is 1.100) and is due for
**1.98** once stable reaches **1.101**. `hiss-apple/Cargo.toml`'s
`rust-version` and the `+1.97` steps in `apple.yml` move in the same lockstep.

## Releasing

Two crates publish from this repository, with `cargo release` (no config file:
its defaults produce the `chore: Release` commits and the `v<x.y.z>` /
`hiss-macros-v<x.y.z>` tags in the history). **`hiss-macros` goes first**
whenever it changed — in particular whenever `HISS_SUITE_TYPES` gained a
name, since a consumer's `# Usage` doctests are emitted by whichever macro
version it resolves, and hiss over a stale `hiss-macros` documents the new
suite type as an uncompiled sketch.
It also goes first whenever the code it generates calls a `#[doc(hidden)]`
`hiss::noise::support` function that is new in the paired `hiss` (here
`into_send_only`, `into_recv_only`, `recv_tail_kem`): the two crates' hidden
interface moves together, and `cargo release`'s dependent-version upgrade is
what pins hiss to the macro version that matches it.

1. Every gate above green on the release commit, `cargo bench` included.
   Dispatch the Interop workflow (not a gate; see above).
2. `CHANGELOG.md`: retitle `[Unreleased]` as `## [x.y.z] - YYYY-MM-DD`, leave
   a fresh empty `## [Unreleased]` above it, and commit. `cargo release`
   refuses a dirty tree — dry run included — so nothing below runs before
   this commit exists.
3. `cargo release <level> -p hiss-macros`, read the plan, then add
   `--execute`. The default `dependent-version = "upgrade"` rewrites hiss's
   `hiss-macros = { version = "…" }` line in the same release commit, so
   hiss cannot be published against the old macro crate by accident.
4. `cargo release <level> -p hiss`, read the plan, then `--execute`.
5. Both steps commit, tag, publish and push (`push = true` default).
   `site/Cargo.lock` and `hiss-interop/Cargo.lock` still name the previous
   path versions afterwards; the next build in either directory rewrites
   them (neither is built `--locked`), and that refresh goes in with the
   next ordinary commit.
