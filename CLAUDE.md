# hiss — project instructions

## Release gates (hard rules)

A release of `hiss` or `hiss-macros` may be cut **only when every gate below
is green on the exact commit being released**. No exceptions — if a gate
fails, the release is blocked until it is fixed, not deferred to "the next
patch." A release of `hiss-apple` alone has its own gates instead
("Releasing", step 7), under the same no-exceptions rule.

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
| Downstream | `scripts/downstream-build.sh` | fresh resolve, no lockfile, builds + runs the README quickstart and a classical XX, compiles the doctests `noise!` emits |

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
   dependency pairing the README advertises (`hiss` + `rand = "0.10"`),
   and, the Quickstart being PQNoise, a classical `XX` over X25519 is
   executed beside it, so the `default-features = false` consumer still
   runs the eccoxide X25519 backend.
4. The `# Usage` doctests `noise!` emits are compiled — over fifteen
   invocations (fourteen distinct patterns: `pqXX` appears twice) chosen to
   reach every arm of its two walkthrough generators. Eight
   classical: pre-message keys (local and remote), a plain PSK and a per-peer
   lookup, declared payloads on a sent and a received message, the identity
   hook on a read that reveals `s`, a one-way role that only writes (its
   halves bound as `TransportSend` / `TransportRecv`), the staged
   intro/complete walkthrough on a msg1 ending `…, s, ss` (with a payload on
   one arm, a psk ahead of the `s` on another, a trailing psk — which
   `complete()` takes as an argument — on a third, and a one-way read on a
   fourth, `X`), a payload and a static keyed only from public values on a
   read no DH has yet proven (`INpsk2`), and a static first proven by a later
   handshake message of its writer (`I1N`). Seven PQNoise: the README
   Quickstart's own pqXX, with no payloads — the identity hook on both reads
   and a pending responder that `confirm`s; a pending responder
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
   `vouch`, a `confirm`, the identity hook's call on XX, IK, pqIK and the
   Quickstart's pqXX, the staged intro/complete pair on pqIK and pqIKpsk1
   with its comment on what
   completing shows, a one-way half bound by type), and the reading role's
   method docs for the generated sentences on what a read proves and how a
   payload or static is keyed — for the cases these arms reach (proven at
   once; `ss` alone, with and without a PSK, until the first transport
   message or never, including what a staged mid-state's `claimed_static`
   says stands behind the key; unproven until the first transport message or
   a later handshake message; that a KEM staged read pays its `skem`
   decapsulation in the intro, and what its `complete()` does and does not
   show, with and without a PSK; that a KEM identity hook receives a claim,
   always safe to reject, on the Quickstart's pqXX; and, on pqXX, where a
   pending and a completing reader each release a `Claimed` payload), not
   for every sentence the generator can write: the rest are pinned by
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
   That script does not build `hiss-apple/`: widening one of its
   requirements needs a green Apple workflow on the commit that widens it.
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

`hiss-apple/` (out-of-workspace, versioned on its own — see "Releasing" —
lockfile untracked) holds the Secure Enclave custody of static ML-KEM keys: a
Swift shim over CryptoKit built by its own `build.rs`, and a `KemProvider`
that falls back to software where the device has no Secure Enclave available.
It runs on its own workflow (`apple.yml`); hiss's own gates build nothing
Swift-shaped. A GitHub macOS runner is a virtual machine and is not expected
to expose a Secure Enclave, so CI exercises the build, the iOS link, the
software path, the package contents, and whatever `enclave_status()` reports
there. Convention: **before a hiss release that changes `KemProvider`, the
ML-KEM types or the PQNoise engine, run `HISS_APPLE_REQUIRE_ENCLAVE=1 cargo
test` in `hiss-apple/` on a Mac with a Secure Enclave, from a Terminal in the
logged-in session (not over ssh)**; it is not a gate for a hiss release. A
release of `hiss-apple` itself has gates of its own: "Releasing", step 7.

### MSRV policy

The MSRV is declared in `Cargo.toml` (`rust-version`) and pinned by the `msrv`
CI job — keep both in lockstep. It tracks a recent stable **floored at
`stable − 3`**: bumped only once it would fall more than three releases behind
current stable. It is currently **1.97** (stable is 1.100) and is due for
**1.98** once stable reaches **1.101**. `hiss-apple/Cargo.toml`'s
`rust-version` and the `+1.97` steps in `apple.yml` move in the same lockstep.

## Releasing

Releases are cut with `cargo release` for three crates (no config file: its
defaults produce the `chore: Release …` commits and the `v<x.y.z>` /
`hiss-macros-v<x.y.z>` / `hiss-apple-v<x.y.z>` tags). When more than one is
released, they go in dependency order, **`hiss-macros` → `hiss` →
`hiss-apple`**, each one on crates.io before the next is released.

`cargo release` refuses a dirty tree (the whole repository's), dry run
included. It only *warns* when the branch is behind `origin`, and then goes on
to commit, publish and tag before its push is rejected — leaving a crate on
crates.io published from a commit that is not on `origin`. So `git pull
--ff-only` before every `cargo release` below, and treat a "behind" warning in
its plan as a stop.

**`hiss-macros` goes first** whenever it changed — in particular whenever
`HISS_SUITE_TYPES` gained a name, since a consumer's `# Usage` doctests are
emitted by whichever macro version it resolves, and hiss over a stale
`hiss-macros` documents the new suite type as an uncompiled sketch.
It also goes first whenever the code it generates calls a `#[doc(hidden)]`
`hiss::noise::support` function that is new in the paired `hiss` (for hiss
0.5.0: `into_send_only`, `into_recv_only` and every KEM helper, from
`new_handshake_kem` to `into_recv_only_kem`): the two crates' hidden
interface moves together, and `cargo release`'s dependent-version upgrade is
what pins hiss to the macro version that matches it.

**`hiss-apple` goes last**, because it is built against the `hiss` on
crates.io: `cargo package` resolves its `hiss` requirement from the registry
and fails while no matching `hiss` is published, and `cargo publish` verifies
the package against that release. It has its own version numbers (first
release 0.1.0) and its own `hiss-apple/CHANGELOG.md`. Release it when it
changed, and whenever a `hiss` release leaves its `hiss` requirement — any
0.x minor, which is breaking for `hiss-apple` too, since its public API is
built on `hiss` types; it then takes a minor release of its own. A `hiss`
patch release needs no `hiss-apple` release. It is outside the workspace:
root `cargo release` never sees it, and its `hiss = { version = "…", path =
".." }` line is not rewritten by the dependent-version upgrade, so it is
edited by hand. Cargo checks the path's version against that requirement, so
at every commit the requirement must admit the version in the root
`Cargo.toml`. At each `hiss-apple` release (step 6) its lower bound becomes
the newest `hiss` on crates.io at that moment — the one step 7's packaged
crate builds against, so the only one that release is verified with — and
its upper bound the next 0.x minor (`">=0.5.0, <0.6"`). Between step 2 of a
`hiss` 0.x-minor release and the next `hiss-apple` release, the range admits
two minors (`<0.7`); that is the only time it does.

A release of `hiss` (with or without `hiss-macros`) runs steps 1–5, then
steps 6–8 if `hiss-apple` is released with it. A release of `hiss-apple`
alone runs steps 6–8 only: its gates are step 7's, not the table above,
since nothing of `hiss` is published from that commit and the package builds
against the `hiss` already on crates.io.

1. Every gate above green on the release commit, `cargo bench` included.
   Dispatch the Interop workflow (not a gate; see above).
2. `CHANGELOG.md`: retitle `[Unreleased]` as `## [x.y.z] - YYYY-MM-DD`, leave
   a fresh empty `## [Unreleased]` above it; on a 0.x minor, also move every
   line that names the current minor to the new one — README.md's status line
   and Quickstart `hiss = "0.y"`, src/lib.rs's crate-docs `hiss = "0.y"`,
   and SECURITY.md's `0.y.x` (the banner, the supported-versions table and
   the sentence under it, the closing footer); no gate reads any of them
   (`scripts/downstream-build.sh` builds hiss by path); and commit.
   `cargo release` refuses a dirty tree — dry run included — so nothing below
   runs before this commit exists. If `x.y.z` falls outside `hiss-apple/Cargo.toml`'s
   `hiss` requirement, raise that requirement's upper bound in the same
   commit so it admits both versions (`">=0.5.0, <0.6"` → `">=0.5.0, <0.7"`
   for a hiss 0.6.0); otherwise `hiss-apple` stops resolving at hiss's
   release commit. Then push that commit (or open a pull request) and have
   the Apple workflow green on it before step 3 — it is the check behind
   this widening (rule 1). That run still builds against the path `hiss` at
   its previous version, so it does not reach the new upper bound; the Apple
   workflow run that step 4's push triggers does, and a mistyped bound shows
   up there. (While `hiss-apple` has never been released its `hiss`
   dependency is path-only, and none of this applies.)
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

`hiss-apple`, once the `hiss` it needs is on crates.io. On its first
release, confirm first that the name `hiss-apple` is free on crates.io, or
already yours — the dry run in step 8 does not show it, and `--execute`
would make the release commit locally before `cargo publish` fails. Below,
`x.y.z` is the version step 8 will set; until step 8 the manifest still
holds the previous one.

6. Prepare it, by hand, in one commit:
   - `hiss-apple/Cargo.toml`: the `hiss` line's lower bound becomes the
     newest `hiss` on crates.io, its upper bound the next 0.x minor:
     `hiss = { version = ">=0.5.0, <0.6", path = "..", default-features = false }`.
   - First release only: delete `publish = false` and the comment block
     above it, and replace the comment block above the `hiss` line with:
     ```toml
     # The lower bound is the newest hiss on crates.io when this crate was last
     # released, the one its packaged build was verified against; the published
     # manifest keeps the requirement and drops the path. Cargo checks the
     # path's version against it, so it must always admit the version in
     # ../Cargo.toml: a hiss release that leaves it raises the upper bound first
     # (CLAUDE.md, "Releasing").
     ```
   - `hiss-apple/CHANGELOG.md`: retitle `[Unreleased]` as
     `## [x.y.z] - YYYY-MM-DD`, add under it a line with this release's
     `hiss` requirement (``Requires `hiss` `>=0.5.0, <0.6`.``), and leave a
     fresh empty `## [Unreleased]` above it.

   Then `git pull --ff-only`, commit, push.
7. On that commit, every one of these green. Start in `hiss-apple/` with
   `rm -f Cargo.lock`: the file is untracked and survives between runs, and
   every command below — `cargo package` and its verification build
   included — reuses whatever it pins; deleting it is what makes this run
   resolve fresh from the index instead of reading an old pin.
   - the Apple workflow (`apple.yml`), triggered by the push — it also runs
     the MSRV checks, the iOS one included;
   - in `hiss-apple/`: `cargo fmt --check`;
     `cargo clippy --all-targets -- -D warnings`;
     `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`;
     `DOCS_RS=1 RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`, and that one
     again with `--target aarch64-apple-ios`; `cargo test`;
     `DOCS_RS=1 cargo test`; `cargo +<MSRV> test`;
     `IPHONEOS_DEPLOYMENT_TARGET=13.0 cargo test --no-run --target <t>` for
     `aarch64-apple-ios`, `aarch64-apple-ios-sim`, `x86_64-apple-ios`;
     `cargo check --all-targets --target x86_64-unknown-linux-musl`;
   - from the repository root:
     `cargo deny --manifest-path hiss-apple/Cargo.toml check` (no `--config`:
     cargo-deny finds the root `deny.toml` by searching upward from the
     manifest, and where that flag goes differs between its versions);
   - `HISS_APPLE_REQUIRE_ENCLAVE=1 cargo test` in `hiss-apple/` on a Mac with
     a Secure Enclave, from a Terminal in the logged-in session (not over
     ssh) — no CI runner can run it;
   - the packaged crate, which is `hiss-apple`'s Downstream: `cargo package`
     in `hiss-apple/` — with the lockfile deleted above, a fresh resolve
     against the `hiss` on crates.io, verified by a build — then unpack the
     `.crate` it just wrote, `target/package/hiss-apple-<version in the
     manifest>.crate` (the previous version, since step 8 makes the bump:
     `hiss-apple-0.0.0.crate` on the first release), into a scratch
     directory outside the repository (inside it, cargo would find the
     repository's own manifests above the unpacked one), and run there
     `HISS_APPLE_REQUIRE_ENCLAVE=1 cargo test`, `DOCS_RS=1 cargo test`,
     `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`, the three iOS
     `--no-run` builds, and the plain-clang staticlib link of `apple.yml`'s
     step for iOS 13.0 and macOS 11.0 (run that step's script the way the
     workflow does, with `bash -eo pipefail`, and with `RUNNER_TEMP` set to
     an existing scratch directory).
8. In `hiss-apple/`, in the same sitting as step 7 and on the lockfile it
   just wrote (`cargo publish`'s verification build reuses it; if anything
   re-resolved since, redo step 7 from `rm -f Cargo.lock`): `git pull
   --ff-only` — if it brings in commits, the gated commit is no longer the
   head: back to step 7 — then `cargo release <level|version> -vv` (first
   release: `cargo release 0.1.0 -vv`), read the plan, then run the same
   command with `--execute`. Without `-vv` the plan shows only its
   `Upgrading`, `Publishing` and `Pushing` lines; `-vv` adds the manifest
   diff and the git commands. The plan must show:
   - one `Upgrading hiss-apple from <previous> to x.y.z`, and no other
     `Upgrading` line;
   - a diff of `hiss-apple/Cargo.toml` only, changing only `version`;
   - a `git commit` with `-am chore: Release hiss-apple version x.y.z`;
   - `Publishing hiss-apple`, followed by a `cargo publish --dry-run` that
     packages and verifies (a dry run writes no manifest, so that package
     still carries the previous version);
   - a `git tag hiss-apple-vx.y.z`;
   - `Pushing hiss-apple-vx.y.z, main to origin`;
   - no `main is behind origin/main` warning.

   If there is no `Publishing` line, `publish = false` is still in the
   manifest.

   `hiss-apple/Cargo.lock` is untracked and is not committed.
