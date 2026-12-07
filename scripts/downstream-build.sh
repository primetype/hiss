#!/usr/bin/env bash
# Build hiss the way a *consumer* builds it: from a throwaway crate, with a
# fresh dependency resolution and no lockfile.
#
# Why this gate exists.
#
# First, what it is NOT for. This repo does not commit a root Cargo.lock
# (.gitignore) and no CI job passes --locked, so CI already re-resolves from
# the index on every run — clippy/msrv/test would have caught eccoxide 0.4.3
# on their own. The masking is *local*: a working tree keeps its untracked
# Cargo.lock indefinitely, and CLAUDE.md's release gates are run locally, so
# the one moment a stale pin is most likely to hide a broken requirement is
# the moment a release is cut. That alone justifies a gate that ignores the
# lockfile.
#
# What it adds beyond a fresh `cargo build` here:
#   * hiss is consumed as an out-of-workspace path dependency, so its
#     dev-dependencies are absent. In-repo builds unify features across the
#     dev graph; a consumer gets none of that, and a feature that only ever
#     arrives via a dev-dependency shows up as a build failure only here.
#   * The README quickstart (PQNoise `pqXX`) is compiled *and executed*
#     against the exact dependency pairing the README advertises (`hiss` +
#     `rand = "0.10"`), so the advertised snippets cannot silently rot.
#     Beside it, a classical `XX` over X25519 is compiled and executed too
#     (the quickstart this README showed before it moved to `pqXX`), so the
#     X25519 backend each consumer selects is run, not only built.
#     A pqIKpsk1 over `HedgedKem` and `Hedged`, with `rand`'s `SysRng` as
#     the entropy source, is executed beside them: it is the only place
#     that pairing is compiled outside the dev graph.
#   * The `default-features = false` consumer is covered (eccoxide X25519
#     backend rather than cryptoxide), and runs that classical `XX`.
#   * On its monthly cron (.github/workflows/downstream.yml) it catches an
#     upstream release that breaks hiss while nobody is pushing — eccoxide
#     0.4.3 changed `PointAffine::decompress` from `Option` to `CtOption` in
#     a *patch* release, which `eccoxide = "0.4"` resolved to.
#
# What it does:
#   1. Generates a crate in a temp dir (outside this repo, so no ancestor
#      workspace and no inherited lockfile) that depends on `hiss` by path
#      plus `rand = "0.10"` — the dependency set the README advertises.
#   2. Stitches the four ```rust blocks of README.md's "## Quickstart" into
#      its main.rs, so the advertised snippets are compiled and executed
#      against the advertised dependency set, and adds a second binary,
#      `classical_xx`, a classical `XX` handshake over X25519 that is
#      executed as well, and a third, `hedged_ikpsk1`, a pqIKpsk1 over
#      `HedgedKem` and `Hedged` with `UnwrapErr(SysRng)` as the source.
#   3. Resolves and builds it WITHOUT `--offline`, so Cargo picks the newest
#      semver-compatible release of every dependency, then runs all three
#      binaries.
#   4. Builds a lib target — the README's `hiss::noise!` invocation (pqXX)
#      plus eight classical and six more PQNoise patterns chosen to reach every
#      arm of the two walkthrough generators (see section 1b) — and runs
#      `cargo test --doc` over it. `noise!` emits a
#      `# Usage` walkthrough onto every pattern type it generates, as a
#      doctest, and that doctest is compiled *nowhere else*: doctests do not
#      run for binaries, and hiss's own `noise!` invocations are marker-mode,
#      which emits no walkthrough. Without this step the macro could start
#      emitting a walkthrough that does not compile and every gate would stay
#      green. A companion grep catches the other half of that: a walkthrough
#      the macro quietly demoted to an uncompiled sketch, which `cargo test
#      --doc` cannot see because it simply collects one doctest fewer, and a
#      per-arm doctest count catches a walkthrough that vanished outright.
#      The same holds for the PQNoise (KEM) walkthrough generator, which six
#      more patterns reach. Last, each arm's rendered walkthroughs (the
#      example blocks alone) are grepped for the lines it was chosen for (a
#      `vouch`, a `confirm`, the identity hook's call, a one-way half bound
#      by type, the staged intro/complete pair), and the method docs of the
#      reading role for the generated sentences on what a read proves, how
#      a payload is keyed and where a `Claimed` payload is released: dropping
#      one of those lines from a walkthrough that still compiles, or
#      changing one of those sentences, goes red here. These needles cover
#      the arms below, not every sentence the generator can write; the
#      exhaustive per-class checks are hiss-macros' unit tests
#      (`cargo test -p hiss-macros`).
#   5. Repeats with `default-features = false`, which swaps the X25519
#      backend from cryptoxide to eccoxide — a path the rest of CI treats as
#      first-class. The README quickstart is PQNoise and touches no X25519
#      code, so it is the `classical_xx` binary that runs the eccoxide
#      backend here.
#
# Exits non-zero on any failure. Set KEEP=1 to leave the generated crate in
# place for inspection.
#
# Usage: scripts/downstream-build.sh   (from anywhere)
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
readme="$repo_root/README.md"

# The generated crate is edition 2024, stabilised in Rust 1.85. Any toolchain
# able to build hiss at all clears that (its MSRV is higher), but fail with a
# sentence instead of cargo's "feature `edition2024` is required" wall.
rustc_version=$(rustc --version | awk '{print $2}')
rustc_rest=${rustc_version#*.}
if [ "${rustc_version%%.*}" -lt 1 ] ||
   { [ "${rustc_version%%.*}" -eq 1 ] && [ "${rustc_rest%%.*}" -lt 85 ]; }; then
    echo "downstream-build: needs Rust >= 1.85 (edition 2024), found $rustc_version" >&2
    exit 1
fi

# A shared target dir for both variants; explicitly set so an inherited
# CARGO_TARGET_DIR cannot point the build back at this repo's target/.
work=$(mktemp -d "${TMPDIR:-/tmp}/hiss-downstream.XXXXXX")
export CARGO_TARGET_DIR="$work/target"

cleanup() {
    if [ "${KEEP:-0}" = "1" ]; then
        echo "KEEP=1 — generated crates left in $work" >&2
    else
        rm -rf "$work"
    fi
}
trap cleanup EXIT

# ── 1. Extract the README quickstart ────────────────────────────────
#
# Same section-slicing recipe as .claude/skills/goal/check-quickstart-sync.sh:
# everything between "## Quickstart" and the next "## " heading. Here the
# ```rust blocks are kept separate (block1..blockN) because block 1 is
# file-scope items and the rest are statements.
blocks="$work/blocks"
mkdir -p "$blocks"

nblocks=$(
    awk '/^## Quickstart$/{f=1;next} /^## /{if(f)exit} f' "$readme" \
      | awk -v out="$blocks" '
          /^```rust$/ { n++; inblk=1; next }
          /^```/      { inblk=0; next }
          inblk       { print > (out "/block" n) }
          END         { print n+0 }
        '
)

# The whole point of the stitching is to compile something real. If the README
# is reshaped and the extraction silently yields the wrong thing, fail loudly
# rather than "pass" on an empty program.
if [ "$nblocks" -ne 4 ]; then
    echo "downstream-build: expected 4 \`\`\`rust blocks in README.md '## Quickstart', found $nblocks" >&2
    echo "downstream-build: the extraction recipe is out of sync with the README — fix one or the other" >&2
    exit 1
fi
if ! grep -q 'hiss::noise!' "$blocks/block1"; then
    echo "downstream-build: block 1 of the quickstart no longer declares a \`hiss::noise!\` pattern" >&2
    echo "downstream-build: block 1 must be the file-scope items (use + noise!); the stitching assumes it" >&2
    exit 1
fi

# Block 1 is file scope (the `use` line and the `hiss::noise!` invocation);
# blocks 2-4 are statements and go in `main`. This mirrors how
# examples/quickstart.rs assembles the same four steps.
main_rs="$work/main.rs"
{
    cat "$blocks/block1"
    echo
    echo 'fn main() -> Result<(), Box<dyn std::error::Error>> {'
    cat "$blocks/block2" "$blocks/block3" "$blocks/block4"
    echo '    Ok(())'
    echo '}'
} > "$main_rs"

# A classical `XX` over X25519, stitched the same way: the README quickstart
# before it moved to `pqXX`, kept verbatim. The quickstart is PQNoise and
# runs no X25519 code, so without this binary neither consumer — in
# particular the `default-features = false` one, which swaps the X25519
# backend to eccoxide — would execute a classical handshake at all.
classical_rs="$work/classical_xx.rs"
cat > "$classical_rs" <<'RS'
use hiss::noise::{Blake2b, ChaChaPoly, X25519};

hiss::noise! {
    /// Mutual authentication; neither side pre-knows the other's key.
    pub XX<X25519, ChaChaPoly, Blake2b> {
        -> e
        <- e, ee, s, es
        -> s, se
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
use hiss::provider::{EphemeralOnly, ProviderExt};

let mut alice_keys = EphemeralOnly::new(rand::rng());
let alice_static = alice_keys.generate::<X25519>()?;
let alice_pub = alice_keys.public(&alice_static)?;

let mut bob_keys = EphemeralOnly::new(rand::rng());
let bob_static = bob_keys.generate::<X25519>()?;
let bob_pub = bob_keys.public(&bob_static)?;
use hiss::noise::HandshakeError;

const PROLOGUE: &[u8] = b"prologue";

// Your trust policy: a pin, an enrolment record, an allow-list. Here, the key we expect.
let accept = |ok: bool| match ok {
    true => Ok(()),
    false => Err(HandshakeError::PeerRejected {
        reason: "unknown peer".into(),
    }),
};

let (msg1, alice) = XX::initiator(alice_keys, PROLOGUE).write_message_1()?;
let bob = XX::responder(bob_keys, PROLOGUE).read_message_1(&msg1)?;
let (msg2, bob) = bob.write_message_2(bob_static)?;
let alice = alice.read_message_2_with(&msg2, |peer| accept(peer == &bob_pub))?;
let (msg3, mut alice) = alice.write_message_3(alice_static)?;
let mut bob = bob.read_message_3_with(&msg3, |peer| accept(peer == &alice_pub))?;
use hiss::noise::Transport;

let mut wire = [0u8; 4 + Transport::<XX>::OVERHEAD];
let mut got = [0u8; 4];

let n = alice.send(b"ping", &mut wire)?;
let m = bob.receive(&wire[..n], &mut got)?;
assert_eq!(&got[..m], b"ping");

let n = bob.send(b"pong", &mut wire)?;
let m = alice.receive(&wire[..n], &mut got)?;
assert_eq!(&got[..m], b"pong");
    Ok(())
}
RS

# A pqIKpsk1 over `HedgedKem` and `Hedged`, with `rand`'s `SysRng` behind
# `UnwrapErr` as the entropy source. In this repository that pairing is only
# ever built with the dev graph's features; here it is built and executed by
# a consumer, on both feature sets.
hedged_rs="$work/hedged_ikpsk1.rs"
cat > "$hedged_rs" <<'RS'
use hiss::noise::{AesGcm, MlKem1024, Sha512};
use hiss::provider::{EphemeralOnly, Hedged, HedgedKem, HedgedSeed, ProviderExt};
use hiss::psk::Psk;
use hiss::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::TryRng;

hiss::noise! {
    /// The initiator knows the responder's static key and both hold a PSK.
    pub PqIKpsk1 as "pqIKpsk1"<MlKem1024, AesGcm, Sha512> {
        <- s
        ...
        -> skem, e, s, psk [12]
        <- ekem, skem
    }
}

fn provider(seed: &HedgedSeed, context: &[u8]) -> HedgedKem<EphemeralOnly<Hedged<UnwrapErr<SysRng>>>> {
    let hedged = Hedged::new(seed, UnwrapErr(SysRng)).with_context(context);
    HedgedKem::new(hedged, EphemeralOnly::new)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Each device's seed: 32 bytes of full entropy, kept on that device.
    let mut bytes = [0u8; HedgedSeed::SIZE];
    SysRng.try_fill_bytes(&mut bytes)?;
    let alice_seed = HedgedSeed::from_bytes(&bytes)?;
    SysRng.try_fill_bytes(&mut bytes)?;
    let bob_seed = HedgedSeed::from_bytes(&bytes)?;

    let mut alice = provider(&alice_seed, b"alice");
    let mut bob = provider(&bob_seed, b"bob");
    let alice_static = alice.generate::<MlKem1024>()?;
    let bob_static = bob.generate::<MlKem1024>()?;
    let bob_pub = bob.public(&bob_static)?;
    let psk = Psk::from_bytes([7; 32]);

    let (msg1, alice) = PqIKpsk1::initiator(alice, b"prologue", bob_pub)
        .write_message_1(alice_static, &psk, b"timestamp-12")?;
    let (payload, bob) = PqIKpsk1::responder(bob, b"prologue", bob_static)?
        .read_message_1(&msg1, &psk)?;
    assert_eq!(payload.into_unverified(), *b"timestamp-12");
    let (msg2, bob) = bob.write_message_2()?;
    let mut alice = alice.read_message_2(&msg2)?;

    let mut wire = [0u8; 64];
    let mut got = [0u8; 64];
    let n = alice.send(b"ping", &mut wire)?;
    let (m, _bob) = bob.confirm(&wire[..n], &mut got)?;
    assert_eq!(&got[..m], b"ping");
    Ok(())
}
RS

# ── 1b. The lib target the emitted doctests need ─────────────────────
#
# `noise!` writes a `# Usage` walkthrough onto every pattern type it
# generates, as a doctest — and the shape of that walkthrough varies with the
# pattern: pre-message keys, a PSK (plain, or a per-peer lookup), declared
# payloads, an identity hook on a read that reveals `s`, a role that only
# writes — and, on a msg1 ending `…, s, ss` (optionally with a trailing
# `psk`) or, for a KEM pattern, on a msg1 whose `s` follows an `skem`
# (pqIK, pqIKpsk1), the staged third walkthrough (`read_message_1_intro` →
# `complete`). The README's `PqXX` reaches few of those arms, so on its own
# this gate would let a walkthrough that does not compile ship to every
# consumer of every other pattern. These eight cover the DH generator:
#
#   XX      — verify hook, no pre-messages, no PSK: the classical
#             counterpart of the README's pqXX.
#             X25519 / ChaChaPoly / Blake2b
#   IKpsk1  — pre-messages, `s` ahead of `psk` (per-peer lookup), payloads
#             on both a sent and a received message; msg1 ends
#             `…, s, ss, psk`, so its staged walkthrough carries the
#             psk-at-`complete()` arm — the one shape where the mid-state
#             takes an argument. P256 / ChaChaPoly / Sha512
#   IKpsk0  — `psk` ahead of `s`: a read taking a plain PSK *and* a
#             verification closure; msg1 ends `…, s, ss`, so its staged
#             walkthrough carries the other psk arm, intro-with-psk.
#             X448 / AesGcm / Sha256
#   K       — one-way: a role that only writes, a role that only reads, and
#             a local static in both constructors (the fallible arm).
#             P384 / ChaChaPoly / Blake2s
#   IK      — the staged walkthrough with a declared payload: intro returns
#             the claimed static, `complete()` returns the payload; `ss`
#             alone behind the static (KCI-vulnerable, replayable).
#             P521 / ChaChaPoly / Sha512
#   INpsk2  — a payload and a static keyed only from public values (the
#             psk-mode `e`), and a static no DH has touched when it is read
#             (the "nothing proves this key yet" arm).
#             X25519 / AesGcm / Blake2b
#   X       — one-way, the sender's static read on `ss` alone: replayable,
#             and "this handshake proves nothing more"; staged walkthrough
#             on a one-way read. X448 / ChaChaPoly / Blake2s
#   I1N     — a deferred `se`: the static read at message 1 is proven by
#             the writer's own message 3. P256 / AesGcm / Sha256
#
# PQNoise (KEM) patterns get their own walkthrough generator, with its own
# arms. The README's `PqXX` and six patterns in `pq_arms` reach them all:
#
#   PqXX      (from the README) — the quickstart: identity hook on both
#               reads, responder pending and confirming, no payloads.
#               MlKem768 / ChaChaPoly / Blake2b
#   PqIK      — responder completes into a `PendingTransport` and confirms;
#               `Claimed` identity hook; `Claimed` msg-1 payload released by
#               `vouch`; plain msg-2 payload; and the staged third
#               walkthrough. MlKem768 / ChaChaPoly / Sha512
#   PqXX      — `s` read mid-handshake (`claimed_static()` on the next
#               state); `Claimed` msg-2 and msg-3 payloads; responder
#               pending. MlKem1024 / AesGcm / Sha256
#   PqNX      — the *initiator* is the pending side.
#               MlKem768 / ChaChaPoly / Blake2s
#   PqKK      — pre-known statics on both sides: `claimed_static()` right
#               after construction, with no `s` read anywhere; `Claimed`
#               msg-1 payload. MlKem768 / AesGcm / Sha512
#   PqN       — one-way: `TransportSend` / `TransportRecv` bound by type.
#               MlKem1024 / ChaChaPoly / Sha256
#   PqIKpsk1  — a PSK lookup over a `Claimed` identity; `Claimed` msg-1
#               payload; and the staged third walkthrough, which takes the
#               PSK at `complete()`. MlKem768 / ChaChaPoly / Blake2b
#
# The suites are spread deliberately: between them the arms spell **every**
# type in `hiss-macros`' `HISS_SUITE_TYPES` — five DH curves and both KEMs
# (`MlKem768`, `MlKem1024`), two ciphers, four hashes. `X25519` is spelled
# by `XX` and by `INpsk2`. The sketch-degrade guard below only fires for a type some
# arm actually writes, so this is what makes it total rather than
# per-suite. Keep it that way: a new entry in `HISS_SUITE_TYPES` that no arm
# spells is guarded by nothing.
lib_rs="$work/lib.rs"
{
    cat "$blocks/block1"
    cat <<'RS'

/// Patterns picked to reach every arm of the walkthrough `noise!` emits.
pub mod arms {
    use hiss::noise::{
        AesGcm, Blake2b, Blake2s, ChaChaPoly, P256, P384, P521, Sha256, Sha512, X448, X25519,
    };

    hiss::noise! {
        /// The classical starting point: identity hook, no pre-messages, no PSK.
        pub XX<X25519, ChaChaPoly, Blake2b> {
            -> e
            <- e, ee, s, es
            -> s, se
        }
    }

    hiss::noise! {
        /// Pre-messages, a per-peer PSK lookup, and declared payloads.
        pub IKpsk1<P256, ChaChaPoly, Sha512> {
            <- s
            ...
            -> e, es, s, ss, psk [12]
            <- e, ee, se [4]
        }
    }

    hiss::noise! {
        /// `psk` ahead of the `s` it protects, over X448 and AESGCM.
        pub IKpsk0<X448, AesGcm, Sha256> {
            <- s
            ...
            -> psk, e, es, s, ss
            <- e, ee, se
        }
    }

    hiss::noise! {
        /// One-way, with both statics known in advance.
        pub K<P384, ChaChaPoly, Blake2s> {
            -> s
            <- s
            ...
            -> e, es, ss
        }
    }

    hiss::noise! {
        /// Msg1 ends `…, s, ss` with a declared payload: the staged
        /// walkthrough, payload returned at `complete()`.
        pub IK<P521, ChaChaPoly, Sha512> {
            <- s
            ...
            -> e, es, s, ss [12]
            <- e, ee, se
        }
    }

    hiss::noise! {
        /// A static and a payload keyed from public values only (the
        /// psk-mode `e`), and a static no DH has touched yet.
        pub INpsk2<X25519, AesGcm, Blake2b> {
            -> e, s [8]
            <- e, ee, se, psk
        }
    }

    hiss::noise! {
        /// One-way with the sender's static read: `ss` alone, and nothing
        /// more ever proven.
        pub X<X448, ChaChaPoly, Blake2s> {
            <- s
            ...
            -> e, es, s, ss
        }
    }

    hiss::noise! {
        /// A deferred `se`: the initiator's static is proven by a later
        /// handshake message of its own (message 3).
        pub I1N<P256, AesGcm, Sha256> {
            -> e, s
            <- e, ee
            -> se
        }
    }
}

/// PQNoise (KEM) patterns picked to reach every arm of the KEM walkthrough.
pub mod pq_arms {
    use hiss::noise::{
        AesGcm, Blake2b, Blake2s, ChaChaPoly, MlKem768, MlKem1024, Sha256, Sha512,
    };

    hiss::noise! {
        /// Responder pending, `Claimed` hook, `Claimed` msg-1 payload,
        /// plain msg-2 payload; initiator completes into a full transport.
        pub PqIK as "pqIK"<MlKem768, ChaChaPoly, Sha512> {
            <- s
            ...
            -> skem, e, s [12]
            <- ekem, skem [4]
        }
    }

    hiss::noise! {
        /// Non-final `s` reads (`claimed_static()` mid-handshake), `Claimed`
        /// msg-2 and msg-3 payloads, responder pending.
        pub PqXX as "pqXX"<MlKem1024, AesGcm, Sha256> {
            -> e
            <- ekem, s [8]
            -> skem, s [8]
            <- skem
        }
    }

    hiss::noise! {
        /// The initiator is the pending side.
        pub PqNX as "pqNX"<MlKem768, ChaChaPoly, Blake2s> {
            -> e
            <- ekem, s
            -> skem
        }
    }

    hiss::noise! {
        /// Pre-known statics on both sides (`claimed_static()` right after
        /// construction), `Claimed` msg-1 payload, responder pending.
        pub PqKK as "pqKK"<MlKem768, AesGcm, Sha512> {
            -> s
            <- s
            ...
            -> skem, e [8]
            <- ekem, skem
        }
    }

    hiss::noise! {
        /// One-way: `TransportSend` / `TransportRecv`, anonymous payload.
        pub PqN as "pqN"<MlKem1024, ChaChaPoly, Sha256> {
            <- s
            ...
            -> skem [16]
        }
    }

    hiss::noise! {
        /// A PSK lookup over a `Claimed` identity, `Claimed` msg-1 payload.
        pub PqIKpsk1 as "pqIKpsk1"<MlKem768, ChaChaPoly, Blake2b> {
            <- s
            ...
            -> skem, e, s, psk [12]
            <- ekem, skem
        }
    }
}
RS
} > "$lib_rs"

# ── 2. Build it as a downstream crate ───────────────────────────────

# $1 = the crate's doc dir, $2 = an arm (`XX`, `arms::IK`, …, optionally
# suffixed `@Initiator` / `@Responder` to search only that role's state
# types), then the fixed strings its rendered docs must contain, tags
# stripped (entities such as `&lt;` stay as rustdoc writes them). For the
# generated prose: what a read proves, how a payload is keyed.
require_in_docs() {
    local docdir="$1" arm="$2" role=""
    shift 2
    if [ "${arm#*@}" != "$arm" ]; then
        role="${arm#*@}"
        arm="${arm%@*}"
    fi
    local dir="$docdir" ty="$arm"
    if [ "${arm#*::}" != "$arm" ]; then
        dir="$docdir/${arm%%::*}"
        ty="${arm##*::}"
    fi
    local pages
    if [ -n "$role" ]; then
        pages=("$dir/struct.${ty}${role}"*.html)
    else
        pages=("$dir/struct.$ty.html" "$dir/struct.${ty}Initiator"*.html
               "$dir/struct.${ty}Responder"*.html)
    fi
    local text needle
    text=$(cat "${pages[@]}" | sed -e 's/<[^>]*>//g')
    for needle in "$@"; do
        if ! grep -qF -- "$needle" <<<"$text"; then
            echo "downstream-build: \`$arm${role:+@$role}\`'s docs lack \`$needle\`" >&2
            echo "downstream-build: a security sentence the arm exists for is gone" >&2
            exit 1
        fi
    done
}

# $1 = the crate's doc dir, $2 = an arm, then lines its `# Usage`
# walkthroughs must contain. Only the rendered example blocks are searched
# — not the method signatures listed on the same pages — and the HTML
# entities are decoded, so a needle is written as the walkthrough's code.
require_in_examples() {
    local docdir="$1" arm="$2"
    shift 2
    local dir="$docdir" ty="$arm"
    if [ "${arm#*::}" != "$arm" ]; then
        dir="$docdir/${arm%%::*}"
        ty="${arm##*::}"
    fi
    local code needle
    code=$(perl -0777 -ne '
        while (/<pre class="rust rust-example-rendered"><code>(.*?)<\/code><\/pre>/sg) {
            my $t = $1;
            $t =~ s/<[^>]*>//g;
            $t =~ s/&lt;/</g; $t =~ s/&gt;/>/g; $t =~ s/&quot;/"/g;
            $t =~ s/&#39;/\x27/g; $t =~ s/&amp;/&/g;
            print "$t\n";
        }' "$dir/struct.$ty.html")
    if [ -z "$code" ]; then
        echo "downstream-build: no rendered walkthrough found on \`$arm\`'s page" >&2
        exit 1
    fi
    for needle in "$@"; do
        if ! grep -qF -- "$needle" <<<"$code"; then
            echo "downstream-build: \`$arm\`'s walkthroughs lack \`$needle\`" >&2
            echo "downstream-build: a walkthrough line the arm exists for is gone" >&2
            exit 1
        fi
    done
}

# $1 = crate name, $2 = the `hiss` dependency line
build_downstream() {
    local name="$1" hiss_dep="$2"
    local dir="$work/$name"

    mkdir -p "$dir/src/bin"
    cp "$main_rs" "$dir/src/main.rs"
    cp "$classical_rs" "$dir/src/bin/classical_xx.rs"
    cp "$hedged_rs" "$dir/src/bin/hedged_ikpsk1.rs"
    # A lib target is what the emitted `# Usage` doctests need: rustdoc does
    # not collect doctests from a binary.
    cp "$lib_rs" "$dir/src/lib.rs"

    # `[workspace]` keeps the crate from being absorbed into an ancestor
    # workspace. No Cargo.lock is created or copied: Cargo resolves from
    # scratch, which is the whole point.
    cat > "$dir/Cargo.toml" <<EOF
[package]
name = "$name"
version = "0.0.0"
edition = "2024"

[workspace]

[dependencies]
$hiss_dep
rand = "0.10"
EOF

    if [ -e "$dir/Cargo.lock" ]; then
        echo "downstream-build: a Cargo.lock leaked into $dir — the resolve would not be fresh" >&2
        exit 1
    fi

    echo "── $name: resolving and building (no --offline, no lockfile) ──"
    # No `--offline`: Cargo hits the index and picks the newest
    # semver-compatible release of every requirement, exactly as a real
    # downstream crate would.
    ( cd "$dir" && cargo run --quiet --bin "$name" )
    # The classical `XX` over X25519: on this consumer's X25519 backend.
    echo "── $name: running a classical XX over X25519 ──"
    ( cd "$dir" && cargo run --quiet --bin classical_xx )
    # A pqIKpsk1 over `HedgedKem` and `Hedged`, the system source behind it.
    echo "── $name: running a pqIKpsk1 over HedgedKem and Hedged ──"
    ( cd "$dir" && cargo run --quiet --bin hedged_ikpsk1 )

    # The `# Usage` walkthroughs `noise!` emitted onto the quickstart's `PqXX`
    # type and every arm, compiled in a consumer — where they are read and where nothing
    # else ever compiles them.
    echo "── $name: compiling the doctests \`noise!\` emitted ──"
    ( cd "$dir" && cargo test --doc --quiet )

    # Every arm must carry its walkthroughs *as doctests*: one per role, plus
    # the staged third on a msg1 ending `…, s, ss` or, for KEM, on a msg1
    # whose `s` follows an `skem`. A generator arm that stops emitting a
    # doctest — rather than degrading it to a sketch, which the grep below
    # catches — would otherwise only make rustdoc collect fewer tests, and
    # the step above would pass.
    echo "── $name: checking every arm carries its walkthrough doctests ──"
    local listed arm want got
    listed=$(cd "$dir" && cargo test --doc --quiet -- --list 2>/dev/null)
    for arm in PqXX:2 arms::XX:2 arms::IKpsk1:3 arms::IKpsk0:3 arms::K:2 arms::IK:3 arms::INpsk2:2 \
               arms::X:3 arms::I1N:2 pq_arms::PqIK:3 pq_arms::PqXX:2 pq_arms::PqNX:2 \
               pq_arms::PqKK:2 pq_arms::PqN:2 pq_arms::PqIKpsk1:3; do
        want=${arm##*:}
        arm=${arm%:*}
        got=$(grep -cE "^src/lib\.rs - ${arm} \(line [0-9]+\)" <<<"$listed" || true)
        if [ "$got" -ne "$want" ]; then
            echo "downstream-build: \`$arm\` carries $got walkthrough doctest(s), expected $want" >&2
            exit 1
        fi
    done

    # `noise!` degrades a walkthrough from a compiled doctest to an
    # uncompiled ```text sketch whenever it cannot respell the suite for a
    # doctest crate — i.e. when a suite type is missing from
    # HISS_SUITE_TYPES in hiss-macros/src/codegen.rs. rustdoc then collects
    # fewer doctests and the step above passes green, so the degrade is
    # otherwise invisible. Every suite spelled in this script is one
    # `noise!` can respell, so any sketch here is a bug.
    echo "── $name: checking no walkthrough degraded to a sketch ──"
    ( cd "$dir" && cargo doc --no-deps --quiet )
    if grep -rqF 'Sketches rather than doctests' "$CARGO_TARGET_DIR/doc/${name//-/_}/"; then
        echo "downstream-build: a noise! walkthrough degraded to an uncompiled sketch" >&2
        echo "downstream-build: a suite type used above is missing from HISS_SUITE_TYPES (hiss-macros/src/codegen.rs)" >&2
        exit 1
    fi

    # A walkthrough that still compiles can still lose a line — the
    # `vouch`, the `confirm`, the one-way half bound by type — or say
    # something false about what a read proves. Neither breaks a doctest,
    # so each arm's rendered docs (the pattern type's page and its state
    # types') must still carry the lines and sentences it was chosen for.
    echo "── $name: checking each arm's docs carry what the arm is for ──"
    local docdir="$CARGO_TARGET_DIR/doc/${name//-/_}"
    # Generated prose, on the pages where each read's method is documented.
    # `@Initiator` / `@Responder` pins which read carries it: XX's msg-2
    # read (the initiator's) and msg-3 read (the responder's) must each say
    # what they prove, so a regression on one cannot hide behind the other.
    require_in_docs "$docdir" arms::XX@Initiator \
        'a completed read proves the peer holds its private key, resistantly to key-compromise impersonation'
    require_in_docs "$docdir" arms::XX@Responder \
        'a completed read proves the peer holds its private key, resistantly to key-compromise impersonation'
    require_in_docs "$docdir" arms::IK@Responder \
        'Only this message’s ss stands behind the key' 'source property 1' \
        'the message can be replayed to you' \
        'resistantly to key-compromise impersonation with its first transport message'
    require_in_docs "$docdir" arms::IKpsk1@Responder \
        'own static private key and the PSK can forge it' \
        'only message 1’s ss DH and the PSK stand behind it'
    require_in_docs "$docdir" arms::INpsk2@Responder \
        'Nothing about this key' 'with its first transport message' \
        'treat the key as travelling in the clear' 'treat the bytes as cleartext'
    require_in_docs "$docdir" arms::X@Responder \
        'This handshake proves nothing more about the peer.' \
        'only message 1’s ss DH stands behind it'
    require_in_docs "$docdir" arms::I1N@Responder \
        'The peer proves it holds the key with message 3.'
    require_in_docs "$docdir" pq_arms::PqIK@Responder \
        'The skem decapsulation with our static key is paid here' \
        'and complete() does not either. It is proven'
    require_in_docs "$docdir" pq_arms::PqIKpsk1@Responder \
        'The skem decapsulation with our static key is paid here' \
        'a successful complete() shows only that message 1 was written with the PSK you chose'
    # Where a `Claimed` payload is released follows its reader's completion:
    # pqXX's msg 2 is read by the initiator (a proven `Transport`), msg 3 by
    # the pending responder.
    require_in_docs "$docdir" pq_arms::PqXX \
        'The initiator releases it with the Transport' \
        'once the handshake completes, before any split or into_datagram' \
        'The responder releases it with vouch on the Transport that PendingTransport::confirm returns, before any split or into_datagram'
    # Walkthrough lines, in the rendered example blocks only.
    require_in_examples "$docdir" arms::XX \
        'hs.read_message_2_with(&msg2, accept_peer)' \
        'hs.read_message_3_with(&msg3, accept_peer)' \
        '// This message proves the peer holds this key'
    require_in_examples "$docdir" arms::IK \
        'hs.read_message_1_with(&msg1, accept_peer)' \
        '// Only this message'"'"'s `ss` stands behind this key' \
        'a replay of it is accepted' \
        '// The peer proves it holds it (KCI-resistantly) with its first transport message.'
    require_in_examples "$docdir" arms::IKpsk1 \
        'own static private key and the PSK can forge it'
    require_in_examples "$docdir" arms::INpsk2 \
        '// Nothing proves this key yet'
    require_in_examples "$docdir" arms::X \
        '// This handshake proves nothing more.'
    require_in_examples "$docdir" arms::I1N \
        '// The peer proves it holds it with message 3.'
    require_in_examples "$docdir" arms::K \
        'hiss::noise::TransportSend<K>' 'hiss::noise::TransportRecv<K>'
    require_in_examples "$docdir" pq_arms::PqIK \
        'hs.read_message_1_with(&msg1, accept_peer)' \
        'pending.confirm(first_record, buf)' 'transport.vouch(payload1)' \
        'hs.read_message_1_intro(&msg1)' 'mid.complete()' \
        'Completing proves nothing about the peer'
    require_in_examples "$docdir" pq_arms::PqXX \
        'hs.claimed_static(); // still a claim' \
        'transport.vouch(payload2)' 'transport.vouch(payload3)'
    require_in_examples "$docdir" pq_arms::PqNX 'pending.confirm(first_record, buf)'
    # The README quickstart's own pattern: an identity hook on each side's
    # read of a claimed static, a pending responder that confirms, and the
    # generated sentence that tells each hook what it may do with a claim.
    require_in_docs "$docdir" PqXX@Initiator \
        'The identity is a claim: rejecting is always safe, but side effects in the closure must not treat the key as authenticated'
    require_in_docs "$docdir" PqXX@Responder \
        'The identity is a claim: rejecting is always safe, but side effects in the closure must not treat the key as authenticated'
    require_in_examples "$docdir" PqXX \
        'hs.read_message_2_with(&msg2, accept_peer)' \
        'hs.read_message_3_with(&msg3, accept_peer)' \
        'pending.confirm(first_record, buf)'
    require_in_examples "$docdir" pq_arms::PqKK \
        'let claimed_peer = hs.claimed_static();' 'transport.vouch(payload1)'
    require_in_examples "$docdir" pq_arms::PqN \
        'hiss::noise::TransportSend<PqN>' 'hiss::noise::TransportRecv<PqN>' \
        'configured, never confirmed'
    require_in_examples "$docdir" pq_arms::PqIKpsk1 \
        'psk_for_peer' 'transport.vouch(payload1)' \
        'hs.read_message_1_intro(&msg1)' 'mid.complete(&psk)' \
        'written with this PSK'
    echo "── $name: OK ──"
}

build_downstream hiss-downstream-default \
    "hiss = { path = \"$repo_root\" }"

build_downstream hiss-downstream-nodefault \
    "hiss = { path = \"$repo_root\", default-features = false }"

echo
echo "DOWNSTREAM OK — hiss builds and the README quickstart runs from a fresh"
echo "resolve of \`hiss\` + \`rand = \"0.10\"\`, with no lockfile."
