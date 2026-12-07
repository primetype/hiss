# hiss

**Encrypted, authenticated channels between two peers you control — post-quantum key
agreement over ML-KEM, and a handshake checked by the compiler.**

Built on the [Noise Protocol Framework][noise]: you write the handshake in Noise's own
notation; `hiss` generates it, sizes every message at compile time, and rejects malformed ones.
Its post-quantum handshakes are [PQNoise](#pqnoise): key agreement by ML-KEM (FIPS 203)
instead of Diffie–Hellman, with no elliptic-curve operation in the handshake. The classical
Noise suites, over elliptic-curve Diffie–Hellman, are there for peers that speak classical
Noise. On macOS and iOS 26 or later, a static ML-KEM key can stay in the Secure Enclave
through the companion crate [`hiss-apple`](https://github.com/primetype/hiss/tree/main/hiss-apple).

`hiss` leads with post-quantum handshakes because of NIST's
[statement of December 3, 2026](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security):
"organizations should aggressively accelerate their planned transition to post quantum
cryptography (PQC), emphasizing and prioritizing high-risk and critical applications and
systems."

> **Status: `0.5` — pre-1.0: unstable API, not independently audited.** The post-quantum
> handshakes are **pure ML-KEM, with no hybrid mode** — their security rests on ML-KEM
> alone — and **PQNoise is a published design, not yet a standard**: no specification
> beyond the paper and no standards-body test vectors. Their messages are large: an ML-KEM-768 encapsulation key
> is 1184 bytes and a ciphertext 1088, so the Quickstart's `pqXX` sends 1184, 2304, 2320
> and 1120 bytes. See [PQNoise](#pqnoise), [How this is tested](#how-this-is-tested) and
> [Security](#security) before relying on it.

[noise]: https://noiseprotocol.org/

## Quickstart

Two peers authenticate each other over a post-quantum handshake and exchange an encrypted
message in each direction, neither knowing the other's key in advance. Four steps, the same
code as the crate documentation's Quickstart, where each runs as a doctest; assembled, they
are [`examples/quickstart.rs`](examples/quickstart.rs).

`hiss` never picks a random-number generator for you, so the CSPRNG is yours to choose:

```toml
[dependencies]
hiss = "0.5"
rand = "0.10"
```

**1. Describe the handshake you want.** This one is `pqXX`: four messages, key agreement
by ML-KEM-768, nothing arranged in advance. Both sides end up authenticated, but not at
the same moment: the responder is proven by message 4, the initiator by the first
transport record it sends afterwards (step 4). ML-KEM keys and ciphertexts are large, so
its messages are 1184, 2304, 2320 and 1120 bytes. The wire name, after `as`, must start
with `pq` for a post-quantum pattern; it goes on the wire as part of the protocol
identity. Already ship the server's key in the client? Then `pqIK` takes two handshake
messages instead of four; the responder is proven by message 2, the initiator still only
by its first transport record: see [Which pattern?](#which-pattern).

```rust
use hiss::noise::{Blake2b, ChaChaPoly, MlKem768};

hiss::noise! {
    /// Mutual authentication over ML-KEM; neither side pre-knows the other's key.
    pub PqXX as "pqXX"<MlKem768, ChaChaPoly, Blake2b> {
        -> e
        <- ekem, s
        -> skem, s
        <- skem
    }
}
```

**2. Give each side a long-term key, and decide whom to trust.** `pqXX` authenticates
both parties, so each owns an ML-KEM key pair that outlives the connection; nothing is
shared in advance. Keep the public halves: your trust policy — a pin, an enrolment
record, an allow-list — is what step 3 checks each peer against. Here it is simply the
one key each side expects.

```rust
use hiss::noise::HandshakeError;
use hiss::provider::{EphemeralOnly, ProviderExt};

let mut alice_keys = EphemeralOnly::new(rand::rng());
let alice_static = alice_keys.generate::<MlKem768>()?;
let alice_pub = alice_keys.public(&alice_static)?;

let mut bob_keys = EphemeralOnly::new(rand::rng());
let bob_static = bob_keys.generate::<MlKem768>()?;
let bob_pub = bob_keys.public(&bob_static)?;

// Your trust policy: a pin, an enrolment record, an allow-list. Here, the key we expect.
let accept = |ok: bool| match ok {
    true => Ok(()),
    false => Err(HandshakeError::PeerRejected {
        reason: "unknown peer".into(),
    }),
};
```

**3. Run the handshake.** Each call hands you the bytes to send; moving them — socket,
queue, QR code — is yours, because `hiss` does no I/O. The *prologue* is any context both
sides already agree on — a protocol version, a channel name — mixed into the handshake so
a mismatch fails it; pass `&[]` if you have none.

A KEM proves a static key only when its owner uses a secret encapsulated to it, so each
side first reads the other's key as a *claim*. `read_message_N_with` is where you check
it: the closure sees the claimed key, and an `Err` aborts the handshake.
`into_unverified()` is the named, unchecked read of a claim — enough to reject on, never
to act on. Rejecting a claim is always safe; accepting one is not yet trusting it. Leave
the check out and you have an encrypted channel to a stranger. Proof comes later, and it
proves only that the peer holds the private half of the key it sent — the key your check
already matched to the one you expect: Alice's read of message 4 proves Bob's; Bob
finishes first, holding a `PendingTransport`, and Alice's first transport record proves
hers (step 4).

```rust
const PROLOGUE: &[u8] = b"prologue";

let (msg1, alice) = PqXX::initiator(alice_keys, PROLOGUE).write_message_1()?;
let bob = PqXX::responder(bob_keys, PROLOGUE).read_message_1(&msg1)?;
let (msg2, bob) = bob.write_message_2(bob_static)?;
// Each `peer` is a claim: reject it unless it is the key you expect; do not act on it yet.
let alice = alice.read_message_2_with(&msg2, |peer| accept(peer.into_unverified() == &bob_pub))?;
let (msg3, alice) = alice.write_message_3(alice_static)?;
let bob = bob.read_message_3_with(&msg3, |peer| accept(peer.into_unverified() == &alice_pub))?;
let (msg4, bob) = bob.write_message_4()?; // Bob: a `PendingTransport`; Alice still a claim
let mut alice = alice.read_message_4(&msg4)?; // Alice: a `Transport`; Bob is proven
```

**4. Talk.** Alice holds a `Transport`. Bob holds a `PendingTransport`: it could already
`send`, with only weak forward secrecy until it is confirmed, but it cannot receive —
`confirm` takes Alice's first record, which proves her key, and hands Bob a `Transport`.
If `confirm` rejects the record, the session is over: tear it down. `OVERHEAD` is what the
authentication tag costs you per message: give `send` a buffer of
`plaintext.len() + OVERHEAD`, and `receive` (or `confirm`) one that fits the plaintext.
`b"ping"` is 4 bytes, so 4 is the size below. One record carries at most 65519 bytes of
plaintext — chunk anything larger yourself.

```rust
use hiss::noise::Transport;

let mut wire = [0u8; 4 + Transport::<PqXX>::OVERHEAD];
let mut got = [0u8; 4];

let n = alice.send(b"ping", &mut wire)?;
let (m, mut bob) = bob.confirm(&wire[..n], &mut got)?; // Bob: a `Transport`; Alice is proven
assert_eq!(&got[..m], b"ping");

let n = bob.send(b"pong", &mut wire)?;
let m = alice.receive(&wire[..n], &mut got)?;
assert_eq!(&got[..m], b"pong");
```

For channel binding or an out-of-band comparison, `session_id()` on either transport is
exactly the Noise handshake hash `h` after the final handshake message: public, and the
same on both peers.

Two socket examples run post-quantum handshakes over TCP: the same `pqXX`, framed by its
compile-time message sizes, in [`tcp_pqxx_channel.rs`](examples/tcp_pqxx_channel.rs), and
an enrolment ceremony over `pqIKpsk1` with a PSK per device in
[`tcp_pqikpsk1_ceremony.rs`](examples/tcp_pqikpsk1_ceremony.rs). What differs from
classical Noise, pattern by pattern, is under [PQNoise](#pqnoise). For a peer that speaks
classical Noise, their classical counterparts are
[`tcp_xx_channel.rs`](examples/tcp_xx_channel.rs) (`XX`) and
[`tcp_ikpsk1_ceremony.rs`](examples/tcp_ikpsk1_ceremony.rs) (`IKpsk1`).

## Why this and not `snow`

[`snow`](https://crates.io/crates/snow) is the established Rust Noise implementation, and
this README leans on it: the `hiss-interop` suite runs `hiss` against it, and the frozen
vectors were generated from it. Neither crate has been audited — snow says so on its own front
page. Three things differ.

**The pattern is a type, not a string.** In `snow`, the pattern is data: the builder
parses `"Noise_XX_25519_ChaChaPoly_BLAKE2s"` at runtime, and every session is the same
`HandshakeState` type, whose `read_message` / `write_message` take `&mut self`, so an
out-of-turn call compiles and is caught only at runtime. In `hiss`, the `noise!` block compiles the pattern into its own state
machine: `PqXX` from the Quickstart is a type, each message is its own method, and each call
consumes the state before it. Wrong order, a skipped message, or using the channel before
the handshake finishes will not compile — nor will [a pattern that never keys the
cipher](#when-you-get-it-wrong).

**Message sizes are constants.** In `snow`, nothing tells you a message's size before it
arrives, so buffers are sized for the ceiling — snow's own example opens
`let mut buf = [0u8; 65535]`. In `hiss`, the macro has already computed every handshake
message's exact size and hangs each on the pattern type as an associated constant:
`PqXX::MSG1_SIZE` is a compile-time `usize`, so framing a handshake is a `read_exact` into
`[u8; PqXX::MSG1_SIZE]` — no length prefix, no scratch buffer.

**Private keys can stay in hardware.** `snow`'s builder takes the static private key as
bytes, so the key passes through your process's memory wherever it actually lives. In
`hiss`, every key operation goes through a *provider*. For a post-quantum handshake on
macOS and iOS 26 or later, the companion crate
[`hiss-apple`](https://github.com/primetype/hiss/tree/main/hiss-apple) keeps the static
ML-KEM key in the Secure Enclave: decapsulation with it runs inside the enclave, and the
key cannot be exported. Where the device has no Secure Enclave available, it falls back to
`hiss`'s software ML-KEM, and each key reports which custody it has. For a classical
handshake, `hiss`'s own Secure Enclave provider holds a P-256 static key the same way —
your process only ever holds a handle. See [Providers](#providers).

**Choose snow** if you need more of Noise than this covers — the **23 deferred
patterns** (spec §7.6), PSK variants other than `Kpsk0` and `IKpsk1`, the
non-specification `XChaChaPoly` cipher and `BLAKE3` hash, and swappable crypto backends
including `ring`. (Neither implements the `fallback` modifier.) Three axes where it is
no longer ahead: the **fundamental** patterns, all fifteen of which hiss now ships; the
specification's four hashes; and the specification's two ciphers, `ChaChaPoly` and
`AESGCM`.

One choice that isn't a comparison: production cryptography here is `cryptoxide` and
`eccoxide`, nothing else — apart from the Secure Enclave provider, whose P-256 is Apple's
(and, in the companion crate `hiss-apple`, the Secure Enclave's decapsulation with a
static ML-KEM key, which is CryptoKit's).

## Supported suite

This release targets a narrow suite matrix and a fixed set of patterns:

| Axis    | Supported |
|---------|-----------|
| PQNoise patterns | `pqN`, `pqNN`, `pqNK`, `pqNX`, `pqKN`, `pqKK`, `pqKX`, `pqXN`, `pqXK`, `pqXX`, `pqIN`, `pqIK`, `pqIX`, `pqIKpsk1` |
| KEMs (PQNoise) | **ML-KEM-768** and **ML-KEM-1024** (FIPS 203) |
| Classical patterns | `N`, `K`, `Kpsk0`, `IKpsk1`, `IK`, `NK`, `IX`, `XK`, `NN`, `XX`, `X`, `NX`, `XN`, `KN`, `KK`, `KX`, `IN` |
| Curves (classical patterns) | **X25519** (Curve25519, the Noise `25519` curve), **X448** (the Noise `448` curve), and NIST **P-256** (secp256r1), **P-384** (secp384r1) and **P-521** (secp521r1) |
| Cipher  | **ChaCha20-Poly1305** and **AES-256-GCM** — the Noise specification's two (§12.3 `ChaChaPoly`, §12.4 `AESGCM`) |
| Hash    | **BLAKE2b**-512, **SHA-512**, **SHA-256**, **BLAKE2s** — the Noise specification's four — and **SHA-384**, which is not (see below) |
| Signatures (beside the channel, never in the handshake) | **ML-DSA-87** and ML-DSA-65 (FIPS 204); Ed25519 and P-256 ECDSA for systems that use classical signatures — see [Signatures](#signatures) |

The PQNoise rows are handshakes whose key agreement is ML-KEM instead of
Diffie–Hellman: the thirteen patterns of the PQNoise paper and `pqIKpsk1`, which the
paper does not define, over either cipher and any hash `hiss` ships. **There is no
standard for PQNoise and no standard test vectors**; the wire format `hiss` implements
(clatter's), its own validity rules and what is unproven are in
[docs/pqnoise.md](docs/pqnoise.md). Authentication in PQNoise is deferred — in most
patterns one side finishes before its peer has proven its static key and gets a
`PendingTransport` to `confirm` — and randomness hardening is off by default, so a
predictable RNG costs authentication as well as confidentiality (an opt-in hedged
generator, `provider::Hedged` with `provider::HedgedKem`, is available and unreviewed). See
[PQNoise](#pqnoise) below, and read the PQNoise section of [SECURITY.md](SECURITY.md)
before using them.

The classical pattern row is **all fifteen** of Noise's fundamental patterns plus two PSK
variants, `Kpsk0` and `IKpsk1`, over elliptic-curve Diffie–Hellman. The `noise!` macro
itself takes a `psk` token anywhere in any message, and the test suite declares three
more placements (`NNpsk0`, `NNpsk2`, `XXpsk3`) so that every `pskN` position is replayed
against a third-party vector — but those are test declarations, not supported patterns:
they have no P-256 vectors, no negative tests and no entry in [SECURITY.md](SECURITY.md).
Conformance of the classical patterns is anchored against
[`snow`](https://crates.io/crates/snow) — by the frozen vectors snow generated, which
every `cargo test` in the repository replays, and by the live interop suite in
`hiss-interop`, which runs occasionally. What is planned beyond
this — and what is deliberately not — is in [TODO.md](TODO.md).

There is no default suite — every `noise!` declaration names its key agreement (an ML-KEM
parameter set or a curve), cipher and hash, and one that omits them generates a bare
pattern marker rather than a working protocol.

In short, with the reasons below:

<!-- site:suite -->
- **Key agreement:** `MlKem768`, the Quickstart's, with smaller messages. `MlKem1024` is the larger parameter set.
- **Cipher:** `ChaChaPoly`. `AesGcm` when a peer requires it or you have measured.
- **Hash:** `Blake2b`.
- **Randomness:** A CSPRNG you choose: `hiss` never picks one.
- **Classical:** A classical suite, for peers that speak classical Noise.
<!-- /site:suite -->

For key agreement, **use ML-KEM** with a PQNoise pattern: `MlKem768` (ML-KEM-768, NIST
security category 3), as the Quickstart does, for its smaller messages; `MlKem1024`
(ML-KEM-1024, category 5), the larger parameter set, when a peer or a policy requires it.
With empty payloads a whole `MlKem1024` handshake is 37% to 44% larger than its
`MlKem768` counterpart, pattern by pattern (see the sizes under [PQNoise](#pqnoise)). If you also sign beside the channel, ML-DSA-87
beside ML-KEM-1024 is the recommended pairing (see [Signatures](#signatures)). Either way
the handshake is pure ML-KEM, with no hybrid mode, and PQNoise is not yet a standard. Use
a classical curve when the peer speaks classical Noise: `X25519` unless the peer requires
another. `X25519` and `X448` are the Noise specification's own curves
(`25519` and `448`); `P256` is the one curve the classical Secure Enclave provider speaks;
`P384` and `P521` are for a peer or a policy that requires a NIST curve above P-256.
`P256`, `P384` and `P521` are not in the Noise specification, no other Noise
implementation is known to speak `P384` or `P521`, and the only handshake-level vectors
for those two are `hiss`'s own.

With a classical peer, every part of the suite is the peer's: copy its protocol name.
`Noise_XX_25519_ChaChaPoly_BLAKE2s` is `XX<X25519, ChaChaPoly, Blake2s>`: `25519` and
`448` are `X25519` and `X448`; `ChaChaPoly` and `AESGCM` are `ChaChaPoly` and `AesGcm`;
`BLAKE2b`, `BLAKE2s`, `SHA256` and `SHA512` are `Blake2b`, `Blake2s`, `Sha256` and
`Sha512`; `SHA384`, which the specification does not name, is `Sha384`. A mismatch in
any part fails the handshake. The cipher and hash advice below is for when the choice is
yours.

For the cipher, **use `ChaChaPoly`**, as the Quickstart does: it is in the two PQNoise
suites on which clatter's frozen vectors pin every pattern `hiss` and clatter share
(`MlKem768` / `ChaChaPoly`, over `Sha256` and over the Quickstart's `Blake2b`),
every frozen P-256 vector was generated over it,
and it is fast in portable code everywhere. `AesGcm` is pinned by the third-party
`cacophony` corpus, by live `snow` interop, and, with `MlKem1024` and `Sha512`, by
clatter's frozen vectors; on Apple Silicon, where `cryptoxide` reaches the ARMv8 AES and
`pmull` instructions, it is over five times as fast, but on every other target
`cryptoxide`'s AES-GCM is portable software, and it is the cipher that costs memory — a
cipher state holds the *expanded* key, which for AES-256-GCM makes the state 528 bytes on
Apple Silicon and 992 on the portable path, against `ChaChaPoly`'s 48. So reach for it
when a peer requires it or you have measured on your hardware.

For the hash, **use `Blake2b`**, as the Quickstart does. With a classical pattern it is
the only hash with the full seventeen-pattern frozen P-256 matrix. With a PQNoise pattern,
clatter's frozen vectors pin the Quickstart's suite (`MlKem768` / `ChaChaPoly` /
`Blake2b`) for every pattern the two implementations share, as they do `MlKem768` /
`ChaChaPoly` / `Sha256` and `MlKem1024` / `AesGcm` / `Sha512`; `hiss`'s own round trips
run all fourteen patterns on it. SHA-256, SHA-512 and BLAKE2s are covered by
primitive vectors from the relevant standard (BLAKE2b has none in-tree), and the
specification's four by frozen **third-party** (`cacophony`) Noise vectors over `25519`
and `448` across all seventeen classical patterns, plus live `snow` interop on `XX` in
`hiss-interop`. With `X448`, `P384` or `P521`, prefer a 512-bit hash (`Blake2b` or
`Sha512`).

`Sha384` is for a policy that requires SHA-384. It is not one of the Noise
specification's hashes: their HASHLEN is 32 or 64, and SHA-384's is 48. `hiss` runs the
specification's functions with HASHLEN 48 and extends its truncation rule, which is
written for 64 only. `h` and the chaining key are 48 bytes. A protocol name of up to 48
bytes is zero-padded and a longer one hashed. Each cipher key is the first 32 bytes of
its HKDF output. A suite over `Sha384` interoperates only with an implementation that
makes the same choices. It is pinned by NIST SHA-384 digests and RFC 4231 vectors and by
frozen handshakes that `snow` and clatter wrote through a SHA-384 adapter written in
`hiss-interop`: neither ships SHA-384, `snow` is driven outside the surface it supports,
and no third-party Noise vectors over it are known.

## Which pattern?

**If you are not sure, use `pqXX`** — the Quickstart's pattern. It needs nothing arranged
in advance and ends with both sides proven: the responder by message 4, the initiator by
its first transport record. Move off it only when a row below describes your situation
better. Its four messages are 1184, 2304, 2320 and 1120 bytes over ML-KEM-768; the caveats
in the status note at the top apply to every row.

In PQNoise a static key is proven only when its owner uses a secret encapsulated to it,
so who is proven when is not the classical pattern's answer: read this table, not the
classical one below. "Proven" means the peer has shown it holds the static private key it
claimed, never that it is a key you trust.

| Pattern | Msgs | Who is proven, and when | Must be arranged in advance | Reach for it when |
|---------|:----:|-------------------------|-----------------------------|-------------------|
| **`pqXX`** | 4 | responder by message 4; initiator by its first transport record | nothing | **Start here.** Neither side pre-knows the other |
| `pqIK` | 2 | responder by message 2; initiator by its first transport record | initiator knows the responder's public key | You already ship the server's key inside the client — fewest messages for mutual authentication. Mind the cost of message 1 on an exposed server (below) |
| `pqIKpsk1` | 2 | as `pqIK`; message 1 also needs the pre-shared key | responder's public key **and** a pre-shared key | `pqIK` for devices enrolled in a ceremony that issued them a per-device secret. The responder looks up the PSK by the initiator's claimed key in `read_message_1_with` and rejects a key it did not enrol: if every device shares one PSK and the responder accepts any key that brings it, any holder of the PSK gets in under a key of its own. The PSK does not hide the initiator's key. Not in the PQNoise paper, and without a security proof |
| `pqXK` | 4 | responder by message 2; initiator by its first transport record | initiator knows the responder's public key | Like `pqIK`, but the initiator's static key is sent in message 3 rather than message 1 — costs an extra round trip |
| `pqKK` | 2 | responder by message 2; initiator by its first transport record | **both** public keys, exchanged in advance | Paired devices that already hold each other's key; neither static key goes on the wire |
| `pqIX` | 3 | initiator by message 3; responder by its first transport record | nothing | Mutual authentication with nothing pre-shared, when the initiator's identity need not be private — its static key goes out in the clear |
| `pqNK` | 2 | responder by message 2; the initiator stays anonymous | initiator knows the responder's public key | Anonymous client, known server, and you want a reply |
| `pqNN` | 2 | **neither** | nothing | Only with authentication layered on top |

The side that finishes before its peer is proven gets a `PendingTransport` (see
[PQNoise](#pqnoise)). What it sends until then, and some handshake payloads, have at most
weak forward secrecy against an active attacker; a payload in message 1 of `pqIK`,
`pqIKpsk1`, `pqXK`, `pqKK` or `pqNK` has none against a later compromise of the recipient's
static key (and the pre-shared key, for `pqIKpsk1`); a payload in message 1 of `pqXX`,
`pqNN` or `pqIX` is not encrypted at all. [docs/pqnoise.md](docs/pqnoise.md) lists all
three pattern by pattern, and the patterns not in the table above (`pqNX`, `pqKN`, `pqKX`,
`pqXN`, `pqIN`). Identity hiding is not analysed for any PQNoise pattern.

**Three questions** point to a starting pattern among the interactive ones that need no
pre-shared key: do you, the initiator, prove who you are; does the peer, the responder,
prove who it is; and, if it does, do you already hold its public key? A "—" is a question
that does not apply.

<!-- site:pick -->
| You prove who you are? | The peer proves who it is? | You hold the peer's key? | Pattern |
|:----------------------:|:--------------------------:|:------------------------:|---------|
| no  | no  | —   | `pqNN` |
| no  | yes | yes | `pqNK` |
| no  | yes | no  | `pqNX` |
| yes | no  | —   | `pqXN` |
| yes | yes | no  | `pqXX` |
| yes | yes | yes | `pqIK` |
<!-- /site:pick -->

**The cost of message 1.** In `pqIK`, `pqIKpsk1`, `pqXK`, `pqKK` and `pqNK`, message 1
starts with `skem`: every message 1 costs the responder a decapsulation with its static
key before anything about the initiator is proven. On an exposed server, rate-limit
message 1, or prefer `pqXX`, whose first static decapsulation comes after a round trip —
above all when the responder keeps its static key in the Secure Enclave through
[`hiss-apple`](https://github.com/primetype/hiss/tree/main/hiss-apple#operational-advice).

**One-way.** `pqN` seals a message to a known public key; the sender is anonymous, and the
recipient's key is never confirmed to it. Nothing `pqN` carries — the message or the
transport data after it — has forward secrecy against a later compromise of the
recipient's static key. There is no PQNoise `K`, `X` or `Kpsk0`: a KEM authenticates only
the party that decapsulates, so a one-way message cannot authenticate its sender.

### Classical patterns — for peers that speak classical Noise

These are classical Noise, over elliptic-curve Diffie–Hellman, for a peer that speaks
classical Noise. `XX` is the classical counterpart of `pqXX`: nothing arranged in advance,
both sides authenticated. Classical `XX` also hides both identities from a passive
eavesdropper; that is a property of `XX`, not a claim about `pqXX`, whose identity hiding
is not analysed.

**Interactive — both sides talk.** Every one of these mixes both ephemerals (`ee`), so
once that token lands the session has forward secrecy against a passive eavesdropper;
against an active attacker, what a side sends before its peer is proven has only weak
forward secrecy (Noise §7.7). What differs is who proves their identity, and what has
to be arranged beforehand.

| Pattern | Msgs | Whose identity is proven | Must be arranged in advance | Reach for it when |
|---------|:----:|--------------------------|-----------------------------|-------------------|
| `XX` | 3 | both | nothing | Neither side pre-knows the other, and both identities stay hidden from a passive eavesdropper |
| `IK` | 2 | both | initiator knows the responder's public key | You already ship the server's key inside the client — fewest round trips for mutual authentication |
| `IKpsk1` | 2 | both, plus a shared secret | responder's public key **and** a pre-shared key | `IK` for devices enrolled in a ceremony that issued them a per-device secret |
| `XK` | 3 | both | initiator knows the responder's public key | Like `IK`, but the initiator's identity must stay hidden from an eavesdropper — costs an extra round trip |
| `IX` | 2 | both | nothing | Mutual authentication with nothing pre-shared, when the initiator's identity need not be private — it goes out in the clear |
| `NK` | 2 | responder only | initiator knows the responder's public key | Anonymous client, known server, and you want a reply |
| `NN` | 2 | **neither** | nothing | Only with authentication layered on top. An active machine-in-the-middle defeats it outright |

"Both" is reached by the end of the first exchange, not at the same moment on each side:
an `IX` responder completes its handshake with the initiator unproven, and an `IK` or
`IKpsk1` responder with only message 1's `ss` behind it (vulnerable to key-compromise
impersonation); the initiator's first transport record settles both.
[SECURITY.md](SECURITY.md) lists which side's completion proves what, pattern by pattern.
"Proven" means the peer holds the private half of its static key, never that it is a key
you trust: check the key in `read_message_N_with` and return `Err` for a stranger. The
plain `read_message_N` accepts any peer.

**One-way — a single sealed message, no reply.** There is no `ee` here, so forward
secrecy is one-sided: the fresh ephemeral per message protects a captured message against
later compromise of the *sender's* keys, but whoever compromises the recipient's static
private key — plus the pre-shared key, for `Kpsk0` — can still decrypt it.

| Pattern | Msgs | What the recipient learns about the sender | Must be arranged in advance | Reach for it when |
|---------|:----:|--------------------------------------------|-----------------------------|-------------------|
| `N` | 1 | nothing — the sender is anonymous | sender knows the recipient's public key | Sealing something to a known public key; the sender stays anonymous |
| `X` | 1 | the sender's key, on `ss` alone | sender knows the recipient's public key | Like `N`, but the message also claims who sent it — the sender's key travels encrypted |
| `K` | 1 | the sender's key, on `ss` alone | **both** public keys, exchanged out of band | Two peers who have already swapped keys; no identity goes on the wire at all |
| `Kpsk0` | 1 | the sender's key, on `ss` and the pre-shared key | both public keys **and** a pre-shared key | `K` bound to a secret established during a ceremony |

No one-way pattern proves anything to the sender: the recipient never answers, so the
sender never learns that the recipient holds its key. The sender of a one-way pattern gets
a send-only `TransportSend` and the recipient a receive-only `TransportRecv`: the
recipient must never send (Noise §7.4), and here it cannot. The sender authentication
`K`, `X` and `Kpsk0` give rests on `ss` (and, for `Kpsk0`, the pre-shared key), so it is
replayable, and anyone holding the recipient's own static private key (plus the
pre-shared key, for `Kpsk0`) can forge it — see [SECURITY.md](SECURITY.md).

## PQNoise

PQNoise (Angel, Dowling, Hülsing, Schwabe and Weber, CCS 2022) replaces Noise's
Diffie–Hellman with a key-encapsulation mechanism: `ekem` encapsulates to the peer's
ephemeral key, `skem` to its static key. `hiss` ships the paper's thirteen patterns and
`pqIKpsk1` (not in the paper) in `hiss::noise::pattern::pq`, over **ML-KEM-768** or
**ML-KEM-1024** (FIPS 203), either cipher and any hash `hiss` ships. Declare one like any
other pattern; the wire name, which must start with `pq`, goes after `as`:

```rust
use hiss::noise::{Blake2b, ChaChaPoly, MlKem768};

hiss::noise! {
    pub PqIK as "pqIK"<MlKem768, ChaChaPoly, Blake2b> {
        <- s
        ...
        -> skem, e, s
        <- ekem, skem
    }
}
```

**What it is not.** It is not a hybrid: there is no classical key agreement in a PQNoise
handshake, so its security rests on ML-KEM alone. It is not a standard: there is no
specification beyond the paper, which fixes no byte-level wire format, and no
standards-body test vectors. The paper's proofs cover its own patterns as it models
them; `pqIKpsk1` has no proof, and `hiss`'s validity rule for KEM patterns (a party never
encrypts before mixing fresh key material of its own) is its own adaptation of Noise
§7.3 rule 4, without one. Identity hiding is not analysed. The details, and every
deviation, are in [docs/pqnoise.md](docs/pqnoise.md).

**Authentication is deferred.** A KEM proves a static key only when its owner uses a
secret encapsulated to it, so in eleven of the thirteen interactive patterns one side
finishes before its peer has proven its key. That side gets a `PendingTransport`, not a
`Transport`: it can send (with only weak forward secrecy until confirmation), it sees the
peer only as `Claimed`, and `confirm()` on the peer's first transport record turns it into
a `Transport`. Payloads read from an unproven peer arrive as `Claimed` too, released by
the confirmed transport's `vouch`. An application that confirms the peer itself — over
datagrams, say, where the in-order `confirm()` does not apply — takes the transport with
`into_unverified()` instead: the first record from the peer that opens is then the same
proof, observed by the application, which releases `Claimed` values itself
([docs/pqnoise.md](docs/pqnoise.md), § Deferred authentication). Each generated pattern
type documents its own walkthrough, `confirm` and `vouch` included. On `pqIK` and
`pqIKpsk1` the responder can also read message 1 in two calls, `read_message_1_intro`
(the static-key decapsulation and the claimed identity) and `complete` (the PSK, for
`pqIKpsk1`, and the payload).

| Pattern | Proven at completion | Completes pending (confirms on the first record) |
|---------|----------------------|--------------------------------------------------|
| `pqN` | — (one-way: the recipient's key is never confirmed, the sender is anonymous) | — |
| `pqNN` | nobody | — |
| `pqNK` | responder, to the initiator | — |
| `pqNX` | — | initiator |
| `pqKN` | — | responder |
| `pqKK` | responder, to the initiator | responder |
| `pqKX` | initiator, to the responder | initiator |
| `pqXN` | — | responder |
| `pqXK` | responder, to the initiator | responder |
| `pqXX` | responder, to the initiator | responder |
| `pqIN` | — | responder |
| `pqIK` | responder, to the initiator | responder |
| `pqIX` | initiator, to the responder | initiator |
| `pqIKpsk1` | responder, to the initiator | responder |

**Sizes.** ML-KEM keys and ciphertexts are large: an encapsulation key is 1184 bytes
(768) or 1568 (1024), a ciphertext 1088 or 1568. Every handshake message is a fixed-size
array, as for the classical patterns — for example, with no payload:

| Pattern | ML-KEM-768 | ML-KEM-1024 |
|---------|-----------|-------------|
| `pqN` | 1104 | 1584 |
| `pqNN` | 1184 / 1104 | 1568 / 1584 |
| `pqIK` | 3488 / 2208 | 4736 / 3168 |
| `pqXX` | 1184 / 2304 / 2320 / 1120 | 1568 / 3168 / 3184 / 1600 |

**Reusing a static key.** A handshake takes its static key by value, and an ML-KEM
private key is not `Clone`. A server that answers every handshake with one long-lived
key keeps it and hands each handshake a `duplicate()`: the same key pair, already
expanded and checked, copied into a heap allocation of its own that is wiped when the
handshake drops it. Re-importing the key with `from_seed` would expand the seed and
rerun the pairwise consistency test on every handshake. `MlKem768PrivateKey` is the type
`EphemeralOnly`'s `generate::<MlKem768>()` returns, so a key made the Quickstart's way is
duplicated the same way:

```rust
use hiss::curve::mlkem::MlKem768PrivateKey;
use hiss::provider::EphemeralOnly;

let server_static = MlKem768PrivateKey::generate(rand::rng())?; // once, at start-up
// then, for each incoming handshake:
let hs = PqIK::responder(EphemeralOnly::new(rand::rng()), &[], server_static.duplicate())?;
```

Each duplicate is one more copy of the secret in memory. To keep one copy for every
handshake, hold the key in a `provider::SharedKemStatic`, wrap each handshake's provider in
`provider::SharedKem`, and give the handshake a `handle()` instead of a duplicate; the
`SharedKem` docs show it.

On macOS and iOS 26 or later,
[`hiss-apple`](https://github.com/primetype/hiss/tree/main/hiss-apple), an Apple-platform
companion crate in this repository, separate from `hiss` and versioned on its own, keeps
a party's **static** ML-KEM key in the Secure Enclave through CryptoKit: decapsulation
with that key runs inside the Secure Enclave and the key cannot be exported.
Ephemeral keys and encapsulation stay in software. Where the device has no Secure Enclave
available, it falls back to hiss's software ML-KEM, and each key reports which custody it
has.

Randomness hardening is off by default (the paper's SEEC is not part of the handshake): a
predictable RNG on either side costs authentication as well as confidentiality. An opt-in
hedged generator (`provider::Hedged`, with `provider::HedgedKem` for PQNoise) is available
and unreviewed. Neither it nor any other generator setting protects a party whose whole
state repeats (`docs/pqnoise.md`, § Randomness: a state that repeats). Read the PQNoise section
of [SECURITY.md](SECURITY.md) before using any of this.

## When you get it wrong

"It refuses to build" is only worth anything if the refusal tells you something. Two
kinds of mistake are caught, both before your code runs.

A slip in the pattern itself:

```text
error: token `e` appears twice in the same message
 --> src/main.rs:3:15
  |
3 |         -> e, e
  |               ^
```

And — more usefully — a pattern that parses fine but is not a sound protocol (here a
classical one; KEM patterns have validity rules of their own, also checked at compile
time):

```text
error: `Unkeyed` never keys the cipher: it has no DH token (`ee`, `es`, `se`, `ss`) and no `psk`, so its transport keys would derive only from the public protocol name, with neither confidentiality nor authentication; add a DH token
 --> src/main.rs:6:9
  |
6 |     pub Unkeyed<hiss::noise::X25519, hiss::noise::ChaChaPoly, hiss::noise::Blake2s> {
  |         ^^^^^^^
```

That second one is the point: the compiler telling you your protocol is insecure, at the
definition, before anything else compiles. `noise!` checks the rules of Noise §7.3
itself: it also rejects a Diffie–Hellman over a key that has not been transmitted yet, a
key sent twice, and a Diffie–Hellman in a pre-message. The `WellFormed` guard it
generates checks the same structure in the type system, as a backstop. The macro adds
Noise §7.1's message order (the initiator sends
first, then the two sides alternate), the order of pre-messages (the initiator's first,
which is the order Noise §7.1 lists and hashes them in) and the two rules that are about encryption
rather than structure — Noise §7.3 rule 4 (no encrypting after a DH with your static key
unless your ephemeral has met the same remote key) and §9.3 (no encrypting after a `psk`
before sending an `e`) — and names the token where the pattern breaks one. Every classical
pattern `hiss` ships passes them all; they matter for patterns you write yourself.

The first message is pinned verbatim by `tests/ui/duplicate_token.stderr`, the second by
`tests/ui_dh/structure_never_keyed.stderr`; a `compile_fail` doctest on `WellFormed`
pins that the backstop rejects such a pattern too. (Diagnostic text verbatim; only the
file paths tidied for print.)

## Providers

A *provider* is where your private keys live and what performs the key agreement. `hiss`
never picks one for you: you construct it and hand it to `initiator` / `responder`, which
is the `alice_keys` argument in the Quickstart. Two ship with the crate for handshakes; a
third, `MlDsaSigner`, signs with ML-DSA beside the channel and takes no part in a
handshake:

| Provider | Platforms | Where the private key lives | Key types |
|----------|-----------|-----------------------------|-----------|
| `EphemeralOnly` | everywhere, including WASM | in your process memory, zeroized on drop | ML-KEM-768, ML-KEM-1024 (KEM); X25519, X448, P-256, P-384, P-521 (DH); P-256 (ECDSA signing); Ed25519 (signing only) |
| `AppleSecureEnclave` | macOS, iOS | the static key inside the enclave — your process only ever holds a handle (handshake ephemerals are software `SecKey`s) | P-256 (DH, classical handshakes only, and ECDSA signing); Ed25519 (software keys, signing only) |
| `MlDsaSigner` | everywhere, including WASM | in your process memory, zeroized on drop | ML-DSA-87, ML-DSA-65 (key generation and signing; not a handshake provider) |

For a post-quantum handshake, Secure Enclave custody of the static ML-KEM key is the
companion crate [`hiss-apple`](https://github.com/primetype/hiss/tree/main/hiss-apple)
(macOS and iOS 26 or later), whose `KemProvider` falls back to `hiss`'s software ML-KEM
where no Secure Enclave is available — see [PQNoise](#pqnoise).

`EphemeralOnly` is the default, and what the Quickstart uses. Its name means *no built-in
persistence*, not "no long-term keys": it does generate the static key that `pqXX`
authenticates you by. Storing that key between runs, and distributing the public halves
your peers pin, are yours to do — `EphemeralOnly` will not do them behind your back.
For a static ML-KEM key, store `to_seed()` (64 bytes: the private key) as a secret, in an
OS keystore or a file with mode 0600 excluded from backups; at start-up, rebuild the key
with `from_seed` and compare it with what you pinned at enrolment, somewhere the seed's
store cannot rewrite: its public key, and a digest of the whole seed, since the seed's
second half does not show in the public key. The documentation of `to_seed` shows how,
in a doctest.

For a classical handshake, moving to `AppleSecureEnclave` is a two-line change in your
code; the enclave itself still needs setting up, which on macOS means a team-prefixed
keychain entitlement carried by an embedded provisioning profile (the
`hiss::provider::apple` module docs list what it takes). Everything after those two lines
is the same as with `EphemeralOnly`:

```rust
use hiss::noise::{Blake2b, ChaChaPoly, P256};
use hiss::provider::{AppleSecureEnclave, ProviderExt};

hiss::noise! {
    pub XX<P256, ChaChaPoly, Blake2b> {
        -> e
        <- e, ee, s, es
        -> s, se
    }
}

// Generated inside the enclave, persisted to the Keychain, never extractable.
let mut keys = AppleSecureEnclave::new("uk.co.example.app");
let static_key = keys.generate::<P256>()?;

// From here nothing is Apple-specific.
let (msg1, hs) = XX::initiator(keys, &[]).write_message_1()?;
```

The suite names `P256` because it is the only Noise DH curve the Secure Enclave implements.
This snippet is a compiled doctest on `AppleSecureEnclave`, marked `no_run` — running it
needs enclave hardware and a provisioned entitlement.

### Bring your own

A provider is just a pair of traits, so a backend `hiss` has never heard of — an HSM, a
cloud KMS, a key store you already have — plugs in without touching the Noise core.
Implement `CryptoKeyProvider` (your key handle, your error type, generate a key, extract a
public key) and, for the classical patterns, `DhProvider` (one method: `dh`). For
[PQNoise](#pqnoise) the second trait is `KemProvider` instead (`encapsulate` and
`decapsulate`). Signing lives on separate traits (`SigningProvider`, which `MlDsaSigner`
implements) that the Noise handshake never calls. A handshake takes only these
synchronous traits; no handshake takes the `*Async` traits, so a backend whose calls
suspend backs a handshake only by blocking inside the synchronous ones.

One hard requirement, and it is Noise's rather than hiss's: a classical handshake
key-agrees **only via raw Diffie–Hellman**, so a backend qualifies for it only if it
will hand back the shared secret. A backend that can sign but never expose a DH result
cannot carry the channel — it fits an identity layer *around* it instead. A PQNoise
handshake has the same requirement of its KEM: `decapsulate` must hand back the shared
secret — and must reject implicitly, as ML-KEM specifies: a wrong ciphertext yields a
pseudorandom secret, never an error. An error is for conditions unrelated to the
ciphertext, such as an unavailable key, and is reported as `HandshakeError::Crypto`.

## Signatures

**Signatures** are separate from the channel: the handshake never signs. For identity
signing beside it, `hiss` offers **ML-DSA-87** (FIPS 204), and ML-DSA-65 for the
ML-KEM-768 pairing — pure, with the context string fixed in the type and no default
context, and hedged in software (`MlDsaSigner`). Ed25519 and P-256 ECDSA are offered for
systems that use classical signatures. Like the rest of `hiss`, none of it has been
independently audited.

ML-DSA-87 beside ML-KEM-1024 is the recommended pairing. ML-DSA-65 beside ML-KEM-768 is
offered as a choice, not as the recommendation; ML-DSA-44 is not offered. A signing domain
— the FIPS 204 context string — is declared once and named in the scheme, so a signer and
a verifier of that domain cannot disagree about its bytes:

```rust
use hiss::curve::mldsa::{MlDsa87, MlDsa87Signature};
use hiss::provider::{MlDsaSigner, ProviderExt, SigningProvider};

hiss::mldsa_context! {
    /// Signatures over release manifests.
    pub struct Release = b"example.org/release/v1";
}
type Scheme = MlDsa87<Release>;

let mut signer = MlDsaSigner::new(rand::rng());
let key = signer.generate::<Scheme>()?;
let public = key.public_key().clone();

let signature = SigningProvider::<Scheme>::sign(&signer, &key, b"manifest bytes")?;
let wire: &[u8; 4627] = signature.as_bytes();

// The verifier: the signature from bytes, under the same domain.
let received = MlDsa87Signature::<Release>::from_bytes(wire)?;
assert!(public.verify(&received, b"manifest bytes"));
```

This snippet is a compiled doctest on `MlDsaSigner`. The separation is in the context's
bytes, not in the type's name: two domain types with the same bytes are one domain. A key
is not bound to a domain — one key signs under every domain its holder names — and its
type names no signing scheme, so a call site names the scheme, as above. What `hiss`
signs is the bytes it is given: binding a signature to a handshake, key distribution and
any certificate format are yours. There is no pre-hash variant, no deterministic signing
and no streaming; to sign something large, sign a digest of it under a domain of its own,
with a hash of at least 256 bits of collision strength for ML-DSA-87 and 192 for
ML-DSA-65 (the `hiss::curve::mldsa` module docs name them). The keys `MlDsaSigner` makes
are software keys, held in your process.

## Platforms

- **All platforms:** the software backends (`EphemeralOnly` for handshakes; `MlDsaSigner`
  for ML-DSA signatures).
- **macOS / iOS:** the Apple Secure Enclave backend (`AppleSecureEnclave`, P-256, for
  classical handshakes); for post-quantum handshakes, Secure Enclave custody of static
  ML-KEM keys is the companion crate `hiss-apple` (macOS and iOS 26 or later).

`hiss` depends on **no async runtime** on any platform. The `*Async` provider traits are
for code of your own that awaits a backend directly; no handshake takes them. Where the
underlying calls are blocking — as Apple's Security-framework calls are — those futures
do the work on the thread that polls them. Keeping that off your executor is the
application's call, not the library's.

## Cargo features

| Feature | Default | Effect |
|---------|:-------:|--------|
| `x25519-cryptoxide` | **yes** | Backs X25519's software Diffie–Hellman with `cryptoxide`'s implementation (the faster backend). `--no-default-features` falls back to `eccoxide`'s implementation; the output is byte-for-byte identical, so this only changes which dependency carries the primitive. |

`hiss` has one feature, and it only picks a backend for a primitive. There is no
feature that turns the library's API on or off: `noise!` needs none, because
`hiss-macros` is a required dependency and the macro is re-exported as
`hiss::noise!`.

## How this is tested

No audit has happened. This is what stands in for one — every row but the first runs in
CI on each commit, except the live clatter interop the PQNoise row mentions. The vector
files these rows replay (known-answer, Wycheproof, CAVP) live in the repository, under
`tests/vectors/`, and are not part of the published crate: run those tests from a clone.

| Check | What it establishes |
|-------|---------------------|
| **Interoperability with [`snow`](https://crates.io/crates/snow)** | 28 tests over P-256 and 5 over X25519, plus 40 over X25519 with `AESGCM` across the specification's four hashes, and 4 over SHA-384 through an adapter written in `hiss-interop` (snow does not ship it: `XX` in both role assignments and `IKpsk1` over X25519, `N` over P-256), run one side of a handshake with `hiss` and the other with `snow`, then require each side to accept the other's messages and decrypt its transport traffic — both directions for the interactive patterns (four each way under `AESGCM`), one way for the one-way seals; most of the ChaChaPoly interactive tests also require both sides to derive the same handshake hash. A one-byte disagreement between the two implementations fails the suite. These live in the separate `hiss-interop` crate and run monthly, on pushes to `main`, and on demand — **not** on every `cargo test`, and not as a release gate; what runs per-commit is the frozen vectors below. |
| **Frozen known-answer vectors (P-256, `snow`-generated)** | 23 tests replay byte-for-byte expectations — all seventeen patterns over `BLAKE2b`, plus `N`, `IKpsk1` and `XX` over `SHA256` and over `SHA384` (the latter through a SHA-384 adapter written in `hiss-interop`, which drives snow outside the surface it supports: snow does not ship SHA-384 and its name parser refuses `SHA384`) — with ephemerals pinned by a scripted RNG, checking every handshake ciphertext, the final handshake hash, and the transport ciphertexts. **These were generated from `snow`, not from a standards body** — P-256 is not in the Noise specification, so no third-party vectors exist for it. Treat them as a regression lock, not independent conformance. |
| **Frozen third-party vectors (`cacophony`)** | 672 tests replay a 320-vector subset of the community `cacophony` corpus — the seventeen supported patterns plus three test-only `psk` placements (`NNpsk0`, `NNpsk2`, `XXpsk3`), in both roles, over `{25519, 448} × {ChaChaPoly, AESGCM} × {BLAKE2b, BLAKE2s, SHA256, SHA512}`, plus the staged `IK` and `IKpsk1` responder reads on each of the sixteen suites — checking every handshake ciphertext, every recovered payload, revealed statics, the final handshake hash, and every transport message. Neither hiss nor `snow` produced these vectors, they are the only cross-implementation check `448` has (snow's own harness skips its `448` vectors), they exercise the macro's `psk` token at every position, `psk0`–`psk3`, and their six-message shape is what pins `AESGCM`'s big-endian nonce, which first differs from a little-endian one at counter 1 — inside the handshake for the three-message patterns (msg3's `s`), otherwise at the second transport message for one-way patterns and the third for two-message interactive ones, whose senders alternate. Provenance and licence chain: `tests/vectors/cacophony/PROVENANCE.md`. |
| **Wycheproof** | 484 ECDSA and 355 ECDH `secp256r1` vectors, 790 ECDH `secp384r1` and 661 ECDH `secp521r1` vectors, and the 66 AES-256-GCM vectors with a 96-bit nonce and 128-bit tag (Noise §12.4's parameters), and the 72 HKDF-SHA-512 vectors with an output of at most 64 bytes, which pin the HKDF core of the opt-in `Hedged` generator, from Google's Project Wycheproof, vendored verbatim at one pinned commit and run as library unit tests. Third-party and adversarial: malformed points, edge-case scalars, signature malleability, forged tags. |
| **ML-KEM primitive** | ML-KEM-768 and ML-KEM-1024: 1137 Wycheproof vectors (key generation from the seed, encapsulation including malformed or unreduced public keys, decapsulation including modified ciphertexts and wrong-length inputs), 1097 of them replayed through `hiss`'s API, pinning every field a vector carries and deciding every invalid one, the other 40 being wrong-length private keys that the API's fixed-size seed cannot express; and 220 NIST ACVP vectors (key generation, encapsulation, encapsulation-key check, seed-format decapsulation). Both vendored at one pinned commit and run as library unit tests. A heap probe (`tests/mlkem_heap.rs`) checks that a dropped private key's seed and expanded decapsulation key are wiped before their memory is freed, a duplicate's included. |
| **ML-DSA, NIST ACVP** | ML-DSA-87 and ML-DSA-65: key generation from a seed (25 each, also replayed through a generator that returns the vector's seed, through the public key-generation path and through `MlDsaSigner`), signing from a seed, pure, deterministic and hedged (15 each per set), and verification, pure (15 per set), filtered from NIST's ACVP-Server at one pinned commit by a committed script that keeps whole test groups and edits no test case, and run as library unit tests. These vectors' contexts differ per vector, so they are replayed through two crate-private entry points that take the context as an argument; three of the hedged signing vectors per set are also replayed through the public signing path (`MlDsaSigner`). |
| **ML-DSA, Wycheproof** | The verification vectors (241 for ML-DSA-87, 210 for ML-DSA-65) and the sign-from-seed vectors (96 and 105), verbatim, at one pinned commit: wrong lengths, norm violations, invalid hint encodings, modified signatures, boundary cases. The verification vectors are replayed through the public `from_bytes` and `verify`, and the sign-from-seed vectors through the public signing path (`MlDsaSigner`), except the cases whose 256-byte context no domain type can carry (five per set in the verification files, one per set in the signing files), which go through the crate-private entry points. The 17 signing cases per set that carry only `μ` are not replayed; this crate has no such entry. The three per set with a wrong seed length cannot be expressed through the public API, whose seed is a 32-byte array. |
| **ML-DSA, accumulated** | The C2SP/CCTV accumulated test for ML-DSA-87 and ML-DSA-65: keys from a published seed stream, each public key and each deterministic signature of the empty message (made through `MlDsaSigner`) folded into one published 32-byte value. 100 iterations run as a library unit test; 10,000 as an ignored test, run by hand. The same source's accumulated value for ML-DSA's internal field operations is not replayed: this crate's API does not reach those functions. |
| **P-384 and P-521** | The DH primitive is pinned by RFC 5903 §8.2/§8.3, the Wycheproof row above, and NIST's 25 CAVP ECC CDH vectors per curve. Above it there is no second source: no other Noise implementation is known to speak `P384` or `P521`, so their handshakes are tested `hiss` ↔ `hiss` (`XX`, `IK` and `IKpsk1` through the staged read, `IN`, `N` with a tamper sweep), plus a small **regression lock** — handshake hashes and a transport message `hiss` itself produced for `N`, `IK` and `XX` with pinned keys. That lock proves no conformance; it holds the wire format still. |
| **Negative tests** | 27 tests assert the *failures*. Twenty-one are tamper sweeps — every byte of every handshake message of the eleven patterns swept, plus every byte of a transport record; the rest reject a non-canonical ephemeral, a non-canonical static, a wrong PSK, a replay, and an out-of-order record, and pin the twenty on-wire message sizes of those eleven. (The sweeps stop at eleven deliberately: every message token list in the other six already appears among them, so extending would re-test identical machinery.) There is deliberately no truncation sweep: a wrong-length message is a compile error, not a runtime rejection, so that case is pinned by a `compile_fail` doctest instead. |
| **Compile-fail tests** | 12 `trybuild` cases pin the compiler diagnostics for malformed patterns, so "it will not build" stays true *and* keeps saying something useful; 22 more pin Noise §7.1's message order, the order of pre-messages, the §7.3 structure rules, §7.3 rule 4, §9.3, the 65535-byte message limit and the one-way transports, 38 the PQNoise rules (the same message limit among them), wire names and API misuse, and 5 the ML-DSA conventions — each of those 65 beside a compiling twin. Separate `compile_fail` doctests cover the §7.3 pattern guard and the wrong-length message case, three ML-DSA cases whose message differs between machines, and nine on `SharedKem`'s handles and five on the `Hedged` types (not `Clone`, among other rules), each beside a compiling twin; no ML-DSA private key implements `SecretKey`, which the crate checks when it builds. |
| **PQNoise** | Round trips of all fourteen patterns over eleven suites (both parameter sets, both ciphers, all five hashes, the Quickstart's `MlKem768` / `ChaChaPoly` / `Blake2b` among them), tamper sweeps, replay tests for every interactive pattern, the run-time freshness guard driven by hand, the message sizes, and `trybuild` cases for every KEM-pattern rule and for the `PendingTransport` / `Claimed` API. There are no standard PQNoise vectors. The wire bytes are pinned against one third-party implementation, clatter 2.3.0: `tests/pqnoise_kat.rs` replays, in both roles, 52 frozen vectors clatter generated with hiss taking no part (the thirteen patterns `hiss` shares with clatter over three suites, the Quickstart's among them, and `pqIKpsk1` over all sixteen suites of the specification's four hashes), and 26 more over `SHA384`, written by clatter on both sides through a SHA-384 adapter in `hiss-interop` (clatter does not ship it; the thirteen shared patterns over two suites), and go-clatter's two published plain-PQNoise vectors (`pqIK`, `pqXX`), with the `pqIK` and `pqIKpsk1` responder vectors replayed again through the staged message-1 read, and `hiss-interop` runs live interop with clatter (not under `cargo test`). That is agreement with one implementation, not conformance. `pqN`, which clatter lacks, is held only by a lock of `hiss`'s own output. |
| **`Hedged` generator (opt-in, unreviewed)** | Its HKDF core is run against the Wycheproof HKDF-SHA-512 vectors above. Above that core, derivation rows (each purpose, a zero and a non-zero offset, context and binding, the binding chain over both parameter sets) and a `pqIKpsk1` handshake through `HedgedKem` over both parameter sets, its messages pinned by digest, lock `hiss`'s own output; the derivation rows were checked once by a computation that does not use `cryptoxide`. `tests/hedged.rs` runs real handshakes over `Hedged` and `HedgedKem` through the public API. A lock, not conformance: no other implementation of this construction is known. |
| **Coverage floor** | CI fails the build below 80% lines / 75% regions. |

Alongside these, each commit is gated on `clippy` with warnings denied, a documentation
build with warnings denied, and a build on the declared MSRV.

None of that is an audit, and none of it is a substitute for one.

## Security

**This crate has not been independently audited and is pre-1.0. Do not use it to protect
anything you cannot afford to lose.** That said, the crypto core is built to be
responsible:

A cryptographic property belongs to whatever actually computes it. Some of these are the
crate's own and hold under any provider; the rest are a *backend's*, and do not transfer
to another. They are listed apart for that reason — a guarantee about the software
provider says nothing about the Secure Enclave.

**Under any provider:**

- **Noise's 65535-byte message-length limit** holds for every message. A `noise!`
  declaration fixes each handshake message's size, and one that would exceed the limit
  fails to compile; at run time the cipher state checks every field it encrypts or
  decrypts, transport records included.
- **Peer public keys are parsed and validated by `hiss`** before a provider ever sees
  them — an ML-KEM encapsulation key by FIPS 203's length and modulus checks (§7.2);
  operations on attacker-supplied keys and points return `Result` rather than panicking.
- **Secret material is zeroized on drop** — pre-shared keys, shared secrets, cipher state
  and symmetric state, and the datagram receive ratchet all wipe their bytes — and no
  provider is required to make its private key `Clone`.
- **The Noise `25519` and `448` curves perform no low-order or contributory-key check.**
  Per RFC 7748 a low-order peer key yields an all-zero shared secret rather than an error.

**`EphemeralOnly` — software, every platform:**

- **ML-KEM decapsulation rejects implicitly**, as FIPS 203 specifies: a wrong ciphertext
  yields an unrelated secret, so the handshake fails at the next tag rather than with an
  error of its own. **An ML-KEM private key's 64-byte seed and expanded decapsulation key**
  sit in a heap allocation of their own, wiped before it is freed (what is not wiped is
  in [SECURITY.md](SECURITY.md#secret-handling-and-zeroization)).
- **No constant-time claim for P-256, P-384 or P-521 on this release.** Their arithmetic
  is `eccoxide`'s. `hiss` requires `eccoxide` 0.6.0, and the claim earlier releases made
  for software P-256 is not carried over to it.
  See [SECURITY.md](SECURITY.md#side-channel-posture-per-backend).
- **Deterministic ECDSA** (RFC 6979), low-S normalized, no signing RNG.
- **A degenerate (point-at-infinity) P-256 ECDH result is rejected** rather than returned.
- **Elliptic-curve private keys are zeroized on drop** — they are raw scalars sitting in
  your memory.

P-384 and P-521 are software-only, and go through the same point validation (plus an
exact-length check on public keys), identity rejection and private-key handling as
P-256's key agreement.

**`AppleSecureEnclave` — macOS, iOS:** its P-256 arithmetic is the platform's, so none of
the four elliptic-curve bullets above are `hiss`'s to promise, and `hiss` does not verify them.

- **ECDSA is randomized, not RFC 6979, and not low-S** — the framework derives its own
  nonce, and `hiss` decodes the DER it returns without normalizing. Signing the same
  message twice yields different signatures.
- **The DH result is taken as given**, beyond checking it is 32 bytes; `hiss` adds no
  degeneracy check of its own on this path. (A parsed public key cannot hold the identity
  on either provider, so the software check above is defence in depth, not a fix.)
- **A P-256 private key is never in your process to zeroize** — you hold a `SecKey`
  handle. Its Ed25519 keys *are* software, over a hardware-sealed seed, and do zeroize.

**`MlDsaSigner` — software, every platform:** keys in your process memory, zeroized on
drop (the limits are in [SECURITY.md](SECURITY.md)); hedged signing from the generator you
supply, 32 bytes per signature, behind a lock; generates keys and signs; verification is a
method of the public key and needs no provider; it takes no part in a handshake.

The Noise handshake never signs, so the ECDSA and ML-DSA rows concern the identity layer
around a channel rather than the channel itself.

Please report security issues privately to the maintainers rather than opening a public
issue.

## Minimum supported Rust version

`hiss` uses the Rust 2024 edition and declares an MSRV of **1.97**, enforced in CI by
the `msrv` job (`cargo check --all-features --all-targets` on the pinned toolchain).

The MSRV tracks a recent stable, **floored at `stable − 3`**: it is bumped only once it
would fall more than three releases behind current stable.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed
as above, without any additional terms or conditions.
